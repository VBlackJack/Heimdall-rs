/*
 * Copyright 2026 Julien Bombled
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! The deletes a synchronization carries, as the C# `_deleted.json` (commit a5457924, "propagate
//! deletes by tombstone"): a file at the root of the repository that lists, for each deleted
//! entry, its public identity and when it was deleted. Without it a pull can only add and
//! update, so a delete made on one computer is undone by the next sync of another.
//!
//! The two applications do not share a repository format (the C# keeps a folder tree, this one
//! a single `command-library.json`), but the tombstone file is the same shape, so a team that
//! mixes them still reads each other's deletes. The rules, as the C#:
//!
//! - the file is read up to [`MAX_TOMBSTONE_FILE_BYTES`], merged by union (the later time wins
//!   for an identity on both sides) and never pruned: a computer that syncs a year late still
//!   learns of the delete;
//! - a file that cannot be read is left untouched and reported, never overwritten: rewriting
//!   it would drop the deletes of every teammate;
//! - an action is deleted when its `updatedAt` is not after the delete (an edit made after
//!   the delete wins);
//! - a delete time later than now by more than [`CLOCK_SKEW_SECONDS`] is not believed (a clock
//!   set far ahead would otherwise delete every later edit for ever).
//!
//! A runbook has no timestamp, so the rule for it is the one of [`super::merge`]: it is deleted
//! only when it is as it was when the repository last agreed with it.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::CLOCK_SKEW_SECONDS;
use crate::tools::date_time::{self, Instant};

/// The file of the deletes, at the root of the repository (the C# `TombstoneFileName`).
pub const TOMBSTONE_FILE: &str = "_deleted.json";

/// The largest tombstone file read (the C# `MaxTombstoneFileBytes`): they are kept for ever, so
/// the file only grows.
pub const MAX_TOMBSTONE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The length of a GUID's digits, without hyphens.
const GUID_DIGITS: usize = 32;

/// Where the hyphens of a GUID go, in its digits.
const GUID_GROUPS: [(usize, usize); 5] = [(0, 8), (8, 12), (12, 16), (16, 20), (20, 32)];

/// The moment a missing `deletedAt` reads as, as the C# `DateTime.MinValue`.
const MINIMUM_SECONDS: i64 = -62_135_596_800;

/// Why a tombstone file was not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TombstoneError {
    /// Larger than [`MAX_TOMBSTONE_FILE_BYTES`].
    TooLarge,
    /// Not JSON of the shape of the file, or an identity or a time that cannot be read.
    Format,
}

/// The deletes known, by public identity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tombstones {
    /// The 32 lower-case digits of the identity, and when it was deleted.
    entries: BTreeMap<String, Instant>,
}

/// The identity as 32 lower-case digits, when it is a GUID in any of its writings; `None` for
/// anything else and for the empty GUID, which names nothing.
#[must_use]
pub fn canonical(identity: &str) -> Option<String> {
    let digits: String = identity
        .trim()
        .trim_matches(['{', '}'])
        .chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let valid = digits.len() == GUID_DIGITS
        && digits.chars().all(|c| c.is_ascii_hexdigit())
        && !digits.chars().all(|c| c == '0');
    valid.then_some(digits)
}

/// The hyphenated writing of 32 digits, as .NET writes a `Guid`.
fn hyphenated(digits: &str) -> String {
    GUID_GROUPS
        .iter()
        .map(|&(from, to)| &digits[from..to])
        .collect::<Vec<_>>()
        .join("-")
}

impl Tombstones {
    /// The deletes of `text`, the content of a tombstone file.
    ///
    /// # Errors
    ///
    /// [`TombstoneError`] when the text is too large or is not a tombstone file; nothing is
    /// then applied, and the file must be left as it is.
    pub fn parse(text: &str) -> Result<Self, TombstoneError> {
        if u64::try_from(text.len()).map_or(true, |size| size > MAX_TOMBSTONE_FILE_BYTES) {
            return Err(TombstoneError::TooLarge);
        }
        let text = text.trim_start_matches('\u{feff}');
        // A file that says `null` holds no delete, as the C# reads it.
        let root: serde_json::Value =
            serde_json::from_str(text).map_err(|_| TombstoneError::Format)?;
        // serde would read an array as the struct's fields in order: only an object is the file.
        if !root.is_object() && !root.is_null() {
            return Err(TombstoneError::Format);
        }
        let model: Option<FileModel> =
            serde_json::from_value(root).map_err(|_| TombstoneError::Format)?;
        let mut tombstones = Self::default();
        for entry in model.map(|model| model.tombstones).unwrap_or_default() {
            // A missing identity is the empty GUID: it names nothing.
            let Some(identity) = entry.id else {
                continue;
            };
            let Some(digits) = canonical(&identity) else {
                if is_empty_guid(&identity) {
                    continue;
                }
                return Err(TombstoneError::Format);
            };
            let at = match entry.deleted_at {
                Some(written) => date_time::parse_written(&written, &|_| 0)
                    .map(|(instant, _)| instant)
                    .ok_or(TombstoneError::Format)?,
                None => Instant::from_unix_seconds(MINIMUM_SECONDS),
            };
            tombstones.insert(digits, at);
        }
        Ok(tombstones)
    }

    /// The file, as the C# writes it: indented, camel case, ordered by identity.
    #[must_use]
    pub fn to_text(&self) -> String {
        let model = FileModel {
            tombstones: self
                .entries
                .iter()
                .map(|(digits, at)| EntryModel {
                    id: Some(hyphenated(digits)),
                    deleted_at: Some(date_time::round_trip_utc(*at)),
                })
                .collect(),
        };
        serde_json::to_string_pretty(&model).unwrap_or_default()
    }

    /// Takes back the deletes of items that have been changed since: an action whose
    /// `updatedAt` is after its delete, a runbook in `revivals`. These are the items the pull
    /// itself keeps (the C# `ApplyTombstonesToExportAsync`), so their tombstone has done its
    /// work and no other computer should apply it to the new copy. Not a prune by age: the
    /// others stay for ever.
    pub fn revive(&mut self, revivals: &Revivals) {
        for (digits, updated) in &revivals.actions {
            if self
                .entries
                .get(digits)
                .is_some_and(|deleted| updated > deleted)
            {
                self.entries.remove(digits);
            }
        }
        for digits in &revivals.runbooks {
            self.entries.remove(digits);
        }
    }

    /// Forgets the deletes that were sent: those of `sent` that are still recorded with the
    /// time they had. A delete recorded again since (a later time) stays.
    pub fn remove_sent(&mut self, sent: &Self) {
        self.entries
            .retain(|digits, at| sent.entries.get(digits) != Some(at));
    }

    fn insert(&mut self, digits: String, at: Instant) {
        self.entries
            .entry(digits)
            .and_modify(|current| *current = (*current).max(at))
            .or_insert(at);
    }

    /// Records that `identity` was deleted at `at`; the later time stays when it is known.
    /// Whether it was recorded: an identity that is not a GUID cannot be written in the file.
    pub fn record(&mut self, identity: &str, at: Instant) -> bool {
        let Some(digits) = canonical(identity) else {
            return false;
        };
        self.insert(digits, at);
        true
    }

    /// Adds the deletes of `other`: a union, the later time winning for an identity on both
    /// sides.
    pub fn merge(&mut self, other: &Self) {
        for (digits, at) in &other.entries {
            self.insert(digits.clone(), *at);
        }
    }

    /// Brings every time later than `limit` back to it.
    pub fn clamp_to(&mut self, limit: Instant) {
        for at in self.entries.values_mut() {
            *at = (*at).min(limit);
        }
    }

    /// [`Self::clamp_to`] for the latest time believed now: the clock plus the allowed skew.
    pub fn clamp(&mut self) {
        self.clamp_to(Instant::from_unix_seconds(
            Instant::now()
                .unix_seconds()
                .saturating_add(CLOCK_SKEW_SECONDS),
        ));
    }

    /// When `identity` was deleted.
    #[must_use]
    pub fn deleted_at(&self, identity: &str) -> Option<Instant> {
        canonical(identity).and_then(|digits| self.entries.get(&digits).copied())
    }

    /// How many deletes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// What a push exports that its tombstones must not delete: see [`Tombstones::revive`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Revivals {
    /// The exported actions with a date, by identity.
    actions: Vec<(String, Instant)>,
    /// The exported runbooks that were edited here since the last agreement: a base that differs
    /// from the digest.
    runbooks: Vec<String>,
}

impl Revivals {
    /// The actions of an export.
    #[must_use]
    pub fn of_actions(commands: &[crate::tools::user_commands::UserCommand]) -> Self {
        let actions = commands
            .iter()
            .filter_map(|command| {
                let digits = canonical(&command.public_id)?;
                let updated = crate::tools::user_commands::stamp_of(command.updated_at.as_deref())?;
                Some((digits, updated))
            })
            .collect();
        Self {
            actions,
            runbooks: Vec::new(),
        }
    }

    /// Adds the runbooks of an export that were changed here since the repository last agreed
    /// with them (`bases`, as [`super::merge`] keeps them): a base exists and differs. A
    /// runbook with no base (a computer that joins with an old copy, a restored backup, a lost
    /// state file) proves nothing about an edit and never withdraws a delete for everyone.
    #[must_use]
    pub fn with_runbooks(
        mut self,
        runbooks: &[crate::tools::runbooks::Runbook],
        bases: &BTreeMap<String, u64>,
    ) -> Self {
        for runbook in runbooks {
            let Some(digits) = canonical(&runbook.public_id) else {
                continue;
            };
            let base = bases.get(&runbook.public_id.replace('-', ""));
            let digest = super::merge::digest(runbook);
            if base.is_some_and(|base| *base != digest) {
                self.runbooks.push(digits);
            }
        }
        self
    }
}

/// The file a push writes: what the remote has, plus the deletes made here, less what this
/// push exports as changed since its delete.
#[must_use]
pub fn union_for_push(remote: &Tombstones, outbox: &Tombstones, revivals: &Revivals) -> Tombstones {
    let mut merged = remote.clone();
    merged.merge(outbox);
    merged.revive(revivals);
    merged
}

/// Whether `identity` is the empty GUID in some writing.
fn is_empty_guid(identity: &str) -> bool {
    let digits: String = identity
        .trim()
        .trim_matches(['{', '}'])
        .chars()
        .filter(|c| *c != '-')
        .collect();
    digits.len() == GUID_DIGITS && digits.chars().all(|c| c == '0')
}

/// The shape of the file (`TombstoneFileModel`).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileModel {
    #[serde(default, alias = "Tombstones")]
    tombstones: Vec<EntryModel>,
}

/// One delete (`TombstoneModel`).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntryModel {
    #[serde(default, alias = "Id", skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default, alias = "DeletedAt", skip_serializing_if = "Option::is_none")]
    deleted_at: Option<String>,
}

/// The state file keeps the deletes made here in the shape of the repository's file.
impl Serialize for Tombstones {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let text = self.to_text();
        let model: serde_json::Value =
            serde_json::from_str(&text).map_err(serde::ser::Error::custom)?;
        model.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Tombstones {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Self::parse(&value.to_string()).map_err(|_| serde::de::Error::custom("tombstones"))
    }
}
