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

//! The SSH policy file, `ssh-policy.toml` beside the profile file: the global crypto policy,
//! the policy of one profile or gateway, the confirmation before the agent signs, and the
//! variables of a profile. It exists only while something differs from the default, and the
//! profile file then carries the `ssh_policy_file` marker.
//!
//! Every ambiguous case ends on the stricter side: a marker without a usable file refuses, a
//! file without a marker is honoured, and a file that cannot be used is left as it is until an
//! explicit [`SshPolicyStore::reset`], which keeps a copy of it first.
//!
//! A change of the profiles that concerns the policy (create, import, duplicate, rename of an
//! identifier, delete) goes through [`SshPolicyStore::change_profiles`], which also orders the
//! two writes.
//!
//! The file is written from what was read: comments added by hand are lost at the next save.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use toml::Value;

use crate::profile::ProfileId;
use crate::set_aside::copy_aside;
use crate::store::{ProfileStore, StoreError, write_atomic};

/// Name of the policy file, in the folder of the profile file.
pub const SSH_POLICY_FILE_NAME: &str = "ssh-policy.toml";

/// Format version of the policy file, its own. Any new key bumps it: an older build refuses an
/// unknown key as damage, and should say "newer" instead.
const VERSION: i64 = 1;

/// The largest policy file read or written.
const MAX_FILE_BYTES: usize = 1_048_576;

const STANDARD: &str = "standard";
const STRICT_MODERN: &str = "strict-modern";
const LEGACY: &str = "legacy";

/// The crypto policy of one SSH connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoPolicy {
    /// The default algorithms.
    Standard,
    /// Modern algorithms only.
    ///
    /// One limit: the key exchange of the SSH library does not compare the algorithm of the
    /// server's signature with the negotiated one, so a server with an RSA key could still
    /// sign the exchange with SHA-1.
    StrictModern,
    /// Old algorithms allowed too.
    Legacy,
}

/// A policy as chosen, globally or for one owner.
#[derive(Clone, PartialEq)]
pub enum PolicyChoice {
    /// A policy this build knows.
    Known(CryptoPolicy),
    /// Anything else: kept and written back, and the connections it covers refused.
    Unreadable(Value),
}

impl fmt::Debug for PolicyChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Known(policy) => policy.fmt(f),
            Self::Unreadable(_) => f.write_str("Unreadable"),
        }
    }
}

impl PolicyChoice {
    fn read(value: Value) -> Self {
        match value.as_str() {
            Some(STANDARD) => Self::Known(CryptoPolicy::Standard),
            Some(STRICT_MODERN) => Self::Known(CryptoPolicy::StrictModern),
            Some(LEGACY) => Self::Known(CryptoPolicy::Legacy),
            _ => Self::Unreadable(value),
        }
    }

    fn written(&self) -> Value {
        let name = match self {
            Self::Known(CryptoPolicy::Standard) => STANDARD,
            Self::Known(CryptoPolicy::StrictModern) => STRICT_MODERN,
            Self::Known(CryptoPolicy::Legacy) => LEGACY,
            Self::Unreadable(value) => return value.clone(),
        };
        Value::String(name.to_owned())
    }
}

/// Why the policy file as a whole cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Unusable {
    /// The profile file says there is a policy file, and there is none.
    #[error("the file is missing")]
    Missing,
    /// The file cannot be read.
    #[error("the file cannot be read ({0})")]
    Unreadable(io::ErrorKind),
    /// The content is not this format: not TOML, an unknown key, or a wrong structure.
    #[error("the file is damaged or not in the expected format")]
    Damaged,
    /// Written by a newer format.
    #[error("the file has the newer format version {0}")]
    NewerVersion(i64),
    /// Larger than a policy file can be.
    #[error("the file is too large")]
    TooLarge,
}

/// Why the connections of one owner are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The whole file cannot be used.
    File(Unusable),
    /// The owner's own value is unreadable.
    Own,
    /// The global value is unreadable and the owner has none of its own.
    Global,
    /// The owner's variables are not a list of texts.
    Variables,
}

/// The variables of one profile as the file holds them.
#[derive(Clone, PartialEq)]
enum Variables {
    List(Vec<String>),
    /// Not a list of texts: kept, written back, and the profile refused.
    Unreadable(Value),
}

impl Variables {
    fn read(value: Value) -> Self {
        match value.clone().try_into::<Vec<String>>() {
            Ok(list) => Self::List(list),
            Err(_) => Self::Unreadable(value),
        }
    }

    fn written(&self) -> Value {
        match self {
            Self::List(list) => Value::Array(list.iter().cloned().map(Value::String).collect()),
            Self::Unreadable(value) => value.clone(),
        }
    }
}

/// A change of the profiles that the policy follows, see [`SshPolicyStore::change_profiles`].
#[must_use]
#[derive(Clone, Copy)]
pub enum ProfileChange<'a> {
    /// Profiles or gateways created under these identifiers.
    Create(&'a [ProfileId]),
    /// Profiles or gateways a file brings, new or replacing.
    Import(&'a [ProfileId]),
    /// As [`Self::Import`], what the file puts under the strict policy kept under it.
    ImportWith {
        /// Everything the file brings.
        brought: &'a [ProfileId],
        /// Those of them that are strict.
        strict: &'a [ProfileId],
    },
    /// `to` is a new copy of `from`.
    Duplicate {
        /// The copied one.
        from: &'a ProfileId,
        /// The copy.
        to: &'a ProfileId,
    },
    /// `from` now bears the identifier `to`.
    Rename {
        /// The old identifier.
        from: &'a ProfileId,
        /// The new one.
        to: &'a ProfileId,
    },
    /// Profiles or gateways deleted.
    Delete(&'a [ProfileId]),
    /// A profile or gateway saved from its form.
    ///
    /// The two files are written in the order that leaves the stricter connection in between.
    /// A choice is refused, and nothing saved, when the policy file cannot be used.
    Save {
        /// The one saved.
        id: &'a ProfileId,
        /// Whether it is new.
        created: bool,
        /// What the form chose for it, `Some(None)` to follow the global level; `None` when
        /// the choice was left as it was.
        choice: Option<Option<&'a PolicyChoice>>,
        /// Whether the saved profile allows old algorithms; `false` for a gateway.
        legacy_algorithms: bool,
    },
}

/// What the policy is to be before the profiles are saved, from what it is `previous`ly.
fn before_profiles(
    previous: &SshPolicy,
    change: ProfileChange<'_>,
    profiles: &ProfileStore,
) -> SshPolicy {
    let mut before = previous.clone();
    match change {
        ProfileChange::Create(ids) | ProfileChange::Import(ids) => {
            for id in ids {
                before.admit(id);
            }
        }
        // Stricter than anything, so written before the profiles are.
        ProfileChange::ImportWith { brought, strict } => {
            for id in brought {
                before.admit(id);
            }
            for id in strict {
                before.set_own(id, Some(PolicyChoice::Known(CryptoPolicy::StrictModern)));
            }
        }
        ProfileChange::Duplicate { from, to } | ProfileChange::Rename { from, to } => {
            before.copy(from, to);
        }
        ProfileChange::Delete(_) => {}
        ProfileChange::Save {
            id,
            created,
            choice,
            legacy_algorithms,
        } => {
            if created {
                before.admit(id);
            }
            if let Some(choice) = choice {
                let allowed = profiles
                    .ssh_profiles()
                    .iter()
                    .any(|profile| profile.id == *id && profile.legacy_algorithms);
                let mut chosen = before.clone();
                chosen.set_own(id, choice.cloned());
                // Nothing connects to a new one before it is saved. Else the choice goes
                // first when, beside the box as it still is, it is at least as strict as
                // what is there beside the box as it will be.
                if created
                    || chosen.strictness(id, allowed) >= previous.strictness(id, legacy_algorithms)
                {
                    before = chosen;
                }
            }
        }
    }
    before
}

/// The content of the policy file.
#[derive(Clone, PartialEq, Default)]
pub struct SshPolicy {
    /// `None` is Standard, which is never written.
    global: Option<PolicyChoice>,
    /// `None` is off, which is never written; anything but `false` is on.
    confirm_agent_signing: Option<Value>,
    policies: BTreeMap<ProfileId, PolicyChoice>,
    variables: BTreeMap<ProfileId, Variables>,
}

impl fmt::Debug for SshPolicy {
    /// Counts only: neither an identifier nor a variable.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshPolicy")
            .field("global", &self.global)
            .field("confirm_agent_signing", &self.confirm_agent_signing())
            .field("policies", &self.policies.len())
            .field("variables", &self.variables.len())
            .finish()
    }
}

impl SshPolicy {
    /// The global choice; `None` is the default, Standard.
    #[must_use]
    pub fn global(&self) -> Option<&PolicyChoice> {
        self.global.as_ref()
    }

    /// Sets the global choice; `None` or Standard is the default.
    pub fn set_global(&mut self, choice: Option<PolicyChoice>) {
        self.global =
            choice.filter(|choice| *choice != PolicyChoice::Known(CryptoPolicy::Standard));
    }

    /// The choice of profile or gateway `id` for itself.
    #[must_use]
    pub fn own(&self, id: &ProfileId) -> Option<&PolicyChoice> {
        self.policies.get(id)
    }

    /// Sets or, with `None`, removes the own choice of `id`.
    pub fn set_own(&mut self, id: &ProfileId, choice: Option<PolicyChoice>) {
        match choice {
            Some(choice) => self.policies.insert(id.clone(), choice),
            None => self.policies.remove(id),
        };
    }

    /// The variables of profile `id`, as written, each valid or not.
    ///
    /// # Errors
    ///
    /// [`Refusal::Variables`] when they are not a list of texts.
    pub fn variables(&self, id: &ProfileId) -> Result<&[String], Refusal> {
        match self.variables.get(id) {
            None => Ok(&[]),
            Some(Variables::List(list)) => Ok(list),
            Some(Variables::Unreadable(_)) => Err(Refusal::Variables),
        }
    }

    /// Sets the variables of profile `id`; an empty list removes them.
    pub fn set_variables(&mut self, id: &ProfileId, variables: Vec<String>) {
        if variables.is_empty() {
            self.variables.remove(id);
        } else {
            self.variables
                .insert(id.clone(), Variables::List(variables));
        }
    }

    /// Whether to ask before the agent signs. A value that is not a boolean reads as on.
    #[must_use]
    pub fn confirm_agent_signing(&self) -> bool {
        self.confirm_agent_signing
            .as_ref()
            .is_some_and(|value| value.as_bool() != Some(false))
    }

    /// Whether the confirmation is on because its value is not a boolean: to be reported.
    #[must_use]
    pub fn confirm_agent_signing_unreadable(&self) -> bool {
        self.confirm_agent_signing
            .as_ref()
            .is_some_and(|value| value.as_bool().is_none())
    }

    /// Turns the confirmation on or off.
    pub fn set_confirm_agent_signing(&mut self, on: bool) {
        self.confirm_agent_signing = on.then_some(Value::Boolean(true));
    }

    /// The policy of the connection to `id`: its own choice, else the global one, else
    /// Standard.
    ///
    /// # Errors
    ///
    /// [`Refusal`] when the choice that applies, or the variables of `id`, are unreadable.
    pub fn resolve(&self, id: &ProfileId) -> Result<CryptoPolicy, Refusal> {
        self.variables(id)?;
        match (self.policies.get(id), &self.global) {
            (Some(PolicyChoice::Known(policy)), _) | (None, Some(PolicyChoice::Known(policy))) => {
                Ok(*policy)
            }
            (Some(PolicyChoice::Unreadable(_)), _) => Err(Refusal::Own),
            (None, Some(PolicyChoice::Unreadable(_))) => Err(Refusal::Global),
            (None, None) => Ok(CryptoPolicy::Standard),
        }
    }

    /// The identifiers the policy holds something for that no SSH profile or gateway of
    /// `profiles` bears, a difference of case included: to report, never to prune.
    #[must_use]
    pub fn orphans(&self, profiles: &ProfileStore) -> Vec<ProfileId> {
        let mut orphans: Vec<ProfileId> = self
            .policies
            .keys()
            .chain(self.variables.keys())
            .filter(|id| !profiles.holds_agent_key_owner(id))
            .cloned()
            .collect();
        orphans.sort();
        orphans.dedup();
        orphans
    }

    /// How strict the connection to `id` is, its own box for old algorithms included, which
    /// counts only under Standard. A refused connection is the strictest.
    fn strictness(&self, id: &ProfileId, legacy_algorithms: bool) -> u8 {
        match self.resolve(id) {
            Err(_) => 3,
            Ok(CryptoPolicy::StrictModern) => 2,
            Ok(CryptoPolicy::Standard) if !legacy_algorithms => 1,
            Ok(CryptoPolicy::Standard | CryptoPolicy::Legacy) => 0,
        }
    }

    /// Takes out everything held for `id`, for its deletion only.
    fn remove(&mut self, id: &ProfileId) {
        self.policies.remove(id);
        self.variables.remove(id);
    }

    /// Readies the newly created or imported `id`: whatever an earlier owner of the identifier
    /// left that loosens or sends something is dropped; a strict or an unreadable choice stays,
    /// and so does Standard where the global level is Legacy.
    fn admit(&mut self, id: &ProfileId) {
        let loosens = match self.policies.get(id) {
            Some(PolicyChoice::Known(CryptoPolicy::Legacy)) => true,
            Some(PolicyChoice::Known(CryptoPolicy::Standard)) => {
                self.global != Some(PolicyChoice::Known(CryptoPolicy::Legacy))
            }
            _ => false,
        };
        if loosens {
            self.policies.remove(id);
        }
        self.variables.remove(id);
    }

    /// Gives `to` what `from` holds.
    fn copy(&mut self, from: &ProfileId, to: &ProfileId) {
        if from == to {
            return;
        }
        self.admit(to);
        if let Some(choice) = self.policies.get(from).cloned() {
            self.policies.insert(to.clone(), choice);
        }
        if let Some(variables) = self.variables.get(from).cloned() {
            self.variables.insert(to.clone(), variables);
        }
    }
}

/// On-disk shape of the policy file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    global: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirm_agent_signing: Option<Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    policy: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    variables: BTreeMap<String, Value>,
}

fn parse(bytes: &[u8]) -> Result<SshPolicy, Unusable> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Unusable::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Unusable::Damaged)?;
    let table: toml::Table = text.parse().map_err(|_| Unusable::Damaged)?;
    match table.get("version").and_then(Value::as_integer) {
        Some(VERSION) => {}
        Some(newer) if newer > VERSION => return Err(Unusable::NewerVersion(newer)),
        _ => return Err(Unusable::Damaged),
    }
    let document: Document = toml::from_str(text).map_err(|_| Unusable::Damaged)?;
    let mut policy = SshPolicy {
        confirm_agent_signing: document
            .confirm_agent_signing
            .filter(|value| value.as_bool() != Some(false)),
        policies: document
            .policy
            .into_iter()
            .map(|(id, value)| (ProfileId::new(id), PolicyChoice::read(value)))
            .collect(),
        ..SshPolicy::default()
    };
    policy.set_global(document.global.map(PolicyChoice::read));
    policy.variables = document
        .variables
        .into_iter()
        .map(|(id, value)| (ProfileId::new(id), Variables::read(value)))
        .filter(|(_, variables)| *variables != Variables::List(Vec::new()))
        .collect();
    Ok(policy)
}

fn serialise(policy: &SshPolicy) -> Result<String, StoreError> {
    Ok(toml::to_string_pretty(&Document {
        version: VERSION,
        global: policy.global.as_ref().map(PolicyChoice::written),
        confirm_agent_signing: policy.confirm_agent_signing.clone(),
        policy: policy
            .policies
            .iter()
            .map(|(id, choice)| (id.as_str().to_owned(), choice.written()))
            .collect(),
        variables: policy
            .variables
            .iter()
            .map(|(id, variables)| (id.as_str().to_owned(), variables.written()))
            .collect(),
    })?)
}

/// What the policy file says now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PolicyState<'a> {
    /// No file and no marker: everything is the default.
    Default,
    /// The file is read, with or without the marker.
    Loaded(&'a SshPolicy),
    /// Every SSH connection is refused until a reset.
    Unusable(Unusable),
}

/// What a change of the profiles gave, the profiles saved.
#[derive(Debug)]
pub struct Followed<T> {
    /// What the change returned.
    pub value: T,
    /// Why the policy did not follow the profiles: [`SshPolicyError::ProfilesSaved`] when it is
    /// not up to date, [`SshPolicyError::ProfilesSavedPolicyUnusable`] when it cannot be used.
    pub warning: Option<SshPolicyError>,
}

/// Why the policy was not written or reset.
#[derive(Debug, Error)]
pub enum SshPolicyError {
    /// The file cannot be used, and only a reset may touch it.
    #[error("the SSH policy cannot be saved: {0}")]
    Unusable(#[from] Unusable),
    /// The file is read-only.
    #[error("the SSH policy file is read-only")]
    ReadOnly,
    /// The file was changed by something else since it was read.
    #[error("the SSH policy file was changed outside this instance, so it was left as it is")]
    ChangedOutside,
    /// The policy file or the profile file could not be written.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The policy is in force, but the profile file could not record that there is one.
    #[error("the SSH policy was applied, but the profile file does not record it: {0}")]
    NotMarked(#[source] StoreError),
    /// Nothing was reset: the profile file could not be written, and was read again.
    #[error("the profile file could not be updated, so the SSH policy was not reset: {0}")]
    NotReset(#[source] StoreError),
    /// The profiles were saved, the policy was not brought up to date.
    #[error("the profiles were saved, but not the SSH policy: {0}")]
    ProfilesSaved(#[source] Box<SshPolicyError>),
    /// The profiles were saved; the policy cannot be used, so it did not follow them.
    #[error("the profiles were saved, but the SSH policy cannot be used: {0}")]
    ProfilesSavedPolicyUnusable(Unusable),
    /// The policy file could not be read or removed.
    #[error("the SSH policy file could not be accessed: {0}")]
    Io(#[from] io::Error),
}

/// The bytes of the file at `path`; `None` when there is none.
fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn refuse_read_only(path: &Path) -> Result<(), SshPolicyError> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.permissions().readonly() => Err(SshPolicyError::ReadOnly),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Makes the profile file say `marked`, comparing with the file, not with memory: a stale
/// store is then refused by the change made outside rather than trusted.
fn mark(profiles: &mut ProfileStore, marked: bool) -> Result<(), StoreError> {
    let on_disk = profiles.ssh_policy_file_on_disk();
    if on_disk == Some(marked) || (on_disk.is_none() && !marked && !profiles.ssh_policy_file()) {
        profiles.set_ssh_policy_file(marked);
        return Ok(());
    }
    if fs::metadata(profiles.path()).is_ok_and(|found| found.permissions().readonly()) {
        return Err(StoreError::Io {
            path: profiles.path().to_owned(),
            source: io::ErrorKind::PermissionDenied.into(),
        });
    }
    profiles.apply(|store| store.set_ssh_policy_file(marked))
}

/// The policy file of one profile file.
#[derive(Clone)]
pub struct SshPolicyStore {
    path: PathBuf,
    policy: SshPolicy,
    unusable: Option<Unusable>,
    /// The bytes last read or written; `None` when there was no file.
    held: Option<Vec<u8>>,
    /// [`Self::unmarked`].
    unmarked: bool,
}

impl fmt::Debug for SshPolicyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshPolicyStore")
            .field("policy", &self.policy)
            .field("unusable", &self.unusable)
            .field("file", &self.held.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

impl SshPolicyStore {
    /// Reads the policy file beside the profile file of `profiles`. It never fails: what
    /// cannot be used is a state, [`PolicyState::Unusable`]. Nothing is written: when there is
    /// a file, the marker is set in memory, for the next save of the profiles to write.
    #[must_use]
    pub fn open(profiles: &mut ProfileStore) -> Self {
        let mut store = Self {
            path: profiles.path().with_file_name(SSH_POLICY_FILE_NAME),
            policy: SshPolicy::default(),
            unusable: None,
            held: None,
            unmarked: false,
        };
        let now = read(&store.path);
        // Asked before anything is set in memory: a later save writes the marker. A profile
        // file that cannot tell, missing or damaged, records it only if the profiles said so.
        let marked = profiles
            .ssh_policy_file_on_disk()
            .unwrap_or(profiles.ssh_policy_file());
        store.load(now, profiles);
        store.unmarked = store.held.is_some() && !marked;
        store
    }

    /// Reads the file again if it changed; to call before each connection.
    pub fn refresh(&mut self, profiles: &mut ProfileStore) {
        let now = read(&self.path);
        if matches!(&now, Ok(Some(bytes)) if self.held.as_ref() == Some(bytes)) {
            profiles.set_ssh_policy_file(true);
            return;
        }
        self.load(now, profiles);
    }

    fn load(&mut self, now: io::Result<Option<Vec<u8>>>, profiles: &mut ProfileStore) {
        let (held, read) = match now {
            Ok(Some(bytes)) => {
                profiles.set_ssh_policy_file(true);
                let read = parse(&bytes);
                (Some(bytes), read)
            }
            Ok(None) => {
                let marked = profiles
                    .ssh_policy_file_on_disk()
                    .unwrap_or(profiles.ssh_policy_file());
                profiles.set_ssh_policy_file(marked);
                if marked {
                    (None, Err(Unusable::Missing))
                } else {
                    (None, Ok(SshPolicy::default()))
                }
            }
            Err(error) => {
                profiles.set_ssh_policy_file(true);
                (None, Err(Unusable::Unreadable(error.kind())))
            }
        };
        let (policy, unusable) = match read {
            Ok(policy) => (policy, None),
            Err(reason) => {
                if self.unusable != Some(reason) {
                    log::error!("the SSH policy file cannot be used: {reason}");
                }
                (SshPolicy::default(), Some(reason))
            }
        };
        if policy.confirm_agent_signing_unreadable() {
            log::warn!("confirm_agent_signing is not a boolean; it is read as on");
        }
        let orphans = policy.orphans(profiles).len();
        if orphans > 0 {
            log::warn!("the SSH policy file names {orphans} unknown identifiers");
        }
        self.policy = policy;
        self.unusable = unusable;
        self.held = held;
    }

    /// Whether, at open, there was a policy file that the profile file did not record,
    /// honoured all the same: for the UI to say at start. It stays true after a save wrote the
    /// marker.
    #[must_use]
    pub fn unmarked(&self) -> bool {
        self.unmarked
    }

    /// The policy file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What the file says.
    #[must_use]
    pub fn state(&self) -> PolicyState<'_> {
        match self.unusable {
            Some(reason) => PolicyState::Unusable(reason),
            None if self.held.is_none() => PolicyState::Default,
            None => PolicyState::Loaded(&self.policy),
        }
    }

    /// The policy to show or to change before [`Self::save`].
    ///
    /// # Errors
    ///
    /// The reason when the file cannot be used.
    pub fn policy(&self) -> Result<&SshPolicy, Unusable> {
        match self.unusable {
            Some(reason) => Err(reason),
            None => Ok(&self.policy),
        }
    }

    /// The policy of the connection to profile or gateway `id`.
    ///
    /// # Errors
    ///
    /// [`Refusal`] when the file cannot be used or the choice that applies is unreadable.
    pub fn resolve(&self, id: &ProfileId) -> Result<CryptoPolicy, Refusal> {
        self.policy().map_err(Refusal::File)?.resolve(id)
    }

    /// Writes `policy`: the file, then the marker when the profile file lacks it. The default
    /// policy is no file: the marker is removed first, then the file.
    ///
    /// # Errors
    ///
    /// [`SshPolicyError`]; a file that cannot be used, is read-only or changed outside is left
    /// as it is. [`SshPolicyError::NotMarked`] says the policy is written and in force without
    /// its marker. When the default cannot remove the file, the earlier policy stays in force.
    pub fn save(
        &mut self,
        policy: SshPolicy,
        profiles: &mut ProfileStore,
    ) -> Result<(), SshPolicyError> {
        self.save_between(policy, profiles, || Ok(()))
    }

    /// [`Self::save`], with `between` run between its two writes.
    fn save_between(
        &mut self,
        policy: SshPolicy,
        profiles: &mut ProfileStore,
        between: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), SshPolicyError> {
        if let Some(reason) = self.unusable {
            return Err(reason.into());
        }
        self.check_unchanged()?;
        refuse_read_only(&self.path)?;
        if policy == SshPolicy::default() {
            mark(profiles, false)?;
            between()?;
            self.remove_file()?;
            self.policy = policy;
        } else {
            let text = serialise(&policy)?;
            if text.len() > MAX_FILE_BYTES {
                return Err(Unusable::TooLarge.into());
            }
            write_atomic(&self.path, &text)?;
            self.held = Some(text.into_bytes());
            self.policy = policy;
            between()?;
            mark(profiles, true).map_err(SshPolicyError::NotMarked)?;
        }
        Ok(())
    }

    /// Applies `apply` to the profiles and saves them, the policy following `change`. What
    /// gives an identifier something is written before the profiles; what takes it away,
    /// after them. A policy that cannot be used is left alone, and the profiles still saved.
    ///
    /// Once the profiles are saved, the change is a success: what the policy could not do
    /// comes back as [`Followed::warning`].
    ///
    /// # Errors
    ///
    /// [`SshPolicyError`]; the profiles are then left as they were.
    pub fn change_profiles<T>(
        &mut self,
        profiles: &mut ProfileStore,
        change: ProfileChange<'_>,
        apply: impl FnOnce(&mut ProfileStore) -> T,
    ) -> Result<Followed<T>, SshPolicyError> {
        self.change_between(profiles, change, apply, || Ok(()))
    }

    /// [`Self::change_profiles`], with `between` run after the profiles are saved.
    fn change_between<T>(
        &mut self,
        profiles: &mut ProfileStore,
        change: ProfileChange<'_>,
        apply: impl FnOnce(&mut ProfileStore) -> T,
        between: impl FnOnce() -> io::Result<()>,
    ) -> Result<Followed<T>, SshPolicyError> {
        self.refresh(profiles);
        if let Some(reason) = self.unusable {
            // Saving the form without its choice would lose what the user asked for.
            if matches!(
                change,
                ProfileChange::Save {
                    choice: Some(_),
                    ..
                }
            ) {
                return Err(reason.into());
            }
            let value = profiles.apply(apply)?;
            let warning = Some(SshPolicyError::ProfilesSavedPolicyUnusable(reason));
            return Ok(Followed { value, warning });
        }
        let previous = self.policy.clone();
        let before = before_profiles(&previous, change, profiles);
        if before != self.policy {
            self.save(before, profiles)?;
        }
        let out = match profiles.apply(apply) {
            Ok(out) => out,
            Err(error) => {
                // The profiles did not change: neither does the policy.
                if previous != self.policy
                    && let Err(again) = self.save(previous, profiles)
                {
                    log::warn!("the SSH policy was not put back: {again}");
                }
                return Err(error.into());
            }
        };
        let mut after = self.policy.clone();
        match change {
            ProfileChange::Delete(ids) => {
                for id in ids {
                    after.remove(id);
                }
            }
            ProfileChange::Rename { from, to } if from != to => after.remove(from),
            ProfileChange::Save {
                id,
                choice: Some(choice),
                ..
            } => after.set_own(id, choice.cloned()),
            _ => {}
        }
        let followed = between().map_err(SshPolicyError::from).and_then(|()| {
            if after == self.policy {
                Ok(())
            } else {
                self.save(after, profiles)
            }
        });
        let warning = followed
            .err()
            .map(|error| SshPolicyError::ProfilesSaved(Box::new(error)));
        Ok(Followed {
            value: out,
            warning,
        })
    }

    /// The explicit way back to the default from any state: a copy of the file is kept beside
    /// it, then the marker is removed, then the file. The copy replaces none.
    ///
    /// # Errors
    ///
    /// [`SshPolicyError`]; nothing is reset when the file is read-only, cannot be read or
    /// copied, or changed since it was read ([`SshPolicyError::ChangedOutside`]: it is read
    /// again, to ask again), or when the profile file cannot be written
    /// ([`SshPolicyError::NotReset`]: `profiles` is read again when it was changed outside and
    /// can be read).
    pub fn reset(&mut self, profiles: &mut ProfileStore) -> Result<(), SshPolicyError> {
        self.reset_between(profiles, || Ok(()))
    }

    /// [`Self::reset`], with `between` run after the marker and before the removal.
    fn reset_between(
        &mut self,
        profiles: &mut ProfileStore,
        between: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), SshPolicyError> {
        refuse_read_only(&self.path)?;
        let current = read(&self.path)?;
        if current != self.held {
            self.load(Ok(current), profiles);
            return Err(SshPolicyError::ChangedOutside);
        }
        if let Some(bytes) = &current {
            copy_aside(&self.path, bytes)?;
        }
        if let Err(error) = mark(profiles, false) {
            if matches!(error, StoreError::ChangedOutside { .. })
                && let Err(again) = profiles.reload()
            {
                log::warn!("the profile file was not read again: {}", again.loggable());
            }
            return Err(SshPolicyError::NotReset(error));
        }
        between()?;
        self.check_unchanged()?;
        self.remove_file()?;
        self.policy = SshPolicy::default();
        self.unusable = None;
        Ok(())
    }

    /// Fails when the file holds something other than what was last read or written, one
    /// removed since included: writing it again could bring back what a reset dropped.
    fn check_unchanged(&self) -> Result<(), SshPolicyError> {
        if read(&self.path)? == self.held {
            Ok(())
        } else {
            Err(SshPolicyError::ChangedOutside)
        }
    }

    fn remove_file(&mut self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        self.held = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
