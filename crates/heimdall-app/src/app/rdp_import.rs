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

//! "Import .rdp files", as the C# Heimdall's: files picked or dropped on the window, a
//! preview of each with what it carries and what it does not, a choice for each name a
//! profile already has, then the profiles written.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use heimdall_core::credentials::Endpoint;
use heimdall_core::import::rdp_file::{self, Conflict, Patch, Refusal};
use heimdall_core::import::trust::{self, Incoming, KeptProfile, KeptSetting, TrustSwitch};
use heimdall_core::metadata::ProfileOrigin;
use heimdall_core::profile::{ProfileId, RdpDefaults, RdpProfile};
use heimdall_core::store::ProfileStore;

use super::{App, Dialog, Effect};

/// Extension of the files the import reads, as the C# filters them.
pub const RDP_EXTENSION: &str = "rdp";

/// The words the import writes into names, in the user's language: a renamed profile's
/// template, with `{name}` and `{n}` in it, and the name of a file that gives none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpNames {
    /// As the C# "{0} (Imported {1})".
    pub rename: String,
    /// As the C# "Imported RDP".
    pub fallback: String,
}

/// A file of the preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpRow {
    /// Where it was read.
    pub source: PathBuf,
    /// The name it proposes.
    pub name: String,
    /// What it gives, or why it gives nothing.
    pub patch: Result<Patch, Refusal>,
    /// Chosen for the import: every file that gives a profile, at first.
    pub chosen: bool,
    /// The profile, or file of the same batch, whose name it has.
    pub conflict_with: Option<String>,
    /// What to do about it: auto-rename at first, as in the C#.
    pub conflict: Conflict,
    /// A stored password was there, and is not imported.
    pub password: bool,
    /// Settings of the file the profile does not carry.
    pub partial: bool,
    /// The redirections the file turns on that the import turns off, for the preview.
    pub reset: Vec<TrustSwitch>,
    /// The profile a replace writes onto, its name made safe, with the checks it leaves as saved
    /// here, being stricter than the file's; none when it leaves none.
    pub kept: Option<(String, Vec<KeptSetting>)>,
    /// The address a replace takes the profile from, then the one it gives it; none when it
    /// stays the same.
    pub moved: Option<AddressChange>,
    /// What a replace does to the password saved here: cleared when it was given for another
    /// server, port or account.
    pub saved_password: SavedPasswordFate,
    /// Keys not known.
    pub unknown: usize,
}

/// A replaced profile's address, `host:port` made safe to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressChange {
    /// As saved here.
    pub from: String,
    /// As the file gives it.
    pub to: String,
}

impl AddressChange {
    /// What changed from `before` to `after`, if it did.
    fn between(before: &RdpProfile, after: &RdpProfile) -> Option<Self> {
        rdp_file::address_differs(before, after).then(|| Self {
            from: super::server_text(&rdp_file::address(before)),
            to: super::server_text(&rdp_file::address(after)),
        })
    }
}

/// What became of the password saved for a replaced profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedPasswordFate {
    /// None was saved, or it is still for the same server and account.
    Untouched,
    /// Cleared: it was given for another server, port or account.
    Cleared,
    /// It could not be checked or cleared (a locked vault): the user has to.
    NotCleared,
}

/// A replaced profile that now points elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedProfile {
    /// Its name, made safe.
    pub name: String,
    /// Its address before and after; none when only the account changed.
    pub address: Option<AddressChange>,
    /// What became of its saved password.
    pub password: SavedPasswordFate,
}

/// The preview of the files read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpPreview {
    /// The files, in the order read.
    pub rows: Vec<RdpRow>,
    /// Files that could not be read, with why.
    pub unreadable: Vec<String>,
    /// The words for names.
    pub names: RdpNames,
}

impl RdpRow {
    /// Whether the import turns Network Level Authentication off, as the file asks: said in the
    /// preview, as the C#, but for a replaced profile that keeps it.
    #[must_use]
    pub fn turns_nla_off(&self) -> bool {
        self.patch.as_ref().is_ok_and(Patch::turns_nla_off)
            && !self
                .kept
                .as_ref()
                .is_some_and(|(_, settings)| settings.contains(&KeptSetting::Nla))
    }
}

impl RdpPreview {
    /// Chosen rows, all rows, rows in conflict, rows with a password: the C# summary.
    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let count =
            |test: &dyn Fn(&RdpRow) -> bool| self.rows.iter().filter(|row| test(row)).count();
        (
            count(&|row| row.chosen),
            self.rows.len(),
            count(&|row| row.conflict_with.is_some()),
            count(&|row| row.password),
        )
    }

    /// Whether the import has something to do.
    #[must_use]
    pub fn can_import(&self) -> bool {
        self.rows.iter().any(|row| row.chosen)
    }
}

/// A change to the `.rdp` import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpMessage {
    /// "RDP files...": pick them.
    Start,
    /// Files dropped on the window where no Files tab takes them: the `.rdp` ones are read.
    Dropped(Vec<PathBuf>),
    /// Files read, or why each could not be; added to an open preview.
    Read {
        /// Each file and its text.
        files: Vec<(PathBuf, Result<String, String>)>,
        /// The words for names.
        names: RdpNames,
    },
    /// This file chosen, or no longer.
    Choose(usize),
    /// Every file that gives a profile chosen, or none.
    ChooseAll(bool),
    /// What to do about this file's name.
    Conflict(usize, Conflict),
    /// The same for every file in conflict.
    ConflictAll(Conflict),
}

impl App {
    pub(super) fn rdp_message(&mut self, message: RdpMessage) -> Vec<Effect> {
        match message {
            RdpMessage::Start => return vec![Effect::PickRdpFiles],
            RdpMessage::Dropped(paths) => {
                let rdp: Vec<PathBuf> = paths
                    .into_iter()
                    .filter(|path| {
                        path.extension()
                            .is_some_and(|extension| extension.eq_ignore_ascii_case(RDP_EXTENSION))
                    })
                    .collect();
                return if rdp.is_empty() {
                    Vec::new()
                } else {
                    vec![Effect::ReadRdpFiles(rdp)]
                };
            }
            RdpMessage::Read { files, names } => self.rdp_read(files, names),
            RdpMessage::Choose(index) => self.rdp_rows(|rows| {
                if let Some(row) = rows.get_mut(index).filter(|row| row.patch.is_ok()) {
                    row.chosen = !row.chosen;
                }
            }),
            RdpMessage::ChooseAll(on) => self.rdp_rows(|rows| {
                for row in rows.iter_mut().filter(|row| row.patch.is_ok()) {
                    row.chosen = on;
                }
            }),
            RdpMessage::Conflict(index, conflict) => self.rdp_rows(|rows| {
                if let Some(row) = rows.get_mut(index) {
                    row.conflict = conflict;
                }
            }),
            RdpMessage::ConflictAll(conflict) => self.rdp_rows(|rows| {
                for row in rows.iter_mut().filter(|row| row.conflict_with.is_some()) {
                    row.conflict = conflict;
                }
            }),
        }
        Vec::new()
    }

    fn rdp_rows(&mut self, change: impl FnOnce(&mut Vec<RdpRow>)) {
        if let Some(Dialog::RdpPreview(preview)) = &mut self.dialog {
            change(&mut preview.rows);
        }
        self.refresh_resets();
    }

    /// What each row's file would turn off: every redirection it turns on, but for a row
    /// that replaces a profile, only those the profile did not have, as the import does. And
    /// what such a row would leave as saved here, where it would point the profile, and
    /// whether the password saved for it would go.
    fn refresh_resets(&mut self) {
        let defaults = self.settings.rdp_defaults;
        let saved: Vec<RdpProfile> = self.store.rdp_profiles().to_vec();
        // Out of the application while it is worked on: the saved passwords are read from it.
        let mut dialog = self.dialog.take();
        if let Some(Dialog::RdpPreview(preview)) = &mut dialog {
            self.refresh_rows(preview, &saved, &defaults);
        }
        self.dialog = dialog;
    }

    fn refresh_rows(&self, preview: &mut RdpPreview, saved: &[RdpProfile], defaults: &RdpDefaults) {
        for row in &mut preview.rows {
            let Ok(patch) = &row.patch else {
                continue;
            };
            let existing = (row.conflict == Conflict::Replace && row.conflict_with.is_some())
                .then(|| {
                    saved
                        .iter()
                        .find(|profile| profile.name.eq_ignore_ascii_case(&row.name))
                })
                .flatten();
            let Some(profile) = existing else {
                row.reset = patch.trust_switches();
                row.kept = None;
                row.moved = None;
                row.saved_password = SavedPasswordFate::Untouched;
                continue;
            };
            let mut after = profile.clone();
            patch.replace(&mut after, defaults);
            row.reset = trust::reset_turned_on(profile, &mut after, defaults);
            row.moved = AddressChange::between(profile, &after);
            row.saved_password = if rdp_file::destination_differs(profile, &after)
                && self.password_saved(&profile.id)
            {
                SavedPasswordFate::Cleared
            } else {
                SavedPasswordFate::Untouched
            };
            row.kept = keep_stricter(&self.store, &mut [after], defaults)
                .into_iter()
                .next()
                .map(|kept| (super::server_text(&kept.name), kept.settings));
        }
    }

    /// Adds the files read to the preview, opening it when none is: files dropped one by
    /// one gather in one preview.
    fn rdp_read(&mut self, files: Vec<(PathBuf, Result<String, String>)>, names: RdpNames) {
        let mut preview = match self.dialog.take() {
            Some(Dialog::RdpPreview(preview)) => *preview,
            other => {
                self.dialog = other;
                if self.dialog.is_some() {
                    // Another question is open: the files wait for it to be answered.
                    return;
                }
                RdpPreview {
                    rows: Vec::new(),
                    unreadable: Vec::new(),
                    names,
                }
            }
        };
        for (source, text) in files {
            if preview.rows.iter().any(|row| row.source == source) {
                continue;
            }
            match text {
                Ok(text) => preview
                    .rows
                    .push(row_of(source, &text, &preview.names.fallback)),
                Err(detail) => preview.unreadable.push(detail),
            }
        }
        self.mark_conflicts(&mut preview.rows);
        self.dialog = Some(if preview.rows.is_empty() {
            Dialog::RdpNothing {
                unreadable: preview.unreadable,
            }
        } else {
            Dialog::RdpPreview(Box::new(preview))
        });
        self.refresh_resets();
    }

    /// Marks the rows whose name a profile or another row of the batch has, as the C#
    /// preview; a row newly in conflict is auto-renamed at first.
    fn mark_conflicts(&self, rows: &mut [RdpRow]) {
        let existing: HashMap<String, String> = self
            .profile_summaries()
            .into_iter()
            .map(|profile| (profile.name.to_lowercase(), profile.name))
            .collect();
        let mut batch: HashMap<String, usize> = HashMap::new();
        for row in rows.iter().filter(|row| row.patch.is_ok()) {
            *batch.entry(row.name.to_lowercase()).or_default() += 1;
        }
        for row in rows.iter_mut().filter(|row| row.patch.is_ok()) {
            let key = row.name.to_lowercase();
            let with = existing
                .get(&key)
                .cloned()
                .or_else(|| (batch.get(&key) > Some(&1)).then(|| row.name.clone()));
            if row.conflict_with.is_none() && with.is_some() {
                row.conflict = Conflict::AutoRename;
            }
            row.conflict_with = with;
        }
    }

    /// Imports the chosen files of `preview`, saved before kept.
    pub(super) fn import_rdp(&mut self, preview: &RdpPreview) {
        let mut taken: HashSet<String> = self
            .profile_summaries()
            .into_iter()
            .map(|profile| profile.name.to_lowercase())
            .collect();
        let mut ids: HashSet<ProfileId> = self
            .profile_summaries()
            .into_iter()
            .map(|profile| profile.id)
            .collect();
        let mut new_id = || loop {
            let id = crate::profile_draft::new_id(&[]);
            if ids.insert(id.clone()) {
                return id;
            }
        };
        let rename = |base: &str, n: u32| {
            preview
                .names
                .rename
                .replace("{name}", base)
                .replace("{n}", &n.to_string())
        };
        let mut done = RdpOutcome::default();
        let mut reset: Vec<(String, Vec<TrustSwitch>)> = Vec::new();
        let defaults = self.settings.rdp_defaults;
        let mut written: Vec<RdpProfile> = Vec::new();
        for row in preview.rows.iter().filter(|row| row.chosen) {
            let Ok(patch) = &row.patch else {
                done.skipped += 1;
                continue;
            };
            if row.password {
                done.passwords += 1;
            }
            let key = row.name.to_lowercase();
            if !taken.contains(&key) {
                taken.insert(key);
                written.push(distrusted(
                    patch.new_profile(new_id(), row.name.clone()),
                    &mut reset,
                ));
                done.imported += 1;
                continue;
            }
            // A name taken by an earlier file of the batch, not shown as a conflict, is
            // renamed: the file is never dropped for it, as in the C#.
            let conflict = if row.conflict_with.is_some() {
                row.conflict
            } else {
                Conflict::AutoRename
            };
            let replaced = (conflict == Conflict::Replace)
                .then(|| self.rdp_profile_named(&row.name, &written))
                .flatten();
            match (conflict, replaced) {
                (Conflict::Skip, _) => done.skipped += 1,
                (Conflict::Replace, Some(mut profile)) => {
                    // A switch the user had already turned on stays theirs: only what the
                    // file turns on is turned off again, as the C# `ResetTurnedOn`.
                    let before = profile.clone();
                    patch.replace(&mut profile, &defaults);
                    let off = trust::reset_turned_on(&before, &mut profile, &defaults);
                    if !off.is_empty() {
                        reset.push((profile.name.clone(), off));
                    }
                    written.retain(|kept| kept.id != profile.id);
                    written.push(profile);
                    done.replaced += 1;
                }
                // Replace only turns an RDP profile into this file: a profile of another
                // protocol with the name is kept, and the file renamed.
                (Conflict::Replace | Conflict::AutoRename, _) => {
                    let name = rdp_file::auto_rename(&row.name, &taken, &rename);
                    taken.insert(name.to_lowercase());
                    written.push(distrusted(patch.new_profile(new_id(), name), &mut reset));
                    done.imported += 1;
                    done.renamed += 1;
                }
            }
        }
        // Once every file is applied, against what is saved: two files written onto one profile
        // are listed once.
        done.kept = keep_stricter(&self.store, &mut written, &defaults)
            .into_iter()
            .map(|profile| (super::server_text(&profile.name), profile.settings))
            .collect();
        done.reset = reset
            .into_iter()
            .map(|(name, switches)| (super::server_text(&name), switches))
            .collect();
        self.save_rdp(written, done);
    }

    /// Saves the profiles `written`, then settles the passwords saved for those replaced, and
    /// says what was `done`.
    fn save_rdp(&mut self, written: Vec<RdpProfile>, mut done: RdpOutcome) {
        let moved = moved_from(&self.store, &written);
        // The other replaced ones: where their saved password is for, as it was written.
        let stayed: Vec<(ProfileId, Endpoint)> = written
            .iter()
            .filter(|profile| !moved.iter().any(|(id, ..)| *id == profile.id))
            .filter_map(|profile| {
                let endpoint = self.stored_password_endpoint(&profile.id)?;
                Some((profile.id.clone(), endpoint))
            })
            .collect();
        let saved = self.store.apply(|store| {
            let ids: Vec<ProfileId> = written.iter().map(|profile| profile.id.clone()).collect();
            let before = store.lookups_before(ids.iter().cloned());
            store.merge_rdp_imported(written);
            store.await_changed_lookups(before);
            // As the C# marks a profile a file wrote, replaced ones included.
            for id in &ids {
                store.set_origin(id, ProfileOrigin::RdpFile);
            }
        });
        self.dialog = Some(match saved {
            Ok(()) => {
                // Only once the profiles are saved: a failed import leaves the passwords.
                for (id, before) in &stayed {
                    self.keep_password_respelled(id, before);
                }
                done.moved = moved
                    .into_iter()
                    .map(|(id, name, address)| MovedProfile {
                        name,
                        address,
                        password: self.clear_moved_password(&id),
                    })
                    .collect();
                Dialog::RdpDone(done)
            }
            Err(error) => Dialog::save_failed(&error),
        });
    }

    /// Keeps the password saved for profile `id` in use when the file writes the same server
    /// and account in another way (`LAB\ops`, an IPv6 address in brackets) than `before`: a
    /// password is only given to the spelling it was saved with.
    fn keep_password_respelled(&mut self, id: &ProfileId, before: &Endpoint) {
        let Some(now) = self.stored_password_endpoint(id) else {
            return;
        };
        if !before.is(&now) && self.saved_password_for(id, before).is_some() {
            self.save_edited_password(id, now, None, false);
        }
    }

    /// Clears the password saved for profile `id`, given for where it pointed before, as the
    /// C# `ClearSavedPasswords`.
    fn clear_moved_password(&mut self, id: &ProfileId) -> SavedPasswordFate {
        let saved = self.password_saved(id);
        if !self.drop_password_checked(id) {
            SavedPasswordFate::NotCleared
        } else if saved {
            SavedPasswordFate::Cleared
        } else {
            SavedPasswordFate::Untouched
        }
    }

    /// The RDP profile named `name`: one written earlier in this import, else a saved one.
    fn rdp_profile_named(&self, name: &str, written: &[RdpProfile]) -> Option<RdpProfile> {
        written
            .iter()
            .rev()
            .chain(self.store.rdp_profiles())
            .find(|profile| profile.name.eq_ignore_ascii_case(name))
            .cloned()
    }
}

/// What the import did, as the C# summary counts it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RdpOutcome {
    /// Profiles added, renamed ones included.
    pub imported: usize,
    /// Profiles a file was written onto.
    pub replaced: usize,
    /// Profiles added under another name.
    pub renamed: usize,
    /// Files left out: refused, or skipped for their name.
    pub skipped: usize,
    /// Stored passwords not imported.
    pub passwords: usize,
    /// For each profile written, its name made safe and the redirections the file turned on
    /// that were turned off: webcam, serial ports, drives and USB devices.
    pub reset: Vec<(String, Vec<TrustSwitch>)>,
    /// For each profile replaced that was stricter than the file, its name made safe and the
    /// checks left as saved here.
    pub kept: Vec<(String, Vec<KeptSetting>)>,
    /// The profiles replaced that now point to another server, port or account.
    pub moved: Vec<MovedProfile>,
}

/// Each of `written` that replaces a profile of `store` and points elsewhere than it: its
/// identifier, its name made safe, and its address when that changed. Against what is saved,
/// so that several files written onto one profile count as the last of them.
fn moved_from(
    store: &ProfileStore,
    written: &[RdpProfile],
) -> Vec<(ProfileId, String, Option<AddressChange>)> {
    written
        .iter()
        .filter_map(|after| {
            let before = store.rdp_profiles().iter().find(|p| p.id == after.id)?;
            rdp_file::destination_differs(before, after).then(|| {
                (
                    after.id.clone(),
                    super::server_text(&after.name),
                    AddressChange::between(before, after),
                )
            })
        })
        .collect()
}

/// Keeps, on each of `written` that replaces an RDP profile of `store`, the checks that are
/// stricter there, as the import of a Heimdall file does. A new profile has an identifier the
/// store does not know: it takes the file's.
fn keep_stricter(
    store: &ProfileStore,
    written: &mut [RdpProfile],
    defaults: &RdpDefaults,
) -> Vec<KeptProfile> {
    let ids: Vec<ProfileId> = written.iter().map(|profile| profile.id.clone()).collect();
    trust::keep_stricter(
        store,
        &ids.iter().collect::<Vec<_>>(),
        Incoming {
            ssh: &mut [],
            rdp: written,
            telnet: &mut [],
            vnc: &mut [],
            local: &mut [],
        },
        defaults,
    )
}

/// `profile` with the redirections a file turned on turned off, noted in `reset`.
fn distrusted(mut profile: RdpProfile, reset: &mut Vec<(String, Vec<TrustSwitch>)>) -> RdpProfile {
    let off = trust::reset_rdp(&mut profile);
    if !off.is_empty() {
        reset.push((profile.name.clone(), off));
    }
    profile
}

fn row_of(source: PathBuf, text: &str, fallback: &str) -> RdpRow {
    let file = rdp_file::parse(text);
    let stem = source
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let patch = Patch::of(&file);
    RdpRow {
        name: rdp_file::proposed_name(&stem, &file, fallback),
        chosen: patch.is_ok(),
        partial: patch.as_ref().is_ok_and(|patch| patch.is_partial(&file)),
        reset: patch
            .as_ref()
            .map(Patch::trust_switches)
            .unwrap_or_default(),
        kept: None,
        moved: None,
        saved_password: SavedPasswordFate::Untouched,
        patch,
        conflict_with: None,
        conflict: Conflict::AutoRename,
        password: file.has_password,
        unknown: file.unknown,
        source,
    }
}
