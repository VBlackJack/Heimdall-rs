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

//! The unsaved text of the integrated editor, kept sealed on disk, as the C# recovered
//! edits keep a remote edit a teardown would lose.
//!
//! The text lives with the window, so the window hands it over: a few seconds after the last
//! edit ([`crate::recovered_edit::SEAL_DEBOUNCE`]), and just before the workspace locks. Two
//! ways the text is really lost are covered: a lock that disconnects (the vault closes before
//! the tabs do) and an end nobody asked for (a crash, a kill, a power loss). A reconnection
//! keeps the editor, and a close or an exit asks first: neither is touched here.
//!
//! A copy is deleted when its editor saves, is closed clean, or is discarded. What a lock left
//! behind, and what a crash left, is offered at the next start (or once the vault opens).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::SystemTime;

use heimdall_core::profile::ProfileId;
use zeroize::Zeroizing;

use super::{App, Dialog, Effect, Message, Notice, TabProfile};
use crate::external_edit::{EditSession, Unsent, unsent};
use crate::ids::{EditorId, TabId};
use crate::integrated_edit::{EditorNotice, IntegratedEdit};
use crate::recovered_edit::{self, Draft, DraftError, MAX_COPIES, Origin, Store};
use crate::text_codec::Decoded;
use heimdall_files::Fingerprint;

/// What the key of the copies says of where it is.
pub(super) enum DraftKey {
    /// The key.
    Ready(sealvault::aead::Key),
    /// There is no key yet (and none was asked to be made).
    Missing,
    /// Nothing keeps a secret: no credential store, and no master password.
    NoStore,
    /// The store did not answer, or the vault is closed.
    Failed,
}

/// A copy offered, as the dialog lists it: where it came from and when it was sealed. Its
/// text stays out of the dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredRow {
    /// Its name, to answer by.
    pub name: String,
    /// The file's name, as its server says it.
    pub file: String,
    /// The server's host.
    pub host: String,
    /// The file's path.
    pub path: String,
    /// Why the copy cannot be restored; `None` when it can.
    pub block: Option<RecoveredBlock>,
    /// When it was last sealed.
    pub saved_at: SystemTime,
}

/// Why a copy offered cannot be put back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveredBlock {
    /// The profile it came from is no longer in the list.
    ProfileMissing,
    /// The profile now points at another host than the copy came from: the text would be
    /// shown, and saved, on a server it was not written for.
    HostChanged,
    /// The copy was made in a pane in sudo mode, and no connected pane is in it.
    NeedsSudo,
}

/// The dialog offering the copies found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredDialog {
    /// The copies that opened.
    pub rows: Vec<RecoveredRow>,
    /// How many could not be read: reported here once, and deleted.
    pub unreadable: usize,
}

/// The text of an editor just started from a copy, until the window takes it.
struct Restored {
    text: Zeroizing<String>,
    /// The copy's name on disk.
    name: String,
    /// The server's file as the copy's editor last knew it.
    fingerprint: Fingerprint,
}

/// Why the unsent save of an external edit has no sealed copy.
enum Unsealed {
    /// Every place is taken: another copy is never pushed out for it.
    Full,
    /// No saved profile to restore it into, no folder, no key, or the write failed.
    NotKept,
}

/// Whether a file `tab` has open in an external editor has a save not sent to the server.
pub(super) fn has_unsent_save(tab: &super::Tab) -> bool {
    tab.files.as_deref().is_some_and(|files| {
        files
            .edits
            .iter()
            .any(|edit| !matches!(unsent(edit), Unsent::No))
    })
}

/// A copy offered, with its text.
struct Offered {
    draft: Draft,
}

/// A copy being put back into an editor, once the Files tab of its profile is connected.
struct PendingRestore {
    /// The profile, by its id.
    profile: String,
    /// The Files tab opened for it; `None` when one already open is used.
    tab: Option<TabId>,
    /// The copy's name on disk.
    name: String,
    draft: Draft,
}

/// The copies of the editors open, and what waits to be sealed or offered.
#[derive(Default)]
pub(super) struct Drafts {
    /// The folder; `None` when this system names none.
    store: Option<Store>,
    /// The copy each editor open keeps, by its name on disk.
    names: HashMap<EditorId, String>,
    /// The texts the window handed over for a lock, wiped when used.
    held: HashMap<EditorId, Zeroizing<String>>,
    /// The key of the copies, kept for the run so that no seal asks the store for it. Dropped
    /// on a lock when it lives in the vault.
    key: Option<sealvault::aead::Key>,
    /// The editors told that nothing keeps their text: once.
    told_no_store: bool,
    /// The folder was looked at: once a run, and again after a lock closed editors.
    scanned: bool,
    /// The copies found, by name, until answered.
    offered: HashMap<String, Offered>,
    /// The copies being put back.
    pending: Vec<PendingRestore>,
    /// The text of the editors just started from a copy, until the window takes it.
    restored: HashMap<EditorId, Restored>,
    /// The copy of an editor whose text the window took, and the server's file as the copy
    /// knew it: kept with the editor once it opened.
    /// A file that did not open (gone from the server) leaves its copy on disk.
    recovering: HashMap<EditorId, (String, Fingerprint)>,
    /// The editors whose file is being read again by a Reload: their text and copy stay
    /// until the new read is in, and a read that fails loses neither.
    pub(super) reloading: HashSet<EditorId>,
}

impl Drafts {
    pub(super) fn new(folder: Option<PathBuf>) -> Self {
        Self {
            store: folder.map(Store::in_folder),
            ..Self::default()
        }
    }
}

/// The profile and the host a tab's Files session is on.
fn origin_of(profile: &TabProfile) -> Option<(String, String)> {
    let id = match profile {
        TabProfile::Ssh(profile) => profile.id.as_str(),
        TabProfile::Ftp(profile) => profile.id.as_str(),
        _ => return None,
    };
    let (host, _) = profile.endpoint()?;
    Some((id.to_owned(), host.to_owned()))
}

impl App {
    /// Where the copies are kept: the user's own local folder, unless a test chose another.
    pub fn set_recovered_edits_dir(&mut self, folder: PathBuf) {
        self.drafts.store = Some(Store::in_folder(folder));
    }

    /// The integrated editors whose text is not saved: the tab and the editor.
    #[must_use]
    pub fn dirty_editors(&self) -> Vec<(TabId, EditorId)> {
        self.tabs
            .iter()
            .filter_map(|tab| {
                let edit = tab.files.as_deref()?.editor.as_ref()?;
                (edit.dirty && edit.opened.is_some()).then_some((tab.id, edit.id))
            })
            .collect()
    }

    /// The editor `id`, with the tab it is in.
    fn editor_in(&self, id: EditorId) -> Option<(&super::Tab, &IntegratedEdit)> {
        self.tabs.iter().find_map(|tab| {
            let edit = tab.files.as_deref()?.editor.as_ref()?;
            (edit.id == id).then_some((tab, edit))
        })
    }

    /// The editor's text starts to differ from the file's: when nothing could keep a copy of
    /// it, said once, under the editor's title.
    pub(super) fn editor_became_dirty(&mut self, tab: TabId, id: EditorId) {
        if self.drafts.told_no_store || !self.draft_store_missing() {
            return;
        }
        self.drafts.told_no_store = true;
        if let Some(edit) = self
            .files_mut(tab)
            .and_then(|files| files.editor.as_mut())
            .filter(|edit| edit.id == id)
        {
            edit.notice = Some(EditorNotice::NoRecoveryCopy);
        }
    }

    /// Whether no copy can be kept: no folder, or nothing to keep the key in.
    fn draft_store_missing(&self) -> bool {
        self.drafts.store.is_none() || self.vault.keeps_nothing()
    }

    /// The text of the editor `id`, a few seconds after its last edit: sealed.
    pub(super) fn draft_due(&mut self, tab: TabId, id: EditorId, text: String) {
        let text = Zeroizing::new(text);
        self.seal_draft(tab, id, &text);
    }

    /// The texts of the dirty editors, handed over before a lock that may need them.
    pub(super) fn hold_editor_texts(&mut self, texts: Vec<(TabId, EditorId, String)>) {
        self.drafts.held = texts
            .into_iter()
            .map(|(_, id, text)| (id, Zeroizing::new(text)))
            .collect();
    }

    /// Lets go of the texts handed over for a lock: whether it came or not, they are not kept.
    pub(super) fn release_held_texts(&mut self) {
        self.drafts.held.clear();
    }

    /// The workspace locked: a key that lives in the vault goes with it.
    pub(super) fn forget_vault_key(&mut self) {
        if self.vault.exists() {
            self.drafts.key = None;
        }
    }

    /// The key is kept in memory but the store no longer has it (its entry was lost): written
    /// back, so that the copies it sealed stay readable.
    fn put_back_kept_key(&mut self) {
        if self.drafts.key.is_none() {
            return;
        }
        if matches!(self.vault.draft_key(false), DraftKey::Missing)
            && let Some(key) = self.drafts.key.as_ref()
            && let Err(error) = self
                .vault
                .write(recovered_edit::KEY_ENTRY, Some(key.as_bytes()))
        {
            log::warn!("the key of the recovered edits could not be put back: {error}");
        }
    }

    /// Makes the key of the copies available in memory; what keeps it from being, if not.
    fn load_draft_key(&mut self, create: bool) -> Result<(), DraftKey> {
        if self.drafts.key.is_some() {
            return Ok(());
        }
        match self.vault.draft_key(create) {
            DraftKey::Ready(key) => {
                self.drafts.key = Some(key);
                Ok(())
            }
            other => Err(other),
        }
    }

    /// Seals the text of every dirty editor, as the workspace locks: before the vault
    /// closes, which holds the key, and before any session does.
    pub(super) fn seal_dirty_editors(&mut self) {
        let held = std::mem::take(&mut self.drafts.held);
        for (tab, id) in self.dirty_editors() {
            if let Some(text) = held.get(&id) {
                self.seal_draft(tab, id, text);
            }
        }
    }

    /// The tabs no longer connected that hold a save not sent: an exit asks about them as
    /// about unsaved text, the connected ones being asked about already.
    pub(super) fn disconnected_with_unsent_save(&self) -> usize {
        self.tabs
            .iter()
            .filter(|tab| !tab.is_live() && !tab.holds_unsaved_text() && has_unsent_save(tab))
            .count()
    }

    /// Seals the saves of external edits not sent, as a lock that disconnects closes their
    /// tabs: before the vault closes, which holds the key. What to say of them, in one
    /// notice. The editor's own file is left where it is.
    pub(super) fn seal_unsent_edits(&mut self) -> Option<Notice> {
        let open: Vec<_> = self
            .tabs
            .iter()
            .filter_map(|tab| Some((tab, tab.files.as_deref()?)))
            .flat_map(|(tab, files)| {
                files.edits.iter().map(move |edit| {
                    // Seen twice by the look running now, it may be on its way; refused, it
                    // may be on its way by "Send my version", which no flag says.
                    let sending = (files.checking_edits && edit.candidate.is_some())
                        || edit.refused.is_some();
                    (origin_of(&tab.profile), edit.clone(), sending)
                })
            })
            .collect();
        let mut kept = Vec::new();
        let mut not_kept = Vec::new();
        let mut maybe_sent = 0;
        for (origin, edit, sending) in open {
            let decoded = match unsent(&edit) {
                Unsent::No => continue,
                Unsent::Unkeepable => {
                    not_kept.push(Notice::RecoveredEditKeptInEditorFolder);
                    continue;
                }
                Unsent::Text(decoded) => decoded,
            };
            match self.seal_unsent(origin, &edit, decoded) {
                Ok(()) if sending => {
                    maybe_sent += 1;
                    kept.push(Notice::RecoveredExternalMaybeSent(edit.name));
                }
                Ok(()) => kept.push(Notice::RecoveredExternalStored(edit.name)),
                Err(Unsealed::Full) => not_kept.push(Notice::RecoveredExternalFull(edit.name)),
                Err(Unsealed::NotKept) => not_kept.push(Notice::RecoveredEditKeptInEditorFolder),
            }
        }
        if !kept.is_empty() {
            self.drafts.scanned = false;
        }
        if kept.len() + not_kept.len() > 1 {
            return Some(Notice::RecoveredExternalSeveral {
                kept: kept.len(),
                maybe_sent,
                not_kept: not_kept.len(),
            });
        }
        kept.pop().or_else(|| not_kept.pop())
    }

    /// Seals `decoded`, the unsent save of `edit`, as a copy of its own, which no editor's
    /// close deletes.
    fn seal_unsent(
        &mut self,
        origin: Option<(String, String)>,
        edit: &EditSession,
        decoded: Decoded,
    ) -> Result<(), Unsealed> {
        let (Some(store), Some((profile, host))) = (self.drafts.store.clone(), origin) else {
            return Err(Unsealed::NotKept);
        };
        let draft = Draft {
            origin: Origin {
                host,
                path: edit.remote.as_bytes().to_vec(),
                profile,
            },
            encoding: decoded.encoding,
            fingerprint: edit.fingerprint,
            sudo: edit.privileged,
            text: Zeroizing::new(decoded.text),
        };
        if self.restorable_profile(&draft).is_err() {
            return Err(Unsealed::NotKept);
        }
        // What is past its week goes first: it holds no place.
        let _ = store.purge(SystemTime::now());
        if store.names().len() >= MAX_COPIES {
            return Err(Unsealed::Full);
        }
        if self.load_draft_key(true).is_err() {
            return Err(Unsealed::NotKept);
        }
        let (Some(name), Some(key)) = (Store::new_name(), self.drafts.key.as_ref()) else {
            return Err(Unsealed::NotKept);
        };
        recovered_edit::seal(key, &name, &draft)
            .and_then(|bytes| store.write(&name, &bytes))
            .map_err(|error| {
                log::warn!("the unsent save of an external edit was not kept: {error:?}");
                Unsealed::NotKept
            })
    }

    /// Lets go of the copies of editors that closed as the workspace locked: they stay on
    /// disk, to be offered once it opens again.
    pub(super) fn keep_closed_drafts(&mut self) {
        let open = self.open_editor_ids();
        let before = self.drafts.names.len();
        self.drafts.names.retain(|id, _| open.contains(id));
        if self.drafts.names.len() != before {
            self.drafts.scanned = false;
        }
    }

    fn open_editor_ids(&self) -> Vec<EditorId> {
        self.tabs
            .iter()
            .filter_map(|tab| tab.files.as_deref()?.editor.as_ref().map(|edit| edit.id))
            .collect()
    }

    /// Seals `text` as the copy of the editor `id`.
    fn seal_draft(&mut self, tab: TabId, id: EditorId, text: &str) {
        let Some(store) = self.drafts.store.clone() else {
            return;
        };
        let Some((found, edit)) = self.editor_in(id) else {
            return;
        };
        let (Some((profile, host)), Some((encoding, fingerprint))) =
            (origin_of(&found.profile), edit.opened)
        else {
            return;
        };
        let origin = Origin {
            host,
            path: edit.remote.as_bytes().to_vec(),
            profile,
        };
        let sudo = found.files.as_deref().is_some_and(|files| files.sudo_mode);
        match self.load_draft_key(true) {
            Ok(()) => {}
            Err(DraftKey::NoStore) => {
                self.editor_became_dirty(tab, id);
                return;
            }
            Err(_) => {
                log::warn!("a copy of the editor's text could not be sealed: no key");
                return;
            }
        }
        let Some(name) = self.drafts.names.get(&id).cloned().or_else(Store::new_name) else {
            log::warn!("a copy of the editor's text could not be named");
            return;
        };
        let draft = Draft {
            origin,
            encoding,
            fingerprint,
            sudo,
            text: Zeroizing::new(text.to_owned()),
        };
        let Some(key) = self.drafts.key.as_ref() else {
            return;
        };
        match recovered_edit::seal(key, &name, &draft) {
            Ok(bytes) => match store.write(&name, &bytes) {
                Ok(()) => {
                    self.drafts.names.insert(id, name);
                }
                Err(error) => log::warn!("a copy of the editor's text was not kept: {error:?}"),
            },
            // The copy before stays: it is the text last kept.
            Err(DraftError::TooLarge) => {
                log::info!("the editor's text is too large to keep a copy of");
            }
            Err(error) => log::warn!("a copy of the editor's text was not sealed: {error:?}"),
        }
    }

    /// Deletes the copy of the editor `id`: its text is saved, or no longer wanted.
    pub(super) fn forget_draft(&mut self, id: EditorId) {
        self.drafts.held.remove(&id);
        if let (Some(name), Some(store)) = (self.drafts.names.remove(&id), &self.drafts.store) {
            store.remove(&name);
        }
    }

    /// Deletes the copies of editors that no longer exist: closed clean, discarded, or lost
    /// with their tab, as the user asked.
    pub(super) fn sweep_drafts(&mut self) {
        if self.drafts.names.is_empty()
            && self.drafts.restored.is_empty()
            && self.drafts.recovering.is_empty()
        {
            return;
        }
        let open = self.open_editor_ids();
        // A copy put back whose file did not open stays on disk, offered at the next start.
        self.drafts.restored.retain(|id, _| open.contains(id));
        self.drafts.recovering.retain(|id, _| open.contains(id));
        let gone: Vec<EditorId> = self
            .drafts
            .names
            .keys()
            .filter(|id| !open.contains(id))
            .copied()
            .collect();
        for id in gone {
            self.forget_draft(id);
        }
    }

    /// The application is exiting, asked and answered: the editors are discarded with it.
    pub(super) fn forget_all_drafts(&mut self) {
        let all: Vec<EditorId> = self.drafts.names.keys().copied().collect();
        for id in all {
            self.forget_draft(id);
        }
    }

    /// The text of the editor `id` just opened from a copy, once: the window shows it in
    /// place of the file's.
    pub fn take_restored_text(&mut self, id: EditorId) -> Option<String> {
        let restored = self.drafts.restored.remove(&id)?;
        let text = restored.text.as_str().to_owned();
        self.drafts
            .recovering
            .insert(id, (restored.name, restored.fingerprint));
        Some(text)
    }

    /// Looks at the copies kept, once, and offers them: at start, or once the vault opens.
    /// What cannot be read is counted and deleted; what is past its week, deleted.
    pub fn offer_recovered_edits(&mut self) {
        if self.drafts.scanned || self.dialog.is_some() {
            return;
        }
        // Behind the master password: asked again once it is typed.
        if self.vault.exists() && self.vault.opened().is_none() {
            return;
        }
        let Some(store) = self.drafts.store.clone() else {
            self.drafts.scanned = true;
            return;
        };
        // Nothing keeps a key now: the copies are not judged, and not deleted. Looked at
        // again once something does.
        if self.vault.keeps_nothing() {
            return;
        }
        self.drafts.scanned = true;
        store.purge(SystemTime::now());
        let live: Vec<&String> = self.drafts.names.values().collect();
        let names: Vec<(String, SystemTime)> = store
            .names()
            .into_iter()
            .filter(|(name, _)| !live.contains(&name))
            .collect();
        if names.is_empty() {
            return;
        }
        self.put_back_kept_key();
        match self.load_draft_key(false) {
            Ok(()) | Err(DraftKey::Missing) => {}
            // Not asked: nothing is deleted on a store that did not answer, tried next start.
            Err(DraftKey::Failed | DraftKey::NoStore | DraftKey::Ready(_)) => {
                log::warn!("the recovered edits were not looked at: the key could not be read");
                self.drafts.scanned = false;
                return;
            }
        }
        let key = self.drafts.key.take();
        let mut rows = Vec::new();
        let mut unreadable = 0;
        for (name, saved_at) in names {
            let bytes = match store.read(&name) {
                Ok(bytes) => bytes,
                // Too large to be a copy: not one.
                Err(DraftError::Unreadable) => {
                    unreadable += 1;
                    store.remove(&name);
                    continue;
                }
                // Not read now, perhaps next start.
                Err(_) => continue,
            };
            // A copy of another version of the layout is not ours to judge: left as it is.
            if recovered_edit::is_other_version(&bytes) {
                continue;
            }
            let draft = key
                .as_ref()
                .and_then(|key| recovered_edit::open(key, &name, &bytes).ok());
            let Some(draft) = draft else {
                unreadable += 1;
                store.remove(&name);
                continue;
            };
            rows.push(self.recovered_row(&name, &draft, saved_at));
            self.drafts.offered.insert(name, Offered { draft });
        }
        self.drafts.key = key;
        if rows.is_empty() && unreadable == 0 {
            return;
        }
        self.dialog = Some(Dialog::RecoveredEdits(RecoveredDialog { rows, unreadable }));
    }

    fn recovered_row(&self, name: &str, draft: &Draft, saved_at: SystemTime) -> RecoveredRow {
        let path = heimdall_files::RemotePath::from_bytes(draft.origin.path.clone());
        let file = path
            .file_name()
            .map(heimdall_files::display_bytes)
            .unwrap_or_default();
        RecoveredRow {
            name: name.to_owned(),
            file: crate::text::server_text(&file),
            host: crate::text::server_text(&draft.origin.host),
            path: crate::text::server_text(&path.display()),
            block: self.restore_block(draft),
            saved_at,
        }
    }

    /// The profile a copy came from, when it still exists and still points at the host the
    /// copy came from: its id.
    fn restorable_profile(&self, draft: &Draft) -> Result<ProfileId, RecoveredBlock> {
        let id = draft.origin.profile.as_str();
        let found = self
            .store
            .ssh_profiles()
            .iter()
            .find(|profile| profile.id.as_str() == id)
            .map(|profile| (profile.id.clone(), profile.host.clone()))
            .or_else(|| {
                self.store
                    .ftp_profiles()
                    .iter()
                    .find(|profile| profile.id.as_str() == id)
                    .map(|profile| (profile.id.clone(), profile.host.clone()))
            });
        let (id, host) = found.ok_or(RecoveredBlock::ProfileMissing)?;
        if host == draft.origin.host {
            Ok(id)
        } else {
            Err(RecoveredBlock::HostChanged)
        }
    }

    /// Why `draft` cannot be put back now; `None` when it can.
    fn restore_block(&self, draft: &Draft) -> Option<RecoveredBlock> {
        if let Err(block) = self.restorable_profile(draft) {
            return Some(block);
        }
        // A pane in sudo mode cannot be made for it: one must be open.
        (draft.sudo
            && !self
                .tabs
                .iter()
                .any(|tab| files_free_for(tab, &draft.origin.profile, &draft.origin.host, true)))
        .then_some(RecoveredBlock::NeedsSudo)
    }

    /// "Restore": the copy `name` goes back into an editor of a Files tab of its profile,
    /// one already connected or one opened for it.
    pub(super) fn recovered_restore(&mut self, name: &str) -> Vec<Effect> {
        let Some(offered) = self.drafts.offered.get(name) else {
            return Vec::new();
        };
        let profile = offered.draft.origin.profile.clone();
        let sudo = offered.draft.sudo;
        let host = offered.draft.origin.host.clone();
        let Ok(id) = self.restorable_profile(&offered.draft) else {
            return Vec::new();
        };
        if self.restore_block(&offered.draft).is_some() {
            return Vec::new();
        }
        let Some(offered) = self.drafts.offered.remove(name) else {
            return Vec::new();
        };
        self.drop_recovered_row(name);
        let usable = self
            .tabs
            .iter()
            .any(|tab| files_free_for(tab, &profile, &host, sudo));
        let mut effects = Vec::new();
        let mut tab = None;
        if !usable {
            let known_ftp = self
                .store
                .ftp_profiles()
                .iter()
                .any(|profile| profile.id == id);
            let before: Vec<TabId> = self.tabs.iter().map(|tab| tab.id).collect();
            effects = self.update(if known_ftp {
                Message::OpenFtp(id)
            } else {
                Message::OpenFiles(id)
            });
            tab = self
                .tabs
                .iter()
                .map(|tab| tab.id)
                .find(|id| !before.contains(id));
        }
        self.drafts.pending.push(PendingRestore {
            profile,
            tab,
            name: name.to_owned(),
            draft: offered.draft,
        });
        effects.extend(self.start_pending_restores());
        effects
    }

    /// "Discard": the copy `name` is deleted, or every one for `None`.
    pub(super) fn recovered_discard(&mut self, name: Option<&str>) {
        let names: Vec<String> = match name {
            Some(name) => vec![name.to_owned()],
            None => self.drafts.offered.keys().cloned().collect(),
        };
        for name in names {
            self.drafts.offered.remove(&name);
            if let Some(store) = &self.drafts.store {
                store.remove(&name);
            }
            self.drop_recovered_row(&name);
        }
    }

    /// Works out again why each row cannot be restored: a pane opened or closed since the
    /// dialog was drawn changes it. Run after every message while the dialog shows.
    pub(super) fn refresh_recovered_blocks(&mut self) {
        let Some(Dialog::RecoveredEdits(dialog)) = &self.dialog else {
            return;
        };
        let blocks: Vec<Option<RecoveredBlock>> = dialog
            .rows
            .iter()
            .map(|row| {
                self.drafts
                    .offered
                    .get(&row.name)
                    .and_then(|offered| self.restore_block(&offered.draft))
            })
            .collect();
        if let Some(Dialog::RecoveredEdits(dialog)) = self.dialog.as_mut() {
            for (row, block) in dialog.rows.iter_mut().zip(blocks) {
                row.block = block;
            }
        }
    }

    /// Takes a row out of the dialog; the dialog closes with its last.
    fn drop_recovered_row(&mut self, name: &str) {
        let Some(Dialog::RecoveredEdits(dialog)) = self.dialog.as_mut() else {
            return;
        };
        dialog.rows.retain(|row| row.name != name);
        if dialog.rows.is_empty() {
            self.dialog = None;
        }
    }

    /// The dialog is closed: the copies it did not answer stay on disk, offered again at the
    /// next start; their texts leave memory.
    pub(super) fn recovered_closed(&mut self) {
        self.drafts.offered.clear();
    }

    /// Starts the editors of the copies whose Files tab is connected; forgets those whose tab
    /// closed. Run after every message: it does nothing while none waits.
    pub(super) fn start_pending_restores(&mut self) -> Vec<Effect> {
        if self.drafts.pending.is_empty() {
            return Vec::new();
        }
        let mut effects = Vec::new();
        for pending in std::mem::take(&mut self.drafts.pending) {
            if pending.tab.is_some_and(|tab| self.tab(tab).is_none()) {
                // The tab closed: the copy stays on disk, offered at the next start.
                continue;
            }
            let found = self
                .tabs
                .iter()
                .find(|tab| {
                    pending.tab.is_none_or(|opened| opened == tab.id)
                        && files_free_for(
                            tab,
                            &pending.profile,
                            &pending.draft.origin.host,
                            pending.draft.sudo,
                        )
                })
                .map(|tab| tab.id);
            let Some(tab) = found else {
                self.drafts.pending.push(pending);
                continue;
            };
            effects.extend(self.restore_into(tab, pending));
        }
        effects
    }

    /// Opens the file of `pending` in the editor of `tab`, to show the copy's text.
    fn restore_into(&mut self, tab: TabId, pending: PendingRestore) -> Vec<Effect> {
        let remote = heimdall_files::RemotePath::from_bytes(pending.draft.origin.path.clone());
        let name = remote
            .file_name()
            .map(heimdall_files::display_bytes)
            .map(|name| crate::text::server_text(&name))
            .unwrap_or_default();
        let effects = self.open_editor_at(tab, remote, name, false);
        let Some(id) = self
            .files_mut(tab)
            .and_then(|files| files.editor.as_ref())
            .map(|edit| edit.id)
        else {
            return effects;
        };
        self.drafts.restored.insert(
            id,
            Restored {
                text: pending.draft.text,
                name: pending.name,
                fingerprint: pending.draft.fingerprint,
            },
        );
        effects
    }

    /// The editor `id`, just opened from a copy, differs from the server's file: its notice
    /// says where the text came from. When the server's file is not the one the copy was
    /// made from, the editor keeps the copy's view of it: a save is then refused as a file
    /// changed on the server, and overwrites only when asked to.
    pub(super) fn editor_recovered(&mut self, tab: TabId, id: EditorId) {
        let recovering = self.drafts.recovering.remove(&id);
        let Some(edit) = self
            .files_mut(tab)
            .and_then(|files| files.editor.as_mut())
            .filter(|edit| edit.id == id)
        else {
            return;
        };
        edit.dirty = true;
        edit.notice = Some(EditorNotice::Recovered);
        let Some((name, sealed)) = recovering else {
            return;
        };
        if let Some((_, current)) = edit.opened.as_mut()
            && *current != sealed
        {
            *current = sealed;
            edit.notice = Some(EditorNotice::RecoveredChanged);
        }
        // From now on its copy is the editor's own: replaced by each seal, deleted on a save.
        self.drafts.names.insert(id, name);
    }
}

/// Whether `tab` is a connected Files tab of `profile` with no editor open, and
/// on `host` as the copy was made, in the sudo mode `sudo` says: a copy goes back only into
/// a pane as it was made in.
fn files_free_for(tab: &super::Tab, profile: &str, host: &str, sudo: bool) -> bool {
    let Some(files) = tab.files.as_deref() else {
        return false;
    };
    files.client.is_some()
        && files.editor.is_none()
        && files.sudo_mode == sudo
        && origin_of(&tab.profile).is_some_and(|(id, found)| id == profile && found == host)
}
