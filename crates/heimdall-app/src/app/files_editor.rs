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

//! "Edit" in a Files tab, the integrated editor: the server's file opened in place of the
//! lists, saved only over the file it was opened from, closed with a question when its
//! text is not saved.

use super::{App, Dialog, Effect, FilesMessage};
use crate::files::{EntryKind, FilesError};
use crate::ids::{EditorId, TabId};
use crate::integrated_edit::{EditorNotice, INTEGRATED_EDIT_LIMIT, IntegratedEdit};
use crate::text_codec::{TextEncoding, encode, holds_c1_controls};

impl App {
    /// A message of the integrated editor.
    pub(super) fn editor_message(&mut self, message: FilesMessage) -> Vec<Effect> {
        let message = self.to_editor_tab(message);
        match message {
            FilesMessage::EditIntegrated { tab } => self.edit_integrated(tab, false),
            FilesMessage::EditorOpened { tab, id, result } => self.editor_opened(tab, id, result),
            FilesMessage::EditorChanged { tab, id, dirty } => {
                if let Some(edit) = self.editor_mut(tab, id) {
                    edit.dirty = dirty;
                    if dirty && edit.notice == Some(EditorNotice::Saved) {
                        edit.notice = None;
                    }
                    if dirty {
                        self.editor_became_dirty(tab, id);
                    } else {
                        // Back to the saved text: nothing to recover.
                        self.forget_draft(id);
                    }
                }
                Vec::new()
            }
            FilesMessage::EditorSealDue { tab, id, text } => {
                if self.editor_mut(tab, id).is_some_and(|edit| edit.dirty) {
                    self.draft_due(tab, id, text);
                }
                Vec::new()
            }
            FilesMessage::EditorTexts { texts } => {
                self.hold_editor_texts(texts);
                Vec::new()
            }
            FilesMessage::EditorRecovered { tab, id } => {
                self.editor_recovered(tab, id);
                Vec::new()
            }
            FilesMessage::EditorSave {
                tab,
                id,
                text,
                overwrite,
            } => self.editor_save(tab, id, &text, overwrite),
            FilesMessage::EditorSaveUtf8 { tab, id, text } => self.editor_save_utf8(tab, id, &text),
            FilesMessage::EditorSaved {
                tab,
                id,
                result,
                dirty,
            } => {
                let saved = result.is_ok() && !dirty;
                if result.is_ok() {
                    self.utf8_unconfirmed.remove(&id);
                    // The file there is now a new one: nothing left to lose by saving.
                    if let Some(files) = self.files_mut(tab)
                        && let Some(edit) = files.editor.as_ref().filter(|edit| edit.id == id)
                    {
                        files.losses.remove(&edit.remote);
                    }
                }
                if let Some(edit) = self.editor_mut(tab, id) {
                    edit.saving = false;
                    edit.dirty = dirty;
                    edit.notice = Some(match result {
                        Ok(fingerprint) => {
                            if let Some((_, opened)) = edit.opened.as_mut() {
                                *opened = fingerprint;
                            }
                            EditorNotice::Saved
                        }
                        Err(FilesError::ChangedOnServer) => EditorNotice::ChangedOnServer,
                        Err(error) => EditorNotice::Failed(error),
                    });
                    // Saved on the server: the copy has nothing more to keep.
                    if saved {
                        self.forget_draft(id);
                    }
                }
                Vec::new()
            }
            FilesMessage::EditorReload { tab, id } => self.editor_reload(tab, id),
            FilesMessage::EditorClose { tab, id } => {
                self.editor_close(tab, id);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// `message`, addressed to the tab its editor is in now: a reconnection moves the
    /// editor to a new tab while a read or a save for it runs.
    fn to_editor_tab(&self, mut message: FilesMessage) -> FilesMessage {
        if let FilesMessage::EditorOpened { tab, id, .. }
        | FilesMessage::EditorChanged { tab, id, .. }
        | FilesMessage::EditorSealDue { tab, id, .. }
        | FilesMessage::EditorRecovered { tab, id }
        | FilesMessage::EditorSave { tab, id, .. }
        | FilesMessage::EditorSaveUtf8 { tab, id, .. }
        | FilesMessage::EditorSaved { tab, id, .. }
        | FilesMessage::EditorReload { tab, id }
        | FilesMessage::EditorClose { tab, id } = &mut message
            && let Some(found) = self.tabs.iter().find(|found| {
                found
                    .files
                    .as_ref()
                    .and_then(|files| files.editor.as_ref())
                    .is_some_and(|edit| edit.id == *id)
            })
        {
            *tab = found.id;
        }
        message
    }

    /// The integrated editor `id` of `tab`, while it is the one open.
    fn editor_mut(&mut self, tab: TabId, id: EditorId) -> Option<&mut IntegratedEdit> {
        self.files_mut(tab)?
            .editor
            .as_mut()
            .filter(|edit| edit.id == id)
    }

    /// Whether Open on the server's entry `index` opens it in the integrated editor, as the
    /// C# does: a file the editor takes, over SFTP or FTP alike. Larger, it is downloaded.
    pub(super) fn opens_in_editor(&self, tab: TabId, index: usize) -> bool {
        let Some(files) = self.tab(tab).and_then(|found| found.files.as_ref()) else {
            return false;
        };
        files.editor.is_none()
            && files.client.is_some()
            && files.remote.entries.get(index).is_some_and(|entry| {
                entry.kind == EntryKind::File
                    && entry.size.is_none_or(|size| size <= INTEGRATED_EDIT_LIMIT)
            })
    }

    /// "Edit", or Open (`from_open`): the server's selected file read for the integrated
    /// editor, unless one is open already.
    pub(super) fn edit_integrated(&mut self, tab: TabId, from_open: bool) -> Vec<Effect> {
        let Some(files) = self.files_mut(tab) else {
            return Vec::new();
        };
        if files.editor.is_some() {
            return Vec::new();
        }
        let Some(entry) = files
            .remote
            .selected
            .and_then(|index| files.remote.entries.get(index))
        else {
            return Vec::new();
        };
        if entry.kind != EntryKind::File {
            files.remote.error = Some(FilesError::NotAFile);
            return Vec::new();
        }
        if entry.size.is_some_and(|size| size > INTEGRATED_EDIT_LIMIT) {
            files.remote.error = Some(FilesError::TooLargeForEditor);
            return Vec::new();
        }
        if files.client.is_none() {
            return Vec::new();
        }
        let remote = files.remote.entries_folder().join(&entry.name);
        let name = entry.label.clone();
        self.open_editor_at(tab, remote, name, from_open)
    }

    /// Reads `remote`, shown as `name`, for the integrated editor of `tab`: the file the user
    /// chose, or the one a copy kept sealed came from.
    pub(super) fn open_editor_at(
        &mut self,
        tab: TabId,
        remote: heimdall_files::RemotePath,
        name: String,
        from_open: bool,
    ) -> Vec<Effect> {
        let Some(files) = self.files_mut(tab) else {
            return Vec::new();
        };
        let Some(client) = files.client.clone() else {
            return Vec::new();
        };
        let id = EditorId::fresh();
        files.editor = Some(IntegratedEdit {
            id,
            remote: remote.clone(),
            name,
            opened: None,
            dirty: false,
            saving: false,
            notice: None,
            from_open,
        });
        vec![Effect::OpenEditor {
            tab,
            id,
            client,
            remote,
        }]
    }

    /// The file was read, or why not: a file not opened says so on the lists.
    fn editor_opened(
        &mut self,
        tab: TabId,
        id: EditorId,
        result: Result<(TextEncoding, heimdall_files::Fingerprint), FilesError>,
    ) -> Vec<Effect> {
        let reloading = self.drafts.reloading.remove(&id);
        let Some(files) = self.files_mut(tab) else {
            return Vec::new();
        };
        if files.editor.as_ref().is_none_or(|edit| edit.id != id) {
            return Vec::new();
        }
        if reloading {
            self.editor_reloaded(tab, id, result);
            return Vec::new();
        }
        match result {
            Ok((encoding, fingerprint)) => {
                if let Some(edit) = files.editor.as_mut() {
                    edit.opened = Some((encoding, fingerprint));
                    if encoding == TextEncoding::Latin1 {
                        edit.notice = Some(EditorNotice::Latin1);
                    }
                    let remote = edit.remote.clone();
                    return self.probe_loss(tab, remote, &fingerprint);
                }
            }
            Err(error) => {
                let Some(edit) = files.editor.take() else {
                    return Vec::new();
                };
                // Opened by Open: a file that is not text is offered for download, as the C#.
                if edit.from_open && error == FilesError::LooksBinary {
                    self.dialog = Some(Dialog::ConfirmDownloadBinary {
                        tab,
                        name: edit.name,
                        remote: edit.remote,
                    });
                } else {
                    files.remote.error = Some(error);
                }
            }
        }
        Vec::new()
    }

    /// The answer to a Reload's read: the editor takes the server's file as it is now, its
    /// copy sealed is dropped with the text it kept; on a failure the editor stays as it was.
    fn editor_reloaded(
        &mut self,
        tab: TabId,
        id: EditorId,
        result: Result<(TextEncoding, heimdall_files::Fingerprint), FilesError>,
    ) {
        if result.is_ok() {
            self.utf8_unconfirmed.remove(&id);
        }
        let Some(edit) = self.editor_mut(tab, id) else {
            return;
        };
        match result {
            Ok((encoding, fingerprint)) => {
                edit.opened = Some((encoding, fingerprint));
                edit.dirty = false;
                edit.notice = Some(EditorNotice::Reloaded);
                self.forget_draft(id);
            }
            Err(error) => edit.notice = Some(EditorNotice::ReloadFailed(error)),
        }
    }

    /// Downloads the server's file `remote`, still listed, into the local folder shown.
    pub(super) fn download_remote(
        &mut self,
        tab: TabId,
        remote: &heimdall_files::RemotePath,
    ) -> Vec<Effect> {
        let Some(files) = self.files_mut(tab) else {
            return Vec::new();
        };
        let path = files.remote.entries_folder().clone();
        let Some(index) = files
            .remote
            .entries
            .iter()
            .position(|entry| path.join(&entry.name) == *remote)
        else {
            return Vec::new();
        };
        files.remote.select_only(Some(index));
        self.start_transfer(tab, crate::files::Direction::Download)
    }

    /// Saves `text`, stored as the file was, only over the file opened unless `overwrite`.
    fn editor_save(
        &mut self,
        tab: TabId,
        id: EditorId,
        text: &str,
        overwrite: bool,
    ) -> Vec<Effect> {
        let reloading = self.drafts.reloading.contains(&id);
        let unconfirmed = self.utf8_unconfirmed.contains(&id);
        let Some(files) = self.files_mut(tab) else {
            return Vec::new();
        };
        let client = files.client.clone();
        let Some(edit) = files.editor.as_mut().filter(|edit| edit.id == id) else {
            return Vec::new();
        };
        let Some((mut encoding, fingerprint)) = edit.opened else {
            return Vec::new();
        };
        if edit.saving || reloading {
            edit.notice = Some(EditorNotice::SaveRunning);
            return Vec::new();
        }
        let Some(client) = client else {
            edit.notice = Some(EditorNotice::SessionEnded);
            return Vec::new();
        };
        // A UTF-8 save that did not go through leaves no choice made: a plain Save is for
        // the file as it was read. Overwrite answers that very save's conflict.
        let back_to_latin1 = unconfirmed && !overwrite;
        if back_to_latin1 {
            encoding = TextEncoding::Latin1;
            edit.opened = Some((encoding, fingerprint));
        }
        let effects = match encode(text, encoding) {
            Ok(bytes) => {
                edit.saving = true;
                edit.notice = None;
                vec![Effect::SaveEditor {
                    tab,
                    id,
                    client,
                    remote: edit.remote.clone(),
                    bytes,
                    expected: (!overwrite).then_some(fingerprint),
                }]
            }
            Err(at) => {
                edit.notice = Some(EditorNotice::Unencodable(at));
                Vec::new()
            }
        };
        if back_to_latin1 {
            self.utf8_unconfirmed.remove(&id);
        }
        effects
    }

    /// Saves `text` as UTF-8 without a BOM, only once a save found a character the file's
    /// Latin-1 cannot hold. The encoding changes now, on the user's word, not once the save
    /// succeeded: an Overwrite after a conflict must send UTF-8 too. Until one succeeds, a
    /// plain Save goes back to Latin-1. The file opened is still the only one written over.
    /// Refused for a text that holds C1 controls ([`holds_c1_controls`]).
    fn editor_save_utf8(&mut self, tab: TabId, id: EditorId, text: &str) -> Vec<Effect> {
        let reloading = self.drafts.reloading.contains(&id);
        let Some(files) = self.files_mut(tab) else {
            return Vec::new();
        };
        let connected = files.client.is_some();
        let Some(edit) = files.editor.as_mut().filter(|edit| edit.id == id) else {
            return Vec::new();
        };
        if !matches!(edit.notice, Some(EditorNotice::Unencodable(_)))
            || edit.saving
            || reloading
            || !connected
            || holds_c1_controls(text)
        {
            return Vec::new();
        }
        let Some((encoding @ TextEncoding::Latin1, _)) = edit.opened.as_mut() else {
            return Vec::new();
        };
        *encoding = TextEncoding::Utf8 { bom: false };
        let effects = self.editor_save(tab, id, text, false);
        self.utf8_unconfirmed.insert(id);
        effects
    }

    /// Reload, as the C# conflict question's: the server's file is read again, and once it
    /// is in, the unsaved text and the copy kept sealed for it are replaced by it. Only when
    /// a save found the file changed (or an earlier Reload could not read it) and none is
    /// under way. Until the read succeeds nothing is dropped: if it fails (the file gone or
    /// refused, the session lost) the editor keeps its text and its copy and says so. The C#
    /// says "Your unsaved edit was replaced" in the editor, and so does the notice left.
    fn editor_reload(&mut self, tab: TabId, id: EditorId) -> Vec<Effect> {
        // Another question on screen is answered first: never replaced.
        if self.dialog.is_some() || self.drafts.reloading.contains(&id) {
            return Vec::new();
        }
        let Some(files) = self.files_mut(tab) else {
            return Vec::new();
        };
        let client = files.client.clone();
        let Some(edit) = files.editor.as_ref().filter(|edit| edit.id == id) else {
            return Vec::new();
        };
        if edit.saving
            || !matches!(
                edit.notice,
                Some(EditorNotice::ChangedOnServer | EditorNotice::ReloadFailed(_))
            )
        {
            return Vec::new();
        }
        // The session is gone: the text stays where it is, to be saved once connected.
        let Some(client) = client else {
            return Vec::new();
        };
        let remote = edit.remote.clone();
        self.drafts.reloading.insert(id);
        vec![Effect::OpenEditor {
            tab,
            id,
            client,
            remote,
        }]
    }

    /// Closes the integrated editor: not while it saves, and asked first when its text is
    /// not saved.
    fn editor_close(&mut self, tab: TabId, id: EditorId) {
        // Another question on screen is answered first: never replaced.
        if self.dialog.is_some() {
            return;
        }
        let Some(files) = self.files_mut(tab) else {
            return;
        };
        let Some(edit) = files.editor.as_mut().filter(|edit| edit.id == id) else {
            return;
        };
        if edit.saving {
            edit.notice = Some(EditorNotice::SaveRunning);
        } else if edit.dirty {
            let name = edit.name.clone();
            self.dialog = Some(Dialog::ConfirmDiscardEditor { tab, name });
        } else {
            files.editor = None;
        }
    }
}
