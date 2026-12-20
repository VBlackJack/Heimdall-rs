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

//! "Edit here" in the properties panel, as the C# `ServerListViewModel.PropertiesPanelEdit`
//! (1e93b9c2): the panel turns into a short form of five fields - name, address, port,
//! username and folder - for the session selected.
//!
//! There is no second save path. The fields are judged by the profile form's own rules
//! ([`ProfileDraft::to_saved`]) and saved by the form's own [`App::save_profile`], so the
//! same refusals apply and a profile that came from an import keeps what it keeps there (an
//! unapproved post-connect step stays unapproved). Save never replaces the stored profile:
//! it reads the profile again as it is now and writes only the fields the user changed, so
//! a drag, a reorder or a tag edit made meanwhile survives.

use heimdall_core::profile::ProfileId;

use super::tree::ProfileKind;
use super::{App, Dialog, Notice};
use crate::profile_draft::{DraftError, ProfileDraft, ProfileField};

/// One of the five fields the panel edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertiesField {
    /// The session's name.
    Name,
    /// The server's address.
    Host,
    /// The server's port.
    Port,
    /// The account.
    Username,
    /// The folder.
    Folder,
}

impl PropertiesField {
    /// The field of the profile form it is.
    fn form_field(self) -> ProfileField {
        match self {
            Self::Name => ProfileField::Name,
            Self::Host => ProfileField::Host,
            Self::Port => ProfileField::Port,
            Self::Username => ProfileField::Username,
            Self::Folder => ProfileField::Group,
        }
    }

    /// The field an error of the form belongs to, when it is one of these five.
    fn of_error(error: DraftError) -> Option<Self> {
        match error.field() {
            ProfileField::Name => Some(Self::Name),
            ProfileField::Host => Some(Self::Host),
            ProfileField::Port => Some(Self::Port),
            ProfileField::Username => Some(Self::Username),
            ProfileField::Group => Some(Self::Folder),
            _ => None,
        }
    }
}

/// Which of the fields a protocol has, as the C# `SessionBasicFieldCapabilities`: the name and
/// the folder belong to every session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropertiesCapabilities {
    /// It has a server address.
    pub host: bool,
    /// It has a port.
    pub port: bool,
    /// It has an account.
    pub username: bool,
}

impl PropertiesCapabilities {
    /// The fields of a session of `kind`.
    #[must_use]
    pub fn of(kind: ProfileKind) -> Self {
        match kind {
            ProfileKind::Ssh
            | ProfileKind::Sftp
            | ProfileKind::Rdp
            | ProfileKind::Ftp
            | ProfileKind::WinRm
            | ProfileKind::Web => Self {
                host: true,
                port: true,
                username: true,
            },
            ProfileKind::Vnc | ProfileKind::Telnet => Self {
                host: true,
                port: true,
                username: false,
            },
            ProfileKind::Local | ProfileKind::Citrix | ProfileKind::Tool => Self {
                host: false,
                port: false,
                username: false,
            },
        }
    }
}

/// The five values, as typed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PropertiesValues {
    /// Name.
    pub name: String,
    /// Address.
    pub host: String,
    /// Port.
    pub port: String,
    /// Account.
    pub username: String,
    /// Folder.
    pub folder: String,
}

impl PropertiesValues {
    /// The value of `field`.
    #[must_use]
    pub fn get(&self, field: PropertiesField) -> &str {
        match field {
            PropertiesField::Name => &self.name,
            PropertiesField::Host => &self.host,
            PropertiesField::Port => &self.port,
            PropertiesField::Username => &self.username,
            PropertiesField::Folder => &self.folder,
        }
    }

    fn slot(&mut self, field: PropertiesField) -> &mut String {
        match field {
            PropertiesField::Name => &mut self.name,
            PropertiesField::Host => &mut self.host,
            PropertiesField::Port => &mut self.port,
            PropertiesField::Username => &mut self.username,
            PropertiesField::Folder => &mut self.folder,
        }
    }

    /// What `draft` holds of them.
    fn of_draft(draft: &ProfileDraft) -> Self {
        Self {
            name: draft.name.clone(),
            host: draft.host.clone(),
            port: draft.port.clone(),
            username: draft.username.clone(),
            folder: draft.group.clone(),
        }
    }
}

/// The edit open in the panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertiesEdit {
    /// The session being edited.
    pub id: ProfileId,
    /// Its protocol when the edit began: a save refuses if it is another one now.
    pub kind: ProfileKind,
    /// What the panel read when the edit began.
    pub original: PropertiesValues,
    /// What the user typed.
    pub typed: PropertiesValues,
    /// What the form's rules say of the typed values, none when they pass.
    pub error: Option<DraftError>,
}

impl PropertiesEdit {
    /// Whether anything was typed that differs from what was read.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.typed != self.original
    }

    /// Whether Save is on: something changed and every field passes.
    #[must_use]
    pub fn can_save(&self) -> bool {
        self.changed() && self.error.is_none()
    }

    /// The field the error is shown under; none when it is not one of the five.
    #[must_use]
    pub fn error_field(&self) -> Option<PropertiesField> {
        self.error.and_then(PropertiesField::of_error)
    }

    /// The fields the session has.
    #[must_use]
    pub fn capabilities(&self) -> PropertiesCapabilities {
        PropertiesCapabilities::of(self.kind)
    }
}

/// Something from the panel's form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertiesEditMessage {
    /// Turn the panel of this session into the form, as "Edit here".
    Begin(ProfileId),
    /// A field was typed in.
    Field {
        /// Which.
        field: PropertiesField,
        /// What it holds now.
        value: String,
    },
    /// Save what was typed.
    Save,
    /// Leave the form, dropping what was typed.
    Cancel,
    /// The "Unsaved changes" question's Discard: the edit kept aside is dropped. Save is the
    /// dialog's own confirm, which Enter and Escape give too.
    DiscardDetached,
}

impl App {
    /// The edit open in the panel, if any.
    #[must_use]
    pub fn properties_edit(&self) -> Option<&PropertiesEdit> {
        self.properties_edit.as_deref()
    }

    /// Whether "Edit here" is offered for `id`: a session the form edits, which has a
    /// panel of its own to turn into one.
    #[must_use]
    pub fn can_edit_here(&self, id: &ProfileId) -> bool {
        self.can_edit(id)
    }

    /// Applies a message from the panel's form.
    pub(super) fn properties_edit_message(&mut self, message: PropertiesEditMessage) {
        match message {
            PropertiesEditMessage::Begin(id) => self.begin_properties_edit(&id),
            PropertiesEditMessage::Field { field, value } => {
                if let Some(edit) = self.properties_edit.as_mut() {
                    *edit.typed.slot(field) = value;
                }
                self.judge_properties_edit();
            }
            PropertiesEditMessage::Save => self.save_properties_edit(),
            PropertiesEditMessage::Cancel => self.properties_edit = None,
            PropertiesEditMessage::DiscardDetached => {
                if matches!(self.dialog, Some(Dialog::ConfirmSavePropertiesEdit { .. })) {
                    self.dialog = None;
                }
            }
        }
    }

    fn begin_properties_edit(&mut self, id: &ProfileId) {
        if !self.can_edit_here(id) || self.dialog.is_some() {
            return;
        }
        let (Some(draft), Some(summary)) = (self.base_draft_for(id), self.profile_summary(id))
        else {
            return;
        };
        let values = PropertiesValues::of_draft(&draft);
        self.properties_edit = Some(Box::new(PropertiesEdit {
            id: id.clone(),
            kind: summary.kind,
            original: values.clone(),
            typed: values,
            error: None,
        }));
    }

    /// The stored profile as the form reads it now, with the fields the user changed written
    /// on it and only those: what a save is judged and made from.
    fn merged_draft(&self, edit: &PropertiesEdit, full: bool) -> Option<Box<ProfileDraft>> {
        let mut draft = if full {
            self.draft_for(&edit.id)?
        } else {
            self.base_draft_for(&edit.id)?
        };
        let capabilities = edit.capabilities();
        for field in [
            PropertiesField::Name,
            PropertiesField::Host,
            PropertiesField::Port,
            PropertiesField::Username,
            PropertiesField::Folder,
        ] {
            let present = match field {
                PropertiesField::Name | PropertiesField::Folder => true,
                PropertiesField::Host => capabilities.host,
                PropertiesField::Port => capabilities.port,
                PropertiesField::Username => capabilities.username,
            };
            if present && edit.typed.get(field) != edit.original.get(field) {
                draft.set(field.form_field(), edit.typed.get(field).to_owned());
            }
        }
        Some(draft)
    }

    /// What the profile form's rules say of `edit`'s typed values, none when they pass.
    fn judged(&self, edit: &PropertiesEdit) -> Option<DraftError> {
        self.merged_draft(edit, false).and_then(|draft| {
            draft
                .to_saved(edit.id.clone())
                .and_then(|_| draft.metadata().map(|_| ()))
                .err()
        })
    }

    /// Runs the profile form's rules on what is typed, and keeps the first refusal.
    fn judge_properties_edit(&mut self) {
        let Some(edit) = self.properties_edit.as_deref().cloned() else {
            return;
        };
        let error = self.judged(&edit);
        if let Some(edit) = self.properties_edit.as_mut() {
            edit.error = error;
        }
    }

    fn save_properties_edit(&mut self) {
        self.judge_properties_edit();
        let Some(edit) = self.properties_edit.as_deref().cloned() else {
            return;
        };
        if self.write_properties_edit(&edit) {
            self.properties_edit = None;
        }
    }

    /// Writes `edit` through the form's own save. True when the edit is finished with, false
    /// when it stays open for another try: it cannot be saved yet, or the save opened a
    /// dialog.
    fn write_properties_edit(&mut self, edit: &PropertiesEdit) -> bool {
        if !edit.can_save() {
            return false;
        }
        let Some(summary) = self.profile_summary(&edit.id) else {
            return true;
        };
        // The protocol the edit began with: a profile that became another since is not
        // written over, as the C# says.
        if summary.kind != edit.kind {
            self.tell(Notice::PropertiesEditProtocolChanged(summary.name));
            return true;
        }
        let Some(draft) = self.merged_draft(edit, true) else {
            return true;
        };
        // The form's own save: the same refusals, the same approvals, the same write.
        self.save_profile(draft, None, None);
        // A refusal or a failed write opens its dialog and the form stays for another try.
        self.dialog.is_none()
    }

    /// Answers "Save changes to X?" with Save: the edit kept aside is written for ITS
    /// session, whatever the panel shows now, through the same save as the panel's button.
    pub(super) fn save_detached_properties_edit(&mut self, mut edit: PropertiesEdit) {
        edit.error = self.judged(&edit);
        if !edit.can_save() {
            // What changed in the profile since the question was asked made the edit invalid.
            let name = self.edit_name(&edit);
            self.tell(Notice::PropertiesEditDiscardedInvalid(name));
            return;
        }
        self.write_properties_edit(&edit);
    }

    /// The name `edit`'s session shows now, or the one it had when the edit began.
    fn edit_name(&self, edit: &PropertiesEdit) -> String {
        self.profile_summary(&edit.id)
            .map_or_else(|| edit.original.name.clone(), |summary| summary.name)
    }

    /// Deals with the edit once the selection has moved off its session, or the session is
    /// gone, as the C# `ResolvePropertiesEditOnSelectionChange`. A search or a fold hiding the
    /// row never clears the selection here, so the edit simply waits with it. Otherwise: nothing
    /// typed goes silently; typed but not valid, or the session gone or not one the form edits,
    /// is dropped and said; typed and valid asks whether to save, and the edit waits aside in
    /// the question while the panel shows the new selection.
    pub(super) fn sync_properties_edit(&mut self) {
        let Some(edit) = self.properties_edit.as_ref() else {
            return;
        };
        let still_selected = self.selected_profile.as_ref() == Some(&edit.id)
            && self.selected_profiles().len() <= 1
            && self.profile_summary(&edit.id).is_some();
        if still_selected {
            return;
        }
        let Some(mut edit) = self.properties_edit.take().map(|edit| *edit) else {
            return;
        };
        if !edit.changed() {
            return;
        }
        let name = self.edit_name(&edit);
        edit.error = self.judged(&edit);
        if edit.error.is_some() {
            self.tell(Notice::PropertiesEditDiscardedInvalid(name));
            return;
        }
        let editable = self
            .profile_summary(&edit.id)
            .is_some_and(|summary| summary.kind != ProfileKind::Tool);
        if !editable {
            self.tell(Notice::PropertiesEditSessionGone);
            return;
        }
        if self.dialog.is_some() {
            // Another question is open and must not be replaced: the old way, said.
            self.tell(Notice::PropertiesEditDiscarded(name));
            return;
        }
        self.dialog = Some(Dialog::ConfirmSavePropertiesEdit {
            edit: Box::new(edit),
            name,
        });
    }
}
