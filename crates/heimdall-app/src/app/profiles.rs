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

//! Creating, editing and deleting saved profiles, of every protocol but a local program, as
//! the C# Heimdall's session dialog does: a new profile's protocol is chosen first, a saved
//! one is edited in its own protocol. Every change is saved before it is kept: a save that
//! fails leaves the list as its file is.

use super::ssh_policy;
use heimdall_core::credentials::{CredentialProtocol, Endpoint, rdp_account};
use heimdall_core::profile::{LocalApproval, ProfileId};
use heimdall_core::ssh_policy::ProfileChange;
use heimdall_core::winrm;
use heimdall_ssh::Secret;
use heimdall_term::local;

use super::{App, Dialog, Message};
use crate::profile_draft::{
    DraftError, DraftProfile, DraftProtocol, ProfileChoice, ProfileDraft, ProfileField,
    ProfileToggle, SavedSecret,
};
use crate::text::server_text;

impl App {
    /// Applies a message about the profile form.
    pub(super) fn profile_message(&mut self, message: Message) {
        match message {
            Message::NewProfile => self.new_profile(),
            Message::EditProfile(id) => self.edit_profile(&id),
            Message::ProfileField { field, value } => self.profile_field(field, value),
            Message::DeleteProfile => self.ask_delete_profile(),
            Message::SaveProfile {
                password,
                passphrase,
            } => match self.dialog.take() {
                Some(Dialog::EditProfile { draft, .. }) => {
                    self.save_profile(draft, password.as_ref(), passphrase.as_ref());
                }
                // Not the form: whatever is open stays.
                other => self.dialog = other,
            },
            Message::ClearPassword => {
                if let Some(Dialog::EditProfile { draft, .. }) = self.dialog.as_mut() {
                    draft.clear_password = true;
                    draft.password_saved = false;
                }
            }
            Message::ClearPassphrase => {
                if let Some(Dialog::EditProfile { draft, .. }) = self.dialog.as_mut() {
                    draft.passphrase = SavedSecret::Cleared;
                }
            }
            Message::ChooseProtocol(protocol) => {
                let (ssh_mode, rdp_mode) = (
                    self.settings.ssh_default_mode,
                    self.settings.rdp_default_mode,
                );
                let gateway = self.last_used_gateway(protocol);
                // The new draft shows the policy file as it is now.
                let crypto = self.crypto_draft(None, false);
                if let Some(Dialog::EditProfile { draft, error }) = self.dialog.as_mut()
                    && draft.editing.is_none()
                {
                    // The folder the form was opened from stays.
                    let group = std::mem::take(&mut draft.group);
                    **draft = ProfileDraft::new_for(protocol);
                    draft.group = group;
                    draft.crypto = crypto;
                    // As the C# "Add server" starts with the settings' default SSH and RDP
                    // modes (`ServerListViewModel.cs:1527-1531`).
                    draft.ssh_mode = ssh_mode;
                    draft.rdp_extras.external = rdp_mode.is_external();
                    *error = None;
                }
                // The folder's gateway comes before the last one used: the folder is the
                // more specific choice.
                self.fill_draft_from_folder();
                if let Some(gateway) = gateway
                    && let Some(Dialog::EditProfile { draft, .. }) = self.dialog.as_mut()
                    && draft.editing.is_none()
                    && draft.gateway.is_none()
                    && !draft.is_on(ProfileToggle::DirectConnection)
                {
                    draft.choose_gateway(gateway);
                }
            }
            Message::ProfileToggle { toggle, on } => {
                if let Some(Dialog::EditProfile { draft, error }) = self.dialog.as_mut() {
                    draft.toggle(toggle, on);
                    *error = None;
                }
            }
            Message::ProfileChoice(choice) => {
                if let Some(Dialog::EditProfile { draft, .. }) = self.dialog.as_mut() {
                    draft.choose(choice);
                } else if let Some(Dialog::EditGateway { draft, .. }) = self.dialog.as_mut() {
                    // The gateway dialog has the outbound proxy's lists alone.
                    match choice {
                        ProfileChoice::ProxyType(kind) => draft.proxy.choose(kind),
                        ProfileChoice::ProxyPasswordCleared => draft.proxy.clear_saved(),
                        _ => {}
                    }
                }
            }
            Message::ChooseAgentKey(key) => {
                if let Some(Dialog::EditProfile { draft, .. }) = self.dialog.as_mut() {
                    draft.agent_key = key;
                } else if let Some(Dialog::EditGateway { draft, .. }) = self.dialog.as_mut() {
                    // What the test found was about the key it was limited to.
                    draft.forget_route_test();
                    draft.agent_key = key;
                }
            }
            Message::PostConnectEdit(edit) => {
                if let Some(Dialog::EditProfile { draft, error }) = self.dialog.as_mut() {
                    draft.post_connect.apply(edit);
                    *error = None;
                }
            }
            Message::ChooseCryptoPolicy(choice) => {
                if let Some(Dialog::EditProfile { draft, .. }) = self.dialog.as_mut() {
                    let ticked = draft.is_on(ProfileToggle::LegacyAlgorithms);
                    let wanted = draft.crypto.choose(choice, ticked);
                    if wanted != ticked {
                        draft.toggle(ProfileToggle::LegacyAlgorithms, wanted);
                    }
                } else if let Some(Dialog::EditGateway { draft, .. }) = self.dialog.as_mut() {
                    // A gateway has no box of its own.
                    draft.forget_route_test();
                    draft.crypto.choose(choice, false);
                }
            }
            // The gateway dialog opens from a session's form and returns to it.
            other => self.gateway_message(other),
        }
    }

    /// Opens an empty profile form, on its protocol picker.
    pub(super) fn new_profile(&mut self) {
        self.dialog = Some(Dialog::EditProfile {
            draft: Box::new(self.blank_draft()),
            error: None,
        });
    }

    /// An empty profile form, with the settings' default SSH and RDP modes, as the C# "Add
    /// server" starts (`ServerListViewModel.cs:1527-1531`). Quick connect and the imports
    /// keep their own, as the C# ones do.
    pub(super) fn blank_draft(&self) -> ProfileDraft {
        let mut draft = ProfileDraft {
            ssh_mode: self.settings.ssh_default_mode,
            ..ProfileDraft::default()
        };
        draft.rdp_extras.external = self.settings.rdp_default_mode.is_external();
        draft.crypto = self.crypto_draft(None, false);
        draft
    }

    /// The gateway a new profile of `protocol` starts on, as the C# "Add server" preselects
    /// the last one used (`ServerListViewModel.cs:2290-2297`): only for a protocol that goes
    /// through one, and only while that gateway still exists, matched as the C# matches it,
    /// whatever the case.
    fn last_used_gateway(&self, protocol: DraftProtocol) -> Option<ProfileId> {
        if !protocol.routes_through_gateway() {
            return None;
        }
        let last = self.settings.last_used_gateway.as_ref()?;
        self.gateways()
            .iter()
            .find(|gateway| gateway.id.as_str().eq_ignore_ascii_case(last.as_str()))
            .map(|gateway| gateway.id.clone())
    }

    /// Keeps `gateway`, the one of the profile just saved, as the one a new profile starts
    /// on, as the C# writes `LastUsedGatewayId` after "Add server", "Save as profile" and
    /// "Edit server" (`ServerListViewModel.cs:1547-1552`, `1606-1610`, `1712-1717`): none
    /// when the profile has none. A save that fails is logged; the profile itself is saved
    /// all the same.
    fn remember_gateway(&mut self, gateway: Option<ProfileId>) {
        if self.settings.last_used_gateway == gateway {
            return;
        }
        self.settings.last_used_gateway = gateway;
        if let Err(error) = self.settings.save(&self.settings_file) {
            log::warn!("the last gateway used was not saved: {error}");
        }
    }

    /// Opens the form of a saved profile, in its own protocol.
    pub(super) fn edit_profile(&mut self, id: &ProfileId) {
        let Some(draft) = self.draft_for(id) else {
            return;
        };
        self.dialog = Some(Dialog::EditProfile { draft, error: None });
    }

    /// The form of saved profile `id` as the editor opens it, what is kept for it read too.
    pub(super) fn draft_for(&self, id: &ProfileId) -> Option<Box<ProfileDraft>> {
        let mut draft = self.base_draft_for(id)?;
        draft.password_saved = draft.protocol.saves_password() && self.password_saved(id);
        draft.passphrase =
            SavedSecret::from_saved(draft.protocol.has_key_file() && self.passphrase_saved(id));
        if let Some(profile) = self.store.ssh_profiles().iter().find(|p| p.id == *id) {
            draft.proxy.saved =
                SavedSecret::from_saved(self.proxy_password_saved(id, &profile.proxy));
        }
        Some(draft)
    }

    /// The form of saved profile `id` without the lookups of what is kept for it, which
    /// ask the credential store: enough to judge its fields.
    pub(super) fn base_draft_for(&self, id: &ProfileId) -> Option<Box<ProfileDraft>> {
        let draft = self
            .profiles()
            .iter()
            .find(|p| p.id == *id)
            .map(ProfileDraft::from_profile)
            .or_else(|| {
                let found = self.rdp_profiles().iter().find(|p| p.id == *id)?;
                Some(ProfileDraft::from_rdp(found))
            })
            .or_else(|| {
                let found = self.vnc_profiles().iter().find(|p| p.id == *id)?;
                Some(ProfileDraft::from_vnc(found))
            })
            .or_else(|| {
                let found = self.winrm_profiles().iter().find(|p| p.id == *id)?;
                Some(ProfileDraft::from_winrm(found))
            })
            .or_else(|| {
                let found = self.telnet_profiles().iter().find(|p| p.id == *id)?;
                Some(ProfileDraft::from_telnet(found))
            })
            .or_else(|| {
                let found = self.local_profiles().iter().find(|p| p.id == *id)?;
                Some(ProfileDraft::from_local(found))
            })
            .or_else(|| {
                let found = self.store.ftp_profiles().iter().find(|p| p.id == *id)?;
                Some(ProfileDraft::from_ftp(found))
            })
            .or_else(|| {
                let found = self.store.citrix_profiles().iter().find(|p| p.id == *id)?;
                Some(ProfileDraft::from_citrix(found))
            })
            .or_else(|| {
                let found = self.store.web_profiles().iter().find(|p| p.id == *id)?;
                Some(ProfileDraft::from_web(found))
            })?;
        let mut draft = Box::new(draft);
        draft.agent_key = self.store.agent_key(id).map(str::to_owned);
        draft.crypto = self.crypto_draft(Some(id), draft.is_on(ProfileToggle::LegacyAlgorithms));
        if self.store.is_favorite(id) {
            draft.toggle(ProfileToggle::Favorite, true);
        }
        if let Some(metadata) = self.store.metadata(id) {
            draft.show_metadata(metadata);
        }
        Some(draft)
    }

    /// A field of the open form changed.
    pub(super) fn profile_field(&mut self, field: ProfileField, value: String) {
        if let Some(Dialog::EditProfile { draft, error }) = self.dialog.as_mut() {
            draft.set(field, value);
            // The message named what to fix; once the user fixes something, it goes.
            *error = None;
        }
        // Another folder typed gives another set of defaults.
        if field == ProfileField::Group {
            self.fill_draft_from_folder();
        }
    }

    /// Fills the form of a new session from the defaults of the folder it names, what the
    /// user has not set only (see [`ProfileDraft::apply_folder_defaults`]).
    pub(super) fn fill_draft_from_folder(&mut self) {
        let Some(Dialog::EditProfile { draft, .. }) = self.dialog.as_ref() else {
            return;
        };
        if draft.editing.is_some() {
            return;
        }
        let resolved = self.store.resolve_folder_defaults(draft.group.trim());
        let known: Vec<ProfileId> = self.gateways().iter().map(|g| g.id.clone()).collect();
        if let Some(Dialog::EditProfile { draft, .. }) = self.dialog.as_mut() {
            draft.apply_folder_defaults(&resolved, |id| known.contains(id));
        }
    }

    /// From the form of a saved profile, asks to delete it.
    pub(super) fn ask_delete_profile(&mut self) {
        let Some(Dialog::EditProfile { draft, .. }) = self.dialog.as_ref() else {
            return;
        };
        let Some(id) = draft.editing.clone() else {
            return;
        };
        let name = self
            .profile_summary(&id)
            .map_or_else(String::new, |profile| server_text(&profile.name));
        self.dialog = Some(Dialog::ConfirmDeleteProfile { id, name });
    }

    /// Saves the form, with `password` and `passphrase` typed into it, or puts it back with
    /// what to fix.
    #[expect(clippy::too_many_lines, reason = "one store call per protocol")]
    pub(super) fn save_profile(
        &mut self,
        draft: Box<ProfileDraft>,
        password: Option<&Secret>,
        passphrase: Option<&Secret>,
    ) {
        let id = draft.editing.clone().unwrap_or_else(|| self.fresh_id());
        let typed = password.filter(|typed| {
            !typed.expose().is_empty()
                && draft.protocol.saves_password()
                && self.can_save_passwords()
        });
        let saved = draft.to_saved(id).and_then(|profile| {
            let endpoint = password_endpoint(&profile);
            let has_account = endpoint
                .as_ref()
                .is_some_and(|endpoint| endpoint.username.is_some());
            if typed.is_some() && draft.protocol.password_needs_username() && !has_account {
                Err(DraftError::UsernameForPassword)
            } else {
                Ok((profile, endpoint, draft.metadata()?))
            }
        });
        let (profile, endpoint, metadata) = match saved {
            Ok(saved) => saved,
            Err(error) => {
                self.dialog = Some(Dialog::EditProfile {
                    draft,
                    error: Some(error),
                });
                return;
            }
        };
        let id = saved_id(&profile).clone();
        let (choice, legacy_algorithms) = match &profile {
            DraftProfile::Ssh(profile) => (
                self.crypto_choice(&draft.crypto, draft.policy_from.as_ref()),
                profile.legacy_algorithms,
            ),
            _ => (None, false),
        };
        // The choice cannot be written: nothing is saved, rather than a session without it.
        if choice.is_some()
            && let Some(reason) = self.ssh_policy_unusable()
        {
            self.dialog = Some(Dialog::EditProfile {
                draft,
                error: Some(DraftError::CryptoPolicyFile(reason)),
            });
            return;
        }
        // The current Windows identity has no password: one stored before goes.
        let drops_password =
            matches!(&profile, DraftProfile::WinRm(winrm) if winrm.username.is_none());
        let favorite = draft.is_on(ProfileToggle::Favorite);
        let gateway = saved_gateway(&draft);
        // The agent key the SSH sign-in is limited to, `None` for any.
        let agent_key = draft.agent_key.clone();
        // The outbound proxy whose password the form saves: an SSH profile's.
        let saved_proxy = match &profile {
            DraftProfile::Ssh(profile) => Some((profile.id.clone(), profile.proxy.clone())),
            _ => None,
        };
        // The key whose passphrase the form saves: an SSH profile's, which may have none.
        let key_file = match &profile {
            DraftProfile::Ssh(profile) => Some(profile.key_path.clone()),
            _ => None,
        };
        // Renamed, it keeps its password manager's entry under the old name, as in C#.
        let old_name = draft
            .editing
            .as_ref()
            .and_then(|editing| self.profile_summary(editing))
            .map(|summary| summary.name.clone())
            .filter(|old| *old != draft.name.trim());
        let written = saved_id(&profile).clone();
        let change = ProfileChange::Save {
            id: &written,
            created: draft.editing.is_none(),
            choice: choice.as_ref().map(|chosen| chosen.0.as_ref()),
            legacy_algorithms,
        };
        let result = self.follow(change, |store, following| {
            match profile {
                // Steps written in the form are approved by the one who wrote them, as the
                // C# dialog confirms them when it saves; steps that arrived by an import keep
                // their mark (deliberately stricter than the C#).
                DraftProfile::Ssh(profile) => {
                    let steps = profile.post_connect.steps.clone();
                    let saved = profile.id.clone();
                    let forward = profile.forwards.remote();
                    // A remote forward written in the form is allowed by the one who wrote
                    // it; one left as it was keeps what it had, or the lack of one, so that
                    // opening an imported profile to rename it never allows it.
                    let forward_written = store
                        .ssh_profiles()
                        .iter()
                        .find(|existing| existing.id == saved)
                        .is_none_or(|existing| draft.remote_forward_edited(existing.forwards));
                    let report = ssh_policy::save_ssh(store, following, profile);
                    if let Some((bind, local)) = forward.filter(|_| forward_written) {
                        store.approve_remote_forward(&saved, bind, local);
                    }
                    // A step that came from outside and whose text the user did not write or
                    // change keeps its mark: the sequence is approved, but that step still
                    // waits for an explicit Run (see `PostConnect::needs_approval`).
                    store.approve_post_connect(&saved, &steps);
                    store.set_agent_key(&saved, agent_key);
                    report
                }
                DraftProfile::Rdp(profile) => {
                    let saved = profile.id.clone();
                    let forward = profile.forwards.remote();
                    // As an SSH profile's: allowed by the one who wrote or changed it.
                    let forward_written = store
                        .rdp_profiles()
                        .iter()
                        .find(|existing| existing.id == saved)
                        .is_none_or(|existing| draft.remote_forward_edited(existing.forwards));
                    let report = store.merge_rdp([profile]);
                    if let Some((bind, local)) = forward.filter(|_| forward_written) {
                        store.approve_remote_forward(&saved, bind, local);
                    }
                    report
                }
                DraftProfile::Vnc(profile) => store.merge_vnc([profile]),
                DraftProfile::WinRm(profile) => store.merge_winrm([profile]),
                DraftProfile::Telnet(profile) => store.merge_telnet([profile]),
                DraftProfile::Ftp(profile) => store.merge_ftp([profile]),
                // An ICA file written or changed in the form is approved by the one who
                // wrote it; one left as it was keeps what it had (see the local profile).
                DraftProfile::Citrix(mut profile) => {
                    let existing = store
                        .citrix_profiles()
                        .iter()
                        .find(|existing| existing.id == profile.id)
                        .cloned();
                    // Decided on what was typed: the saved path is trimmed, so comparing it
                    // would take a rename for a change.
                    let file_changed = existing
                        .as_ref()
                        .is_none_or(|existing| draft.ica_file_edited(existing));
                    if let Some(existing) = existing.filter(|_| !file_changed) {
                        profile.ica_file = existing.ica_file;
                    }
                    let file = profile
                        .ica_file
                        .clone()
                        .filter(|file| !file.trim().is_empty());
                    let saved = profile.id.clone();
                    let report = store.merge_citrix([profile]);
                    if let Some(file) = file.filter(|_| file_changed) {
                        store.approve_citrix_ica(&saved, &file);
                    }
                    report
                }
                DraftProfile::Web(profile) => store.merge_web([profile]),
                // Written in the form: approved by the one who wrote it, the program as it is
                // found now, as the C# dialog confirms it when it saves. A program found
                // nowhere is saved unapproved; opening it says why it cannot run.
                //
                // Only a command the user wrote or changed counts as written: a saved
                // profile whose command is unchanged (a rename, a folder, any other field)
                // keeps the approval it has, or the lack of one, so that opening an imported
                // profile to rename it never approves what it runs.
                DraftProfile::Local(mut profile) => {
                    let existing = store
                        .local_profiles()
                        .iter()
                        .find(|existing| existing.id == profile.id)
                        .cloned();
                    // Decided on what was typed, before the form normalises it: a form left
                    // as it was keeps the command as stored.
                    let command_changed = existing
                        .as_ref()
                        .is_none_or(|existing| draft.local_command_edited(existing));
                    if let Some(existing) = existing.filter(|_| !command_changed) {
                        profile.command = existing.command;
                    }
                    let approval = command_changed
                        .then(|| local::program_path(profile.command.program.as_deref()).ok())
                        .flatten()
                        .map(|program_path| LocalApproval {
                            command: profile.command.clone(),
                            program_path,
                        });
                    let saved = profile.id.clone();
                    let report = store.merge_local([profile]);
                    if let Some(approval) = approval {
                        store.approve_local(&saved, approval);
                    }
                    report
                }
            };
            store.set_favorite(&id, favorite);
            store.set_metadata(&id, metadata);
            if let Some(old_name) = &old_name {
                store.freeze_vault_entry(&id, old_name);
            }
        });
        if let Err(error) = result {
            self.dialog = Some(Dialog::save_failed(&error));
            return;
        }
        // A launch still waiting holds the settings from before this save.
        self.give_up_changed_launches(&id);
        self.remember_gateway(gateway);
        if let Some(endpoint) = endpoint
            && self.can_save_passwords()
        {
            self.save_edited_password(&id, endpoint, typed, draft.clear_password);
        } else if drops_password && self.can_save_passwords() {
            self.drop_password(&id);
        }
        if let Some((id, proxy)) = &saved_proxy
            && self.can_save_passwords()
        {
            self.save_edited_proxy_password(id, proxy, &draft.proxy);
        }
        if let Some(key_path) = key_file
            && self.can_save_passwords()
        {
            self.save_edited_passphrase(
                &id,
                key_path.as_deref(),
                passphrase,
                draft.passphrase == SavedSecret::Cleared,
            );
        }
    }

    /// The server and account a password saved now for profile `id` is for, from the
    /// profile as it is saved, as the editor computes it; `None` for a protocol whose
    /// password is not saved, or a profile not found.
    pub(super) fn stored_password_endpoint(&self, id: &ProfileId) -> Option<Endpoint> {
        let store = &self.store;
        let profile = if let Some(found) = store.ssh_profiles().iter().find(|p| p.id == *id) {
            DraftProfile::Ssh(found.clone())
        } else if let Some(found) = store.rdp_profiles().iter().find(|p| p.id == *id) {
            DraftProfile::Rdp(found.clone())
        } else if let Some(found) = store.vnc_profiles().iter().find(|p| p.id == *id) {
            DraftProfile::Vnc(found.clone())
        } else if let Some(found) = store.winrm_profiles().iter().find(|p| p.id == *id) {
            DraftProfile::WinRm(found.clone())
        } else {
            DraftProfile::Ftp(store.ftp_profiles().iter().find(|p| p.id == *id)?.clone())
        };
        password_endpoint(&profile)
    }

    /// Deletes a profile. Its open tabs keep their own copy and stay as they are.
    pub(super) fn delete_profile(&mut self, id: &ProfileId) {
        // A tab still open follows the key saved last.
        self.keep_agent_key(id);
        let gone = [id.clone()];
        match self.follow(ProfileChange::Delete(&gone), |store, following| {
            ssh_policy::remove_profile(store, following, id)
        }) {
            Ok(_) => {
                self.give_up_changed_launches(id);
                self.forget_password(id);
                // The Undo bar goes, see `undo_offer`.
                self.last_deletion = Some(std::time::Instant::now());
            }
            Err(error) => {
                self.dialog = Some(Dialog::save_failed(&error));
            }
        }
    }
}

/// The gateway `draft` saves its profile with: none for a protocol that goes through none.
fn saved_gateway(draft: &ProfileDraft) -> Option<ProfileId> {
    draft
        .protocol
        .routes_through_gateway()
        .then(|| draft.routed_gateway())
        .flatten()
}

fn saved_id(profile: &DraftProfile) -> &ProfileId {
    match profile {
        DraftProfile::Ssh(profile) => &profile.id,
        DraftProfile::Rdp(profile) => &profile.id,
        DraftProfile::Vnc(profile) => &profile.id,
        DraftProfile::WinRm(profile) => &profile.id,
        DraftProfile::Telnet(profile) => &profile.id,
        DraftProfile::Local(profile) => &profile.id,
        DraftProfile::Ftp(profile) => &profile.id,
        DraftProfile::Citrix(profile) => &profile.id,
        DraftProfile::Web(profile) => &profile.id,
    }
}

/// The server and account a password saved with `profile` is for; `None` for a protocol
/// whose password is not saved.
fn password_endpoint(profile: &DraftProfile) -> Option<Endpoint> {
    match profile {
        DraftProfile::Ssh(profile) => Some(Endpoint {
            protocol: CredentialProtocol::Ssh,
            host: profile.host.clone(),
            port: profile.port,
            username: profile.username.clone(),
        }),
        DraftProfile::Rdp(profile) => Some(Endpoint {
            protocol: CredentialProtocol::Rdp,
            host: profile.host.clone(),
            port: profile.port,
            username: profile
                .username
                .as_deref()
                .map(|user| rdp_account(profile.domain.as_deref(), user)),
        }),
        DraftProfile::Vnc(profile) => Some(Endpoint {
            protocol: CredentialProtocol::Vnc,
            host: profile.host.clone(),
            port: profile.port,
            username: None,
        }),
        DraftProfile::Ftp(profile) => Some(Endpoint {
            protocol: CredentialProtocol::Ftp,
            host: profile.host.clone(),
            port: profile.port,
            username: profile.username.clone(),
        }),
        // The current Windows identity has none: only an account's is saved.
        DraftProfile::WinRm(profile) => winrm::password_endpoint(profile),
        // The browser asks a web console's password itself: none is saved.
        DraftProfile::Telnet(_)
        | DraftProfile::Local(_)
        | DraftProfile::Citrix(_)
        | DraftProfile::Web(_) => None,
    }
}
