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

//! Reconnecting a tab, as the C# Heimdall's Reconnect does: a failed or ended session opens
//! again in its place, from its profile as it is now saved, so a profile fixed after a
//! failure is the one used. And the way past a changed SSH key: the recorded key is
//! forgotten, then the new one is asked about as on a first connection.

use heimdall_core::profile::ProfileId;
use heimdall_ssh::KnownHosts;

use super::tree::ProfileKind;
use super::{App, Effect, Message, Phase, Tab, TabProfile};
use crate::driver::Purpose;
use crate::error::UiError;
use crate::ids::TabId;
use crate::local_driver::LocalShell;

/// How a tab opens again.
#[derive(Debug, Clone)]
pub(super) enum Reopen {
    /// From its saved profile, as it is when reopened.
    Profile(ProfileId),
    /// The same local shell again: one started from the sidebar, with no profile.
    Shell(LocalShell),
    /// A script run from the local file browser, by its interpreter as first agreed: asked
    /// again before each run, never run again as it is.
    Script(Box<LocalShell>),
    /// The same session saved nowhere, as "Connect as..." opened it, for its purpose; the
    /// shared session it was opened from, when it was one, which the session snapshot keeps
    /// to open it again at the next start.
    Transient(Box<TabProfile>, Purpose, Option<ProfileId>),
    /// Nothing: the file browser docked beside a local shell is no session, and opens
    /// with the shell's start.
    LocalBrowser,
    /// Nothing: a tool's tab is no session, and the C# restores no tool
    /// (`SessionSnapshotProjection.cs:44`).
    Tool,
}

impl Reopen {
    /// How a tab showing `profile` opens again, before its opener says more.
    pub(super) fn of(profile: &TabProfile) -> Self {
        match profile {
            TabProfile::Ssh(profile) => Self::Profile(profile.id.clone()),
            TabProfile::Rdp(profile) => Self::Profile(profile.id.clone()),
            TabProfile::Telnet(profile) => Self::Profile(profile.id.clone()),
            TabProfile::Vnc(profile) => Self::Profile(profile.id.clone()),
            TabProfile::Ftp(profile) => Self::Profile(profile.id.clone()),
            TabProfile::Local(shell) => Self::Shell(shell.clone()),
            TabProfile::WinRm(profile) => Self::Profile(profile.id.clone()),
            TabProfile::Citrix(profile) => Self::Profile(profile.id.clone()),
            TabProfile::Tool(_) => Self::Tool,
        }
    }
}

impl Tab {
    /// The saved profile it opened, when it opened one: not a local shell started from the
    /// sidebar, nor a session "Connect as..." opened.
    pub(super) fn saved_profile(&self) -> Option<&ProfileId> {
        match &self.reopen {
            Reopen::Profile(id) => Some(id),
            Reopen::Shell(_)
            | Reopen::Script(_)
            | Reopen::Transient(..)
            | Reopen::LocalBrowser
            | Reopen::Tool => None,
        }
    }
}

/// Where the keyboard goes once a tab is opened again in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyboardAfter {
    /// To the reopened tab.
    Reopened,
    /// It stays with this pane, or with none: the tab is detached to a window of its own.
    Kept(Option<TabId>),
}

impl App {
    /// Whether `tab` offers Reconnect on its card: its session failed or ended, and what it
    /// ran can run again, its profile still saved.
    #[must_use]
    pub fn can_reconnect(&self, tab: &Tab) -> bool {
        matches!(tab.phase, Phase::Failed(_) | Phase::Closed { .. }) && self.can_reopen(tab)
    }

    /// Whether the tab's menu offers Reconnect: as the C# Heimdall's, a live session too,
    /// once it is past connecting.
    #[must_use]
    pub fn can_restart(&self, tab: &Tab) -> bool {
        matches!(
            tab.phase,
            Phase::Connected | Phase::Failed(_) | Phase::Closed { .. }
        ) && self.can_reopen(tab)
    }

    /// Opens the session of `tab_id` again, in its place, under the name the user gave it;
    /// the old session is stopped. When nothing opens (a local command waiting for
    /// approval), the tab stays as it was; a script is asked about again, and takes the
    /// tab's place once agreed.
    pub(super) fn reconnect_tab(&mut self, tab_id: TabId) -> Vec<Effect> {
        let Some(index) = self.tabs.iter().position(|tab| tab.id == tab_id) else {
            return Vec::new();
        };
        if !self.can_restart(&self.tabs[index]) {
            return Vec::new();
        }
        let (reopen, purpose) = (self.tabs[index].reopen.clone(), self.tabs[index].purpose);
        if let Reopen::Script(shell) = reopen {
            self.ask_script(*shell, Some(tab_id));
            return Vec::new();
        }
        let forced = self.tabs[index].rdp_mode_override;
        let keyboard = self.keyboard_kept(tab_id);
        let before = self.tabs.len();
        self.replacing = true;
        // The tab that replaces this one is shown in the room this one had, so a desktop
        // connects at it and has nothing to resize (issue 509).
        let window_area = self.desktop_area;
        self.desktop_area = self.tabs[index].desktop_area.or(window_area);
        let effects = match (reopen, forced) {
            // The mode "Connect with" chose travels with the reconnect, as the C#
            // `RestoreServerAsync(serverId, ..., tab.RdpModeOverride)`
            // (`SessionCoordinator.cs:1474-1481`): else the profile's External mode would
            // open Remote Desktop Connection in place of the tab.
            (Reopen::Profile(id), Some(mode)) => self.update(Message::OpenRdpWith { id, mode }),
            (reopen, _) => self.open_again(reopen, purpose),
        };
        self.desktop_area = window_area;
        self.replacing = false;
        self.take_place(index, before, keyboard);
        effects
    }

    /// Where the keyboard goes when tab `tab_id` is opened again: it stays with the pane
    /// that has it now, read before the new tab takes it, when the tab is detached to a
    /// window of its own, which it stays in; else to the reopened tab.
    pub(super) fn keyboard_kept(&self, tab_id: TabId) -> KeyboardAfter {
        if self.is_floating(tab_id) {
            KeyboardAfter::Kept(self.active)
        } else {
            KeyboardAfter::Reopened
        }
    }

    /// Puts the tab opened last, when one opened since there were `count` tabs, in the
    /// place of tab `index`, which is stopped: its title, its pin, its split and what it
    /// showed go with it. The keyboard goes where `keyboard` says, as
    /// [`App::keyboard_kept`] reads it.
    pub(super) fn take_place(&mut self, index: usize, count: usize, keyboard: KeyboardAfter) {
        if self.tabs.len() > count
            && index < count
            && let Some(reopened) = self.tabs.pop()
        {
            let tab_id = self.tabs[index].id;
            let mut old = std::mem::replace(&mut self.tabs[index], reopened);
            let reopened = self.tabs[index].id;
            self.tabs[index].custom_title = old.custom_title.take();
            // Its place on the strip, pinned, and in a split: the host's split goes with it,
            // a docked pane stays docked, as the C# `ReconnectPaneAsync`.
            self.tabs[index].pinned = old.pinned;
            self.tabs[index].layout = old.layout.take();
            self.repoint_pane(tab_id, reopened);
            let same_account = same_account(&old.profile, &self.tabs[index].profile);
            // A local file browser the user closed stays closed.
            self.tabs[index].local_browser_closed = old.local_browser_closed;
            // A health panel shown stays shown, asked again once connected.
            self.tabs[index].health.shown = old.health.shown;
            self.tabs[index].tunnels_panel = old.tunnels_panel;
            // Files open in an external editor go on being watched: their saves are sent
            // once the new connection is up.
            if let (Some(files), Some(before)) = (
                self.tabs[index].files.as_deref_mut(),
                old.files.as_deref_mut(),
            ) {
                files.edits = std::mem::take(&mut before.edits);
                // What it did as root stays said, of the same account on the same server
                // only: the profile may have been edited since.
                if same_account {
                    files.root_log = std::mem::take(&mut before.root_log);
                }
                // The server's files alone, when they were.
                files.show_local(!before.local_hidden);
                // The transfers listed stay, those cut short stopped: Retry runs them on
                // the new connection.
                files.transfers = before.hand_over_transfers();
                // As the text in the integrated editor: saved once connected again.
                files.editor = before.editor.take();
            }
            // A recording of the old session is kept, as when its tab closes.
            if let Some(recorder) = old.cast.take() {
                let name = old.display_title().to_owned();
                self.keep_cast(recorder, name);
            }
            old.stop();
            self.active = match keyboard {
                KeyboardAfter::Reopened => Some(reopened),
                KeyboardAfter::Kept(pane) => pane,
            };
            self.sync_focus();
        }
    }

    /// Opens saved profile `id` with its own protocol; an SSH profile for `purpose`, a shell
    /// or its files.
    pub(super) fn open_saved(&mut self, id: &ProfileId, purpose: Purpose) -> Vec<Effect> {
        let Some(profile) = self.profile_summary(id) else {
            return Vec::new();
        };
        self.update(open_message(profile.id, profile.kind, purpose))
    }

    /// Opens what `reopen` names again, in a new tab, the last, which opens again the same
    /// way; a saved profile for `purpose`.
    pub(super) fn open_again(&mut self, reopen: Reopen, purpose: Purpose) -> Vec<Effect> {
        match reopen {
            Reopen::Profile(id) => self.open_saved(&id, purpose),
            Reopen::Shell(shell) => self.open_local(shell),
            Reopen::Script(shell) => {
                self.ask_script(*shell, None);
                Vec::new()
            }
            Reopen::LocalBrowser | Reopen::Tool => Vec::new(),
            Reopen::Transient(profile, purpose, shared) => {
                let before = self.tabs.len();
                let effects = self.open_transient(TabProfile::clone(&profile), purpose);
                // None opened past the session limit: the last tab is another's.
                if self.tabs.len() > before {
                    self.reopened_by(Reopen::Transient(profile, purpose, shared));
                }
                effects
            }
        }
    }

    /// Records how the tab just opened (the last one) opens again.
    pub(super) fn reopened_by(&mut self, reopen: Reopen) {
        if let Some(tab) = self.tabs.last_mut() {
            tab.reopen = reopen;
        }
    }

    /// The way past a changed key, as the C# Heimdall's "Accept new key": the key recorded
    /// for the server that presented another is forgotten, and the tab connects again, which
    /// asks about the new key with its fingerprint before trusting it. For an RDP, FTPS or
    /// VNC server's own certificate, its record is forgotten the same way, and so is a
    /// trusted certificate no longer valid, for its replacement to be trusted.
    pub(super) fn forget_server(&mut self, tab_id: TabId) -> Vec<Effect> {
        let Some(tab) = self.tab(tab_id) else {
            return Vec::new();
        };
        let target = match &tab.phase {
            Phase::Failed(UiError::HostKeyChanged { target, .. }) => target.clone(),
            Phase::Failed(UiError::PinnedCertificateInvalid { .. }) => None,
            _ => return Vec::new(),
        };
        let Some(server) = target else {
            return self.forget_rdp_certificate(tab_id);
        };
        // An SSH key: the tab's own server's, or a gateway's on the way, in the one file.
        let forgotten = KnownHosts::new(&self.config.known_hosts).forget(&server.host, server.port);
        if let Err(error) = forgotten {
            if let Some(tab) = self.tab_mut(tab_id) {
                tab.phase = Phase::Failed(UiError::from(&error));
            }
            return Vec::new();
        }
        match self.tab(tab_id).map(|tab| &tab.profile) {
            // An RDP server reached through a gateway: its connection starts again.
            Some(TabProfile::Rdp(_)) => self.reconnect_rdp(tab_id, None),
            _ => self.reconnect_tab(tab_id),
        }
    }
}

/// The message that opens saved profile `id` of `kind` with its own protocol; an SSH
/// profile for `purpose`, a shell or its files.
pub(super) fn open_message(id: ProfileId, kind: ProfileKind, purpose: Purpose) -> Message {
    match kind {
        // An SFTP profile opens its files, as the C# one.
        ProfileKind::Ssh if purpose == Purpose::Files => Message::OpenFiles(id),
        ProfileKind::Sftp => Message::OpenFiles(id),
        ProfileKind::Ssh => Message::OpenProfile(id),
        ProfileKind::Rdp => Message::OpenRdp(id),
        ProfileKind::Telnet => Message::OpenTelnet(id),
        ProfileKind::Vnc => Message::OpenVnc(id),
        ProfileKind::Ftp => Message::OpenFtp(id),
        ProfileKind::Local => Message::OpenLocalProfile(id),
        ProfileKind::WinRm => Message::OpenWinRm(id),
        ProfileKind::Citrix => Message::OpenCitrix(id),
        ProfileKind::Web => Message::OpenWeb(id),
        ProfileKind::Tool => Message::Tools(super::ToolsMessage::OpenEntry(id)),
    }
}

/// Whether `old` and `new` are SSH sessions of one account on one server, reached the same
/// way: the same address through another gateway may be another machine.
fn same_account(old: &TabProfile, new: &TabProfile) -> bool {
    matches!(
        (old, new),
        (TabProfile::Ssh(old), TabProfile::Ssh(new))
            if old.host.eq_ignore_ascii_case(&new.host)
                && old.port == new.port
                && old.username == new.username
                && old.gateway == new.gateway
    )
}

#[cfg(test)]
mod tests {
    use heimdall_core::profile::SshProfile;

    use super::*;

    #[test]
    fn only_the_same_account_on_the_same_server_is_the_same() {
        let profile = SshProfile {
            certificate_path: None,
            id: ProfileId::new("a"),
            name: "server a".to_owned(),
            group: None,
            host: "a.lab".to_owned(),
            port: 22,
            username: Some("admin".to_owned()),
            key_path: None,
            gateway: None,
            local_tunnel_port: None,
            vault_entry: None,
            local_forwards: Vec::new(),
            forwards: heimdall_core::profile::Forwards::default(),
            post_connect: heimdall_core::post_connect::PostConnect::default(),
            forward_agent: false,
            compression: false,
            sftp: false,
            legacy_algorithms: false,
            session_logging: None,
            ssh_mode: heimdall_core::profile::SshMode::Embedded,
            x11_forwarding: false,
            remote_os: heimdall_core::profile::RemoteOs::Auto,
            proxy: heimdall_core::proxy::ProxySettings::default(),
        };
        let same = |change: fn(&mut SshProfile)| {
            let mut edited = profile.clone();
            change(&mut edited);
            same_account(&TabProfile::Ssh(profile.clone()), &TabProfile::Ssh(edited))
        };
        assert!(same(|p| p.name = "renamed".to_owned()));
        assert!(same(|p| p.host = "A.LAB".to_owned()));
        assert!(!same(|p| p.host = "b.lab".to_owned()));
        assert!(!same(|p| p.port = 2222));
        assert!(!same(|p| p.username = Some("root".to_owned())));
        assert!(!same(|p| p.gateway = Some(ProfileId::new("gw"))));
    }
}
