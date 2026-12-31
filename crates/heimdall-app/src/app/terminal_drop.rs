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

//! Files dropped on an SSH shell, uploaded to its server by SFTP after one confirmation, as
//! the C# terminal takes them. Nothing is typed into the shell.
//!
//! The folder is the one the shell last reported (OSC 7), when it can be shown exactly as it
//! is used; else the folder of the SFTP pane beside the shell; else the account's own. It is
//! frozen when the question is asked, and the question always shows it: what a terminal
//! prints can forge a report.
//!
//! The files go by the SFTP pane of the same server in the shell's split, or by a Files tab
//! opened for them, which stays. The profile must still name the server the shell is on. A
//! lock drops what is asked or waited for: nothing is sent once the workspace is locked.

use std::path::PathBuf;

use heimdall_core::profile::{SshProfile, display_address};
use heimdall_files::RemotePath;

use super::{App, Dialog, Effect, FilesMessage, Message, Notice, Phase, Tab, TabProfile};
use crate::driver::Purpose;
use crate::ids::TabId;
use crate::text::visible_text;

/// The longest reported folder used.
const MAX_REPORTED_FOLDER_BYTES: usize = 4096;
/// The names the question lists before it says there are more, as the C# one.
const NAMES_SHOWN: usize = 3;
/// The account's own folder, as SFTP reads a relative path.
const HOME: &str = ".";
/// How the account's own folder is shown.
const HOME_SHOWN: &str = "~";

/// A drop on a shell, as the question about it shows it and its answer carries it.
#[derive(Clone, PartialEq, Eq)]
pub struct TerminalDrop {
    /// The shell dropped on.
    pub shell: TabId,
    /// What was dropped.
    pub paths: Vec<PathBuf>,
    /// The folder of the server the files go to.
    pub folder: RemotePath,
    /// The first names, safe to show.
    pub names: String,
    /// The folder, safe to show.
    pub folder_shown: String,
    /// The account and server, safe to show.
    pub account: String,
}

impl std::fmt::Debug for TerminalDrop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Neither paths, names nor the folder: none of them goes to a log.
        write!(
            f,
            "TerminalDrop({}, {} items)",
            self.shell.value(),
            self.paths.len()
        )
    }
}

/// An upload waiting for the Files tab opened or found for it to connect.
pub(super) struct PendingUpload {
    shell: TabId,
    pane: TabId,
    paths: Vec<PathBuf>,
    folder: RemotePath,
}

/// `report`, the folder a shell said it is in, when it can be used: an absolute POSIX path
/// with nothing hidden in it, so that what is shown is what is used.
fn reported_folder(report: &str) -> Option<RemotePath> {
    let usable = report.starts_with('/')
        && report.len() <= MAX_REPORTED_FOLDER_BYTES
        && !report.contains('\\')
        && !report.chars().any(char::is_control)
        && !report.split('/').any(|part| part == "." || part == "..")
        && visible_text(report) == report;
    usable.then(|| RemotePath::from(report))
}

/// The first names of `paths`, safe to show.
fn names_shown(paths: &[PathBuf]) -> String {
    let mut names: Vec<String> = paths
        .iter()
        .take(NAMES_SHOWN)
        .filter_map(|path| path.file_name())
        .map(|name| visible_text(&name.to_string_lossy()))
        .collect();
    if paths.len() > NAMES_SHOWN {
        names.push(crate::text::TRUNCATION_MARKER.to_owned());
    }
    names.join(", ")
}

/// Whether `profile` still names the server, the account and the way there of `opened`.
///
/// The way there is compared by the gateway's identifier: a tab does not keep the route it
/// was opened through, so a gateway edited since, its host, port or account, is not seen.
fn same_server(profile: &SshProfile, opened: &SshProfile) -> bool {
    profile.host == opened.host
        && profile.port == opened.port
        && profile.username == opened.username
        && profile.gateway == opened.gateway
}

/// Why the saved profile of a shell cannot send dropped files.
enum Refusal {
    NotSaved,
    NoUser,
    Changed,
}

impl Refusal {
    fn notice(self) -> Notice {
        match self {
            Self::NotSaved => Notice::TerminalDropNoProfile,
            Self::NoUser => Notice::TerminalDropNoUser,
            Self::Changed => Notice::TerminalDropProfileChanged,
        }
    }
}

/// Where the files of a drop go from: the Files tab of the split, or none yet.
struct Route {
    profile: SshProfile,
    pane: Option<TabId>,
}

impl App {
    /// `paths` dropped on the SSH shell `shell`: asks whether to upload them. Nothing behind
    /// a gate, over another dialog, or for a tab that is no connected SSH shell.
    pub(super) fn terminal_dropped(&mut self, shell: TabId, paths: Vec<PathBuf>) {
        if self.is_locked() || self.pin_asked() || self.dialog.is_some() || paths.is_empty() {
            return;
        }
        if self.connected_shell(shell).is_none() {
            return;
        }
        let Some(route) = self.drop_route(shell) else {
            return;
        };
        let reported = self
            .tab(shell)
            .and_then(|tab| tab.working_directory.as_deref())
            .and_then(reported_folder);
        let folder = reported
            .or_else(|| {
                let files = self.tab(route.pane?)?.files.as_deref()?;
                files.client.as_ref()?;
                Some(files.remote.path.clone())
            })
            .unwrap_or_else(|| RemotePath::from(HOME));
        let folder_shown = if folder.as_bytes() == HOME.as_bytes() {
            HOME_SHOWN.to_owned()
        } else {
            visible_text(&folder.display())
        };
        let account = visible_text(&format!(
            "{}@{}",
            route.profile.username.as_deref().unwrap_or_default(),
            display_address(&route.profile.host, route.profile.port)
        ));
        self.dialog = Some(Dialog::ConfirmTerminalDrop(Box::new(TerminalDrop {
            shell,
            names: names_shown(&paths),
            paths,
            folder,
            folder_shown,
            account,
        })));
    }

    /// The upload the user agreed to, everything checked again: said cancelled when the
    /// shell went meanwhile, and nothing at all behind the lock.
    pub(super) fn terminal_upload(&mut self, upload: TerminalDrop) -> Vec<Effect> {
        if self.is_locked() {
            self.tell(Notice::TerminalDropLocked);
            return Vec::new();
        }
        if self.connected_shell(upload.shell).is_none() {
            self.tell(Notice::TerminalDropLost);
            return Vec::new();
        }
        let Some(route) = self.drop_route(upload.shell) else {
            return Vec::new();
        };
        let (pane, effects) = match route.pane {
            Some(pane) => {
                let connected = self.tab(pane).is_some_and(|tab| {
                    tab.phase == Phase::Connected
                        && tab
                            .files
                            .as_ref()
                            .is_some_and(|files| files.client.is_some())
                });
                // A Files tab outside the shell's split is shown, as a new one would be.
                let shown = if self.host_of(pane) == self.host_of(upload.shell) {
                    Vec::new()
                } else {
                    self.select_tab(pane)
                };
                if connected {
                    let mut effects = shown;
                    effects.extend(self.upload_paths_into(pane, &upload.paths, &upload.folder));
                    return effects;
                }
                (pane, shown)
            }
            None => self.open_ssh_tab(route.profile, Purpose::Files),
        };
        self.terminal_uploads.push(PendingUpload {
            shell: upload.shell,
            pane,
            paths: upload.paths,
            folder: upload.folder,
        });
        effects
    }

    /// Whether uploading for `shell` needs a connection of its own.
    pub(super) fn terminal_drop_connects(&self, shell: TabId) -> bool {
        self.connected_shell(shell).is_some() && self.drop_pane(shell).is_none()
    }

    /// The profile `shell` was opened from, while it is a connected SSH shell.
    fn connected_shell(&self, shell: TabId) -> Option<&SshProfile> {
        let tab = self
            .tab(shell)
            .filter(|tab| tab.purpose == Purpose::Shell && tab.phase == Phase::Connected)?;
        match &tab.profile {
            TabProfile::Ssh(profile) => Some(profile),
            _ => None,
        }
    }

    /// The Files tab of the shell's own profile a drop goes by, connected or on its way: the
    /// SFTP pane of its split, else any one opened on the same server.
    fn drop_pane(&self, shell: TabId) -> Option<TabId> {
        let opened = self.connected_shell(shell)?;
        // The profile `tab` was opened from, when it is a Files tab of the shell's one.
        let serving = |tab: &Tab| match &tab.profile {
            TabProfile::Ssh(profile)
                if profile.id == opened.id
                    && tab.purpose == Purpose::Files
                    && !matches!(tab.phase, Phase::Closed { .. } | Phase::Failed(_))
                    && tab.files.as_ref().is_some_and(|files| !files.local_only) =>
            {
                Some(same_server(profile, opened))
            }
            _ => None,
        };
        self.panes_of(self.host_of(shell)?)
            .into_iter()
            .find(|pane| self.tab(*pane).and_then(serving).is_some())
            .or_else(|| {
                let same = self.tabs.iter().find(|tab| serving(tab) == Some(true))?;
                Some(same.id)
            })
    }

    /// The saved profile the files of a drop on `shell` are sent with, or why there is none:
    /// not saved, without an account, or naming another server than the shell, or the pane
    /// beside it, is on.
    fn drop_profile(&self, shell: TabId, pane: Option<TabId>) -> Result<SshProfile, Refusal> {
        let opened = self.connected_shell(shell);
        let saved = opened.and_then(|opened| {
            self.profiles()
                .iter()
                .find(|profile| profile.id == opened.id)
        });
        let (Some(opened), Some(saved)) = (opened, saved) else {
            return Err(Refusal::NotSaved);
        };
        if saved
            .username
            .as_deref()
            .is_none_or(|user| user.trim().is_empty())
        {
            return Err(Refusal::NoUser);
        }
        let other_pane = pane.and_then(|pane| self.tab(pane)).is_some_and(
            |tab| matches!(&tab.profile, TabProfile::Ssh(used) if !same_server(saved, used)),
        );
        if other_pane || !same_server(saved, opened) {
            return Err(Refusal::Changed);
        }
        Ok(saved.clone())
    }

    /// How the files of a drop on `shell` get to its server, or why they cannot, said.
    fn drop_route(&mut self, shell: TabId) -> Option<Route> {
        let pane = self.drop_pane(shell);
        let profile = match self.drop_profile(shell, pane) {
            Ok(profile) => profile,
            Err(refusal) => {
                self.tell(refusal.notice());
                return None;
            }
        };
        if !self.settings.sftp_browser.enabled {
            self.tell(Notice::SftpBrowserDisabled);
            return None;
        }
        Some(Route { profile, pane })
    }

    /// The uploads that waited for `pane`, now connected, started.
    pub(super) fn take_terminal_uploads(&mut self, pane: TabId) -> Vec<Effect> {
        let (ready, waiting) = std::mem::take(&mut self.terminal_uploads)
            .into_iter()
            .partition::<Vec<_>, _>(|upload| upload.pane == pane);
        self.terminal_uploads = waiting;
        if self.is_locked() {
            return Vec::new();
        }
        ready
            .into_iter()
            .flat_map(|upload| self.upload_paths_into(pane, &upload.paths, &upload.folder))
            .collect()
    }

    /// Gives up the uploads that waited for `pane`, whose failure is said already.
    pub(super) fn forget_terminal_uploads(&mut self, pane: TabId) {
        self.terminal_uploads.retain(|upload| upload.pane != pane);
    }

    /// Gives up the uploads whose Files tab failed, ended or was closed before it connected.
    pub(super) fn prune_terminal_uploads(&mut self) {
        if self.terminal_uploads.is_empty() {
            return;
        }
        let mut given_up = None;
        let mut waiting = std::mem::take(&mut self.terminal_uploads);
        waiting.retain(|upload| {
            let notice = match self.tab(upload.pane).map(|tab| &tab.phase) {
                Some(Phase::Failed(_) | Phase::Closed { .. }) => Notice::TerminalDropConnectFailed,
                None if self.connected_shell(upload.shell).is_some() => {
                    Notice::TerminalDropTabClosed
                }
                None => Notice::TerminalDropLost,
                Some(_) => return true,
            };
            given_up = Some(notice);
            false
        });
        self.terminal_uploads = waiting;
        if let Some(notice) = given_up {
            self.tell(notice);
        }
    }

    /// The workspace locks: what a drop asks or waits for is given up, never sent, and said.
    pub(super) fn cancel_terminal_drops(&mut self) {
        let asked = matches!(self.dialog, Some(Dialog::ConfirmTerminalDrop(_)));
        if asked {
            self.dialog = None;
        }
        let held = self.drop_held_uploads();
        let waiting = !self.terminal_uploads.is_empty();
        self.terminal_uploads.clear();
        if asked || held || waiting {
            self.tell(Notice::TerminalDropLocked);
        }
    }
}

/// The message that confirms `upload`: its own, so that it can wait for Windows Hello.
pub(super) fn confirmed(upload: Box<TerminalDrop>) -> Message {
    Message::Files(FilesMessage::TerminalUpload(upload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_folder_shown_as_it_is_used_is_taken_from_the_shell() {
        for usable in ["/", "/home/admin", "/srv/my files", "/tmp/été"] {
            assert_eq!(
                reported_folder(usable),
                Some(RemotePath::from(usable)),
                "{usable}"
            );
        }
        let long = format!("/{}", "a".repeat(MAX_REPORTED_FOLDER_BYTES));
        for refused in [
            "",
            "home/admin",
            "~/x",
            "C:\\x",
            "/a\\b",
            "/a\nb",
            "/a/../b",
            "/a/./b",
            "/..",
            "/a\u{202e}b",
            "/a\u{200b}b",
            long.as_str(),
        ] {
            assert_eq!(reported_folder(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn three_names_are_listed_then_said_there_are_more() {
        let paths = |count: usize| {
            (0..count)
                .map(|n| PathBuf::from(format!("f{n}")))
                .collect::<Vec<_>>()
        };
        assert_eq!(names_shown(&paths(2)), "f0, f1");
        assert_eq!(names_shown(&paths(5)), "f0, f1, f2, ...");
    }
}
