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

//! A Files tab's sudo mode, as the C# "sudo" toggle: turned on and off by the user only,
//! over SSH only; while on, the server's folders are listed as root, the password sudo asks
//! for asked once for the tab and forgotten when the mode is turned off.

use heimdall_files::{RemotePath, RemoteSession};

use super::files_edit::{SudoAction, is_password_error};
use super::{App, Effect, Notice};
use crate::files::{FilesError, FilesPane, ListingRequest, RemoteListing, Side};
use crate::ids::TabId;
use crate::root_log::RootAction;

/// The listing of the server's folder `path` in `tab`: as root while its sudo mode is on,
/// with the password sudo took for the tab. It is the server pane's latest: any other one on
/// its way is not shown. Over FTP, whose one control connection lists one folder at a time,
/// it starts now when none is on its way, else waits for that one's answer in place of any
/// other waiting; over SFTP and as root it starts at once, a slow listing holding up nothing.
pub(super) fn remote_listing(
    files: &mut FilesPane,
    tab: TabId,
    client: RemoteSession,
    path: RemotePath,
) -> Vec<Effect> {
    let request = files.remote.ask_listing();
    let one_at_a_time = matches!(client, RemoteSession::Ftp(_));
    let listing = match files.shell.clone().filter(|_| files.sudo_mode) {
        Some(shell) => Effect::SudoListRemote {
            tab,
            shell,
            path,
            password: files.sudo_password.clone(),
            request,
        },
        None => Effect::ListRemote {
            tab,
            client,
            path,
            request,
        },
    };
    if !one_at_a_time {
        return vec![listing];
    }
    files
        .remote_listings
        .ask(request, listing)
        .into_iter()
        .collect()
}

impl App {
    /// The "sudo" toggle: the server pane's sudo mode turned on, its folder listed again as
    /// root; or off. Never offered without an SSH connection: an FTP tab has none.
    pub(super) fn toggle_sudo(&mut self, tab: TabId) -> Vec<Effect> {
        let Some(files) = self.files_mut(tab) else {
            return Vec::new();
        };
        if files.shell.is_none() || files.client.is_none() {
            return Vec::new();
        }
        if files.sudo_mode {
            return self.sudo_mode_off(tab);
        }
        files.sudo_mode = true;
        self.tell(Notice::FilesSudoMode(true));
        self.list(tab, Side::Remote)
    }

    /// The sudo mode turned off: the password sudo took for the tab forgotten, its bytes
    /// wiped, and the folder listed again as the account.
    pub(super) fn sudo_mode_off(&mut self, tab: TabId) -> Vec<Effect> {
        let Some(files) = self.files_mut(tab).filter(|files| files.sudo_mode) else {
            return Vec::new();
        };
        files.sudo_mode = false;
        files.sudo_password = None;
        self.tell(Notice::FilesSudoMode(false));
        self.list(tab, Side::Remote)
    }

    /// A folder listed as root arrived: shown as any listing; sudo wanting a password asks
    /// for it, once for the tab. Arriving after the sudo mode was turned off, it is not
    /// shown: the listing as the account is on its way.
    pub(super) fn sudo_listed(
        &mut self,
        tab: TabId,
        request: ListingRequest,
        path: RemotePath,
        result: Result<RemoteListing, FilesError>,
    ) -> Vec<Effect> {
        let Some(files) = self.files_mut(tab) else {
            return Vec::new();
        };
        // It ran as root, shown or not.
        files.root_log.listed(&path, result.as_ref().err());
        // Asked for before another one, or given up with Escape: nothing is shown or asked.
        if !files.sudo_mode || !files.remote.awaits(request) {
            return Vec::new();
        }
        match result {
            Err(error) if is_password_error(&error) => {
                // Failed as any listing: the folder named is the one whose entries are
                // shown while the password is asked.
                files.remote.listing_failed();
                let name = crate::text::server_text(&path.display());
                self.sudo_refused(tab, name, SudoAction::List(path), error);
                Vec::new()
            }
            result => self.remote_listed(tab, request, result),
        }
    }

    /// A change of permissions or a delete of `tab`'s run ran as root.
    pub(super) fn ran_as_root(
        &mut self,
        tab: TabId,
        action: RootAction,
        path: &RemotePath,
        result: &Result<(), FilesError>,
    ) -> Vec<Effect> {
        if let Some(files) = self.files_mut(tab) {
            files.root_log.record(action, path, result.as_ref().err());
        }
        Vec::new()
    }

    /// The "root" badge: the list of what ran as root shown in the pane, or hidden.
    pub(super) fn toggle_root_log(&mut self, tab: TabId) -> Vec<Effect> {
        if let Some(files) = self.files_mut(tab) {
            files.root_log.shown = !files.root_log.shown;
        }
        Vec::new()
    }

    /// Lists `path` as root again, now the password is kept.
    pub(super) fn list_as_root(&mut self, tab: TabId, path: RemotePath) -> Vec<Effect> {
        let Some(files) = self.files_mut(tab).filter(|files| files.sudo_mode) else {
            return Vec::new();
        };
        let Some(client) = files.client.clone() else {
            return Vec::new();
        };
        // The folder shown is left for it, as when it was first asked for.
        files.remote.leave();
        remote_listing(files, tab, client, path)
    }
}
