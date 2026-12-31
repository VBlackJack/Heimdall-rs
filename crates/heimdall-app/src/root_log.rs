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

//! What a Files pane did as root, behind its "root" badge: how many operations and folder
//! listings, and the latest operations. Kept in memory with the pane only, never written
//! anywhere; a password sudo wants or refuses runs nothing, and is not counted.

use std::collections::VecDeque;
use std::time::SystemTime;

use heimdall_files::{RemotePath, display_bytes};

use crate::files::FilesError;
use crate::text::visible_text;

/// How many of the latest operations are kept.
pub const ROOT_OPERATIONS_KEPT: usize = 50;

/// What was done as root; a folder listing is counted apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootAction {
    /// A file opened for editing.
    Open,
    /// An edited file saved.
    Save,
    /// Permissions changed.
    Permissions,
    /// An entry deleted.
    Delete,
}

/// One operation done as root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootOperation {
    /// What was done.
    pub action: RootAction,
    /// On which path of the server, every hidden character written out.
    pub path: String,
    /// Whether it went through.
    pub succeeded: bool,
    /// When it ended.
    pub at: SystemTime,
}

/// What a pane did as root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootLog {
    operations: usize,
    failed: usize,
    listings: usize,
    last_listing: Option<String>,
    latest: VecDeque<RootOperation>,
    /// The list is shown in the pane.
    pub shown: bool,
}

/// `path` as the list shows it: nothing in it can hide, or pass for another line.
fn shown_path(path: &RemotePath) -> String {
    visible_text(&display_bytes(path.as_bytes()))
}

impl RootLog {
    /// `action` on `path` ran as root, ending with `error` when it failed.
    pub fn record(&mut self, action: RootAction, path: &RemotePath, error: Option<&FilesError>) {
        if error.is_some_and(FilesError::is_sudo_password) {
            return;
        }
        self.operations += 1;
        self.failed += usize::from(error.is_some());
        if self.latest.len() == ROOT_OPERATIONS_KEPT {
            self.latest.pop_front();
        }
        self.latest.push_back(RootOperation {
            action,
            path: shown_path(path),
            succeeded: error.is_none(),
            at: SystemTime::now(),
        });
    }

    /// The folder `path` was listed as root, ending with `error` when it failed.
    pub fn listed(&mut self, path: &RemotePath, error: Option<&FilesError>) {
        if error.is_some_and(FilesError::is_sudo_password) {
            return;
        }
        self.listings += 1;
        self.last_listing = Some(shown_path(path));
    }

    /// Whether nothing was done as root: the pane then shows no badge.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.operations == 0 && self.listings == 0
    }

    /// How many operations ran as root, those no longer kept included.
    #[must_use]
    pub fn operations(&self) -> usize {
        self.operations
    }

    /// How many of them failed.
    #[must_use]
    pub fn failed(&self) -> usize {
        self.failed
    }

    /// How many folder listings ran as root.
    #[must_use]
    pub fn listings(&self) -> usize {
        self.listings
    }

    /// The folder last listed as root.
    #[must_use]
    pub fn last_listing(&self) -> Option<&str> {
        self.last_listing.as_deref()
    }

    /// The latest operations, the newest first.
    pub fn latest(&self) -> impl Iterator<Item = &RootOperation> {
        self.latest.iter().rev()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_counts_keeps_the_latest_and_leaves_password_refusals_out() {
        let mut log = RootLog::default();
        assert!(log.is_empty());
        for error in [
            FilesError::SudoPasswordNeeded,
            FilesError::SudoPasswordRejected,
        ] {
            log.record(RootAction::Delete, &RemotePath::from("/a"), Some(&error));
            log.listed(&RemotePath::from("/a"), Some(&error));
        }
        assert!(log.is_empty(), "nothing ran");

        log.listed(&RemotePath::from("/srv"), None);
        assert!(!log.is_empty());
        assert_eq!((log.operations(), log.listings()), (0, 1));
        assert_eq!(log.last_listing(), Some("/srv"));

        for n in 0..ROOT_OPERATIONS_KEPT + 2 {
            let failure = (n == 0).then_some(FilesError::SudoFailed);
            let path = RemotePath::from(format!("/srv/{n}").as_str());
            log.record(RootAction::Save, &path, failure.as_ref());
        }
        assert_eq!(log.operations(), ROOT_OPERATIONS_KEPT + 2);
        assert_eq!(log.failed(), 1, "counted past the operations kept");
        assert_eq!(log.latest().count(), ROOT_OPERATIONS_KEPT);
        let paths: Vec<&str> = log.latest().map(|done| done.path.as_str()).collect();
        assert_eq!(paths.first(), Some(&"/srv/51"), "the newest first");
        assert_eq!(paths.last(), Some(&"/srv/2"));
    }

    #[test]
    fn a_hostile_file_name_is_written_out() {
        let mut log = RootLog::default();
        let path = RemotePath::from("/srv/a\u{202E}b\nc");
        log.record(RootAction::Delete, &path, None);
        log.listed(&path, None);
        let written = r"/srv/a\u{202E}b\u{000A}c";
        assert_eq!(
            log.latest().next().map(|done| done.path.as_str()),
            Some(written)
        );
        assert_eq!(log.last_listing(), Some(written));
    }
}
