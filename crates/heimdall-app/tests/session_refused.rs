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

//! A server allowing no more sessions on a connection: sudo says so, nothing ran as root,
//! and a save waits.

#[path = "../../heimdall-ssh/tests/common/mod.rs"]
mod ssh;

use std::path::Path;
use std::sync::Arc;

use heimdall_app::external_edit::{EditCheck, EditSession, check_edit, hash};
use heimdall_app::files::FilesError;
use heimdall_app::root_log::{RootAction, RootLog};
use heimdall_app::sudo_edit::sudo_replace;
use heimdall_files::privileged::Sudo;
use heimdall_files::{FtpClient, FtpSecurity, FtpTarget, RemotePath, RemoteSession};
use heimdall_ssh::{Connection, establish};
use tokio_util::sync::CancellationToken;

/// A connection whose first command is refused its channel.
async fn refusing(dir: &Path) -> (ssh::TestServer, Connection) {
    let server = ssh::start(ssh::Spec {
        sessions: ssh::Sessions::Refused(1),
        ..ssh::Spec::default()
    })
    .await;
    let options = ssh::options_trusting(dir, server.port, "host-ed25519");
    let prompter = Arc::new(ssh::ScriptedPrompter::passwords(&[ssh::PASSWORD]));
    let connection = tokio::time::timeout(
        ssh::STEP_TIMEOUT,
        establish(
            &ssh::profile(server.port, None),
            &options,
            prompter,
            CancellationToken::new(),
        ),
    )
    .await
    .expect("in time")
    .expect("connected");
    (server, connection)
}

#[tokio::test]
async fn a_sudo_save_refused_a_session_waits_for_the_next_look() {
    let dir = tempfile::tempdir().expect("dir");
    let (_server, shell) = refusing(dir.path()).await;
    let path = RemotePath::from("/etc/motd");
    let refused = tokio::time::timeout(
        ssh::STEP_TIMEOUT,
        sudo_replace(&shell, &path, b"new", &hash(b"old"), None, Sudo::System),
    )
    .await
    .expect("in time");
    assert_eq!(refused, Err(FilesError::SessionRefused));
    assert!(FilesError::SessionRefused.stops_sudo());

    let mut log = RootLog::default();
    log.record(RootAction::Save, &path, Some(&FilesError::SessionRefused));
    log.listed(&path, Some(&FilesError::SessionRefused));
    assert!(log.is_empty());
}

#[tokio::test]
async fn a_privileged_edits_save_refused_once_is_sent_to_the_server_at_a_later_look() {
    let dir = tempfile::tempdir().expect("dir");
    let (server, shell) = refusing(dir.path()).await;
    let local = dir.path().join("motd");
    std::fs::write(&local, b"new").expect("copy");
    let modified = std::fs::metadata(&local)
        .and_then(|found| found.modified())
        .expect("time");
    // Only the shell is used by a privileged save: the file session is never asked.
    let root = tempfile::tempdir().expect("root");
    let port = heimdall_test_ftp::serve(root.path(), None).await;
    let client = RemoteSession::Ftp(
        FtpClient::connect(&FtpTarget {
            host: "127.0.0.1".to_owned(),
            port,
            username: None,
            password: String::new(),
            passive: true,
            security: FtpSecurity::Plain,
            timeout: ssh::STEP_TIMEOUT,
        })
        .await
        .expect("connected"),
    );
    let edit = EditSession {
        remote: RemotePath::from("/etc/motd"),
        name: "motd".to_owned(),
        local,
        sent: hash(b"old"),
        fingerprint: heimdall_files::Fingerprint {
            size: None,
            modified: None,
            permissions: None,
            uid_gid: None,
        },
        seen: None,
        candidate: Some(modified),
        refused: None,
        privileged: true,
    };
    let look = || check_edit(&client, &edit, Some((&shell, None)));
    let first = tokio::time::timeout(ssh::STEP_TIMEOUT, look())
        .await
        .expect("in time");
    assert_eq!(first, EditCheck::Failed(FilesError::SessionRefused));
    tokio::time::timeout(ssh::STEP_TIMEOUT, look())
        .await
        .expect("in time");
    assert_eq!(server.observed.lock().expect("observed").commands.len(), 1);
}
