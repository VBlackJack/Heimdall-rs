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

//! What the window hands the core of the integrated editors' unsaved text, so that a lock
//! seals it before the vault closes: through the shell's own handlers (Ctrl+L, the idle
//! tick), never by injecting the hand-over by hand.

use std::path::Path;
use std::sync::Arc;

use heimdall_app::files::{EntryKind, RemoteEntry, Side};
use heimdall_app::integrated_edit::Opened;
use heimdall_app::text_codec::TextEncoding;
use heimdall_app::{
    App, AppConfig, AttemptId, ConnectionEvent, EditorId, Effect, FilesMessage,
    Message as AppMessage, OpenedVault, SettingsMessage, SystemCredentials, TabId, VaultProblem,
    VaultTicket, open_vault,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_files::{Fingerprint, LeftOut, RemoteSession};
use heimdall_sftp::protocol::{Request, Response, SFTP_VERSION};
use heimdall_sftp::{ClientConfig, RemotePath, SftpClient};
use heimdall_ssh::{AgentSource, Secret};
use heimdall_term::GridSize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::{Message, Shell};
use crate::integrated_editor::EditorMessage;

const MASTER: &str = "correct horse battery staple";
const TEXT: &str = "listen 8080;\n";

/// A threshold no real idle time reaches, in minutes: a day.
const NEVER_IDLE_MINUTES: u32 = 24 * 60;

async fn idle_client() -> RemoteSession {
    let (client_end, mut server) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let mut length = [0; 4];
        server.read_exact(&mut length).await.expect("init length");
        let mut body = vec![0; u32::from_be_bytes(length) as usize];
        server.read_exact(&mut body).await.expect("init");
        assert!(matches!(Request::decode(&body), Ok(Request::Init { .. })));
        let version = Response::Version {
            version: SFTP_VERSION,
            extensions: Vec::new(),
        };
        server.write_all(&version.encode()).await.expect("version");
        std::future::pending::<()>().await;
    });
    RemoteSession::Sftp(
        SftpClient::start(client_end, ClientConfig::default())
            .await
            .expect("started"),
    )
}

fn profile() -> SshProfile {
    SshProfile {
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
    }
}

fn copies(dir: &Path) -> std::path::PathBuf {
    dir.join("recovered")
}

fn on_disk(dir: &Path) -> usize {
    std::fs::read_dir(copies(dir)).map_or(0, std::iter::Iterator::count)
}

fn fingerprint() -> Fingerprint {
    Fingerprint {
        size: Some(4),
        modified: Some(1),
        permissions: Some(0o100_644),
        uid_gid: Some((1000, 1000)),
    }
}

/// An application with its vault open under a master password, and `/srv/a.conf` open in the
/// integrated editor of a connected Files tab.
async fn editing(dir: &Path) -> (App, TabId, EditorId) {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([profile()]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    });
    app.set_recovered_edits_dir(copies(dir));
    app.update(AppMessage::ShowVault);
    let effects = app.update(AppMessage::SubmitVault {
        password: Secret::new(MASTER.to_owned()),
        new: None,
        confirm: Some(Secret::new(MASTER.to_owned())),
    });
    let (ticket, result): (VaultTicket, Result<OpenedVault, VaultProblem>) =
        match <[Effect; 1]>::try_from(effects) {
            Ok(
                [
                    Effect::OpenVault {
                        path,
                        password,
                        job,
                        ticket,
                    },
                ],
            ) => (ticket, open_vault(path, password, job).await),
            other => panic!("expected OpenVault, got {other:?}"),
        };
    app.update(AppMessage::VaultOpened(ticket, result));
    app.update(AppMessage::Settings(SettingsMessage::AutoLockIdleMinutes(
        NEVER_IDLE_MINUTES,
    )));
    let (tab, attempt): (TabId, AttemptId) = match app
        .update(AppMessage::OpenFiles(ProfileId::new("a")))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("{other:?}"),
    };
    app.update(AppMessage::Connection {
        tab,
        attempt,
        event: ConnectionEvent::FilesReady {
            client: idle_client().await,
            shell: None,
        },
    });
    let files = app.tab(tab).expect("tab").files.as_deref().expect("files");
    let request = files.remote.listing_request();
    app.update(AppMessage::Files(FilesMessage::RemoteListed {
        tab,
        request,
        result: Ok((
            RemotePath::from("/srv"),
            vec![RemoteEntry {
                name: b"a.conf".to_vec(),
                label: "a.conf".to_owned(),
                kind: EntryKind::File,
                size: Some(4),
                modified: None,
                permissions: None,
                owner: None,
                owner_name: None,
                group: None,
                inode: None,
            }],
            LeftOut::default(),
        )),
    }));
    app.update(AppMessage::Files(FilesMessage::Select {
        tab,
        side: Side::Remote,
        index: 0,
    }));
    let opened = app.update(AppMessage::Files(FilesMessage::EditIntegrated { tab }));
    let [Effect::OpenEditor { id, .. }] = opened.as_slice() else {
        panic!("{opened:?}");
    };
    (app, tab, *id)
}

/// The shell over `app`, the editor loaded with its file's text and then changed.
fn shell_with_dirty_editor(app: App, tab: TabId, id: EditorId) -> Shell {
    let mut shell = Shell::with_app(app);
    let _ = shell.update(Message::Editor(EditorMessage::Loaded {
        tab,
        id,
        result: Ok(Arc::new(Opened {
            text: TEXT.to_owned(),
            encoding: TextEncoding::Utf8 { bom: false },
            fingerprint: fingerprint(),
        })),
    }));
    let _ = shell.update(Message::App(AppMessage::Files(
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    )));
    shell
}

#[tokio::test]
async fn ctrl_l_seals_the_text_of_the_editor_before_the_vault_closes() {
    let dir = tempfile::tempdir().expect("dir");
    let (app, tab, id) = editing(dir.path()).await;
    let mut shell = shell_with_dirty_editor(app, tab, id);
    assert_eq!(on_disk(dir.path()), 0, "not left alone yet");
    let _ = shell.update(Message::LockKey);
    assert!(shell.app().is_locked());
    assert_eq!(on_disk(dir.path()), 1, "sealed by the lock itself");
}

#[tokio::test]
async fn an_idle_tick_that_does_not_lock_hands_nothing_over() {
    let dir = tempfile::tempdir().expect("dir");
    let (app, tab, id) = editing(dir.path()).await;
    let mut shell = shell_with_dirty_editor(app, tab, id);
    assert!(
        !shell
            .app()
            .idle_would_lock(std::time::Duration::from_secs(1)),
        "one second of idle is not a day"
    );
    let _ = shell.update(Message::IdleTick);
    assert!(!shell.app().is_locked());
    assert_eq!(on_disk(dir.path()), 0);
    // A lock that comes later, from the core alone, finds no text held from that tick.
    let _ = shell.update(Message::App(AppMessage::Idle(
        std::time::Duration::from_secs(u64::from(NEVER_IDLE_MINUTES) * 60 + 1),
    )));
    assert!(shell.app().is_locked());
    assert_eq!(on_disk(dir.path()), 0, "nothing was handed over for it");
}
