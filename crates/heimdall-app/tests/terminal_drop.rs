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

//! Files dropped on an SSH shell: asked about first, then sent by the SFTP pane beside it or
//! by a Files tab opened for them, and never once the workspace is locked.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use heimdall_app::files::{EntryKind, RemoteEntry, Side};
use heimdall_app::profile_draft::ProfileField;
use heimdall_app::{
    App, AppConfig, AttemptId, ConnectionEvent, Dialog, Effect, FilesMessage, InputSink, Message,
    Notice, OpenedVault, SettingsMessage, TabId, TerminalDrop, UiError, VaultProblem, VaultTicket,
    open_vault,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::settings::SftpBrowser;
use heimdall_core::store::ProfileStore;
use heimdall_files::{LeftOut, RemoteSession};
use heimdall_sftp::protocol::{Request, Response, SFTP_VERSION};
use heimdall_sftp::{ClientConfig, RemotePath, SftpClient};
use heimdall_ssh::{AgentSource, Secret, SessionClosed, TerminalSize};
use heimdall_term::GridSize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const MASTER: &str = "correct horse battery staple";

/// A session nobody reads.
#[derive(Debug)]
struct Quiet;

impl InputSink for Quiet {
    fn write(&self, _bytes: Vec<u8>) -> Result<(), SessionClosed> {
        Ok(())
    }
    fn resize(&self, _size: TerminalSize) -> Result<(), SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

/// An SFTP server that answers the start, then nothing.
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

/// The application with profile "a", its account `username`, the SFTP pane docking by
/// itself when `docks`.
fn app(dir: &Path, username: Option<&str>, docks: bool) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([SshProfile {
        certificate_path: None,
        id: ProfileId::new("a"),
        name: "server a".to_owned(),
        group: None,
        host: "a.lab".to_owned(),
        port: 22,
        username: username.map(str::to_owned),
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
    }]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    app.update(Message::Settings(SettingsMessage::SftpBrowser(
        SftpBrowser {
            auto_open_on_ssh: docks,
            ..SftpBrowser::default()
        },
    )));
    app
}

fn connects(effects: &[Effect]) -> Option<(TabId, AttemptId)> {
    effects.iter().find_map(|effect| match effect {
        Effect::Connect { tab, attempt, .. } => Some((*tab, *attempt)),
        _ => None,
    })
}

/// A connected shell of "a", and the SFTP pane connecting beside it, if one docked.
fn shell(app: &mut App) -> ((TabId, AttemptId), Option<(TabId, AttemptId)>) {
    let shell = connects(&app.update(Message::OpenProfile(ProfileId::new("a")))).expect("opened");
    let effects = app.update(Message::Connection {
        tab: shell.0,
        attempt: shell.1,
        event: ConnectionEvent::Connected {
            input: Arc::new(Quiet),
        },
    });
    (shell, connects(&effects))
}

async fn files_ready(app: &mut App, pane: (TabId, AttemptId)) {
    app.update(Message::Connection {
        tab: pane.0,
        attempt: pane.1,
        event: ConnectionEvent::FilesReady {
            client: idle_client().await,
            shell: None,
        },
    });
}

fn drop_on(app: &mut App, tab: TabId, paths: &[PathBuf]) {
    app.update(Message::Files(FilesMessage::TerminalDropped {
        tab,
        paths: paths.to_vec(),
    }));
}

fn asked(app: &App) -> &TerminalDrop {
    match &app.dialog {
        Some(Dialog::ConfirmTerminalDrop(upload)) => upload,
        other => panic!("{other:?}"),
    }
}

fn transfers(app: &App, pane: TabId) -> usize {
    app.tab(pane)
        .and_then(|tab| tab.files.as_deref())
        .map_or(0, |files| files.transfers.len())
}

fn file(dir: &Path) -> Vec<PathBuf> {
    let path = dir.join("dropped.txt");
    std::fs::write(&path, b"x").expect("written");
    vec![path]
}

#[tokio::test]
async fn nothing_is_sent_before_the_answer_and_the_docked_pane_takes_it_once_connected() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), Some("admin"), true);
    let (shell, pane) = shell(&mut app);
    let pane = pane.expect("docked");
    drop_on(&mut app, shell.0, &file(dir.path()));
    assert_eq!(
        (
            asked(&app).folder_shown.as_str(),
            asked(&app).account.as_str()
        ),
        ("~", "admin@a.lab:22")
    );
    assert!(!app.dialog.as_ref().expect("asked").confirms_on_enter());
    let effects = app.update(Message::ConfirmDialog);
    assert!(connects(&effects).is_none(), "the pane beside is used");
    assert_eq!(transfers(&app, pane.0), 0, "waits for the pane");
    files_ready(&mut app, pane).await;
    assert_eq!(transfers(&app, pane.0), 1);
    files_ready(&mut app, pane).await;
    assert_eq!(transfers(&app, pane.0), 1, "taken once");

    // Connected now: sent at once.
    drop_on(&mut app, shell.0, &file(dir.path()));
    app.update(Message::ConfirmDialog);
    assert_eq!(transfers(&app, pane.0), 2);
}

#[tokio::test]
async fn without_a_pane_a_files_tab_opens_and_the_reported_folder_is_frozen() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), Some("admin"), false);
    let (shell, _) = shell(&mut app);
    app.update(Message::Connection {
        tab: shell.0,
        attempt: shell.1,
        event: ConnectionEvent::Output(b"\x1b]7;file://a.lab/srv/data\x1b\\".to_vec()),
    });
    drop_on(&mut app, shell.0, &file(dir.path()));
    assert_eq!(asked(&app).folder_shown, "/srv/data");
    let pane = connects(&app.update(Message::ConfirmDialog)).expect("a Files tab");
    files_ready(&mut app, pane).await;
    assert_eq!(transfers(&app, pane.0), 1);

    // The next drop goes by the Files tab opened for this one.
    app.update(Message::SelectTab(shell.0));
    drop_on(&mut app, shell.0, &file(dir.path()));
    assert!(connects(&app.update(Message::ConfirmDialog)).is_none());
    assert_eq!(transfers(&app, pane.0), 2);
    assert_eq!(app.active, Some(pane.0));
}

#[tokio::test]
async fn a_profile_changed_since_the_shell_opened_sends_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), Some("admin"), false);
    let (shell, _) = shell(&mut app);
    app.update(Message::EditProfile(ProfileId::new("a")));
    app.update(Message::ProfileField {
        field: ProfileField::Host,
        value: "b.lab".to_owned(),
    });
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    app.update(Message::SelectTab(shell.0));
    drop_on(&mut app, shell.0, &file(dir.path()));
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert_eq!(app.notice(), Some(&Notice::TerminalDropProfileChanged));
}

#[tokio::test]
async fn an_upload_held_for_windows_hello_is_dropped_by_the_lock() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), Some("admin"), false);
    master(&mut app, true).await;
    let (shell, _) = shell(&mut app);
    app.update(Message::Settings(SettingsMessage::RequireWindowsHello(
        true,
    )));
    drop_on(&mut app, shell.0, &file(dir.path()));
    assert!(matches!(
        app.update(Message::ConfirmDialog).as_slice(),
        [Effect::VerifyWindowsHello]
    ));
    app.update(Message::LockVault);
    assert!(connects(&app.update(Message::WindowsHello(Ok(())))).is_none());
    master(&mut app, false).await;
    assert!(connects(&app.update(Message::WindowsHello(Ok(())))).is_none());
}

#[tokio::test]
async fn a_lock_that_closes_the_sessions_still_says_the_upload_was_cancelled() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), Some("admin"), false);
    master(&mut app, true).await;
    app.update(Message::Settings(SettingsMessage::DisconnectOnLock(true)));
    let (shell, _) = shell(&mut app);
    drop_on(&mut app, shell.0, &file(dir.path()));
    app.update(Message::LockVault);
    master(&mut app, false).await;
    assert_eq!(app.notice(), Some(&Notice::TerminalDropLocked));
}

#[tokio::test]
async fn a_pane_that_fails_gives_the_upload_up_and_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), Some("admin"), false);
    let (shell, _) = shell(&mut app);
    drop_on(&mut app, shell.0, &file(dir.path()));
    let pane = connects(&app.update(Message::ConfirmDialog)).expect("a Files tab");
    app.update(Message::Connection {
        tab: pane.0,
        attempt: pane.1,
        event: ConnectionEvent::Failed(UiError::ConnectionLost),
    });
    assert_eq!(app.notice(), Some(&Notice::TerminalDropConnectFailed));
    assert_eq!(transfers(&app, pane.0), 0);
}

#[tokio::test]
async fn a_shell_gone_meanwhile_a_missing_account_or_another_dialog_sends_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app_a = app(dir.path(), Some("admin"), false);
    let (lost, _) = shell(&mut app_a);
    drop_on(&mut app_a, lost.0, &file(dir.path()));
    // A second drop over the question changes nothing.
    drop_on(&mut app_a, lost.0, &[dir.path().join("other")]);
    assert_eq!(asked(&app_a).paths, file(dir.path()));
    app_a.update(Message::Connection {
        tab: lost.0,
        attempt: lost.1,
        event: ConnectionEvent::Closed { exit_status: None },
    });
    assert!(connects(&app_a.update(Message::ConfirmDialog)).is_none());
    assert_eq!(app_a.notice(), Some(&Notice::TerminalDropLost));

    let other = tempfile::tempdir().expect("dir");
    let mut app_b = app(other.path(), None, false);
    let (unnamed, _) = shell(&mut app_b);
    drop_on(&mut app_b, unnamed.0, &file(other.path()));
    assert!(app_b.dialog.is_none());
    assert_eq!(app_b.notice(), Some(&Notice::TerminalDropNoUser));
}

async fn open_vault_job(effects: Vec<Effect>) -> (VaultTicket, Result<OpenedVault, VaultProblem>) {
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
        other => panic!("{other:?}"),
    }
}

async fn master(app: &mut App, create: bool) {
    if create {
        app.update(Message::ShowVault);
    }
    let effects = app.update(Message::SubmitVault {
        password: Secret::new(MASTER.to_owned()),
        new: None,
        confirm: create.then(|| Secret::new(MASTER.to_owned())),
    });
    let (ticket, result) = open_vault_job(effects).await;
    app.update(Message::VaultOpened(ticket, result));
}

#[tokio::test]
async fn a_lock_drops_what_is_asked_and_what_waits_and_nothing_is_sent_after_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), Some("admin"), false);
    master(&mut app, true).await;
    let (shell, _) = shell(&mut app);

    // Asked when the lock comes.
    drop_on(&mut app, shell.0, &file(dir.path()));
    app.update(Message::LockVault);
    drop_on(&mut app, shell.0, &file(dir.path()));
    master(&mut app, false).await;
    assert!(!matches!(app.dialog, Some(Dialog::ConfirmTerminalDrop(_))));
    assert_eq!(app.notice(), Some(&Notice::TerminalDropLocked));

    // Agreed to, its Files tab still connecting when the lock comes.
    drop_on(&mut app, shell.0, &file(dir.path()));
    let pane = connects(&app.update(Message::ConfirmDialog)).expect("a Files tab");
    app.update(Message::LockVault);
    files_ready(&mut app, pane).await;
    master(&mut app, false).await;
    assert_eq!(transfers(&app, pane.0), 0);
}

#[tokio::test]
async fn a_picker_or_a_clipboard_read_answered_behind_the_lock_transfers_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), Some("admin"), false);
    master(&mut app, true).await;
    let pane = connects(&app.update(Message::OpenFiles(ProfileId::new("a")))).expect("opened");
    let tab = pane.0;
    let listing = app.update(Message::Connection {
        tab,
        attempt: pane.1,
        event: ConnectionEvent::FilesReady {
            client: idle_client().await,
            shell: None,
        },
    });
    let request = listing
        .iter()
        .find_map(|effect| match effect {
            Effect::ListRemote { request, .. } => Some(*request),
            _ => None,
        })
        .expect("the server's folder asked");
    let entry = RemoteEntry {
        name: b"a.txt".to_vec(),
        label: "a.txt".to_owned(),
        kind: EntryKind::File,
        size: Some(1),
        modified: None,
        permissions: None,
        owner: None,
        owner_name: None,
        group: None,
        inode: None,
    };
    app.update(Message::Files(FilesMessage::RemoteListed {
        tab,
        request,
        result: Ok((RemotePath::from("/srv"), vec![entry], LeftOut::default())),
    }));
    app.update(Message::Files(FilesMessage::Select {
        tab,
        side: Side::Remote,
        index: 0,
    }));
    let answers = [
        FilesMessage::UploadPicked {
            tab,
            paths: file(dir.path()),
        },
        FilesMessage::ExplorerFilesRead {
            tab,
            paths: file(dir.path()),
        },
        FilesMessage::DownloadFolderPicked {
            tab,
            folder: dir.path().to_owned(),
        },
    ];
    for answer in answers {
        let before = transfers(&app, tab);
        app.update(Message::Files(answer.clone()));
        assert_eq!(transfers(&app, tab), before + 1, "unlocked: {answer:?}");

        app.update(Message::LockVault);
        app.update(Message::Files(answer.clone()));
        assert_eq!(transfers(&app, tab), before + 1, "locked: {answer:?}");

        master(&mut app, false).await;
        app.update(Message::Files(answer.clone()));
        assert_eq!(
            transfers(&app, tab),
            before + 2,
            "unlocked again: {answer:?}"
        );
    }
}

#[tokio::test]
async fn a_files_tab_closed_before_it_connects_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), Some("admin"), false);
    let (shell, _) = shell(&mut app);
    drop_on(&mut app, shell.0, &file(dir.path()));
    let pane = connects(&app.update(Message::ConfirmDialog)).expect("a Files tab");
    app.update(Message::RequestCloseTab(pane.0));
    assert!(app.tab(pane.0).is_none());
    assert_eq!(app.notice(), Some(&Notice::TerminalDropTabClosed));
}

#[tokio::test]
async fn a_shell_whose_profile_is_not_saved_sends_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), Some("admin"), false);
    let (shell, _) = shell(&mut app);
    // Deleted while its shell stays open.
    app.update(Message::RequestDeleteProfile(ProfileId::new("a")));
    app.update(Message::ConfirmDialog);
    assert!(app.profiles().is_empty());
    drop_on(&mut app, shell.0, &file(dir.path()));
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert_eq!(app.notice(), Some(&Notice::TerminalDropNoProfile));
}
