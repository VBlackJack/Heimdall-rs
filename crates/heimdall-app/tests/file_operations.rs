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

//! Folders in a Files tab: selecting and opening them, sending them whole, and the new
//! folder, rename and delete operations, from the question asked to what is done on disk.

use std::path::{Path, PathBuf};

use heimdall_app::files::{
    Direction, EntryKind, FileOperation, FilesError, FilesKey, LocalEntry, PlanRequest,
    RemoteEntry, Side, file_operation, plan_transfer, typed_name,
};
use heimdall_app::{
    App, AppConfig, ConnectionEvent, Dialog, Effect, FilesMessage, Message, NameAction, TabId,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_files::LeftOut;
use heimdall_files::RemoteSession;
use heimdall_files::conflict::Kind;
use heimdall_sftp::protocol::{Request, Response, SFTP_VERSION, StatusCode};
use heimdall_sftp::{ClientConfig, RemotePath, SftpClient};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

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
        // Nothing is there: every request after the first is refused, so that a transfer's
        // plan finds its destination empty. The pipe stays open for the life of the test.
        loop {
            if server.read_exact(&mut length).await.is_err() {
                std::future::pending::<()>().await;
            }
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            server.read_exact(&mut body).await.expect("request");
            let id = body
                .get(1..5)
                .and_then(|id| <[u8; 4]>::try_from(id).ok())
                .map_or(0, u32::from_be_bytes);
            let refused = Response::Status {
                id,
                code: StatusCode::NoSuchFile,
                message: Vec::new(),
            };
            server.write_all(&refused.encode()).await.expect("status");
        }
    });
    RemoteSession::Sftp(
        SftpClient::start(client_end, ClientConfig::default())
            .await
            .expect("started"),
    )
}

/// Profile "a", as the Files tabs use it.
fn profile_a() -> SshProfile {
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

/// A Files tab with `/srv` listed on the server and `dir` on this computer.
async fn tab(dir: &Path) -> (App, TabId) {
    tab_with(dir, |_, _| {}).await
}

/// The same, with the profile and the store adjusted first.
async fn tab_with(
    dir: &Path,
    adjust: impl FnOnce(&mut ProfileStore, &mut SshProfile),
) -> (App, TabId) {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    let mut profile = profile_a();
    adjust(&mut store, &mut profile);
    store.merge([profile]);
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
    let (tab, attempt) = match app
        .update(Message::OpenFiles(ProfileId::new("a")))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("{other:?}"),
    };
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::FilesReady {
            client: idle_client().await,
            shell: None,
        },
    });
    let remote = |name: &str, kind| RemoteEntry {
        name: name.as_bytes().to_vec(),
        label: name.to_owned(),
        kind,
        size: Some(4096),
        modified: None,
        permissions: None,
        owner: None,
        owner_name: None,
        group: None,
        inode: None,
    };
    let local = |name: &str, kind| LocalEntry {
        name: name.into(),
        label: name.to_owned(),
        kind,
        size: Some(4096),
        modified: None,
    };
    let listed = vec![
        remote("logs", EntryKind::Directory),
        remote("a.txt", EntryKind::File),
    ];
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((RemotePath::from("/srv"), listed, LeftOut::default())),
        },
    );
    let request = local_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::LocalListed {
            tab,
            request,
            result: Ok((
                dir.to_owned(),
                vec![
                    local("docs", EntryKind::Directory),
                    local("b.txt", EntryKind::File),
                ],
            )),
        },
    );
    (app, tab)
}

fn files(app: &mut App, message: FilesMessage) -> Vec<Effect> {
    app.update(Message::Files(message))
}

/// Stops the transfer being planned, so that the next one asked for is planned at once.
fn stop_planning(app: &mut App, tab: TabId) {
    let id = app
        .tab(tab)
        .and_then(|found| found.files.as_ref())
        .and_then(|files| {
            files
                .transfers
                .iter()
                .find(|t| t.state == heimdall_app::files::TransferState::Preparing)
        })
        .map(|transfer| transfer.id)
        .expect("one being planned");
    assert!(files(app, FilesMessage::Cancel { tab, id }).is_empty());
}

/// The plan a transfer starts with: what it was asked for, before anything is written.
fn plan_request(effects: &[Effect]) -> &PlanRequest {
    match effects {
        [Effect::PlanTransfer { request, .. }] => request,
        other => panic!("expected a plan, got {other:?}"),
    }
}

/// Runs the plans among `effects` as the window does and gives them back to the app; the
/// other effects are kept, with what the plans started.
async fn planned(app: &mut App, effects: Vec<Effect>) -> Vec<Effect> {
    let mut out = Vec::new();
    for effect in effects {
        match effect {
            Effect::PlanTransfer { tab, request } => {
                let result = plan_transfer((*request).clone()).await.map(Box::new);
                out.extend(files(
                    app,
                    FilesMessage::Planned {
                        tab,
                        request,
                        result,
                    },
                ));
            }
            other => out.push(other),
        }
    }
    out
}

fn select(app: &mut App, tab: TabId, side: Side, index: usize) -> Vec<Effect> {
    files(app, FilesMessage::Select { tab, side, index })
}

fn operation(effects: &[Effect]) -> FileOperation {
    match effects {
        // A delete or a change of permissions starts as the first step of its run.
        [Effect::FileOperation { operation, .. } | Effect::FileBatchStep { operation, .. }] => {
            (**operation).clone()
        }
        other => panic!("expected an operation, got {other:?}"),
    }
}

fn pane_error(app: &App, tab: TabId, side: Side) -> Option<FilesError> {
    let files = app.tab(tab).and_then(|t| t.files.as_ref()).expect("files");
    match side {
        Side::Remote => files.remote.error.clone(),
        Side::Local => files.local.error.clone(),
    }
}

#[tokio::test]
async fn one_click_selects_a_folder_and_a_second_opens_it() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    assert!(select(&mut app, tab, Side::Remote, 0).is_empty());
    let files_pane = app.tab(tab).and_then(|t| t.files.as_ref()).expect("files");
    assert_eq!(files_pane.remote.selected, Some(0));
    // A file between the two clicks: the second click on the folder selects it again.
    select(&mut app, tab, Side::Remote, 1);
    assert!(select(&mut app, tab, Side::Remote, 0).is_empty());
    let opened = select(&mut app, tab, Side::Remote, 0);
    assert!(
        matches!(opened.as_slice(), [Effect::ListRemote { path, .. }]
            if path.as_bytes() == b"/srv/logs"),
        "{opened:?}"
    );
    // A second click on a selected file does not start a transfer.
    select(&mut app, tab, Side::Local, 1);
    assert!(select(&mut app, tab, Side::Local, 1).is_empty());
    let local = select(&mut app, tab, Side::Local, 0);
    assert!(local.is_empty());
    let opened = select(&mut app, tab, Side::Local, 0);
    assert!(
        matches!(opened.as_slice(), [Effect::ListLocal { path, .. }]
            if *path == dir.path().join("docs")),
        "{opened:?}"
    );
}

#[tokio::test]
async fn a_selected_folder_is_sent_whole_in_both_directions() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    select(&mut app, tab, Side::Remote, 0);
    let down = files(
        &mut app,
        FilesMessage::Transfer {
            tab,
            direction: Direction::Download,
        },
    );
    let request = plan_request(&down);
    assert_eq!(request.direction, Direction::Download);
    let [root] = request.roots.as_slice() else {
        panic!("{request:?}")
    };
    assert_eq!(root.root.kind, Kind::Folder);
    assert_eq!(root.root.remote.as_bytes(), b"/srv/logs");
    assert_eq!(root.root.local, dir.path().join("logs"));
    stop_planning(&mut app, tab);
    select(&mut app, tab, Side::Local, 0);
    let up = files(
        &mut app,
        FilesMessage::Transfer {
            tab,
            direction: Direction::Upload,
        },
    );
    let request = plan_request(&up);
    assert_eq!(request.direction, Direction::Upload);
    assert_eq!(request.roots[0].root.kind, Kind::Folder);
    assert_eq!(request.roots[0].root.remote.as_bytes(), b"/srv/docs");
    let files_pane = app.tab(tab).and_then(|t| t.files.as_ref()).expect("files");
    assert!(
        files_pane.transfers.iter().all(|t| t.total.is_none()),
        "a folder's own size is not what its transfer moves"
    );
    stop_planning(&mut app, tab);
    // A file stays a file.
    select(&mut app, tab, Side::Remote, 1);
    let file = files(
        &mut app,
        FilesMessage::Transfer {
            tab,
            direction: Direction::Download,
        },
    );
    assert_eq!(plan_request(&file).roots[0].root.kind, Kind::File);
}

#[tokio::test]
async fn a_new_folder_takes_the_typed_name_in_the_pane_folder() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    files(
        &mut app,
        FilesMessage::AskNewFolder {
            tab,
            side: Side::Remote,
        },
    );
    assert!(matches!(
        &app.dialog,
        Some(Dialog::AskName { action: NameAction::NewFolder, value, .. }) if value.is_empty()
    ));
    files(&mut app, FilesMessage::NameEdited("fresh".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteMakeFolder { path, .. } => assert_eq!(path.as_bytes(), b"/srv/fresh"),
        other => panic!("{other:?}"),
    }
    assert!(app.dialog.is_none());

    files(
        &mut app,
        FilesMessage::AskNewFolder {
            tab,
            side: Side::Local,
        },
    );
    files(&mut app, FilesMessage::NameEdited("mine".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::LocalMakeFolder { path } => assert_eq!(path, dir.path().join("mine")),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_rename_starts_from_the_current_name_and_stays_in_its_folder() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    select(&mut app, tab, Side::Remote, 1);
    files(
        &mut app,
        FilesMessage::AskRename {
            tab,
            side: Side::Remote,
        },
    );
    assert!(matches!(
        &app.dialog,
        Some(Dialog::AskName { action: NameAction::Rename, value, .. }) if value == "a.txt"
    ));
    files(&mut app, FilesMessage::NameEdited("c.txt".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteRename { from, to, .. } => {
            assert_eq!(from.as_bytes(), b"/srv/a.txt");
            assert_eq!(to.as_bytes(), b"/srv/c.txt");
        }
        other => panic!("{other:?}"),
    }
    select(&mut app, tab, Side::Local, 1);
    files(
        &mut app,
        FilesMessage::AskRename {
            tab,
            side: Side::Local,
        },
    );
    files(&mut app, FilesMessage::NameEdited("d.txt".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::LocalRename { from, to } => {
            assert_eq!(from, dir.path().join("b.txt"));
            assert_eq!(to, dir.path().join("d.txt"));
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn nothing_to_rename_or_delete_without_a_selection() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    for side in [Side::Remote, Side::Local] {
        files(&mut app, FilesMessage::AskRename { tab, side });
        files(&mut app, FilesMessage::AskDelete { tab, side });
        assert!(app.dialog.is_none());
        assert!(app.update(Message::ConfirmDialog).is_empty());
    }
}

#[tokio::test]
async fn a_delete_names_what_it_deletes_and_a_dismissed_one_does_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    select(&mut app, tab, Side::Remote, 0);
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    assert!(matches!(
        &app.dialog,
        Some(Dialog::ConfirmDelete { name, folder: true, .. }) if name == "logs"
    ));
    app.update(Message::DismissDialog);
    assert!(
        app.update(Message::ConfirmDialog).is_empty(),
        "a dismissed delete deletes nothing"
    );
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteRemove { path, .. } => assert_eq!(path.as_bytes(), b"/srv/logs"),
        other => panic!("{other:?}"),
    }
    // One delete at a time in a tab: this one over first.
    files(
        &mut app,
        FilesMessage::BatchStepDone {
            tab,
            result: Ok(()),
        },
    );
    select(&mut app, tab, Side::Local, 1);
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Local,
        },
    );
    assert!(matches!(
        &app.dialog,
        Some(Dialog::ConfirmDelete { folder: false, .. })
    ));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::LocalRemove { path } => assert_eq!(path, dir.path().join("b.txt")),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_unusable_typed_name_is_refused_in_the_pane() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    for (side, typed) in [(Side::Remote, "a/b"), (Side::Local, "..")] {
        files(&mut app, FilesMessage::AskNewFolder { tab, side });
        files(&mut app, FilesMessage::NameEdited(typed.to_owned()));
        assert!(app.update(Message::ConfirmDialog).is_empty(), "{typed}");
        assert_eq!(pane_error(&app, tab, side), Some(FilesError::InvalidName));
    }
}

#[tokio::test]
async fn a_finished_operation_refreshes_its_pane_and_shows_a_failure() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let done = files(
        &mut app,
        FilesMessage::OperationDone {
            tab,
            side: Side::Local,
            result: Ok(()),
        },
    );
    assert!(matches!(done.as_slice(), [Effect::ListLocal { .. }]));
    let failed = files(
        &mut app,
        FilesMessage::OperationDone {
            tab,
            side: Side::Remote,
            result: Err(FilesError::Exists),
        },
    );
    assert!(matches!(failed.as_slice(), [Effect::ListRemote { .. }]));
    assert_eq!(
        pane_error(&app, tab, Side::Remote),
        Some(FilesError::Exists),
        "the refresh keeps the failure until it lands"
    );
}

#[test]
fn typed_names_are_checked_for_their_side() {
    for bad in ["", ".", "..", "a/b", "tab\there"] {
        assert_eq!(
            typed_name(Side::Remote, bad).err(),
            Some(FilesError::InvalidName),
            "{bad:?}"
        );
        assert_eq!(
            typed_name(Side::Local, bad).err(),
            Some(FilesError::InvalidName),
            "{bad:?}"
        );
    }
    let name = typed_name(Side::Remote, "report 2026.txt").expect("usable");
    assert_eq!(name.name, "report 2026.txt");
    // A trailing line break from a paste is dropped, not refused.
    assert_eq!(
        typed_name(Side::Local, "notes\n").expect("usable").name,
        "notes"
    );
}

#[tokio::test]
async fn local_operations_create_rename_without_replacing_and_delete() {
    let dir = tempfile::tempdir().expect("dir");
    let folder: PathBuf = dir.path().join("made");
    file_operation(FileOperation::LocalMakeFolder {
        path: folder.clone(),
    })
    .await
    .expect("made");
    assert!(folder.is_dir());
    std::fs::write(folder.join("x"), b"x").expect("file");
    std::fs::write(dir.path().join("taken"), b"keep").expect("taken");
    assert_eq!(
        file_operation(FileOperation::LocalRename {
            from: folder.join("x"),
            to: dir.path().join("taken"),
        })
        .await,
        Err(FilesError::Exists),
        "a rename never replaces"
    );
    assert_eq!(
        std::fs::read(dir.path().join("taken")).expect("kept"),
        b"keep"
    );
    let moved = dir.path().join("moved");
    file_operation(FileOperation::LocalRename {
        from: folder,
        to: moved.clone(),
    })
    .await
    .expect("renamed");
    file_operation(FileOperation::LocalRemove {
        path: moved.clone(),
    })
    .await
    .expect("removed");
    assert!(!moved.exists());
    assert_eq!(
        file_operation(FileOperation::LocalMakeFolder {
            path: dir.path().join("taken"),
        })
        .await,
        Err(FilesError::Exists)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_local_delete_removes_links_never_their_targets() {
    let dir = tempfile::tempdir().expect("dir");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).expect("outside");
    std::fs::write(outside.join("precious"), b"keep").expect("precious");
    let doomed = dir.path().join("doomed");
    std::fs::create_dir(&doomed).expect("doomed");
    std::os::unix::fs::symlink(&outside, doomed.join("away")).expect("link inside");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&outside, &link).expect("link");
    for path in [doomed.clone(), link.clone()] {
        file_operation(FileOperation::LocalRemove { path })
            .await
            .expect("removed");
    }
    assert!(doomed.symlink_metadata().is_err());
    assert!(link.symlink_metadata().is_err());
    assert_eq!(
        std::fs::read(outside.join("precious")).expect("kept"),
        b"keep"
    );
}

#[cfg(unix)]
#[path = "../../heimdall-sftp/tests/common/mod.rs"]
mod common;

#[cfg(unix)]
#[tokio::test]
async fn remote_operations_against_openssh() {
    let Some((_server, client)) = common::start().await else {
        return;
    };
    let client = RemoteSession::Sftp(client);
    let dir = tempfile::tempdir().expect("dir");
    let made = dir.path().join("made");
    common::step(file_operation(FileOperation::RemoteMakeFolder {
        client: client.clone(),
        path: common::remote(&made),
    }))
    .await
    .expect("made");
    assert!(made.is_dir());
    std::fs::write(made.join("x"), b"x").expect("file");
    std::fs::write(dir.path().join("taken"), b"keep").expect("taken");
    assert!(
        common::step(file_operation(FileOperation::RemoteRename {
            client: client.clone(),
            from: common::remote(&made.join("x")),
            to: common::remote(&dir.path().join("taken")),
        }))
        .await
        .is_err(),
        "a rename never replaces"
    );
    assert_eq!(
        std::fs::read(dir.path().join("taken")).expect("kept"),
        b"keep"
    );
    let moved = dir.path().join("moved");
    common::step(file_operation(FileOperation::RemoteRename {
        client: client.clone(),
        from: common::remote(&made),
        to: common::remote(&moved),
    }))
    .await
    .expect("renamed");
    common::step(file_operation(FileOperation::RemoteRemove {
        client,
        path: common::remote(&moved),
    }))
    .await
    .expect("removed");
    assert!(!moved.exists());
}

fn key(app: &mut App, tab: TabId, key: FilesKey) -> Vec<Effect> {
    files(app, FilesMessage::Key { tab, key })
}

fn selected(app: &App, tab: TabId, side: Side) -> Option<usize> {
    let files = app.tab(tab).and_then(|t| t.files.as_ref()).expect("files");
    match side {
        Side::Remote => files.remote.selected,
        Side::Local => files.local.selected,
    }
}

#[tokio::test]
async fn arrows_walk_the_focused_pane_and_stop_at_its_ends() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    // The local pane has the focus first; nothing is selected.
    key(&mut app, tab, FilesKey::Next);
    assert_eq!(selected(&app, tab, Side::Local), Some(0));
    key(&mut app, tab, FilesKey::Next);
    key(&mut app, tab, FilesKey::Next);
    assert_eq!(
        selected(&app, tab, Side::Local),
        Some(1),
        "stops at the last"
    );
    key(&mut app, tab, FilesKey::Previous);
    key(&mut app, tab, FilesKey::Previous);
    assert_eq!(
        selected(&app, tab, Side::Local),
        Some(0),
        "stops at the first"
    );
    key(&mut app, tab, FilesKey::Last);
    assert_eq!(selected(&app, tab, Side::Local), Some(1));
    key(&mut app, tab, FilesKey::First);
    assert_eq!(selected(&app, tab, Side::Local), Some(0));
    assert_eq!(
        selected(&app, tab, Side::Remote),
        None,
        "the other pane is untouched"
    );

    // Up with nothing selected starts from the bottom.
    key(&mut app, tab, FilesKey::SwitchPane);
    key(&mut app, tab, FilesKey::Previous);
    assert_eq!(selected(&app, tab, Side::Remote), Some(1));
    key(&mut app, tab, FilesKey::Focus(Side::Local));
    key(&mut app, tab, FilesKey::Next);
    assert_eq!(selected(&app, tab, Side::Local), Some(1));
}

#[tokio::test]
async fn a_click_gives_its_pane_the_focus() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    select(&mut app, tab, Side::Remote, 1);
    key(&mut app, tab, FilesKey::Previous);
    assert_eq!(selected(&app, tab, Side::Remote), Some(0));
    assert_eq!(selected(&app, tab, Side::Local), None);
}

#[tokio::test]
async fn enter_opens_a_folder_and_sends_a_file() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    assert!(
        key(&mut app, tab, FilesKey::Open).is_empty(),
        "nothing selected"
    );
    key(&mut app, tab, FilesKey::Focus(Side::Remote));
    key(&mut app, tab, FilesKey::Next);
    let opened = key(&mut app, tab, FilesKey::Open);
    assert!(
        matches!(opened.as_slice(), [Effect::ListRemote { path, .. }]
            if path.as_bytes() == b"/srv/logs"),
        "{opened:?}"
    );
    // Once "logs" is listed, a file is sent into it.
    arrived(
        &mut app,
        tab,
        Side::Remote,
        asked(&opened).0,
        Ok(("/srv/logs", &[])),
    );
    key(&mut app, tab, FilesKey::Focus(Side::Local));
    key(&mut app, tab, FilesKey::Last);
    let sent = key(&mut app, tab, FilesKey::Open);
    assert_eq!(plan_request(&sent).direction, Direction::Upload);
}

#[tokio::test]
async fn backspace_refresh_rename_and_delete_act_on_the_focused_pane() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    key(&mut app, tab, FilesKey::Focus(Side::Remote));
    let up = key(&mut app, tab, FilesKey::Parent);
    assert!(
        matches!(up.as_slice(), [Effect::ListRemote { path, .. }] if path.as_bytes() == b"/"),
        "{up:?}"
    );
    let refreshed = key(&mut app, tab, FilesKey::Refresh);
    assert!(matches!(refreshed.as_slice(), [Effect::ListRemote { .. }]));

    key(&mut app, tab, FilesKey::Focus(Side::Local));
    key(&mut app, tab, FilesKey::Last);
    key(&mut app, tab, FilesKey::Rename);
    assert!(matches!(
        &app.dialog,
        Some(Dialog::AskName { side: Side::Local, value, .. }) if value == "b.txt"
    ));
    // Keys never act behind a question.
    assert!(key(&mut app, tab, FilesKey::Delete).is_empty());
    assert!(matches!(&app.dialog, Some(Dialog::AskName { .. })));
    app.update(Message::DismissDialog);
    key(&mut app, tab, FilesKey::Delete);
    assert!(matches!(
        &app.dialog,
        Some(Dialog::ConfirmDelete { side: Side::Local, name, .. }) if name == "b.txt"
    ));
}

#[tokio::test]
async fn a_pane_button_gives_its_pane_the_focus() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    files(
        &mut app,
        FilesMessage::Refresh {
            tab,
            side: Side::Remote,
        },
    );
    key(&mut app, tab, FilesKey::Next);
    assert_eq!(selected(&app, tab, Side::Remote), Some(0));
    files(
        &mut app,
        FilesMessage::AskNewFolder {
            tab,
            side: Side::Local,
        },
    );
    app.update(Message::DismissDialog);
    key(&mut app, tab, FilesKey::Next);
    assert_eq!(selected(&app, tab, Side::Local), Some(0));
}

/// A transfer's last count is its whole size whatever the throttle let through, and a cancel
/// ends it as cancelled, not failed: a download cancelled can be started again and resumes.
#[cfg(unix)]
#[tokio::test]
async fn a_transfer_ends_on_its_full_count_and_a_cancel_is_not_a_failure() {
    use heimdall_app::files::{TransferEvent, TransferRequest, TransferState, transfer_events};
    use tokio_stream::StreamExt as _;
    use tokio_util::sync::CancellationToken;

    let Some((_server, client)) = common::start().await else {
        return;
    };
    let client = RemoteSession::Sftp(client);
    let dir = tempfile::tempdir().expect("dir");
    let source = dir.path().join("large");
    // Many chunks: the throttle drops most counts, the last among them.
    let size = 8 * 1024 * 1024;
    std::fs::write(&source, common::pattern(size)).expect("source");
    let request = |target: &str, cancel: CancellationToken| TransferRequest {
        client: client.clone(),
        direction: Direction::Download,
        remote: common::remote(&source),
        local: dir.path().join(target),
        replace: false,
        folder: false,
        steps: Vec::new(),
        left_out: 0,
        cancel,
    };

    let events: Vec<TransferEvent> =
        common::step(transfer_events(request("copy", CancellationToken::new())).collect()).await;
    let (last, rest) = events.split_last().expect("events");
    assert_eq!(*last, TransferEvent::Finished(TransferState::Done));
    assert_eq!(
        rest.last(),
        Some(&TransferEvent::Progress(u64::try_from(size).expect("size")))
    );

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let events: Vec<TransferEvent> =
        common::step(transfer_events(request("again", cancelled)).collect()).await;
    assert_eq!(
        events.last(),
        Some(&TransferEvent::Finished(TransferState::Cancelled))
    );
}

/// A folder sent with an entry left out ends incomplete, with the count, not done.
#[cfg(unix)]
#[tokio::test]
async fn a_folder_with_a_link_ends_incomplete() {
    use heimdall_app::files::{TransferEvent, TransferRequest, TransferState, transfer_events};
    use tokio_stream::StreamExt as _;
    use tokio_util::sync::CancellationToken;

    let Some((_server, client)) = common::start().await else {
        return;
    };
    let dir = tempfile::tempdir().expect("dir");
    let folder = dir.path().join("folder");
    std::fs::create_dir(&folder).expect("folder");
    std::fs::write(folder.join("kept"), b"kept").expect("file");
    std::os::unix::fs::symlink("kept", folder.join("link")).expect("link");
    let client = RemoteSession::Sftp(client);
    let root = heimdall_files::Root {
        remote: common::remote(&folder),
        local: dir.path().join("copy"),
        kind: Kind::Folder,
        stamp: heimdall_files::Stamp::default(),
    };
    let plan =
        common::step(client.plan_download(std::slice::from_ref(&root), &CancellationToken::new()))
            .await
            .expect("planned");
    let steps = plan.resolve(&[]).expect("resolved").remove(0);
    let request = TransferRequest {
        client,
        direction: Direction::Download,
        remote: root.remote,
        local: root.local,
        replace: false,
        folder: true,
        steps,
        left_out: plan.left_out(0),
        cancel: CancellationToken::new(),
    };
    let events: Vec<TransferEvent> = common::step(transfer_events(request).collect()).await;
    assert_eq!(
        events.last(),
        Some(&TransferEvent::Finished(TransferState::Incomplete {
            skipped: 1
        }))
    );
    assert_eq!(
        std::fs::read(dir.path().join("copy").join("kept")).expect("copied"),
        b"kept"
    );
}

#[tokio::test]
async fn a_servers_entry_gets_new_permissions_typed_in_octal() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((
                RemotePath::from("/srv"),
                vec![RemoteEntry {
                    name: b"run.sh".to_vec(),
                    label: "run.sh".to_owned(),
                    kind: EntryKind::File,
                    size: Some(1),
                    modified: None,
                    permissions: Some(0o755),
                    owner: Some(1000),
                    owner_name: None,
                    group: Some(50),
                    inode: None,
                }],
                LeftOut::default(),
            )),
        },
    );
    let ask = |app: &mut App, side| files(app, FilesMessage::AskPermissions { tab, side });
    assert!(ask(&mut app, Side::Remote).is_empty());
    assert_eq!(app.dialog, None, "nothing selected");
    select(&mut app, tab, Side::Remote, 0);
    ask(&mut app, Side::Remote);
    assert!(matches!(
        &app.dialog,
        Some(Dialog::AskName { action: NameAction::Permissions, value, .. }) if value == "755"
    ));
    files(&mut app, FilesMessage::NameEdited(" 4750 ".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteSetPermissions { path, mode, .. } => {
            assert_eq!(path.as_bytes(), b"/srv/run.sh");
            assert_eq!(mode, 0o4750);
        }
        other => panic!("{other:?}"),
    }

    ask(&mut app, Side::Remote);
    files(&mut app, FilesMessage::NameEdited("rwx".to_owned()));
    assert!(app.update(Message::ConfirmDialog).is_empty());
    assert_eq!(
        pane_error(&app, tab, Side::Remote),
        Some(FilesError::InvalidPermissions)
    );

    // Not on this computer's side, as in the C# tab.
    select(&mut app, tab, Side::Local, 1);
    ask(&mut app, Side::Local);
    assert_eq!(app.dialog, None);
}

#[tokio::test]
async fn a_servers_entry_shows_its_properties() {
    use heimdall_app::files::FileProperties;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let show = |app: &mut App, side| files(app, FilesMessage::ShowProperties { tab, side });
    show(&mut app, Side::Remote);
    assert_eq!(app.dialog, None, "nothing selected");
    select(&mut app, tab, Side::Remote, 1);
    show(&mut app, Side::Remote);
    assert_eq!(
        app.dialog,
        Some(Dialog::FileProperties(Box::new(FileProperties {
            name: "a.txt".to_owned(),
            kind: EntryKind::File,
            size: Some(4096),
            modified: None,
            permissions: None,
            owner: None,
            owner_name: None,
            group: None,
            path: "/srv/a.txt".to_owned(),
        })))
    );
    app.update(Message::ConfirmDialog);
    assert_eq!(app.dialog, None, "Enter closes it");
    select(&mut app, tab, Side::Local, 1);
    show(&mut app, Side::Local);
    assert_eq!(app.dialog, None, "the server's entries only");
}

#[test]
fn octal_permissions_are_one_to_four_octal_digits() {
    use heimdall_app::files::octal_mode;

    assert_eq!(octal_mode("755"), Ok(0o755));
    assert_eq!(octal_mode(" 0644 "), Ok(0o644));
    assert_eq!(octal_mode("7"), Ok(0o7));
    assert_eq!(octal_mode("1777"), Ok(0o1777));
    for refused in [
        "", "  ", "8", "759", "12345", "rwx", "-755", "+755", "0x1ff",
    ] {
        assert_eq!(
            octal_mode(refused),
            Err(FilesError::InvalidPermissions),
            "{refused:?}"
        );
    }
}

fn toggle(app: &mut App, tab: TabId, side: Side, index: usize) {
    files(app, FilesMessage::Toggle { tab, side, index });
}

#[tokio::test]
async fn entries_selected_together_go_together() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    // Server: logs/, a.txt.
    toggle(&mut app, tab, Side::Remote, 0);
    toggle(&mut app, tab, Side::Remote, 1);
    let effects = files(
        &mut app,
        FilesMessage::Transfer {
            tab,
            direction: Direction::Download,
        },
    );
    let sent: Vec<&[u8]> = plan_request(&effects)
        .roots
        .iter()
        .map(|root| root.root.remote.as_bytes())
        .collect();
    assert_eq!(sent, [&b"/srv/logs"[..], b"/srv/a.txt"]);

    // Renaming is for one entry.
    files(
        &mut app,
        FilesMessage::AskRename {
            tab,
            side: Side::Remote,
        },
    );
    assert_eq!(app.dialog, None);

    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    assert!(matches!(
        &app.dialog,
        Some(Dialog::ConfirmDelete { count: 2, folder: true, name, .. }) if name == "logs"
    ));
    // One after the other, as the C# deletes them.
    let removed = run_batch(&mut app, tab, app_confirm());
    assert_eq!(removed, [b"/srv/logs".to_vec(), b"/srv/a.txt".to_vec()]);

    files(
        &mut app,
        FilesMessage::AskPermissions {
            tab,
            side: Side::Remote,
        },
    );
    files(&mut app, FilesMessage::NameEdited("700".to_owned()));
    let changed = run_batch(&mut app, tab, app_confirm());
    assert_eq!(changed.len(), 2, "both, the same bits");

    // A plain click leaves one selected.
    select(&mut app, tab, Side::Remote, 1);
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    assert!(matches!(
        &app.dialog,
        Some(Dialog::ConfirmDelete {
            count: 1,
            folder: false,
            ..
        })
    ));
}

#[tokio::test]
async fn transfers_in_the_way_are_asked_one_after_the_other_and_cancel_drops_only_one() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    // The server's a.txt is here too.
    std::fs::write(dir.path().join("a.txt"), b"mine").expect("local file");
    let asked = |app: &App| match &app.dialog {
        Some(Dialog::FileConflicts { rows, .. }) => rows.first().map(|row| row.target.clone()),
        _ => None,
    };
    select(&mut app, tab, Side::Remote, 1);
    let download = |app: &mut App| {
        files(
            app,
            FilesMessage::Transfer {
                tab,
                direction: Direction::Download,
            },
        )
    };
    let first = download(&mut app);
    assert!(planned(&mut app, first).await.is_empty(), "asked first");
    let second = download(&mut app);
    assert!(
        second.is_empty(),
        "waits its turn: planned once the first is answered"
    );
    assert_eq!(asked(&app).as_deref(), Some("a.txt"));
    // Cancelled: that one goes nowhere, the next is planned and asked.
    let next = app.update(Message::DismissDialog);
    assert!(planned(&mut app, next).await.is_empty());
    assert_eq!(asked(&app).as_deref(), Some("a.txt"), "then the next");
    let started = app.update(Message::ConfirmDialog);
    assert!(
        matches!(started.as_slice(), [Effect::Transfer { request, .. }] if !request.replace),
        "{started:?}"
    );
    assert_eq!(asked(&app), None, "nothing left waiting");
    assert!(app.update(Message::ConfirmDialog).is_empty());
}

#[tokio::test]
async fn what_explorer_drops_goes_to_the_servers_folder_shown() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let outside = tempfile::tempdir().expect("dir");
    let file = outside.path().join("report.pdf");
    std::fs::write(&file, b"12345").expect("written");
    let folder = outside.path().join("photos");
    std::fs::create_dir(&folder).expect("folder");
    let drop = |app: &mut App, path: &Path| {
        files(
            app,
            FilesMessage::Dropped {
                tab,
                paths: vec![path.to_owned()],
            },
        )
    };
    let dropped = drop(&mut app, &file);
    let sent = planned(&mut app, dropped).await;
    assert!(
        matches!(sent.as_slice(), [Effect::Transfer { request, .. }]
            if request.remote.as_bytes() == b"/srv/report.pdf"
                && request.local == file
                && !request.folder
                && !request.replace),
        "{sent:?}"
    );
    let files_pane = app.tab(tab).expect("tab").files.as_ref().expect("files");
    assert_eq!(files_pane.transfers.last().map(|t| t.total), Some(Some(5)));
    // Ended before the next starts: one runs at a time.
    if let [Effect::Transfer { id, .. }] = sent.as_slice() {
        files(
            &mut app,
            FilesMessage::TransferEvent {
                tab,
                id: *id,
                event: heimdall_app::files::TransferEvent::Finished(
                    heimdall_app::files::TransferState::Done,
                ),
            },
        );
    }

    let dropped = drop(&mut app, &folder);
    let sent = planned(&mut app, dropped).await;
    assert!(
        matches!(sent.as_slice(), [Effect::Transfer { request, .. }] if request.folder),
        "{sent:?}"
    );
    assert!(
        drop(&mut app, &outside.path().join("gone")).is_empty(),
        "nothing there"
    );
    let files_pane = app.tab(tab).expect("tab").files.as_ref().expect("files");
    assert!(matches!(
        files_pane.transfers.last().map(|t| &t.state),
        Some(heimdall_app::files::TransferState::Failed(
            FilesError::NotAFile
        ))
    ));
}

#[tokio::test]
async fn files_dropped_together_go_in_one_transfer_planned_once() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let outside = tempfile::tempdir().expect("dir");
    let report = outside.path().join("report.pdf");
    let notes = outside.path().join("notes.md");
    std::fs::write(&report, b"12345").expect("written");
    std::fs::write(&notes, b"123").expect("written");
    let effects = files(
        &mut app,
        FilesMessage::Dropped {
            tab,
            paths: vec![report.clone(), notes.clone()],
        },
    );
    // One plan for both, as the C# `UploadEntriesAsync` takes them: anything in their way is
    // asked about in one question.
    let request = plan_request(&effects);
    assert_eq!(request.direction, Direction::Upload);
    assert!(
        request
            .roots
            .iter()
            .map(|planned| &planned.root.local)
            .eq([&report, &notes]),
        "{:?}",
        request.roots
    );
    assert_eq!(request.rows.len(), 2, "each listed in the transfers");
}

#[tokio::test]
async fn letters_typed_select_in_the_focused_pane_as_the_csharp_type_ahead() {
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let now = Instant::now();
    let typed = |app: &mut App, text: &str, at: Instant| {
        files(
            app,
            FilesMessage::TypeAhead {
                tab,
                text: text.to_owned(),
                at,
            },
        )
    };
    // This computer's pane has the focus first: "B" is "b.txt", whatever its case.
    assert!(typed(&mut app, "B", now).is_empty());
    assert_eq!(selected(&app, tab, Side::Local), Some(1));
    assert_eq!(
        selected(&app, tab, Side::Remote),
        None,
        "the other untouched"
    );
    // The server's pane: "a" then "." within the pause is "a.txt"; "l" past it is "logs".
    key(&mut app, tab, FilesKey::Focus(Side::Remote));
    typed(&mut app, "a", now);
    typed(&mut app, ".", now + Duration::from_millis(500));
    assert_eq!(selected(&app, tab, Side::Remote), Some(1));
    typed(&mut app, "l", now + Duration::from_secs(3));
    assert_eq!(selected(&app, tab, Side::Remote), Some(0));

    // Under a question, its field takes the typing.
    key(&mut app, tab, FilesKey::Rename);
    assert!(app.dialog.is_some(), "the rename question");
    typed(&mut app, "a", now + Duration::from_secs(9));
    assert_eq!(selected(&app, tab, Side::Remote), Some(0), "nothing moved");
}

#[tokio::test]
async fn cut_entries_are_pasted_by_a_move_into_the_folder_shown() {
    use heimdall_app::Notice;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    assert!(files(&mut app, FilesMessage::Cut { tab }).is_empty());
    assert!(!app.can_paste(tab), "nothing selected, nothing cut");
    select(&mut app, tab, Side::Remote, 1);
    assert!(files(&mut app, FilesMessage::Cut { tab }).is_empty());
    assert_eq!(app.notice(), Some(&Notice::FilesCut(1)));
    assert!(app.can_paste(tab));

    // Pasted where it is already: nothing moves, and the paste is done.
    assert!(files(&mut app, FilesMessage::Paste { tab }).is_empty());
    assert_eq!(app.notice(), Some(&Notice::FilesPasted));
    assert!(!app.can_paste(tab));

    select(&mut app, tab, Side::Remote, 1);
    files(&mut app, FilesMessage::Cut { tab });
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((
                RemotePath::from("/srv/logs"),
                Vec::new(),
                LeftOut::default(),
            )),
        },
    );
    let effects = files(&mut app, FilesMessage::Paste { tab });
    let moves = match effects.as_slice() {
        [Effect::MoveRemote { moves, .. }] => moves.clone(),
        other => panic!("expected a move, got {other:?}"),
    };
    assert_eq!(
        moves,
        vec![(
            RemotePath::from("/srv/a.txt"),
            RemotePath::from("/srv/logs/a.txt")
        )]
    );

    // A failure keeps the entry to paste again, and says why on the server's pane.
    let failed = files(
        &mut app,
        FilesMessage::Moved {
            tab,
            results: vec![(RemotePath::from("/srv/a.txt"), Err(FilesError::IsLink))],
        },
    );
    assert!(matches!(failed.as_slice(), [Effect::ListRemote { .. }]));
    assert_eq!(
        pane_error(&app, tab, Side::Remote),
        Some(FilesError::IsLink)
    );
    assert!(app.can_paste(tab));

    let done = files(
        &mut app,
        FilesMessage::Moved {
            tab,
            results: vec![(RemotePath::from("/srv/a.txt"), Ok(()))],
        },
    );
    assert!(matches!(done.as_slice(), [Effect::ListRemote { .. }]));
    assert_eq!(app.notice(), Some(&Notice::FilesPasted));
    assert!(!app.can_paste(tab), "everything cut was moved");
}

#[tokio::test]
async fn ctrl_c_copies_the_path_of_the_focused_panes_entry() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    assert!(
        key(&mut app, tab, FilesKey::CopyPath).is_empty(),
        "nothing selected"
    );
    select(&mut app, tab, Side::Remote, 1);
    let effects = key(&mut app, tab, FilesKey::CopyPath);
    assert!(
        matches!(effects.as_slice(), [Effect::WriteClipboard(text)] if text == "/srv/a.txt"),
        "{effects:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_move_goes_on_past_one_that_fails_and_never_replaces() {
    use heimdall_app::files::move_remote;

    let Some((_server, client)) = common::start().await else {
        return;
    };
    let client = RemoteSession::Sftp(client);
    let dir = tempfile::tempdir().expect("dir");
    let into = dir.path().join("into");
    std::fs::create_dir(&into).expect("folder");
    std::fs::write(dir.path().join("one"), b"one").expect("one");
    std::fs::write(dir.path().join("two"), b"two").expect("two");
    std::fs::write(into.join("one"), b"keep").expect("taken");
    let results = common::step(move_remote(
        client,
        vec![
            (
                common::remote(&dir.path().join("one")),
                common::remote(&into.join("one")),
            ),
            (
                common::remote(&dir.path().join("two")),
                common::remote(&into.join("two")),
            ),
        ],
    ))
    .await;
    assert!(results[0].1.is_err(), "a move never replaces");
    assert!(results[1].1.is_ok());
    assert_eq!(std::fs::read(into.join("one")).expect("kept"), b"keep");
    assert_eq!(std::fs::read(into.join("two")).expect("moved"), b"two");
    assert!(!dir.path().join("two").exists());
}

/// The gateway `gw`, direct.
fn gateway_named_gw() -> heimdall_core::profile::SshGateway {
    heimdall_core::profile::SshGateway {
        certificate_path: None,
        id: ProfileId::new("gw"),
        name: "GW".to_owned(),
        host: "gw.lab".to_owned(),
        port: 22,
        username: Some("ops".to_owned()),
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

#[tokio::test]
async fn what_is_cut_is_pasted_only_on_the_same_server_behind_the_same_gateway() {
    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    let profile = |id: &str, gateway: Option<&str>| SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: format!("server {id}"),
        group: None,
        host: "a.lab".to_owned(),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
        gateway: gateway.map(ProfileId::new),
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
    store.merge([
        profile("direct", None),
        profile("again", None),
        profile("behind", Some("gw")),
    ]);
    store.merge_gateways([gateway_named_gw()]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    let open = async |app: &mut App, id: &str| {
        let (tab, attempt) = match app
            .update(Message::OpenFiles(ProfileId::new(id)))
            .as_slice()
        {
            [Effect::Connect { tab, attempt, .. }, ..] => (*tab, *attempt),
            other => panic!("{other:?}"),
        };
        app.update(Message::Connection {
            tab,
            attempt,
            event: ConnectionEvent::FilesReady {
                client: idle_client().await,
                shell: None,
            },
        });
        let listed = vec![RemoteEntry {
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
        }];
        let request = remote_request(app, tab);
        files(
            app,
            FilesMessage::RemoteListed {
                tab,
                request,
                result: Ok((RemotePath::from("/srv"), listed, LeftOut::default())),
            },
        );
        tab
    };
    let direct = open(&mut app, "direct").await;
    let again = open(&mut app, "again").await;
    let behind = open(&mut app, "behind").await;
    select(&mut app, direct, Side::Remote, 0);
    files(&mut app, FilesMessage::Cut { tab: direct });
    assert!(app.can_paste(again), "the same server, another tab");
    assert!(
        !app.can_paste(behind),
        "the same address behind a gateway can be another machine"
    );
    assert!(files(&mut app, FilesMessage::Paste { tab: behind }).is_empty());
}

/// A Files tab editing the server's "/srv/a.txt", opened as `EditExternal` asks: the app, the
/// tab, the local copy and the fingerprint it was opened with.
async fn editing(dir: &Path) -> (App, TabId, PathBuf, heimdall_files::Fingerprint) {
    use heimdall_app::Notice;
    use heimdall_app::external_edit::EditSession;

    let (mut app, tab) = tab(dir).await;
    app.set_edit_dir(dir.join("edits"));
    select(&mut app, tab, Side::Remote, 0);
    assert!(
        files(&mut app, FilesMessage::EditExternal { tab }).is_empty(),
        "a folder is not edited"
    );
    select(&mut app, tab, Side::Remote, 1);
    let started = files(&mut app, FilesMessage::EditExternal { tab });
    assert!(
        matches!(started.as_slice(), [Effect::StartEdit { remote, .. }] if remote.as_bytes() == b"/srv/a.txt"),
        "{started:?}"
    );
    let local = dir.join("edits").join("a.txt");
    let fingerprint = heimdall_files::Fingerprint {
        size: Some(1),
        modified: Some(1),
        permissions: Some(0o100_644),
        uid_gid: Some((1000, 1000)),
    };
    files(
        &mut app,
        FilesMessage::EditStarted {
            tab,
            result: Ok(Box::new(EditSession {
                remote: RemotePath::from("/srv/a.txt"),
                name: "a.txt".to_owned(),
                local: local.clone(),
                sent: [0; 32],
                fingerprint,
                seen: None,
                candidate: None,
                refused: None,
                privileged: false,
            })),
        },
    );
    assert_eq!(
        app.notice(),
        Some(&Notice::FilesEditing("a.txt".to_owned()))
    );
    assert!(app.has_edits());
    (app, tab, local, fingerprint)
}

#[tokio::test]
async fn a_reconnected_tab_goes_on_watching_its_files_in_an_external_editor() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, local, _) = editing(dir.path()).await;
    app.update(Message::ReconnectTab(tab));
    let reopened = app.active.expect("a tab shown");
    assert_ne!(reopened, tab, "a new connection");
    let watched: Vec<_> = app
        .tab(reopened)
        .and_then(|found| found.files.as_deref())
        .map(|files| files.edits.iter().map(|edit| edit.local.clone()).collect())
        .unwrap_or_default();
    assert_eq!(watched, [local], "its saves are still sent");
    assert!(app.has_edits());
}

#[tokio::test]
async fn a_file_edited_externally_is_watched_one_look_at_a_time_and_its_saves_said() {
    use heimdall_app::Notice;
    use heimdall_app::external_edit::EditCheck;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, local, fingerprint) = editing(dir.path()).await;
    let tick = |app: &mut App| files(app, FilesMessage::EditTick);
    assert!(
        matches!(tick(&mut app).as_slice(), [Effect::CheckEdits { edits, .. }] if edits.len() == 1)
    );
    assert!(tick(&mut app).is_empty(), "one look at a time");
    let now = std::time::SystemTime::now();
    let sent = files(
        &mut app,
        FilesMessage::EditsChecked {
            tab,
            results: vec![(
                local,
                EditCheck::Sent {
                    modified: now,
                    sent: [1; 32],
                    fingerprint,
                },
            )],
        },
    );
    assert!(
        matches!(sent.as_slice(), [Effect::ListRemote { .. }]),
        "listed again"
    );
    assert_eq!(
        app.notice(),
        Some(&Notice::FilesAutoUploaded("a.txt".to_owned()))
    );
}

#[tokio::test]
async fn a_refused_save_is_said_on_the_pane_and_the_editor_reopens_without_a_new_copy() {
    use heimdall_app::external_edit::EditCheck;
    use heimdall_app::{Notice, SettingsMessage};

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, local, _) = editing(dir.path()).await;
    let tick = |app: &mut App| files(app, FilesMessage::EditTick);
    let edit = |app: &mut App| files(app, FilesMessage::EditExternal { tab });
    let now = std::time::SystemTime::now();
    assert_eq!(tick(&mut app).len(), 1, "looked at");
    files(
        &mut app,
        FilesMessage::EditsChecked {
            tab,
            results: vec![(
                local,
                EditCheck::Refused {
                    modified: now,
                    error: FilesError::ChangedOnServer,
                },
            )],
        },
    );
    assert_eq!(
        pane_error(&app, tab, Side::Remote),
        Some(FilesError::ChangedOnServer)
    );
    assert!(matches!(
        app.notice(),
        Some(Notice::FilesAutoUploadRefused {
            error: FilesError::ChangedOnServer,
            ..
        })
    ));

    // Edited already: the editor opens it again, nothing copied anew.
    assert!(matches!(
        edit(&mut app).as_slice(),
        [Effect::LaunchEditor { .. }]
    ));

    // A shell set as the editor is refused before anything runs.
    if cfg!(unix) {
        app.update(Message::Settings(SettingsMessage::ExternalEditor(
            "/bin/sh".to_owned(),
        )));
        assert!(edit(&mut app).is_empty());
        assert_eq!(
            pane_error(&app, tab, Side::Remote),
            Some(FilesError::EditorRunsFiles)
        );
    }
}

#[tokio::test]
async fn open_in_terminal_opens_a_shell_of_the_profile_in_the_folder_chosen() {
    use heimdall_app::Purpose;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let typed = |effects: &[Effect]| match effects {
        [Effect::Connect { request, .. }] => {
            assert_eq!(request.purpose, Purpose::Shell);
            request
                .profile
                .post_connect
                .to_run()
                .into_iter()
                .map(|step| step.input)
                .collect::<Vec<_>>()
        }
        other => panic!("expected a shell, got {other:?}"),
    };
    let open = |app: &mut App| files(app, FilesMessage::OpenInTerminal { tab });

    assert_eq!(typed(&open(&mut app)), ["cd -- '/srv'"], "the folder shown");
    assert_eq!(
        app.active,
        app.tabs.last().map(|t| t.id),
        "the shell is shown"
    );
    select(&mut app, tab, Side::Remote, 0);
    assert_eq!(
        typed(&open(&mut app)),
        ["cd -- '/srv/logs'"],
        "the folder selected"
    );
    select(&mut app, tab, Side::Remote, 1);
    assert_eq!(
        typed(&open(&mut app)),
        ["cd -- '/srv'"],
        "a file: its folder"
    );

    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((
                RemotePath::from("/srv/it's"),
                Vec::new(),
                LeftOut::default(),
            )),
        },
    );
    assert_eq!(
        typed(&open(&mut app)),
        [r"cd -- '/srv/it'\''s'"],
        "quoted for sh"
    );
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((
                RemotePath::from("/srv/a\nrm -rf ~"),
                Vec::new(),
                LeftOut::default(),
            )),
        },
    );
    assert!(
        open(&mut app).is_empty(),
        "a line a shell cannot carry as it is"
    );
}

#[tokio::test]
async fn open_in_terminal_on_a_direct_profile_carries_none_of_its_forwards() {
    use heimdall_core::profile::Forwards;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab_with(dir.path(), |_, profile| {
        profile.forwards = Forwards {
            socks_port: Some(1080),
            remote_bind_port: Some(8022),
            remote_local_port: Some(9000),
        };
        profile.local_forwards = vec!["8080:127.0.0.1:80".to_owned()];
    })
    .await;
    let effects = files(&mut app, FilesMessage::OpenInTerminal { tab });
    let [Effect::Connect { request, .. }] = effects.as_slice() else {
        panic!("expected a shell, got {effects:?}");
    };
    // The first tab holds those ports; nothing is asked and nothing is said for the second.
    assert_eq!(request.profile.forwards, Forwards::default());
    assert!(request.profile.local_forwards.is_empty());
    assert_eq!(request.remote_forward_approved, None);
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert!(app.notice().is_none(), "{:?}", app.notice());
}

#[tokio::test]
async fn open_in_terminal_never_opens_a_remote_forward_nobody_allowed() {
    use heimdall_app::Purpose;
    use heimdall_core::profile::{Forwards, SshGateway};

    let forwarding = |store: &mut ProfileStore, profile: &mut SshProfile| {
        store.merge_gateways([SshGateway {
            certificate_path: None,
            id: ProfileId::new("gw"),
            name: "GW".to_owned(),
            host: "gw.lab".to_owned(),
            port: 22,
            username: None,
            key_path: None,
            parent: None,
            proxy: heimdall_core::proxy::ProxySettings::default(),
        }]);
        profile.gateway = Some(ProfileId::new("gw"));
        profile.forwards = Forwards {
            remote_bind_port: Some(8022),
            remote_local_port: Some(9000),
            ..Forwards::default()
        };
    };
    // Not allowed: the shell opens without it, said so, and nothing is asked on the way.
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab_with(dir.path(), forwarding).await;
    let effects = files(&mut app, FilesMessage::OpenInTerminal { tab });
    let [Effect::Connect { request, .. }] = effects.as_slice() else {
        panic!("expected a shell, got {effects:?}");
    };
    assert_eq!(request.purpose, Purpose::Shell);
    assert_eq!(request.remote_forward_approved, None);
    assert_eq!(request.profile.forwards.remote(), None);
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert!(matches!(
        app.notice(),
        Some(heimdall_app::Notice::RemoteForwardDeclined(_))
    ));

    // Allowed: it opens with it.
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab_with(dir.path(), |store, profile| {
        forwarding(store, profile);
        store.merge([profile.clone()]);
        assert!(store.approve_remote_forward(&ProfileId::new("a"), 8022, 9000));
    })
    .await;
    let effects = files(&mut app, FilesMessage::OpenInTerminal { tab });
    let [Effect::Connect { request, .. }] = effects.as_slice() else {
        panic!("expected a shell, got {effects:?}");
    };
    assert_eq!(request.remote_forward_approved, Some((8022, 9000)));
}

#[tokio::test]
async fn closing_a_tab_with_files_in_an_external_editor_asks_first() {
    use heimdall_app::Dialog;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, _, _) = editing(dir.path()).await;
    app.update(Message::RequestCloseTab(tab));
    assert!(
        matches!(&app.dialog, Some(Dialog::ConfirmCloseEdits { tab: asked, .. }) if *asked == tab),
        "{:?}",
        app.dialog
    );
    assert!(app.tab(tab).is_some(), "still open until answered");
}

#[tokio::test]
async fn a_refused_save_can_be_sent_anyway_and_an_edit_stopped() {
    use heimdall_app::external_edit::EditCheck;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, local, fingerprint) = editing(dir.path()).await;
    let now = std::time::SystemTime::now();
    let refused = EditCheck::Refused {
        modified: now,
        error: FilesError::ChangedOnServer,
    };
    files(&mut app, FilesMessage::EditTick);
    files(
        &mut app,
        FilesMessage::EditsChecked {
            tab,
            results: vec![(local.clone(), refused)],
        },
    );
    let edit = |app: &App| {
        app.tab(tab)
            .and_then(|t| t.files.as_ref())
            .and_then(|files| files.edits.first().cloned())
    };
    assert_eq!(
        edit(&app).and_then(|edit| edit.refused),
        Some(FilesError::ChangedOnServer),
        "the refusal is kept to be shown"
    );

    let sending = files(
        &mut app,
        FilesMessage::EditSendAnyway {
            tab,
            local: local.clone(),
        },
    );
    assert!(matches!(
        sending.as_slice(),
        [Effect::SendEditAnyway { .. }]
    ));
    files(
        &mut app,
        FilesMessage::EditSentAnyway {
            tab,
            local: local.clone(),
            check: EditCheck::Sent {
                modified: now,
                sent: [2; 32],
                fingerprint,
            },
        },
    );
    assert_eq!(edit(&app).and_then(|edit| edit.refused), None, "sent");

    let opening = files(
        &mut app,
        FilesMessage::EditOpenFolder {
            tab,
            local: local.clone(),
        },
    );
    assert!(
        matches!(opening.as_slice(), [Effect::OpenFolder { folder, .. }] if Some(folder.as_path()) == local.parent()),
        "{opening:?}"
    );

    files(&mut app, FilesMessage::EditStop { tab, local });
    assert!(!app.has_edits(), "no longer watched");
    app.update(Message::RequestCloseTab(tab));
    assert!(
        !matches!(
            app.dialog,
            Some(heimdall_app::Dialog::ConfirmCloseEdits { .. })
        ),
        "nothing left to ask about"
    );
}

#[tokio::test]
async fn upload_here_picks_files_and_sends_them_together_into_the_folder_shown() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    assert!(matches!(
        files(&mut app, FilesMessage::UploadHere { tab }).as_slice(),
        [Effect::PickUploads { tab: asked }] if *asked == tab
    ));

    let first = dir.path().join("one.txt");
    let second = dir.path().join("two.txt");
    std::fs::write(&first, b"1").expect("one");
    std::fs::write(&second, b"22").expect("two");
    // Selected in the server's pane, a folder is not where they go: the folder shown is.
    select(&mut app, tab, Side::Remote, 0);
    let planned = files(
        &mut app,
        FilesMessage::UploadPicked {
            tab,
            paths: vec![first, second, dir.path().join("gone")],
        },
    );
    let request = plan_request(&planned);
    let targets: Vec<&[u8]> = request
        .roots
        .iter()
        .map(|root| root.root.remote.as_bytes())
        .collect();
    assert_eq!(targets, [&b"/srv/one.txt"[..], b"/srv/two.txt"]);
    assert_eq!(request.direction, Direction::Upload);
    let files_pane = app.tab(tab).and_then(|t| t.files.as_ref()).expect("files");
    assert!(
        files_pane.transfers.iter().any(|transfer| matches!(
            transfer.state,
            heimdall_app::files::TransferState::Failed(FilesError::NotAFile)
        )),
        "what is not there is said, the others still go"
    );
    assert!(
        files(
            &mut app,
            FilesMessage::UploadPicked {
                tab,
                paths: Vec::new()
            }
        )
        .is_empty(),
        "nothing picked"
    );
}

#[tokio::test]
async fn paste_from_explorer_uploads_the_files_copied_or_says_there_are_none() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    assert!(matches!(
        files(&mut app, FilesMessage::PasteFromExplorer { tab }).as_slice(),
        [Effect::ReadExplorerFiles { tab: asked }] if *asked == tab
    ));
    assert!(
        files(
            &mut app,
            FilesMessage::ExplorerFilesRead {
                tab,
                paths: Vec::new()
            }
        )
        .is_empty()
    );
    assert_eq!(
        app.notice(),
        Some(&heimdall_app::Notice::ExplorerHoldsNoFiles)
    );

    let copied = dir.path().join("report.pdf");
    std::fs::write(&copied, b"%PDF").expect("copied");
    let planned = files(
        &mut app,
        FilesMessage::ExplorerFilesRead {
            tab,
            paths: vec![copied],
        },
    );
    let request = plan_request(&planned);
    assert_eq!(request.roots.len(), 1);
    assert_eq!(request.roots[0].root.remote.as_bytes(), b"/srv/report.pdf");
}

/// What a local shell of these tests writes to: nothing reads it.
#[cfg(not(windows))]
#[derive(Debug)]
struct NoInput;

#[cfg(not(windows))]
impl heimdall_app::InputSink for NoInput {
    fn write(&self, _bytes: Vec<u8>) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn resize(&self, _size: heimdall_ssh::TerminalSize) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

/// The file browser docked beside a local shell started in `app`, listing `file` alone,
/// chosen.
#[cfg(not(windows))]
fn local_browser(app: &mut App, file: &Path) -> TabId {
    let (shell, attempt) = match app
        .update(Message::OpenLocal(heimdall_app::local_driver::LocalShell {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            name: "Shell".to_owned(),
            program: None,
            arguments: heimdall_term::local::LocalArguments::List(Vec::new()),
            working_directory: None,
            environment: Vec::new(),
        }))
        .as_slice()
    {
        [Effect::ConnectLocal { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("{other:?}"),
    };
    let effects = app.update(Message::Connection {
        tab: shell,
        attempt,
        event: ConnectionEvent::Connected {
            input: std::sync::Arc::new(NoInput),
        },
    });
    let [Effect::ListLocal { tab: browser, .. }] = effects.as_slice() else {
        panic!("the browser's listing: {effects:?}");
    };
    let browser = *browser;
    let name = file.file_name().expect("name");
    let request = local_request(app, browser);
    files(
        app,
        FilesMessage::LocalListed {
            tab: browser,
            request,
            result: Ok((
                file.parent().expect("folder").to_owned(),
                vec![LocalEntry {
                    name: name.to_owned(),
                    label: name.to_string_lossy().into_owned(),
                    kind: EntryKind::File,
                    size: None,
                    modified: None,
                }],
            )),
        },
    );
    select(app, browser, Side::Local, 0);
    browser
}

/// Where no clipboard holds copied files, Heimdall holds what the local file browser
/// copies: a Files tab's Paste uploads it, until the server's entries are cut or copied.
/// On Windows the system's clipboard holds it, and "Paste from Explorer" uploads it.
#[cfg(not(windows))]
#[tokio::test]
async fn files_copied_in_the_local_browser_are_uploaded_by_a_files_tabs_paste() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let copied = dir.path().join("report.pdf");
    std::fs::write(&copied, b"%PDF").expect("copied");
    let browser = local_browser(&mut app, &copied);
    assert!(!app.can_paste(tab), "nothing held yet");
    assert!(files(&mut app, FilesMessage::Copy { tab: browser }).is_empty());
    assert!(app.can_paste(tab));
    let planned = files(&mut app, FilesMessage::Paste { tab });
    let request = plan_request(&planned);
    assert_eq!(request.direction, Direction::Upload);
    assert_eq!(request.roots.len(), 1);
    assert_eq!(request.roots[0].root.remote.as_bytes(), b"/srv/report.pdf");
    assert!(app.can_paste(browser), "still held, as a copy");

    // The server's entries cut take their place, as on a clipboard.
    select(&mut app, tab, Side::Remote, 0);
    files(&mut app, FilesMessage::Cut { tab });
    assert!(!app.can_paste(browser), "no longer held");
}

/// The fingerprint a test's server file has.
fn fingerprint(size: u64) -> heimdall_files::Fingerprint {
    heimdall_files::Fingerprint {
        size: Some(size),
        modified: Some(1),
        permissions: Some(0o100_644),
        uid_gid: Some((1000, 1000)),
    }
}

/// The integrated editor of `tab`, as the core holds it.
fn open_editor(app: &App, tab: TabId) -> Option<heimdall_app::integrated_edit::IntegratedEdit> {
    app.tab(tab)
        .and_then(|found| found.files.as_ref())
        .and_then(|files| files.editor.clone())
}

/// "/srv/a.txt" opened in the integrated editor of a Files tab, stored as `encoding`.
async fn editing_inside(
    dir: &Path,
    encoding: heimdall_app::text_codec::TextEncoding,
) -> (App, TabId, heimdall_app::EditorId) {
    let (mut app, tab) = tab(dir).await;
    select(&mut app, tab, Side::Remote, 1);
    let opened = files(&mut app, FilesMessage::EditIntegrated { tab });
    let id = match opened.as_slice() {
        [Effect::OpenEditor { id, remote, .. }] if remote.as_bytes() == b"/srv/a.txt" => *id,
        other => panic!("{other:?}"),
    };
    files(
        &mut app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Ok((encoding, fingerprint(4))),
        },
    );
    (app, tab, id)
}

#[tokio::test]
async fn edit_opens_the_selected_file_in_place_of_the_lists() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    select(&mut app, tab, Side::Remote, 0);
    assert!(files(&mut app, FilesMessage::EditIntegrated { tab }).is_empty());
    assert_eq!(
        pane_error(&app, tab, Side::Remote),
        Some(FilesError::NotAFile),
        "a folder is not edited"
    );

    select(&mut app, tab, Side::Remote, 1);
    let opened = files(&mut app, FilesMessage::EditIntegrated { tab });
    let [Effect::OpenEditor { id, .. }] = opened.as_slice() else {
        panic!("{opened:?}");
    };
    let id = *id;
    let edit = open_editor(&app, tab).expect("an editor");
    assert_eq!(
        (edit.name.as_str(), edit.opened),
        ("a.txt", None),
        "read first"
    );
    assert!(
        files(&mut app, FilesMessage::EditIntegrated { tab }).is_empty(),
        "one editor at a time"
    );
    // The lists are hidden: their keys do nothing.
    assert!(
        files(
            &mut app,
            FilesMessage::Key {
                tab,
                key: FilesKey::Delete
            }
        )
        .is_empty()
    );
    assert!(app.dialog.is_none());

    // Not text: said on the lists, the editor gone.
    files(
        &mut app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Err(FilesError::LooksBinary),
        },
    );
    assert!(open_editor(&app, tab).is_none());
    assert_eq!(
        pane_error(&app, tab, Side::Remote),
        Some(FilesError::LooksBinary)
    );
}

#[tokio::test]
async fn a_save_goes_only_over_the_file_opened_and_says_how_it_went() {
    use heimdall_app::integrated_edit::EditorNotice;
    use heimdall_app::text_codec::{TextEncoding, Unencodable};

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = editing_inside(dir.path(), TextEncoding::Latin1).await;
    assert_eq!(
        open_editor(&app, tab).and_then(|edit| edit.notice),
        Some(EditorNotice::Latin1)
    );
    let save = |app: &mut App, text: &str, overwrite: bool| {
        files(
            app,
            FilesMessage::EditorSave {
                tab,
                id,
                text: text.to_owned(),
                overwrite,
            },
        )
    };
    assert!(save(&mut app, "caf\u{e9} \u{20ac}", false).is_empty());
    assert_eq!(
        open_editor(&app, tab).and_then(|edit| edit.notice),
        Some(EditorNotice::Unencodable(Unencodable {
            line: 1,
            column: 6
        })),
        "never written as another character"
    );

    let sent = save(&mut app, "caf\u{e9}", false);
    let [
        Effect::SaveEditor {
            bytes, expected, ..
        },
    ] = sent.as_slice()
    else {
        panic!("{sent:?}");
    };
    assert_eq!(bytes, &[b'c', b'a', b'f', 0xE9]);
    assert_eq!(*expected, Some(fingerprint(4)), "only over the file opened");
    assert!(
        save(&mut app, "caf\u{e9}", false).is_empty(),
        "one save at a time"
    );
    files(&mut app, FilesMessage::EditorClose { tab, id });
    let edit = open_editor(&app, tab).expect("not closed while it saves");
    assert_eq!(edit.notice, Some(EditorNotice::SaveRunning));

    files(
        &mut app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Err(FilesError::ChangedOnServer),
            dirty: true,
        },
    );
    let edit = open_editor(&app, tab).expect("kept");
    assert_eq!(edit.notice, Some(EditorNotice::ChangedOnServer));
    assert!(!edit.saving && edit.dirty);
    let overwrite = save(&mut app, "caf\u{e9}", true);
    assert!(
        matches!(
            overwrite.as_slice(),
            [Effect::SaveEditor { expected: None, .. }]
        ),
        "over whatever is there, as asked: {overwrite:?}"
    );
    files(
        &mut app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Ok(fingerprint(9)),
            dirty: false,
        },
    );
    let edit = open_editor(&app, tab).expect("kept");
    assert_eq!(edit.notice, Some(EditorNotice::Saved));
    assert_eq!(edit.opened, Some((TextEncoding::Latin1, fingerprint(9))));
    assert!(!edit.dirty);
}

#[tokio::test]
async fn reload_drops_the_text_and_reads_the_changed_server_file_again() {
    use heimdall_app::integrated_edit::EditorNotice;
    use heimdall_app::text_codec::TextEncoding;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = editing_inside(dir.path(), TextEncoding::Utf8 { bom: false }).await;
    let reload = |app: &mut App, tab, id| files(app, FilesMessage::EditorReload { tab, id });
    files(
        &mut app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    );
    assert!(
        reload(&mut app, tab, id).is_empty(),
        "only once a save found the file changed"
    );
    assert_eq!(open_editor(&app, tab).expect("kept").id, id);

    let sent = files(
        &mut app,
        FilesMessage::EditorSave {
            tab,
            id,
            text: "mine".to_owned(),
            overwrite: false,
        },
    );
    assert!(matches!(sent.as_slice(), [Effect::SaveEditor { .. }]));
    assert!(
        reload(&mut app, tab, id).is_empty(),
        "not while a save is under way"
    );
    files(
        &mut app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Err(FilesError::ChangedOnServer),
            dirty: true,
        },
    );
    assert_eq!(
        open_editor(&app, tab).and_then(|edit| edit.notice),
        Some(EditorNotice::ChangedOnServer)
    );

    let read = reload(&mut app, tab, id);
    assert!(
        matches!(read.as_slice(), [Effect::OpenEditor { id: same, .. }] if *same == id),
        "the same editor reads the file again: {read:?}"
    );
    let edit = open_editor(&app, tab).expect("kept while it reads");
    assert!(edit.dirty, "nothing is dropped before the read is in");
    assert_eq!(edit.notice, Some(EditorNotice::ChangedOnServer));
    assert!(reload(&mut app, tab, id).is_empty(), "one read at a time");
    assert!(
        files(
            &mut app,
            FilesMessage::EditorSave {
                tab,
                id,
                text: "mine".to_owned(),
                overwrite: true,
            },
        )
        .is_empty(),
        "no save while the file is read again"
    );
}

#[tokio::test]
async fn a_reload_that_fails_keeps_the_edit_and_a_retry_replaces_it() {
    use heimdall_app::integrated_edit::EditorNotice;
    use heimdall_app::text_codec::TextEncoding;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = editing_inside(dir.path(), TextEncoding::Utf8 { bom: false }).await;
    let reload = |app: &mut App, tab, id| files(app, FilesMessage::EditorReload { tab, id });
    files(
        &mut app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    );
    files(
        &mut app,
        FilesMessage::EditorSave {
            tab,
            id,
            text: "mine".to_owned(),
            overwrite: false,
        },
    );
    files(
        &mut app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Err(FilesError::ChangedOnServer),
            dirty: true,
        },
    );
    assert!(matches!(
        reload(&mut app, tab, id).as_slice(),
        [Effect::OpenEditor { .. }]
    ));

    // The read fails: the editor, its text and the way to try again stay.
    files(
        &mut app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Err(FilesError::SessionClosed),
        },
    );
    let edit = open_editor(&app, tab).expect("kept after a failed read");
    assert!(edit.dirty);
    assert_eq!(
        edit.notice,
        Some(EditorNotice::ReloadFailed(FilesError::SessionClosed))
    );

    // Tried again, it reads: the server's text replaces the edit.
    assert!(matches!(
        reload(&mut app, tab, id).as_slice(),
        [Effect::OpenEditor { .. }]
    ));
    files(
        &mut app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Ok((TextEncoding::Utf8 { bom: false }, fingerprint(7))),
        },
    );
    let edit = open_editor(&app, tab).expect("reloaded");
    assert_eq!(edit.id, id);
    assert!(!edit.dirty);
    assert_eq!(edit.notice, Some(EditorNotice::Reloaded));
    assert_eq!(
        edit.opened,
        Some((TextEncoding::Utf8 { bom: false }, fingerprint(7)))
    );
}

#[tokio::test]
async fn text_not_saved_is_asked_about_before_it_is_lost() {
    use heimdall_app::text_codec::TextEncoding;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = editing_inside(dir.path(), TextEncoding::Utf8 { bom: false }).await;
    files(&mut app, FilesMessage::EditorClose { tab, id });
    assert!(open_editor(&app, tab).is_none(), "nothing to lose: closed");

    let (mut app, tab, id) = editing_inside(dir.path(), TextEncoding::Utf8 { bom: false }).await;
    files(
        &mut app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    );
    files(&mut app, FilesMessage::EditorClose { tab, id });
    assert!(matches!(
        &app.dialog,
        Some(Dialog::ConfirmDiscardEditor { name, .. }) if name == "a.txt"
    ));
    app.update(Message::DismissDialog);
    assert!(open_editor(&app, tab).is_some(), "kept");

    app.update(Message::RequestCloseTab(tab));
    assert!(matches!(
        &app.dialog,
        Some(Dialog::ConfirmCloseEditor { tab: asked, .. }) if *asked == tab
    ));
    app.update(Message::DismissDialog);
    app.update(Message::WindowCloseRequested);
    assert_eq!(
        app.dialog,
        Some(Dialog::ConfirmExit {
            live: 1,
            unsaved: 1
        })
    );
    app.update(Message::DismissDialog);

    // A reconnection keeps the text: saved once connected again.
    app.update(Message::ReconnectTab(tab));
    let reopened = app.active.expect("a tab shown");
    assert_eq!(open_editor(&app, reopened).map(|edit| edit.id), Some(id));

    files(&mut app, FilesMessage::EditorClose { tab: reopened, id });
    app.update(Message::ConfirmDialog);
    assert!(open_editor(&app, reopened).is_none(), "discarded as asked");
}

#[tokio::test]
async fn a_file_too_large_for_the_integrated_editor_points_to_the_external_one() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let large = RemoteEntry {
        name: b"dump.sql".to_vec(),
        label: "dump.sql".to_owned(),
        kind: EntryKind::File,
        size: Some(heimdall_app::integrated_edit::INTEGRATED_EDIT_LIMIT + 1),
        modified: None,
        permissions: None,
        owner: None,
        owner_name: None,
        group: None,
        inode: None,
    };
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((RemotePath::from("/srv"), vec![large], LeftOut::default())),
        },
    );
    select(&mut app, tab, Side::Remote, 0);
    assert!(files(&mut app, FilesMessage::EditIntegrated { tab }).is_empty());
    assert_eq!(
        pane_error(&app, tab, Side::Remote),
        Some(FilesError::TooLargeForEditor)
    );
    assert!(
        matches!(
            files(&mut app, FilesMessage::EditExternal { tab }).as_slice(),
            [] | [Effect::StartEdit { .. }]
        ),
        "the external editor still takes it"
    );
}

#[tokio::test]
async fn a_save_answered_after_a_reconnection_reaches_the_editor_where_it_went() {
    use heimdall_app::integrated_edit::EditorNotice;
    use heimdall_app::text_codec::TextEncoding;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = editing_inside(dir.path(), TextEncoding::Utf8 { bom: false }).await;
    files(
        &mut app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    );
    let sent = files(
        &mut app,
        FilesMessage::EditorSave {
            tab,
            id,
            text: "new".to_owned(),
            overwrite: false,
        },
    );
    assert!(matches!(sent.as_slice(), [Effect::SaveEditor { .. }]));
    app.update(Message::ReconnectTab(tab));
    let reopened = app.active.expect("a tab shown");
    assert_ne!(reopened, tab);

    // The answer names the tab the save started in: it reaches the editor all the same.
    files(
        &mut app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Err(FilesError::SessionClosed),
            dirty: true,
        },
    );
    let edit = open_editor(&app, reopened).expect("moved");
    assert!(!edit.saving, "not stuck saving");
    assert_eq!(
        edit.notice,
        Some(EditorNotice::Failed(FilesError::SessionClosed))
    );
}

#[tokio::test]
async fn closing_the_editor_never_takes_the_place_of_another_question() {
    use heimdall_app::text_codec::TextEncoding;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = editing_inside(dir.path(), TextEncoding::Utf8 { bom: false }).await;
    files(
        &mut app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    );
    app.update(Message::RequestCloseTab(tab));
    let asked = app.dialog.clone();
    assert!(matches!(asked, Some(Dialog::ConfirmCloseEditor { .. })));
    files(&mut app, FilesMessage::EditorClose { tab, id });
    assert_eq!(app.dialog, asked, "the question on screen stays");
}

#[tokio::test]
async fn opening_a_text_file_edits_it_and_a_binary_one_is_offered_for_download() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let open = |app: &mut App| {
        files(
            app,
            FilesMessage::Open {
                tab,
                side: Side::Remote,
                index: 1,
            },
        )
    };
    let opened = open(&mut app);
    let [Effect::OpenEditor { id, .. }] = opened.as_slice() else {
        panic!("{opened:?}");
    };
    let id = *id;
    assert!(open_editor(&app, tab).is_some_and(|edit| edit.from_open));

    // Not text: the C# "Binary file" question, its download on yes.
    files(
        &mut app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Err(FilesError::LooksBinary),
        },
    );
    assert!(open_editor(&app, tab).is_none());
    assert!(
        matches!(&app.dialog, Some(Dialog::ConfirmDownloadBinary { name, .. }) if name == "a.txt"),
        "{:?}",
        app.dialog
    );
    assert_eq!(
        pane_error(&app, tab, Side::Remote),
        None,
        "asked, not an error"
    );
    let downloaded = app.update(Message::ConfirmDialog);
    assert_eq!(plan_request(&downloaded).direction, Direction::Download);
}

#[tokio::test]
async fn opening_a_file_too_large_to_edit_downloads_it_as_before() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let large = RemoteEntry {
        name: b"dump.sql".to_vec(),
        label: "dump.sql".to_owned(),
        kind: EntryKind::File,
        size: Some(heimdall_app::integrated_edit::INTEGRATED_EDIT_LIMIT + 1),
        modified: None,
        permissions: None,
        owner: None,
        owner_name: None,
        group: None,
        inode: None,
    };
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((RemotePath::from("/srv"), vec![large], LeftOut::default())),
        },
    );
    let opened = files(
        &mut app,
        FilesMessage::Open {
            tab,
            side: Side::Remote,
            index: 0,
        },
    );
    assert_eq!(plan_request(&opened).direction, Direction::Download);
    assert!(open_editor(&app, tab).is_none());
}

#[tokio::test]
async fn the_csharp_file_browser_keys_hold_paste_select_and_transfer() {
    use heimdall_app::Notice;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    // Nothing held: Ctrl+V pastes what Explorer copied.
    assert!(matches!(
        key(&mut app, tab, FilesKey::Paste).as_slice(),
        [Effect::ReadExplorerFiles { tab: asked }] if *asked == tab
    ));

    // Ctrl+A then Ctrl+X on the server's pane: every entry held.
    key(&mut app, tab, FilesKey::Focus(Side::Remote));
    key(&mut app, tab, FilesKey::SelectAll);
    let listed = app
        .tab(tab)
        .and_then(|t| t.files.as_ref())
        .map(|files| (files.remote.chosen().len(), files.remote.entries.len()))
        .expect("files");
    assert_eq!(listed.0, listed.1, "every entry");
    key(&mut app, tab, FilesKey::Cut);
    assert_eq!(app.notice(), Some(&Notice::FilesCut(listed.1)));
    assert!(app.can_paste(tab));
    // Something held: Ctrl+V pastes it, Explorer is not read.
    assert!(
        !matches!(
            key(&mut app, tab, FilesKey::Paste).as_slice(),
            [Effect::ReadExplorerFiles { .. }]
        ),
        "the entries held"
    );

    // This computer's pane holds nothing on Ctrl+C: the clipboard is the server's.
    key(&mut app, tab, FilesKey::Focus(Side::Local));
    select(&mut app, tab, Side::Local, 1);
    key(&mut app, tab, FilesKey::Focus(Side::Local));
    assert!(key(&mut app, tab, FilesKey::Copy).is_empty());

    // F7 asks a new folder's name; Ctrl+Shift+U plans the upload of what is chosen.
    key(&mut app, tab, FilesKey::NewFolder);
    assert!(
        matches!(app.dialog, Some(Dialog::AskName { .. })),
        "{:?}",
        app.dialog
    );
    app.update(Message::DismissDialog);
    assert!(matches!(
        key(&mut app, tab, FilesKey::Upload).as_slice(),
        [Effect::PlanTransfer { .. }]
    ));
}

/// Confirms the open dialog.
fn app_confirm() -> Message {
    Message::ConfirmDialog
}

/// The path the entry of a run being worked on is about, from the step `effects` start.
fn step_path(effects: &[Effect]) -> Option<Vec<u8>> {
    effects.iter().find_map(|effect| match effect {
        Effect::FileBatchStep { operation, .. } => Some(match &**operation {
            FileOperation::RemoteRemove { path, .. }
            | FileOperation::RemoteSetPermissions { path, .. } => path.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        }),
        _ => None,
    })
}

/// Starts a run with `start` and has every entry go: the paths, in the order worked on.
fn run_batch(app: &mut App, tab: TabId, start: Message) -> Vec<Vec<u8>> {
    let mut paths = Vec::new();
    let mut effects = app.update(start);
    while let Some(path) = step_path(&effects) {
        paths.push(path);
        effects = files(
            app,
            FilesMessage::BatchStepDone {
                tab,
                result: Ok(()),
            },
        );
    }
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::ListRemote { .. })),
        "listed again once over: {effects:?}"
    );
    paths
}

#[tokio::test]
async fn a_run_says_where_it_is_can_be_stopped_and_sums_up_what_failed() {
    use heimdall_app::Notice;
    use heimdall_app::files::{BatchKind, BatchOutcome};

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let batch = |app: &App| {
        app.tab(tab)
            .and_then(|tab| tab.files.as_ref())
            .and_then(|files| files.batch.as_ref())
            .map(|batch| (batch.current.clone(), batch.done, batch.total))
    };
    // Both entries of the server, marked once: the marks stay after a run.
    toggle(&mut app, tab, Side::Remote, 0);
    toggle(&mut app, tab, Side::Remote, 1);
    let ask_delete = |app: &mut App| {
        files(
            app,
            FilesMessage::AskDelete {
                tab,
                side: Side::Remote,
            },
        );
        assert!(
            matches!(app.dialog, Some(Dialog::ConfirmDelete { count: 2, .. })),
            "{:?}",
            app.dialog
        );
    };
    ask_delete(&mut app);
    assert!(step_path(&app.update(Message::ConfirmDialog)).is_some());
    assert_eq!(batch(&app), Some(("logs".to_owned(), 0, 2)));
    // Another delete waits for this one.
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    assert_eq!(app.dialog, None);

    // The first fails, the second goes: the failure is summed up, named.
    let next = files(
        &mut app,
        FilesMessage::BatchStepDone {
            tab,
            result: Err(FilesError::Exists),
        },
    );
    assert_eq!(step_path(&next), Some(b"/srv/a.txt".to_vec()));
    assert_eq!(batch(&app), Some(("a.txt".to_owned(), 1, 2)));
    files(
        &mut app,
        FilesMessage::BatchStepDone {
            tab,
            result: Ok(()),
        },
    );
    assert_eq!(batch(&app), None);
    assert_eq!(
        app.notice(),
        Some(&Notice::FilesBatch(BatchOutcome::Failed {
            kind: BatchKind::Delete,
            failed: 1,
            total: 2,
            first: "logs".to_owned(),
            reason: FilesError::Exists,
            not_tried_as_root: 0,
        }))
    );

    // Stopped: the entry being worked on finishes, no other starts.
    ask_delete(&mut app);
    app.update(Message::ConfirmDialog);
    files(&mut app, FilesMessage::StopBatch { tab });
    let over = files(
        &mut app,
        FilesMessage::BatchStepDone {
            tab,
            result: Ok(()),
        },
    );
    assert!(step_path(&over).is_none(), "nothing more started");
    assert_eq!(
        app.notice(),
        Some(&Notice::FilesBatch(BatchOutcome::Stopped {
            kind: BatchKind::Delete,
            done: 1,
            total: 2,
        }))
    );
}

#[tokio::test]
async fn the_server_pane_alone_asks_for_files_to_upload_or_a_folder_to_download_into() {
    use heimdall_app::files::TransferState;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    files(&mut app, FilesMessage::ToggleLocal { tab });
    // As the C# SFTP pane: no local pane to send from, the files are asked for.
    assert!(matches!(
        key(&mut app, tab, FilesKey::Upload).as_slice(),
        [Effect::PickUploads { tab: asked }] if *asked == tab
    ));
    assert!(
        key(&mut app, tab, FilesKey::Download).is_empty(),
        "nothing chosen on the server: nothing asked"
    );
    select(&mut app, tab, Side::Remote, 1);
    let asked = key(&mut app, tab, FilesKey::Download);
    let [Effect::PickDownloadFolder { tab: asked, start }] = asked.as_slice() else {
        panic!("{asked:?}");
    };
    assert_eq!(*asked, tab);
    let first = start.clone();

    // A folder the picker gives exists.
    let picked = dir.path().join("picked");
    std::fs::create_dir(&picked).expect("picked");
    let effects = files(
        &mut app,
        FilesMessage::DownloadFolderPicked {
            tab,
            folder: picked.clone(),
        },
    );
    let request = plan_request(&effects);
    assert_eq!(request.direction, Direction::Download);
    assert_eq!(request.roots[0].root.local, picked.join("a.txt"));
    // A large folder's walk says how far it got while the transfer is prepared.
    let rows = request.rows.clone();
    files(
        &mut app,
        FilesMessage::Scanning {
            tab,
            rows,
            entries: 25,
        },
    );
    let pane = app
        .tab(tab)
        .and_then(|found| found.files.as_ref())
        .expect("files");
    let preparing = pane
        .transfers
        .iter()
        .find(|transfer| transfer.state == TransferState::Preparing)
        .expect("being planned");
    assert_eq!(preparing.scanned, Some(25));

    // The next picker opens where that download went, as the C# remembers it.
    let again = files(&mut app, FilesMessage::PickDownloadFolder { tab });
    assert!(
        matches!(again.as_slice(), [Effect::PickDownloadFolder { start, .. }] if start.as_deref() == Some(picked.as_path())),
        "{again:?}, first {first:?}"
    );
}

#[test]
fn a_full_local_disk_is_told_apart_as_the_csharp() {
    let full = std::io::Error::from(std::io::ErrorKind::StorageFull);
    assert_eq!(FilesError::local(&full), FilesError::LocalDiskFull);
    let other = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    assert!(matches!(
        FilesError::local(&other),
        FilesError::Local { .. }
    ));
    assert_eq!(
        heimdall_files::RemoteError::local(&full),
        heimdall_files::RemoteError::LocalDiskFull
    );
}

/// A download's walk of a large folder says how far it got every 25 entries, as the C#
/// `ReportDownloadScan`.
#[cfg(unix)]
#[tokio::test]
async fn a_download_walk_reports_its_entries_every_25() {
    use tokio_util::sync::CancellationToken;

    let Some((_server, client)) = common::start().await else {
        return;
    };
    let dir = tempfile::tempdir().expect("dir");
    let folder = dir.path().join("folder");
    std::fs::create_dir(&folder).expect("folder");
    for index in 0..60 {
        std::fs::write(folder.join(format!("file{index}")), b"x").expect("file");
    }
    let client = RemoteSession::Sftp(client);
    let root = heimdall_files::Root {
        remote: common::remote(&folder),
        local: dir.path().join("copy"),
        kind: Kind::Folder,
        stamp: heimdall_files::Stamp::default(),
    };
    let mut reports = Vec::new();
    common::step(client.plan_download_reporting(
        std::slice::from_ref(&root),
        &CancellationToken::new(),
        &mut |entries| reports.push(entries),
    ))
    .await
    .expect("planned");
    assert_eq!(reports, [25, 50]);
}

/// The folder entry at the top of `side`, "logs" or "docs", opened: its listing on its
/// way, the entries of the folder left still shown.
fn another_on_its_way(app: &mut App, tab: TabId, side: Side) -> Vec<Effect> {
    files(
        app,
        FilesMessage::Open {
            tab,
            side,
            index: 0,
        },
    )
}

#[tokio::test]
async fn a_servers_entry_is_acted_on_in_the_folder_it_was_listed_from() {
    use heimdall_app::files::FileProperties;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Remote;
    assert!(matches!(
        another_on_its_way(&mut app, tab, side).as_slice(),
        [Effect::ListRemote { path, .. }] if path.as_bytes() == b"/srv/logs"
    ));

    for failed in [false, true] {
        if failed {
            // The listing failed: its entries never came, those of "/srv" stay shown.
            let request = remote_request(&mut app, tab);
            files(
                &mut app,
                FilesMessage::RemoteListed {
                    tab,
                    request,
                    result: Err(FilesError::IsLink),
                },
            );
        }
        select(&mut app, tab, side, 1);
        let effects = files(&mut app, FilesMessage::CopyPath { tab, side });
        assert!(
            matches!(effects.as_slice(), [Effect::WriteClipboard(text)] if text == "/srv/a.txt"),
            "failed {failed}: {effects:?}"
        );
    }

    files(&mut app, FilesMessage::ShowProperties { tab, side });
    assert!(matches!(
        &app.dialog,
        Some(Dialog::FileProperties(properties))
            if **properties == FileProperties {
                name: "a.txt".to_owned(),
                kind: EntryKind::File,
                size: Some(4096),
                modified: None,
                permissions: None,
                owner: None,
                owner_name: None,
                group: None,
                path: "/srv/a.txt".to_owned(),
            }
    ));
    app.update(Message::DismissDialog);

    files(&mut app, FilesMessage::AskRename { tab, side });
    files(&mut app, FilesMessage::NameEdited("c.txt".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteRename { from, to, .. } => {
            assert_eq!(from.as_bytes(), b"/srv/a.txt");
            assert_eq!(to.as_bytes(), b"/srv/c.txt");
        }
        other => panic!("{other:?}"),
    }

    select(&mut app, tab, side, 1);
    files(&mut app, FilesMessage::AskDelete { tab, side });
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteRemove { path, .. } => assert_eq!(path.as_bytes(), b"/srv/a.txt"),
        other => panic!("{other:?}"),
    }
    files(
        &mut app,
        FilesMessage::BatchStepDone {
            tab,
            result: Ok(()),
        },
    );

    select(&mut app, tab, side, 1);
    let effects = files(&mut app, FilesMessage::EditIntegrated { tab });
    assert!(
        matches!(effects.as_slice(), [Effect::OpenEditor { remote, .. }] if remote.as_bytes() == b"/srv/a.txt"),
        "{effects:?}"
    );
}

#[tokio::test]
async fn a_servers_entry_is_moved_and_opened_from_the_folder_it_was_listed_from() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Remote;
    another_on_its_way(&mut app, tab, side);

    select(&mut app, tab, side, 1);
    let effects = files(
        &mut app,
        FilesMessage::DropEntries {
            tab,
            from: side,
            onto: side,
            into: Some(0),
        },
    );
    let moves = match effects.as_slice() {
        [Effect::MoveRemote { moves, .. }] => moves.clone(),
        other => panic!("expected a move, got {other:?}"),
    };
    assert_eq!(
        moves,
        vec![(
            RemotePath::from("/srv/a.txt"),
            RemotePath::from("/srv/logs/a.txt")
        )]
    );

    // Opening the folder entry again lists it, not a folder of its name inside it.
    assert!(matches!(
        another_on_its_way(&mut app, tab, side).as_slice(),
        [Effect::ListRemote { path, .. }] if path.as_bytes() == b"/srv/logs"
    ));

    // A new folder is made in the folder named above the list once it is listed, which is
    // listed again once it is made.
    let request = remote_request(&mut app, tab);
    arrived(&mut app, tab, side, request, Ok(("/srv/logs", &[])));
    files(&mut app, FilesMessage::AskNewFolder { tab, side });
    files(&mut app, FilesMessage::NameEdited("fresh".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteMakeFolder { path, .. } => {
            assert_eq!(path.as_bytes(), b"/srv/logs/fresh");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_entry_of_this_computer_is_acted_on_in_the_folder_it_was_listed_from() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Local;
    let docs = dir.path().join("docs");
    let listed = dir.path().join("b.txt");
    assert!(matches!(
        another_on_its_way(&mut app, tab, side).as_slice(),
        [Effect::ListLocal { path, .. }] if *path == docs
    ));

    select(&mut app, tab, side, 1);
    let shown = listed.display().to_string();
    let effects = files(&mut app, FilesMessage::CopyPath { tab, side });
    assert!(
        matches!(effects.as_slice(), [Effect::WriteClipboard(text)] if *text == shown),
        "{effects:?}"
    );

    files(&mut app, FilesMessage::AskRename { tab, side });
    files(&mut app, FilesMessage::NameEdited("d.txt".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::LocalRename { from, to } => {
            assert_eq!(from, listed);
            assert_eq!(to, dir.path().join("d.txt"));
        }
        other => panic!("{other:?}"),
    }

    select(&mut app, tab, side, 1);
    files(&mut app, FilesMessage::AskDelete { tab, side });
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::LocalRemove { path } => assert_eq!(path, listed),
        other => panic!("{other:?}"),
    }
    files(
        &mut app,
        FilesMessage::BatchStepDone {
            tab,
            result: Ok(()),
        },
    );

    select(&mut app, tab, side, 1);
    let effects = files(
        &mut app,
        FilesMessage::DropEntries {
            tab,
            from: side,
            onto: side,
            into: Some(0),
        },
    );
    match operation(&effects) {
        FileOperation::LocalRename { from, to } => {
            assert_eq!(from, listed);
            assert_eq!(to, docs.join("b.txt"));
        }
        other => panic!("{other:?}"),
    }

    // Sent to the server, from where it was listed.
    select(&mut app, tab, side, 1);
    let effects = files(
        &mut app,
        FilesMessage::DropEntries {
            tab,
            from: side,
            onto: Side::Remote,
            into: None,
        },
    );
    assert_eq!(plan_request(&effects).roots[0].root.local, listed);

    assert!(matches!(
        another_on_its_way(&mut app, tab, side).as_slice(),
        [Effect::ListLocal { path, .. }] if *path == docs
    ));
}

#[tokio::test]
async fn new_permissions_go_to_the_entry_in_the_folder_it_was_listed_from() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Remote;
    another_on_its_way(&mut app, tab, side);
    select(&mut app, tab, side, 1);
    files(&mut app, FilesMessage::AskPermissions { tab, side });
    files(&mut app, FilesMessage::NameEdited("640".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteSetPermissions { path, mode, .. } => {
            assert_eq!(path.as_bytes(), b"/srv/a.txt");
            assert_eq!(mode, 0o640);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn what_was_asked_about_is_acted_on_even_once_another_listing_arrived() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Remote;
    let arrives = |app: &mut App| {
        let request = remote_request(app, tab);
        files(
            app,
            FilesMessage::RemoteListed {
                tab,
                request,
                result: Ok((
                    RemotePath::from("/srv/logs"),
                    vec![remote_entry("a.txt", EntryKind::File)],
                    LeftOut::default(),
                )),
            },
        );
    };
    another_on_its_way(&mut app, tab, side);
    select(&mut app, tab, side, 1);
    files(&mut app, FilesMessage::AskRename { tab, side });
    arrives(&mut app);
    files(&mut app, FilesMessage::NameEdited("c.txt".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteRename { from, to, .. } => {
            assert_eq!(from.as_bytes(), b"/srv/a.txt", "the one asked about");
            assert_eq!(to.as_bytes(), b"/srv/c.txt");
        }
        other => panic!("{other:?}"),
    }

    files(&mut app, FilesMessage::Up { tab, side });
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((
                RemotePath::from("/srv"),
                vec![
                    remote_entry("logs", EntryKind::Directory),
                    remote_entry("a.txt", EntryKind::File),
                ],
                LeftOut::default(),
            )),
        },
    );
    another_on_its_way(&mut app, tab, side);
    select(&mut app, tab, side, 1);
    files(&mut app, FilesMessage::AskDelete { tab, side });
    arrives(&mut app);
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteRemove { path, .. } => {
            assert_eq!(path.as_bytes(), b"/srv/a.txt", "the one asked about");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn after_a_failed_listing_the_folder_shown_is_the_one_listed() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Remote;
    let failed = |app: &mut App| {
        let request = remote_request(app, tab);
        files(
            app,
            FilesMessage::RemoteListed {
                tab,
                request,
                result: Err(FilesError::IsLink),
            },
        );
    };
    another_on_its_way(&mut app, tab, side);
    failed(&mut app);
    let pane = app.tab(tab).and_then(|t| t.files.as_ref()).expect("files");
    assert_eq!(pane.remote.path, RemotePath::from("/srv"), "named again");
    assert_eq!(pane.remote.error, Some(FilesError::IsLink));

    // A new folder, an upload: into the folder shown, not the one that failed.
    files(&mut app, FilesMessage::AskNewFolder { tab, side });
    files(&mut app, FilesMessage::NameEdited("fresh".to_owned()));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteMakeFolder { path, .. } => assert_eq!(path.as_bytes(), b"/srv/fresh"),
        other => panic!("{other:?}"),
    }
    select(&mut app, tab, Side::Local, 1);
    let effects = files(
        &mut app,
        FilesMessage::DropEntries {
            tab,
            from: Side::Local,
            onto: side,
            into: None,
        },
    );
    assert_eq!(
        plan_request(&effects).roots[0].root.remote,
        RemotePath::from("/srv/b.txt")
    );
    stop_planning(&mut app, tab);

    // Back goes to the folder shown before the one that failed, never to it.
    another_on_its_way(&mut app, tab, side);
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((
                RemotePath::from("/srv/logs"),
                vec![remote_entry("old", EntryKind::Directory)],
                LeftOut::default(),
            )),
        },
    );
    another_on_its_way(&mut app, tab, side);
    failed(&mut app);
    another_on_its_way(&mut app, tab, side);
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((
                RemotePath::from("/srv/logs/old"),
                Vec::new(),
                LeftOut::default(),
            )),
        },
    );
    let back = files(&mut app, FilesMessage::Back { tab, side });
    assert!(
        matches!(back.as_slice(), [Effect::ListRemote { path, .. }] if path.as_bytes() == b"/srv/logs"),
        "{back:?}"
    );
}

/// The listing `effects` asked for, on either side, and its folder.
fn asked(effects: &[Effect]) -> (heimdall_app::files::ListingRequest, String) {
    match effects {
        [Effect::ListRemote { request, path, .. }] => (*request, path.display()),
        [Effect::ListLocal { request, path, .. }] => (*request, path.display().to_string()),
        other => panic!("{other:?}"),
    }
}

/// `side` sent to `folder`, typed in its path bar: the listing asked for.
fn go_to(
    app: &mut App,
    tab: TabId,
    side: Side,
    folder: &str,
) -> heimdall_app::files::ListingRequest {
    files(
        app,
        FilesMessage::PathEdited {
            tab,
            side,
            text: folder.to_owned(),
        },
    );
    asked(&files(app, FilesMessage::GoTo { tab, side })).0
}

/// The listing `request` of `side` arrived: `folder` and the files `names`, or `error`.
fn arrived(
    app: &mut App,
    tab: TabId,
    side: Side,
    request: heimdall_app::files::ListingRequest,
    listed: Result<(&str, &[&str]), FilesError>,
) {
    let message = match side {
        Side::Remote => FilesMessage::RemoteListed {
            tab,
            request,
            result: listed.map(|(folder, names)| {
                let entries = names
                    .iter()
                    .map(|name| remote_entry(name, EntryKind::File))
                    .collect();
                (RemotePath::from(folder), entries, LeftOut::default())
            }),
        },
        Side::Local => FilesMessage::LocalListed {
            tab,
            request,
            result: listed.map(|(folder, names)| {
                let entries = names
                    .iter()
                    .map(|name| LocalEntry {
                        name: (*name).into(),
                        label: (*name).to_owned(),
                        kind: EntryKind::File,
                        size: Some(1),
                        modified: None,
                    })
                    .collect();
                (PathBuf::from(folder), entries)
            }),
        },
    };
    files(app, message);
}

/// What `side` shows: the folder named, the labels of its entries, and whether a listing
/// is on its way.
fn shown(app: &App, tab: TabId, side: Side) -> (String, Vec<String>, bool) {
    let files = app.tab(tab).and_then(|t| t.files.as_ref()).expect("files");
    match side {
        Side::Remote => (
            files.remote.path.display(),
            files
                .remote
                .entries
                .iter()
                .map(|e| e.label.clone())
                .collect(),
            files.remote.loading,
        ),
        Side::Local => (
            files.local.path.display().to_string(),
            files
                .local
                .entries
                .iter()
                .map(|e| e.label.clone())
                .collect(),
            files.local.loading,
        ),
    }
}

#[tokio::test]
async fn the_listing_asked_for_last_is_shown_whatever_order_they_come_in() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    for side in [Side::Remote, Side::Local] {
        let folder = |name: &str| match side {
            Side::Remote => format!("/srv/{name}"),
            Side::Local => dir.path().join(name).display().to_string(),
        };
        let start = shown(&app, tab, side).0;

        // Two folders asked for one after the other: the second's listing comes first, the
        // first's after it, and is not shown.
        let first = go_to(&mut app, tab, side, &folder("first"));
        let second = go_to(&mut app, tab, side, &folder("second"));
        assert_ne!(first, second);
        arrived(
            &mut app,
            tab,
            side,
            second,
            Ok((&folder("second"), &["new"])),
        );
        arrived(&mut app, tab, side, first, Ok((&folder("first"), &["old"])));
        assert_eq!(
            shown(&app, tab, side),
            (folder("second"), vec!["new".to_owned()], false),
            "{side:?}: the one asked for last"
        );
        // The folder left is the one shown before, never the one that came late.
        let (back, to) = asked(&files(&mut app, FilesMessage::Back { tab, side }));
        assert_eq!(to, start, "{side:?}");
        arrived(&mut app, tab, side, back, Ok((&start, &[])));

        // A failure of a listing asked for before another: no error shown, the folder named
        // stays, the other one still awaited and shown when it comes.
        let failing = go_to(&mut app, tab, side, &folder("gone"));
        let awaited = go_to(&mut app, tab, side, &folder("third"));
        arrived(&mut app, tab, side, failing, Err(FilesError::IsLink));
        assert_eq!(shown(&app, tab, side), (start.clone(), Vec::new(), true));
        assert_eq!(pane_error(&app, tab, side), None, "{side:?}");
        arrived(&mut app, tab, side, awaited, Ok((&folder("third"), &["x"])));
        assert_eq!(
            shown(&app, tab, side),
            (folder("third"), vec!["x".to_owned()], false)
        );

        // Given up with Escape, then another asked for: the one given up, coming between,
        // is not shown, and the other one still is when it comes.
        let given_up = go_to(&mut app, tab, side, &folder("fourth"));
        key(&mut app, tab, FilesKey::CancelLoad);
        let next = go_to(&mut app, tab, side, &folder("fifth"));
        arrived(
            &mut app,
            tab,
            side,
            given_up,
            Ok((&folder("fourth"), &["late"])),
        );
        assert_eq!(
            shown(&app, tab, side),
            (folder("third"), vec!["x".to_owned()], true),
            "{side:?}: the one given up is not shown"
        );
        arrived(&mut app, tab, side, next, Ok((&folder("fifth"), &["y"])));
        assert_eq!(
            shown(&app, tab, side),
            (folder("fifth"), vec!["y".to_owned()], false)
        );

        // Given up with nothing asked after it: still not shown when it comes.
        let given_up = go_to(&mut app, tab, side, &folder("sixth"));
        key(&mut app, tab, FilesKey::CancelLoad);
        arrived(&mut app, tab, side, given_up, Err(FilesError::IsLink));
        assert_eq!(
            shown(&app, tab, side),
            (folder("fifth"), vec!["y".to_owned()], false)
        );
        assert_eq!(pane_error(&app, tab, side), None, "{side:?}");
    }
}

/// `message` sent to `tab`, whose local entry "b.txt" is chosen, the keys on its server's
/// pane: nothing done, nothing asked, and the status says a listing is on its way.
fn refused(app: &mut App, tab: TabId, message: FilesMessage) {
    use heimdall_app::Notice;

    let said = format!("{message:?}");
    // Another notice said first.
    files(
        app,
        FilesMessage::CopyPath {
            tab,
            side: Side::Local,
        },
    );
    assert!(
        matches!(app.notice(), Some(Notice::PathCopied(_))),
        "{said}"
    );
    files(
        app,
        FilesMessage::Key {
            tab,
            key: FilesKey::Focus(Side::Remote),
        },
    );
    let effects = files(app, message);
    assert!(effects.is_empty(), "{said}: {effects:?}");
    assert!(app.dialog.is_none(), "{said}: {:?}", app.dialog);
    assert_eq!(app.notice(), Some(&Notice::ListingInProgress), "{said}");
}

#[tokio::test]
async fn nothing_lands_in_the_folder_named_while_its_listing_is_on_its_way() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let picked = vec![dir.path().join("b.txt")];
    // "a.txt" cut, to be pasted; "b.txt" of this computer chosen, to be uploaded.
    select(&mut app, tab, Side::Remote, 1);
    files(&mut app, FilesMessage::Cut { tab });
    select(&mut app, tab, Side::Local, 1);
    // Into "logs": the path bar names it while the entries of "/srv" are still shown.
    let into_logs = another_on_its_way(&mut app, tab, Side::Remote);
    assert_eq!(shown(&app, tab, Side::Remote).0, "/srv/logs");
    let key_of = |key| FilesMessage::Key { tab, key };
    for message in [
        FilesMessage::AskNewFolder {
            tab,
            side: Side::Remote,
        },
        key_of(FilesKey::NewFolder),
        FilesMessage::Paste { tab },
        key_of(FilesKey::Paste),
        FilesMessage::UploadHere { tab },
        FilesMessage::PasteFromExplorer { tab },
        FilesMessage::UploadPicked {
            tab,
            paths: picked.clone(),
        },
        FilesMessage::Dropped {
            tab,
            paths: picked.clone(),
        },
        FilesMessage::ExplorerFilesRead {
            tab,
            paths: picked.clone(),
        },
        FilesMessage::Transfer {
            tab,
            direction: Direction::Upload,
        },
        // Beside the entries, or on a file: the folder named.
        FilesMessage::DropEntries {
            tab,
            from: Side::Local,
            onto: Side::Remote,
            into: None,
        },
        FilesMessage::DropEntries {
            tab,
            from: Side::Local,
            onto: Side::Remote,
            into: Some(1),
        },
    ] {
        refused(&mut app, tab, message);
    }
    // Dropped on a folder entry: into that folder, listed from "/srv".
    let onto_entry = files(
        &mut app,
        FilesMessage::DropEntries {
            tab,
            from: Side::Local,
            onto: Side::Remote,
            into: Some(0),
        },
    );
    assert_eq!(
        plan_request(&onto_entry).roots[0].root.remote.as_bytes(),
        b"/srv/logs/b.txt"
    );
    stop_planning(&mut app, tab);

    // Listed: each lands there again.
    arrived(
        &mut app,
        tab,
        Side::Remote,
        asked(&into_logs).0,
        Ok(("/srv/logs", &["c.txt"])),
    );
    files(
        &mut app,
        FilesMessage::AskNewFolder {
            tab,
            side: Side::Remote,
        },
    );
    assert!(matches!(app.dialog, Some(Dialog::AskName { .. })));
    app.update(Message::DismissDialog);
    assert!(matches!(
        files(&mut app, FilesMessage::UploadHere { tab }).as_slice(),
        [Effect::PickUploads { .. }]
    ));
    match files(&mut app, FilesMessage::Paste { tab }).as_slice() {
        [Effect::MoveRemote { moves, .. }] => assert_eq!(
            *moves,
            [(
                RemotePath::from("/srv/a.txt"),
                RemotePath::from("/srv/logs/a.txt")
            )]
        ),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn nothing_lands_in_this_computers_folder_named_while_its_listing_is_on_its_way() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    // The server's "a.txt" chosen, to be downloaded; "b.txt" of this computer too.
    select(&mut app, tab, Side::Remote, 1);
    select(&mut app, tab, Side::Local, 1);
    // Into "docs": nothing made in it, nor dropped beside the entries into it, until listed.
    let into_docs = another_on_its_way(&mut app, tab, Side::Local);
    refused(
        &mut app,
        tab,
        FilesMessage::AskNewFolder {
            tab,
            side: Side::Local,
        },
    );
    refused(
        &mut app,
        tab,
        FilesMessage::DropEntries {
            tab,
            from: Side::Remote,
            onto: Side::Local,
            into: None,
        },
    );
    // Downloaded with its button: into the folder named, refused alike.
    refused(
        &mut app,
        tab,
        FilesMessage::Transfer {
            tab,
            direction: Direction::Download,
        },
    );
    arrived(
        &mut app,
        tab,
        Side::Local,
        asked(&into_docs).0,
        Ok((&dir.path().join("docs").display().to_string(), &[])),
    );
    files(
        &mut app,
        FilesMessage::AskNewFolder {
            tab,
            side: Side::Local,
        },
    );
    assert!(matches!(app.dialog, Some(Dialog::AskName { .. })));
    app.update(Message::DismissDialog);
    let sent = files(
        &mut app,
        FilesMessage::Transfer {
            tab,
            direction: Direction::Download,
        },
    );
    assert_eq!(plan_request(&sent).direction, Direction::Download);
}

#[tokio::test]
async fn a_refresh_of_the_folder_shown_holds_nothing_up() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    // "a.txt" cut; both panes listed again, as after a transfer, their folders unchanged.
    select(&mut app, tab, Side::Remote, 1);
    files(&mut app, FilesMessage::Cut { tab });
    for side in [Side::Remote, Side::Local] {
        files(&mut app, FilesMessage::Refresh { tab, side });
        assert!(shown(&app, tab, side).2, "{side:?}: a listing on its way");
    }
    files(
        &mut app,
        FilesMessage::AskNewFolder {
            tab,
            side: Side::Remote,
        },
    );
    assert!(matches!(app.dialog, Some(Dialog::AskName { .. })));
    app.update(Message::DismissDialog);
    assert!(matches!(
        files(&mut app, FilesMessage::UploadHere { tab }).as_slice(),
        [Effect::PickUploads { .. }]
    ));
    select(&mut app, tab, Side::Local, 1);
    let sent = files(
        &mut app,
        FilesMessage::Transfer {
            tab,
            direction: Direction::Upload,
        },
    );
    assert_eq!(plan_request(&sent).direction, Direction::Upload);
}

#[tokio::test]
async fn a_new_folder_named_while_another_folder_came_to_be_listed_is_not_made() {
    use heimdall_app::Notice;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Remote;
    files(&mut app, FilesMessage::AskNewFolder { tab, side });
    files(&mut app, FilesMessage::NameEdited("fresh".to_owned()));
    // The pane goes into "logs", say after its shell, while the name is typed: confirmed
    // then, nothing is made, and the question stays with the name typed.
    let (request, _) = asked(&another_on_its_way(&mut app, tab, side));
    assert!(app.update(Message::ConfirmDialog).is_empty());
    assert_eq!(app.notice(), Some(&Notice::ListingInProgress));
    assert!(
        matches!(&app.dialog, Some(Dialog::AskName { value, .. }) if value == "fresh"),
        "{:?}",
        app.dialog
    );
    // Listed, the same question confirmed makes it there.
    arrived(&mut app, tab, side, request, Ok(("/srv/logs", &[])));
    match operation(&app.update(Message::ConfirmDialog)) {
        FileOperation::RemoteMakeFolder { path, .. } => {
            assert_eq!(path.as_bytes(), b"/srv/logs/fresh");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_link_entered_then_left_for_another_folder_says_that_folders_failure() {
    use heimdall_app::Notice;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Remote;
    let request = go_to(&mut app, tab, side, "/srv/x");
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((
                RemotePath::from("/srv/x"),
                vec![remote_entry("lnk", EntryKind::Link)],
                LeftOut::default(),
            )),
        },
    );
    // The link double-clicked, then another folder asked for before its listing came.
    let (link, _) = asked(&another_on_its_way(&mut app, tab, side));
    let other = go_to(&mut app, tab, side, "/srv/y");
    arrived(&mut app, tab, side, link, Err(FilesError::IsLink));
    arrived(&mut app, tab, side, other, Err(FilesError::SessionClosed));
    assert_eq!(pane_error(&app, tab, side), Some(FilesError::SessionClosed));
    assert_ne!(
        app.notice(),
        Some(&Notice::LinkNotAFolder("lnk".to_owned()))
    );
    assert_eq!(
        shown(&app, tab, side),
        ("/srv/x".to_owned(), vec!["lnk".to_owned()], false),
        "where the entries shown were listed"
    );
}

#[tokio::test]
async fn a_listing_shown_once_is_not_shown_again() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    for side in [Side::Remote, Side::Local] {
        let folder = match side {
            Side::Remote => "/srv/once".to_owned(),
            Side::Local => dir.path().join("once").display().to_string(),
        };
        let request = go_to(&mut app, tab, side, &folder);
        arrived(&mut app, tab, side, request, Ok((&folder, &["first"])));
        arrived(&mut app, tab, side, request, Ok((&folder, &["again"])));
        assert_eq!(
            shown(&app, tab, side),
            (folder.clone(), vec!["first".to_owned()], false),
            "{side:?}"
        );
    }
}

fn remote_entry(name: &str, kind: EntryKind) -> RemoteEntry {
    RemoteEntry {
        name: name.as_bytes().to_vec(),
        label: name.to_owned(),
        kind,
        size: Some(4096),
        modified: None,
        permissions: None,
        owner: None,
        owner_name: None,
        group: None,
        inode: None,
    }
}

/// The listing the local pane of `tab` waits for; one asked for by a refresh when none is.
fn local_request(
    app: &mut heimdall_app::App,
    tab: heimdall_app::TabId,
) -> heimdall_app::files::ListingRequest {
    awaited_listing(app, tab, heimdall_app::files::Side::Local)
}

/// The listing the server pane of `tab` waits for; one asked for by a refresh when none is.
fn remote_request(
    app: &mut heimdall_app::App,
    tab: heimdall_app::TabId,
) -> heimdall_app::files::ListingRequest {
    awaited_listing(app, tab, heimdall_app::files::Side::Remote)
}

/// The listing `side` of `tab` waits for. When none is, a refresh asks for one, the focus
/// left where it was: a listing arrives only when one was asked for.
fn awaited_listing(
    app: &mut heimdall_app::App,
    tab: heimdall_app::TabId,
    side: heimdall_app::files::Side,
) -> heimdall_app::files::ListingRequest {
    use heimdall_app::files::{FilesKey, Side};
    use heimdall_app::{Effect, FilesMessage, Message};

    let files = app.tab(tab).expect("tab").files.as_deref().expect("files");
    let pane_waits = match side {
        Side::Remote => files.remote.loading.then(|| files.remote.listing_request()),
        Side::Local => files.local.loading.then(|| files.local.listing_request()),
    };
    if let Some(request) = pane_waits {
        return request;
    }
    let focus = files.focus;
    let asked = app.update(Message::Files(FilesMessage::Refresh { tab, side }));
    app.update(Message::Files(FilesMessage::Key {
        tab,
        key: FilesKey::Focus(focus),
    }));
    match asked.as_slice() {
        [
            Effect::ListRemote { request, .. }
            | Effect::SudoListRemote { request, .. }
            | Effect::ListLocal { request, .. },
        ] => *request,
        other => panic!("no listing asked for: {other:?}"),
    }
}

/// The integrated editor's "Save as UTF-8" of `text`.
fn save_utf8(app: &mut App, tab: TabId, id: heimdall_app::EditorId, text: &str) -> Vec<Effect> {
    files(
        app,
        FilesMessage::EditorSaveUtf8 {
            tab,
            id,
            text: text.to_owned(),
        },
    )
}

/// The integrated editor's Save of `text`.
fn save_text(app: &mut App, tab: TabId, id: heimdall_app::EditorId, text: &str) -> Vec<Effect> {
    files(
        app,
        FilesMessage::EditorSave {
            tab,
            id,
            text: text.to_owned(),
            overwrite: false,
        },
    )
}

#[tokio::test]
async fn save_as_utf8_is_taken_only_once_a_character_could_not_be_stored() {
    use heimdall_app::integrated_edit::EditorNotice;
    use heimdall_app::text_codec::TextEncoding;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = editing_inside(dir.path(), TextEncoding::Latin1).await;
    let text = "caf\u{e9} \u{20ac}";
    assert!(
        save_utf8(&mut app, tab, id, text).is_empty(),
        "nothing was refused yet"
    );
    let edit = open_editor(&app, tab).expect("kept");
    assert_eq!(edit.opened, Some((TextEncoding::Latin1, fingerprint(4))));

    assert!(
        save_text(&mut app, tab, id, text).is_empty(),
        "a plain Save never converts"
    );
    assert!(
        save_text(&mut app, tab, id, text).is_empty(),
        "nor a second one"
    );
    let edit = open_editor(&app, tab).expect("kept");
    assert!(matches!(edit.notice, Some(EditorNotice::Unencodable(_))));
    assert_eq!(edit.opened, Some((TextEncoding::Latin1, fingerprint(4))));

    let sent = save_utf8(&mut app, tab, id, text);
    let [
        Effect::SaveEditor {
            bytes, expected, ..
        },
    ] = sent.as_slice()
    else {
        panic!("{sent:?}");
    };
    assert_eq!(bytes, text.as_bytes(), "UTF-8, without a BOM");
    assert_eq!(*expected, Some(fingerprint(4)), "only over the file opened");
    assert!(
        save_utf8(&mut app, tab, id, text).is_empty(),
        "one save at a time"
    );
}

#[tokio::test]
async fn an_overwrite_after_save_as_utf8_sends_utf8_and_reload_returns_to_latin1() {
    use heimdall_app::integrated_edit::EditorNotice;
    use heimdall_app::text_codec::TextEncoding;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = editing_inside(dir.path(), TextEncoding::Latin1).await;
    let text = "\u{20ac}";
    assert!(save_text(&mut app, tab, id, text).is_empty());
    assert_eq!(save_utf8(&mut app, tab, id, text).len(), 1);
    files(
        &mut app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Err(FilesError::ChangedOnServer),
            dirty: true,
        },
    );
    let overwrite = files(
        &mut app,
        FilesMessage::EditorSave {
            tab,
            id,
            text: text.to_owned(),
            overwrite: true,
        },
    );
    let [
        Effect::SaveEditor {
            bytes, expected, ..
        },
    ] = overwrite.as_slice()
    else {
        panic!("{overwrite:?}");
    };
    assert_eq!((bytes.as_slice(), *expected), (text.as_bytes(), None));

    // Changed again: the server's file is taken, and its encoding with it.
    files(
        &mut app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Err(FilesError::ChangedOnServer),
            dirty: true,
        },
    );
    let read = files(&mut app, FilesMessage::EditorReload { tab, id });
    assert!(matches!(read.as_slice(), [Effect::OpenEditor { .. }]));
    files(
        &mut app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Ok((TextEncoding::Latin1, fingerprint(5))),
        },
    );
    let edit = open_editor(&app, tab).expect("kept");
    assert_eq!(edit.notice, Some(EditorNotice::Reloaded));
    assert_eq!(edit.opened, Some((TextEncoding::Latin1, fingerprint(5))));
    assert!(
        save_text(&mut app, tab, id, text).is_empty(),
        "Latin-1 again"
    );
}

/// The bytes the only save of `sent` writes.
fn saved_bytes(sent: &[Effect]) -> &[u8] {
    match sent {
        [Effect::SaveEditor { bytes, .. }] => bytes,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn save_as_utf8_is_refused_for_a_file_that_holds_c1_controls() {
    use heimdall_app::text_codec::TextEncoding;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = editing_inside(dir.path(), TextEncoding::Latin1).await;
    // Windows-1252's euro sign and ellipsis, read as Latin-1, then a real euro sign typed.
    for control in ['\u{80}', '\u{85}', '\u{9f}'] {
        let text = format!("{control} \u{20ac}");
        assert!(save_text(&mut app, tab, id, &text).is_empty());
        assert!(
            save_utf8(&mut app, tab, id, &text).is_empty(),
            "{control:?}"
        );
        let edit = open_editor(&app, tab).expect("kept");
        assert_eq!(edit.opened, Some((TextEncoding::Latin1, fingerprint(4))));
        assert!(!edit.saving);
    }
    // The characters around the range are no reason to refuse.
    let text = "\u{7f}\u{a0}\u{e9} \u{20ac}";
    assert!(save_text(&mut app, tab, id, text).is_empty());
    assert_eq!(
        saved_bytes(&save_utf8(&mut app, tab, id, text)),
        text.as_bytes()
    );
}

/// An editor of a Latin-1 file whose "Save as UTF-8" is under way.
async fn saving_as_utf8(dir: &Path) -> (App, TabId, heimdall_app::EditorId) {
    use heimdall_app::text_codec::TextEncoding;

    let (mut app, tab, id) = editing_inside(dir, TextEncoding::Latin1).await;
    assert!(save_text(&mut app, tab, id, "\u{20ac}").is_empty());
    assert_eq!(save_utf8(&mut app, tab, id, "\u{20ac}").len(), 1);
    (app, tab, id)
}

fn answered(
    app: &mut App,
    tab: TabId,
    id: heimdall_app::EditorId,
    result: Result<heimdall_files::Fingerprint, FilesError>,
) {
    files(
        app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result,
            dirty: true,
        },
    );
}

#[tokio::test]
async fn a_plain_save_after_a_failed_utf8_save_goes_back_to_latin1() {
    use heimdall_app::integrated_edit::EditorNotice;
    use heimdall_app::text_codec::TextEncoding;

    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = saving_as_utf8(dir.path()).await;
    assert!(
        save_text(&mut app, tab, id, "\u{e9}").is_empty(),
        "one save at a time"
    );
    let edit = open_editor(&app, tab).expect("kept");
    assert_eq!(
        edit.opened,
        Some((TextEncoding::Utf8 { bom: false }, fingerprint(4))),
        "the save under way is not changed"
    );
    answered(&mut app, tab, id, Err(FilesError::SessionClosed));

    // What Latin-1 still cannot hold is said again, and can be chosen again.
    assert!(save_text(&mut app, tab, id, "\u{20ac}").is_empty());
    let edit = open_editor(&app, tab).expect("kept");
    assert!(matches!(edit.notice, Some(EditorNotice::Unencodable(_))));
    assert_eq!(edit.opened, Some((TextEncoding::Latin1, fingerprint(4))));
    assert_eq!(save_utf8(&mut app, tab, id, "\u{20ac}").len(), 1);
    answered(&mut app, tab, id, Err(FilesError::SessionClosed));

    assert_eq!(saved_bytes(&save_text(&mut app, tab, id, "\u{e9}")), [0xE9]);
}

#[tokio::test]
async fn an_overwrite_keeps_utf8_and_its_success_confirms_it() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = saving_as_utf8(dir.path()).await;
    answered(&mut app, tab, id, Err(FilesError::ChangedOnServer));
    let overwrite = files(
        &mut app,
        FilesMessage::EditorSave {
            tab,
            id,
            text: "\u{e9}".to_owned(),
            overwrite: true,
        },
    );
    assert_eq!(saved_bytes(&overwrite), "\u{e9}".as_bytes());
    answered(&mut app, tab, id, Ok(fingerprint(9)));
    assert_eq!(
        saved_bytes(&save_text(&mut app, tab, id, "\u{e9}")),
        "\u{e9}".as_bytes(),
        "confirmed: the file is UTF-8 now"
    );
}

#[tokio::test]
async fn a_utf8_save_that_succeeded_is_kept_by_the_next_save() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab, id) = saving_as_utf8(dir.path()).await;
    answered(&mut app, tab, id, Ok(fingerprint(9)));
    assert_eq!(
        saved_bytes(&save_text(&mut app, tab, id, "\u{e9}")),
        "\u{e9}".as_bytes()
    );
}

thread_local! {
    static SYSTEM_CLIPBOARD: std::cell::Cell<heimdall_app::SystemClipboard> =
        std::cell::Cell::default();
}

fn put_on_system_clipboard(sequence: u32, holds_files: bool) {
    SYSTEM_CLIPBOARD.set(heimdall_app::SystemClipboard {
        sequence: std::num::NonZeroU32::new(sequence),
        holds_files,
    });
}

#[tokio::test]
async fn ctrl_v_pastes_explorer_files_copied_after_the_entries_held() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    app.set_system_clipboard(|| SYSTEM_CLIPBOARD.get());
    // A paste into the folder the cut entries are in ends the cut: cut again each time.
    put_on_system_clipboard(1, true);
    key(&mut app, tab, FilesKey::Focus(Side::Remote));
    key(&mut app, tab, FilesKey::SelectAll);
    key(&mut app, tab, FilesKey::Cut);
    let reads_explorer = |effects: &[Effect]| matches!(effects, [Effect::ReadExplorerFiles { .. }]);
    assert!(
        !reads_explorer(&key(&mut app, tab, FilesKey::Paste)),
        "files copied before the cut"
    );
    key(&mut app, tab, FilesKey::Cut);
    put_on_system_clipboard(2, false);
    assert!(
        !reads_explorer(&key(&mut app, tab, FilesKey::Paste)),
        "a text copied since"
    );
    key(&mut app, tab, FilesKey::Cut);
    put_on_system_clipboard(3, true);
    assert!(reads_explorer(&key(&mut app, tab, FilesKey::Paste)));
    assert!(app.can_paste(tab), "the cut stays held");
    assert!(
        !reads_explorer(&files(&mut app, FilesMessage::Paste { tab })),
        "the menu's Paste keeps to the entries"
    );
}

/// `/srv`, or `folder`, listed with `entries`, as the answer to the listing awaited.
fn listed_again(app: &mut App, tab: TabId, folder: &str, entries: &[(&str, EntryKind, u64)]) {
    let entries = entries
        .iter()
        .map(|&(name, kind, size)| RemoteEntry {
            name: name.as_bytes().to_vec(),
            label: name.to_owned(),
            kind,
            size: Some(size),
            modified: None,
            permissions: None,
            owner: None,
            owner_name: None,
            group: None,
            inode: None,
        })
        .collect();
    let request = remote_request(app, tab);
    files(
        app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((RemotePath::from(folder), entries, LeftOut::default())),
        },
    );
}

/// The names selected on the server's side, in their order, and the keyboard's place.
fn chosen(app: &App, tab: TabId) -> (Vec<String>, Option<usize>) {
    let pane = &app
        .tab(tab)
        .and_then(|found| found.files.as_deref())
        .expect("files")
        .remote;
    let mut at: Vec<usize> = pane.marked.iter().copied().chain(pane.selected).collect();
    at.sort_unstable();
    let names = at
        .iter()
        .map(|&at| pane.entries[at].label.clone())
        .collect();
    (names, pane.cursor())
}

/// Asks for `ask`, types `typed`, confirms, and says the operation ended with `result`.
fn named(app: &mut App, ask: FilesMessage, typed: &str, result: Result<(), FilesError>) {
    let (FilesMessage::AskNewFolder { tab, side } | FilesMessage::AskRename { tab, side }) = ask
    else {
        panic!("a question for a name");
    };
    files(app, ask);
    files(app, FilesMessage::NameEdited(typed.to_owned()));
    operation(&app.update(Message::ConfirmDialog));
    files(app, FilesMessage::OperationDone { tab, side, result });
}

const DIR: EntryKind = EntryKind::Directory;
const FILE: EntryKind = EntryKind::File;

#[tokio::test]
async fn a_new_folder_and_a_renamed_entry_are_selected_once_listed() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Remote;
    let after = [("fresh", DIR, 1), ("logs", DIR, 1), ("a.txt", FILE, 1)];
    named(
        &mut app,
        FilesMessage::AskNewFolder { tab, side },
        "fresh",
        Ok(()),
    );
    listed_again(&mut app, tab, "/srv", &after);
    assert_eq!(chosen(&app, tab).0, ["fresh"]);

    select(&mut app, tab, side, 2);
    named(
        &mut app,
        FilesMessage::AskRename { tab, side },
        "c.txt",
        Ok(()),
    );
    listed_again(
        &mut app,
        tab,
        "/srv",
        &[("logs", DIR, 1), ("c.txt", FILE, 1)],
    );
    assert_eq!(chosen(&app, tab).0, ["c.txt"]);

    // Not made: what was selected stays so.
    let exists = Err(FilesError::Exists);
    named(
        &mut app,
        FilesMessage::AskNewFolder { tab, side },
        "logs",
        exists,
    );
    listed_again(
        &mut app,
        tab,
        "/srv",
        &[("logs", DIR, 1), ("c.txt", FILE, 1)],
    );
    assert_eq!(chosen(&app, tab).0, ["c.txt"]);
}

#[tokio::test]
async fn a_refresh_keeps_the_entries_selected_and_another_folder_does_not() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Remote;
    let before = [
        ("logs", DIR, 1),
        ("a", FILE, 1),
        ("b", FILE, 1),
        ("c", FILE, 1),
    ];
    listed_again(&mut app, tab, "/srv", &before);
    select(&mut app, tab, side, 1);
    toggle(&mut app, tab, side, 2);
    toggle(&mut app, tab, side, 3);
    key(&mut app, tab, FilesKey::ExtendNext);
    let held = chosen(&app, tab).0;
    assert!(!held.is_empty());

    // Their sizes changed: the same entries.
    let grown: Vec<_> = before.iter().map(|&(n, k, s)| (n, k, s + 9)).collect();
    listed_again(&mut app, tab, "/srv", &grown);
    let (names, cursor) = chosen(&app, tab);
    assert_eq!(names, held);
    let pane = &app
        .tab(tab)
        .expect("tab")
        .files
        .as_deref()
        .expect("files")
        .remote;
    assert_eq!(cursor, pane.selected, "no moving end left behind");

    // A file replaced by a folder of its name is another entry.
    select(&mut app, tab, side, 1);
    listed_again(&mut app, tab, "/srv", &[("logs", DIR, 1), ("a", DIR, 1)]);
    assert!(chosen(&app, tab).0.is_empty());

    select(&mut app, tab, side, 0);
    listed_again(&mut app, tab, "/other", &[("logs", DIR, 1)]);
    assert!(chosen(&app, tab).0.is_empty());
}

#[tokio::test]
async fn a_selection_changed_while_an_operation_runs_is_left_as_it_is() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path()).await;
    let side = Side::Remote;
    select(&mut app, tab, side, 0);
    files(&mut app, FilesMessage::AskNewFolder { tab, side });
    files(&mut app, FilesMessage::NameEdited("fresh".to_owned()));
    operation(&app.update(Message::ConfirmDialog));
    // Another entry picked before the folder is there.
    select(&mut app, tab, side, 1);
    let ended = Ok(());
    files(
        &mut app,
        FilesMessage::OperationDone {
            tab,
            side,
            result: ended,
        },
    );
    let after = [("fresh", DIR, 1), ("logs", DIR, 1), ("a.txt", FILE, 1)];
    listed_again(&mut app, tab, "/srv", &after);
    assert_eq!(chosen(&app, tab).0, ["a.txt"]);
}
