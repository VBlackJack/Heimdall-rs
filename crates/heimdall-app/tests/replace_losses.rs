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

//! What an upload over files would lose is asked of the server's shell once for them all,
//! and reaches the plan; never for a download, nor without a shell.

#[path = "../../heimdall-ssh/tests/common/mod.rs"]
mod ssh;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use heimdall_app::external_edit::{EditCheck, EditSession, hash};
use heimdall_app::files::{
    Direction, EntryKind, FilesError, PlanRequest, PlannedRoot, RemoteEntry, Side, plan_transfer,
};
use heimdall_app::loss::{Replaced, probe_losses};
use heimdall_app::text_codec::TextEncoding;
use heimdall_app::{App, AppConfig, ConnectionEvent, Effect, FilesMessage, Message, TabId};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_files::conflict::Kind;
use heimdall_files::loss_probe::{Losses, PROBE_PATHS};
use heimdall_files::{
    Fingerprint, FtpClient, FtpSecurity, FtpTarget, LeftOut, RemotePath, RemoteSession, Root, Stamp,
};
use heimdall_sftp::protocol::{Request, Response, SFTP_VERSION, StatusCode};
use heimdall_sftp::{ClientConfig, SftpClient};
use heimdall_ssh::{AgentSource, Connection, establish};
use heimdall_term::GridSize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_util::sync::CancellationToken;

/// More than one, to tell one probe from one per file.
const FILES: usize = 50;

async fn shell(server: &ssh::TestServer, dir: &Path) -> Connection {
    let options = ssh::options_trusting(dir, server.port, "host-ed25519");
    let prompter = Arc::new(ssh::ScriptedPrompter::passwords(&[ssh::PASSWORD]));
    tokio::time::timeout(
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
    .expect("connected")
}

#[tokio::test]
async fn an_upload_over_files_asks_once_what_it_loses_and_a_download_never() {
    let dir = tempfile::tempdir().expect("dir");
    let (local, root) = (dir.path().join("local"), dir.path().join("root"));
    std::fs::create_dir(&local).expect("local");
    std::fs::create_dir(&root).expect("root");
    let roots: Vec<PlannedRoot> = (0..FILES)
        .map(|at| {
            let name = format!("f{at}");
            std::fs::write(local.join(&name), b"new").expect("local file");
            std::fs::write(root.join(&name), b"old").expect("remote file");
            PlannedRoot {
                root: Root {
                    remote: RemotePath::from("/").join(name.as_bytes()),
                    local: local.join(&name),
                    kind: Kind::File,
                    stamp: Stamp {
                        size: Some(3),
                        modified: None,
                    },
                },
                label: name,
                total: Some(3),
            }
        })
        .collect();
    let port = heimdall_test_ftp::serve(&root, None).await;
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
    let server = ssh::start(ssh::Spec::default()).await;
    let connection = shell(&server, dir.path()).await;
    let commands = || server.observed.lock().expect("observed").commands.clone();
    let plan = |direction, shell| {
        let request = PlanRequest {
            client: client.clone(),
            direction,
            roots: roots.clone(),
            rows: Vec::new(),
            shell,
            cancel: CancellationToken::new(),
        };
        async {
            tokio::time::timeout(ssh::STEP_TIMEOUT, plan_transfer(request))
                .await
                .expect("in time")
                .expect("planned")
        }
    };

    plan(Direction::Download, Some(connection.clone())).await;
    plan(Direction::Upload, None).await;
    assert!(commands().is_empty());

    let planned = plan(Direction::Upload, Some(connection)).await;
    let sent = commands();
    assert_eq!(sent.len(), 1);
    let script = String::from_utf8_lossy(&sent[0].1);
    assert!(script.contains("\nprobe 0 '/f"), "{script}");
    assert!(script.contains(&format!("\nprobe {} '/f", FILES - 1)));
    // Those paths are not this computer's, as a shell seeing another tree: not checked.
    let conflicts: Vec<usize> = planned.conflicts().map(|(index, ..)| index).collect();
    assert_eq!(conflicts.len(), FILES);
    assert!(
        conflicts
            .iter()
            .all(|index| planned.losses(*index).unchecked)
    );
}

/// An SFTP session refusing every request after its start.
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

fn entry(name: &str, kind: EntryKind) -> RemoteEntry {
    RemoteEntry {
        name: name.as_bytes().to_vec(),
        label: name.to_owned(),
        kind,
        size: Some(1),
        modified: None,
        permissions: None,
        owner: None,
        owner_name: None,
        group: None,
        inode: None,
    }
}

/// A Files tab with `/srv` listed, and `shell` as its SSH connection.
fn tab(dir: &Path, client: RemoteSession, shell: Option<Connection>) -> (App, TabId) {
    let profiles_file = dir.join("profiles.toml");
    let mut store = heimdall_core::store::ProfileStore::open(&profiles_file).expect("store");
    store.merge([SshProfile {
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
        event: ConnectionEvent::FilesReady { client, shell },
    });
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((
                RemotePath::from("/srv"),
                vec![
                    entry("logs", EntryKind::Directory),
                    entry("a.txt", EntryKind::File),
                    entry("link", EntryKind::Link),
                ],
                LeftOut::default(),
            )),
        },
    );
    (app, tab)
}

fn files(app: &mut App, message: FilesMessage) -> Vec<Effect> {
    app.update(Message::Files(message))
}

fn remote_request(
    app: &mut heimdall_app::App,
    tab: heimdall_app::TabId,
) -> heimdall_app::files::ListingRequest {
    awaited_listing(app, tab, heimdall_app::files::Side::Remote)
}

/// The external editor's copy of `/srv/a.txt`, opened.
fn opened(dir: &Path) -> Box<EditSession> {
    Box::new(EditSession {
        remote: RemotePath::from("/srv/a.txt"),
        name: "a.txt".to_owned(),
        local: dir.join("a.txt"),
        sent: hash(b"a"),
        fingerprint: Fingerprint {
            size: Some(1),
            modified: Some(9),
            permissions: None,
            uid_gid: None,
        },
        seen: None,
        candidate: None,
        refused: None,
        privileged: false,
    })
}

#[tokio::test]
async fn opening_a_file_in_an_editor_asks_once_what_saving_over_it_loses() {
    let dir = tempfile::tempdir().expect("dir");
    let server = ssh::start(ssh::Spec::default()).await;
    let connection = shell(&server, dir.path()).await;
    let (mut app, id) = tab(dir.path(), idle_client().await, Some(connection));
    let effects = files(
        &mut app,
        FilesMessage::EditStarted {
            tab: id,
            result: Ok(opened(dir.path())),
        },
    );
    let [Effect::ProbeLoss { file, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert_eq!(file.path, RemotePath::from("/srv/a.txt"));
    assert_eq!((file.size, file.modified), (Some(1), Some(9)));
    let owner = Losses {
        owner: true,
        ..Losses::default()
    };
    files(
        &mut app,
        FilesMessage::LossProbed {
            tab: id,
            remote: file.path.clone(),
            losses: owner,
        },
    );
    let held = app
        .tab(id)
        .and_then(|tab| tab.files.as_deref())
        .expect("files");
    assert_eq!(held.losses.get(&file.path), Some(&owner));

    // Without a shell, nothing is asked.
    let other = tempfile::tempdir().expect("dir");
    let (mut app, id) = tab(other.path(), idle_client().await, None);
    let effects = files(
        &mut app,
        FilesMessage::EditStarted {
            tab: id,
            result: Ok(opened(other.path())),
        },
    );
    assert!(effects.is_empty(), "{effects:?}");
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

/// A shell whose server never answers the session a probe opens.
async fn silent_shell(dir: &Path) -> (ssh::TestServer, Connection) {
    let server = ssh::start(ssh::Spec {
        sessions: ssh::Sessions::Silent,
        ..ssh::Spec::default()
    })
    .await;
    let connection = shell(&server, dir).await;
    (server, connection)
}

/// More than one script's worth.
fn many() -> Vec<Replaced> {
    (0..=PROBE_PATHS)
        .map(|at| Replaced {
            path: RemotePath::from(format!("/srv/f{at}").as_str()),
            size: None,
            modified: None,
        })
        .collect()
}

#[tokio::test]
async fn a_shell_that_never_answers_holds_the_question_no_longer_than_one_deadline() {
    let dir = tempfile::tempdir().expect("dir");
    let (_server, connection) = silent_shell(dir.path()).await;
    let files = many();
    let cancel = CancellationToken::new();
    let found = tokio::time::timeout(
        Duration::from_secs(18),
        probe_losses(&connection, &files, &cancel),
    )
    .await
    .expect("one deadline, the channel's opening under it");
    assert_eq!(found, vec![Losses::UNCHECKED; files.len()]);
}

#[tokio::test]
async fn a_cancelled_probe_ends_while_its_channel_is_being_opened() {
    let dir = tempfile::tempdir().expect("dir");
    let (_server, connection) = silent_shell(dir.path()).await;
    let files = many();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        stop.cancel();
    });
    let found = tokio::time::timeout(
        Duration::from_secs(5),
        probe_losses(&connection, &files, &cancel),
    )
    .await
    .expect("cancelled");
    assert_eq!(found, vec![Losses::UNCHECKED; files.len()]);
}

/// Something known to be lost for `/srv/a.txt`, and whether it is still said.
fn probed(app: &mut App, tab: TabId) {
    files(
        app,
        FilesMessage::LossProbed {
            tab,
            remote: RemotePath::from("/srv/a.txt"),
            losses: Losses {
                owner: true,
                ..Losses::default()
            },
        },
    );
}

fn said(app: &App, tab: TabId) -> bool {
    app.tab(tab)
        .and_then(|tab| tab.files.as_deref())
        .expect("files")
        .losses
        .contains_key(&RemotePath::from("/srv/a.txt"))
}

fn saved() -> Fingerprint {
    Fingerprint {
        size: Some(2),
        modified: Some(10),
        permissions: None,
        uid_gid: None,
    }
}

#[tokio::test]
async fn a_save_sent_from_the_external_editor_takes_the_loss_line_away() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, id) = tab(dir.path(), idle_client().await, None);
    files(
        &mut app,
        FilesMessage::EditStarted {
            tab: id,
            result: Ok(opened(dir.path())),
        },
    );
    probed(&mut app, id);
    assert!(said(&app, id));
    let sent = EditCheck::Sent {
        modified: std::time::SystemTime::UNIX_EPOCH,
        sent: hash(b"ab"),
        fingerprint: saved(),
    };
    files(
        &mut app,
        FilesMessage::EditsChecked {
            tab: id,
            results: vec![(dir.path().join("a.txt"), sent)],
        },
    );
    assert!(!said(&app, id), "the new file is the account's own");
}

#[tokio::test]
async fn a_save_from_the_integrated_editor_takes_the_loss_line_away() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, id) = tab(dir.path(), idle_client().await, None);
    files(
        &mut app,
        FilesMessage::Select {
            tab: id,
            side: Side::Remote,
            index: 1,
        },
    );
    let read = files(&mut app, FilesMessage::EditIntegrated { tab: id });
    let [Effect::OpenEditor { id: editor, .. }] = read.as_slice() else {
        panic!("{read:?}");
    };
    let editor = *editor;
    files(
        &mut app,
        FilesMessage::EditorOpened {
            tab: id,
            id: editor,
            result: Ok((TextEncoding::Utf8 { bom: false }, saved())),
        },
    );
    probed(&mut app, id);
    let done = |result| FilesMessage::EditorSaved {
        tab: id,
        id: editor,
        result,
        dirty: false,
    };
    files(&mut app, done(Err(FilesError::ChangedOnServer)));
    assert!(said(&app, id), "nothing was replaced");
    files(&mut app, done(Ok(saved())));
    assert!(!said(&app, id));
}

/// Probes one file of a server taking the channel only after `delay`, stopped after
/// `cancel_after` when given, then waits for the server to see that channel closed.
async fn a_late_channel_is_closed(delay: Duration, cancel_after: Option<Duration>) {
    let dir = tempfile::tempdir().expect("dir");
    let server = ssh::start(ssh::Spec {
        sessions: ssh::Sessions::Late(delay),
        ..ssh::Spec::default()
    })
    .await;
    let connection = shell(&server, dir.path()).await;
    let cancel = CancellationToken::new();
    if let Some(after) = cancel_after {
        let stop = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            stop.cancel();
        });
    }
    let files = [Replaced {
        path: RemotePath::from("/srv/f"),
        size: None,
        modified: None,
    }];
    let found = probe_losses(&connection, &files, &cancel).await;
    assert_eq!(found, [Losses::UNCHECKED]);
    let closed = async {
        while server.observed.lock().expect("observed").channels_closed == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(8), closed)
        .await
        .expect("the channel closed");
}

#[tokio::test]
async fn a_probe_out_of_time_closes_the_channel_opened_late() {
    a_late_channel_is_closed(Duration::from_secs(12), None).await;
}

#[tokio::test]
async fn a_cancelled_probe_closes_the_channel_opened_late() {
    a_late_channel_is_closed(Duration::from_millis(800), Some(Duration::from_millis(100))).await;
}
