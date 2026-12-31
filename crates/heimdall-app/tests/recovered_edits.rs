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

//! The recovered edits: the integrated editor's unsaved text, sealed on disk a few seconds
//! after the last edit and before a lock, deleted on save, discard and clean close, and
//! offered again at the next start.

use std::path::Path;

use heimdall_app::RecoveredBlock;
use heimdall_app::external_edit::{self, EditCheck, EditSession};
use heimdall_app::files::{EntryKind, FilesError, RemoteEntry, Side};
use heimdall_app::integrated_edit::{EditorNotice, INTEGRATED_EDIT_LIMIT};
use heimdall_app::recovered_edit::{self, MAX_COPIES, MAX_TEXT_BYTES, RETENTION};
use heimdall_app::text_codec::TextEncoding;
use heimdall_app::{
    App, AppConfig, AttemptId, ConnectionEvent, Dialog, EditorId, Effect, FilesMessage, Message,
    Notice, OpenedVault, SettingsMessage, SystemCredentials, TabId, VaultProblem, VaultStatus,
    VaultTicket, open_vault,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_files::{LeftOut, RemoteSession};
use heimdall_sftp::protocol::{Request, Response, SFTP_VERSION, StatusCode};
use heimdall_sftp::{ClientConfig, RemotePath, SftpClient};
use heimdall_ssh::{AgentSource, Secret};
use heimdall_term::GridSize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const MASTER: &str = "correct horse battery staple";
const TEXT: &str = "listen 8080;\n";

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

/// The profile `a`, pointing at `host`.
fn profile_at(host: &str) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new("a"),
        name: "server a".to_owned(),
        group: None,
        host: host.to_owned(),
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

/// Where the copies of the application started in `dir` are kept: never the user's own folder.
fn copies(dir: &Path) -> std::path::PathBuf {
    dir.join("recovered")
}

/// An application started in `dir`, its copies kept in [`copies`].
fn app(dir: &Path, system: &SystemCredentials) -> App {
    app_at(dir, system, "a.lab")
}

/// [`app`], the profile `a` pointing at `host`.
fn app_at(dir: &Path, system: &SystemCredentials, host: &str) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([profile_at(host)]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: system.clone(),
    });
    app.set_recovered_edits_dir(copies(dir));
    app
}

fn files(app: &mut App, message: FilesMessage) -> Vec<Effect> {
    app.update(Message::Files(message))
}

/// The names of the copies on disk.
fn on_disk(dir: &Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(copies(dir))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect()
        })
        .unwrap_or_default()
}

async fn ready(app: &mut App, tab: TabId, attempt: AttemptId) {
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::FilesReady {
            client: idle_client().await,
            shell: None,
        },
    });
}

fn fingerprint() -> heimdall_files::Fingerprint {
    heimdall_files::Fingerprint {
        size: Some(4),
        modified: Some(1),
        permissions: Some(0o100_644),
        uid_gid: Some((1000, 1000)),
    }
}

/// A connected Files tab of `a` with `/srv/a.conf` open in its integrated editor, read, its
/// text not changed yet.
async fn editing(app: &mut App) -> (TabId, EditorId) {
    let (tab, attempt) = match app
        .update(Message::OpenFiles(ProfileId::new("a")))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("{other:?}"),
    };
    ready(app, tab, attempt).await;
    let request = awaited_listing(app, tab, Side::Remote);
    files(
        app,
        FilesMessage::RemoteListed {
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
        },
    );
    files(
        app,
        FilesMessage::Select {
            tab,
            side: Side::Remote,
            index: 0,
        },
    );
    let opened = files(app, FilesMessage::EditIntegrated { tab });
    let [Effect::OpenEditor { id, .. }] = opened.as_slice() else {
        panic!("{opened:?}");
    };
    let id = *id;
    files(
        app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Ok((TextEncoding::Utf8 { bom: false }, fingerprint())),
        },
    );
    (tab, id)
}

/// The text of the editor changed, then left alone: as the window reports it.
fn edited_and_left(app: &mut App, tab: TabId, id: EditorId, text: &str) {
    files(
        app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    );
    files(
        app,
        FilesMessage::EditorSealDue {
            tab,
            id,
            text: text.to_owned(),
        },
    );
}

fn editor_notice(app: &App, tab: TabId) -> Option<EditorNotice> {
    app.tab(tab)?
        .files
        .as_ref()?
        .editor
        .as_ref()?
        .notice
        .clone()
}

/// Unlocks, or creates, the vault through its dialog, as the window would.
async fn unlock(app: &mut App, master: &str) {
    let create = app.vault_status() == VaultStatus::Missing;
    app.update(Message::ShowVault);
    submit_vault(app, master, create).await;
}

/// Types `master` into the vault dialog shown, and runs what that asks.
async fn submit_vault(app: &mut App, master: &str, confirm: bool) {
    let effects = app.update(Message::SubmitVault {
        password: Secret::new(master.to_owned()),
        new: None,
        confirm: confirm.then(|| Secret::new(master.to_owned())),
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
    app.update(Message::VaultOpened(ticket, result));
}

/// A copy sealed by an application started and ended in `dir`.
async fn left_behind(dir: &Path, system: &SystemCredentials) {
    let mut app = app(dir, system);
    let (tab, id) = editing(&mut app).await;
    edited_and_left(&mut app, tab, id, TEXT);
}

/// The copies the dialog offers, by file name.
fn offered(app: &App) -> Vec<String> {
    match &app.dialog {
        Some(Dialog::RecoveredEdits(dialog)) => {
            dialog.rows.iter().map(|row| row.file.clone()).collect()
        }
        other => panic!("no recovered edits offered: {other:?}"),
    }
}

#[tokio::test]
async fn text_left_alone_is_sealed_on_disk_and_never_in_the_clear() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &SystemCredentials::memory());
    let (tab, id) = editing(&mut app).await;
    assert!(on_disk(dir.path()).is_empty(), "nothing before an edit");
    edited_and_left(&mut app, tab, id, TEXT);
    let kept = on_disk(dir.path());
    assert_eq!(kept.len(), 1);
    let bytes = std::fs::read(&kept[0]).expect("read");
    assert!(
        !bytes.windows(6).any(|window| window == b"listen"),
        "sealed"
    );
    assert!(!bytes.windows(4).any(|window| window == b"a.lab"), "host");
    // A new seal replaces the copy, never adds one.
    edited_and_left(&mut app, tab, id, "listen 9090;\n");
    assert_eq!(on_disk(dir.path()), kept);
}

#[tokio::test]
async fn a_save_a_discard_and_a_clean_close_delete_the_copy() {
    let dir = tempfile::tempdir().expect("dir");

    // Saved.
    let mut app = app(dir.path(), &SystemCredentials::memory());
    let (tab, id) = editing(&mut app).await;
    edited_and_left(&mut app, tab, id, TEXT);
    assert_eq!(on_disk(dir.path()).len(), 1);
    files(
        &mut app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Ok(fingerprint()),
            dirty: false,
        },
    );
    assert!(on_disk(dir.path()).is_empty(), "saved");

    // Edited, then back to the text saved (an undo): nothing to keep.
    edited_and_left(&mut app, tab, id, TEXT);
    assert_eq!(on_disk(dir.path()).len(), 1);
    files(
        &mut app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: false,
        },
    );
    assert!(on_disk(dir.path()).is_empty(), "back to the saved text");

    // Discarded as asked.
    edited_and_left(&mut app, tab, id, TEXT);
    files(&mut app, FilesMessage::EditorClose { tab, id });
    assert!(matches!(
        app.dialog,
        Some(Dialog::ConfirmDiscardEditor { .. })
    ));
    assert_eq!(on_disk(dir.path()).len(), 1, "kept while it is asked");
    app.update(Message::DismissDialog);
    assert_eq!(on_disk(dir.path()).len(), 1, "kept: not discarded");
    files(&mut app, FilesMessage::EditorClose { tab, id });
    app.update(Message::ConfirmDialog);
    assert!(on_disk(dir.path()).is_empty(), "discarded");

    // Closed clean: its text was never left alone while it differed.
    let (tab, id) = editing(&mut app).await;
    files(&mut app, FilesMessage::EditorClose { tab, id });
    assert!(on_disk(dir.path()).is_empty());
}

#[tokio::test]
async fn a_reconnection_keeps_the_copy_with_its_editor() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &SystemCredentials::memory());
    let (tab, id) = editing(&mut app).await;
    edited_and_left(&mut app, tab, id, TEXT);
    app.update(Message::ReconnectTab(tab));
    assert_eq!(
        on_disk(dir.path()).len(),
        1,
        "the editor is kept: so is its copy"
    );
}

#[tokio::test]
async fn a_text_over_the_cap_keeps_no_copy() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &SystemCredentials::memory());
    let (tab, id) = editing(&mut app).await;
    edited_and_left(&mut app, tab, id, &"a".repeat(MAX_TEXT_BYTES + 1));
    assert!(on_disk(dir.path()).is_empty());
}

#[tokio::test]
async fn with_no_store_and_no_vault_nothing_is_kept_and_it_is_said_once() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &SystemCredentials::Unavailable);
    let (tab, id) = editing(&mut app).await;
    files(
        &mut app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    );
    assert_eq!(editor_notice(&app, tab), Some(EditorNotice::NoRecoveryCopy));
    files(
        &mut app,
        FilesMessage::EditorSealDue {
            tab,
            id,
            text: TEXT.to_owned(),
        },
    );
    assert!(on_disk(dir.path()).is_empty(), "nothing to seal with");
    assert_eq!(editor_notice(&app, tab), Some(EditorNotice::NoRecoveryCopy));

    // Saved, then edited again: not said a second time.
    files(
        &mut app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Ok(fingerprint()),
            dirty: false,
        },
    );
    assert_eq!(editor_notice(&app, tab), Some(EditorNotice::Saved));
    files(
        &mut app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    );
    assert_eq!(editor_notice(&app, tab), None, "said once");
}

#[tokio::test]
async fn a_copy_left_by_an_end_nobody_asked_for_is_offered_and_put_back() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    {
        let mut app = app(dir.path(), &system);
        let (tab, id) = editing(&mut app).await;
        edited_and_left(&mut app, tab, id, TEXT);
        // The process ends here: no close, no exit.
    }
    assert_eq!(on_disk(dir.path()).len(), 1);

    let mut app = app(dir.path(), &system);
    app.offer_recovered_edits();
    assert_eq!(offered(&app), ["a.conf"]);
    let Some(Dialog::RecoveredEdits(dialog)) = &app.dialog else {
        unreachable!()
    };
    assert_eq!(dialog.unreadable, 0);
    assert_eq!(dialog.rows[0].block, None);
    let name = dialog.rows[0].name.clone();

    // Restore: a Files tab of its profile opens, and the editor shows the copy.
    let asked = app.update(Message::RecoveredRestore(name));
    assert!(app.dialog.is_none(), "answered");
    let [Effect::Connect { tab, attempt, .. }] = asked.as_slice() else {
        panic!("{asked:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    let opened = app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::FilesReady {
            client: idle_client().await,
            shell: None,
        },
    });
    // The listings come first, as for any Files tab that connects; then the file's read.
    let (id, remote) = opened
        .iter()
        .find_map(|effect| match effect {
            Effect::OpenEditor { id, remote, .. } => Some((*id, remote.clone())),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{opened:?}"));
    assert_eq!(remote.as_bytes(), b"/srv/a.conf");
    assert_eq!(app.take_restored_text(id).as_deref(), Some(TEXT));
    assert_eq!(app.take_restored_text(id), None, "once");
    assert_eq!(on_disk(dir.path()).len(), 1, "kept until it is saved");
    files(
        &mut app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Ok((TextEncoding::Utf8 { bom: false }, fingerprint())),
        },
    );
    files(&mut app, FilesMessage::EditorRecovered { tab, id });
    assert_eq!(editor_notice(&app, tab), Some(EditorNotice::Recovered));
    assert_eq!(app.dirty_editors(), [(tab, id)]);
    files(
        &mut app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Ok(fingerprint()),
            dirty: false,
        },
    );
    assert!(on_disk(dir.path()).is_empty(), "saved");
}

#[tokio::test]
async fn a_copy_discarded_in_the_dialog_is_deleted_and_one_left_stays() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    {
        let mut app = app(dir.path(), &system);
        let (tab, id) = editing(&mut app).await;
        edited_and_left(&mut app, tab, id, TEXT);
    }
    let mut app = app(dir.path(), &system);
    app.offer_recovered_edits();
    app.update(Message::DismissDialog);
    assert_eq!(on_disk(dir.path()).len(), 1, "decided later: kept");

    let mut app = self::app(dir.path(), &system);
    app.offer_recovered_edits();
    app.update(Message::RecoveredDiscard(None));
    assert!(app.dialog.is_none());
    assert!(on_disk(dir.path()).is_empty(), "discarded");
}

#[tokio::test]
async fn a_copy_that_cannot_be_read_is_reported_once_then_deleted() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    std::fs::create_dir_all(copies(dir.path())).expect("folder");
    std::fs::write(
        copies(dir.path()).join(format!("{}.hrec", "0".repeat(32))),
        b"not a copy",
    )
    .expect("written");

    let mut app = app(dir.path(), &system);
    app.offer_recovered_edits();
    match &app.dialog {
        Some(Dialog::RecoveredEdits(dialog)) => {
            assert!(dialog.rows.is_empty());
            assert_eq!(dialog.unreadable, 1);
        }
        other => panic!("{other:?}"),
    }
    assert!(on_disk(dir.path()).is_empty(), "deleted");
    app.update(Message::DismissDialog);
    app.offer_recovered_edits();
    assert!(app.dialog.is_none(), "said once");
}

#[tokio::test]
async fn a_copy_older_than_a_week_is_removed_unseen() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    {
        let mut app = app(dir.path(), &system);
        let (tab, id) = editing(&mut app).await;
        edited_and_left(&mut app, tab, id, TEXT);
    }
    let kept = on_disk(dir.path());
    let file = std::fs::File::options()
        .write(true)
        .open(&kept[0])
        .expect("open");
    file.set_modified(
        std::time::SystemTime::now() - RETENTION - std::time::Duration::from_secs(3600),
    )
    .expect("aged");
    drop(file);
    let mut app = app(dir.path(), &system);
    app.offer_recovered_edits();
    assert!(app.dialog.is_none(), "nothing offered");
    assert!(on_disk(dir.path()).is_empty(), "removed");
}

#[tokio::test]
async fn a_lock_seals_every_dirty_editor_before_the_vault_closes() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app(dir.path(), &system);
    unlock(&mut app, MASTER).await;
    let (tab, id) = editing(&mut app).await;
    files(
        &mut app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    );
    assert!(on_disk(dir.path()).is_empty(), "not left alone yet");
    // The window hands the text over before the lock, as it does for Ctrl+L and the idle lock.
    files(
        &mut app,
        FilesMessage::EditorTexts {
            texts: vec![(tab, id, TEXT.to_owned())],
        },
    );
    app.update(Message::Settings(SettingsMessage::DisconnectOnLock(true)));
    app.update(Message::LockVault);
    assert!(app.is_locked());
    assert_eq!(
        on_disk(dir.path()).len(),
        1,
        "sealed before the vault closed"
    );
    assert!(app.tab(tab).is_none(), "the session closed with the lock");

    // Unlocked again: the copy is offered, opened with the key the vault kept.
    app.update(Message::ShowVault);
    let effects = app.update(Message::SubmitVault {
        password: Secret::new(MASTER.to_owned()),
        new: None,
        confirm: None,
    });
    let [
        Effect::OpenVault {
            path,
            password,
            job,
            ticket,
        },
    ] = <[Effect; 1]>::try_from(effects).expect("one effect")
    else {
        panic!("expected OpenVault");
    };
    let result = open_vault(path, password, job).await;
    app.update(Message::VaultOpened(ticket, result));
    app.offer_recovered_edits();
    assert_eq!(offered(&app), ["a.conf"]);
}

#[tokio::test]
async fn a_lock_that_keeps_the_sessions_keeps_the_copy_with_its_editor() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app(dir.path(), &system);
    unlock(&mut app, MASTER).await;
    let (tab, id) = editing(&mut app).await;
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
        FilesMessage::EditorTexts {
            texts: vec![(tab, id, TEXT.to_owned())],
        },
    );
    app.update(Message::LockVault);
    assert_eq!(on_disk(dir.path()).len(), 1);
    assert!(app.tab(tab).is_some(), "the session survives the lock");
    // Not offered while its editor lives: it would offer the text twice.
    assert!(matches!(app.dialog, Some(Dialog::Vault(_))));
}

#[tokio::test]
async fn the_key_moves_into_the_vault_when_a_master_password_is_set() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let SystemCredentials::Memory(entries) = &system else {
        unreachable!()
    };
    {
        let mut app = app(dir.path(), &system);
        let (tab, id) = editing(&mut app).await;
        edited_and_left(&mut app, tab, id, TEXT);
        assert!(
            entries
                .lock()
                .expect("entries")
                .contains_key(recovered_edit::KEY_ENTRY),
            "in the system's store while there is no master password"
        );
    }
    let mut app = app(dir.path(), &system);
    unlock(&mut app, MASTER).await;
    assert!(
        !entries
            .lock()
            .expect("entries")
            .contains_key(recovered_edit::KEY_ENTRY),
        "moved into the vault"
    );
    // The copy sealed before still opens, under the key the vault now holds.
    app.offer_recovered_edits();
    assert_eq!(offered(&app), ["a.conf"]);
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

#[tokio::test]
async fn a_garbage_file_is_reported_and_deleted_while_a_good_copy_is_still_offered() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    // The key exists: it is a real copy beside the garbage.
    left_behind(dir.path(), &system).await;
    let garbage = copies(dir.path()).join(format!("{}.hrec", "1".repeat(32)));
    std::fs::write(&garbage, b"HRE2 but not a copy at all, not even close").expect("written");
    let mut app = app(dir.path(), &system);
    app.offer_recovered_edits();
    let Some(Dialog::RecoveredEdits(dialog)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(dialog.unreadable, 1);
    assert_eq!(dialog.rows.len(), 1);
    assert!(!garbage.exists(), "deleted");
    assert_eq!(on_disk(dir.path()).len(), 1, "the good copy stays");
}

#[tokio::test]
async fn a_copy_of_another_version_is_neither_reported_nor_deleted() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    left_behind(dir.path(), &system).await;
    let later = copies(dir.path()).join(format!("{}.hrec", "2".repeat(32)));
    std::fs::write(&later, b"HRE9 a layout of a later version").expect("written");
    let mut app = app(dir.path(), &system);
    app.offer_recovered_edits();
    let Some(Dialog::RecoveredEdits(dialog)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(dialog.unreadable, 0, "not garbage");
    assert_eq!(dialog.rows.len(), 1);
    assert!(later.exists(), "left alone");
}

#[tokio::test]
async fn a_copy_of_a_server_whose_address_changed_is_not_restorable() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    left_behind(dir.path(), &system).await;
    // The same profile, now pointing at another machine.
    let mut app = app_at(dir.path(), &system, "elsewhere.lab");
    app.offer_recovered_edits();
    let Some(Dialog::RecoveredEdits(dialog)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(dialog.rows[0].block, Some(RecoveredBlock::HostChanged));
    let name = dialog.rows[0].name.clone();
    let asked = app.update(Message::RecoveredRestore(name));
    assert!(asked.is_empty(), "nothing opens: {asked:?}");
    assert!(
        matches!(app.dialog, Some(Dialog::RecoveredEdits(_))),
        "the row stays, to be discarded"
    );
    assert_eq!(on_disk(dir.path()).len(), 1);
}

/// The listing a restored copy's tab asks for, answered, and the editor opened as the server
/// now has the file: `current` is the server's file as read.
async fn restore_into_editor(
    app: &mut App,
    current: heimdall_files::Fingerprint,
) -> (TabId, EditorId) {
    app.offer_recovered_edits();
    let Some(Dialog::RecoveredEdits(dialog)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    let name = dialog.rows[0].name.clone();
    let asked = app.update(Message::RecoveredRestore(name));
    let [Effect::Connect { tab, attempt, .. }] = asked.as_slice() else {
        panic!("{asked:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    let opened = app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::FilesReady {
            client: idle_client().await,
            shell: None,
        },
    });
    let id = opened
        .iter()
        .find_map(|effect| match effect {
            Effect::OpenEditor { id, .. } => Some(*id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{opened:?}"));
    assert_eq!(app.take_restored_text(id).as_deref(), Some(TEXT));
    files(
        app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Ok((TextEncoding::Utf8 { bom: false }, current)),
        },
    );
    files(app, FilesMessage::EditorRecovered { tab, id });
    (tab, id)
}

fn opened_fingerprint(app: &App, tab: TabId) -> heimdall_files::Fingerprint {
    app.tab(tab)
        .expect("tab")
        .files
        .as_ref()
        .expect("files")
        .editor
        .as_ref()
        .expect("editor")
        .opened
        .expect("opened")
        .1
}

/// An editor whose text was sealed, then refused a save because the server's file changed.
async fn changed_under_its_text(app: &mut App) -> (TabId, EditorId) {
    let (tab, id) = editing(app).await;
    edited_and_left(app, tab, id, TEXT);
    files(
        app,
        FilesMessage::EditorSave {
            tab,
            id,
            text: TEXT.to_owned(),
            overwrite: false,
        },
    );
    files(
        app,
        FilesMessage::EditorSaved {
            tab,
            id,
            result: Err(heimdall_app::files::FilesError::ChangedOnServer),
            dirty: true,
        },
    );
    (tab, id)
}

#[tokio::test]
async fn a_reload_that_cannot_read_the_file_keeps_the_copy_and_the_editor() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &SystemCredentials::memory());
    let (tab, id) = changed_under_its_text(&mut app).await;
    assert_eq!(on_disk(dir.path()).len(), 1);
    let read = files(&mut app, FilesMessage::EditorReload { tab, id });
    assert!(matches!(read.as_slice(), [Effect::OpenEditor { .. }]));
    assert_eq!(on_disk(dir.path()).len(), 1, "kept while the file is read");
    files(
        &mut app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Err(heimdall_app::files::FilesError::SessionClosed),
        },
    );
    assert!(matches!(
        editor_notice(&app, tab),
        Some(EditorNotice::ReloadFailed(_))
    ));
    assert_eq!(
        on_disk(dir.path()).len(),
        1,
        "the copy outlives the failed read"
    );
}

#[tokio::test]
async fn a_reload_that_reads_the_file_removes_the_copy_of_the_text_it_replaced() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &SystemCredentials::memory());
    let (tab, id) = changed_under_its_text(&mut app).await;
    assert_eq!(on_disk(dir.path()).len(), 1);
    files(&mut app, FilesMessage::EditorReload { tab, id });
    files(
        &mut app,
        FilesMessage::EditorOpened {
            tab,
            id,
            result: Ok((TextEncoding::Utf8 { bom: false }, fingerprint())),
        },
    );
    assert_eq!(editor_notice(&app, tab), Some(EditorNotice::Reloaded));
    assert!(on_disk(dir.path()).is_empty(), "the copy is gone");
}

#[tokio::test]
async fn a_server_file_that_changed_is_said_and_never_saved_over_silently() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    left_behind(dir.path(), &system).await;
    let mut changed = fingerprint();
    changed.size = Some(999);
    let mut app = app(dir.path(), &system);
    let (tab, _) = restore_into_editor(&mut app, changed).await;
    assert_eq!(
        editor_notice(&app, tab),
        Some(EditorNotice::RecoveredChanged)
    );
    // The editor keeps the file as the copy knew it, so that a save finds it changed.
    assert_eq!(opened_fingerprint(&app, tab), fingerprint());
}

#[tokio::test]
async fn a_server_file_left_as_it_was_is_restored_plainly() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    left_behind(dir.path(), &system).await;
    let mut app = app(dir.path(), &system);
    let (tab, _) = restore_into_editor(&mut app, fingerprint()).await;
    assert_eq!(editor_notice(&app, tab), Some(EditorNotice::Recovered));
}

#[tokio::test]
async fn a_lock_goes_on_when_the_copy_cannot_be_written() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app(dir.path(), &system);
    unlock(&mut app, MASTER).await;
    let (tab, id) = editing(&mut app).await;
    files(
        &mut app,
        FilesMessage::EditorChanged {
            tab,
            id,
            dirty: true,
        },
    );
    // A file where the folder should be: nothing can be written there.
    std::fs::write(copies(dir.path()), b"in the way").expect("file");
    files(
        &mut app,
        FilesMessage::EditorTexts {
            texts: vec![(tab, id, TEXT.to_owned())],
        },
    );
    app.update(Message::Settings(SettingsMessage::DisconnectOnLock(true)));
    app.update(Message::LockVault);
    assert!(app.is_locked(), "the lock is not held back by the copy");
    assert!(app.tab(tab).is_none(), "the sessions closed as asked");
}

#[tokio::test]
async fn the_key_goes_back_to_the_credential_store_when_the_master_password_is_removed() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let SystemCredentials::Memory(entries) = &system else {
        unreachable!()
    };
    let mut app = app(dir.path(), &system);
    unlock(&mut app, MASTER).await;
    let (tab, id) = editing(&mut app).await;
    edited_and_left(&mut app, tab, id, TEXT);
    assert!(
        !entries
            .lock()
            .expect("entries")
            .contains_key(recovered_edit::KEY_ENTRY),
        "in the vault"
    );
    app.update(Message::DisableMasterPassword);
    submit_vault(&mut app, MASTER, false).await;
    assert!(
        entries
            .lock()
            .expect("entries")
            .contains_key(recovered_edit::KEY_ENTRY),
        "back in the system's store"
    );
    // The copy sealed under it still opens.
    let mut later = self::app(dir.path(), &system);
    later.offer_recovered_edits();
    assert_eq!(offered(&later), ["a.conf"]);
}

#[tokio::test]
async fn the_key_is_read_once_a_run_not_at_every_seal() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let SystemCredentials::Memory(entries) = &system else {
        unreachable!()
    };
    let mut app = app(dir.path(), &system);
    let (tab, id) = editing(&mut app).await;
    edited_and_left(&mut app, tab, id, TEXT);
    let first = std::fs::read(&on_disk(dir.path())[0]).expect("read");
    // The store forgets the key: the next seal does not ask it again.
    entries.lock().expect("entries").clear();
    edited_and_left(&mut app, tab, id, "listen 9090;\n");
    let second = std::fs::read(&on_disk(dir.path())[0]).expect("read");
    assert_ne!(first, second, "sealed again, under the key kept in memory");
}

#[tokio::test]
async fn a_text_handed_over_for_a_lock_that_did_not_come_is_not_kept() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app(dir.path(), &system);
    unlock(&mut app, MASTER).await;
    app.update(Message::Settings(SettingsMessage::AutoLockIdleMinutes(30)));
    let (tab, id) = editing(&mut app).await;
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
        FilesMessage::EditorTexts {
            texts: vec![(tab, id, TEXT.to_owned())],
        },
    );
    let short = std::time::Duration::from_secs(60);
    assert!(!app.idle_would_lock(short));
    app.update(Message::Idle(short));
    assert!(!app.is_locked());
    // The lock that comes later finds nothing held from the tick before.
    let long = std::time::Duration::from_mins(31);
    assert!(app.idle_would_lock(long));
    app.update(Message::Idle(long));
    assert!(app.is_locked());
    assert!(on_disk(dir.path()).is_empty(), "nothing was held");
}

#[tokio::test]
async fn a_scan_with_nothing_to_keep_a_key_in_keeps_every_copy() {
    let dir = tempfile::tempdir().expect("dir");
    left_behind(dir.path(), &SystemCredentials::memory()).await;
    // The credential store is gone for this start, and there is no master password.
    let mut app = app(dir.path(), &SystemCredentials::Unavailable);
    app.offer_recovered_edits();
    assert!(app.dialog.is_none(), "nothing judged");
    assert_eq!(on_disk(dir.path()).len(), 1, "nothing deleted");
}

#[tokio::test]
async fn a_key_kept_in_memory_is_put_back_when_the_store_lost_it() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let SystemCredentials::Memory(entries) = &system else {
        unreachable!()
    };
    left_behind(dir.path(), &system).await;
    let mut app = app(dir.path(), &system);
    let (tab, id) = editing(&mut app).await;
    edited_and_left(&mut app, tab, id, TEXT);
    entries.lock().expect("entries").clear();
    app.offer_recovered_edits();
    assert!(
        entries
            .lock()
            .expect("entries")
            .contains_key(recovered_edit::KEY_ENTRY),
        "written back"
    );
    assert_eq!(
        offered(&app),
        ["a.conf"],
        "the copy of the run before opens"
    );
}

#[tokio::test]
async fn a_pane_on_the_server_as_it_was_since_is_not_used_for_a_copy() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    left_behind(dir.path(), &system).await;
    // The profile points elsewhere now, and a pane is connected there.
    let mut app = app_at(dir.path(), &system, "elsewhere.lab");
    let (old, _) = editing_without_selection(&mut app).await;
    app.offer_recovered_edits();
    let Some(Dialog::RecoveredEdits(dialog)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    let name = dialog.rows[0].name.clone();
    assert_eq!(dialog.rows[0].block, Some(RecoveredBlock::HostChanged));
    // The profile is edited back to the host the copy came from.
    app.update(Message::EditProfile(ProfileId::new("a")));
    app.update(Message::ProfileField {
        field: heimdall_app::profile_draft::ProfileField::Host,
        value: "a.lab".to_owned(),
    });
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    let asked = app.update(Message::RecoveredRestore(name));
    let [Effect::Connect { tab, .. }] = asked.as_slice() else {
        panic!("a new pane, not the old one: {asked:?}");
    };
    assert_ne!(*tab, old);
}

/// A connected Files tab of `a`, nothing open in it.
async fn editing_without_selection(app: &mut App) -> (TabId, AttemptId) {
    let (tab, attempt) = match app
        .update(Message::OpenFiles(ProfileId::new("a")))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("{other:?}"),
    };
    ready(app, tab, attempt).await;
    (tab, attempt)
}

#[tokio::test]
async fn a_quit_while_locked_keeps_the_sealed_copies() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app(dir.path(), &system);
    unlock(&mut app, MASTER).await;
    let (tab, id) = editing(&mut app).await;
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
        FilesMessage::EditorTexts {
            texts: vec![(tab, id, TEXT.to_owned())],
        },
    );
    app.update(Message::LockVault);
    assert_eq!(on_disk(dir.path()).len(), 1);

    app.update(Message::WindowCloseRequested);
    let effects = app.update(Message::ConfirmDialog);
    assert!(
        effects.iter().any(|effect| matches!(effect, Effect::Exit)),
        "{effects:?}"
    );
    assert_eq!(on_disk(dir.path()).len(), 1, "no master password was given");
}

/// A file of `tab` open in an external editor, holding `contents` here while the server has
/// `server`; its local copy.
fn external(
    app: &mut App,
    tab: TabId,
    dir: &Path,
    (server, contents): (&[u8], &[u8]),
) -> EditSession {
    let local = dir.join("b.conf");
    std::fs::write(&local, contents).expect("written");
    let session = EditSession {
        remote: RemotePath::from("/srv/b.conf"),
        name: "b.conf".to_owned(),
        local,
        sent: external_edit::hash(server),
        fingerprint: fingerprint(),
        seen: None,
        candidate: None,
        refused: None,
        privileged: false,
    };
    files(
        app,
        FilesMessage::EditStarted {
            tab,
            result: Ok(Box::new(session.clone())),
        },
    );
    session
}

/// An application with a master password, locking as `disconnect` says, and a connected
/// Files tab.
async fn locking(dir: &Path, system: &SystemCredentials, disconnect: bool) -> (App, TabId) {
    let mut app = app(dir, system);
    unlock(&mut app, MASTER).await;
    app.update(Message::Settings(SettingsMessage::DisconnectOnLock(
        disconnect,
    )));
    let (tab, _) = editing(&mut app).await;
    (app, tab)
}

#[tokio::test]
async fn a_lock_that_disconnects_seals_the_unsent_save_of_an_external_edit() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let (mut app, tab) = locking(dir.path(), &system, true).await;
    external(&mut app, tab, dir.path(), (b"old", TEXT.as_bytes()));
    app.update(Message::LockVault);
    assert!(app.tab(tab).is_none());
    let kept = on_disk(dir.path());
    assert_eq!(kept.len(), 1);
    let bytes = std::fs::read(&kept[0]).expect("read");
    assert!(
        !bytes.windows(6).any(|window| window == b"listen"),
        "sealed"
    );
    assert_eq!(
        app.notice(),
        Some(&Notice::RecoveredExternalStored("b.conf".to_owned()))
    );
    submit_vault(&mut app, MASTER, false).await;
    app.offer_recovered_edits();
    assert_eq!(offered(&app), ["b.conf"]);
}

#[tokio::test]
async fn a_save_being_sent_is_sealed_and_said_maybe_sent() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let (mut app, tab) = locking(dir.path(), &system, true).await;
    let session = external(&mut app, tab, dir.path(), (b"old", TEXT.as_bytes()));
    // The same edit, its save seen once already, and a look running.
    let modified = std::fs::metadata(&session.local)
        .and_then(|found| found.modified())
        .expect("its time");
    files(
        &mut app,
        FilesMessage::EditsChecked {
            tab,
            results: vec![(session.local, EditCheck::Saving(modified))],
        },
    );
    files(&mut app, FilesMessage::EditTick);
    app.update(Message::LockVault);
    assert_eq!(
        app.notice(),
        Some(&Notice::RecoveredExternalMaybeSent("b.conf".to_owned()))
    );
    assert_eq!(on_disk(dir.path()).len(), 1);
}

#[tokio::test]
async fn a_sent_save_and_a_lock_that_keeps_the_tabs_seal_nothing() {
    for (disconnect, contents) in [(true, b"old".as_slice()), (false, TEXT.as_bytes())] {
        let dir = tempfile::tempdir().expect("dir");
        let system = SystemCredentials::memory();
        let (mut app, tab) = locking(dir.path(), &system, disconnect).await;
        external(&mut app, tab, dir.path(), (b"old", contents));
        app.update(Message::LockVault);
        assert!(on_disk(dir.path()).is_empty(), "{disconnect}");
    }
}

#[tokio::test]
async fn a_save_that_is_not_text_is_not_sealed_and_the_folder_is_named() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let (mut app, tab) = locking(dir.path(), &system, true).await;
    external(
        &mut app,
        tab,
        dir.path(),
        (b"old", b"\x7FELF\x02\x01\x01\x00"),
    );
    app.update(Message::LockVault);
    assert!(on_disk(dir.path()).is_empty());
    assert_eq!(app.notice(), Some(&Notice::RecoveredEditKeptInEditorFolder));
}

#[tokio::test]
async fn an_unsent_save_pushes_no_copy_out() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let (mut app, tab) = locking(dir.path(), &system, true).await;
    std::fs::create_dir_all(copies(dir.path())).expect("folder");
    for place in 0..MAX_COPIES {
        let taken = copies(dir.path()).join(format!("{place:032x}.hrec"));
        std::fs::write(taken, b"kept").expect("written");
    }
    external(&mut app, tab, dir.path(), (b"old", TEXT.as_bytes()));
    app.update(Message::LockVault);
    assert_eq!(on_disk(dir.path()).len(), MAX_COPIES);
    assert_eq!(
        app.notice(),
        Some(&Notice::RecoveredExternalFull("b.conf".to_owned()))
    );
}

#[tokio::test]
async fn closing_and_quitting_say_an_unsent_save_of_a_disconnected_tab() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), &SystemCredentials::memory());
    let (tab, attempt) = match app
        .update(Message::OpenFiles(ProfileId::new("a")))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("{other:?}"),
    };
    ready(&mut app, tab, attempt).await;
    external(&mut app, tab, dir.path(), (b"old", TEXT.as_bytes()));
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Closed { exit_status: None },
    });
    app.update(Message::RequestCloseTab(tab));
    assert!(
        matches!(
            app.dialog,
            Some(Dialog::ConfirmCloseEdits { unsent: true, .. })
        ),
        "{:?}",
        app.dialog
    );
    app.update(Message::DismissDialog);
    app.update(Message::WindowCloseRequested);
    assert!(
        matches!(
            app.dialog,
            Some(Dialog::ConfirmExit {
                live: 0,
                unsaved: 1
            })
        ),
        "{:?}",
        app.dialog
    );
    assert!(on_disk(dir.path()).is_empty(), "nothing sealed by a close");
}

#[tokio::test]
async fn a_refused_save_is_said_maybe_sent() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let (mut app, tab) = locking(dir.path(), &system, true).await;
    let session = external(&mut app, tab, dir.path(), (b"old", TEXT.as_bytes()));
    // Refused, "Send my version" may be sending it: nothing else says so.
    let modified = std::fs::metadata(&session.local)
        .and_then(|found| found.modified())
        .expect("its time");
    files(
        &mut app,
        FilesMessage::EditsChecked {
            tab,
            results: vec![(
                session.local,
                EditCheck::Refused {
                    modified,
                    error: FilesError::FileTooLarge,
                },
            )],
        },
    );
    app.update(Message::LockVault);
    assert_eq!(
        app.notice(),
        Some(&Notice::RecoveredExternalMaybeSent("b.conf".to_owned()))
    );
    assert_eq!(on_disk(dir.path()).len(), 1);
}

#[tokio::test]
async fn a_large_file_is_compared_whole_and_sealed_only_under_the_editor_s_limit() {
    let size = usize::try_from(INTEGRATED_EDIT_LIMIT).expect("fits") + 1;
    let sent = vec![b'a'; size];
    let changed = vec![b'b'; size];
    for (contents, kept_in_folder) in [(&sent, false), (&changed, true)] {
        let dir = tempfile::tempdir().expect("dir");
        let system = SystemCredentials::memory();
        let (mut app, tab) = locking(dir.path(), &system, true).await;
        external(&mut app, tab, dir.path(), (&sent, contents));
        app.update(Message::LockVault);
        assert!(on_disk(dir.path()).is_empty());
        assert_eq!(
            app.notice() == Some(&Notice::RecoveredEditKeptInEditorFolder),
            kept_in_folder
        );
    }
}
