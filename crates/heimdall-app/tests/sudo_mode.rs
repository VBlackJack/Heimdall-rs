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

//! A Files tab's sudo mode: what the toggle, a delete and a change of permissions ask, and,
//! over SSH against the in-process server running this computer's `sh` with a stand-in
//! `sudo`, what a listing, a delete and a change as root do.

#![cfg(unix)]

#[path = "../../heimdall-ssh/tests/common/mod.rs"]
mod ssh;

use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use heimdall_app::files::{EntryKind, FileOperation, FilesError, RemoteEntry, Side};
use heimdall_app::root_log::RootAction;
use heimdall_app::sudo_edit::SudoPassword;
use heimdall_app::sudo_mode::{
    SudoAccess, chmod_or_sudo, chmod_or_sudo_rooted, sudo_list, sudo_remove,
};
use heimdall_app::{
    App, AppConfig, AttemptId, ConnectionEvent, Dialog, Effect, FilesMessage, Message, SudoAction,
    TabId, UiError,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_files::LeftOut;
use heimdall_files::privileged::Sudo;
use heimdall_files::{Refusal, RemoteSession};
use heimdall_sftp::protocol::{Request, Response, SFTP_VERSION, StatusCode};
use heimdall_sftp::{ClientConfig, RemotePath, SftpClient};
use heimdall_ssh::{AgentSource, Connection, establish};
use heimdall_term::GridSize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_util::sync::CancellationToken;

const PASSWORD: &str = "s3cret";

/// A stand-in for sudo, beside a `password` file; each run noted in `calls`.
const FAKE_SUDO: &str = r#"#!/bin/sh
dir=$(dirname "$0")
echo run >> "$dir/calls"
n=0
while [ $# -gt 0 ]; do
  case "$1" in
    -n) n=1 ;;
    -S|-k) ;;
    -p) shift ;;
    --) shift; break ;;
    *) break ;;
  esac
  shift
done
if [ "$n" = 1 ]; then echo "sudo: a password is required" >&2; exit 1; fi
IFS= read -r line || { echo "sudo: no password was provided" >&2; exit 1; }
if [ "$line" != "$(cat "$dir/password")" ]; then
  echo "Sorry, try again." >&2
  echo "sudo: 1 incorrect password attempt" >&2
  exit 1
fi
exec "$@"
"#;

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

/// The stand-in sudo in `dir/bin`; its runs are counted in `dir/bin/calls`.
fn fake_sudo(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir(&bin).expect("bin");
    let sudo = bin.join("sudo");
    std::fs::write(&sudo, FAKE_SUDO).expect("sudo");
    std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).expect("mode");
    std::fs::write(bin.join("password"), PASSWORD).expect("password");
    sudo
}

fn sudo_runs(sudo: &Path) -> usize {
    std::fs::read_to_string(sudo.with_file_name("calls")).map_or(0, |calls| calls.lines().count())
}

fn remote(path: &Path) -> RemotePath {
    RemotePath::from_bytes(path.as_os_str().as_bytes())
}

/// An SFTP session answering every request after its start with `code`.
async fn answering(code: StatusCode) -> RemoteSession {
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
            let status = Response::Status {
                id,
                code,
                message: Vec::new(),
            };
            server.write_all(&status.encode()).await.expect("status");
        }
    });
    RemoteSession::Sftp(
        SftpClient::start(client_end, ClientConfig::default())
            .await
            .expect("started"),
    )
}

#[tokio::test]
async fn a_folder_is_listed_as_root_with_the_password_and_each_entry_its_inode() {
    let server = ssh::start(ssh::Spec::default()).await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = shell(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let sudo_path = fake_sudo(dir.path());
    let sudo = Sudo::Unchecked(sudo_path.to_str().expect("utf-8"));
    let folder = dir.path().join("secret");
    std::fs::create_dir(&folder).expect("folder");
    std::fs::create_dir(folder.join("logs")).expect("logs");
    std::fs::write(folder.join("it's a name"), b"12345").expect("file");
    // A name that is not one clean segment never enters the listing, as the C#
    // `SudoDirectoryListing` skips it.
    std::fs::write(folder.join("a\nline"), b"1").expect("unsafe name");
    std::fs::set_permissions(
        folder.join("it's a name"),
        std::fs::Permissions::from_mode(0o640),
    )
    .expect("mode");
    std::os::unix::fs::symlink(&folder, dir.path().join("link")).expect("link");

    assert_eq!(
        sudo_list(&connection, &remote(&folder), None, sudo).await,
        Err(FilesError::SudoPasswordNeeded)
    );
    assert_eq!(
        sudo_list(&connection, &remote(&folder), Some(b"wrong"), sudo).await,
        Err(FilesError::SudoPasswordRejected)
    );
    let (listed, entries, left_out) = sudo_list(
        &connection,
        &remote(&dir.path().join("link")),
        Some(PASSWORD.as_bytes()),
        sudo,
    )
    .await
    .expect("listed");
    let canonical = folder.canonicalize().expect("canonical");
    assert_eq!(listed, remote(&canonical), "the folder the link leads to");
    let [logs, file] = entries.as_slice() else {
        panic!("{entries:?}");
    };
    assert_eq!(left_out.unsafe_names, 1, "counted, so the pane says it");
    assert_eq!(
        (logs.label.as_str(), logs.kind),
        ("logs", EntryKind::Directory)
    );
    assert_eq!(file.name, b"it's a name", "the exact bytes");
    assert_eq!(
        (file.kind, file.size, file.permissions),
        (EntryKind::File, Some(5), Some(0o640))
    );
    assert_eq!(
        file.inode,
        Some(
            std::fs::metadata(folder.join("it's a name"))
                .expect("there")
                .ino()
        )
    );
    assert_eq!(
        sudo_list(
            &connection,
            &remote(&folder.join("logs/none")),
            Some(PASSWORD.as_bytes()),
            sudo
        )
        .await,
        Err(FilesError::Server {
            refusal: Refusal::NoSuchFile,
            message: String::new()
        })
    );
}

#[tokio::test]
async fn a_delete_as_root_removes_only_what_was_confirmed_and_never_a_protected_path() {
    let server = ssh::start(ssh::Spec::default()).await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = shell(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let sudo_path = fake_sudo(dir.path());
    let sudo = Sudo::Unchecked(sudo_path.to_str().expect("utf-8"));
    let access = SudoAccess {
        shell: connection,
        password: Some(SudoPassword::new(PASSWORD)),
    };
    let inode = |path: &Path| std::fs::symlink_metadata(path).expect("there").ino();

    // Replaced between the confirmation and the delete: left as it is.
    let file = dir.path().join("a.conf");
    std::fs::write(&file, b"first").expect("file");
    let confirmed = inode(&file);
    std::fs::write(dir.path().join("b.conf"), b"second").expect("other");
    std::fs::rename(dir.path().join("b.conf"), &file).expect("replaced");
    let removed = |path: PathBuf, kind, inode| {
        let access = access.clone();
        async move { sudo_remove(&access, &remote(&path), (kind, inode), None, sudo).await }
    };
    assert_eq!(
        removed(file.clone(), EntryKind::File, Some(confirmed)).await,
        Err(FilesError::ChangedSinceConfirmed)
    );
    assert_eq!(std::fs::read(&file).expect("kept"), b"second");
    assert_eq!(
        removed(file.clone(), EntryKind::Directory, Some(inode(&file))).await,
        Err(FilesError::ChangedSinceConfirmed),
        "another kind"
    );
    assert_eq!(
        removed(file.clone(), EntryKind::File, None).await,
        Err(FilesError::ChangedSinceConfirmed),
        "not listed as root: nothing to check"
    );
    removed(file.clone(), EntryKind::File, Some(inode(&file)))
        .await
        .expect("removed");
    assert!(!file.exists());
    assert_eq!(
        removed(file.clone(), EntryKind::File, Some(confirmed)).await,
        Err(FilesError::ChangedSinceConfirmed),
        "gone"
    );

    // A folder goes with everything in it; a link to a folder alone.
    let kept = dir.path().join("kept");
    std::fs::create_dir(&kept).expect("kept");
    std::fs::write(kept.join("inside"), b"x").expect("inside");
    let folder = dir.path().join("old");
    std::fs::create_dir_all(folder.join("deep/er")).expect("folder");
    std::fs::write(folder.join("deep/er/file"), b"x").expect("file");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&kept, &link).expect("link");
    removed(link.clone(), EntryKind::Link, Some(inode(&link)))
        .await
        .expect("link removed");
    assert!(kept.join("inside").exists(), "never what a link points to");
    removed(folder.clone(), EntryKind::Directory, Some(inode(&folder)))
        .await
        .expect("folder removed");
    assert!(!folder.exists());
}

#[tokio::test]
async fn protected_paths_are_refused_before_anything_runs_as_root() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let sudo_path = fake_sudo(dir.path());
    let sudo = Sudo::Unchecked(sudo_path.to_str().expect("utf-8"));
    let access = SudoAccess {
        shell: connection,
        password: Some(SudoPassword::new(PASSWORD)),
    };
    let home = dir.path().join("home");
    std::fs::create_dir(&home).expect("home");
    let inode = Some(std::fs::metadata(&home).expect("there").ino());
    let refused = |path: RemotePath, given: Option<RemotePath>| {
        let access = access.clone();
        async move {
            sudo_remove(
                &access,
                &path,
                (EntryKind::Directory, inode),
                given.as_ref(),
                sudo,
            )
            .await
        }
    };
    for path in [
        "/",
        "/etc",
        "/etc/",
        "/home/user",
        "relative",
        "/tmp/../etc",
    ] {
        assert_eq!(
            refused(RemotePath::from(path), Some(remote(&home))).await,
            Err(FilesError::SudoProtected),
            "{path}"
        );
    }
    assert_eq!(
        refused(remote(&home), Some(remote(&home))).await,
        Err(FilesError::SudoProtected),
        "the account's home folder itself"
    );
    assert_eq!(sudo_runs(&sudo_path), 0, "sudo never ran for them");
    assert!(home.exists());
    refused(remote(&home), None)
        .await
        .expect("the same folder, not given as the home: deleted");
    assert!(!home.exists());
}

#[tokio::test]
async fn the_root_side_refuses_what_it_cannot_trust_and_says_why() {
    let server = ssh::start(ssh::Spec::default()).await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = shell(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let sudo_path = fake_sudo(dir.path());
    let sudo = Sudo::Unchecked(sudo_path.to_str().expect("utf-8"));
    let access = SudoAccess {
        shell: connection,
        password: Some(SudoPassword::new(PASSWORD)),
    };
    let set_mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode");
    };

    // A link on the way, in a folder others can write to: the delete and the change refused,
    // whatever the link points to.
    let real = dir.path().join("real");
    std::fs::create_dir(&real).expect("real");
    std::fs::write(real.join("f"), b"x").expect("file");
    set_mode(&real.join("f"), 0o600);
    let open = dir.path().join("open");
    std::fs::create_dir(&open).expect("open");
    std::os::unix::fs::symlink(&real, open.join("l")).expect("link");
    set_mode(&open, 0o777);
    let through = remote(&open.join("l/f"));
    let inode = std::fs::metadata(real.join("f")).expect("there").ino();
    assert_eq!(
        sudo_remove(
            &access,
            &through,
            (EntryKind::File, Some(inode)),
            None,
            sudo
        )
        .await,
        Err(FilesError::SudoPathLink)
    );
    assert_eq!(
        chmod_or_sudo(&denied().await, Some(&access), &through, 0o777, sudo).await,
        Err(FilesError::SudoPathLink)
    );
    assert!(real.join("f").exists());
    assert_eq!(
        real.join("f").metadata().expect("there").mode() & 0o777,
        0o600
    );
    // The same link in a folder only the account can write is followed.
    set_mode(&open, 0o755);
    chmod_or_sudo(&denied().await, Some(&access), &through, 0o640, sudo)
        .await
        .expect("followed");
    assert_eq!(
        real.join("f").metadata().expect("there").mode() & 0o777,
        0o640
    );

    // A file with another hard link, in a folder like /tmp.
    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).expect("shared");
    std::fs::write(shared.join("f"), b"x").expect("file");
    std::fs::hard_link(shared.join("f"), shared.join("second")).expect("hard link");
    set_mode(&shared, 0o1777);
    assert_eq!(
        chmod_or_sudo(
            &denied().await,
            Some(&access),
            &remote(&shared.join("f")),
            0o777,
            sudo
        )
        .await,
        Err(FilesError::SudoHardLink)
    );

    // A socket is not changed.
    let socket = dir.path().join("sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("socket");
    assert_eq!(
        chmod_or_sudo(
            &denied().await,
            Some(&access),
            &remote(&socket),
            0o777,
            sudo
        )
        .await,
        Err(FilesError::SudoSpecialFile)
    );
}

async fn denied() -> RemoteSession {
    answering(StatusCode::PermissionDenied).await
}

#[tokio::test]
async fn permissions_refused_to_the_account_are_given_as_root_only_while_the_mode_is_on() {
    let server = ssh::start(ssh::Spec::default()).await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = shell(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let sudo_path = fake_sudo(dir.path());
    let sudo = Sudo::Unchecked(sudo_path.to_str().expect("utf-8"));
    let access = SudoAccess {
        shell: connection,
        password: Some(SudoPassword::new(PASSWORD)),
    };
    let file = dir.path().join("script.sh");
    std::fs::write(&file, b"#!/bin/sh\n").expect("file");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let mode = || {
        std::fs::metadata(&file)
            .expect("there")
            .permissions()
            .mode()
            & 0o7777
    };
    let denied = answering(StatusCode::PermissionDenied).await;

    assert!(
        matches!(
            chmod_or_sudo(&denied, None, &remote(&file), 0o755, sudo).await,
            Err(FilesError::Server {
                refusal: Refusal::PermissionDenied,
                ..
            })
        ),
        "the sudo mode off: refused"
    );
    assert_eq!(sudo_runs(&sudo_path), 0);
    assert_eq!(mode(), 0o600);
    chmod_or_sudo(&denied, Some(&access), &remote(&file), 0o4755, sudo)
        .await
        .expect("given as root");
    assert_eq!(mode(), 0o4755);

    let missing = answering(StatusCode::NoSuchFile).await;
    let runs = sudo_runs(&sudo_path);
    assert!(
        matches!(
            chmod_or_sudo(&missing, Some(&access), &remote(&file), 0o700, sudo).await,
            Err(FilesError::Server {
                refusal: Refusal::NoSuchFile,
                ..
            })
        ),
        "refused for another reason: not as root"
    );
    assert_eq!(sudo_runs(&sudo_path), runs);

    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&file, &link).expect("link");
    assert_eq!(
        chmod_or_sudo(&denied, Some(&access), &remote(&link), 0o777, sudo).await,
        Err(FilesError::IsLink),
        "never through a link"
    );
    assert_eq!(mode(), 0o4755);
}

// ---- what the tab asks -------------------------------------------------------------------

fn entry(name: &str, kind: EntryKind, inode: u64) -> RemoteEntry {
    RemoteEntry {
        name: name.as_bytes().to_vec(),
        label: name.to_owned(),
        kind,
        size: Some(1),
        modified: None,
        permissions: Some(0o644),
        owner: None,
        owner_name: None,
        group: None,
        inode: Some(inode),
    }
}

/// A Files tab with `/srv` listed, and `shell` as its SSH connection, if any.
async fn tab(dir: &Path, shell: Option<Connection>) -> (App, TabId) {
    let (app, tab, _) = opened(dir, shell).await;
    (app, tab)
}

/// [`tab`], with the connection attempt that opened it.
async fn opened(dir: &Path, shell: Option<Connection>) -> (App, TabId, AttemptId) {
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
        event: ConnectionEvent::FilesReady {
            client: answering(StatusCode::NoSuchFile).await,
            shell,
        },
    });
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::RemoteListed {
            tab,
            request,
            result: Ok((
                RemotePath::from("/srv"),
                vec![entry("logs", EntryKind::Directory, 0)],
                LeftOut::default(),
            )),
        },
    );
    (app, tab, attempt)
}

fn files(app: &mut App, message: FilesMessage) -> Vec<Effect> {
    app.update(Message::Files(message))
}

fn pane(app: &App, tab: TabId) -> &heimdall_app::files::FilesPane {
    app.tab(tab)
        .and_then(|tab| tab.files.as_deref())
        .expect("a files tab")
}

/// What `tab` lists as root, as a listing on its way would bring it.
fn listed_as_root(app: &mut App, tab: TabId, path: &str, entries: Vec<RemoteEntry>) {
    let request = remote_request(app, tab);
    files(
        app,
        FilesMessage::SudoListed {
            tab,
            request,
            path: RemotePath::from(path),
            result: Ok((RemotePath::from(path), entries, LeftOut::default())),
        },
    );
}

/// The first `count` entries of the server's pane selected.
fn select_first(app: &mut App, tab: TabId, count: usize) {
    files(
        app,
        FilesMessage::Select {
            tab,
            side: Side::Remote,
            index: 0,
        },
    );
    for index in 1..count {
        files(
            app,
            FilesMessage::Toggle {
                tab,
                side: Side::Remote,
                index,
            },
        );
    }
}

#[tokio::test]
async fn the_sudo_toggle_asks_the_password_once_and_turning_it_off_forgets_it() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    assert!(!pane(&app, tab).sudo_mode, "off by default");
    let srv = RemotePath::from("/srv");

    let on = files(&mut app, FilesMessage::ToggleSudo { tab });
    assert!(
        matches!(on.as_slice(), [Effect::SudoListRemote { path, password: None, .. }] if *path == srv),
        "listed as root: {on:?}"
    );
    assert!(pane(&app, tab).sudo_mode);
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::SudoListed {
            tab,
            request,
            path: srv.clone(),
            result: Err(FilesError::SudoPasswordNeeded),
        },
    );
    assert!(matches!(
        &app.dialog,
        Some(Dialog::SudoPassword { action: SudoAction::List(path), .. }) if *path == srv
    ));
    let again = files(
        &mut app,
        FilesMessage::SudoPasswordGiven {
            tab,
            password: SudoPassword::new(PASSWORD),
        },
    );
    assert!(matches!(
        again.as_slice(),
        [Effect::SudoListRemote {
            password: Some(_),
            ..
        }]
    ));
    listed_as_root(
        &mut app,
        tab,
        "/srv",
        vec![entry("root-only", EntryKind::File, 7)],
    );
    assert_eq!(pane(&app, tab).remote.entries[0].label, "root-only");

    // Asked once: every listing after it is as root, with the password kept.
    for message in [
        FilesMessage::Refresh {
            tab,
            side: Side::Remote,
        },
        FilesMessage::Up {
            tab,
            side: Side::Remote,
        },
    ] {
        let listing = files(&mut app, message);
        assert!(
            matches!(
                listing.as_slice(),
                [Effect::SudoListRemote {
                    password: Some(_),
                    ..
                }]
            ),
            "{listing:?}"
        );
        assert!(app.dialog.is_none());
    }

    let off = files(&mut app, FilesMessage::ToggleSudo { tab });
    assert!(
        matches!(off.as_slice(), [Effect::ListRemote { .. }]),
        "{off:?}"
    );
    assert!(!pane(&app, tab).sudo_mode);
    assert!(pane(&app, tab).sudo_password.is_none(), "forgotten");
    listed_as_root(&mut app, tab, "/", vec![entry("late", EntryKind::File, 8)]);
    assert_ne!(
        pane(&app, tab)
            .remote
            .entries
            .first()
            .map(|e| e.label.as_str()),
        Some("late"),
        "a listing as root arriving once off is not shown"
    );
}

#[tokio::test]
async fn a_password_not_given_leaves_the_sudo_mode_off() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    files(&mut app, FilesMessage::ToggleSudo { tab });
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::SudoListed {
            tab,
            request,
            path: RemotePath::from("/srv"),
            result: Err(FilesError::SudoPasswordNeeded),
        },
    );
    assert!(matches!(&app.dialog, Some(Dialog::SudoPassword { .. })));
    let dismissed = app.update(Message::DismissDialog);
    assert!(
        matches!(dismissed.as_slice(), [Effect::ListRemote { .. }]),
        "listed as the account: {dismissed:?}"
    );
    assert!(!pane(&app, tab).sudo_mode);
}

#[tokio::test]
async fn a_listing_as_root_says_how_many_entries_it_hid_until_the_next_listing() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    assert!(!pane(&app, tab).remote.left_out.any(), "none hidden");
    files(&mut app, FilesMessage::ToggleSudo { tab });
    let srv = RemotePath::from("/srv");
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::SudoListed {
            tab,
            request,
            path: srv.clone(),
            result: Ok((
                srv,
                vec![entry("kept", EntryKind::File, 1)],
                LeftOut {
                    unsafe_names: 2,
                    unread_lines: 0,
                },
            )),
        },
    );
    let remote = &pane(&app, tab).remote;
    assert_eq!(
        remote.left_out.unsafe_names, 2,
        "the count, to be said in the pane"
    );
    assert_eq!(remote.entries.len(), 1, "the hidden ones never listed");
    listed_as_root(
        &mut app,
        tab,
        "/srv",
        vec![entry("kept", EntryKind::File, 1)],
    );
    assert!(!pane(&app, tab).remote.left_out.any(), "cleared");
}

#[tokio::test]
async fn a_listing_as_root_asked_for_before_another_is_neither_shown_nor_asks_a_password() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    let asked = |effects: &[Effect]| match effects {
        [Effect::SudoListRemote { request, .. }] => *request,
        other => panic!("{other:?}"),
    };
    let srv = RemotePath::from("/srv");
    let first = asked(&files(&mut app, FilesMessage::ToggleSudo { tab }));
    let second = asked(&files(
        &mut app,
        FilesMessage::Refresh {
            tab,
            side: Side::Remote,
        },
    ));
    files(
        &mut app,
        FilesMessage::SudoListed {
            tab,
            request: second,
            path: srv.clone(),
            result: Ok((
                srv.clone(),
                vec![entry("fresh", EntryKind::File, 1)],
                LeftOut::default(),
            )),
        },
    );
    // The first one comes last, wanting a password: nothing is asked, nothing changes.
    files(
        &mut app,
        FilesMessage::SudoListed {
            tab,
            request: first,
            path: srv.clone(),
            result: Err(FilesError::SudoPasswordNeeded),
        },
    );
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    files(
        &mut app,
        FilesMessage::SudoListed {
            tab,
            request: first,
            path: srv.clone(),
            result: Ok((
                srv,
                vec![entry("stale", EntryKind::File, 2)],
                LeftOut::default(),
            )),
        },
    );
    let remote = &pane(&app, tab).remote;
    assert_eq!(remote.entries.len(), 1);
    assert_eq!(remote.entries[0].label, "fresh", "the one asked for last");
    assert!(!remote.loading);
    assert_eq!(remote.error, None);
}

#[tokio::test]
async fn the_sudo_mode_kept_through_a_reconnection_lists_as_root_again() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab, attempt) = opened(dir.path(), Some(connection.clone())).await;
    files(&mut app, FilesMessage::ToggleSudo { tab });
    listed_as_root(&mut app, tab, "/srv", Vec::new());
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Failed(UiError::Timeout),
    });
    assert!(pane(&app, tab).sudo_mode, "kept, as the C# keeps it");
    let effects = app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::FilesReady {
            client: answering(StatusCode::NoSuchFile).await,
            shell: Some(connection),
        },
    });
    assert!(
        effects.iter().any(|effect| matches!(
            effect,
            Effect::SudoListRemote { path, .. } if path.as_bytes() == b"/srv"
        )),
        "{effects:?}"
    );
    assert!(
        !effects
            .iter()
            .any(|effect| matches!(effect, Effect::ListRemote { .. })),
        "{effects:?}"
    );
}

#[tokio::test]
async fn while_sudo_asks_its_password_the_folder_named_is_the_one_shown() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    files(&mut app, FilesMessage::ToggleSudo { tab });
    listed_as_root(
        &mut app,
        tab,
        "/srv",
        vec![entry("logs", EntryKind::Directory, 0)],
    );
    let opened = files(
        &mut app,
        FilesMessage::Open {
            tab,
            side: Side::Remote,
            index: 0,
        },
    );
    let [Effect::SudoListRemote { request, path, .. }] = opened.as_slice() else {
        panic!("{opened:?}");
    };
    let (request, logs) = (*request, path.clone());
    files(
        &mut app,
        FilesMessage::SudoListed {
            tab,
            request,
            path: logs.clone(),
            result: Err(FilesError::SudoPasswordNeeded),
        },
    );
    assert!(matches!(&app.dialog, Some(Dialog::SudoPassword { .. })));
    let remote = &pane(&app, tab).remote;
    assert_eq!(remote.path, RemotePath::from("/srv"), "the folder shown");
    assert_eq!(remote.entries_folder(), &remote.path);
    assert!(!remote.loading);

    // Given: the folder asked for is listed, and left from the one shown.
    let again = files(
        &mut app,
        FilesMessage::SudoPasswordGiven {
            tab,
            password: SudoPassword::new(PASSWORD),
        },
    );
    assert!(
        matches!(again.as_slice(), [Effect::SudoListRemote { path, .. }] if *path == logs),
        "{again:?}"
    );
    listed_as_root(&mut app, tab, "/srv/logs", Vec::new());
    let remote = &pane(&app, tab).remote;
    assert_eq!(remote.path, logs);
    assert_eq!(remote.history, [RemotePath::from("/srv")]);

    // Asked again and not given: the sudo mode goes off, the folder shown stays named.
    files(
        &mut app,
        FilesMessage::Up {
            tab,
            side: Side::Remote,
        },
    );
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::SudoListed {
            tab,
            request,
            path: RemotePath::from("/srv"),
            result: Err(FilesError::SudoPasswordNeeded),
        },
    );
    let remote = &pane(&app, tab).remote;
    assert_eq!(remote.path, logs);
    assert_eq!(remote.entries_folder(), &remote.path);
    let dismissed = app.update(Message::DismissDialog);
    assert!(
        matches!(dismissed.as_slice(), [Effect::ListRemote { path, .. }] if *path == logs),
        "{dismissed:?}"
    );
}

#[tokio::test]
async fn ftp_tabs_never_offer_the_sudo_toggle() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut app, tab) = tab(dir.path(), None).await;
    assert!(files(&mut app, FilesMessage::ToggleSudo { tab }).is_empty());
    assert!(!pane(&app, tab).sudo_mode);
}

#[tokio::test]
async fn a_delete_as_root_names_the_entries_and_checks_each_as_confirmed() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    files(&mut app, FilesMessage::ToggleSudo { tab });
    let entries: Vec<RemoteEntry> = (0..12)
        .map(|index| entry(&format!("f{index:02}"), EntryKind::File, 100 + index))
        .chain([entry("logs", EntryKind::Directory, 99)])
        .collect();
    listed_as_root(&mut app, tab, "/srv", entries);

    select_first(&mut app, tab, 2);
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    assert!(
        matches!(
            &app.dialog,
            Some(Dialog::ConfirmSudoDelete { names, more: 0, .. })
                if names == &["logs".to_owned(), "f00".to_owned()]
        ),
        "{:?}",
        app.dialog
    );
    let deleting = app.update(Message::ConfirmDialog);
    let [Effect::FileBatchStep { operation, .. }] = deleting.as_slice() else {
        panic!("{deleting:?}");
    };
    match operation.as_ref() {
        FileOperation::RemoteSudoRemove {
            path,
            kind,
            inode,
            home,
            ..
        } => {
            assert_eq!(path.as_bytes(), b"/srv/logs");
            assert_eq!((*kind, *inode), (EntryKind::Directory, Some(99)));
            assert_eq!(home.as_ref(), Some(&RemotePath::from("/srv")));
        }
        other => panic!("{other:?}"),
    }
    files(&mut app, FilesMessage::StopBatch { tab });
    files(
        &mut app,
        FilesMessage::BatchStepDone {
            tab,
            result: Ok(()),
        },
    );

    // Thirteen: the first ten named, then how many more.
    listed_as_root(
        &mut app,
        tab,
        "/srv",
        (0..13)
            .map(|index| entry(&format!("f{index:02}"), EntryKind::File, index))
            .collect(),
    );
    select_first(&mut app, tab, 13);
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    assert!(
        matches!(&app.dialog, Some(Dialog::ConfirmSudoDelete { names, more: 3, .. }) if names.len() == 10),
        "{:?}",
        app.dialog
    );
    app.update(Message::DismissDialog);
}

#[tokio::test]
async fn the_delete_as_root_question_writes_hidden_characters_out() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    files(&mut app, FilesMessage::ToggleSudo { tab });
    // A right-to-left override and a line break: the listing's label drops them, the
    // question must show them as codes.
    let mut tricky = entry("a\u{202E}b\nc", EntryKind::File, 7);
    tricky.label = "abc".to_owned();
    listed_as_root(&mut app, tab, "/srv", vec![tricky]);
    select_first(&mut app, tab, 1);
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    assert!(
        matches!(
            &app.dialog,
            Some(Dialog::ConfirmSudoDelete { names, .. })
                if names == &["a\\u{202E}b\\u{000A}c".to_owned()]
        ),
        "{:?}",
        app.dialog
    );
    assert!(
        app.dialog.as_ref().is_some_and(Dialog::declines_on_enter),
        "and Enter declines it"
    );
}

#[tokio::test]
async fn a_refused_sudo_password_stops_a_delete_as_root_instead_of_asking_per_entry() {
    use heimdall_app::Notice;
    use heimdall_app::files::{BatchKind, BatchOutcome};

    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    files(&mut app, FilesMessage::ToggleSudo { tab });
    files(
        &mut app,
        FilesMessage::SudoPasswordGiven {
            tab,
            password: SudoPassword::new(PASSWORD),
        },
    );
    listed_as_root(
        &mut app,
        tab,
        "/srv",
        (0..4)
            .map(|index| entry(&format!("f{index}"), EntryKind::File, 10 + index))
            .collect(),
    );
    select_first(&mut app, tab, 4);
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    let started = app.update(Message::ConfirmDialog);
    assert!(
        matches!(started.as_slice(), [Effect::FileBatchStep { operation, .. }]
            if matches!(operation.as_ref(), FileOperation::RemoteSudoRemove { .. })),
        "{started:?}"
    );
    // The password sudo refused is not kept: the next run asks again.
    let mut next = files(
        &mut app,
        FilesMessage::BatchStepDone {
            tab,
            result: Err(FilesError::SudoPasswordRejected),
        },
    );
    assert!(pane(&app, tab).sudo_password.is_none());
    // The three others go on once each with the account's own rights, never as root again.
    let refused = || FilesError::Server {
        refusal: Refusal::PermissionDenied,
        message: String::new(),
    };
    for _ in 0..3 {
        assert!(
            matches!(next.as_slice(), [Effect::FileBatchStep { operation, .. }]
                if matches!(operation.as_ref(), FileOperation::RemoteRemove { .. })),
            "{next:?}"
        );
        next = files(
            &mut app,
            FilesMessage::BatchStepDone {
                tab,
                result: Err(refused()),
            },
        );
    }
    assert!(
        !next
            .iter()
            .any(|effect| matches!(effect, Effect::FileBatchStep { .. })),
        "{next:?}"
    );
    assert!(pane(&app, tab).batch.is_none(), "the run is over");
    assert_eq!(
        app.notice(),
        Some(&Notice::FilesBatch(BatchOutcome::Failed {
            kind: BatchKind::Delete,
            failed: 4,
            total: 4,
            first: "f0".to_owned(),
            reason: FilesError::SudoPasswordRejected,
            not_tried_as_root: 3,
        }))
    );
}

#[tokio::test]
async fn a_run_stopped_on_sudo_skips_root_only_entries_and_loosens_permission_changes() {
    use heimdall_app::files::{Batch, BatchKind};

    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (app, tab) = tab(dir.path(), Some(connection.clone())).await;
    let client = pane(&app, tab).client.clone().expect("a client");
    let access = SudoAccess {
        shell: connection,
        password: None,
    };
    let sudo_remove = |name: &str, client: Option<RemoteSession>| {
        (
            name.to_owned(),
            FileOperation::RemoteSudoRemove {
                client,
                access: access.clone(),
                path: RemotePath::from(format!("/srv/{name}").as_str()),
                kind: EntryKind::File,
                inode: Some(1),
                home: None,
            },
        )
    };
    // Without a session to try with, a root-only entry says why it was not tried.
    let (mut batch, _) = Batch::start(
        Side::Remote,
        BatchKind::Delete,
        vec![
            sudo_remove("a", None),
            sudo_remove("b", None),
            sudo_remove("c", None),
        ],
    )
    .expect("a run");
    assert!(batch.step(Err(FilesError::SudoNotPermitted)).is_none());
    assert_eq!(batch.not_tried_as_root, 2);
    assert_eq!(batch.failures.len(), 3);
    assert!(
        batch
            .failures
            .iter()
            .all(|(_, error)| *error == FilesError::SudoNotPermitted)
    );
    // With one, it is tried once with the account's own rights.
    let (mut batch, _) = Batch::start(
        Side::Remote,
        BatchKind::Delete,
        vec![
            sudo_remove("a", Some(client.clone())),
            sudo_remove("b", Some(client.clone())),
        ],
    )
    .expect("a run");
    let next = batch.step(Err(FilesError::SudoMissing));
    assert!(
        matches!(next, Some(FileOperation::RemoteRemove { .. })),
        "{next:?}"
    );
    assert_eq!((batch.not_tried_as_root, batch.current.as_str()), (1, "b"));
    // A permission change goes on, without sudo.
    let change = |name: &str| {
        (
            name.to_owned(),
            FileOperation::RemoteSetPermissions {
                client: client.clone(),
                path: RemotePath::from(format!("/srv/{name}").as_str()),
                mode: 0o750,
                sudo: Some(access.clone()),
            },
        )
    };
    let (mut batch, _) = Batch::start(
        Side::Remote,
        BatchKind::Permissions,
        vec![change("a"), change("b")],
    )
    .expect("a run");
    let next = batch.step(Err(FilesError::SudoLockedOut));
    assert!(
        matches!(
            next,
            Some(FileOperation::RemoteSetPermissions { sudo: None, .. })
        ),
        "{next:?}"
    );
    assert_eq!(batch.not_tried_as_root, 1);
    // An error that only that entry explains stops nothing.
    let (mut batch, _) = Batch::start(
        Side::Remote,
        BatchKind::Delete,
        vec![sudo_remove("a", None), sudo_remove("b", None)],
    )
    .expect("a run");
    let next = batch.step(Err(FilesError::SudoFailed));
    assert!(
        matches!(next, Some(FileOperation::RemoteSudoRemove { .. })),
        "{next:?}"
    );
    assert_eq!(batch.not_tried_as_root, 0);
}

#[tokio::test]
async fn a_protected_root_among_the_entries_is_refused_before_asking() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    files(&mut app, FilesMessage::ToggleSudo { tab });
    listed_as_root(
        &mut app,
        tab,
        "/",
        vec![
            entry("etc", EntryKind::Directory, 2),
            entry("tmp-x", EntryKind::File, 3),
        ],
    );
    select_first(&mut app, tab, 2);
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    assert!(app.dialog.is_none(), "nothing asked");
    assert_eq!(
        pane(&app, tab).remote.error,
        Some(FilesError::SudoProtected)
    );
}

#[tokio::test]
async fn permissions_fall_back_to_sudo_only_while_the_mode_is_on() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    let change = |app: &mut App| {
        files(
            app,
            FilesMessage::Select {
                tab,
                side: Side::Remote,
                index: 0,
            },
        );
        files(
            app,
            FilesMessage::AskPermissions {
                tab,
                side: Side::Remote,
            },
        );
        files(app, FilesMessage::NameEdited("750".to_owned()));
        let effects = app.update(Message::ConfirmDialog);
        let [Effect::FileBatchStep { operation, .. }] = effects.as_slice() else {
            panic!("{effects:?}");
        };
        let FileOperation::RemoteSetPermissions { mode, sudo, .. } = operation.as_ref() else {
            panic!("{operation:?}");
        };
        assert_eq!(*mode, 0o750);
        let with_sudo = sudo.is_some();
        files(
            app,
            FilesMessage::BatchStepDone {
                tab,
                result: Ok(()),
            },
        );
        with_sudo
    };
    assert!(!change(&mut app), "the mode off: as the account only");
    files(&mut app, FilesMessage::ToggleSudo { tab });
    listed_as_root(
        &mut app,
        tab,
        "/srv",
        vec![entry("app.sh", EntryKind::File, 5)],
    );
    assert!(change(&mut app), "the mode on: as root where refused");
}

#[tokio::test]
async fn a_delete_as_root_takes_the_entry_from_the_folder_it_was_listed_from() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    files(&mut app, FilesMessage::ToggleSudo { tab });
    listed_as_root(
        &mut app,
        tab,
        "/srv",
        vec![
            entry("logs", EntryKind::Directory, 99),
            entry("f00", EntryKind::File, 100),
        ],
    );
    // "logs" opened: its listing on its way, the entries of "/srv" still shown.
    files(
        &mut app,
        FilesMessage::Open {
            tab,
            side: Side::Remote,
            index: 0,
        },
    );
    assert_eq!(pane(&app, tab).remote.path, RemotePath::from("/srv/logs"));
    files(
        &mut app,
        FilesMessage::Select {
            tab,
            side: Side::Remote,
            index: 1,
        },
    );
    files(
        &mut app,
        FilesMessage::AskDelete {
            tab,
            side: Side::Remote,
        },
    );
    let deleting = app.update(Message::ConfirmDialog);
    let [Effect::FileBatchStep { operation, .. }] = deleting.as_slice() else {
        panic!("{deleting:?}");
    };
    match operation.as_ref() {
        FileOperation::RemoteSudoRemove { path, inode, .. } => {
            assert_eq!(path.as_bytes(), b"/srv/f00");
            assert_eq!(*inode, Some(100));
        }
        other => panic!("{other:?}"),
    }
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

// ---- what ran as root --------------------------------------------------------------------

/// What `tab`'s pane lists as done as root, the newest first: what, where, and how it went.
fn ran_as_root(app: &App, tab: TabId) -> Vec<(RootAction, String, bool)> {
    pane(app, tab)
        .root_log
        .latest()
        .map(|done| (done.action, done.path.clone(), done.succeeded))
        .collect()
}

#[tokio::test]
async fn each_kind_run_as_root_is_said_and_kept_after_sudo_is_off() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let connection = shell(&server, dir.path()).await;
    let (mut app, tab) = tab(dir.path(), Some(connection)).await;
    assert!(pane(&app, tab).root_log.is_empty(), "no badge before");
    files(&mut app, FilesMessage::ToggleSudo { tab });

    // A password sudo wants ran nothing.
    let request = remote_request(&mut app, tab);
    files(
        &mut app,
        FilesMessage::SudoListed {
            tab,
            request,
            path: RemotePath::from("/srv"),
            result: Err(FilesError::SudoPasswordNeeded),
        },
    );
    files(
        &mut app,
        FilesMessage::RanAsRoot {
            tab,
            action: RootAction::Delete,
            path: RemotePath::from("/srv/a"),
            result: Err(FilesError::SudoPasswordRejected),
        },
    );
    files(
        &mut app,
        FilesMessage::SudoOpened {
            tab,
            remote: RemotePath::from("/etc/a"),
            result: Err(FilesError::SudoPasswordNeeded),
        },
    );
    app.update(Message::DismissDialog);
    assert!(pane(&app, tab).root_log.is_empty(), "nothing ran");

    listed_as_root(&mut app, tab, "/srv", Vec::new());
    assert_eq!(pane(&app, tab).root_log.listings(), 1);
    assert_eq!(pane(&app, tab).root_log.last_listing(), Some("/srv"));
    for (action, path) in [
        (RootAction::Permissions, "/srv/run.sh"),
        (RootAction::Delete, "/srv/old"),
    ] {
        files(
            &mut app,
            FilesMessage::RanAsRoot {
                tab,
                action,
                path: RemotePath::from(path),
                result: Ok(()),
            },
        );
    }
    files(
        &mut app,
        FilesMessage::SudoOpened {
            tab,
            remote: RemotePath::from("/etc/hosts"),
            result: Err(FilesError::SudoFailed),
        },
    );
    assert_eq!(
        ran_as_root(&app, tab),
        [
            (RootAction::Open, "/etc/hosts".to_owned(), false),
            (RootAction::Delete, "/srv/old".to_owned(), true),
            (RootAction::Permissions, "/srv/run.sh".to_owned(), true),
        ]
    );

    assert!(!pane(&app, tab).root_log.shown);
    files(&mut app, FilesMessage::ToggleRootLog { tab });
    assert!(pane(&app, tab).root_log.shown);
    files(&mut app, FilesMessage::ToggleSudo { tab });
    assert!(!pane(&app, tab).sudo_mode);
    assert_eq!(pane(&app, tab).root_log.operations(), 3, "kept");
    assert_eq!(pane(&app, tab).root_log.failed(), 1);
}

#[tokio::test]
async fn a_change_of_permissions_says_whether_it_used_root() {
    let server = ssh::start(ssh::Spec::default()).await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = shell(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let sudo_path = fake_sudo(dir.path());
    let sudo = Sudo::Unchecked(sudo_path.to_str().expect("utf-8"));
    let access = SudoAccess {
        shell: connection,
        password: Some(SudoPassword::new(PASSWORD)),
    };
    let file = dir.path().join("script.sh");
    std::fs::write(&file, b"#!/bin/sh\n").expect("file");
    let denied = denied().await;

    let (result, rooted) =
        chmod_or_sudo_rooted(&denied, Some(&access), &remote(&file), 0o700, sudo).await;
    assert_eq!((result, rooted), (Ok(()), true));
    let (result, rooted) = chmod_or_sudo_rooted(&denied, None, &remote(&file), 0o700, sudo).await;
    assert!(result.is_err() && !rooted, "the mode off: as the account");
    let missing = answering(StatusCode::NoSuchFile).await;
    let (_, rooted) =
        chmod_or_sudo_rooted(&missing, Some(&access), &remote(&file), 0o700, sudo).await;
    assert!(!rooted, "refused for another reason");
}
