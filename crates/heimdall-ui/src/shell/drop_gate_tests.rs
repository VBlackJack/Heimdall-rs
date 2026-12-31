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

//! Files dropped on the window while a gate or a page covers the tab: none reaches it.

use std::path::Path;

use heimdall_app::tools::ToolId;
use heimdall_app::{
    App, AppConfig, ConnectionEvent, Effect, FilesMessage, Message as AppMessage, PinMessage,
    TabId, open_vault,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_files::{LeftOut, RemoteSession};
use heimdall_sftp::protocol::{Request, Response, SFTP_VERSION};
use heimdall_sftp::{ClientConfig, RemotePath, SftpClient};
use heimdall_ssh::{AgentSource, Secret};
use heimdall_term::GridSize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::{Message, Page, Shell};
use crate::drop_batch::DropPlace;

const MASTER: &str = "correct horse battery staple";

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

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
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
    App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    })
}

/// A shell showing a Files tab on a listed folder, with a vault to lock.
async fn files_shell(dir: &Path) -> (Shell, TabId) {
    let mut core = app(dir);
    submit_master(&mut core, true).await;
    let tab = open_listed(&mut core).await;
    (Shell::with_app(core), tab)
}

/// A Files tab of "a" on a listed folder.
async fn open_listed(core: &mut App) -> TabId {
    let (tab, attempt) = match core
        .update(AppMessage::OpenFiles(ProfileId::new("a")))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("{other:?}"),
    };
    let listing = core.update(AppMessage::Connection {
        tab,
        attempt,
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
    core.update(AppMessage::Files(FilesMessage::RemoteListed {
        tab,
        request,
        result: Ok((
            RemotePath::from("/home/admin"),
            Vec::new(),
            LeftOut::default(),
        )),
    }));
    tab
}

/// The master password given: a new vault's when `create`, else the lock screen's answer.
async fn submit_master(core: &mut App, create: bool) {
    if create {
        core.update(AppMessage::ShowVault);
    }
    let effects = core.update(AppMessage::SubmitVault {
        password: Secret::new(MASTER.to_owned()),
        new: None,
        confirm: create.then(|| Secret::new(MASTER.to_owned())),
    });
    let Ok(
        [
            Effect::OpenVault {
                path,
                password,
                job,
                ticket,
            },
        ],
    ) = <[Effect; 1]>::try_from(effects)
    else {
        panic!("expected OpenVault");
    };
    let result = open_vault(path, password, job).await;
    core.update(AppMessage::VaultOpened(ticket, result));
}

fn transfers(shell: &Shell, tab: TabId) -> usize {
    shell
        .app()
        .tab(tab)
        .and_then(|found| found.files.as_deref())
        .map_or(0, |files| files.transfers.len())
}

fn drop_on_main(shell: &mut Shell, path: &Path) {
    let _ = shell.update(Message::FileDropped(path.to_owned()));
    let _ = shell.update(Message::DropGathered(DropPlace::Main));
}

#[tokio::test]
async fn a_drop_while_the_pin_is_asked_at_start_reaches_no_tab() {
    let dir = tempfile::tempdir().expect("dir");
    let dropped = dir.path().join("dropped.txt");
    std::fs::write(&dropped, b"x").expect("written");
    let pin = || Secret::new("2468".to_owned());
    let mut first = app(dir.path());
    first.update(AppMessage::Pin(PinMessage::Configure));
    first.update(AppMessage::Pin(PinMessage::Save {
        current: Secret::new(String::new()),
        new: pin(),
        confirm: pin(),
    }));
    drop(first);
    // Started again, the PIN is asked first; a Files tab is opened behind it all the same.
    let mut core = app(dir.path());
    assert!(core.pin_asked());
    let tab = open_listed(&mut core).await;
    let mut shell = Shell::with_app(core);
    drop_on_main(&mut shell, &dropped);
    assert_eq!(transfers(&shell, tab), 0);
    shell.app.update(AppMessage::Pin(PinMessage::Submit(pin())));
    drop_on_main(&mut shell, &dropped);
    assert_eq!(transfers(&shell, tab), 1);
}

#[tokio::test]
async fn a_drop_on_a_locked_window_reaches_no_tab_and_the_next_one_after_it_does() {
    let dir = tempfile::tempdir().expect("dir");
    let dropped = dir.path().join("dropped.txt");
    std::fs::write(&dropped, b"x").expect("written");
    let (mut shell, tab) = files_shell(dir.path()).await;

    // Dropped just before the lock, its end coming after it.
    let _ = shell.update(Message::FileDropped(dropped.clone()));
    shell.app.update(AppMessage::LockVault);
    assert!(shell.app().is_locked());
    let _ = shell.update(Message::DropGathered(DropPlace::Main));
    assert_eq!(transfers(&shell, tab), 0);
    // Dropped on the lock screen.
    drop_on_main(&mut shell, &dropped);
    assert_eq!(transfers(&shell, tab), 0);

    submit_master(&mut shell.app, false).await;
    assert!(!shell.app().is_locked());
    assert_eq!(transfers(&shell, tab), 0, "nothing kept for later");
    drop_on_main(&mut shell, &dropped);
    assert_eq!(transfers(&shell, tab), 1);
}

#[tokio::test]
async fn a_drop_on_a_page_over_the_tab_does_not_reach_it() {
    let dir = tempfile::tempdir().expect("dir");
    let dropped = dir.path().join("dropped.txt");
    std::fs::write(&dropped, b"x").expect("written");
    let (mut shell, tab) = files_shell(dir.path()).await;
    for page in [Page::Tunnels, Page::Scheduled, Page::About, Page::Tools] {
        shell.page = page;
        drop_on_main(&mut shell, &dropped);
        assert_eq!(transfers(&shell, tab), 0);
    }
    shell.page = Page::Tab;
    drop_on_main(&mut shell, &dropped);
    assert_eq!(transfers(&shell, tab), 1);
}

#[tokio::test]
async fn a_drop_on_a_locked_window_does_not_reach_the_hash_tool() {
    let dir = tempfile::tempdir().expect("dir");
    let dropped = dir.path().join("dropped.bin");
    std::fs::write(&dropped, b"abc").expect("written");
    let mut core = app(dir.path());
    submit_master(&mut core, true).await;
    let mut shell = Shell::with_app(core);
    let _ = shell.update(Message::OpenTool(ToolId::Hash));
    // The tool needs neither a session nor a context: its tab is the one shown.
    assert_eq!(
        shell.app().active_tab().and_then(heimdall_app::Tab::tool),
        Some(ToolId::Hash)
    );
    let hashing = |shell: &Shell| {
        iced_test::simulator(shell.view())
            .find("Hashing file...")
            .is_ok()
    };

    let _ = shell.update(Message::FileDropped(dropped.clone()));
    shell.app.update(AppMessage::LockVault);
    let _ = shell.update(Message::DropGathered(DropPlace::Main));
    drop_on_main(&mut shell, &dropped);
    submit_master(&mut shell.app, false).await;
    assert!(!hashing(&shell), "nothing hashed from behind the lock");

    drop_on_main(&mut shell, &dropped);
    assert!(hashing(&shell));
}

/// A session nobody reads.
#[derive(Debug)]
struct Quiet;

impl heimdall_app::InputSink for Quiet {
    fn write(&self, _bytes: Vec<u8>) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn resize(&self, _size: heimdall_ssh::TerminalSize) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

#[tokio::test]
async fn a_drop_on_a_shell_asks_unless_it_holds_a_rdp_file_or_a_page_covers_it() {
    let dir = tempfile::tempdir().expect("dir");
    let dropped = dir.path().join("dropped.txt");
    let desktop = dir.path().join("desk.RDP");
    std::fs::write(&dropped, b"x").expect("written");
    std::fs::write(&desktop, b"full address:s:desk.lab\n").expect("written");
    let mut core = app(dir.path());
    let effects = core.update(AppMessage::OpenProfile(ProfileId::new("a")));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    core.update(AppMessage::Connection {
        tab: *tab,
        attempt: *attempt,
        event: ConnectionEvent::Connected {
            input: std::sync::Arc::new(Quiet),
        },
    });
    let mut shell = Shell::with_app(core);
    let asked = |shell: &Shell| {
        matches!(
            shell.app().dialog,
            Some(heimdall_app::Dialog::ConfirmTerminalDrop(_))
        )
    };

    for page in [Page::Tunnels, Page::Tools] {
        shell.page = page;
        drop_on_main(&mut shell, &dropped);
        assert!(!asked(&shell));
    }
    shell.page = Page::Tab;
    drop_on_main(&mut shell, &desktop);
    assert!(!asked(&shell), "imported, as anywhere");
    shell.app.update(AppMessage::DismissDialog);

    drop_on_main(&mut shell, &dropped);
    assert!(asked(&shell));
}
