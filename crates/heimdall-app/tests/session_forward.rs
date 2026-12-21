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

//! The port forwards of a live SSH shell: added over the session's own connection, listed,
//! closed one at a time, and closed with the session. The in-process server connects onward
//! as a gateway does.

#![cfg(unix)]

#[path = "../../heimdall-ssh/tests/common/mod.rs"]
mod ssh;

use std::path::Path;
use std::sync::Arc;

use heimdall_app::session_forward::{
    ForwardEvent, ForwardFailure, ForwardField, ForwardMode, ForwardProblem, ForwardState,
    forward_events,
};
use heimdall_app::{
    App, AppConfig, AttemptId, ConnectionEvent, Effect, ForwardMessage, InputSink, Message,
    QuickResult, TabId, UiError,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, Connection, SessionClosed, TerminalSize, establish};
use heimdall_term::GridSize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_stream::{Stream, StreamExt as _};
use tokio_util::sync::CancellationToken;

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

async fn connection(server: &ssh::TestServer, dir: &Path) -> Connection {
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

fn app(dir: &Path) -> App {
    app_with(dir, false)
}

/// "web" reached through a gateway, as the forward fields of a profile apply.
fn app_via_gateway(dir: &Path) -> App {
    app_with(dir, true)
}

fn app_with(dir: &Path, through_gateway: bool) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge_gateways([heimdall_core::profile::SshGateway {
        certificate_path: None,
        id: ProfileId::new("bastion"),
        name: "Bastion".to_owned(),
        host: "bastion.lab".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    store.merge([SshProfile {
        certificate_path: None,
        id: ProfileId::new("web"),
        name: "web".to_owned(),
        group: None,
        host: "web.lab".to_owned(),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
        gateway: through_gateway.then(|| ProfileId::new("bastion")),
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

/// A connected shell of "web", given `connection` as its session's.
fn connected(app: &mut App, connection: &Connection) -> TabId {
    let effects = app.update(Message::OpenProfile(ProfileId::new("web")));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt): (TabId, AttemptId) = (*tab, *attempt);
    for event in [
        ConnectionEvent::Connected {
            input: Arc::new(Quiet) as Arc<dyn InputSink>,
        },
        ConnectionEvent::SshConnection(connection.downgrade()),
    ] {
        app.update(Message::Connection {
            tab,
            attempt,
            event,
        });
    }
    tab
}

/// The longest a step of these tests waits.
const STEP: std::time::Duration = ssh::STEP_TIMEOUT;

/// An echo server on a port of the loopback address: what the forwards carry to.
async fn echo() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = client.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    port
}

/// A port of the loopback address nobody holds.
async fn free_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("free");
    listener.local_addr().expect("address").port()
}

fn fill(app: &mut App, tab: TabId, mode: ForwardMode, fields: &[(ForwardField, &str)]) {
    app.update(Message::Forward(ForwardMessage::Mode { tab, mode }));
    for (field, value) in fields {
        app.update(Message::Forward(ForwardMessage::Field {
            tab,
            field: *field,
            value: (*value).to_owned(),
        }));
    }
}

fn problem(app: &App, tab: TabId) -> Option<ForwardFailure> {
    app.tab(tab).expect("tab").forwards.problem.clone()
}

/// Adds the forward the form of `tab` asks for, and runs it: its id and what it reports.
fn add(
    app: &mut App,
    tab: TabId,
) -> (
    heimdall_app::session_forward::ForwardId,
    std::pin::Pin<Box<dyn Stream<Item = ForwardEvent> + Send>>,
) {
    let mut effects = app.update(Message::Forward(ForwardMessage::Add(tab)));
    let Some(Effect::OpenSessionForward { id, start, .. }) = effects.pop() else {
        panic!("no forward was opened");
    };
    assert!(effects.is_empty(), "{effects:?}");
    (id, Box::pin(forward_events(*start)))
}

async fn next(events: &mut (impl Stream<Item = ForwardEvent> + Unpin)) -> ForwardEvent {
    tokio::time::timeout(STEP, events.next())
        .await
        .expect("in time")
        .expect("an event")
}

fn listening(event: ForwardEvent) -> std::net::SocketAddr {
    match event {
        ForwardEvent::Listening(address) => address,
        other => panic!("{other:?}"),
    }
}

async fn exchange(address: std::net::SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(address).await.expect("connect");
    client.write_all(bytes).await.expect("write");
    let mut back = vec![0; bytes.len()];
    tokio::time::timeout(STEP, client.read_exact(&mut back))
        .await
        .expect("in time")
        .expect("read");
    back
}

async fn server() -> ssh::TestServer {
    ssh::start(ssh::Spec {
        forwarding: true,
        ..ssh::Spec::default()
    })
    .await
}

#[tokio::test]
async fn a_local_forward_added_to_a_live_shell_carries_connections_and_closes_on_its_own() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    let target = echo().await;
    let local = free_port().await;

    app.update(Message::Forward(ForwardMessage::Toggle(tab)));
    assert!(app.tab(tab).expect("tab").forwards.shown);
    fill(
        &mut app,
        tab,
        ForwardMode::Local,
        &[
            (ForwardField::LocalPort, &local.to_string()),
            (ForwardField::RemotePort, &target.to_string()),
            (ForwardField::Label, "echo"),
        ],
    );
    let (id, mut events) = add(&mut app, tab);
    {
        let forwards = &app.tab(tab).expect("tab").forwards;
        assert_eq!(forwards.entries.len(), 1);
        assert_eq!(forwards.entries[0].state, ForwardState::Opening);
        assert_eq!(forwards.entries[0].label.as_deref(), Some("echo"));
        assert!(
            forwards.form.local_port.is_empty(),
            "the next is typed afresh"
        );
    }
    let event = next(&mut events).await;
    let address = listening(event.clone());
    assert_eq!(address.ip().to_string(), "127.0.0.1", "loopback only");
    assert_eq!(address.port(), local);
    assert!(
        app.tab(tab)
            .expect("tab")
            .forwards
            .form
            .local_port
            .is_empty(),
        "cleared for good once the forward listens"
    );
    app.update(Message::Forward(ForwardMessage::Event { tab, id, event }));
    assert_eq!(
        app.tab(tab).expect("tab").forwards.entries[0].state,
        ForwardState::Listening(address)
    );
    assert_eq!(
        exchange(address, b"through the session").await,
        b"through the session"
    );

    // The same local port again: refused, and nothing opened.
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, &local.to_string())],
    );
    assert!(
        app.update(Message::Forward(ForwardMessage::Add(tab)))
            .is_empty()
    );
    assert_eq!(
        problem(&app, tab),
        Some(ForwardFailure::Form(ForwardProblem::LocalPortInUse(local)))
    );

    // Closed on its own: the port is free again, the shell stays.
    app.update(Message::Forward(ForwardMessage::Remove { tab, id }));
    assert!(app.tab(tab).expect("tab").forwards.entries.is_empty());
    assert!(app.tab(tab).expect("tab").forwards.available());
    let end = tokio::time::timeout(STEP, events.next())
        .await
        .expect("in time");
    assert!(end.is_none(), "the forward ended: {end:?}");
    assert!(TcpStream::connect(address).await.is_err());
}

#[tokio::test]
async fn a_socks_forward_answers_a_socks5_client_on_its_port() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    let local = free_port().await;
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, &local.to_string())],
    );
    let (id, mut events) = add(&mut app, tab);
    let address = listening(next(&mut events).await);
    assert_eq!(
        (address.ip().to_string(), address.port()),
        ("127.0.0.1".to_owned(), local)
    );
    let mut client = TcpStream::connect(address).await.expect("connect");
    // SOCKS5 greeting: version 5, one method, no authentication.
    client.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut answer = [0; 2];
    tokio::time::timeout(STEP, client.read_exact(&mut answer))
        .await
        .expect("in time")
        .expect("answer");
    assert_eq!(answer, [5, 0]);
    app.update(Message::Forward(ForwardMessage::Remove { tab, id }));
}

#[tokio::test]
async fn a_failed_forward_does_not_overwrite_the_next_one_already_typed() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, "1080")],
    );
    let (id, _events) = add(&mut app, tab);
    // The next one is started before the first reports.
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, "1081")],
    );
    app.update(Message::Forward(ForwardMessage::Event {
        tab,
        id,
        event: ForwardEvent::Failed(UiError::LocalPortUnavailable { port: 1080 }),
    }));
    let forwards = &app.tab(tab).expect("tab").forwards;
    assert_eq!(forwards.form.local_port, "1081");
}

#[tokio::test]
async fn a_port_another_program_holds_is_said_and_leaves_no_row() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    let held = TcpListener::bind(("127.0.0.1", 0)).await.expect("held");
    let port = held.local_addr().expect("address").port();
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[
            (ForwardField::LocalPort, &port.to_string()),
            (ForwardField::Label, "proxy"),
        ],
    );
    let (id, mut events) = add(&mut app, tab);
    let event = next(&mut events).await;
    assert_eq!(
        event,
        ForwardEvent::Failed(UiError::LocalPortUnavailable { port })
    );
    app.update(Message::Forward(ForwardMessage::Event { tab, id, event }));
    let forwards = &app.tab(tab).expect("tab").forwards;
    assert!(forwards.entries.is_empty());
    // Kept as typed, so one value can be fixed.
    assert_eq!(forwards.form.local_port, port.to_string());
    assert_eq!(forwards.form.label, "proxy");
    assert_eq!(
        forwards.problem,
        Some(ForwardFailure::Opening(UiError::LocalPortUnavailable {
            port
        }))
    );
}

#[tokio::test]
async fn the_forwards_close_with_the_session_and_none_is_added_to_a_closed_one() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    let local = free_port().await;
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, &local.to_string())],
    );
    let (id, mut events) = add(&mut app, tab);
    let address = listening(next(&mut events).await);
    app.update(Message::Forward(ForwardMessage::Event {
        tab,
        id,
        event: ForwardEvent::Listening(address),
    }));

    // The session ends: its connection goes, and with it the forward.
    drop(connection);
    assert_eq!(next(&mut events).await, ForwardEvent::Ended);
    app.update(Message::Forward(ForwardMessage::Event {
        tab,
        id,
        event: ForwardEvent::Ended,
    }));
    assert!(app.tab(tab).expect("tab").forwards.entries.is_empty());
    assert!(!app.tab(tab).expect("tab").forwards.available());

    // Nothing is added to a session that is gone.
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, &free_port().await.to_string())],
    );
    assert!(
        app.update(Message::Forward(ForwardMessage::Add(tab)))
            .is_empty()
    );
    assert_eq!(
        problem(&app, tab),
        Some(ForwardFailure::Form(ForwardProblem::NotConnected))
    );
}

#[tokio::test]
async fn a_session_that_ends_in_the_tab_closes_its_forwards_and_a_new_one_starts_none() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let effects = app.update(Message::OpenProfile(ProfileId::new("web")));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt): (TabId, AttemptId) = (*tab, *attempt);
    for event in [
        ConnectionEvent::Connected {
            input: Arc::new(Quiet) as Arc<dyn InputSink>,
        },
        ConnectionEvent::SshConnection(connection.downgrade()),
    ] {
        app.update(Message::Connection {
            tab,
            attempt,
            event,
        });
    }
    let local = free_port().await;
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, &local.to_string())],
    );
    let (_id, mut events) = add(&mut app, tab);
    listening(next(&mut events).await);
    assert_eq!(app.tab(tab).expect("tab").forwards.entries.len(), 1);

    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Closed {
            exit_status: Some(0),
        },
    });
    assert!(app.tab(tab).expect("tab").forwards.entries.is_empty());
    // Its guard went with the row: the forward ends.
    let end = tokio::time::timeout(STEP, events.next())
        .await
        .expect("in time");
    assert!(end.is_none(), "{end:?}");
}

#[tokio::test]
async fn the_tunnels_page_lists_the_live_forwards_closes_them_and_says_so() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    assert!(app.session_forward_rows().is_empty());
    let local = free_port().await;
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, &local.to_string())],
    );
    let (id, mut events) = add(&mut app, tab);
    // Opening: not listed yet, nothing said.
    assert!(app.session_forward_rows().is_empty());
    let event = next(&mut events).await;
    listening(event.clone());
    app.update(Message::Forward(ForwardMessage::Event { tab, id, event }));
    assert_eq!(
        app.notice(),
        Some(&heimdall_app::Notice::SessionForwardOpened(local))
    );
    let rows = app.session_forward_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].tab, tab);
    assert_eq!(rows[0].id, id);
    assert_eq!(rows[0].spec.local_port(), local);
    assert_eq!(rows[0].title, app.tab(tab).expect("tab").display_title());

    // Closed from the page: the same message as the panel's button.
    app.update(Message::Forward(ForwardMessage::Remove { tab, id }));
    assert!(app.tab(tab).expect("tab").forwards.entries.is_empty());
    assert!(app.session_forward_rows().is_empty());
    assert_eq!(
        app.notice(),
        Some(&heimdall_app::Notice::SessionForwardClosed(local))
    );
}

#[tokio::test]
async fn the_forwards_of_a_tab_go_from_the_tunnels_page_with_the_tab() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    let local = free_port().await;
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, &local.to_string())],
    );
    let (id, mut events) = add(&mut app, tab);
    let event = next(&mut events).await;
    app.update(Message::Forward(ForwardMessage::Event { tab, id, event }));
    assert_eq!(app.session_forward_rows().len(), 1);

    app.update(Message::RequestCloseTab(tab));
    app.update(Message::ConfirmDialog);
    assert!(app.tab(tab).is_none());
    assert!(app.session_forward_rows().is_empty());
}

/// The port the test server is asked to listen on: it listens nowhere, and sends what it
/// takes back to the client.
const REMOTE_PORT: u16 = 9000;

/// Waits until `check` holds on what the server observed.
async fn observed_until(server: &ssh::TestServer, check: impl Fn(&ssh::Observed) -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + STEP;
    while tokio::time::Instant::now() < deadline {
        if check(&server.observed.lock().expect("observed")) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

/// The forward the form of `tab` asks for, opened and reported to the app.
async fn open_forward(app: &mut App, tab: TabId) -> heimdall_app::session_forward::ForwardId {
    let (id, mut events) = add(app, tab);
    let event = next(&mut events).await;
    app.update(Message::Forward(ForwardMessage::Event { tab, id, event }));
    // The forward ends when nobody reads its events: read them until the row goes.
    tokio::spawn(async move { while events.next().await.is_some() {} });
    id
}

#[tokio::test]
async fn a_remote_forward_added_to_a_live_shell_brings_the_servers_connections_here() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    let target = TcpListener::bind(("127.0.0.1", 0)).await.expect("target");
    let local = target.local_addr().expect("address").port();

    fill(
        &mut app,
        tab,
        ForwardMode::Remote,
        &[
            (ForwardField::LocalPort, &local.to_string()),
            (ForwardField::RemotePort, &REMOTE_PORT.to_string()),
        ],
    );
    let (id, mut events) = add(&mut app, tab);
    assert_eq!(next(&mut events).await, ForwardEvent::ServerListening);
    app.update(Message::Forward(ForwardMessage::Event {
        tab,
        id,
        event: ForwardEvent::ServerListening,
    }));
    // Said with the server's port, as the C# `HotForwardStatusAdded`.
    assert_eq!(
        app.notice(),
        Some(&heimdall_app::Notice::SessionForwardOpened(REMOTE_PORT))
    );
    let rows = app.session_forward_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].spec.mode(), ForwardMode::Remote);
    // It holds no port here: the same local port can still be used by a listener.
    assert!(app.tab(tab).expect("tab").forwards.ports().is_empty());

    // What the server takes comes to the local port, and the answer goes back.
    let (mut taken, _) = tokio::time::timeout(STEP, target.accept())
        .await
        .expect("in time")
        .expect("a connection came");
    let mut greeting = vec![0; ssh::FORWARDED_GREETING.len()];
    taken.read_exact(&mut greeting).await.expect("read");
    assert_eq!(greeting, ssh::FORWARDED_GREETING);
    taken.write_all(b"from-here").await.expect("answer");
    drop(taken);
    assert!(
        observed_until(&server, |o| o.forwarded_reply == b"from-here").await,
        "the answer went back"
    );

    // Closed on its own: the server stops listening, the shell stays.
    app.update(Message::Forward(ForwardMessage::Remove { tab, id }));
    assert_eq!(
        app.notice(),
        Some(&heimdall_app::Notice::SessionForwardClosed(REMOTE_PORT))
    );
    assert!(
        observed_until(&server, |o| o.cancelled == [u32::from(REMOTE_PORT)]).await,
        "the server stops listening with the forward"
    );
    assert!(app.tab(tab).expect("tab").forwards.available());
}

#[tokio::test]
async fn a_server_that_will_not_listen_refuses_the_remote_forward_in_the_panel() {
    // `AllowTcpForwarding no`: the test server refuses every request.
    let server = ssh::start(ssh::Spec::default()).await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    fill(
        &mut app,
        tab,
        ForwardMode::Remote,
        &[
            (ForwardField::LocalPort, "8080"),
            (ForwardField::RemotePort, &REMOTE_PORT.to_string()),
        ],
    );
    let (id, mut events) = add(&mut app, tab);
    let event = next(&mut events).await;
    let refused = UiError::RemoteForwardRefused { port: REMOTE_PORT };
    assert_eq!(event, ForwardEvent::Failed(refused.clone()));
    app.update(Message::Forward(ForwardMessage::Event { tab, id, event }));
    let forwards = &app.tab(tab).expect("tab").forwards;
    assert!(forwards.entries.is_empty());
    assert_eq!(problem(&app, tab), Some(ForwardFailure::Opening(refused)));
    // Kept as typed, so one value can be fixed.
    assert_eq!(
        (
            forwards.form.local_port.as_str(),
            forwards.form.remote_port.as_str()
        ),
        ("8080", "9000")
    );
}

#[tokio::test]
async fn a_remote_forward_needs_both_ports_and_holds_no_local_port() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    for (local, remote) in [("", "9000"), ("8080", ""), ("0", "9000"), ("8080", "65536")] {
        fill(
            &mut app,
            tab,
            ForwardMode::Remote,
            &[
                (ForwardField::LocalPort, local),
                (ForwardField::RemotePort, remote),
            ],
        );
        assert!(
            app.update(Message::Forward(ForwardMessage::Add(tab)))
                .is_empty()
        );
        assert_eq!(
            problem(&app, tab),
            Some(ForwardFailure::Form(ForwardProblem::Port)),
            "{local:?} {remote:?}"
        );
    }
}

/// The profile "web" as the file holds it.
fn saved(dir: &Path) -> SshProfile {
    ProfileStore::open(dir.join("profiles.toml"))
        .expect("store")
        .ssh_profiles()
        .iter()
        .find(|profile| profile.id == ProfileId::new("web"))
        .expect("web")
        .clone()
}

fn remote_approved(dir: &Path, pair: (u16, u16)) -> bool {
    ProfileStore::open(dir.join("profiles.toml"))
        .expect("store")
        .remote_forward_approved(&ProfileId::new("web"), pair)
}

#[tokio::test]
async fn a_socks_forward_is_kept_as_the_socks_port_of_the_profile_that_opened_the_tab() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_via_gateway(dir.path());
    let tab = connected(&mut app, &connection);
    let local = free_port().await;
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, &local.to_string())],
    );
    let id = open_forward(&mut app, tab).await;
    let before = saved(dir.path());
    assert!(app.session_forward_rows()[0].savable);

    app.update(Message::Forward(ForwardMessage::SaveToProfile { tab, id }));
    // The profile is named, as the C# `StatusHotForwardSavedToProfile`.
    assert_eq!(
        app.notice(),
        Some(&heimdall_app::Notice::SessionForwardSaved("web".to_owned()))
    );
    let after = saved(dir.path());
    assert_eq!(after.forwards.socks_port, Some(local));
    assert_eq!(after.forwards.remote_bind_port, None);
    // Nothing else of the profile moved, the execution-trust fields included.
    let mut expected = before;
    expected.forwards.socks_port = Some(local);
    assert_eq!(after, expected);
    assert!(
        !remote_approved(dir.path(), (local, local)),
        "a SOCKS forward approves no remote forward"
    );
    // The forward goes on: saving is not closing.
    assert_eq!(app.session_forward_rows().len(), 1);
}

#[tokio::test]
async fn a_remote_forward_is_kept_as_both_ports_of_the_profile_and_saving_twice_changes_nothing() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_via_gateway(dir.path());
    let tab = connected(&mut app, &connection);
    let target = TcpListener::bind(("127.0.0.1", 0)).await.expect("target");
    let local = target.local_addr().expect("address").port();
    fill(
        &mut app,
        tab,
        ForwardMode::Remote,
        &[
            (ForwardField::LocalPort, &local.to_string()),
            (ForwardField::RemotePort, &REMOTE_PORT.to_string()),
        ],
    );
    let id = open_forward(&mut app, tab).await;

    app.update(Message::Forward(ForwardMessage::SaveToProfile { tab, id }));
    let once = saved(dir.path());
    assert_eq!(once.forwards.remote_bind_port, Some(REMOTE_PORT));
    assert_eq!(once.forwards.remote_local_port, Some(local));
    assert_eq!(once.forwards.socks_port, None);
    assert!(
        remote_approved(dir.path(), (REMOTE_PORT, local)),
        "the user typed these ports and opened the forward: saving it allows the pair"
    );
    app.update(Message::Forward(ForwardMessage::SaveToProfile { tab, id }));
    assert_eq!(saved(dir.path()), once, "the same forward saved again");
}

#[tokio::test]
async fn a_local_forward_is_kept_as_a_rule_of_the_profile_and_saving_twice_changes_nothing() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_via_gateway(dir.path());
    let tab = connected(&mut app, &connection);
    let local = free_port().await;
    let remote = echo().await;
    fill(
        &mut app,
        tab,
        ForwardMode::Local,
        &[
            (ForwardField::LocalPort, &local.to_string()),
            (ForwardField::RemotePort, &remote.to_string()),
        ],
    );
    let id = open_forward(&mut app, tab).await;
    let before = saved(dir.path());
    assert!(app.session_forward_rows()[0].savable);
    app.update(Message::Forward(ForwardMessage::SaveToProfile { tab, id }));
    assert_eq!(
        app.notice(),
        Some(&heimdall_app::Notice::SessionForwardSaved("web".to_owned()))
    );
    // The compact rule, as the C# `ToCanonicalString` writes it; nothing else moved.
    let once = saved(dir.path());
    assert_eq!(once.local_forwards, [format!("{local}:127.0.0.1:{remote}")]);
    let mut expected = before;
    expected.local_forwards.clone_from(&once.local_forwards);
    assert_eq!(once, expected);
    app.update(Message::Forward(ForwardMessage::SaveToProfile { tab, id }));
    assert_eq!(saved(dir.path()), once, "the same rule is not added twice");
}

#[tokio::test]
async fn a_session_opened_from_no_saved_profile_has_nowhere_to_keep_a_forward() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let effects = app.update(Message::QuickConnect(QuickResult::Ssh {
        username: Some("root".to_owned()),
        host: "jump.lab".to_owned(),
        port: 22,
    }));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt): (TabId, AttemptId) = (*tab, *attempt);
    for event in [
        ConnectionEvent::Connected {
            input: Arc::new(Quiet) as Arc<dyn InputSink>,
        },
        ConnectionEvent::SshConnection(connection.downgrade()),
    ] {
        app.update(Message::Connection {
            tab,
            attempt,
            event,
        });
    }
    let local = free_port().await;
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, &local.to_string())],
    );
    let id = open_forward(&mut app, tab).await;
    let before = saved(dir.path());
    app.update(Message::Forward(ForwardMessage::SaveToProfile { tab, id }));
    assert_eq!(
        app.notice(),
        Some(&heimdall_app::Notice::SessionForwardSaveUnavailable)
    );
    assert_eq!(saved(dir.path()), before);
}

#[tokio::test]
async fn a_profile_with_no_gateway_keeps_a_forward_too_as_the_csharp_does() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = connected(&mut app, &connection);
    let local = free_port().await;
    fill(
        &mut app,
        tab,
        ForwardMode::Socks,
        &[(ForwardField::LocalPort, &local.to_string())],
    );
    let id = open_forward(&mut app, tab).await;
    assert!(app.session_forward_rows()[0].savable);
    app.update(Message::Forward(ForwardMessage::SaveToProfile { tab, id }));
    assert_eq!(
        app.notice(),
        Some(&heimdall_app::Notice::SessionForwardSaved("web".to_owned()))
    );
    assert_eq!(saved(dir.path()).forwards.socks_port, Some(local));
}
