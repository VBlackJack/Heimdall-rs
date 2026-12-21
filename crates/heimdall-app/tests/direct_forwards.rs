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

//! The forwards a saved SSH profile carries, opened over the shell's own connection when it
//! arrives, as the C# opens a direct session's `-D`, `-R` and `-L`: each listed like a live
//! forward, a failure said once and never ending the session. The in-process server connects
//! onward as a gateway does.

#![cfg(unix)]

#[path = "../../heimdall-ssh/tests/common/mod.rs"]
mod ssh;

use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use heimdall_app::session_forward::{
    ForwardEvent, ForwardId, ForwardOrigin, ForwardSpec, ForwardState, forward_events,
};
use heimdall_app::{
    App, AppConfig, AttemptId, ConnectionEvent, Dialog, Effect, ForwardMessage, InputSink, Message,
    Notice, Phase, TabId, UiError,
};
use heimdall_core::profile::{Forwards, ProfileId, SshProfile};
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

/// The longest a step of these tests waits.
const STEP: std::time::Duration = ssh::STEP_TIMEOUT;

/// The port the server is asked to listen on for the remote forward.
const REMOTE_PORT: u16 = 9000;

type Events = Pin<Box<dyn Stream<Item = ForwardEvent> + Send>>;

async fn connection(server: &ssh::TestServer, dir: &Path) -> Connection {
    let options = ssh::options_trusting(dir, server.port, "host-ed25519");
    let prompter = Arc::new(ssh::ScriptedPrompter::passwords(&[ssh::PASSWORD]));
    tokio::time::timeout(
        STEP,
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

async fn server() -> ssh::TestServer {
    ssh::start(ssh::Spec {
        forwarding: true,
        ..ssh::Spec::default()
    })
    .await
}

/// What the saved profile "web" carries and how it is reached.
#[derive(Default)]
struct Setup {
    gateway: bool,
    sftp: bool,
    forwards: Forwards,
    local: Vec<String>,
    /// The remote forward pair the user allowed.
    approved: Option<(u16, u16)>,
}

fn app_with(dir: &Path, setup: Setup) -> App {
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
        gateway: setup.gateway.then(|| ProfileId::new("bastion")),
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: setup.local,
        forwards: setup.forwards,
        post_connect: heimdall_core::post_connect::PostConnect::default(),
        forward_agent: false,
        compression: false,
        sftp: setup.sftp,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: heimdall_core::profile::SshMode::Embedded,
        x11_forwarding: false,
        remote_os: heimdall_core::profile::RemoteOs::Auto,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    if let Some((bind, local)) = setup.approved {
        assert!(store.approve_remote_forward(&ProfileId::new("web"), bind, local));
    }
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

/// A port of the loopback address nobody holds.
async fn free_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("free");
    listener.local_addr().expect("address").port()
}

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

/// Opens profile "web" as a shell (the remote forward question skipped when it comes), and
/// says it is connected; the effects the connection arriving gives.
fn connect(app: &mut App, connection: &Connection) -> (TabId, AttemptId, Vec<Effect>) {
    let mut effects = app.update(Message::OpenProfile(ProfileId::new("web")));
    if matches!(app.dialog, Some(Dialog::ConfirmRemoteForward(_))) {
        effects = app.update(Message::SkipRemoteForward);
    }
    arrive(app, connection, &effects)
}

/// The tab `effects` opened, said connected: the effects the connection arriving gives.
fn arrive(
    app: &mut App,
    connection: &Connection,
    effects: &[Effect],
) -> (TabId, AttemptId, Vec<Effect>) {
    let [Effect::Connect { tab, attempt, .. }] = effects else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Connected {
            input: Arc::new(Quiet) as Arc<dyn InputSink>,
        },
    });
    let seeded = app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::SshConnection(connection.downgrade()),
    });
    (tab, attempt, seeded)
}

/// The specs of the forwards `effects` open, in order.
fn specs(effects: &[Effect]) -> Vec<ForwardSpec> {
    effects
        .iter()
        .map(|effect| match effect {
            Effect::OpenSessionForward { start, .. } => start.spec.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// Runs the forwards `effects` open, each reported to the app as the window does; what they
/// are and what each said first. The streams stay open: dropping one closes its forward.
async fn run(
    app: &mut App,
    tab: TabId,
    effects: Vec<Effect>,
) -> Vec<(ForwardId, Events, ForwardEvent)> {
    let mut running = Vec::new();
    for effect in effects {
        let Effect::OpenSessionForward { id, start, .. } = effect else {
            panic!("{effect:?}");
        };
        let mut events: Events = Box::pin(forward_events(*start));
        let first = tokio::time::timeout(STEP, events.next())
            .await
            .expect("in time")
            .expect("an event");
        app.update(Message::Forward(ForwardMessage::Event {
            tab,
            id,
            event: first.clone(),
        }));
        running.push((id, events, first));
    }
    running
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

#[tokio::test]
async fn a_direct_profile_seeds_its_socks_remote_and_local_forwards_once_its_connection_arrives() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let (socks, local, target) = (free_port().await, free_port().await, echo().await);
    let target_here = TcpListener::bind(("127.0.0.1", 0)).await.expect("target");
    let here = target_here.local_addr().expect("address").port();
    let mut app = app_with(
        dir.path(),
        Setup {
            forwards: Forwards {
                socks_port: Some(socks),
                remote_bind_port: Some(REMOTE_PORT),
                remote_local_port: Some(here),
            },
            local: vec![format!("{local}:127.0.0.1:{target}")],
            approved: Some((REMOTE_PORT, here)),
            ..Setup::default()
        },
    );
    let (tab, _, effects) = connect(&mut app, &connection);
    // In the C# order: the SOCKS proxy, the remote forward, then each local forward.
    assert_eq!(
        specs(&effects),
        [
            ForwardSpec::Socks { local_port: socks },
            ForwardSpec::Remote {
                remote_port: REMOTE_PORT,
                local_port: here
            },
            ForwardSpec::Local {
                local_port: local,
                remote_host: "127.0.0.1".to_owned(),
                remote_port: target
            },
        ]
    );
    let running = run(&mut app, tab, effects).await;
    assert!(matches!(running[0].2, ForwardEvent::Listening(_)));
    assert_eq!(running[1].2, ForwardEvent::ServerListening);
    let ForwardEvent::Listening(address) = running[2].2.clone() else {
        panic!("{:?}", running[2].2);
    };
    assert_eq!(address.port(), local);
    assert_eq!(
        exchange(address, b"through the profile").await,
        b"through the profile"
    );

    // Listed like the others on the Tunnels page; the profile's own, so nothing to keep.
    let rows = app.session_forward_rows();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| !row.savable), "{rows:?}");
    // Said by nothing when they open, as the C#.
    assert!(app.notice().is_none(), "{:?}", app.notice());
    let forwards = &app.tab(tab).expect("tab").forwards;
    assert!(forwards.problem.is_none());
    assert!(forwards.form.local_port.is_empty());
    assert!(
        forwards
            .entries
            .iter()
            .all(|entry| matches!(entry.origin, ForwardOrigin::Profile(_)))
    );
    assert_eq!(forwards.entries[1].state, ForwardState::ServerListening);
}

#[tokio::test]
async fn a_remote_forward_nobody_allowed_is_not_seeded_after_connecting_without_it() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let (socks, local, target) = (free_port().await, free_port().await, echo().await);
    let mut app = app_with(
        dir.path(),
        Setup {
            forwards: Forwards {
                socks_port: Some(socks),
                remote_bind_port: Some(REMOTE_PORT),
                remote_local_port: Some(REMOTE_PORT),
            },
            local: vec![format!("{local}:127.0.0.1:{target}")],
            ..Setup::default()
        },
    );
    // It asks first, as the C# does on a direct profile too.
    let effects = app.update(Message::OpenProfile(ProfileId::new("web")));
    assert!(effects.is_empty(), "{effects:?}");
    assert!(matches!(app.dialog, Some(Dialog::ConfirmRemoteForward(_))));
    // "Connect without": the SOCKS proxy and the local forward open, the remote one does not.
    let effects = app.update(Message::SkipRemoteForward);
    let (_, _, seeded) = arrive(&mut app, &connection, &effects);
    assert_eq!(
        specs(&seeded),
        [
            ForwardSpec::Socks { local_port: socks },
            ForwardSpec::Local {
                local_port: local,
                remote_host: "127.0.0.1".to_owned(),
                remote_port: target
            },
        ]
    );
}

#[tokio::test]
async fn through_a_gateway_only_the_local_forwards_are_seeded_the_driver_opens_the_others() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let (socks, local, target) = (free_port().await, free_port().await, echo().await);
    let mut app = app_with(
        dir.path(),
        Setup {
            gateway: true,
            forwards: Forwards {
                socks_port: Some(socks),
                remote_bind_port: Some(REMOTE_PORT),
                remote_local_port: Some(REMOTE_PORT),
            },
            local: vec![format!("{local}:127.0.0.1:{target}")],
            approved: Some((REMOTE_PORT, REMOTE_PORT)),
            ..Setup::default()
        },
    );
    let (_, _, seeded) = connect(&mut app, &connection);
    assert_eq!(
        specs(&seeded),
        [ForwardSpec::Local {
            local_port: local,
            remote_host: "127.0.0.1".to_owned(),
            remote_port: target
        }]
    );
}

#[tokio::test]
async fn a_files_tab_and_an_sftp_profile_seed_nothing() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let socks = free_port().await;
    let setup = |sftp| Setup {
        sftp,
        forwards: Forwards {
            socks_port: Some(socks),
            ..Forwards::default()
        },
        local: vec!["8080:127.0.0.1:80".to_owned()],
        ..Setup::default()
    };

    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with(dir.path(), setup(false));
    let effects = app.update(Message::OpenFiles(ProfileId::new("web")));
    let (_, _, seeded) = arrive(&mut app, &connection, &effects);
    assert!(seeded.is_empty(), "files: {seeded:?}");

    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with(dir.path(), setup(true));
    let effects = app.update(Message::OpenProfile(ProfileId::new("web")));
    let (_, _, seeded) = arrive(&mut app, &connection, &effects);
    assert!(seeded.is_empty(), "sftp profile: {seeded:?}");
}

#[tokio::test]
async fn a_rule_that_does_not_read_is_skipped_and_the_others_open() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let (local, target) = (free_port().await, echo().await);
    let mut app = app_with(
        dir.path(),
        Setup {
            local: vec![
                "not a rule".to_owned(),
                format!("[::1]:{local}:127.0.0.1:{target}"),
            ],
            ..Setup::default()
        },
    );
    let (_, _, seeded) = connect(&mut app, &connection);
    // Skipped without a word, as the C#; the `::1` bind is kept for the listener.
    assert_eq!(seeded.len(), 1);
    let Effect::OpenSessionForward { start, .. } = &seeded[0] else {
        panic!("{seeded:?}");
    };
    assert_eq!(
        start.bind,
        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    );
    assert!(app.notice().is_none());
}

#[tokio::test]
async fn failed_forwards_are_said_once_and_the_tab_stays_connected() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    // Two ports other programs hold, and one forward that opens.
    let holder_a = TcpListener::bind(("127.0.0.1", 0)).await.expect("held");
    let holder_b = TcpListener::bind(("127.0.0.1", 0)).await.expect("held");
    let socks = holder_a.local_addr().expect("address").port();
    let held = holder_b.local_addr().expect("address").port();
    let (free, target) = (free_port().await, echo().await);
    let mut app = app_with(
        dir.path(),
        Setup {
            forwards: Forwards {
                socks_port: Some(socks),
                ..Forwards::default()
            },
            local: vec![
                format!("{held}:127.0.0.1:{target}"),
                format!("{free}:127.0.0.1:{target}"),
            ],
            ..Setup::default()
        },
    );
    let (tab, _, effects) = connect(&mut app, &connection);
    assert_eq!(effects.len(), 3);
    let mut running = Vec::new();
    for (at, effect) in effects.into_iter().enumerate() {
        let Effect::OpenSessionForward { id, start, .. } = effect else {
            panic!("{effect:?}");
        };
        let mut events: Events = Box::pin(forward_events(*start));
        let event = tokio::time::timeout(STEP, events.next())
            .await
            .expect("in time")
            .expect("an event");
        app.update(Message::Forward(ForwardMessage::Event { tab, id, event }));
        // Nothing is said before the last forward has answered.
        if at < 2 {
            assert!(app.notice().is_none(), "{at}: {:?}", app.notice());
        }
        running.push(events);
    }
    let Some(Notice::ProfileForwardFailed(failures)) = app.notice() else {
        panic!("{:?}", app.notice());
    };
    let said: Vec<_> = failures
        .iter()
        .map(|failure| (failure.item.clone(), failure.reason.clone()))
        .collect();
    assert_eq!(
        said,
        [
            (
                format!("-D 127.0.0.1:{socks}"),
                UiError::LocalPortUnavailable { port: socks }
            ),
            (
                format!("-L {held}:127.0.0.1:{target}"),
                UiError::LocalPortUnavailable { port: held }
            ),
        ]
    );
    let found = app.tab(tab).expect("tab");
    assert!(matches!(found.phase, Phase::Connected), "stays connected");
    // The form and its problem line are the user's: untouched.
    assert!(found.forwards.problem.is_none());
    assert!(found.forwards.form.local_port.is_empty());
    // The one that opened is listed; the failed ones left no row.
    assert_eq!(found.forwards.entries.len(), 1);
    assert_eq!(app.session_forward_rows().len(), 1);
}

#[tokio::test]
async fn a_reconnection_closes_the_profiles_forwards_and_seeds_them_again() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let (local, target) = (free_port().await, echo().await);
    let mut app = app_with(
        dir.path(),
        Setup {
            local: vec![format!("{local}:127.0.0.1:{target}")],
            ..Setup::default()
        },
    );
    let (tab, attempt, effects) = connect(&mut app, &connection);
    let mut running = run(&mut app, tab, effects).await;
    assert_eq!(app.session_forward_rows().len(), 1);
    let (_, mut old, _) = running.remove(0);

    // The connection comes again: the rows go with the old one, and the profile's are seeded.
    let again = self::connection(&server, keys.path()).await;
    let seeded = app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::SshConnection(again.downgrade()),
    });
    assert!(app.session_forward_rows().is_empty(), "dropped at once");
    let end = tokio::time::timeout(STEP, old.next())
        .await
        .expect("in time");
    assert!(end.is_none(), "the old forward closed: {end:?}");
    assert_eq!(seeded.len(), 1);
    let running = run(&mut app, tab, seeded).await;
    assert!(matches!(running[0].2, ForwardEvent::Listening(_)));
    assert_eq!(app.session_forward_rows().len(), 1);
}

#[tokio::test]
async fn a_forward_typed_in_the_panel_is_the_users_and_can_be_kept_in_a_direct_profile() {
    let server = server().await;
    let keys = tempfile::tempdir().expect("keys");
    let connection = connection(&server, keys.path()).await;
    let dir = tempfile::tempdir().expect("dir");
    let (profile_port, typed_port, target) = (free_port().await, free_port().await, echo().await);
    // A rule already there, written otherwise (case, bind): the same forward once read.
    let existing = format!("localhost:{typed_port}:DB.lab:{target}");
    let mut app = app_with(
        dir.path(),
        Setup {
            local: vec![
                format!("{profile_port}:127.0.0.1:{target}"),
                existing.clone(),
            ],
            ..Setup::default()
        },
    );
    let (tab, _, effects) = connect(&mut app, &connection);
    // `existing` holds typed_port: the typed forward below uses another.
    let mut running = run(&mut app, tab, effects).await;
    running.truncate(2);
    let other = free_port().await;
    for (field, value) in [
        (
            heimdall_app::session_forward::ForwardField::LocalPort,
            other.to_string(),
        ),
        (
            heimdall_app::session_forward::ForwardField::RemoteHost,
            "db.LAB".to_owned(),
        ),
        (
            heimdall_app::session_forward::ForwardField::RemotePort,
            target.to_string(),
        ),
    ] {
        app.update(Message::Forward(ForwardMessage::Field {
            tab,
            field,
            value,
        }));
    }
    let mut effects = app.update(Message::Forward(ForwardMessage::Add(tab)));
    let Some(Effect::OpenSessionForward { id, start, .. }) = effects.pop() else {
        panic!("{effects:?}");
    };
    let mut events: Events = Box::pin(forward_events(*start));
    let event = events.next().await.expect("an event");
    app.update(Message::Forward(ForwardMessage::Event { tab, id, event }));
    tokio::spawn(async move { while events.next().await.is_some() {} });

    // Only the typed one is savable; the profile's own rows are not.
    let rows = app.session_forward_rows();
    assert_eq!(rows.iter().filter(|row| row.savable).count(), 1);
    assert!(rows.iter().find(|row| row.id == id).expect("row").savable);
    let before = saved(dir.path());
    app.update(Message::Forward(ForwardMessage::SaveToProfile { tab, id }));
    let after = saved(dir.path());
    assert_eq!(after.local_forwards.len(), 3, "{:?}", after.local_forwards);
    // The rules already there stay as written; the new one is the compact form.
    assert_eq!(after.local_forwards[..2], before.local_forwards[..]);
    assert_eq!(after.local_forwards[2], format!("{other}:db.LAB:{target}"));

    // Kept already, whatever its case: saving the typed one again, or one equal to
    // `existing` but for its case, adds nothing.
    app.update(Message::Forward(ForwardMessage::SaveToProfile { tab, id }));
    assert_eq!(saved(dir.path()), after);
}
