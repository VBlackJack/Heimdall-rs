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

use super::*;

fn target(host: &str, port: u16, path: AuditPath) -> AuditTarget {
    AuditTarget {
        name: host.to_owned(),
        host: host.to_owned(),
        port,
        path,
    }
}

fn via(id: &str) -> AuditPath {
    AuditPath::Via {
        gateway: ProfileId::new(id),
        name: id.to_owned(),
        chain: Vec::new(),
    }
}

fn report(kex: &str) -> Box<Report> {
    Box::new(audit::evaluate(&audit::KexInitSnapshot {
        host: "a".to_owned(),
        port: 22,
        server_banner: "SSH-2.0-x".to_owned(),
        key_exchange: kex.split(',').map(str::to_owned).collect(),
        host_keys: vec!["ssh-ed25519".to_owned()],
        encryption_c2s: Vec::new(),
        encryption_s2c: Vec::new(),
        mac_c2s: Vec::new(),
        mac_s2c: Vec::new(),
        compression_c2s: Vec::new(),
        compression_s2c: Vec::new(),
    }))
}

#[test]
fn a_server_named_twice_by_one_route_is_read_once() {
    let mut batch = Batch::default();
    let job = batch.prepare(
        vec![
            target("A", 22, AuditPath::Direct),
            target("a", 22, AuditPath::Direct),
            target("a", 2222, AuditPath::Direct),
            target("p", 22, AuditPath::Proxy),
        ],
        |_| None,
    );
    assert_eq!(job.direct.len(), 2);
    assert!(job.direct.iter().any(|probe| probe.rows == [0, 1]));
    assert!(matches!(
        batch.rows[3].outcome,
        Some(Err(RowFailure::Proxy))
    ));
}

#[test]
fn a_server_behind_a_gateway_that_cannot_be_found_is_never_read_directly() {
    let mut batch = Batch::default();
    let job = batch.prepare(
        vec![
            target("a", 22, via("gone")),
            target("b", 22, AuditPath::Missing(ProfileId::new("g"))),
        ],
        |_| None,
    );
    assert!(job.direct.is_empty() && job.routed.is_empty());
    for row in &batch.rows {
        assert!(matches!(row.outcome, Some(Err(RowFailure::Missing))));
    }
}

#[test]
fn a_stop_keeps_the_rows_read_and_lets_later_answers_go() {
    let mut batch = Batch::default();
    batch.prepare(
        vec![
            target("a", 22, AuditPath::Direct),
            target("b", 22, AuditPath::Direct),
        ],
        |_| None,
    );
    let (run, _) = batch.run.begin();
    batch.event(
        run,
        BatchEvent::Read(vec![0], Ok(report("curve25519-sha256"))),
    );
    assert_eq!(batch.rows[0].drift, Drift::New);
    batch.gate();
    batch.event(
        run,
        BatchEvent::Read(vec![1], Ok(report("curve25519-sha256"))),
    );
    assert!(batch.rows[0].report().is_some());
    assert!(matches!(
        batch.rows[1].outcome,
        Some(Err(RowFailure::Locked))
    ));
    let csv = batch.csv();
    assert!(csv.contains("\"stopped by the lock\""), "{csv}");
}

#[test]
fn a_reference_is_replaced_only_when_asked() {
    let mut batch = Batch::default();
    let read = |batch: &mut Batch, kex| {
        batch.prepare(vec![target("a", 22, AuditPath::Direct)], |_| None);
        let (run, _) = batch.run.begin();
        batch.event(run, BatchEvent::Read(vec![0], Ok(report(kex))));
        batch.event(run, BatchEvent::Finished);
        batch.rows[0].drift
    };
    let strict = "curve25519-sha256,kex-strict-s-v00@openssh.com";
    assert_eq!(read(&mut batch, strict), Drift::New);
    assert_eq!(read(&mut batch, "curve25519-sha256"), Drift::Regressed);
    assert_eq!(read(&mut batch, "curve25519-sha256"), Drift::Regressed);
    batch.use_as_reference(0);
    assert_eq!(batch.rows[0].drift, Drift::Same);
    assert_eq!(read(&mut batch, strict), Drift::Improved);
}

#[test]
fn a_lock_stops_the_single_audit_and_says_so() {
    use super::super::{Applied, SshServerAuditPane};

    let mut pane = SshServerAuditPane::default();
    pane.apply(SshServerAuditMessage::HostChanged("srv.corp".to_owned()));
    let Applied::Probe { run, .. } = pane.apply(SshServerAuditMessage::Audit) else {
        panic!("a probe to run");
    };
    pane.gate();
    assert!(!pane.auditing && pane.handle.is_none());
    assert!(pane.error.is_some(), "said");
    pane.apply(SshServerAuditMessage::Finished(
        run,
        Ok(report("curve25519-sha256")),
    ));
    assert!(pane.report.is_none(), "a late answer is let go");
}

/// An application with a session behind a gateway signed in to as `account`.
fn app_behind(dir: &std::path::Path, account: &str) -> App {
    let profiles = format!(
        "version = 1\n\n[[ssh]]\nid = \"own\"\nname = \"own\"\nhost = \"own.lab\"\nport = 22\ngateway = \"edge\"\n\n[[gateway]]\nid = \"edge\"\nname = \"edge\"\nhost = \"edge.lab\"\nport = 22\nusername = \"{account}\"\n"
    );
    std::fs::write(dir.join("profiles.toml"), profiles).expect("profiles");
    App::new(heimdall_app::AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: heimdall_ssh::AgentSource::Disabled,
        initial_grid: heimdall_term::GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    })
}

fn tab() -> TabId {
    super::super::super::localized_text::support::tool_tab()
}

#[test]
fn a_gateway_whose_account_changed_since_the_list_refuses_the_start() {
    let (first, second) = (
        tempfile::tempdir().expect("dir"),
        tempfile::tempdir().expect("dir"),
    );
    let listed_on = app_behind(first.path(), "jump");
    let edited = app_behind(second.path(), "other");
    let mut batch = Batch::default();
    batch.update(
        BatchMessage::Tick(ProfileId::new("own"), true),
        tab(),
        &listed_on,
        None,
    );
    batch.update(BatchMessage::Review, tab(), &listed_on, None);
    assert!(batch.listed.is_some());
    let outcome = batch.update(BatchMessage::Start, tab(), &edited, None);
    assert!(matches!(outcome, Outcome::None));
    assert!(!batch.run.running() && batch.rows.is_empty());
    assert!(batch.problem.is_some(), "said");
    assert!(batch.listed.is_some(), "listed again");
}

/// A gateway that never answers a channel asked of it.
struct Stuck;

impl Opener for Stuck {
    type Stream = tokio::net::TcpStream;

    async fn open(
        &self,
        _host: String,
        _port: u16,
    ) -> Result<tokio::net::TcpStream, heimdall_ssh::ConnectError> {
        std::future::pending().await
    }
}

fn servers(rows: std::ops::Range<usize>) -> Vec<Probe> {
    rows.map(|row| Probe {
        rows: vec![row],
        host: "far.lab".to_owned(),
        port: 22,
    })
    .collect()
}

#[tokio::test]
async fn a_stuck_gateway_holds_no_slot_of_another() {
    use super::super::super::route_bar::doubles::Loopback;
    use tokio::io::AsyncWriteExt as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        socket.write_all(b"SSH-1.5-old\r\n").await.expect("banner");
        std::future::pending::<()>().await;
    });
    let (events, mut received) = tokio::sync::mpsc::unbounded_channel();
    let mut probes = JoinSet::new();
    read_behind(
        &mut probes,
        ToolGateway::over(Stuck, PROBES_AT_ONCE),
        servers(0..PROBES_AT_ONCE),
        &events,
    );
    read_behind(
        &mut probes,
        ToolGateway::over(Loopback(address), 1),
        servers(PROBES_AT_ONCE..PROBES_AT_ONCE + 1),
        &events,
    );
    // Well before the stuck probes give up.
    let first = tokio::time::timeout(kex_probe::DEFAULT_TIMEOUT / 2, received.recv())
        .await
        .expect("the other gateway's server is read")
        .expect("an event");
    assert!(matches!(first, BatchEvent::Read(rows, Ok(_)) if rows == [PROBES_AT_ONCE]));
}

/// A server that accepts and says nothing: a probe of it waits for its whole deadline.
async fn silent() -> tokio::net::TcpListener {
    tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind")
}

/// Runs `task` as the window does, and returns once `server` has its connection, with the
/// work running it and that connection.
async fn probing(
    task: Task<Message>,
    server: &tokio::net::TcpListener,
) -> (tokio::task::JoinHandle<()>, tokio::net::TcpStream) {
    use iced::futures::StreamExt as _;

    let mut stream = iced_test::runtime::task::into_stream(task).expect("work");
    let running = tokio::spawn(async move { while stream.next().await.is_some() {} });
    let (socket, _) = server.accept().await.expect("the probe");
    (running, socket)
}

/// Whether the probe's work ends and its connection closes, long before its deadline.
async fn aborted(running: tokio::task::JoinHandle<()>, mut socket: tokio::net::TcpStream) {
    use tokio::io::AsyncReadExt as _;

    let soon = kex_probe::DEFAULT_TIMEOUT / 4;
    tokio::time::timeout(soon, running)
        .await
        .expect("the work ends")
        .expect("without a panic");
    let read = tokio::time::timeout(soon, socket.read(&mut [0; 1]))
        .await
        .expect("the connection is closed");
    assert!(matches!(read, Ok(0) | Err(_)));
}

#[tokio::test]
async fn a_lock_aborts_the_probes_of_the_batch() {
    let dir = tempfile::tempdir().expect("dir");
    let app = app_behind(dir.path(), "jump");
    let server = silent().await;
    let typed = server.local_addr().expect("address").to_string();
    let mut batch = Batch::default();
    batch.update(
        BatchMessage::Typed(text_editor::Action::Edit(text_editor::Edit::Paste(
            Arc::new(typed),
        ))),
        tab(),
        &app,
        None,
    );
    batch.update(BatchMessage::Review, tab(), &app, None);
    let Outcome::Task(task) = batch.update(BatchMessage::Start, tab(), &app, None) else {
        panic!("a run");
    };
    let (running, socket) = probing(task, &server).await;
    batch.gate();
    aborted(running, socket).await;
}

#[tokio::test]
async fn a_lock_aborts_the_probe_of_the_single_audit() {
    use super::super::SshServerAuditPane;

    let server = silent().await;
    let address = server.local_addr().expect("address");
    let mut pane = SshServerAuditPane::default();
    pane.apply(SshServerAuditMessage::HostChanged(address.ip().to_string()));
    pane.apply(SshServerAuditMessage::PortChanged(
        address.port().to_string(),
    ));
    let Outcome::Task(task) = pane.update(SshServerAuditMessage::Audit, tab(), None) else {
        panic!("a probe");
    };
    let (running, socket) = probing(task, &server).await;
    pane.gate();
    aborted(running, socket).await;
}
