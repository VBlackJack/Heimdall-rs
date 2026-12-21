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

//! The touch notice of a security key: set by its event, cleared by its end and by whatever
//! ends the wait, and never taken from an attempt the tab left.

use std::path::Path;
use std::sync::Arc;

use heimdall_app::{
    App, AppConfig, AttemptId, ConnectionEvent, Effect, InputSink, Message, QuestionId,
    QuestionKind, TabId, UiError,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, PasswordQuestion, SecurityKeyTouch};
use heimdall_term::GridSize;

const HOST: &str = "a.lab";
const PORT: u16 = 2222;

#[derive(Debug)]
struct NullSink;

impl InputSink for NullSink {
    fn write(&self, _bytes: Vec<u8>) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn resize(&self, _size: heimdall_ssh::TerminalSize) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([SshProfile {
        certificate_path: None,
        id: ProfileId::new("a"),
        name: "a".to_owned(),
        group: None,
        host: HOST.to_owned(),
        port: PORT,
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

fn open(app: &mut App) -> (TabId, AttemptId) {
    match app
        .update(Message::OpenProfile(ProfileId::new("a")))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("expected one Connect, got {other:?}"),
    }
}

fn touch() -> ConnectionEvent {
    ConnectionEvent::SecurityKeyTouch(Some(SecurityKeyTouch {
        host: HOST.to_owned(),
        port: PORT,
    }))
}

fn send(app: &mut App, tab: TabId, attempt: AttemptId, event: ConnectionEvent) {
    app.update(Message::Connection {
        tab,
        attempt,
        event,
    });
}

fn waiting(app: &App, tab: TabId) -> Option<SecurityKeyTouch> {
    app.tab(tab).expect("tab").security_key_touch.clone()
}

#[test]
fn the_touch_event_sets_the_hop_the_tab_waits_on() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = open(&mut app);
    assert_eq!(waiting(&app, tab), None);
    send(&mut app, tab, attempt, touch());
    assert_eq!(
        waiting(&app, tab),
        Some(SecurityKeyTouch {
            host: HOST.to_owned(),
            port: PORT,
        })
    );
}

#[test]
fn its_end_clears_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = open(&mut app);
    send(&mut app, tab, attempt, touch());
    send(
        &mut app,
        tab,
        attempt,
        ConnectionEvent::SecurityKeyTouch(None),
    );
    assert_eq!(waiting(&app, tab), None);
}

#[test]
fn the_connection_opening_clears_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = open(&mut app);
    send(&mut app, tab, attempt, touch());
    send(
        &mut app,
        tab,
        attempt,
        ConnectionEvent::Connected {
            input: Arc::new(NullSink),
        },
    );
    assert_eq!(waiting(&app, tab), None);
}

#[test]
fn a_failure_clears_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = open(&mut app);
    send(&mut app, tab, attempt, touch());
    send(
        &mut app,
        tab,
        attempt,
        ConnectionEvent::Failed(UiError::Timeout),
    );
    assert_eq!(waiting(&app, tab), None);
}

#[test]
fn a_question_clears_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = open(&mut app);
    send(&mut app, tab, attempt, touch());
    send(
        &mut app,
        tab,
        attempt,
        ConnectionEvent::Question {
            question: QuestionId::fresh(),
            kind: QuestionKind::Password(PasswordQuestion {
                host: HOST.to_owned(),
                port: PORT,
                username: "admin".to_owned(),
                attempt: 1,
            }),
        },
    );
    assert_eq!(waiting(&app, tab), None);
}

#[test]
fn a_late_event_of_another_attempt_is_ignored() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, _) = open(&mut app);
    let (_, other_attempt) = open(&mut app);
    send(&mut app, tab, other_attempt, touch());
    assert_eq!(waiting(&app, tab), None, "not the tab's attempt");
}

#[test]
fn the_event_names_no_host_in_its_debug_form() {
    assert_eq!(format!("{:?}", touch()), "SecurityKeyTouch(true)");
    assert_eq!(
        format!("{:?}", ConnectionEvent::SecurityKeyTouch(None)),
        "SecurityKeyTouch(false)"
    );
}
