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

//! A remote forward (`ssh -R`) a profile carries lets the far end reach this computer: it
//! opens only once the user allowed it, as the C# `ProfileExecutionTrust` decides. Asked
//! where a person is present, left closed (and said so) everywhere else.

use std::path::Path;
use std::sync::Arc;

use heimdall_app::profile_draft::{DraftProtocol, ProfileField};
use heimdall_app::{
    App, AppConfig, ConnectionEvent, Dialog, Effect, Message, Notice, Purpose, SettingsMessage,
    TabId, TabProfile, UiError,
};
use heimdall_core::post_connect::{PostConnect, PostConnectStep};
use heimdall_core::profile::{
    Forwards, ProfileId, RdpExtras, RdpOptions, RdpProfile, RemoteOs, SshGateway, SshMode,
    SshProfile,
};
use heimdall_core::proxy::ProxySettings;
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, Secret};
use heimdall_term::GridSize;

/// The port the gateway listens on, and the one on this computer the connections go to.
const BIND: u16 = 8022;
const LOCAL: u16 = 9000;

fn id(text: &str) -> ProfileId {
    ProfileId::new(text)
}

fn forwards(bind: u16, local: u16) -> Forwards {
    Forwards {
        remote_bind_port: Some(bind),
        remote_local_port: Some(local),
        ..Forwards::default()
    }
}

fn ssh(name: &str, gateway: Option<&str>, forwards: Forwards) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: id(name),
        name: format!("server {name}"),
        group: None,
        host: format!("{name}.lab"),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
        gateway: gateway.map(id),
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: Vec::new(),
        forwards,
        post_connect: PostConnect::default(),
        forward_agent: false,
        compression: false,
        sftp: false,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: SshMode::Embedded,
        x11_forwarding: false,
        remote_os: RemoteOs::Auto,
        proxy: ProxySettings::default(),
    }
}

fn rdp(name: &str, gateway: Option<&str>, forwards: Forwards) -> RdpProfile {
    RdpProfile {
        remote_os: RemoteOs::default(),
        extras: RdpExtras::default(),
        id: id(name),
        name: format!("desk {name}"),
        group: None,
        host: format!("{name}.lab"),
        port: 3389,
        username: Some("admin".to_owned()),
        domain: None,
        allow_tls_only: false,
        gateway: gateway.map(id),
        local_tunnel_port: None,
        redirect_clipboard: false,
        redirect_drives: false,
        options: RdpOptions::default(),
        vault_entry: None,
        forwards,
        follow_defaults: false,
        several_servers: false,
        anti_idle: false,
        auto_reconnect: false,
    }
}

fn gateway() -> SshGateway {
    SshGateway {
        certificate_path: None,
        id: id("gw"),
        name: "GW".to_owned(),
        host: "gw.lab".to_owned(),
        port: 22,
        username: Some("ops".to_owned()),
        key_path: None,
        parent: None,
        proxy: ProxySettings::default(),
    }
}

fn config(dir: &Path) -> AppConfig {
    AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    }
}

/// Profiles of every kind that carries the forward, none of them allowed yet:
/// - `fwd` goes through the gateway;
/// - `direct` goes straight to its server;
/// - `steps` goes through the gateway and has steps nobody approved;
/// - `desk` is a desktop through the gateway.
fn store(dir: &Path) -> ProfileStore {
    let mut store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    store.merge_gateways([gateway()]);
    let mut steps = ssh("steps", Some("gw"), forwards(BIND, LOCAL));
    steps.post_connect = PostConnect {
        steps: vec![PostConnectStep::from_outside(PostConnectStep::new(
            "sudo -i",
        ))],
        approved: None,
    };
    store.merge([
        ssh("fwd", Some("gw"), forwards(BIND, LOCAL)),
        ssh("direct", None, forwards(BIND, LOCAL)),
        ssh("plain", Some("gw"), Forwards::default()),
        steps,
    ]);
    store.merge_rdp([rdp("desk", Some("gw"), forwards(BIND, LOCAL))]);
    store
}

fn app(dir: &Path) -> App {
    store(dir).save().expect("save");
    App::new(config(dir))
}

/// An app whose profile `name` was allowed its forward.
fn approved_app(dir: &Path, name: &str) -> App {
    let mut store = store(dir);
    assert!(store.approve_remote_forward(&id(name), BIND, LOCAL));
    store.save().expect("save");
    App::new(config(dir))
}

fn reopened(dir: &Path) -> ProfileStore {
    ProfileStore::open(dir.join("profiles.toml")).expect("store")
}

fn connect(effects: &[Effect]) -> &heimdall_app::ConnectRequest {
    match effects {
        [Effect::Connect { request, .. }] => request,
        other => panic!("expected one Connect, got {other:?}"),
    }
}

fn asked_remote_forward(app: &App) -> bool {
    matches!(app.dialog, Some(Dialog::ConfirmRemoteForward(_)))
}

#[test]
fn a_shell_through_a_gateway_asks_before_opening_a_forward_nobody_allowed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let effects = app.update(Message::OpenProfile(id("fwd")));
    assert!(effects.is_empty(), "nothing opens yet: {effects:?}");
    let Some(Dialog::ConfirmRemoteForward(asked)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!((asked.bind, asked.local), (BIND, LOCAL));
    assert_eq!(asked.name, "server fwd");
    assert!(app.tabs.is_empty());
}

#[test]
fn allowing_it_records_the_pair_and_opens_the_shell_with_the_forward() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::OpenProfile(id("fwd")));
    let effects = app.update(Message::ConfirmDialog);
    let request = connect(&effects);
    assert_eq!(request.remote_forward_approved, Some((BIND, LOCAL)));
    assert_eq!(request.profile.forwards.remote(), Some((BIND, LOCAL)));
    assert!(app.notice().is_none(), "{:?}", app.notice());
    assert!(reopened(dir.path()).remote_forward_approved(&id("fwd"), (BIND, LOCAL)));

    // Remembered: the next shell opens without asking.
    let effects = app.update(Message::OpenProfile(id("fwd")));
    assert_eq!(
        connect(&effects).remote_forward_approved,
        Some((BIND, LOCAL))
    );
    assert!(app.dialog.is_none());
}

#[test]
fn declining_opens_the_shell_without_it_says_so_and_asks_again_next_time() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::OpenProfile(id("fwd")));
    let effects = app.update(Message::SkipRemoteForward);
    let request = connect(&effects);
    assert_eq!(request.remote_forward_approved, None);
    assert_eq!(request.profile.forwards.remote(), None, "cleared");
    assert_eq!(
        app.notice(),
        Some(&Notice::RemoteForwardDeclined("server fwd".to_owned()))
    );
    // The profile the tab keeps has it cleared too: a retry keeps the answer.
    let tab = app.tabs.last().expect("a tab");
    let TabProfile::Ssh(kept) = &tab.profile else {
        panic!("{:?}", tab.profile);
    };
    assert_eq!(kept.forwards.remote(), None);
    // Nothing recorded, the saved profile unchanged.
    let stored = reopened(dir.path());
    assert!(!stored.remote_forward_approved(&id("fwd"), (BIND, LOCAL)));
    assert_eq!(
        stored
            .ssh_profiles()
            .iter()
            .find(|p| p.id == id("fwd"))
            .map(|p| p.forwards),
        Some(forwards(BIND, LOCAL))
    );
    app.update(Message::OpenProfile(id("fwd")));
    assert!(asked_remote_forward(&app));
}

#[test]
fn closing_the_question_opens_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::OpenProfile(id("fwd")));
    assert!(app.update(Message::DismissDialog).is_empty());
    assert!(app.dialog.is_none());
    assert!(app.tabs.is_empty());
}

#[test]
fn an_allowed_forward_and_a_profile_without_one_open_without_asking() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = approved_app(dir.path(), "fwd");
    let effects = app.update(Message::OpenProfile(id("fwd")));
    assert_eq!(
        connect(&effects).remote_forward_approved,
        Some((BIND, LOCAL))
    );
    assert!(app.dialog.is_none());
    let effects = app.update(Message::OpenProfile(id("plain")));
    assert_eq!(connect(&effects).remote_forward_approved, None);
    assert!(app.dialog.is_none());
    assert!(app.notice().is_none(), "{:?}", app.notice());
}

#[test]
fn a_profile_without_a_gateway_is_asked_too_as_the_csharp_asks_whatever_the_route() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let effects = app.update(Message::OpenProfile(id("direct")));
    assert!(effects.is_empty(), "nothing opens yet: {effects:?}");
    let Some(Dialog::ConfirmRemoteForward(asked)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!((asked.bind, asked.local), (BIND, LOCAL));
    assert!(app.tabs.is_empty());

    // Yes allows the pair and opens the shell, over the server's own connection.
    let effects = app.update(Message::ConfirmDialog);
    let request = connect(&effects);
    assert!(request.route.is_empty(), "straight to its server");
    assert_eq!(request.remote_forward_approved, Some((BIND, LOCAL)));
    assert!(reopened(dir.path()).remote_forward_approved(&id("direct"), (BIND, LOCAL)));

    // Remembered: the next shell opens without asking.
    let effects = app.update(Message::OpenProfile(id("direct")));
    assert_eq!(
        connect(&effects).remote_forward_approved,
        Some((BIND, LOCAL))
    );
    assert!(app.dialog.is_none());
}

#[test]
fn declining_on_a_direct_profile_opens_the_shell_without_the_forward_and_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::OpenProfile(id("direct")));
    let effects = app.update(Message::SkipRemoteForward);
    let request = connect(&effects);
    assert_eq!(request.remote_forward_approved, None);
    assert_eq!(request.profile.forwards.remote(), None, "cleared");
    assert_eq!(
        app.notice(),
        Some(&Notice::RemoteForwardDeclined("server direct".to_owned()))
    );
    assert!(!reopened(dir.path()).remote_forward_approved(&id("direct"), (BIND, LOCAL)));
}

#[test]
fn a_files_tab_opens_no_forward_and_asks_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let effects = app.update(Message::OpenFiles(id("fwd")));
    assert_eq!(connect(&effects).purpose, Purpose::Files);
    assert!(app.dialog.is_none());
}

#[test]
fn the_forward_is_one_more_row_of_the_question_about_the_steps() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::OpenProfile(id("steps")));
    let Some(Dialog::ConfirmPostConnect(asked)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(asked.remote_forward, Some((BIND, LOCAL)), "one question");

    // Yes allows both.
    let effects = app.update(Message::ConfirmDialog);
    let request = connect(&effects);
    assert_eq!(request.remote_forward_approved, Some((BIND, LOCAL)));
    assert_eq!(request.profile.post_connect.to_run().len(), 1);
    let stored = reopened(dir.path());
    assert!(stored.remote_forward_approved(&id("steps"), (BIND, LOCAL)));
    assert!(
        stored
            .ssh_profiles()
            .iter()
            .find(|p| p.id == id("steps"))
            .is_some_and(|p| p.post_connect.is_approved())
    );
}

#[test]
fn declining_the_combined_question_skips_the_steps_and_the_forward() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::OpenProfile(id("steps")));
    let effects = app.update(Message::SkipPostConnect);
    let request = connect(&effects);
    assert!(request.profile.post_connect.to_run().is_empty());
    assert_eq!(request.remote_forward_approved, None);
    assert_eq!(request.profile.forwards.remote(), None);
    assert_eq!(
        app.notice(),
        Some(&Notice::RemoteForwardDeclined("server steps".to_owned()))
    );
    assert!(!reopened(dir.path()).remote_forward_approved(&id("steps"), (BIND, LOCAL)));
}

#[test]
fn the_steps_alone_are_asked_when_the_forward_is_allowed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = approved_app(dir.path(), "steps");
    app.update(Message::OpenProfile(id("steps")));
    let Some(Dialog::ConfirmPostConnect(asked)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(asked.remote_forward, None);
}

#[test]
fn renaming_an_imported_profile_keeps_its_forward_unapproved() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::EditProfile(id("fwd")));
    app.update(Message::ProfileField {
        field: ProfileField::Name,
        value: "renamed".to_owned(),
    });
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    let stored = reopened(dir.path());
    assert_eq!(
        stored
            .ssh_profiles()
            .iter()
            .find(|p| p.id == id("fwd"))
            .map(|p| (p.name.as_str(), p.forwards.remote())),
        Some(("renamed", Some((BIND, LOCAL))))
    );
    assert!(!stored.remote_forward_approved(&id("fwd"), (BIND, LOCAL)));
}

#[test]
fn a_new_profile_typed_in_the_editor_is_allowed_by_the_one_who_typed_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::NewProfile);
    app.update(Message::ChooseProtocol(DraftProtocol::Ssh));
    for (field, value) in [
        (ProfileField::Name, "mine"),
        (ProfileField::Host, "mine.lab"),
        (ProfileField::RemoteBindPort, "7022"),
        (ProfileField::RemoteLocalPort, "7000"),
    ] {
        app.update(Message::ProfileField {
            field,
            value: value.to_owned(),
        });
    }
    app.update(Message::SaveProfile {
        password: None::<Secret>,
        passphrase: None,
    });
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    let stored = reopened(dir.path());
    let mine = stored
        .ssh_profiles()
        .iter()
        .find(|p| p.name == "mine")
        .expect("saved");
    assert_eq!(mine.forwards.remote(), Some((7022, 7000)));
    assert!(stored.remote_forward_approved(&mine.id, (7022, 7000)));
}

#[test]
fn changing_a_port_in_the_editor_allows_the_new_pair_and_only_that() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = approved_app(dir.path(), "fwd");
    app.update(Message::EditProfile(id("fwd")));
    app.update(Message::ProfileField {
        field: ProfileField::RemoteBindPort,
        value: "8023".to_owned(),
    });
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    let stored = reopened(dir.path());
    assert!(stored.remote_forward_approved(&id("fwd"), (8023, LOCAL)));
    assert!(!stored.remote_forward_approved(&id("fwd"), (BIND, LOCAL)));
}

#[test]
fn a_file_that_changes_the_ports_takes_the_approval_away() {
    let dir = tempfile::tempdir().expect("dir");
    let mut approved = store(dir.path());
    assert!(approved.approve_remote_forward(&id("fwd"), BIND, LOCAL));
    // As an import over the profile would leave it.
    approved.merge([ssh("fwd", Some("gw"), forwards(BIND + 1, LOCAL))]);
    approved.save().expect("save");
    let mut app = App::new(config(dir.path()));
    app.update(Message::OpenProfile(id("fwd")));
    let Some(Dialog::ConfirmRemoteForward(asked)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!((asked.bind, asked.local), (BIND + 1, LOCAL));
}

#[test]
fn a_desktop_never_asks_and_opens_without_a_forward_nobody_allowed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let effects = app.update(Message::OpenRdp(id("desk")));
    let [
        Effect::ConnectRdp {
            tab,
            attempt,
            request,
        },
    ] = effects.as_slice()
    else {
        panic!("{effects:?}");
    };
    assert_eq!(request.remote_forward_approved, None);
    assert_eq!(request.profile.forwards.remote(), None);
    assert!(app.dialog.is_none());
    assert_eq!(
        app.notice(),
        Some(&Notice::RemoteForwardDeclined("desk desk".to_owned()))
    );
    // The tab keeps the cleared profile, so a reconnection keeps the forward closed.
    let (tab, attempt) = (*tab, *attempt);
    let TabProfile::Rdp(kept) = &app.tab(tab).expect("tab").profile else {
        panic!("an RDP tab");
    };
    assert_eq!(kept.forwards.remote(), None);
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Failed(UiError::Timeout),
    });
    let effects = app.update(Message::ReconnectTab(tab));
    let [Effect::ConnectRdp { request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert_eq!(request.remote_forward_approved, None);
    assert_eq!(request.profile.forwards.remote(), None);
}

#[test]
fn an_allowed_desktop_forward_opens() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store(dir.path());
    assert!(store.approve_remote_forward(&id("desk"), BIND, LOCAL));
    store.save().expect("save");
    let mut app = App::new(config(dir.path()));
    let effects = app.update(Message::OpenRdp(id("desk")));
    let [Effect::ConnectRdp { request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert_eq!(request.remote_forward_approved, Some((BIND, LOCAL)));
    assert_eq!(request.profile.forwards.remote(), Some((BIND, LOCAL)));
    assert!(app.notice().is_none(), "{:?}", app.notice());
}

/// A live SSH shell of profile `name`, opened as the user answered the question.
fn live_shell(app: &mut App, name: &str) -> (TabId, heimdall_app::AttemptId) {
    #[derive(Debug)]
    struct NullSink;
    impl heimdall_app::InputSink for NullSink {
        fn write(&self, _bytes: Vec<u8>) -> Result<(), heimdall_ssh::SessionClosed> {
            Ok(())
        }
        fn resize(
            &self,
            _size: heimdall_ssh::TerminalSize,
        ) -> Result<(), heimdall_ssh::SessionClosed> {
            Ok(())
        }
        fn close(&self) {}
    }
    let asked = app.update(Message::OpenProfile(id(name)));
    let effects = if asked.is_empty() {
        app.update(Message::SkipRemoteForward)
    } else {
        asked
    };
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Connected {
            input: Arc::new(NullSink),
        },
    });
    (tab, attempt)
}

#[test]
fn an_ssh_auto_reconnect_stops_instead_of_asking_and_the_reconnect_by_hand_asks() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::Settings(SettingsMessage::SshAutoReconnect(true)));
    app.update(Message::Settings(
        SettingsMessage::SshAutoReconnectAttempts(3),
    ));
    let (tab, attempt) = live_shell(&mut app, "fwd");
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Failed(UiError::ConnectionLost),
    });
    assert!(app.tab(tab).expect("tab").retry.is_some(), "waiting");

    let effects = app.update(Message::AutoReconnect { tab, attempt });
    assert!(effects.is_empty(), "it never asks: {effects:?}");
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert_eq!(app.tab(tab).expect("tab stays").retry, None, "stopped");
    assert_eq!(
        app.notice(),
        Some(&Notice::ReconnectNeedsRemoteForward(
            "server fwd".to_owned()
        ))
    );

    // The Reconnect by hand asks.
    let effects = app.update(Message::ReconnectTab(tab));
    assert!(effects.is_empty(), "{effects:?}");
    assert!(asked_remote_forward(&app));
}

#[test]
fn a_direct_ssh_auto_reconnect_stops_instead_of_asking_too() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::Settings(SettingsMessage::SshAutoReconnect(true)));
    app.update(Message::Settings(
        SettingsMessage::SshAutoReconnectAttempts(3),
    ));
    let (tab, attempt) = live_shell(&mut app, "direct");
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Failed(UiError::ConnectionLost),
    });
    assert!(app.tab(tab).expect("tab").retry.is_some(), "waiting");

    let effects = app.update(Message::AutoReconnect { tab, attempt });
    assert!(effects.is_empty(), "it never asks: {effects:?}");
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert_eq!(app.tab(tab).expect("tab stays").retry, None, "stopped");
    assert_eq!(
        app.notice(),
        Some(&Notice::ReconnectNeedsRemoteForward(
            "server direct".to_owned()
        ))
    );

    // The Reconnect by hand asks.
    let effects = app.update(Message::ReconnectTab(tab));
    assert!(effects.is_empty(), "{effects:?}");
    assert!(asked_remote_forward(&app));
}

#[test]
fn an_ssh_auto_reconnect_goes_on_when_the_forward_is_allowed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = approved_app(dir.path(), "fwd");
    app.update(Message::Settings(SettingsMessage::SshAutoReconnect(true)));
    app.update(Message::Settings(
        SettingsMessage::SshAutoReconnectAttempts(3),
    ));
    let (tab, attempt) = live_shell(&mut app, "fwd");
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Failed(UiError::ConnectionLost),
    });
    let effects = app.update(Message::AutoReconnect { tab, attempt });
    assert_eq!(
        connect(&effects).remote_forward_approved,
        Some((BIND, LOCAL))
    );
}
