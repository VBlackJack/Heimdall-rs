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

//! What the forms, the fleet scan and the reset of the SSH policy do in the cases a reading of
//! the screens found wrong.

use std::path::Path;

use heimdall_app::crypto_draft::{CryptoChoice, CryptoDraft, GlobalLevel};
use heimdall_app::profile_draft::DraftProtocol;
use heimdall_app::{App, AppConfig, Dialog, Message, Notice, SettingsMessage, SystemCredentials};
use heimdall_core::profile::{ProfileId, SshMode, SshProfile};
use heimdall_core::ssh_policy::{CryptoPolicy, PolicyChoice};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

const POLICY_FILE: &str = "ssh-policy.toml";

fn server(id: &str) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: id.to_owned(),
        group: None,
        host: format!("{id}.lab"),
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
        legacy_algorithms: true,
        session_logging: None,
        ssh_mode: SshMode::Embedded,
        x11_forwarding: false,
        remote_os: heimdall_core::profile::RemoteOs::Auto,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

fn start(dir: &Path) -> App {
    App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    })
}

/// One session, `old`, with its box for old algorithms ticked, the policy file holding
/// `policy`.
fn app(dir: &Path, policy: &str) -> App {
    let mut store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    store.merge([server("old")]);
    store.save().expect("save");
    std::fs::write(dir.join(POLICY_FILE), policy).expect("policy");
    start(dir)
}

fn global(level: &str) -> String {
    format!("version = 1\nglobal = \"{level}\"\n")
}

fn strict_old() -> &'static str {
    "version = 1\n[policy]\nold = \"strict-modern\"\n"
}

fn form(app: &App) -> &CryptoDraft {
    match &app.dialog {
        Some(Dialog::EditProfile { draft, .. }) => &draft.crypto,
        other => panic!("no form: {other:?}"),
    }
}

#[test]
fn a_new_form_keeps_the_global_level_when_its_protocol_is_chosen() {
    for protocol in [DraftProtocol::Ssh, DraftProtocol::Sftp] {
        for (written, level) in [
            ("strict-modern", GlobalLevel::Strict),
            ("legacy", GlobalLevel::Legacy),
        ] {
            let dir = tempfile::tempdir().expect("dir");
            let mut app = app(dir.path(), &global(written));
            app.update(Message::NewProfile);
            app.update(Message::ChooseProtocol(protocol));
            assert_eq!(form(&app).global, level, "{protocol:?}");
        }
        let dir = tempfile::tempdir().expect("dir");
        let mut app = app(dir.path(), "version = 9\n");
        app.update(Message::NewProfile);
        app.update(Message::ChooseProtocol(protocol));
        assert!(form(&app).unusable.is_some(), "{protocol:?}");
    }
}

#[test]
fn a_reset_agreed_to_after_the_file_was_repaired_keeps_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), "version = 9\n");
    app.update(Message::Settings(SettingsMessage::ResetSshPolicy));
    assert!(
        matches!(app.dialog, Some(Dialog::ConfirmSshPolicyReset(_))),
        "{:?}",
        app.dialog
    );
    std::fs::write(dir.path().join(POLICY_FILE), strict_old()).expect("repaired");
    // Another screen reads the file again while the question is open.
    app.refresh_ssh_policy();
    app.update(Message::ConfirmDialog);
    assert_eq!(
        std::fs::read_to_string(dir.path().join(POLICY_FILE)).ok(),
        Some(strict_old().to_owned())
    );
    assert_eq!(app.notice(), Some(&Notice::SshPolicyKept));
}

/// Another running copy deletes `old`, and its choice with it.
fn deleted_elsewhere(dir: &Path) {
    let mut other = start(dir);
    other.update(Message::RequestDeleteProfile(ProfileId::new("old")));
    other.update(Message::ConfirmDialog);
}

#[test]
fn the_editor_and_the_fleet_scan_keep_the_choice_another_copy_took_away() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), strict_old());
    deleted_elsewhere(dir.path());
    let offered: Vec<bool> = app
        .ssh_fleet_input()
        .profiles
        .iter()
        .map(|target| target.legacy_algorithms)
        .collect();
    assert_eq!(offered, [false], "strict here still");
    app.update(Message::EditProfile(ProfileId::new("old")));
    assert_eq!(form(&app).choice, CryptoChoice::Strict);
}

#[test]
fn a_global_level_in_force_without_its_marker_is_no_failure() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    store.merge([server("old")]);
    store.save().expect("save");
    let mut app = start(dir.path());
    let profiles = dir.path().join("profiles.toml");
    let original = std::fs::metadata(&profiles)
        .expect("metadata")
        .permissions();
    let mut read_only = original.clone();
    read_only.set_readonly(true);
    std::fs::set_permissions(&profiles, read_only).expect("read only");
    app.update(Message::Settings(SettingsMessage::SshCryptoPolicy(
        CryptoPolicy::StrictModern,
    )));
    std::fs::set_permissions(&profiles, original).expect("writable");
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert_eq!(app.notice(), Some(&Notice::SshPolicyNotRecorded));
    assert_eq!(
        app.ssh_policy().policy().expect("usable").global(),
        Some(&PolicyChoice::Known(CryptoPolicy::StrictModern))
    );
}

#[test]
fn enter_closes_what_is_said_at_start_and_resets_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), "version = 9\n");
    app.offer_ssh_policy_report();
    assert!(
        app.dialog.as_ref().is_some_and(Dialog::declines_on_enter),
        "{:?}",
        app.dialog
    );
}
