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

//! The strict SSH cryptographic policy carried over from C# Heimdall: kept by the sessions of
//! an import and by the gateways of this computer's own store, and said to be left out
//! wherever it was not written.

use std::path::Path;

use heimdall_app::{
    App, AppConfig, Dialog, ImportFile, ImportSummary, Message, ProfileImportMessage,
    SessionsMessage, SystemCredentials,
};
use heimdall_core::import::csharp::Dropped;
use heimdall_core::import::rdp_file::Conflict;
use heimdall_core::profile::{ProfileId, SshGateway};
use heimdall_core::proxy::ProxySettings;
use heimdall_core::ssh_policy::{CryptoPolicy, PolicyChoice};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

const STRICT: PolicyChoice = PolicyChoice::Known(CryptoPolicy::StrictModern);

const SERVERS: &str = r#"{"servers":[
    {"id":"s","displayName":"vault","remoteServer":"s.lab","connectionType":"SSH",
     "sshCryptoPolicy":"StrictModern"},
    {"id":"l","displayName":"switch","remoteServer":"l.lab","connectionType":"SSH",
     "sshCryptoPolicy":"LegacyCompatible"}]}"#;

const SETTINGS: &str = r#"{"sshGateways":[
    {"id":"g","name":"bastion","host":"b.lab","user":"ops","sshCryptoPolicy":"StrictModern"}]}"#;

/// The application in `dir`, the C# store in `dir/legacy`.
fn app(dir: &Path) -> App {
    let legacy = dir.join("legacy");
    std::fs::create_dir_all(&legacy).expect("legacy");
    std::fs::write(legacy.join("servers.json"), SERVERS).expect("servers");
    std::fs::write(legacy.join("settings.json"), SETTINGS).expect("settings");
    App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: Some(legacy),
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    })
}

fn done(app: &App) -> &ImportSummary {
    match &app.dialog {
        Some(Dialog::ImportDone(summary)) => summary,
        other => panic!("no report: {other:?}"),
    }
}

fn own(app: &App, id: &str) -> Option<PolicyChoice> {
    app.ssh_policy()
        .policy()
        .expect("usable")
        .own(&ProfileId::new(id))
        .cloned()
}

fn left_out(app: &App) -> Vec<(String, Vec<Dropped>)> {
    done(app).dropped.clone()
}

fn line(name: &str, dropped: Dropped) -> (String, Vec<Dropped>) {
    (name.to_owned(), vec![dropped])
}

fn hop(id: &str, name: &str, host: &str) -> SshGateway {
    SshGateway {
        certificate_path: None,
        id: ProfileId::new(id),
        name: name.to_owned(),
        host: host.to_owned(),
        port: 22,
        username: Some("ops".to_owned()),
        key_path: None,
        parent: None,
        proxy: ProxySettings::default(),
    }
}

#[test]
fn this_computers_store_brings_the_strict_level_of_its_sessions_and_gateways() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::ImportLegacy);
    assert_eq!(own(&app, "s"), Some(STRICT));
    assert_eq!(own(&app, "g"), Some(STRICT));
    assert_eq!(own(&app, "l"), None, "legacy is not carried over");
    assert_eq!(left_out(&app), [line("switch", Dropped::LegacyCrypto)]);
}

#[test]
fn a_gateway_found_again_keeps_its_own_level_and_says_the_one_of_the_file() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    store.merge_gateways([hop("mine", "bastion", "b.lab")]);
    store.save().expect("save");
    let mut app = app(dir.path());
    app.update(Message::ImportLegacy);
    assert_eq!(own(&app, "mine"), None);
    assert_eq!(own(&app, "g"), None);
    assert!(
        left_out(&app).contains(&line("bastion", Dropped::StrictCrypto)),
        "{:?}",
        left_out(&app)
    );
}

#[test]
fn a_picked_file_brings_the_level_of_its_sessions_and_leaves_its_gateways_out() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let text = r#"{"servers":[
      {"id":"s","displayName":"vault","remoteServer":"s.lab","connectionType":"SSH",
       "sshCryptoPolicy":"StrictModern"}],
      "gateways":[{"id":"g","name":"bastion","host":"b.lab","port":22,"user":"ops",
       "sshCryptoPolicy":"StrictModern"}]}"#;
    app.update(Message::Sessions(SessionsMessage::FileRead(Ok(
        ImportFile {
            name: "export.json".to_owned(),
            text: text.to_owned(),
            settings: None,
            rename: "{name} (Imported {n})".to_owned(),
        },
    ))));
    app.update(Message::ConfirmDialog);
    assert_eq!(own(&app, "s"), Some(STRICT));
    assert_eq!(own(&app, "g"), None);
    assert_eq!(left_out(&app), [line("bastion", Dropped::StrictCrypto)]);
}

#[test]
fn a_level_that_cannot_be_written_is_still_said_to_be_left_out() {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("ssh-policy.toml"), "not a policy").expect("write");
    let mut app = app(dir.path());
    app.update(Message::ImportLegacy);
    let lines = left_out(&app);
    for name in ["vault", "bastion"] {
        assert!(
            lines.contains(&line(name, Dropped::StrictCrypto)),
            "{name}: {lines:?}"
        );
    }
}

/// What is saved before the import holds the identifiers the C# store uses.
fn seed(dir: &Path, more: impl FnOnce(&mut ProfileStore)) {
    let mut store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    more(&mut store);
    store.save().expect("save");
}

#[test]
fn a_session_given_another_identifier_keeps_its_level_under_it() {
    let dir = tempfile::tempdir().expect("dir");
    seed(dir.path(), |store| {
        store.merge_gateways([hop("s", "other", "o.lab")]);
    });
    let mut app = app(dir.path());
    app.update(Message::ImportLegacy);
    let store = ProfileStore::open(dir.path().join("profiles.toml")).expect("saved");
    let vault = store
        .ssh_profiles()
        .iter()
        .find(|profile| profile.host == "s.lab")
        .expect("imported");
    assert_ne!(vault.id.as_str(), "s");
    assert_eq!(own(&app, vault.id.as_str()), Some(STRICT));
    assert_eq!(own(&app, "s"), None, "the saved gateway is not touched");
    assert_eq!(left_out(&app), [line("switch", Dropped::LegacyCrypto)]);
}

#[test]
fn a_gateway_given_another_identifier_keeps_its_level_under_it() {
    let dir = tempfile::tempdir().expect("dir");
    seed(dir.path(), |store| {
        store.merge_gateways([hop("g", "other", "o.lab")]);
    });
    let mut app = app(dir.path());
    app.update(Message::ImportLegacy);
    let store = ProfileStore::open(dir.path().join("profiles.toml")).expect("saved");
    let bastion = store
        .gateways()
        .iter()
        .find(|gateway| gateway.host == "b.lab")
        .expect("imported");
    assert_ne!(bastion.id.as_str(), "g");
    assert_eq!(own(&app, bastion.id.as_str()), Some(STRICT));
    assert_eq!(own(&app, "g"), None, "the saved gateway is not touched");
}

#[test]
fn a_session_written_beside_the_one_saved_keeps_its_level_under_its_new_name() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::ImportLegacy);
    app.change_ssh_policy(|saved| saved.set_own(&ProfileId::new("s"), None))
        .expect("saved");
    let text = r#"[{"id":"s","displayName":"vault","remoteServer":"s.lab",
        "connectionType":"SSH","sshCryptoPolicy":"StrictModern"}]"#;
    app.update(Message::Sessions(SessionsMessage::FileRead(Ok(
        ImportFile {
            name: "export.json".to_owned(),
            text: text.to_owned(),
            settings: None,
            rename: "{name} (Imported {n})".to_owned(),
        },
    ))));
    app.update(Message::ProfileImport(ProfileImportMessage::ConflictAll(
        Conflict::AutoRename,
    )));
    app.update(Message::ConfirmDialog);
    let store = ProfileStore::open(dir.path().join("profiles.toml")).expect("saved");
    let copy = store
        .ssh_profiles()
        .iter()
        .find(|profile| profile.name == "vault (Imported 2)")
        .expect("imported");
    assert_eq!(own(&app, copy.id.as_str()), Some(STRICT));
    assert_eq!(own(&app, "s"), None, "the one saved is left as it was");
    assert!(left_out(&app).is_empty(), "{:?}", left_out(&app));
}
