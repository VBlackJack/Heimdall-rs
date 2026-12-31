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

//! An imported session asks the password manager only once the user allows it.

use std::path::{Path, PathBuf};

use heimdall_app::rdpmanager;
use heimdall_app::{
    App, AppConfig, ConnectionEvent, Dialog, Effect, LegacyMigrationMessage, Message, Notice,
    ProfileMenuMessage, ProviderMessage, QuestionId, QuestionKind, RdpMessage, RdpNames,
    SessionsMessage, SystemCredentials,
};
use heimdall_core::import::rdpmanager::{LEGACY_APP_FOLDER_NAME, servers_file, settings_file};
use heimdall_core::profile::ProfileId;
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, PasswordQuestion};
use heimdall_term::GridSize;

fn config(dir: &Path, legacy: Option<PathBuf>) -> AppConfig {
    AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: legacy,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    }
}

fn provider_on(app: &mut App) {
    app.update(Message::CredentialProvider(ProviderMessage::Enabled(true)));
    app.update(Message::CredentialProvider(ProviderMessage::Command(
        "get {Title}".to_owned(),
    )));
}

/// The C# store of `dir`, holding one SSH server at `host`, imported.
fn import_csharp(app: &mut App, dir: &Path, host: &str) {
    std::fs::write(
        dir.join("legacy/servers.json"),
        format!(
            r#"{{"schemaVersion":1,"servers":[{{"id":"a","displayName":"Web",
                "remoteServer":"{host}","connectionType":"SSH","sshUsername":"admin"}}]}}"#
        ),
    )
    .expect("servers");
    app.update(Message::ImportLegacy);
    app.update(Message::DismissDialog);
}

fn imported(dir: &Path) -> App {
    std::fs::create_dir_all(dir.join("legacy")).expect("legacy");
    let mut app = App::new(config(dir, Some(dir.join("legacy"))));
    provider_on(&mut app);
    import_csharp(&mut app, dir, "a.lab");
    app
}

fn id() -> ProfileId {
    ProfileId::new("a")
}

fn waits(dir: &Path, id: &ProfileId) -> bool {
    ProfileStore::open(dir.join("profiles.toml"))
        .expect("store")
        .awaits_credential_lookup(id)
}

/// Opens profile `a` and asks its password: whether the provider is asked.
fn provider_asked(app: &mut App, host: &str) -> bool {
    let effects = app.update(Message::OpenProfile(id()));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    let effects = app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Question {
            question: QuestionId::fresh(),
            kind: QuestionKind::Password(PasswordQuestion {
                host: host.to_owned(),
                port: 22,
                username: "admin".to_owned(),
                attempt: 1,
            }),
        },
    });
    matches!(effects.as_slice(), [Effect::AskCredentialProvider(_)])
}

#[test]
fn an_imported_session_asks_the_user_until_the_lookup_is_allowed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    assert!(!app.provider_consulted(&id()));
    assert!(!provider_asked(&mut app, "a.lab"));
    assert_eq!(app.notice(), Some(&Notice::CredentialLookupWaiting));

    app.update(Message::AskCredentialLookup(id()));
    let Some(Dialog::ConfirmCredentialLookup { target, .. }) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(
        (target.title.as_str(), target.host.as_str(), target.port),
        ("Web", "a.lab", 22)
    );
    app.update(Message::ConfirmDialog);
    assert!(!waits(dir.path(), &id()));
    assert!(app.provider_consulted(&id()));
    assert!(provider_asked(&mut app, "a.lab"));

    // The same file again keeps the answer; another host asks for it anew.
    import_csharp(&mut app, dir.path(), "a.lab");
    assert!(!waits(dir.path(), &id()));
    import_csharp(&mut app, dir.path(), "b.lab");
    assert!(waits(dir.path(), &id()));
}

#[test]
fn an_answer_given_for_values_since_changed_allows_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    let shown = app.waiting_lookup(&id()).expect("waiting");
    import_csharp(&mut app, dir.path(), "b.lab");
    app.update(Message::AllowCredentialLookup { id: id(), shown });
    assert!(waits(dir.path(), &id()));
    let Some(Dialog::ConfirmCredentialLookup { target, .. }) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(target.host, "b.lab", "asked again with what it says now");
}

#[test]
fn a_copy_waits_as_its_source_and_moving_and_undoing_change_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    app.update(Message::DuplicateProfile {
        id: id(),
        suffix: " (copy)".to_owned(),
    });
    let copy = app
        .profile_summaries()
        .into_iter()
        .find(|profile| profile.id != id())
        .expect("copy");
    assert!(waits(dir.path(), &copy.id));

    app.update(Message::ProfileMenu(ProfileMenuMessage::Move {
        id: id(),
        to: Some("Lab".to_owned()),
    }));
    app.update(Message::UndoMove);
    assert!(waits(dir.path(), &id()));
}

#[test]
fn an_rdp_file_and_an_openssh_config_make_their_sessions_wait() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path(), None));
    app.update(Message::Rdp(RdpMessage::Read {
        files: vec![(
            PathBuf::from("dc.rdp"),
            Ok("full address:s:dc.lab\n".to_owned()),
        )],
        names: RdpNames {
            rename: "{name} (Imported {n})".to_owned(),
            fallback: "Imported RDP".to_owned(),
        },
    }));
    app.update(Message::ConfirmDialog);
    app.update(Message::DismissDialog);
    app.update(Message::Sessions(SessionsMessage::Read(Ok(
        "Host web\n  HostName web.lab\n".to_owned(),
    ))));
    app.update(Message::ConfirmDialog);
    let profiles = app.profile_summaries();
    assert_eq!(profiles.len(), 2, "{profiles:?}");
    for profile in profiles {
        assert!(waits(dir.path(), &profile.id), "{}", profile.name);
    }
}

#[test]
fn the_rdpmanager_migration_does_not_wait() {
    let dir = tempfile::tempdir().expect("dir");
    let folder = dir.path().join(LEGACY_APP_FOLDER_NAME);
    std::fs::create_dir_all(settings_file(&folder).parent().expect("config")).expect("config");
    std::fs::write(settings_file(&folder), "{}").expect("settings");
    std::fs::write(
        servers_file(&folder),
        r#"[{ "Id": "a", "DisplayName": "Web", "RemoteServer": "a.lab", "ConnectionType": "SSH" }]"#,
    )
    .expect("servers");
    let mut app = App::new(config(dir.path(), None));
    let offer = rdpmanager::offer(&folder).expect("offered");
    app.update(Message::LegacyMigration(LegacyMigrationMessage::Found(
        Some(Box::new(offer)),
    )));
    app.update(Message::ConfirmDialog);
    let profiles = app.profile_summaries();
    assert_eq!(profiles.len(), 1, "{:?}", app.dialog);
    assert!(!waits(dir.path(), &profiles[0].id));
}

#[test]
fn an_imported_winrm_session_is_opened_without_the_provider() {
    let dir = tempfile::tempdir().expect("dir");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir_all(&legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        r#"{"schemaVersion":1,"servers":[{"id":"a","displayName":"Win","remoteServer":"win.lab",
            "connectionType":"WINRM","winRmIdentityMode":"Credential","winRmUsername":"admin"}]}"#,
    )
    .expect("servers");
    let mut app = App::new(config(dir.path(), Some(legacy)));
    provider_on(&mut app);
    app.update(Message::ImportLegacy);
    app.update(Message::DismissDialog);
    assert!(waits(dir.path(), &id()));
    let effects = app.update(Message::OpenWinRm(id()));
    let [Effect::ConnectWinRm { request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert!(request.provider.is_none());
    assert_eq!(app.notice(), Some(&Notice::CredentialLookupWaiting));
}
