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
use std::sync::Arc;

use heimdall_app::profile_draft::{DraftError, ProfileField};
use heimdall_app::rdpmanager;
use heimdall_app::{
    App, AppConfig, AttemptId, ConnectAs, ConnectionEvent, Dialog, Effect, LegacyMigrationMessage,
    Message, Notice, ProfileMenuMessage, ProviderMessage, QuestionId, QuestionKind, RdpMessage,
    RdpNames, ServerPasswordQuestion, SessionsMessage, SystemCredentials, TabId,
};
use heimdall_core::import::rdpmanager::{LEGACY_APP_FOLDER_NAME, servers_file, settings_file};
use heimdall_core::profile::{ProfileId, SshGateway, WinRmProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, PasswordQuestion, PublicKey};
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

/// Imports one server of `kind` at `a.lab`, opens it and asks its password: whether the
/// provider is asked before and after the lookup is allowed.
fn asked_before_and_after_allowing(
    kind: &str,
    port: u16,
    open: fn(ProfileId) -> Message,
    question: &QuestionKind,
) -> (bool, bool) {
    let dir = tempfile::tempdir().expect("dir");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir_all(&legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        format!(
            r#"{{"schemaVersion":1,"servers":[{{"id":"a","displayName":"Web",
                "remoteServer":"a.lab","connectionType":"{kind}","remotePort":{port},
                "sshPort":{port},"sshUsername":"admin","rdpUsername":"admin",
                "vncPort":{port},"ftpPort":{port},"ftpUsername":"admin"}}]}}"#
        ),
    )
    .expect("servers");
    let mut app = App::new(config(dir.path(), Some(legacy)));
    provider_on(&mut app);
    app.update(Message::ImportLegacy);
    app.update(Message::DismissDialog);
    let asked = |app: &mut App| {
        let effects = app.update(open(id()));
        let (tab, attempt) = match effects.as_slice() {
            [
                Effect::Connect { tab, attempt, .. }
                | Effect::ConnectRdp { tab, attempt, .. }
                | Effect::ConnectVnc { tab, attempt, .. }
                | Effect::ConnectFtp { tab, attempt, .. },
            ] => (*tab, *attempt),
            other => panic!("{other:?}"),
        };
        let effects = app.update(Message::Connection {
            tab,
            attempt,
            event: ConnectionEvent::Question {
                question: QuestionId::fresh(),
                kind: question.clone(),
            },
        });
        matches!(effects.as_slice(), [Effect::AskCredentialProvider(_)])
    };
    let before = asked(&mut app);
    let shown = app.waiting_lookup(&id()).expect("waiting");
    app.update(Message::AllowCredentialLookup { id: id(), shown });
    (before, asked(&mut app))
}

fn password(port: u16) -> QuestionKind {
    QuestionKind::Password(PasswordQuestion {
        host: "a.lab".to_owned(),
        port,
        username: "admin".to_owned(),
        attempt: 1,
    })
}

#[test]
fn an_imported_ssh_session_waits() {
    assert_eq!(
        asked_before_and_after_allowing("SSH", 22, Message::OpenProfile, &password(22)),
        (false, true)
    );
}

#[test]
fn an_imported_rdp_session_waits() {
    assert_eq!(
        asked_before_and_after_allowing("RDP", 3389, Message::OpenRdp, &password(3389)),
        (false, true)
    );
}

#[test]
fn an_imported_vnc_session_waits() {
    let question = QuestionKind::ServerPassword(ServerPasswordQuestion {
        host: "a.lab".to_owned(),
        port: 5900,
    });
    assert_eq!(
        asked_before_and_after_allowing("VNC", 5900, Message::OpenVnc, &question),
        (false, true)
    );
}

#[test]
fn an_imported_ftp_session_waits() {
    assert_eq!(
        asked_before_and_after_allowing("FTP", 21, Message::OpenFtp, &password(21)),
        (false, true)
    );
}

/// Opens profile `a`: the tab and its attempt.
fn open(app: &mut App) -> (TabId, AttemptId) {
    let effects = app.update(Message::OpenProfile(id()));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    (*tab, *attempt)
}

/// Asks the open tab its server's password at `host`: whether the provider is asked.
fn tab_asks_provider(app: &mut App, (tab, attempt): (TabId, AttemptId), host: &str) -> bool {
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

fn delete(app: &mut App) {
    app.update(Message::RequestDeleteProfile(id()));
    app.update(Message::ConfirmDialog);
    assert!(app.profile_summaries().is_empty(), "{:?}", app.dialog);
}

#[test]
fn deleting_a_waiting_session_does_not_free_its_open_tab() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    let tab = open(&mut app);
    delete(&mut app);
    assert!(!tab_asks_provider(&mut app, tab, "a.lab"));
}

#[test]
fn allowing_new_values_does_not_free_a_tab_holding_the_old_ones() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    let old = open(&mut app);
    import_csharp(&mut app, dir.path(), "b.lab");
    let shown = app.waiting_lookup(&id()).expect("waiting");
    app.update(Message::AllowCredentialLookup { id: id(), shown });
    assert!(!waits(dir.path(), &id()));
    assert!(!tab_asks_provider(&mut app, old, "a.lab"));
    let new = open(&mut app);
    assert!(tab_asks_provider(&mut app, new, "b.lab"));
}

#[test]
fn allowing_the_values_of_an_open_tab_frees_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    let tab = open(&mut app);
    let shown = app.waiting_lookup(&id()).expect("waiting");
    app.update(Message::AllowCredentialLookup { id: id(), shown });
    assert!(tab_asks_provider(&mut app, tab, "a.lab"));
}

#[test]
fn connecting_a_waiting_session_another_way_waits_too() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    let effects = app.update(Message::ConnectAs {
        id: id(),
        protocol: ConnectAs::Rdp,
    });
    let [Effect::ConnectRdp { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let effects = app.update(Message::Connection {
        tab: *tab,
        attempt: *attempt,
        event: ConnectionEvent::Question {
            question: QuestionId::fresh(),
            kind: QuestionKind::Password(PasswordQuestion {
                host: "a.lab".to_owned(),
                port: 3389,
                username: "admin".to_owned(),
                attempt: 1,
            }),
        },
    });
    assert!(!matches!(
        effects.as_slice(),
        [Effect::AskCredentialProvider(_)]
    ));
}

#[test]
fn a_winrm_tab_of_a_deleted_waiting_session_starts_again_without_the_provider() {
    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge_gateways(vec![SshGateway {
        certificate_path: None,
        id: ProfileId::new("bastion"),
        name: "Bastion".to_owned(),
        host: "bastion.lab".to_owned(),
        port: 22,
        username: Some("jump".to_owned()),
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    store.merge_winrm([WinRmProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        id: id(),
        name: "Win".to_owned(),
        group: None,
        host: "win.lab".to_owned(),
        port: 5985,
        use_ssl: false,
        skip_certificate_check: false,
        username: Some("admin".to_owned()),
        gateway: Some(ProfileId::new("bastion")),
        local_tunnel_port: None,
    }]);
    store.await_credential_lookup(&id());
    store.save().expect("save");
    let mut app = App::new(config(dir.path(), None));
    provider_on(&mut app);
    let effects = app.update(Message::OpenWinRm(id()));
    let [Effect::ConnectWinRm { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    delete(&mut app);
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::UnknownHostKey {
            host: "bastion.lab".to_owned(),
            port: 22,
            fingerprint: "SHA256:x".to_owned(),
            key: Arc::new(
                PublicKey::from_openssh(
                    include_str!("../../heimdall-ssh/tests/fixtures/hostkeys/host-ed25519.pub")
                        .trim(),
                )
                .expect("key"),
            ),
            certificate: None,
        },
    });
    let effects = app.update(Message::HostKeyDecision { tab, accept: true });
    let [Effect::ConnectWinRm { request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert!(request.provider.is_none());
}

#[test]
fn a_choice_that_cannot_be_saved_keeps_the_form_and_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    app.update(Message::EditProfile(id()));
    app.update(Message::ProfileField {
        field: ProfileField::Name,
        value: "Unsaved".to_owned(),
    });
    let shown = app.waiting_lookup(&id()).expect("waiting");
    // A folder where the profiles file was: nothing can be written there.
    let profiles = dir.path().join("profiles.toml");
    std::fs::remove_file(&profiles).expect("remove");
    std::fs::create_dir(&profiles).expect("folder");
    app.update(Message::AllowCredentialLookup { id: id(), shown });
    let Some(Dialog::EditProfile { draft, error }) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(draft.value(ProfileField::Name), "Unsaved");
    assert_eq!(*error, Some(DraftError::LookupNotSaved));
    assert!(app.waiting_lookup(&id()).is_some());
}

/// Gives the saved session `a` the host `host`, from the editor.
fn change_host(app: &mut App, host: &str) {
    app.update(Message::EditProfile(id()));
    app.update(Message::ProfileField {
        field: ProfileField::Host,
        value: host.to_owned(),
    });
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
}

fn allow(app: &mut App) {
    let shown = app.waiting_lookup(&id()).expect("waiting");
    app.update(Message::AllowCredentialLookup { id: id(), shown });
}

#[test]
fn a_tab_is_free_once_the_saved_session_is_allowed_and_says_what_it_holds() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    let tab = open(&mut app);
    change_host(&mut app, "b.lab");
    allow(&mut app);
    assert!(!tab_asks_provider(&mut app, tab, "a.lab"));
    change_host(&mut app, "a.lab");
    assert!(tab_asks_provider(&mut app, tab, "a.lab"));
}

/// The waiting SSH session `a` connected as RDP.
fn connect_as_rdp(app: &mut App) -> (TabId, AttemptId) {
    let effects = app.update(Message::ConnectAs {
        id: id(),
        protocol: ConnectAs::Rdp,
    });
    let [Effect::ConnectRdp { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    (*tab, *attempt)
}

/// Asks the RDP tab its password at `a.lab`: whether the provider is asked.
fn rdp_tab_asks_provider(app: &mut App, (tab, attempt): (TabId, AttemptId)) -> bool {
    let effects = app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Question {
            question: QuestionId::fresh(),
            kind: password(3389),
        },
    });
    matches!(effects.as_slice(), [Effect::AskCredentialProvider(_)])
}

#[test]
fn a_connect_as_tab_is_free_once_its_source_is_allowed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    let tab = connect_as_rdp(&mut app);
    allow(&mut app);
    assert!(rdp_tab_asks_provider(&mut app, tab));
}

#[test]
fn a_connect_as_tab_stays_held_when_its_source_is_allowed_elsewhere() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    let tab = connect_as_rdp(&mut app);
    change_host(&mut app, "b.lab");
    allow(&mut app);
    assert!(!rdp_tab_asks_provider(&mut app, tab));
}

/// The C# store of `dir`, holding the SSH server of `import_csharp` under account `user`.
fn import_account(app: &mut App, dir: &Path, user: &str) {
    std::fs::write(
        dir.join("legacy/servers.json"),
        format!(
            r#"{{"schemaVersion":1,"servers":[{{"id":"a","displayName":"Web",
                "remoteServer":"a.lab","connectionType":"SSH","sshUsername":"{user}"}}]}}"#
        ),
    )
    .expect("servers");
    app.update(Message::ImportLegacy);
    app.update(Message::DismissDialog);
}

#[test]
fn allowing_another_account_does_not_free_a_tab_connected_as_the_old_one() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = imported(dir.path());
    let effects = app.update(Message::ConnectAs {
        id: id(),
        protocol: ConnectAs::Rdp,
    });
    let [Effect::ConnectRdp { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    import_account(&mut app, dir.path(), "root");
    let shown = app.waiting_lookup(&id()).expect("waiting");
    assert_eq!(shown.user.as_deref(), Some("root"));
    app.update(Message::AllowCredentialLookup { id: id(), shown });
    assert!(!waits(dir.path(), &id()));
    let effects = app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Question {
            question: QuestionId::fresh(),
            kind: QuestionKind::Password(PasswordQuestion {
                host: "a.lab".to_owned(),
                port: 3389,
                username: "admin".to_owned(),
                attempt: 1,
            }),
        },
    });
    assert!(
        !matches!(effects.as_slice(), [Effect::AskCredentialProvider(_)]),
        "an account that was not shown: {effects:?}"
    );
}
