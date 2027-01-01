/*
 * Copyright 2027 Julien Bombled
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

//! The user name the external password manager gives, used when the session has none.

use std::path::Path;
use std::sync::Arc;

use heimdall_app::credential_provider::{Provided, ProviderFailure};
use heimdall_app::profile_draft::ProfileField;
use heimdall_app::{
    Answer, App, AppConfig, AttemptId, ConnectionEvent, Effect, Message, ProviderAnswer,
    ProviderMessage, ProviderRequest, QuestionId, QuestionKind, SystemCredentials, TabId, UiError,
    open_vault,
};
use heimdall_core::profile::{ProfileId, RdpProfile, SshGateway, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, PasswordQuestion, Secret, UsernameQuestion};
use heimdall_term::GridSize;

#[derive(Debug)]
struct NullSink;

impl heimdall_app::InputSink for NullSink {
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
        name: "Web server".to_owned(),
        group: None,
        host: "a.lab".to_owned(),
        port: 22,
        username: None,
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
    store.merge_gateways([SshGateway {
        certificate_path: None,
        id: ProfileId::new("gw"),
        name: "Same address".to_owned(),
        host: "inner.lab".to_owned(),
        port: 22,
        username: Some("jump".to_owned()),
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    let mut behind = store.ssh_profiles()[0].clone();
    behind.id = ProfileId::new("hop");
    "inner.lab".clone_into(&mut behind.host);
    behind.gateway = Some(ProfileId::new("gw"));
    store.merge([behind]);
    let tls_only = RdpProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        extras: heimdall_core::profile::RdpExtras::default(),
        id: ProfileId::new("tls"),
        name: "Old desktop".to_owned(),
        group: None,
        host: "old.lab".to_owned(),
        port: 3389,
        username: None,
        domain: None,
        allow_tls_only: true,
        gateway: None,
        local_tunnel_port: None,
        redirect_clipboard: true,
        redirect_drives: false,
        options: heimdall_core::profile::RdpOptions::default(),
        vault_entry: None,
        forwards: heimdall_core::profile::Forwards::default(),
        follow_defaults: false,
        several_servers: false,
        anti_idle: false,
        auto_reconnect: false,
    };
    let mut desk = tls_only.clone();
    desk.id = ProfileId::new("desk");
    "desk.lab".clone_into(&mut desk.host);
    desk.domain = Some("CORP".to_owned());
    desk.allow_tls_only = false;
    store.merge_rdp([tls_only, desk]);
    store.save().expect("save");
    App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: Some(dir.join("legacy")),
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    })
}

fn set(app: &mut App, message: ProviderMessage) {
    app.update(Message::CredentialProvider(message));
}

/// The application with the provider on, its two commands set.
fn with_provider(dir: &Path, command: &str, username_command: &str) -> App {
    let mut app = app(dir);
    set(&mut app, ProviderMessage::Enabled(true));
    set(&mut app, ProviderMessage::Command(command.to_owned()));
    set(
        &mut app,
        ProviderMessage::UsernameCommand(username_command.to_owned()),
    );
    app
}

fn ready(dir: &Path) -> App {
    with_provider(dir, "get {Title}", "who {Title}")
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

fn username(host: &str) -> QuestionKind {
    QuestionKind::Username(UsernameQuestion {
        host: host.to_owned(),
        port: 22,
    })
}

fn password(host: &str, user: &str) -> QuestionKind {
    QuestionKind::Password(PasswordQuestion {
        host: host.to_owned(),
        port: 22,
        username: user.to_owned(),
        attempt: 1,
    })
}

fn event(app: &mut App, (tab, attempt): (TabId, AttemptId), event: ConnectionEvent) -> Vec<Effect> {
    app.update(Message::Connection {
        tab,
        attempt,
        event,
    })
}

/// Asks `kind` in the tab: the effects, and the question.
fn ask(app: &mut App, tab: (TabId, AttemptId), kind: QuestionKind) -> (QuestionId, Vec<Effect>) {
    let question = QuestionId::fresh();
    let effects = event(app, tab, ConnectionEvent::Question { question, kind });
    (question, effects)
}

fn provider(effects: Vec<Effect>) -> ProviderRequest {
    match <[Effect; 1]>::try_from(effects) {
        Ok([Effect::AskCredentialProvider(request)]) => *request,
        other => panic!("expected the provider to be asked: {other:?}"),
    }
}

fn shown(app: &App, tab: (TabId, AttemptId), question: QuestionId) -> bool {
    app.tab(tab.0)
        .expect("tab")
        .prompts
        .iter()
        .any(|prompt| prompt.question == question)
}

/// Asks `kind` and expects the user to be asked, not the provider.
fn assert_user_asked(app: &mut App, tab: (TabId, AttemptId), kind: QuestionKind) {
    let (question, effects) = ask(app, tab, kind);
    assert!(effects.is_empty(), "{effects:?}");
    assert!(shown(app, tab, question));
}

fn give(
    app: &mut App,
    request: &ProviderRequest,
    result: Result<Provided, ProviderFailure>,
) -> Vec<Effect> {
    app.update(Message::CredentialProvided(Box::new(ProviderAnswer {
        tab: request.tab,
        attempt: request.attempt,
        question: request.question,
        kind: request.kind.clone(),
        result,
    })))
}

fn given(name: Option<&str>) -> Provided {
    Provided {
        password: Secret::new("s3cret".to_owned()),
        username: name.map(str::to_owned),
    }
}

/// Opens the session and has the provider give the name `deploy`.
fn named(app: &mut App) -> (TabId, AttemptId) {
    let tab = open(app);
    let (question, effects) = ask(app, tab, username("a.lab"));
    let request = provider(effects);
    assert_eq!(request.lookup.user, None);
    let effects = give(app, &request, Ok(given(Some("deploy"))));
    assert!(
        matches!(
            effects.as_slice(),
            [Effect::Answer { question: answered, answer: Some(Answer::Text(name)) }]
                if *answered == question && name == "deploy"
        ),
        "{effects:?}"
    );
    tab
}

fn gave_the_password(effects: &[Effect]) -> bool {
    matches!(
        effects,
        [Effect::Answer { answer: Some(Answer::Secret(secret)), .. }] if secret.expose() == "s3cret"
    )
}

#[test]
fn the_name_given_is_used_and_its_password_kept() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let tab = named(&mut app);
    let (_, effects) = ask(&mut app, tab, password("a.lab", "deploy"));
    assert!(gave_the_password(&effects), "{effects:?}");
}

#[test]
fn an_imported_session_gives_no_name_until_allowed() {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::create_dir_all(dir.path().join("legacy")).expect("legacy");
    std::fs::write(
        dir.path().join("legacy/servers.json"),
        r#"{"schemaVersion":1,"servers":[{"id":"i","displayName":"Imported",
            "remoteServer":"i.lab","connectionType":"SSH"}]}"#,
    )
    .expect("servers");
    let mut app = ready(dir.path());
    app.update(Message::ImportLegacy);
    app.update(Message::DismissDialog);
    let open = |app: &mut App| match app
        .update(Message::OpenProfile(ProfileId::new("i")))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("{other:?}"),
    };
    let waiting = open(&mut app);
    assert_user_asked(&mut app, waiting, username("i.lab"));
    app.update(Message::AskCredentialLookup(ProfileId::new("i")));
    app.update(Message::ConfirmDialog);
    let allowed = open(&mut app);
    provider(ask(&mut app, allowed, username("i.lab")).1);
}

#[test]
fn no_name_is_looked_up_where_no_password_would_be() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let tab = open(&mut app);
    assert_user_asked(&mut app, tab, username("gw.lab"));
    let effects = app.update(Message::OpenRdp(ProfileId::new("tls")));
    let [Effect::ConnectRdp { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let desktop = (*tab, *attempt);
    assert_user_asked(
        &mut app,
        desktop,
        QuestionKind::Username(UsernameQuestion {
            host: "old.lab".to_owned(),
            port: 3389,
        }),
    );
}

#[test]
fn a_saved_password_leaves_the_name_to_the_user() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    // A password needs an account to be saved: the name is taken off the session after.
    for (name, password) in [("admin", Some("saved-pw")), ("", None)] {
        app.update(Message::EditProfile(ProfileId::new("a")));
        app.update(Message::ProfileField {
            field: ProfileField::Username,
            value: name.to_owned(),
        });
        app.update(Message::SaveProfile {
            password: password.map(|typed| Secret::new(typed.to_owned())),
            passphrase: None,
        });
        assert_eq!(app.dialog, None);
    }
    let tab = open(&mut app);
    assert_user_asked(&mut app, tab, username("a.lab"));
}

#[test]
fn without_a_user_name_command_or_with_one_the_password_needs_the_user_is_asked() {
    for (command, username_command) in [("get {Title}", " "), ("get {user}", "who {Title}")] {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = with_provider(dir.path(), command, username_command);
        let tab = open(&mut app);
        assert_user_asked(&mut app, tab, username("a.lab"));
    }
}

#[test]
fn a_kept_password_goes_only_to_the_account_and_server_it_was_asked_for() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let tab = named(&mut app);
    let (_, effects) = ask(&mut app, tab, password("gw.lab", "deploy"));
    assert!(effects.is_empty(), "never another host: {effects:?}");
    let tab = named(&mut app);
    let (_, effects) = ask(&mut app, tab, password("a.lab", "root"));
    assert!(!gave_the_password(&effects), "never another account");
}

#[test]
fn a_kept_password_is_forgotten_once_signed_in() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let tab = named(&mut app);
    event(
        &mut app,
        tab,
        ConnectionEvent::Connected {
            input: Arc::new(NullSink),
        },
    );
    let (_, effects) = ask(&mut app, tab, password("a.lab", "deploy"));
    assert!(!gave_the_password(&effects), "{effects:?}");
}

#[test]
fn a_name_that_cannot_be_one_is_asked_of_the_user() {
    let long = "a".repeat(257);
    for name in [
        None,
        Some("  "),
        Some("de\nploy"),
        Some("de\u{200B}ploy"),
        Some(long.as_str()),
    ] {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = ready(dir.path());
        let tab = open(&mut app);
        let (question, effects) = ask(&mut app, tab, username("a.lab"));
        let request = provider(effects);
        let effects = give(&mut app, &request, Ok(given(name)));
        assert!(effects.is_empty(), "{name:?}: {effects:?}");
        assert!(shown(&app, tab, question), "{name:?}");
        assert_eq!(app.notice(), None);
    }
}

#[test]
fn no_answer_from_the_provider_asks_the_user_for_the_name() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let tab = open(&mut app);
    let (question, effects) = ask(&mut app, tab, username("a.lab"));
    let request = provider(effects);
    assert!(give(&mut app, &request, Err(ProviderFailure::Empty)).is_empty());
    assert!(shown(&app, tab, question));
    assert_eq!(app.notice(), None, "said with the password question");
}

#[test]
fn name_given_authentication_fails_without_a_password_question_the_next_attempt_asks_the_user() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let tab = named(&mut app);
    event(&mut app, tab, ConnectionEvent::Failed(UiError::Timeout));
    let again = open(&mut app);
    assert_user_asked(&mut app, again, username("a.lab"));
}

#[test]
fn a_name_that_signed_in_is_asked_of_the_provider_again_after_a_loss() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let tab = named(&mut app);
    event(
        &mut app,
        tab,
        ConnectionEvent::Connected {
            input: Arc::new(NullSink),
        },
    );
    let tab = named(&mut app);
    let (_, effects) = ask(&mut app, tab, password("a.lab", "deploy"));
    assert!(gave_the_password(&effects), "{effects:?}");
    event(
        &mut app,
        tab,
        ConnectionEvent::Connected {
            input: Arc::new(NullSink),
        },
    );
    event(&mut app, tab, ConnectionEvent::Failed(UiError::Timeout));
    let again = open(&mut app);
    provider(ask(&mut app, again, username("a.lab")).1);
}

#[test]
fn a_name_given_to_a_tab_closed_before_signing_in_is_not_sent_again() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let tab = named(&mut app);
    ask(&mut app, tab, password("a.lab", "someone"));
    app.update(Message::RequestCloseTab(tab.0));
    app.update(Message::ConfirmDialog);
    assert!(app.tab(tab.0).is_none());
    let again = open(&mut app);
    assert_user_asked(&mut app, again, username("a.lab"));
}

#[test]
fn a_cancelled_prompt_after_a_given_name_asks_the_user_next() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let tab = named(&mut app);
    // What the connection reports when a prompt is cancelled.
    event(&mut app, tab, ConnectionEvent::Failed(UiError::Cancelled));
    let again = open(&mut app);
    assert_user_asked(&mut app, again, username("a.lab"));
}

#[test]
fn no_name_is_looked_up_when_a_gateway_has_the_servers_address() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let effects = app.update(Message::OpenProfile(ProfileId::new("hop")));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let tab = (*tab, *attempt);
    assert_user_asked(&mut app, tab, username("inner.lab"));
}

#[test]
fn a_name_holding_its_own_domain_is_left_to_the_user() {
    let asked = || {
        QuestionKind::Username(UsernameQuestion {
            host: "desk.lab".to_owned(),
            port: 3389,
        })
    };
    for name in ["OTHER\\deploy", "deploy@other.lab"] {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = ready(dir.path());
        let effects = app.update(Message::OpenRdp(ProfileId::new("desk")));
        let [Effect::ConnectRdp { tab, attempt, .. }] = effects.as_slice() else {
            panic!("{effects:?}");
        };
        let tab = (*tab, *attempt);
        let (question, effects) = ask(&mut app, tab, asked());
        let request = provider(effects);
        let effects = give(&mut app, &request, Ok(given(Some(name))));
        assert!(effects.is_empty(), "{name}: {effects:?}");
        assert!(shown(&app, tab, question), "{name}");
    }
}

#[tokio::test]
async fn a_locked_vault_is_not_taken_for_no_saved_password() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    unlock(&mut app, "a master password for tests").await;
    app.update(Message::LockVault);
    let tab = open(&mut app);
    assert_user_asked(&mut app, tab, username("a.lab"));
}

/// Creates the vault through its dialog, as the UI would.
async fn unlock(app: &mut App, master: &str) {
    app.update(Message::ShowVault);
    let effects = app.update(Message::SubmitVault {
        password: Secret::new(master.to_owned()),
        new: None,
        confirm: Some(Secret::new(master.to_owned())),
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
    app.update(Message::VaultOpened(ticket, result));
}

#[test]
fn closing_a_failed_tab_keeps_the_password_saved_since() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = ready(dir.path());
    let failed = named(&mut app);
    event(&mut app, failed, ConnectionEvent::Failed(UiError::Timeout));
    // The right account, saved while the failed tab stays open: the refusal is lifted.
    app.update(Message::EditProfile(ProfileId::new("a")));
    app.update(Message::ProfileField {
        field: ProfileField::Username,
        value: "admin".to_owned(),
    });
    app.update(Message::SaveProfile {
        password: Some(Secret::new("saved-pw".to_owned())),
        passphrase: None,
    });
    assert_eq!(app.dialog, None);
    app.update(Message::RequestCloseTab(failed.0));
    assert!(app.tab(failed.0).is_none());
    let again = open(&mut app);
    let (_, effects) = ask(&mut app, again, password("a.lab", "admin"));
    assert!(
        matches!(
            effects.as_slice(),
            [Effect::Answer { answer: Some(Answer::Secret(secret)), .. }]
                if secret.expose() == "saved-pw"
        ),
        "{effects:?}"
    );
}
