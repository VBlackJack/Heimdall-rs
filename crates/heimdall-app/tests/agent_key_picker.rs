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

//! The "Agent key" list of the profile form and of the gateway dialog: what it offers, and
//! what saving, cancelling and a late answer of the agents do with the choice.

use std::path::Path;

use heimdall_app::profile_draft::{DraftProtocol, ProfileField};
use heimdall_app::{App, AppConfig, Dialog, Effect, Message, SystemCredentials};
use heimdall_core::profile::{ProfileId, SshGateway};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentKey, AgentSource};
use heimdall_term::GridSize;

const CHOSEN: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";
const OTHER: &str = "SHA256:T4mtd9F82fHC/2siuv/eSzmN3c3Y6tiGOOxaMC2fHqo";

fn app(dir: &Path) -> App {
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

/// A file with the gateway `edge`, limited to `key`.
fn seed(dir: &Path, key: &str) {
    let mut store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    let id = ProfileId::new("edge");
    store.merge_gateways([SshGateway {
        certificate_path: None,
        id: id.clone(),
        name: "Edge".to_owned(),
        host: "edge.lab".to_owned(),
        port: 22,
        username: Some("ops".to_owned()),
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    assert!(store.set_agent_key(&id, Some(key.to_owned())));
    store.save().expect("save");
}

fn saved(dir: &Path) -> ProfileStore {
    ProfileStore::open(dir.join("profiles.toml")).expect("readable")
}

fn key(fingerprint: &str, comment: &str) -> AgentKey {
    AgentKey {
        comment: comment.to_owned(),
        key_type: "ssh-ed25519".to_owned(),
        fingerprint: fingerprint.to_owned(),
    }
}

fn surveys(effects: &[Effect]) -> bool {
    matches!(effects, [Effect::SurveyAgents(..)])
}

fn new_ssh_form(app: &mut App) -> Vec<Effect> {
    app.update(Message::NewProfile);
    let effects = app.update(Message::ChooseProtocol(DraftProtocol::Ssh));
    for (field, value) in [(ProfileField::Name, "web"), (ProfileField::Host, "web.lab")] {
        app.update(Message::ProfileField {
            field,
            value: value.to_owned(),
        });
    }
    effects
}

/// The agent key of the open form.
fn chosen(app: &App) -> Option<String> {
    match &app.dialog {
        Some(Dialog::EditProfile { draft, .. }) => draft.agent_key.clone(),
        Some(Dialog::EditGateway { draft, .. }) => draft.agent_key.clone(),
        other => panic!("no form: {other:?}"),
    }
}

/// Saves the open form, each by its own message.
fn save(app: &mut App) {
    let message = match app.dialog {
        Some(Dialog::EditGateway { .. }) => Message::SaveGateway {
            password: None,
            passphrase: None,
        },
        _ => Message::ConfirmDialog,
    };
    app.update(message);
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
}

#[test]
fn the_chosen_key_is_saved_shown_again_and_any_key_clears_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    new_ssh_form(&mut app);
    app.update(Message::ChooseAgentKey(Some(CHOSEN.to_owned())));
    save(&mut app);
    let id = app.profiles()[0].id.clone();
    assert_eq!(saved(dir.path()).agent_key(&id), Some(CHOSEN));

    app.update(Message::EditProfile(id.clone()));
    assert_eq!(chosen(&app).as_deref(), Some(CHOSEN));
    save(&mut app);
    assert_eq!(
        saved(dir.path()).agent_key(&id),
        Some(CHOSEN),
        "left as it was"
    );

    app.update(Message::EditProfile(id.clone()));
    app.update(Message::ChooseAgentKey(None));
    save(&mut app);
    assert_eq!(saved(dir.path()).agent_key(&id), None);
}

#[test]
fn cancelling_the_form_writes_no_choice() {
    let dir = tempfile::tempdir().expect("dir");
    seed(dir.path(), CHOSEN);
    let mut app = app(dir.path());
    app.update(Message::EditGateway(ProfileId::new("edge")));
    app.update(Message::ChooseAgentKey(Some(OTHER.to_owned())));
    app.update(Message::DismissDialog);
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert_eq!(
        saved(dir.path()).agent_key(&ProfileId::new("edge")),
        Some(CHOSEN)
    );
}

#[test]
fn the_gateway_dialog_shows_saves_and_clears_its_own_key() {
    let dir = tempfile::tempdir().expect("dir");
    seed(dir.path(), CHOSEN);
    let id = ProfileId::new("edge");
    let mut app = app(dir.path());
    assert!(
        surveys(&app.update(Message::EditGateway(id.clone()))),
        "the dialog asks the agents"
    );
    assert_eq!(chosen(&app).as_deref(), Some(CHOSEN));
    app.update(Message::ChooseAgentKey(Some(OTHER.to_owned())));
    save(&mut app);
    assert_eq!(saved(dir.path()).agent_key(&id), Some(OTHER));

    app.update(Message::EditGateway(id.clone()));
    app.update(Message::ChooseAgentKey(None));
    save(&mut app);
    assert_eq!(saved(dir.path()).agent_key(&id), None);
}

#[test]
fn the_route_test_uses_the_key_chosen_in_the_dialog_not_the_saved_one() {
    let dir = tempfile::tempdir().expect("dir");
    seed(dir.path(), CHOSEN);
    let id = ProfileId::new("edge");
    let mut app = app(dir.path());
    app.update(Message::EditGateway(id.clone()));
    app.update(Message::ChooseAgentKey(Some(OTHER.to_owned())));
    let effects = app.update(Message::TestRoute {
        password: None,
        passphrase: None,
    });
    let Some(Effect::TestRoute { request, .. }) = effects.into_iter().next() else {
        panic!("no route test started");
    };
    assert_eq!(
        request.options.agent_keys.get(&id).map(String::as_str),
        Some(OTHER)
    );
}

#[test]
fn a_refresh_lists_the_agents_again_and_leaves_the_choice_alone() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert!(surveys(&new_ssh_form(&mut app)));
    app.update(Message::ChooseAgentKey(Some(CHOSEN.to_owned())));
    app.update(Message::AgentKeysListed(
        app.agent_generation(),
        vec![key(OTHER, "a\u{202e}b")],
    ));
    app.update(Message::AgentsSurveyed(app.agent_generation(), Vec::new()));
    assert_eq!(app.agent_keys().len(), 1);
    assert!(
        !app.agent_keys()[0].comment.contains('\u{202e}'),
        "the agent's text is made safe to show"
    );
    assert!(surveys(&app.update(Message::RefreshAgents)));
    app.update(Message::AgentKeysListed(app.agent_generation(), Vec::new()));
    app.update(Message::AgentsSurveyed(app.agent_generation(), Vec::new()));
    assert!(app.agent_keys().is_empty());
    assert_eq!(chosen(&app).as_deref(), Some(CHOSEN));
}

#[test]
fn a_late_answer_for_a_closed_or_earlier_form_is_dropped() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    new_ssh_form(&mut app);
    let first = app.agent_generation();
    app.update(Message::DismissDialog);
    app.update(Message::AgentKeysListed(first, vec![key(CHOSEN, "closed")]));
    assert!(app.agent_keys().is_empty(), "no form asks any more");

    // The first question is still unanswered when another form asks.
    new_ssh_form(&mut app);
    let second = app.agent_generation();
    app.update(Message::AgentKeysListed(
        first,
        vec![key(CHOSEN, "earlier")],
    ));
    assert!(app.agent_keys().is_empty(), "not the answer to this form");
    app.update(Message::AgentsSurveyed(first, Vec::new()));
    app.update(Message::AgentKeysListed(
        second,
        vec![key(OTHER, "its own")],
    ));
    app.update(Message::AgentsSurveyed(second, Vec::new()));
    assert_eq!(app.agent_keys()[0].comment, "its own");
}

#[test]
fn an_earlier_survey_answering_after_the_later_one_changes_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    new_ssh_form(&mut app);
    let first = app.agent_generation();
    app.update(Message::DismissDialog);
    new_ssh_form(&mut app);
    let second = app.agent_generation();
    app.update(Message::AgentKeysListed(
        second,
        vec![key(OTHER, "its own")],
    ));
    app.update(Message::AgentsSurveyed(second, Vec::new()));
    app.update(Message::AgentKeysListed(first, vec![key(CHOSEN, "stale")]));
    app.update(Message::AgentsSurveyed(first, Vec::new()));
    assert_eq!(app.agent_keys()[0].comment, "its own");
}
