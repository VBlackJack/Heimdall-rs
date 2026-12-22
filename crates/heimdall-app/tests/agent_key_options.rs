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

//! The SSH agent key a profile or gateway is limited to reaches the connection it opens: the
//! profile's own, and the key of each gateway on its route, and no other.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use heimdall_app::{
    App, AppConfig, ConnectAs, ConnectionEvent, Dialog, Effect, ImportFile, Message,
    ProfileImportMessage, SessionsMessage, SystemCredentials, TabMenuMessage,
};
use heimdall_core::import::rdp_file::Conflict;
use heimdall_core::profile::{ProfileId, SshGateway, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, PublicKey};
use heimdall_term::GridSize;

/// Fingerprints as `ssh-add -l` prints them, one per owner.
const SERVER_KEY: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";
const EDGE_KEY: &str = "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8";
const INNER_KEY: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

fn server(id: &str, gateway: Option<&str>) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: id.to_owned(),
        group: None,
        host: format!("{id}.lab"),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
        gateway: gateway.map(ProfileId::new),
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
    }
}

fn gateway(id: &str, parent: Option<&str>) -> SshGateway {
    SshGateway {
        certificate_path: None,
        id: ProfileId::new(id),
        name: id.to_uppercase(),
        host: format!("{id}.lab"),
        port: 22,
        username: Some("ops".to_owned()),
        key_path: None,
        parent: parent.map(ProfileId::new),
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

/// `plain` (no gateway), `behind` (through `inner`, itself behind `edge`) and `free`
/// (through `edge`, whose gateways have no key to give it besides `edge`'s own), with the
/// keys of `plain`, `behind`, `edge` and `inner` chosen.
fn app(dir: &Path) -> App {
    let mut store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    store.merge([
        server("plain", None),
        server("behind", Some("inner")),
        server("free", Some("edge")),
        server("unlimited", None),
    ]);
    store.merge_gateways([gateway("edge", None), gateway("inner", Some("edge"))]);
    for (id, key) in [
        ("plain", SERVER_KEY),
        ("behind", SERVER_KEY),
        ("edge", EDGE_KEY),
        ("inner", INNER_KEY),
    ] {
        assert!(store.set_agent_key(&ProfileId::new(id), Some(key.to_owned())));
    }
    store.save().expect("save");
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

/// The agent keys opening profile `id` is given, by owner.
fn given(app: &mut App, id: &str) -> BTreeMap<String, String> {
    let effects = app.update(Message::OpenProfile(ProfileId::new(id)));
    let Some(Effect::Connect { request, .. }) = effects.first() else {
        panic!("{effects:?}");
    };
    request
        .options
        .agent_keys
        .iter()
        .map(|(owner, key)| (owner.as_str().to_owned(), key.clone()))
        .collect()
}

fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(owner, key)| ((*owner).to_owned(), (*key).to_owned()))
        .collect()
}

#[test]
fn a_profile_is_given_its_own_chosen_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert_eq!(given(&mut app, "plain"), map(&[("plain", SERVER_KEY)]));
}

#[test]
fn each_gateway_on_the_route_is_given_its_own_chosen_key_beside_the_profiles() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert_eq!(
        given(&mut app, "behind"),
        map(&[
            ("behind", SERVER_KEY),
            ("edge", EDGE_KEY),
            ("inner", INNER_KEY)
        ])
    );
}

#[test]
fn a_profile_with_no_chosen_key_is_given_none_of_its_neighbours() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    // `free` has no key; only the gateway it goes through has one. `unlimited` has none, and
    // no gateway.
    assert_eq!(given(&mut app, "free"), map(&[("edge", EDGE_KEY)]));
    assert_eq!(given(&mut app, "unlimited"), map(&[]));
}

#[test]
fn the_route_test_limits_the_gateway_under_test_and_its_parents_to_their_chosen_keys() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::EditGateway(ProfileId::new("inner")));
    let effects = app.update(Message::TestRoute {
        password: None,
        passphrase: None,
    });
    let Some(Effect::TestRoute { request, .. }) = effects.into_iter().next() else {
        panic!("no route test started");
    };
    let keys: BTreeMap<String, String> = request
        .options
        .agent_keys
        .iter()
        .map(|(owner, key)| (owner.as_str().to_owned(), key.clone()))
        .collect();
    assert_eq!(keys, map(&[("edge", EDGE_KEY), ("inner", INNER_KEY)]));
}

const HOST_KEY: &str = include_str!("../../heimdall-ssh/tests/fixtures/hostkeys/host-ed25519.pub");

/// Opens `id`, lets its server present an unknown key, then runs `change` before the key
/// is accepted; the agent keys the attempt made then is given.
fn reconnected_after(id: &str, change: impl FnOnce(&mut App)) -> BTreeMap<String, String> {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let effects = app.update(Message::OpenProfile(ProfileId::new(id)));
    let Some(Effect::Connect { tab, attempt, .. }) = effects.into_iter().next() else {
        panic!("no attempt");
    };
    let key = Arc::new(PublicKey::from_openssh(HOST_KEY.trim()).expect("key"));
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::UnknownHostKey {
            host: format!("{id}.lab"),
            port: 22,
            fingerprint: "SHA256:x".to_owned(),
            key,
            certificate: None,
        },
    });
    change(&mut app);
    let effects = app.update(Message::HostKeyDecision { tab, accept: true });
    let Some(Effect::Connect { request, .. }) = effects.first() else {
        panic!("{effects:?}");
    };
    request
        .options
        .agent_keys
        .iter()
        .map(|(owner, key)| (owner.as_str().to_owned(), key.clone()))
        .collect()
}

fn choose(app: &mut App, id: &str, key: Option<&str>) {
    app.update(Message::EditProfile(ProfileId::new(id)));
    app.update(Message::ChooseAgentKey(key.map(str::to_owned)));
    app.update(Message::ConfirmDialog);
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
}

fn delete(app: &mut App, id: &str) {
    app.update(Message::EditProfile(ProfileId::new(id)));
    app.update(Message::DeleteProfile);
    app.update(Message::ConfirmDialog);
    assert!(
        app.profiles()
            .iter()
            .all(|profile| profile.id.as_str() != id)
    );
}

#[test]
fn a_tab_of_a_deleted_session_connects_again_with_its_chosen_key() {
    let given = reconnected_after("plain", |app| delete(app, "plain"));
    assert_eq!(given, map(&[("plain", SERVER_KEY)]));
}

#[test]
fn a_tab_of_a_saved_session_follows_a_key_changed_or_cleared() {
    for chosen in [Some(EDGE_KEY), None] {
        let given = reconnected_after("plain", |app| choose(app, "plain", chosen));
        let expected: Vec<_> = chosen.map(|key| ("plain", key)).into_iter().collect();
        assert_eq!(given, map(&expected));
    }
}

#[test]
fn a_tab_of_a_session_changed_then_deleted_keeps_the_key_saved_last() {
    for (id, chosen) in [
        ("plain", Some(EDGE_KEY)),
        ("plain", None),
        ("unlimited", Some(EDGE_KEY)),
    ] {
        let given = reconnected_after(id, |app| {
            choose(app, id, chosen);
            delete(app, id);
        });
        let expected: Vec<_> = chosen.map(|key| (id, key)).into_iter().collect();
        assert_eq!(given, map(&expected));
    }
}

/// Imports a file whose RDP session takes the place of the saved session `id`.
fn replace_with_rdp(app: &mut App, id: &str) {
    let text = format!(
        r#"[{{"id":"{id}","displayName":"{id}","remoteServer":"{id}.lab","connectionType":"RDP"}}]"#
    );
    app.update(Message::Sessions(SessionsMessage::FileRead(Ok(
        ImportFile {
            name: "export.json".to_owned(),
            text,
            settings: None,
            rename: "{name} ({n})".to_owned(),
        },
    ))));
    app.update(Message::ProfileImport(ProfileImportMessage::Conflict(
        0,
        Conflict::Replace,
    )));
    app.update(Message::ConfirmDialog);
    assert!(
        app.profiles()
            .iter()
            .all(|profile| profile.id.as_str() != id),
        "{:?}",
        app.dialog
    );
}

#[test]
fn a_tab_of_a_session_an_import_replaces_keeps_the_choice_made_last() {
    for (id, chosen) in [
        ("plain", Some(EDGE_KEY)),
        ("plain", None),
        ("unlimited", Some(EDGE_KEY)),
    ] {
        let given = reconnected_after(id, |app| {
            choose(app, id, chosen);
            replace_with_rdp(app, id);
        });
        let expected: Vec<_> = chosen.map(|key| (id, key)).into_iter().collect();
        assert_eq!(given, map(&expected));
    }
}

#[test]
fn a_session_connected_as_ssh_is_limited_as_the_profile_it_comes_from() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let id = ProfileId::new("files");
    store.merge([SshProfile {
        sftp: true,
        ..server("files", None)
    }]);
    // Saved under identifiers a session never saved would be given.
    store.merge((1..=50).map(|number| server(&format!("connect-as:{number}"), None)));
    assert!(store.set_agent_key(&id, Some(SERVER_KEY.to_owned())));
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: SystemCredentials::memory(),
    });
    let effects = app.update(Message::ConnectAs {
        id,
        protocol: ConnectAs::Ssh,
    });
    let Some(Effect::Connect { request, .. }) = effects.first() else {
        panic!("{effects:?}");
    };
    assert_eq!(
        request.options.agent_keys.get(&request.profile.id),
        Some(&SERVER_KEY.to_owned())
    );
    assert!(
        app.profiles()
            .iter()
            .all(|saved| saved.id != request.profile.id),
        "{}",
        request.profile.id
    );
    let Some(Effect::Connect { tab, .. }) = effects.first() else {
        panic!("{effects:?}");
    };
    app.update(Message::TabMenu(TabMenuMessage::SaveAsProfile(*tab)));
    let Some(Dialog::EditProfile { draft, .. }) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(draft.agent_key.as_deref(), Some(SERVER_KEY));
}
