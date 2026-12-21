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

use heimdall_app::{App, AppConfig, Effect, Message, SystemCredentials};
use heimdall_core::profile::{ProfileId, SshGateway, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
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
