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

//! The password of an outbound proxy: saved from the profile and gateway forms, bound to the
//! proxy it was typed for, and given only to the connection that goes through that proxy.

use std::collections::BTreeSet;
use std::path::Path;

use heimdall_app::profile_draft::{ProfileChoice, ProfileField, SavedSecret};
use heimdall_app::{App, AppConfig, Dialog, Effect, Message, SystemCredentials};
use heimdall_core::profile::{ProfileId, SshGateway, SshProfile};
use heimdall_core::proxy::{ProxySettings, ProxyType};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, Secret};
use heimdall_term::GridSize;

const PROXY_PASSWORD: &str = "p4ss-for-the-proxy";

fn proxy(host: &str) -> ProxySettings {
    ProxySettings {
        kind: ProxyType::Socks5,
        host: host.to_owned(),
        port: 1080,
        username: Some("alice".to_owned()),
    }
}

fn server(id: &str, gateway: Option<&str>, proxy: ProxySettings) -> SshProfile {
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
        proxy,
    }
}

fn gateway(id: &str, parent: Option<&str>, proxy: ProxySettings) -> SshGateway {
    SshGateway {
        certificate_path: None,
        id: ProfileId::new(id),
        name: id.to_uppercase(),
        host: format!("{id}.lab"),
        port: 22,
        username: Some("ops".to_owned()),
        key_path: None,
        parent: parent.map(ProfileId::new),
        proxy,
    }
}

fn config(dir: &Path, system: &SystemCredentials) -> AppConfig {
    AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: system.clone(),
    }
}

/// The store: `direct` and `other` go straight out through their proxy; `behind` has a proxy
/// too but goes through `inner`, itself behind `edge`, both with a proxy.
fn write_store(dir: &Path, direct_proxy: ProxySettings) {
    let mut store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    store.merge([
        server("direct", None, direct_proxy),
        server("other", None, proxy("other-proxy.lab")),
        server("behind", Some("inner"), proxy("own-proxy.lab")),
    ]);
    store.merge_gateways([
        gateway("edge", None, proxy("edge-proxy.lab")),
        gateway("inner", Some("edge"), proxy("inner-proxy.lab")),
    ]);
    store.save().expect("save");
}

fn app(dir: &Path, system: &SystemCredentials) -> App {
    write_store(dir, proxy("proxy.lab"));
    App::new(config(dir, system))
}

/// Types `password` as the proxy password of profile `id` and saves its form.
fn save_profile_password(app: &mut App, id: &str, password: &str) {
    app.update(Message::EditProfile(ProfileId::new(id)));
    app.update(Message::ProfileField {
        field: ProfileField::ProxyPassword,
        value: password.to_owned(),
    });
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
}

fn save_gateway_password(app: &mut App, id: &str, password: &str) {
    app.update(Message::EditGateway(ProfileId::new(id)));
    app.update(Message::GatewayField {
        field: ProfileField::ProxyPassword,
        value: password.to_owned(),
    });
    app.update(Message::SaveGateway {
        password: None,
        passphrase: None,
    });
}

/// What the profile editor says of the proxy password.
fn editor_says(app: &mut App, id: &str) -> SavedSecret {
    app.update(Message::EditProfile(ProfileId::new(id)));
    let said = match &app.dialog {
        Some(Dialog::EditProfile { draft, .. }) => draft.proxy.saved,
        other => panic!("{other:?}"),
    };
    app.update(Message::DismissDialog);
    said
}

/// The proxy passwords an opening of profile `id` is given, by whose proxy they are for.
fn given(app: &mut App, id: &str) -> BTreeSet<String> {
    let effects = app.update(Message::OpenProfile(ProfileId::new(id)));
    let Some(Effect::Connect { request, .. }) = effects.first() else {
        panic!("{effects:?}");
    };
    request
        .options
        .proxy_passwords
        .iter()
        .map(|(owner, secret)| {
            assert_eq!(secret.expose(), PROXY_PASSWORD);
            owner.as_str().to_owned()
        })
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn a_saved_proxy_password_is_given_to_the_connection_through_that_proxy_only() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app(dir.path(), &system);
    assert_eq!(editor_says(&mut app, "direct"), SavedSecret::Absent);
    save_profile_password(&mut app, "direct", PROXY_PASSWORD);
    save_profile_password(&mut app, "other", PROXY_PASSWORD);
    assert_eq!(editor_says(&mut app, "direct"), SavedSecret::Saved);

    // Each opening is given its own proxy's password, never another profile's.
    assert_eq!(given(&mut app, "direct"), set(&["direct"]));
    assert_eq!(given(&mut app, "other"), set(&["other"]));
}

#[test]
fn only_the_gateways_on_the_route_are_given_and_the_profiles_own_proxy_is_not_used_behind_one() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app(dir.path(), &system);
    save_gateway_password(&mut app, "edge", PROXY_PASSWORD);
    save_gateway_password(&mut app, "inner", PROXY_PASSWORD);
    save_profile_password(&mut app, "behind", PROXY_PASSWORD);
    save_profile_password(&mut app, "other", PROXY_PASSWORD);

    // The route's gateways, whose proxies are used; not `behind` itself (its own proxy is
    // not used behind a gateway), nor `other`, which is not on the route.
    assert_eq!(given(&mut app, "behind"), set(&["edge", "inner"]));
    // A direct profile gets nothing of the gateways' or of `other`'s.
    assert_eq!(given(&mut app, "direct"), set(&[]));
}

#[test]
fn a_password_saved_for_another_proxy_is_given_to_nobody() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app(dir.path(), &system);
    save_profile_password(&mut app, "direct", PROXY_PASSWORD);
    assert_eq!(given(&mut app, "direct"), set(&["direct"]));
    drop(app);

    // The profile file changed meanwhile, outside the form: the proxy is not the one the
    // password was saved for, by host, port or account.
    for changed in [
        ProxySettings {
            host: "evil.lab".to_owned(),
            ..proxy("proxy.lab")
        },
        ProxySettings {
            port: 8080,
            ..proxy("proxy.lab")
        },
        ProxySettings {
            username: Some("mallory".to_owned()),
            ..proxy("proxy.lab")
        },
        ProxySettings {
            username: None,
            ..proxy("proxy.lab")
        },
    ] {
        write_store(dir.path(), changed.clone());
        let mut app = App::new(config(dir.path(), &system));
        assert_eq!(given(&mut app, "direct"), set(&[]), "{changed:?}");
        assert_eq!(editor_says(&mut app, "direct"), SavedSecret::Absent);
    }
    // And back to the proxy it was saved for.
    write_store(dir.path(), proxy("proxy.lab"));
    let mut app = App::new(config(dir.path(), &system));
    assert_eq!(given(&mut app, "direct"), set(&["direct"]));
}

#[test]
fn changing_the_proxy_in_the_form_drops_the_saved_password() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app(dir.path(), &system);
    save_profile_password(&mut app, "direct", PROXY_PASSWORD);

    // Saved again with another host and nothing typed: the old password goes, not stays
    // behind for a proxy it was not typed for.
    app.update(Message::EditProfile(ProfileId::new("direct")));
    app.update(Message::ProfileField {
        field: ProfileField::ProxyHost,
        value: "elsewhere.lab".to_owned(),
    });
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    assert_eq!(editor_says(&mut app, "direct"), SavedSecret::Absent);
    assert_eq!(given(&mut app, "direct"), set(&[]));

    // Back to the first host: the entry is gone for good, not revived.
    app.update(Message::EditProfile(ProfileId::new("direct")));
    app.update(Message::ProfileField {
        field: ProfileField::ProxyHost,
        value: "proxy.lab".to_owned(),
    });
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    assert_eq!(given(&mut app, "direct"), set(&[]));
}

#[test]
fn turning_the_proxy_off_or_removing_the_password_clears_the_entry() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app(dir.path(), &system);
    save_profile_password(&mut app, "direct", PROXY_PASSWORD);
    save_profile_password(&mut app, "other", PROXY_PASSWORD);

    // The remove button of the form.
    app.update(Message::EditProfile(ProfileId::new("direct")));
    app.update(Message::ProfileChoice(ProfileChoice::ProxyPasswordCleared));
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    assert_eq!(editor_says(&mut app, "direct"), SavedSecret::Absent);
    assert_eq!(given(&mut app, "direct"), set(&[]));

    // The proxy turned off.
    app.update(Message::EditProfile(ProfileId::new("other")));
    app.update(Message::ProfileChoice(ProfileChoice::ProxyType(
        ProxyType::None,
    )));
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    // Turned on again as it was: the password did not survive.
    app.update(Message::EditProfile(ProfileId::new("other")));
    app.update(Message::ProfileChoice(ProfileChoice::ProxyType(
        ProxyType::Socks5,
    )));
    for (field, value) in [
        (ProfileField::ProxyHost, "other-proxy.lab"),
        (ProfileField::ProxyPort, "1080"),
        (ProfileField::ProxyUsername, "alice"),
    ] {
        app.update(Message::ProfileField {
            field,
            value: value.to_owned(),
        });
    }
    app.update(Message::SaveProfile {
        password: None,
        passphrase: None,
    });
    assert_eq!(given(&mut app, "other"), set(&[]));
}

#[test]
fn a_secret_is_not_in_the_message_debug_text() {
    let message = Message::SaveProfile {
        password: Some(Secret::new(PROXY_PASSWORD.to_owned())),
        passphrase: None,
    };
    assert!(!format!("{message:?}").contains(PROXY_PASSWORD));
    let typed = Message::ProfileField {
        field: ProfileField::ProxyPassword,
        value: PROXY_PASSWORD.to_owned(),
    };
    assert!(!format!("{typed:?}").contains(PROXY_PASSWORD));
}
