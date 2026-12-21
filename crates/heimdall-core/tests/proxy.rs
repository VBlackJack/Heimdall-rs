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

//! The outbound proxy of a profile and of a gateway: saved in the profile file without any
//! password, read back, absent from a file written before it existed, and imported from the
//! C# session document.

use heimdall_core::credentials::{
    CredentialProtocol, Endpoint, SavedPassword, decode, encode, password_entry,
};
use heimdall_core::export;
use heimdall_core::import::csharp::{SkipReason, import};
use heimdall_core::profile::{LocalArguments, ProfileId, RdpDefaults, SshGateway, SshProfile};
use heimdall_core::proxy::{ProxySettings, ProxyType, proxy_password_entry};
use heimdall_core::store::ProfileStore;
use zeroize::Zeroizing;

fn proxy(kind: ProxyType) -> ProxySettings {
    ProxySettings {
        kind,
        host: "proxy.lab".to_owned(),
        port: 3128,
        username: Some("alice".to_owned()),
    }
}

fn profile(proxy: ProxySettings) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new("web"),
        name: "Web".to_owned(),
        group: None,
        host: "web.lab".to_owned(),
        port: 22,
        username: Some("ops".to_owned()),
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
        proxy,
    }
}

fn gateway(proxy: ProxySettings) -> SshGateway {
    SshGateway {
        certificate_path: None,
        id: ProfileId::new("edge"),
        name: "Edge".to_owned(),
        host: "edge.lab".to_owned(),
        port: 22,
        username: Some("jump".to_owned()),
        key_path: None,
        parent: None,
        proxy,
    }
}

#[test]
fn the_proxy_of_a_profile_and_of_a_gateway_reads_back_and_holds_no_password() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&path).expect("opens");
    store.merge([profile(proxy(ProxyType::Socks4a))]);
    store.merge_gateways([gateway(proxy(ProxyType::Http))]);
    store.save().expect("saves");

    let text = std::fs::read_to_string(&path).expect("file");
    assert!(text.contains("proxy_type"), "{text}");
    assert!(!text.to_lowercase().contains("password"), "{text}");
    let reopened = ProfileStore::open(&path).expect("reopens");
    assert_eq!(reopened.ssh_profiles(), store.ssh_profiles());
    assert_eq!(reopened.ssh_profiles()[0].proxy, proxy(ProxyType::Socks4a));
    assert_eq!(reopened.gateways()[0].proxy, proxy(ProxyType::Http));
    // A route hop keeps its gateway's proxy.
    assert_eq!(
        reopened.gateways()[0].as_hop().proxy,
        proxy(ProxyType::Http)
    );
}

#[test]
fn a_profile_file_written_before_the_proxy_existed_reads_without_one() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&path).expect("opens");
    store.merge([profile(ProxySettings::default())]);
    store.merge_gateways([gateway(ProxySettings::default())]);
    store.save().expect("saves");
    // A profile with no proxy writes none of its keys: the file is the old file.
    let text = std::fs::read_to_string(&path).expect("file");
    assert!(!text.contains("proxy"), "{text}");
    let reopened = ProfileStore::open(&path).expect("reopens");
    assert!(reopened.ssh_profiles()[0].proxy.is_none());
    assert!(reopened.gateways()[0].proxy.is_none());
}

#[test]
fn the_proxy_password_is_a_vault_entry_bound_to_the_proxy_it_was_saved_for() {
    let saved = SavedPassword {
        endpoint: Endpoint {
            protocol: CredentialProtocol::Proxy,
            host: "proxy.lab".to_owned(),
            port: 3128,
            username: Some("alice".to_owned()),
        },
        password: Zeroizing::new("s3cret".to_owned()),
    };
    let back = decode(&encode(&saved)).expect("reads back");
    assert_eq!(back.endpoint.protocol, CredentialProtocol::Proxy);
    assert_eq!(back.password.as_str(), "s3cret");
    // The same account on another proxy is another endpoint: the password is not given to it.
    let other = Endpoint {
        host: "other.lab".to_owned(),
        ..saved.endpoint.clone()
    };
    assert!(back.endpoint.is(&saved.endpoint));
    assert!(!back.endpoint.is(&other));
    let id = ProfileId::new("web");
    assert_ne!(proxy_password_entry(&id), password_entry(&id));
}

fn servers(entries: &str) -> String {
    format!(r#"{{"schemaVersion": 1, "servers": [{entries}]}}"#)
}

#[test]
fn the_csharp_proxy_of_a_server_is_imported_by_number_or_name_and_its_password_never() {
    let json = servers(
        r#"{"id": "a", "remoteServer": "a.lab", "connectionType": "SSH", "sshProxyType": 2,
            "sshProxyHost": " p.lab ", "sshProxyPort": 1080, "sshProxyUsername": "bob",
            "sshProxyPasswordEncrypted": "AQAAANCMnd8"},
           {"id": "b", "remoteServer": "b.lab", "connectionType": "SSH", "sshProxyType": "Http",
            "sshProxyHost": "q.lab", "sshProxyPort": 8080},
           {"id": "c", "remoteServer": "c.lab", "connectionType": "SSH", "sshProxyType": 3,
            "sshProxyHost": "s4.lab", "sshProxyPort": 99999},
           {"id": "d", "remoteServer": "d.lab", "connectionType": "SSH"}"#,
    );
    let report = import(&json, None).expect("valid JSON");
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    let [a, b, c, d] = report.profiles.as_slice() else {
        panic!("{:?}", report.profiles);
    };
    assert_eq!(
        a.proxy,
        ProxySettings {
            kind: ProxyType::Socks5,
            host: "p.lab".to_owned(),
            port: 1080,
            username: Some("bob".to_owned()),
        }
    );
    assert_eq!((b.proxy.kind, b.proxy.port), (ProxyType::Http, 8080));
    // A port out of range is kept as none: the connection then refuses, never goes direct.
    assert_eq!((c.proxy.kind, c.proxy.port), (ProxyType::Socks4, 0));
    assert!(c.proxy.endpoint().is_err());
    assert!(d.proxy.is_none(), "a file without a proxy has none");
    assert!(!format!("{report:?}").contains("AQAAANCMnd8"));
}

#[test]
fn a_proxy_type_the_csharp_does_not_define_skips_the_profile_instead_of_going_direct() {
    for kind in ["9", "\"Tor\"", "true"] {
        let json = servers(&format!(
            r#"{{"id": "a", "remoteServer": "a.lab", "connectionType": "SSH", "sshProxyType": {kind}}}"#
        ));
        let report = import(&json, None).expect("valid JSON");
        assert!(report.profiles.is_empty(), "{kind}");
        assert_eq!(
            report.skipped[0].reason,
            SkipReason::UnknownProxyType,
            "{kind}"
        );
    }
}

#[test]
fn the_csharp_proxy_of_a_gateway_is_imported() {
    let json = servers(
        r#"{"id": "a", "remoteServer": "a.lab", "connectionType": "SSH", "sshGatewayId": "g"}"#,
    );
    let settings = r#"{"sshGateways": [
        {"id": "g", "name": "G", "host": "g.lab", "user": "ops", "sshProxyType": 1,
         "sshProxyHost": "p.lab", "sshProxyPort": 3128, "sshProxyUsername": "corp"}]}"#;
    let report = import(&json, Some(settings)).expect("valid JSON");
    let [gateway] = report.gateways.as_slice() else {
        panic!("{:?}", report.gateways);
    };
    assert_eq!(
        gateway.proxy,
        ProxySettings {
            kind: ProxyType::Http,
            host: "p.lab".to_owned(),
            port: 3128,
            username: Some("corp".to_owned()),
        }
    );
}

#[test]
fn the_export_writes_the_proxy_keys_only_for_a_proxy_that_is_on_and_never_a_password() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("opens");
    let mut direct = profile(ProxySettings::default());
    direct.id = ProfileId::new("direct");
    store.merge([direct, profile(proxy(ProxyType::Socks4a))]);
    store.merge_gateways([gateway(proxy(ProxyType::Http))]);
    let line = |_: &LocalArguments| String::new();
    let text = export::csharp(&store, &line, &RdpDefaults::default());
    let document: serde_json::Value = serde_json::from_str(&text).expect("json");
    let servers = document["servers"].as_array().expect("servers");
    let find = |id: &str| {
        servers
            .iter()
            .find(|server| server["id"] == id)
            .expect("server")
    };
    assert!(find("direct").get("sshProxyType").is_none());
    // The C# has no SOCKS4a: it goes as SOCKS4.
    assert_eq!(find("web")["sshProxyType"], 3);
    assert_eq!(find("web")["sshProxyHost"], "proxy.lab");
    assert_eq!(find("web")["sshProxyPort"], 3128);
    assert!(!text.to_lowercase().contains("proxypassword"), "{text}");
    assert_eq!(document["gateways"][0]["sshProxyType"], 1, "{text}");
    assert_eq!(
        document["gateways"][0]["sshProxyUsername"], "alice",
        "{text}"
    );
}
