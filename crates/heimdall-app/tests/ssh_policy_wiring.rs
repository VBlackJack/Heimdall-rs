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

//! The SSH policy reaches every connection the application opens, each hop with its own
//! resolved policy, and follows the profiles that are copied, deleted and imported.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use heimdall_app::profile_draft::ProfileField;
use heimdall_app::putty::{HostKeyProbe, PuttyRefusal};
use heimdall_app::tunnel::TunnelField;
use heimdall_app::{
    App, AppConfig, ConnectAs, ConnectionEvent, Effect, ImportFile, Message, Notice,
    ProfileImportMessage, QuickResult, SessionsMessage, SystemCredentials, TunnelMessage, UiError,
};
use heimdall_core::import::rdp_file::Conflict;
use heimdall_core::profile::{
    Forwards, ProfileId, RdpExtras, RdpOptions, RdpProfile, SshGateway, SshMode, SshProfile,
    WinRmProfile,
};
use heimdall_core::settings::{Settings, settings_path};
use heimdall_core::shared_sessions::SharedSource;
use heimdall_core::ssh_policy::{CryptoPolicy, PolicyChoice, Refusal, Unusable};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, ConnectOptions, PublicKey};
use heimdall_term::GridSize;

const HOST_KEY: &str = include_str!("../../heimdall-ssh/tests/fixtures/hostkeys/host-ed25519.pub");
const POLICY_FILE: &str = "ssh-policy.toml";

const STANDARD: CryptoPolicy = CryptoPolicy::Standard;
const STRICT: CryptoPolicy = CryptoPolicy::StrictModern;
const LEGACY: CryptoPolicy = CryptoPolicy::Legacy;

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
        forwards: Forwards::default(),
        post_connect: heimdall_core::post_connect::PostConnect::default(),
        forward_agent: false,
        compression: false,
        sftp: false,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: SshMode::Embedded,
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

fn desktop(id: &str, external: bool) -> RdpProfile {
    RdpProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        extras: RdpExtras {
            external,
            ..RdpExtras::default()
        },
        id: ProfileId::new(id),
        name: id.to_owned(),
        group: None,
        host: format!("{id}.lab"),
        port: 3389,
        username: Some("admin".to_owned()),
        domain: None,
        allow_tls_only: false,
        gateway: Some(ProfileId::new("gw")),
        local_tunnel_port: None,
        redirect_clipboard: true,
        redirect_drives: false,
        options: RdpOptions::default(),
        vault_entry: None,
        forwards: Forwards::default(),
        follow_defaults: false,
        several_servers: false,
        anti_idle: false,
        auto_reconnect: true,
    }
}

fn winrm() -> WinRmProfile {
    WinRmProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        id: ProfileId::new("win"),
        name: "Win".to_owned(),
        group: None,
        host: "win.lab".to_owned(),
        port: 5985,
        use_ssl: false,
        skip_certificate_check: false,
        username: Some(r"LAB\admin".to_owned()),
        gateway: Some(ProfileId::new("gw")),
        local_tunnel_port: None,
    }
}

/// Saves the sessions: all but `direct` go through `gw`, which `child` goes through too.
fn save_sessions(dir: &Path) {
    let mut store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    store.merge([
        server("shell", Some("gw")),
        server("direct", None),
        SshProfile {
            sftp: true,
            ..server("files", Some("gw"))
        },
        SshProfile {
            ssh_mode: SshMode::External,
            ..server("putty", None)
        },
        SshProfile {
            ssh_mode: SshMode::External,
            ..server("puttygw", Some("gw"))
        },
    ]);
    store.merge_gateways([gateway("gw", None), gateway("child", Some("gw"))]);
    store.merge_rdp([desktop("desk", false), desktop("far", true)]);
    store.merge_winrm([winrm()]);
    store.save().expect("save");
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

fn choice(policy: CryptoPolicy) -> PolicyChoice {
    PolicyChoice::Known(policy)
}

fn set_own(app: &mut App, id: &str, policy: CryptoPolicy) {
    app.change_ssh_policy(|saved| saved.set_own(&ProfileId::new(id), Some(choice(policy))))
        .expect("saved");
}

fn own(app: &App, id: &str) -> Option<PolicyChoice> {
    app.ssh_policy()
        .policy()
        .expect("usable")
        .own(&ProfileId::new(id))
        .cloned()
}

/// The application with the global policy Legacy and `gw` strict: what tells one hop from
/// another.
fn app(dir: &Path) -> App {
    save_sessions(dir);
    let mut app = start(dir);
    app.change_ssh_policy(|saved| saved.set_global(Some(choice(LEGACY))))
        .expect("saved");
    set_own(&mut app, "gw", STRICT);
    app
}

fn given(options: &ConnectOptions) -> BTreeMap<String, CryptoPolicy> {
    options
        .crypto
        .as_ref()
        .expect("every connection of the application is given policies")
        .iter()
        .map(|(id, policy)| (id.as_str().to_owned(), *policy))
        .collect()
}

fn map(pairs: &[(&str, CryptoPolicy)]) -> BTreeMap<String, CryptoPolicy> {
    pairs
        .iter()
        .map(|(id, policy)| ((*id).to_owned(), *policy))
        .collect()
}

/// What `message` connects with, whatever it opens.
fn connected(app: &mut App, message: Message) -> ConnectOptions {
    let effects = app.update(message);
    match effects.into_iter().next() {
        Some(Effect::Connect { request, .. }) => request.options.clone(),
        Some(Effect::ConnectRdp { request, .. }) => request.ssh.clone(),
        Some(Effect::ConnectWinRm { request, .. }) => request.ssh.clone(),
        Some(Effect::OpenMstscRoute { request, .. }) => request.ssh.clone(),
        Some(Effect::OpenPuttyRoute { request, .. }) => request.ssh.clone(),
        Some(Effect::ProbePuttyHostKey { options, .. }) => *options,
        other => panic!("{other:?}: {:?}", app.notice()),
    }
}

fn open(app: &mut App, id: &str) -> ConnectOptions {
    connected(app, Message::OpenProfile(ProfileId::new(id)))
}

#[test]
fn without_a_policy_file_every_hop_is_given_the_default() {
    let dir = tempfile::tempdir().expect("dir");
    save_sessions(dir.path());
    let mut app = start(dir.path());
    let options = open(&mut app, "shell");
    assert_eq!(
        given(&options),
        map(&[("shell", STANDARD), ("gw", STANDARD)])
    );
    assert!(options.crypto_refused.is_empty());
    assert!(!dir.path().join(POLICY_FILE).exists(), "nothing is written");
}

#[test]
fn a_shell_and_a_file_session_give_each_hop_its_policy() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert_eq!(
        given(&open(&mut app, "shell")),
        map(&[("shell", LEGACY), ("gw", STRICT)])
    );
    assert_eq!(
        given(&connected(
            &mut app,
            Message::OpenFiles(ProfileId::new("files"))
        )),
        map(&[("files", LEGACY), ("gw", STRICT)])
    );
}

#[test]
fn desktops_and_winrm_give_their_gateway_its_policy() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    for message in [
        Message::OpenRdp(ProfileId::new("desk")),
        Message::OpenRdp(ProfileId::new("far")),
        Message::OpenWinRm(ProfileId::new("win")),
    ] {
        assert_eq!(given(&connected(&mut app, message)), map(&[("gw", STRICT)]));
    }
}

#[test]
fn putty_gives_the_server_and_the_gateway_their_policies() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert_eq!(given(&open(&mut app, "putty")), map(&[("putty", LEGACY)]));
    assert_eq!(
        given(&open(&mut app, "puttygw")),
        map(&[("puttygw", LEGACY), ("gw", STRICT)])
    );
}

#[test]
fn tunnels_and_tool_routes_give_each_hop_its_policy() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let route = app.tool_route(&ProfileId::new("child")).expect("a route");
    assert_eq!(
        given(route.options()),
        map(&[("child", LEGACY), ("gw", STRICT)])
    );
    app.update(Message::Tunnel(TunnelMessage::New));
    for (field, value) in [
        (TunnelField::RemoteHost, "wiki.lab"),
        (TunnelField::RemotePort, "443"),
        (TunnelField::LocalPort, "9443"),
    ] {
        app.update(Message::Tunnel(TunnelMessage::Field {
            field,
            value: value.to_owned(),
        }));
    }
    let effects = app.update(Message::ConfirmDialog);
    let [Effect::OpenTunnel { request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert_eq!(given(&request.ssh).get("gw"), Some(&STRICT));
}

#[test]
fn the_route_test_of_a_draft_gives_each_hop_its_policy() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::EditGateway(ProfileId::new("child")));
    app.update(Message::GatewayField {
        field: ProfileField::Host,
        value: "moved.lab".to_owned(),
    });
    let effects = app.update(Message::TestRoute {
        password: None,
        passphrase: None,
    });
    let Some(Effect::TestRoute { request, .. }) = effects.into_iter().next() else {
        panic!("no route test started");
    };
    assert_eq!(
        given(&request.options),
        map(&[("child", LEGACY), ("gw", STRICT)])
    );
}

#[test]
fn sessions_never_saved_are_given_a_policy() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    set_own(&mut app, "files", STRICT);
    // Connected as SSH, directly: the choice of the profile it comes from.
    let options = connected(
        &mut app,
        Message::ConnectAs {
            id: ProfileId::new("files"),
            protocol: ConnectAs::Ssh,
        },
    );
    let policies = given(&options);
    assert_eq!(policies.len(), 1, "{policies:?}");
    assert!(!policies.contains_key("files"), "{policies:?}");
    assert!(policies.values().all(|policy| *policy == STRICT));
    // Typed: the global choice.
    let options = connected(
        &mut app,
        Message::QuickConnect(QuickResult::Ssh {
            username: Some("root".to_owned()),
            host: "typed.lab".to_owned(),
            port: 22,
        }),
    );
    let policies: Vec<CryptoPolicy> = given(&options).into_values().collect();
    assert_eq!(policies, vec![LEGACY]);
}

#[test]
fn a_shared_session_is_given_the_global_policy() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("team.mxtsessions");
    // An SSH session of a `MobaXterm` file: 32 fields, the host, port and account first.
    std::fs::write(
        &file,
        format!(
            "[Bookmarks]\r\nSubRep=Ops\r\nweb= #109#0%shared.lab%22%ops{}\r\n",
            "%".repeat(29)
        ),
    )
    .expect("shared file");
    Settings {
        shared_sources: vec![SharedSource {
            id: "team".to_owned(),
            name: "team".to_owned(),
            path: file.to_string_lossy().into_owned(),
            enabled: true,
        }],
        ..Settings::default()
    }
    .save(&settings_path(&dir.path().join("profiles.toml")))
    .expect("settings");
    let mut app = app(dir.path());
    let id = app
        .shared_sessions()
        .sessions()
        .next()
        .expect("a shared session")
        .id
        .clone();
    let options = connected(&mut app, Message::ConnectShared(id));
    let policies: Vec<CryptoPolicy> = given(&options).into_values().collect();
    assert_eq!(policies, vec![LEGACY]);
}

#[test]
fn a_file_that_cannot_be_used_refuses_every_hop_with_its_reason() {
    let dir = tempfile::tempdir().expect("dir");
    save_sessions(dir.path());
    std::fs::write(dir.path().join(POLICY_FILE), "version = 9\n").expect("policy");
    let mut app = start(dir.path());
    let reason = Refusal::File(Unusable::NewerVersion(9));
    let options = open(&mut app, "shell");
    assert_eq!(given(&options), map(&[]));
    let refused: BTreeMap<&str, Refusal> = options
        .crypto_refused
        .iter()
        .map(|(id, why)| (id.as_str(), *why))
        .collect();
    assert_eq!(refused, BTreeMap::from([("shell", reason), ("gw", reason)]));
    // PuTTY would not ask the engine: refused here.
    let effects = app.update(Message::OpenProfile(ProfileId::new("putty")));
    assert!(effects.is_empty(), "{effects:?}");
    assert_eq!(
        app.notice(),
        Some(&Notice::PuttyRefused(PuttyRefusal::Policy(
            UiError::CryptoPolicyUnusable { reason }
        )))
    );
}

#[test]
fn the_file_is_read_again_before_each_connection() {
    let dir = tempfile::tempdir().expect("dir");
    save_sessions(dir.path());
    let mut app = start(dir.path());
    assert_eq!(
        given(&open(&mut app, "direct")),
        map(&[("direct", STANDARD)])
    );
    std::fs::write(
        dir.path().join(POLICY_FILE),
        "version = 1\nglobal = \"strict-modern\"\n",
    )
    .expect("policy");
    assert_eq!(given(&open(&mut app, "direct")), map(&[("direct", STRICT)]));
}

#[test]
fn putty_is_refused_under_strict_also_when_it_came_while_probing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    set_own(&mut app, "putty", STRICT);
    let effects = app.update(Message::OpenProfile(ProfileId::new("putty")));
    assert!(effects.is_empty(), "{effects:?}");
    assert_eq!(
        app.notice(),
        Some(&Notice::PuttyRefused(PuttyRefusal::StrictPolicy))
    );

    set_own(&mut app, "putty", STANDARD);
    let effects = app.update(Message::OpenProfile(ProfileId::new("putty")));
    let Some(Effect::ProbePuttyHostKey { id, profile, .. }) = effects.into_iter().next() else {
        panic!("no probe");
    };
    set_own(&mut app, "putty", STRICT);
    let effects = app.update(Message::PuttyHostKey {
        id,
        profile,
        probe: HostKeyProbe::Trusted("SHA256:x".to_owned()),
    });
    assert!(effects.is_empty(), "{effects:?}");
    assert_eq!(
        app.notice(),
        Some(&Notice::PuttyRefused(PuttyRefusal::StrictPolicy))
    );
}

fn delete(app: &mut App, id: &str) {
    app.update(Message::RequestDeleteProfile(ProfileId::new(id)));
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
fn a_copy_is_as_strict_as_what_it_copies() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    set_own(&mut app, "direct", STRICT);
    app.update(Message::DuplicateProfile {
        id: ProfileId::new("direct"),
        suffix: " (copy)".to_owned(),
    });
    let copy = app.selected_profile.clone().expect("the copy selected");
    assert_ne!(copy.as_str(), "direct");
    assert_eq!(own(&app, copy.as_str()), Some(choice(STRICT)));
    assert_eq!(own(&app, "direct"), Some(choice(STRICT)));
}

#[test]
fn a_tab_of_a_deleted_session_keeps_its_policy() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    set_own(&mut app, "direct", STRICT);
    let effects = app.update(Message::OpenProfile(ProfileId::new("direct")));
    let Some(Effect::Connect { tab, attempt, .. }) = effects.into_iter().next() else {
        panic!("no attempt");
    };
    let key = Arc::new(PublicKey::from_openssh(HOST_KEY.trim()).expect("key"));
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::UnknownHostKey {
            host: "direct.lab".to_owned(),
            port: 22,
            fingerprint: "SHA256:x".to_owned(),
            key,
            certificate: None,
        },
    });
    delete(&mut app, "direct");
    assert_eq!(own(&app, "direct"), None, "gone with the session");
    let options = connected(&mut app, Message::HostKeyDecision { tab, accept: true });
    assert_eq!(given(&options), map(&[("direct", STRICT)]));
}

/// Imports a file whose session of `kind` takes the place of the saved session `id`.
fn replace(app: &mut App, id: &str, kind: &str) {
    let text = format!(
        r#"[{{"id":"{id}","displayName":"{id}","remoteServer":"new.lab","connectionType":"{kind}"}}]"#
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
}

#[test]
fn an_import_never_removes_a_strict() {
    for kind in ["SSH", "RDP"] {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = app(dir.path());
        set_own(&mut app, "direct", STRICT);
        replace(&mut app, "direct", kind);
        assert!(
            app.profiles()
                .iter()
                .all(|profile| profile.host != "direct.lab"),
            "{kind}: the file's session took its place: {:?}",
            app.dialog
        );
        assert_eq!(own(&app, "direct"), Some(choice(STRICT)), "{kind}");
    }
}

#[test]
fn what_removes_or_merges_sessions_is_in_one_place() {
    /// Calls on the profile store that must go through the policy.
    const CALLS: [&str; 5] = [
        "store.remove(",
        ".remove_gateway(",
        ".merge_imported(",
        ".merge_gateways(",
        ".merge_gateways_imported(",
    ];
    /// The one place.
    const ALLOWED: &str = "ssh_policy.rs";
    /// The recovered edits have a store of their own, whose removal names a file.
    const DRAFTS: &str = "store.remove(&";

    fn scan(folder: &Path, found: &mut Vec<String>, seen: &mut Vec<usize>, depth: usize) {
        for entry in std::fs::read_dir(folder).expect("sources") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                scan(&path, found, seen, depth + 1);
                continue;
            }
            seen.push(depth);
            if path.file_name().is_some_and(|name| name == ALLOWED) {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("source");
            // The tests of a module set up their own stores.
            let code = text.split("#[cfg(test)]\nmod ").next().unwrap_or_default();
            let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
            let code = code.replace(DRAFTS, "");
            for call in CALLS {
                if code.contains(call) {
                    found.push(format!("{}: {call}", path.display()));
                }
            }
        }
    }

    let mut found = Vec::new();
    let mut seen = Vec::new();
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    scan(&sources, &mut found, &mut seen, 0);
    assert!(
        seen.iter().any(|depth| *depth > 0),
        "a subdirectory is reached"
    );
    assert!(found.is_empty(), "{found:#?}");
}
