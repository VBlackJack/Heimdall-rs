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

//! Export in the C# Heimdall's session document: what is written comes back the same through
//! the import, and the document has the C# shape.

use std::path::PathBuf;

use heimdall_core::export;
use heimdall_core::import::csharp::import;
use heimdall_core::post_connect::{OnFailure, PostConnect, PostConnectStep};
use heimdall_core::profile::{
    AudioPlayback, CitrixProfile, ColorDepth, Forwards, FtpProfile, LocalArguments, LocalCommand,
    LocalProfile, ProfileId, RdpDefaults, RdpOptions, RdpProfile, Resolution, SshGateway,
    SshProfile, TelnetProfile, VncProfile, WebProfile, WinRmProfile,
};
use heimdall_core::store::ProfileStore;

fn gateways() -> Vec<SshGateway> {
    vec![
        SshGateway {
            certificate_path: Some(PathBuf::from(r"C:\keys\edge-cert.pub")),
            id: ProfileId::new("edge"),
            name: "Edge".to_owned(),
            host: "edge.lab".to_owned(),
            port: 2222,
            username: Some("jump".to_owned()),
            key_path: Some(PathBuf::from(r"C:\keys\edge")),
            parent: None,
            // Reached through the company's HTTP proxy, with an account.
            proxy: heimdall_core::proxy::ProxySettings {
                kind: heimdall_core::proxy::ProxyType::Http,
                host: "proxy.lab".to_owned(),
                port: 3128,
                username: Some("corp".to_owned()),
            },
        },
        SshGateway {
            certificate_path: None,
            id: ProfileId::new("inner"),
            name: "Inner".to_owned(),
            host: "inner.lab".to_owned(),
            port: 22,
            username: None,
            key_path: None,
            parent: Some(ProfileId::new("edge")),
            proxy: heimdall_core::proxy::ProxySettings::default(),
        },
    ]
}

fn ssh() -> Vec<SshProfile> {
    let base = SshProfile {
        certificate_path: Some(PathBuf::from(r"D:\certs\web-cert.pub")),
        id: ProfileId::new("web"),
        name: "Web".to_owned(),
        group: Some("Prod/Web".to_owned()),
        host: "web.lab".to_owned(),
        port: 2200,
        username: Some("ops".to_owned()),
        key_path: Some(PathBuf::from(r"C:\keys\web")),
        gateway: Some(ProfileId::new("inner")),
        local_tunnel_port: Some(40022),
        vault_entry: Some("Web/Ops".to_owned()),
        // Kept as written, a rule this build cannot read included: the C# skips it only when
        // a session opens it.
        local_forwards: vec![
            "8080:db.internal:5432".to_owned(),
            "[::1]:8443:app.local:443".to_owned(),
            "not a rule".to_owned(),
        ],
        forwards: Forwards {
            socks_port: Some(1080),
            remote_bind_port: Some(9000),
            remote_local_port: Some(8000),
        },
        post_connect: PostConnect {
            steps: vec![
                PostConnectStep::new("sudo -i"),
                PostConnectStep {
                    untrusted: false,
                    input: "cd /srv".to_owned(),
                    delay_ms: 50,
                    enabled: false,
                    on_failure: OnFailure::Stop,
                },
            ],
            approved: None,
        },
        forward_agent: true,
        compression: true,
        sftp: false,
        legacy_algorithms: false,
        session_logging: Some(true),
        // Opened in PuTTY with X11 forwarding: both travel.
        ssh_mode: heimdall_core::profile::SshMode::External,
        x11_forwarding: true,
        // SSH towards a Windows OpenSSH server: the protocol's guess is wrong, so it says so.
        remote_os: heimdall_core::profile::RemoteOs::Windows,
        // Out through a SOCKS5 proxy, no account.
        proxy: heimdall_core::proxy::ProxySettings {
            kind: heimdall_core::proxy::ProxyType::Socks5,
            host: "socks.lab".to_owned(),
            port: 1080,
            username: None,
        },
    };
    let files = SshProfile {
        certificate_path: None,
        id: ProfileId::new("files"),
        name: "Files".to_owned(),
        group: None,
        host: "files.lab".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        gateway: None,
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: Vec::new(),
        forwards: Forwards::default(),
        post_connect: PostConnect::default(),
        forward_agent: false,
        compression: false,
        sftp: true,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: heimdall_core::profile::SshMode::Embedded,
        x11_forwarding: false,
        remote_os: heimdall_core::profile::RemoteOs::Auto,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    };
    vec![base, files]
}

fn rdp() -> Vec<RdpProfile> {
    vec![
        RdpProfile {
            // An xrdp server: RDP reads as Windows unless said.
            remote_os: heimdall_core::profile::RemoteOs::Linux,
            extras: heimdall_core::profile::RdpExtras::default(),
            id: ProfileId::new("dc"),
            name: "DC".to_owned(),
            group: Some("Windows".to_owned()),
            host: "dc.lab".to_owned(),
            port: 3390,
            username: Some("admin".to_owned()),
            domain: Some("LAB".to_owned()),
            allow_tls_only: true,
            gateway: Some(ProfileId::new("edge")),
            local_tunnel_port: Some(40389),
            redirect_clipboard: false,
            redirect_drives: true,
            options: RdpOptions {
                aspect: heimdall_core::profile::Aspect::Stretch,
                color_depth: ColorDepth::Bpp16,
                audio: AudioPlayback::OnServer,
                admin_session: true,
                resolution: Resolution::Fixed,
                fixed_width: 1280,
                fixed_height: 720,
                scale_fixed: false,
                dynamic_resolution: false,
                // Wallpaper off, font smoothing on.
                performance_flags: 0x81,
                resize_enable_delay_ms: None,
            },
            vault_entry: Some("Win/DC".to_owned()),
            forwards: Forwards::default(),
            follow_defaults: false,
            several_servers: false,
            anti_idle: true,
            auto_reconnect: true,
        },
        RdpProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            // What the built-in client does not do yet: kept through the C# document too.
            extras: heimdall_core::profile::RdpExtras {
                external: true,
                rd_gateway: Some("rdg.lab".to_owned()),
                redirect_printers: true,
                redirect_smart_cards: true,
                microphone: true,
                multi_monitor: true,
                monitors: vec![0, 2],
                strict_server_authentication: true,
                disable_udp: true,
                bitmap_caching: false,
                full_screen: true,
                ..heimdall_core::profile::RdpExtras::default()
            },
            id: ProfileId::new("desk"),
            name: "Desk".to_owned(),
            group: None,
            host: "desk.lab".to_owned(),
            port: 3389,
            username: None,
            domain: None,
            allow_tls_only: false,
            gateway: None,
            local_tunnel_port: None,
            redirect_clipboard: true,
            redirect_drives: false,
            options: RdpOptions {
                audio: AudioPlayback::Local,
                resolution: Resolution::Auto,
                aspect: heimdall_core::profile::Aspect::Standard,
                // Its own wait after connecting: carried both ways, as the C# key.
                resize_enable_delay_ms: Some(5_000),
                ..RdpOptions::default()
            },
            vault_entry: None,
            forwards: Forwards::default(),
            follow_defaults: false,
            several_servers: false,
            anti_idle: false,
            auto_reconnect: true,
        },
    ]
}

fn local(arguments: LocalArguments) -> LocalProfile {
    LocalProfile {
        // A local shell reads as Windows; this one says so, which comes back as declared.
        remote_os: heimdall_core::profile::RemoteOs::Windows,
        id: ProfileId::new("tool"),
        name: "Tool".to_owned(),
        group: Some("Tools".to_owned()),
        command: LocalCommand {
            program: Some(r"C:\Tools\tool.exe".to_owned()),
            arguments,
            working_directory: Some(PathBuf::from(r"C:\Work")),
            run_as_administrator: false,
        },
        approved: None,
        session_logging: Some(true),
    }
}

fn web() -> WebProfile {
    WebProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        id: ProfileId::new("console"),
        name: "iLO".to_owned(),
        group: Some("BMC".to_owned()),
        host: "ilo.lab".to_owned(),
        port: 8443,
        use_http: true,
        path: Some("/login.html".to_owned()),
        username: Some("admin".to_owned()),
        gateway: Some(ProfileId::new("edge")),
    }
}

fn tool_entries() -> [heimdall_core::profile::ToolProfile; 2] {
    [
        heimdall_core::profile::ToolProfile {
            id: ProfileId::new("ping-core"),
            name: "Ping core".to_owned(),
            group: Some("Tools".to_owned()),
            tool: "PING".to_owned(),
            host: Some("core.lab".to_owned()),
            port: Some(443),
        },
        heimdall_core::profile::ToolProfile {
            id: ProfileId::new("uuid"),
            name: "UUID".to_owned(),
            group: None,
            tool: "UUID".to_owned(),
            host: None,
            port: None,
        },
    ]
}

#[expect(
    clippy::too_many_lines,
    reason = "one of each protocol, set out in one place"
)]
fn store(dir: &std::path::Path) -> ProfileStore {
    let mut store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    store.merge_gateways(gateways());
    store.merge(ssh());
    store.merge_rdp(rdp());
    store.merge_telnet([TelnetProfile {
        id: ProfileId::new("switch"),
        name: "Switch".to_owned(),
        group: None,
        host: "switch.lab".to_owned(),
        port: 2323,
        session_logging: Some(false),
        remote_os: heimdall_core::profile::RemoteOs::Linux,
    }]);
    store.merge_vnc([VncProfile {
        remote_os: heimdall_core::profile::RemoteOs::Linux,
        id: ProfileId::new("screen"),
        name: "Screen".to_owned(),
        group: None,
        host: "screen.lab".to_owned(),
        port: 5901,
        view_only: true,
        allow_no_password: false,
        // Heimdall-rs's own: carried both ways.
        require_tls: true,
        // For Plain inside TLS: carried both ways.
        username: Some("viewer".to_owned()),
        vault_entry: None,
    }]);
    store.merge_ftp([FtpProfile {
        remote_os: heimdall_core::profile::RemoteOs::Windows,
        id: ProfileId::new("ftp"),
        name: "FTP".to_owned(),
        group: None,
        host: "ftp.lab".to_owned(),
        port: 2121,
        username: Some("ops".to_owned()),
        passive: false,
        tls: true,
        vault_entry: Some("Ftp/Ops".to_owned()),
    }]);
    store.merge_citrix([CitrixProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        id: ProfileId::new("mail"),
        name: "Mail".to_owned(),
        group: Some("Apps".to_owned()),
        store_front_url: Some("https://store.lab/Citrix/Store".to_owned()),
        app_name: Some("Outlook".to_owned()),
        ica_file: Some(r"C:\apps\mail.ica".to_owned()),
        seamless: false,
        sso: true,
        citrix_id: None,
    }]);
    store.merge_web([web()]);
    store.merge_tools(tool_entries());
    store.merge_local([local(LocalArguments::WindowsLine(
        r#"/c "echo hi""#.to_owned(),
    ))]);
    store.merge_winrm([
        WinRmProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            id: ProfileId::new("ps"),
            name: "PS".to_owned(),
            group: None,
            host: "ps.lab".to_owned(),
            port: 5986,
            use_ssl: true,
            skip_certificate_check: true,
            username: Some(r"LAB\admin".to_owned()),
            gateway: None,
            local_tunnel_port: None,
        },
        WinRmProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            id: ProfileId::new("ps-me"),
            name: "PS as me".to_owned(),
            group: None,
            host: "ps2.lab".to_owned(),
            port: 5985,
            use_ssl: false,
            skip_certificate_check: false,
            username: None,
            // Through a gateway, HTTP only.
            gateway: Some(ProfileId::new("edge")),
            local_tunnel_port: Some(45985),
        },
    ]);
    // What two of them say of their servers.
    let first = store.ssh_profiles()[0].id.clone();
    store.set_metadata(
        &first,
        heimdall_core::metadata::ProfileMetadata {
            origin: Some(heimdall_core::metadata::ProfileOrigin::Putty),
            sort_order: Some(3),
            tunnels_expanded: Some(false),
            environment: Some(heimdall_core::metadata::Environment::Lab),
            tags: "edge web".to_owned(),
            mac_address: "00:11:22:33:44:55".parse().ok(),
        },
    );
    let desktop = store.rdp_profiles()[0].id.clone();
    store.set_metadata(
        &desktop,
        heimdall_core::metadata::ProfileMetadata {
            environment: Some(heimdall_core::metadata::Environment::Production),
            ..Default::default()
        },
    );
    store
}

#[test]
fn every_profile_comes_back_the_same_through_the_import() {
    let dir = tempfile::tempdir().expect("dir");
    let store = store(dir.path());
    let report = import(
        &export::csharp(&store, &line, &RdpDefaults::default()),
        None,
    )
    .expect("the importer reads the export");
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_eq!(
        report.gateways,
        store.gateways(),
        "from the document's gateways"
    );
    // The steps come back exactly, but as steps that arrived from outside: whatever an export
    // says, an import trusts none of them until the user does.
    let mut expected = store.ssh_profiles().to_vec();
    for profile in &mut expected {
        for step in &mut profile.post_connect.steps {
            step.untrusted = true;
        }
    }
    assert_eq!(report.profiles, expected);
    assert_eq!(report.rdp, store.rdp_profiles());
    assert_eq!(report.telnet, store.telnet_profiles());
    assert_eq!(
        report.vnc,
        store.vnc_profiles(),
        "a server asking a password still must"
    );
    assert_eq!(report.ftp, store.ftp_profiles());
    assert_eq!(report.citrix, store.citrix_profiles());
    assert!(
        report.dropped.iter().all(|dropped| dropped.name != "Mail"),
        "no Workspace cache launch written, none said dropped"
    );
    assert_eq!(report.local, store.local_profiles());
    assert_eq!(report.winrm, store.winrm_profiles());
    assert_eq!(report.web, store.web_profiles());
    assert_eq!(report.tools, store.tool_profiles());
    let kept: Vec<_> = report
        .metadata
        .iter()
        .map(|(id, metadata)| (id.clone(), Some(metadata)))
        .collect();
    assert_eq!(kept.len(), 2, "the metadata too");
    for (id, metadata) in kept {
        assert_eq!(store.metadata(&id), metadata, "{id}");
    }
    assert_eq!(export::session_count(&store), 14);
}

#[test]
fn an_approved_remote_forward_comes_back_from_an_export_unapproved() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store(dir.path());
    let web = ProfileId::new("web");
    assert!(store.approve_remote_forward(&web, 9000, 8000));
    let report = import(
        &export::csharp(&store, &line, &RdpDefaults::default()),
        None,
    )
    .expect("the importer reads the export");
    let imported = report
        .profiles
        .iter()
        .find(|profile| profile.id == web)
        .expect("the profile");
    assert_eq!(imported.forwards.remote(), Some((9000, 8000)));

    // Into a store of its own, the forward arrives as one nobody allowed.
    let other = tempfile::tempdir().expect("dir");
    let mut elsewhere = ProfileStore::open(other.path().join("profiles.toml")).expect("store");
    elsewhere.merge(report.profiles.clone());
    assert!(!elsewhere.remote_forward_approved(&web, (9000, 8000)));

    // Imported again over the profile, whatever the ports: as the C# marks every imported
    // profile unconfirmed, the approval goes, and a file reusing an id inherits nothing.
    let mut again = imported.clone();
    store.merge_imported([again.clone()]);
    assert!(!store.remote_forward_approved(&web, (9000, 8000)));
    assert!(store.approve_remote_forward(&web, 9000, 8000));
    again.forwards.remote_bind_port = Some(9001);
    store.merge_imported([again]);
    assert!(!store.remote_forward_approved(&web, (9001, 8000)));
    assert!(!store.remote_forward_approved(&web, (9000, 8000)));
}

/// A Windows line as written; a list, which this test does not quote, marked.
fn line(arguments: &LocalArguments) -> String {
    match arguments {
        LocalArguments::WindowsLine(line) => line.clone(),
        LocalArguments::List(words) => format!("quoted:{}", words.join("|")),
    }
}

#[test]
fn listed_arguments_are_written_as_the_given_windows_line() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    store.merge_local([local(LocalArguments::List(vec![
        "/c".to_owned(),
        "echo hi".to_owned(),
    ]))]);
    let report = import(
        &export::csharp(&store, &line, &RdpDefaults::default()),
        None,
    )
    .expect("reads");
    assert_eq!(
        report.local[0].command.arguments,
        LocalArguments::WindowsLine("quoted:/c|echo hi".to_owned())
    );
}

#[test]
fn a_shell_run_as_administrator_is_written_as_the_csharp_external_window_and_read_back() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let mut elevated = local(LocalArguments::WindowsLine("-NoExit".to_owned()));
    elevated.command.run_as_administrator = true;
    store.merge_local([elevated]);
    let text = export::csharp(&store, &line, &RdpDefaults::default());
    let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(document["servers"][0]["elevationMode"], 3, "the C# Runas");
    let report = import(&text, None).expect("reads");
    assert_eq!(report.local, store.local_profiles());

    let mut plain = ProfileStore::open(dir.path().join("plain.toml")).expect("store");
    plain.merge_local([local(LocalArguments::default())]);
    let text = export::csharp(&plain, &line, &RdpDefaults::default());
    let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    assert!(document["servers"][0].get("elevationMode").is_none());
}

#[test]
fn the_document_has_the_csharp_shape_and_no_secret() {
    let dir = tempfile::tempdir().expect("dir");
    let text = export::csharp(&store(dir.path()), &line, &RdpDefaults::default());
    let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(document["schemaVersion"], 2);
    let servers = document["servers"].as_array().expect("servers");
    let by_id = |id: &str| {
        servers
            .iter()
            .find(|server| server["id"] == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    let kinds: Vec<(&str, &str)> = [
        ("web", "SSH"),
        ("files", "SFTP"),
        ("dc", "RDP"),
        ("switch", "Telnet"),
        ("screen", "VNC"),
        ("ftp", "FTP"),
        ("mail", "Citrix"),
        ("tool", "Local"),
        ("ps", "WINRM"),
        ("console", "WEB"),
    ]
    .into();
    for (id, kind) in kinds {
        assert_eq!(by_id(id)["connectionType"], kind, "{id}");
    }
    let dc = by_id("dc");
    assert_eq!(dc["rdpUseGlobalDefaults"], false, "every choice its own");
    assert_eq!(dc["remotePort"], 3390);
    assert_eq!(dc["rdpAudioMode"], 2);
    assert_eq!(dc["rdpAntiIdle"], true);
    assert_eq!(dc["rdpPerformanceFlags"], 0x81);
    assert_eq!(dc["rdpColorDepth"], 16);
    assert_eq!(dc["useDirectConnection"], false);
    assert_eq!(by_id("desk")["useDirectConnection"], true);
    assert_eq!(by_id("desk")["rdpResizeEnableDelayMs"], 5_000);
    assert!(
        dc.get("rdpResizeEnableDelayMs").is_none(),
        "none of its own: the global setting, as the C# null"
    );
    assert_eq!(by_id("screen")["vncUsername"], "viewer");
    assert_eq!(by_id("ps")["winRmIdentityMode"], "Credential");
    assert_eq!(by_id("ps-me")["winRmIdentityMode"], "CurrentUser");
    let mail = by_id("mail");
    assert_eq!(
        mail["citrixStoreFrontUrl"],
        "https://store.lab/Citrix/Store"
    );
    assert_eq!(mail["citrixAppName"], "Outlook");
    assert_eq!(mail["citrixIcaFilePath"], r"C:\apps\mail.ica");
    assert_eq!(mail["citrixSeamlessMode"], false);
    assert_eq!(mail["citrixUseSso"], true);
    assert!(
        mail.get("citrixLaunchCommandLine").is_none(),
        "the Workspace cache launch line is a secret"
    );
    let ping = by_id("ping-core");
    assert_eq!(ping["connectionType"], "TOOL:PING");
    assert_eq!(ping["remoteServer"], "core.lab");
    assert_eq!(ping["remotePort"], 443);
    assert_eq!(by_id("uuid")["connectionType"], "TOOL:UUID");
    assert_eq!(by_id("uuid")["remoteServer"], "");
    assert!(by_id("uuid").get("remotePort").is_none());
    let console = by_id("console");
    assert_eq!(console["remoteServer"], "ilo.lab");
    assert_eq!(console["webPort"], 8443);
    assert_eq!(console["webUseHttp"], true);
    assert_eq!(console["webPath"], "/login.html");
    assert_eq!(console["webUsername"], "admin");
    assert_eq!(console["sshGatewayId"], "edge");
    assert_eq!(by_id("web")["sshLocalForwards"][0], "8080:db.internal:5432");
    assert_eq!(by_id("web")["sshLocalForwards"][2], "not a rule");
    assert!(
        by_id("dc").get("sshLocalForwards").is_none(),
        "written only when there are some"
    );
    assert_eq!(by_id("web")["sshMode"], "External");
    assert_eq!(by_id("web")["sshX11Forwarding"], true);
    assert!(
        by_id("files").get("sshMode").is_none(),
        "embedded, the C# default"
    );
    assert_eq!(by_id("web")["postConnectSteps"][1]["onFailure"], 1);
    assert!(by_id("web").get("postConnectCommand").is_none());
    assert_eq!(document["gateways"][1]["parentGatewayId"], "edge");
    for secret in ["assword", "Encrypted", "passphrase"] {
        let names = servers
            .iter()
            .chain(document["gateways"].as_array().expect("gateways"))
            .flat_map(|entry| entry.as_object().expect("object").keys())
            .filter(|key| key.contains(secret) && *key != "vncAllowNoPassword")
            .collect::<Vec<_>>();
        assert!(names.is_empty(), "{names:?}");
    }
}

#[test]
fn a_csharp_export_of_the_first_format_is_read_too() {
    let report = import(
        r#"[{"id": "web", "remoteServer": "web.lab", "connectionType": "SSH"}]"#,
        None,
    )
    .expect("a bare array of servers");
    assert_eq!(report.profiles.len(), 1);
}

#[test]
fn a_gateway_in_both_the_document_and_the_settings_is_the_documents() {
    let report = import(
        r#"{"servers": [], "gateways": [{"id": "edge", "host": "new.lab"}]}"#,
        Some(r#"{"sshGateways": [{"id": "edge", "host": "old.lab"}, {"id": "other", "host": "o.lab"}]}"#),
    )
    .expect("reads");
    let hosts: Vec<&str> = report.gateways.iter().map(|g| g.host.as_str()).collect();
    assert_eq!(hosts, ["new.lab", "o.lab"]);
}

#[test]
fn the_local_tunnel_port_is_always_written_never_0() {
    let dir = tempfile::tempdir().expect("dir");
    let text = export::csharp(&store(dir.path()), &line, &RdpDefaults::default());
    let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    let servers = document["servers"].as_array().expect("servers");
    let local_port = |id: &str| {
        servers
            .iter()
            .find(|server| server["id"] == id)
            .unwrap_or_else(|| panic!("{id}"))
            .get("localPort")
            .cloned()
    };
    // A port chosen, as it is; the automatic choice, as the C# suggested port of the type,
    // which the C# reads as automatic.
    for (id, port) in [
        ("web", 40022),
        ("files", 2222),
        ("dc", 40389),
        ("ps", 59850),
        ("ps-me", 45985),
    ] {
        assert_eq!(local_port(id), Some(serde_json::json!(port)), "{id}");
    }
    // The protocols no gateway carries have none.
    for id in ["switch", "screen", "ftp", "mail", "tool"] {
        assert_eq!(local_port(id), None, "{id}");
    }
}

#[test]
fn the_far_end_os_is_written_by_name_only_when_declared() {
    let dir = tempfile::tempdir().expect("dir");
    let text = export::csharp(&store(dir.path()), &line, &RdpDefaults::default());
    let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    let servers = document["servers"].as_array().expect("servers");
    let by_id = |id: &str| {
        servers
            .iter()
            .find(|server| server["id"] == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    assert_eq!(by_id("web")["remoteOs"], "Windows");
    assert_eq!(by_id("switch")["remoteOs"], "Linux");
    // Auto is what a C# file that omits the key reads as: nothing is written.
    assert!(by_id("files").get("remoteOs").is_none());
    // RDP and a local shell carry it too, as the C# list is on their General tab.
    assert_eq!(by_id("dc")["remoteOs"], "Linux");
    assert_eq!(by_id("tool")["remoteOs"], "Windows");
    assert_eq!(by_id("screen")["remoteOs"], "Linux");
    assert_eq!(by_id("ftp")["remoteOs"], "Windows");
}

#[test]
fn the_certificate_paths_are_written_under_the_csharp_names_and_left_out_when_not_set() {
    let dir = tempfile::tempdir().expect("dir");
    let text = export::csharp(&store(dir.path()), &line, &RdpDefaults::default());
    let document: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    let web = document["servers"]
        .as_array()
        .expect("servers")
        .iter()
        .find(|server| server["id"] == "web")
        .expect("web");
    assert_eq!(web["sshCertificatePath"], r"D:\certs\web-cert.pub");
    let gateways = document["gateways"].as_array().expect("gateways");
    let by_id = |id: &str| {
        gateways
            .iter()
            .find(|gateway| gateway["id"] == id)
            .expect(id)
    };
    assert_eq!(
        by_id("edge")["sshCertificatePath"],
        r"C:\keys\edge-cert.pub"
    );
    assert!(
        by_id("inner").get("sshCertificatePath").is_none(),
        "a gateway without one writes nothing"
    );
}
