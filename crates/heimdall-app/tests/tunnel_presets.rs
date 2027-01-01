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

//! Saved tunnel presets through the application: saved, started, deleted and imported.

use std::path::Path;

use heimdall_app::tunnel::{TunnelField, TunnelProblem};
use heimdall_app::{
    App, AppConfig, Dialog, Effect, GatewaysMessage, ImportFile, ImportSummary, Message, Notice,
    ProfileImportMessage, SessionsMessage, SystemCredentials, TunnelMessage,
};
use heimdall_core::import::foreign::FileWarning;
use heimdall_core::import::rdp_file::Conflict;
use heimdall_core::profile::{ProfileId, SshGateway};
use heimdall_core::store::ProfileStore;
use heimdall_core::tunnel_preset::{PresetMode, TunnelPreset};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

fn gateway(id: &str) -> SshGateway {
    SshGateway {
        certificate_path: None,
        id: ProfileId::new(id),
        name: "bastion".to_owned(),
        host: "bastion.lab".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

fn config(dir: &Path, legacy: Option<std::path::PathBuf>) -> AppConfig {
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

fn app(dir: &Path) -> App {
    let mut store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    store.merge_gateways([gateway("gw")]);
    store.save().expect("save");
    App::new(config(dir, None))
}

/// Saves a preset for `wiki.lab:443` on port 9443 from the dialog, opening it.
fn save_preset(app: &mut App) -> TunnelPreset {
    app.update(Message::Tunnel(TunnelMessage::New));
    for (field, value) in [
        (TunnelField::RemoteHost, "wiki.lab"),
        (TunnelField::RemotePort, "443"),
        (TunnelField::LocalPort, "9443"),
        (TunnelField::Label, "Wiki"),
    ] {
        app.update(Message::Tunnel(TunnelMessage::Field {
            field,
            value: value.to_owned(),
        }));
    }
    app.update(Message::Tunnel(TunnelMessage::SavePreset(true)));
    app.update(Message::ConfirmDialog);
    app.tunnel_presets()[0].clone()
}

fn start(app: &mut App, id: &ProfileId) -> Vec<Effect> {
    app.update(Message::Tunnel(TunnelMessage::StartPreset(id.clone())))
}

#[test]
fn a_preset_saved_from_the_dialog_starts_in_one_click_and_is_deleted_without_asking() {
    let dir = tempfile::tempdir().expect("dir");
    let mut first = app(dir.path());
    let preset = save_preset(&mut first);
    assert_eq!(preset.name, "Wiki");
    assert_eq!(preset.mode, PresetMode::Local);
    drop(first);

    let mut app = App::new(config(dir.path(), None));
    let effects = start(&mut app, &preset.id);
    let [Effect::OpenTunnel { request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert_eq!(
        (
            request.remote_host.as_str(),
            request.remote_port,
            request.local_port
        ),
        ("wiki.lab", 443, 9443)
    );
    // Its port is taken now: the same words as the dialog's.
    assert!(start(&mut app, &preset.id).is_empty());
    assert_eq!(
        app.notice(),
        Some(&Notice::TunnelPresetRefused(TunnelProblem::LocalPortInUse(
            9443
        )))
    );

    app.update(Message::Tunnel(TunnelMessage::DeletePreset(
        preset.id.clone(),
    )));
    assert!(app.dialog.is_none());
    assert!(app.tunnel_presets().is_empty());
}

#[test]
fn a_gateway_deleted_leaves_its_presets_which_no_longer_start() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let preset = save_preset(&mut app);
    app.update(Message::Gateways(GatewaysMessage::AskDelete(
        ProfileId::new("gw"),
    )));
    assert_eq!(app.presets_using_gateway(&ProfileId::new("gw")), 1);
    app.update(Message::ConfirmDialog);
    assert_eq!(app.tunnel_presets().len(), 1);
    assert!(app.preset_gateway(&preset).is_none());
    assert!(start(&mut app, &preset.id).is_empty());
    assert_eq!(
        app.notice(),
        Some(&Notice::TunnelPresetRefused(TunnelProblem::Gateway))
    );
}

#[test]
fn the_csharp_presets_imported_twice_are_listed_once_and_those_left_out_said() {
    let dir = tempfile::tempdir().expect("dir");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir_all(&legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        r#"{"schemaVersion":1,"servers":[{"id":"w","displayName":"Web","remoteServer":"web.lab",
            "connectionType":"SSH","sshGatewayId":"gw1"}]}"#,
    )
    .expect("servers");
    std::fs::write(
        legacy.join("settings.json"),
        r#"{"sshGateways":[{"id":"gw1","name":"Bastion","host":"bastion.lab","port":22}],
            "savedTunnelPresets":[
            {"id":"p1","name":"Wiki","gatewayId":"GW1","localPort":9443,"remoteHost":"wiki.lab","remotePort":443},
            {"id":"p2","gatewayId":"gw1","mode":"Remote","remoteBindPort":8080}]}"#,
    )
    .expect("settings");
    let mut app = App::new(config(dir.path(), Some(legacy)));
    for _ in 0..2 {
        app.update(Message::ImportLegacy);
        let Some(Dialog::ImportDone(ImportSummary { warnings, .. })) = &app.dialog else {
            panic!("{:?}", app.dialog);
        };
        assert!(warnings.contains(&FileWarning::TunnelPresetsLeftOut { count: 1 }));
        app.update(Message::DismissDialog);
    }
    let [preset] = app.tunnel_presets() else {
        panic!("{:?}", app.tunnel_presets());
    };
    assert_eq!(
        app.preset_gateway(preset)
            .map(|gateway| gateway.name.as_str()),
        Some("Bastion")
    );
}

/// Reads an export holding `servers` and, in its settings, two gateways and a preset
/// through the first, beside one through a gateway nowhere to be found.
fn read_export(app: &mut App, servers: &str, presets: &str) {
    app.update(Message::Sessions(SessionsMessage::FileRead(Ok(
        ImportFile {
            name: "export.json".to_owned(),
            text: format!(r#"{{"schemaVersion":1,"servers":[{servers}]}}"#),
            settings: Some(format!(
                r#"{{"sshGateways":[{{"id":"gw1","name":"Jump","host":"jump.lab","port":22}},
                    {{"id":"gw2","name":"Unused","host":"unused.lab","port":22}}],
                    "savedTunnelPresets":[{presets}]}}"#
            )),
            rename: "{name} (Imported {n})".to_owned(),
        },
    ))));
}

const THROUGH_THE_FILE: &str =
    r#"{"id":"p1","gatewayId":"gw1","localPort":9443,"remoteHost":"wiki.lab","remotePort":443}"#;
const THROUGH_NOTHING: &str =
    r#"{"id":"p2","gatewayId":"gone","localPort":9444,"remoteHost":"git.lab","remotePort":443}"#;

/// What an import that wrote no session brought, and what it says it left out.
fn assert_presets_alone(dir: &Path, app: &App, sessions: usize) {
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert!(
        summary
            .warnings
            .contains(&FileWarning::TunnelPresetsWithoutGateway { count: 1 }),
        "{:?}",
        summary.warnings
    );
    assert!(
        summary
            .warnings
            .contains(&FileWarning::TunnelPresetsImported { count: 1 }),
        "{:?}",
        summary.warnings
    );
    let store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    assert_eq!(store.tunnel_presets().len(), 1);
    assert_eq!(store.ssh_profiles().len(), sessions, "none added");
    let mut names: Vec<&str> = store.gateways().iter().map(|g| g.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["Jump", "bastion"],
        "only the gateway a preset needs"
    );
    assert!(app.preset_gateway(&store.tunnel_presets()[0]).is_some());
}

#[test]
fn presets_come_from_an_export_with_no_session() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read_export(
        &mut app,
        "",
        &format!("{THROUGH_THE_FILE},{THROUGH_NOTHING}"),
    );
    assert_presets_alone(dir.path(), &app, 0);
}

#[test]
fn presets_come_when_every_session_of_the_export_is_skipped() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let server =
        r#"{"id":"w","displayName":"Web","remoteServer":"web.lab","connectionType":"SSH"}"#;
    // Saved first, so that the export's session clashes and is skipped.
    app.update(Message::Sessions(SessionsMessage::FileRead(Ok(
        ImportFile {
            name: "export.json".to_owned(),
            text: format!(r#"{{"schemaVersion":1,"servers":[{server}]}}"#),
            settings: None,
            rename: "{name} (Imported {n})".to_owned(),
        },
    ))));
    app.update(Message::ConfirmDialog);
    app.update(Message::DismissDialog);
    read_export(
        &mut app,
        server,
        &format!("{THROUGH_THE_FILE},{THROUGH_NOTHING}"),
    );
    app.update(Message::ProfileImport(ProfileImportMessage::ChooseAll(
        true,
    )));
    app.update(Message::ProfileImport(ProfileImportMessage::ConflictAll(
        Conflict::Skip,
    )));
    app.update(Message::ConfirmDialog);
    assert_presets_alone(dir.path(), &app, 1);
}

#[test]
fn an_export_whose_presets_have_no_gateway_says_why_nothing_came() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read_export(&mut app, "", THROUGH_NOTHING);
    let Some(Dialog::ImportNothing { warnings, .. }) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(
        warnings.as_slice(),
        [FileWarning::TunnelPresetsWithoutGateway { count: 1 }]
    );
}

#[test]
fn an_import_that_writes_no_session_leaves_the_folders_as_they_are() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    store.merge_gateways([gateway("gw")]);
    store.add_folders(&["Lab".to_owned()]);
    store.save().expect("save");
    let mut app = App::new(config(dir.path(), None));
    app.update(Message::Sessions(SessionsMessage::FileRead(Ok(
        ImportFile {
            name: "export.json".to_owned(),
            text: r#"{"schemaVersion":1,"servers":[]}"#.to_owned(),
            settings: Some(format!(
                r##"{{"sshGateways":[{{"id":"gw1","name":"Jump","host":"jump.lab","port":22}},
                    {{"id":"gw2","name":"Unused","host":"unused.lab","port":22}}],
                    "groupDefaults":{{"Lab":{{"color":"#FF5555","sshGatewayId":"gw2",
                        "sshUsername":"intruder"}}}},
                    "savedTunnelPresets":[{THROUGH_THE_FILE}]}}"##
            )),
            rename: "{name} (Imported {n})".to_owned(),
        },
    ))));
    let store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    assert_eq!(store.tunnel_presets().len(), 1, "{:?}", app.dialog);
    assert_eq!(store.folder_defaults().count(), 0);
    assert_eq!(store.folder_color("Lab"), None);
}

#[test]
fn an_import_bringing_only_a_tool_entry_keeps_the_folder_colours_and_defaults() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let server =
        r#"{"id":"w","displayName":"Web","remoteServer":"web.lab","connectionType":"SSH"}"#;
    let tool = r#"{"id":"t","displayName":"Ping web","group":"Lab","connectionType":"TOOL:PING"}"#;
    let import = |app: &mut App, servers: &str, settings: Option<String>| {
        app.update(Message::Sessions(SessionsMessage::FileRead(Ok(
            ImportFile {
                name: "export.json".to_owned(),
                text: format!(r#"{{"schemaVersion":1,"servers":[{servers}]}}"#),
                settings,
                rename: "{name} (Imported {n})".to_owned(),
            },
        ))));
    };
    import(&mut app, server, None);
    app.update(Message::ConfirmDialog);
    app.update(Message::DismissDialog);
    let settings = r##"{"sshGateways":[{"id":"gw2","name":"Lab gate","host":"gate.lab","port":22}],
        "groupDefaults":{"Lab":{"color":"#EF4444","sshGatewayId":"gw2"}}}"##;
    import(
        &mut app,
        &format!("{server},{tool}"),
        Some(settings.to_owned()),
    );
    app.update(Message::ProfileImport(ProfileImportMessage::ChooseAll(
        true,
    )));
    app.update(Message::ProfileImport(ProfileImportMessage::ConflictAll(
        Conflict::Skip,
    )));
    app.update(Message::ConfirmDialog);
    let store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    assert!(store.folder_color("Lab").is_some(), "{:?}", app.dialog);
    let (_, defaults) = store.folder_defaults().next().expect("defaults");
    let gateway = defaults.gateway.as_ref().expect("gateway");
    assert!(
        store.gateways().iter().any(|known| known.id == *gateway),
        "a default never names a gateway that did not come"
    );
}

#[test]
fn a_tool_entry_brings_the_settings_of_its_own_folders_only() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let server = r#"{"id":"w","displayName":"Web","remoteServer":"web.lab","group":"Other","connectionType":"SSH"}"#;
    let tool =
        r#"{"id":"t","displayName":"Ping web","group":"Lab/Tools","connectionType":"TOOL:PING"}"#;
    let import = |app: &mut App, color: &str, entries: &str| {
        let settings = format!(
            r##"{{"groupDefaults":{{"Lab":{{"color":"{color}","sshKeyPath":"lab.key"}},
                "Lab/Tools":{{"color":"{color}"}},"Other":{{"color":"{color}","sshKeyPath":"other.key"}}}}}}"##
        );
        app.update(Message::Sessions(SessionsMessage::FileRead(Ok(
            ImportFile {
                name: "export.json".to_owned(),
                text: format!(r#"{{"schemaVersion":1,"servers":[{entries}]}}"#),
                settings: Some(settings),
                rename: "{name} (Imported {n})".to_owned(),
            },
        ))));
        app.update(Message::ProfileImport(ProfileImportMessage::ChooseAll(
            true,
        )));
        app.update(Message::ProfileImport(ProfileImportMessage::ConflictAll(
            Conflict::Skip,
        )));
        app.update(Message::ConfirmDialog);
        app.update(Message::DismissDialog);
    };
    let read = || ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    import(&mut app, "#EF4444", server);
    let saved = read().folder_color("Other");
    // The session is there already: only the tool entry comes.
    import(&mut app, "#3B82F6", &format!("{server},{tool}"));
    let store = read();
    assert_eq!(store.tool_profiles().len(), 1);
    assert!(store.folder_color("Lab").is_some());
    assert!(store.folder_color("Lab/Tools").is_some());
    assert_eq!(store.folder_color("Other"), saved);
    // The tool entry is there now: nothing of the file's folders comes again.
    let lab = store.folder_color("Lab");
    import(&mut app, "#22C55E", &format!("{server},{tool}"));
    assert_eq!(read().folder_color("Lab"), lab);
}
