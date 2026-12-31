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
    App, AppConfig, Dialog, Effect, GatewaysMessage, ImportSummary, Message, Notice,
    SystemCredentials, TunnelMessage,
};
use heimdall_core::import::foreign::FileWarning;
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
