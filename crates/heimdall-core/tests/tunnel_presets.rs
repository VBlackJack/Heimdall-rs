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

//! Saved tunnel presets: the store's section, and what a C# import brings.

use heimdall_core::import::csharp::{ImportReport, import};
use heimdall_core::import::gateways::reconcile;
use heimdall_core::profile::ProfileId;
use heimdall_core::store::ProfileStore;
use heimdall_core::tunnel_preset::{PresetMode, TunnelPreset};

const SERVERS: &str = r#"{"schemaVersion": 1, "servers": [
    {"id":"w","displayName":"Web","remoteServer":"web.lab","connectionType":"SSH","sshGatewayId":"gw1"}]}"#;

/// A local preset naming its gateway in another case, a SOCKS one, a reverse one and one
/// without its host.
const SETTINGS: &str = r#"{
    "sshGateways": [{"id":"gw1","name":"Bastion","host":"bastion.lab","port":22}],
    "savedTunnelPresets": [
        {"id":"p1","name":"Wiki","gatewayId":"GW1","mode":"Local","localPort":9443,
         "remoteHost":" wiki.lab ","remotePort":443,"autoReconnect":true},
        {"id":"p2","gatewayId":"gw1","mode":"DynamicSocks5","localPort":1080},
        {"id":"p3","gatewayId":"gw1","mode":"Remote","remoteBindPort":8080,"remoteLocalPort":80},
        {"id":"p4","gatewayId":"gw1","mode":"Local","localPort":9000,"remotePort":80}
    ]
}"#;

fn preset(id: &str, gateway: &str, mode: PresetMode) -> TunnelPreset {
    TunnelPreset {
        id: ProfileId::new(id),
        name: "Wiki".to_owned(),
        gateway: ProfileId::new(gateway),
        mode,
        local_port: 9443,
        remote_host: "wiki.lab".to_owned(),
        remote_port: 443,
        auto_reconnect: true,
    }
}

fn read() -> ImportReport {
    import(SERVERS, Some(SETTINGS)).expect("valid JSON")
}

#[test]
fn presets_are_written_and_read_back_and_an_old_file_has_none() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&path).expect("store");
    store.save().expect("save");
    assert!(
        !std::fs::read_to_string(&path)
            .expect("file")
            .contains("tunnel_preset"),
        "nothing written while there is none"
    );
    assert!(
        ProfileStore::open(&path)
            .expect("store")
            .tunnel_presets()
            .is_empty()
    );

    let kept = [
        preset("a", "gw", PresetMode::Local),
        preset("b", "gw", PresetMode::Remote),
    ];
    store.merge_tunnel_presets(kept.clone());
    store.save().expect("save");
    let read = ProfileStore::open(&path).expect("store");
    assert_eq!(read.tunnel_presets(), kept);
    assert!(!format!("{:?}", read.tunnel_presets()).contains("wiki"));
}

#[test]
fn the_csharp_presets_are_read_and_the_reverse_and_incomplete_ones_counted() {
    let report = read();
    assert_eq!(report.tunnel_presets_left_out, 2);
    let [wiki, proxy] = report.tunnel_presets.as_slice() else {
        panic!("{:?}", report.tunnel_presets);
    };
    assert_eq!(
        (
            wiki.name.as_str(),
            wiki.remote_host.as_str(),
            wiki.remote_port
        ),
        ("Wiki", "wiki.lab", 443)
    );
    assert!(wiki.auto_reconnect);
    assert_eq!((proxy.mode, proxy.local_port), (PresetMode::Socks, 1080));
}

#[test]
fn a_preset_follows_its_gateway_whatever_the_case_and_when_it_is_renamed() {
    let mut report = read();
    let mut next = 0;
    let mut fresh = || {
        next += 1;
        ProfileId::new(format!("new{next}"))
    };
    reconcile(&mut report, &[], &mut fresh);
    assert_eq!(report.tunnel_presets[0].gateway, report.gateways[0].id);

    // Saved under another identifier already: the preset goes through that one.
    let mut saved = read().gateways.remove(0);
    saved.id = ProfileId::new("mine");
    let mut report = read();
    reconcile(&mut report, &[saved], &mut fresh);
    assert!(report.gateways.is_empty());
    assert!(
        report
            .tunnel_presets
            .iter()
            .all(|preset| preset.gateway.as_str() == "mine")
    );
}
