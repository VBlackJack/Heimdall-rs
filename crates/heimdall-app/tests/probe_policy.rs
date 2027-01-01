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

//! The organisation's policy on the background check of the servers. The application reads
//! no registry for it, the window does at start: the states are set here.

use std::path::Path;

use heimdall_app::probe_policy::{PolicyRead, ProbePolicy};
use heimdall_app::{App, AppConfig, Message, SettingsMessage, SettingsTransferMessage};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::settings::Settings;
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

const BLOCKING: [ProbePolicy; 2] = [ProbePolicy::Forbidden, ProbePolicy::Unreadable];

fn profile(id: &str) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: format!("server {id}"),
        group: None,
        host: format!("{id}.lab"),
        port: 22,
        username: Some("admin".to_owned()),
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
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

fn app(dir: &Path, policy: ProbePolicy) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([profile("web")]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    app.set_probe_policy(policy);
    app
}

#[test]
fn each_answer_of_the_registry_gives_its_policy() {
    for (read, policy) in [
        (PolicyRead::Absent, ProbePolicy::Unrestricted),
        (PolicyRead::Number(1), ProbePolicy::Unrestricted),
        (PolicyRead::Number(0), ProbePolicy::Forbidden),
        (PolicyRead::Number(2), ProbePolicy::Unreadable),
        (
            PolicyRead::Unusable("denied".to_owned()),
            ProbePolicy::Unreadable,
        ),
    ] {
        assert_eq!(ProbePolicy::from_read(&read), policy, "{read:?}");
    }
}

#[test]
fn without_a_restriction_the_setting_decides() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), ProbePolicy::Unrestricted);
    assert!(app.reachability_interval().is_some());
    assert_eq!(app.start_reachability().len(), 1);
}

#[test]
fn a_policy_keeps_the_probes_from_starting_and_from_ticking() {
    for policy in BLOCKING {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = app(dir.path(), policy);
        assert_eq!(app.reachability_interval(), None);
        assert!(app.start_reachability().is_empty());
        assert!(app.update(Message::ReachabilityTick).is_empty());
        assert!(app.settings().reachability.enabled, "{policy:?}");
    }
}

#[test]
fn a_policy_keeps_the_users_choice_through_the_box_a_reset_and_an_import() {
    for policy in BLOCKING {
        for chosen in [true, false] {
            let dir = tempfile::tempdir().expect("dir");
            let mut app = app(dir.path(), ProbePolicy::Unrestricted);
            app.update(Message::Settings(SettingsMessage::Reachability(chosen)));
            app.set_probe_policy(policy);

            app.update(Message::Settings(SettingsMessage::Reachability(!chosen)));
            assert_eq!(app.settings().reachability.enabled, chosen, "the box");

            app.update(Message::Settings(SettingsMessage::ResetAllSettings));
            assert_eq!(app.settings().reachability.enabled, chosen, "a reset");

            let mut elsewhere = Settings {
                ssh_keep_alive_interval: 45,
                ..Settings::default()
            };
            elsewhere.reachability.enabled = !chosen;
            let (text, _) = elsewhere.export(None, false);
            app.update(Message::SettingsTransfer(SettingsTransferMessage::Read(
                Ok(text),
            )));
            app.update(Message::ConfirmDialog);
            assert_eq!(app.settings().ssh_keep_alive_interval, 45, "imported");
            assert_eq!(app.settings().reachability.enabled, chosen, "an import");
        }
    }
}
