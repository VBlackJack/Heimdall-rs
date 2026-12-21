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

//! The terminal highlight settings, from the Settings page: refused when a rule cannot be
//! kept, saved beside the profiles otherwise.

use std::path::Path;

use heimdall_app::{App, AppConfig, Message, SettingsMessage};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::settings::{SETTINGS_FILE_NAME, Settings};
use heimdall_core::store::ProfileStore;
use heimdall_core::terminal_highlight::{
    HighlightColor, MAX_PATTERN_LENGTH, MAX_RULE_COUNT, TerminalHighlightRule, default_rules,
};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([SshProfile {
        certificate_path: None,
        id: ProfileId::new("web"),
        name: "web".to_owned(),
        group: None,
        host: "web.lab".to_owned(),
        port: 22,
        username: None,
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
    }]);
    store.save().expect("save");
    App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    })
}

fn rule(pattern: &str) -> TerminalHighlightRule {
    TerminalHighlightRule::new("  rule  ", pattern, HighlightColor::Blue)
}

#[test]
fn highlights_are_off_with_the_built_in_rules_and_the_choice_is_kept() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert!(!app.settings().terminal_highlights);
    assert_eq!(app.settings().terminal_highlight_rules, default_rules());
    app.update(Message::Settings(SettingsMessage::TerminalHighlights(true)));
    assert!(app.settings().terminal_highlights);
    let saved = Settings::load(&dir.path().join(SETTINGS_FILE_NAME)).expect("saved");
    assert!(saved.terminal_highlights);
}

#[test]
fn rules_are_saved_trimmed_and_in_order() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let rules = vec![rule("  b  "), rule("a")];
    app.update(Message::Settings(SettingsMessage::TerminalHighlightRules(
        rules,
    )));
    let kept = &app.settings().terminal_highlight_rules;
    assert_eq!(kept[0].pattern, "b");
    assert_eq!(kept[0].name, "rule");
    assert_eq!(kept[1].pattern, "a");
    let saved = Settings::load(&dir.path().join(SETTINGS_FILE_NAME)).expect("saved");
    assert_eq!(&saved.terminal_highlight_rules, kept);
    // The user's choice of none is kept too.
    app.update(Message::Settings(SettingsMessage::TerminalHighlightRules(
        Vec::new(),
    )));
    assert!(app.settings().terminal_highlight_rules.is_empty());
}

#[test]
fn a_list_with_a_refused_pattern_or_too_many_rules_is_not_kept() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let before = app.settings().terminal_highlight_rules.clone();
    for bad in [
        vec![rule("ok"), rule("[unterminated")],
        vec![rule("")],
        vec![rule(&"a".repeat(MAX_PATTERN_LENGTH + 1))],
        (0..=MAX_RULE_COUNT)
            .map(|n| rule(&format!("w{n}")))
            .collect(),
    ] {
        app.update(Message::Settings(SettingsMessage::TerminalHighlightRules(
            bad,
        )));
        assert_eq!(app.settings().terminal_highlight_rules, before);
    }
}
