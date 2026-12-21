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

//! What the servers of a trust rule read as, and what the import preview says of an authority.

mod common;

use heimdall_app::{
    App, AppConfig, Dialog, HostKeysMessage, Message, SettingsMessage, SystemCredentials,
    TrustedKeysMessage,
};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::hostkeys_view::preview;
use heimdall_ui::trusted_keys_view::servers_text;
use iced::{Settings, Size};

#[test]
fn the_servers_of_a_rule_are_whole_and_a_hidden_name_is_said_hidden() {
    let long = format!("{}.corp,*", "a".repeat(300));
    assert_eq!(servers_text(&long), long);
    assert_eq!(servers_text("*"), "every server (*)");
    assert_eq!(
        servers_text("|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY="),
        "one server, its name is hidden in the file"
    );
    assert_eq!(servers_text("w\u{0435}b"), "w\\u{0435}b");
}

#[test]
fn the_preview_warns_on_a_broad_authority_and_its_button_names_the_act() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../heimdall-ssh/tests/fixtures/hostkeys/host-ed25519.pub"),
    )
    .expect("fixture");
    let key = text
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: SystemCredentials::memory(),
    });
    for message in [
        HostKeysMessage::Read(Ok(format!("@cert-authority *.corp,* {key}\n"))),
        HostKeysMessage::ChooseRule(0),
    ] {
        app.update(Message::Settings(SettingsMessage::TrustedKeys(
            TrustedKeysMessage::Import(message),
        )));
    }
    let Some(Dialog::HostKeysPreview(shown)) = &app.dialog else {
        panic!("not the preview: {:?}", app.dialog);
    };
    let mut ui = common::simulator(
        Settings::default(),
        Size::new(800.0, 600.0),
        preview(shown, 600.0),
    );
    for said in [
        "Certificate authority for *.corp,*",
        "This covers every server you connect to. Whoever holds this key can pose as any of them.",
        "Import and trust 1 authority",
    ] {
        ui.find(said).expect(said);
    }
}
