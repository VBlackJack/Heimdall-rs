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

//! The global SSH crypto policy on the Settings page: found by its choices, marked when it is
//! not the default, reset by its own row, and said to be kept by "Reset defaults".

mod common;

use heimdall_app::{App, AppConfig, Message as AppMessage, SettingsMessage, SystemCredentials};
use heimdall_core::settings::Language;
use heimdall_core::ssh_policy::CryptoPolicy;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::settings_rows::SettingRow;
use heimdall_ui::shell::{Message, Shell};
use heimdall_ui::terminal_view::FONTS;
use iced::{Settings, Size};

const KEPT: &str = "The SSH cryptographic policy is kept.";

fn asks_with_the_kept_line(shell: &mut Shell) -> bool {
    let _ = shell.update(Message::App(AppMessage::Settings(
        SettingsMessage::ResetAllSettings,
    )));
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    let mut ui = common::simulator(settings, Size::new(1100.0, 900.0), shell.view());
    let body = format!(
        "{}\n\n{KEPT}",
        "Restore every Settings tab to factory defaults? Text typed and not applied yet is \
         discarded. On the Security tab this turns off the external credential provider, the \
         Credential Guard requirement and the Windows Hello requirement on connect, and resets \
         the Windows Hello grace period, the auto-lock delay and disconnect on lock. Your \
         language, theme, sessions, SSH gateways, master password, PIN and Windows Hello \
         enrolment are kept. The change is saved at once."
    );
    let found = ui.find(body.as_str()).is_ok();
    drop(ui);
    let _ = shell.update(Message::App(AppMessage::DismissDialog));
    found
}

#[test]
fn the_global_policy_is_found_marked_and_said_to_be_kept() {
    heimdall_ui::i18n::apply(Some(Language::English));
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = Shell::with_app(App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: SystemCredentials::memory(),
    }));
    assert!(
        shell
            .settings_found("SecNumCloud")
            .contains(&SettingRow::SshCryptoPolicy)
    );
    assert!(
        !shell
            .settings_found("modified")
            .contains(&SettingRow::SshCryptoPolicy)
    );
    assert!(!asks_with_the_kept_line(&mut shell));

    let _ = shell.update(Message::App(AppMessage::Settings(
        SettingsMessage::SshCryptoPolicy(CryptoPolicy::StrictModern),
    )));
    assert!(
        shell
            .settings_found("modified")
            .contains(&SettingRow::SshCryptoPolicy)
    );
    assert!(asks_with_the_kept_line(&mut shell));

    let _ = shell.update(Message::ResetSetting(SettingRow::SshCryptoPolicy));
    assert!(
        !shell
            .settings_found("modified")
            .contains(&SettingRow::SshCryptoPolicy)
    );
}
