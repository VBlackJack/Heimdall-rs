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

//! The terminals' scrollback setting: its file, its export and import, the C# preference.

use heimdall_core::import::csharp_settings::{PreferenceOutcome, preferences};
use heimdall_core::settings::Settings;

const KEY: &str = "scrollback_lines";
const CSHARP_KEY: &str = "TerminalScrollbackLines";

fn with(lines: u32) -> Settings {
    Settings {
        terminal_scrollback_lines: lines,
        ..Settings::default()
    }
}

/// The text `settings` are saved as.
fn saved(settings: &Settings) -> String {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("settings.toml");
    settings.save(&path).expect("save");
    std::fs::read_to_string(path).expect("read")
}

/// The settings a file holding `text` loads as.
fn loaded(text: &str) -> Settings {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("settings.toml");
    std::fs::write(&path, text).expect("write");
    Settings::load(&path).expect("load")
}

#[test]
fn the_default_is_ten_thousand_lines_and_is_not_written() {
    assert_eq!(Settings::default().terminal_scrollback_lines, 10_000);
    let text = saved(&Settings::default());
    assert!(!text.contains(KEY), "{text}");
    assert_eq!(loaded(&text).terminal_scrollback_lines, 10_000);
}

#[test]
fn a_value_in_range_round_trips_and_one_out_of_it_gives_the_default() {
    for lines in [1_000, 100_000] {
        let text = saved(&with(lines));
        assert!(text.contains(KEY), "{text}");
        assert_eq!(loaded(&text), with(lines));
    }
    for lines in [999, 100_001] {
        assert_eq!(
            loaded(&saved(&with(lines))).terminal_scrollback_lines,
            10_000,
            "{lines}"
        );
    }
}

#[test]
fn an_export_carries_the_default_so_its_import_puts_it_back() {
    let (text, _) = Settings::default().export(None, false);
    assert!(text.contains("scrollback_lines = 10000"), "{text}");
    let read = with(50_000).import(&text).expect("read");
    assert_eq!(read.settings.terminal_scrollback_lines, 10_000);
    assert!(
        read.changes
            .iter()
            .any(|change| change.key == "terminal.scrollback_lines" && change.sensitivity.is_none())
    );
}

#[test]
fn the_csharp_preference_is_carried_over_when_changed_and_valid() {
    let read = |value: &str, here: &Settings| {
        let text = format!(
            r#"{{"format": "heimdall-settings", "version": 1, "settings": {{"{CSHARP_KEY}": {value}}}}}"#
        );
        preferences(&text, here).expect("C# settings")
    };
    let outcome = |value: &str, here: &Settings| {
        read(value, here)
            .rows
            .iter()
            .find(|row| row.key == CSHARP_KEY)
            .map(|row| row.outcome)
    };
    let defaults = Settings::default();
    assert_eq!(outcome("10000", &defaults), None, "the C# default");
    assert_eq!(outcome("20000", &defaults), Some(PreferenceOutcome::Taken));
    assert_eq!(
        read("20000", &defaults).settings.terminal_scrollback_lines,
        20_000
    );
    for invalid in ["999", "100001", r#""20000""#] {
        assert_eq!(
            outcome(invalid, &defaults),
            Some(PreferenceOutcome::Invalid),
            "{invalid}"
        );
    }
    let changed_here = with(5_000);
    assert_eq!(
        outcome("20000", &changed_here),
        Some(PreferenceOutcome::KeptHere)
    );
    assert_eq!(
        read("20000", &changed_here)
            .settings
            .terminal_scrollback_lines,
        5_000
    );
}

/// A negative or a text value fails the whole file, as for the other numbers of it.
#[test]
fn a_negative_or_a_text_value_fails_the_file() {
    let read = |value: &str| {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("settings.toml");
        let text = format!("version = 1\n[terminal]\n{value}\n");
        std::fs::write(&path, text).expect("write");
        Settings::load(&path)
    };
    assert!(read("scrollback_lines = 2000").is_ok());
    for value in ["-1", r#""7""#] {
        assert!(
            read(&format!("scrollback_lines = {value}")).is_err(),
            "{value}"
        );
    }
}

/// A file at the defaults is, byte for byte, the one it was before the settings changed and
/// went back.
#[test]
fn a_file_back_at_the_defaults_holds_the_same_bytes() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("settings.toml");
    Settings::default().save(&path).expect("save");
    let before = std::fs::read(&path).expect("read");

    let mut settings = Settings::load(&path).expect("load");
    settings.save(&path).expect("save");
    assert_eq!(std::fs::read(&path).expect("read"), before);

    settings.terminal_scrollback_lines = 20_000;
    settings.tunnel_reconnect_attempts = 7;
    settings.save(&path).expect("save");
    assert_ne!(std::fs::read(&path).expect("read"), before);

    let mut settings = Settings::load(&path).expect("load");
    settings.terminal_scrollback_lines = 10_000;
    settings.tunnel_reconnect_attempts = 5;
    settings.save(&path).expect("save");
    assert_eq!(std::fs::read(&path).expect("read"), before);
}
