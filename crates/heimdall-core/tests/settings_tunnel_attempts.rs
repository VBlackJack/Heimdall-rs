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

//! The tunnel reconnect attempts setting: its file, its export and import, the C#
//! preference.

use heimdall_core::import::csharp_settings::{PreferenceOutcome, preferences};
use heimdall_core::settings::Settings;

const KEY: &str = "tunnel_reconnect_attempts";
const CSHARP_KEY: &str = "TunnelAutoReconnectMaxAttempts";

fn with(attempts: u32) -> Settings {
    Settings {
        tunnel_reconnect_attempts: attempts,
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
fn the_default_is_five_attempts_and_is_not_written() {
    assert_eq!(Settings::default().tunnel_reconnect_attempts, 5);
    let text = saved(&Settings::default());
    assert!(!text.contains(KEY), "{text}");
    assert_eq!(loaded(&text).tunnel_reconnect_attempts, 5);
}

#[test]
fn a_value_in_range_round_trips_and_one_out_of_it_gives_the_default() {
    for attempts in [1, 20] {
        let text = saved(&with(attempts));
        assert!(text.contains(KEY), "{text}");
        assert_eq!(loaded(&text), with(attempts));
    }
    for attempts in [0, 21] {
        assert_eq!(
            loaded(&saved(&with(attempts))).tunnel_reconnect_attempts,
            5,
            "{attempts}"
        );
    }
}

#[test]
fn an_export_carries_the_default_so_its_import_puts_it_back() {
    let (text, _) = Settings::default().export(None, false);
    assert!(text.contains("tunnel_reconnect_attempts = 5"), "{text}");
    let read = with(12).import(&text).expect("read");
    assert_eq!(read.settings.tunnel_reconnect_attempts, 5);
    assert!(read.changes.iter().any(|change| {
        change.key == "ssh.tunnel_reconnect_attempts" && change.sensitivity.is_none()
    }));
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
    assert_eq!(outcome("5", &defaults), None, "the C# default");
    assert_eq!(outcome("12", &defaults), Some(PreferenceOutcome::Taken));
    assert_eq!(read("12", &defaults).settings.tunnel_reconnect_attempts, 12);
    for invalid in ["0", "21", r#""12""#] {
        assert_eq!(
            outcome(invalid, &defaults),
            Some(PreferenceOutcome::Invalid),
            "{invalid}"
        );
    }
    let changed_here = with(3);
    assert_eq!(
        outcome("12", &changed_here),
        Some(PreferenceOutcome::KeptHere)
    );
    assert_eq!(
        read("12", &changed_here).settings.tunnel_reconnect_attempts,
        3
    );
}

/// A negative or a text value fails the whole file, as for the other numbers of it.
#[test]
fn a_negative_or_a_text_value_fails_the_file() {
    let read = |value: &str| {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("settings.toml");
        let text = format!("version = 1\n[ssh]\n{value}\n");
        std::fs::write(&path, text).expect("write");
        Settings::load(&path)
    };
    assert!(read("tunnel_reconnect_attempts = 7").is_ok());
    for value in ["-1", r#""7""#] {
        assert!(
            read(&format!("tunnel_reconnect_attempts = {value}")).is_err(),
            "{value}"
        );
    }
}
