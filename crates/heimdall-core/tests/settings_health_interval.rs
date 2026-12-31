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

//! The server health interval setting: its file and the C# preference.

use heimdall_core::import::csharp_settings::{PreferenceOutcome, preferences};
use heimdall_core::settings::Settings;

const KEY: &str = "health_interval";
const CSHARP_KEY: &str = "SshHealthMonitorIntervalSeconds";

/// The text `settings` are saved as, and what it loads as.
fn saved(settings: &Settings) -> (String, Settings) {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("settings.toml");
    settings.save(&path).expect("save");
    (
        std::fs::read_to_string(&path).expect("read"),
        Settings::load(&path).expect("load"),
    )
}

#[test]
fn the_default_is_not_written_and_another_interval_is_kept() {
    assert_eq!(Settings::default().ssh_health_interval, 15);
    let (text, _) = saved(&Settings::default());
    assert!(!text.contains(KEY), "{text}");
    let changed = Settings {
        ssh_health_interval: 60,
        ..Settings::default()
    };
    assert_eq!(saved(&changed).1, changed);
    let outside = Settings {
        ssh_health_interval: 0,
        ..Settings::default()
    };
    assert_eq!(saved(&outside).1.ssh_health_interval, 15);
}

#[test]
fn the_csharp_preference_is_carried_over_within_its_range() {
    let outcome = |value: u32| {
        let text = format!(
            r#"{{"format": "heimdall-settings", "version": 1, "settings": {{"{CSHARP_KEY}": {value}}}}}"#
        );
        let read = preferences(&text, &Settings::default()).expect("C# settings");
        let row = read.rows.iter().find(|row| row.key == CSHARP_KEY);
        (
            row.map(|row| row.outcome),
            read.settings.ssh_health_interval,
        )
    };
    assert_eq!(outcome(15), (None, 15), "the C# default");
    assert_eq!(outcome(5), (Some(PreferenceOutcome::Taken), 5));
    assert_eq!(outcome(300), (Some(PreferenceOutcome::Taken), 300));
    assert_eq!(outcome(4), (Some(PreferenceOutcome::Invalid), 15));
    assert_eq!(outcome(301), (Some(PreferenceOutcome::Invalid), 15));
}
