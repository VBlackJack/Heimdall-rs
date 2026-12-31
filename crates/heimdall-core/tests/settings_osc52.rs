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

//! The OSC 52 clipboard write setting: its file, its export and import, the C# preference.

use heimdall_core::import::csharp_settings::{PreferenceOutcome, preferences};
use heimdall_core::settings::{Sensitivity, Settings};

const KEY: &str = "osc52_write";
const CSHARP_KEY: &str = "TerminalAllowOsc52Clipboard";

fn allowed() -> Settings {
    Settings {
        terminal_osc52_write: true,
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

/// The settings a file holding `text` loads as; `None` when it is refused.
fn loaded(text: &str) -> Option<Settings> {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("settings.toml");
    std::fs::write(&path, text).expect("write");
    Settings::load(&path).ok()
}

#[test]
fn it_is_off_by_default_and_then_not_written() {
    assert!(!Settings::default().terminal_osc52_write);
    let text = saved(&Settings::default());
    assert!(!text.contains(KEY), "{text}");
    assert_eq!(loaded(&saved(&allowed())), Some(allowed()));
    assert_eq!(
        loaded("version = 1\n[terminal]\nosc52_write = \"yes\"\n"),
        None
    );
}

#[test]
fn an_import_turning_it_on_is_shown_first_and_one_turning_it_off_is_not() {
    let changed = |from: &Settings, to: &Settings| {
        let (text, _) = to.export(None, false);
        let read = from.import(&text).expect("read");
        assert_eq!(read.settings.terminal_osc52_write, to.terminal_osc52_write);
        read.changes
            .iter()
            .find(|change| change.key == "terminal.osc52_write")
            .map(|change| change.sensitivity)
    };
    assert_eq!(
        changed(&Settings::default(), &allowed()),
        Some(Some(Sensitivity::WeakensSecurity))
    );
    assert_eq!(changed(&allowed(), &Settings::default()), Some(None));
}

#[test]
fn the_csharp_preference_is_carried_over_when_turned_on() {
    let outcome = |value: &str| {
        let text = format!(
            r#"{{"format": "heimdall-settings", "version": 1, "settings": {{"{CSHARP_KEY}": {value}}}}}"#
        );
        let read = preferences(&text, &Settings::default()).expect("C# settings");
        let row = read.rows.iter().find(|row| row.key == CSHARP_KEY);
        (
            row.map(|row| row.outcome),
            read.settings.terminal_osc52_write,
        )
    };
    assert_eq!(outcome("false"), (None, false), "the C# default");
    assert_eq!(outcome("true"), (Some(PreferenceOutcome::Taken), true));
    assert_eq!(outcome("1"), (Some(PreferenceOutcome::Invalid), false));
}
