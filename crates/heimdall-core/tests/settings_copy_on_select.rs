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

//! The copy-on-select setting of the terminals: its file and its export.

use heimdall_core::settings::Settings;

const KEY: &str = "copy_on_select";

fn off() -> Settings {
    Settings {
        terminal_copy_on_select: false,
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
    Settings::load(&path).expect("loaded")
}

#[test]
fn it_is_on_by_default_and_then_not_written() {
    assert!(Settings::default().terminal_copy_on_select);
    let text = saved(&Settings::default());
    assert!(!text.contains(KEY), "{text}");
    assert_eq!(loaded(&saved(&off())), off());
}

#[test]
fn a_file_written_before_it_copies_on_select() {
    assert!(loaded("version = 1\n[terminal]\n").terminal_copy_on_select);
}

#[test]
fn an_import_puts_the_default_back() {
    let (text, _) = Settings::default().export(None, false);
    let read = off().import(&text).expect("read");
    assert!(read.settings.terminal_copy_on_select);
}
