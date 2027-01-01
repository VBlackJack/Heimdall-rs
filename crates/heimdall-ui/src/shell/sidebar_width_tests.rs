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

//! The width the sidebar opens at: wider on a new installation only.

use std::fs;
use std::path::Path;

use heimdall_app::{App, AppConfig};
use heimdall_core::window_state::{self, WindowState};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use iced::Size;

use super::{
    Message, NEW_INSTALL_SIDEBAR_WIDTH, SIDEBAR_WIDTH, Shell, kept_sidebar_width, window_left,
};

/// The width the window kept beside `dir`'s profiles opens its sidebar at.
fn opened(dir: &Path) -> f32 {
    let (_, left) = window_left(&dir.join("profiles.toml"));
    kept_sidebar_width(left.sidebar_width).unwrap_or(SIDEBAR_WIDTH)
}

#[test]
fn a_new_installation_opens_wider_and_stays_so_at_the_next_start() {
    let dir = tempfile::tempdir().expect("dir");
    assert!((opened(dir.path()) - 320.0).abs() < f32::EPSILON);
    // Written at once: the profiles saved since do not make it an earlier installation.
    fs::write(dir.path().join("profiles.toml"), "").expect("profiles");
    assert!((opened(dir.path()) - NEW_INSTALL_SIDEBAR_WIDTH).abs() < f32::EPSILON);
}

#[test]
fn a_saved_width_stays() {
    let dir = tempfile::tempdir().expect("dir");
    let state = WindowState {
        sidebar_width: Some(400.0),
        ..WindowState::default()
    };
    window_state::save(
        &dir.path().join(window_state::WINDOW_STATE_FILE_NAME),
        &state,
    )
    .expect("state");
    assert!((opened(dir.path()) - 400.0).abs() < f32::EPSILON);
}

#[test]
fn an_earlier_installation_without_a_saved_width_keeps_the_earlier_one() {
    for file in [
        "profiles.toml",
        "settings.toml",
        window_state::WINDOW_STATE_FILE_NAME,
    ] {
        let dir = tempfile::tempdir().expect("dir");
        fs::write(dir.path().join(file), "").expect("file");
        assert!((opened(dir.path()) - 250.0).abs() < f32::EPSILON, "{file}");
    }
}

#[test]
fn a_small_window_leaves_the_new_width_as_it_is() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = Shell::with_app(App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    }));
    shell.sidebar_width = NEW_INSTALL_SIDEBAR_WIDTH;
    let _ = shell.update(Message::WindowResized(Size::new(800.0, 600.0)));
    assert!((shell.sidebar_width - NEW_INSTALL_SIDEBAR_WIDTH).abs() < f32::EPSILON);
}
