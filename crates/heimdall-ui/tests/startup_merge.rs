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

//! What the window starts with includes the copy of the user's revocations, which the SSH
//! connections wait for. The tasks are held, never run: nothing reads the real `~/.ssh`.
//!
//! Not in a test build: before its scratch folder is set it knows no home folder, so there is
//! no file to merge.
#![cfg(not(feature = "test-data-dir"))]

use heimdall_app::{App, AppConfig, SystemCredentials};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::shell::Shell;

#[test]
fn starting_the_window_closes_the_gate_the_connections_wait_at_until_the_merge_task_is_gone() {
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
    assert!(!shell.app().connections_wait_for_startup(), "not started");
    let tasks = shell.start_tasks();
    assert!(
        shell.app().connections_wait_for_startup(),
        "the start asked for the merge"
    );
    // A task dropped unrun opens the gate: nothing waits for ever.
    drop(tasks);
    assert!(!shell.app().connections_wait_for_startup());
}
