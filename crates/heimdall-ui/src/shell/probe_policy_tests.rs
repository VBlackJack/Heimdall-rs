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

//! The background check's box under the organisation's policy.

use heimdall_app::probe_policy::ProbePolicy;
use heimdall_app::{App, AppConfig};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

use super::Shell;
use crate::settings_rows::SettingRow;

#[test]
fn the_box_cannot_be_ticked_under_a_policy() {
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
    for (policy, available) in [
        (ProbePolicy::Unrestricted, true),
        (ProbePolicy::Forbidden, false),
        (ProbePolicy::Unreadable, false),
    ] {
        shell.app.set_probe_policy(policy);
        assert_eq!(
            shell.row_available(SettingRow::Reachability),
            available,
            "{policy:?}"
        );
    }
}
