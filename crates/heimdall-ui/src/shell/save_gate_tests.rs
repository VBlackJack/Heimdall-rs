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

//! What a save dialog answered behind the lock says, once unlocked.

use std::sync::Arc;

use heimdall_app::{App, AppConfig, Effect, Message as AppMessage, Notice, open_vault};
use heimdall_ssh::{AgentSource, Secret};
use heimdall_term::GridSize;

use super::{Message, Shell};
use crate::file_dialog::SaveGate;

const MASTER: &str = "correct horse battery staple";

async fn submit_master(shell: &mut Shell, create: bool) {
    let effects = shell.app.update(AppMessage::SubmitVault {
        password: Secret::new(MASTER.to_owned()),
        new: None,
        confirm: create.then(|| Secret::new(MASTER.to_owned())),
    });
    let Ok(
        [
            Effect::OpenVault {
                path,
                password,
                job,
                ticket,
            },
        ],
    ) = <[Effect; 1]>::try_from(effects)
    else {
        panic!("expected OpenVault");
    };
    let result = open_vault(path, password, job).await;
    let _ = shell.update(Message::App(AppMessage::VaultOpened(ticket, result)));
}

#[tokio::test]
async fn a_save_dropped_by_the_lock_is_said_after_the_unlock() {
    let dir = tempfile::tempdir().expect("dir");
    let core = App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    let mut shell = Shell::with_app(core);
    let gate = Arc::new(SaveGate::default());
    shell.save_gate = Arc::clone(&gate);
    shell.app.update(AppMessage::ShowVault);
    submit_master(&mut shell, true).await;

    let _ = shell.update(Message::App(AppMessage::LockVault));
    assert!(shell.app().is_locked());
    let path = dir.path().join("saved.txt");
    let picked = Arc::clone(&gate).pass(Box::pin(async move { Ok(Some(path)) }));
    assert_eq!(picked.await, Ok(None));
    assert_ne!(shell.app().notice(), Some(&Notice::SaveDroppedByLock));

    submit_master(&mut shell, false).await;
    assert!(!shell.app().is_locked());
    assert_eq!(shell.app().notice(), Some(&Notice::SaveDroppedByLock));
}
