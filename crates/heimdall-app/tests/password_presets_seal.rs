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

//! The Password Generator's presets file follows the master password: sealed with the
//! vault's key once one is set, plain JSON again once it is removed, and readable across a
//! change of password, as the C# store's forward and reverse passes keep it.

use std::path::Path;

use heimdall_app::{
    App, AppConfig, Effect, Message, OpenedVault, SystemCredentials, VaultProblem, VaultStatus,
    VaultTicket, open_vault,
};
use heimdall_core::tools::password_presets::{
    self, PasswordGeneratorStore, PasswordPreset, PresetsLoad, PresetsSeal,
};
use heimdall_ssh::{AgentSource, Secret};
use heimdall_term::GridSize;

const MASTER: &str = "correct horse battery staple";
const NEW_MASTER: &str = "another horse battery staple";

fn app(dir: &Path) -> App {
    App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    })
}

fn store() -> PasswordGeneratorStore {
    PasswordGeneratorStore {
        presets: vec![PasswordPreset {
            name: "Mine".to_owned(),
            ..PasswordPreset::default()
        }],
        ..PasswordGeneratorStore::default()
    }
}

async fn run(app: &mut App, effects: Vec<Effect>) {
    let (ticket, result): (VaultTicket, Result<OpenedVault, VaultProblem>) =
        match <[Effect; 1]>::try_from(effects) {
            Ok(
                [
                    Effect::OpenVault {
                        path,
                        password,
                        job,
                        ticket,
                    },
                ],
            ) => (ticket, open_vault(path, password, job).await),
            other => panic!("expected OpenVault, got {other:?}"),
        };
    app.update(Message::VaultOpened(ticket, result));
}

async fn unlock(app: &mut App, master: &str) {
    let create = app.vault_status() == VaultStatus::Missing;
    app.update(Message::ShowVault);
    let effects = app.update(Message::SubmitVault {
        password: Secret::new(master.to_owned()),
        new: None,
        confirm: create.then(|| Secret::new(master.to_owned())),
    });
    run(app, effects).await;
}

#[tokio::test]
async fn the_presets_follow_the_master_password_from_plain_to_sealed_and_back() {
    let dir = tempfile::tempdir().expect("dir");
    let path = password_presets::presets_path(&dir.path().join("profiles.toml"));
    password_presets::save(&path, &store()).expect("saved plain");
    let mut app = app(dir.path());

    // Setting a master password seals the file at once.
    unlock(&mut app, MASTER).await;
    assert_eq!(app.vault_status(), VaultStatus::Open);
    let bytes = std::fs::read(&path).expect("read");
    assert!(bytes.starts_with(b"HRP1"), "sealed, not plain JSON");
    assert_eq!(
        password_presets::load_with(&path, &app.presets_seal()),
        PresetsLoad::Loaded(store())
    );
    assert_eq!(password_presets::load(&path), PresetsLoad::Unreadable);

    // A change of password leaves it readable: the data key does not change.
    app.update(Message::ChangeMasterPassword);
    let effects = app.update(Message::SubmitVault {
        password: Secret::new(MASTER.to_owned()),
        new: Some(Secret::new(NEW_MASTER.to_owned())),
        confirm: Some(Secret::new(NEW_MASTER.to_owned())),
    });
    run(&mut app, effects).await;
    assert_eq!(
        password_presets::load_with(&path, &app.presets_seal()),
        PresetsLoad::Loaded(store())
    );

    // Locked, the file is neither read nor written.
    app.update(Message::LockVault);
    assert_eq!(
        password_presets::load_with(&path, &app.presets_seal()),
        PresetsLoad::Unreadable
    );
    assert_eq!(std::fs::read(&path).expect("read"), bytes, "untouched");
    unlock(&mut app, NEW_MASTER).await;

    // Removing the master password writes it back as plain JSON.
    app.update(Message::DisableMasterPassword);
    let effects = app.update(Message::SubmitVault {
        password: Secret::new(NEW_MASTER.to_owned()),
        new: None,
        confirm: None,
    });
    run(&mut app, effects).await;
    assert_eq!(app.vault_status(), VaultStatus::Missing);
    assert!(std::fs::read(&path).expect("read").starts_with(b"{"));
    assert_eq!(password_presets::load(&path), PresetsLoad::Loaded(store()));
}

#[tokio::test]
async fn a_presets_file_the_vault_cannot_open_is_moved_aside_when_it_is_removed() {
    let dir = tempfile::tempdir().expect("dir");
    let path = password_presets::presets_path(&dir.path().join("profiles.toml"));
    let mut app = app(dir.path());
    unlock(&mut app, MASTER).await;
    // Sealed by another vault: it does not open with this one's key.
    let foreign = [9_u8; 32];
    password_presets::save_with(&path, &store(), &PresetsSeal::from_data_key(&foreign))
        .expect("saved");
    let bytes = std::fs::read(&path).expect("read");
    assert_eq!(
        password_presets::load_with(&path, &app.presets_seal()),
        PresetsLoad::Unreadable
    );

    app.update(Message::DisableMasterPassword);
    let effects = app.update(Message::SubmitVault {
        password: Secret::new(MASTER.to_owned()),
        new: None,
        confirm: None,
    });
    run(&mut app, effects).await;
    assert_eq!(
        app.vault_status(),
        VaultStatus::Missing,
        "the removal is not blocked"
    );
    assert_eq!(
        password_presets::load(&path),
        PresetsLoad::Missing,
        "presets work again"
    );
    let aside = path.with_file_name("password-presets.json.unreadable");
    assert_eq!(std::fs::read(aside).expect("kept"), bytes);
}
