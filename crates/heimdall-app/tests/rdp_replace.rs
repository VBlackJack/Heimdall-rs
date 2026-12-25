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

//! **Replace** from an `.rdp` file on a session that followed the application defaults, or
//! that the file points at another server.

use std::path::{Path, PathBuf};

use heimdall_app::{
    AddressChange, App, AppConfig, Dialog, Effect, Message, MovedProfile, RdpMessage, RdpNames,
    RdpOutcome, RdpPreview, SavedPasswordFate, SettingsMessage, SystemCredentials,
};
use heimdall_core::credentials::{
    CredentialProtocol, Endpoint, SavedPassword, decode, encode, password_entry,
};
use heimdall_core::import::rdp_file::{self, Conflict, Patch};
use heimdall_core::profile::{AudioPlayback, ColorDepth, ProfileId, RdpProfile};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

const DESK_ID: &str = "desk-id";

fn app_over(dir: &Path, system: &SystemCredentials) -> App {
    App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: system.clone(),
    })
}

/// The app on a store holding one RDP session named "desk", at `h.lab` with the account
/// `LAB\ops`, as `change` makes it.
fn app_with_desk(
    dir: &Path,
    system: &SystemCredentials,
    change: impl FnOnce(&mut RdpProfile),
) -> App {
    let mut saved =
        heimdall_core::store::ProfileStore::open(dir.join("profiles.toml")).expect("store");
    let mut desk = Patch::of(&rdp_file::parse(
        "full address:s:h.lab\nusername:s:ops\ndomain:s:LAB\n",
    ))
    .expect("patch")
    .new_profile(ProfileId::new(DESK_ID), "desk".to_owned());
    change(&mut desk);
    saved.merge_rdp([desk]);
    saved.save().expect("save");
    app_over(dir, system)
}

/// Reads `files`, each written onto the session it is named like.
fn read_to_replace(app: &mut App, files: &[(&str, &str)]) {
    app.update(Message::Rdp(RdpMessage::Read {
        files: files
            .iter()
            .map(|(path, text)| (PathBuf::from(path), Ok((*text).to_owned())))
            .collect(),
        names: RdpNames {
            rename: "{name} (Imported {n})".to_owned(),
            fallback: "Imported RDP".to_owned(),
        },
    }));
    app.update(Message::Rdp(RdpMessage::ConflictAll(Conflict::Replace)));
}

fn preview(app: &App) -> &RdpPreview {
    match &app.dialog {
        Some(Dialog::RdpPreview(preview)) => preview,
        other => panic!("{other:?}"),
    }
}

fn confirm(app: &mut App) -> RdpOutcome {
    app.update(Message::ConfirmDialog);
    match &app.dialog {
        Some(Dialog::RdpDone(done)) => done.clone(),
        other => panic!("{other:?}"),
    }
}

fn save_password(system: &SystemCredentials) {
    let SystemCredentials::Memory(entries) = system else {
        unreachable!()
    };
    entries.lock().expect("entries").insert(
        password_entry(&ProfileId::new(DESK_ID)),
        zeroize::Zeroizing::new(b"saved".to_vec()),
    );
}

fn has_password(system: &SystemCredentials) -> bool {
    let SystemCredentials::Memory(entries) = system else {
        unreachable!()
    };
    entries
        .lock()
        .expect("entries")
        .contains_key(&password_entry(&ProfileId::new(DESK_ID)))
}

/// Values of its own a session never used while it followed the defaults: all the opposite of
/// [`follow_closed_defaults`].
fn unused_open_values(desk: &mut RdpProfile) {
    desk.follow_defaults = true;
    desk.redirect_clipboard = true;
    desk.redirect_drives = true;
    desk.extras.redirect_printers = true;
    desk.extras.redirect_smart_cards = true;
    desk.extras.microphone = true;
    desk.options.audio = AudioPlayback::Local;
    desk.options.color_depth = ColorDepth::Bpp16;
    desk.options.dynamic_resolution = true;
}

fn follow_closed_defaults(app: &mut App) {
    let mut defaults = app.settings().rdp_defaults;
    defaults.redirect_clipboard = false;
    defaults.redirect_drives = false;
    defaults.redirect_printers = false;
    defaults.redirect_smart_cards = false;
    defaults.microphone = false;
    defaults.audio = AudioPlayback::OnServer;
    defaults.color_depth = ColorDepth::Bpp24;
    defaults.dynamic_resolution = false;
    defaults.compression = false;
    app.update(Message::Settings(SettingsMessage::RdpDefaults(defaults)));
}

#[test]
fn a_session_that_followed_the_defaults_keeps_what_it_used_where_the_file_says_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), &SystemCredentials::memory(), unused_open_values);
    follow_closed_defaults(&mut app);
    read_to_replace(
        &mut app,
        &[("a/desk.rdp", "full address:s:h.lab\ncompression:i:1\n")],
    );
    let done = confirm(&mut app);

    assert_eq!(done.reset, [], "the file turned nothing on");
    let desk = &app.rdp_profiles()[0];
    assert!(!desk.follow_defaults, "the file has a setting of its own");
    assert!(desk.extras.compression, "the file's");
    assert!(!desk.redirect_clipboard && !desk.redirect_drives);
    assert!(!desk.extras.redirect_printers && !desk.extras.redirect_smart_cards);
    assert!(!desk.extras.microphone);
    assert_eq!(desk.options.audio, AudioPlayback::OnServer);
    assert_eq!(desk.options.color_depth, ColorDepth::Bpp24);
    assert!(!desk.options.dynamic_resolution);
}

#[test]
fn a_second_file_on_the_same_session_keeps_what_the_first_one_wrote() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), &SystemCredentials::memory(), unused_open_values);
    follow_closed_defaults(&mut app);
    read_to_replace(
        &mut app,
        &[
            ("a/desk.rdp", "full address:s:h.lab\nredirectprinters:i:1\n"),
            ("b/desk.rdp", "full address:s:h.lab\ncompression:i:1\n"),
        ],
    );
    confirm(&mut app);
    let desk = &app.rdp_profiles()[0];
    assert!(desk.extras.redirect_printers && desk.extras.compression);
    assert!(!desk.redirect_clipboard);
}

#[test]
fn a_file_with_only_an_address_and_an_account_leaves_the_session_following_the_defaults() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), &SystemCredentials::memory(), unused_open_values);
    follow_closed_defaults(&mut app);
    read_to_replace(
        &mut app,
        &[("a/desk.rdp", "full address:s:h.lab\nusername:s:adm\n")],
    );
    confirm(&mut app);
    let desk = &app.rdp_profiles()[0];
    assert!(desk.follow_defaults);
    assert!(desk.redirect_clipboard, "its own values stay as stored");
    assert_eq!(desk.username.as_deref(), Some("adm"));
}

#[test]
fn a_session_with_settings_of_its_own_keeps_them_whatever_the_defaults() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), &SystemCredentials::memory(), |desk| {
        unused_open_values(desk);
        desk.follow_defaults = false;
    });
    follow_closed_defaults(&mut app);
    read_to_replace(
        &mut app,
        &[("a/desk.rdp", "full address:s:h.lab\ncompression:i:1\n")],
    );
    confirm(&mut app);
    let desk = &app.rdp_profiles()[0];
    assert!(desk.redirect_clipboard && desk.redirect_drives);
    assert_eq!(desk.options.color_depth, ColorDepth::Bpp16);
}

#[test]
fn a_saved_password_goes_when_the_file_names_another_server_port_or_account() {
    for file in [
        "full address:s:new.lab\n",
        "full address:s:h.lab:3390\n",
        "full address:s:h.lab\nusername:s:adm\n",
        "full address:s:h.lab\ndomain:s:OTHER\n",
    ] {
        let dir = tempfile::tempdir().expect("dir");
        let system = SystemCredentials::memory();
        let mut app = app_with_desk(dir.path(), &system, |_| {});
        save_password(&system);
        read_to_replace(&mut app, &[("a/desk.rdp", file)]);
        assert!(has_password(&system), "nothing before the import: {file}");
        confirm(&mut app);
        assert!(!has_password(&system), "{file}");
    }
}

fn change(from: &str, to: &str) -> AddressChange {
    AddressChange {
        from: from.to_owned(),
        to: to.to_owned(),
    }
}

#[test]
fn the_preview_and_the_summary_say_the_old_and_new_address_and_the_password_cleared() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app_with_desk(dir.path(), &system, |desk| {
        desk.vault_entry = Some("Win/Desk".to_owned());
    });
    save_password(&system);
    read_to_replace(&mut app, &[("a/desk.rdp", "full address:s:new.lab:3390\n")]);
    let moved = change("h.lab:3389", "new.lab:3390");
    let row = &preview(&app).rows[0];
    assert_eq!(row.moved.as_ref(), Some(&moved));
    assert_eq!(row.saved_password, SavedPasswordFate::Cleared);

    // Only a replace moves the session.
    for conflict in [Conflict::AutoRename, Conflict::Skip] {
        app.update(Message::Rdp(RdpMessage::Conflict(0, conflict)));
        let row = &preview(&app).rows[0];
        assert!(
            row.moved.is_none() && row.saved_password == SavedPasswordFate::Untouched,
            "{conflict:?}"
        );
    }
    app.update(Message::Rdp(RdpMessage::Conflict(0, Conflict::Replace)));
    assert_eq!(
        confirm(&mut app).moved,
        [MovedProfile {
            name: "desk".to_owned(),
            address: Some(moved),
            password: SavedPasswordFate::Cleared,
        }]
    );
    let desk = &app.rdp_profiles()[0];
    assert_eq!(desk.username.as_deref(), Some("ops"));
    assert_eq!(desk.vault_entry.as_deref(), Some("Win/Desk"));
}

#[test]
fn a_change_of_account_alone_clears_the_password_and_names_no_address() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app_with_desk(dir.path(), &system, |_| {});
    save_password(&system);
    read_to_replace(
        &mut app,
        &[("a/desk.rdp", "full address:s:h.lab\nusername:s:adm\n")],
    );
    let row = &preview(&app).rows[0];
    assert!(row.moved.is_none() && row.saved_password == SavedPasswordFate::Cleared);
    assert_eq!(
        confirm(&mut app).moved,
        [MovedProfile {
            name: "desk".to_owned(),
            address: None,
            password: SavedPasswordFate::Cleared,
        }]
    );
}

#[test]
fn the_same_server_and_account_written_otherwise_keep_the_password_in_use_and_say_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app_with_desk(dir.path(), &system, |_| {});
    save_password(&system);
    read_to_replace(
        &mut app,
        &[(
            "a/desk.rdp",
            "full address:s:H.LAB:3389\nusername:s:lab\\ops\n",
        )],
    );
    let row = &preview(&app).rows[0];
    assert!(row.moved.is_none() && row.saved_password == SavedPasswordFate::Untouched);
    assert_eq!(confirm(&mut app).moved, []);
    assert!(has_password(&system));

    // Given only to the spelling it is saved with: that one follows the file's.
    let endpoint = |host: &str, account: &str| Endpoint {
        protocol: CredentialProtocol::Rdp,
        host: host.to_owned(),
        port: 3389,
        username: Some(account.to_owned()),
    };
    for (saved_for, expected) in [
        (
            endpoint("h.lab", r"LAB\ops"),
            endpoint("H.LAB", r"LAB\lab\ops"),
        ),
        // Saved for another server than the session's: never carried over.
        (endpoint("x.lab", r"LAB\ops"), endpoint("x.lab", r"LAB\ops")),
    ] {
        let dir = tempfile::tempdir().expect("dir");
        let system = SystemCredentials::memory();
        let mut app = app_with_desk(dir.path(), &system, |_| {});
        let SystemCredentials::Memory(entries) = &system else {
            unreachable!()
        };
        let entry = password_entry(&ProfileId::new(DESK_ID));
        let saved = SavedPassword {
            endpoint: saved_for,
            password: zeroize::Zeroizing::new("pw".to_owned()),
        };
        entries
            .lock()
            .expect("entries")
            .insert(entry.clone(), encode(&saved));
        read_to_replace(
            &mut app,
            &[(
                "a/desk.rdp",
                "full address:s:H.LAB:3389\nusername:s:lab\\ops\n",
            )],
        );
        assert_eq!(confirm(&mut app).moved, []);
        let kept = decode(&entries.lock().expect("entries")[&entry]).expect("a password");
        assert_eq!(kept.endpoint, expected);
        assert_eq!(kept.password.as_str(), "pw");
    }
}

#[test]
fn a_moved_session_without_a_saved_password_says_its_address_only() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), &SystemCredentials::memory(), |_| {});
    read_to_replace(&mut app, &[("a/desk.rdp", "full address:s:new.lab\n")]);
    assert_eq!(
        preview(&app).rows[0].saved_password,
        SavedPasswordFate::Untouched
    );
    let done = confirm(&mut app);
    assert_eq!(done.moved.len(), 1);
    assert_eq!(done.moved[0].password, SavedPasswordFate::Untouched);
}

#[test]
fn two_files_on_one_session_are_said_once_from_the_saved_address_to_the_last() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app_with_desk(dir.path(), &system, |_| {});
    save_password(&system);
    read_to_replace(
        &mut app,
        &[
            ("a/desk.rdp", "full address:s:one.lab\n"),
            ("b/desk.rdp", "full address:s:two.lab\n"),
        ],
    );
    let done = confirm(&mut app);
    assert_eq!(done.moved.len(), 1);
    assert_eq!(
        done.moved[0].address,
        Some(change("h.lab:3389", "two.lab:3389"))
    );
    assert!(!has_password(&system));
}

#[tokio::test]
async fn a_password_a_locked_vault_keeps_is_said_in_the_summary() {
    const MASTER: &str = "correct horse battery staple";
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app_with_desk(dir.path(), &system, |_| {});
    app.update(Message::ShowVault);
    let mut effects = app.update(Message::SubmitVault {
        password: heimdall_ssh::Secret::new(MASTER.to_owned()),
        new: None,
        confirm: Some(heimdall_ssh::Secret::new(MASTER.to_owned())),
    });
    let Some(Effect::OpenVault {
        path,
        password,
        job,
        ticket,
    }) = effects.pop()
    else {
        panic!("expected OpenVault");
    };
    let result = heimdall_app::open_vault(path, password, job).await;
    app.update(Message::VaultOpened(ticket, result));
    // Started again, the vault is locked; the start's unlock is left aside.
    drop(app);
    let mut app = app_over(dir.path(), &system);
    app.dialog = None;

    read_to_replace(&mut app, &[("a/desk.rdp", "full address:s:new.lab\n")]);
    assert_eq!(
        confirm(&mut app).moved[0].password,
        SavedPasswordFate::NotCleared
    );
}
