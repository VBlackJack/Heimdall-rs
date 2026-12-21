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

//! Telling apart the tab folders that share a name, as the C# `SessionTabGroupNaming` and the
//! name a folder is given for the tabs (commit fc6d565c): the label is only a label, so the tabs
//! stay gathered by folder path, in the same order.

use std::path::Path;

use heimdall_app::tab_group_labels::{MAX_TAB_NAME_UNITS, TabNameError, group_key};
use heimdall_app::{
    App, AppConfig, Dialog, Effect, FolderMessage, Message, SettingsMessage, TabId, TabMenuMessage,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::settings::TabGroupNaming;
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

fn profile(id: &str, group: &str) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: format!("server {id}"),
        group: Some(group.to_owned()),
        host: format!("{id}.lab"),
        port: 22,
        username: None,
        key_path: None,
        gateway: None,
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: Vec::new(),
        forwards: heimdall_core::profile::Forwards::default(),
        post_connect: heimdall_core::post_connect::PostConnect::default(),
        forward_agent: false,
        compression: false,
        sftp: false,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: heimdall_core::profile::SshMode::Embedded,
        x11_forwarding: false,
        remote_os: heimdall_core::profile::RemoteOs::Auto,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([
        profile("acme", "Acme/VDM"),
        profile("globo", "Globo/VDM"),
        profile("web", "Prod/Web"),
        profile("deep", "Acme/VDM/Web"),
    ]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    app.update(Message::Settings(SettingsMessage::SftpBrowser(
        heimdall_core::settings::SftpBrowser {
            auto_open_on_ssh: false,
            ..heimdall_core::settings::SftpBrowser::default()
        },
    )));
    app
}

fn open(app: &mut App, id: &str) -> TabId {
    match app
        .update(Message::OpenProfile(ProfileId::new(id)))
        .as_slice()
    {
        [Effect::Connect { tab, .. }] => *tab,
        other => panic!("expected one Connect, got {other:?}"),
    }
}

fn strip(app: &App) -> Vec<TabId> {
    app.strip().iter().map(|tab| tab.id).collect()
}

fn choose(app: &mut App, naming: TabGroupNaming) {
    app.update(Message::TabMenu(TabMenuMessage::GroupNaming(naming)));
}

/// What the strip shows for the folder of `profile`.
fn chip(app: &App, tab: TabId) -> String {
    let folder = app
        .tab_folder(app.tab(tab).expect("tab"))
        .expect("in a folder");
    app.tab_folder_labels()[&group_key(&folder)].label.text()
}

/// Names `folder` for the tabs as the dialog does: asked, typed, confirmed.
fn name_folder(app: &mut App, folder: &str, typed: &str) {
    app.update(Message::Folder(FolderMessage::TabName(folder.to_owned())));
    app.update(Message::Folder(FolderMessage::TabNameEdited(
        typed.to_owned(),
    )));
    app.update(Message::ConfirmDialog);
}

fn settings_text(dir: &Path) -> String {
    std::fs::read_to_string(heimdall_core::settings::settings_path(
        &dir.join("profiles.toml"),
    ))
    .unwrap_or_default()
}

#[test]
fn two_folders_of_one_name_read_the_same_until_a_mode_tells_them_apart() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (acme, globo, web) = (
        open(&mut app, "acme"),
        open(&mut app, "globo"),
        open(&mut app, "web"),
    );
    app.update(Message::TabMenu(TabMenuMessage::ToggleGroupByFolder));
    assert_eq!(app.tab_group_naming(), TabGroupNaming::FolderName);
    assert_eq!(
        [chip(&app, acme), chip(&app, globo), chip(&app, web)],
        ["VDM", "VDM", "Web"],
        "the default is today's display"
    );
    choose(&mut app, TabGroupNaming::ParentsWhenAmbiguous);
    assert_eq!(
        [chip(&app, acme), chip(&app, globo), chip(&app, web)],
        ["Acme / VDM", "Globo / VDM", "Web"]
    );
    choose(&mut app, TabGroupNaming::FullPath);
    assert_eq!(
        [chip(&app, acme), chip(&app, globo), chip(&app, web)],
        ["Acme / VDM", "Globo / VDM", "Prod / Web"]
    );
}

#[test]
fn the_choice_is_kept_across_runs_and_choosing_it_again_writes_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut first = app(dir.path());
    assert!(
        settings_text(dir.path()).contains("session_tab_group_naming = \"FolderName\""),
        "the default is what a file written without a choice holds"
    );
    choose(&mut first, TabGroupNaming::FullPath);
    assert!(
        settings_text(dir.path()).contains("session_tab_group_naming = \"FullPath\""),
        "{}",
        settings_text(dir.path())
    );
    let written = std::fs::metadata(heimdall_core::settings::settings_path(
        &dir.path().join("profiles.toml"),
    ))
    .expect("file")
    .modified()
    .expect("time");
    choose(&mut first, TabGroupNaming::FullPath);
    let again = std::fs::metadata(heimdall_core::settings::settings_path(
        &dir.path().join("profiles.toml"),
    ))
    .expect("file")
    .modified()
    .expect("time");
    assert_eq!(written, again, "the same choice is not written again");
    drop(first);
    assert_eq!(
        app(dir.path()).tab_group_naming(),
        TabGroupNaming::FullPath,
        "as it was left"
    );
}

#[test]
fn a_folder_with_a_name_of_its_own_shows_it_in_every_mode_without_its_sub_folders_inheriting_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (acme, globo, deep) = (
        open(&mut app, "acme"),
        open(&mut app, "globo"),
        open(&mut app, "deep"),
    );
    app.update(Message::TabMenu(TabMenuMessage::ToggleGroupByFolder));
    name_folder(&mut app, "Acme/VDM", "  Acme desks ");
    assert!(app.dialog.is_none(), "the name was taken");
    for naming in TabGroupNaming::ALL {
        choose(&mut app, naming);
        assert_eq!(chip(&app, acme), "Acme desks", "{naming:?}");
    }
    choose(&mut app, TabGroupNaming::FolderName);
    assert_eq!(
        chip(&app, globo),
        "VDM",
        "the other folder is left as it was"
    );
    assert_eq!(
        chip(&app, deep),
        "Web",
        "the folder inside does not inherit it"
    );
    // Told apart for someone who cannot see the strip: the name, then the path.
    let labels = app.tab_folder_labels();
    let own = &labels[&group_key("Acme/VDM")];
    assert_eq!(own.own_name.as_deref(), Some("Acme desks"));
    assert_eq!(own.path, "Acme/VDM");
    assert_eq!(labels[&group_key("Globo/VDM")].own_name, None);

    // Kept with the folder, and given up by an empty name.
    name_folder(&mut app, "Acme/VDM", "   ");
    assert_eq!(chip(&app, acme), "VDM");
}

#[test]
fn a_name_is_asked_with_the_stored_one_written_in_and_only_while_the_tabs_are_gathered() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::Folder(FolderMessage::TabName(
        "Acme/VDM".to_owned(),
    )));
    assert!(
        app.dialog.is_none(),
        "not offered while the tabs are not gathered"
    );

    app.update(Message::TabMenu(TabMenuMessage::ToggleGroupByFolder));
    name_folder(&mut app, "Acme/VDM", "Acme desks");
    app.update(Message::Folder(FolderMessage::TabName(
        "Acme/VDM".to_owned(),
    )));
    assert!(
        matches!(&app.dialog, Some(Dialog::FolderTabName { value, error: None, .. }) if value == "Acme desks")
    );
    app.update(Message::Folder(FolderMessage::TabName(
        "Nowhere".to_owned(),
    )));
    assert!(
        matches!(&app.dialog, Some(Dialog::FolderTabName { path, .. }) if path == "Acme/VDM"),
        "a folder that is not there asks nothing"
    );
}

#[test]
fn a_name_too_long_or_with_a_control_or_invisible_character_is_refused_and_asked_again() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let acme = open(&mut app, "acme");
    app.update(Message::TabMenu(TabMenuMessage::ToggleGroupByFolder));
    for (typed, why) in [
        ("a\tb", TabNameError::Invalid),
        ("a\u{200B}b", TabNameError::Invalid),
        ("a\u{202E}b", TabNameError::Invalid),
        (&"a".repeat(MAX_TAB_NAME_UNITS + 1), TabNameError::TooLong),
    ] {
        name_folder(&mut app, "Acme/VDM", typed);
        assert!(
            matches!(&app.dialog, Some(Dialog::FolderTabName { error: Some(error), value, .. })
                if *error == why && value == typed),
            "{typed:?}: {:?}",
            app.dialog
        );
        assert_eq!(chip(&app, acme), "VDM", "{typed:?} was not stored");
        // Typing again clears the reason.
        app.update(Message::Folder(FolderMessage::TabNameEdited(
            "ok".to_owned(),
        )));
        assert!(matches!(
            &app.dialog,
            Some(Dialog::FolderTabName { error: None, .. })
        ));
        app.dialog = None;
    }
    let limit = "a".repeat(MAX_TAB_NAME_UNITS);
    name_folder(&mut app, "Acme/VDM", &limit);
    assert!(app.dialog.is_none());
    assert_eq!(chip(&app, acme), limit, "sixty is kept");
}

#[test]
fn clearing_a_name_the_folder_never_had_writes_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::TabMenu(TabMenuMessage::ToggleGroupByFolder));
    let file = dir.path().join("profiles.toml");
    let before = std::fs::read_to_string(&file).expect("profiles");
    name_folder(&mut app, "Acme/VDM", "");
    assert!(app.dialog.is_none());
    assert_eq!(std::fs::read_to_string(&file).expect("profiles"), before);
    name_folder(&mut app, "Acme/VDM", "Acme desks");
    let named = std::fs::read_to_string(&file).expect("profiles");
    assert!(named.contains("[folder_tab_name]"), "{named}");
    drop(app);
    let again = App::new(AppConfig {
        profiles_file: file,
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    assert_eq!(
        again.folder_tab_name("Acme/VDM").as_deref(),
        Some("Acme desks"),
        "kept with the folders"
    );
}

#[test]
fn the_tabs_stay_gathered_by_folder_path_in_the_same_order_whatever_the_names() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (acme1, globo, acme2) = (
        open(&mut app, "acme"),
        open(&mut app, "globo"),
        open(&mut app, "acme"),
    );
    app.update(Message::TabMenu(TabMenuMessage::ToggleGroupByFolder));
    let order = [acme1, acme2, globo];
    assert_eq!(strip(&app), order);
    // Two folders given the same name still keep their tabs apart.
    name_folder(&mut app, "Acme/VDM", "VDM");
    name_folder(&mut app, "Globo/VDM", "VDM");
    for naming in TabGroupNaming::ALL {
        choose(&mut app, naming);
        assert_eq!(strip(&app), order, "{naming:?}");
        assert_eq!(app.tab_folder_labels().len(), 2, "two groups, not one");
    }
    assert_eq!(chip(&app, acme1), "VDM");
    assert_eq!(chip(&app, globo), "VDM");
}
