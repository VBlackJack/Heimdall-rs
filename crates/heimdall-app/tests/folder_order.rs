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

//! The order of the folders in the session tree, as the C# `FolderOrder`: the folders listed
//! first in list order, the others after them alphabetically; Move up and Move down write
//! it, a rename, a move and a delete keep it, "Sort A to Z" clears a level of it.

use std::path::Path;

use heimdall_app::{
    App, AppConfig, FolderMessage, Message, NO_FOLDER, OrganizationChange, TreeRow,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

fn profile(id: &str, group: Option<&str>) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: format!("server {id}"),
        group: group.map(str::to_owned),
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

fn config(dir: &Path) -> AppConfig {
    AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    }
}

/// Folders "alpha", "Beta", "Gamma" (holding "one" and "two"), "Prod" and "prod" at the top,
/// and one session in none.
fn seed(dir: &Path) {
    let mut store = ProfileStore::open(dir.join("profiles.toml")).expect("store");
    store.merge([
        profile("a", Some("alpha")),
        profile("b", Some("Beta")),
        profile("g", Some("Gamma")),
        profile("g1", Some("Gamma/one")),
        profile("g2", Some("Gamma/two")),
        profile("p1", Some("Prod")),
        profile("p2", Some("prod")),
        profile("loose", None),
    ]);
    store.save().expect("save");
}

fn app(dir: &Path) -> App {
    seed(dir);
    App::new(config(dir))
}

/// The folders at `depth`, by path, in the order the tree draws them.
fn folders_at(app: &App, depth: usize) -> Vec<String> {
    app.tree_rows("")
        .into_iter()
        .filter_map(|row| match row {
            TreeRow::Folder {
                path, depth: found, ..
            } if found == depth && path != NO_FOLDER => Some(path),
            _ => None,
        })
        .collect()
}

fn nudge(app: &mut App, path: &str, down: bool) {
    app.update(Message::NudgeFolder {
        path: path.to_owned(),
        down,
    });
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn folder(app: &mut App, message: FolderMessage) {
    app.update(Message::Folder(message));
}

#[test]
fn folders_are_alphabetical_whatever_the_case_and_apart_by_case_until_ordered() {
    let dir = tempfile::tempdir().expect("dir");
    let app = app(dir.path());
    assert_eq!(
        folders_at(&app, 0),
        ["alpha", "Beta", "Gamma", "Prod", "prod"]
    );
    assert!(app.settings().folder_order.is_empty());
}

#[test]
fn the_first_move_in_a_group_writes_every_sibling_as_shown_and_moves_one_place() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma", false);
    assert_eq!(
        folders_at(&app, 0),
        ["alpha", "Gamma", "Beta", "Prod", "prod"]
    );
    assert_eq!(
        app.settings().folder_order,
        strings(&["alpha", "Gamma", "Beta", "Prod", "prod"]),
        "every sibling listed, as the tree showed them"
    );
    nudge(&mut app, "alpha", true);
    assert_eq!(
        folders_at(&app, 0),
        ["Gamma", "alpha", "Beta", "Prod", "prod"]
    );
}

#[test]
fn a_folder_at_an_edge_does_not_move_and_nothing_is_written() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert!(!app.can_nudge_folder("alpha", false), "first already");
    assert!(app.can_nudge_folder("alpha", true));
    assert!(!app.can_nudge_folder("prod", true), "last already");
    assert!(app.can_nudge_folder("prod", false));
    nudge(&mut app, "alpha", false);
    nudge(&mut app, "prod", true);
    assert!(app.settings().folder_order.is_empty(), "no write");
    assert_eq!(
        folders_at(&app, 0),
        ["alpha", "Beta", "Gamma", "Prod", "prod"]
    );
}

#[test]
fn no_folder_never_moves_and_a_folder_alone_in_its_parent_has_nowhere_to_go() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert!(!app.can_nudge_folder(NO_FOLDER, false));
    assert!(!app.can_nudge_folder(NO_FOLDER, true));
    nudge(&mut app, NO_FOLDER, true);
    assert!(app.settings().folder_order.is_empty());
    // Under Gamma, "one" and "two" are the only two.
    assert!(!app.can_nudge_folder("Gamma/one", false));
    assert!(app.can_nudge_folder("Gamma/one", true));
}

#[test]
fn prod_and_prod_in_another_case_are_two_folders_each_moved_on_its_own() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "prod", false);
    assert_eq!(
        folders_at(&app, 0),
        ["alpha", "Beta", "Gamma", "prod", "Prod"]
    );
    assert_eq!(
        app.settings().folder_order,
        strings(&["alpha", "Beta", "Gamma", "prod", "Prod"])
    );
}

#[test]
fn a_folder_the_list_does_not_hold_follows_the_listed_ones_alphabetically() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma", false);
    folder(
        &mut app,
        FolderMessage::New {
            parent: String::new(),
        },
    );
    folder(&mut app, FolderMessage::NameEdited("Aardvark".to_owned()));
    app.update(Message::ConfirmDialog);
    assert!(app.dialog.is_none(), "the name was taken");
    assert_eq!(
        folders_at(&app, 0),
        ["alpha", "Gamma", "Beta", "Prod", "prod", "Aardvark"],
        "listed first, the new one after them though it sorts before"
    );
}

#[test]
fn the_order_is_kept_across_runs() {
    let dir = tempfile::tempdir().expect("dir");
    {
        let mut app = app(dir.path());
        nudge(&mut app, "Beta", true);
    }
    let app = App::new(config(dir.path()));
    assert_eq!(
        folders_at(&app, 0),
        ["alpha", "Gamma", "Beta", "Prod", "prod"]
    );
}

#[test]
fn a_nudge_drops_the_entries_naming_no_folder_and_forgets_the_undo() {
    let dir = tempfile::tempdir().expect("dir");
    seed(dir.path());
    let settings = heimdall_core::settings::Settings {
        folder_order: strings(&["Ghost", "Gamma/one"]),
        ..heimdall_core::settings::Settings::default()
    };
    settings
        .save(&heimdall_core::settings::settings_path(
            &dir.path().join("profiles.toml"),
        ))
        .expect("settings");
    let mut app = App::new(config(dir.path()));
    // A change the Undo bar offers; moving a folder after it forgets it.
    app.update(Message::ProfileMenu(
        heimdall_app::ProfileMenuMessage::Move {
            id: ProfileId::new("loose"),
            to: Some("alpha".to_owned()),
        },
    ));
    assert_eq!(app.undo_offer(), Some(OrganizationChange::Move));
    nudge(&mut app, "Gamma/two", false);
    assert_eq!(
        app.settings().folder_order,
        strings(&["Gamma/two", "Gamma/one"]),
        "Ghost left the list"
    );
    assert_eq!(app.undo_offer(), None);
}

#[test]
fn a_renamed_folder_keeps_its_place_and_its_sub_folders_follow_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma", false);
    nudge(&mut app, "Gamma/two", false);
    folder(&mut app, FolderMessage::Rename("Gamma".to_owned()));
    folder(&mut app, FolderMessage::NameEdited("Zeta".to_owned()));
    app.update(Message::ConfirmDialog);
    assert_eq!(
        folders_at(&app, 0),
        ["alpha", "Zeta", "Beta", "Prod", "prod"],
        "it stays second, though Zeta sorts last"
    );
    assert_eq!(folders_at(&app, 1), ["Zeta/two", "Zeta/one"]);
}

#[test]
fn a_folder_moved_under_another_loses_its_place_and_those_it_holds_keep_theirs() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma", false);
    nudge(&mut app, "Gamma/two", false);
    folder(
        &mut app,
        FolderMessage::Move {
            path: "Gamma".to_owned(),
            to: "Beta".to_owned(),
        },
    );
    assert!(
        !app.settings()
            .folder_order
            .iter()
            .any(|entry| entry == "Gamma" || entry == "Beta/Gamma"),
        "no longer among the same siblings: {:?}",
        app.settings().folder_order
    );
    assert!(
        app.settings()
            .folder_order
            .contains(&"Beta/Gamma/two".to_owned())
    );
    assert_eq!(folders_at(&app, 2), ["Beta/Gamma/two", "Beta/Gamma/one"]);
}

#[test]
fn a_deleted_folder_leaves_the_list_with_those_it_held() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma", false);
    nudge(&mut app, "Gamma/two", false);
    folder(&mut app, FolderMessage::RequestDelete("Gamma".to_owned()));
    app.update(Message::ConfirmDialog);
    let order = &app.settings().folder_order;
    assert!(
        order.iter().all(|entry| !entry.starts_with("Gamma")),
        "{order:?}"
    );
    assert!(order.contains(&"Beta".to_owned()), "the others stay");
}

#[test]
fn sort_a_to_z_clears_the_entries_of_its_folder_alone_and_never_those_of_no_folder() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma", false);
    nudge(&mut app, "Gamma/two", false);
    assert!(
        !app.can_sort_folder(NO_FOLDER),
        "(No Folder) has no folders of its own: the top level is not its level"
    );
    assert!(app.can_sort_folder("Gamma"), "Gamma's are ranked");
    assert!(!app.can_sort_folder("Beta"));
    let before = app.settings().folder_order.clone();
    folder(
        &mut app,
        FolderMessage::SortAlphabetically(NO_FOLDER.to_owned()),
    );
    assert_eq!(app.settings().folder_order, before, "left alone");
    folder(
        &mut app,
        FolderMessage::SortAlphabetically("Gamma".to_owned()),
    );
    assert_eq!(folders_at(&app, 1), ["Gamma/one", "Gamma/two"]);
    assert_eq!(
        folders_at(&app, 0),
        ["alpha", "Gamma", "Beta", "Prod", "prod"],
        "the level above is left alone"
    );
    assert!(!app.can_sort_folder("Gamma"), "nothing left to clear");
}

#[test]
fn an_entry_left_by_a_folder_gone_is_nothing_to_sort() {
    let dir = tempfile::tempdir().expect("dir");
    seed(dir.path());
    let settings = heimdall_core::settings::Settings {
        folder_order: strings(&["Gamma/ghost"]),
        ..heimdall_core::settings::Settings::default()
    };
    settings
        .save(&heimdall_core::settings::settings_path(
            &dir.path().join("profiles.toml"),
        ))
        .expect("settings");
    let app = App::new(config(dir.path()));
    assert!(!app.can_sort_folder("Gamma"), "no such folder to rank");
}

/// "Gamma" holding the sessions "g" and "loose" placed by hand, its folders ranked.
fn gamma_arranged(app: &mut App) {
    app.update(Message::ProfileMenu(
        heimdall_app::ProfileMenuMessage::Move {
            id: ProfileId::new("loose"),
            to: Some("Gamma".to_owned()),
        },
    ));
    app.update(Message::NudgeProfile {
        id: ProfileId::new("g"),
        down: true,
    });
    nudge(app, "Gamma/two", false);
}

#[test]
fn undoing_a_sort_puts_the_cleared_folder_entries_back_with_the_places() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    gamma_arranged(&mut app);
    let ranked = app.settings().folder_order.clone();
    assert!(ranked.contains(&"Gamma/two".to_owned()), "{ranked:?}");
    folder(
        &mut app,
        FolderMessage::SortAlphabetically("Gamma".to_owned()),
    );
    assert_eq!(folders_at(&app, 1), ["Gamma/one", "Gamma/two"]);
    assert_eq!(app.undo_offer(), Some(OrganizationChange::FolderSort));
    app.update(Message::UndoMove);
    assert_eq!(app.settings().folder_order, ranked, "the entries are back");
    assert_eq!(folders_at(&app, 1), ["Gamma/two", "Gamma/one"]);
}

#[test]
fn a_sort_that_only_clears_folder_entries_is_undone_too() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma/two", false);
    let ranked = app.settings().folder_order.clone();
    folder(
        &mut app,
        FolderMessage::SortAlphabetically("Gamma".to_owned()),
    );
    assert!(app.settings().folder_order.is_empty());
    assert_eq!(app.undo_offer(), Some(OrganizationChange::FolderSort));
    app.update(Message::UndoMove);
    assert_eq!(app.settings().folder_order, ranked);
}

#[test]
fn a_sort_whose_session_save_fails_leaves_the_folder_order_as_it_was() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    gamma_arranged(&mut app);
    let ranked = app.settings().folder_order.clone();
    // The profile file can no longer be written: a folder where the file was.
    let file = dir.path().join("profiles.toml");
    std::fs::remove_file(&file).expect("remove");
    std::fs::create_dir(&file).expect("a folder in its place");
    folder(
        &mut app,
        FolderMessage::SortAlphabetically("Gamma".to_owned()),
    );
    assert!(
        matches!(
            app.dialog,
            Some(
                heimdall_app::Dialog::StoreError { .. } | heimdall_app::Dialog::StoreChanged { .. }
            )
        ),
        "{:?}",
        app.dialog
    );
    assert_eq!(app.settings().folder_order, ranked, "put back");
}

#[test]
fn undoing_a_folder_drop_puts_its_rank_back_before_the_entry_that_followed_it() {
    use heimdall_app::DropTarget;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma", false);
    let ranked = app.settings().folder_order.clone();
    assert_eq!(ranked, strings(&["alpha", "Gamma", "Beta", "Prod", "prod"]));
    app.update(Message::DropFolder {
        path: "Gamma".to_owned(),
        onto: DropTarget::Folder("Beta".to_owned()),
    });
    assert_eq!(folders_at(&app, 0), ["alpha", "Beta", "Prod", "prod"]);
    app.update(Message::UndoMove);
    assert_eq!(app.settings().folder_order, ranked, "second again");
    assert_eq!(
        folders_at(&app, 0),
        ["alpha", "Gamma", "Beta", "Prod", "prod"]
    );
}

#[test]
fn a_dropped_folders_rank_goes_after_the_last_entry_when_the_one_after_it_is_gone() {
    use heimdall_app::DropTarget;
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma", false);
    app.update(Message::DropFolder {
        path: "Gamma".to_owned(),
        onto: DropTarget::Folder("prod".to_owned()),
    });
    // Beta, which followed it, goes before the undo.
    folder(&mut app, FolderMessage::RequestDelete("Beta".to_owned()));
    app.update(Message::ConfirmDialog);
    app.update(Message::UndoMove);
    assert_eq!(
        app.settings().folder_order,
        strings(&["alpha", "Prod", "prod", "Gamma"]),
        "after the last entry of its level"
    );
}

#[test]
fn moving_sessions_from_several_folders_walks_them_in_the_folders_order() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    // Gamma ahead of alpha, then both dropped before "loose", picked in the other order.
    nudge(&mut app, "Gamma", false);
    nudge(&mut app, "Gamma", false);
    assert_eq!(
        folders_at(&app, 0),
        ["Gamma", "alpha", "Beta", "Prod", "prod"]
    );
    app.update(Message::DropProfiles {
        ids: vec![ProfileId::new("a"), ProfileId::new("g")],
        onto: heimdall_app::DropTarget::Before(ProfileId::new("loose")),
    });
    let order: Vec<String> = app
        .tree_rows("")
        .into_iter()
        .filter_map(|row| match row {
            TreeRow::Profile { profile, depth: 1 } => Some(profile.id.to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(
        order[order.len() - 3..],
        ["g", "a", "loose"],
        "Gamma's session first"
    );
}

#[test]
fn a_session_can_move_only_where_its_folder_has_room() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::ProfileMenu(
        heimdall_app::ProfileMenuMessage::Move {
            id: ProfileId::new("g2"),
            to: Some("Gamma/one".to_owned()),
        },
    ));
    let first = ProfileId::new("g1");
    let second = ProfileId::new("g2");
    assert!(!app.can_nudge_profile(&first, false), "first already");
    assert!(app.can_nudge_profile(&first, true));
    assert!(app.can_nudge_profile(&second, false));
    assert!(!app.can_nudge_profile(&second, true), "last already");
    assert!(
        !app.can_nudge_profile(&ProfileId::new("loose"), true),
        "alone"
    );
}

fn sort_top_level(app: &mut App) {
    folder(app, FolderMessage::SortTopLevel);
}

#[test]
fn sorting_the_top_level_puts_its_folders_back_and_leaves_deeper_levels_and_sessions() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    gamma_arranged(&mut app);
    nudge(&mut app, "Gamma", false);
    assert!(app.can_sort_top_level_folders());
    let sessions_before: Vec<(String, Option<i32>)> = app
        .profile_summaries()
        .into_iter()
        .map(|profile| (profile.name, profile.metadata.sort_order))
        .collect();
    sort_top_level(&mut app);
    assert_eq!(
        folders_at(&app, 0),
        ["alpha", "Beta", "Gamma", "Prod", "prod"]
    );
    assert_eq!(
        folders_at(&app, 1),
        ["Gamma/two", "Gamma/one"],
        "the level under is left alone"
    );
    assert_eq!(
        app.settings().folder_order,
        strings(&["Gamma/two", "Gamma/one"]),
        "only the entries without a parent are removed"
    );
    let sessions_after: Vec<(String, Option<i32>)> = app
        .profile_summaries()
        .into_iter()
        .map(|profile| (profile.name, profile.metadata.sort_order))
        .collect();
    assert_eq!(sessions_after, sessions_before, "no session is touched");
    assert_eq!(app.notice(), Some(&heimdall_app::Notice::TopLevelSorted));
    assert!(!app.can_sort_top_level_folders(), "nothing left to clear");
}

#[test]
fn undoing_the_top_level_sort_puts_its_entries_back() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma", false);
    let shown = folders_at(&app, 0);
    sort_top_level(&mut app);
    assert_eq!(app.undo_offer(), Some(OrganizationChange::FolderSort));
    app.update(Message::UndoMove);
    assert_eq!(folders_at(&app, 0), shown);
    assert_eq!(app.notice(), Some(&heimdall_app::Notice::SortUndone));
}

#[test]
fn the_top_level_sort_is_not_offered_and_writes_nothing_when_nothing_is_arranged() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    // Only a deeper level and a session are arranged by hand.
    gamma_arranged(&mut app);
    app.update(Message::NudgeProfile {
        id: ProfileId::new("g"),
        down: false,
    });
    assert!(!app.can_sort_top_level_folders());
    let ranked = app.settings().folder_order.clone();
    let offered = app.undo_offer();
    let said = app.notice().cloned();
    sort_top_level(&mut app);
    assert_eq!(app.settings().folder_order, ranked);
    assert_eq!(app.undo_offer(), offered, "the change kept to undo stays");
    assert_eq!(app.notice().cloned(), said, "nothing is said");
}

#[test]
fn a_top_level_sort_that_cannot_be_saved_changes_nothing_and_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma", false);
    let ranked = app.settings().folder_order.clone();
    // The settings file can no longer be written: a folder where the file was.
    let file = heimdall_core::settings::settings_path(&dir.path().join("profiles.toml"));
    std::fs::remove_file(&file).expect("remove");
    std::fs::create_dir(&file).expect("a folder in its place");
    sort_top_level(&mut app);
    assert_eq!(app.settings().folder_order, ranked, "left as it was");
    assert_eq!(
        app.notice(),
        Some(&heimdall_app::Notice::TopLevelSortFailed)
    );
    assert_eq!(app.undo_offer(), None);
}

#[test]
fn a_sorted_or_nudged_folder_takes_the_trees_cursor() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma/two", false);
    let asked = app.folder_reveal().map(|(_, count)| count).expect("nudged");
    assert_eq!(app.folder_reveal().map(|(path, _)| path), Some("Gamma/two"));
    app.update(Message::SelectProfile(ProfileId::new("g")));
    folder(
        &mut app,
        FolderMessage::SortAlphabetically("Gamma".to_owned()),
    );
    assert_eq!(app.selected_folder.as_deref(), Some("Gamma"));
    assert_eq!(app.selected_profile, None);
    assert_eq!(app.folder_reveal(), Some(("Gamma", asked + 1)));
}

#[test]
fn a_sort_of_no_folder_a_failed_save_and_the_top_level_move_no_cursor() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    gamma_arranged(&mut app);
    nudge(&mut app, "Gamma", false);
    for id in ["a", "b"] {
        app.update(Message::ProfileMenu(
            heimdall_app::ProfileMenuMessage::Move {
                id: ProfileId::new(id),
                to: None,
            },
        ));
    }
    app.update(Message::NudgeProfile {
        id: ProfileId::new("a"),
        down: true,
    });
    assert!(app.can_sort_folder(NO_FOLDER), "arranged by hand");
    app.update(Message::SelectProfile(ProfileId::new("b")));
    let asked = app.folder_reveals();
    let unmoved = |app: &App| {
        assert_eq!(app.selected_folder, None);
        assert_eq!(app.selected_profile, Some(ProfileId::new("b")));
        assert_eq!(app.folder_reveals(), asked);
    };
    folder(
        &mut app,
        FolderMessage::SortAlphabetically(NO_FOLDER.to_owned()),
    );
    unmoved(&app);
    sort_top_level(&mut app);
    unmoved(&app);
    // The profile file can no longer be written: a folder where the file was.
    let file = dir.path().join("profiles.toml");
    std::fs::remove_file(&file).expect("remove");
    std::fs::create_dir(&file).expect("a folder in its place");
    folder(
        &mut app,
        FolderMessage::SortAlphabetically("Gamma".to_owned()),
    );
    assert!(app.dialog.is_some(), "the save failed");
    unmoved(&app);
}

#[test]
fn a_folder_is_asked_into_view_only_while_it_has_the_cursor() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma/two", false);
    assert!(app.folder_reveal().is_some());
    app.update(Message::SelectProfile(ProfileId::new("g")));
    assert_eq!(app.folder_reveal(), None, "the cursor moved off");
    nudge(&mut app, "Gamma/two", true);
    folder(
        &mut app,
        FolderMessage::RequestDelete("Gamma/two".to_owned()),
    );
    app.update(Message::ConfirmDialog);
    folder(
        &mut app,
        FolderMessage::New {
            parent: "Gamma".to_owned(),
        },
    );
    folder(&mut app, FolderMessage::NameEdited("two".to_owned()));
    app.update(Message::ConfirmDialog);
    assert!(app.folder_paths().contains(&"Gamma/two".to_owned()));
    assert_eq!(app.folder_reveal(), None, "another folder took the path");
}

#[test]
fn a_folder_renamed_or_moved_is_no_longer_asked_into_view() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    nudge(&mut app, "Gamma/two", false);
    assert!(app.folder_reveal().is_some());
    folder(&mut app, FolderMessage::Rename("Gamma/two".to_owned()));
    folder(&mut app, FolderMessage::NameEdited("three".to_owned()));
    app.update(Message::ConfirmDialog);
    assert!(app.folder_paths().contains(&"Gamma/three".to_owned()));
    assert_eq!(app.folder_reveal(), None, "renamed");
    nudge(&mut app, "Gamma/one", false);
    assert!(app.folder_reveal().is_some());
    folder(
        &mut app,
        FolderMessage::Move {
            path: "Gamma/one".to_owned(),
            to: "Beta".to_owned(),
        },
    );
    assert!(app.folder_paths().contains(&"Beta/one".to_owned()));
    assert_eq!(app.folder_reveal(), None, "moved");
}
