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

//! The tree after a change, as the C# Heimdall's: the Undo bar goes with a deletion, and
//! the cursor of a folder moved goes with it.

use std::path::Path;

use heimdall_app::{App, AppConfig, DropTarget, FolderMessage, Message, Notice, SelectionMessage};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

fn profile(id: &str) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: format!("server {id}"),
        group: None,
        host: format!("{id}.lab"),
        port: 22,
        username: Some("admin".to_owned()),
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

/// "a" and "c" in folder Alpha, "b" and "d" in folder Beta.
fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge(
        [("a", "Alpha"), ("b", "Beta"), ("c", "Alpha"), ("d", "Beta")].map(|(id, group)| {
            SshProfile {
                group: Some(group.to_owned()),
                ..profile(id)
            }
        }),
    );
    store.save().expect("save");
    App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    })
}

fn moved(app: &mut App) {
    app.update(Message::DropProfiles {
        ids: vec![ProfileId::new("a")],
        onto: DropTarget::Folder("Beta".to_owned()),
    });
    assert!(app.undo_offer().is_some(), "the move can be undone");
}

fn delete(app: &mut App, id: &str) {
    app.update(Message::RequestDeleteProfile(ProfileId::new(id)));
    app.update(Message::ConfirmDialog);
}

fn group_of(app: &App, id: &str) -> Option<String> {
    app.profile_summary(&ProfileId::new(id))
        .expect("session")
        .group
}

#[test]
fn a_session_deleted_takes_the_bar_but_not_the_undo() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    moved(&mut app);
    delete(&mut app, "b");
    assert_eq!(app.profile_summaries().len(), 3, "deleted");
    assert_eq!(app.undo_offer(), None);
    app.update(Message::UndoMove);
    assert_eq!(group_of(&app, "a").as_deref(), Some("Alpha"));
}

#[test]
fn several_sessions_deleted_take_the_bar() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    moved(&mut app);
    app.update(Message::SelectProfile(ProfileId::new("c")));
    app.update(Message::Selection(SelectionMessage::Toggle(
        ProfileId::new("d"),
    )));
    app.update(Message::Selection(SelectionMessage::RequestDelete));
    app.update(Message::ConfirmDialog);
    assert_eq!(app.profile_summaries().len(), 2, "deleted");
    assert_eq!(app.undo_offer(), None);
}

#[test]
fn a_folder_deleted_takes_the_bar_and_its_move_is_not_undone_over_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    moved(&mut app);
    app.update(Message::Folder(FolderMessage::RequestDelete(
        "Beta".to_owned(),
    )));
    app.update(Message::ConfirmDialog);
    assert_eq!(app.undo_offer(), None);
    app.update(Message::UndoMove);
    assert_eq!(app.notice(), Some(&Notice::UndoConflict));
}

#[test]
fn the_bar_is_back_after_the_next_change() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    moved(&mut app);
    delete(&mut app, "b");
    app.update(Message::DropProfiles {
        ids: vec![ProfileId::new("c")],
        onto: DropTarget::Folder("Beta".to_owned()),
    });
    assert!(app.undo_offer().is_some());
}

#[test]
fn a_deletion_that_cannot_be_saved_keeps_the_bar() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    moved(&mut app);
    // A folder where the file goes: nothing can be written there.
    let file = dir.path().join("profiles.toml");
    std::fs::remove_file(&file).expect("remove");
    std::fs::create_dir(&file).expect("in the way");
    delete(&mut app, "b");
    assert!(app.dialog.is_some(), "the failure is said");
    assert!(app.undo_offer().is_some());
}

#[test]
fn the_cursor_of_a_folder_dropped_elsewhere_goes_with_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::SelectFolder("Alpha".to_owned()));
    app.update(Message::DropFolder {
        path: "Alpha".to_owned(),
        onto: DropTarget::Folder("Beta".to_owned()),
    });
    assert_eq!(app.selected_folder.as_deref(), Some("Beta/Alpha"));
}
