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

//! The tree's keyboard and the new session form, as the C# Heimdall's.

use std::path::Path;

use heimdall_app::files::FilesKey;
use heimdall_app::profile_draft::DraftProtocol;
use heimdall_app::tools::ToolId;
use heimdall_app::{App, AppConfig, DropTarget, Message as AppMessage, SelectionMessage};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use iced::Point;
use iced_test::selector::{Candidate, Target};

use super::{DialogFocus, DialogForm, Message, Shell};
use crate::tree_drag::{DragSource, TreeDrag};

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

/// Three sessions, "a" in folder Alpha, "b" in Beta and "c" in Gamma.
fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge(
        [("a", "Alpha"), ("b", "Beta"), ("c", "Gamma")].map(|(id, group)| SshProfile {
            group: Some(group.to_owned()),
            ..profile(id)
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

/// The window over [`app`], its tree with the keyboard.
fn shell(dir: &Path) -> Shell {
    let mut shell = Shell::with_app(app(dir));
    let _ = shell.update(Message::ContentRelease);
    shell
}

#[test]
fn the_arrows_go_on_from_the_closed_folder_hiding_the_session() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    shell
        .app
        .update(AppMessage::ToggleFolder("Alpha".to_owned()));
    shell
        .app
        .update(AppMessage::SelectProfile(ProfileId::new("a")));
    let _ = shell.update(Message::FilesKey(FilesKey::Next));
    assert_eq!(shell.app.selected_folder.as_deref(), Some("Beta"));
}

#[test]
fn escape_leaves_full_screen_then_reduces_the_selection_then_clears_the_search() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(Message::Search("server".to_owned()));
    shell
        .app
        .update(AppMessage::SelectProfile(ProfileId::new("a")));
    shell
        .app
        .update(AppMessage::Selection(SelectionMessage::Toggle(
            ProfileId::new("b"),
        )));
    let _ = shell.update(Message::ToggleFullscreen);

    let _ = shell.update(Message::EscapeUntaken);
    assert!(!shell.fullscreen);
    assert_eq!(shell.app.selected_profiles().len(), 2);

    let _ = shell.update(Message::EscapeUntaken);
    assert!(shell.app.selected_profiles().is_empty());
    assert_eq!(shell.app.selected_profile, Some(ProfileId::new("b")));
    assert_eq!(shell.search, "server");

    let _ = shell.update(Message::EscapeUntaken);
    assert_eq!(shell.search, "");
}

#[test]
fn the_name_takes_the_focus_once_the_protocol_is_chosen() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(Message::App(AppMessage::NewProfile));
    assert_eq!(shell.dialog_focus, None, "the cards have no field");
    let _ = shell.update(Message::App(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
    assert_eq!(
        shell.dialog_focus,
        Some(DialogFocus::Form(DialogForm::Profile))
    );
}

#[test]
fn the_arrows_go_on_from_the_closed_folder_a_folder_was_dropped_on() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    shell
        .app
        .update(AppMessage::ToggleFolder("Beta".to_owned()));
    shell
        .app
        .update(AppMessage::SelectFolder("Alpha".to_owned()));
    shell.app.update(AppMessage::DropFolder {
        path: "Alpha".to_owned(),
        onto: DropTarget::Folder("Beta".to_owned()),
    });
    assert_eq!(shell.app.selected_folder.as_deref(), Some("Beta/Alpha"));
    let _ = shell.update(Message::FilesKey(FilesKey::Next));
    assert_eq!(shell.app.selected_folder.as_deref(), Some("Gamma"));
}

/// Two sessions selected and a search typed.
fn selected(shell: &mut Shell) {
    let _ = shell.update(Message::Search("server".to_owned()));
    shell
        .app
        .update(AppMessage::SelectProfile(ProfileId::new("a")));
    shell
        .app
        .update(AppMessage::Selection(SelectionMessage::Toggle(
            ProfileId::new("b"),
        )));
}

fn assert_kept(shell: &Shell) {
    assert_eq!(shell.app.selected_profiles().len(), 2);
    assert_eq!(shell.search, "server");
}

#[test]
fn escape_during_a_drag_of_the_tree_only_gives_the_drag_up() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    selected(&mut shell);
    let mut drag = TreeDrag::pressed(DragSource::Folder("Alpha".to_owned()), Point::ORIGIN);
    assert!(drag.moved(Point::new(100.0, 100.0)));
    drag.over = Some(DropTarget::Folder("Beta".to_owned()));
    shell.tree_drag = Some(drag);

    let _ = shell.update(Message::EscapeUntaken);
    let _ = shell.update(Message::TreeDragEnd);

    assert_kept(&shell);
    assert!(shell.app.folder_paths().contains(&"Alpha".to_owned()));
}

#[test]
fn escape_over_the_settings_leaves_the_tree_alone() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    selected(&mut shell);
    let _ = shell.update(Message::ShowSettings);
    assert!(shell.settings_shown());
    let _ = shell.update(Message::EscapeUntaken);
    assert_kept(&shell);
}

fn any_field(candidate: Candidate<'_>) -> Option<Target> {
    matches!(candidate, Candidate::TextInput { .. }).then(|| Target::from(candidate))
}

#[test]
fn a_press_in_a_field_of_a_tool_takes_the_keyboard_from_the_tree() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    selected(&mut shell);
    let _ = shell.update(Message::OpenTool(ToolId::Totp));
    let _ = shell.update(Message::ContentRelease);

    let mut ui = iced_test::simulator(shell.focusable_content());
    ui.click(any_field).expect("a field of the tool");
    for message in ui.into_messages().collect::<Vec<_>>() {
        let _ = shell.update(message);
    }
    // Escape in the field, then once it let go.
    let _ = shell.update(Message::DialogKey { confirm: false });
    let _ = shell.update(Message::EscapeUntaken);

    assert_kept(&shell);
}
