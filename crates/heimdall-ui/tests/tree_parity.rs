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

//! The session tree's compact rows, the click that shows a session's open tab, and the
//! Move up and Move down of its menus.
//!
//! Strings are the fallback language's (English): the tests never select a language.

mod common;

use std::path::Path;

use heimdall_app::files::FilesKey;
use heimdall_app::{
    App, AppConfig, Message as AppMessage, SelectionMessage, SettingsMessage, TabId,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::shell::{Destination, Message, Shell, tree_reveal_id};
use heimdall_ui::terminal_view::FONTS;
use heimdall_ui::tree_view::{MoveSteps, TreeMenu};
use iced::keyboard::Modifiers;
use iced::{Settings, Size};

const GRID: GridSize = GridSize { cols: 80, rows: 24 };

/// Size of the simulated window, in logical pixels.
const WINDOW: Size = Size::new(1100.0, 700.0);

fn profile(id: &str, group: Option<&str>) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: format!("server {id}"),
        group: group.map(str::to_owned),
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

/// Sessions "a" and "b" in "Production", "c" in none, the click setting as `click`.
fn app(dir: &Path, click: bool) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([
        profile("a", Some("Production")),
        profile("b", Some("Production")),
        profile("c", None),
    ]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GRID,
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    app.update(AppMessage::Settings(SettingsMessage::SftpBrowser(
        heimdall_core::settings::SftpBrowser {
            auto_open_on_ssh: false,
            ..heimdall_core::settings::SftpBrowser::default()
        },
    )));
    app.update(AppMessage::Settings(
        SettingsMessage::ActivateOpenSessionOnTreeClick(click),
    ));
    app
}

fn open(app: &mut App, id: &str) -> TabId {
    match app
        .update(AppMessage::OpenProfile(ProfileId::new(id)))
        .as_slice()
    {
        [heimdall_app::Effect::Connect { tab, .. }] => *tab,
        other => panic!("expected one Connect, got {other:?}"),
    }
}

fn settings() -> Settings {
    Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    }
}

fn simulator(shell: &Shell) -> common::Drawn<'_> {
    common::simulator(settings(), WINDOW, shell.view())
}

/// The messages a window sends for `events` with the pointer on the text `label`, answered
/// by `shell`.
fn feed(shell: &mut Shell, label: &str, events: impl IntoIterator<Item = iced::Event>) {
    let mut ui = simulator(shell);
    let center = ui.find(label).expect(label).bounds().center();
    ui.point_at(center);
    let _ = ui.simulate(events);
    let messages: Vec<Message> = ui.into_messages().collect();
    for message in messages {
        let _ = shell.update(message);
    }
}

fn left_pressed() -> iced::Event {
    iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left))
}

fn left_released() -> iced::Event {
    iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
        iced::mouse::Button::Left,
    ))
}

/// A press and its release answered together, as a fast click is.
fn click_fast(shell: &mut Shell, label: &str) {
    feed(shell, label, [left_pressed(), left_released()]);
}

/// A press answered while the button is held, then the release the tree's subscription hears.
fn click_held(shell: &mut Shell, label: &str) {
    feed(shell, label, [left_pressed()]);
    let _ = shell.update(Message::TreeDragEnd);
}

fn active(shell: &Shell) -> Option<TabId> {
    shell.app().active_tab().map(|tab| tab.id)
}

/// A shell with a tab of "a" open then one of "c" shown; the tabs' ids, "a" first.
fn shell_with_two_tabs(dir: &Path, click: bool) -> (Shell, TabId, TabId) {
    let mut app = app(dir, click);
    let a = open(&mut app, "a");
    let c = open(&mut app, "c");
    (Shell::with_app(app), a, c)
}

#[test]
fn a_click_on_an_open_session_shows_its_tab_while_the_setting_is_on() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, a, c) = shell_with_two_tabs(dir.path(), true);
    assert_eq!(active(&shell), Some(c));
    click_held(&mut shell, "server a");
    assert_eq!(active(&shell), Some(a), "shown on the release");
    assert!(!shell.app().is_selected(&ProfileId::new("c")));
    assert!(
        shell.app().is_selected(&ProfileId::new("a")),
        "selected as usual"
    );
}

#[test]
fn a_fast_click_the_window_saw_released_before_its_press_was_answered_shows_it_too() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, a, _) = shell_with_two_tabs(dir.path(), true);
    click_fast(&mut shell, "server a");
    assert_eq!(active(&shell), Some(a));
}

#[test]
fn nothing_shows_while_the_setting_is_off() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, _, c) = shell_with_two_tabs(dir.path(), false);
    click_held(&mut shell, "server a");
    assert_eq!(active(&shell), Some(c));
    click_fast(&mut shell, "server b");
    assert_eq!(active(&shell), Some(c));
}

#[test]
fn a_session_with_no_tab_open_or_the_one_shown_changes_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, _, c) = shell_with_two_tabs(dir.path(), true);
    click_held(&mut shell, "server b");
    assert_eq!(active(&shell), Some(c), "no tab of its own");
    click_held(&mut shell, "server c");
    assert_eq!(active(&shell), Some(c), "already the one shown");
}

#[test]
fn a_drag_never_shows_a_tab() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, _, c) = shell_with_two_tabs(dir.path(), true);
    feed(&mut shell, "server a", [left_pressed()]);
    let _ = shell.update(Message::TreeDragMoved(iced::Point::new(900.0, 700.0)));
    let _ = shell.update(Message::TreeDragEnd);
    assert_eq!(active(&shell), Some(c));
}

#[test]
fn a_click_holding_a_modifier_selects_and_shows_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, _, c) = shell_with_two_tabs(dir.path(), true);
    for modifiers in [Modifiers::CTRL, Modifiers::SHIFT, Modifiers::ALT] {
        let _ = shell.update(Message::Modifiers(modifiers));
        click_held(&mut shell, "server a");
        assert_eq!(active(&shell), Some(c), "{modifiers:?}");
    }
    let _ = shell.update(Message::Modifiers(Modifiers::empty()));
}

#[test]
fn a_click_in_a_selection_of_several_shows_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, _, c) = shell_with_two_tabs(dir.path(), true);
    let _ = shell.update(Message::App(AppMessage::SelectProfile(ProfileId::new("a"))));
    let _ = shell.update(Message::App(AppMessage::Selection(
        SelectionMessage::Toggle(ProfileId::new("b")),
    )));
    assert_eq!(shell.app().selected_profiles().len(), 2);
    click_held(&mut shell, "server a");
    assert_eq!(active(&shell), Some(c));
}

#[test]
fn the_second_click_of_a_double_click_shows_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, a, c) = shell_with_two_tabs(dir.path(), true);
    // Pressed and released at once, the way the window answers a fast click: the drawing of a
    // window takes longer than the double-click interval, so the messages are sent as they are.
    let id = ProfileId::new("a");
    let _ = shell.update(Message::TreeClick(id.clone()));
    let _ = shell.update(Message::TreeDragEnd);
    assert_eq!(active(&shell), Some(a), "the first click shows it");
    let _ = shell.update(Message::App(AppMessage::SelectTab(c)));
    let _ = shell.update(Message::TreeClick(id));
    let _ = shell.update(Message::TreeDragEnd);
    assert_eq!(active(&shell), Some(c), "the second, soon after, does not");
}

#[test]
fn a_click_shows_nothing_while_a_dialog_is_open() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, _, c) = shell_with_two_tabs(dir.path(), true);
    let _ = shell.update(Message::App(AppMessage::RequestDeleteProfile(
        ProfileId::new("b"),
    )));
    assert!(shell.app().dialog.is_some(), "a question is asked");
    let id = ProfileId::new("a");
    let _ = shell.update(Message::TreeClick(id));
    let _ = shell.update(Message::TreeDragEnd);
    assert_eq!(active(&shell), Some(c));
}

#[test]
fn a_release_over_another_row_is_no_click_on_the_pressed_one() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, _, c) = shell_with_two_tabs(dir.path(), true);
    feed(&mut shell, "server a", [left_pressed()]);
    let _ = shell.update(Message::TreeHover(heimdall_app::DropTarget::Profile(
        ProfileId::new("b"),
    )));
    let _ = shell.update(Message::TreeDragEnd);
    assert_eq!(active(&shell), Some(c));
}

#[test]
fn a_click_on_the_session_shown_brings_its_page_back_over_another_one() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, _, c) = shell_with_two_tabs(dir.path(), true);
    let _ = shell.update(Message::Navigate(Destination::Tunnels));
    assert_eq!(shell.destination(), Destination::Tunnels);
    let _ = shell.update(Message::TreeClick(ProfileId::new("c")));
    let _ = shell.update(Message::TreeDragEnd);
    assert_eq!(shell.destination(), Destination::Sessions);
    assert_eq!(active(&shell), Some(c));
    // A session with no tab leaves the page alone.
    let _ = shell.update(Message::Navigate(Destination::Tunnels));
    let _ = shell.update(Message::TreeClick(ProfileId::new("b")));
    let _ = shell.update(Message::TreeDragEnd);
    assert_eq!(shell.destination(), Destination::Tunnels);
}

#[test]
fn a_click_that_changes_the_tab_shown_brings_the_tab_page_back_over_another_one() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, a, _) = shell_with_two_tabs(dir.path(), true);
    let _ = shell.update(Message::Navigate(Destination::Tunnels));
    assert_eq!(shell.destination(), Destination::Tunnels);
    let _ = shell.update(Message::TreeClick(ProfileId::new("a")));
    let _ = shell.update(Message::TreeDragEnd);
    assert_eq!(active(&shell), Some(a), "the tab of the session is shown");
    assert_eq!(shell.destination(), Destination::Sessions, "on its page");
}

#[test]
fn the_tree_keeps_the_keyboard_after_a_click_that_shows_a_tab() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, a, _) = shell_with_two_tabs(dir.path(), true);
    click_held(&mut shell, "server a");
    assert_eq!(active(&shell), Some(a));
    assert!(shell.tree_has_keyboard());
}

#[test]
fn a_click_on_a_session_in_a_detached_window_leaves_the_page_as_it_is() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut shell, a, c) = shell_with_two_tabs(dir.path(), true);
    let _ = shell.update(Message::App(AppMessage::Float(
        heimdall_app::FloatMessage::Detach(a),
    )));
    assert!(shell.app().is_floating(a));
    let _ = shell.update(Message::Navigate(Destination::Tunnels));
    let _ = shell.update(Message::TreeClick(ProfileId::new("a")));
    let _ = shell.update(Message::TreeDragEnd);
    assert_eq!(
        shell.destination(),
        Destination::Tunnels,
        "its window shows it"
    );
    assert_eq!(
        active(&shell),
        Some(c),
        "the main window's tab is as it was"
    );
}

#[test]
fn alt_up_on_a_folder_moves_the_folder() {
    use heimdall_app::files::FilesKey;

    let dir = tempfile::tempdir().expect("dir");
    let mut shell = Shell::with_app(app(dir.path(), false));
    for message in [
        AppMessage::Folder(heimdall_app::FolderMessage::New {
            parent: String::new(),
        }),
        AppMessage::Folder(heimdall_app::FolderMessage::NameEdited("Lab".to_owned())),
        AppMessage::ConfirmDialog,
    ] {
        let _ = shell.update(Message::App(message));
    }
    let folders = |shell: &Shell| -> Vec<String> {
        shell
            .app()
            .tree_rows("")
            .into_iter()
            .filter_map(|row| match row {
                heimdall_app::TreeRow::Folder { path, depth: 0, .. }
                    if path != heimdall_app::NO_FOLDER =>
                {
                    Some(path)
                }
                _ => None,
            })
            .collect()
    };
    assert_eq!(folders(&shell), ["Lab", "Production"]);
    let _ = shell.update(Message::TreeClick(ProfileId::new("a")));
    let _ = shell.update(Message::App(AppMessage::SelectFolder(
        "Production".to_owned(),
    )));
    let _ = shell.update(Message::FilesKey(FilesKey::Parent));
    assert_eq!(folders(&shell), ["Production", "Lab"]);
    let _ = shell.update(Message::FilesKey(FilesKey::Lower));
    assert_eq!(folders(&shell), ["Lab", "Production"]);
}

/// The y of the row of text `label`.
fn row_y(shell: &Shell, label: &str) -> f32 {
    simulator(shell).find(label).expect(label).bounds().y
}

/// The distance between the rows of "server a" and "server b", with the tree `compact` or not.
fn session_pitch(compact: bool) -> f32 {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), false);
    app.update(AppMessage::Settings(SettingsMessage::CompactSessionTree(
        compact,
    )));
    let shell = Shell::with_app(app);
    row_y(&shell, "server b") - row_y(&shell, "server a")
}

/// The distance between the rows of the folder "Production" and of its first session.
fn folder_pitch(compact: bool) -> f32 {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path(), false);
    app.update(AppMessage::Settings(SettingsMessage::CompactSessionTree(
        compact,
    )));
    let shell = Shell::with_app(app);
    row_y(&shell, "server a") - row_y(&shell, "Production")
}

#[test]
fn the_compact_tree_packs_both_kinds_of_row_closer() {
    let regular = session_pitch(false);
    let compact = session_pitch(true);
    // The text line is a little taller than the 20 pixels the C# row's content is, so both
    // pitches carry the same 0.8 over the C#'s 30 and 24.
    assert!((regular - 30.8).abs() < 0.5, "regular: {regular}");
    assert!((regular - compact - 6.0).abs() < 0.5, "compact: {compact}");
    // From the folder's text to its first session's: the folder row's lower half gains 6
    // pixels (its room below, inside and outside its chrome, 7 become 1) and the session
    // row's upper half 3.
    let gain = folder_pitch(false) - folder_pitch(true);
    assert!((gain - 9.0).abs() < 0.5, "the folder's part: {gain}");
}

/// The session `id` of the fixture, as the tree summarizes it.
fn summary(id: &str) -> heimdall_app::ProfileSummary {
    let dir = tempfile::tempdir().expect("dir");
    app(dir.path(), false)
        .profile_summary(&ProfileId::new(id))
        .expect("a session")
}

/// What clicking `label` in `entries` sends, a greyed entry sending nothing.
fn menu_choice(entries: iced::Element<'_, Message>, label: &str) -> Vec<String> {
    let mut ui = common::simulator(settings(), WINDOW, entries);
    ui.click(label).expect(label);
    ui.into_messages()
        .filter_map(|message| match message {
            Message::MenuChoice(message) => Some(format!("{message:?}")),
            _ => None,
        })
        .collect()
}

#[test]
fn a_folders_menu_moves_it_up_or_down_and_greys_the_entry_at_an_edge() {
    let menu = |up, down| {
        heimdall_ui::tree_view::folder_menu_entries(
            "Production",
            0,
            (false, false),
            MoveSteps { up, down },
        )
    };
    assert_eq!(
        menu_choice(menu(true, true), "Move up"),
        ["NudgeFolder(Production, false)"]
    );
    assert_eq!(
        menu_choice(menu(true, true), "Move down"),
        ["NudgeFolder(Production, true)"]
    );
    assert!(
        menu_choice(menu(false, true), "Move up").is_empty(),
        "first"
    );
    assert!(
        menu_choice(menu(true, false), "Move down").is_empty(),
        "last"
    );
    // "(No Folder)" is no folder: it has neither entry.
    let none = heimdall_ui::tree_view::folder_menu_entries(
        heimdall_app::NO_FOLDER,
        0,
        (false, false),
        MoveSteps::default(),
    );
    let mut ui = common::simulator(settings(), WINDOW, none);
    assert!(ui.find("Move up").is_err());
}

#[test]
fn a_sessions_menu_moves_it_up_or_down_and_greys_the_entry_at_an_edge() {
    let menu = |up, down| {
        let profile = summary("a");
        heimdall_ui::tree_view::menu_entries(
            &TreeMenu::Profile(profile.id.clone()),
            Some(&profile),
            &[],
            (true, false, false),
            MoveSteps { up, down },
        )
    };
    assert_eq!(
        menu_choice(menu(true, true), "Move up"),
        ["NudgeProfile(a, false)"]
    );
    assert_eq!(
        menu_choice(menu(true, true), "Move down"),
        ["NudgeProfile(a, true)"]
    );
    assert!(
        menu_choice(menu(false, true), "Move up").is_empty(),
        "first"
    );
    assert!(
        menu_choice(menu(true, false), "Move down").is_empty(),
        "last"
    );
}

/// How far under the last row the tree's empty area is clicked.
const BELOW_THE_ROWS: f32 = 120.0;

#[test]
fn the_tree_area_menu_offers_the_top_level_sort_only_where_a_folder_was_placed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut core = app(dir.path(), false);
    core.update(AppMessage::Folder(heimdall_app::FolderMessage::New {
        parent: String::new(),
    }));
    core.update(AppMessage::Folder(heimdall_app::FolderMessage::NameEdited(
        "Staging".to_owned(),
    )));
    core.update(AppMessage::ConfirmDialog);
    let mut shell = Shell::with_app(core);
    let label = "Sort top-level folders A to Z";
    {
        // A right click beside the rows, under the last one, is the tree area's menu.
        let mut ui = simulator(&shell);
        let last = ui.find("server c").expect("the last row").bounds().center();
        ui.point_at(iced::Point::new(last.x, last.y + BELOW_THE_ROWS));
        ui.simulate([
            iced::Event::Mouse(iced::mouse::Event::ButtonPressed(
                iced::mouse::Button::Right,
            )),
            iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
                iced::mouse::Button::Right,
            )),
        ]);
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, Message::OpenTreeMenu(TreeMenu::TreeArea)))
        );
    }
    let _ = shell.update(Message::OpenTreeMenu(TreeMenu::TreeArea));
    assert!(simulator(&shell).find(label).is_err(), "nothing arranged");
    let _ = shell.update(Message::CloseTreeMenu);
    let _ = shell.update(Message::App(AppMessage::NudgeFolder {
        path: "Staging".to_owned(),
        down: false,
    }));
    let _ = shell.update(Message::OpenTreeMenu(TreeMenu::TreeArea));
    assert!(simulator(&shell).find(label).is_ok());
    let _ = shell.update(Message::OpenTreeMenu(TreeMenu::Add));
    assert!(
        simulator(&shell).find(label).is_err(),
        "the \"+\" menu has no sort, as the C# one"
    );
}

/// Folders enough to push the last ones under the tree's foot at [`WINDOW`]'s height.
const FOLDERS_PAST_THE_FOOT: usize = 40;

#[test]
fn a_sorted_folder_out_of_view_is_scrolled_into_view() {
    let dir = tempfile::tempdir().expect("dir");
    let mut core = app(dir.path(), false);
    let new_folder = |core: &mut App, parent: &str, name: String| {
        core.update(AppMessage::Folder(heimdall_app::FolderMessage::New {
            parent: parent.to_owned(),
        }));
        core.update(AppMessage::Folder(heimdall_app::FolderMessage::NameEdited(
            name,
        )));
        core.update(AppMessage::ConfirmDialog);
    };
    for index in 0..FOLDERS_PAST_THE_FOOT {
        new_folder(&mut core, "", format!("F{index:02}"));
    }
    new_folder(&mut core, "F38", "one".to_owned());
    new_folder(&mut core, "F38", "two".to_owned());
    let mut shell = Shell::with_app(core);
    let _ = shell.update(Message::App(AppMessage::NudgeFolder {
        path: "F38/two".to_owned(),
        down: false,
    }));
    let _ = shell.update(Message::App(AppMessage::Folder(
        heimdall_app::FolderMessage::SortAlphabetically("F38".to_owned()),
    )));
    let (path, count) = shell.app().folder_reveal().expect("asked");
    assert_eq!(path, "F38");
    let mut ui = simulator(&shell);
    let row = ui.find(tree_reveal_id(count)).expect("its row");
    let shown = row.visible_bounds().expect("scrolled into view");
    assert!(
        (shown.height - row.bounds().height).abs() < 0.5,
        "seen whole: {shown:?} of {:?}",
        row.bounds()
    );
}

#[test]
fn a_folder_taking_the_cursor_ends_the_keyboards_range() {
    let dir = tempfile::tempdir().expect("dir");
    let mut core = app(dir.path(), false);
    core.update(AppMessage::Folder(heimdall_app::FolderMessage::New {
        parent: String::new(),
    }));
    core.update(AppMessage::Folder(heimdall_app::FolderMessage::NameEdited(
        "Staging".to_owned(),
    )));
    core.update(AppMessage::ConfirmDialog);
    let mut shell = Shell::with_app(core);
    let _ = shell.update(Message::TreeClick(ProfileId::new("a")));
    let _ = shell.update(Message::FilesKey(FilesKey::ExtendNext));
    let _ = shell.update(Message::App(AppMessage::NudgeFolder {
        path: "Staging".to_owned(),
        down: false,
    }));
    // Ctrl+Space acts on the row the keyboard is on, now the folder: nothing to add.
    let _ = shell.update(Message::FilesKey(FilesKey::ToggleMark));
    assert_eq!(shell.app().selected_folder.as_deref(), Some("Staging"));
    assert!(shell.app().selected_profiles().is_empty());
    assert_eq!(shell.app().selected_profile, None);
}
