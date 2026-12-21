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

//! The folders on a row of their own, as the C# `SessionTabGroupsOnOwnRow`, and the tool tabs
//! as a group of their own: the folds follow the tab shown, a header selects the tab last used
//! in its folder, and a hidden folder says the worst state among its tabs.

use std::path::Path;
use std::sync::Arc;

use heimdall_app::tools::{ToolContext, ToolId};
use heimdall_app::{
    App, AppConfig, AttemptId, ConnectionEvent, Effect, InputSink, Message, SettingsMessage,
    SettingsTransferMessage, TabGroup, TabGroupAttention, TabGroupKey, TabId, TabMenuMessage,
    ToolsMessage, UiError,
};
use heimdall_core::profile::{ProfileId, SshProfile, ToolProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, SessionClosed, TerminalSize};
use heimdall_term::GridSize;

/// A session's input that goes nowhere.
#[derive(Debug)]
struct NullSink;

impl InputSink for NullSink {
    fn write(&self, _bytes: Vec<u8>) -> Result<(), SessionClosed> {
        Ok(())
    }
    fn resize(&self, _size: TerminalSize) -> Result<(), SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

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

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([
        profile("a", Some("Lab/Web")),
        profile("b", Some("Prod")),
        profile("d", Some("Dev")),
        profile("c", None),
    ]);
    store.merge_tools([ToolProfile {
        id: ProfileId::new("saved-hash"),
        name: "Saved hash".to_owned(),
        group: Some("Lab".to_owned()),
        tool: ToolId::Hash.code().to_owned(),
        host: None,
        port: None,
    }]);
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

/// Opens profile `id`, connected, and the attempt that did it.
fn open(app: &mut App, id: &str) -> (TabId, AttemptId) {
    let (tab, attempt) = match app
        .update(Message::OpenProfile(ProfileId::new(id)))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("expected one Connect, got {other:?}"),
    };
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Connected {
            input: Arc::new(NullSink),
        },
    });
    (tab, attempt)
}

fn open_tool(app: &mut App, tool: ToolId) -> TabId {
    app.update(Message::Tools(ToolsMessage::Open {
        tool,
        title: "tool".to_owned(),
        context: ToolContext::default(),
    }));
    shown(app)
}

fn menu(app: &mut App, message: TabMenuMessage) {
    app.update(Message::TabMenu(message));
}

fn on_own_row(app: &mut App) {
    menu(app, TabMenuMessage::ToggleGroupByFolder);
    menu(app, TabMenuMessage::ToggleGroupsOnOwnRow);
    assert!(app.tab_group_row_active());
}

fn shown(app: &App) -> TabId {
    app.shown_tab().expect("a tab is shown").id
}

fn select(app: &mut App, tab: TabId) {
    app.update(Message::SelectTab(tab));
}

/// Closes `tab`, a live session asking first.
fn close(app: &mut App, tab: TabId) {
    app.update(Message::RequestCloseTab(tab));
    app.update(Message::ConfirmDialog);
    assert!(app.tab(tab).is_none(), "closed");
}

fn folded(app: &App, tab: TabId) -> bool {
    app.folder_folded(app.tab(tab).expect("tab"))
}

fn strip(app: &App) -> Vec<TabId> {
    app.strip().iter().map(|tab| tab.id).collect()
}

/// (key, shown) of the headers, in order.
fn headers(app: &App) -> Vec<(String, bool)> {
    app.tab_group_headers()
        .into_iter()
        .map(|header| (header.key, header.shown))
        .collect()
}

#[test]
fn the_row_shows_the_folder_of_the_shown_tab_and_folds_every_other() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let (b1, _) = open(&mut app, "b");
    let (a2, _) = open(&mut app, "a");
    let (c1, _) = open(&mut app, "c");
    on_own_row(&mut app);
    // The tab shown is in no folder and none was shown before: every folder is folded, from an
    // empty set of folds.
    assert_eq!(shown(&app), c1);
    assert!(folded(&app, a1) && folded(&app, a2) && folded(&app, b1));
    assert_eq!(
        app.reachable_tabs(),
        [c1],
        "Ctrl+Tab reaches what is visible"
    );

    select(&mut app, a1);
    assert!(!folded(&app, a1) && !folded(&app, a2));
    assert!(folded(&app, b1));
    assert_eq!(app.reachable_tabs(), [a1, a2, c1]);

    select(&mut app, b1);
    assert!(folded(&app, a1) && folded(&app, a2) && !folded(&app, b1));
    assert_eq!(app.reachable_tabs(), [b1, c1]);
}

#[test]
fn a_tab_in_no_folder_leaves_the_last_folder_shown() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let (b1, _) = open(&mut app, "b");
    let (c1, _) = open(&mut app, "c");
    on_own_row(&mut app);
    select(&mut app, b1);
    select(&mut app, c1);
    assert!(!folded(&app, b1), "the folder shown last stays shown");
    assert!(folded(&app, a1));
    // It goes once its last tab does.
    close(&mut app, b1);
    assert!(folded(&app, a1), "no folder is shown any longer");
}

#[test]
fn a_header_selects_the_tab_last_used_in_its_folder_else_its_first() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let (a2, _) = open(&mut app, "a");
    let (b1, _) = open(&mut app, "b");
    on_own_row(&mut app);
    select(&mut app, a2);
    select(&mut app, b1);
    menu(
        &mut app,
        TabMenuMessage::ShowGroup(TabGroupKey::Folder("lab/web".to_owned())),
    );
    assert_eq!(shown(&app), a2, "the tab last used there");
    // Forgotten with the tab: the first is shown instead.
    select(&mut app, b1);
    close(&mut app, a2);
    menu(
        &mut app,
        TabMenuMessage::ShowGroup(TabGroupKey::Folder("lab/web".to_owned())),
    );
    assert_eq!(shown(&app), a1);
    // A key no folder answers to changes nothing.
    menu(
        &mut app,
        TabMenuMessage::ShowGroup(TabGroupKey::Folder("nowhere".to_owned())),
    );
    assert_eq!(shown(&app), a1);
}

#[test]
fn a_header_shows_nothing_while_the_folders_are_not_on_their_own_row() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let (b1, _) = open(&mut app, "b");
    menu(&mut app, TabMenuMessage::ToggleGroupByFolder);
    assert!(app.tab_group_headers().is_empty());
    select(&mut app, b1);
    menu(
        &mut app,
        TabMenuMessage::ShowGroup(TabGroupKey::Folder("lab/web".to_owned())),
    );
    assert_eq!(shown(&app), b1);
    let _ = a1;
}

#[test]
fn folding_by_hand_does_nothing_on_the_row() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let (b1, _) = open(&mut app, "b");
    on_own_row(&mut app);
    select(&mut app, a1);
    menu(&mut app, TabMenuMessage::ToggleFolderFold(a1));
    assert!(!folded(&app, a1), "the folder shown stays open");
    menu(&mut app, TabMenuMessage::ToggleFolderFold(b1));
    assert!(folded(&app, b1), "and the folded one stays folded");
    menu(&mut app, TabMenuMessage::FoldOtherFolders(b1));
    assert_eq!(shown(&app), a1, "nothing moved");
    assert!(!folded(&app, a1) && folded(&app, b1));
}

#[test]
fn leaving_the_row_unfolds_every_folder_and_forgets_what_it_remembered() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let (a2, _) = open(&mut app, "a");
    let (b1, _) = open(&mut app, "b");
    on_own_row(&mut app);
    select(&mut app, a2);
    select(&mut app, b1);
    assert!(folded(&app, a1));
    menu(&mut app, TabMenuMessage::ToggleGroupsOnOwnRow);
    assert!(!app.tab_group_row_active());
    assert!(!folded(&app, a1) && !folded(&app, a2) && !folded(&app, b1));
    // Back on the row, the tab last used in "Lab/Web" is no longer remembered.
    menu(&mut app, TabMenuMessage::ToggleGroupsOnOwnRow);
    menu(
        &mut app,
        TabMenuMessage::ShowGroup(TabGroupKey::Folder("lab/web".to_owned())),
    );
    assert_eq!(shown(&app), a1, "the first, nothing being remembered");
}

#[test]
fn leaving_the_row_forgets_the_folder_shown_last_too() {
    for by_row in [true, false] {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = app(dir.path());
        let (a1, _) = open(&mut app, "a");
        let (b1, _) = open(&mut app, "b");
        let (c1, _) = open(&mut app, "c");
        on_own_row(&mut app);
        select(&mut app, b1);
        select(&mut app, c1);
        assert!(!folded(&app, b1), "the folder shown last stays shown");
        let toggle = if by_row {
            TabMenuMessage::ToggleGroupsOnOwnRow
        } else {
            TabMenuMessage::ToggleGroupByFolder
        };
        menu(&mut app, toggle.clone());
        assert!(!app.tab_group_row_active());
        menu(&mut app, toggle);
        assert!(app.tab_group_row_active());
        // Back on the row with the tab shown in no folder: the folder shown before is not
        // remembered, so every folder is folded.
        assert_eq!(shown(&app), c1);
        assert!(folded(&app, a1) && folded(&app, b1));
    }
}

#[test]
fn settings_imported_that_end_the_row_unfold_every_folder_too() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let (b1, _) = open(&mut app, "b");
    on_own_row(&mut app);
    select(&mut app, b1);
    assert!(folded(&app, a1));
    // A file whose settings gather the tabs by folder no longer, nor put them on a row.
    let (text, _) = heimdall_core::settings::Settings::default().export(None, false);
    app.update(Message::SettingsTransfer(SettingsTransferMessage::Read(
        Ok(text),
    )));
    app.update(Message::ConfirmDialog);
    assert!(!app.tab_group_row_active(), "the import ended the row");
    assert!(!folded(&app, a1) && !folded(&app, b1));
}

#[test]
fn gathering_the_tabs_no_longer_ends_the_row_and_unfolds_too() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let (b1, _) = open(&mut app, "b");
    on_own_row(&mut app);
    select(&mut app, b1);
    assert!(folded(&app, a1));
    menu(&mut app, TabMenuMessage::ToggleGroupByFolder);
    assert!(!app.tab_group_row_active());
    assert!(!folded(&app, a1));
}

#[test]
fn the_headers_follow_the_strip_with_their_counts_and_the_folder_shown() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    open(&mut app, "b");
    open(&mut app, "a");
    open(&mut app, "c");
    on_own_row(&mut app);
    select(&mut app, a1);
    assert_eq!(
        headers(&app),
        [("lab/web".to_owned(), true), ("prod".to_owned(), false)],
        "the tab in no folder has no header"
    );
    let counts: Vec<usize> = app
        .tab_group_headers()
        .iter()
        .map(|header| header.count)
        .collect();
    assert_eq!(counts, [2, 1]);
    assert_eq!(
        app.tab_group_headers()[0].group,
        TabGroupKey::Folder("Lab/Web".to_owned()),
        "the path as the tab carries it"
    );
}

#[test]
fn a_hidden_header_says_the_worst_state_among_its_tabs_a_shown_one_none() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let (b1, endedev_attempt) = open(&mut app, "b");
    let (b2, failing_attempt) = open(&mut app, "b");
    let (d1, dev_attempt) = open(&mut app, "d");
    on_own_row(&mut app);
    select(&mut app, a1);
    let attention = |app: &App| -> Vec<TabGroupAttention> {
        app.tab_group_headers()
            .iter()
            .map(|header| header.attention)
            .collect()
    };
    assert_eq!(attention(&app), [TabGroupAttention::None; 3]);

    // One tab of "Prod" ended: a ring on its header.
    app.update(Message::Connection {
        tab: b1,
        attempt: endedev_attempt,
        event: ConnectionEvent::Closed { exit_status: None },
    });
    assert_eq!(
        attention(&app),
        [
            TabGroupAttention::None,
            TabGroupAttention::Disconnected,
            TabGroupAttention::None
        ]
    );
    // Another failed: the failure wins over the ended one.
    app.update(Message::Connection {
        tab: b2,
        attempt: failing_attempt,
        event: ConnectionEvent::Failed(UiError::Timeout),
    });
    assert_eq!(
        app.tab_group_headers()[1].attention,
        TabGroupAttention::Failed
    );
    // "Dev" failed too; the folder shown never carries a mark, whatever its tabs are.
    app.update(Message::Connection {
        tab: d1,
        attempt: dev_attempt,
        event: ConnectionEvent::Failed(UiError::Timeout),
    });
    assert_eq!(
        app.tab_group_headers()[2].attention,
        TabGroupAttention::Failed
    );
    select(&mut app, d1);
    let shown_header = &app.tab_group_headers()[2];
    assert!(shown_header.shown);
    assert_eq!(shown_header.attention, TabGroupAttention::None);
    assert_eq!(
        app.tab_group_headers()[1].attention,
        TabGroupAttention::Failed,
        "now hidden: still the worst"
    );
}

#[test]
fn a_tool_tab_left_in_no_folder_is_in_the_tools_group_while_grouped() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let tool = open_tool(&mut app, ToolId::Hash);
    let (a2, _) = open(&mut app, "a");
    let group = |app: &App, tab| app.tab_group_of(app.tab(tab).expect("tab"));
    assert_eq!(
        group(&app, tool),
        None,
        "not while the tabs are not gathered"
    );
    menu(&mut app, TabMenuMessage::ToggleGroupByFolder);
    assert_eq!(group(&app, tool), Some(TabGroupKey::Tools));
    assert_eq!(
        group(&app, a1),
        Some(TabGroupKey::Folder("Lab/Web".to_owned()))
    );
    // Gathered like a folder, where its first tab stands.
    assert_eq!(strip(&app), [a1, a2, tool]);
    // Pinned, it is in no group.
    menu(&mut app, TabMenuMessage::Pin(tool));
    assert_eq!(group(&app, tool), None);
}

#[test]
fn the_tool_tabs_fold_close_and_are_counted_as_a_group_of_their_own() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let hash = open_tool(&mut app, ToolId::Hash);
    let json = open_tool(&mut app, ToolId::JsonFormatter);
    let (c1, _) = open(&mut app, "c");
    menu(&mut app, TabMenuMessage::ToggleGroupByFolder);
    assert!(app.has_other_folder(hash), "the folder is another group");
    assert!(app.has_other_folder(a1));
    // The group of a tool tab is the tool tabs: closing it closes them and nothing else.
    assert_eq!(
        app.tab_group(hash, TabGroup::Folder),
        [hash, json],
        "the tool tabs together"
    );
    assert!(app.tab_group(c1, TabGroup::Folder).is_empty());
    // A fold takes the two away together, the tab in no folder shown.
    menu(&mut app, TabMenuMessage::ToggleFolderFold(json));
    assert!(folded(&app, hash) && folded(&app, json));
    assert!(!folded(&app, a1));
    assert_eq!(app.reachable_tabs(), [a1, c1]);
    menu(&mut app, TabMenuMessage::ToggleFolderFold(hash));
    assert!(!folded(&app, json));
}

#[test]
fn the_tool_tabs_have_a_header_of_their_own_and_no_folder_label() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (a1, _) = open(&mut app, "a");
    let hash = open_tool(&mut app, ToolId::Hash);
    on_own_row(&mut app);
    select(&mut app, a1);
    let found = app.tab_group_headers();
    assert_eq!(found.len(), 2);
    assert_eq!(found[1].group, TabGroupKey::Tools);
    assert_eq!(found[1].key, "::tools");
    assert!(!found[1].shown);
    assert_eq!(
        found[1].attention,
        TabGroupAttention::None,
        "a tool has no state"
    );
    assert!(
        !app.tab_folder_labels()
            .keys()
            .any(|key| key.contains("tools")),
        "the naming choice never reaches the tool tabs"
    );
    // A click on it shows the tool tabs.
    menu(&mut app, TabMenuMessage::ShowGroup(TabGroupKey::Tools));
    assert_eq!(shown(&app), hash);
    assert!(folded(&app, a1));
}

#[test]
fn a_tool_entry_saved_in_a_folder_groups_under_it_and_a_loose_tool_under_tools() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let loose = open_tool(&mut app, ToolId::JsonFormatter);
    app.update(Message::Tools(ToolsMessage::OpenEntry(ProfileId::new(
        "saved-hash",
    ))));
    let saved = shown(&app);
    assert_ne!(saved, loose);
    menu(&mut app, TabMenuMessage::ToggleGroupByFolder);
    let group = |tab| app.tab_group_of(app.tab(tab).expect("tab"));
    assert_eq!(group(saved), Some(TabGroupKey::Folder("Lab".to_owned())));
    assert_eq!(group(loose), Some(TabGroupKey::Tools));
}

#[test]
fn a_loose_tool_tab_is_not_taken_for_an_entry_of_the_same_tool() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let loose = open_tool(&mut app, ToolId::Hash);
    let entry = ProfileId::new("saved-hash");
    app.update(Message::Tools(ToolsMessage::OpenEntry(entry.clone())));
    let saved = shown(&app);
    assert_ne!(saved, loose, "the entry gets a tab of its own");
    assert_eq!(strip(&app).len(), 2);
    menu(&mut app, TabMenuMessage::ToggleGroupByFolder);
    let group = |app: &App, tab| app.tab_group_of(app.tab(tab).expect("tab"));
    assert_eq!(
        group(&app, saved),
        Some(TabGroupKey::Folder("Lab".to_owned()))
    );
    assert_eq!(
        group(&app, loose),
        Some(TabGroupKey::Tools),
        "the loose tab stays in the tool tabs"
    );
    // Opened again, the entry shows its own tab and opens none.
    select(&mut app, loose);
    app.update(Message::Tools(ToolsMessage::OpenEntry(entry)));
    assert_eq!(shown(&app), saved);
    assert_eq!(strip(&app).len(), 2);
}

#[test]
fn the_row_ends_by_either_choice_and_forgets_what_it_remembered_both_ways() {
    for by_row in [true, false] {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = app(dir.path());
        let (a1, _) = open(&mut app, "a");
        let (a2, _) = open(&mut app, "a");
        let (b1, _) = open(&mut app, "b");
        on_own_row(&mut app);
        select(&mut app, a2);
        select(&mut app, b1);
        assert!(folded(&app, a1));
        menu(
            &mut app,
            if by_row {
                TabMenuMessage::ToggleGroupsOnOwnRow
            } else {
                TabMenuMessage::ToggleGroupByFolder
            },
        );
        assert!(!app.tab_group_row_active());
        assert!(!folded(&app, a1) && !folded(&app, a2) && !folded(&app, b1));
        // Both are back: the tab last used in "Lab/Web" is forgotten.
        if by_row {
            menu(&mut app, TabMenuMessage::ToggleGroupsOnOwnRow);
        } else {
            menu(&mut app, TabMenuMessage::ToggleGroupByFolder);
        }
        assert!(app.tab_group_row_active());
        menu(
            &mut app,
            TabMenuMessage::ShowGroup(TabGroupKey::Folder("lab/web".to_owned())),
        );
        assert_eq!(shown(&app), a1, "by_row {by_row}: the first one");
    }
}

#[test]
fn the_tool_tabs_are_gathered_where_the_first_of_them_stands() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let hash = open_tool(&mut app, ToolId::Hash);
    let (a1, _) = open(&mut app, "a");
    let json = open_tool(&mut app, ToolId::JsonFormatter);
    assert_eq!(strip(&app), [hash, a1, json], "in the order of opening");
    menu(&mut app, TabMenuMessage::ToggleGroupByFolder);
    assert_eq!(strip(&app), [hash, json, a1]);
}
