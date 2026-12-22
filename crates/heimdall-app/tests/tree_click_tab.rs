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

//! The tab a single click on a session of the tree shows, as the C#
//! `TreeClickActivationDecision`: none when the tab shown holds the session already; else the
//! first tab of the strip holding it in any pane, else a window it is detached to.

use std::path::Path;

use heimdall_app::split::{Axis, Placement, SplitMessage};
use heimdall_app::{
    App, AppConfig, Effect, FloatMessage, Message, SettingsMessage, TabId, TabMenuMessage,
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

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([profile("a", None), profile("b", None), profile("c", None)]);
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

fn clicked(app: &App, id: &str) -> Option<TabId> {
    app.tree_click_tab(&ProfileId::new(id))
}

#[test]
fn a_session_with_no_tab_shows_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert_eq!(clicked(&app, "a"), None);
    open(&mut app, "b");
    assert_eq!(clicked(&app, "a"), None, "only another session is open");
}

#[test]
fn the_tab_shown_holding_the_session_is_left_as_it_is() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    open(&mut app, "a");
    open(&mut app, "b");
    let second = open(&mut app, "a");
    assert_eq!(app.active_tab().map(|tab| tab.id), Some(second));
    assert_eq!(clicked(&app, "a"), None, "its second tab is the one shown");
}

#[test]
fn another_tab_shown_gives_the_first_tab_of_the_strip_holding_the_session() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let first = open(&mut app, "a");
    let other = open(&mut app, "b");
    let second = open(&mut app, "a");
    app.update(Message::SelectTab(other));
    assert_eq!(clicked(&app, "a"), Some(first));
    // The strip's order, not the order of opening: a pinned tab comes first.
    app.update(Message::TabMenu(TabMenuMessage::Pin(second)));
    assert_eq!(clicked(&app, "a"), Some(second));
}

#[test]
fn a_pane_of_a_split_gives_its_host_and_the_split_shown_holds_it_already() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let host = open(&mut app, "a");
    let pane = open(&mut app, "b");
    let other = open(&mut app, "c");
    app.update(Message::Split(SplitMessage::Merge {
        host,
        tab: pane,
        axis: Axis::SideBySide,
        placement: Placement::Second,
    }));
    app.update(Message::SelectTab(other));
    assert_eq!(clicked(&app, "b"), Some(host), "the host, not the pane");
    app.update(Message::SelectTab(host));
    assert_eq!(
        clicked(&app, "b"),
        None,
        "the split shown holds it in a pane"
    );
    assert_eq!(clicked(&app, "a"), None);
}

#[test]
fn a_session_open_only_in_a_detached_window_gives_that_tab() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let detached = open(&mut app, "a");
    let other = open(&mut app, "b");
    app.update(Message::Float(FloatMessage::Detach(detached)));
    assert!(app.is_floating(detached));
    assert_eq!(clicked(&app, "a"), Some(detached));
    // On the strip, a tab comes before a window.
    let on_strip = open(&mut app, "a");
    app.update(Message::SelectTab(other));
    assert_eq!(clicked(&app, "a"), Some(on_strip));
}
