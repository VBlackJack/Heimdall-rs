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

//! Ctrl+C in a terminal where selecting copies nothing: what the view sends for it, and
//! for the repeats of the key held.

mod common;

use std::path::Path;
use std::sync::Arc;

use heimdall_app::{
    App, AppConfig, AttemptId, ConnectionEvent, Message as AppMessage, PointerInput,
    SettingsMessage, TabId,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, SessionClosed, TerminalSize};
use heimdall_term::{CellPoint, GridSize, Modifiers, MouseAction, MouseButton};
use heimdall_ui::shell::{Message, Shell};
use heimdall_ui::terminal_view::FONTS;
use iced::keyboard::key::{Code, Physical};
use iced::keyboard::{Event, Key, Location, Modifiers as Held};
use iced::{Settings, Size};

#[derive(Debug)]
struct NullSink;

impl heimdall_app::InputSink for NullSink {
    fn write(&self, _bytes: Vec<u8>) -> Result<(), SessionClosed> {
        Ok(())
    }

    fn resize(&self, _size: TerminalSize) -> Result<(), SessionClosed> {
        Ok(())
    }

    fn close(&self) {}
}

const GRID: GridSize = GridSize { cols: 80, rows: 24 };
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

fn app(dir: &Path) -> App {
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
    // The shell drawn alone: no SFTP pane docked beside a shell connected.
    app.update(AppMessage::Settings(
        heimdall_app::SettingsMessage::SftpBrowser(heimdall_core::settings::SftpBrowser {
            auto_open_on_ssh: false,
            ..heimdall_core::settings::SftpBrowser::default()
        }),
    ));
    app
}

fn open(app: &mut App, id: &str) -> (TabId, AttemptId) {
    match app
        .update(AppMessage::OpenProfile(ProfileId::new(id)))
        .as_slice()
    {
        [heimdall_app::Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("expected one Connect, got {other:?}"),
    }
}

fn simulator(shell: &Shell) -> common::Drawn<'_> {
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    common::simulator(settings, WINDOW, shell.view())
}

/// A window showing a session, "hello" selected in its terminal.
fn selection_shown(dir: &Path, copy_on_select: bool) -> (Shell, TabId) {
    let mut core = app(dir);
    core.update(AppMessage::Settings(SettingsMessage::TerminalCopyOnSelect(
        copy_on_select,
    )));
    let (tab, attempt) = open(&mut core, "a");
    for event in [
        ConnectionEvent::Connected {
            input: Arc::new(NullSink),
        },
        ConnectionEvent::Output(b"hello world".to_vec()),
    ] {
        core.update(AppMessage::Connection {
            tab,
            attempt,
            event,
        });
    }
    let held = Some(MouseButton::Left);
    for (action, col) in [
        (MouseAction::Press(MouseButton::Left), 0),
        (MouseAction::Motion { held }, 4),
        (MouseAction::Release(MouseButton::Left), 4),
    ] {
        core.update(AppMessage::Pointer {
            tab,
            input: PointerInput {
                at: CellPoint {
                    row: 0,
                    col,
                    // A drag from the left of its first cell to the right of its last.
                    right_half: !matches!(action, MouseAction::Press(MouseButton::Left)),
                },
                action,
                modifiers: Modifiers::default(),
                clicks: 1,
            },
        });
    }
    (Shell::with_app(core), tab)
}

fn ctrl_c(repeat: bool) -> iced::Event {
    iced::Event::Keyboard(Event::KeyPressed {
        key: Key::Character("c".into()),
        modified_key: Key::Character("c".into()),
        physical_key: Physical::Code(Code::KeyC),
        location: Location::Standard,
        modifiers: Held::CTRL,
        text: Some("\u{3}".into()),
        repeat,
    })
}

fn release_c() -> iced::Event {
    iced::Event::Keyboard(Event::KeyReleased {
        key: Key::Character("c".into()),
        modified_key: Key::Character("c".into()),
        physical_key: Physical::Code(Code::KeyC),
        location: Location::Standard,
        modifiers: Held::CTRL,
    })
}

/// What the terminal sent: copies of the selection, then keys for the session.
fn sent(shell: &Shell, events: Vec<iced::Event>) -> (usize, usize) {
    let mut ui = simulator(shell);
    ui.simulate(events);
    let mut counts = (0, 0);
    for message in ui.into_messages() {
        match message {
            Message::App(AppMessage::CopySelection { .. }) => counts.0 += 1,
            Message::App(AppMessage::Key { .. }) => counts.1 += 1,
            _ => {}
        }
    }
    counts
}

#[test]
fn off_ctrl_c_copies_and_its_repeats_reach_nobody_until_c_is_released() {
    let dir = tempfile::tempdir().expect("dir");
    let (shell, _) = selection_shown(dir.path(), false);
    assert_eq!(
        sent(&shell, vec![ctrl_c(false), ctrl_c(true), ctrl_c(true)]),
        (1, 0)
    );
    // Released, then pressed again with the selection still there in this drawing: a copy.
    assert_eq!(
        sent(&shell, vec![ctrl_c(false), release_c(), ctrl_c(false)]),
        (2, 0)
    );
}

#[test]
fn by_default_ctrl_c_and_its_repeats_reach_the_session() {
    let dir = tempfile::tempdir().expect("dir");
    let (shell, _) = selection_shown(dir.path(), true);
    assert_eq!(sent(&shell, vec![ctrl_c(false), ctrl_c(true)]), (0, 2));
}
