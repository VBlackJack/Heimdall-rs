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

//! The copy gestures of a terminal: selecting copies, or, where the setting says not to, a
//! right click or Ctrl+C copies the selection and drops it.

use std::path::Path;
use std::sync::{Arc, Mutex};

use heimdall_app::{
    App, AppConfig, AttemptId, BroadcastMessage, ConnectionEvent, Effect, InputSink, KeyInput,
    Message, PointerInput, SettingsMessage, TabId,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, SessionClosed, TerminalSize};
use heimdall_term::{
    CellPoint, FindDirection, GridSize, Key, KeyLocation, Modifiers, MouseAction, MouseButton,
};

/// Records what the application sends to a session.
#[derive(Debug, Default)]
struct RecordingSink {
    written: Mutex<Vec<u8>>,
}

impl RecordingSink {
    fn taken(&self) -> Vec<u8> {
        std::mem::take(&mut *self.written.lock().expect("written"))
    }
}

impl InputSink for RecordingSink {
    fn write(&self, bytes: Vec<u8>) -> Result<(), SessionClosed> {
        self.written.lock().expect("written").extend(bytes);
        Ok(())
    }
    fn resize(&self, _size: TerminalSize) -> Result<(), SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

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

struct Session {
    app: App,
    tab: TabId,
    attempt: AttemptId,
    sink: Arc<RecordingSink>,
    _dir: tempfile::TempDir,
}

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([profile("a"), profile("b")]);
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

fn open(app: &mut App, id: &str) -> (TabId, AttemptId, Arc<RecordingSink>) {
    let (tab, attempt) = match app
        .update(Message::OpenProfile(ProfileId::new(id)))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("expected one Connect, got {other:?}"),
    };
    let sink = Arc::new(RecordingSink::default());
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Connected {
            input: sink.clone(),
        },
    });
    (tab, attempt, sink)
}

impl Session {
    /// A session showing "hello world", copying on select or not.
    fn new(copy_on_select: bool) -> Self {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = app(dir.path());
        app.update(Message::Settings(SettingsMessage::TerminalCopyOnSelect(
            copy_on_select,
        )));
        let (tab, attempt, sink) = open(&mut app, "a");
        let mut session = Self {
            app,
            tab,
            attempt,
            sink,
            _dir: dir,
        };
        session.output(b"hello world");
        session
    }

    fn output(&mut self, bytes: &[u8]) {
        self.app.update(Message::Connection {
            tab: self.tab,
            attempt: self.attempt,
            event: ConnectionEvent::Output(bytes.to_vec()),
        });
    }

    fn pointer(&mut self, action: MouseAction, col: usize, shift: bool) -> Vec<Effect> {
        self.app.update(Message::Pointer {
            tab: self.tab,
            input: PointerInput {
                at: CellPoint {
                    row: 0,
                    col,
                    // A drag from the left of its first cell to the right of its last.
                    right_half: !matches!(action, MouseAction::Press(MouseButton::Left)),
                },
                action,
                modifiers: Modifiers {
                    shift,
                    ..Modifiers::default()
                },
                clicks: 1,
            },
        })
    }

    /// Drags over "hello", Shift held when the program tracks the mouse.
    fn select(&mut self, shift: bool) -> Vec<Effect> {
        self.pointer(MouseAction::Press(MouseButton::Left), 0, shift);
        let held = Some(MouseButton::Left);
        self.pointer(MouseAction::Motion { held }, 4, shift);
        self.pointer(MouseAction::Release(MouseButton::Left), 4, shift)
    }

    fn right_press(&mut self) -> Vec<Effect> {
        self.pointer(MouseAction::Press(MouseButton::Right), 2, false)
    }

    fn ctrl_c(&mut self) -> Vec<Effect> {
        self.app.update(Message::CopySelection {
            tab: self.tab,
            input: KeyInput {
                key: Key::Character('c'),
                text: Some("\u{3}".to_owned()),
                physical_digit: None,
                location: KeyLocation::Standard,
                modifiers: Modifiers {
                    ctrl: true,
                    ..Modifiers::default()
                },
            },
        })
    }

    fn typed(&mut self, c: char) {
        self.app.update(Message::Key {
            tab: self.tab,
            input: KeyInput {
                key: Key::Character(c),
                text: Some(c.to_string()),
                physical_digit: None,
                location: KeyLocation::Standard,
                modifiers: Modifiers::default(),
            },
        });
    }

    fn selected(&self) -> Option<String> {
        self.app
            .tab(self.tab)
            .expect("tab")
            .terminal
            .selected_text()
    }
}

fn copied(effects: &[Effect]) -> Option<&str> {
    match effects {
        [Effect::WriteClipboard(text)] => Some(text),
        _ => None,
    }
}

fn pastes(effects: &[Effect]) -> bool {
    matches!(effects, [Effect::ReadClipboard { .. }])
}

#[test]
fn by_default_releasing_copies_and_a_right_click_pastes_keeping_the_selection() {
    let mut session = Session::new(true);
    assert_eq!(copied(&session.select(false)), Some("hello"));
    assert!(pastes(&session.right_press()));
    assert!(session.ctrl_c().is_empty(), "no such gesture");
    session.typed('x');
    assert_eq!(session.selected().as_deref(), Some("hello"));
}

#[test]
fn off_releasing_copies_nothing_and_a_right_click_copies_once_then_pastes() {
    let mut session = Session::new(false);
    assert!(session.select(false).is_empty());
    assert_eq!(copied(&session.right_press()), Some("hello"));
    assert_eq!(session.selected(), None);
    assert!(pastes(&session.right_press()));
}

#[test]
fn off_ctrl_c_copies_once_and_reaches_no_session_under_broadcast() {
    let mut session = Session::new(false);
    let (_, _, other) = open(&mut session.app, "b");
    session
        .app
        .update(Message::Broadcast(BroadcastMessage::Scope));
    session
        .app
        .update(Message::Broadcast(BroadcastMessage::Toggle));
    session.app.update(Message::ConfirmDialog);
    assert!(session.app.broadcasting());
    session.select(false);
    session.sink.taken();
    other.taken();
    assert_eq!(copied(&session.ctrl_c()), Some("hello"));
    assert_eq!(session.selected(), None);
    assert!(session.sink.taken().is_empty() && other.taken().is_empty());
    assert!(session.ctrl_c().is_empty());
}

#[test]
fn off_an_ended_session_still_copies() {
    let mut session = Session::new(false);
    session.app.update(Message::Connection {
        tab: session.tab,
        attempt: session.attempt,
        event: ConnectionEvent::Closed { exit_status: None },
    });
    session.select(false);
    assert_eq!(copied(&session.ctrl_c()), Some("hello"));
    session.select(false);
    assert_eq!(copied(&session.right_press()), Some("hello"));
}

#[test]
fn off_a_bare_click_and_a_selection_out_of_view_leave_both_gestures_as_without_one() {
    let mut session = Session::new(false);
    session.pointer(MouseAction::Press(MouseButton::Left), 2, false);
    session.pointer(MouseAction::Release(MouseButton::Left), 2, false);
    assert!(session.ctrl_c().is_empty());
    assert!(pastes(&session.right_press()));

    session.select(false);
    session.output(&b"\r\n".repeat(60));
    assert_eq!(session.selected().as_deref(), Some("hello"), "still held");
    assert!(session.ctrl_c().is_empty());
    assert!(pastes(&session.right_press()));
}

#[test]
fn off_a_match_of_the_search_is_not_copied() {
    let mut session = Session::new(false);
    session.app.update(Message::FindInTerminal {
        tab: session.tab,
        query: "world".to_owned(),
        match_case: false,
        regex: false,
        direction: FindDirection::Up,
    });
    assert_eq!(session.selected().as_deref(), Some("world"));
    assert!(session.ctrl_c().is_empty());
    assert!(pastes(&session.right_press()));
    // A selection made after it is the user's.
    session.select(false);
    assert_eq!(copied(&session.ctrl_c()), Some("hello"));
}

#[test]
fn off_a_right_click_on_a_selection_is_hidden_from_a_program_tracking_the_mouse() {
    let mut session = Session::new(false);
    session.output(b"\x1b[?1002h\x1b[?1006h");
    session.select(true);
    session.sink.taken();
    assert_eq!(copied(&session.right_press()), Some("hello"));
    let held = Some(MouseButton::Right);
    session.pointer(MouseAction::Motion { held }, 6, false);
    session.pointer(MouseAction::Release(MouseButton::Right), 6, false);
    assert!(session.sink.taken().is_empty(), "no press, no release");
    // With nothing left to copy the program has its mouse back.
    session.right_press();
    session.pointer(MouseAction::Release(MouseButton::Right), 2, false);
    assert!(!session.sink.taken().is_empty());
}

#[test]
fn off_typing_or_pasting_drops_the_selection() {
    let mut session = Session::new(false);
    session.select(false);
    session.typed('x');
    assert_eq!(session.selected(), None);
    session.select(false);
    session.app.update(Message::ClipboardText {
        tab: session.tab,
        text: Some("x".to_owned()),
    });
    assert_eq!(session.selected(), None);
}

#[test]
fn off_ctrl_c_whose_selection_output_erased_interrupts() {
    let mut session = Session::new(false);
    session.select(false);
    // Erases the screen, and the selection with it, after the view saw it.
    session.output(b"\x1b[2J");
    session.sink.taken();
    assert!(session.ctrl_c().is_empty());
    assert_eq!(session.sink.taken(), b"\x03");
}
