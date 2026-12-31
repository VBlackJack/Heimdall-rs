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

//! The application state machine, driven by messages as the UI and the driver send them.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heimdall_app::{
    Answer, App, AppConfig, AttemptId, ConnectionEvent, Dialog, Effect, InputSink, KeyInput,
    Message, Phase, PointerInput, QuestionId, QuestionKind, RecoveryStart, TabId, UiError,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{
    AgentSource, KeyboardInteractivePrompt, KeyboardInteractiveQuestion, KnownHosts,
    PasswordQuestion, PublicKey, Secret, SessionClosed, TerminalSize,
};
use heimdall_term::{
    CellPixels, CellPoint, GridSize, Key, KeyLocation, Modifiers, MouseAction, MouseButton,
    NamedKey,
};

const GRID: GridSize = GridSize { cols: 80, rows: 24 };
const CELL: CellPixels = CellPixels {
    width: 9,
    height: 18,
};
const HOST_KEY: &str = include_str!("../../heimdall-ssh/tests/fixtures/hostkeys/host-ed25519.pub");
const OTHER_HOST_KEY: &str =
    include_str!("../../heimdall-ssh/tests/fixtures/hostkeys/host-ed25519-other.pub");

/// Records what the application sends to a session.
#[derive(Debug, Default)]
struct RecordingSink {
    written: Mutex<Vec<u8>>,
    resizes: Mutex<Vec<TerminalSize>>,
    closed: Mutex<bool>,
}

impl RecordingSink {
    fn written(&self) -> Vec<u8> {
        self.written.lock().expect("written").clone()
    }
    fn resizes(&self) -> Vec<TerminalSize> {
        self.resizes.lock().expect("resizes").clone()
    }
    fn closed(&self) -> bool {
        *self.closed.lock().expect("closed")
    }
}

impl InputSink for RecordingSink {
    fn write(&self, bytes: Vec<u8>) -> Result<(), SessionClosed> {
        self.written.lock().expect("written").extend(bytes);
        Ok(())
    }
    fn resize(&self, size: TerminalSize) -> Result<(), SessionClosed> {
        self.resizes.lock().expect("resizes").push(size);
        Ok(())
    }
    fn close(&self) {
        *self.closed.lock().expect("closed") = true;
    }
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

fn config(dir: &Path) -> AppConfig {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([profile("a"), profile("b")]);
    store.save().expect("save");
    AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GRID,
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    }
}

/// Opens a tab and returns its identifiers.
fn open(app: &mut App, id: &str) -> (TabId, AttemptId) {
    let effects = app.update(Message::OpenProfile(ProfileId::new(id)));
    match effects.as_slice() {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("expected one Connect, got {other:?}"),
    }
}

fn event(app: &mut App, tab: TabId, attempt: AttemptId, event: ConnectionEvent) -> Vec<Effect> {
    app.update(Message::Connection {
        tab,
        attempt,
        event,
    })
}

/// Opens a tab and connects it to a recording sink.
fn connected(app: &mut App, id: &str) -> (TabId, AttemptId, Arc<RecordingSink>) {
    let (tab, attempt) = open(app, id);
    let sink = Arc::new(RecordingSink::default());
    event(
        app,
        tab,
        attempt,
        ConnectionEvent::Connected {
            input: sink.clone(),
        },
    );
    (tab, attempt, sink)
}

fn output(app: &mut App, tab: TabId, attempt: AttemptId, bytes: &[u8]) -> Vec<Effect> {
    event(app, tab, attempt, ConnectionEvent::Output(bytes.to_vec()))
}

fn key(text: &str) -> KeyInput {
    KeyInput {
        key: Key::Character(text.chars().next().expect("a character")),
        text: Some(text.to_owned()),
        physical_digit: None,
        location: KeyLocation::Standard,
        modifiers: Modifiers::default(),
    }
}

fn password_question(host: &str) -> QuestionKind {
    QuestionKind::Password(PasswordQuestion {
        host: host.to_owned(),
        port: 22,
        username: "admin".to_owned(),
        attempt: 1,
    })
}

fn question(app: &mut App, tab: TabId, attempt: AttemptId) -> QuestionId {
    let question = QuestionId::fresh();
    event(
        app,
        tab,
        attempt,
        ConnectionEvent::Question {
            question,
            kind: password_question("a.lab"),
        },
    );
    question
}

// ---- opening and identity ---------------------------------------------------------------

#[test]
fn opening_a_profile_connects_at_the_current_grid_size() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let effects = app.update(Message::OpenProfile(ProfileId::new("b")));
    let [Effect::Connect { tab, request, .. }] = effects.as_slice() else {
        panic!("expected Connect, got {effects:?}");
    };
    assert_eq!(request.profile.host, "b.lab");
    assert_eq!(
        (
            request.options.initial_size.cols,
            request.options.initial_size.rows
        ),
        (80, 24)
    );
    assert_eq!(app.active, Some(*tab));
    assert_eq!(app.tab(*tab).expect("tab").phase, Phase::Connecting);
}

#[test]
fn events_of_an_abandoned_attempt_are_ignored_and_its_session_closed() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, old) = open(&mut app, "a");
    let key = Arc::new(PublicKey::from_openssh(HOST_KEY.trim()).expect("key"));
    event(
        &mut app,
        tab,
        old,
        ConnectionEvent::UnknownHostKey {
            host: "a.lab".to_owned(),
            port: 22,
            fingerprint: "SHA256:x".to_owned(),
            key,
            certificate: None,
        },
    );
    let effects = app.update(Message::HostKeyDecision { tab, accept: true });
    let [Effect::Connect { attempt: new, .. }] = effects.as_slice() else {
        panic!("expected a new attempt, got {effects:?}");
    };
    assert_ne!(*new, old);

    output(&mut app, tab, old, b"from the old attempt");
    assert!(
        !app.tab(tab)
            .expect("tab")
            .terminal
            .snapshot()
            .row_text(0)
            .contains("old")
    );
    let stale = Arc::new(RecordingSink::default());
    event(
        &mut app,
        tab,
        old,
        ConnectionEvent::Connected {
            input: stale.clone(),
        },
    );
    assert!(stale.closed(), "a late session is closed, not kept");
    assert_eq!(app.tab(tab).expect("tab").phase, Phase::Connecting);
}

#[test]
fn a_question_for_a_closed_tab_is_cancelled() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt) = open(&mut app, "a");
    event(
        &mut app,
        tab,
        attempt,
        ConnectionEvent::Failed(UiError::Timeout),
    );
    app.update(Message::RequestCloseTab(tab));
    assert!(app.tab(tab).is_none(), "a failed tab closes without asking");
    let question = QuestionId::fresh();
    let effects = event(
        &mut app,
        tab,
        attempt,
        ConnectionEvent::Question {
            question,
            kind: password_question("a.lab"),
        },
    );
    assert!(
        matches!(effects.as_slice(), [Effect::Answer { answer: None, .. }]),
        "{effects:?}"
    );
}

// ---- host keys --------------------------------------------------------------------------

fn unknown_key_event(key: &str) -> ConnectionEvent {
    ConnectionEvent::UnknownHostKey {
        host: "a.lab".to_owned(),
        port: 22,
        fingerprint: "SHA256:x".to_owned(),
        key: Arc::new(PublicKey::from_openssh(key.trim()).expect("key")),
        certificate: None,
    }
}

#[test]
fn accepting_an_unknown_key_records_it_and_reconnects() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt) = open(&mut app, "a");
    event(&mut app, tab, attempt, unknown_key_event(HOST_KEY));
    assert!(matches!(
        app.tab(tab).expect("tab").phase,
        Phase::HostKey { .. }
    ));

    let effects = app.update(Message::HostKeyDecision { tab, accept: true });
    assert!(
        matches!(effects.as_slice(), [Effect::Connect { .. }]),
        "{effects:?}"
    );
    let recorded = KnownHosts::new(dir.path().join("known_hosts"))
        .recorded("a.lab", 22)
        .expect("read");
    assert_eq!(recorded.len(), 1);
}

#[test]
fn a_key_trusted_this_once_connects_serves_later_tabs_and_is_never_recorded() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt) = open(&mut app, "a");
    event(&mut app, tab, attempt, unknown_key_event(HOST_KEY));
    let key = PublicKey::from_openssh(HOST_KEY.trim()).expect("key");

    let effects = app.update(Message::HostKeyTrustOnce(tab));
    let [Effect::Connect { request, .. }] = effects.as_slice() else {
        panic!("expected a new attempt, got {effects:?}");
    };
    assert_eq!(
        request.options.run_trust.keys("a.lab", 22),
        std::slice::from_ref(&key)
    );
    assert_eq!(app.tab(tab).expect("tab").phase, Phase::Connecting);
    assert!(
        !dir.path().join("known_hosts").exists(),
        "for this run only: nothing written"
    );

    // A later tab to the same server is not asked again.
    let effects = app.update(Message::OpenProfile(ProfileId::new("a")));
    let [Effect::Connect { request, .. }] = effects.as_slice() else {
        panic!("expected one Connect, got {effects:?}");
    };
    assert_eq!(request.options.run_trust.keys("a.lab", 22), [key]);
    assert!(request.options.run_trust.keys("b.lab", 22).is_empty());

    // Nothing is asked about: nothing to trust.
    assert!(app.update(Message::HostKeyTrustOnce(tab)).is_empty());
}

#[test]
fn rejecting_an_unknown_key_records_nothing() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt) = open(&mut app, "a");
    event(&mut app, tab, attempt, unknown_key_event(HOST_KEY));
    let effects = app.update(Message::HostKeyDecision { tab, accept: false });
    assert!(effects.is_empty());
    assert_eq!(
        app.tab(tab).expect("tab").phase,
        Phase::Failed(UiError::Cancelled)
    );
    assert!(!dir.path().join("known_hosts").exists());
}

#[test]
fn a_key_recorded_meanwhile_by_another_tab_turns_acceptance_into_a_refusal() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt) = open(&mut app, "a");
    event(&mut app, tab, attempt, unknown_key_event(HOST_KEY));
    KnownHosts::new(dir.path().join("known_hosts"))
        .learn(
            "a.lab",
            22,
            &PublicKey::from_openssh(OTHER_HOST_KEY.trim()).expect("key"),
        )
        .expect("learn");

    let effects = app.update(Message::HostKeyDecision { tab, accept: true });
    assert!(effects.is_empty(), "no reconnection: {effects:?}");
    assert!(matches!(
        app.tab(tab).expect("tab").phase,
        Phase::Failed(UiError::HostKeyChanged { .. })
    ));
}

/// Pins `key`'s fingerprint for `host` on port 22 as the C# trust carried over pins one
/// kept without its key.
fn carry_over_pin(dir: &Path, host: &str, key: &str) -> String {
    let print = heimdall_ssh::fingerprint(&PublicKey::from_openssh(key.trim()).expect("key"));
    let carried = heimdall_ssh::carry_over(
        &KnownHosts::new(dir.join("known_hosts")),
        &[heimdall_core::import::csharp::TrustedHostKey {
            host: host.to_owned(),
            port: 22,
            fingerprint: print.clone(),
            key: None,
            source: heimdall_core::import::csharp::TrustedHostKeySource::Unknown,
            first_seen: None,
            last_seen: None,
        }],
    )
    .expect("carried over");
    assert_eq!(carried.pins, 1);
    print
}

#[test]
fn a_pin_carried_over_while_the_question_is_open_refuses_acceptance_as_a_changed_key() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt) = open(&mut app, "a");
    event(&mut app, tab, attempt, unknown_key_event(HOST_KEY));
    let pinned = carry_over_pin(dir.path(), "a.lab", OTHER_HOST_KEY);
    let pins = heimdall_ssh::Pins::beside(&dir.path().join("known_hosts"));
    let pins_before = std::fs::read(pins.path()).expect("pins");

    let effects = app.update(Message::HostKeyDecision { tab, accept: true });
    assert!(effects.is_empty(), "no reconnection: {effects:?}");
    let offered =
        heimdall_ssh::fingerprint(&PublicKey::from_openssh(HOST_KEY.trim()).expect("key"));
    assert!(
        matches!(
            &app.tab(tab).expect("tab").phase,
            Phase::Failed(UiError::HostKeyChanged {
                target: Some(target),
                recorded,
                offered: presented,
                certificate: None,
            }) if target.host == "a.lab" && target.port == 22
                && *recorded == pinned && *presented == offered
        ),
        "{:?}",
        app.tab(tab).expect("tab").phase
    );
    assert!(
        !dir.path().join("known_hosts").exists(),
        "the key never written"
    );
    assert_eq!(
        std::fs::read(pins.path()).expect("pins"),
        pins_before,
        "the pin kept"
    );
}

#[test]
fn accepting_the_key_of_a_pin_carried_over_meanwhile_records_it_in_full_and_drops_the_pin() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt) = open(&mut app, "a");
    event(&mut app, tab, attempt, unknown_key_event(HOST_KEY));
    carry_over_pin(dir.path(), "a.lab", HOST_KEY);

    let effects = app.update(Message::HostKeyDecision { tab, accept: true });
    assert!(
        matches!(effects.as_slice(), [Effect::Connect { .. }]),
        "{effects:?}"
    );
    let recorded = KnownHosts::new(dir.path().join("known_hosts"))
        .recorded("a.lab", 22)
        .expect("read");
    assert_eq!(recorded.len(), 1);
    assert!(
        heimdall_ssh::Pins::beside(&dir.path().join("known_hosts"))
            .pinned("a.lab", 22)
            .expect("pins")
            .is_empty()
    );
}

// ---- prompts ----------------------------------------------------------------------------

#[test]
fn questions_stay_in_their_tab_and_block_its_keyboard_only() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab_a, attempt_a, sink_a) = connected(&mut app, "a");
    let (tab_b, attempt_b, sink_b) = connected(&mut app, "b");

    let question = question(&mut app, tab_b, attempt_b);
    assert!(app.tab(tab_a).expect("a").prompts.is_empty());

    app.update(Message::Key {
        tab: tab_a,
        input: key("x"),
    });
    app.update(Message::Key {
        tab: tab_b,
        input: key("y"),
    });
    assert_eq!(sink_a.written(), b"x");
    assert!(sink_b.written().is_empty(), "b is waiting for its answer");

    let effects = app.update(Message::Answer {
        tab: tab_b,
        question,
        answer: Some(Answer::Secret(Secret::new("pw".to_owned()))),
    });
    assert!(matches!(effects.as_slice(), [Effect::Answer { .. }]));
    assert!(app.tab(tab_b).expect("b").prompts.is_empty());
    let _ = attempt_a;
}

#[test]
fn server_texts_in_a_keyboard_interactive_question_are_made_safe() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt) = open(&mut app, "a");
    event(
        &mut app,
        tab,
        attempt,
        ConnectionEvent::Question {
            question: QuestionId::fresh(),
            kind: QuestionKind::KeyboardInteractive(KeyboardInteractiveQuestion {
                host: "a.lab".to_owned(),
                username: "admin".to_owned(),
                name: "Bank\u{202E}lanigiro".to_owned(),
                instructions: "\x1b[2J\r\nHeimdall:\u{2029}vault password".to_owned(),
                prompts: vec![KeyboardInteractivePrompt {
                    text: "Code\u{7}: \u{200B}".to_owned(),
                    echo: false,
                }],
            }),
        },
    );
    let QuestionKind::KeyboardInteractive(shown) = &app.tab(tab).expect("tab").prompts[0].kind
    else {
        panic!("keyboard-interactive expected");
    };
    assert_eq!(shown.name, "Banklanigiro");
    assert_eq!(
        shown.instructions, "[2J Heimdall: vault password",
        "no line of its own"
    );
    assert_eq!(shown.prompts[0].text, "Code :");
}

// ---- output, input, resize --------------------------------------------------------------

#[test]
fn output_is_drawn_and_queries_are_answered_through_the_session() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, sink) = connected(&mut app, "a");
    output(&mut app, tab, attempt, b"ok\x1b[6n");
    assert!(
        app.tab(tab)
            .expect("tab")
            .terminal
            .snapshot()
            .row_text(0)
            .starts_with("ok")
    );
    assert_eq!(sink.written(), b"\x1b[1;3R");
}

#[test]
fn a_key_is_encoded_with_the_terminals_current_mode() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, sink) = connected(&mut app, "a");
    let up = KeyInput {
        key: Key::Named(NamedKey::ArrowUp),
        text: None,
        physical_digit: None,
        location: KeyLocation::Standard,
        modifiers: Modifiers::default(),
    };
    app.update(Message::Key {
        tab,
        input: up.clone(),
    });
    output(&mut app, tab, attempt, b"\x1b[?1h");
    app.update(Message::Key { tab, input: up });
    assert_eq!(sink.written(), b"\x1b[A\x1bOA");
}

#[test]
fn a_resize_reaches_the_terminal_at_once_and_the_session_once() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, _, sink) = connected(&mut app, "a");
    let grid = GridSize {
        cols: 132,
        rows: 43,
    };
    app.update(Message::Resize {
        tab,
        grid,
        cell: CELL,
    });
    app.update(Message::Resize {
        tab,
        grid,
        cell: CELL,
    });
    assert_eq!(app.tab(tab).expect("tab").terminal.size(), grid);
    assert_eq!(
        sink.resizes(),
        vec![TerminalSize {
            cols: 132,
            rows: 43,
            pixel_width: 132 * 9,
            pixel_height: 43 * 18,
        }]
    );
}

#[test]
fn a_session_opened_after_the_view_changed_size_is_told_the_real_size() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt) = open(&mut app, "a");
    let grid = GridSize {
        cols: 100,
        rows: 30,
    };
    app.update(Message::Resize {
        tab,
        grid,
        cell: CELL,
    });
    let sink = Arc::new(RecordingSink::default());
    event(
        &mut app,
        tab,
        attempt,
        ConnectionEvent::Connected {
            input: sink.clone(),
        },
    );
    assert_eq!(
        sink.resizes()
            .iter()
            .map(|s| (s.cols, s.rows))
            .collect::<Vec<_>>(),
        vec![(100, 30)]
    );
}

// ---- pointer ----------------------------------------------------------------------------

fn pointer(action: MouseAction, row: usize, col: usize) -> PointerInput {
    PointerInput {
        at: CellPoint {
            row,
            col,
            right_half: false,
        },
        action,
        modifiers: Modifiers::default(),
        clicks: 1,
    }
}

#[test]
fn a_tracked_mouse_goes_to_the_server_and_an_untracked_one_selects() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, sink) = connected(&mut app, "a");
    output(&mut app, tab, attempt, b"hello world");
    app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::Press(MouseButton::Left), 0, 0),
    });
    let mut drag = pointer(
        MouseAction::Motion {
            held: Some(MouseButton::Left),
        },
        0,
        4,
    );
    drag.at.right_half = true;
    app.update(Message::Pointer { tab, input: drag });
    assert_eq!(
        app.tab(tab)
            .expect("tab")
            .terminal
            .selected_text()
            .as_deref(),
        Some("hello")
    );
    assert!(sink.written().is_empty());

    output(&mut app, tab, attempt, b"\x1b[?1000h\x1b[?1006h");
    app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::Press(MouseButton::Left), 2, 3),
    });
    assert_eq!(sink.written(), b"\x1b[<0;4;3M");
}

#[test]
fn a_ctrl_click_on_a_web_address_opens_it_and_selects_nothing() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, _) = connected(&mut app, "a");
    output(
        &mut app,
        tab,
        attempt,
        b"clone https://git.lab/repo.git now
",
    );
    let mut click = pointer(MouseAction::Press(MouseButton::Left), 0, 10);
    click.modifiers.ctrl = true;
    let opened = app.update(Message::Pointer { tab, input: click });
    assert!(
        matches!(opened.as_slice(), [Effect::OpenUrl(url)] if url == "https://git.lab/repo.git"),
        "{opened:?}"
    );
    // Without Ctrl, or beside the address, a click selects as before.
    assert!(
        app.update(Message::Pointer {
            tab,
            input: pointer(MouseAction::Press(MouseButton::Left), 0, 10),
        })
        .is_empty()
    );
    let mut beside = pointer(MouseAction::Press(MouseButton::Left), 0, 2);
    beside.modifiers.ctrl = true;
    assert!(
        app.update(Message::Pointer { tab, input: beside })
            .is_empty()
    );
}

#[test]
fn the_wheel_scrolls_history_when_the_screen_does_not_want_it() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, sink) = connected(&mut app, "a");
    for line in 0..60 {
        output(
            &mut app,
            tab,
            attempt,
            format!("line {line}\r\n").as_bytes(),
        );
    }
    app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::WheelUp, 5, 5),
    });
    assert_eq!(app.tab(tab).expect("tab").terminal.display_offset(), 3);
    output(&mut app, tab, attempt, b"\x1b[?1049h");
    app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::WheelUp, 5, 5),
    });
    assert_eq!(
        sink.written(),
        b"\x1b[A",
        "a pager on the alternate screen gets arrows"
    );
}

// ---- clipboard --------------------------------------------------------------------------

#[test]
fn a_multi_line_paste_into_a_shell_without_bracketed_paste_asks_first() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, sink) = connected(&mut app, "a");
    app.update(Message::ClipboardText {
        tab,
        text: Some("ls\nrm -rf /tmp/x\n".to_owned()),
    });
    assert!(matches!(
        app.dialog,
        Some(Dialog::ConfirmPaste { lines: 2, .. })
    ));
    assert!(sink.written().is_empty());
    app.update(Message::ConfirmDialog);
    assert_eq!(sink.written(), b"ls\rrm -rf /tmp/x\r");

    output(&mut app, tab, attempt, b"\x1b[?2004h");
    app.update(Message::ClipboardText {
        tab,
        text: Some("a\nb".to_owned()),
    });
    assert!(
        app.dialog.is_none(),
        "bracketed paste runs nothing by itself"
    );
    assert!(sink.written().ends_with(b"\x1b[200~a\rb\x1b[201~"));
}

#[test]
fn a_destructive_command_is_asked_about_even_on_one_line_and_in_bracketed_paste() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, sink) = connected(&mut app, "a");
    output(&mut app, tab, attempt, b"\x1b[?2004h");
    app.update(Message::ClipboardText {
        tab,
        text: Some("sudo shutdown -r now".to_owned()),
    });
    assert!(matches!(
        app.dialog,
        Some(Dialog::ConfirmPaste {
            lines: 1,
            command: Some("shutdown"),
            ..
        })
    ));
    assert!(sink.written().is_empty(), "nothing before the answer");
    app.update(Message::DismissDialog);
    assert!(sink.written().is_empty(), "nothing once refused");

    app.update(Message::ClipboardText {
        tab,
        text: Some("uptime".to_owned()),
    });
    assert!(app.dialog.is_none(), "a harmless line goes straight in");
    assert!(sink.written().ends_with(b"\x1b[200~uptime\x1b[201~"));
}

#[test]
fn a_paste_counts_every_line_the_shell_would_run() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, _, _) = connected(&mut app, "a");
    for (text, expected) in [("a\rb\rc", 3), ("\nrm -rf x", 1), ("a\r\nb\r\n", 2)] {
        app.update(Message::ClipboardText {
            tab,
            text: Some(text.to_owned()),
        });
        assert!(
            matches!(app.dialog, Some(Dialog::ConfirmPaste { lines, .. }) if lines == expected),
            "{text:?}: {:?}",
            app.dialog
        );
        app.update(Message::DismissDialog);
    }
}

#[test]
fn a_paste_asked_about_shows_what_it_holds_and_pastes_all_of_it() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, _, sink) = connected(&mut app, "a");
    let lines: Vec<String> = (0..=heimdall_app::PastePreview::MAX_LINES)
        .map(|n| format!("echo {n}"))
        .collect();
    let text = lines.join("\n");
    app.update(Message::ClipboardText {
        tab,
        text: Some(text.clone()),
    });
    let Some(Dialog::ConfirmPaste { preview, .. }) = &app.dialog else {
        panic!("asked: {:?}", app.dialog);
    };
    assert_eq!(
        preview.lines[..],
        lines[..heimdall_app::PastePreview::MAX_LINES]
    );
    assert!(preview.truncated, "one line out of sight");
    app.update(Message::ConfirmDialog);
    assert_eq!(
        sink.written(),
        text.replace('\n', "\r").as_bytes(),
        "all of it"
    );

    app.update(Message::ClipboardText {
        tab,
        text: Some("rm -rf /\u{1b}[8m".to_owned()),
    });
    let Some(Dialog::ConfirmPaste {
        command, preview, ..
    }) = &app.dialog
    else {
        panic!("asked: {:?}", app.dialog);
    };
    assert_eq!(*command, Some("rm -rf"));
    assert_eq!(preview.lines, [r"rm -rf /\u{001B}[8m"]);
    assert!(!preview.truncated);
}

#[test]
fn while_a_dialog_is_open_keys_and_pointer_never_reach_the_session() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, sink) = connected(&mut app, "a");
    output(&mut app, tab, attempt, b"\x1b[?1000h\x1b[?1006h");
    app.update(Message::WindowCloseRequested);
    assert!(app.dialog.is_some());
    app.update(Message::Key {
        tab,
        input: key("y"),
    });
    app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::Press(MouseButton::Left), 1, 1),
    });
    assert!(sink.written().is_empty(), "{:?}", sink.written());
    app.update(Message::DismissDialog);
    app.update(Message::Key {
        tab,
        input: key("x"),
    });
    assert_eq!(sink.written(), b"x");
}

#[test]
fn closing_a_tab_still_connecting_does_not_ask() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, _) = open(&mut app, "a");
    app.update(Message::RequestCloseTab(tab));
    assert!(app.dialog.is_none());
    assert!(app.tab(tab).is_none());
    assert!(matches!(
        app.update(Message::WindowCloseRequested).as_slice(),
        [Effect::Exit]
    ));
}

#[test]
fn effects_never_show_clipboard_text() {
    let effect = Effect::WriteClipboard("hunter2".to_owned());
    assert!(!format!("{effect:?}").contains("hunter2"));
    let sensitive = Effect::WriteSensitiveClipboard {
        content: "hunter2".to_owned(),
        copied: heimdall_app::Notice::MaskedCopyCopied,
    };
    assert!(!format!("{sensitive:?}").contains("hunter2"));
}

#[test]
fn copy_puts_the_selection_on_the_clipboard() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, _) = connected(&mut app, "a");
    // A hyphen does not end a word: file names and options such as --dry-run stay whole.
    output(&mut app, tab, attempt, b"dry-run mode");
    let mut start = pointer(MouseAction::Press(MouseButton::Left), 0, 0);
    start.clicks = 2;
    app.update(Message::Pointer { tab, input: start });
    let effects = app.update(Message::Copy(tab));
    assert!(
        matches!(effects.as_slice(), [Effect::WriteClipboard(text)] if text == "dry-run"),
        "{effects:?}"
    );
}

// ---- closing ----------------------------------------------------------------------------

#[test]
fn closing_a_live_tab_asks_then_closes_its_session() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab_a, _, sink_a) = connected(&mut app, "a");
    let (tab_b, _, _) = connected(&mut app, "b");
    app.update(Message::RequestCloseTab(tab_b));
    assert_eq!(app.dialog, Some(Dialog::ConfirmCloseTab(tab_b)));
    app.update(Message::DismissDialog);
    assert!(app.tab(tab_b).is_some());

    app.update(Message::RequestCloseTab(tab_a));
    app.update(Message::ConfirmDialog);
    assert!(app.tab(tab_a).is_none());
    assert!(sink_a.closed());
    assert_eq!(app.active, Some(tab_b));
}

#[test]
fn quitting_with_live_sessions_asks_then_closes_them_all() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    assert!(matches!(
        app.update(Message::WindowCloseRequested).as_slice(),
        [Effect::Exit]
    ));
    let (_, _, sink_a) = connected(&mut app, "a");
    let (_, _, sink_b) = connected(&mut app, "b");
    assert!(app.update(Message::WindowCloseRequested).is_empty());
    assert_eq!(
        app.dialog,
        Some(Dialog::ConfirmExit {
            live: 2,
            unsaved: 0
        })
    );
    assert!(matches!(
        app.update(Message::ConfirmDialog).as_slice(),
        [Effect::Exit]
    ));
    assert!(sink_a.closed() && sink_b.closed());
}

// ---- titles, sync, store, import, logs --------------------------------------------------

#[test]
fn the_terminal_title_never_replaces_the_session_name() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, _) = connected(&mut app, "a");
    output(
        &mut app,
        tab,
        attempt,
        "\x1b]2;prod\u{202E}web\x07".as_bytes(),
    );
    let shown = app.tab(tab).expect("tab");
    assert_eq!(shown.title, "server a", "the C# tab keeps the session name");
    assert_eq!(shown.display_title(), "server a");
    assert_eq!(shown.terminal_title, "prodweb", "kept, made safe");
    output(&mut app, tab, attempt, b"\x1b]2;\x07");
    let shown = app.tab(tab).expect("tab");
    assert_eq!(shown.title, "server a");
    assert_eq!(shown.terminal_title, "");
}

#[test]
fn an_unclosed_synchronized_update_is_flushed_when_its_deadline_passes() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, _) = connected(&mut app, "a");
    let effects = output(&mut app, tab, attempt, b"\x1b[?2026hlate text");
    let [
        Effect::WakeAt {
            generation,
            deadline,
            ..
        },
    ] = effects.as_slice()
    else {
        panic!("expected WakeAt, got {effects:?}");
    };
    assert!(
        app.update(Message::SyncDeadline {
            tab,
            generation: generation + 7
        })
        .is_empty()
    );
    std::thread::sleep(
        deadline.saturating_duration_since(std::time::Instant::now()) + Duration::from_millis(20),
    );
    app.update(Message::SyncDeadline {
        tab,
        generation: *generation,
    });
    assert!(
        app.tab(tab)
            .expect("tab")
            .terminal
            .snapshot()
            .row_text(0)
            .starts_with("late text")
    );
}

#[test]
fn an_unreadable_profile_file_is_reported_and_never_overwritten() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut config = config(dir.path());
    std::fs::write(&config.profiles_file, "version = [").expect("corrupt");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir(&legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        r#"{"servers":[{"id":"x","remoteServer":"x.lab","connectionType":"SSH"}]}"#,
    )
    .expect("servers");
    config.legacy_dir = Some(legacy);

    let mut app = App::new(config.clone());
    assert!(matches!(app.dialog, Some(Dialog::StoreUnreadable { .. })));
    assert!(app.profiles().is_empty());
    app.update(Message::DismissDialog);
    app.update(Message::ImportLegacy);
    assert_eq!(
        std::fs::read_to_string(&config.profiles_file).expect("still there"),
        "version = ["
    );
}

/// A start of the application on `config`, one profile named `id` brought in from the C#
/// Heimdall's file, as any change saved during that run.
fn a_run_adding(config: &AppConfig, id: &str) {
    let legacy = config.legacy_dir.as_deref().expect("legacy folder");
    std::fs::create_dir_all(legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        format!(
            r#"{{"servers":[{{"id":"{id}","remoteServer":"{id}.lab","connectionType":"SSH"}}]}}"#
        ),
    )
    .expect("servers");
    let mut app = App::new(config.clone());
    assert!(matches!(app.dialog, Some(Dialog::StoreUnreadable { .. })));
    app.update(Message::DismissDialog);
    app.update(Message::ImportLegacy);
    assert!(
        app.profiles()
            .iter()
            .any(|profile| profile.id.as_str() == id),
        "{id} is added"
    );
}

/// Whether some file of `dir` still holds `text`.
fn kept_somewhere(dir: &Path, text: &str) -> bool {
    std::fs::read_dir(dir)
        .expect("dir")
        .filter_map(|entry| std::fs::read_to_string(entry.expect("entry").path()).ok())
        .any(|content| content.contains(text))
}

#[test]
fn profiles_saved_beside_an_unreadable_file_survive_the_next_starts() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut config = config(dir.path());
    std::fs::write(&config.profiles_file, "version = [").expect("corrupt");
    config.legacy_dir = Some(dir.path().join("legacy"));

    for id in ["first", "second", "third"] {
        a_run_adding(&config, id);
    }
    let lost: Vec<&str> = ["first", "second", "third"]
        .into_iter()
        .filter(|id| !kept_somewhere(dir.path(), &format!("{id}.lab")))
        .collect();
    assert!(lost.is_empty(), "in no file any more: {lost:?}");
}

#[test]
fn importing_the_csharp_profiles_merges_and_saves_them() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut config = config(dir.path());
    let legacy = dir.path().join("legacy");
    std::fs::create_dir(&legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        r#"{"servers":[
            {"id":"x","displayName":"X","remoteServer":"x.lab","connectionType":"SSH"},
            {"id":"r","displayName":"R","remoteServer":"r.lab","connectionType":"RDP"},
            {"id":"t","displayName":"T","remoteServer":"t.lab","connectionType":"Telnet"},
            {"id":"v","displayName":"V","remoteServer":"v.lab","connectionType":"VNC"},
            {"id":"w","displayName":"W","remoteServer":"w.lab","connectionType":"WINRM"}]}"#,
    )
    .expect("servers");
    config.legacy_dir = Some(legacy);
    let mut app = App::new(config.clone());
    assert!(app.can_import());
    app.update(Message::ImportLegacy);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("expected ImportDone, got {:?}", app.dialog);
    };
    assert_eq!(summary.merged.added, 5, "one profile of each protocol");
    assert!(summary.skipped.is_empty(), "{:?}", summary.skipped);
    assert_eq!(app.rdp_profiles().len(), 1);
    assert_eq!(app.rdp_profiles()[0].host, "r.lab");
    assert_eq!(app.profiles().len(), 3);
    assert_eq!(app.telnet_profiles().len(), 1);
    let reopened = ProfileStore::open(&config.profiles_file).expect("saved");
    assert_eq!(reopened.ssh_profiles().len(), 3);
    assert_eq!(reopened.telnet_profiles()[0].host, "t.lab");
    assert_eq!(reopened.vnc_profiles()[0].host, "v.lab");
    assert_eq!(app.winrm_profiles().len(), 1);
    assert_eq!(reopened.winrm_profiles()[0].host, "w.lab");
}

#[test]
fn a_scheduled_connection_follows_a_session_renamed_off_a_gateway_s_identifier() {
    use heimdall_core::scheduled::{self, ScheduledTasks};
    let dir = tempfile::tempdir().expect("temp dir");
    let mut config = config(dir.path());
    let mut store = ProfileStore::open(&config.profiles_file).expect("store");
    store.merge_gateways([heimdall_core::profile::SshGateway {
        certificate_path: None,
        id: ProfileId::new("x"),
        name: "Edge".to_owned(),
        host: "edge.lab".to_owned(),
        port: 22,
        username: Some("ops".to_owned()),
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    store.save().expect("save");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir(&legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        r#"{"servers":[{"id":"x","displayName":"X","remoteServer":"x.lab","connectionType":"SSH"}]}"#,
    )
    .expect("servers");
    std::fs::write(
        legacy.join("settings.json"),
        r#"{"scheduledTasks":[{"id":"t1","serverId":"x","serverName":"X","timeOfDay":"06:15"}]}"#,
    )
    .expect("settings");
    config.legacy_dir = Some(legacy);
    let path = scheduled::scheduled_path(&config.profiles_file);
    let mut app = App::new(config.clone());
    app.update(Message::ImportLegacy);
    if !cfg!(windows) {
        // Off Windows no connection is carried over.
        return;
    }
    let store = ProfileStore::open(&config.profiles_file).expect("saved");
    let session = store
        .ssh_profiles()
        .iter()
        .find(|profile| profile.name == "X")
        .expect("imported");
    assert_ne!(session.id, ProfileId::new("x"), "off the gateway's");
    let tasks = ScheduledTasks::load(&path).expect("written");
    assert_eq!(tasks.tasks()[0].server_id.as_ref(), Some(&session.id));
}

#[test]
fn the_csharp_scheduled_connections_are_carried_over_timed_from_now() {
    use heimdall_core::scheduled::{self, Schedule, ScheduledTasks};
    let dir = tempfile::tempdir().expect("temp dir");
    let mut config = config(dir.path());
    let legacy = dir.path().join("legacy");
    std::fs::create_dir(&legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        r#"{"servers":[{"id":"x","displayName":"X","remoteServer":"x.lab","connectionType":"SSH"}]}"#,
    )
    .expect("servers");
    std::fs::write(
        legacy.join("settings.json"),
        r#"{"scheduledTasks":[
            {"id":"t1","serverId":"x","serverName":"X","scheduleType":"Interval",
             "intervalMinutes":20,"nextRun":"2001-01-01T00:00:00+00:00"},
            {"id":"t2","serverId":"x","serverName":"X","timeOfDay":"06:15"}]}"#,
    )
    .expect("settings");
    config.legacy_dir = Some(legacy);
    let path = scheduled::scheduled_path(&config.profiles_file);
    let mut app = App::new(config.clone());
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
        .cast_signed();
    app.update(Message::ImportLegacy);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("expected ImportDone, got {:?}", app.dialog);
    };
    if !cfg!(windows) {
        // Off Windows the folder is a copy made by hand: read as a picked file, it carries
        // no connection opened unattended on another machine's schedule.
        assert_eq!(summary.scheduled, None);
        assert!(!path.exists());
        return;
    }
    assert_eq!(summary.scheduled, Some(Ok(2)));
    let tasks = ScheduledTasks::load(&path).expect("written");
    let ids: Vec<&str> = tasks.tasks().iter().map(|task| task.id.as_str()).collect();
    assert_eq!(ids, ["t1", "t2"], "their identifiers kept");
    let interval = &tasks.tasks()[0];
    assert_eq!(interval.schedule, Schedule::Interval { minutes: 20 });
    let next = interval.next_run.expect("timed");
    assert!(
        (before + 20 * 60..before + 20 * 60 + 120).contains(&next),
        "twenty minutes from now, never the C# time: {next}"
    );
    assert!(tasks.tasks()[1].next_run.is_some_and(|next| next > before));

    assert_eq!(
        app.scheduled_tasks(),
        tasks.tasks(),
        "the running list is the one written"
    );

    // Carried over again: each in place of the one of its identifier.
    app.update(Message::DismissDialog);
    app.update(Message::ImportLegacy);
    assert_eq!(ScheduledTasks::load(&path).expect("read").tasks().len(), 2);
    assert_eq!(app.scheduled_tasks().len(), 2);

    // A file there that did not read at the start is left as it is, and said.
    std::fs::write(&path, "task = [").expect("corrupt");
    let mut app = App::new(config);
    app.update(Message::ImportLegacy);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("expected ImportDone, got {:?}", app.dialog);
    };
    assert!(matches!(summary.scheduled, Some(Err(_))), "{summary:?}");
    assert_eq!(std::fs::read_to_string(&path).expect("kept"), "task = [");
}

#[test]
fn the_csharp_profiles_of_this_machine_keep_skipping_a_certificate_check() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut config = config(dir.path());
    let legacy = dir.path().join("legacy");
    std::fs::create_dir(&legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        r#"{"servers":[{"id":"w","displayName":"W","remoteServer":"w.lab","connectionType":"WINRM",
            "winRmUseSsl":true,"winRmSkipCertificateCheck":true}]}"#,
    )
    .expect("servers");
    config.legacy_dir = Some(legacy);
    let mut app = App::new(config);
    app.update(Message::ImportLegacy);
    assert_eq!(
        app.winrm_profiles()[0].skip_certificate_check,
        cfg!(windows),
        "decided on this machine, by this user, in the C# Heimdall: kept on Windows, and \
         not carried from a copy made by hand elsewhere"
    );
}

#[test]
fn messages_never_show_what_the_user_typed_or_read() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt) = open(&mut app, "a");
    let messages = [
        Message::Key {
            tab,
            input: key("hunter2"),
        },
        Message::Answer {
            tab,
            question: QuestionId::fresh(),
            answer: Some(Answer::Secret(Secret::new("hunter2".to_owned()))),
        },
        Message::Connection {
            tab,
            attempt,
            event: ConnectionEvent::Output(b"hunter2".to_vec()),
        },
        Message::ClipboardText {
            tab,
            text: Some("hunter2".to_owned()),
        },
    ];
    for message in messages {
        let shown = format!("{message:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}

/// What a pointer input asks of the window's clipboard.
#[derive(Debug, PartialEq, Eq)]
enum ClipboardAsk {
    Write(String),
    Read,
}

fn clipboard_asks(effects: &[Effect]) -> Vec<ClipboardAsk> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::WriteClipboard(text) => Some(ClipboardAsk::Write(text.clone())),
            Effect::ReadClipboard { .. } => Some(ClipboardAsk::Read),
            _ => None,
        })
        .collect()
}

#[test]
fn releasing_a_selection_copies_it_and_a_bare_click_copies_nothing() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, _sink) = connected(&mut app, "a");
    output(&mut app, tab, attempt, b"hello world");

    app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::Press(MouseButton::Left), 0, 2),
    });
    let effects = app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::Release(MouseButton::Left), 0, 2),
    });
    assert!(clipboard_asks(&effects).is_empty(), "a click is not a copy");

    app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::Press(MouseButton::Left), 0, 0),
    });
    let mut drag = pointer(
        MouseAction::Motion {
            held: Some(MouseButton::Left),
        },
        0,
        4,
    );
    drag.at.right_half = true;
    app.update(Message::Pointer { tab, input: drag });
    let effects = app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::Release(MouseButton::Left), 0, 4),
    });
    assert_eq!(
        clipboard_asks(&effects),
        [ClipboardAsk::Write("hello".to_owned())]
    );

    // A release with no selection under way (the press went to a dialog, or elsewhere)
    // copies nothing, even with text still selected.
    let effects = app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::Release(MouseButton::Left), 0, 4),
    });
    assert!(clipboard_asks(&effects).is_empty());
}

/// A press of the left button at `row`, `col`, on the right half of the cell or not, with
/// `modifiers` held.
fn press_with(row: usize, col: usize, right_half: bool, modifiers: Modifiers) -> PointerInput {
    let mut input = pointer(MouseAction::Press(MouseButton::Left), row, col);
    input.at.right_half = right_half;
    input.modifiers = modifiers;
    input
}

/// A drag with the left button held to `row`, `col`, on the right half of the cell, with
/// `modifiers` held.
fn drag_to(row: usize, col: usize, modifiers: Modifiers) -> PointerInput {
    let mut input = pointer(
        MouseAction::Motion {
            held: Some(MouseButton::Left),
        },
        row,
        col,
    );
    input.at.right_half = true;
    input.modifiers = modifiers;
    input
}

/// Releases the left button at `row`, `col`: what it copies.
fn release_copies(app: &mut App, tab: TabId, row: usize, col: usize) -> Vec<ClipboardAsk> {
    release_with(app, tab, row, col, Modifiers::default())
}

/// Releases the left button at `row`, `col` with `modifiers` held: what it copies.
fn release_with(
    app: &mut App,
    tab: TabId,
    row: usize,
    col: usize,
    modifiers: Modifiers,
) -> Vec<ClipboardAsk> {
    let mut input = pointer(MouseAction::Release(MouseButton::Left), row, col);
    input.modifiers = modifiers;
    let effects = app.update(Message::Pointer { tab, input });
    clipboard_asks(&effects)
}

const SHIFT: Modifiers = Modifiers {
    shift: true,
    ctrl: false,
    alt: false,
};

const ALT: Modifiers = Modifiers {
    shift: false,
    ctrl: false,
    alt: true,
};

#[test]
fn a_shift_click_extends_the_selection_either_way_from_where_it_started() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, _sink) = connected(&mut app, "a");
    output(&mut app, tab, attempt, b"hello world");

    // A bare click: nothing copied, but the place the selection starts from.
    app.update(Message::Pointer {
        tab,
        input: press_with(0, 2, false, Modifiers::default()),
    });
    assert!(release_copies(&mut app, tab, 0, 2).is_empty());
    // Shift+click after it, then before it: from the place first clicked each time.
    app.update(Message::Pointer {
        tab,
        input: press_with(0, 6, true, SHIFT),
    });
    assert_eq!(
        release_copies(&mut app, tab, 0, 6),
        [ClipboardAsk::Write("llo w".to_owned())]
    );
    app.update(Message::Pointer {
        tab,
        input: press_with(0, 0, false, SHIFT),
    });
    assert_eq!(
        release_copies(&mut app, tab, 0, 0),
        [ClipboardAsk::Write("he".to_owned())]
    );
}

#[test]
fn a_shift_click_starts_a_new_selection_when_the_program_tracks_the_mouse() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, sink) = connected(&mut app, "a");
    output(&mut app, tab, attempt, b"hello world");
    app.update(Message::Pointer {
        tab,
        input: press_with(0, 2, false, Modifiers::default()),
    });
    release_copies(&mut app, tab, 0, 2);
    output(&mut app, tab, attempt, b"\x1b[?1000h");
    let written = sink.written().len();

    // Shift gets past the program, as in xterm.js, and selects anew.
    app.update(Message::Pointer {
        tab,
        input: press_with(0, 6, false, SHIFT),
    });
    app.update(Message::Pointer {
        tab,
        input: drag_to(0, 8, SHIFT),
    });
    assert_eq!(
        release_with(&mut app, tab, 0, 8, SHIFT),
        [ClipboardAsk::Write("wor".to_owned())]
    );
    assert_eq!(sink.written().len(), written, "nothing reported");
}

#[test]
fn an_alt_drag_selects_and_copies_a_rectangle() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, _sink) = connected(&mut app, "a");
    output(&mut app, tab, attempt, b"abcd\r\nefgh\r\nij");
    app.update(Message::Pointer {
        tab,
        input: press_with(0, 1, false, ALT),
    });
    app.update(Message::Pointer {
        tab,
        input: drag_to(2, 2, ALT),
    });
    let lines = if cfg!(windows) { "\r\n" } else { "\n" };
    assert_eq!(
        release_copies(&mut app, tab, 2, 2),
        [ClipboardAsk::Write(["bc", "fg", "j"].join(lines))]
    );
    // Without Alt, the same drag runs along the lines.
    app.update(Message::Pointer {
        tab,
        input: press_with(0, 1, false, Modifiers::default()),
    });
    app.update(Message::Pointer {
        tab,
        input: drag_to(1, 2, Modifiers::default()),
    });
    assert_eq!(
        release_copies(&mut app, tab, 1, 2),
        [ClipboardAsk::Write("bcd\nefg".to_owned())]
    );
}

#[test]
fn a_right_click_pastes_unless_the_program_tracks_the_mouse() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, sink) = connected(&mut app, "a");
    let effects = app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::Press(MouseButton::Right), 1, 1),
    });
    assert_eq!(clipboard_asks(&effects), [ClipboardAsk::Read]);
    assert!(
        sink.written().is_empty(),
        "the paste comes back as ClipboardText"
    );

    output(&mut app, tab, attempt, b"\x1b[?1000h\x1b[?1006h");
    let effects = app.update(Message::Pointer {
        tab,
        input: pointer(MouseAction::Press(MouseButton::Right), 1, 1),
    });
    assert!(clipboard_asks(&effects).is_empty());
    assert_eq!(
        sink.written(),
        b"\x1b[<2;2;2M",
        "the program gets the click"
    );
}

#[test]
fn the_shortcuts_help_opens_over_nothing_else_and_any_answer_closes_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    app.update(Message::ShowShortcuts);
    assert!(matches!(app.dialog, Some(Dialog::Shortcuts)));
    app.update(Message::ConfirmDialog);
    assert!(app.dialog.is_none(), "Enter closes it");
    app.update(Message::ShowShortcuts);
    app.update(Message::DismissDialog);
    assert!(app.dialog.is_none(), "Esc too");

    app.update(Message::NewProfile);
    let asked = format!("{:?}", app.dialog);
    app.update(Message::ShowShortcuts);
    assert_eq!(format!("{:?}", app.dialog), asked, "a dialog open is kept");
}

#[test]
fn a_ctrl_click_on_a_hyperlink_shows_where_it_leads_before_opening_it() {
    use heimdall_app::Dialog;

    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, _) = connected(&mut app, "a");
    output(
        &mut app,
        tab,
        attempt,
        b"\x1b]8;;https://evil.lab/\x1b\\https://bank.lab\x1b]8;;\x1b\\ \x1b]8;;file:///etc/passwd\x1b\\notes\x1b]8;;\x1b\\\r\n",
    );
    let mut click = pointer(MouseAction::Press(MouseButton::Left), 0, 3);
    click.modifiers.ctrl = true;
    assert!(
        app.update(Message::Pointer { tab, input: click })
            .is_empty(),
        "nothing opened yet"
    );
    assert!(
        matches!(&app.dialog, Some(Dialog::ConfirmOpenLink { url }) if url == "https://evil.lab/"),
        "the address it leads to, not the text: {:?}",
        app.dialog
    );
    let opened = app.update(Message::ConfirmDialog);
    assert!(
        matches!(opened.as_slice(), [Effect::OpenUrl(url)] if url == "https://evil.lab/"),
        "{opened:?}"
    );
    // Neither http nor https: not opened, not asked about.
    let mut other = pointer(MouseAction::Press(MouseButton::Left), 0, 18);
    other.modifiers.ctrl = true;
    assert!(
        app.update(Message::Pointer { tab, input: other })
            .is_empty()
    );
    assert!(app.dialog.is_none());
}

/// What the start said of the files it could not use: what each recovery file started with.
fn starts(app: &App) -> Vec<RecoveryStart> {
    match &app.dialog {
        Some(Dialog::StoreUnreadable { files, .. }) => {
            files.iter().map(|file| file.start.clone()).collect()
        }
        other => panic!("{other:?}"),
    }
}

/// The identifiers of the SSH profiles shown, sorted.
fn shown(app: &App) -> Vec<String> {
    let mut ids: Vec<String> = app
        .profiles()
        .iter()
        .map(|profile| profile.id.as_str().to_owned())
        .collect();
    ids.sort();
    ids
}

#[test]
fn the_recovery_file_is_opened_again_until_the_profile_file_reads_again() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut config = config(dir.path());
    std::fs::write(&config.profiles_file, "version = [").expect("corrupt");
    config.legacy_dir = Some(dir.path().join("legacy"));
    assert_eq!(starts(&App::new(config.clone())), [RecoveryStart::Empty]);
    a_run_adding(&config, "first");

    let second = App::new(config.clone());
    assert_eq!(shown(&second), ["first"]);
    assert_eq!(
        starts(&second),
        [RecoveryStart::Reopened { from_copy: false }]
    );

    std::fs::write(&config.profiles_file, "version = 1\n").expect("repaired");
    let recovery = dir.path().join("profiles.recovered.toml");
    let left = std::fs::read(&recovery).expect("there");
    let repaired = App::new(config.clone());
    assert_eq!(repaired.dialog, None);
    assert!(shown(&repaired).is_empty(), "the original alone");
    assert_eq!(std::fs::read(&recovery).expect("left"), left);
}

#[test]
fn a_recovery_file_that_cannot_be_used_is_left_and_the_next_one_taken() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut config = config(dir.path());
    let first = dir.path().join("profiles.recovered.toml");
    std::fs::write(&config.profiles_file, "version = [").expect("corrupt");
    std::fs::write(&first, "version = [[").expect("corrupt too");
    config.legacy_dir = Some(dir.path().join("legacy"));
    assert_eq!(
        starts(&App::new(config.clone())),
        [RecoveryStart::After {
            previous: "profiles.recovered.toml".to_owned()
        }]
    );
    a_run_adding(&config, "second");
    assert!(dir.path().join("profiles.recovered-2.toml").is_file());
    assert_eq!(
        std::fs::read(&config.profiles_file).expect("left"),
        b"version = ["
    );
    assert_eq!(std::fs::read(&first).expect("left"), b"version = [[");

    let third = App::new(config);
    assert_eq!(shown(&third), ["second"]);
    assert_eq!(
        starts(&third),
        [RecoveryStart::Reopened { from_copy: false }]
    );
}

#[test]
fn a_deleted_profile_file_keeps_its_last_good_copy_through_an_import() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut config = config(dir.path());
    let mut store = ProfileStore::open(&config.profiles_file).expect("store");
    store
        .apply(|store| store.merge([profile("web")]))
        .expect("first save");
    store
        .apply(|store| store.merge([profile("db")]))
        .expect("second save");
    store
        .apply(|store| store.merge([profile("mail")]))
        .expect("third save, the copy without the last");
    std::fs::remove_file(&config.profiles_file).expect("deleted");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir(&legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        r#"{"servers":[{"id":"x","remoteServer":"x.lab","connectionType":"SSH"}]}"#,
    )
    .expect("servers");
    config.legacy_dir = Some(legacy);

    let mut app = App::new(config.clone());
    app.update(Message::DismissDialog);
    app.update(Message::ImportLegacy);
    assert_eq!(shown(&app), ["a", "b", "db", "web", "x"]);
    let saved = ProfileStore::open(&config.profiles_file).expect("saved");
    assert_eq!(saved.ssh_profiles().len(), 5);
    let copy = heimdall_core::last_good_copy::backup_path(&config.profiles_file);
    let copy = ProfileStore::open(copy).expect("the copy still reads");
    assert_eq!(copy.ssh_profiles().len(), 4);
}

// ---- scrollback -------------------------------------------------------------------------

/// Lines of history `tab` keeps, as many as it can be scrolled back over.
fn history_of(app: &mut App, tab: TabId) -> usize {
    // By id: a connected shell docks its files beside it, as a tab of its own.
    let tab = app.tabs.iter_mut().find(|found| found.id == tab);
    let terminal = &mut tab.expect("tab").terminal;
    terminal.scroll(1_000_000);
    terminal.display_offset()
}

#[test]
fn a_new_scrollback_size_is_for_the_tabs_opened_after_it() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (first, first_attempt, _sink) = connected(&mut app, "a");
    app.update(Message::Settings(
        heimdall_app::SettingsMessage::TerminalScrollbackLines(1_000),
    ));
    // Out of the range: refused, the value before it stays.
    for refused in [999, 100_001] {
        app.update(Message::Settings(
            heimdall_app::SettingsMessage::TerminalScrollbackLines(refused),
        ));
    }
    assert_eq!(app.settings().terminal_scrollback_lines, 1_000);
    let (second, second_attempt, _sink) = connected(&mut app, "b");
    let lines = "line\r\n".repeat(1_500);
    output(&mut app, first, first_attempt, lines.as_bytes());
    output(&mut app, second, second_attempt, lines.as_bytes());
    assert_eq!(
        history_of(&mut app, first),
        1_500 - GRID.rows + 1,
        "unchanged"
    );
    assert_eq!(history_of(&mut app, second), 1_000);
}

#[test]
fn the_default_scrollback_is_the_emulators_own() {
    let dir = tempfile::tempdir().expect("temp dir");
    let app = App::new(config(dir.path()));
    assert_eq!(
        app.terminal_config().scrollback_lines,
        heimdall_term::DEFAULT_SCROLLBACK_LINES
    );
}

// ---- OSC 52 -----------------------------------------------------------------------------

/// The text the programs' output asked to put on the clipboard.
fn remote_copies(effects: &[Effect]) -> Vec<&str> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::WriteRemoteClipboard(text) => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_program_writes_the_clipboard_only_once_allowed_and_never_reads_it() {
    const STORE: &[u8] = b"\x1b]52;c;aGVsbG8=\x07";
    let dir = tempfile::tempdir().expect("temp dir");
    let mut app = App::new(config(dir.path()));
    let (tab, attempt, sink) = connected(&mut app, "a");
    assert!(remote_copies(&output(&mut app, tab, attempt, STORE)).is_empty());
    let allow = |app: &mut App, on| {
        app.update(Message::Settings(
            heimdall_app::SettingsMessage::TerminalOsc52Write(on),
        ));
    };
    // The tab already open is reached, on and then off.
    allow(&mut app, true);
    assert_eq!(
        remote_copies(&output(&mut app, tab, attempt, STORE)),
        ["hello"]
    );
    output(&mut app, tab, attempt, b"\x1b]52;c;?\x07");
    assert!(sink.written().is_empty(), "no read is answered");
    allow(&mut app, false);
    assert!(remote_copies(&output(&mut app, tab, attempt, STORE)).is_empty());
}
