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

//! Recording a session as a `.cast` file, as the C# `AsciinemaCastRecorder`,
//! `CastRecordingExporter` and `LastCastRecordingStore` decide it: a recording takes output
//! and resizes from a tab's menu, stopping it asks whether to mask (masked is what Enter
//! answers), a recording whose session ends is kept for "Export the last recording", an empty
//! one is not kept, and a file saved clears the recording kept.

use std::path::Path;
use std::sync::Arc;

use heimdall_app::{
    App, AppConfig, AttemptId, CastChoice, CastEffect, CastMessage, CastNotice, CastSaved,
    CastStage, ConnectionEvent, Dialog, Effect, Message, Notice, TabId,
};
use heimdall_core::cast::CastRecorder;
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

/// A token of the shape the redaction rules know.
const TOKEN: &str = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([SshProfile {
        certificate_path: None,
        id: ProfileId::new("web"),
        name: "Web".to_owned(),
        group: None,
        host: "web.lab".to_owned(),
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
    }]);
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

#[derive(Debug)]
struct NullSink;

impl heimdall_app::InputSink for NullSink {
    fn write(&self, _bytes: Vec<u8>) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn resize(&self, _size: heimdall_ssh::TerminalSize) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

fn event(app: &mut App, tab: TabId, attempt: AttemptId, event: ConnectionEvent) {
    app.update(Message::Connection {
        tab,
        attempt,
        event,
    });
}

/// A connected SSH shell.
fn shell(app: &mut App) -> (TabId, AttemptId) {
    let (tab, attempt) = match app
        .update(Message::OpenProfile(ProfileId::new("web")))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("{other:?}"),
    };
    event(
        app,
        tab,
        attempt,
        ConnectionEvent::Connected {
            input: Arc::new(NullSink),
        },
    );
    (tab, attempt)
}

fn output(app: &mut App, tab: TabId, attempt: AttemptId, text: &str) {
    event(
        app,
        tab,
        attempt,
        ConnectionEvent::Output(text.as_bytes().to_vec()),
    );
}

fn recording(app: &App, tab: TabId) -> bool {
    app.tab(tab).is_some_and(|tab| tab.cast.is_some())
}

fn start(app: &mut App, tab: TabId) {
    app.update(Message::Cast(CastMessage::Start(tab)));
}

fn export(app: &App) -> &heimdall_app::CastExport {
    match &app.dialog {
        Some(Dialog::CastExport(export)) => export,
        other => panic!("the export dialog expected, got {other:?}"),
    }
}

fn serialize_effect(effects: &[Effect]) -> (u64, Arc<CastRecorder>, bool) {
    match effects {
        [
            Effect::Cast(CastEffect::Serialize {
                run,
                recorder,
                mask,
            }),
        ] => (*run, Arc::clone(recorder), *mask),
        other => panic!("one serialization expected, got {other:?}"),
    }
}

/// What the window does for a serialization.
fn serialized(app: &mut App, run: u64, recorder: &CastRecorder, mask: bool) -> Vec<Effect> {
    app.update(Message::Cast(CastMessage::Serialized {
        run,
        outcome: recorder
            .to_file(mask)
            .map(|file| heimdall_app::CastDocument {
                text: Arc::new(zeroize::Zeroizing::new(file.document)),
                title: file.title,
            }),
    }))
}

/// A recording of a session that printed `text`, stopped, its export dialog open.
fn stopped_with(app: &mut App, text: &str) -> TabId {
    let (tab, attempt) = shell(app);
    start(app, tab);
    output(app, tab, attempt, text);
    app.update(Message::Cast(CastMessage::Stop(tab)));
    tab
}

#[test]
fn recording_starts_from_the_menu_and_only_once() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, _) = shell(&mut app);
    assert!(app.can_record_cast(app.tab(tab).expect("tab")));
    start(&mut app, tab);
    assert!(recording(&app, tab));
    assert_eq!(app.notice(), Some(&Notice::Cast(CastNotice::Started)));
    assert!(!app.can_record_cast(app.tab(tab).expect("tab")));
}

#[test]
fn a_tab_not_connected_cannot_record() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let tab = match app
        .update(Message::OpenProfile(ProfileId::new("web")))
        .as_slice()
    {
        [Effect::Connect { tab, .. }] => *tab,
        other => panic!("{other:?}"),
    };
    assert!(!app.can_record_cast(app.tab(tab).expect("tab")));
    start(&mut app, tab);
    assert!(!recording(&app, tab));
}

#[test]
fn stopping_asks_how_to_export_and_masking_is_the_default() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    stopped_with(&mut app, &format!("token {TOKEN}\r\n"));
    let dialog = export(&app);
    assert_eq!(dialog.stage, CastStage::Asking);
    assert!(!dialog.from_kept);
    assert_eq!(dialog.events, 1);
    // Enter answers the default button: mask.
    let (_, _, mask) = serialize_effect(&app.update(Message::ConfirmDialog));
    assert!(mask);
}

#[test]
fn masked_and_unmasked_are_each_an_explicit_choice() {
    for (choice, expected) in [(CastChoice::Mask, true), (CastChoice::Unmasked, false)] {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = app(dir.path());
        stopped_with(&mut app, "hello\r\n");
        let effects = app.update(Message::Cast(CastMessage::Choose(choice)));
        assert_eq!(serialize_effect(&effects).2, expected);
        assert_eq!(export(&app).stage, CastStage::Working);
        // Asked once: a second answer does nothing while it works.
        assert!(
            app.update(Message::Cast(CastMessage::Choose(CastChoice::Unmasked)))
                .is_empty()
        );
    }
}

#[test]
fn the_serialization_asks_where_to_save_and_a_masked_file_holds_no_secret() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    stopped_with(&mut app, &format!("token {TOKEN}\r\n"));
    let (run, recorder, mask) =
        serialize_effect(&app.update(Message::Cast(CastMessage::Choose(CastChoice::Mask))));
    let effects = serialized(&mut app, run, &recorder, mask);
    assert!(app.dialog.is_none());
    match effects.as_slice() {
        [
            Effect::Cast(CastEffect::Save {
                file_name,
                document,
                events,
                ..
            }),
        ] => {
            assert_eq!(
                std::path::Path::new(file_name)
                    .extension()
                    .and_then(|extension| extension.to_str()),
                Some("cast"),
                "{file_name}"
            );
            assert_eq!(*events, 1);
            assert!(!document.contains(TOKEN));
            assert!(document.contains("[masked:github-token]"));
        }
        other => panic!("one save expected, got {other:?}"),
    }
}

#[test]
fn an_unmasked_export_is_the_recording_as_captured() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    stopped_with(&mut app, &format!("token {TOKEN}\r\n"));
    let (run, recorder, mask) =
        serialize_effect(&app.update(Message::Cast(CastMessage::Choose(CastChoice::Unmasked))));
    let effects = serialized(&mut app, run, &recorder, mask);
    let [Effect::Cast(CastEffect::Save { document, .. })] = effects.as_slice() else {
        panic!("one save expected, got {effects:?}");
    };
    assert!(document.contains(TOKEN));
}

#[test]
fn closing_the_prompt_discards_a_recording_just_stopped() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    stopped_with(&mut app, "hello\r\n");
    // Changed on purpose: the recording is held by the prompt, not by the slot of the last
    // one kept, until it is answered.
    assert!(!app.has_kept_cast());
    app.update(Message::DismissDialog);
    assert!(app.dialog.is_none());
    assert!(
        !app.has_kept_cast(),
        "cancel discards it, as the C# words it"
    );
}

#[test]
fn closing_the_prompt_keeps_the_last_recording() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = shell(&mut app);
    start(&mut app, tab);
    output(&mut app, tab, attempt, "hello\r\n");
    // The session ends: the recording is kept.
    event(
        &mut app,
        tab,
        attempt,
        ConnectionEvent::Closed { exit_status: None },
    );
    assert!(app.has_kept_cast());
    assert!(!recording(&app, tab));
    app.update(Message::Cast(CastMessage::ExportLast));
    assert!(export(&app).from_kept);
    app.update(Message::DismissDialog);
    assert!(app.has_kept_cast(), "cancel keeps it");
}

#[test]
fn an_empty_recording_is_not_kept() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, _) = shell(&mut app);
    start(&mut app, tab);
    app.update(Message::Cast(CastMessage::Stop(tab)));
    assert!(app.dialog.is_none());
    assert!(!app.has_kept_cast());
    assert_eq!(app.notice(), Some(&Notice::Cast(CastNotice::EmptyNotKept)));
}

#[test]
fn a_tab_closed_while_recording_keeps_its_recording() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = shell(&mut app);
    start(&mut app, tab);
    output(&mut app, tab, attempt, "hello\r\n");
    app.update(Message::RequestCloseTab(tab));
    // A live session asks before it closes.
    if app.dialog.is_some() {
        app.update(Message::ConfirmDialog);
    }
    assert!(app.tab(tab).is_none(), "the tab is gone");
    assert!(app.has_kept_cast());
}

#[test]
fn a_file_saved_clears_the_recording_kept_and_a_cancel_or_failure_keeps_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    stopped_with(&mut app, "hello\r\n");
    let (run, recorder, mask) =
        serialize_effect(&app.update(Message::Cast(CastMessage::Choose(CastChoice::Mask))));
    let effects = serialized(&mut app, run, &recorder, mask);
    let [Effect::Cast(CastEffect::Save { serial, .. })] = effects.as_slice() else {
        panic!("one save expected, got {effects:?}");
    };
    let serial = *serial;
    app.update(Message::Cast(CastMessage::Saved {
        serial,
        outcome: CastSaved::Cancelled,
    }));
    assert!(app.has_kept_cast());
    assert_eq!(app.notice(), Some(&Notice::Cast(CastNotice::SaveCancelled)));
    app.update(Message::Cast(CastMessage::Saved {
        serial,
        outcome: CastSaved::Failed("disk full".to_owned()),
    }));
    assert!(app.has_kept_cast());
    assert_eq!(
        app.notice(),
        Some(&Notice::Cast(CastNotice::Failed("disk full".to_owned())))
    );
    app.update(Message::Cast(CastMessage::Saved {
        serial,
        outcome: CastSaved::Written {
            path: "x.cast".to_owned(),
            events: 1,
        },
    }));
    assert!(!app.has_kept_cast());
}

#[test]
fn a_refused_masking_writes_nothing_and_keeps_the_recording() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    stopped_with(&mut app, "hello\r\n");
    let (run, _, _) =
        serialize_effect(&app.update(Message::Cast(CastMessage::Choose(CastChoice::Mask))));
    let effects = app.update(Message::Cast(CastMessage::Serialized {
        run,
        outcome: Err(heimdall_core::cast::CastError::Refused { rule: "jwt" }),
    }));
    assert!(effects.is_empty(), "no save dialog, no file");
    assert!(app.dialog.is_none());
    assert!(app.has_kept_cast());
    assert_eq!(
        app.notice(),
        Some(&Notice::Cast(CastNotice::Refused("jwt")))
    );
}

#[test]
fn an_answer_for_a_dialog_gone_is_dropped() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    stopped_with(&mut app, "hello\r\n");
    let (run, recorder, mask) =
        serialize_effect(&app.update(Message::Cast(CastMessage::Choose(CastChoice::Mask))));
    app.update(Message::DismissDialog);
    assert!(serialized(&mut app, run, &recorder, mask).is_empty());
}

#[test]
fn resizes_reach_the_recording() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = shell(&mut app);
    start(&mut app, tab);
    output(&mut app, tab, attempt, "a");
    app.update(Message::Resize {
        tab,
        grid: GridSize {
            cols: 120,
            rows: 40,
        },
        cell: heimdall_term::CellPixels {
            width: 8,
            height: 16,
        },
    });
    let cast = app
        .tab(tab)
        .and_then(|tab| tab.cast.as_ref())
        .expect("recording");
    let file = cast.serialize(false).expect("serializes");
    assert!(file.contains(r#""r","120x40""#), "{file}");
}

#[test]
fn a_recording_just_stopped_does_not_replace_the_kept_one_before_the_answer() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    // An earlier recording is kept: its session ended.
    let (first, attempt) = shell(&mut app);
    start(&mut app, first);
    output(&mut app, first, attempt, "first\r\n");
    event(
        &mut app,
        first,
        attempt,
        ConnectionEvent::Closed { exit_status: None },
    );
    app.update(Message::Cast(CastMessage::ExportLast));
    let kept_events = export(&app).events;
    app.update(Message::DismissDialog);
    // Another is stopped, then Esc: the earlier one is still the one kept.
    let (second, attempt) = shell(&mut app);
    start(&mut app, second);
    output(&mut app, second, attempt, "second one\r\nand more\r\n");
    app.update(Message::Cast(CastMessage::Stop(second)));
    app.update(Message::DismissDialog);
    assert!(app.has_kept_cast());
    app.update(Message::Cast(CastMessage::ExportLast));
    assert_eq!(
        export(&app).events,
        kept_events,
        "the first recording survives"
    );
}

#[test]
fn a_recording_stopped_and_not_saved_goes_to_the_slot_only_then() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    stopped_with(&mut app, "hello\r\n");
    let (run, recorder, mask) =
        serialize_effect(&app.update(Message::Cast(CastMessage::Choose(CastChoice::Mask))));
    let effects = serialized(&mut app, run, &recorder, mask);
    let [Effect::Cast(CastEffect::Save { serial, .. })] = effects.as_slice() else {
        panic!("one save expected, got {effects:?}");
    };
    let serial = *serial;
    app.update(Message::DismissDialog);
    assert!(!app.has_kept_cast(), "not yet: the save dialog is open");
    app.update(Message::Cast(CastMessage::Saved {
        serial,
        outcome: CastSaved::Cancelled,
    }));
    assert!(app.has_kept_cast(), "a cancelled save keeps it");
}

#[test]
fn the_file_name_is_made_of_the_masked_title() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = shell(&mut app);
    start(&mut app, tab);
    output(&mut app, tab, attempt, "x");
    app.update(Message::Cast(CastMessage::Stop(tab)));
    let (run, recorder, _) =
        serialize_effect(&app.update(Message::Cast(CastMessage::Choose(CastChoice::Mask))));
    let mut titled = CastRecorder::new(80, 24, &format!("deploy {TOKEN}"));
    titled.write_output(b"x");
    let effects = serialized(&mut app, run, &titled, true);
    let [Effect::Cast(CastEffect::Save { file_name, .. })] = effects.as_slice() else {
        panic!("one save expected, got {effects:?}");
    };
    assert!(!file_name.contains("ghp_0123"), "{file_name}");
    drop(recorder);
}

#[test]
fn a_session_reconnected_in_its_place_keeps_its_recording() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = shell(&mut app);
    start(&mut app, tab);
    output(&mut app, tab, attempt, "hello\r\n");
    let effects = app.update(Message::ReconnectTab(tab));
    assert!(
        matches!(effects.as_slice(), [Effect::Connect { .. }]),
        "{effects:?}"
    );
    assert!(app.has_kept_cast(), "the old session's recording is kept");
    assert!(app.tab(tab).is_none(), "the old tab is gone");
}

#[test]
fn a_recording_that_reaches_its_cap_says_so_once() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let (tab, attempt) = shell(&mut app);
    start(&mut app, tab);
    let chunk = "x".repeat(1024 * 1024);
    for _ in 0..16 {
        output(&mut app, tab, attempt, &chunk);
    }
    assert_ne!(app.notice(), Some(&Notice::Cast(CastNotice::CapReached)));
    output(&mut app, tab, attempt, "one more");
    assert_eq!(app.notice(), Some(&Notice::Cast(CastNotice::CapReached)));
    assert!(heimdall_app::App::cast_capped(app.tab(tab).expect("tab")));
}
