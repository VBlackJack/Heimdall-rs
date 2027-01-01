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

//! The workspace lock beyond Ctrl+L, as the C# `WorkspaceLockService`: the idle auto-lock,
//! the sessions closed on lock when the settings ask, and the auto-reconnect waiting while
//! the workspace is locked.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use heimdall_app::split::{Axis, Placement, SplitMessage};
use heimdall_app::tools::{ToolContext, ToolId};
use heimdall_app::{
    App, AppConfig, AttemptId, ConnectionEvent, Dialog, Effect, ExportOutcome, FloatMessage,
    HostKeysMessage, Message, Phase, SessionsMessage, SettingsMessage, SystemCredentials, TabId,
    ToolsMessage, TrustedKeysMessage, UiError, VaultMode, VaultProblem, VaultStatus, open_vault,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, Secret};
use heimdall_term::GridSize;

const MASTER: &str = "correct horse battery staple";

/// Seconds in a minute.
const SECONDS_PER_MINUTE: u64 = 60;

/// The threshold the tests set, in minutes.
const THRESHOLD: u32 = 5;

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

/// A profile of server `id`, with no account: its shell gets no SFTP pane docked by itself.
fn profile(id: &str) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: format!("server {id}"),
        group: None,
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

/// The application over `dir`, with profiles `a`, `b` and `c`.
fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge(["a", "b", "c"].map(profile));
    store.save().expect("save");
    App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    })
}

/// Types `master` into the vault dialog shown and runs its job, as the UI would; what the
/// result asked for.
async fn submit(app: &mut App, master: &str, confirm: bool) -> Vec<Effect> {
    let effects = app.update(Message::SubmitVault {
        password: Secret::new(master.to_owned()),
        new: None,
        confirm: confirm.then(|| Secret::new(master.to_owned())),
    });
    let (ticket, result) = match <[Effect; 1]>::try_from(effects) {
        Ok(
            [
                Effect::OpenVault {
                    path,
                    password,
                    job,
                    ticket,
                },
            ],
        ) => (ticket, open_vault(path, password, job).await),
        other => panic!("expected OpenVault, got {other:?}"),
    };
    app.update(Message::VaultOpened(ticket, result))
}

/// The application with a master password set, the vault open.
async fn unlocked(dir: &Path) -> App {
    let mut app = app(dir);
    app.update(Message::ShowVault);
    submit(&mut app, MASTER, true).await;
    assert_eq!(app.vault_status(), VaultStatus::Open);
    app
}

fn set(app: &mut App, message: SettingsMessage) {
    app.update(Message::Settings(message));
}

fn minutes(count: u32) -> Duration {
    Duration::from_secs(u64::from(count) * SECONDS_PER_MINUTE)
}

/// A shell of profile `id`, connected.
fn live(app: &mut App, id: &str) -> (TabId, AttemptId) {
    let effects = app.update(Message::OpenProfile(ProfileId::new(id)));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Connected {
            input: Arc::new(NullSink),
        },
    });
    assert_eq!(app.tab(tab).expect("tab").phase, Phase::Connected);
    (tab, attempt)
}

#[tokio::test]
async fn idle_below_the_threshold_does_not_lock_and_at_it_locks() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    set(&mut app, SettingsMessage::AutoLockIdleMinutes(THRESHOLD));
    assert!(app.watches_idle());

    let below = minutes(THRESHOLD).saturating_sub(Duration::from_millis(1));
    app.update(Message::Idle(below));
    assert!(!app.is_locked(), "{:?}", app.dialog);
    assert_eq!(app.vault_status(), VaultStatus::Open);

    app.update(Message::Idle(minutes(THRESHOLD)));
    assert!(app.is_locked());
    assert_eq!(app.vault_status(), VaultStatus::Locked);
    assert!(!app.watches_idle(), "nothing to watch while locked");
}

#[tokio::test]
async fn a_threshold_of_zero_never_locks() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    assert_eq!(app.settings().auto_lock_idle_minutes, 0, "off by default");
    assert!(!app.watches_idle());
    app.update(Message::Idle(Duration::from_secs(u64::from(u32::MAX))));
    assert!(!app.is_locked(), "{:?}", app.dialog);
    assert_eq!(app.vault_status(), VaultStatus::Open);
}

#[test]
fn without_a_master_password_idle_locks_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    set(&mut app, SettingsMessage::AutoLockIdleMinutes(THRESHOLD));
    assert!(!app.watches_idle());
    app.update(Message::Idle(minutes(THRESHOLD)));
    assert!(!app.is_locked());
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
}

#[tokio::test]
async fn a_locked_workspace_stays_locked_whatever_the_idle_time() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    set(&mut app, SettingsMessage::AutoLockIdleMinutes(THRESHOLD));
    app.update(Message::LockVault);
    let shown = app.dialog.clone();
    for idle in [Duration::ZERO, minutes(THRESHOLD), minutes(THRESHOLD * 2)] {
        app.update(Message::Idle(idle));
        assert!(app.is_locked());
        assert_eq!(app.dialog, shown, "the lock screen as it was");
    }

    // Unlocked, it is watched again.
    submit(&mut app, MASTER, false).await;
    assert!(!app.is_locked(), "{:?}", app.dialog);
    assert!(app.watches_idle());
}

#[test]
fn an_auto_lock_threshold_out_of_the_csharp_range_is_refused() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let max = heimdall_core::settings::AUTO_LOCK_IDLE_MINUTES_MAX;
    set(&mut app, SettingsMessage::AutoLockIdleMinutes(max));
    assert_eq!(app.settings().auto_lock_idle_minutes, max);
    set(&mut app, SettingsMessage::AutoLockIdleMinutes(max + 1));
    assert_eq!(app.settings().auto_lock_idle_minutes, max, "left as it was");
    set(&mut app, SettingsMessage::DisconnectOnLock(true));
    assert!(app.settings().disconnect_on_lock);
}

/// Shells `a` and `b` split together, and `c` detached to a window of its own.
fn split_and_detached(app: &mut App) -> (TabId, TabId, TabId) {
    let (a, _) = live(app, "a");
    let (b, _) = live(app, "b");
    let (c, _) = live(app, "c");
    app.update(Message::Split(SplitMessage::Merge {
        host: a,
        tab: b,
        axis: Axis::SideBySide,
        placement: Placement::Second,
    }));
    assert_eq!(app.panes_of(a), [a, b]);
    app.update(Message::Float(FloatMessage::Detach(c)));
    assert!(app.is_floating(c));
    (a, b, c)
}

#[tokio::test]
async fn disconnect_on_lock_closes_every_session_split_and_detached_ones_included() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    set(&mut app, SettingsMessage::DisconnectOnLock(true));
    let (_, _, c) = split_and_detached(&mut app);
    let window = app.floating_of(c).expect("window");

    let effects = app.update(Message::LockVault);
    assert!(app.is_locked(), "{:?}", app.dialog);
    assert!(app.tabs.is_empty(), "{:?}", app.tabs);
    assert!(app.floating().is_empty());
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::CloseWindow(key) if *key == window)),
        "the detached tab's window closes: {effects:?}"
    );
}

#[tokio::test]
async fn disconnect_on_lock_applies_to_the_idle_lock_too() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    set(&mut app, SettingsMessage::AutoLockIdleMinutes(THRESHOLD));
    set(&mut app, SettingsMessage::DisconnectOnLock(true));
    live(&mut app, "a");
    app.update(Message::Idle(minutes(THRESHOLD)));
    assert!(app.is_locked());
    assert!(app.tabs.is_empty(), "{:?}", app.tabs);
}

#[tokio::test]
async fn by_default_the_sessions_survive_behind_the_lock() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    assert!(!app.settings().disconnect_on_lock, "off by default");
    let (a, b, c) = split_and_detached(&mut app);

    let effects = app.update(Message::LockVault);
    assert!(app.is_locked());
    assert!(effects.is_empty(), "{effects:?}");
    for tab in [a, b, c] {
        assert_eq!(app.tab(tab).expect("kept").phase, Phase::Connected);
    }
    assert!(app.is_floating(c), "its window stays");
}

#[tokio::test]
async fn an_auto_reconnect_due_while_locked_waits_for_the_unlock() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    set(&mut app, SettingsMessage::SshAutoReconnect(true));
    let (tab, attempt) = live(&mut app, "a");
    let effects = app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Failed(UiError::ConnectionLost),
    });
    assert!(
        matches!(effects.as_slice(), [Effect::RetryAt { .. }]),
        "{effects:?}"
    );

    app.update(Message::LockVault);
    let effects = app.update(Message::AutoReconnect { tab, attempt });
    assert!(effects.is_empty(), "deferred: {effects:?}");
    assert!(
        matches!(app.tab(tab).expect("kept").phase, Phase::Failed(_)),
        "still waiting"
    );

    // A wrong master password leaves it waiting.
    let effects = submit(&mut app, "not the master", false).await;
    assert!(effects.is_empty(), "{effects:?}");
    assert!(app.is_locked());

    let effects = submit(&mut app, MASTER, false).await;
    assert!(!app.is_locked(), "{:?}", app.dialog);
    let [Effect::Connect { tab: again, .. }] = effects.as_slice() else {
        panic!("the reconnect attempted at the unlock: {effects:?}");
    };
    assert_ne!(*again, tab, "opened again in its place");
    assert!(app.tab(tab).is_none());

    // Attempted once only.
    app.update(Message::LockVault);
    assert!(submit(&mut app, MASTER, false).await.is_empty());
}

/// The lock screen, when it is the dialog shown.
fn lock_screen(app: &App) -> &heimdall_app::VaultDialog {
    match &app.dialog {
        Some(Dialog::Vault(dialog)) if dialog.mode == VaultMode::Locked => dialog,
        other => panic!("not the lock screen: {other:?}"),
    }
}

/// A `known_hosts` file picked before the lock, read now.
fn hosts_file_read(app: &mut App) {
    let text = include_str!("../../heimdall-ssh/tests/fixtures/hostkeys/host-ed25519.pub");
    app.update(Message::Settings(SettingsMessage::TrustedKeys(
        TrustedKeysMessage::Import(HostKeysMessage::Read(Ok(format!("web.lab {text}")))),
    )));
}

/// An export that failed, told late.
fn export_failed(app: &mut App) {
    app.update(Message::ExportFinished(ExportOutcome::Failed(
        "access denied".to_owned(),
    )));
}

/// Enter and Escape reach the lock screen alone, which neither changes.
fn keys_change_nothing(app: &mut App) {
    let shown = app.dialog.clone();
    for message in [Message::ConfirmDialog, Message::DismissDialog] {
        let effects = app.update(message);
        assert!(effects.is_empty(), "{effects:?}");
        assert!(app.is_locked());
        assert_eq!(app.dialog, shown);
    }
}

#[tokio::test]
async fn a_hosts_file_read_while_locked_is_kept_behind_the_lock_screen() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    app.update(Message::LockVault);
    let shown = app.dialog.clone();

    hosts_file_read(&mut app);
    assert!(app.is_locked());
    assert_eq!(app.dialog, shown, "the lock screen as it was");
    keys_change_nothing(&mut app);
    assert!(!dir.path().join("known_hosts").exists(), "nothing imported");

    submit(&mut app, MASTER, false).await;
    assert!(!app.is_locked());
    assert!(
        matches!(app.dialog, Some(Dialog::HostKeysPreview(_))),
        "{:?}",
        app.dialog
    );
}

#[tokio::test]
async fn sessions_read_while_locked_are_previewed_after_the_unlock() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    app.update(Message::LockVault);

    app.update(Message::Sessions(SessionsMessage::Read(Ok(
        "Host late\n  HostName late.lab\n".to_owned(),
    ))));
    lock_screen(&app);
    keys_change_nothing(&mut app);
    assert_eq!(app.profiles().len(), 3, "nothing imported");

    submit(&mut app, MASTER, false).await;
    assert!(
        matches!(app.dialog, Some(Dialog::SessionsPreview(_))),
        "{:?}",
        app.dialog
    );
}

#[tokio::test]
async fn the_latest_dialog_raised_while_locked_is_the_one_shown() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    app.update(Message::LockVault);

    hosts_file_read(&mut app);
    export_failed(&mut app);
    lock_screen(&app);
    // A vault's own dialog is nothing to show after the unlock.
    app.update(Message::ShowVault);
    lock_screen(&app);

    submit(&mut app, MASTER, false).await;
    assert!(
        matches!(app.dialog, Some(Dialog::ExportFailed { .. })),
        "{:?}",
        app.dialog
    );
    app.update(Message::DismissDialog);
    assert!(app.dialog.is_none(), "shown once: {:?}", app.dialog);
}

#[tokio::test]
async fn a_wrong_password_is_said_on_the_lock_screen_with_a_dialog_kept_aside() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    app.update(Message::LockVault);
    export_failed(&mut app);

    submit(&mut app, "not the master", false).await;
    assert_eq!(lock_screen(&app).problem, Some(VaultProblem::Unreadable));
    // One more arriving late keeps what the lock screen says.
    hosts_file_read(&mut app);
    assert_eq!(lock_screen(&app).problem, Some(VaultProblem::Unreadable));
    assert!(app.is_locked());
}

/// A master password submitted on the lock screen, its job not run yet.
fn submitted(app: &mut App) -> Vec<Effect> {
    app.update(Message::SubmitVault {
        password: Secret::new(MASTER.to_owned()),
        new: None,
        confirm: None,
    })
}

/// Runs the job [`submitted`] asked for, and tells the application its result.
async fn answer(app: &mut App, effects: Vec<Effect>) {
    let Ok(
        [
            Effect::OpenVault {
                path,
                password,
                job,
                ticket,
            },
        ],
    ) = <[Effect; 1]>::try_from(effects)
    else {
        panic!("no vault job");
    };
    let result = open_vault(path, password, job).await;
    app.update(Message::VaultOpened(ticket, result));
}

#[tokio::test]
async fn a_try_under_way_is_answered_whatever_is_raised_meanwhile() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    app.update(Message::LockVault);
    let job = submitted(&mut app);

    export_failed(&mut app);
    assert!(lock_screen(&app).busy, "still checking");

    answer(&mut app, job).await;
    assert!(!app.is_locked(), "{:?}", app.dialog);
    assert!(
        matches!(app.dialog, Some(Dialog::ExportFailed { .. })),
        "{:?}",
        app.dialog
    );
}

#[tokio::test]
async fn quitting_asked_while_locked_then_cancelled_stays_locked() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    live(&mut app, "a");
    app.update(Message::LockVault);

    app.update(Message::WindowCloseRequested);
    assert!(
        matches!(app.dialog, Some(Dialog::ConfirmExit { live: 1, .. })),
        "{:?}",
        app.dialog
    );
    assert!(app.is_locked(), "asked over the lock");
    app.update(Message::DismissDialog);
    assert!(app.is_locked());
    lock_screen(&app);

    app.update(Message::WindowCloseRequested);
    let effects = app.update(Message::ConfirmDialog);
    assert!(
        effects.iter().any(|effect| matches!(effect, Effect::Exit)),
        "{effects:?}"
    );
}

#[tokio::test]
async fn a_try_answered_under_the_quit_question_unlocks() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    live(&mut app, "a");
    app.update(Message::LockVault);
    let job = submitted(&mut app);
    app.update(Message::WindowCloseRequested);

    answer(&mut app, job).await;
    assert!(!app.is_locked(), "{:?}", app.dialog);
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
}

#[tokio::test]
async fn a_dialog_raised_late_leaves_the_unlock_asked_at_start() {
    let dir = tempfile::tempdir().expect("dir");
    drop(unlocked(dir.path()).await);
    let mut app = app(dir.path());
    let shown = app.dialog.clone();
    assert!(
        matches!(&shown, Some(Dialog::Vault(dialog)) if dialog.mode == VaultMode::Unlock),
        "{shown:?}"
    );

    export_failed(&mut app);
    assert_eq!(app.dialog, shown, "the unlock as it was");
    assert!(!app.is_locked(), "not the lock screen");

    submit(&mut app, MASTER, false).await;
    assert!(
        matches!(app.dialog, Some(Dialog::ExportFailed { .. })),
        "{:?}",
        app.dialog
    );
}

#[tokio::test]
async fn the_unlock_at_start_still_quits_after_a_late_dialog() {
    let dir = tempfile::tempdir().expect("dir");
    drop(unlocked(dir.path()).await);
    let mut app = app(dir.path());

    export_failed(&mut app);
    let effects = app.update(Message::DismissDialog);
    assert!(matches!(effects.as_slice(), [Effect::Exit]), "{effects:?}");
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
}

#[tokio::test]
async fn a_dialog_put_back_by_the_unlock_waits_for_more_than_enter() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    app.update(Message::LockVault);
    hosts_file_read(&mut app);
    assert!(!app.enter_waits(), "the lock screen itself");

    submit(&mut app, MASTER, false).await;
    assert!(app.enter_waits(), "{:?}", app.dialog);
    // Something the user does in it.
    app.update(Message::Settings(SettingsMessage::TrustedKeys(
        TrustedKeysMessage::Import(HostKeysMessage::ChooseAll(false)),
    )));
    assert!(!app.enter_waits(), "touched: {:?}", app.dialog);
    app.update(Message::DismissDialog);
    assert!(app.dialog.is_none(), "{:?}", app.dialog);

    // A dialog raised by the user's own action is not one put back.
    hosts_file_read(&mut app);
    assert!(!app.enter_waits(), "{:?}", app.dialog);
}

#[derive(Debug, Default)]
struct PasteSink(std::sync::Mutex<Vec<u8>>);

impl heimdall_app::InputSink for PasteSink {
    fn write(&self, bytes: Vec<u8>) -> Result<(), heimdall_ssh::SessionClosed> {
        self.0.lock().expect("sink").extend(bytes);
        Ok(())
    }
    fn resize(&self, _size: heimdall_ssh::TerminalSize) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

#[tokio::test]
async fn cancelling_the_quit_question_while_locked_keeps_the_paste_asked_about() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    let effects = app.update(Message::OpenProfile(ProfileId::new("a")));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    let sink = Arc::new(PasteSink::default());
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Connected {
            input: sink.clone(),
        },
    });
    app.update(Message::LockVault);
    // The clipboard read for a paste asked just before the lock arrives behind it.
    app.update(Message::ClipboardText {
        tab,
        text: Some("one\ntwo\n".to_owned()),
    });
    lock_screen(&app);
    app.update(Message::WindowCloseRequested);
    app.update(Message::DismissDialog);
    lock_screen(&app);

    submit(&mut app, MASTER, false).await;
    assert!(
        matches!(app.dialog, Some(Dialog::ConfirmPaste { .. })),
        "{:?}",
        app.dialog
    );
    assert!(sink.0.lock().expect("sink").is_empty(), "not agreed to yet");
    app.update(Message::ConfirmDialog);
    assert_eq!(sink.0.lock().expect("sink").as_slice(), b"one\rtwo\r");
}

#[tokio::test]
async fn a_program_writes_nothing_on_the_clipboard_while_locked() {
    const STORE: &[u8] = b"\x1b]52;c;aGVsbG8=\x07";
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    set(&mut app, SettingsMessage::TerminalOsc52Write(true));
    let (tab, attempt) = live(&mut app, "a");
    let store = |app: &mut App| {
        app.update(Message::Connection {
            tab,
            attempt,
            event: ConnectionEvent::Output(STORE.to_vec()),
        })
    };
    let writes = |effects: Vec<Effect>| {
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::WriteRemoteClipboard(_)))
    };
    assert!(writes(store(&mut app)));
    app.update(Message::LockVault);
    assert!(app.is_locked());
    assert!(!writes(store(&mut app)));
}

#[tokio::test]
async fn a_lock_that_disconnects_leaves_a_tool_with_unsaved_text_open() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    set(&mut app, SettingsMessage::DisconnectOnLock(true));
    let (shell, _) = live(&mut app, "a");
    let open_tool = |app: &mut App, tool: ToolId| {
        app.update(Message::Tools(ToolsMessage::Open {
            tool,
            title: "a tool".to_owned(),
            context: ToolContext::default(),
        }));
        app.active.expect("the tool's tab")
    };
    let clean = open_tool(&mut app, ToolId::Uuid);
    let dirty = open_tool(&mut app, ToolId::Hash);
    assert_ne!(clean, dirty);
    app.set_tool_unsaved(dirty, Some("document".to_owned()));

    app.update(Message::LockVault);
    assert!(app.is_locked());
    assert!(app.tab(shell).is_none());
    assert!(app.tab(clean).is_none(), "nothing to lose: closed");
    assert!(app.tab(dirty).is_some(), "its text would be lost");
}

#[tokio::test]
async fn a_lock_that_disconnects_leaves_a_tool_holding_typed_text_open() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = unlocked(dir.path()).await;
    set(&mut app, SettingsMessage::DisconnectOnLock(true));
    app.update(Message::Tools(ToolsMessage::Open {
        tool: ToolId::Hash,
        title: "a tool".to_owned(),
        context: ToolContext::default(),
    }));
    let typed = app.active.expect("the tool's tab");
    app.set_tool_typed(typed, true);
    assert!(
        !app.tab(typed).expect("tab").holds_unsaved_text(),
        "closing it asks nothing"
    );
    app.update(Message::LockVault);
    assert!(app.tab(typed).is_some(), "its text would be lost");
}
