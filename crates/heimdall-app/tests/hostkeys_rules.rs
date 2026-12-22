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

//! The trust rules of the import preview: an authority is written only when a person ticked
//! it, a revoked key is never recorded, and nothing is imported when the rules cannot be.

use std::fs;
use std::path::Path;

use heimdall_app::{
    App, AppConfig, Dialog, HostKeysMessage, HostKeysPreview, Message, SettingsMessage,
    SystemCredentials, TrustedKeysMessage,
};
use heimdall_ssh::{AgentSource, HostPolicy, KnownHosts, RuleKind};
use heimdall_term::GridSize;

/// A host key fixture's `type base64` part.
fn key(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../heimdall-ssh/tests/fixtures/hostkeys")
        .join(format!("{name}.pub"));
    let text = fs::read_to_string(path).expect("fixture");
    text.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// An authority, a revocation, a key of the revoked key and a key of another.
fn file() -> String {
    let (ed, other) = (key("host-ed25519"), key("host-ed25519-other"));
    format!(
        "@cert-authority *.corp {other}\n@revoked old.lab {ed}\nold.lab {ed}\nweb.lab {other}\n"
    )
}

fn app(dir: &Path) -> App {
    App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    })
}

fn import(app: &mut App, message: HostKeysMessage) {
    app.update(Message::Settings(SettingsMessage::TrustedKeys(
        TrustedKeysMessage::Import(message),
    )));
}

fn previewing(dir: &Path, text: String) -> App {
    let mut app = app(dir);
    import(&mut app, HostKeysMessage::Read(Ok(text)));
    app
}

fn preview(app: &App) -> &HostKeysPreview {
    match &app.dialog {
        Some(Dialog::HostKeysPreview(preview)) => preview,
        other => panic!("not the preview: {other:?}"),
    }
}

fn rules(dir: &Path) -> String {
    fs::read_to_string(HostPolicy::beside(&dir.join("known_hosts")).path()).unwrap_or_default()
}

fn recorded(dir: &Path, host: &str) -> usize {
    KnownHosts::new(dir.join("known_hosts"))
        .recorded(host, 22)
        .expect("read")
        .len()
}

#[test]
fn an_authority_is_written_only_when_its_own_tick_is_on() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = previewing(dir.path(), file());
    let ticks: Vec<bool> = preview(&app).rules.iter().map(|row| row.chosen).collect();
    assert_eq!(ticks, [false, true], "no authority, the revocation");
    // "Import all new keys" is for keys, and a tick undone is no tick.
    import(&mut app, HostKeysMessage::ChooseAll(true));
    import(&mut app, HostKeysMessage::ChooseRule(0));
    import(&mut app, HostKeysMessage::ChooseRule(0));
    assert_eq!(preview(&app).chosen_authorities(), 0);
    app.update(Message::ConfirmDialog);
    let written = rules(dir.path());
    assert!(!written.contains("@cert-authority"), "{written}");
    assert!(written.contains("@revoked old.lab"), "{written}");
    assert_eq!(recorded(dir.path(), "web.lab"), 1);
}

#[test]
fn a_ticked_authority_takes_the_click_never_enter_and_cancel_writes_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = previewing(dir.path(), file());
    assert!(app.dialog.as_ref().is_some_and(Dialog::confirms_on_enter));
    import(&mut app, HostKeysMessage::ChooseRule(0));
    assert_eq!(preview(&app).chosen_authorities(), 1);
    let dialog = app.dialog.as_ref().expect("the preview");
    assert!(!dialog.confirms_on_enter() && !dialog.declines_on_enter());
    app.update(Message::DismissDialog);
    assert_eq!(rules(dir.path()), "");
    assert_eq!(recorded(dir.path(), "web.lab"), 0);

    let mut app = previewing(dir.path(), file());
    import(&mut app, HostKeysMessage::ChooseRule(0));
    // Neither a plain confirmation nor a button that counted another number.
    app.update(Message::ConfirmDialog);
    import(&mut app, HostKeysMessage::Import { authorities: 0 });
    import(&mut app, HostKeysMessage::Import { authorities: 2 });
    assert_eq!(preview(&app).chosen_authorities(), 1);
    assert_eq!(rules(dir.path()), "");
    assert_eq!(recorded(dir.path(), "web.lab"), 0);
    import(&mut app, HostKeysMessage::Import { authorities: 1 });
    assert!(rules(dir.path()).contains("@cert-authority *.corp"));
    assert!(matches!(
        &app.dialog,
        Some(Dialog::HostKeysDone { rules, .. })
            if rules.authorities == 1 && rules.revocations == 1
    ));
}

#[test]
fn a_key_the_file_revokes_is_not_recorded_even_with_its_revocation_unticked() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = previewing(dir.path(), format!("\u{feff}{}", file()));
    import(&mut app, HostKeysMessage::ChooseRule(1));
    import(&mut app, HostKeysMessage::Choose(0));
    app.update(Message::ConfirmDialog);
    assert_eq!(recorded(dir.path(), "old.lab"), 0);
    assert_eq!(recorded(dir.path(), "web.lab"), 1);
    assert_eq!(rules(dir.path()), "");
}

#[test]
fn an_authority_the_rules_revoke_cannot_be_ticked() {
    let dir = tempfile::tempdir().expect("dir");
    let other = key("host-ed25519-other");
    HostPolicy::beside(&dir.path().join("known_hosts"))
        .add(RuleKind::Revoked, "gone.lab", &other)
        .expect("revoked");
    let mut app = previewing(dir.path(), file());
    import(&mut app, HostKeysMessage::ChooseRule(0));
    assert_eq!(preview(&app).chosen_authorities(), 0);
}

#[test]
fn nothing_is_imported_when_the_rules_cannot_be_used_and_their_file_is_named() {
    let dir = tempfile::tempdir().expect("dir");
    let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
    let mut app = previewing(dir.path(), file());
    fs::write(policy.path(), "not a rule\n").expect("corrupt");
    app.update(Message::ConfirmDialog);
    let Some(Dialog::HostKeysRulesFailed { detail, .. }) = &app.dialog else {
        panic!("not said: {:?}", app.dialog);
    };
    let name = policy.path().file_name().expect("name").to_string_lossy();
    assert!(detail.contains(name.as_ref()), "{detail}");
    assert_eq!(rules(dir.path()), "not a rule\n");
    assert_eq!(recorded(dir.path(), "web.lab"), 0);
}

#[test]
fn keys_that_fail_after_the_rules_were_written_carry_what_was_written() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = previewing(dir.path(), file());
    import(&mut app, HostKeysMessage::ChooseRule(0));
    // A folder where the store is: no key can be read nor recorded.
    fs::create_dir(dir.path().join("known_hosts")).expect("folder");
    import(&mut app, HostKeysMessage::Import { authorities: 1 });
    // Windows does not open a folder as a file, a read that failed. Unix opens it and
    // fails on its first line, which is said as keys not recorded.
    let added = match &app.dialog {
        Some(Dialog::HostKeysUnreadable { rules: added, .. }) if cfg!(windows) => added,
        Some(Dialog::HostKeysNotRecorded {
            recorded: 0,
            rules: added,
            ..
        }) if cfg!(unix) => added,
        other => panic!("not said: {other:?}"),
    };
    assert_eq!((added.authorities, added.revocations), (1, 1));
    assert!(rules(dir.path()).contains("@cert-authority"));
}

#[test]
fn a_failure_after_a_key_was_written_counts_it() {
    let dir = tempfile::tempdir().expect("dir");
    let (ed, other) = (key("host-ed25519"), key("host-ed25519-other"));
    let mut app = previewing(dir.path(), format!("a.lab {ed}\nb.lab {other}\n"));
    // A comment is written after its key, as it is: this one adds a line for `b.lab` whose
    // key does not read, so the store fails at the second key, once the first is written.
    let shown = match &mut app.dialog {
        Some(Dialog::HostKeysPreview(shown)) => shown,
        other => panic!("not the preview: {other:?}"),
    };
    shown.rows[0]
        .candidate
        .key
        .set_comment("\nb.lab ssh-ed25519 !");
    app.update(Message::ConfirmDialog);
    assert!(
        matches!(
            app.dialog,
            Some(Dialog::HostKeysNotRecorded { recorded: 1, .. })
        ),
        "{:?}",
        app.dialog
    );
    let written = fs::read_to_string(dir.path().join("known_hosts")).expect("store");
    assert!(written.contains("a.lab ssh-ed25519 "), "{written}");
}

#[test]
fn another_file_clears_the_ticks_and_a_tick_out_of_the_list_does_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = previewing(dir.path(), file());
    import(&mut app, HostKeysMessage::ChooseRule(0));
    import(&mut app, HostKeysMessage::Read(Ok(file())));
    assert_eq!(preview(&app).chosen_authorities(), 0);
    let before = preview(&app).clone();
    import(&mut app, HostKeysMessage::ChooseRule(9));
    assert_eq!(preview(&app), &before);
}

#[test]
fn no_rule_is_imported_while_the_startup_merge_runs_and_the_preview_says_why() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    // The merge asked and not ended: its release is held.
    let effects = app.merge_revocations_from(Some(dir.path().join("user_known_hosts")));
    import(&mut app, HostKeysMessage::Read(Ok(file())));
    import(&mut app, HostKeysMessage::ChooseRule(0));
    import(&mut app, HostKeysMessage::Import { authorities: 1 });
    assert!(preview(&app).waits_for_startup);
    assert_eq!(rules(dir.path()), "");
    assert_eq!(recorded(dir.path(), "web.lab"), 0);
    drop(effects);
}

#[test]
fn a_key_revoked_in_memory_after_the_preview_is_not_recorded() {
    let dir = tempfile::tempdir().expect("dir");
    let other = key("host-ed25519-other");
    let mut app = previewing(dir.path(), format!("web.lab {other}\n"));
    let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
    policy
        .merge_revoked(&format!("@revoked gone.lab {other}\n"))
        .expect("merged");
    fs::remove_file(policy.path()).expect("removed");
    app.update(Message::ConfirmDialog);
    assert_eq!(recorded(dir.path(), "web.lab"), 0);
}

#[test]
fn what_was_ticked_and_not_written_is_counted() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = previewing(dir.path(), file());
    import(&mut app, HostKeysMessage::ChooseRule(0));
    // The authority and web.lab, of one key, revoked since the preview.
    HostPolicy::beside(&dir.path().join("known_hosts"))
        .add(RuleKind::Revoked, "gone.lab", &key("host-ed25519-other"))
        .expect("revoked");
    import(&mut app, HostKeysMessage::Import { authorities: 1 });
    assert!(
        matches!(
            app.dialog,
            Some(Dialog::HostKeysDone {
                revoked: 1,
                unwritten: 2,
                ..
            })
        ),
        "{:?}",
        app.dialog
    );
}

#[test]
fn no_key_alone_is_recorded_while_the_startup_merge_runs() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    // The merge asked and not ended: its release is held.
    let effects = app.merge_revocations_from(Some(dir.path().join("user_known_hosts")));
    let other = key("host-ed25519-other");
    import(
        &mut app,
        HostKeysMessage::Read(Ok(format!("web.lab {other}\n"))),
    );
    app.update(Message::ConfirmDialog);
    assert!(preview(&app).waits_for_startup);
    assert_eq!(recorded(dir.path(), "web.lab"), 0);
    drop(effects);
}

#[test]
fn a_key_that_cannot_be_written_is_not_said_a_file_that_cannot_be_read() {
    let dir = tempfile::tempdir().expect("dir");
    let other = key("host-ed25519-other");
    let mut app = previewing(dir.path(), format!("web.lab {other}\n"));
    let store = dir.path().join("known_hosts");
    fs::write(&store, "").expect("empty");
    let original = fs::metadata(&store).expect("metadata").permissions();
    let mut read_only = original.clone();
    read_only.set_readonly(true);
    fs::set_permissions(&store, read_only).expect("read-only");
    app.update(Message::ConfirmDialog);
    fs::set_permissions(&store, original).expect("writable again");
    assert!(
        matches!(
            app.dialog,
            Some(Dialog::HostKeysNotRecorded { recorded: 0, .. })
        ),
        "{:?}",
        app.dialog
    );
}
