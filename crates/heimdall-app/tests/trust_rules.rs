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

//! The certification authorities and revoked keys of the Trusted keys page: listed, removed
//! after a question, and left alone while the startup merge runs.

use std::fs;
use std::path::Path;

use heimdall_app::known_hosts_sync::merge_revocations_releasing;
use heimdall_app::{
    App, AppConfig, Dialog, Effect, Message, Notice, SettingsMessage, SystemCredentials,
    TrustedKeysMessage, ascii_text,
};
use heimdall_ssh::{AgentSource, HostPolicy, PolicyEntry, RuleKind, StartupGate};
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

fn policy(dir: &Path) -> HostPolicy {
    HostPolicy::beside(&dir.join("known_hosts"))
}

/// An authority and a revocation of the same key, shown.
fn showing(dir: &Path) -> App {
    let ed = key("host-ed25519");
    fs::write(
        policy(dir).path(),
        format!("@cert-authority *.corp {ed}\n@revoked web.lab {ed}\n"),
    )
    .expect("rules");
    let mut app = app(dir);
    trusted(&mut app, TrustedKeysMessage::Refresh);
    app
}

fn trusted(app: &mut App, message: TrustedKeysMessage) -> Vec<Effect> {
    app.update(Message::Settings(SettingsMessage::TrustedKeys(message)))
}

fn rule(app: &App, kind: RuleKind) -> PolicyEntry {
    app.trusted_keys()
        .rules
        .iter()
        .find(|rule| rule.kind == kind)
        .expect("a rule")
        .clone()
}

fn written(dir: &Path) -> String {
    fs::read_to_string(policy(dir).path()).expect("rules")
}

#[test]
fn a_rule_is_removed_only_after_a_question_that_enter_declines() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = showing(dir.path());
    assert_eq!(app.trusted_keys().rules.len(), 2);
    assert!(
        app.trusted_keys()
            .is_revoked_authority(&rule(&app, RuleKind::CertAuthority))
    );
    let before = written(dir.path());
    let revocation = rule(&app, RuleKind::Revoked);
    trusted(
        &mut app,
        TrustedKeysMessage::RequestRemoveRule(revocation.clone()),
    );
    let Some(
        dialog @ Dialog::RemoveTrustRule {
            authority_returns: true,
            ..
        },
    ) = &app.dialog
    else {
        panic!("not the question: {:?}", app.dialog);
    };
    assert!(dialog.declines_on_enter());
    app.update(Message::DismissDialog);
    assert_eq!(written(dir.path()), before, "kept");

    trusted(&mut app, TrustedKeysMessage::RequestRemoveRule(revocation));
    app.update(Message::ConfirmDialog);
    assert!(!written(dir.path()).contains("@revoked"));
    assert_eq!(app.trusted_keys().rules.len(), 1);
}

#[test]
fn a_revocation_removed_comes_back_with_the_next_merge() {
    let dir = tempfile::tempdir().expect("dir");
    let source = dir.path().join("user_known_hosts");
    let ed = key("host-ed25519");
    fs::write(&source, format!("@revoked web.lab {ed}\n")).expect("user file");
    let store = dir.path().join("known_hosts");
    policy(dir.path())
        .merge_revoked(&format!("@revoked web.lab {ed}\n"))
        .expect("merged");
    let mut app = app(dir.path());
    trusted(&mut app, TrustedKeysMessage::Refresh);
    let revocation = rule(&app, RuleKind::Revoked);
    trusted(&mut app, TrustedKeysMessage::RequestRemoveRule(revocation));
    app.update(Message::ConfirmDialog);
    assert!(
        policy(dir.path())
            .read()
            .expect("read")
            .entries()
            .is_empty(),
        "gone from the file and from memory"
    );
    let (_gate, release) = StartupGate::closed();
    let report = merge_revocations_releasing(&source, &store, release);
    app.update(Message::RevocationsMerged(Box::new(report)));
    assert_eq!(app.trusted_keys().rules.len(), 1);
}

#[test]
fn a_rule_that_cannot_be_removed_stays_in_force_and_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = showing(dir.path());
    let path = policy(dir.path()).path().to_owned();
    let original = fs::metadata(&path).expect("metadata").permissions();
    let mut read_only = original.clone();
    read_only.set_readonly(true);
    fs::set_permissions(&path, read_only).expect("read-only");
    let revocation = rule(&app, RuleKind::Revoked);
    trusted(&mut app, TrustedKeysMessage::RequestRemoveRule(revocation));
    app.update(Message::ConfirmDialog);
    fs::set_permissions(&path, original).expect("writable again");
    assert!(
        matches!(app.dialog, Some(Dialog::StoreError { .. })),
        "{:?}",
        app.dialog
    );
    assert!(written(dir.path()).contains("@revoked web.lab"));
    assert_eq!(app.trusted_keys().rules.len(), 2);
}

#[test]
fn nothing_is_removed_while_the_startup_merge_runs() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = showing(dir.path());
    let revocation = rule(&app, RuleKind::Revoked);
    // The merge asked and not ended: its release is held.
    let effects = app.merge_revocations_from(Some(dir.path().join("user_known_hosts")));
    trusted(&mut app, TrustedKeysMessage::RequestRemoveRule(revocation));
    assert!(app.dialog.is_none(), "{:?}", app.dialog);
    assert_eq!(app.notice(), Some(&Notice::StartupStillReading));
    drop(effects);
}

#[test]
fn the_authorities_not_imported_are_counted_until_the_rules_hold_them() {
    let dir = tempfile::tempdir().expect("dir");
    let source = dir.path().join("user_known_hosts");
    let (ed, other) = (key("host-ed25519"), key("host-ed25519-other"));
    fs::write(
        &source,
        format!("@cert-authority *.corp {ed}\n@cert-authority *.lab {other}\n"),
    )
    .expect("user file");
    let store = dir.path().join("known_hosts");
    let mut app = app(dir.path());
    let (_gate, release) = StartupGate::closed();
    let report = merge_revocations_releasing(&source, &store, release);
    app.update(Message::RevocationsMerged(Box::new(report)));
    assert_eq!(app.unimported_authorities(), 2);
    assert!(app.trusted_keys().rules.is_empty(), "none trusted");
    policy(dir.path())
        .add(RuleKind::CertAuthority, "*.corp", &ed)
        .expect("added");
    trusted(&mut app, TrustedKeysMessage::Refresh);
    assert_eq!(app.unimported_authorities(), 1);
}

#[test]
fn a_look_alike_a_hidden_and_a_bidirectional_character_show() {
    let shown = ascii_text("w\u{0435}b.corp,a\u{200B}b,c\u{202E}d");
    assert!(shown.is_ascii(), "{shown}");
    for escape in ["\\u{0435}", "\\u{200B}", "\\u{202E}"] {
        assert!(shown.contains(escape), "{escape}: {shown}");
    }
    assert_eq!(ascii_text("*.corp,!old.corp,*"), "*.corp,!old.corp,*");
}

#[test]
fn removing_an_authority_another_rule_trusts_says_for_which_servers() {
    let dir = tempfile::tempdir().expect("dir");
    let ed = key("host-ed25519");
    fs::write(
        policy(dir.path()).path(),
        format!("@cert-authority *.corp {ed}\n@cert-authority *.lab {ed}\n"),
    )
    .expect("rules");
    let mut app = app(dir.path());
    trusted(&mut app, TrustedKeysMessage::Refresh);
    let first = rule(&app, RuleKind::CertAuthority);
    trusted(&mut app, TrustedKeysMessage::RequestRemoveRule(first));
    let Some(Dialog::RemoveTrustRule { still_trusted, .. }) = &app.dialog else {
        panic!("not the question: {:?}", app.dialog);
    };
    assert_eq!(still_trusted, &["*.lab".to_owned()]);
}
