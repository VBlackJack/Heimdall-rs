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

//! What the servers of a trust rule read as, and what the import preview says of an authority.

mod common;

use heimdall_app::known_hosts_sync::{MergeFailure, MergeReport};
use heimdall_app::{
    App, AppConfig, Dialog, HostKeysMessage, HostKeysOutcome, Message, SettingsMessage,
    SystemCredentials, TrustedKeys, TrustedKeysMessage,
};
use heimdall_ssh::{AgentSource, PolicyEntry, RuleKind, RulesImported};
use heimdall_term::GridSize;
use heimdall_ui::hostkeys_view::{preview, read_file, report_lines};
use heimdall_ui::shell::Message as Shown;
use heimdall_ui::trusted_keys_view::{remove_rule_question, servers_text, trust_rule_notes};
use iced::{Settings, Size};

#[test]
fn the_servers_of_a_rule_are_whole_and_a_hidden_name_is_said_hidden() {
    let long = format!("{}.corp,*", "a".repeat(300));
    assert_eq!(servers_text(&long), long);
    assert_eq!(servers_text("*"), "every server (*)");
    assert_eq!(
        servers_text("|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY="),
        "one server, its name is hidden in the file"
    );
    assert_eq!(servers_text("w\u{0435}b"), "w\\u{0435}b");
}

#[test]
fn the_preview_warns_on_a_broad_authority_and_its_button_names_the_act() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../heimdall-ssh/tests/fixtures/hostkeys/host-ed25519.pub"),
    )
    .expect("fixture");
    let key = text
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: SystemCredentials::memory(),
    });
    for message in [
        HostKeysMessage::Read(Ok(format!("@cert-authority *.corp,* {key}\n"))),
        HostKeysMessage::ChooseRule(0),
    ] {
        app.update(Message::Settings(SettingsMessage::TrustedKeys(
            TrustedKeysMessage::Import(message),
        )));
    }
    let Some(Dialog::HostKeysPreview(shown)) = &app.dialog else {
        panic!("not the preview: {:?}", app.dialog);
    };
    let mut ui = common::simulator(
        Settings::default(),
        Size::new(800.0, 600.0),
        preview(shown, 600.0),
    );
    // The broad warning comes before the row's heading.
    let broad = ui
        .find("This covers every server you connect to. Whoever holds this key can pose as any of them.")
        .expect("broad")
        .bounds();
    let heading = ui
        .find("Certificate authority for *.corp,*")
        .expect("heading")
        .bounds();
    assert!(broad.y < heading.y);
    for said in [
        "Certificate authority for *.corp,*",
        "This covers every server you connect to. Whoever holds this key can pose as any of them.",
        "Import and trust 1 authority",
    ] {
        ui.find(said).expect(said);
    }
}

/// A key fixture's `type base64` part.
fn fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../heimdall-ssh/tests/fixtures/hostkeys")
        .join(format!("{name}.pub"));
    std::fs::read_to_string(path)
        .expect("fixture")
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn a_report_after_written_rules_says_them_first_and_never_that_nothing_was_imported() {
    let rules = RulesImported {
        authorities: 1,
        revocations: 2,
    };
    for dialog in [
        Dialog::HostKeysRulesFailed {
            detail: "x".to_owned(),
            rules,
        },
        Dialog::HostKeysUnreadable {
            detail: "x".to_owned(),
            rules,
        },
    ] {
        let (_, lines) = report_lines(&dialog).expect("a report");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("Trust rules added"), "{lines:?}");
        assert!(
            lines[1].starts_with("The keys were not recorded"),
            "{lines:?}"
        );
        assert!(!lines[1].contains("Nothing was imported"), "{lines:?}");
    }
}

#[test]
fn unread_revocations_are_said_above_the_authorities_and_further_revocations_counted() {
    use std::fmt::Write as _;

    let authority = fixture("host-ed25519-other");
    let revoked = fixture("host-ed25519");
    // `ssh-dss`, a key type never negotiated: unusable.
    let dss = "ssh-dss AAAAB3NzaC1kc3M=";
    let text = (0..103).fold(
        format!("@cert-authority *.corp {authority}\n@revoked broken.lab\n"),
        |mut text, index| {
            let _ = writeln!(text, "@revoked h{index}.lab {revoked}");
            if index < 102 {
                let _ = writeln!(text, "@revoked d{index}.lab {dss}");
            }
            text
        },
    );
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: SystemCredentials::memory(),
    });
    app.update(Message::Settings(SettingsMessage::TrustedKeys(
        TrustedKeysMessage::Import(HostKeysMessage::Read(Ok(text))),
    )));
    let Some(Dialog::HostKeysPreview(shown)) = &app.dialog else {
        panic!("not the preview: {:?}", app.dialog);
    };
    let mut ui = common::simulator(
        Settings::default(),
        Size::new(800.0, 600.0),
        preview(shown, 600.0),
    );
    let unread = ui
        .find("1 @revoked line of this file could not be read: what it revokes is not refused.")
        .expect("unread")
        .bounds();
    let heading = ui
        .find("Certificate authority for *.corp")
        .expect("authority")
        .bounds();
    assert!(unread.y < heading.y);
    ui.find("and 3 more revoked keys, imported too")
        .expect("counted");
    ui.find("and 2 more revoked keys that would never be used")
        .expect("counted too");
}

#[tokio::test]
async fn a_picked_file_is_decoded_by_its_byte_order_mark() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("known_hosts");
    let text = "@revoked web.lab x\n";
    let utf16: Vec<u8> = std::iter::once(0xfeff_u16)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    for bytes in [format!("\u{feff}{text}").into_bytes(), utf16] {
        std::fs::write(&path, bytes).expect("written");
        assert_eq!(read_file(&path).await.as_deref(), Ok(text));
    }
}

#[test]
fn the_done_report_names_the_revoked_keys_and_what_was_not_written() {
    let dialog = Dialog::HostKeysDone {
        done: HostKeysOutcome::default(),
        warnings: 0,
        rules: RulesImported::default(),
        revoked: 1,
        unwritten: 2,
    };
    let (_, lines) = report_lines(&dialog).expect("a report");
    assert_eq!(
        lines[1..],
        [
            "1 key skipped (revoked)",
            "2 ticked entries were not written: revoked, recorded or contradicted since the preview.",
        ]
    );
}

#[test]
fn the_removal_question_warns_first_and_keeps_its_buttons_in_a_low_window() {
    let rule = PolicyEntry {
        kind: RuleKind::CertAuthority,
        patterns: format!("{}*", "host.corp,".repeat(2000)),
        algorithm: Some("ssh-ed25519".to_owned()),
        fingerprint: "SHA256:abc".to_owned(),
    };
    let mut ui = common::simulator(
        Settings::default(),
        Size::new(800.0, 600.0),
        remove_rule_question(&rule, false, &["*.lab".to_owned()]),
    );
    // The warnings are one text, a blank line between its sentences.
    let warnings = ui
        .find("This rule covers every server.\n\nHeimdall will check each server's own key again, and ask you about those it does not know. Open sessions stay open.")
        .expect("warnings")
        .bounds();
    let still = ui
        .find("Another rule still trusts this authority for *.lab.")
        .expect("still trusted")
        .bounds();
    assert!(warnings.y < still.y);
    ui.find("It vouches for these servers:").expect("intro");
    ui.click("Remove").expect("in the window");
    assert!(
        ui.into_messages()
            .any(|message| matches!(message, Shown::App(Message::ConfirmDialog)))
    );
}

#[test]
fn a_failure_after_some_keys_says_how_many_were_recorded() {
    let dialog = Dialog::HostKeysNotRecorded {
        recorded: 2,
        detail: "disk full".to_owned(),
        rules: RulesImported::default(),
    };
    let (_, lines) = report_lines(&dialog).expect("a report");
    assert_eq!(
        lines,
        ["2 keys were recorded before the failure, the others were not: disk full"]
    );
}

#[test]
fn what_a_left_out_line_holds_is_escaped_and_a_revoked_key_is_said_not_imported() {
    let key = fixture("host-ed25519");
    let text = format!(
        "w\u{435}b* {key}\n@m\u{435}rk web.lab {key}\n@revoked x.lab {key}\nweb.lab {key}\n"
    );
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: SystemCredentials::memory(),
    });
    app.update(Message::Settings(SettingsMessage::TrustedKeys(
        TrustedKeysMessage::Import(HostKeysMessage::Read(Ok(text))),
    )));
    let Some(Dialog::HostKeysPreview(shown)) = &app.dialog else {
        panic!("not the preview: {:?}", app.dialog);
    };
    let mut ui = common::simulator(
        Settings::default(),
        Size::new(800.0, 600.0),
        preview(shown, 600.0),
    );
    for said in [
        "Unsupported host pattern on line 1: w\\u{0435}b*",
        "Malformed line 2: unknown marker @m\\u{0435}rk",
        "This key is revoked: not imported",
        "1 revoked: not imported",
    ] {
        ui.find(said).expect(said);
    }
}

#[test]
fn a_file_repaired_since_the_start_is_no_longer_said_unusable() {
    let report = MergeReport {
        failure: Some(MergeFailure::Unusable("line 3".to_owned())),
        ..MergeReport::default()
    };
    let mut keys = TrustedKeys::default();
    assert!(trust_rule_notes(&keys, Some(&report), 0).is_empty());
    keys.rules_unusable = Some("line 9".to_owned());
    let notes = trust_rule_notes(&keys, Some(&report), 0);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("line 9"), "{notes:?}");
}

#[test]
fn an_unusable_start_keeps_saying_the_revocations_it_could_not_read() {
    let report = MergeReport {
        failure: Some(MergeFailure::Unusable("line 3".to_owned())),
        unread: heimdall_ssh::UnreadRevocations::of("@revoked x\n"),
        ..MergeReport::default()
    };
    let keys = TrustedKeys {
        rules_unusable: Some("line 9".to_owned()),
        ..TrustedKeys::default()
    };
    let notes = trust_rule_notes(&keys, Some(&report), 0);
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(notes[0].contains("line 9"), "{notes:?}");
    assert!(
        notes[1].contains("could not be read and is not applied"),
        "{notes:?}"
    );
    assert!(!notes[1].contains("line 3"), "{notes:?}");
}

#[test]
fn an_unknown_home_folder_is_not_said_a_file_that_exists() {
    let report = MergeReport {
        home_unknown: true,
        ..MergeReport::default()
    };
    let notes = trust_rule_notes(&TrustedKeys::default(), Some(&report), 0);
    assert_eq!(
        notes,
        [
            "The home folder is not known, so ~/.ssh/known_hosts was not read at this start: a new revocation in it is not applied."
        ]
    );
}

#[test]
fn the_question_before_removing_a_revocation_says_what_removing_it_does() {
    let rule = PolicyEntry {
        kind: RuleKind::Revoked,
        patterns: "web.lab".to_owned(),
        algorithm: Some("ssh-ed25519".to_owned()),
        fingerprint: "SHA256:abc".to_owned(),
    };
    let mut ui = common::simulator(
        Settings::default(),
        Size::new(800.0, 600.0),
        remove_rule_question(&rule, false, &[]),
    );
    for said in [
        "Stop refusing this key?",
        "A server using this key can be trusted again, without a question if its key is still in your list.\n\nIf the line is still in ~/.ssh/known_hosts, this rule comes back at the next start: delete it there too.",
        "It was marked as unsafe for these servers:",
        "web.lab",
        "Fingerprint: SHA256:abc",
        "Remove",
    ] {
        ui.find(said).expect(said);
    }
}
