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

use super::*;
use heimdall_app::UiError;

fn filled() -> Replace {
    Replace {
        old: Some(OldChoice {
            label: "old".to_owned(),
            key: Key {
                key_type: "ssh-ed25519".to_owned(),
                key_base64: "AAAA".to_owned(),
            },
        }),
        path: "/keys/new".to_owned(),
        passphrase: "secret".to_owned(),
        asking: true,
        ..Replace::default()
    }
}

#[test]
fn a_lock_drops_the_passphrase_and_the_question() {
    let mut card = filled();

    card.gate();

    assert!(card.passphrase.is_empty() && !card.asking);
}

#[test]
fn neither_the_path_nor_the_passphrase_is_written_to_a_log() {
    let card = filled();
    let staying = card.staying().expect("a key");

    let written = format!("{card:?} {staying:?} {:?}", card.old);

    assert!(!written.contains("secret") && !written.contains("keys/new"));
}

#[test]
fn only_a_key_refused_after_being_accepted_is_said_revoked() {
    let ended = |revoked| {
        outcome_text(&Outcome::Replaced {
            revoked,
            originals_left: Vec::new(),
        })
    };

    assert_eq!(ended(true).0, fl!("ui-tool-authkeys-replace-revoked"));
    assert_eq!(ended(false).0, fl!("ui-tool-authkeys-replace-removed"));
    assert!(!ended(false).1);
}

#[test]
fn what_is_not_certain_names_the_originals() {
    let originals = vec!["~/.ssh/authorized_keys.heimdall-original-ab".to_owned()];

    for outcome in [
        Outcome::Unknown {
            originals: originals.clone(),
        },
        Outcome::NotPutBack {
            originals: originals.clone(),
        },
    ] {
        let (said, bad) = outcome_text(&outcome);
        assert!(bad && said.contains(&originals[0]), "{said}");
    }
}

fn a_tab() -> TabId {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = heimdall_app::App::new(heimdall_app::AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: heimdall_ssh::AgentSource::Disabled,
        initial_grid: heimdall_term::GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    let _ = app.update(AppMessage::Tools(heimdall_app::ToolsMessage::Open {
        tool: heimdall_app::tools::ToolId::AuthorizedKeys,
        title: String::new(),
        context: heimdall_app::tools::ToolContext::default(),
    }));
    app.reachable_tabs()[0]
}

#[test]
fn a_session_left_drops_the_old_key_and_the_question() {
    let tab = a_tab();
    let mut pane = AuthorizedKeysPane {
        selected: Some(tab),
        replace: filled(),
        ..AuthorizedKeysPane::default()
    };

    let _ = pane.set_shells(tab, Vec::new(), None);

    assert!(pane.replace.old.is_none() && !pane.replace.asking);
}

#[test]
fn both_questions_name_the_old_key() {
    let facts = ReplacementFacts {
        old_key: "SHA256:old".to_owned(),
        ..ReplacementFacts::default()
    };
    let named = fl!("ui-tool-authkeys-replace-old-key", key = "SHA256:old");

    assert!(add_question("web".to_owned(), "SHA256:old").contains(&named));
    assert!(removal_question("web".to_owned(), &[], true, &facts).contains(&named));
}

#[test]
fn the_removal_question_says_what_it_does_not_cover() {
    let asked = |files_assumed| {
        let facts = ReplacementFacts {
            files_assumed,
            ..ReplacementFacts::default()
        };
        removal_question("web".to_owned(), &[], true, &facts)
    };
    let assumed = fl!("ui-tool-authkeys-replace-files-assumed");

    assert!(asked(false).contains(&fl!("ui-tool-authkeys-replace-profiles")));
    assert!(asked(false).contains(&fl!("ui-tool-authkeys-replace-certificate")));
    assert!(asked(true).contains(&assumed) && !asked(false).contains(&assumed));
}

#[test]
fn a_stop_says_the_new_key_was_added_and_stays() {
    let stays = fl!("ui-tool-authkeys-replace-key-stays");

    assert!(after_stop("stopped".to_owned(), true).contains(&stays));
    assert!(!after_stop("stopped".to_owned(), false).contains(&stays));
}

#[test]
fn revoked_is_said_of_the_server_that_answered_only() {
    assert!(fl!("ui-tool-authkeys-replace-revoked").contains("the server that answered"));
}

#[test]
fn an_unknown_end_warns_that_an_original_may_be_the_file_in_use() {
    let (said, _) = outcome_text(&Outcome::Unknown {
        originals: vec!["~/.ssh/authorized_keys.heimdall-original-ab".to_owned()],
    });

    assert!(said.contains("may still be the file in use"), "{said}");
}

#[test]
fn an_unknown_end_the_policy_caused_says_why() {
    let reason = UiError::CryptoPolicyHopUnusable {
        host: "gw.lab".to_owned(),
        port: 22,
        reason: heimdall_core::ssh_policy::Refusal::Own,
    };
    let why = crate::texts::error(&reason);
    let (said, bad) = outcome_text(&Outcome::UnknownByPolicy {
        originals: vec!["~/.ssh/authorized_keys.heimdall-original-ab".to_owned()],
        reason,
    });

    assert!(bad);
    assert!(said.contains("may still be the file in use"), "{said}");
    assert!(said.ends_with(&why), "{said}");
}
