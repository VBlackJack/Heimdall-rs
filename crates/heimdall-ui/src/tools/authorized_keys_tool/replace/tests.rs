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
