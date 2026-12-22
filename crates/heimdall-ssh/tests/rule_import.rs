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

//! The rules of a picked `known_hosts` file: what is offered, what may be written, and that
//! the file of rules keeps every byte it is not asked to change.

use std::fmt::Write as _;
use std::fs;

use data_encoding::BASE64;
use heimdall_ssh::known_hosts_import::{HostKeyStatus, assess, import, import_counting, parse};
use heimdall_ssh::{
    FileRule, FileRules, HostPolicy, KnownHosts, KnownHostsError, MAX_FILE_RULES, PublicKey,
    RuleKind, RuleStatus, RulesImported, is_broad,
};

const ED25519: &str = include_str!("fixtures/hostkeys/host-ed25519.pub");
const OTHER: &str = include_str!("fixtures/hostkeys/host-ed25519-other.pub");
const RSA: &str = include_str!("fixtures/hostkeys/host-rsa-2048.pub");

const BOM: &str = "\u{feff}";

/// The `type base64` part of a key fixture.
fn key_text(text: &str) -> String {
    text.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

fn fingerprint(text: &str) -> String {
    heimdall_ssh::fingerprint(&PublicKey::from_openssh(&key_text(text)).expect("key"))
}

/// A folder, its store of keys and the rules beside it.
struct Trust {
    _dir: tempfile::TempDir,
    store: KnownHosts,
    policy: HostPolicy,
}

fn trust(rules: Option<&str>) -> Trust {
    let dir = tempfile::tempdir().expect("dir");
    let store = KnownHosts::new(dir.path().join("known_hosts"));
    let policy = HostPolicy::beside(store.path());
    if let Some(rules) = rules {
        fs::write(policy.path(), rules).expect("seeded");
    }
    Trust {
        _dir: dir,
        store,
        policy,
    }
}

fn written(trust: &Trust) -> String {
    fs::read_to_string(trust.policy.path()).expect("rules")
}

fn offered(trust: &Trust, text: &str) -> FileRules {
    trust.policy.file_rules(text).expect("read")
}

fn statuses(found: &FileRules) -> Vec<(RuleKind, RuleStatus)> {
    found
        .rules
        .iter()
        .map(|rule| (rule.kind(), rule.status()))
        .collect()
}

fn authority_of(found: &FileRules) -> &FileRule {
    found
        .rules
        .iter()
        .find(|rule| rule.kind() == RuleKind::CertAuthority)
        .expect("an authority")
}

fn has_authority_line(trust: &Trust) -> bool {
    fs::read_to_string(trust.policy.path()).is_ok_and(|text| text.contains("@cert-authority"))
}

#[test]
fn removing_a_rule_cuts_its_lines_and_keeps_every_other_byte() {
    let (ed, other) = (key_text(ED25519), key_text(OTHER));
    let first = format!("@revoked a.lab {ed} why\r\n");
    let comment = "# kept\r\n";
    let middle = format!("  @revoked   b.lab   {ed}\n");
    let authority = format!("@cert-authority *.corp {other}\r\n");
    let again = format!("@revoked a.lab {ed}\n");
    // No newline at the end of the file.
    let last = format!("@revoked c.lab {ed}");
    let whole = format!("{BOM}{first}{comment}{middle}{authority}{again}\r\n{last}");
    for (patterns, left) in [
        // The first line, and its duplicate further down.
        (
            "a.lab",
            format!("{BOM}{comment}{middle}{authority}\r\n{last}"),
        ),
        (
            "b.lab",
            format!("{BOM}{first}{comment}{authority}{again}\r\n{last}"),
        ),
        (
            "c.lab",
            format!("{BOM}{first}{comment}{middle}{authority}{again}\r\n"),
        ),
    ] {
        let trust = trust(Some(&whole));
        assert!(
            trust
                .policy
                .remove(RuleKind::Revoked, patterns, &fingerprint(ED25519))
                .expect("removed")
        );
        assert_eq!(written(&trust), left, "{patterns}");
    }
}

#[test]
fn adding_a_rule_appends_to_the_file_as_it_is() {
    let added = format!("@revoked web.lab {}\n", key_text(ED25519));
    let held = format!(
        "{BOM}# kept\r\n  @revoked  db.lab  {}  why",
        key_text(OTHER)
    );
    for (before, after) in [
        (held.clone(), format!("{held}\n{added}")),
        (format!("{held}\r\n"), format!("{held}\r\n{added}")),
        (BOM.to_owned(), format!("{BOM}{added}")),
    ] {
        let trust = trust(Some(&before));
        assert!(
            trust
                .policy
                .add(RuleKind::Revoked, "web.lab", &key_text(ED25519))
                .expect("added")
        );
        assert_eq!(written(&trust), after, "{before:?}");
    }
}

#[test]
fn a_new_authority_and_revocation_are_offered_and_written_revocations_first() {
    let trust = trust(Some("# mine"));
    let text = format!(
        "@cert-authority *.corp {}\n@revoked web.lab {}\n@revoked web.lab {}\n",
        key_text(ED25519),
        key_text(OTHER),
        key_text(OTHER),
    );
    let found = offered(&trust, &text);
    assert_eq!(
        statuses(&found),
        [
            (RuleKind::CertAuthority, RuleStatus::New),
            (RuleKind::Revoked, RuleStatus::New),
        ]
    );
    let authority = authority_of(&found);
    assert_eq!(authority.patterns(), "*.corp");
    assert_eq!(authority.key_type(), "ssh-ed25519");
    assert_eq!(authority.fingerprint(), Some(fingerprint(ED25519).as_str()));
    assert_eq!(authority.line(), 1);
    assert_eq!(written(&trust), "# mine", "reading writes nothing");
    let done = trust.policy.import_rules(&found.rules).expect("written");
    assert_eq!(
        done,
        RulesImported {
            revocations: 1,
            authorities: 1
        }
    );
    assert_eq!(
        written(&trust),
        format!(
            "# mine\n@revoked web.lab {}\n@cert-authority *.corp {}\n",
            key_text(OTHER),
            key_text(ED25519)
        )
    );
    let again = offered(&trust, &text);
    assert!(
        again
            .rules
            .iter()
            .all(|rule| rule.status() == RuleStatus::Existing)
    );
    assert_eq!(
        trust.policy.import_rules(&again.rules).expect("nothing"),
        RulesImported::default()
    );
}

#[test]
fn an_authority_the_file_revokes_is_not_written_whatever_is_chosen() {
    let rsa = key_text(RSA);
    let blob = rsa.split_once(' ').expect("type and blob").1;
    // Revoked under a signature name, for another server, after a byte order mark.
    let text =
        format!("{BOM}@revoked other.lab rsa-sha2-512 {blob}\n@cert-authority *.corp {rsa}\n");
    let trust = trust(None);
    let found = offered(&trust, &text);
    assert_eq!(found.unread_revocations, 0);
    assert_eq!(authority_of(&found).status(), RuleStatus::Revoked);
    // The revocation left out of what is chosen.
    let alone = [authority_of(&found).clone()];
    assert_eq!(
        trust.policy.import_rules(&alone).expect("nothing"),
        RulesImported::default()
    );
    assert!(!trust.policy.path().exists());
}

#[test]
fn an_authority_the_rules_revoke_is_not_offered_and_an_existing_one_says_so() {
    let ed = key_text(ED25519);
    let trust = trust(Some(&format!(
        "@cert-authority *.corp {ed}\n@revoked other.lab {ed}\n"
    )));
    let found = offered(&trust, &format!("@cert-authority *.corp {ed}\n"));
    assert_eq!(authority_of(&found).status(), RuleStatus::Revoked);
}

#[test]
fn an_authority_revoked_in_memory_only_is_not_written() {
    let ed = key_text(ED25519);
    let trust = trust(Some(""));
    trust
        .policy
        .merge_revoked(&format!("@revoked other.lab {ed}\n"))
        .expect("merged");
    fs::remove_file(trust.policy.path()).expect("removed");
    let found = offered(&trust, &format!("@cert-authority *.corp {ed}\n"));
    assert_eq!(authority_of(&found).status(), RuleStatus::Revoked);
    assert_eq!(
        trust.policy.import_rules(&found.rules).expect("nothing"),
        RulesImported::default()
    );
    assert!(!has_authority_line(&trust));
}

#[test]
fn an_authority_revoked_between_the_preview_and_the_write_is_not_written() {
    let ed = key_text(ED25519);
    let trust = trust(None);
    let found = offered(&trust, &format!("@cert-authority *.corp {ed}\n"));
    assert_eq!(authority_of(&found).status(), RuleStatus::New);
    trust
        .policy
        .add(RuleKind::Revoked, "other.lab", &ed)
        .expect("revoked");
    assert_eq!(
        trust.policy.import_rules(&found.rules).expect("nothing"),
        RulesImported::default()
    );
    assert!(!has_authority_line(&trust));
}

#[test]
fn an_unusable_rules_file_is_left_as_it_is_and_no_key_is_recorded() {
    let trust = trust(None);
    let text = format!(
        "web.lab {key}\n@revoked old.lab {other}\n",
        key = key_text(ED25519),
        other = key_text(OTHER)
    );
    let found = offered(&trust, &text);
    let candidates = parse(&text).candidates;
    fs::write(trust.policy.path(), "@gibberish web.corp x\n").expect("broken");
    for error in [
        trust.policy.import_rules(&found.rules).map(|_| ()),
        trust.policy.file_rules(&text).map(|_| ()),
        import(&candidates, &trust.store).map(|_| ()),
    ] {
        assert!(
            matches!(error, Err(KnownHostsError::PolicyCorrupt { .. })),
            "{error:?}"
        );
    }
    assert_eq!(written(&trust), "@gibberish web.corp x\n");
    assert!(!trust.store.path().exists(), "no key recorded");
}

#[test]
fn a_key_revoked_for_any_server_is_revoked_on_every_row_and_never_recorded() {
    let (ed, other) = (key_text(ED25519), key_text(OTHER));
    let rules = trust(Some(&format!("@revoked db.lab {other}\n")));
    let rsa = key_text(RSA);
    let text = format!(
        "{BOM}@revoked web.lab {ed}\nweb.lab {ed}\ndb.lab {other}\nfree.lab {ed}\nnew.lab {rsa}\n"
    );
    let candidates = parse(&text).candidates;
    assert_eq!(
        assess(&candidates, &rules.store).expect("assessed"),
        [
            HostKeyStatus::Revoked,
            HostKeyStatus::Revoked,
            // Revoked for another server only.
            HostKeyStatus::Revoked,
            HostKeyStatus::New
        ]
    );
    let done = import(&candidates, &rules.store).expect("imported");
    assert_eq!(done.imported, 1);
    let recorded: Vec<String> = rules
        .store
        .entries()
        .expect("entries")
        .into_iter()
        .map(|entry| entry.host)
        .collect();
    assert_eq!(recorded, ["new.lab"]);
}

/// An `ssh-rsa` key of a modulus of `length` bytes starting with `first`.
fn rsa_of(length: usize, first: u8) -> String {
    let string = |bytes: &[u8]| {
        let size = u32::try_from(bytes.len()).expect("short");
        [&size.to_be_bytes()[..], bytes].concat()
    };
    let mut modulus = vec![0x5b; length];
    modulus[0] = first;
    // A positive number whose first bit is set takes a zero byte before it.
    if first >= 0x80 {
        modulus.insert(0, 0);
    }
    let blob = [string(b"ssh-rsa"), string(&[1, 0, 1]), string(&modulus)].concat();
    format!("ssh-rsa {}", BASE64.encode(&blob))
}

#[test]
fn a_rule_that_would_never_be_used_is_said_unusable_and_not_written() {
    let mut blob = 7_u32.to_be_bytes().to_vec();
    blob.extend_from_slice(b"ssh-dss");
    let trust = trust(None);
    let text = format!(
        "@cert-authority a.lab ssh-dss {}\n@cert-authority b.lab {}\n@cert-authority c.lab {}\n@revoked d.lab {}\n",
        BASE64.encode(&blob),
        rsa_of(128, 0x7f),
        rsa_of(128, 0x80),
        rsa_of(127, 0x7f),
    );
    let found = offered(&trust, &text);
    assert_eq!(
        statuses(&found),
        [
            (RuleKind::CertAuthority, RuleStatus::Unusable),
            (RuleKind::CertAuthority, RuleStatus::Unusable),
            (RuleKind::CertAuthority, RuleStatus::New),
            // Refusing a weak key is always right.
            (RuleKind::Revoked, RuleStatus::New),
        ]
    );
    assert_eq!(found.rules[0].key_type(), "ssh-dss");
    assert_eq!(found.rules[0].fingerprint(), None);
    assert!(!found.rules[0].has_small_key());
    assert!(found.rules[1].has_small_key(), "1023 bits");
    let done = trust.policy.import_rules(&found.rules).expect("written");
    assert_eq!((done.authorities, done.revocations), (1, 1));
    let written = written(&trust);
    assert!(!written.contains("a.lab"), "{written}");
    assert!(!written.contains("b.lab"), "{written}");
}

#[test]
fn lines_that_cannot_be_read_are_counted() {
    let ed = key_text(ED25519);
    let trust = trust(None);
    let found = offered(
        &trust,
        &format!(
            "@revoked web.lab\n@revoked web.lab {}\n@cert-authority *.lab\nweb.lab {ed}\n# @revoked\n",
            fingerprint(ED25519)
        ),
    );
    assert_eq!((found.unread_revocations, found.unread_authorities), (2, 1));
    assert!(found.rules.is_empty());
}

#[test]
fn a_file_with_too_many_rules_offers_none() {
    let ed = key_text(ED25519);
    let rules = |count: usize| {
        (0..count).fold(String::new(), |mut text, index| {
            let _ = writeln!(text, "@revoked h{index}.lab {ed}");
            text
        })
    };
    let trust = trust(None);
    let most = offered(&trust, &rules(MAX_FILE_RULES));
    assert!(!most.too_many);
    assert_eq!(most.rules.len(), MAX_FILE_RULES);
    let over = offered(&trust, &rules(MAX_FILE_RULES + 1));
    assert!(over.too_many);
    assert!(over.rules.is_empty());
}

#[test]
fn a_pattern_that_names_no_server_is_broad() {
    for broad in [
        "*",
        "**",
        "*.*",
        "?",
        "[*]:*",
        "[*]:2222",
        "*:2222",
        "web.corp,*",
        "!old.corp,*",
        "*2222",
        "*]:2?22",
        "*:22*",
        "[*]:2?22",
    ] {
        assert!(is_broad(broad), "{broad}");
    }
    for narrow in [
        "*.corp",
        "web.corp",
        "web*",
        "10.0.*",
        "!*",
        "[web.corp]:2222",
        "::1",
        "[::1]:2222",
        "|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY=",
    ] {
        assert!(!is_broad(narrow), "{narrow}");
    }
}

#[test]
fn an_authority_revoked_by_a_line_of_the_same_batch_is_not_written() {
    let ed = key_text(ED25519);
    let trust = trust(None);
    // Read apart: neither preview knows of the other line.
    let mut chosen = offered(&trust, &format!("@cert-authority *.corp {ed}\n")).rules;
    chosen.extend(offered(&trust, &format!("@revoked web.lab {ed}\n")).rules);
    let done = trust.policy.import_rules(&chosen).expect("written");
    assert_eq!((done.authorities, done.revocations), (0, 1));
    assert!(!has_authority_line(&trust));
}

#[test]
fn the_write_checks_the_revocations_held_in_memory() {
    let ed = key_text(ED25519);
    let trust = trust(Some(""));
    let found = offered(&trust, &format!("@cert-authority *.corp {ed}\n"));
    assert_eq!(authority_of(&found).status(), RuleStatus::New);
    trust
        .policy
        .merge_revoked(&format!("@revoked other.lab {ed}\n"))
        .expect("merged");
    fs::remove_file(trust.policy.path()).expect("removed");
    assert_eq!(
        trust.policy.import_rules(&found.rules).expect("nothing"),
        RulesImported::default()
    );
}

#[test]
fn a_removal_that_fails_keeps_the_revocation_held_in_memory() {
    let ed = key_text(ED25519);
    let trust = trust(None);
    trust
        .policy
        .merge_revoked(&format!("@revoked web.lab {ed}\n"))
        .expect("merged");
    let original = fs::metadata(trust.policy.path())
        .expect("metadata")
        .permissions();
    let mut read_only = original.clone();
    read_only.set_readonly(true);
    fs::set_permissions(trust.policy.path(), read_only).expect("read-only");
    let removed = trust
        .policy
        .remove(RuleKind::Revoked, "web.lab", &fingerprint(ED25519));
    fs::set_permissions(trust.policy.path(), original).expect("writable again");
    assert!(matches!(
        removed,
        Err(KnownHostsError::PolicyWriteFailed { .. })
    ));
    // Without the file, what is still refused is what memory holds.
    fs::remove_file(trust.policy.path()).expect("removed");
    assert_eq!(trust.policy.read().expect("read").entries().len(), 1);
}

/// An `ssh-dss` key line's `type base64` part: sound to read, never negotiated.
fn dsa() -> String {
    let string = |bytes: &[u8]| {
        let size = u32::try_from(bytes.len()).expect("short");
        [&size.to_be_bytes()[..], bytes].concat()
    };
    let number = |length: usize| string(&vec![0x5b; length]);
    let blob = [
        string(b"ssh-dss"),
        number(128),
        number(20),
        number(128),
        number(128),
    ]
    .concat();
    format!("ssh-dss {}", BASE64.encode(&blob))
}

#[test]
fn a_dsa_key_is_never_offered_as_a_key_to_trust() {
    let parsed = parse(&format!("web.lab {}\n", dsa()));
    assert!(parsed.candidates.is_empty());
    assert_eq!(parsed.diagnostics.len(), 1);
}

#[test]
fn a_store_that_cannot_be_written_counts_no_key_recorded() {
    let trust = trust(None);
    fs::write(trust.store.path(), "").expect("empty");
    let original = fs::metadata(trust.store.path())
        .expect("metadata")
        .permissions();
    let mut read_only = original.clone();
    read_only.set_readonly(true);
    fs::set_permissions(trust.store.path(), read_only).expect("read-only");
    let candidates = parse(&format!("web.lab {}\n", key_text(ED25519))).candidates;
    let (done, failure) = import_counting(&candidates, &trust.store);
    fs::set_permissions(trust.store.path(), original).expect("writable again");
    assert_eq!(done.imported, 0);
    assert!(
        matches!(failure, Some(KnownHostsError::WriteFailed { .. })),
        "{failure:?}"
    );
}
