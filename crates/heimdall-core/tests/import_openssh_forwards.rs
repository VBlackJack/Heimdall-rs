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

//! `LocalForward`, `DynamicForward` and `RemoteForward` in an OpenSSH configuration, read as
//! the C# `OpenSshConfigParser` reads them (`OpenSshConfigRemoteForwardTests`,
//! `OpenSshConfigParserFidelityTests`, `OpenSshConfigRemoteForwardConsentTests`).

use std::collections::HashSet;
use std::sync::Arc;

use heimdall_core::import::openssh::{
    Candidate, Code, Diagnostic, Item, Level, Parsed, parse, parse_lines, plan,
};
use heimdall_core::profile::{Forwards, ProfileId};
use heimdall_core::store::ProfileStore;

fn host(directives: &str) -> String {
    format!("Host box\n    HostName box.lab\n{directives}")
}

fn read(directives: &str) -> Parsed {
    parse(&host(directives), None)
}

fn only(directives: &str) -> Candidate {
    let parsed = read(directives);
    assert_eq!(parsed.candidates.len(), 1, "{:?}", parsed.candidates);
    parsed.candidates.into_iter().next().expect("one")
}

fn with_code(parsed: &Parsed, code: Code) -> Vec<&Diagnostic> {
    parsed
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == code)
        .collect()
}

fn remote(value: &str) -> Option<(u16, u16)> {
    only(&format!("    RemoteForward {value}\n")).remote_forward
}

fn dynamic(value: &str) -> Option<u16> {
    only(&format!("    DynamicForward {value}\n")).dynamic_forward
}

fn counter() -> impl FnMut() -> ProfileId {
    let mut next = 0;
    move || {
        next += 1;
        ProfileId::new(format!("id-{next}"))
    }
}

#[test]
fn a_remote_forward_takes_a_port_or_a_loopback_target() {
    assert_eq!(remote("9000 5432"), Some((9000, 5432)));
    assert_eq!(remote("9000 localhost:5432"), Some((9000, 5432)));
    assert_eq!(remote("9000 LOCALHOST:5432"), Some((9000, 5432)));
    assert_eq!(remote("9000 127.0.0.1:5432"), Some((9000, 5432)));
    assert_eq!(remote("9000 127.0.0.2:5432"), Some((9000, 5432)));
    assert_eq!(remote("9000 127.1:5432"), Some((9000, 5432)));
    assert_eq!(remote("9000 [::1]:5432"), Some((9000, 5432)));
    assert_eq!(remote("9000 ::1:5432"), Some((9000, 5432)));
}

#[test]
fn a_remote_forward_listener_may_carry_a_bind_address_that_is_dropped() {
    assert_eq!(remote("0.0.0.0:9000 localhost:5432"), Some((9000, 5432)));
    assert_eq!(remote("127.0.0.1:9000 5432"), Some((9000, 5432)));
    assert_eq!(remote("[::1]:9000 [::1]:5432"), Some((9000, 5432)));
    assert_eq!(remote("*:9000 localhost:5432"), Some((9000, 5432)));
}

#[test]
fn a_remote_forward_that_cannot_be_kept_is_refused() {
    for value in [
        "9000",
        "9000 db.lab:5432",
        "9000 10.0.0.5:5432",
        "9000 localhost",
        "9000 localhost:0",
        "9000 localhost:70000",
        "0 5432",
        "9000/tcp 5432",
        "/tmp/a.sock localhost:5432",
        "9000 /tmp/b.sock",
        "abc 5432",
    ] {
        let parsed = read(&format!("    RemoteForward {value}\n"));
        assert_eq!(parsed.candidates[0].remote_forward, None, "{value}");
        let said = with_code(&parsed, Code::RemoteForwardNotImported);
        assert_eq!(said.len(), 1, "{value}");
        assert_eq!(said[0].level, Level::Warning, "{value}");
        assert_eq!(said[0].line, 3, "{value}");
        assert_eq!(
            said[0].context.as_deref(),
            Some(format!("box: {value}").as_str())
        );
        assert!(
            with_code(&parsed, Code::RemoteForwardNeedsConsent).is_empty(),
            "{value}"
        );
    }
}

#[test]
fn a_second_remote_forward_is_reported_and_dropped() {
    let parsed = read("    RemoteForward 9000 5432\n    RemoteForward 9001 5433\n");
    assert_eq!(parsed.candidates[0].remote_forward, Some((9000, 5432)));
    let said = with_code(&parsed, Code::RemoteForwardExtraIgnored);
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].level, Level::Info);
    assert_eq!(said[0].line, 4);
    assert_eq!(said[0].context.as_deref(), Some("box: 9001 5433"));
}

#[test]
fn an_invalid_remote_forward_then_a_valid_one_keeps_the_valid_one() {
    let parsed = read("    RemoteForward 9000 db.lab:5432\n    RemoteForward 9001 5433\n");
    assert_eq!(parsed.candidates[0].remote_forward, Some((9001, 5433)));
    assert_eq!(with_code(&parsed, Code::RemoteForwardNotImported).len(), 1);
    assert!(with_code(&parsed, Code::RemoteForwardExtraIgnored).is_empty());
}

#[test]
fn once_the_remote_slot_is_filled_even_an_invalid_line_is_only_extra() {
    let parsed = read("    RemoteForward 9000 5432\n    RemoteForward junk\n");
    assert_eq!(with_code(&parsed, Code::RemoteForwardExtraIgnored).len(), 1);
    assert!(with_code(&parsed, Code::RemoteForwardNotImported).is_empty());
}

#[test]
fn a_dynamic_forward_takes_the_port_after_the_last_colon() {
    assert_eq!(dynamic("1080"), Some(1080));
    assert_eq!(dynamic("localhost:1080"), Some(1080));
    assert_eq!(dynamic("127.0.0.1:1080"), Some(1080));
    assert_eq!(dynamic("[::1]:1080"), Some(1080));
    assert_eq!(dynamic("1080 extra"), Some(1080));
    assert_eq!(dynamic("65535"), Some(65535));
}

#[test]
fn a_dynamic_forward_without_a_valid_port_is_refused() {
    for value in ["", "/tmp/socks.sock", "localhost", "0", "65536", "host:abc"] {
        let parsed = read(&format!("    DynamicForward {value}\n"));
        assert_eq!(parsed.candidates[0].dynamic_forward, None, "{value:?}");
        let said = with_code(&parsed, Code::DynamicForwardNotImported);
        assert_eq!(said.len(), 1, "{value:?}");
        assert_eq!(said[0].level, Level::Warning);
        assert_eq!(said[0].line, 3);
        assert_eq!(
            said[0].context.as_deref(),
            Some(format!("box: {value}").as_str())
        );
    }
}

#[test]
fn a_loopback_dynamic_bind_is_silent_and_any_other_is_dropped_with_a_warning() {
    for value in [
        "1080",
        "localhost:1080",
        "LocalHost:1080",
        "127.0.0.1:1080",
        "127.5.5.5:1080",
        "[::1]:1080",
        "::1:1080",
    ] {
        let parsed = read(&format!("    DynamicForward {value}\n"));
        assert!(
            with_code(&parsed, Code::DynamicForwardBindAddressIgnored).is_empty(),
            "{value}"
        );
    }
    for value in [
        ":1080",
        "*:1080",
        "0.0.0.0:1080",
        "192.168.1.1:1080",
        "[::]:1080",
        "example.org:1080",
    ] {
        let parsed = read(&format!("    DynamicForward {value}\n"));
        assert_eq!(parsed.candidates[0].dynamic_forward, Some(1080), "{value}");
        let said = with_code(&parsed, Code::DynamicForwardBindAddressIgnored);
        assert_eq!(said.len(), 1, "{value}");
        assert_eq!(said[0].level, Level::Warning);
        assert_eq!(said[0].line, 3);
        assert_eq!(
            said[0].context.as_deref(),
            Some(format!("box: {value}").as_str()),
            "{value}"
        );
    }
}

#[test]
fn a_second_dynamic_forward_is_reported_and_dropped_even_when_invalid() {
    let parsed = read("    DynamicForward 1080\n    DynamicForward /tmp/s\n");
    assert_eq!(parsed.candidates[0].dynamic_forward, Some(1080));
    assert_eq!(parsed.diagnostics.len(), 1, "{:?}", parsed.diagnostics);
    let said = with_code(&parsed, Code::DynamicForwardExtraIgnored);
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].level, Level::Info);
    assert_eq!(said[0].line, 4);
    assert_eq!(said[0].context.as_deref(), Some("box: /tmp/s"));
    assert!(with_code(&parsed, Code::DynamicForwardNotImported).is_empty());
}

#[test]
fn an_invalid_dynamic_forward_then_a_valid_one_keeps_the_valid_one() {
    let parsed = read("    DynamicForward /tmp/s\n    DynamicForward 1081\n");
    assert_eq!(parsed.candidates[0].dynamic_forward, Some(1081));
    assert_eq!(with_code(&parsed, Code::DynamicForwardNotImported).len(), 1);
    assert!(with_code(&parsed, Code::DynamicForwardExtraIgnored).is_empty());
}

#[test]
fn local_forwards_accumulate_in_order_and_each_bad_one_is_said() {
    let parsed = read(
        "    LocalForward 8080 web.lab:80\n    LocalForward nonsense\n    LocalForward 127.0.0.1:9090 db.lab:5432\n    LocalForward\n",
    );
    assert_eq!(
        parsed.candidates[0].local_forwards,
        ["8080 web.lab:80", "nonsense", "127.0.0.1:9090 db.lab:5432"],
        "blank ones add nothing, invalid ones are kept raw"
    );
    let said = with_code(&parsed, Code::LocalForwardNotImported);
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].level, Level::Warning);
    assert_eq!(said[0].line, 4);
    assert_eq!(said[0].context.as_deref(), Some("box: nonsense"));
}

#[test]
fn a_local_bind_that_is_not_the_one_kept_is_said_and_the_forward_kept() {
    for value in [
        "0.0.0.0:8080 db.lab:80",
        "192.168.1.5:8080 db.lab:80",
        "[::]:8080 db.lab:80",
        ":8080 db.lab:80",
        "0.0.0.0:8080:db.lab:80",
        "127.0.0.2:8080 db.lab:80",
    ] {
        let parsed = read(&format!("    LocalForward {value}\n"));
        assert_eq!(parsed.candidates[0].local_forwards, [value]);
        let said = with_code(&parsed, Code::LocalForwardBindAddressIgnored);
        assert_eq!(said.len(), 1, "{value}");
        assert_eq!(said[0].level, Level::Warning);
        assert_eq!(said[0].line, 3);
        assert_eq!(
            said[0].context.as_deref(),
            Some(format!("box: {value}").as_str())
        );
    }
}

#[test]
fn a_local_bind_kept_as_written_or_absent_says_nothing() {
    // The compact form has no bind address: `8080` is its port, not one.
    for value in [
        "8080:db.lab:5432",
        "8080 db.lab:80",
        "127.0.0.1:8080 db.lab:80",
        "localhost:8080 db.lab:80",
        "[::1]:8080 db.lab:80",
        "127.0.0.1:8080:db.lab:80",
    ] {
        let parsed = read(&format!("    LocalForward {value}\n"));
        assert!(
            parsed.diagnostics.is_empty(),
            "{value}: {:?}",
            parsed.diagnostics
        );
    }
}

#[test]
fn a_blank_local_forward_says_nothing() {
    let parsed = read("    LocalForward\n    LocalForward   \n");
    assert!(parsed.candidates[0].local_forwards.is_empty());
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
}

#[test]
fn a_local_forward_accepts_the_compact_and_ipv6_forms() {
    let parsed = read(
        "    LocalForward 8080:web.lab:80\n    LocalForward [::1]:8081 web.lab:80\n    LocalForward 8082 [fe80::1]:80\n",
    );
    assert!(
        with_code(&parsed, Code::LocalForwardNotImported).is_empty(),
        "{:?}",
        parsed.diagnostics
    );
    assert_eq!(parsed.candidates[0].local_forwards.len(), 3);
}

#[test]
fn the_three_directives_are_no_longer_unknown_in_a_host_block() {
    let parsed = read(
        "    LocalForward 8080 web.lab:80\n    DynamicForward 1080\n    RemoteForward 9000 5432\n",
    );
    assert!(with_code(&parsed, Code::UnknownDirectiveIgnored).is_empty());
}

#[test]
fn the_forwards_before_any_host_and_of_host_star_reach_the_host() {
    let parsed = parse(
        "DynamicForward 1080\nHost *\n    RemoteForward 9000 5432\nHost box\n    HostName box.lab\n",
        None,
    );
    assert!(with_code(&parsed, Code::UnknownDirectiveIgnored).is_empty());
    assert_eq!(parsed.candidates.len(), 1);
    assert_eq!(parsed.candidates[0].dynamic_forward, Some(1080));
    assert_eq!(parsed.candidates[0].remote_forward, Some((9000, 5432)));
    let consent = with_code(&parsed, Code::RemoteForwardNeedsConsent);
    assert_eq!(consent.len(), 1);
    assert_eq!(consent[0].line, 3);
    assert_eq!(
        consent[0].context.as_deref(),
        Some("box: 9000 -> 127.0.0.1:5432")
    );
    // Imported, the forward is one nobody allowed.
    let mut next = 0;
    let planned = plan(&parsed.candidates, &HashSet::new(), &[], &mut || {
        next += 1;
        ProfileId::new(format!("id-{next}"))
    });
    let profile = planned.profiles[0].clone();
    assert_eq!(profile.forwards.socks_port, Some(1080));
    assert_eq!(profile.forwards.remote(), Some((9000, 5432)));
    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let id = profile.id.clone();
    store.merge_imported([profile]);
    assert!(!store.remote_forward_approved(&id, (9000, 5432)));
}

#[test]
fn clear_all_forwardings_is_not_honoured() {
    let candidate = only("    ClearAllForwardings yes\n    DynamicForward 1080\n");
    assert_eq!(candidate.dynamic_forward, Some(1080));
}

#[test]
fn the_context_names_every_alias_of_the_block() {
    let parsed = parse("Host a b\n    DynamicForward /tmp/s\n", None);
    let said = with_code(&parsed, Code::DynamicForwardNotImported);
    assert_eq!(said[0].context.as_deref(), Some("a, b: /tmp/s"));
}

#[test]
fn every_alias_with_a_remote_forward_gets_a_consent_line_naming_the_forward_line() {
    let parsed = parse(
        "Host a b\n    HostName h.lab\n    RemoteForward 9000 5432\nHost c\n    RemoteForward 9100 localhost:9100\n",
        None,
    );
    let said = with_code(&parsed, Code::RemoteForwardNeedsConsent);
    let seen: Vec<(Level, usize, &str)> = said
        .iter()
        .map(|d| (d.level, d.line, d.context.as_deref().unwrap_or_default()))
        .collect();
    assert_eq!(
        seen,
        [
            (Level::Warning, 3, "a: 9000 -> 127.0.0.1:5432"),
            (Level::Warning, 3, "b: 9000 -> 127.0.0.1:5432"),
            (Level::Warning, 5, "c: 9100 -> 127.0.0.1:9100"),
        ]
    );
}

#[test]
fn a_host_that_is_not_built_gets_no_consent_line() {
    let parsed = parse(
        "Host box\n    HostName %r.lab\n    RemoteForward 9000 5432\n",
        None,
    );
    assert!(parsed.candidates.is_empty());
    assert!(with_code(&parsed, Code::RemoteForwardNeedsConsent).is_empty());
}

#[test]
fn a_consent_line_of_an_included_file_names_that_file() {
    let file: Arc<str> = Arc::from("inc.conf");
    let line = |line, text: &str| Item::Line {
        file: Some(file.clone()),
        line,
        text: text.to_owned(),
    };
    let parsed = parse_lines(
        [
            line(1, "Host box"),
            line(2, "    RemoteForward 9000 5432"),
            line(3, "    DynamicForward /tmp/s"),
        ],
        None,
    );
    let consent = with_code(&parsed, Code::RemoteForwardNeedsConsent);
    assert_eq!(consent.len(), 1);
    assert_eq!(consent[0].file.as_deref(), Some("inc.conf"));
    assert_eq!(consent[0].line, 2);
    let dynamic = with_code(&parsed, Code::DynamicForwardNotImported);
    assert_eq!(dynamic[0].file.as_deref(), Some("inc.conf"));
}

#[test]
fn the_plan_carries_the_forwards_onto_the_profile() {
    let parsed = read(
        "    DynamicForward 1080\n    RemoteForward 9000 localhost:5432\n    LocalForward 8080 web.lab:80\n    LocalForward bad\n    LocalForward 127.0.0.1:8080 WEB.lab:80\n    LocalForward [::1]:8081 db.lab:5432\n    LocalForward 8082:cache.lab:6379\n",
    );
    let plan = plan(&parsed.candidates, &HashSet::new(), &[], &mut counter());
    let profile = &plan.profiles[0];
    assert_eq!(profile.forwards.socks_port, Some(1080));
    assert_eq!(profile.forwards.remote_bind_port, Some(9000));
    assert_eq!(profile.forwards.remote_local_port, Some(5432));
    assert_eq!(
        profile.local_forwards,
        [
            "8080:web.lab:80",
            "[::1]:8081:db.lab:5432",
            "8082:cache.lab:6379"
        ]
    );
}

#[test]
fn the_plan_of_a_host_without_forwards_has_none() {
    let parsed = read("");
    let plan = plan(&parsed.candidates, &HashSet::new(), &[], &mut counter());
    let profile = &plan.profiles[0];
    assert_eq!(profile.forwards, Forwards::default());
    assert!(profile.local_forwards.is_empty());
}

#[test]
fn a_host_already_saved_gets_no_forwards_from_the_plan() {
    let parsed = read("    RemoteForward 9000 5432\n    DynamicForward 1080\n");
    let names: HashSet<String> = ["box".to_owned()].into_iter().collect();
    let plan = plan(&parsed.candidates, &names, &[], &mut counter());
    assert!(plan.profiles.is_empty());
    assert_eq!(plan.duplicates, ["box"]);
}

#[test]
fn a_leading_plus_on_a_port_is_accepted() {
    assert_eq!(remote("+9000 +5432"), Some((9000, 5432)));
    assert_eq!(dynamic("+1080"), Some(1080));
    assert_eq!(dynamic("localhost:+1080"), Some(1080));
}

#[test]
fn directive_names_are_read_whatever_their_case() {
    let candidate = only(
        "    remoteforward 9000 5432\n    DYNAMICFORWARD 1080\n    LocalForward 8080 web.lab:80\n    LOCALFORWARD 8081 web.lab:81\n",
    );
    assert_eq!(candidate.remote_forward, Some((9000, 5432)));
    assert_eq!(candidate.dynamic_forward, Some(1080));
    assert_eq!(candidate.local_forwards.len(), 2);
}

#[test]
fn the_equals_form_is_read_for_the_three_directives() {
    let candidate = only(
        "    RemoteForward=9000 5432\n    DynamicForward = 1080\n    LocalForward=8080 web.lab:80\n",
    );
    assert_eq!(candidate.remote_forward, Some((9000, 5432)));
    assert_eq!(candidate.dynamic_forward, Some(1080));
    assert_eq!(candidate.local_forwards, ["8080 web.lab:80"]);
}
