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

//! Every section that applies to a host is applied to it, as OpenSSH does: the lines before
//! the first `Host`, `Host *`, wildcard sections, and the ones after an included file. The
//! cases of the C# `OpenSshConfigFirstMatchTests`, `OpenSshConfigProxySlotTests`,
//! `OpenSshConfigRemoteForwardConsentTests` and the hop cases of
//! `OpenSshConfigParserFidelityTests`, then the patterns the C# does not merge.

use std::collections::HashSet;
use std::sync::Arc;

use heimdall_core::import::openssh::{
    Candidate, Code, Diagnostic, Item, Level, Parsed, parse, parse_lines, plan,
};
use heimdall_core::profile::{ProfileId, SshGateway};
use heimdall_core::proxy::ProxySettings;

fn read(text: &str) -> Parsed {
    parse(text, None)
}

fn host<'a>(parsed: &'a Parsed, alias: &str) -> &'a Candidate {
    parsed
        .candidates
        .iter()
        .find(|candidate| candidate.alias == alias)
        .unwrap_or_else(|| panic!("{alias} in {:?}", parsed.candidates))
}

fn said(parsed: &Parsed, code: Code) -> Vec<&Diagnostic> {
    parsed
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == code)
        .collect()
}

fn account(candidate: &Candidate) -> (Option<&str>, u16) {
    (candidate.user.as_deref(), candidate.port)
}

#[test]
fn the_block_of_a_host_before_host_star_wins() {
    let parsed = read(
        "Host app\n  User alice\n  Port 2200\nHost *\n  User bob\n  Port 2300\n  HostName h.lab\n",
    );
    assert_eq!(account(host(&parsed, "app")), (Some("alice"), 2200));
    assert_eq!(host(&parsed, "app").host_name, "h.lab", "only there");
}

#[test]
fn host_star_before_the_block_of_a_host_wins() {
    let parsed = read(
        "Host *\n  User bob\n  Port 2300\nHost app\n  User alice\n  Port 2200\n  HostName 10.0.0.1\n",
    );
    assert_eq!(account(host(&parsed, "app")), (Some("bob"), 2300));
    assert_eq!(host(&parsed, "app").host_name, "10.0.0.1");
    assert!(said(&parsed, Code::WildcardAliasIgnored).is_empty());
}

#[test]
fn the_lines_before_the_first_host_apply_to_every_host() {
    let parsed = read(
        "User carol\nPort 2022\nHost app\n  User alice\n  HostName 10.0.0.1\nHost db\n  HostName 10.0.0.2\n",
    );
    assert_eq!(account(host(&parsed, "app")), (Some("carol"), 2022));
    assert_eq!(account(host(&parsed, "db")), (Some("carol"), 2022));
    assert!(said(&parsed, Code::UnknownDirectiveIgnored).is_empty());
}

#[test]
fn the_lines_after_an_included_file_apply_to_every_host_at_their_rank() {
    let line = |line, text: &str| Item::Line {
        file: None,
        line,
        text: text.to_owned(),
    };
    let parsed = parse_lines(
        [
            line(1, "Host app"),
            line(2, "  HostName 10.0.0.1"),
            line(3, "  Port 2200"),
            Item::ScopeEnd,
            line(4, "User carol"),
            line(5, "Port 2300"),
        ],
        None,
    );
    assert_eq!(account(host(&parsed, "app")), (Some("carol"), 2200));
}

#[test]
fn an_included_file_ranks_where_it_is_included() {
    let root: Option<Arc<str>> = None;
    let included: Arc<str> = Arc::from("inc.conf");
    let at = |file: Option<Arc<str>>, line, text: &str| Item::Line {
        file,
        line,
        text: text.to_owned(),
    };
    let parsed = parse_lines(
        [
            at(Some(included.clone()), 1, "User early"),
            at(Some(included.clone()), 2, "Host app"),
            at(Some(included.clone()), 3, "  RemoteForward 9000 5432"),
            at(Some(included.clone()), 4, "  Port 2001"),
            Item::ScopeEnd,
            at(root.clone(), 2, "User late"),
            at(root.clone(), 3, "Port 2002"),
        ],
        None,
    );
    assert_eq!(account(host(&parsed, "app")), (Some("early"), 2001));
    let consent = said(&parsed, Code::RemoteForwardNeedsConsent);
    assert_eq!(consent[0].file.as_deref(), Some("inc.conf"));
    assert_eq!(consent[0].line, 3);
}

#[test]
fn local_forwards_accumulate_across_sections_in_file_order() {
    let parsed = read(
        "Host app\n  LocalForward 8080 localhost:80\nHost *\n  LocalForward 8443 localhost:443\n",
    );
    assert_eq!(
        host(&parsed, "app").local_forwards,
        ["8080 localhost:80", "8443 localhost:443"]
    );
}

#[test]
fn a_wildcard_section_applies_to_the_hosts_it_matches_only() {
    let parsed = read(
        "Host web1\n  HostName 10.0.0.1\nHost db1\n  HostName 10.0.0.2\nHost web?\n  User www\n  DynamicForward 1080\nHost d*\n  Port 2200\n",
    );
    let web = host(&parsed, "web1");
    assert_eq!(account(web), (Some("www"), 22));
    assert_eq!(web.dynamic_forward, Some(1080));
    let db = host(&parsed, "db1");
    assert_eq!(account(db), (None, 2200));
    assert_eq!(db.dynamic_forward, None);
}

#[test]
fn a_question_mark_is_exactly_one_character() {
    let parsed = read("Host web web1 web12\nHost web?\n  User www\n");
    assert_eq!(host(&parsed, "web").user, None);
    assert_eq!(host(&parsed, "web1").user.as_deref(), Some("www"));
    assert_eq!(host(&parsed, "web12").user, None);
}

#[test]
fn a_negated_pattern_takes_the_whole_line_out() {
    let parsed =
        read("Host app.corp bastion.corp app other\nHost !bastion.corp *.corp app\n  User staff\n");
    assert_eq!(host(&parsed, "app.corp").user.as_deref(), Some("staff"));
    assert_eq!(host(&parsed, "app").user.as_deref(), Some("staff"));
    assert_eq!(host(&parsed, "bastion.corp").user, None, "negated first");
    assert_eq!(host(&parsed, "other").user, None, "no pattern matches");
}

#[test]
fn a_section_that_does_not_apply_leaks_nothing() {
    let parsed = read(
        "Host app\n  HostName app.lab\nHost *.corp\n  User a\n  Port 1\n  ProxyJump gw\n  LocalForward 8080 x.lab:80\n  DynamicForward 1080\nHost * !app\n  User b\n  IdentityFile /k\n  RemoteForward 9000 5432\n",
    );
    let app = host(&parsed, "app");
    assert_eq!(account(app), (None, 22));
    assert_eq!(app.identity_file, None);
    assert!(app.proxy_jump.is_empty());
    assert!(app.local_forwards.is_empty());
    assert_eq!(app.dynamic_forward, None);
    assert_eq!(app.remote_forward, None);
    assert!(said(&parsed, Code::RemoteForwardNeedsConsent).is_empty());
}

#[test]
fn a_pattern_is_compared_with_its_case_as_openssh_does() {
    let parsed = read("Host App\n  HostName 10.0.0.1\nHost app*\n  User lower\n");
    assert_eq!(host(&parsed, "App").user, None);
}

#[test]
fn a_pattern_is_said_ignored_only_when_it_reaches_no_host() {
    let parsed = read("Host app\nHost a* *.corp !old\n  User x\n");
    assert_eq!(parsed.candidates.len(), 1);
    let patterns: Vec<(Level, usize, &str)> = said(&parsed, Code::WildcardAliasIgnored)
        .iter()
        .map(|d| (d.level, d.line, d.context.as_deref().unwrap_or_default()))
        .collect();
    assert_eq!(patterns, [(Level::Warning, 2, "*.corp")]);
}

#[test]
fn a_pattern_that_reaches_only_a_jump_host_is_not_ignored() {
    let parsed = read("Host app\n  ProxyJump gw.corp\nHost *.corp\n  User x\n");
    assert_eq!(
        host(&parsed, "app").proxy_jump[0].user.as_deref(),
        Some("x")
    );
    assert!(said(&parsed, Code::WildcardAliasIgnored).is_empty());
}

#[test]
fn a_second_block_of_an_alias_is_merged_as_openssh_reads_it() {
    let parsed = read(
        "Host app\n  HostName a.lab\n  User first\nHost app db\n  User second\n  ProxyJump gw\n",
    );
    let aliases: Vec<&str> = parsed.candidates.iter().map(|c| c.alias.as_str()).collect();
    assert_eq!(aliases, ["app", "db"], "one profile per alias");
    let app = host(&parsed, "app");
    assert_eq!(app.user.as_deref(), Some("first"));
    assert_eq!(app.proxy_jump.len(), 1, "from the second block");
    assert_eq!(app.line, 1);
    assert!(said(&parsed, Code::DuplicateAlias).is_empty());
}

#[test]
fn an_alias_spelled_with_another_case_is_said_and_not_merged() {
    let parsed = read("Host app\nHost APP\n  User upper\n");
    assert_eq!(parsed.candidates.len(), 1);
    assert_eq!(parsed.candidates[0].user, None);
    assert_eq!(said(&parsed, Code::DuplicateAlias).len(), 1);
}

fn route<'a>(parsed: &'a Parsed, alias: &str) -> Vec<&'a str> {
    host(parsed, alias)
        .proxy_jump
        .iter()
        .map(|hop| hop.host.as_str())
        .collect()
}

#[test]
fn the_first_hop_own_jump_is_carried_before_it() {
    let parsed = read(
        "Host target\n  HostName 10.0.0.9\n  ProxyJump bastion\nHost bastion\n  HostName 10.0.0.2\n  ProxyJump outer\n",
    );
    assert_eq!(route(&parsed, "target"), ["outer", "bastion"]);
    assert_eq!(route(&parsed, "bastion"), ["outer"]);
    assert!(!host(&parsed, "target").route_lost);
    assert_eq!(said(&parsed, Code::ProxyJumpCycle).len(), 0);
    let deeper =
        read("Host app\n  ProxyJump b,c\nHost b\n  ProxyJump a1,a2\nHost a1\n  ProxyJump a0\n");
    assert_eq!(route(&deeper, "app"), ["a0", "a1", "a2", "b", "c"]);
}

#[test]
fn the_own_route_of_a_later_hop_is_never_read() {
    for own in ["ProxyJump other", "ProxyCommand nc %h %p", "ProxyJump %h"] {
        let parsed = read(&format!("Host app\n  ProxyJump a,b\nHost b\n  {own}\n"));
        assert_eq!(route(&parsed, "app"), ["a", "b"], "{own}");
        assert!(!host(&parsed, "app").route_lost, "{own}");
    }
}

#[test]
fn a_first_hop_whose_route_cannot_be_imported_loses_the_route() {
    let parsed = read("Host app\n  ProxyJump gw\nHost gw\n  ProxyCommand nc %h %p\n");
    assert!(host(&parsed, "app").route_lost);
    assert!(host(&parsed, "app").proxy_jump.is_empty());
    assert_eq!(said(&parsed, Code::ProxyCommandUnsupported).len(), 1);
}

#[test]
fn a_jump_host_whose_jump_is_none_adds_nothing() {
    let parsed = read(
        "Host target\n  ProxyJump bastion\nHost bastion\n  ProxyJump none\nHost *\n  ProxyJump other\n",
    );
    assert_eq!(route(&parsed, "target"), ["bastion"]);
}

#[test]
fn a_chain_takes_five_gateways_and_no_more() {
    let parsed = read("Host app\n  ProxyJump j1,j2,j3,j4,j5\n");
    assert_eq!(host(&parsed, "app").proxy_jump.len(), 5);
    for config in [
        "Host app\n  ProxyJump j1,j2,j3,j4,j5,j6\n",
        "Host app\n  ProxyJump j1,j2,j3\nHost j1\n  ProxyJump k1,k2,k3\n",
    ] {
        let parsed = read(config);
        assert!(host(&parsed, "app").route_lost, "{config}");
        assert!(host(&parsed, "app").proxy_jump.is_empty(), "{config}");
        let long = said(&parsed, Code::ProxyJumpTooLong);
        assert_eq!(long.len(), 1, "{config}");
        assert_eq!(long[0].context.as_deref(), Some("app"));
    }
}

#[test]
fn a_jump_from_host_star_reaches_every_host_but_the_negated_jump_host() {
    let parsed = read(
        "Host app\n  HostName app.lab\nHost bastion\n  HostName 10.0.0.2\nHost * !bastion\n  ProxyJump bastion\n",
    );
    let chain = &host(&parsed, "app").proxy_jump;
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0].host_name, "10.0.0.2");
    assert!(host(&parsed, "bastion").proxy_jump.is_empty());
    assert!(said(&parsed, Code::ProxyJumpCycle).is_empty());
}

#[test]
fn a_jump_from_host_star_without_an_exclusion_is_a_loop() {
    let parsed = read(
        "Host app\n  HostName app.lab\nHost bastion\n  HostName 10.0.0.2\nHost *\n  ProxyJump bastion\n",
    );
    for alias in ["app", "bastion"] {
        assert!(
            host(&parsed, alias).route_lost,
            "the loop OpenSSH would make"
        );
        assert!(host(&parsed, alias).proxy_jump.is_empty());
    }
    let cycle: Vec<Option<&str>> = said(&parsed, Code::ProxyJumpCycle)
        .iter()
        .map(|d| d.context.as_deref())
        .collect();
    assert_eq!(cycle, [Some("app"), Some("bastion")]);
}

#[test]
fn a_jump_host_named_after_itself_by_host_star_is_no_cycle() {
    let parsed = read("Host app\n  ProxyJump a,b\nHost *\n  HostName %h\n");
    let chain = &host(&parsed, "app").proxy_jump;
    assert_eq!(chain.len(), 2, "{:?}", parsed.diagnostics);
    assert!(said(&parsed, Code::ProxyJumpCycle).is_empty());
}

#[test]
fn a_chain_back_to_the_host_through_a_wildcard_section_is_a_cycle() {
    let parsed = read("Host app\n  ProxyJump gw.corp\nHost *.corp\n  ProxyJump app\n");
    assert!(host(&parsed, "app").proxy_jump.is_empty());
    assert_eq!(said(&parsed, Code::ProxyJumpCycle).len(), 1);
}

#[test]
fn a_jump_in_a_block_beats_a_proxy_command_of_host_star() {
    let parsed = read(
        "Host db\n  HostName 10.0.0.5\n  ProxyJump gw\nHost gw\n  HostName 10.0.0.1\n  ProxyCommand none\nHost *\n  ProxyCommand nc %h %p\n",
    );
    let chain = &host(&parsed, "db").proxy_jump;
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0].host, "gw");
    assert!(said(&parsed, Code::ProxyJumpWithProxyCommand).is_empty());
}

#[test]
fn proxy_command_none_takes_the_slot_without_a_word() {
    let parsed = read(
        "Host app\n  HostName 10.0.0.1\n  ProxyCommand none\nHost *\n  ProxyCommand nc %h %p\n  ProxyJump gw\n",
    );
    assert!(host(&parsed, "app").proxy_jump.is_empty());
    assert!(said(&parsed, Code::ProxyCommandUnsupported).is_empty());
    assert!(said(&parsed, Code::ProxyJumpWithProxyCommand).is_empty());
}

#[test]
fn a_jump_beside_proxy_command_none_is_kept() {
    let parsed = read("Host app\n  ProxyJump gw\n  ProxyCommand none\n");
    assert_eq!(host(&parsed, "app").proxy_jump.len(), 1);
}

#[test]
fn a_proxy_command_of_host_star_is_said_once() {
    let parsed = read("Host a b\nHost *\n  ProxyCommand nc %h %p\n");
    assert_eq!(said(&parsed, Code::ProxyCommandUnsupported).len(), 1);
}

#[test]
fn a_jump_host_without_a_block_reads_the_sections_that_match_it() {
    let parsed = read(
        "Host db\n  ProxyJump rawjump\nHost *\n  HostName %h.corp\n  Port 2200\n  User deploy\n  IdentityFile /keys/all\n",
    );
    let hop = &host(&parsed, "db").proxy_jump[0];
    assert_eq!(hop.host, "rawjump");
    assert_eq!(hop.host_name, "rawjump.corp");
    assert_eq!((hop.port, hop.user.as_deref()), (2200, Some("deploy")));
    assert_eq!(hop.identity_file.as_deref(), Some("/keys/all"));
}

#[test]
fn a_jump_host_keeps_its_own_values_and_the_written_ones_first() {
    let parsed = read(
        "Host app\n  ProxyJump bare,ported,explicit@writtenhop:2300\nHost bare\n  HostName bare.lab\nHost ported\n  HostName ported.lab\n  Port 2222\n  User own\nHost writtenhop\n  HostName written.lab\n  Port 2224\n  User blockuser\nHost * !app\n  Port 2200\n  User deploy\n",
    );
    let chain: Vec<(u16, Option<&str>)> = host(&parsed, "app")
        .proxy_jump
        .iter()
        .map(|hop| (hop.port, hop.user.as_deref()))
        .collect();
    assert_eq!(
        chain,
        [
            (2200, Some("deploy")),
            (2222, Some("own")),
            (2300, Some("explicit"))
        ]
    );
}

#[test]
fn a_jump_host_with_nothing_anywhere_is_port_22_without_an_account() {
    let parsed = read("Host app\n  ProxyJump rawjump\n");
    let hop = &host(&parsed, "app").proxy_jump[0];
    assert_eq!((hop.port, hop.user.as_deref()), (22, None));
}

#[test]
fn a_jump_host_name_that_cannot_be_expanded_leaves_out_every_host_behind_it() {
    let parsed = read(
        "Host app other\n  ProxyJump jump\n  RemoteForward 9000 5432\nHost free\n  HostName f.lab\nHost jump\n  HostName %r.lab\n",
    );
    let aliases: Vec<&str> = parsed.candidates.iter().map(|c| c.alias.as_str()).collect();
    assert_eq!(aliases, ["free"], "never imported to be dialled directly");
    let skipped: Vec<(usize, &str)> = said(&parsed, Code::HostNameToken)
        .iter()
        .map(|d| (d.line, d.context.as_deref().unwrap_or_default()))
        .collect();
    assert_eq!(skipped, [(2, "app"), (2, "other"), (7, "%r.lab")]);
    assert!(said(&parsed, Code::RemoteForwardNeedsConsent).is_empty());
}

#[test]
fn a_remote_forward_of_host_star_gets_one_consent_line_per_host() {
    let parsed = read(
        "Host *\n  RemoteForward 2222 127.0.0.1:8080\nHost one\n  HostName 10.0.0.1\nHost two\n  HostName 10.0.0.2\n",
    );
    let lines: Vec<(Level, usize, &str)> = said(&parsed, Code::RemoteForwardNeedsConsent)
        .iter()
        .map(|d| (d.level, d.line, d.context.as_deref().unwrap_or_default()))
        .collect();
    assert_eq!(
        lines,
        [
            (Level::Warning, 2, "one: 2222 -> 127.0.0.1:8080"),
            (Level::Warning, 2, "two: 2222 -> 127.0.0.1:8080"),
        ]
    );
}

#[test]
fn a_later_forward_of_another_section_is_extra_and_said_once() {
    let parsed = read(
        "Host a b\n  DynamicForward 1080\n  RemoteForward 9000 5432\nHost *\n  DynamicForward 1081\n  RemoteForward 9001 5432\n",
    );
    assert_eq!(host(&parsed, "a").dynamic_forward, Some(1080));
    assert_eq!(host(&parsed, "b").remote_forward, Some((9000, 5432)));
    let dynamic = said(&parsed, Code::DynamicForwardExtraIgnored);
    assert_eq!(dynamic.len(), 1);
    assert_eq!(
        (dynamic[0].line, dynamic[0].context.as_deref()),
        (5, Some("*: 1081"))
    );
    assert_eq!(said(&parsed, Code::RemoteForwardExtraIgnored).len(), 1);
}

#[test]
fn a_certificate_and_a_key_come_from_the_first_section_that_names_one() {
    let parsed = read(
        "Host app db\nHost db\nHost app\nHost a*\n  IdentityFile /keys/a\n  CertificateFile relative-cert.pub\nHost *\n  IdentityFile /keys/all\n  CertificateFile //share/all-cert.pub\n",
    );
    let app = host(&parsed, "app");
    assert_eq!(app.identity_file.as_deref(), Some("/keys/a"));
    assert_eq!(app.certificate_file, None, "the first one decides");
    let db = host(&parsed, "db");
    assert_eq!(db.identity_file.as_deref(), Some("/keys/all"));
    assert_eq!(db.certificate_file.as_deref(), Some("//share/all-cert.pub"));
}

#[test]
fn every_route_that_cannot_be_imported_is_marked_lost() {
    for config in [
        "Host app\n  ProxyCommand nc %h %p\n",
        "Host app\n  ProxyJump gw\n  ProxyCommand nc %h %p\n",
        "Host app\n  ProxyJump %h\n",
        "Host app\n  ProxyJump a@b@c\n",
        "Host app\n  ProxyJump gw\nHost gw\n  ProxyJump app\n",
        "Host app\n  ProxyJump gw\nHost gw\n  ProxyCommand nc %h %p\n",
    ] {
        let parsed = read(config);
        assert!(host(&parsed, "app").route_lost, "{config}");
        assert!(host(&parsed, "app").proxy_jump.is_empty(), "{config}");
    }
    for config in [
        "Host app\n",
        "Host app\n  ProxyJump none\n",
        "Host app\n  ProxyCommand none\n",
        "Host app\n  ProxyJump gw\n",
        "Host app\n  ProxyJump gw\nHost gw\n  ProxyJump far\n",
        "Host app\n  ProxyJump first,second\nHost second\n  ProxyJump first\n",
    ] {
        assert!(!host(&read(config), "app").route_lost, "{config}");
    }
}

#[test]
fn proxy_jump_none_read_first_keeps_a_later_proxy_command_out() {
    for config in [
        "Host app\n  ProxyJump none\nHost *\n  ProxyCommand nc %h %p\n",
        "Host app\n  ProxyJump none\n  ProxyCommand nc %h %p\n",
        "Host app\n  ProxyJump gw\nHost gw\n  ProxyJump none\n  ProxyCommand nc\n",
    ] {
        let parsed = read(config);
        assert!(!host(&parsed, "app").route_lost, "{config}");
        assert!(said(&parsed, Code::ProxyCommandUnsupported).is_empty());
    }
}

#[test]
fn a_bracket_in_a_pattern_is_a_character_and_a_port_means_nothing() {
    let parsed =
        read("Host web1 web[1]\nHost web[1]*\n  User literal\nHost web1:22\n  User port\n");
    assert_eq!(host(&parsed, "web1").user, None);
    assert_eq!(host(&parsed, "web[1]").user.as_deref(), Some("literal"));
}

fn shared(parsed: &Parsed) -> Vec<(usize, usize, &str)> {
    parsed
        .diagnostics
        .iter()
        .filter_map(|d| match d.code {
            Code::SharedForward { hosts } => {
                Some((d.line, hosts, d.context.as_deref().unwrap_or_default()))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn a_forward_of_a_shared_section_is_said_once_with_the_number_of_hosts() {
    let parsed = read(
        "Host a b c\n  LocalForward 9000 x.lab:80\nHost c\n  DynamicForward 1090\nHost * !c\n  LocalForward 8080 web.lab:80\n  LocalForward nonsense\nHost *\n  DynamicForward 1080\n",
    );
    // `c` keeps its own port, so two hosts listen on the shared one.
    assert_eq!(
        shared(&parsed),
        [
            (2, 3, "LocalForward 9000 x.lab:80"),
            (6, 2, "LocalForward 8080 web.lab:80"),
            (9, 2, "DynamicForward 1080"),
        ]
    );
    assert!(
        shared(&read("Host *\n  DynamicForward 1080\n")).is_empty(),
        "no host"
    );
}

#[test]
fn a_forward_agent_and_a_host_key_setting_of_host_star_stay_out_and_are_said_once() {
    let parsed = read("Host a b\nHost *\n  ForwardAgent yes\n  StrictHostKeyChecking no\n");
    assert_eq!(parsed.candidates.len(), 2);
    let unknown: Vec<(usize, &str)> = said(&parsed, Code::UnknownDirectiveIgnored)
        .iter()
        .map(|d| (d.line, d.context.as_deref().unwrap_or_default()))
        .collect();
    assert_eq!(unknown, [(3, "ForwardAgent"), (4, "StrictHostKeyChecking")]);
}

/// Refused whole: no server, one message about the file.
fn assert_refused(config: &str) {
    let parsed = read(config);
    assert!(parsed.candidates.is_empty());
    assert_eq!(parsed.diagnostics.len(), 1);
    assert_eq!(parsed.diagnostics[0].code, Code::TooLarge);
    assert_eq!(parsed.diagnostics[0].line, 0);
}

fn hosts(count: usize) -> String {
    (0..count)
        .map(|n| format!("Host h{n}\n"))
        .collect::<Vec<_>>()
        .concat()
}

#[test]
fn a_file_past_a_limit_is_refused_whole() {
    assert_eq!(read(&hosts(2_000)).candidates.len(), 2_000);
    assert_refused(&hosts(10_001));
    assert_refused(&format!("Host a {}\n", "b".repeat(256)));
    assert_refused(&format!("Host a\n  User {}\n", "u".repeat(9_000)));
    assert_refused(&format!("Host a\n{}", "#\n".repeat(100_001)));
    assert_refused(&format!(
        "Host a\n{}",
        "  LocalForward 80 x.lab:80\n".repeat(1_001)
    ));
    // Too many copies: each host is given every rule.
    assert_refused(&format!(
        "{}Host *\n{}",
        hosts(200),
        "  LocalForward 80 x.lab:80\n".repeat(600)
    ));
    // Too much matching: long wildcard patterns against many hosts.
    let wildcards = format!("Host *{}\n", "a".repeat(200)).repeat(200);
    assert_refused(&format!("{}{wildcards}", hosts(9_000)));
}

fn aliases(parsed: &Parsed) -> Vec<&str> {
    parsed
        .candidates
        .iter()
        .map(|candidate| candidate.alias.as_str())
        .collect()
}

#[test]
fn a_byte_order_mark_does_not_give_the_first_block_to_every_host() {
    let parsed = read("\u{feff}Host bastion\n  User jump\nHost db\n  HostName d.lab\n");
    assert_eq!(aliases(&parsed), ["bastion", "db"]);
    assert_eq!(host(&parsed, "db").user, None);
}

#[test]
fn the_names_of_a_host_line_are_split_as_openssh_splits_them() {
    for (line, expected) in [
        ("Host \"app\" \"db\"", vec!["app", "db"]),
        ("Host 'app'", vec!["app"]),
        ("Host \"web#1 app\"", vec!["web#1 app"]),
        ("Host web#1 db # not a name", vec!["web#1", "db"]),
        ("Host my\\ box \\\"q", vec!["my box", "\"q"]),
        ("Host = a'b c'd \"\"", vec!["ab cd"]),
    ] {
        let parsed = read(&format!("{line}\n"));
        assert_eq!(aliases(&parsed), expected, "{line}");
    }
}

#[test]
fn a_host_line_with_a_quote_left_open_gives_no_server_and_is_said() {
    let parsed = read("Host a\nHost \"b c\n  User nobody\nHost d\n");
    assert_eq!(aliases(&parsed), ["a", "d"]);
    assert_eq!(host(&parsed, "a").user, None, "not the block before");
    assert_eq!(host(&parsed, "d").user, None);
    let open = said(&parsed, Code::QuoteNotClosed);
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].line, 2);
}

#[test]
fn a_jump_host_written_as_a_uri_or_in_brackets_is_read() {
    for (jump, user, address, port) in [
        ("ssh://bob@gw:2200", Some("bob"), "gw", 2200),
        ("ssh://gw/", None, "gw", 22),
        ("ssh://bob;x=y@gw", Some("bob"), "gw", 22),
        ("[gw]", None, "gw", 22),
        ("ann@[fe80::1]:2022", Some("ann"), "fe80::1", 2022),
    ] {
        let parsed = read(&format!("Host app\n  ProxyJump {jump}\n"));
        let hop = &host(&parsed, "app").proxy_jump[0];
        assert_eq!(
            (hop.user.as_deref(), hop.host.as_str(), hop.port),
            (user, address, port),
            "{jump}"
        );
    }
    for jump in [
        "ssh://gw/path",
        "ssh://[fe80::1]",
        "[gw",
        "[gw]22",
        "gw/",
        "ssh://@gw",
    ] {
        let parsed = read(&format!("Host app\n  ProxyJump {jump}\n"));
        assert!(host(&parsed, "app").route_lost, "{jump}");
        assert_eq!(said(&parsed, Code::ProxyJumpSyntax).len(), 1, "{jump}");
    }
}

#[test]
fn a_route_in_a_match_block_marks_the_hosts_it_may_reach() {
    for (config, hidden) in [
        ("Host app\nMatch user bob\n  ProxyJump gw\n", true),
        ("Match all\n  ProxyCommand nc %h %p\nHost app\n", true),
        ("Host app\nMatch host other\n  ProxyJump gw\n", false),
        ("Host app\nMatch host *,!app\n  ProxyJump gw\n", false),
        ("Host app\nMatch originalhost APP\n  ProxyJump gw\n", true),
        (
            "Host app\n  HostName a.lab\nMatch host *.lab\n  ProxyJump gw\n",
            true,
        ),
        (
            "Host app\nMatch host other user bob\n  ProxyJump gw\n",
            true,
        ),
        ("Host app\nMatch all\n  ProxyJump none\n  User bob\n", false),
        (
            "Host app\n  ProxyCommand none\nMatch all\n  ProxyJump gw\n",
            true,
        ),
        (
            "Host app\n  ProxyJump none\nMatch all\n  ProxyJump gw\n",
            true,
        ),
        (
            "Host app\n  ProxyJump none\nMatch all\n  ProxyCommand nc\n",
            true,
        ),
        (
            "Match all\n  ProxyJump gw\nHost app\n  ProxyCommand none\n",
            true,
        ),
        (
            "Host app\n  ProxyJump own\nMatch all\n  ProxyJump gw\n",
            false,
        ),
    ] {
        let parsed = read(config);
        assert_eq!(host(&parsed, "app").route_hidden, hidden, "{config}");
    }
}

#[test]
fn an_include_left_inside_a_block_marks_the_hosts_of_that_block() {
    let parsed = read("Host app\n  Include extra\nHost db\n");
    assert!(host(&parsed, "app").route_hidden);
    assert!(!host(&parsed, "db").route_hidden);
}

#[test]
fn canonicalization_marks_a_host_when_the_file_holds_a_route() {
    let route = "Host app\nHost *.corp\n  ProxyJump gw\n";
    assert!(!host(&read(route), "app").route_hidden);
    let on = format!("CanonicalizeHostname yes\n{route}");
    assert!(host(&read(&on), "app").route_hidden);
    let none = read("CanonicalizeHostname always\nHost app\n");
    assert!(!host(&none, "app").route_hidden);
}

#[test]
fn host_lines_without_a_name_are_not_kept() {
    let parsed = read(&format!("{}{}", "Host\n".repeat(30_000), hosts(3)));
    assert_eq!(parsed.candidates.len(), 3);
}

#[test]
fn a_file_with_too_many_hops_in_all_is_refused_whole() {
    let config = |count: usize| format!("{}Host h*\n  ProxyJump a,b,c,d,e\n", hosts(count));
    assert_eq!(read(&config(100)).candidates.len(), 100);
    assert_refused(&config(4_001));
}

#[test]
fn gateways_of_the_same_name_are_numbered_and_the_same_one_is_shared() {
    let parsed = read(
        "Host a\n  ProxyJump u@gw:1\nHost b\n  ProxyJump u@gw:2\nHost c\n  ProxyJump u@gw:3\nHost d\n  ProxyJump u@GW:1\n",
    );
    let mut count = 0;
    let plan = plan(&parsed.candidates, &HashSet::new(), &[], &mut || {
        count += 1;
        ProfileId::new(format!("id-{count}"))
    });
    let names: Vec<&str> = plan.gateways.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["u@gw", "u@gw (2)", "u@gw (3)"]);
    assert_eq!(plan.profiles[0].gateway, plan.profiles[3].gateway);
}

#[test]
fn the_same_host_on_another_port_is_not_a_loop() {
    let parsed = read(
        "Host app\n  HostName 10.0.0.1\n  Port 2222\n  ProxyJump gw\nHost gw\n  HostName 10.0.0.1\n",
    );
    assert_eq!(route(&parsed, "app"), ["gw"]);
    assert!(said(&parsed, Code::ProxyJumpCycle).is_empty());
}

#[test]
fn a_proxy_command_none_read_first_keeps_the_jump_out() {
    let parsed = read("Host app\n  ProxyCommand none\n  ProxyJump gw\n");
    assert!(host(&parsed, "app").proxy_jump.is_empty());
    assert!(!host(&parsed, "app").route_lost);
    let quoted = read("Host app\n  ProxyJump \"none\"\n");
    assert!(host(&quoted, "app").route_lost);
    assert_eq!(said(&quoted, Code::ProxyJumpSyntax).len(), 1);
}

#[test]
fn a_token_left_in_a_key_path_is_said() {
    let parsed = read("Host app\n  IdentityFile /keys/%u\nHost db\n  IdentityFile /keys/a%%b\n");
    let token = said(&parsed, Code::IdentityFileToken);
    assert_eq!(token.len(), 1);
    assert_eq!(token[0].line, 2);
}

/// The certificate notes of `config`, and the certificates of the gateways planned from it.
fn jump_certificates(config: &str) -> (Vec<usize>, Vec<Option<std::path::PathBuf>>) {
    let parsed = read(config);
    let mut count = 0;
    let made = plan(&parsed.candidates, &HashSet::new(), &[], &mut || {
        count += 1;
        ProfileId::new(format!("id-{count}"))
    })
    .gateways;
    (
        said(&parsed, Code::JumpCertificateNotImported)
            .iter()
            .map(|d| d.line)
            .collect(),
        made.into_iter()
            .map(|gateway| gateway.certificate_path)
            .collect(),
    )
}

#[test]
fn the_certificate_of_a_jump_host_is_said_once_and_not_given_to_its_gateway() {
    let (lines, gateways) = jump_certificates(
        "Host a b\n  ProxyJump gw\nHost gw\n  IdentityFile C:/k/gw\n  CertificateFile C:/k/other-cert.pub\n",
    );
    assert_eq!(lines, [5]);
    assert_eq!(gateways, [None]);
}

#[test]
fn a_certificate_beside_the_key_of_a_jump_host_is_not_said() {
    let (lines, gateways) = jump_certificates(
        "Host a\n  ProxyJump gw\nHost gw\n  IdentityFile C:/k/gw\n  CertificateFile C:/k/gw-cert.pub\n",
    );
    assert!(lines.is_empty());
    assert_eq!(gateways, [None]);
}

#[test]
fn a_listener_address_is_said_when_it_is_not_the_one_kept() {
    let parsed = read("Host app\n  RemoteForward *:9000 5432\n  LocalForward *:8080 db.lab:80\n");
    assert_eq!(
        said(&parsed, Code::RemoteForwardBindAddressIgnored).len(),
        1
    );
    assert_eq!(said(&parsed, Code::LocalForwardBindAddressIgnored).len(), 1);
    assert_eq!(host(&parsed, "app").local_forwards.len(), 1);
    let kept = read("Host app\n  RemoteForward localhost:9000 5432\n");
    assert!(said(&kept, Code::RemoteForwardBindAddressIgnored).is_empty());
}

#[test]
fn names_read_again_mark_the_hosts_without_a_route() {
    for first in [
        "Match host app\n  HostName app.corp\n",
        "CanonicalizeHostname true\n",
        "Match final all\n  User x\n",
        "Match !canonical\n  User x\n",
        "Match user \"x\n  User y\n",
    ] {
        let config = format!("{first}Host app\nHost *.corp\n  ProxyJump gw\n");
        assert!(host(&read(&config), "app").route_hidden, "{config}");
        let without = read(&format!("{first}Host app\n"));
        assert!(!host(&without, "app").route_hidden, "{first}");
    }
    let off = read("CanonicalizeHostname NO\nHost app\nHost *.corp\n  ProxyJump gw\n");
    assert!(!host(&off, "app").route_hidden);
}

#[test]
fn the_block_of_an_unread_host_line_may_route_any_host() {
    for line in ["ProxyJump gw", "ProxyCommand nc", "Include x", "HostName h"] {
        let config = format!("Host app\nHost \"b\n  {line}\n");
        assert!(host(&read(&config), "app").route_hidden, "{line}");
    }
    let harmless = read("Host app\nHost \"b\n  User x\n");
    assert!(!host(&harmless, "app").route_hidden);
}

#[test]
fn a_blank_route_is_lost_and_a_quoted_keyword_or_none_command_is_read() {
    for line in [
        "ProxyJump",
        "ProxyCommand # nothing",
        "ProxyCommand \"none\"",
    ] {
        let parsed = read(&format!("Host app\n  {line}\n"));
        assert!(host(&parsed, "app").route_lost, "{line}");
    }
    for line in ["\"ProxyJump\" gw"] {
        let parsed = read(&format!("Host app\n  {line}\n"));
        assert!(
            !host(&parsed, "app").proxy_jump.is_empty() || host(&parsed, "app").route_lost,
            "{line}"
        );
    }
    let quoted = read("Host app\n  \"ProxyJump\" gw\n");
    assert_eq!(route(&quoted, "app"), ["gw"]);
}

#[test]
fn user_host_name_and_port_are_split_as_openssh_splits_them() {
    let parsed = read(
        "Host app\n  User CORP\\\\bob\n  HostName 'h.lab'\n  Port \"2200\" # port\nHost db\n  User 'bob'\n  HostName d#1\n",
    );
    assert_eq!(account(host(&parsed, "app")), (Some("CORP\\bob"), 2200));
    assert_eq!(host(&parsed, "app").host_name, "h.lab");
    assert_eq!(account(host(&parsed, "db")), (Some("bob"), 22));
    assert_eq!(host(&parsed, "db").host_name, "d#1");
}

#[test]
fn jump_aliases_with_different_keys_get_a_gateway_each() {
    let parsed = read(
        "Host a\n  ProxyJump j1\nHost b\n  ProxyJump j2\nHost j1\n  HostName gw\n  IdentityFile /keys/1\nHost j2\n  HostName gw\n  IdentityFile /keys/2\n",
    );
    let mut count = 0;
    let made = plan(&parsed.candidates, &HashSet::new(), &[], &mut || {
        count += 1;
        ProfileId::new(format!("id-{count}"))
    })
    .gateways;
    assert_eq!(made.len(), 2);
    assert_ne!(made[0].key_path, made[1].key_path);
}

#[test]
fn identity_file_none_is_no_key_and_leaves_the_slot_free() {
    let parsed = read(
        "Host app\n  IdentityFile none\nHost db\n  IdentityFile none\nHost app\n  IdentityFile /keys/a\n",
    );
    assert_eq!(
        host(&parsed, "app").identity_file.as_deref(),
        Some("/keys/a")
    );
    assert_eq!(host(&parsed, "db").identity_file, None);
    let jump =
        read("Host app\n  ProxyJump gw\nHost gw\n  IdentityFile none\n  IdentityFile /keys/g\n");
    assert_eq!(
        host(&jump, "app").proxy_jump[0].identity_file.as_deref(),
        Some("/keys/g")
    );
}

#[test]
fn the_saved_gateway_with_the_same_key_is_reused_first() {
    let gateway = |id: &str, key: &str| SshGateway {
        id: ProfileId::new(id.to_owned()),
        name: id.to_owned(),
        host: "gw".to_owned(),
        port: 22,
        username: None,
        key_path: Some(key.into()),
        certificate_path: None,
        parent: None,
        proxy: ProxySettings::default(),
    };
    let saved = [gateway("first", "/keys/1"), gateway("second", "/keys/2")];
    for (key, reused) in [("/keys/2", "second"), ("/keys/3", "first")] {
        let parsed = read(&format!(
            "Host app\n  ProxyJump gw\nHost gw\n  IdentityFile {key}\n"
        ));
        let planned = plan(&parsed.candidates, &HashSet::new(), &saved, &mut || {
            ProfileId::new("new".to_owned())
        });
        assert!(planned.gateways.is_empty());
        assert_eq!(
            planned
                .profiles
                .iter()
                .find(|one| one.name == "app")
                .and_then(|one| one.gateway.clone()),
            Some(ProfileId::new(reused.to_owned())),
            "{key}"
        );
    }
}

#[test]
fn a_host_name_longer_than_a_name_leaves_the_host_out() {
    let long = "%h".repeat(100);
    let parsed = read(&format!(
        "Host app\n  HostName {long}\nHost db\n  ProxyJump gw\nHost gw\n  HostName {}\n",
        "a".repeat(256)
    ));
    assert!(parsed.candidates.is_empty(), "{:?}", aliases(&parsed));
    assert!(!said(&parsed, Code::HostNameTooLong).is_empty());
    assert!(said(&parsed, Code::HostNameToken).is_empty());
}

#[test]
fn a_match_line_repeated_counts_as_one_scope() {
    let config = format!(
        "Host app\n{}",
        "Match host x\n  ProxyJump g\n".repeat(1_500)
    );
    assert_eq!(aliases(&read(&config)), ["app"]);
}

#[test]
fn notes_past_the_most_kept_are_counted_and_warnings_stay() {
    let config = format!("Host app\n{}  Port 0\n", "  Foo x\n".repeat(1_500));
    let parsed = read(&config);
    assert_eq!(parsed.diagnostics.len(), 1_001);
    assert_eq!(said(&parsed, Code::InvalidPort).len(), 1);
    // 1,500 unknown directives, the port and the missing host name.
    assert_eq!(
        parsed.diagnostics[1_000].code,
        Code::MoreNotes { count: 502 }
    );
}

#[test]
fn a_long_value_is_cut_where_it_is_shown() {
    let parsed = read(&format!("Host app\n  LocalForward {}\n", "x".repeat(1_000)));
    let shown = parsed
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == Code::LocalForwardNotImported)
        .and_then(|diagnostic| diagnostic.context.clone())
        .expect("said");
    assert_eq!(shown, format!("app: {}...", "x".repeat(200)));
}

#[test]
fn the_length_of_a_host_name_is_counted_in_the_matching_work() {
    let wildcards = format!("Host *{}*\n", "a".repeat(200)).repeat(500);
    let names: Vec<String> = (0..100).map(|n| format!("h{n}")).collect();
    let config = |host_name: &str| {
        format!(
            "Host {}\n{wildcards}Host *\n  HostName {host_name}\n",
            names.join(" ")
        )
    };
    assert_eq!(aliases(&read(&config("h"))).len(), 100);
    let refused = read(&config(&"h".repeat(250)));
    assert!(refused.candidates.is_empty());
    assert_eq!(said(&refused, Code::TooLarge).len(), 1);
}

#[test]
fn a_hidden_route_marks_a_host_wherever_it_stands() {
    for config in [
        "Match host app\n  ProxyJump gw\nHost app\n  ProxyJump none\nMatch host app\n  ProxyJump gw\n",
        "Host app\n  ProxyCommand none\nHost other\n  Include x\nHost *.corp\n",
        "Host app\nHost *.corp\n  ProxyJump gw\nHost other\n  Include x\n",
        "Host app\n  ProxyJump gw\nHost gw\nMatch host gw\n  ProxyJump other\n",
    ] {
        assert!(host(&read(config), "app").route_hidden, "{config}");
    }
    let any = read("Host app\n  ProxyJump gw\nMatch all\n  ProxyJump other\n");
    assert!(!host(&any, "app").route_hidden);
}

#[test]
fn a_keyword_that_is_not_plain_may_hide_any_route() {
    for line in [
        "Proxy\"Jump\" gw",
        "=ProxyJump gw",
        "Mat\"ch\" all",
        "Ho\"st\" x",
        "ProxyJump\"gw\"",
    ] {
        let parsed = read(&format!("Host app\n  {line}\n  User bob\nHost db\n"));
        assert!(host(&parsed, "app").route_hidden, "{line}");
        assert_eq!(host(&parsed, "app").user, None, "{line}");
        assert!(host(&parsed, "db").route_hidden, "{line}");
    }
}

#[test]
fn none_followed_by_a_comment_is_a_route_that_is_lost() {
    for line in ["ProxyCommand none # x", "ProxyJump none # x"] {
        let parsed = read(&format!("Host app\n  {line}\n"));
        assert!(host(&parsed, "app").route_lost, "{line}");
    }
}

#[test]
fn more_different_match_scopes_than_the_most_refuse_the_file() {
    let config: String = (0..1_001)
        .map(|n| format!("Match host x{n}\n  ProxyJump g\n"))
        .collect::<Vec<_>>()
        .concat();
    assert_refused(&format!("Host app\n{config}"));
}

#[test]
fn a_long_list_of_names_is_cut_in_a_note() {
    let names: Vec<String> = (0..100).map(|n| format!("name{n}")).collect();
    let parsed = read(&format!("Host {}\n  LocalForward bad\n", names.join(" ")));
    let shown = said(&parsed, Code::LocalForwardNotImported)[0]
        .context
        .clone()
        .expect("context");
    assert!(shown.ends_with("...: bad"), "{shown}");
}

#[test]
fn warnings_past_the_most_kept_are_counted() {
    let parsed = read(&format!("Host app\n{}", "Match all\n".repeat(1_500)));
    assert_eq!(parsed.diagnostics.len(), 1_001);
    assert_eq!(
        parsed.diagnostics[1_000].code,
        Code::MoreNotes { count: 501 }
    );
}
