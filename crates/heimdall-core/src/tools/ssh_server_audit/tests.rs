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

//! The vectors of the C# `SshServerAuditEngineTests` and `SshServerAuditDropInTests`.

use super::*;

fn list(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

fn snapshot(
    host: &str,
    banner: &str,
    kex: &[&str],
    host_keys: &[&str],
    ciphers: &[&str],
    macs: &[&str],
    compression: &[&str],
) -> KexInitSnapshot {
    KexInitSnapshot {
        host: host.to_owned(),
        port: 22,
        server_banner: banner.to_owned(),
        key_exchange: list(kex),
        host_keys: list(host_keys),
        encryption_c2s: list(ciphers),
        encryption_s2c: list(ciphers),
        mac_c2s: list(macs),
        mac_s2c: list(macs),
        compression_c2s: list(compression),
        compression_s2c: list(compression),
    }
}

fn modern(kex: &[&str], host_keys: &[&str]) -> KexInitSnapshot {
    snapshot(
        "srv.corp.local",
        "SSH-2.0-OpenSSH_10.0",
        kex,
        host_keys,
        &["aes256-gcm@openssh.com"],
        &["hmac-sha2-512-etm@openssh.com"],
        &["none"],
    )
}

fn has_finding(report: &Report, code: &str) -> bool {
    report.findings.iter().any(|f| f.kind.code() == code)
}

fn labels() -> ReportLabels {
    let text = |s: &str| s.to_owned();
    ReportLabels {
        lang: text("fr"),
        title: text("SSH Server Audit - =evil.host:22"),
        banner: text("Banner"),
        grade: text("Grade"),
        anssi: text("ANSSI"),
        post_quantum: text("PQ"),
        strict_kex: text("Strict"),
        pass: text("PASS"),
        fail: text("FAIL"),
        yes: text("YES"),
        no: text("NO"),
        findings: text("Findings"),
        algorithms: text("Algorithms"),
        recommended: text("Recommended"),
        column_category: text("Category"),
        column_algorithm: text("Algorithm"),
        column_rating: text("Rating"),
        column_notes: text("Notes"),
    }
}

fn finding_text(finding: &Finding) -> String {
    format!("finding {}", finding.kind.code())
}

fn note_text(note: AlgorithmNote) -> String {
    format!("note {note:?}")
}

#[test]
fn a_modern_post_quantum_strict_kex_server_gets_an_a_plus_and_passes_anssi() {
    let report = evaluate(&snapshot(
        "srv.corp.local",
        "SSH-2.0-OpenSSH_9.9",
        &[
            "mlkem768x25519-sha256",
            "curve25519-sha256",
            "kex-strict-s-v00@openssh.com",
        ],
        &["ssh-ed25519", "rsa-sha2-512"],
        &["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
        &[
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
        ],
        &["none", "zlib@openssh.com"],
    ));
    assert_eq!(report.grade, Grade::APlus);
    assert!(report.has_post_quantum_kex);
    assert!(report.has_strict_kex);
    assert!(report.is_anssi_compliant);
    assert!(has_finding(&report, "ANSSI_COMPLIANT"));
}

#[test]
fn a_legacy_server_with_sha1_and_dss_gets_an_f_and_fails_anssi() {
    let report = evaluate(&snapshot(
        "legacy.corp",
        "SSH-2.0-OpenSSH_5.3",
        &["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"],
        &["ssh-dss", "ssh-rsa"],
        &["3des-cbc", "aes128-cbc"],
        &["hmac-sha1", "hmac-md5"],
        &["none", "zlib"],
    ));
    assert_eq!(report.grade, Grade::F);
    assert!(!report.is_anssi_compliant);
    assert!(!report.has_post_quantum_kex);
    assert!(has_finding(&report, "INSECURE_ALGORITHMS"));
}

#[test]
fn a_non_etm_mac_or_a_group14_sha256_exchange_cannot_earn_an_a_plus() {
    let report = evaluate(&snapshot(
        "mixed.corp.local",
        "SSH-2.0-OpenSSH_9.9",
        &[
            "mlkem768x25519-sha256",
            "diffie-hellman-group14-sha256",
            "kex-strict-s-v00@openssh.com",
        ],
        &["ssh-ed25519"],
        &["aes256-gcm@openssh.com"],
        &["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256"],
        &["none"],
    ));
    assert!(!report.is_anssi_compliant);
    assert_eq!(report.grade, Grade::A);
}

#[test]
fn the_rfc_10042_hybrids_are_post_quantum_and_keep_the_a_plus() {
    for kex in [
        "mlkem768x25519-sha256",
        "mlkem768nistp256-sha256",
        "mlkem1024nistp384-sha384",
    ] {
        let report = evaluate(&modern(
            &[kex, "curve25519-sha256", "kex-strict-s-v00@openssh.com"],
            &["ssh-ed25519"],
        ));
        assert!(
            report
                .algorithms
                .iter()
                .any(|a| a.name == kex && a.rating == Rating::PostQuantum),
            "{kex}"
        );
        assert_eq!(report.grade, Grade::APlus, "{kex}");
        assert!(report.is_anssi_compliant, "{kex}");
        assert!(!has_finding(&report, "UNKNOWN_ALGORITHMS"), "{kex}");
    }
}

#[test]
fn the_dropbear_guess_marker_is_not_rated_as_an_algorithm() {
    let report = evaluate(&modern(
        &[
            "mlkem768x25519-sha256",
            "kexguess2@matt.ucc.asn.au",
            "kex-strict-s-v00@openssh.com",
        ],
        &["ssh-ed25519"],
    ));
    assert!(
        !report
            .algorithms
            .iter()
            .any(|a| a.name == "kexguess2@matt.ucc.asn.au")
    );
    assert_eq!(report.grade, Grade::APlus);
    assert!(report.is_anssi_compliant);
}

#[test]
fn an_unknown_algorithm_is_noted_and_counted_instead_of_silently_acceptable() {
    let report = evaluate(&modern(
        &[
            "mlkem768x25519-sha256",
            "future-kex-sha512@example.org",
            "kex-strict-s-v00@openssh.com",
        ],
        &["ssh-ed25519", "future-hostkey@example.org"],
    ));
    for name in [
        "future-kex-sha512@example.org",
        "future-hostkey@example.org",
    ] {
        let found = report.algorithms.iter().find(|a| a.name == name).unwrap();
        assert_eq!(found.note, Some(AlgorithmNote::Unknown));
        assert_eq!(found.rating, Rating::Acceptable);
    }
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind.code() == "UNKNOWN_ALGORITHMS")
        .unwrap();
    assert_eq!(finding.severity, Severity::Info);
    assert_eq!(finding.kind, FindingKind::UnknownAlgorithms(2));
    // Until rated, they keep the server from A+ and from the ANSSI pass.
    assert_eq!(report.grade, Grade::A);
    assert!(!report.is_anssi_compliant);
}

#[test]
fn known_algorithms_only_leave_no_unknown_finding() {
    let report = evaluate(&modern(
        &["curve25519-sha256", "diffie-hellman-group14-sha256"],
        &["ssh-ed25519"],
    ));
    assert!(!has_finding(&report, "UNKNOWN_ALGORITHMS"));
}

#[test]
fn an_ssh1_banner_is_critical_and_graded_f_without_any_algorithm() {
    let report = evaluate(&snapshot(
        "old",
        "SSH-1.5-OldServer",
        &[],
        &[],
        &[],
        &[],
        &[],
    ));
    assert_eq!(report.grade, Grade::F);
    assert!(!report.is_anssi_compliant);
    let first = report.findings[0];
    assert_eq!(first.kind, FindingKind::Ssh1Protocol);
    assert_eq!(first.severity, Severity::Critical);
}

#[test]
fn the_grade_thresholds_follow_the_csharp() {
    // Weak CBC ciphers alone: B for one, C from three.
    let one = evaluate(&snapshot(
        "h",
        "SSH-2.0-x",
        &["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        &["ssh-ed25519"],
        &["aes256-gcm@openssh.com", "aes128-cbc"],
        &["hmac-sha2-512-etm@openssh.com"],
        &["none"],
    ));
    assert_eq!(one.grade, Grade::B);
    let three = evaluate(&snapshot(
        "h",
        "SSH-2.0-x",
        &["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        &["ssh-ed25519"],
        &["aes128-cbc", "aes192-cbc", "aes256-cbc"],
        &["hmac-sha2-512-etm@openssh.com"],
        &["none"],
    ));
    assert_eq!(three.grade, Grade::C);
    assert!(has_finding(&three, "WEAK_ALGORITHMS"));
    // One insecure algorithm: D.
    let insecure = evaluate(&snapshot(
        "h",
        "SSH-2.0-x",
        &["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        &["ssh-ed25519", "ssh-rsa"],
        &["aes256-gcm@openssh.com"],
        &["hmac-sha2-512-etm@openssh.com"],
        &["none"],
    ));
    assert_eq!(insecure.grade, Grade::D);
}

#[test]
fn terrapin_needs_the_missing_strict_kex_and_chacha_or_cbc_with_etm() {
    let chacha = evaluate(&snapshot(
        "h",
        "SSH-2.0-x",
        &["curve25519-sha256"],
        &["ssh-ed25519"],
        &["chacha20-poly1305@openssh.com"],
        &["hmac-sha2-512-etm@openssh.com"],
        &["none"],
    ));
    assert!(has_finding(&chacha, "TERRAPIN_EXPOSED"));
    assert_eq!(chacha.grade, Grade::B);
    assert!(!chacha.is_anssi_compliant);

    let gcm = evaluate(&modern(&["curve25519-sha256"], &["ssh-ed25519"]));
    assert!(!has_finding(&gcm, "TERRAPIN_EXPOSED"));
    assert!(!has_finding(&gcm, "STRICT_KEX_SUPPORTED"));
}

#[test]
fn a_server_without_an_ed25519_host_key_is_warned() {
    let report = evaluate(&modern(&["curve25519-sha256"], &["rsa-sha2-512"]));
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::Ed25519Missing)
        .unwrap();
    assert_eq!(finding.severity, Severity::Warning);
}

#[test]
fn both_directions_are_rated_once_and_ignoring_case() {
    let mut snap = modern(&["curve25519-sha256"], &["ssh-ed25519"]);
    snap.encryption_s2c = list(&["AES256-GCM@openssh.com", "aes128-ctr"]);
    let report = evaluate(&snap);
    let ciphers: Vec<&str> = report
        .algorithms
        .iter()
        .filter(|a| a.category == Category::Encryption)
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(ciphers, ["aes256-gcm@openssh.com", "aes128-ctr"]);
}

#[test]
fn the_text_report_names_the_banner_the_grade_and_every_algorithm() {
    let report = evaluate(&modern(
        &["mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com"],
        &["ssh-ed25519"],
    ));
    let sentences = Sentences {
        finding: &finding_text,
        note: &note_text,
    };
    let text = format_text_report(&report, &labels(), &sentences, "\n");
    assert!(text.contains("Banner: SSH-2.0-OpenSSH_10.0\n"));
    assert!(text.contains("Grade: A+\n"));
    assert!(text.contains("ANSSI: PASS\n"));
    assert!(text.contains("  [Pass] finding ANSSI_COMPLIANT\n"));
    assert!(text.contains(
        "  [KeyExchange] mlkem768x25519-sha256 => PostQuantum (note PostQuantumHybrid)\n"
    ));
    assert!(text.contains(RECOMMENDED_SSHD_CONFIG));
}

#[test]
fn the_html_report_encodes_the_server_and_the_csv_neutralises_formulas() {
    let mut snap = modern(
        &["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        &["ssh-ed25519"],
    );
    snap.host = "=evil.host".to_owned();
    snap.server_banner = "SSH-2.0-<script>alert(1)</script>".to_owned();
    let report = evaluate(&snap);
    let sentences = Sentences {
        finding: &finding_text,
        note: &note_text,
    };
    let html = format_html_report(&report, &labels(), &sentences, "\n");
    assert!(!html.to_ascii_lowercase().contains("<script>"));
    assert!(html.contains("&lt;script&gt;"));
    assert!(html.contains("<html lang=\"fr\">"));
    let csv = format_csv_report(&report, &note_text, "\n");
    assert!(csv.starts_with(CSV_HEADER));
    assert!(csv.contains("\"'=evil.host\""));
    assert_eq!(csv.lines().count(), 1 + report.algorithms.len());
}

fn drop_in(
    kex: &[&str],
    host_keys: &[&str],
    c2s: &[&str],
    s2c: &[&str],
    mac_c2s: &[&str],
    mac_s2c: &[&str],
) -> Vec<String> {
    let mut snap = snapshot(
        "srv.corp",
        "SSH-2.0-OpenSSH_9.9",
        kex,
        host_keys,
        &[],
        &[],
        &["none"],
    );
    snap.encryption_c2s = list(c2s);
    snap.encryption_s2c = list(s2c);
    snap.mac_c2s = list(mac_c2s);
    snap.mac_s2c = list(mac_s2c);
    generate_hardening_drop_in(&evaluate(&snap))
        .lines()
        .map(str::to_owned)
        .collect()
}

fn directive<'a>(lines: &'a [String], keyword: &str) -> Option<&'a str> {
    let prefix = format!("{keyword} ");
    lines
        .iter()
        .find(|l| l.starts_with(&prefix))
        .map(String::as_str)
}

const GCM: &str = "aes256-gcm@openssh.com";
const ETM: &str = "hmac-sha2-512-etm@openssh.com";
const NO_HOST_KEY_COMMENT: &str =
    "# HostKeyAlgorithms not set: this server offers no Ed25519 or RSA SHA-2 host key algorithm";

fn basic_drop_in(host_keys: &[&str]) -> Vec<String> {
    drop_in(
        &["curve25519-sha256"],
        host_keys,
        &[GCM],
        &[GCM],
        &[ETM],
        &[ETM],
    )
}

#[test]
fn the_drop_in_is_named_00_and_explains_first_value_wins() {
    let lines = basic_drop_in(&["ssh-ed25519"]);
    assert_eq!(
        lines[0],
        "# /etc/ssh/sshd_config.d/00-heimdall-hardening.conf"
    );
    assert!(!lines.iter().any(|l| l.contains("99-heimdall")));
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("# sshd keeps the first value it obtains"))
    );
    assert!(lines.iter().any(|l| l == "# Requires /etc/ssh/sshd_config to Include sshd_config.d/*.conf before it sets these keywords (Debian, Ubuntu, RHEL 9 default)."));
    assert!(lines.iter().any(|l| l == "# KexAlgorithms, Ciphers and MACs list only the recommended algorithms this server offered when audited."));
    assert!(lines.iter().any(|l| l == "# HostKeyAlgorithms lists only the recommended host key algorithms this server offered when audited."));
    assert!(
        lines
            .iter()
            .any(|l| l.contains("sudo sshd -t -f /etc/ssh/sshd_config"))
    );
}

#[test]
fn the_drop_in_keeps_the_recommended_order_whatever_the_server_announces() {
    let lines = drop_in(
        &[
            "diffie-hellman-group18-sha512",
            "curve25519-sha256",
            "mlkem768x25519-sha256",
            "kex-strict-s-v00@openssh.com",
        ],
        &["ssh-ed25519"],
        &["aes128-ctr", "chacha20-poly1305@openssh.com"],
        &["aes128-ctr", "chacha20-poly1305@openssh.com"],
        &["umac-128-etm@openssh.com", ETM],
        &["umac-128-etm@openssh.com", ETM],
    );
    assert_eq!(
        directive(&lines, "KexAlgorithms"),
        Some("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group18-sha512")
    );
    assert_eq!(
        directive(&lines, "Ciphers"),
        Some("Ciphers chacha20-poly1305@openssh.com,aes128-ctr")
    );
    assert_eq!(
        directive(&lines, "MACs"),
        Some("MACs hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com")
    );
}

#[test]
fn an_empty_intersection_writes_a_comment_and_no_directive() {
    let lines = drop_in(
        &["diffie-hellman-group1-sha1"],
        &["ssh-rsa"],
        &["3des-cbc"],
        &["3des-cbc"],
        &["hmac-md5"],
        &["hmac-md5"],
    );
    for keyword in ["KexAlgorithms", "Ciphers", "MACs"] {
        assert!(!lines.iter().any(|l| l.starts_with(keyword)), "{keyword}");
        let comment = format!(
            "# {keyword} not set: none of the recommended algorithms is offered by this server"
        );
        assert!(lines.contains(&comment), "{keyword}");
    }
}

#[test]
fn the_drop_in_never_emits_pseudo_algorithms_or_unknown_names() {
    let lines = drop_in(
        &[
            "curve25519-sha256",
            "kex-strict-s-v00@openssh.com",
            "ext-info-s",
            "made-up-kex",
        ],
        &["ssh-ed25519"],
        &[GCM],
        &[GCM],
        &[ETM],
        &[ETM],
    );
    assert_eq!(
        directive(&lines, "KexAlgorithms"),
        Some("KexAlgorithms curve25519-sha256")
    );
    for hidden in ["kex-strict", "ext-info", "made-up-kex"] {
        assert!(!lines.iter().any(|l| l.contains(hidden)), "{hidden}");
    }
}

#[test]
fn the_drop_in_never_copies_a_hostile_algorithm_name() {
    let hostile = "aes256-ctr,evil\nPermitRootLogin yes";
    let lines = drop_in(
        &["curve25519-sha256"],
        &["ssh-ed25519"],
        &[hostile],
        &[hostile],
        &[ETM],
        &[ETM],
    );
    assert!(!lines.iter().any(|l| l.starts_with("PermitRootLogin")));
    assert!(!lines.iter().any(|l| l.contains("evil")));
    assert!(
        lines.contains(
            &"# Ciphers not set: none of the recommended algorithms is offered by this server"
                .to_owned()
        )
    );
}

#[test]
fn the_drop_in_matches_algorithm_names_case_sensitively() {
    let lines = drop_in(
        &["CURVE25519-SHA256"],
        &["ssh-ed25519"],
        &["AES256-GCM@openssh.com"],
        &["AES256-GCM@openssh.com"],
        &[ETM],
        &[ETM],
    );
    assert!(!lines.iter().any(|l| l.starts_with("KexAlgorithms")));
    assert!(!lines.iter().any(|l| l.starts_with("Ciphers")));
    assert!(!lines.iter().any(|l| l.contains("CURVE25519")));
}

#[test]
fn the_cipher_and_mac_lists_are_the_union_of_both_directions() {
    let lines = drop_in(
        &["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        &["ssh-ed25519"],
        &[GCM],
        &["chacha20-poly1305@openssh.com"],
        &[ETM],
        &["umac-128-etm@openssh.com"],
    );
    assert_eq!(
        directive(&lines, "Ciphers"),
        Some("Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com")
    );
    assert_eq!(
        directive(&lines, "MACs"),
        Some("MACs hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com")
    );
}

#[test]
fn the_pubkey_accepted_algorithms_cover_ecdsa_and_rsa_certificate_types_only() {
    let lines = basic_drop_in(&["ssh-ed25519"]);
    let line = directive(&lines, "PubkeyAcceptedAlgorithms").unwrap();
    let names: Vec<&str> = line["PubkeyAcceptedAlgorithms ".len()..]
        .split(',')
        .collect();
    for required in [
        "ssh-ed25519",
        "ssh-ed25519-cert-v01@openssh.com",
        "sk-ssh-ed25519@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "rsa-sha2-512",
        "rsa-sha2-256",
        "rsa-sha2-512-cert-v01@openssh.com",
        "rsa-sha2-256-cert-v01@openssh.com",
    ] {
        assert!(names.contains(&required), "{required}");
    }
    assert_eq!(names.len(), 16);
    assert!(!names.contains(&"ssh-rsa"));
}

#[test]
fn an_ecdsa_only_host_writes_no_host_key_directive() {
    let lines = basic_drop_in(&["ecdsa-sha2-nistp256"]);
    assert!(directive(&lines, "HostKeyAlgorithms").is_none());
    assert!(lines.contains(&NO_HOST_KEY_COMMENT.to_owned()));
}

#[test]
fn the_host_key_directive_lists_the_offered_recommended_names_in_order() {
    let lines = basic_drop_in(&["ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"]);
    assert_eq!(
        directive(&lines, "HostKeyAlgorithms"),
        Some("HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519")
    );
    let lines = basic_drop_in(&["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"]);
    assert_eq!(
        directive(&lines, "HostKeyAlgorithms"),
        Some("HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256")
    );
    let lines = basic_drop_in(&["ecdsa-sha2-nistp256", "ssh-ed25519", "rsa-sha2-512"]);
    assert_eq!(
        directive(&lines, "HostKeyAlgorithms"),
        Some("HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512")
    );
    let mut every = DROP_IN_HOST_KEY_ORDER.to_vec();
    every.reverse();
    let lines = basic_drop_in(&every);
    assert_eq!(
        directive(&lines, "HostKeyAlgorithms"),
        Some(format!("HostKeyAlgorithms {}", DROP_IN_HOST_KEY_ORDER.join(",")).as_str())
    );
}

#[test]
fn the_drop_in_never_copies_a_hostile_host_key_name() {
    let lines = basic_drop_in(&["ssh-ed25519,evil\nPermitRootLogin yes", "SSH-ED25519"]);
    assert!(directive(&lines, "HostKeyAlgorithms").is_none());
    assert!(!lines.iter().any(|l| l.starts_with("PermitRootLogin")));
    assert!(!lines.iter().any(|l| l.contains("evil")));
    assert!(!lines.iter().any(|l| l.contains("SSH-ED25519")));
    assert!(lines.contains(&NO_HOST_KEY_COMMENT.to_owned()));
}

#[test]
fn a_hostile_banner_or_host_cannot_start_a_directive() {
    let mut snap = modern(&["curve25519-sha256"], &["ssh-ed25519"]);
    snap.host = "srv.corp\r\nPermitRootLogin yes".to_owned();
    snap.server_banner = "SSH-2.0-OpenSSH_9.9\nInjected".to_owned();
    let drop_in = generate_hardening_drop_in(&evaluate(&snap));
    assert!(!drop_in.contains("\nPermitRootLogin yes"));
    assert!(!drop_in.contains("\nInjected"));
    assert!(drop_in.contains("\nKexAlgorithms curve25519-sha256\n"));
    assert!(!drop_in.contains("mlkem"));
}

#[test]
fn without_strict_kex_chacha_is_left_out_and_openssh_update_advised() {
    let all = ["chacha20-poly1305@openssh.com", GCM, "aes128-ctr"];
    let lines = drop_in(
        &["curve25519-sha256"],
        &["ssh-ed25519"],
        &all,
        &all,
        &[ETM],
        &[ETM],
    );
    assert_eq!(
        directive(&lines, "Ciphers"),
        Some("Ciphers aes256-gcm@openssh.com,aes128-ctr")
    );
    assert!(lines.iter().any(
        |l| l.starts_with("# chacha20-poly1305@openssh.com left out")
            && l.contains("CVE-2023-48795")
    ));
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("# Update OpenSSH to 9.6 or later"))
    );
}

#[test]
fn without_strict_kex_a_lone_chacha_writes_no_cipher_directive_and_no_update_advice() {
    let only = ["chacha20-poly1305@openssh.com"];
    let lines = drop_in(
        &["curve25519-sha256"],
        &["ssh-ed25519"],
        &only,
        &only,
        &[ETM],
        &[ETM],
    );
    assert!(directive(&lines, "Ciphers").is_none());
    assert!(
        lines.contains(
            &"# Ciphers not set: none of the recommended algorithms is offered by this server"
                .to_owned()
        )
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("# chacha20-poly1305@openssh.com left out"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("only recommended cipher this server offers"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("First make the server offer another cipher")
                && l.contains("enable strict KEX"))
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("# Update OpenSSH to 9.6 or later"))
    );
}

#[test]
fn without_strict_kex_and_without_chacha_there_is_no_terrapin_comment() {
    let lines = basic_drop_in(&["ssh-ed25519"]);
    assert_eq!(
        directive(&lines, "Ciphers"),
        Some("Ciphers aes256-gcm@openssh.com")
    );
    assert!(!lines.iter().any(|l| l.contains("CVE-2023-48795")));
}

#[test]
fn applying_the_proposed_ciphers_and_macs_clears_the_terrapin_warning() {
    let ciphers = ["chacha20-poly1305@openssh.com", GCM, "aes128-cbc"];
    let macs = [ETM, "hmac-sha1"];
    let lines = drop_in(
        &["curve25519-sha256"],
        &["ssh-ed25519"],
        &ciphers,
        &ciphers,
        &macs,
        &macs,
    );
    let proposed_ciphers: Vec<&str> = directive(&lines, "Ciphers").unwrap()["Ciphers ".len()..]
        .split(',')
        .collect();
    let proposed_macs: Vec<&str> = directive(&lines, "MACs").unwrap()["MACs ".len()..]
        .split(',')
        .collect();
    let hardened = snapshot(
        "srv.corp",
        "SSH-2.0-OpenSSH_9.3",
        &["curve25519-sha256"],
        &["ssh-ed25519"],
        &proposed_ciphers,
        &proposed_macs,
        &["none"],
    );
    assert!(!has_finding(&evaluate(&hardened), "TERRAPIN_EXPOSED"));
}

#[test]
fn the_pubkey_directive_is_preceded_by_its_openssh_version_comment() {
    let lines = basic_drop_in(&["ssh-ed25519"]);
    let at = lines
        .iter()
        .position(|l| l.starts_with("PubkeyAcceptedAlgorithms "))
        .expect("directive");
    assert!(at > 0);
    assert!(lines[at - 1].starts_with('#') && lines[at - 1].contains("OpenSSH 8.5"));
}
