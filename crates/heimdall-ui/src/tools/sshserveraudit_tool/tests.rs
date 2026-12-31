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

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|n| (*n).to_owned()).collect()
}

/// What a hostile server could announce: escapes and control bytes in the banner and a name.
fn hostile_probe() -> kex_probe::KexInitSnapshot {
    kex_probe::KexInitSnapshot {
        host: "srv.corp".to_owned(),
        port: 22,
        server_banner: "SSH-2.0-evil\u{1b}]0;title\u{7}\r\nPermitRootLogin yes".to_owned(),
        key_exchange: names(&[
            "curve25519-sha256",
            "kex-strict-s-v00@openssh.com",
            "x\u{1b}[2Jy",
        ]),
        host_keys: names(&["ssh-ed25519"]),
        encryption_c2s: names(&["aes256-gcm@openssh.com"]),
        encryption_s2c: names(&["aes256-gcm@openssh.com"]),
        mac_c2s: names(&["hmac-sha2-512-etm@openssh.com"]),
        mac_s2c: names(&["hmac-sha2-512-etm@openssh.com"]),
        compression_c2s: names(&["none"]),
        compression_s2c: names(&["none"]),
    }
}

fn pane_with_report() -> SshServerAuditPane {
    let mut pane = SshServerAuditPane::default();
    pane.apply(SshServerAuditMessage::HostChanged("srv.corp".to_owned()));
    let Applied::Probe { run, .. } = pane.apply(SshServerAuditMessage::Audit) else {
        panic!("a probe to run");
    };
    let report = audit::evaluate(&to_audit_snapshot(hostile_probe()));
    pane.apply(SshServerAuditMessage::Finished(run, Ok(Box::new(report))));
    pane
}

#[test]
fn the_banner_and_every_name_are_made_visible_before_they_are_graded() {
    let snapshot = to_audit_snapshot(hostile_probe());
    for shown in std::iter::once(&snapshot.server_banner).chain(&snapshot.key_exchange) {
        assert!(
            !shown.chars().any(char::is_control),
            "control character left in {shown:?}"
        );
    }
    assert!(snapshot.server_banner.contains("\\u{001B}"));
    assert!(snapshot.server_banner.contains("\\u{000A}PermitRootLogin"));
    assert_eq!(snapshot.host, "srv.corp");
}

#[test]
fn nothing_the_server_sent_reaches_a_copy_or_a_file_raw() {
    let mut pane = pane_with_report();
    let Applied::Copy(slot, report) = pane.apply(SshServerAuditMessage::CopyReport) else {
        panic!("a report to copy");
    };
    assert_eq!(slot, CopySlot::SshServerAuditReport);
    let Applied::Copy(_, drop_in) = pane.apply(SshServerAuditMessage::CopyDropIn) else {
        panic!("a drop-in to copy");
    };
    let Applied::Save(html) = pane.apply(SshServerAuditMessage::ExportHtml) else {
        panic!("a file to save");
    };
    let Applied::Save(csv) = pane.apply(SshServerAuditMessage::ExportCsv) else {
        panic!("a file to save");
    };
    for text in [&report, &drop_in, html.content(), csv.content()] {
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{7}'),
            "an escape reached an export"
        );
    }
    assert!(!drop_in.contains("\nPermitRootLogin"));
    assert_eq!(html.slot(), CopySlot::SshServerAuditHtml);
    assert_eq!(csv.slot(), CopySlot::SshServerAuditCsv);
    assert!(html.suggested_name().starts_with("ssh-audit_srv.corp_"));
    assert!(csv.suggested_name().ends_with(".csv"));
}

#[test]
fn the_target_is_checked_as_the_other_network_tools_check_it() {
    let mut pane = SshServerAuditPane::default();
    assert_eq!(pane.port, "22", "the C# default port");
    assert!(matches!(
        pane.apply(SshServerAuditMessage::Audit),
        Applied::None
    ));
    assert!(pane.error.is_some(), "an empty host is refused");
    pane.apply(SshServerAuditMessage::HostChanged("bad host".to_owned()));
    assert!(matches!(
        pane.apply(SshServerAuditMessage::Audit),
        Applied::None
    ));
    pane.apply(SshServerAuditMessage::HostChanged(
        "-oProxyCommand=x".to_owned(),
    ));
    assert!(matches!(
        pane.apply(SshServerAuditMessage::Audit),
        Applied::None
    ));
    pane.apply(SshServerAuditMessage::HostChanged("[::1]".to_owned()));
    for port in ["0", "65536", "22a", ""] {
        pane.apply(SshServerAuditMessage::PortChanged(port.to_owned()));
        assert!(
            matches!(pane.apply(SshServerAuditMessage::Audit), Applied::None),
            "{port}"
        );
        assert!(!pane.auditing);
    }
    pane.apply(SshServerAuditMessage::PortChanged(" 2222 ".to_owned()));
    let Applied::Probe { host, port, .. } = pane.apply(SshServerAuditMessage::Audit) else {
        panic!("a probe to run");
    };
    assert_eq!((host.as_str(), port), ("::1", 2222));
    assert!(pane.auditing);
    assert!(
        matches!(pane.apply(SshServerAuditMessage::Audit), Applied::None),
        "no second run while one goes on"
    );
}

#[test]
fn a_cancelled_or_stale_run_is_ignored() {
    let mut pane = SshServerAuditPane::default();
    pane.apply(SshServerAuditMessage::HostChanged("srv.corp".to_owned()));
    let Applied::Probe { run: first, .. } = pane.apply(SshServerAuditMessage::Audit) else {
        panic!("a probe to run");
    };
    pane.apply(SshServerAuditMessage::Cancel);
    assert!(!pane.auditing);
    let report = audit::evaluate(&to_audit_snapshot(hostile_probe()));
    pane.apply(SshServerAuditMessage::Finished(
        first,
        Ok(Box::new(report.clone())),
    ));
    assert!(pane.report.is_none(), "the answer of a cancelled run");
    let Applied::Probe { run: second, .. } = pane.apply(SshServerAuditMessage::Audit) else {
        panic!("a probe to run");
    };
    assert_ne!(first, second);
    pane.apply(SshServerAuditMessage::Finished(first, Ok(Box::new(report))));
    assert!(pane.report.is_none(), "the old run answered late");
    assert!(pane.auditing);
}

#[test]
fn a_failure_is_said_by_its_kind_and_never_by_the_error_text() {
    assert_eq!(
        ProbeFailure::from(ProbeError::TimedOut),
        ProbeFailure::Timeout
    );
    assert_eq!(
        ProbeFailure::from(ProbeError::Connect),
        ProbeFailure::Connect
    );
    for other in [
        ProbeError::NoBanner,
        ProbeError::ClosedBeforeBanner,
        ProbeError::Truncated,
        ProbeError::Io,
    ] {
        assert_eq!(ProbeFailure::from(other), ProbeFailure::Failed);
    }
    let mut pane = SshServerAuditPane::default();
    pane.apply(SshServerAuditMessage::HostChanged("srv.corp".to_owned()));
    let Applied::Probe { run, .. } = pane.apply(SshServerAuditMessage::Audit) else {
        panic!("a probe to run");
    };
    pane.apply(SshServerAuditMessage::Finished(
        run,
        Err(ProbeFailure::Timeout),
    ));
    assert_eq!(
        pane.error.as_ref().map(LocalizedText::text),
        Some(ProbeFailure::Timeout.text())
    );
    assert!(pane.report.is_none());
    assert!(!pane.auditing);
}

#[test]
fn nothing_to_copy_or_save_before_a_report() {
    let mut pane = SshServerAuditPane::default();
    for message in [
        SshServerAuditMessage::CopyReport,
        SshServerAuditMessage::CopyDropIn,
        SshServerAuditMessage::ExportHtml,
        SshServerAuditMessage::ExportCsv,
    ] {
        assert!(matches!(pane.apply(message), Applied::None));
    }
}

#[test]
fn every_finding_note_category_and_rating_has_its_sentence() {
    let report = audit::evaluate(&to_audit_snapshot(hostile_probe()));
    let kinds = [
        FindingKind::Ssh1Protocol,
        FindingKind::PostQuantumSupported,
        FindingKind::PostQuantumMissing,
        FindingKind::StrictKexSupported,
        FindingKind::TerrapinExposed,
        FindingKind::UnknownAlgorithms(1),
        FindingKind::UnknownAlgorithms(2),
        FindingKind::Ed25519HostKey,
        FindingKind::Ed25519Missing,
        FindingKind::InsecureAlgorithms(3),
        FindingKind::WeakAlgorithms(1),
        FindingKind::AnssiCompliant,
    ];
    for kind in kinds {
        let sentence = finding_text(&Finding {
            severity: Severity::Info,
            kind,
        });
        assert!(!sentence.is_empty(), "{kind:?}");
        assert!(!sentence.starts_with("ui-tool-"), "{kind:?}: {sentence}");
    }
    assert!(
        finding_text(&Finding {
            severity: Severity::Info,
            kind: FindingKind::UnknownAlgorithms(2),
        })
        .contains('2')
    );
    for note in [
        AlgorithmNote::PostQuantumHybrid,
        AlgorithmNote::Sha1OrSmallDh,
        AlgorithmNote::Dh2048,
        AlgorithmNote::LegacyHostKey,
        AlgorithmNote::BrokenCipher,
        AlgorithmNote::CbcDeprecated,
        AlgorithmNote::NonEtmMac,
        AlgorithmNote::WeakMac,
        AlgorithmNote::PreAuthZlib,
        AlgorithmNote::Unknown,
    ] {
        assert!(!note_text(note).starts_with("ui-tool-"), "{note:?}");
    }
    for algorithm in &report.algorithms {
        assert!(!category_text(algorithm.category).starts_with("ui-tool-"));
        assert!(!rating_text(algorithm.rating).starts_with("ui-tool-"));
    }
    // The odd name of the hostile server is graded as unknown, not trusted.
    assert!(
        report
            .findings
            .iter()
            .any(|f| matches!(f.kind, FindingKind::UnknownAlgorithms(1)))
    );
}

#[test]
fn what_is_said_is_written_when_shown() {
    use super::super::localized_text::support::deferred;

    let mut pane = SshServerAuditPane::default();
    pane.start();
    assert!(deferred(pane.error.as_ref()), "no host");
}
