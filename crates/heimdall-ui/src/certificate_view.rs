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

//! What is said of an SSH user certificate: the chip under the certificate field of the
//! profile form and of the gateway dialog, and the sentences of the status bar notice and of
//! a refused sign-in. All of them are worded from the same findings.

use std::time::{Duration, UNIX_EPOCH};

use heimdall_app::certificate_notice::{
    CertificateChip, CertificateFinding, CertificateNote, status_finding,
};
use heimdall_app::server_text;
use heimdall_ssh::{CertificateFileProblem, CertificateInspection};
use iced::Element;
use iced::widget::{column, text};

use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// What separates the sentences of one notice: each ends with its own full stop.
const NOTE_SEPARATOR: &str = " ";

/// The end of a certificate's validity that means it has none, as OpenSSH writes forever.
const NO_END: u64 = u64::MAX;

/// How a line of the chip reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateTone {
    /// The certificate will be offered and is in order.
    Ok,
    /// It will be offered, with something to know.
    Warn,
    /// It will not be offered, or cannot be read.
    Error,
}

/// `seconds` since the Unix epoch as a UTC date and time.
fn date_text(seconds: u64) -> String {
    let at = UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap_or(UNIX_EPOCH);
    fl!(
        "ui-ssh-certificate-date",
        date = crate::files_view::modified_text(at)
    )
}

/// The sentence of one finding.
#[must_use]
pub fn finding_text(finding: &CertificateFinding) -> String {
    match finding {
        CertificateFinding::ExpiringSoon { days } => {
            fl!(
                "ui-ssh-certificate-expiring-soon",
                days = usize::try_from(*days).unwrap_or(usize::MAX)
            )
        }
        CertificateFinding::Expired { valid_before } => {
            fl!(
                "ui-ssh-certificate-expired",
                date = date_text(*valid_before)
            )
        }
        CertificateFinding::NotYetValid { valid_after } => fl!(
            "ui-ssh-certificate-not-yet-valid",
            date = date_text(*valid_after)
        ),
        CertificateFinding::KeyMismatch => fl!("ui-ssh-certificate-key-mismatch"),
        CertificateFinding::HostCertificate => fl!("ui-ssh-certificate-host"),
        CertificateFinding::PrincipalHint { user } => {
            fl!("ui-ssh-certificate-principal", user = server_text(user))
        }
    }
}

/// The sentence of one note: a gateway's led by its name.
#[must_use]
pub fn note_text(note: &CertificateNote) -> String {
    let said = finding_text(&note.finding);
    match &note.gateway {
        Some(gateway) => fl!(
            "ui-ssh-certificate-gateway",
            gateway = server_text(gateway),
            text = said
        ),
        None => said,
    }
}

/// The sentences of `notes`, one after the other.
#[must_use]
pub fn notes_text(notes: &[CertificateNote]) -> String {
    notes
        .iter()
        .map(note_text)
        .collect::<Vec<_>>()
        .join(NOTE_SEPARATOR)
}

fn problem_text(problem: CertificateFileProblem) -> String {
    match problem {
        CertificateFileProblem::NotAbsolute => fl!("ui-ssh-certificate-file-not-absolute"),
        CertificateFileProblem::NotFound => fl!("ui-ssh-certificate-file-not-found"),
        CertificateFileProblem::NotRegularFile => fl!("ui-ssh-certificate-file-not-regular-file"),
        CertificateFileProblem::Unreadable => fl!("ui-ssh-certificate-file-unreadable"),
        CertificateFileProblem::TooLarge => fl!("ui-ssh-certificate-file-too-large"),
        CertificateFileProblem::NotACertificate => {
            fl!("ui-ssh-certificate-file-not-a-certificate")
        }
        CertificateFileProblem::KeyMismatch => fl!("ui-ssh-certificate-file-key-mismatch"),
    }
}

/// How a finding reads on the chip.
fn tone_of(finding: &CertificateFinding) -> CertificateTone {
    match finding {
        CertificateFinding::ExpiringSoon { .. } | CertificateFinding::PrincipalHint { .. } => {
            CertificateTone::Warn
        }
        CertificateFinding::Expired { .. }
        | CertificateFinding::NotYetValid { .. }
        | CertificateFinding::KeyMismatch
        | CertificateFinding::HostCertificate => CertificateTone::Error,
    }
}

/// What the chip says of `chip`, line by line: every state of the certificate, the
/// principals it does not name among them.
#[must_use]
pub fn said(chip: &CertificateChip) -> Vec<(String, CertificateTone)> {
    let Some(inspection) = &chip.inspection else {
        return Vec::new();
    };
    let (assessment, valid_after, valid_before) = match inspection {
        CertificateInspection::Unreadable(problem) => {
            return vec![(problem_text(*problem), CertificateTone::Error)];
        }
        CertificateInspection::Found {
            assessment,
            valid_after,
            valid_before,
        } => (assessment, *valid_after, *valid_before),
    };
    let mut lines = Vec::new();
    match status_finding(assessment.status, valid_after, valid_before) {
        Some(finding) => lines.push((finding_text(&finding), tone_of(&finding))),
        None if valid_before == NO_END => {
            lines.push((fl!("ui-ssh-certificate-no-expiry"), CertificateTone::Ok));
        }
        None => lines.push((
            fl!("ui-ssh-certificate-valid", date = date_text(valid_before)),
            CertificateTone::Ok,
        )),
    }
    if assessment.principal_hint
        && assessment.is_offerable()
        && let Some(user) = &chip.user
    {
        let hint = CertificateFinding::PrincipalHint { user: user.clone() };
        lines.push((finding_text(&hint), tone_of(&hint)));
    }
    lines
}

/// The chip, when there is something to say.
#[must_use]
pub fn view(chip: &CertificateChip) -> Option<Element<'_, Message>> {
    let lines = said(chip);
    if lines.is_empty() {
        return None;
    }
    let mut shown = column![].spacing(spacing::XS);
    for (line, tone) in lines {
        let label = text(line).size(font_size::CAPTION);
        shown = shown.push(match tone {
            CertificateTone::Ok => label.style(styles::success_text),
            CertificateTone::Warn => label.style(styles::warning_text),
            CertificateTone::Error => label.style(styles::error_text),
        });
    }
    Some(shown.into())
}

#[cfg(test)]
mod tests {
    use heimdall_ssh::{CertificateAssessment, CertificateStatus};

    use super::*;

    fn chip(
        status: CertificateStatus,
        principal_hint: bool,
        window: (u64, u64),
        user: Option<&str>,
    ) -> CertificateChip {
        CertificateChip {
            inspection: Some(CertificateInspection::Found {
                assessment: CertificateAssessment {
                    status,
                    principal_hint,
                },
                valid_after: window.0,
                valid_before: window.1,
            }),
            user: user.map(str::to_owned),
        }
    }

    /// 2026-06-15 00:00:00 UTC.
    const JUNE_15: u64 = 1_781_481_600;
    const FOREVER: (u64, u64) = (0, NO_END);

    #[test]
    fn the_chip_says_each_state_with_its_tone() {
        let ended = (0, JUNE_15);
        let cases = [
            (
                "valid",
                chip(CertificateStatus::Valid, false, ended, None),
                "SSH user certificate valid until 2026-06-15 00:00 UTC.",
                CertificateTone::Ok,
            ),
            (
                "no expiry",
                chip(CertificateStatus::Valid, false, FOREVER, None),
                "SSH user certificate with no expiry.",
                CertificateTone::Ok,
            ),
            (
                "expiring soon",
                chip(CertificateStatus::ExpiringSoon(3), false, ended, None),
                "SSH user certificate expires in 3 days.",
                CertificateTone::Warn,
            ),
            (
                "expiring tomorrow",
                chip(CertificateStatus::ExpiringSoon(1), false, ended, None),
                "SSH user certificate expires in 1 day.",
                CertificateTone::Warn,
            ),
            (
                "expired",
                chip(CertificateStatus::Expired, false, ended, None),
                "SSH user certificate expired on 2026-06-15 00:00 UTC: it is not offered.",
                CertificateTone::Error,
            ),
            (
                "not yet valid",
                chip(
                    CertificateStatus::NotYetValid,
                    false,
                    (JUNE_15, NO_END),
                    None,
                ),
                "SSH user certificate is not valid before 2026-06-15 00:00 UTC: it is not offered.",
                CertificateTone::Error,
            ),
            (
                "another key",
                chip(CertificateStatus::KeyMismatch, false, ended, None),
                "SSH user certificate is for another key: it is not offered.",
                CertificateTone::Error,
            ),
            (
                "a host certificate",
                chip(CertificateStatus::NotUserCert, false, ended, None),
                "This SSH certificate is a host certificate: servers do not accept it to log a user in.",
                CertificateTone::Error,
            ),
            (
                "unreadable",
                CertificateChip {
                    inspection: Some(CertificateInspection::Unreadable(
                        CertificateFileProblem::NotFound,
                    )),
                    user: None,
                },
                "The certificate file was not found.",
                CertificateTone::Error,
            ),
        ];
        for (name, shown, text, tone) in cases {
            assert_eq!(said(&shown), vec![(text.to_owned(), tone)], "{name}");
        }
    }

    #[test]
    fn the_chip_names_the_account_the_certificate_does_not() {
        let shown = chip(CertificateStatus::Valid, true, (0, JUNE_15), Some("deploy"));
        let lines = said(&shown);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[1],
            (
                "SSH user certificate does not name the account deploy: the server may refuse it."
                    .to_owned(),
                CertificateTone::Warn
            )
        );
        let expired = chip(
            CertificateStatus::Expired,
            true,
            (0, JUNE_15),
            Some("deploy"),
        );
        assert_eq!(
            said(&expired).len(),
            1,
            "not offered: its principals do not matter"
        );
        assert!(
            said(&CertificateChip::default()).is_empty(),
            "nothing found, nothing said"
        );
    }

    #[test]
    fn a_gateways_note_is_led_by_its_name() {
        let note = CertificateNote {
            gateway: Some("bastion".to_owned()),
            finding: CertificateFinding::KeyMismatch,
        };
        assert_eq!(
            note_text(&note),
            "Gateway bastion: SSH user certificate is for another key: it is not offered."
        );
        let own = CertificateNote {
            gateway: None,
            finding: CertificateFinding::KeyMismatch,
        };
        assert_eq!(
            notes_text(&[own, note]),
            "SSH user certificate is for another key: it is not offered. Gateway bastion: SSH user certificate is for another key: it is not offered."
        );
    }
}
