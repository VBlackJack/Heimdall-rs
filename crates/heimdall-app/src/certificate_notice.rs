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

//! What is said of the SSH user certificates of a route: after a connection opened, a notice
//! of a certificate that is about to stop working or never worked; after a sign-in was
//! refused, the same findings and, for a certificate that is offered, the principals it does
//! not name.
//!
//! The policy is [`findings`], a pure function of what `heimdall_ssh` found in the file, so
//! that it is tested as a table. Nothing here logs or prints a path, a user name or a
//! principal: [`CertificateFinding`] shows only which finding it is when formatted.

use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use heimdall_core::profile::SshProfile;
use heimdall_ssh::{
    CERTIFICATE_EXPIRING_SOON_DAYS, CERTIFICATE_SECONDS_PER_DAY, CertificateInspection,
    CertificateStatus, inspect_certificate,
};

/// A certificate whose whole validity window is this long or shorter is a short-lived one
/// (an SSH CA that issues them for a session or an hour): it is always about to expire, so it
/// never warns of it.
const SHORT_LIVED_WINDOW_SECONDS: u64 =
    CERTIFICATE_EXPIRING_SOON_DAYS * CERTIFICATE_SECONDS_PER_DAY;

/// When a finding is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moment {
    /// A connection opened: only what the user can act on before it matters.
    Connected,
    /// A sign-in was refused: what may explain it too.
    Refused,
}

/// One thing found about a certificate.
#[derive(Clone, PartialEq, Eq)]
pub enum CertificateFinding {
    /// It stops being valid in this many days (a started day counts).
    ExpiringSoon {
        /// Days left.
        days: u64,
    },
    /// Its validity ended at this moment, seconds since the Unix epoch.
    Expired {
        /// The first second it was no longer valid.
        valid_before: u64,
    },
    /// Its validity starts at this moment, seconds since the Unix epoch.
    NotYetValid {
        /// The first second it is valid.
        valid_after: u64,
    },
    /// It certifies another key than the one the profile names.
    KeyMismatch,
    /// It is a host certificate, which no server accepts to log a user in.
    HostCertificate,
    /// None of its principals is this account: the server may refuse it.
    PrincipalHint {
        /// The account the profile signs in as.
        user: String,
    },
}

impl fmt::Debug for CertificateFinding {
    /// Which finding it is, and nothing of what it names.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ExpiringSoon { .. } => "ExpiringSoon",
            Self::Expired { .. } => "Expired",
            Self::NotYetValid { .. } => "NotYetValid",
            Self::KeyMismatch => "KeyMismatch",
            Self::HostCertificate => "HostCertificate",
            Self::PrincipalHint { .. } => "PrincipalHint",
        })
    }
}

/// A finding, and the gateway whose certificate it is about, `None` for the profile's own.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificateNote {
    /// The gateway's name; none for the destination.
    pub gateway: Option<String>,
    /// What was found.
    pub finding: CertificateFinding,
}

impl fmt::Debug for CertificateNote {
    /// Whether it is a gateway's and which finding it is, and nothing of what it names.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateNote")
            .field("gateway", &self.gateway.is_some())
            .field("finding", &self.finding)
            .finish()
    }
}

/// What a certificate's standing is, as a finding; none for a valid one with time left.
#[must_use]
pub fn status_finding(
    status: CertificateStatus,
    valid_after: u64,
    valid_before: u64,
) -> Option<CertificateFinding> {
    match status {
        CertificateStatus::Valid => None,
        CertificateStatus::ExpiringSoon(days) => Some(CertificateFinding::ExpiringSoon { days }),
        CertificateStatus::Expired => Some(CertificateFinding::Expired { valid_before }),
        CertificateStatus::NotYetValid => Some(CertificateFinding::NotYetValid { valid_after }),
        CertificateStatus::KeyMismatch => Some(CertificateFinding::KeyMismatch),
        CertificateStatus::NotUserCert => Some(CertificateFinding::HostCertificate),
    }
}

/// What is told about one certificate `inspection` found, for `user`, at `moment`.
///
/// - A certificate that cannot be read says nothing here: a connection stopped by it says
///   which file and why, and one that opened did not need it.
/// - A certificate about to expire is told, unless its whole window is a week or less.
/// - One that is expired, not yet valid, for another key or a host's is told: it is not
///   offered.
/// - The principals it does not name are told only after a refusal, and only for a
///   certificate that is offered: the server decides, and a CA often issues principals that
///   differ from the account.
#[must_use]
pub fn findings(
    inspection: &CertificateInspection,
    user: Option<&str>,
    moment: Moment,
) -> Vec<CertificateFinding> {
    let CertificateInspection::Found {
        assessment,
        valid_after,
        valid_before,
    } = inspection
    else {
        return Vec::new();
    };
    let mut found = Vec::new();
    // A certificate whose whole window is a week or less is always about to expire.
    let short_lived = valid_before.saturating_sub(*valid_after) <= SHORT_LIVED_WINDOW_SECONDS;
    match status_finding(assessment.status, *valid_after, *valid_before) {
        Some(CertificateFinding::ExpiringSoon { .. }) if short_lived => {}
        Some(finding) => found.push(finding),
        None => {}
    }
    if moment == Moment::Refused
        && assessment.principal_hint
        && assessment.is_offerable()
        && let Some(user) = user
    {
        found.push(CertificateFinding::PrincipalHint {
            user: user.to_owned(),
        });
    }
    found
}

/// What the notes of one hop are, from what was found in its certificate.
#[must_use]
pub fn hop_notes(
    gateway: Option<&str>,
    inspection: Option<&CertificateInspection>,
    user: Option<&str>,
    moment: Moment,
) -> Vec<CertificateNote> {
    inspection
        .map(|inspection| findings(inspection, user, moment))
        .unwrap_or_default()
        .into_iter()
        .map(|finding| CertificateNote {
            gateway: gateway.map(str::to_owned),
            finding,
        })
        .collect()
}

/// What a hop of a route signs in with, as far as its certificate goes.
#[derive(Clone, PartialEq, Eq)]
pub struct HopCertificate {
    /// The gateway's name; none for the destination.
    gateway: Option<String>,
    /// The key file.
    key_path: Option<PathBuf>,
    /// The certificate file the hop names.
    certificate_path: Option<PathBuf>,
    /// The account.
    user: Option<String>,
}

impl fmt::Debug for HopCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HopCertificate")
    }
}

impl HopCertificate {
    fn of(profile: &SshProfile, gateway: bool) -> Self {
        Self {
            gateway: gateway.then(|| profile.name.clone()),
            key_path: profile.key_path.clone(),
            certificate_path: profile.certificate_path.clone(),
            user: profile.username.clone().filter(|user| !user.is_empty()),
        }
    }

    fn notes(&self, moment: Moment, now: u64) -> Vec<CertificateNote> {
        let inspection = inspect_certificate(
            self.key_path.as_deref(),
            self.certificate_path.as_deref(),
            self.user.as_deref(),
            now,
        );
        hop_notes(
            self.gateway.as_deref(),
            inspection.as_ref(),
            self.user.as_deref(),
            moment,
        )
    }
}

/// The hops of a connection: the gateways of `route`, nearest first, then `profile`.
#[must_use]
pub fn hops(route: &[SshProfile], profile: &SshProfile) -> Vec<HopCertificate> {
    route
        .iter()
        .map(|hop| HopCertificate::of(hop, true))
        .chain(std::iter::once(HopCertificate::of(profile, false)))
        .collect()
}

/// The hops of a tunnel: `before`, then `gateway` the tunnel ends at, every one a gateway.
#[must_use]
pub fn tunnel_hops(before: &[SshProfile], gateway: &SshProfile) -> Vec<HopCertificate> {
    before
        .iter()
        .chain(std::iter::once(gateway))
        .map(|hop| HopCertificate::of(hop, true))
        .collect()
}

/// Seconds since the Unix epoch; zero for a clock set before it.
#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// What is told of the certificates of `hops` at `moment`, their files read off the runtime's
/// threads: each hop's findings in route order.
pub async fn notes(hops: Vec<HopCertificate>, moment: Moment) -> Vec<CertificateNote> {
    tokio::task::spawn_blocking(move || {
        let now = unix_now();
        hops.iter().flat_map(|hop| hop.notes(moment, now)).collect()
    })
    .await
    .unwrap_or_default()
}

/// What the certificate a form would offer is, read off the runtime's threads.
pub async fn inspect_off_thread(
    key: PathBuf,
    certificate: Option<PathBuf>,
    user: Option<String>,
) -> Option<CertificateInspection> {
    tokio::task::spawn_blocking(move || {
        inspect_certificate(
            Some(&key),
            certificate.as_deref(),
            user.as_deref(),
            unix_now(),
        )
    })
    .await
    .ok()
    .flatten()
}

/// The hops whose certificates can explain a refusal: the gateways' when a gateway refused,
/// the destination's when the destination itself did.
#[must_use]
pub fn refusing_hops(hops: Vec<HopCertificate>, gateway_refused: bool) -> Vec<HopCertificate> {
    hops.into_iter()
        .filter(|hop| hop.gateway.is_some() == gateway_refused)
        .collect()
}

/// `error` with what is found of the certificates of the route when it is a refused sign-in;
/// any other error as it is.
pub(crate) async fn explain(
    error: crate::error::UiError,
    hops: Vec<HopCertificate>,
    gateway_refused: bool,
) -> crate::error::UiError {
    let hops = refusing_hops(hops, gateway_refused);
    match error {
        crate::error::UiError::AuthenticationFailed {
            tried, agent_keys, ..
        } => crate::error::UiError::AuthenticationFailed {
            tried,
            agent_keys,
            certificates: notes(hops, Moment::Refused).await,
        },
        other => other,
    }
}

/// What the profile form's chip, or the gateway dialog's, found: the certificate the form
/// would offer, judged for the account typed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CertificateChip {
    /// What was found; none when there is nothing to say (no key, a network path, no
    /// certificate beside the key).
    pub inspection: Option<CertificateInspection>,
    /// The account it was judged for.
    pub user: Option<String>,
}

impl fmt::Debug for CertificateChip {
    /// Whether something was found, and nothing of the account it was judged for.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateChip")
            .field("found", &self.inspection.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use heimdall_ssh::CertificateAssessment;

    use super::*;

    const DAY: u64 = CERTIFICATE_SECONDS_PER_DAY;

    fn found(
        status: CertificateStatus,
        principal_hint: bool,
        window: (u64, u64),
    ) -> CertificateInspection {
        CertificateInspection::Found {
            assessment: CertificateAssessment {
                status,
                principal_hint,
            },
            valid_after: window.0,
            valid_before: window.1,
        }
    }

    /// A window of `days` days.
    fn window(days: u64) -> (u64, u64) {
        (1_000, 1_000 + days * DAY)
    }

    type Case = (
        &'static str,
        CertificateInspection,
        Moment,
        Vec<CertificateFinding>,
    );

    fn check(cases: Vec<Case>) {
        for (name, inspection, moment, expected) in cases {
            assert_eq!(
                findings(&inspection, Some("ops"), moment),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn the_expiry_policy_table() {
        let long = window(90);
        let cases: Vec<Case> = vec![
            (
                "valid says nothing",
                found(CertificateStatus::Valid, false, long),
                Moment::Connected,
                vec![],
            ),
            (
                "expiring soon is told after a connection",
                found(CertificateStatus::ExpiringSoon(3), false, long),
                Moment::Connected,
                vec![CertificateFinding::ExpiringSoon { days: 3 }],
            ),
            (
                "expiring soon is told after a refusal too",
                found(CertificateStatus::ExpiringSoon(3), false, long),
                Moment::Refused,
                vec![CertificateFinding::ExpiringSoon { days: 3 }],
            ),
            (
                "a window of exactly a week is short-lived: not told",
                found(CertificateStatus::ExpiringSoon(3), false, window(7)),
                Moment::Connected,
                vec![],
            ),
            (
                "a window a second over a week is told",
                found(
                    CertificateStatus::ExpiringSoon(3),
                    false,
                    (1_000, 1_000 + 7 * DAY + 1),
                ),
                Moment::Connected,
                vec![CertificateFinding::ExpiringSoon { days: 3 }],
            ),
            (
                "a certificate of an hour is not told expiring",
                found(CertificateStatus::ExpiringSoon(1), false, (1_000, 4_600)),
                Moment::Refused,
                vec![],
            ),
        ];
        check(cases);
    }

    #[test]
    fn the_standing_and_principal_policy_table() {
        let long = window(90);
        let cases: Vec<Case> = vec![
            (
                "expired",
                found(CertificateStatus::Expired, false, long),
                Moment::Connected,
                vec![CertificateFinding::Expired {
                    valid_before: long.1,
                }],
            ),
            (
                "not yet valid",
                found(CertificateStatus::NotYetValid, false, long),
                Moment::Connected,
                vec![CertificateFinding::NotYetValid {
                    valid_after: long.0,
                }],
            ),
            (
                "another key",
                found(CertificateStatus::KeyMismatch, false, long),
                Moment::Connected,
                vec![CertificateFinding::KeyMismatch],
            ),
            (
                "a host certificate",
                found(CertificateStatus::NotUserCert, false, long),
                Moment::Connected,
                vec![CertificateFinding::HostCertificate],
            ),
            (
                "principals not named: never told after a connection",
                found(CertificateStatus::Valid, true, long),
                Moment::Connected,
                vec![],
            ),
            (
                "principals not named: told after a refusal",
                found(CertificateStatus::Valid, true, long),
                Moment::Refused,
                vec![CertificateFinding::PrincipalHint {
                    user: "ops".to_owned(),
                }],
            ),
            (
                "expiring and not naming the account: both, after a refusal",
                found(CertificateStatus::ExpiringSoon(2), true, long),
                Moment::Refused,
                vec![
                    CertificateFinding::ExpiringSoon { days: 2 },
                    CertificateFinding::PrincipalHint {
                        user: "ops".to_owned(),
                    },
                ],
            ),
            (
                "an expired certificate is not offered: its principals are not the matter",
                found(CertificateStatus::Expired, true, long),
                Moment::Refused,
                vec![CertificateFinding::Expired {
                    valid_before: long.1,
                }],
            ),
            (
                "a file that cannot be read is the refusal's own to say",
                CertificateInspection::Unreadable(heimdall_ssh::CertificateFileProblem::NotFound),
                Moment::Refused,
                vec![],
            ),
        ];
        check(cases);
    }

    #[test]
    fn a_refusal_is_explained_by_the_hops_that_could_have_refused() {
        let hop = |gateway: Option<&str>| HopCertificate {
            gateway: gateway.map(str::to_owned),
            key_path: None,
            certificate_path: None,
            user: None,
        };
        let route = vec![hop(Some("a")), hop(Some("b")), hop(None)];
        let named =
            |hops: Vec<HopCertificate>| hops.into_iter().map(|hop| hop.gateway).collect::<Vec<_>>();
        assert_eq!(
            named(refusing_hops(route.clone(), true)),
            vec![Some("a".to_owned()), Some("b".to_owned())]
        );
        assert_eq!(named(refusing_hops(route, false)), vec![None]);
    }

    #[test]
    fn no_account_means_no_principal_hint() {
        let inspection = found(CertificateStatus::Valid, true, window(90));
        assert_eq!(findings(&inspection, None, Moment::Refused), vec![]);
    }

    #[test]
    fn a_gateways_findings_carry_its_name_and_the_destinations_do_not() {
        let inspection = found(CertificateStatus::KeyMismatch, false, window(90));
        let gateway = hop_notes(Some("bastion"), Some(&inspection), None, Moment::Connected);
        assert_eq!(
            gateway,
            vec![CertificateNote {
                gateway: Some("bastion".to_owned()),
                finding: CertificateFinding::KeyMismatch,
            }]
        );
        let own = hop_notes(None, Some(&inspection), None, Moment::Connected);
        assert_eq!(own[0].gateway, None);
        assert!(hop_notes(Some("bastion"), None, None, Moment::Refused).is_empty());
    }

    #[test]
    fn a_hop_without_a_key_or_a_certificate_says_nothing_and_formatting_names_nothing() {
        let hop = HopCertificate {
            gateway: Some("secret-gateway".to_owned()),
            key_path: None,
            certificate_path: Some(PathBuf::from("/home/secret-user/id-cert.pub")),
            user: Some("secret-user".to_owned()),
        };
        assert!(hop.notes(Moment::Refused, 0).is_empty());
        let note = CertificateNote {
            gateway: Some("secret-gateway".to_owned()),
            finding: CertificateFinding::PrincipalHint {
                user: "secret-user".to_owned(),
            },
        };
        let shown = format!("{note:?} {hop:?}");
        assert!(!shown.contains("secret"), "{shown}");
    }

    #[test]
    fn the_route_comes_first_and_only_gateways_are_named() {
        let profile = |name: &str| {
            crate::profile_draft::ProfileDraft {
                name: name.to_owned(),
                host: "h.lab".to_owned(),
                ..crate::profile_draft::ProfileDraft::default()
            }
            .to_profile(heimdall_core::profile::ProfileId::new(name))
            .expect("valid")
        };
        let mut gateway = profile("bastion");
        gateway.key_path = Some(PathBuf::from("/k/gw"));
        let mut target = profile("web");
        target.username = Some("ops".to_owned());
        let listed = hops(&[gateway], &target);
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].gateway.as_deref(), Some("bastion"));
        assert_eq!(listed[1].gateway, None);
        assert_eq!(listed[1].user.as_deref(), Some("ops"));
    }
}
