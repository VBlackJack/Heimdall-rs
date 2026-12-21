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

//! Whether the host certificate a server presents is to be trusted: an OpenSSH certificate
//! signed by a certification authority the user named for that server.
//!
//! # The invariant of this module
//!
//! The signature check, `Certificate::validate_at`, is handed **only the fingerprints of the
//! authorities whose patterns name this host and port, that are not revoked for it**. It is
//! never handed the authorities of other servers: a certificate from an authority trusted for
//! `*.lab` is worth nothing for `web.corp`, whatever principal it carries. Authorities of a key
//! type this client never negotiates never reach the rules at all (see `host_policy`).
//!
//! What `validate_at` does not check, this module does, each explicitly: the certificate's
//! type, its critical options, the algorithm of the authority's signature, its principals,
//! revocation, and that the key is of a family offered to the server.
//!
//! # What this does not cover
//!
//! - russh calls `check_server_key` on the first key exchange only: a server that presents
//!   another certificate when it rekeys is not looked at again.
//! - russh verifies the exchange signature, which a SHA-1 `ssh-rsa` exchange signature of an
//!   RSA host key would make weak; the certificate's own signature is not subject to that, see
//!   [`allowed_signature`].

use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::ssh_key::Certificate;
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::{Algorithm, HashAlg, PublicKey};

use crate::host_pattern::principal_matches;
use crate::host_policy::HostRules;

/// Why the certificate a server presented was not trusted, or why none was: data, which the
/// interface turns into a sentence. In every case but a revocation, the key the certificate
/// carries is judged as a key presented alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateProblem {
    /// An authority is named for this server and the server presented a key, not a
    /// certificate.
    NotPresented,
    /// The certificate is not signed by an authority named for this server.
    UnknownAuthority,
    /// It certifies a user, not a host.
    NotAHostCertificate,
    /// It carries critical options, which a host certificate has no use for and a client
    /// cannot honour.
    CriticalOptions,
    /// The authority signed it with an algorithm that is refused: `ssh-rsa` with SHA-1, or one
    /// this client does not know.
    WeakSignature,
    /// Its signature does not verify.
    BadSignature,
    /// Its validity has not begun.
    NotYetValid,
    /// Its validity has ended.
    Expired,
    /// It names no principal: OpenSSH refuses such a certificate, and so does this client.
    NoPrincipals,
    /// None of its principals names this server.
    PrincipalMismatch,
    /// Its key is of a family that was not offered to the server.
    KeyNotOffered,
}

/// What the certificate is worth.
#[derive(Debug)]
pub(crate) enum Appraisal {
    /// The key it carries, or the authority that signed it, is revoked: the connection ends.
    Revoked {
        /// SHA-256 fingerprint of the revoked key.
        fingerprint: String,
    },
    /// Trusted: the key it certifies is the server's.
    Trusted(Box<PublicKey>),
    /// Not trusted: the key it certifies is judged as a key presented alone.
    Unusable {
        /// Why not.
        problem: CertificateProblem,
        /// The key it certifies, authenticated by the key exchange all the same.
        subject: Box<PublicKey>,
    },
}

/// The current time, in seconds since 1970.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Judges `certificate`, presented by the server `host`, against `rules`, the rules of that
/// server and port only. `offered` are the algorithms the key exchange offered for
/// certificates; `now` is in seconds since 1970.
pub(crate) fn appraise(
    certificate: &Certificate,
    host: &str,
    rules: &HostRules,
    offered: &[Algorithm],
    now: u64,
) -> Appraisal {
    let subject = PublicKey::new(certificate.public_key().clone(), "");
    let unusable = |problem| Appraisal::Unusable {
        problem,
        subject: Box::new(subject.clone()),
    };

    // Revoked, the key it certifies or the authority that signed it: refused outright, before
    // anything else is looked at, and whoever signed it.
    let signer = certificate.signature_key().fingerprint(HashAlg::Sha256);
    for fingerprint in [subject.fingerprint(HashAlg::Sha256), signer.clone()] {
        if let Some(fingerprint) = rules.revoked_fingerprint(&fingerprint) {
            return Appraisal::Revoked { fingerprint };
        }
    }
    if !rules.authorities().contains(&signer) {
        return unusable(CertificateProblem::UnknownAuthority);
    }
    if !family_offered(&certificate.algorithm(), offered) {
        return unusable(CertificateProblem::KeyNotOffered);
    }
    if certificate.cert_type() != CertType::Host {
        return unusable(CertificateProblem::NotAHostCertificate);
    }
    if !certificate.critical_options().is_empty() {
        return unusable(CertificateProblem::CriticalOptions);
    }
    if !allowed_signature(&certificate.signature().algorithm()) {
        return unusable(CertificateProblem::WeakSignature);
    }
    let principals = certificate.valid_principals();
    if principals.is_empty() {
        return unusable(CertificateProblem::NoPrincipals);
    }
    if !principals
        .iter()
        .any(|principal| principal_matches(principal, host))
    {
        return unusable(CertificateProblem::PrincipalMismatch);
    }
    // The signature, the authority and the validity window, valid_after <= now < valid_before,
    // by the library; only the authorities of this server are handed to it.
    if certificate.validate_at(now, rules.authorities()).is_err() {
        return unusable(if now < certificate.valid_after() {
            CertificateProblem::NotYetValid
        } else if now >= certificate.valid_before() {
            CertificateProblem::Expired
        } else {
            CertificateProblem::BadSignature
        });
    }
    Appraisal::Trusted(Box::new(subject))
}

/// Whether the family of `key` is among those offered: every RSA algorithm is one family.
fn family_offered(key: &Algorithm, offered: &[Algorithm]) -> bool {
    offered.iter().any(|candidate| match (key, candidate) {
        (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
        (key, candidate) => key == candidate,
    })
}

/// The algorithms an authority may sign a certificate with: Ed25519, ECDSA, the security keys'
/// two, and RSA with SHA-256 or SHA-512. Never `ssh-rsa`, which is SHA-1 (OpenSSH refuses it
/// by default), and never DSA.
///
/// Read from the signature itself: every RSA key reports the same algorithm, whichever hash it
/// signed with.
fn allowed_signature(algorithm: &Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::Ed25519
            | Algorithm::Ecdsa { .. }
            | Algorithm::SkEd25519
            | Algorithm::SkEcdsaSha2NistP256
            | Algorithm::Rsa {
                hash: Some(HashAlg::Sha256 | HashAlg::Sha512),
            }
    )
}

#[cfg(test)]
mod tests {
    use russh::keys::PrivateKey;
    use russh::keys::signature::Signer;
    use russh::keys::ssh_key::certificate::Builder;
    use russh::keys::ssh_key::private::RsaKeypair;
    use russh::keys::ssh_key::public::{KeyData, RsaPublicKey};
    use russh::keys::ssh_key::{Signature, SigningKey};

    use super::*;
    use crate::host_policy::HostPolicy;

    const SUBJECT: &str = include_str!("../tests/fixtures/hostkeys/host-ed25519");
    const AUTHORITY: &str = include_str!("../tests/fixtures/hostkeys/host-ed25519-other");
    const ECDSA: &str = include_str!("../tests/fixtures/hostkeys/host-ecdsa");
    const RSA: &str = include_str!("../tests/fixtures/hostkeys/host-rsa-2048");

    /// The moment every verdict is taken, seconds since 1970.
    const NOW: u64 = 1_800_000_000;
    const HOUR: u64 = 3_600;
    const NONCE: [u8; 16] = [7; 16];
    const HOST: &str = "web.corp";

    fn private(text: &str) -> PrivateKey {
        PrivateKey::from_openssh(text).expect("fixture key")
    }

    fn key_text(key: &PublicKey) -> String {
        key.to_openssh()
            .expect("openssh")
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// What a certificate under test is like; the default is a good one.
    struct Template {
        cert_type: CertType,
        /// `None`: every principal valid, which is no principal at all on the wire.
        principals: Option<Vec<&'static str>>,
        critical_option: bool,
        valid_after: u64,
        valid_before: u64,
    }

    impl Default for Template {
        fn default() -> Self {
            Self {
                cert_type: CertType::Host,
                principals: Some(vec![HOST]),
                critical_option: false,
                valid_after: NOW - HOUR,
                valid_before: NOW + HOUR,
            }
        }
    }

    impl Template {
        fn sign(&self, subject: &PrivateKey, signer: &impl SigningKey) -> Certificate {
            let mut builder = Builder::new(
                NONCE,
                subject.public_key().key_data().clone(),
                self.valid_after,
                self.valid_before,
            )
            .expect("builder");
            builder.cert_type(self.cert_type).expect("type");
            builder.key_id("host-1").expect("key id");
            match &self.principals {
                Some(principals) => {
                    for principal in principals {
                        builder.valid_principal(*principal).expect("principal");
                    }
                }
                None => {
                    builder.all_principals_valid().expect("no principal");
                }
            }
            if self.critical_option {
                builder
                    .critical_option("force-command", "ls")
                    .expect("option");
            }
            builder.sign(signer).expect("signed")
        }
    }

    /// An RSA key signing with the hash it is told: ssh-key's own `PrivateKey` always picks
    /// SHA-512.
    struct RsaSigner<'a> {
        pair: &'a RsaKeypair,
        hash: Option<HashAlg>,
    }

    impl Signer<Signature> for RsaSigner<'_> {
        fn try_sign(&self, message: &[u8]) -> Result<Signature, russh::keys::signature::Error> {
            (self.pair, self.hash).try_sign(message)
        }
    }

    impl SigningKey for RsaSigner<'_> {
        fn public_key(&self) -> KeyData {
            KeyData::from(RsaPublicKey::from(self.pair))
        }
    }

    /// The rules of `HOST` on port 22 from the policy `text`.
    fn rules(text: &str) -> HostRules {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        std::fs::write(policy.path(), text).expect("written");
        policy.read().expect("read").for_host(HOST, 22)
    }

    fn authority_rules(authority: &PrivateKey) -> HostRules {
        rules(&format!(
            "@cert-authority *.corp {}\n",
            key_text(authority.public_key())
        ))
    }

    fn offered() -> Vec<Algorithm> {
        vec![
            Algorithm::Ed25519,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
        ]
    }

    fn appraise_now(certificate: &Certificate, rules: &HostRules) -> Appraisal {
        appraise(certificate, HOST, rules, &offered(), NOW)
    }

    /// The problem a certificate is refused for, and the key it falls back to.
    fn refused(appraisal: Appraisal) -> CertificateProblem {
        match appraisal {
            Appraisal::Unusable { problem, subject } => {
                assert_eq!(
                    subject.key_data(),
                    private(SUBJECT).public_key().key_data(),
                    "the key it certifies is the one judged alone"
                );
                problem
            }
            other => panic!("expected a certificate refused, got {other:?}"),
        }
    }

    #[test]
    fn a_certificate_from_the_authority_named_for_the_server_is_trusted() {
        let (subject, authority) = (private(SUBJECT), private(AUTHORITY));
        let certificate = Template::default().sign(&subject, &authority);
        let Appraisal::Trusted(key) = appraise_now(&certificate, &authority_rules(&authority))
        else {
            panic!("expected Trusted");
        };
        assert_eq!(key.key_data(), subject.public_key().key_data());
    }

    #[test]
    fn a_user_certificate_is_not_a_host_certificate() {
        let (subject, authority) = (private(SUBJECT), private(AUTHORITY));
        let certificate = Template {
            cert_type: CertType::User,
            ..Template::default()
        }
        .sign(&subject, &authority);
        assert_eq!(
            refused(appraise_now(&certificate, &authority_rules(&authority))),
            CertificateProblem::NotAHostCertificate
        );
    }

    #[test]
    fn a_certificate_with_critical_options_is_refused() {
        let (subject, authority) = (private(SUBJECT), private(AUTHORITY));
        let certificate = Template {
            critical_option: true,
            ..Template::default()
        }
        .sign(&subject, &authority);
        assert_eq!(
            refused(appraise_now(&certificate, &authority_rules(&authority))),
            CertificateProblem::CriticalOptions
        );
    }

    #[test]
    fn a_certificate_with_no_principal_is_refused_not_taken_for_a_wildcard() {
        let (subject, authority) = (private(SUBJECT), private(AUTHORITY));
        let certificate = Template {
            principals: None,
            ..Template::default()
        }
        .sign(&subject, &authority);
        assert!(certificate.valid_principals().is_empty());
        assert_eq!(
            refused(appraise_now(&certificate, &authority_rules(&authority))),
            CertificateProblem::NoPrincipals
        );
    }

    #[test]
    fn a_principal_must_name_the_server_and_may_be_a_wildcard() {
        let (subject, authority) = (private(SUBJECT), private(AUTHORITY));
        let rules = authority_rules(&authority);
        let other = Template {
            principals: Some(vec!["db.corp", "other.corp"]),
            ..Template::default()
        }
        .sign(&subject, &authority);
        assert_eq!(
            refused(appraise_now(&other, &rules)),
            CertificateProblem::PrincipalMismatch
        );
        for principal in ["*.corp", "w?b.corp", "*"] {
            let wildcard = Template {
                principals: Some(vec!["db.corp", principal]),
                ..Template::default()
            }
            .sign(&subject, &authority);
            assert!(
                matches!(appraise_now(&wildcard, &rules), Appraisal::Trusted(_)),
                "{principal}"
            );
        }
    }

    #[test]
    fn the_validity_starts_inclusive_and_ends_exclusive() {
        let (subject, authority) = (private(SUBJECT), private(AUTHORITY));
        let rules = authority_rules(&authority);
        let certificate = Template {
            valid_after: NOW,
            valid_before: NOW + HOUR,
            ..Template::default()
        }
        .sign(&subject, &authority);
        let at = |now| appraise(&certificate, HOST, &rules, &offered(), now);
        assert!(
            matches!(at(NOW), Appraisal::Trusted(_)),
            "now == valid_after"
        );
        assert!(matches!(at(NOW + HOUR - 1), Appraisal::Trusted(_)));
        assert_eq!(
            refused(at(NOW + HOUR)),
            CertificateProblem::Expired,
            "now == valid_before"
        );
        assert_eq!(refused(at(NOW - 1)), CertificateProblem::NotYetValid);
    }

    #[test]
    fn a_certificate_whose_signature_does_not_verify_is_refused() {
        let (subject, authority) = (private(SUBJECT), private(AUTHORITY));
        let certificate = Template::default().sign(&subject, &authority);
        let mut bytes = certificate.to_bytes().expect("bytes");
        let at = bytes
            .windows(6)
            .position(|window| window == b"host-1")
            .expect("the key identifier");
        bytes[at + 5] = b'2';
        let tampered = Certificate::from_bytes(&bytes).expect("still a certificate");
        assert_eq!(tampered.key_id(), "host-2");
        assert_eq!(
            refused(appraise_now(&tampered, &authority_rules(&authority))),
            CertificateProblem::BadSignature
        );
    }

    #[test]
    fn only_the_authorities_named_for_this_server_are_handed_to_the_signature_check() {
        // `web.corp` trusts authority A; authority B is trusted for `*.lab`. A certificate
        // from B that names `web.corp` is worth nothing there.
        let (subject, authority_a) = (private(SUBJECT), private(AUTHORITY));
        let authority_b = private(ECDSA);
        let rules = rules(&format!(
            "@cert-authority web.corp {}\n@cert-authority *.lab {}\n",
            key_text(authority_a.public_key()),
            key_text(authority_b.public_key())
        ));
        let from_b = Template::default().sign(&subject, &authority_b);
        assert_eq!(
            refused(appraise_now(&from_b, &rules)),
            CertificateProblem::UnknownAuthority
        );
        let from_a = Template::default().sign(&subject, &authority_a);
        assert!(matches!(
            appraise_now(&from_a, &rules),
            Appraisal::Trusted(_)
        ));
    }

    #[test]
    fn an_authority_of_no_server_named_signs_nothing() {
        let (subject, authority) = (private(SUBJECT), private(AUTHORITY));
        let certificate = Template::default().sign(&subject, &authority);
        assert_eq!(
            refused(appraise_now(&certificate, &HostRules::default())),
            CertificateProblem::UnknownAuthority
        );
    }

    #[test]
    fn an_ecdsa_authority_signs_and_an_rsa_one_with_sha2_but_never_sha1() {
        let subject = private(SUBJECT);
        let ecdsa = private(ECDSA);
        let certificate = Template::default().sign(&subject, &ecdsa);
        assert!(matches!(
            appraise_now(&certificate, &authority_rules(&ecdsa)),
            Appraisal::Trusted(_)
        ));

        let rsa = private(RSA);
        let pair = rsa.key_data().rsa().expect("an RSA key");
        let rules = authority_rules(&rsa);
        for hash in [Some(HashAlg::Sha512), Some(HashAlg::Sha256)] {
            let certificate = Template::default().sign(&subject, &RsaSigner { pair, hash });
            assert_eq!(
                certificate.signature().algorithm(),
                Algorithm::Rsa { hash },
                "the signature says its hash"
            );
            assert!(
                matches!(appraise_now(&certificate, &rules), Appraisal::Trusted(_)),
                "{hash:?}"
            );
        }
        let sha1 = Template::default().sign(&subject, &RsaSigner { pair, hash: None });
        assert_eq!(sha1.signature().algorithm(), Algorithm::Rsa { hash: None });
        assert!(
            sha1.validate_at(NOW, rules.authorities()).is_ok(),
            "the library verifies a SHA-1 signature: this client is what refuses it"
        );
        assert_eq!(
            refused(appraise_now(&sha1, &rules)),
            CertificateProblem::WeakSignature
        );
    }

    #[test]
    fn a_revoked_key_or_authority_ends_the_connection_whoever_signed() {
        let (subject, authority) = (private(SUBJECT), private(AUTHORITY));
        let other = private(ECDSA);
        let fingerprint = |key: &PrivateKey| key.public_key().fingerprint(HashAlg::Sha256);

        // The key it certifies is revoked.
        let rules_subject = rules(&format!(
            "@cert-authority *.corp {}\n@revoked *.corp {}\n",
            key_text(authority.public_key()),
            key_text(subject.public_key())
        ));
        let certificate = Template::default().sign(&subject, &authority);
        let Appraisal::Revoked {
            fingerprint: revoked,
        } = appraise_now(&certificate, &rules_subject)
        else {
            panic!("expected Revoked");
        };
        assert_eq!(revoked, fingerprint(&subject).to_string());

        // Its authority is revoked, and another one is trusted.
        let rules_authority = rules(&format!(
            "@cert-authority *.corp {}\n@revoked *.corp {}\n",
            key_text(other.public_key()),
            key_text(authority.public_key())
        ));
        assert!(matches!(
            appraise_now(&certificate, &rules_authority),
            Appraisal::Revoked { .. }
        ));

        // Its authority is revoked and trusted nowhere: still revoked, not merely unknown.
        let rules_unlisted = rules(&format!(
            "@revoked *.corp {}\n",
            key_text(authority.public_key())
        ));
        assert!(matches!(
            appraise_now(&certificate, &rules_unlisted),
            Appraisal::Revoked { .. }
        ));
    }

    #[test]
    fn a_key_of_a_family_not_offered_is_refused() {
        let (subject, authority) = (private(SUBJECT), private(AUTHORITY));
        let certificate = Template::default().sign(&subject, &authority);
        let rules = authority_rules(&authority);
        let ecdsa_only = [Algorithm::Ecdsa {
            curve: russh::keys::EcdsaCurve::NistP256,
        }];
        assert_eq!(
            refused(appraise(&certificate, HOST, &rules, &ecdsa_only, NOW)),
            CertificateProblem::KeyNotOffered
        );
        assert_eq!(
            refused(appraise(&certificate, HOST, &rules, &[], NOW)),
            CertificateProblem::KeyNotOffered,
            "nothing offered, nothing accepted"
        );
    }

    #[test]
    fn an_rsa_certificate_is_of_the_family_offered_whatever_its_hash() {
        let rsa = private(RSA);
        let authority = private(AUTHORITY);
        let certificate = Template::default().sign(&rsa, &authority);
        assert_eq!(certificate.algorithm(), Algorithm::Rsa { hash: None });
        let rules = authority_rules(&authority);
        for hash in [HashAlg::Sha512, HashAlg::Sha256] {
            let offered = [Algorithm::Rsa { hash: Some(hash) }];
            assert!(
                matches!(
                    appraise(&certificate, HOST, &rules, &offered, NOW),
                    Appraisal::Trusted(_)
                ),
                "{hash:?}"
            );
        }
    }
}
