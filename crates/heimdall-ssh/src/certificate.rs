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

//! OpenSSH user certificates: reading the one that sits next to a key file, judging whether
//! one is worth offering, and signing for one locally.
//!
//! Nothing here logs a path, a user, a principal, a key identifier, a serial number or an
//! error value: a certificate names people and the places they may log in.
//!
//! Every certificate is authenticated with
//! `Handle::authenticate_certificate_with`, never `authenticate_openssh_cert`: that one
//! announces `ssh-rsa-cert-v01` and signs with SHA-512, so it fails against a server that
//! refuses SHA-1 and does not offer SHA-512 for certificates.

use std::ffi::OsString;
use std::fs::File;
use std::future::{self, Future};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::agent::AgentIdentity;
use russh::keys::signature::Signer as _;
use russh::keys::ssh_encoding::Encode as _;
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::{Certificate, HashAlg, PrivateKey, PublicKey};
use russh::{AgentAuthError, Signer};
use thiserror::Error;

use crate::agent::Agent;

/// Most bytes read from a certificate file: a certificate with a long list of principals and
/// extensions stays well under it, and a file that is not one is not read to its end.
const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;

/// Appended to a key file's name to name the certificate OpenSSH looks for next to it.
const CERTIFICATE_SUFFIX: &str = "-cert.pub";

/// Seconds in a day.
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

/// A certificate with this many days left, or fewer, is reported as expiring soon.
const EXPIRING_SOON_DAYS: u64 = 7;

/// What a certificate is worth for logging in as a user with a given key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Within its validity window, with more than [`EXPIRING_SOON_DAYS`] days left or no end.
    Valid,
    /// Within its window, with this many days left (a started day counts), at most
    /// [`EXPIRING_SOON_DAYS`].
    ExpiringSoon(u64),
    /// Its validity window is over.
    Expired,
    /// Its validity window has not started.
    NotYetValid,
    /// It certifies another key than the one given.
    KeyMismatch,
    /// It is a host certificate: no server accepts it to log a user in.
    NotUserCert,
}

impl Status {
    /// Whether a server could accept the certificate: worth offering.
    #[must_use]
    pub fn is_offerable(self) -> bool {
        matches!(self, Self::Valid | Self::ExpiringSoon(_))
    }
}

/// What [`assess`] found: the certificate's standing, and whether the user is among its
/// principals. The two are independent, so a certificate that is about to expire and does not
/// name the user shows both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assessment {
    /// The certificate's standing.
    pub status: Status,
    /// None of its principals is the user: only a hint, since the server decides and a CA
    /// often issues certificates whose principals differ from the account's name. It is
    /// never a reason not to offer the certificate.
    pub principal_hint: bool,
}

impl Assessment {
    /// Whether a server could accept the certificate: worth offering.
    #[must_use]
    pub fn is_offerable(self) -> bool {
        self.status.is_offerable()
    }
}

/// Judges `cert` for logging in as `user` with `key`, at `now` (seconds since the Unix
/// epoch).
///
/// The window is OpenSSH's: valid from `valid_after` included to `valid_before` excluded,
/// `u64::MAX` as `valid_before` meaning no end. The signature and the CA are the server's to
/// check, as are the principals: an empty list is a certificate no server accepts, an
/// absent user only a hint.
#[must_use]
pub fn assess(cert: &Certificate, key: &PublicKey, user: &str, now: u64) -> Assessment {
    let principal_hint = !cert
        .valid_principals()
        .iter()
        .any(|principal| principal == user);
    let status = standing(cert, key, now);
    Assessment {
        status,
        principal_hint,
    }
}

fn standing(cert: &Certificate, key: &PublicKey, now: u64) -> Status {
    if cert.cert_type() != CertType::User {
        return Status::NotUserCert;
    }
    if cert.public_key() != key.key_data() {
        return Status::KeyMismatch;
    }
    if now < cert.valid_after() {
        return Status::NotYetValid;
    }
    if now >= cert.valid_before() {
        return Status::Expired;
    }
    let days_left = (cert.valid_before() - now).div_ceil(SECONDS_PER_DAY);
    if days_left <= EXPIRING_SOON_DAYS {
        Status::ExpiringSoon(days_left)
    } else {
        Status::Valid
    }
}

/// Seconds since the Unix epoch; zero for a clock set before it.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Whether an agent's certificate is worth offering without knowing which key the profile
/// names: a user certificate inside its window. Every server refuses any other.
pub(crate) fn offerable_from_agent(cert: &Certificate, user: &str, now: u64) -> bool {
    let subject = PublicKey::from(cert.public_key().clone());
    assess(cert, &subject, user, now).is_offerable()
}

/// Whether two certificates are the same on the wire: the comment of a file is not.
pub(crate) fn same(left: &Certificate, right: &Certificate) -> bool {
    matches!((left.to_bytes(), right.to_bytes()), (Ok(left), Ok(right)) if left == right)
}

/// The place OpenSSH looks for the certificate of `key_path`: `<key>-cert.pub`.
pub(crate) fn sibling(key_path: &Path) -> PathBuf {
    let mut name: OsString = key_path.as_os_str().to_owned();
    name.push(CERTIFICATE_SUFFIX);
    PathBuf::from(name)
}

/// Reads the certificate at `path`, or `None` when there is none, it is larger than
/// [`MAX_CERTIFICATE_BYTES`] or it is not a certificate: a file beside a key is a convenience
/// and never stops a connection.
pub(crate) fn load(path: &Path) -> Option<Certificate> {
    // A named pipe or a device would block the read: only a regular file is one.
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    let limit = u64::try_from(MAX_CERTIFICATE_BYTES).ok()?.checked_add(1)?;
    File::open(path)
        .ok()?
        .take(limit)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() > MAX_CERTIFICATE_BYTES {
        return None;
    }
    Certificate::from_openssh(text.trim()).ok()
}

/// Why a [`LocalSigner`] could not answer.
#[derive(Debug, Error)]
pub(crate) enum LocalSignError {
    /// The connection is gone.
    #[error("the connection is closed")]
    Send(#[from] russh::SendError),
    /// The key could not sign.
    #[error("the key could not sign")]
    Sign(#[from] russh::keys::ssh_key::Error),
}

/// Signs a certificate authentication with a private key held in memory.
pub(crate) struct LocalSigner {
    key: Arc<PrivateKey>,
}

impl LocalSigner {
    pub(crate) fn new(key: Arc<PrivateKey>) -> Self {
        Self { key }
    }

    /// `to_sign` followed by the signature as an SSH string: what an agent's answer looks
    /// like to russh, which sends everything after the part it asked to have signed.
    fn sign(
        &self,
        hash: Option<HashAlg>,
        mut to_sign: Vec<u8>,
    ) -> russh::keys::ssh_key::Result<Vec<u8>> {
        let signature = match self.key.key_data() {
            KeypairData::Rsa(pair) => (pair, hash).try_sign(&to_sign)?,
            _ => self.key.as_ref().try_sign(&to_sign)?,
        };
        let mut encoded = Vec::new();
        signature.encode(&mut encoded)?;
        encoded.encode(&mut to_sign)?;
        Ok(to_sign)
    }
}

impl Signer for LocalSigner {
    type Error = LocalSignError;

    fn auth_sign(
        &mut self,
        _key: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send {
        future::ready(self.sign(hash_alg, to_sign).map_err(LocalSignError::from))
    }
}

/// Signs a certificate authentication with the plain key an agent holds.
///
/// russh hands the signer the certificate as the identity, and an agent that holds only the
/// key (OpenSSH's, `KeePassXC`, `1Password`, Pageant) refuses to sign for it. OpenSSH's client
/// signs with the key's own identity, whatever it offers, and so does this.
pub(crate) struct AgentKeySigner<'a> {
    agent: &'a mut Agent,
    key: PublicKey,
}

impl<'a> AgentKeySigner<'a> {
    pub(crate) fn new(agent: &'a mut Agent, key: PublicKey) -> Self {
        Self { agent, key }
    }
}

impl Signer for AgentKeySigner<'_> {
    type Error = AgentAuthError;

    async fn auth_sign(
        &mut self,
        _identity: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        let identity = AgentIdentity::PublicKey {
            key: self.key.clone(),
            comment: String::new(),
        };
        Ok(self
            .agent
            .sign_request(&identity, hash_alg, to_sign)
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::{Certificate, PrivateKey, PublicKey};

    use super::{
        EXPIRING_SOON_DAYS, MAX_CERTIFICATE_BYTES, SECONDS_PER_DAY, Status, assess, load, sibling,
    };

    fn status_of(cert: &Certificate, key: &PublicKey, user: &str, now: u64) -> Status {
        assess(cert, key, user, now).status
    }

    const USER: &str = "alice";
    const NOW: u64 = 1_800_000_000;
    const NONCE: [u8; 16] = [7; 16];

    fn private(seed: u8) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
    }

    fn mint(
        subject: &PublicKey,
        cert_type: CertType,
        principals: &[&str],
        valid_after: u64,
        valid_before: u64,
    ) -> Certificate {
        let mut builder =
            Builder::new(NONCE, subject.key_data().clone(), valid_after, valid_before)
                .expect("builder");
        builder.cert_type(cert_type).expect("type");
        for principal in principals {
            builder.valid_principal(*principal).expect("principal");
        }
        builder.sign(&private(200)).expect("signed")
    }

    fn user_cert(valid_after: u64, valid_before: u64) -> (Certificate, PublicKey) {
        let subject = private(1).public_key().clone();
        (
            mint(&subject, CertType::User, &[USER], valid_after, valid_before),
            subject,
        )
    }

    #[test]
    fn a_certificate_is_valid_from_its_first_second_and_expired_from_its_last() {
        let (cert, key) = user_cert(NOW, NOW + 100 * SECONDS_PER_DAY);
        assert_eq!(status_of(&cert, &key, USER, NOW), Status::Valid);
        assert_eq!(status_of(&cert, &key, USER, NOW - 1), Status::NotYetValid);
        let (cert, key) = user_cert(NOW - 100, NOW);
        assert_eq!(
            status_of(&cert, &key, USER, NOW),
            Status::Expired,
            "valid_before is excluded"
        );
        assert_eq!(
            status_of(&cert, &key, USER, NOW - 1),
            Status::ExpiringSoon(1),
            "a started day counts"
        );
    }

    #[test]
    fn a_certificate_without_an_end_never_expires() {
        let (cert, key) = user_cert(0, u64::MAX);
        assert_eq!(status_of(&cert, &key, USER, NOW), Status::Valid);
    }

    #[test]
    fn the_days_left_are_reported_at_the_threshold_and_not_beyond() {
        let left = |days: u64| user_cert(0, NOW + days * SECONDS_PER_DAY);
        let (cert, key) = left(EXPIRING_SOON_DAYS);
        assert_eq!(
            status_of(&cert, &key, USER, NOW),
            Status::ExpiringSoon(EXPIRING_SOON_DAYS)
        );
        let (cert, key) = left(EXPIRING_SOON_DAYS + 1);
        assert_eq!(status_of(&cert, &key, USER, NOW), Status::Valid);
    }

    #[test]
    fn a_certificate_for_another_key_is_a_mismatch() {
        let (cert, _) = user_cert(0, u64::MAX);
        let other = private(2).public_key().clone();
        assert_eq!(status_of(&cert, &other, USER, NOW), Status::KeyMismatch);
    }

    #[test]
    fn a_host_certificate_is_not_a_user_certificate() {
        let subject = private(1).public_key().clone();
        let cert = mint(&subject, CertType::Host, &["host.example"], 0, u64::MAX);
        assert_eq!(status_of(&cert, &subject, USER, NOW), Status::NotUserCert);
    }

    #[test]
    fn a_principal_other_than_the_user_is_a_hint_that_does_not_hide_the_standing() {
        let subject = private(1).public_key().clone();
        let soon = NOW + SECONDS_PER_DAY;
        let cert = mint(&subject, CertType::User, &["bob"], 0, soon);
        let found = assess(&cert, &subject, USER, NOW);
        assert_eq!(found.status, Status::ExpiringSoon(1));
        assert!(found.principal_hint);
        assert!(found.is_offerable());
        let named = assess(&user_cert(0, soon).0, &subject, USER, NOW);
        assert!(!named.principal_hint);
        assert!(!Status::Expired.is_offerable());
        assert!(!Status::NotYetValid.is_offerable());
        assert!(!Status::KeyMismatch.is_offerable());
        assert!(!Status::NotUserCert.is_offerable());
    }

    #[test]
    fn the_certificate_beside_a_key_is_named_as_openssh_names_it() {
        assert_eq!(
            sibling(Path::new("/home/a/.ssh/id_ed25519")),
            Path::new("/home/a/.ssh/id_ed25519-cert.pub")
        );
        assert_eq!(sibling(Path::new("key.ppk")), Path::new("key.ppk-cert.pub"));
    }

    #[test]
    fn a_certificate_file_is_read_and_anything_else_is_not() {
        let dir = tempfile::tempdir().expect("dir");
        let (cert, _) = user_cert(0, u64::MAX);
        let good = dir.path().join("good-cert.pub");
        std::fs::write(&good, cert.to_openssh().expect("text")).expect("write");
        assert_eq!(load(&good), Some(cert.clone()));

        let garbage = dir.path().join("garbage-cert.pub");
        std::fs::write(&garbage, "not a certificate").expect("write");
        assert_eq!(load(&garbage), None);

        let huge = dir.path().join("huge-cert.pub");
        // A real certificate followed by blanks: only the size can refuse it.
        let padding = " ".repeat(MAX_CERTIFICATE_BYTES);
        std::fs::write(
            &huge,
            format!("{}{padding}", cert.to_openssh().expect("text")),
        )
        .expect("write");
        assert_eq!(load(&huge), None);

        assert_eq!(load(&dir.path().join("missing-cert.pub")), None);
    }
}
