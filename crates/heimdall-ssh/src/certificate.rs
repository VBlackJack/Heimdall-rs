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
use std::fmt;
use std::fs::File;
use std::future::{self, Future};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use heimdall_core::import::trust::is_network_or_device_path;

use russh::keys::agent::AgentIdentity;
use russh::keys::signature::Signer as _;
use russh::keys::ssh_encoding::Encode as _;
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::{Certificate, HashAlg, PrivateKey, PublicKey};
use russh::{AgentAuthError, Signer};
use thiserror::Error;

use crate::agent::Agent;
use crate::error::ConnectError;
use crate::key_file::KeyFile;

/// Most bytes read from a certificate file, as the C# reads at most: a certificate with a
/// long list of principals and extensions stays well under it, and a file that is not one
/// is not read to its end.
const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;

/// What a UTF-8 byte order mark looks like once decoded, which some editors put first.
const BYTE_ORDER_MARK: char = '\u{feff}';

/// Appended to a key file's name to name the certificate OpenSSH looks for next to it.
const CERTIFICATE_SUFFIX: &str = "-cert.pub";

/// Seconds in a day.
pub const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

/// A certificate with this many days left, or fewer, is reported as expiring soon.
pub const EXPIRING_SOON_DAYS: u64 = 7;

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

/// Why the file a certificate path names cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileProblem {
    /// The path is not absolute.
    NotAbsolute,
    /// There is nothing at the path.
    NotFound,
    /// The path names something that is not a regular file (a folder, a pipe, a device).
    NotRegularFile,
    /// The file could not be read.
    Unreadable,
    /// The file is larger than a certificate may be.
    TooLarge,
    /// The file is not an OpenSSH certificate.
    NotACertificate,
    /// The certificate certifies another key than the profile's.
    KeyMismatch,
}

impl fmt::Display for FileProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAbsolute => "the path is not absolute",
            Self::NotFound => "the file does not exist",
            Self::NotRegularFile => "the path is not a regular file",
            Self::Unreadable => "the file cannot be read",
            Self::TooLarge => "the file is too large",
            Self::NotACertificate => "the file is not an OpenSSH certificate",
            Self::KeyMismatch => "the certificate is for another key",
        })
    }
}

/// Reads the certificate at `path`.
///
/// # Errors
///
/// Why the file is not a certificate that can be used: [`FileProblem::NotFound`],
/// [`FileProblem::NotRegularFile`], [`FileProblem::Unreadable`], [`FileProblem::TooLarge`] or
/// [`FileProblem::NotACertificate`].
pub(crate) fn read(path: &Path) -> Result<Certificate, FileProblem> {
    let found = |error: &std::io::Error| match error.kind() {
        std::io::ErrorKind::NotFound => FileProblem::NotFound,
        _ => FileProblem::Unreadable,
    };
    let metadata = std::fs::metadata(path).map_err(|error| found(&error))?;
    // A named pipe or a device would block the read: only a regular file is one.
    if !metadata.is_file() {
        return Err(FileProblem::NotRegularFile);
    }
    let limit = u64::try_from(MAX_CERTIFICATE_BYTES)
        .ok()
        .and_then(|limit| limit.checked_add(1))
        .ok_or(FileProblem::TooLarge)?;
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|error| found(&error))?
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| FileProblem::Unreadable)?;
    if bytes.len() > MAX_CERTIFICATE_BYTES {
        return Err(FileProblem::TooLarge);
    }
    let text = String::from_utf8(bytes).map_err(|_| FileProblem::NotACertificate)?;
    let text = text.strip_prefix(BYTE_ORDER_MARK).unwrap_or(&text);
    Certificate::from_openssh(text.trim()).map_err(|_| FileProblem::NotACertificate)
}

/// Reads the certificate at `path`, or `None` when there is none, it is larger than
/// [`MAX_CERTIFICATE_BYTES`] or it is not a certificate: a file beside a key is a convenience
/// and never stops a connection.
pub(crate) fn load(path: &Path) -> Option<Certificate> {
    read(path).ok()
}

/// A certificate the profile names, read before anything is dialled.
#[derive(Debug, Clone)]
pub(crate) struct Explicit {
    /// Where it was read, for the error that names it.
    path: PathBuf,
    /// What it holds.
    cert: Certificate,
}

impl Explicit {
    /// The certificate.
    pub(crate) fn certificate(&self) -> &Certificate {
        &self.cert
    }

    /// Fails when the certificate certifies another key than `key`: the profile asked for
    /// this very file, so offering the key alone would hide the mistake.
    pub(crate) fn ensure_for(&self, key: &PublicKey) -> Result<(), ConnectError> {
        if self.cert.public_key() == key.key_data() {
            Ok(())
        } else {
            Err(self.refusal(FileProblem::KeyMismatch))
        }
    }

    fn refusal(&self, problem: FileProblem) -> ConnectError {
        ConnectError::CertificateFile {
            path: self.path.clone(),
            problem,
        }
    }
}

/// Reads, once and before dialling, the certificate a hop names, when it names a key too: a
/// certificate without a key is not used. `Ok(None)` when it names none.
///
/// # Errors
///
/// [`ConnectError::CertificateFile`] when the path is not absolute, the file cannot be read
/// or is not a user's certificate file, or it is for another key than the one whose public
/// part the key file shows without a passphrase.
pub(crate) fn preflight(
    key_path: Option<&Path>,
    certificate_path: Option<&Path>,
) -> Result<Option<Explicit>, ConnectError> {
    let (Some(key_path), Some(path)) = (key_path, certificate_path) else {
        return Ok(None);
    };
    let refused = |problem| ConnectError::CertificateFile {
        path: path.to_owned(),
        problem,
    };
    if !path.is_absolute() {
        return Err(refused(FileProblem::NotAbsolute));
    }
    let cert = read(path).map_err(refused)?;
    let explicit = Explicit {
        path: path.to_owned(),
        cert,
    };
    // An encrypted key without a public part is matched once it is decrypted.
    if let Some(public) = KeyFile::read(key_path)
        .ok()
        .and_then(|file| file.public_key().cloned())
    {
        explicit.ensure_for(&public)?;
    }
    Ok(Some(explicit))
}

/// What [`inspect`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inspection {
    /// The certificate the profile names cannot be used.
    Unreadable(FileProblem),
    /// A certificate was read.
    Found {
        /// Its standing for the user and the key.
        assessment: Assessment,
        /// First second it is valid, seconds since the Unix epoch.
        valid_after: u64,
        /// First second it is no longer valid, `u64::MAX` for no end.
        valid_before: u64,
    },
}

/// What to read for [`inspect`]: the key file, then the certificate file, `explicit` when the
/// profile named the latter.
#[derive(Debug, PartialEq, Eq)]
struct Reading {
    key: PathBuf,
    certificate: PathBuf,
    explicit: bool,
}

/// The files [`inspect`] reads, or `None` when it reads nothing: no key, a key or certificate
/// on a network share or a device (reading it would send this computer's credentials to
/// whoever named it), or a relative key. Pure: no file is touched.
fn readings(key_path: Option<&Path>, certificate_path: Option<&Path>) -> Option<Reading> {
    let key = key_path?;
    let remote = |path: &Path| is_network_or_device_path(&path.to_string_lossy());
    if remote(key) || certificate_path.is_some_and(remote) || !key.is_absolute() {
        return None;
    }
    Some(match certificate_path {
        Some(path) => Reading {
            key: key.to_owned(),
            certificate: path.to_owned(),
            explicit: true,
        },
        None => Reading {
            key: key.to_owned(),
            certificate: sibling(key),
            explicit: false,
        },
    })
}

/// Judges, for a form or a notice, the certificate a profile would offer: the one it names,
/// else the one beside its key. Reads at most two small local files and writes nothing.
///
/// `None` when nothing is configured or found, when a sibling is not a certificate, and for
/// any key or certificate on a network share or a device. `user` of `None` gives no
/// principal hint. A certificate whose key cannot be known without a passphrase is not
/// judged a mismatch.
#[must_use]
pub fn inspect(
    key_path: Option<&Path>,
    certificate_path: Option<&Path>,
    user: Option<&str>,
    now: u64,
) -> Option<Inspection> {
    if let Some(path) = certificate_path
        && key_path.is_some()
        && !path.is_absolute()
        && !is_network_or_device_path(&path.to_string_lossy())
    {
        return Some(Inspection::Unreadable(FileProblem::NotAbsolute));
    }
    let reading = readings(key_path, certificate_path)?;
    let cert = match read(&reading.certificate) {
        Ok(cert) => cert,
        Err(problem) if reading.explicit => return Some(Inspection::Unreadable(problem)),
        Err(_) => return None,
    };
    let key = KeyFile::read(&reading.key)
        .ok()
        .and_then(|file| file.public_key().cloned())
        .unwrap_or_else(|| PublicKey::from(cert.public_key().clone()));
    let mut assessment = assess(&cert, &key, user.unwrap_or_default(), now);
    if user.is_none() {
        assessment.principal_hint = false;
    }
    Some(Inspection::Found {
        assessment,
        valid_after: cert.valid_after(),
        valid_before: cert.valid_before(),
    })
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
        EXPIRING_SOON_DAYS, FileProblem, Inspection, MAX_CERTIFICATE_BYTES, Reading,
        SECONDS_PER_DAY, Status, assess, inspect, load, read, readings, sibling,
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

    fn write_certificate(path: &Path, cert: &Certificate) {
        std::fs::write(path, cert.to_openssh().expect("text")).expect("write");
    }

    #[test]
    fn a_file_that_cannot_be_used_says_why_while_a_sibling_is_simply_absent() {
        let dir = tempfile::tempdir().expect("dir");
        let (cert, _) = user_cert(0, u64::MAX);
        let good = dir.path().join("good.pub");
        write_certificate(&good, &cert);
        assert_eq!(read(&good), Ok(cert.clone()));

        let cases = [
            (dir.path().join("missing.pub"), FileProblem::NotFound),
            (dir.path().to_owned(), FileProblem::NotRegularFile),
        ];
        for (path, problem) in cases {
            assert_eq!(read(&path), Err(problem));
            assert_eq!(load(&path), None);
        }
        let garbage = dir.path().join("garbage.pub");
        std::fs::write(&garbage, "not a certificate").expect("write");
        assert_eq!(read(&garbage), Err(FileProblem::NotACertificate));
        assert_eq!(load(&garbage), None);

        let binary = dir.path().join("binary.pub");
        std::fs::write(&binary, [0xff_u8, 0xfe, 0x00, 0x80]).expect("write");
        assert_eq!(
            read(&binary),
            Err(FileProblem::NotACertificate),
            "text that is not UTF-8 is not a certificate, not an I/O failure"
        );
    }

    #[test]
    fn a_certificate_file_may_be_64_kib_and_not_a_byte_more() {
        let dir = tempfile::tempdir().expect("dir");
        let (cert, _) = user_cert(0, u64::MAX);
        let text = cert.to_openssh().expect("text");
        let padded = |total: usize| {
            let mut content = text.clone();
            content.push_str(&" ".repeat(total - text.len()));
            content
        };
        let at_limit = dir.path().join("at-limit.pub");
        std::fs::write(&at_limit, padded(MAX_CERTIFICATE_BYTES)).expect("write");
        assert_eq!(read(&at_limit), Ok(cert));
        let over = dir.path().join("over.pub");
        std::fs::write(&over, padded(MAX_CERTIFICATE_BYTES + 1)).expect("write");
        assert_eq!(read(&over), Err(FileProblem::TooLarge));
        assert_eq!(MAX_CERTIFICATE_BYTES, 64 * 1024);
    }

    #[test]
    fn a_byte_order_mark_does_not_hide_a_certificate() {
        let dir = tempfile::tempdir().expect("dir");
        let (cert, _) = user_cert(0, u64::MAX);
        let path = dir.path().join("bom.pub");
        std::fs::write(
            &path,
            format!("\u{feff}{}", cert.to_openssh().expect("text")),
        )
        .expect("write");
        assert_eq!(read(&path), Ok(cert));
    }

    #[test]
    fn nothing_is_read_for_a_network_a_device_or_a_missing_key() {
        // Absolute on the platform the test runs on: a drive is needed on Windows.
        let (key_text, cert_text) = if cfg!(windows) {
            (r"C:\home\a\.ssh\id", r"C:\certs\x.pub")
        } else {
            ("/home/a/.ssh/id", "/certs/x.pub")
        };
        let local = Path::new(key_text);
        let reading = |key: Option<&str>, cert: Option<&str>| {
            readings(key.map(Path::new), cert.map(Path::new))
        };
        assert_eq!(
            reading(None, Some(cert_text)),
            None,
            "a certificate needs a key"
        );
        for network in [
            r"\\evil\share\x",
            "//evil/share/x",
            r"\\?\C:\x",
            r"\\.\pipe\x",
            r"\??\C:\x",
        ] {
            assert_eq!(reading(Some(network), None), None, "key {network}");
            assert_eq!(
                reading(Some(key_text), Some(network)),
                None,
                "cert {network}"
            );
        }
        assert_eq!(reading(Some("relative/id"), None), None);
        assert_eq!(
            reading(Some(key_text), None),
            Some(Reading {
                key: local.to_owned(),
                certificate: sibling(local),
                explicit: false,
            })
        );
        assert_eq!(
            reading(Some(key_text), Some(cert_text)),
            Some(Reading {
                key: local.to_owned(),
                certificate: cert_text.into(),
                explicit: true,
            })
        );
    }

    #[test]
    fn the_certificate_a_profile_names_beats_the_one_beside_its_key() {
        let dir = tempfile::tempdir().expect("dir");
        let key = dir.path().join("id");
        let (beside, _) = user_cert(0, NOW + 100 * SECONDS_PER_DAY);
        write_certificate(&sibling(&key), &beside);
        let (named, _) = user_cert(0, NOW + 2 * SECONDS_PER_DAY);
        let path = dir.path().join("named.pub");
        write_certificate(&path, &named);
        let expiring = |found: Option<Inspection>| match found {
            Some(Inspection::Found { assessment, .. }) => assessment.status,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            expiring(inspect(Some(&key), Some(&path), Some(USER), NOW)),
            Status::ExpiringSoon(2)
        );
        assert_eq!(
            expiring(inspect(Some(&key), None, Some(USER), NOW)),
            Status::Valid
        );
    }

    #[test]
    fn an_inspection_says_what_is_wrong_with_a_named_file_and_nothing_of_a_missing_sibling() {
        let dir = tempfile::tempdir().expect("dir");
        let key = dir.path().join("id");
        assert_eq!(inspect(Some(&key), None, Some(USER), NOW), None);
        assert_eq!(
            inspect(
                Some(&key),
                Some(&dir.path().join("none.pub")),
                Some(USER),
                NOW
            ),
            Some(Inspection::Unreadable(FileProblem::NotFound))
        );
        assert_eq!(
            inspect(Some(&key), Some(Path::new("relative.pub")), Some(USER), NOW),
            Some(Inspection::Unreadable(FileProblem::NotAbsolute))
        );
        assert_eq!(
            inspect(None, Some(&dir.path().join("none.pub")), Some(USER), NOW),
            None
        );
        std::fs::write(sibling(&key), "not a certificate").expect("write");
        assert_eq!(inspect(Some(&key), None, Some(USER), NOW), None);
    }

    #[test]
    fn an_inspection_judges_the_key_and_the_user() {
        let dir = tempfile::tempdir().expect("dir");
        let key = dir.path().join("id");
        // A key file whose public half is known: the OpenSSH format shows it.
        let private = private(1);
        std::fs::write(
            &key,
            private
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .expect("key text")
                .as_str(),
        )
        .expect("write");
        let other = private_key_subject(2);
        let cert = mint(&other, CertType::User, &["bob"], 0, u64::MAX);
        let path = dir.path().join("named.pub");
        write_certificate(&path, &cert);
        let judged = |user: Option<&str>| match inspect(Some(&key), Some(&path), user, NOW) {
            Some(Inspection::Found { assessment, .. }) => assessment,
            other => panic!("{other:?}"),
        };
        assert_eq!(judged(Some(USER)).status, Status::KeyMismatch);
        assert!(judged(Some(USER)).principal_hint);
        assert!(
            !judged(None).principal_hint,
            "no user, no hint about the user"
        );
    }

    fn private_key_subject(seed: u8) -> PublicKey {
        private(seed).public_key().clone()
    }
}
