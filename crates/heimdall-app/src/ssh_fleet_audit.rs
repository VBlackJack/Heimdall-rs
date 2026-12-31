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

//! The offline SSH compliance scan, as the C# `SshFleetComplianceAnalyzer`: the keys and
//! certificates the saved profiles and gateways name, and the host keys trusted. It reads
//! files only, never connects and never opens a secret.
//!
//! Unlike the C#, it gives no score and no finding about saved passwords, and what it cannot
//! look at (a network path, a host named by a hash or a wildcard, a fingerprint pinned without
//! its key) is counted as not checked rather than passed or failed.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use heimdall_core::import::trust::is_network_or_device_path;
use heimdall_core::profile::{SshGateway, SshProfile};
use heimdall_core::tools::csv_cell;
use heimdall_core::tools::ssh_key_audit::{self, SecurityRating};
use heimdall_ssh::{
    CERTIFICATE_SECONDS_PER_DAY, CertificateFileProblem, HostPolicy, KeyFile, KeyFileError,
    KeyFormat, KnownHostEntry, KnownHosts, KnownHostsError, certificate_expiry,
};

/// The largest key file read, as the C# `MaxKeyFileBytes`.
const MAX_KEY_FILE_BYTES: u64 = 256 * 1024;

/// A certificate ending within this many days is said, as the C# `CertExpiringSoonDays`.
pub const CERTIFICATE_WARNING_DAYS: u64 = 30;

/// The shortest RSA host key not reported, as the C# `MinRsaKeySize`.
pub const MIN_RSA_HOST_KEY_BITS: usize = 2048;

/// What OpenSSH adds to a key's path to name its certificate.
const CERTIFICATE_SUFFIX: &str = "-cert.pub";

/// How the algorithms of keys held on a security key start.
const SECURITY_KEY_PREFIX: &str = "sk-";

/// The header of the CSV report, as the C#.
const CSV_HEADER: &str = "Severity,TargetKind,Target,Code,Summary";

/// The line ending of the CSV report, the C# `AppendLine`.
#[cfg(windows)]
const CSV_LINE_END: &str = "\r\n";
#[cfg(not(windows))]
const CSV_LINE_END: &str = "\n";

/// A saved profile or gateway, as the scan reads it.
#[derive(Clone, PartialEq, Eq)]
pub struct FleetTarget {
    /// Its name, or its host when unnamed.
    pub name: String,
    /// The private key it names.
    pub key_path: Option<PathBuf>,
    /// The certificate it names; used only with a key.
    pub certificate_path: Option<PathBuf>,
    /// Whether it also offers the older algorithms; a gateway has no such switch.
    pub legacy_algorithms: bool,
}

impl FleetTarget {
    /// What the scan reads of `profile`.
    #[must_use]
    pub fn of_profile(profile: &SshProfile) -> Self {
        Self {
            name: label(&profile.name, &profile.host),
            key_path: profile.key_path.clone(),
            certificate_path: profile.certificate_path.clone(),
            legacy_algorithms: profile.legacy_algorithms,
        }
    }

    /// What the scan reads of `gateway`.
    #[must_use]
    pub fn of_gateway(gateway: &SshGateway) -> Self {
        Self {
            name: label(&gateway.name, &gateway.host),
            key_path: gateway.key_path.clone(),
            certificate_path: gateway.certificate_path.clone(),
            legacy_algorithms: false,
        }
    }
}

impl fmt::Debug for FleetTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FleetTarget").finish_non_exhaustive()
    }
}

fn label(name: &str, host: &str) -> String {
    if name.trim().is_empty() {
        host.to_owned()
    } else {
        name.to_owned()
    }
}

/// What a scan looks at.
#[derive(Clone)]
pub struct FleetInput {
    /// The saved SSH and SFTP profiles.
    pub profiles: Vec<FleetTarget>,
    /// The saved SSH gateways.
    pub gateways: Vec<FleetTarget>,
    /// The trusted host keys, with their rules beside them.
    pub known_hosts: PathBuf,
}

impl fmt::Debug for FleetInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FleetInput")
            .field("profiles", &self.profiles.len())
            .field("gateways", &self.gateways.len())
            .finish_non_exhaustive()
    }
}

/// How much a finding matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    Warning,
}

/// What a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Profile,
    Gateway,
    HostKey,
}

/// What is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issue {
    /// The profile offers the older algorithms.
    LegacyCrypto,
    /// The key file is not there or cannot be read.
    KeyMissing,
    /// The file is not a private key in a known format.
    KeyUnparseable,
    /// The private key has no passphrase.
    UnencryptedKey,
    /// The key's algorithm or size is weak.
    WeakKey { algorithm: String, bits: usize },
    /// The certificate is not there or cannot be read.
    CertificateMissing,
    /// The file is not an OpenSSH certificate.
    CertificateInvalid,
    /// The certificate ended on `date`; `named` when the profile names it, rather than it
    /// being found beside the key.
    CertificateExpired { date: String, named: bool },
    /// The certificate ends in `days` days, on `date`.
    CertificateExpiring { days: u64, date: String },
    /// A trusted host key is revoked.
    HostKeyRevoked,
    /// A trusted host key uses a retired algorithm.
    HostKeyWeakAlgorithm(String),
    /// A trusted RSA host key is too short.
    HostKeyShortRsa { bits: usize },
}

impl Issue {
    /// How much it matters.
    #[must_use]
    pub fn severity(&self) -> Severity {
        match self {
            Self::WeakKey { .. }
            | Self::HostKeyRevoked
            | Self::CertificateExpired { named: true, .. } => Severity::Critical,
            Self::LegacyCrypto
            | Self::KeyMissing
            | Self::KeyUnparseable
            | Self::UnencryptedKey
            | Self::CertificateMissing
            | Self::CertificateInvalid
            | Self::CertificateExpired { named: false, .. }
            | Self::CertificateExpiring { .. }
            | Self::HostKeyWeakAlgorithm(_)
            | Self::HostKeyShortRsa { .. } => Severity::Warning,
        }
    }

    /// The C# code of the finding.
    fn code(&self) -> &'static str {
        match self {
            Self::LegacyCrypto => "LEGACY_CRYPTO_POLICY",
            Self::KeyMissing => "KEY_FILE_MISSING",
            Self::KeyUnparseable => "KEY_FILE_UNPARSEABLE",
            Self::UnencryptedKey => "UNENCRYPTED_PRIVATE_KEY",
            Self::WeakKey { .. } => "WEAK_KEY_ALGORITHM",
            Self::CertificateMissing => "CERT_FILE_MISSING",
            Self::CertificateInvalid => "CERT_INVALID",
            Self::CertificateExpired { .. } => "CERT_EXPIRED",
            Self::CertificateExpiring { .. } => "CERT_EXPIRING_SOON",
            Self::HostKeyRevoked => "HOSTKEY_REVOKED",
            Self::HostKeyWeakAlgorithm(_) => "HOSTKEY_WEAK_ALGO",
            Self::HostKeyShortRsa { .. } => "HOSTKEY_SHORT_RSA_KEY",
        }
    }

    /// The English sentence of the CSV report, as the C#: it names no path.
    fn summary(&self) -> String {
        match self {
            Self::LegacyCrypto => {
                "Allows legacy cryptographic algorithms (SHA-1 / CBC / ssh-rsa).".to_owned()
            }
            Self::KeyMissing => "Configured SSH key file is missing or unreadable.".to_owned(),
            Self::KeyUnparseable => {
                "Configured SSH key file is corrupt or not a recognized SSH key format.".to_owned()
            }
            Self::UnencryptedKey => {
                "Private SSH key file is stored without a passphrase.".to_owned()
            }
            // The size is left out when it cannot be read.
            Self::WeakKey { algorithm, bits: 0 } => {
                format!("Configured SSH key uses weak algorithm or key size ({algorithm}).")
            }
            Self::WeakKey { algorithm, bits } => format!(
                "Configured SSH key uses weak algorithm or key size ({algorithm}, {bits} bits)."
            ),
            Self::CertificateMissing => {
                "Configured OpenSSH user certificate file is missing or unreadable.".to_owned()
            }
            Self::CertificateInvalid => {
                "OpenSSH user certificate file could not be parsed.".to_owned()
            }
            Self::CertificateExpired { date, .. } => {
                format!("OpenSSH user certificate expired on {date}.")
            }
            Self::CertificateExpiring { days, date } => {
                format!("OpenSSH user certificate expires in {days} day(s) ({date}).")
            }
            Self::HostKeyRevoked => "Pinned host key matches a local @revoked rule.".to_owned(),
            Self::HostKeyWeakAlgorithm(algorithm) => format!(
                "Pinned host key uses legacy algorithm {algorithm} (prefer ssh-ed25519 or rsa-sha2-*)."
            ),
            Self::HostKeyShortRsa { bits } => format!(
                "Pinned RSA host key is too short ({bits} bits, minimum {MIN_RSA_HOST_KEY_BITS})."
            ),
        }
    }
}

/// One thing wrong with one target.
#[derive(Clone, PartialEq, Eq)]
pub struct Finding {
    /// What kind of thing it is about.
    pub kind: TargetKind,
    /// The profile's or gateway's name, or `host:port` for a host key.
    pub target: String,
    /// What is wrong.
    pub issue: Issue,
}

impl fmt::Debug for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Finding")
            .field("kind", &self.kind)
            .field("code", &self.issue.code())
            .finish_non_exhaustive()
    }
}

/// What a scan found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Profiles looked at.
    pub profiles: usize,
    /// Gateways looked at.
    pub gateways: usize,
    /// Trusted host keys listed.
    pub host_keys: usize,
    /// What is wrong: profiles first, then gateways, then host keys.
    pub findings: Vec<Finding>,
    /// Files and host keys that could not be looked at: neither clean nor a finding.
    pub not_checked: usize,
}

impl Report {
    /// How many findings are of `severity`.
    #[must_use]
    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.issue.severity() == severity)
            .count()
    }

    fn found(&mut self, kind: TargetKind, target: &str, issue: Issue) {
        self.findings.push(Finding {
            kind,
            target: target.to_owned(),
            issue,
        });
    }
}

/// Why a scan could not be made: the trusted host keys or their rules could not be read.
#[derive(Clone, PartialEq, Eq)]
pub struct ScanError(String);

impl ScanError {
    /// Why, as the system says it.
    #[must_use]
    pub fn new(detail: impl Into<String>) -> Self {
        Self(detail.into())
    }

    /// Why, for the screen: it can name a file, so it is never logged.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0
    }
}

impl From<KnownHostsError> for ScanError {
    fn from(error: KnownHostsError) -> Self {
        Self::new(error.to_string())
    }
}

impl fmt::Debug for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanError").finish_non_exhaustive()
    }
}

/// The time now, seconds since the Unix epoch.
#[must_use]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Scans `input` as at `now`, seconds since the Unix epoch. It reads files: call it off the
/// UI thread.
///
/// # Errors
///
/// The trusted host keys or their rules exist and cannot be read: a scan that did not look at
/// them is never reported clean.
pub fn analyze(input: &FleetInput, now: u64) -> Result<Report, ScanError> {
    let known_hosts = KnownHosts::new(&input.known_hosts);
    let entries = known_hosts.entries()?;
    let unnamed = known_hosts.unnamed()?;
    let rules = HostPolicy::beside(&input.known_hosts).read()?;

    let mut report = Report {
        profiles: input.profiles.len(),
        gateways: input.gateways.len(),
        host_keys: entries.len(),
        not_checked: unnamed,
        findings: Vec::new(),
    };
    // Each key or certificate file is read once, however many targets name it.
    let mut keys = HashMap::new();
    let mut certificates = HashMap::new();
    let targets = input
        .profiles
        .iter()
        .map(|target| (TargetKind::Profile, target))
        .chain(
            input
                .gateways
                .iter()
                .map(|target| (TargetKind::Gateway, target)),
        );
    for (kind, target) in targets {
        if target.legacy_algorithms {
            report.found(kind, &target.name, Issue::LegacyCrypto);
        }
        let Some(key_path) = &target.key_path else {
            // A certificate without a key is not used.
            continue;
        };
        let key = keys
            .entry(key_path.clone())
            .or_insert_with(|| look_at_key(key_path));
        match key {
            Look::NotChecked => report.not_checked += 1,
            Look::Issues(issues) => {
                for issue in issues.clone() {
                    report.found(kind, &target.name, issue);
                }
            }
        }
        let named = target.certificate_path.is_some();
        let path = target
            .certificate_path
            .clone()
            .unwrap_or_else(|| beside(key_path));
        let certificate = certificates
            .entry(path)
            .or_insert_with_key(|path| look_at_certificate(path));
        match certificate_finding(certificate, named, now) {
            CertificateVerdict::Silent => {}
            CertificateVerdict::NotChecked => report.not_checked += 1,
            CertificateVerdict::Issue(issue) => report.found(kind, &target.name, issue),
        }
    }

    for entry in &entries {
        let rules = rules.for_host(&entry.host, entry.port);
        let issue = if entry.public_key.is_none() {
            report.not_checked += 1;
            None
        } else if entry.is_revoked_by(&rules) {
            Some(Issue::HostKeyRevoked)
        } else {
            host_key_strength(entry)
        };
        if let Some(issue) = issue {
            let target = format!("{}:{}", entry.host, entry.port);
            report.found(TargetKind::HostKey, &target, issue);
        }
    }
    Ok(report)
}

/// What a file a profile names allows.
enum Access {
    /// On a network share or a device: never touched, as reading it would send this
    /// computer's credentials to whoever named it.
    Remote,
    /// Nothing is there.
    Absent,
    /// Relative, not a regular file, too large, or its standing cannot be read.
    Refused,
    Readable,
}

fn access(path: &Path) -> Access {
    if is_network_or_device_path(&path.to_string_lossy()) {
        return Access::Remote;
    }
    if !path.is_absolute() {
        return Access::Refused;
    }
    match fs::metadata(path) {
        Ok(found) if found.is_file() && found.len() <= MAX_KEY_FILE_BYTES => Access::Readable,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Access::Absent,
        Ok(_) | Err(_) => Access::Refused,
    }
}

/// What the scan makes of one key file.
enum Look {
    NotChecked,
    /// Its issues, none when it is in order.
    Issues(Vec<Issue>),
}

fn look_at_key(path: &Path) -> Look {
    match access(path) {
        Access::Remote => return Look::NotChecked,
        Access::Absent | Access::Refused => return Look::Issues(vec![Issue::KeyMissing]),
        Access::Readable => {}
    }
    let file = match KeyFile::read(path) {
        Ok(file) => file,
        Err(KeyFileError::Io { .. }) => return Look::Issues(vec![Issue::KeyMissing]),
        Err(_) => return Look::Issues(vec![Issue::KeyUnparseable]),
    };
    // A security key signs on the device: its file holds nothing to protect or to weigh.
    let on_a_security_key = file
        .public_key()
        .is_some_and(|key| key.algorithm().to_string().starts_with(SECURITY_KEY_PREFIX));
    if on_a_security_key {
        return Look::Issues(Vec::new());
    }
    let strength = file.strength();
    // A PEM public key reads as a PEM file too: it is no private key.
    let public_only = file.format() == KeyFormat::Pem
        && strength.as_ref().is_some_and(|audit| !audit.is_private_key);
    if public_only {
        return Look::Issues(vec![Issue::KeyUnparseable]);
    }
    let mut issues = Vec::new();
    match strength {
        Some(audit)
            if matches!(
                audit.rating,
                SecurityRating::Weak | SecurityRating::Deprecated
            ) =>
        {
            issues.push(Issue::WeakKey {
                algorithm: audit.algorithm,
                bits: audit.key_size,
            });
        }
        Some(audit) if audit.rating != SecurityRating::NotEvaluated => {}
        // Its strength cannot be read without its passphrase.
        _ if file.is_encrypted() => return Look::NotChecked,
        _ => return Look::Issues(vec![Issue::KeyUnparseable]),
    }
    if !file.is_encrypted() {
        issues.push(Issue::UnencryptedKey);
    }
    Look::Issues(issues)
}

/// Where OpenSSH looks for the certificate of `key_path`.
fn beside(key_path: &Path) -> PathBuf {
    let mut name = key_path.as_os_str().to_owned();
    name.push(CERTIFICATE_SUFFIX);
    PathBuf::from(name)
}

/// What the scan read of one certificate path.
enum CertificateLook {
    Remote,
    /// Nothing that can be read is there.
    Missing,
    /// The first second it is no longer valid, or why it is not a certificate.
    Read(Result<u64, CertificateFileProblem>),
}

fn look_at_certificate(path: &Path) -> CertificateLook {
    match access(path) {
        Access::Remote => CertificateLook::Remote,
        Access::Absent | Access::Refused => CertificateLook::Missing,
        Access::Readable => CertificateLook::Read(certificate_expiry(path)),
    }
}

/// What a certificate adds to the report for one target.
enum CertificateVerdict {
    Silent,
    NotChecked,
    Issue(Issue),
}

/// `certificate`, `named` by the target or found beside its key. One found beside a key that
/// cannot be used says nothing, as a connection ignores it.
fn certificate_finding(certificate: &CertificateLook, named: bool, now: u64) -> CertificateVerdict {
    let issue = match certificate {
        // Beside a key not looked at, there is nothing more to count.
        CertificateLook::Remote if named => return CertificateVerdict::NotChecked,
        CertificateLook::Read(Ok(end)) => expiry_issue(*end, named, now),
        CertificateLook::Read(Err(CertificateFileProblem::NotACertificate)) if named => {
            Some(Issue::CertificateInvalid)
        }
        CertificateLook::Missing | CertificateLook::Read(Err(_)) if named => {
            Some(Issue::CertificateMissing)
        }
        CertificateLook::Remote | CertificateLook::Missing | CertificateLook::Read(Err(_)) => None,
    };
    issue.map_or(CertificateVerdict::Silent, CertificateVerdict::Issue)
}

/// What is said of a certificate that ends at `end`, its first second no longer valid.
fn expiry_issue(end: u64, named: bool, now: u64) -> Option<Issue> {
    if end == u64::MAX {
        return None;
    }
    if end <= now {
        return Some(Issue::CertificateExpired {
            date: date(end),
            named,
        });
    }
    let left = end - now;
    (left <= CERTIFICATE_WARNING_DAYS * CERTIFICATE_SECONDS_PER_DAY).then(|| {
        Issue::CertificateExpiring {
            days: left.div_ceil(CERTIFICATE_SECONDS_PER_DAY),
            date: date(end),
        }
    })
}

/// The day of `seconds`, in UTC, as `yyyy-MM-dd`.
fn date(seconds: u64) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
        .map(|moment| {
            moment
                .to_zoned_datetime(jiff::tz::TimeZone::UTC)
                .date()
                .to_string()
        })
        .unwrap_or_default()
}

/// What is wrong with the strength of a trusted host key; RSA is weighed by its size only.
fn host_key_strength(entry: &KnownHostEntry) -> Option<Issue> {
    let algorithm = entry.algorithm.as_str();
    if algorithm.starts_with("ssh-rsa") || algorithm.starts_with("rsa-sha2-") {
        let blob = entry.public_key.as_deref()?;
        let bits = ssh_key_audit::audit(&format!("ssh-rsa {blob}"))?.key_size;
        return (bits > 0 && bits < MIN_RSA_HOST_KEY_BITS)
            .then_some(Issue::HostKeyShortRsa { bits });
    }
    (algorithm == "ssh-dss").then(|| Issue::HostKeyWeakAlgorithm(algorithm.to_owned()))
}

/// The findings as the CSV the C# writes: names and weaknesses, no path.
#[must_use]
pub fn csv(report: &Report) -> String {
    let mut text = format!("{CSV_HEADER}{CSV_LINE_END}");
    for finding in &report.findings {
        let severity = match finding.issue.severity() {
            Severity::Critical => "Critical",
            Severity::Warning => "Warning",
        };
        let kind = match finding.kind {
            TargetKind::Profile => "Profile",
            TargetKind::Gateway => "Gateway",
            TargetKind::HostKey => "HostKey",
        };
        let cells = [
            severity,
            kind,
            &finding.target,
            finding.issue.code(),
            &finding.issue.summary(),
        ]
        .map(csv_cell::quoted);
        text.push_str(&cells.join(","));
        text.push_str(CSV_LINE_END);
    }
    text
}

#[cfg(test)]
mod tests {
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::{PrivateKey, PublicKey};

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = CERTIFICATE_SECONDS_PER_DAY;

    fn private(seed: u8) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
    }

    /// An unencrypted Ed25519 key file named `name` in `dir`.
    fn key_file(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        let text = private(1).to_openssh(LineEnding::LF).expect("encoded");
        fs::write(&path, text.as_bytes()).expect("written");
        path
    }

    fn certificate(path: &Path, end: u64) {
        let subject = private(1).public_key().clone();
        let mut builder =
            Builder::new([7; 16], subject.key_data().clone(), 0, end).expect("builder");
        builder.cert_type(CertType::User).expect("type");
        builder.valid_principal("someone").expect("principal");
        let signed = builder.sign(&private(9)).expect("signed");
        fs::write(path, signed.to_openssh().expect("encoded")).expect("written");
    }

    fn target(key: Option<PathBuf>) -> FleetTarget {
        FleetTarget {
            name: "server".to_owned(),
            key_path: key,
            certificate_path: None,
            legacy_algorithms: false,
        }
    }

    fn input(dir: &Path, profiles: Vec<FleetTarget>) -> FleetInput {
        FleetInput {
            profiles,
            gateways: Vec::new(),
            known_hosts: dir.join("known_hosts"),
        }
    }

    fn issues(report: &Report) -> Vec<Issue> {
        report
            .findings
            .iter()
            .map(|finding| finding.issue.clone())
            .collect()
    }

    fn scanned(dir: &Path, target: FleetTarget) -> Report {
        analyze(&input(dir, vec![target]), NOW).expect("scanned")
    }

    #[test]
    fn an_empty_fleet_has_nothing_to_say() {
        let dir = tempfile::tempdir().expect("dir");
        let report = analyze(&input(dir.path(), Vec::new()), NOW).expect("scanned");
        assert_eq!(report, Report::default());
    }

    #[test]
    fn a_key_without_a_passphrase_and_a_legacy_profile_are_warnings() {
        let dir = tempfile::tempdir().expect("dir");
        let mut profile = target(Some(key_file(dir.path(), "id")));
        profile.legacy_algorithms = true;
        let report = scanned(dir.path(), profile);
        assert_eq!(
            issues(&report),
            [Issue::LegacyCrypto, Issue::UnencryptedKey]
        );
        assert_eq!(report.count(Severity::Warning), 2);
        assert_eq!(report.not_checked, 0);
    }

    #[test]
    fn a_missing_relative_or_oversized_key_is_missing_and_a_public_key_is_not_a_key() {
        let dir = tempfile::tempdir().expect("dir");
        let large = dir.path().join("large");
        fs::write(&large, vec![b'a'; 256 * 1024 + 1]).expect("written");
        let public = dir.path().join("id.pub");
        fs::write(
            &public,
            private(1).public_key().to_openssh().expect("encoded"),
        )
        .expect("written");
        for path in [dir.path().join("absent"), PathBuf::from("relative"), large] {
            let report = scanned(dir.path(), target(Some(path)));
            assert_eq!(issues(&report), [Issue::KeyMissing]);
        }
        let report = scanned(dir.path(), target(Some(public)));
        assert_eq!(issues(&report), [Issue::KeyUnparseable]);
    }

    #[test]
    fn an_encrypted_ppk_is_in_order_and_an_unencrypted_dsa_key_is_critical() {
        let dir = tempfile::tempdir().expect("dir");
        let public = private(1).public_key().to_openssh().expect("encoded");
        let blob = public.split_whitespace().nth(1).expect("blob");
        let ppk = dir.path().join("id.ppk");
        fs::write(
            &ppk,
            format!(
                "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: test\n\
                 Public-Lines: 1\n{blob}\n"
            ),
        )
        .expect("written");
        let report = scanned(dir.path(), target(Some(ppk)));
        assert_eq!(issues(&report), []);
        assert_eq!(report.not_checked, 0);

        let dsa = dir.path().join("dsa");
        fs::write(
            &dsa,
            "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n",
        )
        .expect("written");
        let report = scanned(dir.path(), target(Some(dsa)));
        assert_eq!(report.count(Severity::Critical), 1);
        assert_eq!(report.count(Severity::Warning), 1, "no passphrase");
    }

    #[test]
    fn a_network_path_is_not_checked_rather_than_clean_or_wrong() {
        let dir = tempfile::tempdir().expect("dir");
        let share = PathBuf::from(r"\\server\share\id");
        let report = scanned(dir.path(), target(Some(share)));
        assert_eq!(issues(&report), []);
        assert_eq!(report.not_checked, 1);
    }

    #[test]
    fn a_certificate_is_said_from_thirty_days_before_its_end() {
        let dir = tempfile::tempdir().expect("dir");
        let key = key_file(dir.path(), "id");
        let said = |end: u64| {
            certificate(&beside(&key), end);
            let mut all = issues(&scanned(dir.path(), target(Some(key.clone()))));
            all.retain(|issue| *issue != Issue::UnencryptedKey);
            all
        };
        assert_eq!(said(NOW + 30 * DAY + 1), []);
        assert!(matches!(
            said(NOW + 30 * DAY)[..],
            [Issue::CertificateExpiring { days: 30, .. }]
        ));
        assert!(matches!(
            said(NOW)[..],
            [Issue::CertificateExpired { named: false, .. }]
        ));
    }

    #[test]
    fn an_expired_certificate_is_critical_only_when_named() {
        let dir = tempfile::tempdir().expect("dir");
        let named = dir.path().join("named-cert.pub");
        certificate(&named, NOW - DAY);
        let mut profile = target(Some(key_file(dir.path(), "id")));
        profile.certificate_path = Some(named);
        let report = scanned(dir.path(), profile);
        assert_eq!(report.count(Severity::Critical), 1);
    }

    /// The `ssh-rsa` key whose modulus is `modulus`, as `known_hosts` writes it.
    fn rsa_key(modulus: &[u8]) -> String {
        let mut blob = Vec::new();
        for part in [b"ssh-rsa".as_slice(), &[1, 0, 1], modulus] {
            blob.extend_from_slice(&u32::try_from(part.len()).expect("short").to_be_bytes());
            blob.extend_from_slice(part);
        }
        PublicKey::from_bytes(&blob)
            .expect("a key")
            .to_openssh()
            .expect("encoded")
    }

    #[test]
    fn a_short_rsa_host_key_is_reported_and_hidden_hosts_are_not_checked() {
        let dir = tempfile::tempdir().expect("dir");
        // 2047 bits, then 2048 bits with the zero byte its high bit calls for.
        let mut short = vec![0xff; 256];
        short[0] = 0x7f;
        let mut enough = vec![0xff; 257];
        enough[0] = 0;
        let lines = format!(
            "short.test {}\nenough.test {}\n*.test {}\n",
            rsa_key(&short),
            rsa_key(&enough),
            rsa_key(&short),
        );
        fs::write(dir.path().join("known_hosts"), lines).expect("written");
        let report = analyze(&input(dir.path(), Vec::new()), NOW).expect("scanned");
        assert_eq!(issues(&report), [Issue::HostKeyShortRsa { bits: 2047 }]);
        assert_eq!(report.findings[0].target, "short.test:22");
        assert_eq!(report.host_keys, 2);
        assert_eq!(report.not_checked, 1);
    }

    #[test]
    fn unreadable_host_keys_fail_the_scan() {
        let dir = tempfile::tempdir().expect("dir");
        // A folder where the file should be cannot be read as one.
        fs::create_dir(dir.path().join("known_hosts")).expect("folder");
        assert!(analyze(&input(dir.path(), Vec::new()), NOW).is_err());
    }

    #[test]
    fn the_csv_quotes_a_formula_and_names_no_path() {
        let dir = tempfile::tempdir().expect("dir");
        let mut profile = target(Some(dir.path().join("absent")));
        profile.name = "=cmd".to_owned();
        let report = scanned(dir.path(), profile);
        let text = csv(&report);
        assert!(text.contains("\"'=cmd\""), "{text}");
        assert!(text.contains("KEY_FILE_MISSING"), "{text}");
        assert!(!text.contains("absent"), "{text}");
        assert!(!format!("{report:?}").contains("=cmd"));
    }

    #[test]
    fn a_pem_public_key_is_not_a_private_key() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("public.pem");
        // An SPKI Ed25519 public key.
        fs::write(
            &path,
            "-----BEGIN PUBLIC KEY-----\n\
             MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n\
             -----END PUBLIC KEY-----\n",
        )
        .expect("written");
        let report = scanned(dir.path(), target(Some(path)));
        assert_eq!(issues(&report), [Issue::KeyUnparseable]);
    }

    #[test]
    fn a_broken_certificate_counts_only_when_named() {
        let dir = tempfile::tempdir().expect("dir");
        let key = key_file(dir.path(), "id");
        fs::write(beside(&key), "not a certificate").expect("written");
        let report = scanned(dir.path(), target(Some(key.clone())));
        assert_eq!(issues(&report), [Issue::UnencryptedKey]);

        let mut profile = target(Some(key.clone()));
        profile.certificate_path = Some(beside(&key));
        let report = scanned(dir.path(), profile);
        assert_eq!(
            issues(&report),
            [Issue::UnencryptedKey, Issue::CertificateInvalid]
        );
    }
}
