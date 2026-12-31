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

//! The SecNumCloud v3.2 Compliance Audit engine, mirroring the C#
//! `Heimdall.Core.Security.SecNumCloudAuditEngine`, `AuditModels`,
//! `CsvEvidenceExporter`, and `HtmlReportGenerator`:
//! provides audit domain models, four SecNumCloud chapters (Network,
//! Cryptography, Access Control, Operations) covering 15 verifiable controls,
//! banner parsing and embedded CVE matcher, RFC 4180 CSV evidence exporter,
//! and standalone HTML compliance report generator.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::doc_markdown,
    clippy::fn_params_excessive_bools,
    clippy::module_name_repetitions,
    clippy::redundant_closure_for_method_calls,
    clippy::too_many_lines
)]

use serde::{Deserialize, Serialize};

/// The ports every depth probes.
const QUICK_PORTS: [u16; 16] = [
    21, 22, 23, 25, 53, 80, 161, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 8443,
];

/// What `Deep` adds: the other TCP ports of the C# `CartographyEngine.StandardPorts`, its
/// UDP-only ones (67, 162, 623, 1900) left out.
const DEEP_PORTS: [u16; 48] = [
    88, 110, 111, 135, 139, 143, 389, 464, 514, 554, 587, 631, 902, 1434, 1521, 1883, 2049, 2375,
    2376, 3000, 3128, 3260, 3268, 5000, 5038, 5060, 5665, 5900, 5901, 5985, 5986, 6443, 6514, 8006,
    8008, 8123, 8291, 8899, 9090, 9100, 9200, 9300, 10050, 10051, 10250, 27017, 33060, 62078,
];

/// Which ports the audit probes on each host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum AuditDepth {
    /// The most common ports.
    Quick,
    /// Those, plus the TLS ports.
    #[default]
    Standard,
    /// Those, plus other common enterprise ports.
    Deep,
}

impl AuditDepth {
    /// All depth options for UI dropdowns.
    pub const ALL: [Self; 3] = [Self::Quick, Self::Standard, Self::Deep];

    /// The ports probed on each host, in the order probed, none twice: each depth holds
    /// the one before.
    #[must_use]
    pub fn ports(self) -> Vec<u16> {
        let mut ports = QUICK_PORTS.to_vec();
        if self != Self::Quick {
            ports.extend(TLS_PORTS.iter().filter(|port| !QUICK_PORTS.contains(port)));
        }
        if self == Self::Deep {
            ports.extend(DEEP_PORTS);
        }
        ports
    }

    /// Returns the stable identifier for serialization.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Standard => "standard",
            Self::Deep => "deep",
        }
    }
}

/// Outcome status of a single audit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum AuditStatus {
    /// The control passed without issues.
    Pass,
    /// Warning or informational finding that requires review.
    Warning,
    /// The control failed; non-compliant with SecNumCloud requirements.
    Fail,
    /// The check could not execute due to an operational error.
    Error,
    /// The check was skipped (no relevant services or targets discovered).
    #[default]
    Skipped,
}

impl AuditStatus {
    /// Returns the uppercase code used in machine-readable reports.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warning => "WARN",
            Self::Fail => "FAIL",
            Self::Error => "ERROR",
            Self::Skipped => "SKIP",
        }
    }
}

/// Defines what the audit targets: an explicit host list, a CIDR subnet,
/// and/or an optional gateway to tunnel through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AuditScope {
    /// Explicit target hostnames or IP addresses.
    pub targets: Vec<String>,
    /// Optional CIDR subnet for automatic network discovery (e.g. "10.0.1.0/24").
    pub subnet: Option<String>,
    /// Optional gateway identifier to tunnel the audit through.
    pub gateway_id: Option<String>,
}

/// Toggles for individual audit chapters and overall depth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditOptions {
    /// Scan depth.
    pub depth: AuditDepth,
    /// Chapter 9: Network Security.
    pub check_network: bool,
    /// Chapter 10: Cryptographic Controls.
    pub check_crypto: bool,
    /// Chapter 11: Access Management.
    pub check_access: bool,
    /// Chapter 12: Operations Security.
    pub check_operations: bool,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            depth: AuditDepth::Standard,
            check_network: true,
            check_crypto: true,
            check_access: true,
            check_operations: true,
        }
    }
}

/// A single piece of evidence collected during a check, tied to a specific host or domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvidence {
    /// Target host IP, domain name, or aggregate scope.
    pub host: String,
    /// Human-readable detail of the finding or observation.
    pub detail: String,
    /// Raw protocol banners, headers, or probe output.
    pub raw_data: String,
}

/// A single verifiable audit control mapped to an ANSSI SecNumCloud clause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheck {
    /// Short check identifier (e.g. "NET-01", "CRY-02").
    pub id: String,
    /// Check title.
    pub name: String,
    /// Corresponding clause in the SecNumCloud v3.2 reference framework.
    pub secnumcloud_clause: String,
    /// Outcome status after execution.
    pub status: AuditStatus,
    /// Summary explanation of the result.
    pub summary: String,
    /// Collected evidence items.
    pub evidence: Vec<AuditEvidence>,
    /// Whether the check is informational: shown, never counted in the score (the
    /// Operations checks, as the C# `AuditCheck.IsInformational`). Absent in a report saved
    /// before the field existed: it was then a scored check.
    #[serde(default)]
    pub is_informational: bool,
}

impl AuditCheck {
    /// Whether the check counts in the score: not informational, and actually tested (a
    /// skipped check tested nothing).
    #[must_use]
    pub fn is_scored(&self) -> bool {
        !self.is_informational && self.status != AuditStatus::Skipped
    }
}

/// A chapter grouping related controls under a single SecNumCloud domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChapter {
    /// Chapter code (e.g. "NET", "CRY", "ACC", "OPS").
    pub id: String,
    /// Chapter display title.
    pub name: String,
    /// Reference section in SecNumCloud v3.2.
    pub secnumcloud_ref: String,
    /// List of checks in this chapter.
    pub checks: Vec<AuditCheck>,
}

impl AuditChapter {
    /// Count of scored checks with `status`.
    fn scored_count(&self, status: AuditStatus) -> usize {
        self.checks
            .iter()
            .filter(|c| c.is_scored() && c.status == status)
            .count()
    }

    /// Count of scored checks that passed.
    #[must_use]
    pub fn pass_count(&self) -> usize {
        self.scored_count(AuditStatus::Pass)
    }

    /// Count of scored checks with warnings.
    #[must_use]
    pub fn warn_count(&self) -> usize {
        self.scored_count(AuditStatus::Warning)
    }

    /// Count of scored checks that failed.
    #[must_use]
    pub fn fail_count(&self) -> usize {
        self.scored_count(AuditStatus::Fail)
    }

    /// Count of scored checks that could not run.
    #[must_use]
    pub fn error_count(&self) -> usize {
        self.scored_count(AuditStatus::Error)
    }
}

/// Root container for a complete SecNumCloud compliance audit run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Timestamp when the audit started (ISO 8601 or formatted).
    pub start_time: String,
    /// Timestamp when the audit finished.
    pub end_time: String,
    /// Target scope.
    pub scope: AuditScope,
    /// Audited chapters and their checks.
    pub chapters: Vec<AuditChapter>,
}

impl AuditReport {
    /// Total number of checks performed across all chapters.
    #[must_use]
    pub fn total_checks(&self) -> usize {
        self.chapters.iter().map(|c| c.checks.len()).sum()
    }

    /// Total number of passed checks.
    #[must_use]
    pub fn total_pass(&self) -> usize {
        self.chapters.iter().map(AuditChapter::pass_count).sum()
    }

    /// Total number of warning checks.
    #[must_use]
    pub fn total_warn(&self) -> usize {
        self.chapters.iter().map(AuditChapter::warn_count).sum()
    }

    /// Total number of failed checks.
    #[must_use]
    pub fn total_fail(&self) -> usize {
        self.chapters.iter().map(AuditChapter::fail_count).sum()
    }

    /// Total number of checks that could not run.
    #[must_use]
    pub fn total_error(&self) -> usize {
        self.chapters.iter().map(AuditChapter::error_count).sum()
    }

    /// Overall compliance score as an integer percentage (0..=100) of the scored checks
    /// that passed: skipped checks (nothing tested) and informational ones are left out,
    /// so Pass over Pass, Warning, Fail and Error is the percentage. `None` when no check
    /// counts: a run where nothing answered shows no score, never a red 0 % (C#
    /// `AuditScore.Compute`).
    #[must_use]
    pub fn compliance_percent(&self) -> Option<u32> {
        let scored = self.total_pass() + self.total_warn() + self.total_fail() + self.total_error();
        if scored == 0 {
            return None;
        }
        Some(((self.total_pass() as f64 / scored as f64) * 100.0).round() as u32)
    }
}

/// Discovered service on a target host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredService {
    /// Port number.
    pub port: u16,
    /// Whether the port responded as open.
    pub is_open: bool,
    /// Guessed or detected service name.
    pub service_name: Option<String>,
    /// Raw banner captured from the service.
    pub banner: Option<String>,
    /// TLS certificate subject, if detected.
    pub cert_subject: Option<String>,
    /// Certificate expiry timestamp (YYYY-MM-DD), if detected.
    pub cert_expiry: Option<String>,
    /// Whether certificate is expired.
    pub cert_expired: bool,
    /// Whether certificate expires soon (within 30 days).
    pub cert_expires_soon: bool,
    /// Certificate signature algorithm.
    pub cert_sig_algo: Option<String>,
    /// Subject Alternative Names extracted from certificate.
    pub cert_sans: Vec<String>,
}

/// Discovered host containing its probed services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredHost {
    /// IP address or hostname.
    pub ip_address: String,
    /// Open services discovered.
    pub services: Vec<DiscoveredService>,
    /// Whether the host answered at all: a connection made, or refused (a refusal comes
    /// from the host). A host that never answered tested nothing, so no port of it counts
    /// as closed.
    #[serde(default)]
    pub reachable: bool,
}

// ── Constants & Knowledge Bases ──────────────────────────────────────

/// Ports considered standard/expected in a secure enterprise environment.
pub const STANDARD_PORTS: &[u16] = &[22, 80, 443, 3389];

/// Ports that typically serve TLS-encrypted traffic.
pub const TLS_PORTS: &[u16] = &[443, 8443, 636, 993, 995, 465, 990, 3269, 9443];

/// Ports that typically serve HTTP/HTTPS traffic.
pub const HTTP_PORTS: &[u16] = &[80, 443, 8080, 8443, 9443];

/// Where the number stands in [`HtmlLabels::percent_label`].
pub const PERCENT_PLACEHOLDER: &str = "{percent}";

/// Signature algorithm names a certificate must not be signed with (SHA-1, MD5, MD2), in
/// the friendly names .NET and sealvault give them.
const WEAK_SIGNATURE_PARTS: [&str; 4] = ["sha1", "sha-1", "md5", "md2"];

/// The dotted OIDs of the weak signature algorithms, for the names sealvault leaves as an OID:
/// md2WithRSA, md5WithRSA, sha1WithRSA (PKCS#1 and OIW) and dsaWithSHA1.
const WEAK_SIGNATURE_OIDS: [&str; 5] = [
    "1.2.840.113549.1.1.2",
    "1.2.840.113549.1.1.4",
    "1.2.840.113549.1.1.5",
    "1.3.14.3.2.29",
    "1.2.840.10040.4.3",
];

/// Whether a certificate's signature algorithm is SHA-1, MD5 or MD2 (CRY-03 fails it).
#[must_use]
pub fn is_weak_signature_algorithm(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    WEAK_SIGNATURE_PARTS.iter().any(|part| lower.contains(part))
        || WEAK_SIGNATURE_OIDS.contains(&lower.as_str())
}

/// The status of a check that looked at `total` endpoints, `tested` of which could be read
/// and `findings` of which were bad (C# 120801): nothing tested is skipped, never passed; a
/// finding fails; endpoints left unread without any finding is a warning, since the unread
/// ones may hold the finding.
#[must_use]
pub fn endpoint_status(findings: usize, tested: usize, total: usize) -> AuditStatus {
    if total == 0 || (tested == 0 && findings == 0) {
        AuditStatus::Skipped
    } else if findings > 0 {
        AuditStatus::Fail
    } else if tested < total {
        AuditStatus::Warning
    } else {
        AuditStatus::Pass
    }
}

// ── SSH host keys (CRY-04) ───────────────────────────────────────────

/// The smallest RSA host key ANSSI accepts for SSH (C# `MinRsaHostKeyBits`).
pub const MIN_RSA_HOST_KEY_BITS: u32 = 2048;

/// The SSH port: an open service on it is checked as SSH whatever it announces.
pub const SSH_PORT: u16 = 22;

/// The start of an SSH identification banner (RFC 4253, section 4.2).
const SSH_BANNER_PREFIX: &str = "SSH-";

/// The host key algorithms the C# `SshServerAuditEngine` rates insecure: DSA and the SHA-1
/// RSA signature, each with its certificate form. CRY-04 fails a server advertising one.
const INSECURE_SSH_HOST_KEYS: [&str; 4] = [
    "ssh-dss",
    "ssh-dss-cert-v01@openssh.com",
    "ssh-rsa",
    "ssh-rsa-cert-v01@openssh.com",
];

/// Whether an open port is SSH: port 22, a service named `ssh`, or an SSH banner (C#
/// `IsSshService`), so an SSH server on another port is checked too.
#[must_use]
pub fn is_ssh_service(service: &DiscoveredService) -> bool {
    service.is_open
        && (service.port == SSH_PORT
            || service
                .service_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case("ssh"))
            || service
                .banner
                .as_deref()
                .is_some_and(|banner| banner.starts_with(SSH_BANNER_PREFIX)))
}

/// Whether a host key algorithm name is an RSA one (`ssh-rsa`, `rsa-sha2-*`, certificates
/// included), whose key size CRY-04 then reads.
#[must_use]
pub fn is_rsa_host_key_algorithm(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("ssh-rsa") || lower.starts_with("rsa-sha2-")
}

/// The advertised host key algorithms that are DSA or SHA-1 RSA, in the order the server
/// lists them (C# `SshServerAuditEngine`, host key category, rating insecure).
#[must_use]
pub fn insecure_ssh_host_keys(advertised: &[String]) -> Vec<String> {
    advertised
        .iter()
        .filter(|name| {
            INSECURE_SSH_HOST_KEYS
                .iter()
                .any(|insecure| insecure.eq_ignore_ascii_case(name))
        })
        .cloned()
        .collect()
}

/// Whether an RSA host key of `bits` bits is under [`MIN_RSA_HOST_KEY_BITS`].
#[must_use]
pub const fn is_short_rsa_key(bits: u32) -> bool {
    bits < MIN_RSA_HOST_KEY_BITS
}

/// What CRY-04 concludes about one SSH server it read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshHostKeyVerdict {
    /// A weak host key algorithm, or an RSA key under the minimum: a finding.
    Weak,
    /// An RSA host key whose size could not be read: the server is only partly checked.
    SizeUnread,
    /// Nothing weak, and no RSA key left unmeasured.
    Strong,
}

/// The verdict on a server that advertised `host_keys`, whose RSA host key (if it has one)
/// measured `rsa_bits` (`None` when it could not be read), as the C# does: a weak
/// algorithm or a short key fails; an RSA key never measured is not a pass.
#[must_use]
pub fn ssh_host_key_verdict(host_keys: &[String], rsa_bits: Option<u32>) -> SshHostKeyVerdict {
    let has_rsa = host_keys.iter().any(|name| is_rsa_host_key_algorithm(name));
    if !insecure_ssh_host_keys(host_keys).is_empty() || rsa_bits.is_some_and(is_short_rsa_key) {
        SshHostKeyVerdict::Weak
    } else if has_rsa && rsa_bits.is_none() {
        SshHostKeyVerdict::SizeUnread
    } else {
        SshHostKeyVerdict::Strong
    }
}

// ── Subnet scope ─────────────────────────────────────────────────────

/// The widest subnet the audit takes: a `/16`, 65,534 hosts (C# `MinScanPrefixLength`).
pub const MIN_SCOPE_PREFIX: u32 = 16;

/// The longest prefix: a `/32` is the one host (C# `MaxPrefixLength`).
pub const MAX_SCOPE_PREFIX: u32 = 32;

/// The prefix of a point-to-point link (RFC 3021): both addresses are hosts.
const POINT_TO_POINT_PREFIX: u32 = 31;

/// A swept range where more than this percentage of the addresses answered looks like a
/// firewall answering for hosts that do not exist.
pub const MOSTLY_ALIVE_PERCENT: usize = 90;

/// A sweep of fewer addresses says nothing about the share that answered.
pub const MIN_SWEEP_FOR_ALIVE_WARNING: usize = 16;

/// Whether `alive` of `swept` addresses answering is suspicious (see [`MOSTLY_ALIVE_PERCENT`]).
#[must_use]
pub const fn mostly_alive(alive: usize, swept: usize) -> bool {
    swept >= MIN_SWEEP_FOR_ALIVE_WARNING && alive * 100 > swept * MOSTLY_ALIVE_PERCENT
}

/// What is wrong with the scope typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeProblem {
    /// A URL (`https://host/`): a scheme and a path, not a host.
    Url,
    /// An address with a zone id (`fe80::1%eth0`).
    ZoneId,
    /// A host with a port (`host:443`, `[::1]:443`): the ports are the audit's own.
    HostPort,
    /// A subnet that is not readable as an IPv4 address, slash and decimal prefix.
    Subnet,
    /// A readable IPv4 subnet whose prefix is outside `/16` to `/32`.
    SubnetPrefix,
    /// A readable IPv4 subnet of this computer, multicast or broadcast: no host to audit.
    SubnetReserved,
    /// Several subnets, or a subnet among hosts: a scope is host lines or exactly one subnet.
    Mixed,
}

/// The scope read from the text typed: host lines, or exactly one subnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedScope {
    /// The host targets, one per line.
    pub targets: Vec<String>,
    /// The one subnet, when the scope is a subnet.
    pub subnet: Option<String>,
}

/// An entry is a subnet candidate when it has no `://` and either its text before the first
/// slash is an IPv4 address (so a mistyped `10.0.0.0/24/` or `10.0.0.0/` gets the subnet
/// error), or the text after the last slash is a non-empty run of ASCII digits (C# view
/// `IsSubnetCandidate`).
fn is_subnet_candidate(entry: &str) -> bool {
    if entry.contains("://") {
        return false;
    }
    let Some((before, _)) = entry.split_once('/') else {
        return false;
    };
    if before.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let suffix = entry.rsplit('/').next().unwrap_or_default();
    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

/// What is wrong with one host entry, in the order a mistake is most telling: a URL has
/// slashes and a colon too, and a zone id sits after a colon.
fn host_entry_problem(entry: &str) -> Option<ScopeProblem> {
    if entry.contains("://") {
        Some(ScopeProblem::Url)
    } else if entry.contains('%') {
        Some(ScopeProblem::ZoneId)
    } else if entry.contains('/') || entry.contains('\\') {
        Some(ScopeProblem::Url)
    } else if entry.contains('[')
        || entry.contains(']')
        || (entry.contains(':') && entry.parse::<std::net::IpAddr>().is_err())
    {
        Some(ScopeProblem::HostPort)
    } else {
        None
    }
}

/// Reads the scope text, one entry per line, `#` comments and blank lines left out (C# view
/// `ParseScope`). A scope is host lines or exactly one readable subnet, never a mix: the
/// first bad host entry is reported first, then an unreadable subnet, then a mixed scope.
///
/// # Errors
///
/// The [`ScopeProblem`] of the first thing wrong with the scope.
pub fn parse_scope(raw: &str) -> Result<ParsedScope, ScopeProblem> {
    let mut targets = Vec::new();
    let mut subnets = Vec::new();
    let mut bad_host = None;
    for entry in raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        if entry.contains('%') || entry.contains('[') || entry.contains(']') {
            bad_host = bad_host.or(host_entry_problem(entry));
        } else if is_subnet_candidate(entry) {
            subnets.push(entry);
        } else if let Some(problem) = host_entry_problem(entry) {
            bad_host = bad_host.or(Some(problem));
        } else {
            targets.push(entry.to_owned());
        }
    }
    if let Some(problem) = bad_host {
        return Err(problem);
    }
    for subnet in &subnets {
        check_audit_subnet(subnet)?;
    }
    if subnets.len() > 1 || (subnets.len() == 1 && !targets.is_empty()) {
        return Err(ScopeProblem::Mixed);
    }
    Ok(ParsedScope {
        targets,
        subnet: subnets.first().map(|subnet| (*subnet).to_owned()),
    })
}

/// The hosts of an IPv4 subnet from `/16` to `/32` (C# `CartographyEngine.ParseCidr`): `/16`
/// to `/30` give the usable hosts, network and broadcast left out; `/31` gives both
/// addresses (RFC 3021); `/32` gives the one address. The address may be any of the
/// subnet's, as the C# masks it.
///
/// `None` when the text is no IPv4 address, slash and decimal prefix (no sign, no space), or
/// the prefix is outside `/16` to `/32`.
#[must_use]
pub fn expand_audit_subnet(cidr: &str) -> Option<Vec<std::net::Ipv4Addr>> {
    check_audit_subnet(cidr).ok()
}

/// Like [`expand_audit_subnet`], with the reason a subnet is refused: [`ScopeProblem::Subnet`]
/// when it is not readable, [`ScopeProblem::SubnetPrefix`] when the prefix is outside `/16` to
/// `/32`, [`ScopeProblem::SubnetReserved`] when it is a range of this computer, multicast or
/// broadcast.
///
/// # Errors
///
/// The [`ScopeProblem`] naming why the subnet is refused.
pub fn check_audit_subnet(cidr: &str) -> Result<Vec<std::net::Ipv4Addr>, ScopeProblem> {
    let (address, prefix) = cidr.trim().split_once('/').ok_or(ScopeProblem::Subnet)?;
    let address: std::net::Ipv4Addr = address.parse().map_err(|_| ScopeProblem::Subnet)?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ScopeProblem::Subnet);
    }
    let prefix: u32 = prefix.parse().map_err(|_| ScopeProblem::SubnetPrefix)?;
    if !(MIN_SCOPE_PREFIX..=MAX_SCOPE_PREFIX).contains(&prefix) {
        return Err(ScopeProblem::SubnetPrefix);
    }
    let ip = u32::from(address);
    let mask = u32::MAX.checked_shl(MAX_SCOPE_PREFIX - prefix).unwrap_or(0);
    // A range of this computer, of multicast or the broadcast address is no host to audit
    // (the C# takes any address; the audit would sweep this computer's own loopback).
    let network_address = std::net::Ipv4Addr::from(ip & mask);
    if [address, network_address]
        .iter()
        .any(|a| a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
    {
        return Err(ScopeProblem::SubnetReserved);
    }
    if prefix == MAX_SCOPE_PREFIX {
        return Ok(vec![address]);
    }
    let network = ip & mask;
    let broadcast = network | !mask;
    if prefix == POINT_TO_POINT_PREFIX {
        return Ok(vec![
            std::net::Ipv4Addr::from(network),
            std::net::Ipv4Addr::from(broadcast),
        ]);
    }
    Ok((network + 1..broadcast)
        .map(std::net::Ipv4Addr::from)
        .collect())
}

/// The required security headers (see [`REQUIRED_SECURITY_HEADERS`]) a response lacks,
/// whatever the case of the names it sends.
#[must_use]
pub fn missing_required_headers(headers: &[(String, String)]) -> Vec<String> {
    REQUIRED_SECURITY_HEADERS
        .iter()
        .filter(|required| {
            !headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(required))
        })
        .map(|required| (*required).to_owned())
        .collect()
}

/// Substrings matching known weak or broken cipher suites.
pub const WEAK_CIPHER_PATTERNS: &[&str] = &["RC4", "3DES", "DES_CBC", "NULL", "EXPORT", "anon"];

/// Default SSH credential pairs to test during Access Control checks.
pub const DEFAULT_SSH_CREDENTIALS: &[(&str, &str)] = &[
    ("root", "root"),
    ("admin", "admin"),
    ("admin", "password"),
    ("root", "toor"),
    ("pi", "raspberry"),
];

/// Default SNMP community strings to test.
pub const DEFAULT_SNMP_COMMUNITIES: &[&str] = &["public", "private", "community"];

/// HTTP security headers required by SecNumCloud hardening guidelines.
pub const REQUIRED_SECURITY_HEADERS: &[&str] = &[
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
];

/// Known CVE entry for banner matching.
#[derive(Debug, Clone)]
pub struct CveEntry {
    /// CVE identifier (e.g. "CVE-2024-6387").
    pub id: &'static str,
    /// CVSS score.
    pub cvss: f32,
    /// Severity label (Critical, High, Medium, Low).
    pub severity: &'static str,
    /// Short summary of the vulnerability.
    pub summary: &'static str,
    /// Affected versions description.
    pub affected_versions: &'static str,
}

/// Matches service name and version against known high-severity vulnerabilities.
#[must_use]
pub fn find_cves_for_software(software: &str, version: &str) -> Vec<CveEntry> {
    let mut matches = Vec::new();

    if software.eq_ignore_ascii_case("OpenSSH") {
        if version_in_range(version, "8.5", "9.7") {
            matches.push(CveEntry {
                id: "CVE-2024-6387",
                cvss: 8.1,
                severity: "High",
                summary: "regreSSHion: Race condition in signal handler allows unauthenticated RCE",
                affected_versions: "8.5p1 - 9.7p1",
            });
        }
        if version_below(version, "9.3.2") {
            matches.push(CveEntry {
                id: "CVE-2023-38408",
                cvss: 9.8,
                severity: "Critical",
                summary: "PKCS#11 provider: RCE via forwarded ssh-agent",
                affected_versions: "< 9.3p2",
            });
        }
        if version_below(version, "9.6") {
            matches.push(CveEntry {
                id: "CVE-2023-48795",
                cvss: 5.9,
                severity: "Medium",
                summary: "Terrapin: Prefix truncation attack on SSH BPP (strict kex bypass)",
                affected_versions: "< 9.6",
            });
        }
    } else if software.eq_ignore_ascii_case("Apache") {
        if version_equals(version, "2.4.49") {
            matches.push(CveEntry {
                id: "CVE-2021-41773",
                cvss: 7.5,
                severity: "High",
                summary: "Path traversal and file disclosure in Apache HTTP Server 2.4.49",
                affected_versions: "2.4.49",
            });
        }
        if version_below(version, "2.4.56") {
            matches.push(CveEntry {
                id: "CVE-2023-25690",
                cvss: 9.8,
                severity: "Critical",
                summary: "HTTP request smuggling via mod_proxy with RewriteRule",
                affected_versions: "< 2.4.56",
            });
        }
    } else if software.eq_ignore_ascii_case("nginx") {
        if version_in_range(version, "0.6.18", "1.20.0") {
            matches.push(CveEntry {
                id: "CVE-2021-23017",
                cvss: 7.7,
                severity: "High",
                summary: "DNS resolver off-by-one heap write allows RCE",
                affected_versions: "0.6.18 - 1.20.0",
            });
        }
        if version_below(version, "1.23.2") {
            matches.push(CveEntry {
                id: "CVE-2022-41741",
                cvss: 7.8,
                severity: "High",
                summary: "Memory corruption via crafted mp4 file (ngx_http_mp4_module)",
                affected_versions: "< 1.23.2",
            });
        }
    } else if software.eq_ignore_ascii_case("MySQL") && version_below(version, "8.0.33") {
        matches.push(CveEntry {
            id: "CVE-2023-21980",
            cvss: 7.1,
            severity: "High",
            summary: "Client: buffer overflow in C API",
            affected_versions: "< 8.0.33",
        });
    } else if software.eq_ignore_ascii_case("PostgreSQL") {
        if version_below(version, "17.1") {
            matches.push(CveEntry {
                id: "CVE-2024-10979",
                cvss: 8.8,
                severity: "High",
                summary: "Arbitrary code execution via environment variable manipulation in PL/Perl",
                affected_versions: "< 17.1 / < 16.5 / < 15.9",
            });
        }
        if version_below(version, "16.1") {
            matches.push(CveEntry {
                id: "CVE-2023-5869",
                cvss: 8.8,
                severity: "High",
                summary: "Buffer overflow in integer overflow in array modification",
                affected_versions: "< 16.1",
            });
        }
    } else if software.eq_ignore_ascii_case("Microsoft IIS")
        && (version.starts_with("10.") || version == "10")
    {
        matches.push(CveEntry {
            id: "CVE-2022-21907",
            cvss: 9.8,
            severity: "Critical",
            summary: "HTTP Protocol Stack (http.sys) RCE in trailer support",
            affected_versions: "IIS 10.0 (Win Server 2022)",
        });
    }

    matches
}

// ── Banner Parsing & Version Helpers ─────────────────────────────────

/// Parses a service banner and extracts the detected software name and normalized version.
#[must_use]
pub fn parse_banner(banner: &str) -> Option<(&'static str, String)> {
    let lower = banner.to_ascii_lowercase();

    if let Some(pos) = lower.find("openssh") {
        let after = &banner[pos + 7..];
        let v = extract_version_after_delim(after);
        return Some(("OpenSSH", v));
    }

    if lower.contains("apache") || lower.contains("httpd") {
        let (pos, len) = if let Some(p) = lower.find("apache") {
            (p, 6)
        } else if let Some(p) = lower.find("httpd") {
            (p, 5)
        } else {
            (0, 0)
        };
        let after = &banner[pos + len..];
        let v = extract_version_after_delim(after);
        return Some(("Apache", v));
    }

    if let Some(pos) = lower.find("nginx") {
        let after = &banner[pos + 5..];
        let v = extract_version_after_delim(after);
        return Some(("nginx", v));
    }

    if lower.contains("microsoft-iis") || lower.contains("iis") {
        let pos = lower.find("iis").unwrap_or(0);
        let after = &banner[pos + 3..];
        let v = extract_version_after_delim(after);
        return Some(("Microsoft IIS", v));
    }

    if let Some(pos) = lower.find("mysql") {
        let after = &banner[pos + 5..];
        let v = extract_version_after_delim(after);
        return Some(("MySQL", v));
    }

    if let Some(pos) = lower.find("postgresql") {
        let after = &banner[pos + 10..];
        let v = extract_version_after_delim(after);
        return Some(("PostgreSQL", v));
    }

    None
}

fn extract_version_after_delim(s: &str) -> String {
    let trimmed = s.trim_start_matches(|c: char| c == '/' || c == '_' || c == ' ' || c == '-');
    normalize_version(trimmed)
}

/// Normalizes a version string by taking leading digits and dots, stripping suffix letters ("8.9p1" -> "8.9").
#[must_use]
pub fn normalize_version(raw: &str) -> String {
    let mut out = String::new();
    let mut last_was_dot = false;

    for c in raw.chars() {
        if c.is_ascii_digit() {
            out.push(c);
            last_was_dot = false;
        } else if c == '.' && !last_was_dot && !out.is_empty() {
            out.push('.');
            last_was_dot = true;
        } else {
            break;
        }
    }

    out.trim_end_matches('.').to_string()
}

/// Parses a version string into an array of numeric components.
#[must_use]
pub fn parse_version(v: &str) -> Vec<u32> {
    let norm = normalize_version(v);
    if norm.is_empty() {
        return Vec::new();
    }

    norm.split('.')
        .filter_map(|part| part.parse::<u32>().ok())
        .collect()
}

/// Compares two numeric version slices component by component.
#[must_use]
pub fn compare_versions(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let va = a.get(i).copied().unwrap_or(0);
        let vb = b.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

/// Checks if version is strictly below a threshold.
#[must_use]
pub fn version_below(version: &str, threshold: &str) -> bool {
    let v = parse_version(version);
    let t = parse_version(threshold);
    !v.is_empty() && !t.is_empty() && compare_versions(&v, &t).is_lt()
}

/// Checks if version is within an inclusive range [from, to].
#[must_use]
pub fn version_in_range(version: &str, from: &str, to: &str) -> bool {
    let v = parse_version(version);
    let f = parse_version(from);
    let t = parse_version(to);
    !v.is_empty()
        && !f.is_empty()
        && !t.is_empty()
        && compare_versions(&v, &f).is_ge()
        && compare_versions(&v, &t).is_le()
}

/// Checks if version equals a target version.
#[must_use]
pub fn version_equals(version: &str, target: &str) -> bool {
    let v = parse_version(version);
    let t = parse_version(target);
    !v.is_empty() && !t.is_empty() && compare_versions(&v, &t).is_eq()
}

// ── Chapter Builders ─────────────────────────────────────────────────

/// Builds the default definition of Chapter 9: Network Security.
#[must_use]
pub fn build_network_chapter(chapter_name: String, check_names: [String; 4]) -> AuditChapter {
    let [name1, name2, name3, name4] = check_names;
    AuditChapter {
        id: "NET".to_string(),
        name: chapter_name,
        secnumcloud_ref: "SecNumCloud 3.2 - 9.1 Network Architecture".to_string(),
        checks: vec![
            AuditCheck {
                id: "NET-01".to_string(),
                name: name1,
                secnumcloud_clause: "9.1.2".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
            AuditCheck {
                id: "NET-02".to_string(),
                name: name2,
                secnumcloud_clause: "9.1.3".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
            AuditCheck {
                id: "NET-03".to_string(),
                name: name3,
                secnumcloud_clause: "9.1.4".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
            AuditCheck {
                id: "NET-04".to_string(),
                name: name4,
                secnumcloud_clause: "9.1.1".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
        ],
    }
}

/// Builds the default definition of Chapter 10: Cryptography.
#[must_use]
pub fn build_crypto_chapter(chapter_name: String, check_names: [String; 4]) -> AuditChapter {
    let [name1, name2, name3, name4] = check_names;
    AuditChapter {
        id: "CRY".to_string(),
        name: chapter_name,
        secnumcloud_ref: "SecNumCloud 3.2 - 10.1 Cryptographic Controls".to_string(),
        checks: vec![
            AuditCheck {
                id: "CRY-01".to_string(),
                name: name1,
                secnumcloud_clause: "10.1.1".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
            AuditCheck {
                id: "CRY-02".to_string(),
                name: name2,
                secnumcloud_clause: "10.1.2".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
            AuditCheck {
                id: "CRY-03".to_string(),
                name: name3,
                secnumcloud_clause: "10.1.3".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
            AuditCheck {
                id: "CRY-04".to_string(),
                name: name4,
                secnumcloud_clause: "10.1.4".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
        ],
    }
}

/// Builds the default definition of Chapter 11: Access Control.
#[must_use]
pub fn build_access_chapter(chapter_name: String, check_names: [String; 3]) -> AuditChapter {
    let [name1, name2, name3] = check_names;
    AuditChapter {
        id: "ACC".to_string(),
        name: chapter_name,
        secnumcloud_ref: "SecNumCloud 3.2 - 9.2 Access Management".to_string(),
        checks: vec![
            AuditCheck {
                id: "ACC-01".to_string(),
                name: name1,
                secnumcloud_clause: "9.2.3".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
            AuditCheck {
                id: "ACC-02".to_string(),
                name: name2,
                secnumcloud_clause: "9.2.4".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
            AuditCheck {
                id: "ACC-03".to_string(),
                name: name3,
                secnumcloud_clause: "9.2.5".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: false,
            },
        ],
    }
}

/// Builds the default definition of Chapter 12: Operations Security.
#[must_use]
pub fn build_operations_chapter(chapter_name: String, check_names: [String; 4]) -> AuditChapter {
    let [name1, name2, name3, name4] = check_names;
    AuditChapter {
        id: "OPS".to_string(),
        name: chapter_name,
        secnumcloud_ref: "SecNumCloud 3.2 - 12.1 Operational Procedures".to_string(),
        checks: vec![
            AuditCheck {
                id: "OPS-01".to_string(),
                name: name1,
                secnumcloud_clause: "12.1.1".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: true,
            },
            AuditCheck {
                id: "OPS-02".to_string(),
                name: name2,
                secnumcloud_clause: "12.1.2".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: true,
            },
            AuditCheck {
                id: "OPS-03".to_string(),
                name: name3,
                secnumcloud_clause: "12.6.1".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: true,
            },
            AuditCheck {
                id: "OPS-04".to_string(),
                name: name4,
                secnumcloud_clause: "12.1.3".to_string(),
                status: AuditStatus::Skipped,
                summary: String::new(),
                evidence: Vec::new(),
                is_informational: true,
            },
        ],
    }
}

// ── Export Helpers ───────────────────────────────────────────────────

/// Generates an RFC 4180 compliant CSV string containing all audit checks and their evidence.
#[must_use]
pub fn build_csv_export(report: &AuditReport) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("Chapter,CheckID,CheckName,Clause,Status,Host,Detail,RawData\r\n");

    for chapter in &report.chapters {
        for check in &chapter.checks {
            if check.evidence.is_empty() {
                append_csv_row(
                    &mut out,
                    &chapter.name,
                    &check.id,
                    &check.name,
                    &check.secnumcloud_clause,
                    check.status.code(),
                    "",
                    &check.summary,
                    "",
                );
            } else {
                for ev in &check.evidence {
                    append_csv_row(
                        &mut out,
                        &chapter.name,
                        &check.id,
                        &check.name,
                        &check.secnumcloud_clause,
                        check.status.code(),
                        &ev.host,
                        &ev.detail,
                        &ev.raw_data,
                    );
                }
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn append_csv_row(
    out: &mut String,
    chapter: &str,
    check_id: &str,
    check_name: &str,
    clause: &str,
    status: &str,
    host: &str,
    detail: &str,
    raw_data: &str,
) {
    out.push_str(&super::csv_cell::quoted(chapter));
    out.push(',');
    out.push_str(&super::csv_cell::quoted(check_id));
    out.push(',');
    out.push_str(&super::csv_cell::quoted(check_name));
    out.push(',');
    out.push_str(&super::csv_cell::quoted(clause));
    out.push(',');
    out.push_str(&super::csv_cell::quoted(status));
    out.push(',');
    out.push_str(&super::csv_cell::quoted(host));
    out.push(',');
    out.push_str(&super::csv_cell::quoted(detail));
    out.push(',');
    out.push_str(&super::csv_cell::quoted(raw_data));
    out.push_str("\r\n");
}

/// Localized text for the standalone HTML report, supplied by the UI so the document is
/// written in the language the application currently shows (the `lang` attribute, the
/// title and headings, the field labels, the status badges as the C# report writes them),
/// while the CSV keeps the machine codes `PASS`/`WARN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlLabels {
    /// BCP-47 language code for the document's `lang` attribute (e.g. "en", "fr", "es").
    pub lang: String,
    /// The `<title>` of the document.
    pub document_title: String,
    /// The `<h1>` heading.
    pub heading: String,
    /// Label preceding the overall compliance percentage.
    pub compliance_label: String,
    /// Label for the passing-count figure.
    pub pass_label: String,
    /// Label for the warning-count figure.
    pub warn_label: String,
    /// Label for the failing-count figure.
    pub fail_label: String,
    /// Label for the count of checks that could not run.
    pub error_label: String,
    /// What is shown instead of a percentage when no check counts.
    pub no_score_label: String,
    /// How a percentage is written, `{percent}` standing for the number.
    pub percent_label: String,
    /// Word after a check's clause saying it is informational and not scored.
    pub informational_label: String,
    /// Word preceding a check's SecNumCloud clause.
    pub clause_label: String,
    /// Footer attribution line.
    pub generated_by: String,
    /// Badge text of a passing check (C# `AuditStatusPass`).
    pub badge_pass: String,
    /// Badge text of a warning check (C# `AuditStatusWarn`).
    pub badge_warn: String,
    /// Badge text of a failing check (C# `AuditStatusFail`).
    pub badge_fail: String,
    /// Badge text of a check that could not run (C# `AuditStatusError`).
    pub badge_error: String,
    /// Badge text of a skipped check (C# `AuditStatusSkip`).
    pub badge_skip: String,
}

impl HtmlLabels {
    /// The badge text shown for `status`; the machine code stays in the CSS class and the CSV.
    fn badge(&self, status: AuditStatus) -> &str {
        match status {
            AuditStatus::Pass => &self.badge_pass,
            AuditStatus::Warning => &self.badge_warn,
            AuditStatus::Fail => &self.badge_fail,
            AuditStatus::Error => &self.badge_error,
            AuditStatus::Skipped => &self.badge_skip,
        }
    }
}

/// Generates a self-contained standalone HTML report for auditor presentation.
#[must_use]
pub fn build_html_export(report: &AuditReport, labels: &HtmlLabels) -> String {
    let mut html = String::with_capacity(8192);
    html.push_str("<!DOCTYPE html>\n<html lang=\"");
    html.push_str(&escape_html(&labels.lang));
    html.push_str("\">\n<head>\n");
    html.push_str("<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    html.push_str(&format!(
        "<title>{}</title>\n",
        escape_html(&labels.document_title)
    ));
    html.push_str("<style>\n");
    html.push_str(":root { --pass: #28a745; --warn: #ffc107; --fail: #dc3545; --error: #6f42c1; --skip: #6c757d; --bg: #ffffff; --card: #f8f9fa; --border: #dee2e6; }\n");
    html.push_str("body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 1000px; margin: 0 auto; padding: 2rem; color: #212529; background: var(--bg); }\n");
    html.push_str(".header { border-bottom: 2px solid var(--border); padding-bottom: 1rem; margin-bottom: 2rem; }\n");
    html.push_str(".badge { display: inline-block; padding: 0.25rem 0.6rem; border-radius: 4px; font-weight: 600; font-size: 0.85rem; color: #fff; }\n");
    html.push_str(".badge-pass { background-color: var(--pass); }\n");
    html.push_str(".badge-warn { background-color: var(--warn); color: #000; }\n");
    html.push_str(".badge-fail { background-color: var(--fail); }\n");
    html.push_str(".badge-error { background-color: var(--error); }\n");
    html.push_str(".badge-skip { background-color: var(--skip); }\n");
    html.push_str(".chapter { margin-bottom: 2rem; border: 1px solid var(--border); border-radius: 6px; overflow: hidden; }\n");
    html.push_str(".chapter-header { background: var(--card); padding: 0.8rem 1.2rem; font-weight: 600; display: flex; justify-content: space-between; border-bottom: 1px solid var(--border); }\n");
    html.push_str(".check { padding: 0.8rem 1.2rem; border-bottom: 1px solid var(--border); }\n");
    html.push_str(".check:last-child { border-bottom: none; }\n");
    html.push_str(".evidence { margin-top: 0.5rem; background: var(--card); padding: 0.5rem; border-radius: 4px; font-family: monospace; font-size: 0.85rem; }\n");
    html.push_str("</style>\n</head>\n<body>\n");

    // Header
    html.push_str("<div class=\"header\">\n");
    html.push_str(&format!("<h1>{}</h1>\n", escape_html(&labels.heading)));
    html.push_str(&format!(
        "<p><strong>{}:</strong> {} | <strong>{}:</strong> {} | <strong>{}:</strong> {} | <strong>{}:</strong> {} | <strong>{}:</strong> {}</p>\n",
        escape_html(&labels.compliance_label),
        report.compliance_percent().map_or_else(
            || escape_html(&labels.no_score_label),
            |percent| escape_html(&labels.percent_label)
                .replace(PERCENT_PLACEHOLDER, &percent.to_string())
        ),
        escape_html(&labels.pass_label),
        report.total_pass(),
        escape_html(&labels.warn_label),
        report.total_warn(),
        escape_html(&labels.fail_label),
        report.total_fail(),
        escape_html(&labels.error_label),
        report.total_error()
    ));
    html.push_str("</div>\n");

    // Chapters
    for ch in &report.chapters {
        html.push_str("<div class=\"chapter\">\n");
        html.push_str(&format!(
            "<div class=\"chapter-header\"><span>{} ({})</span><span>{}: {} | {}: {} | {}: {} | {}: {}</span></div>\n",
            escape_html(&ch.name),
            escape_html(&ch.secnumcloud_ref),
            escape_html(&labels.pass_label),
            ch.pass_count(),
            escape_html(&labels.warn_label),
            ch.warn_count(),
            escape_html(&labels.fail_label),
            ch.fail_count(),
            escape_html(&labels.error_label),
            ch.error_count()
        ));

        for check in &ch.checks {
            let badge_cls = match check.status {
                AuditStatus::Pass => "badge-pass",
                AuditStatus::Warning => "badge-warn",
                AuditStatus::Fail => "badge-fail",
                AuditStatus::Error => "badge-error",
                AuditStatus::Skipped => "badge-skip",
            };

            html.push_str("<div class=\"check\">\n");
            let informational = if check.is_informational {
                format!(" - {}", escape_html(&labels.informational_label))
            } else {
                String::new()
            };
            html.push_str(&format!(
                "<div><span class=\"badge {}\">{}</span> <strong>[{}] {}</strong> ({} {}{})</div>\n",
                badge_cls,
                escape_html(labels.badge(check.status)),
                escape_html(&check.id),
                escape_html(&check.name),
                escape_html(&labels.clause_label),
                escape_html(&check.secnumcloud_clause),
                informational
            ));
            if !check.summary.is_empty() {
                html.push_str(&format!("<p>{}</p>\n", escape_html(&check.summary)));
            }
            for ev in &check.evidence {
                html.push_str(&format!(
                    "<div class=\"evidence\"><strong>{}</strong>: {}</div>\n",
                    escape_html(&ev.host),
                    escape_html(&ev.detail)
                ));
            }
            html.push_str("</div>\n");
        }
        html.push_str("</div>\n");
    }

    html.push_str(&format!(
        "<p style=\"text-align:center;color:#6c757d;font-size:0.85rem;\">{}</p>\n",
        escape_html(&labels.generated_by)
    ));
    html.push_str("</body>\n</html>\n");
    html
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

// ── Unit Tests ───────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_banner_detects_common_software_and_versions() {
        assert_eq!(
            parse_banner("SSH-2.0-OpenSSH_9.3p1 Debian-1"),
            Some(("OpenSSH", "9.3".to_string()))
        );
        assert_eq!(
            parse_banner("Apache/2.4.49 (Unix)"),
            Some(("Apache", "2.4.49".to_string()))
        );
        assert_eq!(
            parse_banner("nginx/1.20.1"),
            Some(("nginx", "1.20.1".to_string()))
        );
        assert_eq!(
            parse_banner("Microsoft-IIS/10.0"),
            Some(("Microsoft IIS", "10.0".to_string()))
        );
    }

    #[test]
    fn version_comparison_logic_works_correctly() {
        assert!(version_below("8.9", "9.0"));
        assert!(version_below("9.3.1", "9.3.2"));
        assert!(!version_below("9.4", "9.3.2"));

        assert!(version_in_range("8.6", "8.5", "9.7"));
        assert!(version_in_range("8.5", "8.5", "9.7"));
        assert!(version_in_range("9.7", "8.5", "9.7"));
        assert!(!version_in_range("9.8", "8.5", "9.7"));

        assert!(version_equals("2.4.49", "2.4.49"));
        assert!(!version_equals("2.4.50", "2.4.49"));
    }

    #[test]
    fn find_cves_identifies_vulnerable_versions() {
        let cves = find_cves_for_software("OpenSSH", "8.9");
        assert!(!cves.is_empty());
        assert!(cves.iter().any(|c| c.id == "CVE-2024-6387"));
        assert!(cves.iter().any(|c| c.id == "CVE-2023-38408"));

        let secure_openssh = find_cves_for_software("OpenSSH", "9.8");
        assert!(secure_openssh.is_empty());
    }

    fn check(id: &str, status: AuditStatus, is_informational: bool) -> AuditCheck {
        AuditCheck {
            id: id.to_string(),
            name: id.to_string(),
            secnumcloud_clause: "9.1.2".to_string(),
            status,
            summary: String::new(),
            evidence: vec![],
            is_informational,
        }
    }

    fn report_of(checks: Vec<AuditCheck>) -> AuditReport {
        AuditReport {
            start_time: "2026-10-14T12:00:00Z".to_string(),
            end_time: "2026-10-14T12:02:00Z".to_string(),
            scope: AuditScope::default(),
            chapters: vec![AuditChapter {
                id: "NET".to_string(),
                name: "Network".to_string(),
                secnumcloud_ref: "9.1".to_string(),
                checks,
            }],
        }
    }

    #[test]
    fn compliance_calculation_reflects_pass_ratio() {
        let mut report = report_of(vec![
            check("NET-01", AuditStatus::Pass, false),
            check("NET-02", AuditStatus::Fail, false),
        ]);

        assert_eq!(report.total_checks(), 2);
        assert_eq!(report.total_pass(), 1);
        assert_eq!(report.total_fail(), 1);
        assert_eq!(report.compliance_percent(), Some(50));

        report.chapters[0].checks[1].status = AuditStatus::Pass;
        assert_eq!(report.compliance_percent(), Some(100));
    }

    #[test]
    fn the_score_leaves_out_skipped_and_informational_checks() {
        // One pass among four checks of which one is skipped and one informational: the
        // score is over the two that count, not over four.
        let report = report_of(vec![
            check("NET-01", AuditStatus::Pass, false),
            check("NET-02", AuditStatus::Fail, false),
            check("NET-03", AuditStatus::Skipped, false),
            check("OPS-01", AuditStatus::Fail, true),
        ]);
        assert_eq!(report.compliance_percent(), Some(50));
        assert_eq!(
            report.total_fail(),
            1,
            "the informational fail is not counted"
        );
        assert_eq!(report.total_pass(), 1);
    }

    #[test]
    fn an_audit_where_nothing_was_tested_has_no_score_not_zero() {
        let report = report_of(vec![
            check("NET-01", AuditStatus::Skipped, false),
            check("OPS-01", AuditStatus::Pass, true),
        ]);
        assert_eq!(report.compliance_percent(), None);
        assert_eq!(report_of(vec![]).compliance_percent(), None);
    }

    #[test]
    fn an_error_counts_in_the_score_and_has_its_own_counter() {
        let report = report_of(vec![
            check("NET-01", AuditStatus::Pass, false),
            check("NET-02", AuditStatus::Error, false),
            check("NET-03", AuditStatus::Error, true),
        ]);
        assert_eq!(report.total_error(), 1);
        assert_eq!(report.chapters[0].error_count(), 1);
        assert_eq!(report.compliance_percent(), Some(50));
    }

    #[test]
    fn the_operations_checks_are_informational() {
        let chapter = build_operations_chapter(
            "Ops".to_string(),
            [
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "d".to_string(),
            ],
        );
        assert!(chapter.checks.iter().all(|c| c.is_informational));
        let crypto = build_crypto_chapter(
            "Cry".to_string(),
            [
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "d".to_string(),
            ],
        );
        assert!(crypto.checks.iter().all(|c| !c.is_informational));
    }

    #[test]
    fn a_report_saved_before_the_flag_existed_reads_as_scored() {
        let json = r#"{"id":"NET-01","name":"n","secnumcloud_clause":"9","status":"Pass","summary":"","evidence":[]}"#;
        let check: AuditCheck = serde_json::from_str(json).expect("an old check");
        assert!(!check.is_informational);
    }

    #[test]
    fn an_endpoint_check_never_passes_what_it_did_not_read() {
        assert_eq!(endpoint_status(0, 0, 0), AuditStatus::Skipped);
        assert_eq!(endpoint_status(0, 0, 3), AuditStatus::Skipped);
        assert_eq!(endpoint_status(0, 2, 3), AuditStatus::Warning);
        assert_eq!(endpoint_status(0, 3, 3), AuditStatus::Pass);
        assert_eq!(endpoint_status(1, 2, 3), AuditStatus::Fail);
        // A finding is certain whatever else was unread.
        assert_eq!(endpoint_status(1, 1, 3), AuditStatus::Fail);
    }

    #[test]
    fn required_headers_are_found_whatever_their_case() {
        let headers = vec![
            (
                "strict-transport-security".to_owned(),
                "max-age=1".to_owned(),
            ),
            ("X-FRAME-OPTIONS".to_owned(), "DENY".to_owned()),
        ];
        assert_eq!(
            missing_required_headers(&headers),
            vec!["Content-Security-Policy", "X-Content-Type-Options"]
        );
        assert_eq!(
            missing_required_headers(&[]).len(),
            REQUIRED_SECURITY_HEADERS.len()
        );
    }

    #[test]
    fn html_export_shows_errors_no_score_and_informational_checks() {
        let report = report_of(vec![
            check("OPS-01", AuditStatus::Skipped, true),
            check("NET-01", AuditStatus::Error, false),
        ]);
        let mut report = report;
        report.chapters[0].checks[1].status = AuditStatus::Skipped;
        let labels = HtmlLabels {
            lang: "en".to_string(),
            document_title: "t".to_string(),
            heading: "h".to_string(),
            compliance_label: "Compliance".to_string(),
            pass_label: "Pass".to_string(),
            warn_label: "Warn".to_string(),
            fail_label: "Fail".to_string(),
            error_label: "Error".to_string(),
            no_score_label: "No score".to_string(),
            percent_label: "{percent} %".to_string(),
            informational_label: "Informational".to_string(),
            clause_label: "Clause".to_string(),
            generated_by: "g".to_string(),
            badge_pass: "PASS".to_string(),
            badge_warn: "WARN".to_string(),
            badge_fail: "FAIL".to_string(),
            badge_error: "ERROR".to_string(),
            badge_skip: "SKIP".to_string(),
        };
        let html = build_html_export(&report, &labels);
        assert!(html.contains("<strong>Compliance:</strong> No score"));
        assert!(html.contains("<strong>Error:</strong> 0"));
        assert!(html.contains("(Clause 9.1.2 - Informational)"));
        assert!(!html.contains("0%"));
    }

    #[test]
    fn html_export_writes_the_percentage_with_the_label_pattern() {
        let report = report_of(vec![
            check("NET-01", AuditStatus::Pass, false),
            check("NET-02", AuditStatus::Fail, false),
        ]);
        let labels = HtmlLabels {
            lang: "en".to_string(),
            document_title: "t".to_string(),
            heading: "h".to_string(),
            compliance_label: "Compliance".to_string(),
            pass_label: "Pass".to_string(),
            warn_label: "Warn".to_string(),
            fail_label: "Fail".to_string(),
            error_label: "Error".to_string(),
            no_score_label: "No score".to_string(),
            percent_label: "{percent} %".to_string(),
            informational_label: "Informational".to_string(),
            clause_label: "Clause".to_string(),
            generated_by: "g".to_string(),
            badge_pass: "PASS".to_string(),
            badge_warn: "WARN".to_string(),
            badge_fail: "FAIL".to_string(),
            badge_error: "ERROR".to_string(),
            badge_skip: "SKIP".to_string(),
        };
        let html = build_html_export(&report, &labels);
        assert!(html.contains("<strong>Compliance:</strong> 50 %"));
        assert!(!html.contains(PERCENT_PLACEHOLDER));
    }

    #[test]
    fn sha1_md5_and_md2_signatures_are_weak() {
        for weak in [
            "sha1RSA",
            "sha1ECDSA",
            "md5RSA",
            "SHA-1",
            "1.2.840.113549.1.1.2",
        ] {
            assert!(is_weak_signature_algorithm(weak), "{weak}");
        }
        for fine in [
            "sha256RSA",
            "sha384ECDSA",
            "Ed25519",
            "RSASSA-PSS",
            "1.2.840.113549.1.1.11",
        ] {
            assert!(!is_weak_signature_algorithm(fine), "{fine}");
        }
    }

    #[test]
    fn csv_export_generates_valid_structure() {
        let report = AuditReport {
            start_time: "2026-10-14T12:00:00Z".to_string(),
            end_time: "2026-10-14T12:02:00Z".to_string(),
            scope: AuditScope::default(),
            chapters: vec![AuditChapter {
                id: "NET".to_string(),
                name: "Network Security".to_string(),
                secnumcloud_ref: "9.1".to_string(),
                checks: vec![AuditCheck {
                    id: "NET-01".to_string(),
                    name: "Open Ports".to_string(),
                    secnumcloud_clause: "9.1.2".to_string(),
                    status: AuditStatus::Pass,
                    summary: "All clean".to_string(),
                    evidence: vec![AuditEvidence {
                        host: "10.0.0.1".to_string(),
                        detail: "Port 22 open".to_string(),
                        raw_data: "OpenSSH 9.3".to_string(),
                    }],
                    is_informational: false,
                }],
            }],
        };

        let csv = build_csv_export(&report);
        assert!(csv.starts_with("Chapter,CheckID,CheckName,Clause,Status,Host,Detail,RawData"));
        assert!(csv.contains("\"Network Security\",\"NET-01\",\"Open Ports\",\"9.1.2\",\"PASS\",\"10.0.0.1\",\"Port 22 open\",\"OpenSSH 9.3\""));
    }

    #[test]
    fn html_export_contains_essential_elements() {
        let report = AuditReport {
            start_time: "2026-10-14T12:00:00Z".to_string(),
            end_time: "2026-10-14T12:02:00Z".to_string(),
            scope: AuditScope::default(),
            chapters: vec![AuditChapter {
                id: "NET".to_string(),
                name: "Network Security".to_string(),
                secnumcloud_ref: "9.1".to_string(),
                checks: vec![AuditCheck {
                    id: "NET-01".to_string(),
                    name: "Open Ports".to_string(),
                    secnumcloud_clause: "9.1.2".to_string(),
                    status: AuditStatus::Pass,
                    summary: "All clean".to_string(),
                    evidence: vec![],
                    is_informational: false,
                }],
            }],
        };

        let labels = HtmlLabels {
            lang: "fr".to_string(),
            document_title: "Rapport SecNumCloud".to_string(),
            heading: "SecNumCloud v3.2 - Rapport de conformite".to_string(),
            compliance_label: "Conformite".to_string(),
            pass_label: "Reussite".to_string(),
            warn_label: "Avertissement".to_string(),
            fail_label: "Echec".to_string(),
            error_label: "Erreur".to_string(),
            no_score_label: "Pas de score".to_string(),
            percent_label: "{percent} %".to_string(),
            informational_label: "Informatif".to_string(),
            clause_label: "Clause".to_string(),
            generated_by: "Genere par Heimdall".to_string(),
            badge_pass: "REUSSI".to_string(),
            badge_warn: "AVERT.".to_string(),
            badge_fail: "ECHEC".to_string(),
            badge_error: "ERREUR".to_string(),
            badge_skip: "IGNORE".to_string(),
        };
        let html = build_html_export(&report, &labels);
        assert!(html.starts_with("<!DOCTYPE html>"));
        // The lang attribute, title and labels come from the supplied localization.
        assert!(html.contains("<html lang=\"fr\">"));
        assert!(html.contains("SecNumCloud v3.2 - Rapport de conformite"));
        assert!(html.contains("Conformite"));
        assert!(html.contains("NET-01"));
        // The badge shows the localized word (as the C# report), the CSS class keeps the code.
        assert!(html.contains("<span class=\"badge badge-pass\">REUSSI</span>"));
        assert!(!html.contains(">PASS<"));
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    fn service(port: u16, name: Option<&str>, banner: Option<&str>) -> DiscoveredService {
        DiscoveredService {
            port,
            is_open: true,
            service_name: name.map(str::to_owned),
            banner: banner.map(str::to_owned),
            cert_subject: None,
            cert_expiry: None,
            cert_expired: false,
            cert_expires_soon: false,
            cert_sig_algo: None,
            cert_sans: Vec::new(),
        }
    }

    #[test]
    fn dsa_and_sha1_rsa_host_keys_are_insecure() {
        let advertised = names(&["ssh-ed25519", "SSH-DSS", "rsa-sha2-512", "ssh-rsa"]);
        assert_eq!(
            insecure_ssh_host_keys(&advertised),
            names(&["SSH-DSS", "ssh-rsa"])
        );
        assert!(insecure_ssh_host_keys(&names(&["ssh-ed25519", "rsa-sha2-256"])).is_empty());
    }

    #[test]
    fn the_ssh_host_key_verdict_follows_the_csharp_rule() {
        let modern = names(&["rsa-sha2-512", "rsa-sha2-256", "ssh-ed25519"]);
        assert_eq!(
            ssh_host_key_verdict(&modern, Some(3072)),
            SshHostKeyVerdict::Strong
        );
        assert_eq!(
            ssh_host_key_verdict(&modern, Some(2048)),
            SshHostKeyVerdict::Strong
        );
        assert_eq!(
            ssh_host_key_verdict(&modern, Some(1024)),
            SshHostKeyVerdict::Weak
        );
        assert_eq!(
            ssh_host_key_verdict(&modern, None),
            SshHostKeyVerdict::SizeUnread
        );
        assert_eq!(
            ssh_host_key_verdict(&names(&["ssh-ed25519", "ssh-dss"]), None),
            SshHostKeyVerdict::Weak
        );
        // No RSA key, nothing weak: there is no size to read.
        assert_eq!(
            ssh_host_key_verdict(&names(&["ssh-ed25519"]), None),
            SshHostKeyVerdict::Strong
        );
    }

    #[test]
    fn an_ssh_service_is_found_by_port_name_or_banner() {
        assert!(is_ssh_service(&service(22, None, None)));
        assert!(is_ssh_service(&service(2222, Some("SSH"), None)));
        assert!(is_ssh_service(&service(
            2222,
            None,
            Some("SSH-2.0-OpenSSH_9.6")
        )));
        assert!(!is_ssh_service(&service(
            8080,
            Some("http"),
            Some("HTTP/1.1 200 OK")
        )));
        let mut closed = service(22, None, None);
        closed.is_open = false;
        assert!(!is_ssh_service(&closed));
    }

    #[test]
    fn a_subnet_expands_to_its_usable_hosts_within_the_caps() {
        assert_eq!(
            expand_audit_subnet("192.168.1.0/24").map(|h| h.len()),
            Some(254)
        );
        assert_eq!(
            expand_audit_subnet("10.0.0.0/16").map(|h| h.len()),
            Some(65_534)
        );
        assert_eq!(expand_audit_subnet("10.0.0.0/30").map(|h| h.len()), Some(2));
        // The address may be any of the subnet's: the network is masked.
        let masked = expand_audit_subnet("192.168.1.77/29").expect("a /29");
        assert_eq!(
            masked.first().map(ToString::to_string).as_deref(),
            Some("192.168.1.73")
        );
        assert_eq!(
            masked.last().map(ToString::to_string).as_deref(),
            Some("192.168.1.78")
        );
        // /31 is both addresses, /32 the one.
        assert_eq!(
            expand_audit_subnet("10.0.0.4/31")
                .map(|h| h.iter().map(ToString::to_string).collect::<Vec<_>>()),
            Some(names(&["10.0.0.4", "10.0.0.5"]))
        );
        assert_eq!(
            expand_audit_subnet("192.168.1.10/32")
                .map(|h| h.iter().map(ToString::to_string).collect::<Vec<_>>()),
            Some(names(&["192.168.1.10"]))
        );
    }

    #[test]
    fn a_subnet_outside_the_caps_or_unreadable_expands_to_nothing() {
        for bad in [
            "10.0.0.0/15",
            "10.0.0.0/8",
            "10.0.0.0/0",
            "192.168.1.0/33",
            "192.168.1.0/99",
            "not-a-subnet/24",
            "fe80::/64",
            "10.0.0.0/24/",
            "10.0.0.0/ 24",
            "10.0.0.0/+24",
            "10.0.0.0/",
            "10.0.0.0",
            "0.0.0.0/24",
            "127.0.0.1/32",
            "127.0.5.0/24",
            "224.0.0.0/24",
            "239.1.2.3/32",
            "255.255.255.255/32",
        ] {
            assert_eq!(expand_audit_subnet(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_range_where_nearly_everything_answers_is_suspicious() {
        assert!(mostly_alive(250, 254));
        assert!(!mostly_alive(228, 254), "exactly 90 percent is not more");
        assert!(!mostly_alive(100, 254));
        assert!(!mostly_alive(8, 8), "too few addresses to say");
    }

    #[test]
    fn the_scope_is_host_lines_or_one_subnet() {
        let hosts =
            parse_scope("\n  \nhost-a.example.test\r\n# note\n2001:db8::1\n").expect("hosts");
        assert_eq!(
            hosts.targets,
            names(&["host-a.example.test", "2001:db8::1"])
        );
        assert_eq!(hosts.subnet, None);

        let subnet = parse_scope("192.168.1.10/32").expect("one host subnet");
        assert!(subnet.targets.is_empty());
        assert_eq!(subnet.subnet.as_deref(), Some("192.168.1.10/32"));
    }

    #[test]
    fn a_bad_scope_gets_its_own_problem_in_a_fixed_order() {
        for line in ["not-a-subnet/24", "fe80::/64", "10.0.0.0/24/", "10.0.0.0/"] {
            assert_eq!(
                parse_scope(line).unwrap_err(),
                ScopeProblem::Subnet,
                "{line}"
            );
        }
        for line in ["192.168.1.0/99", "10.0.0.0/8", "10.0.0.0/15"] {
            assert_eq!(
                parse_scope(line).unwrap_err(),
                ScopeProblem::SubnetPrefix,
                "{line}"
            );
        }
        for line in [
            "127.0.0.0/24",
            "127.0.0.1/32",
            "0.0.0.0/24",
            "224.0.0.0/24",
            "255.255.255.255/32",
        ] {
            assert_eq!(
                parse_scope(line).unwrap_err(),
                ScopeProblem::SubnetReserved,
                "{line}"
            );
        }
        for line in [
            "https://example.com/x",
            "server.example.test/",
            "\\\\server\\share",
            "/",
        ] {
            assert_eq!(parse_scope(line).unwrap_err(), ScopeProblem::Url, "{line}");
        }
        for line in ["host:443", "[::1]:443", "[::1]"] {
            assert_eq!(
                parse_scope(line).unwrap_err(),
                ScopeProblem::HostPort,
                "{line}"
            );
        }
        for line in ["fe80::1%12", "[fe80::1%eth0]"] {
            assert_eq!(
                parse_scope(line).unwrap_err(),
                ScopeProblem::ZoneId,
                "{line}"
            );
        }
        // The target error comes before the mixed scope error.
        assert_eq!(
            parse_scope("192.168.1.0/24\nhttps://example.com/x").unwrap_err(),
            ScopeProblem::Url
        );
        assert_eq!(
            parse_scope("192.168.1.0/24\nserver.example.test").unwrap_err(),
            ScopeProblem::Mixed
        );
        assert_eq!(
            parse_scope("192.168.1.0/24\r\n192.168.2.0/24").unwrap_err(),
            ScopeProblem::Mixed
        );
    }
}
