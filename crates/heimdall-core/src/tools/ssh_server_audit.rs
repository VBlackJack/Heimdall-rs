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

//! The SSH server audit engine, as the C# `Heimdall.Core.Security.SshServerAuditEngine`
//! (v2026.121401): grades the algorithm name-lists an SSH server announces in its
//! `SSH_MSG_KEXINIT` against ANSSI / `SecNumCloud` baselines, post-quantum readiness and the
//! Terrapin attack (CVE-2023-48795), and writes the text, CSV and HTML reports and an
//! `sshd_config` hardening drop-in.
//!
//! The fleet audit of the C# engine (batch reports, baselines, drift) is not ported: it needs
//! the saved profiles and the gateways of the app, which this tool does not take.
//!
//! The engine only decides; every sentence the user reads is chosen by the caller from the
//! [`FindingKind`] and the [`AlgorithmNote`], so it can be translated. Everything here treats
//! the snapshot as hostile input: the server's names are only compared, never interpreted, and
//! the drop-in only ever writes names from its own tables.

use std::fmt::Write as _;

use super::csv_cell;
use super::notes_storage::escape_html;

/// The key exchange name a server lists to say it implements strict KEX (Terrapin mitigation).
const STRICT_KEX_SERVER_EXTENSION: &str = "kex-strict-s-v00@openssh.com";
/// The cipher that, without strict KEX, leaves a server open to Terrapin.
const CHACHA20_POLY1305: &str = "chacha20-poly1305@openssh.com";
/// What a key exchange name that only signals an extension starts with.
const EXT_INFO_PREFIX: &str = "ext-info-";
/// What the banner of an SSH protocol 1 server starts with.
const SSH1_BANNER_PREFIX: &str = "SSH-1.";
/// What the names of the ECDSA host key algorithms start with.
const ECDSA_HOST_KEY_PREFIX: &str = "ecdsa-";
/// The comment value of an empty banner or host in the drop-in.
const EMPTY_COMMENT_VALUE: &str = "-";

/// Key exchange names that only signal a protocol feature and are never negotiated (besides
/// `ext-info-*` and strict KEX). Dropbear: the "first KEX packet follows" guess.
const KEX_PSEUDO_ALGORITHMS: [&str; 1] = ["kexguess2@matt.ucc.asn.au"];

/// RFC 10042 and OpenSSH hybrid post-quantum key exchanges.
const POST_QUANTUM_KEX: [&str; 5] = [
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
];

const STRONG_KEX: [&str; 8] = [
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group-exchange-sha256",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
];

const INSECURE_KEX: [&str; 6] = [
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g==",
    "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==",
    "gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g==",
];

const STRONG_HOST_KEYS: [&str; 16] = [
    "ssh-ed25519",
    "ssh-ed25519-cert-v01@openssh.com",
    "sk-ssh-ed25519@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "rsa-sha2-512",
    "rsa-sha2-512-cert-v01@openssh.com",
    "rsa-sha2-256",
    "rsa-sha2-256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
];

const INSECURE_HOST_KEYS: [&str; 4] = [
    "ssh-dss",
    "ssh-dss-cert-v01@openssh.com",
    "ssh-rsa",
    "ssh-rsa-cert-v01@openssh.com",
];

const STRONG_CIPHERS: [&str; 6] = [
    CHACHA20_POLY1305,
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-ctr",
    "aes192-ctr",
    "aes128-ctr",
];

const STRONG_MACS: [&str; 3] = [
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "umac-128-etm@openssh.com",
];

const ACCEPTABLE_MACS: [&str; 3] = ["hmac-sha2-512", "hmac-sha2-256", "umac-128@openssh.com"];

/// Substrings that make a cipher name broken or legacy (lower case).
const INSECURE_CIPHER_PARTS: [&str; 4] = ["arcfour", "3des", "blowfish", "cast128"];
/// Substrings that make a MAC name weak or truncated (lower case).
const INSECURE_MAC_PARTS: [&str; 4] = ["md5", "sha1", "-96", "umac-64"];

/// How many insecure algorithms make the grade F, as the C# `ComputeGrade`.
const INSECURE_COUNT_FOR_F: usize = 3;
/// How many weak algorithms make the grade C, as the C# `ComputeGrade`.
const WEAK_COUNT_FOR_C: usize = 3;

/// The recommended key exchanges of the drop-in, in the order sshd should prefer them.
const DROP_IN_KEX_ORDER: [&str; 6] = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
];

const DROP_IN_HOST_KEY_ORDER: [&str; 12] = [
    "ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
];

/// The public key algorithms the drop-in lets sshd accept from clients.
const DROP_IN_PUBKEY_ALGORITHMS: &str = "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com";

/// The hardened `sshd_config` profile shown under every report, as the C#
/// `BuildRecommendedSshdConfig`. A configuration file, not a sentence of the interface.
pub const RECOMMENDED_SSHD_CONFIG: &str = "# Hardened OpenSSH server profile (ANSSI / SecNumCloud + PQ-ready)\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256\nCiphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr\nMACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com";

/// The header of the CSV report, as the C# `FormatCsvReport`: a data format, not interface text.
pub const CSV_HEADER: &str =
    "Host,Port,Banner,Grade,AnssiCompliant,PostQuantumKex,StrictKex,Category,Algorithm,Rating,Note";

/// Security rating of an advertised algorithm, as the C# `SshAlgorithmRating`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rating {
    /// A hybrid post-quantum key exchange.
    PostQuantum,
    /// Strong.
    Strong,
    /// Acceptable.
    Acceptable,
    /// Weak or deprecated.
    Weak,
    /// Insecure.
    Insecure,
}

impl Rating {
    /// The C# enum name, as the CSV and the reports write it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PostQuantum => "PostQuantum",
            Self::Strong => "Strong",
            Self::Acceptable => "Acceptable",
            Self::Weak => "Weak",
            Self::Insecure => "Insecure",
        }
    }
}

/// Category of an advertised algorithm, as the C# `SshAlgorithmCategory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// Key exchange.
    KeyExchange,
    /// Host key.
    HostKey,
    /// Encryption (cipher).
    Encryption,
    /// Message authentication code.
    Mac,
    /// Compression.
    Compression,
}

impl Category {
    /// The C# enum name, as the CSV and the reports write it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyExchange => "KeyExchange",
            Self::HostKey => "HostKey",
            Self::Encryption => "Encryption",
            Self::Mac => "Mac",
            Self::Compression => "Compression",
        }
    }
}

/// Severity of a finding, as the C# `SshAuditFindingSeverity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Good.
    Pass,
    /// Information.
    Info,
    /// A warning.
    Warning,
    /// Critical.
    Critical,
}

impl Severity {
    /// The C# enum name, as the text and HTML reports write it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Critical => "Critical",
        }
    }
}

/// Overall letter grade, as the C# `SshAuditGrade`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grade {
    /// A+.
    APlus,
    /// A.
    A,
    /// B.
    B,
    /// C.
    C,
    /// D.
    D,
    /// F.
    F,
}

impl Grade {
    /// The letter, as the C# `GradeToString`.
    #[must_use]
    pub const fn letter(self) -> &'static str {
        match self {
            Self::APlus => "A+",
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::F => "F",
        }
    }
}

/// Why an algorithm got its rating, as the notes of the C# assessments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmNote {
    /// "Hybrid post-quantum KEX".
    PostQuantumHybrid,
    /// "Weak SHA-1 or small DH group".
    Sha1OrSmallDh,
    /// "2048-bit DH group; prefer Curve25519 or ML-KEM".
    Dh2048,
    /// "Legacy SHA-1 or DSA signature".
    LegacyHostKey,
    /// "Broken or legacy cipher".
    BrokenCipher,
    /// "CBC mode deprecated; prefer AEAD or CTR".
    CbcDeprecated,
    /// "Non-EtM MAC; prefer -etm@openssh.com".
    NonEtmMac,
    /// "Weak or truncated MAC".
    WeakMac,
    /// "Pre-authentication zlib; prefer zlib@openssh.com or none".
    PreAuthZlib,
    /// "Not in Heimdall's algorithm tables; check it manually".
    Unknown,
}

/// Security assessment of one advertised algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmAssessment {
    /// The name the server announced.
    pub name: String,
    /// Its category.
    pub category: Category,
    /// Its rating.
    pub rating: Rating,
    /// Why, when there is something to say.
    pub note: Option<AlgorithmNote>,
}

/// What a finding says. The sentence is the caller's, from this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    /// `SSH_PROTO_V1`: the banner announces SSH-1.
    Ssh1Protocol,
    /// `PQ_KEX_SUPPORTED`.
    PostQuantumSupported,
    /// `PQ_KEX_MISSING`.
    PostQuantumMissing,
    /// `STRICT_KEX_SUPPORTED`.
    StrictKexSupported,
    /// `TERRAPIN_EXPOSED`.
    TerrapinExposed,
    /// `UNKNOWN_ALGORITHMS`, with how many.
    UnknownAlgorithms(usize),
    /// `ED25519_HOSTKEY`.
    Ed25519HostKey,
    /// `ED25519_MISSING`.
    Ed25519Missing,
    /// `INSECURE_ALGORITHMS`, with how many.
    InsecureAlgorithms(usize),
    /// `WEAK_ALGORITHMS`, with how many.
    WeakAlgorithms(usize),
    /// `ANSSI_COMPLIANT`.
    AnssiCompliant,
}

impl FindingKind {
    /// The C# finding code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Ssh1Protocol => "SSH_PROTO_V1",
            Self::PostQuantumSupported => "PQ_KEX_SUPPORTED",
            Self::PostQuantumMissing => "PQ_KEX_MISSING",
            Self::StrictKexSupported => "STRICT_KEX_SUPPORTED",
            Self::TerrapinExposed => "TERRAPIN_EXPOSED",
            Self::UnknownAlgorithms(_) => "UNKNOWN_ALGORITHMS",
            Self::Ed25519HostKey => "ED25519_HOSTKEY",
            Self::Ed25519Missing => "ED25519_MISSING",
            Self::InsecureAlgorithms(_) => "INSECURE_ALGORITHMS",
            Self::WeakAlgorithms(_) => "WEAK_ALGORITHMS",
            Self::AnssiCompliant => "ANSSI_COMPLIANT",
        }
    }
}

/// An actionable finding of the audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What it says.
    pub kind: FindingKind,
}

/// The raw name-lists of a server's `SSH_MSG_KEXINIT`, as the C# `SshKexInitSnapshot`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KexInitSnapshot {
    /// The target as labelled by the caller.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The server's identification string.
    pub server_banner: String,
    /// Key exchange algorithms.
    pub key_exchange: Vec<String>,
    /// Host key algorithms.
    pub host_keys: Vec<String>,
    /// Ciphers, client to server.
    pub encryption_c2s: Vec<String>,
    /// Ciphers, server to client.
    pub encryption_s2c: Vec<String>,
    /// MACs, client to server.
    pub mac_c2s: Vec<String>,
    /// MACs, server to client.
    pub mac_s2c: Vec<String>,
    /// Compression, client to server.
    pub compression_c2s: Vec<String>,
    /// Compression, server to client.
    pub compression_s2c: Vec<String>,
}

/// The graded report, as the C# `SshServerAuditReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// What was audited.
    pub snapshot: KexInitSnapshot,
    /// The overall grade.
    pub grade: Grade,
    /// Whether a hybrid post-quantum key exchange is offered.
    pub has_post_quantum_kex: bool,
    /// Whether strict KEX is offered.
    pub has_strict_kex: bool,
    /// Whether the ANSSI / `SecNumCloud` baseline is met.
    pub is_anssi_compliant: bool,
    /// Every algorithm, rated.
    pub algorithms: Vec<AlgorithmAssessment>,
    /// The findings.
    pub findings: Vec<Finding>,
}

/// Whether `name` is in `table`, ignoring ASCII case, as the C# `OrdinalIgnoreCase` sets.
fn in_table(table: &[&str], name: &str) -> bool {
    table.iter().any(|entry| entry.eq_ignore_ascii_case(name))
}

/// Whether `name` holds `part` (lower case), ignoring ASCII case.
fn holds(name: &str, part: &str) -> bool {
    name.to_ascii_lowercase().contains(part)
}

/// Whether `name` starts with `prefix`, ignoring ASCII case.
fn starts_with_ignore_case(name: &str, prefix: &str) -> bool {
    name.len() >= prefix.len()
        && name.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// The names of both directions, first occurrence kept, case ignored, as the C#
/// `Concat().Distinct(OrdinalIgnoreCase)`.
fn distinct_union<'a>(first: &'a [String], second: &'a [String]) -> Vec<&'a str> {
    let mut seen: Vec<&str> = Vec::new();
    for name in first.iter().chain(second) {
        if !seen.iter().any(|kept| kept.eq_ignore_ascii_case(name)) {
            seen.push(name);
        }
    }
    seen
}

fn assessment(
    name: &str,
    category: Category,
    rating: Rating,
    note: Option<AlgorithmNote>,
) -> AlgorithmAssessment {
    AlgorithmAssessment {
        name: name.to_owned(),
        category,
        rating,
        note,
    }
}

fn assess_kex(name: &str) -> AlgorithmAssessment {
    let kex = Category::KeyExchange;
    if in_table(&POST_QUANTUM_KEX, name) {
        assessment(
            name,
            kex,
            Rating::PostQuantum,
            Some(AlgorithmNote::PostQuantumHybrid),
        )
    } else if in_table(&STRONG_KEX, name) {
        assessment(name, kex, Rating::Strong, None)
    } else if in_table(&INSECURE_KEX, name) || holds(name, "sha1") {
        assessment(
            name,
            kex,
            Rating::Insecure,
            Some(AlgorithmNote::Sha1OrSmallDh),
        )
    } else if holds(name, "group14-sha256") {
        assessment(name, kex, Rating::Acceptable, Some(AlgorithmNote::Dh2048))
    } else {
        assessment(name, kex, Rating::Acceptable, Some(AlgorithmNote::Unknown))
    }
}

fn assess_host_key(name: &str) -> AlgorithmAssessment {
    let category = Category::HostKey;
    if in_table(&STRONG_HOST_KEYS, name) {
        assessment(name, category, Rating::Strong, None)
    } else if in_table(&INSECURE_HOST_KEYS, name) {
        assessment(
            name,
            category,
            Rating::Insecure,
            Some(AlgorithmNote::LegacyHostKey),
        )
    } else {
        assessment(
            name,
            category,
            Rating::Acceptable,
            Some(AlgorithmNote::Unknown),
        )
    }
}

fn assess_cipher(name: &str) -> AlgorithmAssessment {
    let category = Category::Encryption;
    if in_table(&STRONG_CIPHERS, name) {
        assessment(name, category, Rating::Strong, None)
    } else if INSECURE_CIPHER_PARTS.iter().any(|part| holds(name, part))
        || name.eq_ignore_ascii_case("none")
    {
        assessment(
            name,
            category,
            Rating::Insecure,
            Some(AlgorithmNote::BrokenCipher),
        )
    } else if holds(name, "-cbc") {
        assessment(
            name,
            category,
            Rating::Weak,
            Some(AlgorithmNote::CbcDeprecated),
        )
    } else {
        assessment(
            name,
            category,
            Rating::Acceptable,
            Some(AlgorithmNote::Unknown),
        )
    }
}

fn assess_mac(name: &str) -> AlgorithmAssessment {
    let category = Category::Mac;
    if in_table(&STRONG_MACS, name) {
        assessment(name, category, Rating::Strong, None)
    } else if in_table(&ACCEPTABLE_MACS, name) {
        assessment(
            name,
            category,
            Rating::Acceptable,
            Some(AlgorithmNote::NonEtmMac),
        )
    } else if INSECURE_MAC_PARTS.iter().any(|part| holds(name, part))
        || name.eq_ignore_ascii_case("none")
    {
        assessment(
            name,
            category,
            Rating::Insecure,
            Some(AlgorithmNote::WeakMac),
        )
    } else {
        // The C# rates an unknown MAC Weak, not Acceptable, and still notes it as unknown.
        assessment(name, category, Rating::Weak, Some(AlgorithmNote::Unknown))
    }
}

fn assess_compression(name: &str) -> AlgorithmAssessment {
    let category = Category::Compression;
    if name.eq_ignore_ascii_case("none") || name.eq_ignore_ascii_case("zlib@openssh.com") {
        assessment(name, category, Rating::Strong, None)
    } else if name.eq_ignore_ascii_case("zlib") {
        assessment(
            name,
            category,
            Rating::Weak,
            Some(AlgorithmNote::PreAuthZlib),
        )
    } else {
        assessment(
            name,
            category,
            Rating::Acceptable,
            Some(AlgorithmNote::Unknown),
        )
    }
}

/// The grade of the C# `ComputeGrade`.
fn compute_grade(
    is_ssh1: bool,
    insecure: usize,
    weak: usize,
    terrapin_exposed: bool,
    has_post_quantum_kex: bool,
    has_strict_kex: bool,
    all_core_strong: bool,
) -> Grade {
    if is_ssh1 || insecure >= INSECURE_COUNT_FOR_F {
        Grade::F
    } else if insecure > 0 {
        Grade::D
    } else if weak >= WEAK_COUNT_FOR_C || (weak > 0 && terrapin_exposed) {
        Grade::C
    } else if weak > 0 || terrapin_exposed {
        Grade::B
    } else if has_post_quantum_kex && has_strict_kex && all_core_strong {
        Grade::APlus
    } else {
        Grade::A
    }
}

/// Evaluates a snapshot into a graded report, as the C# `SshServerAuditEngine.Evaluate`.
#[must_use]
pub fn evaluate(snapshot: &KexInitSnapshot) -> Report {
    let has_strict_kex = snapshot
        .key_exchange
        .iter()
        .any(|k| k.eq_ignore_ascii_case(STRICT_KEX_SERVER_EXTENSION));

    let mut algorithms: Vec<AlgorithmAssessment> = Vec::new();
    for kex in &snapshot.key_exchange {
        if starts_with_ignore_case(kex, EXT_INFO_PREFIX)
            || kex.eq_ignore_ascii_case(STRICT_KEX_SERVER_EXTENSION)
            || in_table(&KEX_PSEUDO_ALGORITHMS, kex)
        {
            continue;
        }
        algorithms.push(assess_kex(kex));
    }
    algorithms.extend(snapshot.host_keys.iter().map(|k| assess_host_key(k)));
    algorithms.extend(
        distinct_union(&snapshot.encryption_c2s, &snapshot.encryption_s2c)
            .into_iter()
            .map(assess_cipher),
    );
    algorithms.extend(
        distinct_union(&snapshot.mac_c2s, &snapshot.mac_s2c)
            .into_iter()
            .map(assess_mac),
    );
    algorithms.extend(
        distinct_union(&snapshot.compression_c2s, &snapshot.compression_s2c)
            .into_iter()
            .map(assess_compression),
    );

    let in_category =
        |category: Category| algorithms.iter().filter(move |a| a.category == category);
    let has_post_quantum_kex =
        in_category(Category::KeyExchange).any(|a| a.rating == Rating::PostQuantum);
    let insecure = algorithms
        .iter()
        .filter(|a| a.rating == Rating::Insecure)
        .count();
    let weak = algorithms
        .iter()
        .filter(|a| a.rating == Rating::Weak)
        .count();
    let has_cbc = in_category(Category::Encryption).any(|a| holds(&a.name, "-cbc"));
    let has_chacha =
        in_category(Category::Encryption).any(|a| a.name.eq_ignore_ascii_case(CHACHA20_POLY1305));
    let has_etm = in_category(Category::Mac).any(|a| holds(&a.name, "-etm@"));
    let terrapin_exposed = !has_strict_kex && (has_chacha || (has_cbc && has_etm));
    let has_ed25519 = in_category(Category::HostKey).any(|a| holds(&a.name, "ed25519"));
    let is_ssh1 = starts_with_ignore_case(&snapshot.server_banner, SSH1_BANNER_PREFIX);
    let unknown = algorithms
        .iter()
        .filter(|a| a.note == Some(AlgorithmNote::Unknown))
        .count();
    let all_core_strong = [
        Category::KeyExchange,
        Category::HostKey,
        Category::Encryption,
        Category::Mac,
    ]
    .iter()
    .all(|c| in_category(*c).next().is_some())
        && algorithms
            .iter()
            .filter(|a| a.category != Category::Compression)
            .all(|a| matches!(a.rating, Rating::PostQuantum | Rating::Strong));
    let is_anssi_compliant =
        !is_ssh1 && insecure == 0 && weak == 0 && !terrapin_exposed && all_core_strong;

    let mut findings = Vec::new();
    let mut push = |severity, kind| findings.push(Finding { severity, kind });
    if is_ssh1 {
        push(Severity::Critical, FindingKind::Ssh1Protocol);
    }
    if has_post_quantum_kex {
        push(Severity::Pass, FindingKind::PostQuantumSupported);
    } else {
        push(Severity::Info, FindingKind::PostQuantumMissing);
    }
    if has_strict_kex {
        push(Severity::Pass, FindingKind::StrictKexSupported);
    } else if terrapin_exposed {
        push(Severity::Warning, FindingKind::TerrapinExposed);
    }
    if unknown > 0 {
        push(Severity::Info, FindingKind::UnknownAlgorithms(unknown));
    }
    if has_ed25519 {
        push(Severity::Pass, FindingKind::Ed25519HostKey);
    } else {
        push(Severity::Warning, FindingKind::Ed25519Missing);
    }
    if insecure > 0 {
        push(
            Severity::Critical,
            FindingKind::InsecureAlgorithms(insecure),
        );
    }
    if weak > 0 {
        push(Severity::Warning, FindingKind::WeakAlgorithms(weak));
    }
    if is_anssi_compliant {
        push(Severity::Pass, FindingKind::AnssiCompliant);
    }

    let grade = compute_grade(
        is_ssh1,
        insecure,
        weak,
        terrapin_exposed,
        has_post_quantum_kex,
        has_strict_kex,
        all_core_strong,
    );
    Report {
        snapshot: snapshot.clone(),
        grade,
        has_post_quantum_kex,
        has_strict_kex,
        is_anssi_compliant,
        algorithms,
        findings,
    }
}

/// Labels of the text and HTML reports, in the user's language. The caller fills them from its
/// translations; the values the report holds (algorithm names, ratings, severities) are not
/// translated, as in the C#.
#[derive(Debug, Clone)]
pub struct ReportLabels {
    /// BCP-47 language code for the HTML `lang` attribute (e.g. "en", "fr", "es").
    pub lang: String,
    /// The title with the target in it ("SSH Server Audit - host:port").
    pub title: String,
    /// "Banner".
    pub banner: String,
    /// "Grade".
    pub grade: String,
    /// "ANSSI / SecNumCloud".
    pub anssi: String,
    /// "Post-Quantum KEX".
    pub post_quantum: String,
    /// "Strict KEX (Terrapin)".
    pub strict_kex: String,
    /// "PASS".
    pub pass: String,
    /// "FAIL".
    pub fail: String,
    /// "YES".
    pub yes: String,
    /// "NO".
    pub no: String,
    /// "Findings".
    pub findings: String,
    /// "Advertised Algorithms".
    pub algorithms: String,
    /// "Recommended sshd_config hardening".
    pub recommended: String,
    /// Table header "Category".
    pub column_category: String,
    /// Table header "Algorithm".
    pub column_algorithm: String,
    /// Table header "Rating".
    pub column_rating: String,
    /// Table header "Notes".
    pub column_notes: String,
}

/// The sentences of a report: a finding's message and an algorithm note's.
pub struct Sentences<'a> {
    /// The message of a finding.
    pub finding: &'a dyn Fn(&Finding) -> String,
    /// The text of an algorithm note.
    pub note: &'a dyn Fn(AlgorithmNote) -> String,
}

/// The plain-text report, as the C# `FormatTextReport`.
#[must_use]
pub fn format_text_report(
    report: &Report,
    labels: &ReportLabels,
    sentences: &Sentences<'_>,
    new_line: &str,
) -> String {
    let flag = |on: bool, yes: &str, no: &str| if on { yes.to_owned() } else { no.to_owned() };
    let mut out = String::new();
    let mut line = |text: &str| {
        out.push_str(text);
        out.push_str(new_line);
    };
    line(&labels.title);
    line(&format!(
        "{}: {}",
        labels.banner, report.snapshot.server_banner
    ));
    line(&format!("{}: {}", labels.grade, report.grade.letter()));
    line(&format!(
        "{}: {}",
        labels.anssi,
        flag(report.is_anssi_compliant, &labels.pass, &labels.fail)
    ));
    line(&format!(
        "{}: {}",
        labels.post_quantum,
        flag(report.has_post_quantum_kex, &labels.yes, &labels.no)
    ));
    line(&format!(
        "{}: {}",
        labels.strict_kex,
        flag(report.has_strict_kex, &labels.yes, &labels.no)
    ));
    line("");
    line(&format!("{}:", labels.findings));
    for finding in &report.findings {
        line(&format!(
            "  [{}] {}",
            finding.severity.name(),
            (sentences.finding)(finding)
        ));
    }
    line("");
    line(&format!("{}:", labels.algorithms));
    for algorithm in &report.algorithms {
        let note = algorithm
            .note
            .map(|note| format!(" ({})", (sentences.note)(note)))
            .unwrap_or_default();
        line(&format!(
            "  [{}] {} => {}{}",
            algorithm.category.name(),
            algorithm.name,
            algorithm.rating.name(),
            note
        ));
    }
    line("");
    line(&format!("{}:", labels.recommended));
    line(RECOMMENDED_SSHD_CONFIG);
    out
}

/// The CSV report, as the C# `FormatCsvReport`: one row per algorithm, every text cell quoted
/// and neutralised against spreadsheet formulas.
#[must_use]
pub fn format_csv_report(
    report: &Report,
    note_text: &dyn Fn(AlgorithmNote) -> String,
    new_line: &str,
) -> String {
    let snapshot = &report.snapshot;
    let mut out = String::from(CSV_HEADER);
    out.push_str(new_line);
    for algorithm in &report.algorithms {
        let cells = [
            csv_cell::quoted(&snapshot.host),
            snapshot.port.to_string(),
            csv_cell::quoted(&snapshot.server_banner),
            csv_cell::quoted(report.grade.letter()),
            report.is_anssi_compliant.to_string(),
            report.has_post_quantum_kex.to_string(),
            report.has_strict_kex.to_string(),
            csv_cell::quoted(algorithm.category.name()),
            csv_cell::quoted(&algorithm.name),
            csv_cell::quoted(algorithm.rating.name()),
            csv_cell::quoted(&algorithm.note.map(note_text).unwrap_or_default()),
        ];
        out.push_str(&cells.join(","));
        out.push_str(new_line);
    }
    out
}

/// The standalone HTML report, as the C# `FormatHtmlReport`: every value is encoded.
#[must_use]
pub fn format_html_report(
    report: &Report,
    labels: &ReportLabels,
    sentences: &Sentences<'_>,
    new_line: &str,
) -> String {
    let yes_no = |on: bool| if on { &labels.yes } else { &labels.no };
    let mut html = String::new();
    let mut line = |text: &str| {
        html.push_str(text);
        html.push_str(new_line);
    };
    line("<!DOCTYPE html>");
    line(&format!(
        "<html lang=\"{}\"><head><meta charset=\"utf-8\">",
        escape_html(&labels.lang)
    ));
    line(&format!("<title>{}</title>", escape_html(&labels.title)));
    line(
        "<style>body{font-family:Segoe UI,Arial,sans-serif;background:#1e1e2e;color:#cdd6f4;margin:24px;}h1,h2{color:#89b4fa;}table{border-collapse:collapse;width:100%;margin:12px 0;}th,td{border:1px solid #45475a;padding:6px 10px;text-align:left;}th{background:#313244;}pre{background:#181825;padding:12px;border-radius:6px;overflow-x:auto;}.badge{display:inline-block;padding:4px 10px;border-radius:4px;font-weight:bold;background:#313244;margin-right:8px;}</style>",
    );
    line("</head><body>");
    line(&format!("<h1>{}</h1>", escape_html(&labels.title)));
    line(&format!(
        "<p><span class=\"badge\">{}: {}</span>",
        escape_html(&labels.grade),
        escape_html(report.grade.letter())
    ));
    line(&format!(
        "<span class=\"badge\">{}: {}</span>",
        escape_html(&labels.anssi),
        escape_html(if report.is_anssi_compliant {
            &labels.pass
        } else {
            &labels.fail
        })
    ));
    line(&format!(
        "<span class=\"badge\">{}: {}</span>",
        escape_html(&labels.post_quantum),
        escape_html(yes_no(report.has_post_quantum_kex))
    ));
    line(&format!(
        "<span class=\"badge\">{}: {}</span></p>",
        escape_html(&labels.strict_kex),
        escape_html(yes_no(report.has_strict_kex))
    ));
    line(&format!(
        "<p><strong>{}:</strong> <code>{}</code></p>",
        escape_html(&labels.banner),
        escape_html(&report.snapshot.server_banner)
    ));
    line(&format!("<h2>{}</h2><ul>", escape_html(&labels.findings)));
    for finding in &report.findings {
        line(&format!(
            "<li><strong>[{}]</strong> {}</li>",
            escape_html(finding.severity.name()),
            escape_html(&(sentences.finding)(finding))
        ));
    }
    line(&format!(
        "</ul><h2>{}</h2><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        escape_html(&labels.algorithms),
        escape_html(&labels.column_category),
        escape_html(&labels.column_algorithm),
        escape_html(&labels.column_rating),
        escape_html(&labels.column_notes)
    ));
    for algorithm in &report.algorithms {
        let note = algorithm.note.map(sentences.note).unwrap_or_default();
        line(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            escape_html(algorithm.category.name()),
            escape_html(&algorithm.name),
            escape_html(algorithm.rating.name()),
            escape_html(&note)
        ));
    }
    line(&format!(
        "</tbody></table><h2>{}</h2>",
        escape_html(&labels.recommended)
    ));
    line(&format!(
        "<pre>{}</pre>",
        escape_html(RECOMMENDED_SSHD_CONFIG)
    ));
    line("</body></html>");
    html
}

/// A value of the snapshot as one line of a comment: control characters become spaces, so a
/// hostile banner cannot start a directive of its own.
fn single_line_comment(value: &str) -> String {
    if value.trim().is_empty() {
        return EMPTY_COMMENT_VALUE.to_owned();
    }
    let flat: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    flat.trim().to_owned()
}

/// The recommended names, in the recommended order, that any offered list holds (case
/// sensitive: sshd matches names that way).
fn keep_recommended<'a>(order: &[&'a str], offered: &[&[String]]) -> Vec<&'a str> {
    order
        .iter()
        .copied()
        .filter(|name| offered.iter().any(|list| list.iter().any(|o| o == name)))
        .collect()
}

fn push_directive(out: &mut String, keyword: &str, order: &[&str], offered: &[&[String]]) {
    let kept = keep_recommended(order, offered);
    if kept.is_empty() {
        let _ = writeln!(
            out,
            "# {keyword} not set: none of the recommended algorithms is offered by this server"
        );
    } else {
        let _ = writeln!(out, "{keyword} {}", kept.join(","));
    }
}

/// `Ciphers`, with ChaCha20-Poly1305 left out, and said so, when the server offers no strict
/// KEX: without it that cipher is what leaves the server open to Terrapin.
fn push_cipher_directive(out: &mut String, has_strict_kex: bool, c2s: &[String], s2c: &[String]) {
    let offers_chacha = c2s.iter().chain(s2c).any(|name| name == CHACHA20_POLY1305);
    let mut order: Vec<&str> = STRONG_CIPHERS.to_vec();
    if !has_strict_kex && offers_chacha {
        let without: Vec<&str> = order
            .iter()
            .copied()
            .filter(|name| *name != CHACHA20_POLY1305)
            .collect();
        if keep_recommended(&without, &[c2s, s2c]).is_empty() {
            let _ = writeln!(
                out,
                "# {CHACHA20_POLY1305} left out of Ciphers: it is the only recommended cipher this server offers, so no Ciphers line is written (a list without it would leave no cipher)."
            );
            let _ = writeln!(
                out,
                "# This server does not offer strict KEX, so it stays open to Terrapin (CVE-2023-48795). First make the server offer another cipher (for example aes256-gcm@openssh.com) or enable strict KEX (OpenSSH 9.6 or later), then audit again."
            );
            push_directive(out, "Ciphers", &without, &[c2s, s2c]);
            return;
        }
        order = without;
        let _ = writeln!(
            out,
            "# {CHACHA20_POLY1305} left out: this server does not offer strict KEX, so it would stay open to Terrapin (CVE-2023-48795)."
        );
        let _ = writeln!(
            out,
            "# Update OpenSSH to 9.6 or later (or a distribution build with the strict KEX backport), then audit again before adding it back."
        );
    }
    push_directive(out, "Ciphers", &order, &[c2s, s2c]);
}

/// `HostKeyAlgorithms`, only when a recommended name that is not ECDSA is offered (an
/// ECDSA-only list is left to the server's own default).
fn push_host_key_directive(out: &mut String, offered: &[String]) {
    let kept = keep_recommended(&DROP_IN_HOST_KEY_ORDER, &[offered]);
    if kept
        .iter()
        .all(|name| name.starts_with(ECDSA_HOST_KEY_PREFIX))
    {
        let _ = writeln!(
            out,
            "# HostKeyAlgorithms not set: this server offers no Ed25519 or RSA SHA-2 host key algorithm"
        );
    } else {
        let _ = writeln!(out, "HostKeyAlgorithms {}", kept.join(","));
    }
}

/// A ready-to-deploy `/etc/ssh/sshd_config.d/00-heimdall-hardening.conf`, as the C#
/// `GenerateHardeningDropIn`: only recommended algorithms the audited server offered, in the
/// recommended order, never a name taken from the server. Lines end with `\n`. A configuration
/// file, whose comments are English as the C# writes them.
#[must_use]
pub fn generate_hardening_drop_in(report: &Report) -> String {
    let snapshot = &report.snapshot;
    let mut out = String::new();
    let _ = writeln!(out, "# /etc/ssh/sshd_config.d/00-heimdall-hardening.conf");
    let _ = writeln!(
        out,
        "# Target audited: {}:{} (Current grade: {})",
        single_line_comment(&snapshot.host),
        snapshot.port,
        report.grade.letter()
    );
    let _ = writeln!(
        out,
        "# Server banner: {}",
        single_line_comment(&snapshot.server_banner)
    );
    let _ = writeln!(
        out,
        "# Validate before reload: sudo sshd -t -f /etc/ssh/sshd_config && sudo systemctl reload sshd"
    );
    let _ = writeln!(
        out,
        "# sshd keeps the first value it obtains for each keyword; files in sshd_config.d are read in name order, so 00- wins."
    );
    let _ = writeln!(
        out,
        "# Requires /etc/ssh/sshd_config to Include sshd_config.d/*.conf before it sets these keywords (Debian, Ubuntu, RHEL 9 default)."
    );
    let _ = writeln!(
        out,
        "# KexAlgorithms, Ciphers and MACs list only the recommended algorithms this server offered when audited."
    );
    let _ = writeln!(
        out,
        "# HostKeyAlgorithms lists only the recommended host key algorithms this server offered when audited."
    );
    out.push('\n');
    push_directive(
        &mut out,
        "KexAlgorithms",
        &DROP_IN_KEX_ORDER,
        &[&snapshot.key_exchange],
    );
    push_host_key_directive(&mut out, &snapshot.host_keys);
    let _ = writeln!(
        out,
        "# PubkeyAcceptedAlgorithms needs OpenSSH 8.5 or later; remove this line on an older server."
    );
    let _ = writeln!(out, "PubkeyAcceptedAlgorithms {DROP_IN_PUBKEY_ALGORITHMS}");
    push_cipher_directive(
        &mut out,
        report.has_strict_kex,
        &snapshot.encryption_c2s,
        &snapshot.encryption_s2c,
    );
    push_directive(
        &mut out,
        "MACs",
        &STRONG_MACS,
        &[&snapshot.mac_c2s, &snapshot.mac_s2c],
    );
    let _ = writeln!(out, "Compression delayed");
    out
}

#[cfg(test)]
mod tests;
