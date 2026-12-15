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

//! The TLS/SSL Auditor engine, as the C# `Heimdall.Core.Security.TlsAuditEngine`:
//! protocol version support evaluation (SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3),
//! TLS 1.2 cipher suite enumeration, Perfect Forward Secrecy (PFS) checks,
//! server certificate inspection, security grading (A+ to F, T for unreachable),
//! and audit findings generation.
//!
//! Pure analysis engine: thread-safe, stateless, and fully covered with unit tests.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::doc_markdown,
    clippy::fn_params_excessive_bools,
    clippy::module_name_repetitions,
    clippy::redundant_closure_for_method_calls,
    clippy::too_many_lines
)]

use std::fmt;

use super::legacy_tls::RENEGOTIATION_INFO_SCSV;

/// Overall TLS configuration grade (A+ is best, F is worst, T is unreachable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsGrade {
    APlus,
    A,
    B,
    C,
    D,
    F,
    T,
}

impl fmt::Display for TlsGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(grade_to_str(*self))
    }
}

/// Converts a [`TlsGrade`] to its short display string.
#[must_use]
pub const fn grade_to_str(grade: TlsGrade) -> &'static str {
    match grade {
        TlsGrade::APlus => "A+",
        TlsGrade::A => "A",
        TlsGrade::B => "B",
        TlsGrade::C => "C",
        TlsGrade::D => "D",
        TlsGrade::F => "F",
        TlsGrade::T => "T",
    }
}

/// Rating category for a TLS protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProtocolRating {
    Strong,
    Weak,
    Critical,
}

/// Strength classification for a cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherStrength {
    Strong,
    Acceptable,
    Weak,
}

/// Severity level for a TLS audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsFindingSeverity {
    Pass,
    Info,
    Warning,
    Critical,
}

/// Structured kind of TLS finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsFindingKind {
    /// SSL 3.0 is supported - vulnerable to POODLE attack.
    Ssl3Supported,
    /// TLS 1.0 is supported - deprecated since 2020.
    Tls10Supported,
    /// TLS 1.1 is supported - deprecated since 2020.
    Tls11Supported,
    /// TLS 1.3 is not supported - recommended for best security.
    NoTls13,
    /// TLS 1.3 could not be tested: nothing is said of it (C# `ToolTlsAuditFindingTls13NotTested`).
    Tls13NotTested,
    /// No cipher suite could be tested: the grade is capped at A, never A+.
    CiphersNotTested,
    /// Weak cipher suite detected.
    WeakCipher(String),
    /// Non-PFS cipher suites accepted.
    NoPfs,
    /// Strong TLS configuration - only modern protocols and ciphers.
    AllGood,
}

/// A single finding from the TLS audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFinding {
    pub severity: TlsFindingSeverity,
    pub kind: TlsFindingKind,
}

/// TLS protocol version identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsProtocol {
    Ssl3,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl TlsProtocol {
    /// The canonical display name of the protocol version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ssl3 => "SSL 3.0",
            Self::Tls10 => "TLS 1.0",
            Self::Tls11 => "TLS 1.1",
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        }
    }

    /// The default rating for this protocol version.
    #[must_use]
    pub const fn rating(self) -> TlsProtocolRating {
        match self {
            Self::Ssl3 => TlsProtocolRating::Critical,
            Self::Tls10 | Self::Tls11 => TlsProtocolRating::Weak,
            Self::Tls12 | Self::Tls13 => TlsProtocolRating::Strong,
        }
    }

    /// The 16-bit TLS protocol version number.
    #[must_use]
    pub const fn version_code(self) -> u16 {
        match self {
            Self::Ssl3 => 0x0300,
            Self::Tls10 => 0x0301,
            Self::Tls11 => 0x0302,
            Self::Tls12 => 0x0303,
            Self::Tls13 => 0x0304,
        }
    }
}

/// Protocol versions to test, from weakest to strongest.
pub const PROTOCOL_DEFINITIONS: [TlsProtocol; 5] = [
    TlsProtocol::Ssl3,
    TlsProtocol::Tls10,
    TlsProtocol::Tls11,
    TlsProtocol::Tls12,
    TlsProtocol::Tls13,
];

/// Outcome of probing a protocol version or a cipher suite: three states, so that a probe
/// that could not be made is never reported as a server refusing (C# `TlsProbeStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProbeStatus {
    Supported,
    NotSupported,
    NotTested,
}

/// Result of a single protocol version test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsProtocolTestResult {
    pub name: String,
    pub status: TlsProbeStatus,
    pub rating: TlsProtocolRating,
}

impl TlsProtocolTestResult {
    /// Whether the server was seen speaking this version.
    #[must_use]
    pub fn supported(&self) -> bool {
        self.status == TlsProbeStatus::Supported
    }
}

/// What one hand-built hello got back, before it is read as a verdict (C# `TlsHelloVerdict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloOutcome {
    /// A `ServerHello` for what was offered.
    Accepted,
    /// A TLS answer that is no acceptance: an alert, or another version chosen.
    Refused,
    /// The connection ended with no byte.
    Closed,
    /// The connection was reset right after the hello.
    Reset,
    /// No TLS answer could be read: connection failure, timeout, or bytes that are not TLS.
    Unread,
}

impl HelloOutcome {
    /// Whether the host spoke TLS back, which proves a refusal elsewhere is a real one.
    #[must_use]
    pub const fn answered(self) -> bool {
        matches!(self, Self::Accepted | Self::Refused)
    }
}

/// The status of every probe of one host, read once all are made: an ended connection
/// (reset or EOF right after the hello) is a refusal once the same host has answered another
/// probe, as Windows SChannel resets a disabled version; before any answer it proves nothing,
/// so it is "not tested".
#[must_use]
pub fn classify_outcomes(outcomes: &[HelloOutcome]) -> Vec<TlsProbeStatus> {
    let host_answered = outcomes.iter().any(|o| o.answered());
    outcomes
        .iter()
        .map(|outcome| classify_outcome(*outcome, host_answered))
        .collect()
}

/// The status of one probe, given whether the same host has answered TLS in another.
#[must_use]
pub const fn classify_outcome(outcome: HelloOutcome, host_answered: bool) -> TlsProbeStatus {
    match outcome {
        HelloOutcome::Accepted => TlsProbeStatus::Supported,
        HelloOutcome::Refused => TlsProbeStatus::NotSupported,
        HelloOutcome::Closed | HelloOutcome::Reset if host_answered => TlsProbeStatus::NotSupported,
        HelloOutcome::Closed | HelloOutcome::Reset | HelloOutcome::Unread => {
            TlsProbeStatus::NotTested
        }
    }
}

/// Reads the first bytes a server sent back to a probe of `expected_protocol`.
#[must_use]
pub fn outcome_of_answer(response: &[u8], expected_protocol: TlsProtocol) -> HelloOutcome {
    if is_server_hello_accepted(response, expected_protocol) {
        return HelloOutcome::Accepted;
    }
    // An alert or a handshake record of major version 3 is TLS speaking; anything else is not.
    let is_tls_record = response.len() >= 3
        && (response[0] == RECORD_ALERT || response[0] == RECORD_HANDSHAKE)
        && response[1] == 3;
    if !is_tls_record {
        return HelloOutcome::Unread;
    }
    // A warning-level alert (unrecognized_name, say) does not refuse the hello: only a fatal
    // one does, and an alert whose level is not there says nothing.
    if response[0] == RECORD_ALERT && response.get(ALERT_LEVEL_AT) != Some(&ALERT_LEVEL_FATAL) {
        return HelloOutcome::Unread;
    }
    HelloOutcome::Refused
}

/// Where the level of an alert stands in its record: after the five bytes of the header.
const ALERT_LEVEL_AT: usize = 5;
/// The level of a fatal alert.
const ALERT_LEVEL_FATAL: u8 = 2;

/// What one probe of a single suite found: counted, not counted, or not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteVerdict {
    /// The server chose the very suite offered.
    Accepted,
    /// The server refused it.
    Rejected,
    /// Nothing can be said: no answer was read, or the server chose a suite never offered.
    NotTested,
}

/// The verdict on `offered`, the only suite of a hello, from how the server answered and the
/// suite it chose (read from its `ServerHello`, `None` when none was read).
#[must_use]
pub fn suite_verdict(outcome: HelloOutcome, chosen: Option<u16>, offered: u16) -> SuiteVerdict {
    match outcome {
        HelloOutcome::Accepted => match chosen {
            Some(suite) if suite == offered => SuiteVerdict::Accepted,
            // A suite not offered, or none read: the answer is not to be trusted.
            Some(_) | None => SuiteVerdict::NotTested,
        },
        other if classify_outcome(other, true) == TlsProbeStatus::NotTested => {
            SuiteVerdict::NotTested
        }
        _ => SuiteVerdict::Rejected,
    }
}

/// The record type of an alert, and of a handshake.
const RECORD_ALERT: u8 = 0x15;
const RECORD_HANDSHAKE: u8 = 0x16;

/// What a hello offering weak suites got back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakHello {
    /// The server chose this suite.
    Chose(u16),
    /// A TLS refusal: an alert, or another version than offered.
    Refused,
    /// The connection ended (EOF or reset) with the host known to answer TLS.
    Gone,
    /// Nothing readable: timeout, failure, or no TLS.
    Unread,
}

/// What to do after one weak-suite offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakStep {
    /// The server accepted this suite: take it out of the offer and offer again.
    Accepted(u16),
    /// The server accepts none of what is left: the probe is complete.
    Complete,
    /// The probe cannot say: the weak suites are not all tested.
    Incomplete,
}

/// Reads one answer of the repeated weak-suite offer against what is still offered
/// (C# `ProbeWeakCipherSuitesAsync`): a suite outside the offer ends the probe unfinished, a
/// refusal or an ended connection finishes it.
///
/// A reset (`WeakHello::Gone`) counts as complete on purpose, which diverges from the C#
/// probe: a server that tears the connection down once nothing it likes is offered (Windows
/// `SChannel` does) is refusing the rest of the offer, and treating that as unfinished would
/// cap every such server's grade for a probe that had in fact run to its end.
#[must_use]
pub fn weak_probe_step(hello: WeakHello, remaining: &[u16]) -> WeakStep {
    match hello {
        WeakHello::Chose(suite) if remaining.contains(&suite) => WeakStep::Accepted(suite),
        WeakHello::Chose(_) | WeakHello::Unread => WeakStep::Incomplete,
        WeakHello::Refused | WeakHello::Gone => WeakStep::Complete,
    }
}

/// The weak suites accepted, and whether the offer ran to its end.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WeakProbeResult {
    pub accepted: Vec<u16>,
    pub completed: bool,
}

/// The version the weak suites are offered at: the highest of TLS 1.2, 1.1, 1.0 and SSL 3.0
/// the server was seen speaking, since a server answers a hello at what it speaks.
#[must_use]
pub fn highest_weak_probe_protocol(protocols: &[TlsProtocolTestResult]) -> Option<TlsProtocol> {
    [
        TlsProtocol::Tls12,
        TlsProtocol::Tls11,
        TlsProtocol::Tls10,
        TlsProtocol::Ssl3,
    ]
    .into_iter()
    .find(|protocol| {
        protocols
            .iter()
            .any(|p| p.name == protocol.name() && p.supported())
    })
}

/// How the TLS 1.2 per-suite loop went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tls12SuiteLoop {
    /// A suite probe gave no verdict.
    pub any_not_tested: bool,
    /// The suites the server accepted.
    pub accepted: usize,
}

/// Whether the cipher suites were tested, which decides the A+ cap (C# `TlsAuditViewModel`):
/// a server that accepts no suite at all was not tested, since at least one of the probed
/// ones is what a real TLS 1.2 server takes.
#[must_use]
pub fn ciphers_tested(
    protocols: &[TlsProtocolTestResult],
    tls12_loop: Option<Tls12SuiteLoop>,
    weak_completed: Option<bool>,
) -> bool {
    let status_of = |name: &str| protocols.iter().find(|p| p.name == name).map(|p| p.status);
    let tls12_supported = status_of("TLS 1.2") == Some(TlsProbeStatus::Supported);
    let tls12_not_tested = status_of("TLS 1.2") == Some(TlsProbeStatus::NotTested);
    let tls13_supported = status_of("TLS 1.3") == Some(TlsProbeStatus::Supported);
    let any_supported = protocols.iter().any(|p| p.supported());

    let mut tested = true;
    if tls12_supported {
        tested = tls12_loop.is_some_and(|l| !l.any_not_tested && l.accepted > 0);
    } else if tls12_not_tested || any_supported {
        tested = false;
    }
    if let Some(completed) = weak_completed {
        if !completed {
            tested = false;
        } else if !tls12_supported && !tls12_not_tested && !tls13_supported {
            // A legacy-only server: the weak probe is all there is to test.
            tested = true;
        }
    }
    tested
}

/// Known TLS 1.2 cipher suite entry with IANA identifier and name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownCipherSuite {
    pub id: u16,
    pub name: &'static str,
}

/// The 19 known TLS 1.2 cipher suites to probe, matching C# `KnownTls12CipherSuites`.
pub const KNOWN_TLS12_CIPHER_SUITES: [KnownCipherSuite; 19] = [
    KnownCipherSuite {
        id: 0xC030,
        name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    },
    KnownCipherSuite {
        id: 0xC02F,
        name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    },
    KnownCipherSuite {
        id: 0xC02C,
        name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    },
    KnownCipherSuite {
        id: 0xC02B,
        name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    },
    KnownCipherSuite {
        id: 0x009F,
        name: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    },
    KnownCipherSuite {
        id: 0x009E,
        name: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    },
    KnownCipherSuite {
        id: 0x009D,
        name: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    },
    KnownCipherSuite {
        id: 0x009C,
        name: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    },
    KnownCipherSuite {
        id: 0x003D,
        name: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    },
    KnownCipherSuite {
        id: 0x003C,
        name: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    },
    KnownCipherSuite {
        id: 0x0035,
        name: "TLS_RSA_WITH_AES_256_CBC_SHA",
    },
    KnownCipherSuite {
        id: 0x002F,
        name: "TLS_RSA_WITH_AES_128_CBC_SHA",
    },
    KnownCipherSuite {
        id: 0xC028,
        name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    },
    KnownCipherSuite {
        id: 0xC027,
        name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    },
    KnownCipherSuite {
        id: 0xC014,
        name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    },
    KnownCipherSuite {
        id: 0xC013,
        name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    },
    KnownCipherSuite {
        id: 0x000A,
        name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    },
    KnownCipherSuite {
        id: 0x0005,
        name: "TLS_RSA_WITH_RC4_128_SHA",
    },
    KnownCipherSuite {
        id: 0x0004,
        name: "TLS_RSA_WITH_RC4_128_MD5",
    },
];

/// The weak suites a server must not accept, as C# `TlsHelloProbe.WeakSuites`: RC4, 3DES,
/// DES, export, NULL and anonymous. Offered in repeated multi-suite hellos, never one by one.
pub const WEAK_CIPHER_SUITES: [KnownCipherSuite; 29] = [
    weak(0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
    weak(0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    weak(0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    weak(0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    weak(0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    weak(0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    weak(0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
    weak(0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    weak(0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    weak(0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
    weak(0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"),
    weak(0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA"),
    weak(0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
    weak(0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"),
    weak(0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    weak(0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA"),
    weak(0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    weak(0x0001, "TLS_RSA_WITH_NULL_MD5"),
    weak(0x0002, "TLS_RSA_WITH_NULL_SHA"),
    weak(0x003B, "TLS_RSA_WITH_NULL_SHA256"),
    weak(0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA"),
    weak(0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA"),
    weak(0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"),
    weak(0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"),
    weak(0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"),
    weak(0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA"),
    weak(0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256"),
    weak(0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"),
    weak(0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"),
];

const fn weak(id: u16, name: &'static str) -> KnownCipherSuite {
    KnownCipherSuite { id, name }
}

/// The IANA name of weak suite `id`, when it is one of [`WEAK_CIPHER_SUITES`].
#[must_use]
pub fn weak_suite_name(id: u16) -> Option<&'static str> {
    WEAK_CIPHER_SUITES
        .iter()
        .find(|suite| suite.id == id)
        .map(|suite| suite.name)
}

/// Result of a cipher suite probe with classification details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCipherInfo {
    pub suite_name: String,
    pub strength: CipherStrength,
    pub key_exchange: &'static str,
    pub authentication: &'static str,
    pub encryption: &'static str,
}

/// Summary of a server certificate's key properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCertificateSummary {
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    pub key_size_bits: usize,
}

/// The complete TLS audit outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsAuditResult {
    pub grade: TlsGrade,
    pub protocols: Vec<TlsProtocolTestResult>,
    pub ciphers: Vec<TlsCipherInfo>,
    pub certificate: Option<TlsCertificateSummary>,
    pub findings: Vec<TlsFinding>,
}

/// Classifies a cipher suite name into strength, key exchange, authentication,
/// and encryption components, as C# `TlsAuditEngine.ClassifyCipher` after 37431e4e: DES,
/// NULL, export, RC2 and anonymous suites are Weak, never Acceptable.
#[must_use]
pub fn classify_cipher(name: &str) -> (CipherStrength, &'static str, &'static str, &'static str) {
    let upper = name.to_ascii_uppercase();
    let has = |part: &str| upper.contains(part);

    // ECDHE before DHE (it contains it), the anonymous forms before the plain ones: a
    // `DH_anon` suite must not read as RSA key exchange.
    let kx = if has("ECDHE") {
        "ECDHE"
    } else if has("ECDH_ANON") {
        "ECDH-anon"
    } else if has("DHE") {
        "DHE"
    } else if has("DH_ANON") {
        "DH-anon"
    } else {
        "RSA"
    };

    let auth = if has("ANON") {
        "Anon"
    } else if has("ECDSA") {
        "ECDSA"
    } else if has("DSS") {
        "DSS"
    } else {
        "RSA"
    };

    // 3DES and DES40 before DES, which they contain.
    let enc = if has("NULL") {
        "NULL"
    } else if has("AES_256_GCM") {
        "AES-256-GCM"
    } else if has("AES_128_GCM") {
        "AES-128-GCM"
    } else if has("AES_256_CBC") {
        "AES-256-CBC"
    } else if has("AES_128_CBC") {
        "AES-128-CBC"
    } else if has("3DES") {
        "3DES-CBC"
    } else if has("DES40") {
        "DES40-CBC"
    } else if has("DES") {
        "DES-CBC"
    } else if has("RC4") {
        "RC4"
    } else if has("RC2") {
        "RC2-CBC"
    } else if has("AES") {
        "AES"
    } else {
        "Unknown"
    };

    let weak = ["RC4", "RC2", "DES", "NULL", "EXPORT", "ANON"]
        .iter()
        .any(|part| has(part));

    let strength = if weak {
        CipherStrength::Weak
    } else if (kx == "ECDHE" || kx == "DHE") && enc.contains("GCM") {
        CipherStrength::Strong
    } else {
        CipherStrength::Acceptable
    };

    (strength, kx, auth, enc)
}

/// Builds a [`TlsCipherInfo`] record from a supported suite name.
#[must_use]
pub fn build_cipher_info(suite_name: &str) -> TlsCipherInfo {
    let (strength, key_exchange, authentication, encryption) = classify_cipher(suite_name);
    TlsCipherInfo {
        suite_name: suite_name.to_owned(),
        strength,
        key_exchange,
        authentication,
        encryption,
    }
}

/// Calculates the overall TLS grade based on protocol support and cipher analysis, as C#
/// `TlsAuditEngine.CalculateGrade`: when the cipher suites could not be tested
/// (`ciphers_tested` false) the grade is capped at A, never A+.
#[must_use]
pub fn calculate_grade(
    protocols: &[TlsProtocolTestResult],
    ciphers: &[TlsCipherInfo],
    ciphers_tested: bool,
) -> TlsGrade {
    let ssl3 = protocols
        .iter()
        .any(|p| p.name == "SSL 3.0" && p.supported());
    let tls10 = protocols
        .iter()
        .any(|p| p.name == "TLS 1.0" && p.supported());
    let tls11 = protocols
        .iter()
        .any(|p| p.name == "TLS 1.1" && p.supported());
    let tls12 = protocols
        .iter()
        .any(|p| p.name == "TLS 1.2" && p.supported());
    let tls13 = protocols
        .iter()
        .any(|p| p.name == "TLS 1.3" && p.supported());

    let has_weak_ciphers = ciphers.iter().any(is_weak_cipher);

    let has_cbc_ciphers = ciphers.iter().any(|c| c.suite_name.contains("CBC"));

    let has_non_pfs = ciphers
        .iter()
        .any(|c| !c.suite_name.contains("ECDHE") && !c.suite_name.contains("DHE"));

    if ssl3 {
        return TlsGrade::F;
    }
    if has_weak_ciphers {
        return TlsGrade::D;
    }
    if tls10 || tls11 {
        return TlsGrade::C;
    }
    if has_cbc_ciphers {
        return TlsGrade::B;
    }
    if tls12 && tls13 && !has_non_pfs {
        return if ciphers_tested {
            TlsGrade::APlus
        } else {
            TlsGrade::A
        };
    }
    if tls12 || tls13 {
        return TlsGrade::A;
    }
    TlsGrade::T
}

/// Whether a suite is weak: classified so, or a 3DES or RC4 one.
fn is_weak_cipher(cipher: &TlsCipherInfo) -> bool {
    cipher.strength == CipherStrength::Weak
        || cipher.suite_name.contains("3DES")
        || cipher.suite_name.contains("RC4")
}

/// Builds the structured list of audit findings based on protocol and cipher results.
#[must_use]
pub fn build_findings(
    protocols: &[TlsProtocolTestResult],
    ciphers: &[TlsCipherInfo],
    ciphers_tested: bool,
) -> Vec<TlsFinding> {
    let mut findings = Vec::new();

    if protocols
        .iter()
        .any(|p| p.name == "SSL 3.0" && p.supported())
    {
        findings.push(TlsFinding {
            severity: TlsFindingSeverity::Critical,
            kind: TlsFindingKind::Ssl3Supported,
        });
    }

    if protocols
        .iter()
        .any(|p| p.name == "TLS 1.0" && p.supported())
    {
        findings.push(TlsFinding {
            severity: TlsFindingSeverity::Warning,
            kind: TlsFindingKind::Tls10Supported,
        });
    }

    if protocols
        .iter()
        .any(|p| p.name == "TLS 1.1" && p.supported())
    {
        findings.push(TlsFinding {
            severity: TlsFindingSeverity::Warning,
            kind: TlsFindingKind::Tls11Supported,
        });
    }

    let tls13 = protocols.iter().find(|p| p.name == "TLS 1.3");
    if tls13.is_some_and(|p| p.status == TlsProbeStatus::NotTested) {
        findings.push(TlsFinding {
            severity: TlsFindingSeverity::Warning,
            kind: TlsFindingKind::Tls13NotTested,
        });
    } else if !tls13.is_some_and(TlsProtocolTestResult::supported) {
        findings.push(TlsFinding {
            severity: TlsFindingSeverity::Info,
            kind: TlsFindingKind::NoTls13,
        });
    }

    if !ciphers_tested {
        findings.push(TlsFinding {
            severity: TlsFindingSeverity::Warning,
            kind: TlsFindingKind::CiphersNotTested,
        });
    }

    for weak_cipher in ciphers.iter().filter(|c| is_weak_cipher(c)) {
        findings.push(TlsFinding {
            severity: TlsFindingSeverity::Critical,
            kind: TlsFindingKind::WeakCipher(weak_cipher.suite_name.clone()),
        });
    }

    let non_pfs = ciphers
        .iter()
        .any(|c| !c.suite_name.contains("ECDHE") && !c.suite_name.contains("DHE"));

    if non_pfs {
        findings.push(TlsFinding {
            severity: TlsFindingSeverity::Info,
            kind: TlsFindingKind::NoPfs,
        });
    }

    if findings.is_empty() {
        findings.push(TlsFinding {
            severity: TlsFindingSeverity::Pass,
            kind: TlsFindingKind::AllGood,
        });
    }

    findings
}

/// Builds a binary ClientHello packet for probing a protocol version or cipher suite.
#[must_use]
pub fn build_client_hello(protocol: TlsProtocol, host: &str, ciphers: &[u16]) -> Vec<u8> {
    let mut hello = Vec::with_capacity(256);

    // Client version in ClientHello
    let client_version: u16 = match protocol {
        TlsProtocol::Ssl3 => 0x0300,
        TlsProtocol::Tls10 => 0x0301,
        TlsProtocol::Tls11 => 0x0302,
        TlsProtocol::Tls12 | TlsProtocol::Tls13 => 0x0303,
    };
    hello.extend_from_slice(&client_version.to_be_bytes());

    // 32-byte client random (fixed seed for deterministic probe)
    let random: [u8; 32] = [
        0x58, 0x21, 0x11, 0x42, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A,
        0x1B, 0x1C,
    ];
    hello.extend_from_slice(&random);

    // Session ID length: 0
    hello.push(0x00);

    // Cipher suites
    // The signalling suite of secure renegotiation closes every offer, as the C#
    // `TlsHelloProbe` does: a server that insists on it is not refused for its absence.
    let ciphers_bytes_len = ((ciphers.len() + 1) * 2) as u16;
    hello.extend_from_slice(&ciphers_bytes_len.to_be_bytes());
    for suite in ciphers {
        hello.extend_from_slice(&suite.to_be_bytes());
    }
    hello.extend_from_slice(&RENEGOTIATION_INFO_SCSV.to_be_bytes());

    // Compression methods: 1 method, 0x00 (null)
    hello.push(0x01);
    hello.push(0x00);

    // Extensions (only for TLS 1.0+)
    if protocol != TlsProtocol::Ssl3 {
        let mut extensions = Vec::with_capacity(128);

        // Server Name Indication (SNI) if hostname is not an IP address
        let is_ip = host.parse::<std::net::IpAddr>().is_ok();
        if !is_ip && !host.is_empty() {
            let host_bytes = host.as_bytes();
            let host_len = host_bytes.len() as u16;
            let list_len = host_len + 3;
            let ext_len = list_len + 2;

            extensions.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI type
            extensions.extend_from_slice(&ext_len.to_be_bytes());
            extensions.extend_from_slice(&list_len.to_be_bytes());
            extensions.push(0x00); // host_name type
            extensions.extend_from_slice(&host_len.to_be_bytes());
            extensions.extend_from_slice(host_bytes);
        }

        // Elliptic curves / supported groups (0x000A)
        let groups: [u16; 3] = [0x001D, 0x0017, 0x0018]; // X25519, secp256r1, secp384r1
        extensions.extend_from_slice(&0x000Au16.to_be_bytes());
        extensions.extend_from_slice(&8u16.to_be_bytes());
        extensions.extend_from_slice(&6u16.to_be_bytes());
        for g in groups {
            extensions.extend_from_slice(&g.to_be_bytes());
        }

        // EC point formats (0x000B)
        extensions.extend_from_slice(&0x000Bu16.to_be_bytes());
        extensions.extend_from_slice(&2u16.to_be_bytes());
        extensions.push(0x01); // 1 format
        extensions.push(0x00); // uncompressed

        // Signature algorithms (0x000D), only from TLS 1.2 on, where the extension exists.
        if matches!(protocol, TlsProtocol::Tls12 | TlsProtocol::Tls13) {
            let sig_algs: [u16; 6] = [
                0x0804, // rsa_pss_rsae_sha256
                0x0403, // ecdsa_secp256r1_sha256
                0x0401, // rsa_pkcs1_sha256
                0x0501, // rsa_pkcs1_sha384
                0x0601, // rsa_pkcs1_sha512
                0x0201, // rsa_pkcs1_sha1
            ];
            extensions.extend_from_slice(&0x000Du16.to_be_bytes());
            let sig_bytes_len = (sig_algs.len() * 2) as u16;
            extensions.extend_from_slice(&(sig_bytes_len + 2).to_be_bytes());
            extensions.extend_from_slice(&sig_bytes_len.to_be_bytes());
            for sa in sig_algs {
                extensions.extend_from_slice(&sa.to_be_bytes());
            }
        }

        // If probing TLS 1.3: add supported_versions extension (0x002B) and key_share (0x0033)
        if protocol == TlsProtocol::Tls13 {
            // Supported versions (0x002B)
            extensions.extend_from_slice(&0x002Bu16.to_be_bytes());
            extensions.extend_from_slice(&3u16.to_be_bytes()); // length
            extensions.push(2); // versions length
            extensions.extend_from_slice(&0x0304u16.to_be_bytes()); // TLS 1.3

            // Key share extension (0x0033) for X25519
            let key_share_entry: [u8; 36] = [
                0x00, 0x1D, // X25519
                0x00, 0x20, // 32 bytes key exchange
                // 32-byte dummy public key
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
                0x1D, 0x1E, 0x1F, 0x20,
            ];
            extensions.extend_from_slice(&0x0033u16.to_be_bytes());
            extensions.extend_from_slice(&(key_share_entry.len() as u16 + 2).to_be_bytes());
            extensions.extend_from_slice(&(key_share_entry.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&key_share_entry);
        }

        let ext_total_len = extensions.len() as u16;
        hello.extend_from_slice(&ext_total_len.to_be_bytes());
        hello.extend_from_slice(&extensions);
    }

    // Wrap in Handshake message (Type 1 = ClientHello)
    let mut handshake = Vec::with_capacity(hello.len() + 4);
    handshake.push(0x01); // HandshakeType ClientHello
    let hello_len = hello.len() as u32;
    handshake.push(((hello_len >> 16) & 0xFF) as u8);
    handshake.push(((hello_len >> 8) & 0xFF) as u8);
    handshake.push((hello_len & 0xFF) as u8);
    handshake.extend_from_slice(&hello);

    // Wrap in TLS Record
    let mut record = Vec::with_capacity(handshake.len() + 5);
    record.push(0x16); // ContentType Handshake
    let record_version: u16 = if protocol == TlsProtocol::Ssl3 {
        0x0300
    } else {
        0x0301 // Legacy record version 0x0301 for TLS 1.0 - 1.3
    };
    record.extend_from_slice(&record_version.to_be_bytes());
    let record_len = handshake.len() as u16;
    record.extend_from_slice(&record_len.to_be_bytes());
    record.extend_from_slice(&handshake);

    record
}

/// Parses a ServerHello response packet to verify whether the probed protocol or cipher was accepted.
#[must_use]
pub fn is_server_hello_accepted(response: &[u8], expected_protocol: TlsProtocol) -> bool {
    if response.len() < 9 {
        return false;
    }
    // Record type must be Handshake (0x16)
    if response[0] != 0x16 {
        return false;
    }

    // Handshake type at byte 5 must be ServerHello (0x02)
    if response[5] != 0x02 {
        return false;
    }

    if response.len() < 12 {
        return false;
    }

    let server_version = u16::from_be_bytes([response[9], response[10]]);

    match expected_protocol {
        TlsProtocol::Ssl3 => server_version == 0x0300,
        TlsProtocol::Tls10 => server_version == 0x0301,
        TlsProtocol::Tls11 => server_version == 0x0302,
        TlsProtocol::Tls12 => server_version == 0x0303,
        TlsProtocol::Tls13 => {
            // In TLS 1.3, ServerHello version is set to 0x0303 for middlebox compatibility,
            // and the supported_versions extension (0x002B) contains 0x0304.
            if server_version == 0x0304 {
                return true;
            }
            if server_version == 0x0303 && has_tls13_supported_version_extension(response) {
                return true;
            }
            false
        }
    }
}

/// Checks if a ServerHello packet contains the TLS 1.3 supported_versions extension (0x002B -> 0x0304).
fn has_tls13_supported_version_extension(response: &[u8]) -> bool {
    // Search for 0x00, 0x2B, 0x00, 0x02, 0x03, 0x04
    let needle = [0x00, 0x2B, 0x00, 0x02, 0x03, 0x04];
    response.windows(needle.len()).any(|w| w == needle)
}

/// Scans a TLS handshake stream for the Certificate handshake message (type 0x0B)
/// and extracts the first DER-encoded X.509 certificate.
#[must_use]
pub fn extract_certificate_from_handshake(data: &[u8]) -> Option<Vec<u8>> {
    let mut offset = 0;
    while offset + 5 <= data.len() {
        let content_type = data[offset];
        let record_len = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;
        let record_start = offset + 5;
        let record_end = record_start + record_len;

        if record_end > data.len() {
            break;
        }

        if content_type == 0x16 {
            // Handshake record: scan messages inside
            let mut msg_offset = record_start;
            while msg_offset + 4 <= record_end {
                let msg_type = data[msg_offset];
                let msg_len = ((data[msg_offset + 1] as usize) << 16)
                    | ((data[msg_offset + 2] as usize) << 8)
                    | (data[msg_offset + 3] as usize);
                let msg_body_start = msg_offset + 4;
                let msg_body_end = msg_body_start + msg_len;

                if msg_body_end > record_end {
                    break;
                }

                if msg_type == 0x0B {
                    // Certificate message
                    // Format: 3 bytes total certs length, then for each cert: 3 bytes cert len, cert DER
                    if msg_body_start + 6 <= msg_body_end {
                        let cert_len = ((data[msg_body_start + 3] as usize) << 16)
                            | ((data[msg_body_start + 4] as usize) << 8)
                            | (data[msg_body_start + 5] as usize);
                        let cert_start = msg_body_start + 6;
                        let cert_end = cert_start + cert_len;
                        if cert_end <= msg_body_end {
                            return Some(data[cert_start..cert_end].to_vec());
                        }
                    }
                }

                msg_offset = msg_body_end;
            }
        }

        offset = record_end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_protocols(
        ssl3: bool,
        tls10: bool,
        tls11: bool,
        tls12: bool,
        tls13: bool,
    ) -> Vec<TlsProtocolTestResult> {
        vec![
            TlsProtocolTestResult {
                name: "SSL 3.0".to_owned(),
                status: status(ssl3),
                rating: TlsProtocolRating::Critical,
            },
            TlsProtocolTestResult {
                name: "TLS 1.0".to_owned(),
                status: status(tls10),
                rating: TlsProtocolRating::Weak,
            },
            TlsProtocolTestResult {
                name: "TLS 1.1".to_owned(),
                status: status(tls11),
                rating: TlsProtocolRating::Weak,
            },
            TlsProtocolTestResult {
                name: "TLS 1.2".to_owned(),
                status: status(tls12),
                rating: TlsProtocolRating::Strong,
            },
            TlsProtocolTestResult {
                name: "TLS 1.3".to_owned(),
                status: status(tls13),
                rating: TlsProtocolRating::Strong,
            },
        ]
    }

    fn status(supported: bool) -> TlsProbeStatus {
        if supported {
            TlsProbeStatus::Supported
        } else {
            TlsProbeStatus::NotSupported
        }
    }

    fn make_ciphers(names: &[&str]) -> Vec<TlsCipherInfo> {
        names.iter().map(|name| build_cipher_info(name)).collect()
    }

    #[test]
    fn calculate_grade_ssl3_returns_f() {
        let protocols = make_protocols(true, false, false, true, true);
        let ciphers = make_ciphers(&["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]);
        assert_eq!(calculate_grade(&protocols, &ciphers, true), TlsGrade::F);
    }

    #[test]
    fn calculate_grade_weak_ciphers_returns_d() {
        let protocols = make_protocols(false, false, false, true, false);
        let ciphers = make_ciphers(&[
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        ]);
        assert_eq!(calculate_grade(&protocols, &ciphers, true), TlsGrade::D);
    }

    #[test]
    fn calculate_grade_tls10_returns_c() {
        let protocols = make_protocols(false, true, false, true, false);
        let ciphers = make_ciphers(&["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]);
        assert_eq!(calculate_grade(&protocols, &ciphers, true), TlsGrade::C);
    }

    #[test]
    fn calculate_grade_tls11_returns_c() {
        let protocols = make_protocols(false, false, true, true, false);
        let ciphers = make_ciphers(&["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]);
        assert_eq!(calculate_grade(&protocols, &ciphers, true), TlsGrade::C);
    }

    #[test]
    fn calculate_grade_cbc_returns_b() {
        let protocols = make_protocols(false, false, false, true, false);
        let ciphers = make_ciphers(&[
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_AES_256_CBC_SHA256",
        ]);
        assert_eq!(calculate_grade(&protocols, &ciphers, true), TlsGrade::B);
    }

    #[test]
    fn calculate_grade_pfs_and_modern_returns_a_plus() {
        let protocols = make_protocols(false, false, false, true, true);
        let ciphers = make_ciphers(&["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]);
        assert_eq!(calculate_grade(&protocols, &ciphers, true), TlsGrade::APlus);
    }

    #[test]
    fn calculate_grade_tls12_only_returns_a() {
        let protocols = make_protocols(false, false, false, true, false);
        let ciphers = make_ciphers(&["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]);
        assert_eq!(calculate_grade(&protocols, &ciphers, true), TlsGrade::A);
    }

    #[test]
    fn calculate_grade_unreachable_returns_t() {
        let protocols = make_protocols(false, false, false, false, false);
        let ciphers = vec![];
        assert_eq!(calculate_grade(&protocols, &ciphers, true), TlsGrade::T);
    }

    #[test]
    fn classify_cipher_ecdhe_aes_gcm_strong() {
        let (strength, kx, auth, enc) = classify_cipher("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
        assert_eq!(strength, CipherStrength::Strong);
        assert_eq!(kx, "ECDHE");
        assert_eq!(auth, "RSA");
        assert_eq!(enc, "AES-256-GCM");
    }

    #[test]
    fn classify_cipher_rsa_cbc_acceptable() {
        let (strength, kx, auth, enc) = classify_cipher("TLS_RSA_WITH_AES_256_CBC_SHA256");
        assert_eq!(strength, CipherStrength::Acceptable);
        assert_eq!(kx, "RSA");
        assert_eq!(auth, "RSA");
        assert_eq!(enc, "AES-256-CBC");
    }

    #[test]
    fn classify_cipher_3des_weak() {
        let (strength, _, _, _) = classify_cipher("TLS_RSA_WITH_3DES_EDE_CBC_SHA");
        assert_eq!(strength, CipherStrength::Weak);
    }

    #[test]
    fn classify_cipher_rc4_weak() {
        let (strength, _, _, _) = classify_cipher("TLS_RSA_WITH_RC4_128_SHA");
        assert_eq!(strength, CipherStrength::Weak);
    }

    #[test]
    fn build_findings_ssl3_critical() {
        let protocols = make_protocols(true, false, false, true, true);
        let ciphers = make_ciphers(&["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]);
        let findings = build_findings(&protocols, &ciphers, true);
        assert!(
            findings
                .iter()
                .any(|f| f.severity == TlsFindingSeverity::Critical)
        );
    }

    #[test]
    fn build_findings_no_tls13_info() {
        let protocols = make_protocols(false, false, false, true, false);
        let ciphers = make_ciphers(&["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]);
        let findings = build_findings(&protocols, &ciphers, true);
        assert!(
            findings
                .iter()
                .any(|f| f.severity == TlsFindingSeverity::Info)
        );
    }

    #[test]
    fn build_findings_all_clean_pass() {
        let protocols = make_protocols(false, false, false, true, true);
        let ciphers = make_ciphers(&["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]);
        let findings = build_findings(&protocols, &ciphers, true);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, TlsFindingSeverity::Pass);
        assert_eq!(findings[0].kind, TlsFindingKind::AllGood);
    }

    #[test]
    fn grade_to_str_cases() {
        assert_eq!(grade_to_str(TlsGrade::APlus), "A+");
        assert_eq!(grade_to_str(TlsGrade::A), "A");
        assert_eq!(grade_to_str(TlsGrade::B), "B");
        assert_eq!(grade_to_str(TlsGrade::F), "F");
        assert_eq!(grade_to_str(TlsGrade::T), "T");
    }

    #[test]
    fn only_a_fatal_alert_is_a_refusal() {
        let fatal = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        let warning = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x70];
        assert_eq!(
            outcome_of_answer(&fatal, TlsProtocol::Tls12),
            HelloOutcome::Refused
        );
        assert_eq!(
            outcome_of_answer(&warning, TlsProtocol::Tls12),
            HelloOutcome::Unread
        );
        assert_eq!(
            outcome_of_answer(&fatal[..5], TlsProtocol::Tls12),
            HelloOutcome::Unread
        );
    }

    #[test]
    fn a_suite_counts_only_when_it_is_the_one_offered() {
        let accepted = HelloOutcome::Accepted;
        assert_eq!(
            suite_verdict(accepted, Some(0xC02F), 0xC02F),
            SuiteVerdict::Accepted
        );
        assert_eq!(
            suite_verdict(accepted, Some(0xC030), 0xC02F),
            SuiteVerdict::NotTested
        );
        assert_eq!(
            suite_verdict(accepted, None, 0xC02F),
            SuiteVerdict::NotTested
        );
        assert_eq!(
            suite_verdict(HelloOutcome::Refused, None, 0xC02F),
            SuiteVerdict::Rejected
        );
        assert_eq!(
            suite_verdict(HelloOutcome::Unread, None, 0xC02F),
            SuiteVerdict::NotTested
        );
    }

    #[test]
    fn client_hello_packet_format() {
        let packet = build_client_hello(TlsProtocol::Tls12, "example.com", &[0xC030]);
        assert!(packet.len() > 40);
        assert_eq!(packet[0], 0x16); // Handshake
        assert_eq!(packet[5], 0x01); // ClientHello
    }

    #[test]
    fn every_offer_ends_with_the_renegotiation_signal() {
        let packet = build_client_hello(TlsProtocol::Tls12, "example.com", &[0xC030, 0x002F]);
        // record header 5, handshake header 4, version 2, random 32, session id length 1.
        let at = 5 + 4 + 2 + 32 + 1;
        let len = usize::from(u16::from_be_bytes([packet[at], packet[at + 1]]));
        assert_eq!(len, 6);
        assert_eq!(
            &packet[at + 2..at + 8],
            &[0xC0, 0x30, 0x00, 0x2F, 0x00, 0xFF]
        );
    }

    #[test]
    fn signature_algorithms_are_sent_from_tls_12_on_only() {
        let signature_algorithms = 18;
        let old = build_client_hello(TlsProtocol::Tls10, "example.com", &[0x002F]);
        let tls12 = build_client_hello(TlsProtocol::Tls12, "example.com", &[0x002F]);
        assert_eq!(tls12.len() - old.len(), signature_algorithms);
    }

    #[test]
    fn a_server_with_no_suite_accepted_is_capped_at_a_and_says_so() {
        // A CHACHA-only server accepts none of the 19 suites probed: nothing was tested.
        let protocols = make_protocols(false, false, false, true, true);
        let no_ciphers: Vec<TlsCipherInfo> = Vec::new();
        let tested = ciphers_tested(
            &protocols,
            Some(Tls12SuiteLoop {
                any_not_tested: false,
                accepted: 0,
            }),
            Some(true),
        );
        assert!(!tested);
        assert_eq!(
            calculate_grade(&protocols, &no_ciphers, tested),
            TlsGrade::A
        );
        let findings = build_findings(&protocols, &no_ciphers, tested);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == TlsFindingKind::CiphersNotTested)
        );
        assert!(findings.iter().all(|f| f.kind != TlsFindingKind::AllGood));
    }

    #[test]
    fn a_fully_tested_server_keeps_its_a_plus() {
        let protocols = make_protocols(false, false, false, true, true);
        let ciphers = make_ciphers(&["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]);
        let tested = ciphers_tested(
            &protocols,
            Some(Tls12SuiteLoop {
                any_not_tested: false,
                accepted: 1,
            }),
            Some(true),
        );
        assert!(tested);
        assert_eq!(
            calculate_grade(&protocols, &ciphers, tested),
            TlsGrade::APlus
        );
    }

    #[test]
    fn one_suite_probe_without_a_verdict_leaves_the_ciphers_untested() {
        let protocols = make_protocols(false, false, false, true, true);
        let tested = ciphers_tested(
            &protocols,
            Some(Tls12SuiteLoop {
                any_not_tested: true,
                accepted: 3,
            }),
            Some(true),
        );
        assert!(!tested);
        // An unfinished weak probe does the same.
        assert!(!ciphers_tested(
            &protocols,
            Some(Tls12SuiteLoop {
                any_not_tested: false,
                accepted: 3,
            }),
            Some(false),
        ));
    }

    #[test]
    fn a_tls_1_0_only_server_is_tested_by_its_weak_probe_alone() {
        let protocols = make_protocols(false, true, false, false, false);
        assert_eq!(
            highest_weak_probe_protocol(&protocols),
            Some(TlsProtocol::Tls10)
        );
        assert!(ciphers_tested(&protocols, None, Some(true)));
        assert!(!ciphers_tested(&protocols, None, Some(false)));
        // With no weak probe at all it is untested: protocols answered, no suite seen.
        assert!(!ciphers_tested(&protocols, None, None));
    }

    #[test]
    fn the_weak_probe_runs_at_the_highest_version_up_to_tls_1_2() {
        assert_eq!(
            highest_weak_probe_protocol(&make_protocols(true, true, true, true, true)),
            Some(TlsProtocol::Tls12)
        );
        assert_eq!(
            highest_weak_probe_protocol(&make_protocols(true, false, false, false, false)),
            Some(TlsProtocol::Ssl3)
        );
        assert_eq!(
            highest_weak_probe_protocol(&make_protocols(false, false, false, false, true)),
            None
        );
    }

    #[test]
    fn an_accepted_weak_suite_lowers_the_grade() {
        let protocols = make_protocols(false, false, false, true, true);
        for name in [
            "TLS_RSA_WITH_DES_CBC_SHA",
            "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
            "TLS_RSA_WITH_NULL_SHA",
            "TLS_DH_anon_WITH_AES_128_CBC_SHA",
        ] {
            let ciphers = make_ciphers(&["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", name]);
            assert_eq!(
                calculate_grade(&protocols, &ciphers, true),
                TlsGrade::D,
                "{name}"
            );
            assert!(
                build_findings(&protocols, &ciphers, true)
                    .iter()
                    .any(|f| f.kind == TlsFindingKind::WeakCipher(name.to_owned())),
                "{name}"
            );
        }
    }

    #[test]
    fn des_null_export_and_anon_suites_classify_as_weak() {
        let weak = [
            "TLS_RSA_WITH_DES_CBC_SHA",
            "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
            "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
            "TLS_RSA_WITH_NULL_SHA256",
            "TLS_ECDHE_RSA_WITH_NULL_SHA",
            "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
            "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        ];
        for name in weak {
            assert_eq!(classify_cipher(name).0, CipherStrength::Weak, "{name}");
        }
        // Every suite of the weak list is weak.
        for suite in WEAK_CIPHER_SUITES {
            assert_eq!(classify_cipher(suite.name).0, CipherStrength::Weak);
        }
    }

    #[test]
    fn three_des_is_not_read_as_des_and_dh_anon_is_not_rsa() {
        assert_eq!(
            classify_cipher("TLS_RSA_WITH_3DES_EDE_CBC_SHA").3,
            "3DES-CBC"
        );
        assert_eq!(classify_cipher("TLS_RSA_WITH_DES_CBC_SHA").3, "DES-CBC");
        assert_eq!(
            classify_cipher("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA").3,
            "DES40-CBC"
        );
        assert_eq!(classify_cipher("TLS_RSA_WITH_NULL_SHA").3, "NULL");
        let (_, kx, auth, enc) = classify_cipher("TLS_DH_anon_WITH_AES_128_CBC_SHA");
        assert_eq!((kx, auth, enc), ("DH-anon", "Anon", "AES-128-CBC"));
        let (_, kx, auth, _) = classify_cipher("TLS_ECDH_anon_WITH_AES_128_CBC_SHA");
        assert_eq!((kx, auth), ("ECDH-anon", "Anon"));
        assert_eq!(
            classify_cipher("TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA").2,
            "DSS"
        );
        // A modern suite stays as it was.
        let (strength, kx, _, _) = classify_cipher("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        assert_eq!((strength, kx), (CipherStrength::Strong, "ECDHE"));
    }

    #[test]
    fn a_reset_is_a_refusal_only_once_the_host_has_answered() {
        use HelloOutcome::{Accepted, Closed, Refused, Reset, Unread};
        // SChannel resets the disabled versions; TLS 1.2 answers: the resets are refusals.
        assert_eq!(
            classify_outcomes(&[Reset, Closed, Accepted, Unread]),
            vec![
                TlsProbeStatus::NotSupported,
                TlsProbeStatus::NotSupported,
                TlsProbeStatus::Supported,
                TlsProbeStatus::NotTested,
            ]
        );
        // An alert is an answer as well.
        assert_eq!(
            classify_outcomes(&[Reset, Refused]),
            vec![TlsProbeStatus::NotSupported, TlsProbeStatus::NotSupported]
        );
        // Nothing ever answered: a reset proves nothing.
        assert_eq!(
            classify_outcomes(&[Reset, Closed, Unread]),
            vec![TlsProbeStatus::NotTested; 3]
        );
    }

    #[test]
    fn an_answer_is_accepted_refused_or_unread() {
        // A TLS 1.2 ServerHello, then an alert, then something that is no TLS.
        let mut hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x03,
        ];
        hello.extend([0; 40]);
        assert_eq!(
            outcome_of_answer(&hello, TlsProtocol::Tls12),
            HelloOutcome::Accepted
        );
        assert_eq!(
            outcome_of_answer(&hello, TlsProtocol::Tls10),
            HelloOutcome::Refused
        );
        assert_eq!(
            outcome_of_answer(
                &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
                TlsProtocol::Tls12
            ),
            HelloOutcome::Refused
        );
        assert_eq!(
            outcome_of_answer(b"HTTP/1.1 400 Bad Request", TlsProtocol::Tls12),
            HelloOutcome::Unread
        );
    }

    #[test]
    fn the_weak_probe_offers_again_until_the_server_refuses() {
        let remaining = [0x000A, 0x0009];
        assert_eq!(
            weak_probe_step(WeakHello::Chose(0x0009), &remaining),
            WeakStep::Accepted(0x0009)
        );
        // A suite outside the offer, or nothing readable, leaves the probe unfinished.
        assert_eq!(
            weak_probe_step(WeakHello::Chose(0xC02F), &remaining),
            WeakStep::Incomplete
        );
        assert_eq!(
            weak_probe_step(WeakHello::Unread, &remaining),
            WeakStep::Incomplete
        );
        assert_eq!(
            weak_probe_step(WeakHello::Refused, &remaining),
            WeakStep::Complete
        );
        assert_eq!(
            weak_probe_step(WeakHello::Gone, &remaining),
            WeakStep::Complete
        );
    }

    #[test]
    fn a_tls_1_3_probe_without_verdict_is_not_called_unsupported() {
        let mut protocols = make_protocols(false, false, false, true, false);
        protocols[4].status = TlsProbeStatus::NotTested;
        let findings = build_findings(&protocols, &[], true);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == TlsFindingKind::Tls13NotTested)
        );
        assert!(findings.iter().all(|f| f.kind != TlsFindingKind::NoTls13));
        assert_eq!(calculate_grade(&protocols, &[], true), TlsGrade::A);
    }

    #[test]
    fn the_weak_list_has_no_duplicate_and_no_suite_of_the_strong_list() {
        let mut ids: Vec<u16> = WEAK_CIPHER_SUITES.iter().map(|s| s.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), WEAK_CIPHER_SUITES.len());
        assert_eq!(weak_suite_name(0x0009), Some("TLS_RSA_WITH_DES_CBC_SHA"));
        assert_eq!(weak_suite_name(0xC02F), None);
    }
}
