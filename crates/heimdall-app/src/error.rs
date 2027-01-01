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

//! Connection failures as data the UI can clone, compare and translate.
//!
//! The UI chooses a localised sentence per variant; `detail` fields carry technical text
//! (an OS error, a path) shown as-is under it.

use heimdall_core::ssh_policy::Refusal as PolicyRefusal;
use heimdall_ssh::PolicyAlgorithm;
use std::time::SystemTime;

use heimdall_core::profile::display_address;
use heimdall_core::store::RouteError;
use heimdall_core::winrm::CommandError;
use heimdall_net::proxy::{ProxyError, Refusal};
use heimdall_ssh::known_hosts_import::Contradiction;
use heimdall_ssh::{
    AuthMethod, CertificateFileProblem, ConnectError, KeyFileError, KnownHostsError, ProxyFailure,
    PublicKey, fingerprint,
};
use heimdall_tls::ValidationIssue;

/// A server by host and port, as the `known_hosts` file records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAddress {
    /// Host name or address.
    pub host: String,
    /// Port.
    pub port: u16,
}

impl std::fmt::Display for ServerAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&display_address(&self.host, self.port))
    }
}

/// Why an outbound proxy did not carry a connection, reduced to a fixed set of cases: nothing
/// the proxy said is kept, so no sentence of the proxy's can reach the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyReason {
    /// The proxy is on but has no host or no port.
    Incomplete,
    /// The proxy could not be reached.
    Unreachable,
    /// The proxy did not answer in time.
    Timeout,
    /// The connection to the proxy broke or was closed during the handshake.
    Closed,
    /// The proxy's answer is not one this protocol allows, or is too long.
    BadAnswer,
    /// The proxy wants a user name and password.
    AuthRequired,
    /// The proxy refused the user name and password.
    AuthRefused,
    /// The proxy accepts none of the authentication offered.
    NoMethod,
    /// The proxy refused, with no more said.
    Refused,
    /// The proxy's rules do not allow this destination.
    NotAllowed,
    /// The destination cannot be reached from the proxy.
    TargetUnreachable,
    /// The destination refused the connection.
    TargetRefused,
    /// An HTTP answer that is not a success, with its status code.
    HttpStatus(u16),
    /// The destination or the account cannot be sent through this kind of proxy.
    Unsendable,
    /// SOCKS4 sends an address: the destination's name could not be looked up here.
    TargetLookup,
}

impl From<&ProxyFailure> for ProxyReason {
    fn from(failure: &ProxyFailure) -> Self {
        let ProxyFailure::Failed(error) = failure else {
            return Self::Incomplete;
        };
        match error {
            ProxyError::Connect(_) => Self::Unreachable,
            ProxyError::Timeout => Self::Timeout,
            ProxyError::Io(_) | ProxyError::Closed => Self::Closed,
            ProxyError::Malformed | ProxyError::Oversized => Self::BadAnswer,
            ProxyError::AuthRequired => Self::AuthRequired,
            ProxyError::AuthRefused => Self::AuthRefused,
            ProxyError::NoAcceptableMethod => Self::NoMethod,
            ProxyError::TargetLookup => Self::TargetLookup,
            ProxyError::InvalidTarget
            | ProxyError::InvalidCredentials
            | ProxyError::UnsupportedAddress => Self::Unsendable,
            ProxyError::Refused(refusal) => match refusal {
                Refusal::NotAllowed => Self::NotAllowed,
                Refusal::NetworkUnreachable | Refusal::HostUnreachable => Self::TargetUnreachable,
                Refusal::ConnectionRefused => Self::TargetRefused,
                Refusal::Http(code) => Self::HttpStatus(*code),
                Refusal::General
                | Refusal::TtlExpired
                | Refusal::CommandUnsupported
                | Refusal::AddressUnsupported
                | Refusal::Identity
                | Refusal::Unknown => Self::Refused,
            },
        }
    }
}

/// Why a key file could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyProblem {
    /// Not there.
    NotFound,
    /// Named by a relative path.
    NotAbsolute,
    /// Not readable.
    Unreadable,
    /// Not a private key in a known format.
    UnknownFormat,
    /// Encrypted and no passphrase given.
    NeedsPassphrase,
    /// The passphrase did not decrypt it.
    WrongPassphrase,
    /// Unencrypted and still did not load.
    Invalid,
    /// Held on a security key that no SSH agent holds: a file cannot sign for it.
    SecurityKey,
}

/// Why a user certificate file could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateProblem {
    /// Named by a relative path.
    NotAbsolute,
    /// Not there.
    NotFound,
    /// Not a regular file.
    NotRegularFile,
    /// Not readable.
    Unreadable,
    /// Larger than a certificate may be.
    TooLarge,
    /// Not an OpenSSH certificate.
    NotACertificate,
    /// Certifies another key than the profile's.
    KeyMismatch,
}

impl From<CertificateFileProblem> for CertificateProblem {
    fn from(problem: CertificateFileProblem) -> Self {
        match problem {
            CertificateFileProblem::NotAbsolute => Self::NotAbsolute,
            CertificateFileProblem::NotFound => Self::NotFound,
            CertificateFileProblem::NotRegularFile => Self::NotRegularFile,
            CertificateFileProblem::Unreadable => Self::Unreadable,
            CertificateFileProblem::TooLarge => Self::TooLarge,
            CertificateFileProblem::NotACertificate => Self::NotACertificate,
            CertificateFileProblem::KeyMismatch => Self::KeyMismatch,
        }
    }
}

/// Why a connection failed or ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiError {
    /// The host name cannot be used.
    InvalidHost,
    /// The account name cannot be used.
    InvalidUsername,
    /// `WinRM` over HTTPS through an SSH gateway, which the C# Heimdall refuses.
    WinRmHttpsThroughGateway,
    /// Strict server authentication: the RDP server's certificate is neither trusted yet
    /// nor validated by this computer's certificate authorities.
    RdpServerNotAuthenticated,
    /// The server is reached through this Remote Desktop Gateway, which the built-in client
    /// does not go through yet.
    NeedsRdGateway(String),
    /// An embedded RDP session while the settings require Credential Guard, which does not
    /// run on this computer or could not be found running, as the C#
    /// `ErrorEmbeddedCredentialGuardRequired`.
    CredentialGuardRequired,
    /// The `WinRM` server's name does not resolve, as the C# preflight says.
    WinRmHostUnresolved {
        /// The name.
        host: String,
    },
    /// The `WinRM` server's port refused or did not answer, as the C# preflight says.
    WinRmUnreachable {
        /// The server.
        host: String,
        /// Its port.
        port: u16,
    },
    /// The `WinRM` server's TLS handshake failed: a certificate not trusted, or no TLS.
    WinRmTlsFailed {
        /// The server.
        host: String,
        /// Its port.
        port: u16,
        /// The certificate's check was skipped: no certificate was refused, so the port most
        /// likely does not speak TLS.
        check_skipped: bool,
    },
    /// The network connection failed.
    Network {
        /// How, as far as the operating system tells.
        failure: NetworkFailure,
        /// Operating system message.
        detail: String,
    },
    /// Connection plus key exchange took too long.
    Timeout,
    /// This local port is taken by another program, or kept by the system.
    LocalPortUnavailable {
        /// Port.
        port: u16,
    },
    /// The RDP server refused the logon, and why.
    RdpRefused {
        /// Why.
        refusal: heimdall_rdp::Refusal,
        /// The NTSTATUS it refused the logon with, when it gave one.
        status: Option<u32>,
    },
    /// The RDP server ended the connection before its session started, and why.
    RdpEnded {
        /// Why.
        ending: heimdall_rdp::Ending,
        /// The code of its Set Error Info PDU, when known.
        code: Option<u32>,
    },
    /// An RDP session or connection failed in the protocol.
    RdpProtocol {
        /// What failed, in the library's words.
        detail: String,
    },
    /// A VNC session or connection failed in the protocol.
    VncProtocol {
        /// What failed, in the library's words.
        detail: String,
    },
    /// The VNC server offers no security the client accepts.
    VncSecurityRefused {
        /// The security codes offered, as the server sent them: untrusted.
        offered: String,
    },
    /// A certificate is trusted for the VNC server, and it offers no TLS any more: refused
    /// rather than answered in clear.
    VncTlsRequired {
        /// The security codes offered, as the server sent them: untrusted.
        offered: String,
    },
    /// The VNC profile requires TLS, and the server offers none: refused rather than
    /// answered in clear.
    VncTlsRequiredByProfile {
        /// The security codes offered, as the server sent them: untrusted.
        offered: String,
    },
    /// A local shell could not be started.
    LocalShell {
        /// Operating system message.
        detail: String,
    },
    /// The server refused the security the client requires (an RDP server without Network
    /// Level Authentication).
    SecurityRefused {
        /// What the server selected, in the library's words.
        detail: String,
        /// The failure code of its RDP Negotiation Failure, when it sent one.
        code: Option<u32>,
    },
    /// The server's key is not the recorded one: possible interception.
    HostKeyChanged {
        /// The SSH server whose key changed: the tab's own, or a gateway on the way.
        /// `None` for an RDP server's certificate, the tab's own server.
        target: Option<ServerAddress>,
        /// SHA-256 fingerprint on record.
        recorded: String,
        /// SHA-256 fingerprint presented.
        offered: String,
        /// Why no host certificate was trusted, when a certification authority is named for
        /// the server: the error says it. `None` for a server with no authority, and for
        /// the other protocols.
        certificate: Option<heimdall_ssh::HostCertificateProblem>,
    },
    /// The certificate the user trusted for the server, pinned or for this run, is no
    /// longer valid: refused, as the C# refuses a pinned FTPS certificate that fails its
    /// validity checks. Forgetting the server is the way to trust its replacement.
    PinnedCertificateInvalid {
        /// The server, as `host:port`.
        target: String,
        /// SHA-256 fingerprint of the certificate's public key, as pinned.
        fingerprint: String,
        /// Why it is no longer valid.
        issue: ValidationIssue,
        /// The last moment it held.
        not_after: SystemTime,
    },
    /// The server no longer offers the recorded key type.
    HostKeyAlgorithmMismatch {
        /// Recorded algorithms.
        recorded: Vec<String>,
        /// Why no host certificate was trusted, when a certification authority is named for
        /// the server: the error says it.
        certificate: Option<heimdall_ssh::HostCertificateProblem>,
    },
    /// The server's key, or the authority that signed its certificate, is revoked for it.
    HostKeyRevoked {
        /// The SSH server concerned: the tab's own, or a gateway on the way.
        target: ServerAddress,
        /// SHA-256 fingerprint of the revoked key.
        fingerprint: String,
    },
    /// The file of trust rules could not be used.
    TrustRules {
        /// What went wrong, technically: the file, and the line when one is not valid.
        detail: String,
    },
    /// The `known_hosts` file could not be used.
    KnownHosts {
        /// What went wrong, technically.
        detail: String,
    },
    /// The key file could not be used.
    KeyFile {
        /// What went wrong.
        problem: KeyProblem,
        /// The file.
        path: String,
    },
    /// The user certificate the profile names could not be used.
    CertificateFile {
        /// What went wrong.
        problem: CertificateProblem,
        /// The file.
        path: String,
    },
    /// Every allowed method was refused.
    AuthenticationFailed {
        /// Methods tried.
        tried: Vec<AuthMethod>,
        /// How many keys the SSH agents offered, said when a gateway refused, as the C#
        /// does; `None` otherwise, or when no agent was used.
        agent_keys: Option<usize>,
        /// What is found of the SSH user certificates of the route, as a hint of why: empty
        /// when none is in use or nothing is amiss.
        certificates: Vec<crate::certificate_notice::CertificateNote>,
    },
    /// The SSH agent did not sign in time: a security key not touched, or an agent waiting for
    /// a confirmation.
    AgentSignTimedOut {
        /// It was a security key's touch that was awaited.
        security_key: bool,
    },
    /// The server closed the connection.
    Disconnected {
        /// The server's own words, untrusted.
        server_message: Option<String>,
    },
    /// The server closed the connection while the client was signing in (too many
    /// authentication failures, a login grace time): said as a disconnect, but never
    /// retried by itself.
    AuthDisconnected {
        /// The server's own words, untrusted.
        server_message: Option<String>,
    },
    /// The server closed the connection for too many authentication failures: each refused
    /// key or password counts against its limit. Never retried by itself.
    TooManyAuthFailures {
        /// How many SSH agent identities were offered and refused; none when no agent key
        /// was.
        agent_keys: usize,
        /// Whether a gateway on the way closed the connection, rather than the server itself.
        gateway: bool,
    },
    /// The SSH agent key the session is limited to is not loaded in any agent. Never
    /// retried by itself, and no other agent key is tried in its place.
    AgentKeyNotLoaded {
        /// The fingerprint the session is limited to (`SHA256:...`).
        fingerprint: String,
        /// Whether the key belongs to a gateway on the way, rather than to the server itself.
        gateway: bool,
    },
    /// The strict crypto policy accepts nothing the server offers for `kind`.
    CryptoPolicyRefused {
        /// Host.
        host: String,
        /// Port.
        port: u16,
        /// What could not be agreed on.
        kind: PolicyAlgorithm,
        /// The server's names for it, already cleaned.
        offered: Vec<String>,
    },
    /// The SSH policy file cannot be used.
    CryptoPolicyUnusable {
        /// Why.
        reason: PolicyRefusal,
    },
    /// The value that applies to one hop cannot be used.
    CryptoPolicyHopUnusable {
        /// Host.
        host: String,
        /// Port.
        port: u16,
        /// Why.
        reason: PolicyRefusal,
    },
    /// The connection went away under a live session that the server never closed: the
    /// network dropped, or keepalives went unanswered.
    ConnectionLost,
    /// Cancelled by the user.
    Cancelled,
    /// The user did not approve the certificate an RDP server presented.
    CertificateRefused,
    /// A question was not answered in time.
    PromptTimedOut,
    /// No terminal allocated.
    PtyRefused,
    /// No shell started.
    ShellRefused,
    /// The SSH gateways of the profile cannot be followed.
    Route(RouteError),
    /// A gateway on the way would not connect onward to `host`.
    JumpRefused {
        /// Host the gateway was asked to reach.
        host: String,
        /// Port.
        port: u16,
    },
    /// The outbound proxy the profile or gateway goes through did not carry the connection.
    OutboundProxy(ProxyReason),
    /// The local port of the profile's SOCKS proxy could not be taken.
    ProxyPort {
        /// The port.
        port: u16,
        /// Operating system message.
        detail: String,
    },
    /// The gateway would not listen on its `port` for the remote forward.
    RemoteForwardRefused {
        /// The port.
        port: u16,
    },
    /// The server refused a subsystem, such as SFTP.
    SubsystemRefused {
        /// Subsystem asked for.
        name: String,
    },
    /// Anything else in the SSH protocol.
    Protocol {
        /// Technical description.
        detail: String,
    },
}

impl From<&CommandError> for UiError {
    fn from(error: &CommandError) -> Self {
        match error {
            CommandError::InvalidHost => Self::InvalidHost,
            CommandError::InvalidUsername => Self::InvalidUsername,
            CommandError::HttpsThroughGateway => Self::WinRmHttpsThroughGateway,
        }
    }
}

impl From<&KeyFileError> for UiError {
    fn from(error: &KeyFileError) -> Self {
        let (problem, path) = match error {
            KeyFileError::Io { path, source } if source.kind() == std::io::ErrorKind::NotFound => {
                (KeyProblem::NotFound, path)
            }
            KeyFileError::Io { path, .. } => (KeyProblem::Unreadable, path),
            KeyFileError::NotAbsolute { path } => (KeyProblem::NotAbsolute, path),
            KeyFileError::UnknownFormat { path } => (KeyProblem::UnknownFormat, path),
            KeyFileError::NeedsPassphrase { path } => (KeyProblem::NeedsPassphrase, path),
            KeyFileError::WrongPassphrase { path } => (KeyProblem::WrongPassphrase, path),
            KeyFileError::Invalid { path, .. } => (KeyProblem::Invalid, path),
            KeyFileError::SecurityKeyWithoutAgent { path } => (KeyProblem::SecurityKey, path),
        };
        Self::KeyFile {
            problem,
            path: path.display().to_string(),
        }
    }
}

impl From<&KnownHostsError> for UiError {
    fn from(error: &KnownHostsError) -> Self {
        match error {
            KnownHostsError::InvalidHost => Self::InvalidHost,
            KnownHostsError::PolicyUnreadable { .. }
            | KnownHostsError::PolicyCorrupt { .. }
            | KnownHostsError::PolicyWriteFailed { .. } => Self::TrustRules {
                detail: error.to_string(),
            },
            other => Self::KnownHosts {
                detail: other.to_string(),
            },
        }
    }
}

/// How a network connection failed, as the C# Heimdall tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkFailure {
    /// Nothing accepted the connection on that port.
    Refused,
    /// The connection was cut.
    Reset,
    /// Nothing answered in time.
    TimedOut,
    /// No route to the host.
    Unreachable,
    /// The host's name could not be resolved.
    NotResolved,
    /// Anything else: its message says.
    Other,
}

/// Agent identities said offered by a server's disconnect alone: the engine names none.
const NO_AGENT_KEYS: usize = 0;

/// Windows' "no such host is known" and "no data record of the requested type".
const WINDOWS_NAME_NOT_FOUND: [i32; 2] = [11001, 11004];

/// How the standard library begins the error of a name that could not be resolved.
const LOOKUP_FAILED: &str = "failed to lookup address information";

impl NetworkFailure {
    /// How `error` failed.
    #[must_use]
    pub fn of(error: &std::io::Error) -> Self {
        use std::io::ErrorKind;
        match error.kind() {
            ErrorKind::ConnectionRefused => Self::Refused,
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => Self::Reset,
            ErrorKind::TimedOut => Self::TimedOut,
            ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable | ErrorKind::NetworkDown => {
                Self::Unreachable
            }
            _ if error
                .raw_os_error()
                .is_some_and(|code| cfg!(windows) && WINDOWS_NAME_NOT_FOUND.contains(&code))
                || error.to_string().starts_with(LOOKUP_FAILED) =>
            {
                Self::NotResolved
            }
            _ => Self::Other,
        }
    }
}

impl UiError {
    /// The error as a log line says it: as `Debug` does, except that a key or certificate file
    /// is named by its problem alone, never by its path.
    #[must_use]
    pub(crate) fn log_text(&self) -> String {
        match self {
            Self::CertificateFile { problem, .. } => {
                format!("CertificateFile {{ problem: {problem:?} }}")
            }
            Self::KeyFile { problem, .. } => format!("KeyFile {{ problem: {problem:?} }}"),
            other => format!("{other:?}"),
        }
    }

    /// The error of a key the user accepted for `host` on `port` that a key recorded, or a
    /// fingerprint pinned, came to contradict while the question was open: said as a
    /// connection says it, a changed key or another algorithm.
    #[must_use]
    pub(crate) fn host_key_contradicted(
        contradiction: Contradiction,
        host: &str,
        port: u16,
        offered: &PublicKey,
        certificate: Option<heimdall_ssh::HostCertificateProblem>,
    ) -> Self {
        match contradiction {
            Contradiction::Changed(recorded) | Contradiction::Pinned(recorded) => {
                Self::HostKeyChanged {
                    target: Some(ServerAddress {
                        host: host.to_owned(),
                        port,
                    }),
                    recorded,
                    offered: fingerprint(offered),
                    certificate,
                }
            }
            Contradiction::OtherAlgorithm(recorded) => Self::HostKeyAlgorithmMismatch {
                recorded: recorded.iter().map(ToString::to_string).collect(),
                certificate,
            },
        }
    }

    /// The error of a network connection that failed with `error`.
    #[must_use]
    pub fn network(error: &std::io::Error) -> Self {
        Self::Network {
            failure: NetworkFailure::of(error),
            detail: error.to_string(),
        }
    }
}

impl From<ConnectError> for UiError {
    fn from(error: ConnectError) -> Self {
        match error {
            ConnectError::InvalidHost => Self::InvalidHost,
            ConnectError::Network(source) => Self::network(&source),
            ConnectError::Timeout => Self::Timeout,
            // An unknown key is handled before conversion, as a question to the user.
            ConnectError::UnknownHostKey { .. }
            | ConnectError::CryptoPolicyMissing { .. }
            | ConnectError::CryptoPolicyRefused { .. }
            | ConnectError::CryptoPolicyUnusable { .. } => by_policy(error),
            ConnectError::HostKeyChanged {
                host,
                port,
                recorded,
                offered,
                certificate,
            } => Self::HostKeyChanged {
                target: Some(ServerAddress { host, port }),
                recorded,
                offered,
                certificate,
            },
            ConnectError::HostKeyAlgorithmMismatch {
                recorded,
                certificate,
                ..
            } => Self::HostKeyAlgorithmMismatch {
                recorded,
                certificate,
            },
            ConnectError::HostKeyRevoked {
                host,
                port,
                fingerprint,
            } => Self::HostKeyRevoked {
                target: ServerAddress { host, port },
                fingerprint,
            },
            ConnectError::KnownHosts(ref source) => source.into(),
            ConnectError::KeyFile(ref source) => source.into(),
            ConnectError::CertificateFile { path, problem } => Self::CertificateFile {
                problem: problem.into(),
                path: path.display().to_string(),
            },
            ConnectError::AuthenticationFailed {
                tried,
                agent_keys,
                gateway,
            } => Self::AuthenticationFailed {
                tried,
                agent_keys: agent_keys.filter(|_| gateway),
                certificates: Vec::new(),
            },
            ConnectError::Disconnected { server_message } => Self::Disconnected { server_message },
            // The words of a server that was offered no agent key: the engine leaves them as
            // they are, the interface says what they mean.
            ConnectError::AuthDisconnected { server_message }
                if server_message
                    .as_deref()
                    .is_some_and(heimdall_ssh::is_too_many_auth_message) =>
            {
                Self::TooManyAuthFailures {
                    agent_keys: NO_AGENT_KEYS,
                    gateway: false,
                }
            }
            ConnectError::AuthDisconnected { server_message } => {
                Self::AuthDisconnected { server_message }
            }
            ConnectError::TooManyAuthFailures {
                agent_keys,
                gateway,
            } => Self::TooManyAuthFailures {
                agent_keys,
                gateway,
            },
            ConnectError::AgentKeyNotLoaded {
                fingerprint,
                gateway,
            } => Self::AgentKeyNotLoaded {
                fingerprint,
                gateway,
            },
            ConnectError::AgentSignTimedOut { security_key } => {
                Self::AgentSignTimedOut { security_key }
            }
            ConnectError::Cancelled => Self::Cancelled,
            ConnectError::PromptTimedOut => Self::PromptTimedOut,
            ConnectError::PtyRefused => Self::PtyRefused,
            // A command is run by the server's shell: refused, the shell was.
            ConnectError::ShellRefused | ConnectError::CommandRefused => Self::ShellRefused,
            ConnectError::SubsystemRefused { name } => Self::SubsystemRefused { name },
            ConnectError::JumpRefused { host, port } => Self::JumpRefused { host, port },
            ConnectError::RemoteForwardRefused { port } => Self::RemoteForwardRefused { port },
            ConnectError::Proxy(ref failure) => Self::OutboundProxy(failure.into()),
            ConnectError::ProxyPort { port, source } => Self::ProxyPort {
                port,
                detail: source.to_string(),
            },
            ConnectError::Protocol(source) | ConnectError::ChannelRefused(source) => {
                Self::Protocol {
                    detail: source.to_string(),
                }
            }
        }
    }
}

/// A refusal of the crypto policy. Anything else is kept total here: every hop is given its
/// policy.
fn by_policy(error: ConnectError) -> UiError {
    match error {
        ConnectError::CryptoPolicyRefused {
            host,
            port,
            kind,
            offered,
        } => UiError::CryptoPolicyRefused {
            host,
            port,
            kind,
            offered,
        },
        // A file concerns every hop alike; a value concerns the hop it was read for.
        ConnectError::CryptoPolicyUnusable {
            reason: reason @ PolicyRefusal::File(_),
            ..
        } => UiError::CryptoPolicyUnusable { reason },
        ConnectError::CryptoPolicyUnusable { host, port, reason } => {
            UiError::CryptoPolicyHopUnusable { host, port, reason }
        }
        other => UiError::Protocol {
            detail: error_text(&other),
        },
    }
}

fn error_text(error: &ConnectError) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind};
    use std::net::{Ipv4Addr, TcpStream};

    use super::{NetworkFailure, UiError};

    #[test]
    fn a_policy_value_no_one_knows_names_the_hop_it_is_of() {
        use heimdall_core::ssh_policy::{Refusal, Unusable};
        use heimdall_ssh::ConnectError;

        let refused = |reason| {
            format!(
                "{:?}",
                super::by_policy(ConnectError::CryptoPolicyUnusable {
                    host: "gw.lab".to_owned(),
                    port: 2200,
                    reason,
                })
            )
        };
        for reason in [Refusal::Own, Refusal::Global, Refusal::Variables] {
            assert!(refused(reason).contains("gw.lab"), "{reason:?}");
        }
        // A file that cannot be used concerns every hop alike.
        assert!(!refused(Refusal::File(Unusable::Damaged)).contains("gw.lab"));
    }

    #[test]
    fn a_key_contradicted_while_asked_keeps_the_reason_no_certificate_was_trusted() {
        use heimdall_ssh::HostCertificateProblem::Expired;
        use heimdall_ssh::known_hosts_import::Contradiction;
        let key = heimdall_ssh::PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdv/0kqpfKUkuXCpQIlyU34zlRbf2MM2wBP+uTTnDTR",
        )
        .expect("key");
        let said = |contradiction| {
            UiError::host_key_contradicted(contradiction, "a.lab", 22, &key, Some(Expired))
        };
        assert!(matches!(
            said(Contradiction::Changed("SHA256:old".to_owned())),
            UiError::HostKeyChanged {
                certificate: Some(Expired),
                ..
            }
        ));
        assert!(matches!(
            said(Contradiction::OtherAlgorithm(Vec::new())),
            UiError::HostKeyAlgorithmMismatch {
                certificate: Some(Expired),
                ..
            }
        ));
    }

    #[test]
    fn what_the_agents_offered_is_kept_for_a_gateway_s_refusal_only() {
        let refused = |gateway| {
            UiError::from(heimdall_ssh::ConnectError::AuthenticationFailed {
                tried: Vec::new(),
                agent_keys: Some(2),
                gateway,
            })
        };
        assert_eq!(
            refused(true),
            UiError::AuthenticationFailed {
                tried: Vec::new(),
                agent_keys: Some(2),
                certificates: Vec::new(),
            }
        );
        assert_eq!(
            refused(false),
            UiError::AuthenticationFailed {
                tried: Vec::new(),
                agent_keys: None,
                certificates: Vec::new(),
            }
        );
    }

    #[test]
    fn too_many_failures_keeps_what_the_agents_offered_whether_or_not_a_gateway_closed() {
        for gateway in [false, true] {
            assert_eq!(
                UiError::from(heimdall_ssh::ConnectError::TooManyAuthFailures {
                    agent_keys: 2,
                    gateway,
                }),
                UiError::TooManyAuthFailures {
                    agent_keys: 2,
                    gateway,
                }
            );
        }
    }

    #[test]
    fn a_chosen_agent_key_that_is_not_loaded_keeps_its_fingerprint_and_where_it_belongs() {
        for gateway in [false, true] {
            assert_eq!(
                UiError::from(heimdall_ssh::ConnectError::AgentKeyNotLoaded {
                    fingerprint: CHOSEN_FINGERPRINT.to_owned(),
                    gateway,
                }),
                UiError::AgentKeyNotLoaded {
                    fingerprint: CHOSEN_FINGERPRINT.to_owned(),
                    gateway,
                }
            );
        }
    }

    /// A fingerprint as `ssh-add -l` prints it.
    const CHOSEN_FINGERPRINT: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";

    #[test]
    fn a_disconnect_that_says_too_many_failures_is_told_apart_from_any_other() {
        let disconnect = |message: &str| {
            UiError::from(heimdall_ssh::ConnectError::AuthDisconnected {
                server_message: Some(message.to_owned()),
            })
        };
        let said = UiError::TooManyAuthFailures {
            agent_keys: 0,
            gateway: false,
        };
        assert_eq!(disconnect("Too many authentication failures"), said);
        assert_eq!(disconnect("Too many authentication attempts"), said);
        assert_eq!(
            disconnect("TOO MANY AUTHENTICATION FAILURES for root"),
            said
        );
        assert_eq!(
            disconnect("Connection closed by the administrator"),
            UiError::AuthDisconnected {
                server_message: Some("Connection closed by the administrator".to_owned()),
            }
        );
        assert_eq!(
            UiError::from(heimdall_ssh::ConnectError::AuthDisconnected {
                server_message: None,
            }),
            UiError::AuthDisconnected {
                server_message: None,
            }
        );
    }

    #[test]
    fn a_certificate_file_that_cannot_be_used_says_why_and_which_file() {
        let refused = heimdall_ssh::ConnectError::CertificateFile {
            path: "/k/id-cert.pub".into(),
            problem: heimdall_ssh::CertificateFileProblem::KeyMismatch,
        };
        assert_eq!(
            UiError::from(refused),
            UiError::CertificateFile {
                problem: super::CertificateProblem::KeyMismatch,
                path: "/k/id-cert.pub".to_owned(),
            }
        );
    }

    #[test]
    fn a_log_line_never_names_the_certificate_file() {
        let error = UiError::CertificateFile {
            problem: super::CertificateProblem::NotFound,
            path: "/secret/dir/id-cert.pub".to_owned(),
        };
        let text = error.log_text();
        assert!(!text.contains("secret"), "{text}");
        assert!(text.contains("NotFound"), "{text}");
        assert!(UiError::Cancelled.log_text().contains("Cancelled"));
    }

    #[test]
    fn a_key_file_not_there_is_said_so() {
        let missing = heimdall_ssh::KeyFileError::Io {
            path: "id_missing".into(),
            source: io::Error::from(ErrorKind::NotFound),
        };
        assert!(matches!(
            UiError::from(&missing),
            UiError::KeyFile {
                problem: super::KeyProblem::NotFound,
                ..
            }
        ));
    }

    #[test]
    fn a_security_key_that_no_agent_holds_and_a_signature_not_given_in_time_are_told_apart() {
        let file = heimdall_ssh::KeyFileError::SecurityKeyWithoutAgent {
            path: "/secret/dir/id_sk".into(),
        };
        let error = UiError::from(&file);
        assert!(matches!(
            error,
            UiError::KeyFile {
                problem: super::KeyProblem::SecurityKey,
                ..
            }
        ));
        assert!(!error.log_text().contains("secret"), "{}", error.log_text());
        for security_key in [true, false] {
            assert_eq!(
                UiError::from(heimdall_ssh::ConnectError::AgentSignTimedOut { security_key }),
                UiError::AgentSignTimedOut { security_key }
            );
        }
    }

    /// A port under 1024, which no test process can take: a port set free and asked again at
    /// once was taken by a test running beside this one, and the connection went through.
    const CLOSED_PORT: u16 = 1;

    #[test]
    fn a_failure_is_told_by_its_kind() {
        for (kind, failure) in [
            (ErrorKind::ConnectionRefused, NetworkFailure::Refused),
            (ErrorKind::ConnectionReset, NetworkFailure::Reset),
            (ErrorKind::ConnectionAborted, NetworkFailure::Reset),
            (ErrorKind::TimedOut, NetworkFailure::TimedOut),
            (ErrorKind::HostUnreachable, NetworkFailure::Unreachable),
            (ErrorKind::NetworkUnreachable, NetworkFailure::Unreachable),
            (ErrorKind::NetworkDown, NetworkFailure::Unreachable),
            (ErrorKind::PermissionDenied, NetworkFailure::Other),
        ] {
            assert_eq!(
                NetworkFailure::of(&io::Error::from(kind)),
                failure,
                "{kind:?}"
            );
        }
        assert_eq!(
            NetworkFailure::of(&io::Error::other(
                "failed to lookup address information: Name or service not known"
            )),
            NetworkFailure::NotResolved,
            "a name that did not resolve"
        );
        assert_eq!(
            NetworkFailure::of(&io::Error::other("something else")),
            NetworkFailure::Other
        );
        let windows_no_host = NetworkFailure::of(&io::Error::from_raw_os_error(11001));
        if cfg!(windows) {
            assert_eq!(windows_no_host, NetworkFailure::NotResolved);
        }
    }

    #[test]
    fn a_closed_port_is_refused_and_an_unknown_name_not_resolved() {
        let refused = TcpStream::connect((Ipv4Addr::LOCALHOST, CLOSED_PORT)).expect_err("closed");
        assert!(matches!(
            UiError::network(&refused),
            UiError::Network {
                failure: NetworkFailure::Refused,
                ..
            }
        ));
        // `.invalid` never resolves (RFC 2606); without DNS at all the lookup fails too.
        let unknown = TcpStream::connect(("heimdall-test.invalid", 22)).expect_err("no such name");
        assert_eq!(
            NetworkFailure::of(&unknown),
            NetworkFailure::NotResolved,
            "{unknown}"
        );
    }
}
