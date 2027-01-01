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

//! Why a connection did not open.
//!
//! The variants carry data, not sentences: the UI turns them into localised text.

use std::io;

use heimdall_core::ssh_policy::Refusal;
use russh::keys::PublicKey;
use thiserror::Error;

use crate::certificate::FileProblem;
use crate::host_certificate::CertificateProblem;
use crate::key_file::KeyFileError;
use crate::known_hosts::KnownHostsError;

/// An authentication method that was attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    /// A key held by the SSH agent.
    Agent,
    /// The profile's key file.
    KeyFile,
    /// Keyboard-interactive.
    KeyboardInteractive,
    /// Password.
    Password,
}

/// What a crypto policy found no acceptable algorithm for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAlgorithm {
    /// Key exchange.
    KeyExchange,
    /// The server's host key.
    HostKey,
    /// Cipher.
    Cipher,
    /// Message authentication.
    Mac,
}

/// Why [`crate::connect`] failed.
#[derive(Debug, Error)]
pub enum ConnectError {
    /// The host name cannot be used safely.
    #[error("invalid host name")]
    InvalidHost,
    /// The TCP connection failed.
    #[error("network: {0}")]
    Network(#[source] io::Error),
    /// TCP connect plus key exchange took longer than allowed.
    #[error("connection timed out")]
    Timeout,
    /// No key is recorded for this host. Ask the user, then call
    /// [`crate::KnownHosts::learn`] and connect again.
    #[error("unknown host key")]
    UnknownHostKey {
        /// Host as normalised for the `known_hosts` file.
        host: String,
        /// Port.
        port: u16,
        /// Key the server presented; for a certificate that was not trusted, the key it
        /// certifies.
        key: Box<PublicKey>,
        /// Why no certificate was trusted when a certification authority is named for this
        /// server, so that the question can say it.
        certificate: Option<CertificateProblem>,
    },
    /// The server presented a different key of the algorithm recorded for it.
    #[error("host key changed")]
    HostKeyChanged {
        /// Host.
        host: String,
        /// Port.
        port: u16,
        /// SHA-256 fingerprint of the recorded key.
        recorded: String,
        /// SHA-256 fingerprint of the presented key.
        offered: String,
        /// Why no certificate was trusted, when a certification authority is named for this
        /// server.
        certificate: Option<CertificateProblem>,
    },
    /// The server no longer offers any algorithm recorded for it.
    #[error("host key algorithm mismatch")]
    HostKeyAlgorithmMismatch {
        /// Host.
        host: String,
        /// Port.
        port: u16,
        /// Algorithms recorded in `known_hosts`.
        recorded: Vec<String>,
        /// Why no certificate was trusted, when a certification authority is named for this
        /// server.
        certificate: Option<CertificateProblem>,
    },
    /// The server's key, or the certification authority that signed its certificate, is
    /// revoked for it: refused, however it is otherwise trusted.
    #[error("host key revoked")]
    HostKeyRevoked {
        /// Host.
        host: String,
        /// Port.
        port: u16,
        /// SHA-256 fingerprint of the revoked key.
        fingerprint: String,
    },
    /// The crypto policy of this hop accepts nothing the server offers. Not a host key
    /// mismatch.
    #[error("{host}:{port}: the crypto policy accepts no {kind:?} the server offers: {offered:?}")]
    CryptoPolicyRefused {
        /// Host.
        host: String,
        /// Port.
        port: u16,
        /// What could not be agreed on.
        kind: PolicyAlgorithm,
        /// The server's names for it, cleaned for display.
        offered: Vec<String>,
    },
    /// No crypto policy can be resolved for this hop: the policy file, or the value that
    /// applies, cannot be used.
    #[error("{host}:{port}: the SSH policy cannot be used: {reason:?}")]
    CryptoPolicyUnusable {
        /// Host.
        host: String,
        /// Port.
        port: u16,
        /// Why.
        reason: Refusal,
    },
    /// Crypto policies were given and none for this hop: nothing is dialled for it.
    #[error("{host}:{port}: no crypto policy was resolved for this connection")]
    CryptoPolicyMissing {
        /// Host.
        host: String,
        /// Port.
        port: u16,
    },
    /// The `known_hosts` file could not be used.
    #[error(transparent)]
    KnownHosts(KnownHostsError),
    /// The profile's key file could not be used.
    #[error(transparent)]
    KeyFile(#[from] KeyFileError),
    /// The user certificate the profile names cannot be used. Said before anything is dialled
    /// where the file can be checked then, and never worked around by signing in without it.
    #[error("the user certificate cannot be used: {problem}")]
    CertificateFile {
        /// The file the profile names.
        path: std::path::PathBuf,
        /// Why it cannot be used.
        problem: FileProblem,
    },
    /// Every method the server allows was tried and refused.
    #[error("authentication failed")]
    AuthenticationFailed {
        /// Methods attempted, in order.
        tried: Vec<AuthMethod>,
        /// How many keys the SSH agents held and offered, when they were asked; `None` when
        /// no agent was used.
        agent_keys: Option<usize>,
        /// Whether a gateway on the way refused, rather than the server itself.
        gateway: bool,
    },
    /// The server closed the connection.
    #[error("disconnected by the server")]
    Disconnected {
        /// Message the server sent with its disconnect, if any.
        server_message: Option<String>,
    },
    /// The server closed the connection while the client was signing in, the way OpenSSH does
    /// after too many authentication failures. Kept apart from [`ConnectError::Disconnected`]
    /// so that nothing retries it by itself: every retry would offer the keys again.
    #[error("disconnected by the server during sign-in")]
    AuthDisconnected {
        /// Message the server sent with its disconnect, if any.
        server_message: Option<String>,
    },
    /// The server closed the connection for too many authentication failures after SSH agent
    /// identities were offered to it: every refused one counts against its limit (OpenSSH
    /// `MaxAuthTries`). Never retried by itself, as [`ConnectError::AuthDisconnected`].
    #[error("too many authentication failures")]
    TooManyAuthFailures {
        /// How many agent identities reached the server's signature check, accepted or
        /// refused.
        agent_keys: usize,
        /// Whether a gateway on the way closed the connection, rather than the server itself.
        gateway: bool,
    },
    /// The SSH agent key the session is limited to is not loaded in any agent. Said before
    /// anything is dialled, and again when signing in; never worked around by offering another
    /// agent key.
    #[error("the SSH agent key {fingerprint} is not loaded")]
    AgentKeyNotLoaded {
        /// The fingerprint the session is limited to, as it is stored.
        fingerprint: String,
        /// Whether the key belongs to a gateway on the way, rather than to the server itself.
        gateway: bool,
    },
    /// The SSH agent did not sign in time. The attempt ends: the agent may answer late, and
    /// whatever it said next would be read as the answer to the wrong request.
    #[error("the agent did not sign in time")]
    AgentSignTimedOut {
        /// It was a security key's touch that was awaited.
        security_key: bool,
    },
    /// The user cancelled, or the connection was closed while waiting for the user.
    #[error("cancelled")]
    Cancelled,
    /// The user did not answer in time.
    #[error("no answer in time")]
    PromptTimedOut,
    /// The server refused to allocate a terminal.
    #[error("terminal refused")]
    PtyRefused,
    /// The server refused to start a shell.
    #[error("shell refused")]
    ShellRefused,
    /// The server refused to run a command.
    #[error("command refused")]
    CommandRefused,
    /// The server refused to start a subsystem, such as `sftp`.
    #[error("subsystem {name} refused")]
    SubsystemRefused {
        /// Subsystem asked for.
        name: String,
    },
    /// A gateway on the way refused to open a connection onward, to the next gateway or to
    /// the server: forwarding is off there, or the next host cannot be reached from it.
    #[error("the gateway refused to reach {host}:{port}")]
    JumpRefused {
        /// Host the gateway was asked to reach.
        host: String,
        /// Port.
        port: u16,
    },
    /// The local port of the profile's SOCKS proxy could not be taken: another program holds
    /// it.
    #[error("the SOCKS proxy port {port} could not be opened: {source}")]
    ProxyPort {
        /// The port.
        port: u16,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The server would not listen on `port` for a remote forward: forwarding is off on it,
    /// or the port is taken there.
    #[error("the server refused to listen on its port {port}")]
    RemoteForwardRefused {
        /// The port asked for.
        port: u16,
    },
    /// The outbound proxy the profile or gateway goes through did not carry the connection.
    /// Never followed by a direct connection: a proxy that is on is the only way out.
    #[error("outbound proxy: {0}")]
    Proxy(ProxyFailure),
    /// The server refused to open a channel for a command: it allows no more sessions on
    /// this connection, or none.
    #[error("ssh: {0}")]
    ChannelRefused(#[source] russh::Error),
    /// Any other SSH protocol error.
    #[error("ssh: {0}")]
    Protocol(#[source] russh::Error),
}

/// What a server's disconnect says when it closes the connection for too many authentication
/// failures: OpenSSH "Too many authentication failures", russh "Too many authentication
/// attempts".
const TOO_MANY_AUTH_MARKER: &str = "too many authentication";

/// Whether a server's disconnect message says it closed the connection for too many
/// authentication failures, whatever the case. The one rule the engine and the interface share.
#[must_use]
pub fn is_too_many_auth_message(message: &str) -> bool {
    message.to_ascii_lowercase().contains(TOO_MANY_AUTH_MARKER)
}

/// Why an outbound proxy did not carry a connection.
#[derive(Debug)]
pub enum ProxyFailure {
    /// The proxy is on but has no host or no port: the connection is refused, not made
    /// directly, as the C# refuses it.
    Incomplete,
    /// The proxy, or the handshake with it, failed.
    Failed(heimdall_net::proxy::ProxyError),
}

impl std::fmt::Display for ProxyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Incomplete => f.write_str("the proxy has no host or port"),
            Self::Failed(error) => error.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_too_many_auth_message;

    #[test]
    fn the_wording_of_openssh_and_of_russh_both_say_too_many_failures() {
        assert!(is_too_many_auth_message("Too many authentication failures"));
        assert!(is_too_many_auth_message("Too many authentication attempts"));
        assert!(is_too_many_auth_message(
            "Disconnected: TOO MANY AUTHENTICATION FAILURES for root"
        ));
    }

    #[test]
    fn another_disconnect_does_not() {
        assert!(!is_too_many_auth_message(""));
        assert!(!is_too_many_auth_message(
            "Connection closed by the administrator"
        ));
        assert!(!is_too_many_auth_message("Too many open sessions"));
    }
}
