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

//! Connection: key exchange, host key check, then authentication; the shell on top.

use std::borrow::Cow;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heimdall_core::profile::SshProfile;
use heimdall_core::proxy::ProxyType;
use heimdall_net::proxy::{ProxyCredentials, ProxyKind};
use russh::Channel;
use russh::client::{self, ChannelOpenHandle, DisconnectReason, Msg};
use russh::keys::{Algorithm, PublicKey, PublicKeyOrCertificate};
use russh::{AlgorithmKind, Preferred, cipher, compression, kex, mac};
use tokio_util::sync::CancellationToken;

use crate::PolicyAlgorithm;
use crate::agent;
use crate::auth::{self, AuthContext};
use crate::certificate::Explicit;
use crate::connection::{ChosenKeyFailure, ChosenKeyUnused, Connection};
use crate::error::{ConnectError, ProxyFailure, is_too_many_auth_message};
use crate::forward::{self, Routes};
use crate::host_certificate::{Appraisal, CertificateProblem, appraise, unix_now};
use crate::host_key_details::{self, Change};
use crate::host_policy::{HostPolicy, HostRules};
use crate::known_hosts::{
    KnownHosts, KnownHostsError, Verdict, fingerprint, validate_host, verdict,
};
use crate::known_hosts_import::{OtherAlgorithm, Trusting, trusting};
use crate::negotiated::Negotiated;
use crate::options::ConnectOptions;
use crate::pins::{self, PinVerdict, Pins, pin_verdict};
use crate::prompter::{Prompter, UsernameQuestion};
use crate::secret::Secret;
use crate::session::ShellSession;
use crate::trust_files;
use crate::x11;
use heimdall_core::invisible::is_invisible;
use heimdall_core::ssh_policy::CryptoPolicy;

/// Message the server sent with its disconnect, shared between the russh session task and
/// the code waiting on authentication.
pub(crate) type ServerMessage = Arc<Mutex<Option<String>>>;

/// The key that matched a pinned fingerprint, shared between the russh session task and the
/// code that records it.
type PinnedKey = Arc<Mutex<Option<PublicKey>>>;

/// Why the host key check stopped the key exchange.
#[derive(Debug)]
pub(crate) enum HostKeyRejection {
    Unknown {
        key: Box<PublicKey>,
        certificate: Option<CertificateProblem>,
    },
    Changed {
        recorded: Box<PublicKey>,
        offered: Box<PublicKey>,
        certificate: Option<CertificateProblem>,
    },
    /// Only a fingerprint is pinned, and the key has another.
    PinChanged {
        pinned: String,
        offered: Box<PublicKey>,
        certificate: Option<CertificateProblem>,
    },
    OtherAlgorithm {
        recorded: Vec<Algorithm>,
        certificate: Option<CertificateProblem>,
    },
    /// The key, or the authority that signed its certificate, is revoked for the server.
    Revoked { fingerprint: String },
}

/// Error type of the russh handler: a russh error, or a host key decision carried intact to
/// [`connect`]. Returning `Ok(false)` instead would reach the caller as an anonymous
/// `UnknownKey`.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HandlerError {
    #[error(transparent)]
    Russh(#[from] russh::Error),
    #[error("host key rejected")]
    HostKey(HostKeyRejection),
    /// A gateway refused to open the connection onward.
    #[error("the gateway refused to connect onward")]
    Refused,
    /// The outbound proxy did not carry the connection.
    #[error("outbound proxy: {0}")]
    Proxy(ProxyFailure),
}

pub(crate) struct ClientHandler {
    /// The server, `host:port`, as the diagnostics log names it.
    target: String,
    /// The server's name, as certificates are checked against it.
    host: String,
    recorded: Vec<PublicKey>,
    /// What the trust rules say of this server, read once for the connection.
    rules: HostRules,
    /// The algorithms the key exchange offered for host certificates: none unless a
    /// certification authority is named for this server.
    certificate_algorithms: Vec<Algorithm>,
    /// Set once a certificate signed by an authority named for the server was trusted: the
    /// key it certifies is then not learnt, and not recorded as seen.
    through_authority: Arc<AtomicBool>,
    /// Fingerprints pinned for the server, consulted when nothing is recorded.
    pins: Vec<String>,
    /// The key that matched a pin, to record in full once the exchange is through.
    pinned: PinnedKey,
    /// The key trusted, recorded or pinned, once the exchange is through.
    presented: PinnedKey,
    server_message: ServerMessage,
    /// Ports this side asked the server to listen on.
    routes: Routes,
}

/// A connection reached: its russh handle and the remote forwards its handler serves.
pub(crate) type Reached = (client::Handle<ClientHandler>, Routes);

impl ClientHandler {
    /// Decides about what the server presented, and says so in the diagnostics log: a key
    /// trusted, one that changed, one of another algorithm, a certificate trusted or not, a
    /// revocation. An unknown key is said by whoever asks the user about it.
    ///
    /// A certificate signed by an authority named for this server wins over whatever key is
    /// recorded for it, and its key is not learnt. A certificate that is not trusted is
    /// judged as the plain key it carries, which the key exchange proved the server holds,
    /// as OpenSSH does; the reason travels with the refusal. A revoked key or authority is
    /// refused before anything else is looked at.
    fn decide(&self, server_key: &PublicKeyOrCertificate) -> Result<bool, HandlerError> {
        let target = &self.target;
        match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                // A server that does not present the certificate it is expected to is judged
                // by its key, and says why in the question.
                let missing = self
                    .rules
                    .has_authority()
                    .then_some(CertificateProblem::NotPresented);
                self.decide_key(key, missing)
            }
            PublicKeyOrCertificate::Certificate(certificate) => {
                match appraise(
                    certificate,
                    &self.host,
                    &self.rules,
                    &self.certificate_algorithms,
                    unix_now(),
                ) {
                    Appraisal::Revoked { fingerprint } => {
                        log::warn!(
                            "{target} presented a host certificate with the revoked key {fingerprint}: refused"
                        );
                        Err(HandlerError::HostKey(HostKeyRejection::Revoked {
                            fingerprint,
                        }))
                    }
                    Appraisal::Trusted(subject) => {
                        log::info!(
                            "the host certificate of {target} is signed by an authority named for it: {}",
                            fingerprint(&subject)
                        );
                        self.keep_presented(&subject);
                        self.through_authority.store(true, Ordering::SeqCst);
                        Ok(true)
                    }
                    Appraisal::Unusable { problem, subject } => {
                        log::warn!(
                            "{target} presented a host certificate that is not trusted ({problem:?}): its key is judged alone"
                        );
                        self.decide_key(&subject, Some(problem))
                    }
                }
            }
        }
    }

    /// Decides about a key presented alone, or carried by a certificate that was not trusted
    /// for `certificate`.
    fn decide_key(
        &self,
        key: &PublicKey,
        certificate: Option<CertificateProblem>,
    ) -> Result<bool, HandlerError> {
        let target = &self.target;
        // First of all, before any recorded, trusted or pinned key is consulted.
        if let Some(fingerprint) = self.rules.revoked_key(key) {
            log::warn!("the host key of {target} is revoked: {fingerprint}: refused");
            return Err(HandlerError::HostKey(HostKeyRejection::Revoked {
                fingerprint,
            }));
        }
        let rejection = match verdict(&self.recorded, key) {
            Verdict::Trusted => {
                log::info!(
                    "the host key of {target} is the one trusted: {}",
                    fingerprint(key)
                );
                self.keep_presented(key);
                return Ok(true);
            }
            Verdict::Unknown => match pin_verdict(&self.pins, key) {
                PinVerdict::None => HostKeyRejection::Unknown {
                    key: Box::new(key.clone()),
                    certificate,
                },
                PinVerdict::Matches => {
                    log::info!(
                        "the host key of {target} has its pinned fingerprint {}",
                        fingerprint(key)
                    );
                    if let Ok(mut slot) = self.pinned.lock() {
                        *slot = Some(key.clone());
                    }
                    self.keep_presented(key);
                    return Ok(true);
                }
                PinVerdict::Differs { pinned } => {
                    log::warn!(
                        "the host key of {target} is not the one pinned: pinned {pinned}, presented {}: refused",
                        fingerprint(key)
                    );
                    HostKeyRejection::PinChanged {
                        pinned,
                        offered: Box::new(key.clone()),
                        certificate,
                    }
                }
            },
            Verdict::Changed { recorded } => {
                log::warn!(
                    "the host key of {target} changed: recorded {}, presented {}: refused",
                    fingerprint(&recorded),
                    fingerprint(key)
                );
                HostKeyRejection::Changed {
                    recorded,
                    offered: Box::new(key.clone()),
                    certificate,
                }
            }
            Verdict::OtherAlgorithm { recorded } => {
                log::warn!(
                    "{target} presented a {} host key, another algorithm than the {} recorded: refused",
                    key.algorithm(),
                    algorithm_names(&recorded).join(", ")
                );
                HostKeyRejection::OtherAlgorithm {
                    recorded,
                    certificate,
                }
            }
        };
        Err(HandlerError::HostKey(rejection))
    }

    /// Keeps `key`, trusted, for whoever asked which key the server has.
    fn keep_presented(&self, key: &PublicKey) {
        if let Ok(mut slot) = self.presented.lock() {
            *slot = Some(key.clone());
        }
    }

    fn record_disconnect(
        &self,
        reason: DisconnectReason<HandlerError>,
    ) -> Result<(), HandlerError> {
        // Whatever the reason: what rides on the connection learns it is gone.
        self.routes.end();
        match reason {
            DisconnectReason::ReceivedDisconnect(info) => {
                if let Ok(mut slot) = self.server_message.lock() {
                    *slot = Some(info.message);
                }
                Ok(())
            }
            DisconnectReason::Error(error) => Err(error),
        }
    }
}

impl client::Handler for ClientHandler {
    type Error = HandlerError;

    fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        std::future::ready(self.decide(server_key))
    }

    /// Keeps what each key exchange agreed on, for the session to show; the shared secret
    /// is not looked at.
    fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        session: &mut client::Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.routes
            .set_negotiated(Negotiated::new(names, session.remote_sshid()));
        std::future::ready(Ok(()))
    }

    fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        std::future::ready(self.record_disconnect(reason))
    }

    /// An agent channel reaches the agent only on a connection whose shell asked to forward
    /// it; otherwise it is refused, dropping `reply` refusing it.
    fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let source = self.routes.agent();
        async move {
            if let Some(source) = source {
                reply.accept().await;
                tokio::spawn(forward::carry_agent(channel, source));
            } else {
                log::warn!("the server asked for the SSH agent, which was not forwarded: refused");
                drop(reply);
            }
            Ok(())
        }
    }

    /// A connection the server took on a port this side asked it to listen on goes to its
    /// local port; on any other port it is refused, dropping `reply` refusing it.
    fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let local = self.routes.local_port(connected_port);
        async move {
            if let Some(local) = local {
                reply.accept().await;
                tokio::spawn(forward::carry(channel, local));
            } else {
                log::warn!(
                    "the server forwarded a connection from its port {connected_port}, which was not asked for: refused"
                );
                drop(reply);
            }
            Ok(())
        }
    }

    /// An X11 channel reaches the X server only on a connection whose shell asked to forward
    /// X11, its cookie checked first; otherwise it is refused, as a kind never asked for.
    fn server_channel_open_x11(
        &mut self,
        channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let grant = self.routes.x11();
        async move {
            let Some(grant) = grant else {
                return refuse_unasked(reply, "X11").await;
            };
            if let Some(waiting) = x11::admit(&grant) {
                reply.accept().await;
                tokio::spawn(x11::carry(channel, grant, waiting));
            } else {
                drop(reply);
            }
            Ok(())
        }
    }

    // The channels below are never asked for by this side: russh accepts each by default,
    // so each is refused here, dropping `reply` refusing it.

    fn server_channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        refuse_unasked(reply, "session")
    }

    fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        refuse_unasked(reply, "direct TCP/IP")
    }

    fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        refuse_unasked(reply, "direct Unix socket")
    }

    fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        refuse_unasked(reply, "forwarded Unix socket")
    }
}

/// Refuses a channel the server opened of a kind this side never asks for, and says so in
/// the diagnostics log.
fn refuse_unasked(
    reply: ChannelOpenHandle,
    kind: &'static str,
) -> impl Future<Output = Result<(), HandlerError>> + Send {
    log::warn!("the server opened a {kind} channel, which is never asked for: refused");
    drop(reply);
    std::future::ready(Ok(()))
}

/// Compression asked for with `ssh -C`, in OpenSSH's order: compressed first, uncompressed
/// still accepted from a server that offers nothing else.
const COMPRESSED_FIRST: &[compression::Name] = &[
    compression::ZLIB_LEGACY,
    compression::ZLIB,
    compression::NONE,
];

/// Compression to offer: compressed first when asked, else russh's own order, uncompressed
/// first.
pub(crate) fn preferred_compression(on: bool) -> Cow<'static, [compression::Name]> {
    if on {
        Cow::Borrowed(COMPRESSED_FIRST)
    } else {
        Preferred::DEFAULT.compression
    }
}

/// Host key algorithms to accept, in the default preference order.
///
/// Never `ssh-rsa` with SHA-1. For a known host, only the recorded algorithms: a server that
/// no longer offers any of them fails negotiation instead of presenting a key that would be
/// asked about as new. A recorded RSA key accepts `rsa-sha2-512` and `rsa-sha2-256`.
/// Key exchanges, ciphers and MACs offered to a server that allows legacy algorithms, after
/// the current ones, as SSH.NET (the C# Heimdall's client) offers them: SHA-1 Diffie-Hellman,
/// CBC ciphers, HMAC-SHA1.
const LEGACY_KEX: [kex::Name; 3] = [kex::DH_G14_SHA1, kex::DH_GEX_SHA1, kex::DH_G1_SHA1];
const LEGACY_CIPHERS: [cipher::Name; 4] = [
    cipher::AES_128_CBC,
    cipher::AES_192_CBC,
    cipher::AES_256_CBC,
    cipher::TRIPLE_DES_CBC,
];
const LEGACY_MACS: [mac::Name; 2] = [mac::HMAC_SHA1_ETM, mac::HMAC_SHA1];

/// The algorithms offered to a server: the current ones, its recorded key's family first,
/// then, when `legacy` allows them, the older ones after them.
pub(crate) fn preferred(recorded: &[PublicKey], compression: bool, legacy: bool) -> Preferred {
    let mut key = preferred_host_key_algorithms(recorded);
    let mut preferred = Preferred {
        compression: preferred_compression(compression),
        ..Preferred::DEFAULT
    };
    if legacy {
        let rsa_sha1 = Algorithm::Rsa { hash: None };
        if recorded.is_empty()
            || recorded
                .iter()
                .any(|known| matches!(known.algorithm(), Algorithm::Rsa { .. }))
        {
            key.push(rsa_sha1);
        }
        preferred.kex = Cow::Owned([Preferred::DEFAULT.kex.as_ref(), &LEGACY_KEX[..]].concat());
        preferred.cipher =
            Cow::Owned([Preferred::DEFAULT.cipher.as_ref(), &LEGACY_CIPHERS[..]].concat());
        preferred.mac = Cow::Owned([Preferred::DEFAULT.mac.as_ref(), &LEGACY_MACS[..]].concat());
    }
    preferred.key = Cow::Owned(key);
    preferred
}

/// Key exchanges of the strict policy, with the markers that are not algorithms: extension
/// negotiation and strict key exchange.
const STRICT_KEX: [kex::Name; 9] = [
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::DH_G18_SHA512,
    kex::DH_G16_SHA512,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// Longest server algorithm name kept in an error, and most names kept.
const OFFERED_NAME_MAX_CHARS: usize = 64;
const OFFERED_NAMES_MAX: usize = 32;

/// What [`preferred`] offers under `policy`: without one, or under Standard, as the profile's
/// `legacy_algorithms` says; Legacy adds the older algorithms; Strict ignores the profile's
/// flag and narrows the key exchanges. Ciphers, MACs and host keys of Strict are Standard's.
fn preferred_for(
    recorded: &[PublicKey],
    compression: bool,
    legacy_algorithms: bool,
    policy: Option<CryptoPolicy>,
) -> Preferred {
    match policy {
        None | Some(CryptoPolicy::Standard) => preferred(recorded, compression, legacy_algorithms),
        Some(CryptoPolicy::Legacy) => preferred(recorded, compression, true),
        Some(CryptoPolicy::StrictModern) => Preferred {
            kex: Cow::Borrowed(&STRICT_KEX),
            ..preferred(recorded, compression, false)
        },
    }
}

/// The policy of the hop to `profile`; `None` when no policies are given.
pub(crate) fn hop_policy(
    profile: &SshProfile,
    options: &ConnectOptions,
) -> Result<Option<CryptoPolicy>, ConnectError> {
    if let Some(reason) = options.crypto_refused.get(&profile.id) {
        return Err(ConnectError::CryptoPolicyUnusable {
            host: validate_host(&profile.host)?,
            port: profile.port,
            reason: *reason,
        });
    }
    let Some(policies) = &options.crypto else {
        return Ok(None);
    };
    match policies.get(&profile.id) {
        Some(policy) => Ok(Some(*policy)),
        None => Err(ConnectError::CryptoPolicyMissing {
            host: validate_host(&profile.host)?,
            port: profile.port,
        }),
    }
}

/// The server's algorithm names without anything that could disguise them on screen.
fn cleaned(names: &[String]) -> Vec<String> {
    names
        .iter()
        .take(OFFERED_NAMES_MAX)
        .map(|name| {
            name.chars()
                .filter(|c| !c.is_control() && !is_invisible(*c))
                .take(OFFERED_NAME_MAX_CHARS)
                .collect()
        })
        .collect()
}

/// `error` as a refusal of the strict policy, when it is one. A host key refusal is one only
/// when the server offers no host key algorithm of the policy, so that a changed key is never
/// hidden; and, for a known host, only when the key recorded is RSA and the server still offers
/// it with SHA-1 alone.
fn policy_refusal(
    error: &HandlerError,
    policy: Option<CryptoPolicy>,
    host: &str,
    port: u16,
    recorded: &[PublicKey],
) -> Option<ConnectError> {
    if policy != Some(CryptoPolicy::StrictModern) {
        return None;
    }
    let HandlerError::Russh(russh::Error::NoCommonAlgo { kind, theirs, .. }) = error else {
        return None;
    };
    let kind = match kind {
        AlgorithmKind::Kex => PolicyAlgorithm::KeyExchange,
        AlgorithmKind::Cipher => PolicyAlgorithm::Cipher,
        AlgorithmKind::Mac => PolicyAlgorithm::Mac,
        AlgorithmKind::Key => {
            if modern_offered(theirs)
                || !(recorded.is_empty() || rsa_offered_with_sha1(recorded, theirs))
            {
                return None;
            }
            PolicyAlgorithm::HostKey
        }
        AlgorithmKind::Compression => return None,
    };
    Some(ConnectError::CryptoPolicyRefused {
        host: host.to_owned(),
        port,
        kind,
        offered: cleaned(theirs),
    })
}

/// Whether the server lists a host key algorithm other than the old ones.
fn modern_offered(theirs: &[String]) -> bool {
    preferred_host_key_algorithms(&[])
        .iter()
        .any(|modern| theirs.contains(&modern.to_string()))
}

/// Whether an RSA key is recorded and the server still offers one, with SHA-1.
fn rsa_offered_with_sha1(recorded: &[PublicKey], theirs: &[String]) -> bool {
    recorded
        .iter()
        .any(|known| matches!(known.algorithm(), Algorithm::Rsa { .. }))
        && theirs.iter().any(|name| name == SHA1_RSA)
}

/// The name of the SHA-1 RSA host key algorithm.
const SHA1_RSA: &str = "ssh-rsa";

/// The algorithms to offer for host certificates: none, unless a certification authority is
/// named for the server; then the modern families, those of the keys recorded for it when it has
/// any, never `ssh-rsa`. The handler accepts a certificate of these families only.
pub(crate) fn certificate_algorithms(recorded: &[PublicKey], rules: &HostRules) -> Vec<Algorithm> {
    if rules.has_authority() {
        preferred_host_key_algorithms(recorded)
    } else {
        Vec::new()
    }
}

pub(crate) fn preferred_host_key_algorithms(recorded: &[PublicKey]) -> Vec<Algorithm> {
    let modern = |candidate: &Algorithm| !matches!(candidate, Algorithm::Rsa { hash: None });
    let recorded_family = |candidate: &Algorithm| {
        recorded
            .iter()
            .any(|key| match (key.algorithm(), candidate) {
                (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
                (known, candidate) => known == *candidate,
            })
    };
    Preferred::DEFAULT
        .key
        .iter()
        .filter(|candidate| modern(candidate))
        .filter(|candidate| recorded.is_empty() || recorded_family(candidate))
        .cloned()
        .collect()
}

/// Waits for the user, giving up on cancellation or after `deadline`.
pub(crate) async fn ask<T>(
    question: impl Future<Output = Option<T>>,
    cancel: &CancellationToken,
    deadline: Duration,
) -> Result<T, ConnectError> {
    tokio::select! {
        () = cancel.cancelled() => Err(ConnectError::Cancelled),
        answer = tokio::time::timeout(deadline, question) => match answer {
            Err(_) => Err(ConnectError::PromptTimedOut),
            Ok(None) => Err(ConnectError::Cancelled),
            Ok(Some(value)) => Ok(value),
        },
    }
}

fn algorithm_names(algorithms: &[Algorithm]) -> Vec<String> {
    algorithms.iter().map(ToString::to_string).collect()
}

fn map_handler_error(
    error: HandlerError,
    host: &str,
    port: u16,
    recorded: &[PublicKey],
) -> ConnectError {
    let host = host.to_owned();
    match error {
        HandlerError::HostKey(HostKeyRejection::Unknown { key, certificate }) => {
            ConnectError::UnknownHostKey {
                host,
                port,
                key,
                certificate,
            }
        }
        HandlerError::HostKey(HostKeyRejection::Changed {
            recorded,
            offered,
            certificate,
        }) => ConnectError::HostKeyChanged {
            host,
            port,
            recorded: fingerprint(&recorded),
            offered: fingerprint(&offered),
            certificate,
        },
        HandlerError::HostKey(HostKeyRejection::PinChanged {
            pinned,
            offered,
            certificate,
        }) => ConnectError::HostKeyChanged {
            host,
            port,
            recorded: pinned,
            offered: fingerprint(&offered),
            certificate,
        },
        HandlerError::HostKey(HostKeyRejection::OtherAlgorithm {
            recorded,
            certificate,
        }) => ConnectError::HostKeyAlgorithmMismatch {
            host,
            port,
            recorded: algorithm_names(&recorded),
            certificate,
        },
        HandlerError::HostKey(HostKeyRejection::Revoked { fingerprint }) => {
            ConnectError::HostKeyRevoked {
                host,
                port,
                fingerprint,
            }
        }
        // The host key alone: a server that lacks a cipher or a key exchange in common still
        // has its key, and so does one that signs with its recorded RSA key in SHA-1 only.
        HandlerError::Russh(russh::Error::NoCommonAlgo {
            kind: AlgorithmKind::Key,
            ref theirs,
            ..
        }) if !recorded.is_empty()
            && (modern_offered(theirs) || !rsa_offered_with_sha1(recorded, theirs)) =>
        {
            // Offered only the recorded algorithms and the server has none of them.
            let algorithms: Vec<Algorithm> = recorded.iter().map(PublicKey::algorithm).collect();
            ConnectError::HostKeyAlgorithmMismatch {
                host,
                port,
                recorded: algorithm_names(&algorithms),
                certificate: None,
            }
        }
        HandlerError::Refused => ConnectError::JumpRefused { host, port },
        HandlerError::Proxy(failure) => ConnectError::Proxy(failure),
        HandlerError::Russh(russh::Error::IO(error)) => ConnectError::Network(error),
        HandlerError::Russh(error) => ConnectError::Protocol(error),
    }
}

impl From<KnownHostsError> for ConnectError {
    fn from(error: KnownHostsError) -> Self {
        match error {
            KnownHostsError::InvalidHost => Self::InvalidHost,
            other => Self::KnownHosts(other),
        }
    }
}

/// Opens an interactive shell to `profile` on a connection of its own.
///
/// `cancel` ends the attempt at any point, and once the session is open, the session too;
/// the connection goes with it unless the caller kept no other use of it, which here it
/// cannot.
///
/// # Errors
///
/// See [`ConnectError`]. [`ConnectError::UnknownHostKey`] is the normal outcome of a first
/// connection: the caller asks the user, records the key, and connects again.
pub async fn connect<P: Prompter>(
    profile: &SshProfile,
    options: &ConnectOptions,
    prompter: Arc<P>,
    cancel: CancellationToken,
) -> Result<ShellSession, ConnectError> {
    let connection = establish(profile, options, prompter, cancel.clone()).await?;
    connection.open_shell(options, cancel).await
}

/// Connects to `profile` and authenticates: host key checked, then the user proven. The
/// [`Connection`] then carries shells and subsystems.
///
/// # Errors
///
/// See [`ConnectError`]; as for [`connect`], an unknown host key ends the attempt.
pub async fn establish<P: Prompter>(
    profile: &SshProfile,
    options: &ConnectOptions,
    prompter: Arc<P>,
    cancel: CancellationToken,
) -> Result<Connection, ConnectError> {
    establish_via(&[], profile, options, prompter, cancel).await
}

/// Connects to `profile` through `route`, the gateways nearest first: each one, once its host
/// key is checked and the user proven, opens a connection onward to the next, and the next
/// runs its own SSH over it, its own host key checked and its own user proven. The server
/// sees the last gateway as its client; no gateway sees what passes, only that it passes.
///
/// # Errors
///
/// See [`ConnectError`]. A host key error names the host it is about, gateway or server;
/// [`ConnectError::JumpRefused`] names the host a gateway would not reach.
pub async fn establish_via<P: Prompter>(
    route: &[SshProfile],
    profile: &SshProfile,
    options: &ConnectOptions,
    prompter: Arc<P>,
    cancel: CancellationToken,
) -> Result<Connection, ConnectError> {
    // The gateway's handle can go: its session lives on for as long as the connection
    // onward is open, and ends when the hop after it disconnects.
    let walked = walk(route, profile, options, prompter.as_ref(), &cancel).await?;
    Ok(Connection::new(walked.server).with_unused_keys(walked.unused_keys))
}

/// A server reached through a gateway, and that gateway, still usable.
#[derive(Debug)]
pub struct Routed {
    /// The server.
    pub server: Connection,
    /// The last gateway of the route, to connect onward elsewhere too (a SOCKS proxy);
    /// `None` without a route. Dropping it disconnects the gateway, and with it the server
    /// carried over it: keep it as long as the server.
    pub gateway: Option<Connection>,
}

/// As [`establish_via`], keeping the last gateway of the route usable.
///
/// # Errors
///
/// As [`establish_via`].
pub async fn establish_via_keeping_gateway<P: Prompter>(
    route: &[SshProfile],
    profile: &SshProfile,
    options: &ConnectOptions,
    prompter: Arc<P>,
    cancel: CancellationToken,
) -> Result<Routed, ConnectError> {
    let walked = walk(route, profile, options, prompter.as_ref(), &cancel).await?;
    Ok(Routed {
        server: Connection::new(walked.server).with_unused_keys(walked.unused_keys),
        gateway: walked.gateway.map(Connection::new),
    })
}

/// A route walked to its end.
struct Walked {
    server: Reached,
    /// The last gateway's handle.
    gateway: Option<Reached>,
    /// The hops that signed in without their chosen agent key.
    unused_keys: Vec<ChosenKeyUnused>,
}

/// What to say of `hop`, a gateway or the server, signed in despite `failure`.
fn unused_key(
    hop: &SshProfile,
    gateway: bool,
    failure: Option<ChosenKeyFailure>,
) -> Option<ChosenKeyUnused> {
    failure.map(|failure| ChosenKeyUnused {
        gateway: gateway.then(|| hop.name.clone()),
        failure,
    })
}

/// Walks `route` to `profile`: the server's handle, and the last gateway's.
async fn walk<P: Prompter>(
    route: &[SshProfile],
    profile: &SshProfile,
    options: &ConnectOptions,
    prompter: &P,
    cancel: &CancellationToken,
) -> Result<Walked, ConnectError> {
    // A key file that is not there, or named by a relative path, is said before anything is
    // dialled, as the C# preflight. So is a user certificate the profile names, read once
    // here and handed to the sign-in.
    let mut certificates = Vec::new();
    for hop in route.iter().chain(std::iter::once(profile)) {
        hop_policy(hop, options)?;
        if let Some(path) = &hop.key_path
            && !path.is_absolute()
        {
            return Err(ConnectError::KeyFile(
                crate::key_file::KeyFileError::NotAbsolute { path: path.clone() },
            ));
        }
        if let Some(path) = &hop.key_path
            && let Err(error) = std::fs::metadata(path)
            && error.kind() == std::io::ErrorKind::NotFound
        {
            return Err(ConnectError::KeyFile(crate::key_file::KeyFileError::Io {
                path: path.clone(),
                source: error,
            }));
        }
        certificates.push(crate::certificate::preflight(
            hop.key_path.as_deref(),
            hop.certificate_path.as_deref(),
        )?);
    }
    preflight_agent_keys(route, profile, options, cancel).await?;
    // Reached over TCP: the nearest gateway, or the server itself without one.
    let (first, onward): (&SshProfile, Vec<&SshProfile>) = match route.split_first() {
        Some((nearest, rest)) => (
            nearest,
            rest.iter().chain(std::iter::once(profile)).collect(),
        ),
        None => (profile, Vec::new()),
    };
    // Every hop but the last is a gateway: a refusal there is the gateway's.
    let last = onward.len();
    let mut certificates = certificates.into_iter();
    let first_certificate = certificates.next().flatten();
    let (mut reached, failure) = hop(
        first,
        first_certificate.as_ref(),
        None,
        options,
        prompter,
        cancel,
        Pinning::Record,
    )
    .await
    .map_err(|error| at_gateway(error, last > 0))?;
    let mut unused_keys: Vec<_> = unused_key(first, last > 0, failure).into_iter().collect();
    let mut gateway = None;
    for (index, next) in onward.into_iter().enumerate() {
        let next_certificate = certificates.next().flatten();
        let (onward, failure) = hop(
            next,
            next_certificate.as_ref(),
            Some(&reached.0),
            options,
            prompter,
            cancel,
            Pinning::Record,
        )
        .await
        .map_err(|error| at_gateway(error, index + 1 < last))?;
        unused_keys.extend(unused_key(next, index + 1 < last, failure));
        gateway = Some(std::mem::replace(&mut reached, onward));
    }
    Ok(Walked {
        server: reached,
        gateway,
        unused_keys,
    })
}

/// Before anything is dialled: every hop with a chosen agent key finds it in an agent, or the
/// connection is refused. The agents are listed once, each within its own limits
/// ([`crate::agent`]), and the wait ends at once when `cancel` does. No agent is reached when no
/// hop has a chosen key. The sign-in checks again with the agents' keys of that moment.
async fn preflight_agent_keys(
    route: &[SshProfile],
    profile: &SshProfile,
    options: &ConnectOptions,
    cancel: &CancellationToken,
) -> Result<(), ConnectError> {
    let chosen: Vec<(&str, bool)> = route
        .iter()
        .map(|hop| (hop, true))
        .chain(std::iter::once((profile, false)))
        .filter_map(|(hop, gateway)| {
            options
                .agent_keys
                .get(&hop.id)
                .map(|fingerprint| (fingerprint.as_str(), gateway))
        })
        .collect();
    if chosen.is_empty() {
        return Ok(());
    }
    let held = tokio::select! {
        () = cancel.cancelled() => return Err(ConnectError::Cancelled),
        held = agent::held_fingerprints(&options.agent) => held,
    };
    match chosen
        .into_iter()
        .find(|(fingerprint, _)| !held.contains(*fingerprint))
    {
        Some((fingerprint, gateway)) => Err(at_gateway(
            ConnectError::AgentKeyNotLoaded {
                fingerprint: fingerprint.to_owned(),
                gateway: false,
            },
            gateway,
        )),
        None => Ok(()),
    }
}

/// `error`, said of a gateway when `gateway` and it is a refusal.
#[must_use]
pub fn at_gateway(error: ConnectError, gateway: bool) -> ConnectError {
    match error {
        ConnectError::AuthenticationFailed {
            tried, agent_keys, ..
        } if gateway => ConnectError::AuthenticationFailed {
            tried,
            agent_keys,
            gateway: true,
        },
        // The words alone, no agent key offered: still said of the gateway.
        ConnectError::AuthDisconnected {
            server_message: Some(message),
        } if gateway && is_too_many_auth_message(&message) => ConnectError::TooManyAuthFailures {
            agent_keys: NO_AGENT_KEYS,
            gateway: true,
        },
        ConnectError::TooManyAuthFailures { agent_keys, .. } if gateway => {
            ConnectError::TooManyAuthFailures {
                agent_keys,
                gateway: true,
            }
        }
        ConnectError::AgentKeyNotLoaded { fingerprint, .. } if gateway => {
            ConnectError::AgentKeyNotLoaded {
                fingerprint,
                gateway: true,
            }
        }
        other => other,
    }
}

/// Agent identities said offered by a disconnect's words alone.
const NO_AGENT_KEYS: usize = 0;

/// Originator address reported to a gateway when it is asked to connect onward: the client
/// has no address of its own to give inside the tunnel.
pub(crate) const ORIGINATOR_ADDRESS: &str = "127.0.0.1";

/// What a hop does with a key that matched a pinned fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pinning {
    /// Records it in full and drops the pin: a connection.
    Record,
    /// Leaves both files as they are: a diagnosis writes nothing.
    Leave,
}

/// A hop about to be dialled: the keys it is checked against, and what its handler shares
/// with the code waiting on it.
pub(crate) struct Dial {
    host: String,
    port: u16,
    known_hosts: KnownHosts,
    pins: Pins,
    /// The keys recorded for it, and those trusted for this run.
    recorded: Vec<PublicKey>,
    /// What the trust rules say of it, read once here: the algorithms offered and every
    /// decision about the server come from this one reading.
    rules: HostRules,
    pinned: PinnedKey,
    presented: PinnedKey,
    /// The crypto policy of this hop, if policies are given.
    policy: Option<CryptoPolicy>,
    /// Set by the handler once a certificate from an authority named for the server was
    /// trusted.
    through_authority: Arc<AtomicBool>,
    server_message: ServerMessage,
    routes: Routes,
}

impl Dial {
    /// Ready to dial `profile`: its host name checked, the keys trusted for it read, and the
    /// trust rules read once: a file of them that cannot be read refuses the connection.
    pub(crate) fn new(
        profile: &SshProfile,
        options: &ConnectOptions,
    ) -> Result<Self, ConnectError> {
        let host = validate_host(&profile.host)?;
        let port = profile.port;
        let policy = hop_policy(profile, options)?;
        let known_hosts = KnownHosts::new(&options.known_hosts);
        let mut recorded = known_hosts.recorded(&host, port)?;
        recorded.extend(options.run_trust.keys(&host, port));
        let rules = HostPolicy::beside(&options.known_hosts)
            .read()?
            .for_host(&host, port);
        Ok(Self {
            host,
            port,
            known_hosts,
            pins: Pins::beside(&options.known_hosts),
            recorded,
            rules,
            pinned: PinnedKey::default(),
            presented: PinnedKey::default(),
            policy,
            through_authority: Arc::default(),
            server_message: ServerMessage::default(),
            routes: Routes::default(),
        })
    }

    /// Connects over TCP or, when `carrier` is given, over a connection it opens onward, and
    /// exchanges keys, the server's checked; within the connection's time, `cancel` ending
    /// it at any point. The pins are consulted only when no key is recorded.
    pub(crate) async fn exchange(
        &self,
        profile: &SshProfile,
        carrier: Option<&client::Handle<ClientHandler>>,
        options: &ConnectOptions,
        cancel: &CancellationToken,
    ) -> Result<client::Handle<ClientHandler>, ConnectError> {
        let (host, port, recorded) = (self.host.as_str(), self.port, &self.recorded);
        let pins = if recorded.is_empty() {
            self.pins.pinned(host, port)?
        } else {
            Vec::new()
        };
        let certificate_algorithms = certificate_algorithms(recorded, &self.rules);
        let handler = ClientHandler {
            target: heimdall_core::profile::display_address(host, port),
            host: host.to_owned(),
            recorded: recorded.clone(),
            rules: self.rules.clone(),
            certificate_algorithms: certificate_algorithms.clone(),
            through_authority: self.through_authority.clone(),
            pins,
            pinned: self.pinned.clone(),
            presented: self.presented.clone(),
            server_message: self.server_message.clone(),
            routes: self.routes.clone(),
        };
        let mut preferred = preferred_for(
            recorded,
            options.compression,
            profile.legacy_algorithms,
            self.policy,
        );
        preferred.host_key_certificates = Cow::Owned(certificate_algorithms);
        let config = Arc::new(client::Config {
            inactivity_timeout: None,
            keepalive_interval: Some(options.keepalive_interval),
            keepalive_max: options.keepalive_max,
            nodelay: true,
            preferred,
            ..client::Config::default()
        });
        let connecting = async {
            match carrier {
                None => {
                    // Raced over every address the name gives, as every connection is
                    // (`heimdall_net`), then handed to russh as its own connect would. Through
                    // the profile's outbound proxy when it has one, and never directly in its
                    // place.
                    let socket = dial(profile, options, host, port).await?;
                    if config.nodelay
                        && let Err(error) = socket.set_nodelay(true)
                    {
                        log::warn!(
                            "TCP_NODELAY not set on the connection to {host}:{port}: {error}"
                        );
                    }
                    client::connect_stream(config, socket, handler).await
                }
                Some(carrier) => {
                    let channel = carrier
                        .channel_open_direct_tcpip(host, u32::from(port), ORIGINATOR_ADDRESS, 0)
                        .await
                        .map_err(|error| match error {
                            russh::Error::ChannelOpenFailure(_) => HandlerError::Refused,
                            other => HandlerError::Russh(other),
                        })?;
                    client::connect_stream(config, channel.into_stream(), handler).await
                }
            }
        };
        tokio::select! {
            () = cancel.cancelled() => Err(ConnectError::Cancelled),
            result = tokio::time::timeout(options.connect_timeout, connecting) => match result {
                Err(_) => Err(ConnectError::Timeout),
                Ok(Err(error)) => Err(policy_refusal(&error, self.policy, host, port, recorded)
                    .unwrap_or_else(|| map_handler_error(error, host, port, recorded))),
                Ok(Ok(handle)) => Ok(handle),
            },
        }
    }

    /// Whether the strict crypto policy applies to this hop.
    pub(crate) fn strict(&self) -> bool {
        self.policy == Some(CryptoPolicy::StrictModern)
    }

    /// The host, as the trust files name it.
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// What the connection shares with the code holding it.
    pub(crate) fn routes(&self) -> &Routes {
        &self.routes
    }

    /// Records in full the key that matched a pin, when it is to be; or, for a key the
    /// file trusts, that the server presented it now, later and off the connection's way.
    pub(crate) fn record(&self, pinning: Pinning) {
        if pinning != Pinning::Record {
            return;
        }
        // A server trusted through its authority is not learnt, nor recorded as seen: its
        // key is not the one trusted, its certificate is.
        if self.through_authority.load(Ordering::SeqCst) {
            return;
        }
        if let Some(key) = self.pinned.lock().ok().and_then(|mut slot| slot.take()) {
            record_pinned(&self.known_hosts, &self.pins, &self.host, self.port, &key);
        } else if let Some(key) = self.presented.lock().ok().and_then(|slot| slot.clone()) {
            host_key_details::seen_later(&self.known_hosts, &self.host, self.port, &key);
        }
    }
}

/// Waits until the startup merge of the user's revocations has finished, whatever it came to:
/// a dial reads the trust rules only after that, so that it sees what the merge wrote. Returns
/// at once when nothing was merging. Every dial passes here first: [`hop`] for the server and
/// each gateway, and [`probe`] for the key the external programs are told to accept.
///
/// # Errors
///
/// [`ConnectError::Cancelled`] when `cancel` fires while waiting.
pub(crate) async fn startup_merge_finished(
    options: &ConnectOptions,
    cancel: &CancellationToken,
) -> Result<(), ConnectError> {
    if options.startup_gate.is_open() {
        return Ok(());
    }
    tokio::select! {
        () = cancel.cancelled() => Err(ConnectError::Cancelled),
        () = options.startup_gate.wait() => Ok(()),
    }
}

/// The TCP connection to `host:port` for `profile`: through its outbound proxy when it has
/// one, directly when it has none. A proxy that is on but has no host or port refuses the
/// connection, and so does one that fails: nothing falls back to a direct connection.
async fn dial(
    profile: &SshProfile,
    options: &ConnectOptions,
    host: &str,
    port: u16,
) -> Result<tokio::net::TcpStream, HandlerError> {
    let endpoint = profile
        .proxy
        .endpoint()
        .map_err(|_| HandlerError::Proxy(ProxyFailure::Incomplete))?;
    let Some((proxy_host, proxy_port)) = endpoint else {
        return heimdall_net::connect(host, port)
            .await
            .map_err(|error| HandlerError::Russh(russh::Error::from(error)));
    };
    let kind = match profile.proxy.kind {
        ProxyType::Http => ProxyKind::Http,
        ProxyType::Socks4 => ProxyKind::Socks4,
        ProxyType::Socks4a => ProxyKind::Socks4a,
        ProxyType::Socks5 => ProxyKind::Socks5,
        // `endpoint` is `None` for no proxy, above: a proxy without a type is incomplete.
        ProxyType::None => return Err(HandlerError::Proxy(ProxyFailure::Incomplete)),
    };
    let password = options.proxy_passwords.get(&profile.id);
    let credentials = profile.proxy.account().map(|username| ProxyCredentials {
        username,
        password: password.map_or("", Secret::expose),
    });
    heimdall_net::proxy::connect_through(
        kind,
        proxy_host,
        proxy_port,
        credentials,
        host,
        port,
        options.proxy_handshake_timeout,
    )
    .await
    .map_err(|error| HandlerError::Proxy(ProxyFailure::Failed(error)))
}

/// The key `profile`'s server presents, once trusted: recorded, trusted for this run, or
/// matching a pin, which then records it in full as a connection does. Nobody signs in: the
/// connection ends once the keys are exchanged, for another program to connect told to
/// accept that key alone.
///
/// # Errors
///
/// As [`connect`] before anyone signs in: [`ConnectError::UnknownHostKey`] for a key never
/// seen, which the caller asks the user about, records, and probes again.
pub async fn trusted_host_key(
    profile: &SshProfile,
    options: &ConnectOptions,
    cancel: &CancellationToken,
) -> Result<PublicKey, ConnectError> {
    probe(profile, None, options, cancel).await
}

/// As [`trusted_host_key`], the server reached through `gateway`, which connects onward to
/// it. The key is checked against what is trusted for the server's own host and port, never
/// for the gateway's.
///
/// # Errors
///
/// As [`trusted_host_key`]; [`ConnectError::JumpRefused`] when the gateway will not reach
/// the server.
pub async fn trusted_host_key_via(
    gateway: &Connection,
    profile: &SshProfile,
    options: &ConnectOptions,
    cancel: &CancellationToken,
) -> Result<PublicKey, ConnectError> {
    probe(profile, Some(gateway.handle()), options, cancel).await
}

/// Exchanges keys with `profile`'s server, over TCP or, when `carrier` is given, over a
/// connection it opens onward; the key trusted, then the connection ended.
async fn probe(
    profile: &SshProfile,
    carrier: Option<&client::Handle<ClientHandler>>,
    options: &ConnectOptions,
    cancel: &CancellationToken,
) -> Result<PublicKey, ConnectError> {
    startup_merge_finished(options, cancel).await?;
    let dial = Dial::new(profile, options)?;
    let handle = dial.exchange(profile, carrier, options, cancel).await?;
    dial.record(Pinning::Record);
    let key = dial.presented.lock().ok().and_then(|mut slot| slot.take());
    let _ = handle
        .disconnect(
            russh::Disconnect::ByApplication,
            PROBE_DISCONNECT_DESCRIPTION,
            PROBE_DISCONNECT_LANGUAGE,
        )
        .await;
    // A key exchange that went through checked a key: one was kept.
    key.ok_or(ConnectError::Protocol(russh::Error::UnknownKey))
}

/// What the probe's disconnect says: nothing.
const PROBE_DISCONNECT_DESCRIPTION: &str = "";

/// The language of that nothing.
const PROBE_DISCONNECT_LANGUAGE: &str = "";

/// Connects to `profile` and authenticates, over TCP or, when `carrier` is given, over a
/// connection it opens onward.
pub(crate) async fn hop<P: Prompter>(
    profile: &SshProfile,
    certificate: Option<&Explicit>,
    carrier: Option<&client::Handle<ClientHandler>>,
    options: &ConnectOptions,
    prompter: &P,
    cancel: &CancellationToken,
    pinning: Pinning,
) -> Result<(Reached, Option<ChosenKeyFailure>), ConnectError> {
    startup_merge_finished(options, cancel).await?;
    let dial = Dial::new(profile, options)?;
    let mut handle = dial.exchange(profile, carrier, options, cancel).await?;
    dial.record(pinning);
    let (host, port) = (dial.host.clone(), dial.port);

    let username = if let Some(username) = profile.username.clone() {
        username
    } else {
        let question = UsernameQuestion {
            host: host.clone(),
            port,
        };
        ask(prompter.username(question), cancel, options.prompt_timeout).await?
    };

    let failure = auth::authenticate(AuthContext {
        handle: &mut handle,
        prompter,
        host: &host,
        port,
        username: &username,
        key_path: profile.key_path.as_deref(),
        certificate,
        agent_key: options.agent_keys.get(&profile.id).map(String::as_str),
        options,
        cancel,
        server_message: &dial.server_message,
        strict: dial.strict(),
    })
    .await?;

    dial.routes.set_account(format!("{username}@{host}:{port}"));
    Ok(((handle, dial.routes), failure))
}

/// Records in full the key that matched a pinned fingerprint, and drops the pin: from now
/// on the server is checked against its whole key. Both are written under one lock of the
/// trust files, the pin checked again first as an import checks it: a key recorded
/// meanwhile by another connection is left as it is, and a pin forgotten or replaced
/// meanwhile records nothing. A failure leaves the pin, which still trusts that key and no
/// other. The details of the pin, carried from the C#, stay the key's, last seen now.
fn record_pinned(known_hosts: &KnownHosts, pins: &Pins, host: &str, port: u16, key: &PublicKey) {
    let lock = trust_files::lock();
    let decided = known_hosts.recorded(host, port).and_then(|recorded| {
        let pinned = pins.pinned(host, port)?;
        Ok(trusting(&recorded, &pinned, key, OtherAlgorithm::Adds))
    });
    let recorded = match decided {
        Ok(Trusting::LearnPinned) => pins::record_in_full(&lock, known_hosts, host, port, key)
            .inspect(|()| {
                host_key_details::record(
                    &lock,
                    known_hosts,
                    &[Change::Seen {
                        host,
                        port,
                        fingerprint: &fingerprint(key),
                        now: host_key_details::now(),
                        resolution: 0,
                    }],
                );
            }),
        Ok(Trusting::Recorded) => Ok(()),
        Ok(Trusting::Learn | Trusting::Conflict(_)) => {
            log::info!("the pin of a server changed while it was reached: its key is not recorded");
            Ok(())
        }
        Err(error) => Err(error),
    };
    if let Err(error) = recorded {
        log::warn!("a pinned server's key is not recorded in full: {error}");
    }
}

#[cfg(test)]
mod tests {
    use russh::keys::{Algorithm, HashAlg, PublicKey};

    use russh::compression;

    use super::{
        CertificateProblem, ConnectError, CryptoPolicy, HandlerError, HostKeyRejection, HostPolicy,
        HostRules, LEGACY_CIPHERS, LEGACY_KEX, LEGACY_MACS, certificate_algorithms, cleaned,
        map_handler_error, preferred, preferred_compression, preferred_for,
        preferred_host_key_algorithms,
    };

    #[test]
    fn compression_asked_for_is_offered_first_and_uncompressed_is_still_accepted() {
        assert_eq!(
            preferred_compression(true).as_ref(),
            [
                compression::ZLIB_LEGACY,
                compression::ZLIB,
                compression::NONE
            ]
        );
        assert_eq!(
            preferred_compression(false).first(),
            Some(&compression::NONE),
            "off: uncompressed first"
        );
    }

    const ED25519: &str = include_str!("../tests/fixtures/keys/ed25519-openssh.pub");

    fn key(text: &str) -> PublicKey {
        PublicKey::from_openssh(text.trim()).expect("valid key")
    }

    #[test]
    fn sha1_rsa_is_never_offered() {
        let algorithms = preferred_host_key_algorithms(&[]);
        assert!(!algorithms.contains(&Algorithm::Rsa { hash: None }));
        assert!(algorithms.contains(&Algorithm::Rsa {
            hash: Some(HashAlg::Sha256)
        }));
        assert!(algorithms.contains(&Algorithm::Ed25519));
    }

    #[test]
    fn a_known_host_is_offered_only_its_recorded_algorithms() {
        assert_eq!(
            preferred_host_key_algorithms(&[key(ED25519)]),
            vec![Algorithm::Ed25519]
        );
    }

    #[test]
    fn without_a_policy_the_offer_is_what_the_profile_says() {
        for legacy in [false, true] {
            let before = format!("{:?}", preferred(&[], false, legacy));
            for policy in [None, Some(CryptoPolicy::Standard)] {
                let after = preferred_for(&[], false, legacy, policy);
                assert_eq!(format!("{after:?}"), before);
            }
        }
        let modern = preferred_for(&[], false, false, None);
        assert_eq!(modern.kex, russh::Preferred::DEFAULT.kex);
        assert_eq!(modern.cipher, russh::Preferred::DEFAULT.cipher);
        assert_eq!(modern.mac, russh::Preferred::DEFAULT.mac);
    }

    #[test]
    fn each_policy_offers_its_exact_lists() {
        let names = |list: &[russh::kex::Name]| -> Vec<String> {
            list.iter().map(|name| name.as_ref().to_owned()).collect()
        };
        let standard = preferred_for(&[], false, false, Some(CryptoPolicy::Standard));
        for legacy_flag in [false, true] {
            let strict = preferred_for(&[], false, legacy_flag, Some(CryptoPolicy::StrictModern));
            assert_eq!(
                names(&strict.kex),
                [
                    "mlkem768x25519-sha256",
                    "curve25519-sha256",
                    "curve25519-sha256@libssh.org",
                    "diffie-hellman-group18-sha512",
                    "diffie-hellman-group16-sha512",
                    "ext-info-c",
                    "ext-info-s",
                    "kex-strict-c-v00@openssh.com",
                    "kex-strict-s-v00@openssh.com",
                ]
            );
            assert_eq!(strict.key, standard.key);
            assert_eq!(strict.cipher, standard.cipher);
            assert_eq!(strict.mac, standard.mac);
        }
        let legacy = preferred_for(&[], false, false, Some(CryptoPolicy::Legacy));
        assert_eq!(
            format!("{legacy:?}"),
            format!("{:?}", preferred(&[], false, true))
        );
    }

    #[test]
    fn server_names_in_a_refusal_are_cleaned() {
        let names = vec!["a\u{202e}b\n".to_owned(), "x".repeat(200)];
        assert_eq!(cleaned(&names), ["ab".to_owned(), "x".repeat(64)]);
    }

    #[test]
    fn legacy_algorithms_come_only_when_allowed_and_after_the_current_ones() {
        let modern = preferred(&[], false, false);
        assert!(LEGACY_KEX.iter().all(|kex| !modern.kex.contains(kex)));
        assert!(
            LEGACY_CIPHERS
                .iter()
                .all(|cipher| !modern.cipher.contains(cipher))
        );
        assert!(LEGACY_MACS.iter().all(|mac| !modern.mac.contains(mac)));
        assert!(!modern.key.contains(&Algorithm::Rsa { hash: None }));

        let legacy = preferred(&[], false, true);
        assert_eq!(
            &legacy.kex[..modern.kex.len()],
            &modern.kex[..],
            "current ones first"
        );
        assert_eq!(&legacy.kex[modern.kex.len()..], &LEGACY_KEX[..]);
        assert_eq!(&legacy.cipher[modern.cipher.len()..], &LEGACY_CIPHERS[..]);
        assert_eq!(&legacy.mac[modern.mac.len()..], &LEGACY_MACS[..]);
        assert_eq!(legacy.key.last(), Some(&Algorithm::Rsa { hash: None }));

        // A server recorded with an Ed25519 key is never offered SHA-1 RSA.
        let ed25519 = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb9wFcIfI8bE9fMhXj1bDO0N2sVX4r3r7cS3nNa2yZf",
        )
        .expect("key");
        let recorded = preferred(&[ed25519], false, true);
        assert!(!recorded.key.contains(&Algorithm::Rsa { hash: None }));
    }

    /// The rules of a server one authority is named for.
    fn authority_rules() -> HostRules {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        let authority = ED25519
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        std::fs::write(policy.path(), format!("@cert-authority * {authority}\n")).expect("rules");
        policy.read().expect("read").for_host("web.lab", 22)
    }

    #[test]
    fn no_certificate_is_offered_to_a_server_no_authority_is_named_for() {
        assert!(certificate_algorithms(&[], &HostRules::default()).is_empty());
        assert!(certificate_algorithms(&[key(ED25519)], &HostRules::default()).is_empty());
    }

    #[test]
    fn certificates_are_offered_for_the_modern_families_and_never_for_ssh_rsa() {
        let offered = certificate_algorithms(&[], &authority_rules());
        assert!(offered.contains(&Algorithm::Ed25519));
        assert!(offered.contains(&Algorithm::Rsa {
            hash: Some(HashAlg::Sha512)
        }));
        assert!(!offered.contains(&Algorithm::Rsa { hash: None }));
        // Never SHA-1 RSA, even for a profile that allows legacy algorithms.
        assert!(
            !offered
                .iter()
                .any(|a| matches!(a, Algorithm::Rsa { hash: None }))
        );
    }

    #[test]
    fn a_server_with_recorded_keys_is_offered_the_certificate_families_of_those_keys_only() {
        assert_eq!(
            certificate_algorithms(&[key(ED25519)], &authority_rules()),
            vec![Algorithm::Ed25519]
        );
    }

    #[test]
    fn the_certificate_reason_travels_in_every_error_a_fallback_ends_in() {
        let reason = Some(CertificateProblem::Expired);
        let rejected =
            |rejection| map_handler_error(HandlerError::HostKey(rejection), "h", 22, &[]);
        assert!(matches!(
            rejected(HostKeyRejection::Unknown {
                key: Box::new(key(ED25519)),
                certificate: reason,
            }),
            ConnectError::UnknownHostKey { certificate, .. } if certificate == reason
        ));
        assert!(matches!(
            rejected(HostKeyRejection::Changed {
                recorded: Box::new(key(ED25519)),
                offered: Box::new(key(ED25519)),
                certificate: reason,
            }),
            ConnectError::HostKeyChanged { certificate, .. } if certificate == reason
        ));
        assert!(matches!(
            rejected(HostKeyRejection::PinChanged {
                pinned: String::new(),
                offered: Box::new(key(ED25519)),
                certificate: reason,
            }),
            ConnectError::HostKeyChanged { certificate, .. } if certificate == reason
        ));
        assert!(matches!(
            rejected(HostKeyRejection::OtherAlgorithm {
                recorded: vec![Algorithm::Ed25519],
                certificate: reason,
            }),
            ConnectError::HostKeyAlgorithmMismatch { certificate, .. } if certificate == reason
        ));
    }

    #[test]
    fn a_gateway_s_plain_disconnect_for_too_many_failures_is_said_of_the_gateway() {
        use crate::error::ConnectError;

        let plain = |message: &str| ConnectError::AuthDisconnected {
            server_message: Some(message.to_owned()),
        };
        assert!(matches!(
            super::at_gateway(plain("Too many authentication failures"), true),
            ConnectError::TooManyAuthFailures {
                agent_keys: 0,
                gateway: true
            }
        ));
        // At the server itself, and any other words, it stays as it was.
        assert!(matches!(
            super::at_gateway(plain("Too many authentication failures"), false),
            ConnectError::AuthDisconnected { .. }
        ));
        assert!(matches!(
            super::at_gateway(plain("Connection closed by the administrator"), true),
            ConnectError::AuthDisconnected { .. }
        ));
    }

    #[test]
    fn a_gateway_s_disconnect_for_too_many_failures_is_said_of_the_gateway() {
        use crate::error::ConnectError;

        let closed = || ConnectError::TooManyAuthFailures {
            agent_keys: 2,
            gateway: false,
        };
        assert!(matches!(
            super::at_gateway(closed(), true),
            ConnectError::TooManyAuthFailures {
                agent_keys: 2,
                gateway: true
            }
        ));
        assert!(matches!(
            super::at_gateway(closed(), false),
            ConnectError::TooManyAuthFailures {
                agent_keys: 2,
                gateway: false
            }
        ));
    }
}
