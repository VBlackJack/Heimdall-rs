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

//! The proof that one key signs in to a server, asked before another key is removed from it.
//!
//! A session that opened proves nothing about a key: the server may have asked for none, or
//! taken a certificate, another agent key or a password. [`prove_key`] is a sign-in of its own
//! that offers no method but the public keys named here, in this order:
//!
//! 1. a key made at random for this one attempt, offered and never signed with: a server that
//!    accepts it accepts any key, and nothing can be proven about it;
//! 2. the key to be removed, offered and never signed with: whether the server accepts it now;
//! 3. the key that stays, signed with: the only success that counts.
//!
//! The host key is checked as for a session, gateways signing in as they always do.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use heimdall_core::profile::SshProfile;
use russh::client::{AuthResult, Handle};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use russh::{MethodKind, MethodSet};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::agent::{self, Agent, AgentSigner, Held, SignWait, fingerprint_of};
use crate::auth::rsa_hash;
use crate::client::{ClientHandler, Dial, Pinning, ask, establish_via, startup_merge_finished};
use crate::connection::Connection;
use crate::error::ConnectError;
use crate::key_file::{KeyFile, KeyFileError};
use crate::options::ConnectOptions;
use crate::prompter::{Prompter, UsernameQuestion};
use crate::secret::Secret;

/// The key that stays, the one the proof signs in with.
#[derive(Clone)]
pub enum StayingKey {
    /// A private key file, decrypted here.
    File {
        /// Its absolute path.
        path: PathBuf,
        /// Its passphrase, when it is encrypted.
        passphrase: Option<Secret>,
    },
    /// The key an SSH agent holds under this SHA-256 fingerprint.
    Agent {
        /// The fingerprint, as `ssh-add -l` shows it.
        fingerprint: String,
    },
}

// Neither a path nor a fingerprint is written to a log.
impl std::fmt::Debug for StayingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StayingKey")
    }
}

/// What the server said when the key to be removed was offered to it, nothing signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OldKeyAnswer {
    /// It would let the key sign in.
    Accepted,
    /// It refused the offer.
    Refused,
}

/// A sign-in the staying key alone made.
#[derive(Debug)]
pub struct Proof {
    connection: Connection,
    /// The last gateway of the route: dropping it would disconnect the server with it.
    _gateway: Option<Connection>,
    fingerprint: String,
    old_key: OldKeyAnswer,
}

impl Proof {
    /// The connection the key signed in, usable while this proof is held.
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// The SHA-256 fingerprint of the key the server accepted.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// What the server said of the key to be removed.
    #[must_use]
    pub fn old_key(&self) -> OldKeyAnswer {
        self.old_key
    }
}

/// Why the staying key is not proven to sign in.
#[derive(Debug, Error)]
pub enum ProofError {
    /// The connection could not be made or did not answer.
    #[error(transparent)]
    Connect(#[from] ConnectError),
    /// The server let the account in without asking for anything.
    #[error("the server asks for no authentication")]
    NothingAsked,
    /// The server accepts a key nobody has ever seen.
    #[error("the server accepts any key")]
    AnyKeyAccepted,
    /// The key that stays is the key to be removed.
    #[error("the key that stays is the key to remove")]
    SameKey,
    /// The key that stays cannot be used from here: no agent holds it, the agent did not
    /// sign, or its file is for a security key, which only an agent signs for.
    #[error("the key that stays cannot be used")]
    KeyNotAvailable,
    /// The server refused the key that stays.
    #[error("the server refused the key that stays")]
    Refused,
    /// The server accepted the key and asks for something more.
    #[error("the server asks for a second factor")]
    SecondFactor,
}

impl From<KeyFileError> for ProofError {
    fn from(error: KeyFileError) -> Self {
        Self::Connect(ConnectError::KeyFile(error))
    }
}

/// The staying key, ready to sign before anything is dialled.
enum Signing {
    Local(Arc<PrivateKey>),
    Agent(Box<Agent>, PublicKey),
}

impl Signing {
    fn public(&self) -> &PublicKey {
        match self {
            Self::Local(key) => key.public_key(),
            Self::Agent(_, public) => public,
        }
    }
}

/// The public key of `staying`, as it is added to a server.
///
/// # Errors
///
/// [`ProofError::KeyNotAvailable`] or a key file's error, as [`prove_key`] gives them.
pub async fn public_key(
    staying: &StayingKey,
    options: &ConnectOptions,
    cancel: CancellationToken,
) -> Result<PublicKey, ProofError> {
    Ok(signing(staying, options, &cancel).await?.public().clone())
}

/// Signs in to `profile`, through `route`, with `staying` and nothing else, and asks on the way
/// whether `old` would be accepted. Gateways sign in as for a session, `prompter` answering;
/// the server itself is asked nothing but a user name the profile lacks.
///
/// # Errors
///
/// A [`ProofError`]: whatever it is, nothing is proven.
pub async fn prove_key<P: Prompter>(
    route: &[SshProfile],
    profile: &SshProfile,
    staying: &StayingKey,
    old: &PublicKey,
    options: &ConnectOptions,
    prompter: Arc<P>,
    cancel: CancellationToken,
) -> Result<Proof, ProofError> {
    let mut signing = signing(staying, options, &cancel).await?;
    if signing.public().key_data() == old.key_data() {
        return Err(ProofError::SameKey);
    }
    let gateway = match route.split_last() {
        Some((last, before)) => Some(
            establish_via(before, last, options, prompter.clone(), cancel.clone())
                .await
                .map_err(|error| crate::client::at_gateway(error, true))?,
        ),
        None => None,
    };
    startup_merge_finished(options, &cancel).await?;
    let dial = Dial::new(profile, options)?;
    let mut handle = dial
        .exchange(
            profile,
            gateway.as_ref().map(Connection::handle),
            options,
            &cancel,
        )
        .await?;
    dial.record(Pinning::Record);
    let (host, port) = (dial.host().to_owned(), dial.port());
    let username = if let Some(username) = profile.username.clone() {
        username
    } else {
        let question = UsernameQuestion {
            host: host.clone(),
            port,
        };
        ask(prompter.username(question), &cancel, options.prompt_timeout).await?
    };

    let wait = SignWait {
        prompter: prompter.as_ref(),
        cancel: &cancel,
        host: &host,
        port,
        security_key_timeout: options.security_key_timeout,
        other_timeout: options.prompt_timeout,
    };
    let old_key = sign_in(&mut handle, &username, &mut signing, old, options, wait).await?;
    let fingerprint = fingerprint_of(signing.public().key_data());
    dial.routes()
        .set_account(format!("{username}@{host}:{port}"));
    Ok(Proof {
        connection: Connection::new((handle, dial.routes().clone())),
        _gateway: gateway,
        fingerprint,
        old_key,
    })
}

/// Loads the staying key: from its file, or from the agent that holds it.
async fn signing(
    staying: &StayingKey,
    options: &ConnectOptions,
    cancel: &CancellationToken,
) -> Result<Signing, ProofError> {
    match staying {
        StayingKey::File { path, passphrase } => {
            if !path.is_absolute() {
                return Err(KeyFileError::NotAbsolute { path: path.clone() }.into());
            }
            let file = KeyFile::read(path)?;
            if file
                .public_key()
                .is_some_and(|key| agent::is_security_key_algorithm(&key.algorithm()))
            {
                return Err(ProofError::KeyNotAvailable);
            }
            let key = file.decrypt(passphrase.as_ref())?;
            Ok(Signing::Local(Arc::new(key)))
        }
        StayingKey::Agent { fingerprint } => {
            let finding = async {
                for mut held_by in agent::connect_all(&options.agent).await {
                    for held in agent::held_identities(&mut held_by).await {
                        if let Held::Key(key) = held
                            && fingerprint_of(key.key_data()) == *fingerprint
                        {
                            return Ok(Signing::Agent(Box::new(held_by), key));
                        }
                    }
                }
                Err(ProofError::KeyNotAvailable)
            };
            tokio::select! {
                () = cancel.cancelled() => Err(ConnectError::Cancelled.into()),
                found = finding => found,
            }
        }
    }
}

/// The requests of the proof on an exchanged connection, in their order. Each waits for the
/// server for at most the connection's time; a signature waits as an agent's does.
async fn sign_in<P: Prompter>(
    handle: &mut Handle<ClientHandler>,
    username: &str,
    signing: &mut Signing,
    old: &PublicKey,
    options: &ConnectOptions,
    wait: SignWait<'_, P>,
) -> Result<OldKeyAnswer, ProofError> {
    let limit = options.connect_timeout;
    let cancel = wait.cancel;
    let none = bounded(limit, cancel, handle.authenticate_none(username)).await?;
    match none.map_err(ConnectError::Protocol)? {
        AuthResult::Success => return Err(ProofError::NothingAsked),
        AuthResult::Failure {
            remaining_methods, ..
        } => ensure_keys_allowed(handle, &remaining_methods)?,
    }

    let mut seed = [0_u8; 32];
    sealvault::random::fill(&mut seed).map_err(|_| ProofError::KeyNotAvailable)?;
    let unknown = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let unknown = unknown.public_key();
    if offer(handle, username, unknown, limit, cancel).await? == OldKeyAnswer::Accepted {
        return Err(ProofError::AnyKeyAccepted);
    }
    let old_key = offer(handle, username, old, limit, cancel).await?;

    let public = signing.public().clone();
    let hash = hash_for(handle, &public, limit, cancel).await?;
    let result = match signing {
        Signing::Local(key) => {
            let key = PrivateKeyWithHashAlg::new(key.clone(), hash);
            bounded(limit, cancel, handle.authenticate_publickey(username, key))
                .await?
                .map_err(ConnectError::Protocol)?
        }
        Signing::Agent(held_by, _) => {
            // A signature has the agent's own limit, a touch included: the server's answer
            // is waited for on top of it.
            let limit = limit
                .saturating_add(options.security_key_timeout)
                .saturating_add(options.prompt_timeout);
            let mut signer = AgentSigner::new(held_by, None, wait);
            let asking = handle.authenticate_publickey_with(username, public, hash, &mut signer);
            bounded(limit, cancel, asking)
                .await?
                .map_err(|_| ProofError::KeyNotAvailable)?
        }
    };
    match result {
        AuthResult::Success => Ok(old_key),
        AuthResult::Failure {
            partial_success: true,
            ..
        } => Err(ProofError::SecondFactor),
        AuthResult::Failure { .. } if handle.is_closed() => Err(gone()),
        AuthResult::Failure { .. } => Err(ProofError::Refused),
    }
}

/// The hash an RSA key is used with, as the server announced it.
async fn hash_for(
    handle: &Handle<ClientHandler>,
    key: &PublicKey,
    limit: Duration,
    cancel: &CancellationToken,
) -> Result<Option<HashAlg>, ProofError> {
    if !matches!(key.algorithm(), Algorithm::Rsa { .. }) {
        return Ok(None);
    }
    let announced = bounded(limit, cancel, handle.best_supported_rsa_hash()).await?;
    Ok(rsa_hash(&announced))
}

/// Offers `key` without signing: the server either asks for the signature, which is never
/// given, or refuses the key.
async fn offer(
    handle: &mut Handle<ClientHandler>,
    username: &str,
    key: &PublicKey,
    limit: Duration,
    cancel: &CancellationToken,
) -> Result<OldKeyAnswer, ProofError> {
    let hash = hash_for(handle, key, limit, cancel).await?;
    let mut signer = Unsigned;
    let asking = handle.authenticate_publickey_with(username, key.clone(), hash, &mut signer);
    match bounded(limit, cancel, asking).await? {
        // The server asked for the signature, or let the offer alone sign in.
        Err(Stop::SignatureAsked) | Ok(AuthResult::Success) => Ok(OldKeyAnswer::Accepted),
        Err(Stop::Closed) => Err(gone()),
        // A connection that went reads as a refusal: it is not one.
        Ok(AuthResult::Failure { .. }) if handle.is_closed() => Err(gone()),
        Ok(AuthResult::Failure { .. }) => Ok(OldKeyAnswer::Refused),
    }
}

/// The signer of an offer: it never signs, so that being asked is the server's answer.
struct Unsigned;

enum Stop {
    SignatureAsked,
    Closed,
}

impl From<russh::SendError> for Stop {
    fn from(_: russh::SendError) -> Self {
        Self::Closed
    }
}

impl russh::Signer for Unsigned {
    type Error = Stop;

    fn auth_sign(
        &mut self,
        _key: &russh::keys::agent::AgentIdentity,
        _hash_alg: Option<HashAlg>,
        _to_sign: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send {
        std::future::ready(Err(Stop::SignatureAsked))
    }
}

/// `asking`, ended by `cancel` or after `limit`.
async fn bounded<T>(
    limit: Duration,
    cancel: &CancellationToken,
    asking: impl Future<Output = T>,
) -> Result<T, ConnectError> {
    tokio::select! {
        () = cancel.cancelled() => Err(ConnectError::Cancelled),
        answered = tokio::time::timeout(limit, asking) => answered.map_err(|_| ConnectError::Timeout),
    }
}

/// A server that does not take keys at all proves nothing.
fn ensure_keys_allowed(
    handle: &Handle<ClientHandler>,
    methods: &MethodSet,
) -> Result<(), ProofError> {
    if handle.is_closed() {
        return Err(gone());
    }
    if methods.contains(&MethodKind::PublicKey) {
        Ok(())
    } else {
        Err(ProofError::Refused)
    }
}

fn gone() -> ProofError {
    ConnectError::AuthDisconnected {
        server_message: None,
    }
    .into()
}
