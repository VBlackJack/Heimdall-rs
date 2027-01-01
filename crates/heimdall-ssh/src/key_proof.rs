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
use crate::client::{
    ClientHandler, Dial, Pinning, ask, establish_via, hop_policy, startup_merge_finished,
};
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
    let mut signing = signing_apart(staying, old, options, &cancel).await?;
    // A server without a usable policy is refused before anything is dialled for it.
    hop_policy(profile, options)?;
    let gateway = gateway_of(route, options, &prompter, &cancel).await?;
    let mut server = reach(
        profile,
        gateway.as_ref(),
        options,
        prompter.as_ref(),
        &cancel,
    )
    .await?;
    let limit = options.connect_timeout;

    let mut seed = [0_u8; 32];
    sealvault::random::fill(&mut seed).map_err(|_| ProofError::KeyNotAvailable)?;
    let unknown = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let unknown = unknown.public_key();
    let handle = &mut server.handle;
    if offer(handle, &server.username, unknown, limit, &cancel).await? == OldKeyAnswer::Accepted {
        return Err(ProofError::AnyKeyAccepted);
    }
    let old_key = offer(handle, &server.username, old, limit, &cancel).await?;
    server
        .sign(&mut signing, options, prompter.as_ref(), &cancel)
        .await?;
    Ok(server.proof(gateway, &signing, old_key))
}

/// [`prove_key`] once `old` was removed, when a refusal counts against the server's limit:
/// the staying key signs first, and `old` is offered on a connection of its own. `old` reads
/// as [`OldKeyAnswer::Refused`] only when that connection heard the refusal.
///
/// # Errors
///
/// As [`prove_key`], of the sign-in of the staying key alone.
pub async fn prove_again<P: Prompter>(
    route: &[SshProfile],
    profile: &SshProfile,
    staying: &StayingKey,
    old: &PublicKey,
    options: &ConnectOptions,
    prompter: Arc<P>,
    cancel: CancellationToken,
) -> Result<Proof, ProofError> {
    let mut signing = signing_apart(staying, old, options, &cancel).await?;
    // A server without a usable policy is refused before anything is dialled for it.
    hop_policy(profile, options)?;
    let gateway = gateway_of(route, options, &prompter, &cancel).await?;
    let mut server = reach(
        profile,
        gateway.as_ref(),
        options,
        prompter.as_ref(),
        &cancel,
    )
    .await?;
    server
        .sign(&mut signing, options, prompter.as_ref(), &cancel)
        .await?;

    let mut named = profile.clone();
    named.username = Some(server.username.clone());
    let offered = async {
        let mut apart = reach(
            &named,
            gateway.as_ref(),
            options,
            prompter.as_ref(),
            &cancel,
        )
        .await?;
        let limit = options.connect_timeout;
        offer(&mut apart.handle, &apart.username, old, limit, &cancel).await
    };
    let old_key = offered.await.unwrap_or(OldKeyAnswer::Accepted);
    Ok(server.proof(gateway, &signing, old_key))
}

/// The staying key, which is not `old`.
async fn signing_apart(
    staying: &StayingKey,
    old: &PublicKey,
    options: &ConnectOptions,
    cancel: &CancellationToken,
) -> Result<Signing, ProofError> {
    let signing = signing(staying, options, cancel).await?;
    if signing.public().key_data() == old.key_data() {
        return Err(ProofError::SameKey);
    }
    Ok(signing)
}

/// The connection to the last gateway of `route`, if it has one.
async fn gateway_of<P: Prompter>(
    route: &[SshProfile],
    options: &ConnectOptions,
    prompter: &Arc<P>,
    cancel: &CancellationToken,
) -> Result<Option<Connection>, ProofError> {
    let Some((last, before)) = route.split_last() else {
        return Ok(None);
    };
    let gateway = establish_via(before, last, options, prompter.clone(), cancel.clone())
        .await
        .map_err(|error| crate::client::at_gateway(error, true))?;
    Ok(Some(gateway))
}

/// The server, exchanged with and asking for a key, nothing signed in yet.
struct Reached {
    handle: Handle<ClientHandler>,
    dial: Dial,
    username: String,
}

/// Connects to the server of `profile` and learns that it takes keys.
async fn reach<P: Prompter>(
    profile: &SshProfile,
    gateway: Option<&Connection>,
    options: &ConnectOptions,
    prompter: &P,
    cancel: &CancellationToken,
) -> Result<Reached, ProofError> {
    startup_merge_finished(options, cancel).await?;
    let dial = Dial::new(profile, options)?;
    let mut handle = dial
        .exchange(profile, gateway.map(Connection::handle), options, cancel)
        .await?;
    dial.record(Pinning::Record);
    let username = if let Some(username) = profile.username.clone() {
        username
    } else {
        let question = UsernameQuestion {
            host: dial.host().to_owned(),
            port: dial.port(),
        };
        ask(prompter.username(question), cancel, options.prompt_timeout).await?
    };
    let limit = options.connect_timeout;
    let none = bounded(limit, cancel, handle.authenticate_none(&username)).await?;
    match none.map_err(ConnectError::Protocol)? {
        AuthResult::Success => return Err(ProofError::NothingAsked),
        AuthResult::Failure {
            remaining_methods, ..
        } => ensure_keys_allowed(&handle, &remaining_methods)?,
    }
    Ok(Reached {
        handle,
        dial,
        username,
    })
}

impl Reached {
    /// Signs in with the staying key. The request waits for the server for at most the
    /// connection's time; a signature waits as an agent's does.
    async fn sign<P: Prompter>(
        &mut self,
        signing: &mut Signing,
        options: &ConnectOptions,
        prompter: &P,
        cancel: &CancellationToken,
    ) -> Result<(), ProofError> {
        let limit = options.connect_timeout;
        let public = signing.public().clone();
        let mut hash = hash_for(&self.handle, &public, limit, cancel).await?;
        // A server that lists only `ssh-rsa` gets SHA-256 all the same under Strict.
        if self.dial.strict() && matches!(public.algorithm(), Algorithm::Rsa { .. }) {
            hash = hash.or(Some(HashAlg::Sha256));
        }
        let result = match signing {
            Signing::Local(key) => {
                let key = PrivateKeyWithHashAlg::new(key.clone(), hash);
                let asking = self.handle.authenticate_publickey(&self.username, key);
                bounded(limit, cancel, asking)
                    .await?
                    .map_err(ConnectError::Protocol)?
            }
            Signing::Agent(held_by, _) => {
                // A signature has the agent's own limit, a touch included: the server's
                // answer is waited for on top of it.
                let limit = limit
                    .saturating_add(options.security_key_timeout)
                    .saturating_add(options.prompt_timeout);
                let wait = SignWait {
                    prompter,
                    cancel,
                    host: self.dial.host(),
                    port: self.dial.port(),
                    security_key_timeout: options.security_key_timeout,
                    other_timeout: options.prompt_timeout,
                };
                let mut signer = AgentSigner::new(held_by, None, wait);
                let asking = self.handle.authenticate_publickey_with(
                    &self.username,
                    public,
                    hash,
                    &mut signer,
                );
                bounded(limit, cancel, asking)
                    .await?
                    .map_err(|_| ProofError::KeyNotAvailable)?
            }
        };
        match result {
            AuthResult::Success => Ok(()),
            AuthResult::Failure {
                partial_success: true,
                ..
            } => Err(ProofError::SecondFactor),
            AuthResult::Failure { .. } if self.handle.is_closed() => Err(gone()),
            AuthResult::Failure { .. } => Err(ProofError::Refused),
        }
    }

    /// The proof of a connection the staying key signed in.
    fn proof(self, gateway: Option<Connection>, signing: &Signing, old_key: OldKeyAnswer) -> Proof {
        let Self {
            handle,
            dial,
            username,
        } = self;
        dial.routes()
            .set_account(format!("{username}@{}:{}", dial.host(), dial.port()));
        Proof {
            connection: Connection::new((handle, dial.routes().clone())),
            _gateway: gateway,
            fingerprint: fingerprint_of(signing.public().key_data()),
            old_key,
        }
    }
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
