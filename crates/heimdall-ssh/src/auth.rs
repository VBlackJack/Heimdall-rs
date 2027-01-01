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

//! Authentication, in this order:
//!
//! 1. `none`, to learn the allowed methods;
//! 2. the profile's key file. First its certificate, at most one: the `<key>-cert.pub` beside
//!    the file, else a certificate an agent holds for that key. It is signed by the agent
//!    holding the key, otherwise by the key decrypted locally (once, whatever follows), so a
//!    wrong passphrase costs no server attempt. A certificate that is not a user certificate,
//!    is outside its validity window, certifies another key or cannot be read is not offered
//!    and never stops the connection. Then the plain key: signed by the agent when it holds
//!    that key, otherwise decrypted locally. A key an agent signed for and the server refused
//!    is not offered a second time, locally: the answer would be the same;
//! 3. other agent identities, keys and certificates in the agents' order, only when the
//!    profile names no key, and at most [`MAX_OTHER_AGENT_KEYS`] of them, so they do not
//!    exhaust the server's `MaxAuthTries`; a fourth is offered when it is the first on a
//!    security key (FIDO/U2F), which would otherwise never be reached. An agent's certificate
//!    outside its validity window, or not a user certificate, is left out before the count:
//!    every server refuses it;
//!    When the profile has a chosen agent key (`ConnectOptions::agent_keys`), step 3 is
//!    replaced by that key alone: after the key file, if any, and not again when it is the same
//!    key; first its certificate when an agent holds one for it, then the key itself, with no
//!    cap and no other agent key ever offered. A chosen key no agent holds ends the sign-in
//!    with [`ConnectError::AgentKeyNotLoaded`], before any attempt reaches the server;
//! 4. keyboard-interactive; once started it is never abandoned for another method, because
//!    russh waits for the round's answer and ignores anything else. Its first round that asks
//!    for the account's password alone is asked as the password method asks it, so a saved or
//!    provided password answers it, once per connection, as the C#
//!    `AnswerKeyboardInteractivePrompts` (`SshConnectionFactory.cs`); every other round is
//!    the user's;
//! 5. password.
//!
//! A key kept on a security key is never signed for from its file: only an agent signs for
//! it, once the user touches the key. A profile naming such a file that no agent holds ends
//! with [`KeyFileError::SecurityKeyWithoutAgent`], before any passphrase is asked. An agent
//! that holds it and does not sign leaves the next method to go on. A signature an agent
//! does not give within its limit ends the attempt: [`ConnectError::AgentSignTimedOut`].
//!
//! A certificate attempt is recorded as the method that signed it, [`AuthMethod::Agent`] or
//! [`AuthMethod::KeyFile`]: there is no method of its own, so a second factor never offers the
//! keys again. A certificate accepted as one factor of several ends the key attempts of its
//! pass, the plain key included.
//!
//! keyboard-interactive comes before password, as in OpenSSH's default
//! `PreferredAuthentications`: a PAM server asks its factors there, and a server offering both
//! takes the same saved password through either.
//!
//! After every refusal the connection is checked: a server that disconnected reports
//! "no methods left", which must not read as "authentication failed".

use std::path::Path;
use std::sync::Arc;

use russh::client::{Handle, KeyboardInteractiveAuthResponse};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use russh::{Disconnect, MethodKind, MethodSet};
use tokio_util::sync::CancellationToken;

use crate::agent::{self, Agent, AgentSignError, AgentSigner, Held, SignWait, fingerprint_of};
use crate::certificate::{self, Explicit, LocalSignError, LocalSigner};
use crate::client::{ClientHandler, ServerMessage, ask};
use crate::connection::ChosenKeyFailure;
use crate::error::{AuthMethod, ConnectError, is_too_many_auth_message};
use crate::key_file::{KeyFile, KeyFileError};
use crate::options::{AgentSource, ConnectOptions};
use crate::password_prompt::round_is_the_password;
use crate::prompter::{
    KeyboardInteractivePrompt, KeyboardInteractiveQuestion, PassphraseQuestion, PasswordQuestion,
    Prompter,
};
use crate::secret::Secret;

/// Agent identities (keys and certificates) tried when the profile names no key file, taken
/// from each agent in turn, so a second agent's first key comes second: more would spend the
/// server's `MaxAuthTries` (6 by default) before a password could be asked.
pub(crate) const MAX_OTHER_AGENT_KEYS: usize = 3;

/// Identities offered when the first security key lies beyond [`MAX_OTHER_AGENT_KEYS`]: the
/// first ones, and that key.
pub(crate) const MAX_OTHER_AGENT_KEYS_WITH_SECURITY_KEY: usize = MAX_OTHER_AGENT_KEYS + 1;

/// Agent identities offered at least, for a disconnect for too many failures to be said with
/// them: with none, the failures were not the agent's.
const MIN_OFFERED_FOR_TOO_MANY: usize = 1;

/// Password questions before giving up, a keyboard-interactive round asked as one included.
pub(crate) const MAX_PASSWORD_ATTEMPTS: u32 = 3;

/// Passes over the methods: a server asking several factors (OpenSSH `AuthenticationMethods
/// password,keyboard-interactive`) offers the next one only once the previous one partially
/// succeeded, possibly after the client's turn for it.
const MAX_FACTORS: usize = 3;

/// Passphrase questions before giving up.
pub(crate) const MAX_PASSPHRASE_ATTEMPTS: u32 = 3;

/// Description sent with a disconnect initiated by Heimdall-rs.
const DISCONNECT_DESCRIPTION: &str = "";

/// Language tag sent with a disconnect initiated by Heimdall-rs.
const DISCONNECT_LANGUAGE: &str = "";

pub(crate) struct AuthContext<'a, P: Prompter> {
    pub(crate) handle: &'a mut Handle<ClientHandler>,
    pub(crate) prompter: &'a P,
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    pub(crate) username: &'a str,
    pub(crate) key_path: Option<&'a Path>,
    /// The certificate the profile names for the key, read before dialling.
    pub(crate) certificate: Option<&'a Explicit>,
    /// The fingerprint of the agent key the profile is limited to, if it is.
    pub(crate) agent_key: Option<&'a str>,
    pub(crate) options: &'a ConnectOptions,
    pub(crate) cancel: &'a CancellationToken,
    pub(crate) server_message: &'a ServerMessage,
    /// The strict crypto policy applies: no SHA-1 RSA signature, whatever the server lists.
    pub(crate) strict: bool,
}

struct Attempts<'a, P: Prompter> {
    ctx: AuthContext<'a, P>,
    methods: MethodSet,
    tried: Vec<AuthMethod>,
    rsa_hash: Option<HashAlg>,
    /// Every agent reached, in the order their keys are offered.
    agents: Vec<Agent>,
    /// Each key and certificate an agent holds with the agent holding it, one held twice
    /// kept once, taken from each agent in turn. A certificate no server could accept is not
    /// in it.
    agent_identities: Vec<(usize, Held)>,
    /// The agents were asked for their keys.
    agents_loaded: bool,
    /// The keys the other-agent-keys pass offered, accepted or refused, each once however many
    /// identities it came as (a key and its certificate): the ones that counted against the
    /// server's limit. A key the agent did not sign, and the profile's own key file, are not
    /// in it.
    agent_offered: Vec<KeyData>,
    /// The other-agent-keys pass is running: only its identities are counted in
    /// `agent_offered`.
    counting_offered: bool,
    /// The key the profile's key file signed with or would sign with, once known: the chosen
    /// agent key is not offered again when it is this one.
    key_file_key: Option<KeyData>,
    /// Set when the agent did not sign for the security key of the key file.
    file_key_failure: Option<ChosenKeyFailure>,
    /// Why the chosen agent key did not sign in, if it did not.
    chosen_failure: Option<ChosenKeyFailure>,
    /// A method of this pass was accepted as one factor among several.
    partial: bool,
    /// Password questions asked on this connection, by either method.
    password_questions: u32,
    /// Passwords refused outright on this connection: one accepted as a factor of several
    /// is not, so the question after it is not told a retry.
    password_refusals: u32,
}

/// Hash for RSA signatures, from what the server announced in `server-sig-algs`.
///
/// `Some(h)`: the server named its preference. `None` (no announcement) or an error: SHA-256,
/// never SHA-1 by default, which OpenSSH refuses since 8.8. The in-process test server does
/// not check signature algorithms, so this function is tested on its own.
#[allow(
    clippy::option_option,
    reason = "the exact type russh's best_supported_rsa_hash returns"
)]
pub(crate) fn rsa_hash(
    announced: &Result<Option<Option<HashAlg>>, russh::Error>,
) -> Option<HashAlg> {
    match announced {
        Ok(Some(hash)) => *hash,
        Ok(None) | Err(_) => Some(HashAlg::Sha256),
    }
}

/// The keys of every agent, each with its agent's place in `held`: the first of each agent,
/// then the second of each, and so on; a key a previous agent holds is kept at its first place.
/// Keys and certificates alike: an identity is the same as another when every byte is.
pub(crate) fn interleave_all<T: PartialEq>(held: Vec<Vec<T>>) -> Vec<(usize, T)> {
    let mut queues: Vec<std::vec::IntoIter<T>> = held.into_iter().map(Vec::into_iter).collect();
    let mut keys: Vec<(usize, T)> = Vec::new();
    loop {
        let mut any = false;
        for (index, queue) in queues.iter_mut().enumerate() {
            if let Some(key) = queue.next() {
                any = true;
                if !keys.iter().any(|(_, known)| *known == key) {
                    keys.push((index, key));
                }
            }
        }
        if !any {
            return keys;
        }
    }
}

/// [`interleave_all`] for plain keys.
#[cfg(test)]
pub(crate) fn interleave(held: Vec<Vec<PublicKey>>) -> Vec<(usize, PublicKey)> {
    interleave_all(held)
}

/// The identities offered when the profile names no key: the first [`MAX_OTHER_AGENT_KEYS`],
/// and the first security key beyond them, if none of those is one. That key would never be
/// reached otherwise, and a software key that works today is never pushed out for it.
pub(crate) fn offered(identities: &[(usize, Held)]) -> Vec<(usize, Held)> {
    let mut offered: Vec<(usize, Held)> = identities
        .iter()
        .take(MAX_OTHER_AGENT_KEYS)
        .cloned()
        .collect();
    if !offered.iter().any(|(_, held)| held.is_security_key())
        && let Some(security_key) = identities
            .iter()
            .skip(MAX_OTHER_AGENT_KEYS)
            .find(|(_, held)| held.is_security_key())
    {
        offered.push(security_key.clone());
    }
    debug_assert!(offered.len() <= MAX_OTHER_AGENT_KEYS_WITH_SECURITY_KEY);
    offered
}

/// Whether `public` is kept on a security key.
fn is_security_key_public(public: &PublicKey) -> bool {
    agent::is_security_key_algorithm(&public.algorithm())
}

/// Notes that `method` was tried, once however many attempts it made.
fn note(tried: &mut Vec<AuthMethod>, method: AuthMethod) {
    if !tried.contains(&method) {
        tried.push(method);
    }
}

/// What came of an attempt signed for one identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signed {
    /// The server accepted it, whole or as one factor.
    Accepted,
    /// The signature reached the server and it refused. Signing it again would be refused
    /// again.
    Refused,
    /// Nothing reached the server's check: the agent is not there, does not hold the
    /// identity or could not sign.
    Failed,
}

/// Takes the message the server sent with its disconnect, if any.
fn take_server_message(slot: &ServerMessage) -> Option<String> {
    slot.lock().ok().and_then(|mut message| message.take())
}

/// The error of a server that disconnected while the client signed in. A disconnect for too
/// many authentication failures after agent identities were offered is said as such, with how
/// many; any other, and one with no agent identity offered, stays the plain disconnect.
fn disconnected(server_message: Option<String>, agent_offered: usize) -> ConnectError {
    if agent_offered >= MIN_OFFERED_FOR_TOO_MANY
        && server_message
            .as_deref()
            .is_some_and(is_too_many_auth_message)
    {
        return ConnectError::TooManyAuthFailures {
            agent_keys: agent_offered,
            gateway: false,
        };
    }
    ConnectError::AuthDisconnected { server_message }
}

/// A request the server can no longer receive is its disconnect, not a protocol error:
/// OpenSSH closes an authentication left waiting longer than its `LoginGraceTime`.
fn request_failed<P: Prompter>(
    ctx: &AuthContext<'_, P>,
    agent_offered: usize,
    error: russh::Error,
) -> ConnectError {
    if ctx.handle.is_closed() {
        return disconnected(take_server_message(ctx.server_message), agent_offered);
    }
    ConnectError::Protocol(error)
}

/// What an agent's signature waits on, for the connection `ctx` signs in.
fn sign_wait<'a, P: Prompter>(ctx: &AuthContext<'a, P>) -> SignWait<'a, P> {
    SignWait {
        prompter: ctx.prompter,
        cancel: ctx.cancel,
        host: ctx.host,
        port: ctx.port,
        security_key_timeout: ctx.options.security_key_timeout,
        other_timeout: ctx.options.prompt_timeout,
    }
}

/// Signs in. On success, says why the chosen agent key did not, when another method did.
pub(crate) async fn authenticate<P: Prompter>(
    ctx: AuthContext<'_, P>,
) -> Result<Option<ChosenKeyFailure>, ConnectError> {
    let first = ctx
        .handle
        .authenticate_none(ctx.username)
        .await
        .map_err(|error| request_failed(&ctx, 0, error))?;
    let methods = match first {
        russh::client::AuthResult::Success => return Ok(None),
        russh::client::AuthResult::Failure {
            remaining_methods, ..
        } => remaining_methods,
    };
    let mut attempts = Attempts {
        ctx,
        methods,
        tried: Vec::new(),
        rsa_hash: None,
        agents: Vec::new(),
        agent_identities: Vec::new(),
        agents_loaded: false,
        agent_offered: Vec::new(),
        counting_offered: false,
        key_file_key: None,
        file_key_failure: None,
        chosen_failure: None,
        partial: false,
        password_questions: 0,
        password_refusals: 0,
    };
    attempts.ensure_open()?;
    attempts.run().await?;
    // A limited hop offers a key as soon as the server lists keys: none offered, it never did.
    let not_accepted = attempts.ctx.agent_key.is_some()
        && !attempts.tried_method(AuthMethod::Agent)
        && !attempts.tried_method(AuthMethod::KeyFile);
    Ok(attempts
        .chosen_failure
        .or(not_accepted.then_some(ChosenKeyFailure::NotAccepted)))
}

impl<P: Prompter> Attempts<'_, P> {
    /// Keys, then keyboard-interactive, then the password, as long as the server allows them;
    /// again while a method was accepted as one factor of several, each method tried once:
    /// a refused one would be refused again, and every attempt counts against the server's
    /// `MaxAuthTries`.
    async fn run(&mut self) -> Result<(), ConnectError> {
        let announced = rsa_hash(&self.ctx.handle.best_supported_rsa_hash().await);
        // A server that lists only `ssh-rsa` gets SHA-256 all the same under Strict.
        self.rsa_hash = if self.ctx.strict {
            announced.or(Some(HashAlg::Sha256))
        } else {
            announced
        };
        for _ in 0..MAX_FACTORS {
            self.partial = false;
            if self.pass().await? {
                return Ok(());
            }
            if !self.partial {
                break;
            }
        }
        Err(self.refused())
    }

    /// The refusal, with what the agents offered.
    fn refused(&mut self) -> ConnectError {
        let agent_keys = (self.agents_loaded
            && !matches!(self.ctx.options.agent, AgentSource::Disabled))
        .then_some(self.agent_offered.len());
        ConnectError::AuthenticationFailed {
            tried: std::mem::take(&mut self.tried),
            agent_keys,
            gateway: false,
        }
    }

    /// One pass over the methods the server allows and not tried yet; `true` on success.
    async fn pass(&mut self) -> Result<bool, ConnectError> {
        let keys_tried =
            self.tried_method(AuthMethod::Agent) || self.tried_method(AuthMethod::KeyFile);
        if !keys_tried && self.allows(MethodKind::PublicKey) {
            self.load_agents().await?;
            if let Some(chosen) = self.ctx.agent_key {
                self.require_loaded(chosen)?;
            }
            let accepted = match (self.ctx.key_path, self.ctx.agent_key) {
                (Some(key_path), None) => self.key_file(key_path).await?,
                (Some(key_path), Some(chosen)) => {
                    self.key_file(key_path).await? || self.chosen_agent_key(chosen).await?
                }
                (None, Some(chosen)) => self.chosen_agent_key(chosen).await?,
                (None, None) => self.other_agent_keys().await?,
            };
            if accepted {
                return Ok(true);
            }
        }
        if self.allows(MethodKind::KeyboardInteractive)
            && !self.tried_method(AuthMethod::KeyboardInteractive)
            && self.keyboard_interactive().await?
        {
            return Ok(true);
        }
        // Keys listed only after a first factor: a limited hop offers its key in the next
        // pass, before a password could sign in without it.
        if self.partial
            && self.ctx.agent_key.is_some()
            && self.allows(MethodKind::PublicKey)
            && !self.tried_method(AuthMethod::Agent)
            && !self.tried_method(AuthMethod::KeyFile)
        {
            return Ok(false);
        }
        Ok(self.allows(MethodKind::Password)
            && !self.tried_method(AuthMethod::Password)
            && self.password().await?)
    }

    fn tried_method(&self, method: AuthMethod) -> bool {
        self.tried.contains(&method)
    }

    /// Asks every agent for the keys it holds, once. Cancelling ends the wait at once: the
    /// agents are each bounded, and still add up.
    async fn load_agents(&mut self) -> Result<(), ConnectError> {
        if self.agents_loaded {
            return Ok(());
        }
        self.agents_loaded = true;
        let user = self.ctx.username;
        let source = &self.ctx.options.agent;
        let loading = async {
            let mut agents = agent::connect_all(source).await;
            let now = certificate::unix_now();
            let mut held = Vec::with_capacity(agents.len());
            for agent in &mut agents {
                let mut identities = agent::held_identities(agent).await;
                identities.retain(|identity| match identity {
                    Held::Key(_) => true,
                    Held::Certificate(cert) => certificate::offerable_from_agent(cert, user, now),
                });
                held.push(identities);
            }
            (agents, interleave_all(held))
        };
        let (agents, identities) = tokio::select! {
            () = self.ctx.cancel.cancelled() => return Err(ConnectError::Cancelled),
            loaded = loading => loaded,
        };
        self.agents = agents;
        self.agent_identities = identities;
        Ok(())
    }

    /// The agent holding `key` as a plain key.
    fn agent_holding(&self, key: &PublicKey) -> Option<usize> {
        self.agent_identities
            .iter()
            .find_map(|(index, held)| match held {
                Held::Key(known) if known.key_data() == key.key_data() => Some(*index),
                _ => None,
            })
    }

    /// A certificate of `key` an agent holds, with that agent.
    fn agent_certificate_for(&self, key: &PublicKey) -> Option<(usize, Certificate)> {
        self.agent_identities
            .iter()
            .find_map(|(index, held)| match held {
                Held::Certificate(cert) if cert.public_key() == key.key_data() => {
                    Some((*index, Certificate::clone(cert)))
                }
                _ => None,
            })
    }

    fn allows(&self, method: MethodKind) -> bool {
        self.methods.contains(&method)
    }

    fn hash_for(&self, key: &PublicKey) -> Option<HashAlg> {
        self.hash_for_algorithm(&key.algorithm())
    }

    fn hash_for_algorithm(&self, algorithm: &Algorithm) -> Option<HashAlg> {
        matches!(algorithm, Algorithm::Rsa { .. })
            .then_some(self.rsa_hash)
            .flatten()
    }

    fn server_message(&self) -> Option<String> {
        take_server_message(self.ctx.server_message)
    }

    /// Fails when the server has gone, so an empty method list is not taken for a refusal.
    fn ensure_open(&mut self) -> Result<(), ConnectError> {
        if !self.ctx.handle.is_closed() {
            return Ok(());
        }
        match self.server_message() {
            Some(message) => Err(disconnected(Some(message), self.agent_offered.len())),
            None if self.methods.is_empty() => Err(self.refused()),
            None => Err(disconnected(None, self.agent_offered.len())),
        }
    }

    /// Records a refusal; `true` on success.
    fn settle(&mut self, result: russh::client::AuthResult) -> Result<bool, ConnectError> {
        match result {
            russh::client::AuthResult::Success => Ok(true),
            russh::client::AuthResult::Failure {
                remaining_methods,
                partial_success,
            } => {
                self.methods = remaining_methods;
                self.partial |= partial_success;
                self.ensure_open()?;
                Ok(false)
            }
        }
    }

    /// Signs with agent `index`, which holds `key`.
    async fn with_agent(&mut self, index: usize, key: &PublicKey) -> Result<Signed, ConnectError> {
        let hash = self.hash_for(key);
        let Some(agent) = self.agents.get_mut(index) else {
            return Ok(Signed::Failed);
        };
        note(&mut self.tried, AuthMethod::Agent);
        let mut signer = AgentSigner::new(agent, None, sign_wait(&self.ctx));
        let result = self
            .ctx
            .handle
            .authenticate_publickey_with(self.ctx.username, key.clone(), hash, &mut signer)
            .await;
        self.signed_by_agent(result, key.key_data())
    }

    /// Signs `cert` with agent `index`. With `plain_key` the agent is asked to sign as that
    /// key, which is what an agent holding only the key needs; without it, as the certificate,
    /// which the agent must have listed itself.
    ///
    /// The hash is the one the server announced: the certificate is offered as
    /// `rsa-sha2-*-cert-v01`, never as `ssh-rsa-cert-v01` unless the server knows only that.
    async fn certificate_with_agent(
        &mut self,
        index: usize,
        cert: &Certificate,
        plain_key: Option<&PublicKey>,
    ) -> Result<Signed, ConnectError> {
        let hash = self.hash_for_algorithm(&cert.algorithm());
        let Some(agent) = self.agents.get_mut(index) else {
            return Ok(Signed::Failed);
        };
        note(&mut self.tried, AuthMethod::Agent);
        let mut signer = AgentSigner::new(agent, plain_key.cloned(), sign_wait(&self.ctx));
        let result = self
            .ctx
            .handle
            .authenticate_certificate_with(self.ctx.username, cert.clone(), hash, &mut signer)
            .await;
        self.signed_by_agent(result, cert.public_key())
    }

    /// Signs `cert` with `key`, decrypted here.
    async fn certificate_with_key(
        &mut self,
        cert: &Certificate,
        key: Arc<PrivateKey>,
    ) -> Result<Signed, ConnectError> {
        let hash = self.hash_for_algorithm(&cert.algorithm());
        let mut signer = LocalSigner::new(key);
        note(&mut self.tried, AuthMethod::KeyFile);
        match self
            .ctx
            .handle
            .authenticate_certificate_with(self.ctx.username, cert.clone(), hash, &mut signer)
            .await
        {
            Ok(result) => self.settled(result),
            Err(LocalSignError::Send(_)) => Err(request_failed(
                &self.ctx,
                self.agent_offered.len(),
                russh::Error::SendError,
            )),
            Err(LocalSignError::Sign(_)) => Ok(Signed::Failed),
        }
    }

    /// What an attempt signed by an agent came to. In the other-agent-keys pass the key is
    /// counted as offered, once however many identities it came as, when the server answered:
    /// before that answer is read, so the refusal that ends the connection counts.
    fn signed_by_agent(
        &mut self,
        result: Result<russh::client::AuthResult, AgentSignError>,
        key: &KeyData,
    ) -> Result<Signed, ConnectError> {
        if result.is_ok() && self.counting_offered && !self.agent_offered.contains(key) {
            self.agent_offered.push(key.clone());
        }
        self.signed(result)
    }

    /// What an attempt signed by an agent came to.
    fn signed(
        &mut self,
        result: Result<russh::client::AuthResult, AgentSignError>,
    ) -> Result<Signed, ConnectError> {
        match result {
            Ok(result) => self.settled(result),
            Err(AgentSignError::TimedOut { security_key }) => {
                Err(ConnectError::AgentSignTimedOut { security_key })
            }
            Err(AgentSignError::Cancelled) => Err(ConnectError::Cancelled),
            Err(AgentSignError::Send(_)) => Err(request_failed(
                &self.ctx,
                self.agent_offered.len(),
                russh::Error::SendError,
            )),
            // The agent failed to sign: not a server refusal, try the next method.
            Err(AgentSignError::Agent(_)) => Ok(Signed::Failed),
        }
    }

    fn settled(&mut self, result: russh::client::AuthResult) -> Result<Signed, ConnectError> {
        Ok(if self.settle(result)? {
            Signed::Accepted
        } else {
            Signed::Refused
        })
    }

    async fn key_file(&mut self, path: &Path) -> Result<bool, ConnectError> {
        let file = KeyFile::read(path)?;
        let mut local: Option<Arc<PrivateKey>> = None;
        let mut public = file.public_key().cloned();
        // The certificate the profile names replaces the one beside the key.
        let explicit = self.ctx.certificate;
        let sibling = explicit.map_or_else(
            || certificate::load(&certificate::sibling(path)),
            |explicit| Some(explicit.certificate().clone()),
        );
        if public.is_none() && sibling.is_some() {
            // The certificate can only be matched to a key once it is known.
            let key = Arc::new(self.decrypt(&file).await?);
            public = Some(key.public_key().clone());
            local = Some(key);
        }
        if let (Some(explicit), Some(public)) = (explicit, &public) {
            explicit.ensure_for(public)?;
        }
        if let Some(public) = &public {
            self.key_file_key = Some(public.key_data().clone());
        }
        if let Some(public) = &public {
            match self
                .profile_certificate(&file, public, sibling, &mut local)
                .await?
            {
                Some(Signed::Accepted) => return Ok(true),
                // Accepted as one factor: the key is not offered for it too.
                Some(_) if self.partial => return Ok(false),
                // The agent holding the security key did not sign: asking it again for the
                // same key would only ask for another touch.
                Some(Signed::Failed) if is_security_key_public(public) => {
                    self.file_key_failure = Some(ChosenKeyFailure::NotSigned);
                    return Ok(false);
                }
                _ => {}
            }
            if !self.allows(MethodKind::PublicKey) {
                return Ok(false);
            }
            if let Some(index) = self.agent_holding(public) {
                match self.with_agent(index, public).await? {
                    Signed::Accepted => return Ok(true),
                    // The server saw the agent's signature and refused it.
                    Signed::Refused => return Ok(false),
                    // A security key's file never signs: nothing reached the server's check.
                    Signed::Failed if is_security_key_public(public) => {
                        self.file_key_failure = Some(ChosenKeyFailure::NotSigned);
                    }
                    Signed::Failed => {}
                }
            }
        }
        if !self.allows(MethodKind::PublicKey) {
            return Ok(false);
        }
        if let Some(public) = &public
            && self.security_key_guard(&file, public)?
        {
            return Ok(false);
        }
        let key = self.local_key(&file, &mut local).await?;
        self.key_file_key = Some(key.public_key().key_data().clone());
        let hash = self.hash_for(key.public_key());
        note(&mut self.tried, AuthMethod::KeyFile);
        let result = self
            .ctx
            .handle
            .authenticate_publickey(self.ctx.username, PrivateKeyWithHashAlg::new(key, hash))
            .await
            .map_err(|error| request_failed(&self.ctx, self.agent_offered.len(), error))?;
        self.settle(result)
    }

    /// The certificate of the profile's key, offered once: `None` when there is none worth
    /// offering. It is signed by the agent that holds the key, or the certificate, and by the
    /// key itself when no agent can.
    async fn profile_certificate(
        &mut self,
        file: &KeyFile,
        public: &PublicKey,
        sibling: Option<Certificate>,
        local: &mut Option<Arc<PrivateKey>>,
    ) -> Result<Option<Signed>, ConnectError> {
        let user = self.ctx.username;
        let now = certificate::unix_now();
        let sibling =
            sibling.filter(|cert| certificate::assess(cert, public, user, now).is_offerable());
        let listed = self.agent_certificate_for(public);
        // The agent signs as the certificate only when it listed that very certificate;
        // otherwise as the plain key it holds.
        let (cert, signing_agent, plain_key) = match (sibling, listed) {
            (Some(cert), Some((index, listed))) if certificate::same(&listed, &cert) => {
                (cert, Some(index), None)
            }
            // A security key's file never signs: the agent that listed another certificate
            // for it, and holds no plain key, signs for that one.
            (Some(_), Some((index, listed)))
                if is_security_key_public(public) && self.agent_holding(public).is_none() =>
            {
                (listed, Some(index), None)
            }
            (Some(cert), _) => (cert, self.agent_holding(public), Some(public)),
            (None, Some((index, listed))) => (listed, Some(index), None),
            (None, None) => return Ok(None),
        };
        if !self.allows(MethodKind::PublicKey) {
            return Ok(None);
        }
        if let Some(index) = signing_agent {
            match self.certificate_with_agent(index, &cert, plain_key).await? {
                Signed::Failed => {}
                signed => return Ok(Some(signed)),
            }
        }
        if self.security_key_guard(file, public)? {
            // The agent holds the key and did not sign: nothing was offered.
            return Ok(Some(Signed::Failed));
        }
        let key = self.local_key(file, local).await?;
        Ok(Some(self.certificate_with_key(&cert, key).await?))
    }

    /// Before a key file is used to sign locally: whether `public` is kept on a security key.
    /// `Ok(true)` when it is and an agent holds it or its certificate (the agent was asked,
    /// or will not be: the file never signs for it); `Ok(false)` for any other key; an error
    /// when it is and no agent holds it, before a passphrase is asked.
    fn security_key_guard(&self, file: &KeyFile, public: &PublicKey) -> Result<bool, ConnectError> {
        if !is_security_key_public(public) {
            return Ok(false);
        }
        if self.agent_holding(public).is_some() || self.agent_certificate_for(public).is_some() {
            return Ok(true);
        }
        Err(KeyFileError::SecurityKeyWithoutAgent {
            path: file.path().to_owned(),
        }
        .into())
    }

    /// The profile's private key, decrypted the first time it is asked for.
    async fn local_key(
        &mut self,
        file: &KeyFile,
        local: &mut Option<Arc<PrivateKey>>,
    ) -> Result<Arc<PrivateKey>, ConnectError> {
        if let Some(key) = local {
            return Ok(key.clone());
        }
        let key = Arc::new(self.decrypt(file).await?);
        *local = Some(key.clone());
        Ok(key)
    }

    async fn decrypt(&mut self, file: &KeyFile) -> Result<russh::keys::PrivateKey, ConnectError> {
        if !file.is_encrypted() {
            return Ok(file.decrypt(None)?);
        }
        let mut attempt = 1;
        loop {
            let question = PassphraseQuestion {
                key_path: file.path().to_owned(),
                attempt,
            };
            let passphrase: Secret = ask(
                self.ctx.prompter.key_passphrase(question),
                self.ctx.cancel,
                self.ctx.options.prompt_timeout,
            )
            .await?;
            match file.decrypt(Some(&passphrase)) {
                Ok(key) => return Ok(key),
                Err(KeyFileError::WrongPassphrase { .. }) if attempt < MAX_PASSPHRASE_ATTEMPTS => {
                    attempt += 1;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Fails when no agent holds the chosen key, as a key or through a certificate. Nothing
    /// else is offered in its place.
    fn require_loaded(&self, fingerprint: &str) -> Result<(), ConnectError> {
        if self
            .agent_identities
            .iter()
            .any(|(_, held)| held.fingerprint() == fingerprint)
        {
            return Ok(());
        }
        Err(ConnectError::AgentKeyNotLoaded {
            fingerprint: fingerprint.to_owned(),
            gateway: false,
        })
    }

    /// The identities of the chosen key, in the order they are offered: its certificate, at
    /// most one, then the key itself. A certificate is the chosen key's when the key it
    /// certifies has the chosen fingerprint.
    fn chosen_identities(&self, fingerprint: &str) -> Vec<(usize, Held)> {
        let find = |wanted_certificate: bool| {
            self.agent_identities
                .iter()
                .find(|(_, held)| {
                    matches!(held, Held::Certificate(_)) == wanted_certificate
                        && held.fingerprint() == fingerprint
                })
                .cloned()
        };
        [find(true), find(false)].into_iter().flatten().collect()
    }

    /// Offers the key the profile is limited to, and no other agent key: its certificate
    /// first when an agent holds one, then the key. Not offered when the profile's key file is
    /// that very key: the file's attempt was it.
    async fn chosen_agent_key(&mut self, fingerprint: &str) -> Result<bool, ConnectError> {
        if self.partial {
            return Ok(false);
        }
        if self
            .key_file_key
            .as_ref()
            .is_some_and(|key| fingerprint_of(key) == fingerprint)
        {
            // The key file's attempt was the chosen key's.
            self.chosen_failure = Some(self.file_key_failure.unwrap_or(ChosenKeyFailure::Refused));
            return Ok(false);
        }
        // The server stopped listing keys, the key file refused, before this one was offered.
        if !self.allows(MethodKind::PublicKey) {
            self.chosen_failure = Some(ChosenKeyFailure::NotAccepted);
            return Ok(false);
        }
        self.counting_offered = true;
        let mut unsigned = false;
        let mut failure = None;
        for (index, held) in self.chosen_identities(fingerprint) {
            if !self.allows(MethodKind::PublicKey) {
                break;
            }
            // A second identity of a security key the agent did not sign for would only ask
            // for a second touch.
            if unsigned && held.is_security_key() {
                continue;
            }
            let signed = match &held {
                Held::Key(key) => self.with_agent(index, key).await?,
                Held::Certificate(cert) => self.certificate_with_agent(index, cert, None).await?,
            };
            if signed == Signed::Accepted {
                return Ok(true);
            }
            if signed == Signed::Failed && held.is_security_key() {
                unsigned = true;
            }
            if self.partial {
                break;
            }
            // Refused by the server says more than an identity the agent did not sign.
            if signed == Signed::Refused {
                failure = Some(ChosenKeyFailure::Refused);
            } else {
                failure.get_or_insert(ChosenKeyFailure::NotSigned);
            }
        }
        // Accepted as one factor of several is the key used: nothing to say.
        if !self.partial {
            self.chosen_failure = failure;
        }
        Ok(false)
    }

    async fn other_agent_keys(&mut self) -> Result<bool, ConnectError> {
        // Security keys an agent did not sign for in this pass: a second identity of the same
        // key (the key and its certificate) would ask for a second touch.
        let mut unsigned = Vec::new();
        self.counting_offered = true;
        for (index, held) in offered(&self.agent_identities) {
            if !self.allows(MethodKind::PublicKey) {
                break;
            }
            if held.is_security_key() && unsigned.contains(held.key_data()) {
                continue;
            }
            let signed = match &held {
                Held::Key(key) => self.with_agent(index, key).await?,
                Held::Certificate(cert) => self.certificate_with_agent(index, cert, None).await?,
            };
            if signed == Signed::Accepted {
                return Ok(true);
            }
            if signed == Signed::Failed && held.is_security_key() {
                unsigned.push(held.key_data().clone());
            }
            if self.partial {
                // Accepted as one factor: no other key is offered for it.
                break;
            }
        }
        Ok(false)
    }

    async fn disconnect(&mut self) {
        let _ = self
            .ctx
            .handle
            .disconnect(
                Disconnect::ByApplication,
                DISCONNECT_DESCRIPTION,
                DISCONNECT_LANGUAGE,
            )
            .await;
    }

    async fn keyboard_interactive(&mut self) -> Result<bool, ConnectError> {
        self.tried.push(AuthMethod::KeyboardInteractive);
        let mut response = self
            .ctx
            .handle
            .authenticate_keyboard_interactive_start(self.ctx.username, None::<String>)
            .await
            .map_err(|error| request_failed(&self.ctx, self.agent_offered.len(), error))?;
        let questions_before = self.password_questions;
        loop {
            match response {
                KeyboardInteractiveAuthResponse::Success => return Ok(true),
                KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                } => {
                    if !partial_success && self.password_questions > questions_before {
                        // A round of it was asked as the password: refused.
                        self.password_refusals += 1;
                    }
                    self.methods = remaining_methods;
                    self.partial |= partial_success;
                    self.ensure_open()?;
                    return Ok(false);
                }
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    let answers = if prompts.is_empty() {
                        Vec::new()
                    } else {
                        let question = KeyboardInteractiveQuestion {
                            host: self.ctx.host.to_owned(),
                            username: self.ctx.username.to_owned(),
                            name,
                            instructions,
                            prompts: prompts
                                .into_iter()
                                .map(|prompt| KeyboardInteractivePrompt {
                                    text: prompt.prompt,
                                    echo: prompt.echo,
                                })
                                .collect(),
                        };
                        match self.answer_round(question).await {
                            Ok(answers) => answers,
                            Err(error) => {
                                // russh ignores every message but this round's answer:
                                // switching method would hang, so the connection ends.
                                self.disconnect().await;
                                return Err(error);
                            }
                        }
                    };
                    response = self
                        .ctx
                        .handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await
                        .map_err(|error| {
                            request_failed(&self.ctx, self.agent_offered.len(), error)
                        })?;
                }
            }
        }
    }

    /// The answers to a keyboard-interactive round with at least one prompt.
    ///
    /// The account's password alone, asked before any other password question of this
    /// connection, is asked as the password method's first question: the same host, port and
    /// account, so only a password saved for that server answers it (see
    /// [`round_is_the_password`]). Every other round is the user's.
    async fn answer_round(
        &mut self,
        question: KeyboardInteractiveQuestion,
    ) -> Result<Vec<String>, ConnectError> {
        if round_is_the_password(self.password_questions, &question) {
            self.password_questions += 1;
            let asked = PasswordQuestion {
                host: self.ctx.host.to_owned(),
                port: self.ctx.port,
                username: self.ctx.username.to_owned(),
                attempt: self.password_refusals + 1,
            };
            let password: Secret = ask(
                self.ctx.prompter.password(asked),
                self.ctx.cancel,
                self.ctx.options.prompt_timeout,
            )
            .await?;
            return Ok(vec![password.expose().to_owned()]);
        }
        let answers: Vec<Secret> = ask(
            self.ctx.prompter.keyboard_interactive(question),
            self.ctx.cancel,
            self.ctx.options.prompt_timeout,
        )
        .await?;
        Ok(answers
            .iter()
            .map(|answer| answer.expose().to_owned())
            .collect())
    }

    async fn password(&mut self) -> Result<bool, ConnectError> {
        self.tried.push(AuthMethod::Password);
        while self.password_questions < MAX_PASSWORD_ATTEMPTS {
            if !self.allows(MethodKind::Password) {
                break;
            }
            // Counted with a keyboard-interactive round asked as the password: the question
            // after that round's refusal is a retry.
            self.password_questions += 1;
            let question = PasswordQuestion {
                host: self.ctx.host.to_owned(),
                port: self.ctx.port,
                username: self.ctx.username.to_owned(),
                attempt: self.password_refusals + 1,
            };
            let password: Secret = ask(
                self.ctx.prompter.password(question),
                self.ctx.cancel,
                self.ctx.options.prompt_timeout,
            )
            .await?;
            let result = self
                .ctx
                .handle
                .authenticate_password(self.ctx.username, password.expose())
                .await
                .map_err(|error| request_failed(&self.ctx, self.agent_offered.len(), error))?;
            if self.settle(result)? {
                return Ok(true);
            }
            if self.partial {
                // Accepted as the first factor: the next one is another method's.
                break;
            }
            self.password_refusals += 1;
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use russh::keys::{HashAlg, PublicKey};

    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::ssh_key::public::{KeyData, SkEd25519};

    use super::{Held, MAX_OTHER_AGENT_KEYS, disconnected, interleave, offered, rsa_hash};
    use crate::error::ConnectError;

    fn security_key(seed: u8) -> Held {
        let device = Ed25519Keypair::from_seed(&[seed; 32]);
        Held::Key(PublicKey::from(KeyData::SkEd25519(SkEd25519::new(
            device.public,
            "ssh:",
        ))))
    }

    fn software(seed: u8) -> Held {
        Held::Key(key(seed))
    }

    /// What `offered` gives, as the seeds it was built from: tells which of them came back.
    fn kept(identities: &[Held]) -> Vec<Held> {
        let numbered: Vec<(usize, Held)> = identities.iter().cloned().enumerate().collect();
        offered(&numbered)
            .into_iter()
            .map(|(_, held)| held)
            .collect()
    }

    #[test]
    fn up_to_three_identities_are_offered_as_they_are() {
        let held = [software(1), software(2), software(3)];
        assert_eq!(kept(&held[..2]), held[..2]);
        assert_eq!(kept(&held), held);
        assert!(kept(&[]).is_empty());
        let with_security_key = [software(1), security_key(9), software(3)];
        assert_eq!(kept(&with_security_key), with_security_key);
    }

    #[test]
    fn a_security_key_beyond_the_third_is_offered_as_a_fourth() {
        let held = [software(1), software(2), software(3), security_key(9)];
        assert_eq!(kept(&held), held, "the three first and the security key");
        let more = [
            software(1),
            software(2),
            software(3),
            software(4),
            security_key(9),
            software(5),
        ];
        assert_eq!(
            kept(&more),
            [software(1), software(2), software(3), security_key(9)],
            "the first three, then the security key, not the software key between"
        );
    }

    #[test]
    fn a_security_key_within_the_first_three_is_not_offered_twice_nor_is_another_added() {
        let held = [
            software(1),
            security_key(9),
            software(3),
            security_key(8),
            software(4),
        ];
        assert_eq!(
            kept(&held),
            [software(1), security_key(9), software(3)],
            "the second security key is not reached: the first one is"
        );
    }

    #[test]
    fn two_security_keys_beyond_the_cap_offer_only_the_first() {
        let held = [
            software(1),
            software(2),
            software(3),
            security_key(9),
            security_key(8),
        ];
        assert_eq!(kept(&held).len(), MAX_OTHER_AGENT_KEYS + 1);
        assert_eq!(kept(&held)[3], security_key(9));
    }

    #[test]
    fn without_a_security_key_only_the_first_three_are_offered() {
        let held = [
            software(1),
            software(2),
            software(3),
            software(4),
            software(5),
        ];
        assert_eq!(kept(&held), held[..MAX_OTHER_AGENT_KEYS]);
    }

    fn key(seed: u8) -> PublicKey {
        russh::keys::PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[seed; 32],
        ))
        .public_key()
        .clone()
    }

    #[test]
    fn each_agent_gives_its_first_key_before_any_gives_its_second_and_a_key_held_twice_counts_once()
    {
        let (a, b, c, d) = (key(1), key(2), key(3), key(4));
        let order = interleave(vec![
            vec![a.clone(), b.clone(), c.clone()],
            vec![d.clone(), a.clone()],
        ]);
        assert_eq!(order, vec![(0, a), (1, d), (0, b), (0, c)]);
        assert!(interleave(Vec::new()).is_empty());
    }

    #[test]
    fn the_servers_announced_hash_is_used() {
        assert_eq!(
            rsa_hash(&Ok(Some(Some(HashAlg::Sha512)))),
            Some(HashAlg::Sha512)
        );
        assert_eq!(
            rsa_hash(&Ok(Some(Some(HashAlg::Sha256)))),
            Some(HashAlg::Sha256)
        );
    }

    #[test]
    fn without_an_announcement_sha256_is_used_never_sha1() {
        assert_eq!(rsa_hash(&Ok(None)), Some(HashAlg::Sha256));
        assert_eq!(
            rsa_hash(&Err(russh::Error::Disconnect)),
            Some(HashAlg::Sha256)
        );
    }

    #[test]
    fn a_server_that_announces_only_sha1_gets_sha1() {
        // `Some(None)`: the server lists `ssh-rsa` alone; SHA-2 would be refused.
        assert_eq!(rsa_hash(&Ok(Some(None))), None);
    }

    /// What OpenSSH says when `MaxAuthTries` is spent.
    const OPENSSH_TOO_MANY: &str = "Too many authentication failures";
    /// What the in-process server says.
    const RUSSH_TOO_MANY: &str = "Too many authentication attempts";

    #[test]
    fn a_disconnect_for_too_many_failures_after_agent_keys_were_offered_says_how_many() {
        for text in [
            OPENSSH_TOO_MANY,
            RUSSH_TOO_MANY,
            "TOO MANY AUTHENTICATION FAILURES",
        ] {
            let error = disconnected(Some(text.to_owned()), 2);
            assert!(
                matches!(
                    error,
                    ConnectError::TooManyAuthFailures {
                        agent_keys: 2,
                        gateway: false
                    }
                ),
                "{text}: {error:?}"
            );
        }
        // The boundary: one key offered is enough.
        let one = disconnected(Some(OPENSSH_TOO_MANY.to_owned()), 1);
        assert!(
            matches!(
                one,
                ConnectError::TooManyAuthFailures {
                    agent_keys: 1,
                    gateway: false
                }
            ),
            "{one:?}"
        );
    }

    #[test]
    fn any_other_disconnect_stays_a_plain_one() {
        // No agent key was offered: the failures were not the agent's.
        let no_agent = disconnected(Some(OPENSSH_TOO_MANY.to_owned()), 0);
        assert!(
            matches!(
                &no_agent,
                ConnectError::AuthDisconnected { server_message: Some(message) }
                    if message == OPENSSH_TOO_MANY
            ),
            "{no_agent:?}"
        );
        for message in [
            Some("Connection closed by the administrator".to_owned()),
            None,
        ] {
            let error = disconnected(message.clone(), 3);
            assert!(
                matches!(
                    &error,
                    ConnectError::AuthDisconnected { server_message } if *server_message == message
                ),
                "{error:?}"
            );
        }
    }
}
