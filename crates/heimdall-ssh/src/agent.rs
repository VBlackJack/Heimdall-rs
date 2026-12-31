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

//! Reaching a running SSH agent.
//!
//! Unix: the socket named by `SSH_AUTH_SOCK`. Windows: `SSH_AUTH_SOCK` when it names a pipe
//! (1Password, `KeeAgent`, gpg), then the OpenSSH agent pipe and Pageant, in the order the
//! C# `SshAgentPreference` puts them, or one of them alone. Authentication reaches every one
//! and offers the keys of all, a key loaded in Pageant offered even while the OpenSSH agent
//! runs: wider than the C#, which offers the keys of the first agent holding any. Every
//! attempt is bounded: russh retries a busy Windows pipe with no limit of its own. So is every
//! request: an agent that never answers its listing is left out, one that never signs ends
//! the attempt with a message, and a security key's touch is awaited at most
//! [`crate::options::DEFAULT_SECURITY_KEY_TIMEOUT`], the wait stopping at once when the user
//! cancels.
//!
//! Pageant is reached through `WM_COPYDATA`, which blocks a worker thread of the runtime until
//! Pageant answers: the bounds below free the task, not that thread, so an agent that never
//! answers costs one thread for as long as it stays silent.

use std::collections::HashSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Algorithm, Certificate, HashAlg, PublicKey};
use russh::{SendError, Signer};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use heimdall_core::settings::AgentPreference;

use crate::options::AgentSource;
use crate::prompter::{Prompter, SecurityKeyTouch};

/// Time allowed to reach an agent.
const AGENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Time allowed to an agent to list its keys, as the C# bounds its agent requests.
pub(crate) const AGENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Environment variable naming the agent socket or pipe.
#[cfg_attr(not(windows), allow(dead_code))]
const AUTH_SOCK_VARIABLE: &str = "SSH_AUTH_SOCK";

/// Prefix of a Windows named pipe path.
#[cfg_attr(not(windows), allow(dead_code))]
const PIPE_PREFIX: &str = r"\\.\pipe\";

/// Pipe of the OpenSSH agent service shipped with Windows.
#[cfg_attr(not(windows), allow(dead_code))]
const OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// An agent connection, whatever transport it uses.
pub(crate) type Agent = AgentClient<Box<dyn AgentStream + Send + Unpin + 'static>>;

/// Connects to the first agent `source` designates, or `None`: the one a forwarded agent
/// channel is relayed to.
pub(crate) async fn connect(source: &AgentSource) -> Option<Agent> {
    for place in places(source) {
        if let Some(agent) = bounded(reach(&place)).await {
            return Some(agent);
        }
    }
    None
}

/// Connects to every agent `source` designates that answers, in order, each within its own
/// time limit.
pub(crate) async fn connect_all(source: &AgentSource) -> Vec<Agent> {
    let mut agents = Vec::new();
    for place in places(source) {
        if let Some(agent) = bounded(reach(&place)).await {
            agents.push(agent);
        }
    }
    agents
}

/// Name of the OpenSSH agent service shipped with Windows, as the C# Heimdall names it.
const OPENSSH_AGENT_NAME: &str = "Windows OpenSSH Agent";

/// Name of `PuTTY`'s agent, as the C# Heimdall names it.
const PAGEANT_NAME: &str = "Pageant";

/// Name of the agent `SSH_AUTH_SOCK` designates on Unix.
const UNIX_AGENT_NAME: &str = "ssh-agent";

/// An agent that answered, and how many keys it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSurvey {
    /// Its name: "Pageant", "Windows OpenSSH Agent", or the socket or pipe it answers on.
    pub name: String,
    /// The public keys it holds; certificates are not counted.
    pub keys: usize,
}

/// A key the agents hold, one a session can be limited to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentKey {
    /// The comment the agent lists it with; the agent's own text, possibly empty.
    pub comment: String,
    /// Its algorithm, as `ssh-ed25519`.
    pub key_type: String,
    /// Its OpenSSH SHA-256 fingerprint.
    pub fingerprint: String,
}

/// Every agent `source` designates that answers, in the order their keys would be offered,
/// with how many keys each holds, as the C# agent chip asks them.
pub async fn survey(source: &AgentSource) -> Vec<AgentSurvey> {
    probe(source).await.0
}

/// As [`survey`], with the keys the agents hold, asked once for both. A certificate is
/// listed as the key it certifies, and a key held twice, or by two agents, once, as the C#
/// `MergeKeysByFingerprint`.
pub async fn probe(source: &AgentSource) -> (Vec<AgentSurvey>, Vec<AgentKey>) {
    let mut found = Vec::new();
    let mut held = Vec::new();
    for place in places(source) {
        if let Some(mut agent) = bounded(reach(&place)).await {
            let listed = listed(&mut agent).await;
            let keys = listed
                .iter()
                .filter(|identity| matches!(identity, AgentIdentity::PublicKey { .. }))
                .count();
            found.push(AgentSurvey {
                name: name(&place),
                keys,
            });
            merge_keys(&mut held, &listed);
        }
    }
    (found, held)
}

/// Adds to `keys` those of `listed` whose fingerprint it does not hold yet.
fn merge_keys(keys: &mut Vec<AgentKey>, listed: &[AgentIdentity]) {
    for identity in listed {
        let (data, comment) = match identity {
            AgentIdentity::PublicKey { key, comment } => (key.key_data(), comment),
            AgentIdentity::Certificate {
                certificate,
                comment,
            } => (certificate.public_key(), comment),
        };
        let fingerprint = fingerprint_of(data);
        if keys.iter().all(|key| key.fingerprint != fingerprint) {
            keys.push(AgentKey {
                comment: comment.clone(),
                key_type: data.algorithm().as_str().to_owned(),
                fingerprint,
            });
        }
    }
}

/// What the user knows `place` as.
pub(crate) fn name(place: &Place) -> String {
    match place {
        Place::Path(path) if path.as_os_str() == OPENSSH_AGENT_PIPE => {
            OPENSSH_AGENT_NAME.to_owned()
        }
        Place::Path(path) => path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy()
            .into_owned(),
        Place::Environment => UNIX_AGENT_NAME.to_owned(),
        Place::Pageant => PAGEANT_NAME.to_owned(),
    }
}

pub(crate) async fn bounded(connecting: impl Future<Output = Option<Agent>>) -> Option<Agent> {
    tokio::time::timeout(AGENT_CONNECT_TIMEOUT, connecting)
        .await
        .ok()
        .flatten()
}

/// Where an agent may be found.
pub(crate) enum Place {
    /// A socket or pipe.
    Path(PathBuf),
    /// Unix: the socket `SSH_AUTH_SOCK` names.
    #[cfg_attr(windows, allow(dead_code))]
    Environment,
    /// Windows: Pageant.
    #[cfg_attr(not(windows), allow(dead_code))]
    Pageant,
}

/// The places `source` designates, in the order their keys are offered.
pub(crate) fn places(source: &AgentSource) -> Vec<Place> {
    match source {
        AgentSource::Disabled => Vec::new(),
        AgentSource::Path(path) => vec![Place::Path(path.clone())],
        AgentSource::Paths(paths) => paths.iter().cloned().map(Place::Path).collect(),
        AgentSource::Auto(preference) => auto_places(*preference),
    }
}

#[cfg(unix)]
fn auto_places(_preference: AgentPreference) -> Vec<Place> {
    vec![Place::Environment]
}

#[cfg(windows)]
fn auto_places(preference: AgentPreference) -> Vec<Place> {
    let auth_sock = std::env::var(AUTH_SOCK_VARIABLE).ok();
    windows_places(auth_sock.as_deref(), preference)
        .into_iter()
        .map(|place| match place {
            WindowsPlace::Pipe(pipe) => Place::Path(PathBuf::from(pipe)),
            WindowsPlace::Pageant => Place::Pageant,
        })
        .collect()
}

/// A Windows agent, by where it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) enum WindowsPlace {
    /// A named pipe.
    Pipe(String),
    /// Pageant.
    Pageant,
}

/// The Windows agents to reach, in order, given the value of `SSH_AUTH_SOCK` and the
/// preference: the pipe `SSH_AUTH_SOCK` names first, the user having chosen it, then the
/// OpenSSH agent and Pageant as the C# `SshAgentRegistry` orders them; "only" keeps one.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn windows_places(
    auth_sock: Option<&str>,
    preference: AgentPreference,
) -> Vec<WindowsPlace> {
    let openssh = WindowsPlace::Pipe(OPENSSH_AGENT_PIPE.to_owned());
    match preference {
        AgentPreference::OpenSshOnly => vec![openssh],
        AgentPreference::PageantOnly => vec![WindowsPlace::Pageant],
        AgentPreference::OpenSshFirst | AgentPreference::PageantFirst => {
            let mut places: Vec<WindowsPlace> = candidate_pipes(auth_sock)
                .into_iter()
                .filter(|pipe| pipe != OPENSSH_AGENT_PIPE)
                .map(WindowsPlace::Pipe)
                .collect();
            if preference == AgentPreference::PageantFirst {
                places.extend([WindowsPlace::Pageant, openssh]);
            } else {
                places.extend([openssh, WindowsPlace::Pageant]);
            }
            places
        }
    }
}

pub(crate) async fn reach(place: &Place) -> Option<Agent> {
    match place {
        Place::Path(path) => connect_path(path).await,
        #[cfg(unix)]
        Place::Environment => connect_environment().await,
        #[cfg(windows)]
        Place::Pageant => connect_pageant().await,
        // A place of the other platform: never listed here.
        #[cfg(unix)]
        Place::Pageant => None,
        #[cfg(windows)]
        Place::Environment => None,
    }
}

#[cfg(unix)]
async fn connect_path(path: &Path) -> Option<Agent> {
    AgentClient::connect_uds(path)
        .await
        .ok()
        .map(AgentClient::dynamic)
}

/// `SECURITY_IDENTIFICATION`: the pipe's server can read who connects but cannot impersonate
/// the user. Same level as the C# `OpenSshPipeAgent` (`TokenImpersonationLevel.Identification`).
/// `SECURITY_SQOS_PRESENT` is added by tokio's `security_qos_flags`.
#[cfg(windows)]
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

/// `ERROR_PIPE_BUSY`: every instance of the pipe is taken; try again.
#[cfg(windows)]
const ERROR_PIPE_BUSY: i32 = 231;

/// Wait between two attempts on a busy pipe.
#[cfg(windows)]
const PIPE_BUSY_RETRY: Duration = Duration::from_millis(50);

/// Opens the agent pipe at the identification level, set here rather than left to russh and
/// tokio's default: a rogue server squatting the pipe name cannot act as the user.
#[cfg(windows)]
async fn open_pipe(
    path: &Path,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    loop {
        match ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(path)
        {
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(PIPE_BUSY_RETRY).await;
            }
            other => return other,
        }
    }
}

#[cfg(windows)]
async fn connect_path(path: &Path) -> Option<Agent> {
    open_pipe(path)
        .await
        .ok()
        .map(|pipe| AgentClient::dynamic(AgentClient::connect(pipe)))
}

/// What the agent lists, within [`AGENT_REQUEST_TIMEOUT`]: nothing when it fails or stays
/// silent. An agent left silent is out of step with the client and is never asked anything
/// else: its keys are not known, so nothing is signed with it.
async fn listed(agent: &mut Agent) -> Vec<AgentIdentity> {
    tokio::time::timeout(AGENT_REQUEST_TIMEOUT, agent.request_identities())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

/// What an agent holds: a plain key, or a certificate with the key it certifies.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Held {
    /// A public key.
    Key(PublicKey),
    /// An OpenSSH certificate.
    Certificate(Box<Certificate>),
}

/// Every key and certificate the agent holds, in the order it lists them.
pub(crate) async fn held_identities(agent: &mut Agent) -> Vec<Held> {
    listed(agent)
        .await
        .into_iter()
        .map(|identity| match identity {
            AgentIdentity::PublicKey { key, .. } => Held::Key(key),
            AgentIdentity::Certificate { certificate, .. } => {
                Held::Certificate(Box::new(certificate))
            }
        })
        .collect()
}

/// The OpenSSH SHA-256 fingerprint of `key`, as `ssh-add -l` prints it (`SHA256:...`).
pub(crate) fn fingerprint_of(key: &KeyData) -> String {
    PublicKey::from(key.clone())
        .fingerprint(HashAlg::Sha256)
        .to_string()
}

/// The fingerprints of every key an agent `source` designates holds, a certificate counted as
/// the key it certifies. Each agent is reached and asked within its own limits, so the whole is
/// bounded by them.
///
/// A certificate is counted whatever its window and principals: the sign-in drops the ones no
/// server accepts (it knows the user name, which this does not), so a key held only through
/// such a certificate passes this check and fails closed when signing in, with the same error.
pub(crate) async fn held_fingerprints(source: &AgentSource) -> HashSet<String> {
    let mut found = HashSet::new();
    for mut agent in connect_all(source).await {
        found.extend(
            held_identities(&mut agent)
                .await
                .iter()
                .map(Held::fingerprint),
        );
    }
    found
}

impl Held {
    /// The OpenSSH SHA-256 fingerprint of the key, or of the key the certificate certifies.
    pub(crate) fn fingerprint(&self) -> String {
        fingerprint_of(self.key_data())
    }

    /// The key, or the key the certificate certifies.
    pub(crate) fn key_data(&self) -> &KeyData {
        match self {
            Self::Key(key) => key.key_data(),
            Self::Certificate(certificate) => certificate.public_key(),
        }
    }

    /// Whether the key, or the key the certificate certifies, lives on a security key.
    pub(crate) fn is_security_key(&self) -> bool {
        match self {
            Self::Key(key) => is_security_key_algorithm(&key.algorithm()),
            Self::Certificate(certificate) => {
                is_security_key_algorithm(&certificate.public_key().algorithm())
            }
        }
    }
}

/// Whether `algorithm` is a FIDO/U2F key: its private half never leaves the security key, so
/// only an agent can sign for it, and only once the user touches the key.
pub(crate) fn is_security_key_algorithm(algorithm: &Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
    )
}

/// Whether the agent is asked to sign as a security key.
fn is_security_key(identity: &AgentIdentity) -> bool {
    match identity {
        AgentIdentity::PublicKey { key, .. } => is_security_key_algorithm(&key.algorithm()),
        AgentIdentity::Certificate { certificate, .. } => {
            is_security_key_algorithm(&certificate.public_key().algorithm())
        }
    }
}

/// How long a signature may take: a security key waits for a touch, any other agent may ask
/// the user to confirm (1Password, `ssh-add -c`), which a prompt answer is allowed as well.
pub(crate) fn sign_limit(
    security_key: bool,
    security_key_timeout: Duration,
    prompt_timeout: Duration,
) -> Duration {
    if security_key {
        security_key_timeout
    } else {
        prompt_timeout
    }
}

/// Why an agent did not sign.
#[derive(Debug, Error)]
pub(crate) enum AgentSignError {
    /// The client's event loop is gone.
    #[error(transparent)]
    Send(#[from] SendError),
    /// The agent refused or failed.
    #[error(transparent)]
    Agent(russh::keys::Error),
    /// The agent did not answer in time.
    #[error("the agent did not sign in time")]
    TimedOut {
        /// It was a security key's touch that was awaited.
        security_key: bool,
    },
    /// The user cancelled the connection while the agent was signing.
    #[error("cancelled")]
    Cancelled,
}

/// What a signature waits on, and whom it tells.
pub(crate) struct SignWait<'a, P: Prompter> {
    /// Told when a security key waits for a touch.
    pub(crate) prompter: &'a P,
    /// Ends the wait.
    pub(crate) cancel: &'a CancellationToken,
    /// Server being signed in to, for the touch notice.
    pub(crate) host: &'a str,
    /// Its port.
    pub(crate) port: u16,
    /// Limit for a security key.
    pub(crate) security_key_timeout: Duration,
    /// Limit for any other key.
    pub(crate) other_timeout: Duration,
}

/// Tells the prompter a security key waits for a touch, and that it no longer does when
/// dropped, whatever ended the wait.
struct TouchNotice<'a, P: Prompter> {
    prompter: &'a P,
}

impl<'a, P: Prompter> TouchNotice<'a, P> {
    fn raise(prompter: &'a P, host: &str, port: u16) -> Self {
        prompter.security_key_touch(Some(SecurityKeyTouch {
            host: host.to_owned(),
            port,
        }));
        Self { prompter }
    }
}

impl<P: Prompter> Drop for TouchNotice<'_, P> {
    fn drop(&mut self) {
        self.prompter.security_key_touch(None);
    }
}

/// Signs an authentication with the key an agent holds, within a time limit, and tells the
/// prompter while a security key waits for its touch.
///
/// With `sign_as` the agent is asked to sign as that plain key whatever russh names: russh
/// hands the signer the certificate as the identity, and an agent that holds only the key
/// (OpenSSH's, `KeePassXC`, `1Password`, Pageant) refuses to sign for it. OpenSSH's client
/// signs with the key's own identity, whatever it offers, and so does this.
///
/// Nothing here logs a comment the agent sent, a path or a pipe: only the host and port the
/// user is signing in to reach the prompter.
pub(crate) struct AgentSigner<'a, P: Prompter> {
    agent: &'a mut Agent,
    sign_as: Option<PublicKey>,
    wait: SignWait<'a, P>,
}

impl<'a, P: Prompter> AgentSigner<'a, P> {
    pub(crate) fn new(
        agent: &'a mut Agent,
        sign_as: Option<PublicKey>,
        wait: SignWait<'a, P>,
    ) -> Self {
        Self {
            agent,
            sign_as,
            wait,
        }
    }
}

impl<P: Prompter> Signer for AgentSigner<'_, P> {
    type Error = AgentSignError;

    async fn auth_sign(
        &mut self,
        identity: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        let identity = match &self.sign_as {
            Some(key) => AgentIdentity::PublicKey {
                key: key.clone(),
                comment: String::new(),
            },
            None => identity.clone(),
        };
        let security_key = is_security_key(&identity);
        // The server accepted the offer and waits for the signature: nothing is asked of a
        // user who already cancelled.
        if self.wait.cancel.is_cancelled() {
            return Err(AgentSignError::Cancelled);
        }
        let _notice = security_key
            .then(|| TouchNotice::raise(self.wait.prompter, self.wait.host, self.wait.port));
        let limit = sign_limit(
            security_key,
            self.wait.security_key_timeout,
            self.wait.other_timeout,
        );
        tokio::select! {
            () = self.wait.cancel.cancelled() => Err(AgentSignError::Cancelled),
            signed = tokio::time::timeout(
                limit,
                self.agent.sign_request(&identity, hash_alg, to_sign),
            ) => match signed {
                Ok(Ok(signature)) => Ok(signature),
                Ok(Err(error)) => Err(AgentSignError::Agent(error)),
                Err(_) => Err(AgentSignError::TimedOut { security_key }),
            },
        }
    }
}

/// Windows pipes to try, in order, given the value of `SSH_AUTH_SOCK`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn candidate_pipes(auth_sock: Option<&str>) -> Vec<String> {
    let mut pipes: Vec<String> = auth_sock
        .filter(|value| value.starts_with(PIPE_PREFIX))
        .map(str::to_owned)
        .into_iter()
        .collect();
    if !pipes.iter().any(|pipe| pipe == OPENSSH_AGENT_PIPE) {
        pipes.push(OPENSSH_AGENT_PIPE.to_owned());
    }
    pipes
}

#[cfg(unix)]
async fn connect_environment() -> Option<Agent> {
    AgentClient::connect_env()
        .await
        .ok()
        .map(AgentClient::dynamic)
}

#[cfg(windows)]
async fn connect_pageant() -> Option<Agent> {
    AgentClient::connect_pageant()
        .await
        .ok()
        .map(AgentClient::dynamic)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use heimdall_core::settings::AgentPreference;

    use russh::keys::agent::AgentIdentity;
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::ssh_key::public::{KeyData, SkEcdsaSha2NistP256, SkEd25519};
    use russh::keys::{Certificate, PrivateKey, PublicKey};
    use std::time::Duration;

    use super::{
        AgentKey, Held, OPENSSH_AGENT_PIPE, Place, WindowsPlace, candidate_pipes, fingerprint_of,
        is_security_key, merge_keys, name, sign_limit, windows_places,
    };

    const APPLICATION: &str = "ssh:";

    /// A P-256 public key, to make a security key of that type.
    const ECDSA_PUBLIC: &str = include_str!("../tests/fixtures/hostkeys/host-ecdsa.pub");

    fn ed25519_security_key() -> PublicKey {
        let device = Ed25519Keypair::from_seed(&[1; 32]);
        PublicKey::from(KeyData::SkEd25519(SkEd25519::new(
            device.public,
            APPLICATION,
        )))
    }

    fn ecdsa_security_key() -> PublicKey {
        let device = PublicKey::from_openssh(ECDSA_PUBLIC.trim()).expect("fixture");
        let KeyData::Ecdsa(russh::keys::ssh_key::public::EcdsaPublicKey::NistP256(point)) =
            device.key_data().clone()
        else {
            panic!("a P-256 fixture");
        };
        PublicKey::from(KeyData::SkEcdsaSha2NistP256(SkEcdsaSha2NistP256::new(
            point,
            APPLICATION,
        )))
    }

    fn software_key() -> PublicKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[2; 32]))
            .public_key()
            .clone()
    }

    fn certify(subject: &PublicKey) -> Certificate {
        let mut builder =
            Builder::new([0; 16], subject.key_data().clone(), 0, u64::MAX).expect("builder");
        builder.cert_type(CertType::User).expect("type");
        builder.valid_principal("alice").expect("principal");
        builder
            .sign(&PrivateKey::from(Ed25519Keypair::from_seed(&[3; 32])))
            .expect("signed")
    }

    fn plain(key: PublicKey) -> AgentIdentity {
        AgentIdentity::PublicKey {
            key,
            comment: String::new(),
        }
    }

    fn certified(subject: &PublicKey) -> AgentIdentity {
        AgentIdentity::Certificate {
            certificate: certify(subject),
            comment: String::new(),
        }
    }

    #[test]
    fn a_key_listed_twice_or_through_its_certificate_is_one_choice_named_once() {
        let first = software_key();
        let other = ed25519_security_key();
        let listed = [
            AgentIdentity::Certificate {
                certificate: certify(&first),
                comment: "work".to_owned(),
            },
            AgentIdentity::PublicKey {
                key: first.clone(),
                comment: "again".to_owned(),
            },
            AgentIdentity::PublicKey {
                key: other.clone(),
                comment: String::new(),
            },
        ];
        let mut keys = Vec::new();
        merge_keys(&mut keys, &listed);
        merge_keys(&mut keys, &listed);
        assert_eq!(
            keys,
            [
                AgentKey {
                    comment: "work".to_owned(),
                    key_type: first.algorithm().as_str().to_owned(),
                    fingerprint: fingerprint_of(first.key_data()),
                },
                AgentKey {
                    comment: String::new(),
                    key_type: other.algorithm().as_str().to_owned(),
                    fingerprint: fingerprint_of(other.key_data()),
                },
            ]
        );
    }

    #[test]
    fn both_security_key_types_are_told_whether_plain_or_certified_and_no_other_key_is() {
        for key in [ed25519_security_key(), ecdsa_security_key()] {
            assert!(
                is_security_key(&plain(key.clone())),
                "{:?}",
                key.algorithm()
            );
            assert!(is_security_key(&certified(&key)), "{:?}", key.algorithm());
            assert!(Held::Key(key.clone()).is_security_key());
            assert!(Held::Certificate(Box::new(certify(&key))).is_security_key());
        }
        let software = software_key();
        assert!(!is_security_key(&plain(software.clone())));
        assert!(!is_security_key(&certified(&software)));
        assert!(!Held::Key(software.clone()).is_security_key());
        assert!(!Held::Certificate(Box::new(certify(&software))).is_security_key());
    }

    #[test]
    fn a_security_key_waits_for_its_own_limit_and_any_other_for_the_prompt_limit() {
        let touch = Duration::from_secs(60);
        let prompt = Duration::from_secs(110);
        assert_eq!(sign_limit(true, touch, prompt), touch);
        assert_eq!(sign_limit(false, touch, prompt), prompt);
    }

    #[test]
    fn the_preference_orders_the_openssh_agent_and_pageant_or_keeps_one_as_the_csharp() {
        let custom = r"\\.\pipe\openssh-ssh-agent-1password";
        let pipe = |pipe: &str| WindowsPlace::Pipe(pipe.to_owned());
        assert_eq!(
            windows_places(Some(custom), AgentPreference::OpenSshFirst),
            [
                pipe(custom),
                pipe(OPENSSH_AGENT_PIPE),
                WindowsPlace::Pageant
            ]
        );
        assert_eq!(
            windows_places(Some(custom), AgentPreference::PageantFirst),
            [
                pipe(custom),
                WindowsPlace::Pageant,
                pipe(OPENSSH_AGENT_PIPE)
            ],
            "the pipe chosen in SSH_AUTH_SOCK stays first"
        );
        assert_eq!(
            windows_places(Some(OPENSSH_AGENT_PIPE), AgentPreference::PageantFirst),
            [WindowsPlace::Pageant, pipe(OPENSSH_AGENT_PIPE)],
            "the OpenSSH agent named in SSH_AUTH_SOCK takes its place in the order"
        );
        assert_eq!(
            windows_places(Some(custom), AgentPreference::OpenSshOnly),
            [pipe(OPENSSH_AGENT_PIPE)]
        );
        assert_eq!(
            windows_places(None, AgentPreference::PageantOnly),
            [WindowsPlace::Pageant]
        );
    }

    #[test]
    fn the_agents_are_named_as_the_csharp_names_them() {
        assert_eq!(
            name(&Place::Path(PathBuf::from(OPENSSH_AGENT_PIPE))),
            "Windows OpenSSH Agent"
        );
        assert_eq!(name(&Place::Pageant), "Pageant");
        assert_eq!(name(&Place::Environment), "ssh-agent");
        assert_eq!(
            name(&Place::Path(PathBuf::from("/run/user/1000/agent.sock"))),
            "agent.sock"
        );
    }

    #[test]
    fn a_pipe_in_ssh_auth_sock_is_tried_first() {
        let custom = r"\\.\pipe\openssh-ssh-agent-1password";
        assert_eq!(
            candidate_pipes(Some(custom)),
            vec![custom.to_owned(), OPENSSH_AGENT_PIPE.to_owned()]
        );
    }

    #[test]
    fn a_unix_socket_path_is_not_a_pipe() {
        assert_eq!(
            candidate_pipes(Some("/tmp/ssh-agent.sock")),
            vec![OPENSSH_AGENT_PIPE.to_owned()]
        );
        assert_eq!(candidate_pipes(None), vec![OPENSSH_AGENT_PIPE.to_owned()]);
    }

    #[test]
    fn the_openssh_pipe_is_not_listed_twice() {
        assert_eq!(
            candidate_pipes(Some(OPENSSH_AGENT_PIPE)),
            vec![OPENSSH_AGENT_PIPE.to_owned()]
        );
    }

    #[cfg(windows)]
    #[test]
    fn the_pipe_is_opened_at_the_identification_level() {
        // SECURITY_IDENTIFICATION of winnt.h: impersonation not allowed to the server.
        assert_eq!(super::SECURITY_IDENTIFICATION, 0x0001_0000);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn an_agent_pipe_is_reached_and_a_missing_one_is_not() {
        use tokio::net::windows::named_pipe::ServerOptions;

        let name = format!(r"\\.\pipe\heimdall-agent-test-{}", std::process::id());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .expect("the test pipe is created");
        assert!(
            super::connect_path(std::path::Path::new(&name))
                .await
                .is_some()
        );
        drop(server);
        assert!(
            super::connect_path(std::path::Path::new(&name))
                .await
                .is_none()
        );
    }
}
