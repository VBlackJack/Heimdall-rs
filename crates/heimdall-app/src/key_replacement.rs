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

//! An old key replaced by a new one on one server, in the only order that cannot lock the
//! account out: the new key added, proven by a sign-in of its own, then the old one removed,
//! the new one proven again, and the files put back when it is not.
//!
//! [`prepare`] changes nothing but the addition; [`commit`] is run once the user agreed, and
//! is run to its end: the application keeps it, whatever becomes of the tab, and waits for it
//! before it exits. Whenever something is not certain, nothing more is removed or moved, and
//! the [`Outcome`] says what is known.

use std::fmt;
use std::sync::Arc;

use heimdall_core::profile::SshProfile;
use heimdall_core::tools::authorized_keys::replace::{
    self, Key, PutBack, Refusal, Removal, Survey,
};
use heimdall_core::tools::authorized_keys::{
    self as keys, KeysError, MutationKind, RemoteShell, RunFuture,
};
use heimdall_ssh::tool_route::saved_answers;
use heimdall_ssh::{
    ConnectError, ConnectOptions, HopSecrets, OldKeyAnswer, Proof, ProofError, PublicKey,
    StayingKey, prove_again, prove_key, public_key,
};
use tokio_util::sync::CancellationToken;

use crate::error::UiError;
use crate::tools::run_on;

/// A sign-in the new key alone made, and a shell on it.
pub struct SignedIn {
    /// Runs scripts on the signed-in connection.
    pub shell: Box<dyn RemoteShell + Send>,
    /// What the server said of the old key.
    pub old_key: OldKeyAnswer,
}

/// A sign-in being made.
pub type SigningIn<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<SignedIn, ProofError>> + Send + 'a>>;

/// The fresh sign-ins of a replacement.
pub trait Access: Send + Sync {
    /// Signs in anew with the new key alone, offering the old one on the way.
    fn sign_in(&self) -> SigningIn<'_>;

    /// [`Access::sign_in`] once the old key was removed: the new key signs before the old
    /// one is offered.
    fn sign_in_again(&self) -> SigningIn<'_> {
        self.sign_in()
    }
}

/// [`Access`] to the server of an open session, with its profile, route and saved secrets.
pub struct ServerAccess {
    /// The gateways, the nearest first.
    pub route: Vec<SshProfile>,
    /// What is saved for each of them.
    pub secrets: Vec<HopSecrets>,
    /// The server, its user name the one the session signed in as.
    pub profile: SshProfile,
    /// The new key.
    pub staying: StayingKey,
    /// The old key.
    pub old: PublicKey,
    /// The options of a connection of this session.
    pub options: ConnectOptions,
}

/// A proof, run scripts on.
struct ProofShell(Proof);

impl RemoteShell for ProofShell {
    fn run<'a>(&'a self, script: &'a str) -> RunFuture<'a> {
        run_on(self.0.connection(), script)
    }
}

impl ServerAccess {
    /// The sign-in of the first proof, or of the second when `removed`.
    async fn proven(&self, removed: bool) -> Result<SignedIn, ProofError> {
        // Nobody is asked anything: the gateways are given what is saved for them.
        let answers = saved_answers(&self.route, &self.secrets);
        let (route, profile) = (&self.route, &self.profile);
        let (staying, old, options) = (&self.staying, &self.old, &self.options);
        let cancel = CancellationToken::new();
        let proof = if removed {
            prove_again(route, profile, staying, old, options, answers, cancel).await?
        } else {
            prove_key(route, profile, staying, old, options, answers, cancel).await?
        };
        let old_key = proof.old_key();
        Ok(SignedIn {
            shell: Box::new(ProofShell(proof)),
            old_key,
        })
    }
}

impl Access for ServerAccess {
    fn sign_in(&self) -> SigningIn<'_> {
        Box::pin(self.proven(false))
    }

    fn sign_in_again(&self) -> SigningIn<'_> {
        Box::pin(self.proven(true))
    }
}

/// Why a replacement stopped before the old key was asked to be removed.
#[derive(Debug)]
pub enum Stopped {
    /// The new key could not be added.
    Add(KeysError),
    /// The new key is not proven to sign in.
    Proof(ProofError),
    /// The old key is not to be removed.
    Refused(Refusal),
}

/// A replacement proven, waiting for the user's word.
pub struct Prepared {
    access: Arc<dyn Access>,
    /// The shell of the session, which the files are put back through when the first
    /// sign-in no longer answers.
    session: Session,
    first: SignedIn,
    survey: Survey,
}

/// The shell of a session already open.
pub type Session = Arc<dyn RemoteShell + Send + Sync>;

impl fmt::Debug for Prepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Prepared")
    }
}

impl Prepared {
    /// The files the old key will leave, as they may be shown.
    #[must_use]
    pub fn files(&self) -> Vec<String> {
        self.survey.changed_files()
    }

    /// Whether the server's setting could not be read and the usual files are assumed.
    #[must_use]
    pub fn files_assumed(&self) -> bool {
        self.survey.assumed()
    }

    /// Whether the server accepts the old key now.
    #[must_use]
    pub fn old_key_accepted(&self) -> bool {
        self.first.old_key == OldKeyAnswer::Accepted
    }
}

/// Adds `new_key_line` through `session`, a shell already open, then proves the new key and
/// reads the files through that proof, which the session must read the same. `added` is set
/// once the line was appended: it stays, however this ends.
///
/// # Errors
///
/// Why it stopped. The old key is where it was.
pub async fn prepare(
    access: Arc<dyn Access>,
    session: Session,
    new_key_line: &str,
    old: Key,
    new: Key,
    added: &mut bool,
) -> Result<Prepared, Stopped> {
    let kind = keys::add_key(session.as_ref(), new_key_line, "")
        .await
        .result
        .map_err(Stopped::Add)?;
    *added = kind == MutationKind::Added;
    let first = access.sign_in().await.map_err(Stopped::Proof)?;
    let survey = replace::survey(first.shell.as_ref(), old, new)
        .await
        .map_err(Stopped::Refused)?;
    if !replace::is_seen_by(session.as_ref(), &survey).await {
        return Err(Stopped::Refused(Refusal::OtherServer));
    }
    Ok(Prepared {
        access,
        session,
        first,
        survey,
    })
}

/// [`prepare`] for a session: the new key's line is read from the key itself. With its end
/// comes whether the line was appended.
///
/// The end is as of [`prepare`]; the old key and the new one being the same stops before the
/// addition.
pub async fn prepare_on(
    access: ServerAccess,
    session: crate::tools::SshShell,
    old: Key,
) -> (Result<Prepared, Stopped>, bool) {
    let mut added = false;
    let prepared = async {
        let public = public_key(&access.staying, &access.options, CancellationToken::new())
            .await
            .map_err(Stopped::Proof)?;
        let line = public
            .to_openssh()
            .map_err(|_| Stopped::Proof(ProofError::KeyNotAvailable))?;
        let mut words = line.split(' ');
        let new = Key {
            key_type: words.next().unwrap_or_default().to_owned(),
            key_base64: words.next().unwrap_or_default().to_owned(),
        };
        if new == old {
            return Err(Stopped::Refused(Refusal::SameKey));
        }
        let (access, session) = (Arc::new(access), Arc::new(session));
        prepare(access, session, &line, old, new, &mut added).await
    }
    .await;
    (prepared, added)
}

/// How a replacement ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The old key left the files and the new one still signs in.
    Replaced {
        /// The server accepted the old key before and refuses it now.
        revoked: bool,
        /// Originals that may still lie beside their files.
        originals_left: Vec<String>,
    },
    /// Nothing was removed.
    Refused(Refusal),
    /// The new key did not sign in afterwards: the files are as they were.
    PutBack,
    /// The new key did not sign in afterwards and these originals were not moved back.
    NotPutBack {
        /// Where the originals are.
        originals: Vec<String>,
    },
    /// What the server holds now is not known. Nothing more was done.
    Unknown {
        /// Where the originals are, if the files were changed.
        originals: Vec<String>,
    },
    /// As [`Self::Unknown`], the second sign-in having been refused by the SSH policy.
    UnknownByPolicy {
        /// Where the originals are.
        originals: Vec<String>,
        /// What the policy refused.
        reason: UiError,
    },
}

/// Removes the old key, proves the new one again from a new sign-in, and puts the files back
/// when the server says it does not sign in.
pub async fn commit(prepared: Prepared) -> Outcome {
    let Prepared {
        access,
        session,
        first,
        survey,
    } = prepared;
    let shell = first.shell.as_ref();
    let removed = match replace::remove(shell, &survey).await {
        Removal::Removed(removed) => removed,
        Removal::Refused(refusal) => return Outcome::Refused(refusal),
        Removal::Unknown => {
            return Outcome::Unknown {
                originals: survey.originals(),
            };
        }
    };
    match access.sign_in_again().await {
        Ok(second) => {
            let other = second.shell.as_ref();
            if replace::is_the_same_server(other, &survey, &removed).await != Some(true) {
                return Outcome::Unknown {
                    originals: survey.originals(),
                };
            }
            let originals_left = if replace::discard_originals(other, &survey).await {
                Vec::new()
            } else {
                survey.originals()
            };
            Outcome::Replaced {
                revoked: first.old_key == OldKeyAnswer::Accepted
                    && second.old_key == OldKeyAnswer::Refused,
                originals_left,
            }
        }
        Err(error) if not_let_in(&error) => {
            let mut back = replace::put_back(shell, &survey, &removed).await;
            if back == PutBack::Unknown {
                back = replace::put_back(session.as_ref(), &survey, &removed).await;
            }
            match back {
                PutBack::Done => Outcome::PutBack,
                PutBack::Left(originals) => Outcome::NotPutBack { originals },
                PutBack::Unknown => Outcome::Unknown {
                    originals: survey.originals(),
                },
            }
        }
        // Refused before anything was offered: why is what the user can act on.
        Err(ProofError::Connect(
            error @ (ConnectError::CryptoPolicyRefused { .. }
            | ConnectError::CryptoPolicyUnusable { .. }
            | ConnectError::CryptoPolicyMissing { .. }),
        )) => Outcome::UnknownByPolicy {
            originals: survey.originals(),
            reason: error.into(),
        },
        // No answer, or another host key: nobody said the new key does not let in.
        Err(_) => Outcome::Unknown {
            originals: survey.originals(),
        },
    }
}

/// Whether the second sign-in was clearly not let in, the server or a gateway saying no, a
/// question going unanswered or the key being gone, rather than the server not answering.
/// Every variant is named, so that a new one has to be placed.
fn not_let_in(error: &ProofError) -> bool {
    let ProofError::Connect(error) = error else {
        return true;
    };
    match error {
        // A gateway that refused the key goes on to ask for a password or answers nobody
        // here gives: the question ends unanswered. The token of a sign-in is made by
        // `ServerAccess::proven` and handed to nobody else, and what it is given to only
        // watches it: `Cancelled` is never a person stopping the proof. A gateway that refused
        // the removed key may let in another one that may not forward.
        ConnectError::Cancelled
        | ConnectError::PromptTimedOut
        | ConnectError::JumpRefused { .. }
        | ConnectError::AuthenticationFailed { .. }
        | ConnectError::TooManyAuthFailures { .. }
        | ConnectError::AuthDisconnected { .. }
        | ConnectError::KeyFile(_)
        | ConnectError::CertificateFile { .. }
        | ConnectError::AgentKeyNotLoaded { .. } => true,
        // Nothing said the key is refused: the host was not reached or did not answer, is
        // not the one trusted, or the agent did not sign in time. The rest belongs to
        // channels and forwards a proof does not open: `ChannelRefused` is a session more on
        // a connection that was let in.
        ConnectError::InvalidHost
        | ConnectError::Network(_)
        | ConnectError::Timeout
        | ConnectError::UnknownHostKey { .. }
        | ConnectError::HostKeyChanged { .. }
        | ConnectError::HostKeyAlgorithmMismatch { .. }
        | ConnectError::HostKeyRevoked { .. }
        | ConnectError::KnownHosts(_)
        | ConnectError::Disconnected { .. }
        | ConnectError::AgentSignTimedOut { .. }
        | ConnectError::PtyRefused
        | ConnectError::ChannelRefused(_)
        | ConnectError::ShellRefused
        | ConnectError::CommandRefused
        | ConnectError::SubsystemRefused { .. }
        | ConnectError::ProxyPort { .. }
        | ConnectError::RemoteForwardRefused { .. }
        | ConnectError::Proxy(_)
        | ConnectError::Protocol(_)
        // The policy refuses before anything is offered: it says nothing of the key.
        | ConnectError::CryptoPolicyRefused { .. }
        | ConnectError::CryptoPolicyUnusable { .. }
        | ConnectError::CryptoPolicyMissing { .. } => false,
    }
}
