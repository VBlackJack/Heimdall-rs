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
use heimdall_core::tools::authorized_keys::{self as keys, KeysError, RemoteShell, RunFuture};
use heimdall_ssh::tool_route::saved_answers;
use heimdall_ssh::{
    ConnectOptions, HopSecrets, OldKeyAnswer, Proof, ProofError, PublicKey, StayingKey, prove_key,
    public_key,
};
use tokio_util::sync::CancellationToken;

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

impl Access for ServerAccess {
    fn sign_in(&self) -> SigningIn<'_> {
        Box::pin(async move {
            // Nobody is asked anything: the gateways are given what is saved for them.
            let proof = prove_key(
                &self.route,
                &self.profile,
                &self.staying,
                &self.old,
                &self.options,
                saved_answers(&self.route, &self.secrets),
                CancellationToken::new(),
            )
            .await?;
            let old_key = proof.old_key();
            Ok(SignedIn {
                shell: Box::new(ProofShell(proof)),
                old_key,
            })
        })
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
    first: SignedIn,
    survey: Survey,
}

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

    /// Whether the server accepts the old key now.
    #[must_use]
    pub fn old_key_accepted(&self) -> bool {
        self.first.old_key == OldKeyAnswer::Accepted
    }
}

/// Adds `new_key_line` through `session`, a shell already open, then proves the new key and
/// reads the files through that proof.
///
/// # Errors
///
/// Why it stopped. The old key is where it was.
pub async fn prepare(
    access: Arc<dyn Access>,
    session: &dyn RemoteShell,
    new_key_line: &str,
    old: Key,
    new: Key,
) -> Result<Prepared, Stopped> {
    keys::add_key(session, new_key_line, "")
        .await
        .result
        .map_err(Stopped::Add)?;
    let first = access.sign_in().await.map_err(Stopped::Proof)?;
    let survey = replace::survey(first.shell.as_ref(), old, new)
        .await
        .map_err(Stopped::Refused)?;
    Ok(Prepared {
        access,
        first,
        survey,
    })
}

/// [`prepare`] for a session: the new key's line is read from the key itself.
///
/// # Errors
///
/// As [`prepare`]; the old key and the new one being the same stops before the addition.
pub async fn prepare_on(
    access: ServerAccess,
    session: crate::tools::SshShell,
    old: Key,
) -> Result<Prepared, Stopped> {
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
    prepare(Arc::new(access), &session, &line, old, new).await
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
}

/// Removes the old key, proves the new one again from a new sign-in, and puts the files back
/// when the server says it does not sign in.
pub async fn commit(prepared: Prepared) -> Outcome {
    let Prepared {
        access,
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
    match access.sign_in().await {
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
        // No answer, or another host key: nobody said the new key is refused.
        Err(ProofError::Connect(_)) => Outcome::Unknown {
            originals: survey.originals(),
        },
        Err(_) => match replace::put_back(shell, &survey, &removed).await {
            PutBack::Done => Outcome::PutBack,
            PutBack::Left(originals) => Outcome::NotPutBack { originals },
            PutBack::Unknown => Outcome::NotPutBack {
                originals: survey.originals(),
            },
        },
    }
}
