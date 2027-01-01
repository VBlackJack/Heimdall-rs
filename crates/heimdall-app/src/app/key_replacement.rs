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

//! The application's part of a key replacement: one at a time, held here rather than by the
//! tool that asked, so that closing its tab does not stop it half way.
//!
//! A lock drops the question and what it holds, the new key's passphrase with it. A removal
//! the user agreed to is run to its end, locked or not, and the application exits only after.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use heimdall_core::profile::ProfileId;
use heimdall_core::profile::SshProfile;
use heimdall_core::ssh_policy::{CryptoPolicy, Refusal as PolicyRefusal};
use heimdall_core::tools::authorized_keys::KeysError;
use heimdall_core::tools::authorized_keys::replace::{Key, Refusal};
use heimdall_ssh::{HopSecrets, ProofError, PublicKey, StayingKey};

use super::SshGateway;
use super::route_test::endpoint;
use super::{App, Effect, TabProfile};
use crate::ids::TabId;
use crate::key_replacement::{Outcome, Prepared, ServerAccess, Stopped};

/// What the user asks or what an effect of a replacement ends with.
#[derive(Debug, Clone)]
pub enum ReplacementMessage {
    /// Add the new key to the server of this session and prove it.
    Start {
        /// The session.
        tab: TabId,
        /// The key to be removed.
        old: Key,
        /// The key that stays.
        staying: StayingKey,
    },
    /// The preparation of that run ended.
    Prepared(u64, PreparedSlot),
    /// Remove the old key.
    Confirm,
    /// Drop the question, or what was last said.
    Dismiss,
    /// The removal of that run ended.
    Ended(u64, Outcome),
}

/// A preparation handed from its effect to the application, taken once, with whether the
/// new key's line was appended.
#[derive(Debug, Clone)]
pub struct PreparedSlot(Arc<Mutex<Option<Result<Prepared, Stopped>>>>, bool);

impl PreparedSlot {
    /// `prepared`, to be handed over.
    #[must_use]
    pub fn new(prepared: Result<Prepared, Stopped>, added: bool) -> Self {
        Self(Arc::new(Mutex::new(Some(prepared))), added)
    }

    fn take(&self) -> Option<Result<Prepared, Stopped>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// What a replacement that did not reach the question came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotStarted {
    /// The session's server, account or route cannot be rebuilt.
    NoSession,
    /// The new key could not be added.
    Add(KeysError),
    /// The server did not answer, or is not the one trusted.
    NoAnswer,
    /// The new key or its passphrase cannot be used from here.
    KeyNotAvailable,
    /// The server lets in without a key, or with any.
    AnyoneLetIn,
    /// The server refused the new key.
    Refused,
    /// The server asks for something more than the new key.
    SecondFactor,
    /// The old key is not to be removed.
    Removal(Refusal),
    /// The strict crypto policy accepts none of the algorithms a hop offers.
    PolicyRefused,
    /// The SSH policy cannot be used for a hop.
    PolicyUnusable(PolicyRefusal),
    /// No crypto policy was resolved for a hop.
    PolicyMissing,
    /// A hop's crypto policy changed between the proof and the confirmation.
    PolicyChanged,
}

impl NotStarted {
    fn of(stopped: &Stopped) -> Self {
        match stopped {
            Stopped::Add(error) => Self::Add(*error),
            Stopped::Refused(refusal) => Self::Removal(*refusal),
            Stopped::Proof(error) => match error {
                ProofError::Connect(heimdall_ssh::ConnectError::KeyFile(_))
                | ProofError::KeyNotAvailable => Self::KeyNotAvailable,
                // Refused on this side: the server answered, or was never asked.
                ProofError::Connect(heimdall_ssh::ConnectError::CryptoPolicyRefused { .. }) => {
                    Self::PolicyRefused
                }
                ProofError::Connect(heimdall_ssh::ConnectError::CryptoPolicyUnusable {
                    reason,
                    ..
                }) => Self::PolicyUnusable(*reason),
                ProofError::Connect(heimdall_ssh::ConnectError::CryptoPolicyMissing { .. }) => {
                    Self::PolicyMissing
                }
                ProofError::Connect(_) => Self::NoAnswer,
                ProofError::NothingAsked | ProofError::AnyKeyAccepted => Self::AnyoneLetIn,
                ProofError::SameKey => Self::Removal(Refusal::SameKey),
                ProofError::Refused => Self::Refused,
                ProofError::SecondFactor => Self::SecondFactor,
            },
        }
    }
}

/// Where the replacement is, as the tool shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ReplacementView {
    /// None.
    #[default]
    Idle,
    /// The new key is being added and proven.
    Preparing,
    /// The new key is proven: whether to remove the old one.
    Asking {
        /// The files the old key leaves.
        files: Vec<String>,
        /// Whether the server accepts the old key now.
        old_accepted: bool,
    },
    /// The old key is being removed.
    Removing,
    /// It stopped before the question.
    Stopped(NotStarted),
    /// The removal ended.
    Ended(Outcome),
}

/// What is said beside where the replacement is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplacementFacts {
    /// The fingerprint of the key to be removed.
    pub old_key: String,
    /// The server's setting could not be read: the usual files are assumed.
    pub files_assumed: bool,
    /// The new key's line was appended by this replacement: it stays however it ends.
    pub key_added: bool,
}

/// The replacement the application holds.
#[derive(Default)]
pub(super) struct Replacement {
    run: u64,
    view: ReplacementView,
    question: Option<Prepared>,
    /// The session the question is about.
    tab: Option<TabId>,
    exit_after: bool,
    server: String,
    facts: ReplacementFacts,
    /// The policies the sign-ins of the replacement are held to.
    policies: Option<HeldPolicies>,
}

/// The crypto policy of each hop as the proof was given it.
struct HeldPolicies {
    hops: Vec<ProfileId>,
    crypto: HashMap<ProfileId, CryptoPolicy>,
    refused: HashMap<ProfileId, PolicyRefusal>,
}

/// What an effect needs to prepare a replacement.
pub struct PrepareRequest {
    /// The fresh sign-ins.
    pub access: ServerAccess,
    /// The session's shell, which the new key is added through.
    pub session: crate::tools::SshShell,
    /// The key to be removed.
    pub old: Key,
}

impl App {
    /// Where the key replacement is.
    #[must_use]
    pub fn key_replacement(&self) -> &ReplacementView {
        &self.replacement.view
    }

    /// The session and account of that replacement, made safe to show; empty without one.
    #[must_use]
    pub fn key_replacement_server(&self) -> &str {
        &self.replacement.server
    }

    /// What is said beside [`App::key_replacement`].
    #[must_use]
    pub fn key_replacement_facts(&self) -> &ReplacementFacts {
        &self.replacement.facts
    }

    /// Drops the question of a replacement whose session tab, `tab`, was closed.
    pub(super) fn replacement_tab_closed(&mut self, tab: TabId) {
        if self.replacement.tab == Some(tab) {
            self.drop_replacement_question();
        }
    }

    pub(super) fn replacement_message(&mut self, message: ReplacementMessage) -> Vec<Effect> {
        match message {
            ReplacementMessage::Start { tab, old, staying } => {
                self.start_replacement(tab, old, staying)
            }
            ReplacementMessage::Prepared(run, slot) => {
                if run == self.replacement.run
                    && self.replacement.view == ReplacementView::Preparing
                    && let Some(prepared) = slot.take()
                {
                    self.replacement.facts.key_added = slot.1;
                    match prepared {
                        Ok(prepared) => {
                            self.replacement.facts.files_assumed = prepared.files_assumed();
                            self.replacement.view = ReplacementView::Asking {
                                files: prepared.files(),
                                old_accepted: prepared.old_key_accepted(),
                            };
                            self.replacement.question = Some(prepared);
                        }
                        Err(stopped) => {
                            self.replacement.view =
                                ReplacementView::Stopped(NotStarted::of(&stopped));
                        }
                    }
                }
                Vec::new()
            }
            ReplacementMessage::Confirm => {
                if self.is_locked() {
                    return Vec::new();
                }
                // Looked at before the removal, and never between it and the second proof.
                if matches!(self.replacement.view, ReplacementView::Asking { .. })
                    && self.replacement_policy_changed()
                {
                    self.drop_replacement_question();
                    self.replacement.view = ReplacementView::Stopped(NotStarted::PolicyChanged);
                    return Vec::new();
                }
                let Some(prepared) = self.replacement.question.take() else {
                    return Vec::new();
                };
                self.replacement.view = ReplacementView::Removing;
                vec![Effect::CommitKeyReplacement {
                    run: self.replacement.run,
                    prepared: Box::new(prepared),
                }]
            }
            ReplacementMessage::Dismiss => {
                if self.replacement.view != ReplacementView::Removing {
                    self.drop_replacement_question();
                    self.replacement.view = ReplacementView::Idle;
                }
                Vec::new()
            }
            ReplacementMessage::Ended(run, outcome) => {
                if run != self.replacement.run {
                    return Vec::new();
                }
                // Anything else is left to look at: it is shown, whether or not its tool is
                // still open, and an exit asked meanwhile is given up.
                let nothing_left = matches!(
                    &outcome,
                    Outcome::Replaced { revoked: true, originals_left } if originals_left.is_empty()
                );
                self.replacement.view = ReplacementView::Ended(outcome);
                let exit = std::mem::take(&mut self.replacement.exit_after);
                if !nothing_left {
                    return vec![Effect::ShowKeyReplacement];
                }
                if exit {
                    return self.close_window();
                }
                Vec::new()
            }
        }
    }

    /// Whether a hop's policy, resolved again now, is no longer the one the proof was held to.
    fn replacement_policy_changed(&self) -> bool {
        let Some(held) = &self.replacement.policies else {
            return false;
        };
        let mut options = self.ssh_options_for(None, None);
        self.give_policies(&mut options, &held.hops);
        options.crypto.unwrap_or_default() != held.crypto || options.crypto_refused != held.refused
    }

    /// Drops a preparation under way or a question, with what they hold. A removal under way
    /// is left to run.
    pub(super) fn drop_replacement_question(&mut self) {
        if matches!(
            self.replacement.view,
            ReplacementView::Preparing | ReplacementView::Asking { .. }
        ) {
            self.replacement.run += 1;
            self.replacement.question = None;
            self.replacement.view = ReplacementView::Idle;
        }
    }

    /// Whether the application must wait before it exits: a removal is under way, and it
    /// exits once it ended.
    pub(super) fn exit_waits_for_replacement(&mut self) -> bool {
        if self.replacement.view != ReplacementView::Removing {
            return false;
        }
        self.replacement.exit_after = true;
        self.tell(super::Notice::KeyReplacementBeforeExit);
        true
    }

    fn start_replacement(&mut self, tab: TabId, old: Key, staying: StayingKey) -> Vec<Effect> {
        if self.is_locked()
            || matches!(
                self.replacement.view,
                ReplacementView::Preparing | ReplacementView::Removing
            )
        {
            return Vec::new();
        }
        self.drop_replacement_question();
        self.replacement.run += 1;
        self.replacement.tab = Some(tab);
        self.replacement.facts = ReplacementFacts {
            old_key: PublicKey::from_openssh(&format!("{} {}", old.key_type, old.key_base64))
                .map(|key| heimdall_ssh::fingerprint(&key))
                .unwrap_or_default(),
            ..ReplacementFacts::default()
        };
        self.replacement.server = self
            .ssh_shells()
            .iter()
            .find(|shell| shell.tab == tab)
            .map(|shell| {
                let account = shell.connection.account().unwrap_or_default();
                format!("{} ({})", shell.name, crate::visible_text(account))
            })
            .unwrap_or_default();
        let Some(request) = self.prepare_request(tab, old, staying) else {
            self.replacement.view = ReplacementView::Stopped(NotStarted::NoSession);
            return Vec::new();
        };
        self.replacement.policies = Some(HeldPolicies {
            hops: request
                .access
                .route
                .iter()
                .chain(std::iter::once(&request.access.profile))
                .map(|hop| hop.id.clone())
                .collect(),
            crypto: request.access.options.crypto.clone().unwrap_or_default(),
            refused: request.access.options.crypto_refused.clone(),
        });
        self.replacement.view = ReplacementView::Preparing;
        vec![Effect::PrepareKeyReplacement {
            run: self.replacement.run,
            request: Box::new(request),
        }]
    }

    /// The sign-ins of the session of `tab`, as the session made its own: its profile, its
    /// route with the secrets saved for it, and the account its shell signed in as.
    fn prepare_request(&self, tab: TabId, old: Key, staying: StayingKey) -> Option<PrepareRequest> {
        let session = self
            .ssh_shells()
            .into_iter()
            .find(|shell| shell.tab == tab)?;
        let TabProfile::Ssh(profile) = &self.tab(tab)?.profile else {
            return None;
        };
        let mut profile: SshProfile = profile.clone();
        let (username, _) = session.connection.account()?.rsplit_once('@')?;
        profile.username = Some(username.to_owned());
        let old_public =
            PublicKey::from_openssh(&format!("{} {}", old.key_type, old.key_base64)).ok()?;
        let route = self.store.route(profile.gateway.as_ref()).ok()?;
        let secrets = route
            .iter()
            .map(|hop| HopSecrets {
                password: self.saved_password_for(&hop.id, &endpoint(hop)),
                passphrase: hop
                    .key_path
                    .as_deref()
                    .and_then(|path| self.saved_passphrase_for(&hop.id, path)),
            })
            .collect();
        let options = self.ssh_options_for(Some(&profile), profile.gateway.as_ref());
        Some(PrepareRequest {
            access: ServerAccess {
                route: route.iter().map(SshGateway::as_hop).collect(),
                secrets,
                profile,
                staying,
                old: old_public,
                options,
            },
            session,
            old,
        })
    }
}

#[cfg(test)]
mod tests {
    use heimdall_core::ssh_policy::PolicyChoice;
    use heimdall_ssh::AgentSource;
    use heimdall_term::GridSize;

    use super::*;
    use crate::app::{AppConfig, Message, SystemCredentials};

    /// An application whose replacement is where `view` says.
    fn app_at(view: ReplacementView) -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = App::new(AppConfig {
            profiles_file: dir.path().join("profiles.toml"),
            known_hosts: dir.path().join("known_hosts"),
            legacy_dir: None,
            agent: AgentSource::Disabled,
            initial_grid: GridSize { cols: 80, rows: 24 },
            files_start: dir.path().to_owned(),
            system_credentials: SystemCredentials::memory(),
        });
        app.replacement.view = view;
        app.replacement.run = 1;
        (dir, app)
    }

    fn exits(effects: &[Effect]) -> bool {
        effects.iter().any(|effect| matches!(effect, Effect::Exit))
    }

    fn ended() -> Message {
        Message::KeyReplacement(ReplacementMessage::Ended(1, Outcome::PutBack))
    }

    #[test]
    fn the_application_exits_only_once_a_removal_under_way_ended() {
        let (_dir, mut app) = app_at(ReplacementView::Removing);

        assert!(!exits(&app.update(Message::WindowCloseRequested)));
        assert!(exits(&app.update(ended_with(Outcome::Replaced {
            revoked: true,
            originals_left: Vec::new(),
        }))));
    }

    #[test]
    fn a_removal_that_ends_without_an_exit_asked_does_not_exit() {
        let (_dir, mut app) = app_at(ReplacementView::Removing);

        assert!(!exits(&app.update(ended())));
        assert_eq!(
            *app.key_replacement(),
            ReplacementView::Ended(Outcome::PutBack)
        );
    }

    #[test]
    fn a_lock_drops_a_question_and_leaves_a_removal_to_run() {
        let asking = ReplacementView::Asking {
            files: Vec::new(),
            old_accepted: true,
        };
        let (_dir, mut app) = app_at(asking);
        app.drop_replacement_question();
        assert_eq!(*app.key_replacement(), ReplacementView::Idle);

        let (_dir, mut app) = app_at(ReplacementView::Removing);
        app.drop_replacement_question();
        let _ = app.update(Message::KeyReplacement(ReplacementMessage::Dismiss));
        assert_eq!(*app.key_replacement(), ReplacementView::Removing);
    }

    fn ended_with(outcome: Outcome) -> Message {
        Message::KeyReplacement(ReplacementMessage::Ended(1, outcome))
    }

    #[test]
    fn an_exit_is_given_up_when_something_is_left_to_look_at() {
        let original = "~/.ssh/authorized_keys.heimdall-original-ab".to_owned();
        for outcome in [
            Outcome::Unknown {
                originals: vec![original.clone()],
            },
            Outcome::PutBack,
            Outcome::Replaced {
                revoked: true,
                originals_left: vec![original.clone()],
            },
        ] {
            let (_dir, mut app) = app_at(ReplacementView::Removing);
            let _ = app.update(Message::WindowCloseRequested);

            let effects = app.update(ended_with(outcome.clone()));

            assert!(!exits(&effects), "{outcome:?}");
            assert!(
                effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::ShowKeyReplacement)),
                "{outcome:?}"
            );
            assert_eq!(*app.key_replacement(), ReplacementView::Ended(outcome));
        }
    }

    #[test]
    fn closing_the_session_tab_drops_the_question() {
        let asking = ReplacementView::Asking {
            files: Vec::new(),
            old_accepted: true,
        };
        let (_dir, mut app) = app_at(asking);
        let _ = app.update(Message::Tools(crate::app::ToolsMessage::Open {
            tool: crate::tools::ToolId::AuthorizedKeys,
            title: String::new(),
            context: crate::tools::ToolContext::default(),
        }));
        let tab = app.reachable_tabs()[0];
        app.replacement.tab = Some(tab);

        let _ = app.update(Message::RequestCloseTab(tab));

        assert_eq!(*app.key_replacement(), ReplacementView::Idle);
    }

    #[test]
    fn what_is_left_to_look_at_is_shown_without_an_exit_asked() {
        let original = "~/.ssh/authorized_keys.heimdall-original-ab".to_owned();
        for outcome in [
            Outcome::NotPutBack {
                originals: vec![original.clone()],
            },
            Outcome::Unknown {
                originals: vec![original.clone()],
            },
            Outcome::Replaced {
                revoked: true,
                originals_left: vec![original.clone()],
            },
        ] {
            let (_dir, mut app) = app_at(ReplacementView::Removing);

            let effects = app.update(ended_with(outcome.clone()));

            assert!(
                effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::ShowKeyReplacement)),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn an_exit_waits_on_an_old_key_not_said_revoked() {
        let (_dir, mut app) = app_at(ReplacementView::Removing);
        let _ = app.update(Message::WindowCloseRequested);

        let effects = app.update(ended_with(Outcome::Replaced {
            revoked: false,
            originals_left: Vec::new(),
        }));

        assert!(!exits(&effects));
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::ShowKeyReplacement))
        );
    }

    #[test]
    fn a_policy_refusal_is_not_said_to_be_a_server_that_did_not_answer() {
        use heimdall_ssh::{ConnectError, PolicyAlgorithm};

        let stopped = |error| NotStarted::of(&Stopped::Proof(ProofError::Connect(error)));
        let host = || "a.lab".to_owned();
        assert_eq!(
            stopped(ConnectError::CryptoPolicyRefused {
                host: host(),
                port: 22,
                kind: PolicyAlgorithm::Cipher,
                offered: Vec::new(),
            }),
            NotStarted::PolicyRefused
        );
        assert_eq!(
            stopped(ConnectError::CryptoPolicyUnusable {
                host: host(),
                port: 22,
                reason: PolicyRefusal::Own,
            }),
            NotStarted::PolicyUnusable(PolicyRefusal::Own)
        );
        assert_eq!(
            stopped(ConnectError::CryptoPolicyMissing {
                host: host(),
                port: 22
            }),
            NotStarted::PolicyMissing
        );
    }

    #[test]
    fn a_policy_changed_since_the_proof_stops_before_the_old_key_is_removed() {
        for changed in [true, false] {
            let (_dir, mut app) = app_at(ReplacementView::Asking {
                files: Vec::new(),
                old_accepted: true,
            });
            let server = ProfileId::new("a");
            let mut options = app.ssh_options_for(None, None);
            app.give_policies(&mut options, [&server]);
            app.replacement.policies = Some(HeldPolicies {
                hops: vec![server],
                crypto: options.crypto.unwrap_or_default(),
                refused: options.crypto_refused,
            });
            if changed {
                app.change_ssh_policy(|policy| {
                    policy.set_global(Some(PolicyChoice::Known(CryptoPolicy::StrictModern)));
                })
                .expect("saved");
            }

            let effects = app.update(Message::KeyReplacement(ReplacementMessage::Confirm));

            assert!(effects.is_empty());
            let expected = if changed {
                ReplacementView::Stopped(NotStarted::PolicyChanged)
            } else {
                ReplacementView::Asking {
                    files: Vec::new(),
                    old_accepted: true,
                }
            };
            assert_eq!(*app.key_replacement(), expected);
        }
    }
}
