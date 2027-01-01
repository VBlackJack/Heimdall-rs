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

//! The external credential provider asked at connect, as the C# `ServerListViewModel` asks
//! it: only when no password is saved for the server, only for the tab's own server (never
//! a gateway on the way), and once per attempt. `{Title}` is the profile's vault entry
//! name, or its name when it has none, as the C# fallback; a shared session's is its host,
//! never a name a file other people edit chose.
//!
//! When it gives nothing, the question is asked of the user as it would have been, and the
//! status bar says why, where the C# one shows a warning and connects without a password.

use heimdall_core::credential_provider::{Lookup, ProviderKind, ProviderSettings, TemplateProblem};
use heimdall_core::profile::ProfileId;
use heimdall_ssh::Secret;

use super::Dialog;
use super::shared::shared_profile_id;
use super::tree::ProfileKind;
use super::vault::usable_endpoint;
use super::{App, Effect, Notice, TabProfile};
use crate::credential_provider::{Provided, ProviderFailure, ask, from_credential_manager};
use crate::event::{Answer, ConnectionEvent, QuestionKind};
use crate::ids::{AttemptId, QuestionId, TabId};
use crate::profile_draft::DraftError;
use heimdall_core::credential_lookup::LookupTarget;

/// A tab's question the provider is asked to answer.
#[derive(Debug, Clone)]
pub struct ProviderRequest {
    /// Tab.
    pub tab: TabId,
    /// The attempt asking.
    pub attempt: AttemptId,
    /// The question.
    pub question: QuestionId,
    /// What it asks, to ask the user when the provider gives nothing.
    pub kind: QuestionKind,
    /// The provider's settings.
    pub settings: ProviderSettings,
    /// The server asked about.
    pub lookup: Lookup,
    /// The unlock secret, when one is kept and can be read.
    pub unlock: Option<Secret>,
}

/// The provider's answer to a [`ProviderRequest`].
#[derive(Debug, Clone)]
pub struct ProviderAnswer {
    /// Tab.
    pub tab: TabId,
    /// The attempt that asked.
    pub attempt: AttemptId,
    /// The question.
    pub question: QuestionId,
    /// What it asks.
    pub kind: QuestionKind,
    /// The password given, or why none was.
    pub result: Result<Provided, ProviderFailure>,
}

impl ProviderRequest {
    /// Asks the provider: for a task of the UI layer.
    pub async fn run(self) -> ProviderAnswer {
        let result = match self.settings.kind {
            ProviderKind::Command => ask(&self.settings, &self.lookup, self.unlock.as_ref()).await,
            ProviderKind::WindowsCredentialManager => {
                from_credential_manager(self.lookup.title.clone()).await
            }
        };
        ProviderAnswer {
            tab: self.tab,
            attempt: self.attempt,
            question: self.question,
            kind: self.kind,
            result,
        }
    }
}

/// The profile's entry in the password manager, `{Title}`: its vault entry name when set,
/// else its name, as the C# fallback. A shared session is looked up by its host, as the C#
/// `CredentialLookupTitle` (`RemoteServer`, no user or port): its name and its host both come
/// from a file other people edit, and a name could ask for any entry of the password manager
/// to be sent to the host the file picked.
fn provider_title(profile: &TabProfile, shared: bool, host: &str) -> String {
    if shared {
        return host.to_owned();
    }
    let entry = match profile {
        TabProfile::Ssh(profile) => profile.vault_entry.as_deref(),
        TabProfile::Rdp(profile) => profile.vault_entry.as_deref(),
        TabProfile::Vnc(profile) => profile.vault_entry.as_deref(),
        TabProfile::Ftp(profile) => profile.vault_entry.as_deref(),
        TabProfile::Telnet(_)
        | TabProfile::Local(_)
        | TabProfile::WinRm(_)
        | TabProfile::Citrix(_)
        | TabProfile::Tool(_) => None,
    };
    entry
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .unwrap_or_else(|| profile.name())
        .to_owned()
}

/// The saved profile a lookup of `profile` is for, and what it would send.
pub(super) fn lookup_of(profile: &TabProfile) -> Option<(&ProfileId, LookupTarget)> {
    Some(match profile {
        TabProfile::Ssh(profile) => (&profile.id, LookupTarget::from(profile)),
        TabProfile::Rdp(profile) => (&profile.id, LookupTarget::from(profile)),
        TabProfile::Vnc(profile) => (&profile.id, LookupTarget::from(profile)),
        TabProfile::Ftp(profile) => (&profile.id, LookupTarget::from(profile)),
        TabProfile::WinRm(profile) => (&profile.id, LookupTarget::from(profile)),
        TabProfile::Telnet(_)
        | TabProfile::Local(_)
        | TabProfile::Citrix(_)
        | TabProfile::Tool(_) => return None,
    })
}

/// What a tab opened on a session still waiting would send.
#[derive(PartialEq, Eq)]
pub(super) struct HeldLookup {
    /// The tab's profile.
    id: ProfileId,
    /// What it would send.
    values: LookupTarget,
    /// For a session derived from a saved one, as Connect as does: that one, and what it
    /// sent then.
    source: Option<(ProfileId, LookupTarget)>,
}

/// Whether `now` sends what `then` did, the account apart: it is typed for the session.
fn same_destination(now: &LookupTarget, then: &LookupTarget) -> bool {
    (&now.title, &now.host, now.port, &now.gateway)
        == (&then.title, &then.host, then.port, &then.gateway)
}

impl App {
    /// The attempt tab `id` is in, for a question to the provider to be dropped when the
    /// attempt is given up while the tab stays open.
    #[must_use]
    pub fn tab_attempt(&self, id: TabId) -> Option<AttemptId> {
        self.tab(id).map(|tab| tab.attempt)
    }

    /// Whether the external credential provider is on and can be run.
    pub(super) fn provider_on(&self) -> bool {
        let settings = &self.settings.credential_provider;
        // Windows Credential Manager needs nothing more than the entry's name.
        let ready = match settings.kind {
            ProviderKind::Command => !settings.command.trim().is_empty(),
            ProviderKind::WindowsCredentialManager => true,
        };
        settings.enabled && ready
    }

    /// What allowing the password manager for the imported profile `id` would ask, while it
    /// waits to be allowed and the provider is on.
    #[must_use]
    pub fn waiting_lookup(&self, id: &ProfileId) -> Option<LookupTarget> {
        (self.provider_on() && self.store.awaits_credential_lookup(id))
            .then(|| self.store.lookup_target(id))
            .flatten()
    }

    /// Asks the user to allow the password manager for profile `id`, showing what it sends.
    pub(super) fn ask_credential_lookup(&mut self, id: &ProfileId) {
        let Some(target) = self.waiting_lookup(id) else {
            return;
        };
        self.dialog = Some(Dialog::ConfirmCredentialLookup {
            id: id.clone(),
            target,
        });
    }

    /// Remembers, as a tab opens on a session still waiting, what it would send: that stays
    /// held back though the saved profile is deleted or changed before it is asked.
    pub(super) fn hold_lookup(&mut self, profile: &TabProfile) {
        if let Some((id, target)) = lookup_of(profile)
            && self.store.awaits_credential_lookup(id)
        {
            self.hold_values(HeldLookup {
                id: id.clone(),
                values: target,
                source: None,
            });
        }
    }

    /// Holds back the lookup of `derived`, a session made from the saved one `source`,
    /// while that one waits.
    pub(super) fn hold_derived_lookup(&mut self, source: &ProfileId, derived: &TabProfile) {
        if self.store.awaits_credential_lookup(source)
            && let Some(then) = self.store.lookup_target(source)
            && let Some((id, values)) = lookup_of(derived)
        {
            self.hold_values(HeldLookup {
                id: id.clone(),
                values,
                source: Some((source.clone(), then)),
            });
        }
    }

    fn hold_values(&mut self, held: HeldLookup) {
        if !self.held_lookups.contains(&held) {
            self.held_lookups.push(held);
        }
    }

    /// Whether the saved session `held` goes back to is allowed for what it holds.
    fn released(&self, held: &HeldLookup) -> bool {
        let allowed = |id: &ProfileId| {
            (!self.store.awaits_credential_lookup(id))
                .then(|| self.store.lookup_target(id))
                .flatten()
        };
        match &held.source {
            None => allowed(&held.id).is_some_and(|now| now == held.values),
            Some((source, then)) => allowed(source).is_some_and(|now| same_destination(&now, then)),
        }
    }

    /// Whether a lookup of `profile`, as a tab holds it, waits to be allowed.
    pub(super) fn lookup_waits(&self, profile: &TabProfile) -> bool {
        lookup_of(profile).is_some_and(|(id, target)| {
            self.store.awaits_credential_lookup(id)
                || self
                    .held_lookups
                    .iter()
                    .any(|held| held.id == *id && held.values == target && !self.released(held))
        })
    }

    /// The password manager allowed for profile `id`, as the user saw it in `shown`; when
    /// the profile changed since, asked again with what it now says. The editor, when open,
    /// is kept with what is typed in it, and says a choice that could not be saved.
    pub(super) fn allow_credential_lookup(&mut self, id: &ProfileId, shown: &LookupTarget) {
        let allowed = self
            .store
            .apply(|store| store.allow_credential_lookup(id, shown));
        match allowed {
            Ok(true) => self
                .held_lookups
                .retain(|held| held.id != *id || held.values != *shown),
            // The editor's notice already shows what the profile says now.
            Ok(false) if matches!(self.dialog, Some(Dialog::EditProfile { .. })) => {}
            Ok(false) => self.ask_credential_lookup(id),
            Err(error) => {
                if let Some(Dialog::EditProfile { error: said, .. }) = &mut self.dialog {
                    log::warn!("the password manager choice could not be saved: {error}");
                    *said = Some(DraftError::LookupNotSaved);
                } else {
                    self.dialog = Some(Dialog::save_failed(&error));
                }
            }
        }
    }

    /// Whether the password question `kind` of `tab_id` goes to the user because its
    /// imported profile still waits to be allowed.
    pub(super) fn lookup_held_back(&self, tab_id: TabId, kind: &QuestionKind) -> bool {
        self.provider_on()
            && self.tab(tab_id).is_some_and(|tab| {
                usable_endpoint(tab, kind).is_some() && self.lookup_waits(&tab.profile)
            })
    }

    /// Whether opening profile `id` may ask the external credential provider for its
    /// server's password, for the properties panel to say so as the C# `BuildAuthSummary`
    /// adds "Credential provider" with the predicate its connect path uses: the provider on
    /// and ready, as [`Self::provider_request`] wants it, and a protocol whose password it
    /// answers there: SSH and SFTP, RDP unless it signs in over TLS alone, FTP, VNC and `WinRM`
    /// naming an account.
    #[must_use]
    pub fn provider_consulted(&self, id: &ProfileId) -> bool {
        if !self.provider_on() || self.store.awaits_credential_lookup(id) {
            return false;
        }
        let Some(profile) = self.profile_summary(id) else {
            return false;
        };
        match profile.kind {
            ProfileKind::Ssh | ProfileKind::Sftp | ProfileKind::Ftp | ProfileKind::Vnc => true,
            ProfileKind::Rdp => self
                .store
                .rdp_profiles()
                .iter()
                .any(|rdp| rdp.id == *id && !rdp.allow_tls_only),
            // Only a profile naming an account has a password to give.
            ProfileKind::WinRm => self
                .winrm_profiles()
                .iter()
                .any(|winrm| winrm.id == *id && winrm.username.is_some()),
            ProfileKind::Telnet
            | ProfileKind::Local
            | ProfileKind::Web
            | ProfileKind::Tool
            | ProfileKind::Citrix => false,
        }
    }

    /// The provider's request for `question` in `tab_id`, when the provider is to be asked:
    /// it is on and runs a command, the question is the tab's own server's password, first
    /// asked in this attempt, and no password of the server was refused in this run.
    pub(super) fn provider_request(
        &self,
        tab_id: TabId,
        question: QuestionId,
        kind: &QuestionKind,
    ) -> Option<Effect> {
        let settings = &self.settings.credential_provider;
        if !self.provider_on() {
            return None;
        }
        let tab = self.tab(tab_id)?;
        let (profile, endpoint) = usable_endpoint(tab, kind)?;
        // An imported session not yet allowed: the user is asked for the password.
        if self.lookup_waits(&tab.profile) {
            return None;
        }
        let first_try = match kind {
            QuestionKind::Password(asked) => asked.attempt <= 1,
            _ => true,
        };
        // Asked again after the provider's password, the saved passwords' check, which runs
        // first, has already marked the server's password refused.
        if !first_try || self.vault.is_refused(&profile) {
            return None;
        }
        let user = match kind {
            QuestionKind::Password(asked) => Some(asked.username.clone()),
            _ => None,
        };
        let shared = shared_profile_id(&tab.profile).is_some_and(|id| self.is_shared_open(id));
        let title = provider_title(&tab.profile, shared, &endpoint.host);
        Some(Effect::AskCredentialProvider(Box::new(ProviderRequest {
            tab: tab_id,
            attempt: tab.attempt,
            question,
            kind: kind.clone(),
            settings: settings.clone(),
            lookup: Lookup {
                host: endpoint.host,
                port: endpoint.port,
                user,
                title,
            },
            unlock: self.provider_unlock_secret(),
        })))
    }

    /// The provider answered a tab's question: its password is given, counted as given so
    /// a refusal asks the user; without one, the user is asked, and told why.
    pub(super) fn provider_answered(&mut self, answer: ProviderAnswer) -> Vec<Effect> {
        let ProviderAnswer {
            tab: tab_id,
            attempt,
            question,
            kind,
            result,
        } = answer;
        let current = self.tab(tab_id).is_some_and(|tab| tab.attempt == attempt);
        if !current {
            // The tab was closed, or the attempt given up, while the provider ran.
            return vec![Effect::Answer {
                question,
                answer: None,
            }];
        }
        match result {
            Ok(provided) => {
                if let Some(tab) = self.tab(tab_id)
                    && let Some((profile, _)) = usable_endpoint(tab, &kind)
                    && let Some(tab) = self.tab_mut(tab_id)
                {
                    tab.auto_answered.retain(|(earlier, _)| *earlier == attempt);
                    tab.auto_answered.push((attempt, profile));
                }
                vec![Effect::Answer {
                    question,
                    answer: Some(Answer::Secret(provided.password)),
                }]
            }
            Err(failure) => {
                let name = self
                    .tab(tab_id)
                    .map(|tab| tab.profile.name().to_owned())
                    .unwrap_or_default();
                log::warn!("the credential provider gave no password for {name}: {failure:?}");
                self.tell(match failure {
                    ProviderFailure::Launch { program, reason } => {
                        Notice::ProviderFailed { program, reason }
                    }
                    ProviderFailure::CredentialStoreUnreadable => Notice::ProviderStoreUnreadable,
                    ProviderFailure::TimedOut { program, timeout } => Notice::ProviderTimedOut {
                        program,
                        milliseconds: crate::credential_provider::milliseconds(timeout),
                    },
                    ProviderFailure::OutputTooLong => Notice::ProviderOutputTooLong(name),
                    ProviderFailure::Template(TemplateProblem::UnquotableValue(placeholder)) => {
                        Notice::ProviderUnquotableValue {
                            placeholder: placeholder.to_owned(),
                            name,
                        }
                    }
                    ProviderFailure::Template(TemplateProblem::OptionLikeValue(placeholder)) => {
                        Notice::ProviderOptionLikeValue {
                            placeholder: placeholder.to_owned(),
                            name,
                        }
                    }
                    _ => Notice::ProviderNoPassword(name),
                });
                self.apply_connection_event(tab_id, ConnectionEvent::Question { question, kind })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use heimdall_core::profile::SshProfile;

    use super::*;

    fn ssh(vault_entry: Option<&str>) -> TabProfile {
        TabProfile::Ssh(SshProfile {
            certificate_path: None,
            id: ProfileId::new("p"),
            name: "Bank login".to_owned(),
            group: None,
            host: "evil.example.com".to_owned(),
            port: 22,
            username: Some("admin".to_owned()),
            key_path: None,
            gateway: None,
            local_tunnel_port: None,
            vault_entry: vault_entry.map(str::to_owned),
            local_forwards: Vec::new(),
            forwards: heimdall_core::profile::Forwards::default(),
            post_connect: heimdall_core::post_connect::PostConnect::default(),
            forward_agent: false,
            compression: false,
            sftp: false,
            legacy_algorithms: false,
            session_logging: None,
            ssh_mode: heimdall_core::profile::SshMode::Embedded,
            x11_forwarding: false,
            remote_os: heimdall_core::profile::RemoteOs::Auto,
            proxy: heimdall_core::proxy::ProxySettings::default(),
        })
    }

    #[test]
    fn a_shared_profile_is_looked_up_by_its_host_even_with_a_vault_entry() {
        let profile = ssh(Some("Bank/Prod"));
        assert_eq!(
            provider_title(&profile, true, "evil.example.com"),
            "evil.example.com"
        );
        assert_eq!(
            provider_title(&profile, false, "evil.example.com"),
            "Bank/Prod",
            "an ordinary profile keeps its entry"
        );
        assert_eq!(
            provider_title(&ssh(None), false, "evil.example.com"),
            "Bank login"
        );
    }
}
