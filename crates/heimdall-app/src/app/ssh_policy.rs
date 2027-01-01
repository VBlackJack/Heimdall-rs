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

//! The SSH policy in the application: the resolved crypto policy of every hop, the changes of
//! the profiles the policy file follows, and what the screens read and set.
//!
//! This is the only place that removes profiles or gateways, or merges imported SSH profiles
//! or gateways: what does so needs a [`Following`], given only inside [`App::follow`].

use std::collections::HashMap;
use std::io;

use heimdall_core::profile::{
    ProfileId, RdpProfile, SshGateway, SshProfile, TelnetProfile, VncProfile,
};
use heimdall_core::ssh_policy::{
    CryptoPolicy, Followed, PolicyChoice, PolicyState, ProfileChange, Refusal, SshPolicy,
    SshPolicyError, SshPolicyStore, Unusable,
};
use heimdall_core::store::{GatewayRemoval, MergeReport, ProfileStore, StoreError};
use heimdall_ssh::ConnectOptions;

use super::{App, Dialog, Notice};
use crate::crypto_draft::{CryptoDraft, CryptoWrite};
use crate::error::UiError;
use crate::putty::PuttyRefusal;

/// The report made once a run of a policy file that cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Report {
    Pending,
    Done,
}

/// What a saved form chose for its own level; `None` inside to follow the global one.
pub(super) struct Chosen(pub(super) Option<PolicyChoice>);

/// Proof that the store is changed inside [`App::follow`].
pub(super) struct Following(());

pub(super) fn remove_profile(store: &mut ProfileStore, _: &Following, id: &ProfileId) -> bool {
    store.remove(id)
}

pub(super) fn remove_gateway(
    store: &mut ProfileStore,
    _: &Following,
    id: &ProfileId,
) -> Option<GatewayRemoval> {
    store.remove_gateway(id)
}

/// A gateway written in its form.
pub(super) fn save_gateway(store: &mut ProfileStore, _: &Following, gateway: SshGateway) {
    store.merge_gateways([gateway]);
}

/// Gateways a file brings.
pub(super) fn import_gateways(
    store: &mut ProfileStore,
    _: &Following,
    gateways: Vec<SshGateway>,
) -> MergeReport {
    store.merge_gateways(gateways)
}

/// An SSH profile written: in its form, as a copy, or with a forward kept.
pub(super) fn save_ssh(
    store: &mut ProfileStore,
    _: &Following,
    profile: SshProfile,
) -> MergeReport {
    store.merge([profile])
}

/// The sessions a `MobaXterm` file brings, merged into the saved ones; what was merged and
/// the sessions that moved.
pub(super) fn merge_mobaxterm(
    store: &mut ProfileStore,
    _: &Following,
    (ssh, rdp, telnet, vnc): (
        Vec<SshProfile>,
        Vec<RdpProfile>,
        Vec<TelnetProfile>,
        Vec<VncProfile>,
    ),
) -> (MergeReport, Vec<ProfileId>) {
    store.merge_mobaxterm(ssh, rdp, telnet, vnc)
}

/// SSH profiles a file brings.
pub(super) fn import_ssh(
    store: &mut ProfileStore,
    _: &Following,
    profiles: Vec<SshProfile>,
) -> MergeReport {
    store.merge_imported(profiles)
}

/// Whether `store` holds the SSH profile or gateway `id`: what has a choice in the policy.
fn owns(store: &ProfileStore, id: &ProfileId) -> bool {
    store.ssh_profiles().iter().any(|profile| profile.id == *id)
        || store.gateways().iter().any(|hop| hop.id == *id)
}

/// Whether the profile file holds `id` now; `false` when it cannot be read.
fn on_disk(store: &ProfileStore, id: &ProfileId) -> bool {
    ProfileStore::open(store.path()).is_ok_and(|now| owns(&now, id))
}

/// Notes the strict and unreadable choices `policy` holds for the owners of `store`. One gone
/// stays noted while the profile file no longer holds its owner: another running copy deleted
/// it, and this one still lists it.
fn remember(
    held: &mut HashMap<ProfileId, PolicyChoice>,
    policy: &SshPolicyStore,
    store: &ProfileStore,
) {
    let Ok(policy) = policy.policy() else {
        return;
    };
    let ssh = store.ssh_profiles().iter().map(|profile| &profile.id);
    for id in ssh.chain(store.gateways().iter().map(|hop| &hop.id)) {
        match policy.own(id) {
            Some(PolicyChoice::Known(CryptoPolicy::Standard | CryptoPolicy::Legacy)) => {
                held.remove(id);
            }
            Some(choice) => {
                held.insert(id.clone(), choice.clone());
            }
            None if held.contains_key(id) && on_disk(store, id) => {
                held.remove(id);
            }
            None => {}
        }
    }
}

fn chosen(choice: &PolicyChoice) -> Result<CryptoPolicy, Refusal> {
    match choice {
        PolicyChoice::Known(policy) => Ok(*policy),
        PolicyChoice::Unreadable(_) => Err(Refusal::Own),
    }
}

/// The profiles and choices a hop's policy is resolved from, the file read again each time.
#[derive(Clone)]
pub(crate) struct PolicySnapshot {
    policy: SshPolicyStore,
    store: ProfileStore,
    /// The strict choices last seen, see [`remember`].
    held: HashMap<ProfileId, PolicyChoice>,
    /// The choices of the sessions saved no more.
    kept: HashMap<ProfileId, PolicyChoice>,
}

impl PolicySnapshot {
    fn now(&self) -> (SshPolicyStore, HashMap<ProfileId, PolicyChoice>) {
        let mut policy = self.policy.clone();
        policy.refresh(&mut self.store.clone());
        let mut held = self.held.clone();
        remember(&mut held, &policy, &self.store);
        (policy, held)
    }

    /// The policy of the hop `id`: a choice another copy took away with its session, and the
    /// choice of a session saved no more, are kept.
    fn resolve(
        &self,
        policy: &SshPolicyStore,
        held: &HashMap<ProfileId, PolicyChoice>,
        id: &ProfileId,
    ) -> Result<CryptoPolicy, Refusal> {
        let current = policy.resolve(id);
        if matches!(current, Err(Refusal::File(_))) {
            return current;
        }
        if policy.policy().is_ok_and(|saved| saved.own(id).is_none())
            && let Some(lost) = held.get(id)
        {
            return chosen(lost);
        }
        if owns(&self.store, id) {
            return current;
        }
        self.kept.get(id).map_or(current, chosen)
    }

    /// Whether the connection to a hop, its box for old algorithms ticked or not, would offer
    /// them: every hop answered from one read of the policy.
    pub(crate) fn old_algorithms(&self) -> impl Fn(&ProfileId, bool) -> bool {
        let (policy, held) = self.now();
        move |id, legacy_box| match self.resolve(&policy, &held, id) {
            Ok(CryptoPolicy::Legacy) => true,
            Ok(CryptoPolicy::Standard) => legacy_box,
            Ok(CryptoPolicy::StrictModern) | Err(_) => false,
        }
    }

    /// Gives `options` the resolved policy of the hops `ids`.
    pub(crate) fn give<'a>(
        &self,
        options: &mut ConnectOptions,
        ids: impl IntoIterator<Item = &'a ProfileId>,
    ) {
        let (policy, held) = self.now();
        let crypto = options.crypto.get_or_insert_default();
        for id in ids {
            match self.resolve(&policy, &held, id) {
                Ok(resolved) => {
                    crypto.insert(id.clone(), resolved);
                }
                Err(reason) => {
                    options.crypto_refused.insert(id.clone(), reason);
                }
            }
        }
    }

    /// Why the policy keeps `PuTTY` from session `id` now: it cannot be held to the strict
    /// lists, and nothing is opened that a tab would refuse.
    pub(crate) fn putty_refusal(&self, id: &ProfileId) -> Option<PuttyRefusal> {
        let (policy, held) = self.now();
        if policy.state() == PolicyState::Default && self.kept.is_empty() && held.is_empty() {
            return None;
        }
        match self.resolve(&policy, &held, id) {
            Ok(CryptoPolicy::StrictModern) => Some(PuttyRefusal::StrictPolicy),
            Ok(CryptoPolicy::Standard | CryptoPolicy::Legacy) => None,
            Err(reason) => Some(PuttyRefusal::Policy(UiError::CryptoPolicyUnusable {
                reason,
            })),
        }
    }
}

impl App {
    /// The policy file as last read or written: its state, whether it was found unmarked at
    /// start, the global choice and each owner's, and the values not used yet.
    #[must_use]
    pub fn ssh_policy(&self) -> &SshPolicyStore {
        &self.ssh_policy
    }

    /// Changes the policy as `edit` says, from what the file holds now; the launches still
    /// waiting are given up.
    ///
    /// # Errors
    ///
    /// As [`SshPolicyStore::save`].
    pub fn change_ssh_policy(
        &mut self,
        edit: impl FnOnce(&mut SshPolicy),
    ) -> Result<(), Box<SshPolicyError>> {
        self.edit_ssh_policy(edit)?;
        self.give_up_waiting_launches();
        Ok(())
    }

    /// Saves the policy as `edit` says.
    pub(super) fn edit_ssh_policy(
        &mut self,
        edit: impl FnOnce(&mut SshPolicy),
    ) -> Result<(), Box<SshPolicyError>> {
        self.current_ssh_policy();
        self.ssh_policy.refresh(&mut self.store);
        let mut policy = self
            .ssh_policy
            .policy()
            .map_err(SshPolicyError::from)?
            .clone();
        edit(&mut policy);
        self.ssh_policy.save(policy, &mut self.store)?;
        self.current_ssh_policy();
        Ok(())
    }

    /// Goes back to the default policy, a copy of the file kept; the launches still waiting
    /// are given up.
    ///
    /// # Errors
    ///
    /// As [`SshPolicyStore::reset`].
    pub fn reset_ssh_policy(&mut self) -> Result<(), Box<SshPolicyError>> {
        self.ssh_policy.reset(&mut self.store)?;
        self.held_policies.borrow_mut().clear();
        self.give_up_waiting_launches();
        Ok(())
    }

    /// Says, once in a run and only when nothing else is asked, that the policy file cannot
    /// be used.
    pub fn offer_ssh_policy_report(&mut self) {
        if self.dialog.is_some() || self.ssh_policy_report == Report::Done {
            return;
        }
        self.ssh_policy_report = Report::Done;
        if let Some(reason) = self.ssh_policy_unusable() {
            self.dialog = Some(Dialog::SshPolicyUnusable(reason));
        }
    }

    /// Reads the policy file again, for a screen that shows what it holds.
    pub fn refresh_ssh_policy(&mut self) {
        self.current_ssh_policy();
        self.ssh_policy.refresh(&mut self.store);
    }

    /// The global level chosen in the settings.
    pub(super) fn choose_global_crypto_policy(&mut self, level: CryptoPolicy) {
        let choice = Some(PolicyChoice::Known(level));
        match self.change_ssh_policy(|policy| policy.set_global(choice)) {
            Ok(()) => {}
            // The level is in force: only the profile file could not record the policy.
            Err(error) if matches!(*error, SshPolicyError::NotMarked(_)) => {
                self.give_up_waiting_launches();
                self.tell(Notice::SshPolicyNotRecorded);
            }
            Err(error) => {
                let error = self.as_store_error(*error);
                self.dialog = Some(Dialog::save_failed(&error));
            }
        }
    }

    /// Asks before the reset of a policy file that cannot be used.
    pub(super) fn ask_ssh_policy_reset(&mut self) {
        self.refresh_ssh_policy();
        if let Some(reason) = self.ssh_policy_unusable() {
            self.dialog = Some(Dialog::ConfirmSshPolicyReset(reason));
        }
    }

    /// The reset agreed to. A file changed since the question is asked about again only while
    /// it still cannot be used: a second yes must not erase a repaired one.
    pub(super) fn confirm_ssh_policy_reset(&mut self) {
        // Repaired while the question was open: there is nothing to reset.
        if self.ssh_policy_unusable().is_none() {
            self.refresh_ssh_policy();
            self.tell(Notice::SshPolicyKept);
            return;
        }
        match self.reset_ssh_policy() {
            Ok(()) => {}
            Err(error) if matches!(*error, SshPolicyError::ChangedOutside) => {
                self.ask_ssh_policy_reset();
            }
            Err(error) => {
                let error = self.as_store_error(*error);
                self.dialog = Some(Dialog::save_failed(&error));
            }
        }
    }

    /// The policy file as it is now, read again for each connection, its strict choices
    /// noted.
    fn current_ssh_policy(&self) -> SshPolicyStore {
        // First what was read last: another copy may have taken a choice away since, before
        // anything here connected.
        remember(
            &mut self.held_policies.borrow_mut(),
            &self.ssh_policy,
            &self.store,
        );
        let mut policy = self.ssh_policy.clone();
        policy.refresh(&mut self.store.clone());
        remember(&mut self.held_policies.borrow_mut(), &policy, &self.store);
        policy
    }

    /// What resolves a hop's policy later, away from the application.
    pub(crate) fn policy_snapshot(&self) -> PolicySnapshot {
        PolicySnapshot {
            policy: self.current_ssh_policy(),
            store: self.store.clone(),
            held: self.held_policies.borrow().clone(),
            kept: self.kept_policies.clone(),
        }
    }

    /// Gives `options` the resolved policy of the hops `ids`: every hop dialled has one, the
    /// default without a policy file.
    pub(super) fn give_policies<'a>(
        &self,
        options: &mut ConnectOptions,
        ids: impl IntoIterator<Item = &'a ProfileId>,
    ) {
        self.policy_snapshot().give(options, ids);
    }

    /// The "Crypto policy" list of a form on the saved `id`, `None` for a new one, as the
    /// policy file is now.
    pub(super) fn crypto_draft(&self, id: Option<&ProfileId>, legacy_box: bool) -> CryptoDraft {
        let current = self.current_ssh_policy();
        let policy = current.policy();
        // A choice another copy took away with its session still applies here.
        let held = self.held_policies.borrow();
        let own = id.and_then(|id| {
            policy
                .ok()
                .and_then(|policy| policy.own(id).or_else(|| held.get(id)))
        });
        CryptoDraft::load(policy, own, legacy_box)
    }

    /// The list of a form filled from the session never saved `from`, with what is kept for
    /// it.
    pub(super) fn carried_crypto_draft(&self, from: &ProfileId, legacy_box: bool) -> CryptoDraft {
        let current = self.current_ssh_policy();
        let kept = self.kept_policies.get(from);
        let mut draft = CryptoDraft::load(current.policy(), kept, legacy_box);
        if kept.is_some() {
            draft.carry();
        }
        draft
    }

    /// What saving `draft` writes as the choice; `None` when it was left as it was.
    pub(super) fn crypto_choice(
        &self,
        draft: &CryptoDraft,
        from: Option<&ProfileId>,
    ) -> Option<Chosen> {
        match draft.written()? {
            CryptoWrite::Own(level) => Some(Chosen(level.map(PolicyChoice::Known))),
            CryptoWrite::Carried => {
                let kept = self.kept_policies.get(from?)?;
                Some(Chosen(Some(kept.clone())))
            }
        }
    }

    /// Why the policy file cannot be used now.
    pub(super) fn ssh_policy_unusable(&self) -> Option<Unusable> {
        self.current_ssh_policy().policy().err()
    }

    /// Replaces the saved policy of hop `id` in `options` by what choosing `level` would
    /// give it.
    pub(super) fn give_drafted_policy(
        &self,
        options: &mut ConnectOptions,
        id: &ProfileId,
        level: Option<CryptoPolicy>,
    ) {
        let current = self.current_ssh_policy();
        let resolved = current.policy().map_err(Refusal::File).and_then(|policy| {
            let mut drafted = policy.clone();
            drafted.set_own(id, level.map(PolicyChoice::Known));
            drafted.resolve(id)
        });
        let crypto = options.crypto.get_or_insert_default();
        match resolved {
            Ok(policy) => {
                crypto.insert(id.clone(), policy);
                options.crypto_refused.remove(id);
            }
            Err(reason) => {
                crypto.remove(id);
                options.crypto_refused.insert(id.clone(), reason);
            }
        }
    }

    /// Keeps the own choice of the saved session `from` for the tabs opened as `id`: what
    /// they connect with once it is saved no more.
    ///
    /// # Errors
    ///
    /// The reason when the policy file cannot be used: what was kept stays as it is.
    pub(super) fn keep_policy_as(
        &mut self,
        from: &ProfileId,
        id: &ProfileId,
    ) -> Result<(), Refusal> {
        let current = self.current_ssh_policy();
        let policy = current.policy().map_err(Refusal::File)?;
        let choice = policy
            .own(from)
            .cloned()
            .or_else(|| self.held_policies.borrow().get(from).cloned());
        match choice {
            Some(choice) => self.kept_policies.insert(id.clone(), choice),
            None => self.kept_policies.remove(id),
        };
        Ok(())
    }

    /// Gives up what waits to start: the policy it was asked under is no longer the one.
    fn give_up_waiting_launches(&mut self) {
        if let Some(notice) = self.cancel_external_launches(None) {
            self.tell(notice);
        }
    }

    /// Whether `id` is kept under the strict policy by its own choice.
    pub(super) fn written_strict(&self, id: &ProfileId) -> bool {
        self.ssh_policy.policy().is_ok_and(|policy| {
            policy.own(id) == Some(&PolicyChoice::Known(CryptoPolicy::StrictModern))
        })
    }

    /// Applies `apply` to the profiles and saves them, the policy file following `change`.
    /// When only the policy could not follow, that is said and the change stands.
    pub(super) fn follow<T>(
        &mut self,
        change: ProfileChange<'_>,
        apply: impl FnOnce(&mut ProfileStore, &Following) -> T,
    ) -> Result<T, StoreError> {
        // Noted before the file is read again for the change.
        self.current_ssh_policy();
        let concerns = match change {
            ProfileChange::Create(ids)
            | ProfileChange::Import(ids)
            | ProfileChange::Delete(ids) => !ids.is_empty(),
            ProfileChange::ImportWith { brought, .. } => !brought.is_empty(),
            ProfileChange::Duplicate { .. } | ProfileChange::Rename { .. } => true,
            ProfileChange::Save {
                created, choice, ..
            } => created || choice.is_some(),
        };
        let changed = self
            .ssh_policy
            .change_profiles(&mut self.store, change, |store| {
                apply(store, &Following(()))
            });
        match changed {
            Ok(Followed { value, warning }) => {
                if let Some(warning) = warning
                    && concerns
                {
                    self.tell(followed_notice(&warning));
                }
                Ok(value)
            }
            Err(error) => Err(self.as_store_error(error)),
        }
    }

    /// `error` as the dialogs of a failed save say it.
    pub(super) fn as_store_error(&self, error: SshPolicyError) -> StoreError {
        let path = self.ssh_policy.path().to_owned();
        match error {
            SshPolicyError::Store(error)
            | SshPolicyError::NotMarked(error)
            | SshPolicyError::NotReset(error) => error,
            SshPolicyError::ChangedOutside => StoreError::ChangedOutside { path },
            SshPolicyError::Io(source) => StoreError::Io { path, source },
            SshPolicyError::ReadOnly => StoreError::Io {
                path,
                source: io::ErrorKind::PermissionDenied.into(),
            },
            other => StoreError::Io {
                path,
                source: io::Error::other(other.to_string()),
            },
        }
    }
}

/// What is said when the profiles were saved and the policy could not fully follow them.
fn followed_notice(warning: &SshPolicyError) -> Notice {
    match warning {
        // The policy file was written: only the profile file could not record it.
        SshPolicyError::ProfilesSaved(inner) if matches!(**inner, SshPolicyError::NotMarked(_)) => {
            Notice::SshPolicyNotRecorded
        }
        _ => Notice::SshPolicyNotUpdated,
    }
}

#[cfg(test)]
mod notice_tests {
    use super::*;

    #[test]
    fn a_policy_written_without_its_marker_is_not_said_to_have_failed() {
        let failed = || StoreError::ChangedOutside {
            path: "profiles.toml".into(),
        };
        let unmarked = SshPolicyError::NotMarked(failed());
        assert_eq!(
            followed_notice(&SshPolicyError::ProfilesSaved(Box::new(unmarked))),
            Notice::SshPolicyNotRecorded
        );
        let unwritten = SshPolicyError::Store(failed());
        assert_eq!(
            followed_notice(&SshPolicyError::ProfilesSaved(Box::new(unwritten))),
            Notice::SshPolicyNotUpdated
        );
    }
}
