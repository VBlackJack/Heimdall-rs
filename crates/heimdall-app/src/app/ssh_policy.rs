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

use std::io;

use heimdall_core::profile::{ProfileId, SshGateway, SshProfile};
use heimdall_core::ssh_policy::{
    CryptoPolicy, Followed, PolicyChoice, PolicyState, ProfileChange, Refusal, SshPolicy,
    SshPolicyError, SshPolicyStore,
};
use heimdall_core::store::{GatewayRemoval, MergeReport, ProfileStore, StoreError};
use heimdall_ssh::ConnectOptions;

use super::{App, Notice};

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

/// SSH profiles a file brings.
pub(super) fn import_ssh(
    store: &mut ProfileStore,
    _: &Following,
    profiles: Vec<SshProfile>,
) -> MergeReport {
    store.merge_imported(profiles)
}

impl App {
    /// The policy file as last read or written: its state, whether it was found unmarked at
    /// start, the global choice and each owner's, and the values not used yet.
    #[must_use]
    pub fn ssh_policy(&self) -> &SshPolicyStore {
        &self.ssh_policy
    }

    /// Changes the policy as `edit` says, from what the file holds now.
    ///
    /// # Errors
    ///
    /// As [`SshPolicyStore::save`].
    pub fn change_ssh_policy(
        &mut self,
        edit: impl FnOnce(&mut SshPolicy),
    ) -> Result<(), Box<SshPolicyError>> {
        self.ssh_policy.refresh(&mut self.store);
        let mut policy = self
            .ssh_policy
            .policy()
            .map_err(SshPolicyError::from)?
            .clone();
        edit(&mut policy);
        Ok(self.ssh_policy.save(policy, &mut self.store)?)
    }

    /// Goes back to the default policy, a copy of the file kept.
    ///
    /// # Errors
    ///
    /// As [`SshPolicyStore::reset`].
    pub fn reset_ssh_policy(&mut self) -> Result<(), Box<SshPolicyError>> {
        Ok(self.ssh_policy.reset(&mut self.store)?)
    }

    /// The policy file as it is now: read again for each connection.
    fn current_ssh_policy(&self) -> SshPolicyStore {
        let mut policy = self.ssh_policy.clone();
        policy.refresh(&mut self.store.clone());
        policy
    }

    /// Whether `id` is a saved SSH profile or gateway: what has a choice in the policy.
    fn saved_policy_owner(&self, id: &ProfileId) -> bool {
        self.store
            .ssh_profiles()
            .iter()
            .any(|profile| profile.id == *id)
            || self.store.gateways().iter().any(|hop| hop.id == *id)
    }

    /// The policy of the hop `id` under `policy`; a session saved no more keeps its own
    /// choice.
    fn resolve_hop(
        &self,
        policy: &SshPolicyStore,
        id: &ProfileId,
    ) -> Result<CryptoPolicy, Refusal> {
        let current = policy.resolve(id);
        if matches!(current, Err(Refusal::File(_))) || self.saved_policy_owner(id) {
            return current;
        }
        match self.kept_policies.get(id) {
            Some(PolicyChoice::Known(kept)) => Ok(*kept),
            Some(PolicyChoice::Unreadable(_)) => Err(Refusal::Own),
            None => current,
        }
    }

    /// Gives `options` the resolved policy of the hops `ids`: every hop dialled has one, the
    /// default without a policy file.
    pub(super) fn give_policies<'a>(
        &self,
        options: &mut ConnectOptions,
        ids: impl IntoIterator<Item = &'a ProfileId>,
    ) {
        let policy = self.current_ssh_policy();
        let crypto = options.crypto.get_or_insert_default();
        for id in ids {
            match self.resolve_hop(&policy, id) {
                Ok(resolved) => {
                    crypto.insert(id.clone(), resolved);
                }
                Err(reason) => {
                    options.crypto_refused.insert(id.clone(), reason);
                }
            }
        }
    }

    /// The policy of the saved or kept session `id` now, when a policy applies at all.
    pub(super) fn applied_policy(&self, id: &ProfileId) -> Option<Result<CryptoPolicy, Refusal>> {
        let policy = self.current_ssh_policy();
        (policy.state() != PolicyState::Default || !self.kept_policies.is_empty())
            .then(|| self.resolve_hop(&policy, id))
    }

    /// Keeps the own choice of the saved session `from` for the tabs opened as `id`: what
    /// they connect with once it is saved no more.
    pub(super) fn keep_policy_as(&mut self, from: &ProfileId, id: &ProfileId) {
        let current = self.current_ssh_policy();
        match current.policy().ok().and_then(|policy| policy.own(from)) {
            Some(choice) => self.kept_policies.insert(id.clone(), choice.clone()),
            None => self.kept_policies.remove(id),
        };
    }

    /// Applies `apply` to the profiles and saves them, the policy file following `change`.
    /// When only the policy could not follow, that is said and the change stands.
    pub(super) fn follow<T>(
        &mut self,
        change: ProfileChange<'_>,
        apply: impl FnOnce(&mut ProfileStore, &Following) -> T,
    ) -> Result<T, StoreError> {
        let concerns = match change {
            ProfileChange::Create(ids)
            | ProfileChange::Import(ids)
            | ProfileChange::Delete(ids) => !ids.is_empty(),
            ProfileChange::Duplicate { .. } | ProfileChange::Rename { .. } => true,
        };
        let changed = self
            .ssh_policy
            .change_profiles(&mut self.store, change, |store| {
                apply(store, &Following(()))
            });
        match changed {
            Ok(Followed { value, warning }) => {
                if warning.is_some() && concerns {
                    self.tell(Notice::SshPolicyNotUpdated);
                }
                Ok(value)
            }
            Err(error) => Err(self.as_store_error(error)),
        }
    }

    /// `error` as the dialogs of a failed save say it.
    fn as_store_error(&self, error: SshPolicyError) -> StoreError {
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
