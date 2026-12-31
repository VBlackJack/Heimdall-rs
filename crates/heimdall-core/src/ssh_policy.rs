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

//! The SSH policy file, `ssh-policy.toml` beside the profile file: the global crypto policy,
//! the policy of one profile or gateway, the confirmation before the agent signs, and the
//! variables of a profile. It exists only while something differs from the default, and the
//! profile file then carries the `ssh_policy_file` marker.
//!
//! Every ambiguous case ends on the stricter side: a marker without a usable file refuses, a
//! file without a marker is honoured, and a file that cannot be used is left as it is until an
//! explicit [`SshPolicyStore::reset`], which keeps a copy of it first.
//!
//! The caller of a change that also touches profiles orders the two writes: a change that
//! tightens saves the policy first; a deletion or a loosening saves the profiles first.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use toml::Value;

use crate::profile::ProfileId;
use crate::set_aside::copy_aside;
use crate::store::{ProfileStore, StoreError, write_atomic};

/// Name of the policy file, in the folder of the profile file.
pub const SSH_POLICY_FILE_NAME: &str = "ssh-policy.toml";

/// Format version of the policy file, its own.
const VERSION: i64 = 1;

const STANDARD: &str = "standard";
const STRICT_MODERN: &str = "strict-modern";
const LEGACY: &str = "legacy";

/// The crypto policy of one SSH connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoPolicy {
    /// The default algorithms.
    Standard,
    /// Modern algorithms only.
    StrictModern,
    /// Old algorithms allowed too.
    Legacy,
}

/// A policy as chosen, globally or for one owner.
#[derive(Clone, PartialEq)]
pub enum PolicyChoice {
    /// A policy this build knows.
    Known(CryptoPolicy),
    /// Anything else: kept and written back, and the connections it covers refused.
    Unreadable(Value),
}

impl fmt::Debug for PolicyChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Known(policy) => policy.fmt(f),
            Self::Unreadable(_) => f.write_str("Unreadable"),
        }
    }
}

impl PolicyChoice {
    fn read(value: Value) -> Self {
        match value.as_str() {
            Some(STANDARD) => Self::Known(CryptoPolicy::Standard),
            Some(STRICT_MODERN) => Self::Known(CryptoPolicy::StrictModern),
            Some(LEGACY) => Self::Known(CryptoPolicy::Legacy),
            _ => Self::Unreadable(value),
        }
    }

    fn written(&self) -> Value {
        let name = match self {
            Self::Known(CryptoPolicy::Standard) => STANDARD,
            Self::Known(CryptoPolicy::StrictModern) => STRICT_MODERN,
            Self::Known(CryptoPolicy::Legacy) => LEGACY,
            Self::Unreadable(value) => return value.clone(),
        };
        Value::String(name.to_owned())
    }
}

/// Why the policy file as a whole cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Unusable {
    /// The profile file says there is a policy file, and there is none.
    #[error("the file is missing")]
    Missing,
    /// The file cannot be read.
    #[error("the file cannot be read ({0})")]
    Unreadable(io::ErrorKind),
    /// The content is not this format: not TOML, an unknown key, or a wrong structure.
    #[error("the file is damaged or not in the expected format")]
    Damaged,
    /// Written by a newer format.
    #[error("the file has the newer format version {0}")]
    NewerVersion(i64),
}

/// Why the connections of one owner are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The whole file cannot be used.
    File(Unusable),
    /// The owner's own value is unreadable.
    Own,
    /// The global value is unreadable and the owner has none of its own.
    Global,
}

/// What a deletion took out of the policy, to give back when it is undone.
#[derive(Clone, PartialEq, Default)]
pub struct RemovedPolicy {
    choice: Option<PolicyChoice>,
    variables: Option<Vec<String>>,
}

impl fmt::Debug for RemovedPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemovedPolicy")
            .field("choice", &self.choice)
            .field("variables", &self.variables.as_ref().map(Vec::len))
            .finish()
    }
}

/// The content of the policy file.
#[derive(Clone, PartialEq, Default)]
pub struct SshPolicy {
    /// `None` is Standard, which is never written.
    global: Option<PolicyChoice>,
    /// `None` is off, which is never written; anything but `false` is on.
    confirm_agent_signing: Option<Value>,
    policies: BTreeMap<ProfileId, PolicyChoice>,
    variables: BTreeMap<ProfileId, Vec<String>>,
}

impl fmt::Debug for SshPolicy {
    /// Counts only: neither an identifier nor a variable.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshPolicy")
            .field("global", &self.global)
            .field("confirm_agent_signing", &self.confirm_agent_signing())
            .field("policies", &self.policies.len())
            .field("variables", &self.variables.len())
            .finish()
    }
}

impl SshPolicy {
    /// The global choice; `None` is the default, Standard.
    #[must_use]
    pub fn global(&self) -> Option<&PolicyChoice> {
        self.global.as_ref()
    }

    /// Sets the global choice; `None` or Standard is the default.
    pub fn set_global(&mut self, choice: Option<PolicyChoice>) {
        self.global =
            choice.filter(|choice| *choice != PolicyChoice::Known(CryptoPolicy::Standard));
    }

    /// The choice of profile or gateway `id` for itself.
    #[must_use]
    pub fn own(&self, id: &ProfileId) -> Option<&PolicyChoice> {
        self.policies.get(id)
    }

    /// Sets or, with `None`, removes the own choice of `id`.
    pub fn set_own(&mut self, id: &ProfileId, choice: Option<PolicyChoice>) {
        match choice {
            Some(choice) => self.policies.insert(id.clone(), choice),
            None => self.policies.remove(id),
        };
    }

    /// The variables of profile `id`, as written, valid or not.
    #[must_use]
    pub fn variables(&self, id: &ProfileId) -> &[String] {
        self.variables.get(id).map_or(&[], Vec::as_slice)
    }

    /// Sets the variables of profile `id`; an empty list removes them.
    pub fn set_variables(&mut self, id: &ProfileId, variables: Vec<String>) {
        if variables.is_empty() {
            self.variables.remove(id);
        } else {
            self.variables.insert(id.clone(), variables);
        }
    }

    /// Whether to ask before the agent signs. A value that is not a boolean reads as on.
    #[must_use]
    pub fn confirm_agent_signing(&self) -> bool {
        self.confirm_agent_signing
            .as_ref()
            .is_some_and(|value| value.as_bool() != Some(false))
    }

    /// Whether the confirmation is on because its value is not a boolean: to be reported.
    #[must_use]
    pub fn confirm_agent_signing_unreadable(&self) -> bool {
        self.confirm_agent_signing
            .as_ref()
            .is_some_and(|value| value.as_bool().is_none())
    }

    /// Turns the confirmation on or off.
    pub fn set_confirm_agent_signing(&mut self, on: bool) {
        self.confirm_agent_signing = on.then_some(Value::Boolean(true));
    }

    /// The policy of the connection to `id`: its own choice, else the global one, else
    /// Standard.
    ///
    /// # Errors
    ///
    /// [`Refusal`] when the choice that applies is unreadable.
    pub fn resolve(&self, id: &ProfileId) -> Result<CryptoPolicy, Refusal> {
        match (self.policies.get(id), &self.global) {
            (Some(PolicyChoice::Known(policy)), _) | (None, Some(PolicyChoice::Known(policy))) => {
                Ok(*policy)
            }
            (Some(PolicyChoice::Unreadable(_)), _) => Err(Refusal::Own),
            (None, Some(PolicyChoice::Unreadable(_))) => Err(Refusal::Global),
            (None, None) => Ok(CryptoPolicy::Standard),
        }
    }

    /// Takes out everything held for `id`, for the deletion of its profile or gateway, and
    /// only for that: nothing is ever pruned against a list of profiles.
    pub fn remove(&mut self, id: &ProfileId) -> RemovedPolicy {
        RemovedPolicy {
            choice: self.policies.remove(id),
            variables: self.variables.remove(id),
        }
    }

    /// Gives back to `id` what [`Self::remove`] took, when its deletion is undone.
    pub fn restore(&mut self, id: &ProfileId, removed: RemovedPolicy) {
        self.set_own(id, removed.choice);
        self.set_variables(id, removed.variables.unwrap_or_default());
    }

    /// Readies the newly created `id`, before anything its creation sets: whatever an earlier
    /// owner of the identifier left that loosens or sends something is dropped; a strict or
    /// an unreadable choice stays.
    pub fn admit_new(&mut self, id: &ProfileId) {
        if matches!(
            self.policies.get(id),
            Some(PolicyChoice::Known(
                CryptoPolicy::Standard | CryptoPolicy::Legacy
            ))
        ) {
            self.policies.remove(id);
        }
        self.variables.remove(id);
    }
}

/// On-disk shape of the policy file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    global: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirm_agent_signing: Option<Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    policy: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    variables: BTreeMap<String, Vec<String>>,
}

fn parse(bytes: &[u8]) -> Result<SshPolicy, Unusable> {
    let text = std::str::from_utf8(bytes).map_err(|_| Unusable::Damaged)?;
    let table: toml::Table = text.parse().map_err(|_| Unusable::Damaged)?;
    match table.get("version").and_then(Value::as_integer) {
        Some(VERSION) => {}
        Some(newer) if newer > VERSION => return Err(Unusable::NewerVersion(newer)),
        _ => return Err(Unusable::Damaged),
    }
    let document: Document = toml::from_str(text).map_err(|_| Unusable::Damaged)?;
    let mut policy = SshPolicy {
        confirm_agent_signing: document
            .confirm_agent_signing
            .filter(|value| value.as_bool() != Some(false)),
        policies: document
            .policy
            .into_iter()
            .map(|(id, value)| (ProfileId::new(id), PolicyChoice::read(value)))
            .collect(),
        ..SshPolicy::default()
    };
    policy.set_global(document.global.map(PolicyChoice::read));
    for (id, variables) in document.variables {
        policy.set_variables(&ProfileId::new(id), variables);
    }
    Ok(policy)
}

fn serialise(policy: &SshPolicy) -> Result<String, StoreError> {
    Ok(toml::to_string_pretty(&Document {
        version: VERSION,
        global: policy.global.as_ref().map(PolicyChoice::written),
        confirm_agent_signing: policy.confirm_agent_signing.clone(),
        policy: policy
            .policies
            .iter()
            .map(|(id, choice)| (id.as_str().to_owned(), choice.written()))
            .collect(),
        variables: policy
            .variables
            .iter()
            .map(|(id, variables)| (id.as_str().to_owned(), variables.clone()))
            .collect(),
    })?)
}

/// What the policy file says now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PolicyState<'a> {
    /// No file and no marker: everything is the default.
    Default,
    /// The file is read, with or without the marker.
    Loaded(&'a SshPolicy),
    /// Every SSH connection is refused until a reset.
    Unusable(Unusable),
}

/// Why the policy was not written or reset.
#[derive(Debug, Error)]
pub enum SshPolicyError {
    /// The file cannot be used, and only a reset may touch it.
    #[error("the SSH policy cannot be saved: {0}")]
    Unusable(#[from] Unusable),
    /// The file is read-only.
    #[error("the SSH policy file is read-only")]
    ReadOnly,
    /// The file was changed by something else since it was read.
    #[error("the SSH policy file was changed outside this instance, so it was left as it is")]
    ChangedOutside,
    /// The policy file or the profile file could not be written.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The policy file could not be read or removed.
    #[error("the SSH policy file could not be accessed: {0}")]
    Io(#[from] io::Error),
}

/// The bytes of the file at `path`; `None` when there is none.
fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn refuse_read_only(path: &Path) -> Result<(), SshPolicyError> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.permissions().readonly() => Err(SshPolicyError::ReadOnly),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Writes the marker to the profile file when it does not say `marked` already.
fn mark(profiles: &mut ProfileStore, marked: bool) -> Result<(), StoreError> {
    if profiles.ssh_policy_file() == marked {
        return Ok(());
    }
    profiles.apply(|store| store.set_ssh_policy_file(marked))
}

/// The policy file of one profile file.
#[derive(Clone)]
pub struct SshPolicyStore {
    path: PathBuf,
    policy: SshPolicy,
    unusable: Option<Unusable>,
    /// The bytes last read or written; `None` when there was no file.
    held: Option<Vec<u8>>,
}

impl fmt::Debug for SshPolicyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshPolicyStore")
            .field("policy", &self.policy)
            .field("unusable", &self.unusable)
            .field("file", &self.held.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

impl SshPolicyStore {
    /// Reads the policy file beside the profile file of `profiles`. It never fails: what
    /// cannot be used is a state, [`PolicyState::Unusable`].
    #[must_use]
    pub fn open(profiles: &ProfileStore) -> Self {
        let path = profiles.path().with_file_name(SSH_POLICY_FILE_NAME);
        let (held, read) = match read(&path) {
            Ok(Some(bytes)) => {
                let read = parse(&bytes);
                (Some(bytes), read)
            }
            Ok(None) if profiles.ssh_policy_file() => (None, Err(Unusable::Missing)),
            Ok(None) => (None, Ok(SshPolicy::default())),
            Err(error) => (None, Err(Unusable::Unreadable(error.kind()))),
        };
        let (policy, unusable) = match read {
            Ok(policy) => (policy, None),
            Err(reason) => {
                log::error!("the SSH policy file cannot be used: {reason}");
                (SshPolicy::default(), Some(reason))
            }
        };
        if policy.confirm_agent_signing_unreadable() {
            log::warn!("confirm_agent_signing is not a boolean; it is read as on");
        }
        Self {
            path,
            policy,
            unusable,
            held,
        }
    }

    /// The policy file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What the file says.
    #[must_use]
    pub fn state(&self) -> PolicyState<'_> {
        match self.unusable {
            Some(reason) => PolicyState::Unusable(reason),
            None if self.held.is_none() => PolicyState::Default,
            None => PolicyState::Loaded(&self.policy),
        }
    }

    /// The policy to show or to change before [`Self::save`].
    ///
    /// # Errors
    ///
    /// The reason when the file cannot be used.
    pub fn policy(&self) -> Result<&SshPolicy, Unusable> {
        match self.unusable {
            Some(reason) => Err(reason),
            None => Ok(&self.policy),
        }
    }

    /// The policy of the connection to profile or gateway `id`.
    ///
    /// # Errors
    ///
    /// [`Refusal`] when the file cannot be used or the choice that applies is unreadable.
    pub fn resolve(&self, id: &ProfileId) -> Result<CryptoPolicy, Refusal> {
        self.policy().map_err(Refusal::File)?.resolve(id)
    }

    /// Writes `policy`: the file, then the marker when the profile file lacks it. The default
    /// policy is no file: the marker is removed first, then the file.
    ///
    /// # Errors
    ///
    /// [`SshPolicyError`]; a file that cannot be used, is read-only or changed outside is left
    /// as it is. When the second write fails, the first one holds, which reads as strict.
    pub fn save(
        &mut self,
        policy: SshPolicy,
        profiles: &mut ProfileStore,
    ) -> Result<(), SshPolicyError> {
        self.save_between(policy, profiles, || Ok(()))
    }

    /// [`Self::save`], with `between` run between its two writes.
    fn save_between(
        &mut self,
        policy: SshPolicy,
        profiles: &mut ProfileStore,
        between: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), SshPolicyError> {
        if let Some(reason) = self.unusable {
            return Err(reason.into());
        }
        self.check_unchanged()?;
        refuse_read_only(&self.path)?;
        if policy == SshPolicy::default() {
            mark(profiles, false)?;
            between()?;
            self.remove_file()?;
            self.policy = policy;
        } else {
            let text = serialise(&policy)?;
            write_atomic(&self.path, &text)?;
            self.held = Some(text.into_bytes());
            self.policy = policy;
            between()?;
            mark(profiles, true)?;
        }
        Ok(())
    }

    /// The explicit way back to the default from any state: a copy of the file is kept beside
    /// it, then the marker is removed, then the file. The copy replaces none.
    ///
    /// # Errors
    ///
    /// [`SshPolicyError`]; nothing is changed when the file is read-only, cannot be read or
    /// cannot be copied.
    pub fn reset(&mut self, profiles: &mut ProfileStore) -> Result<(), SshPolicyError> {
        self.reset_between(profiles, || Ok(()))
    }

    /// [`Self::reset`], with `between` run after the marker and before the removal.
    fn reset_between(
        &mut self,
        profiles: &mut ProfileStore,
        between: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), SshPolicyError> {
        refuse_read_only(&self.path)?;
        let current = read(&self.path)?;
        if let Some(bytes) = &current {
            copy_aside(&self.path, bytes)?;
        }
        // What is removed below is what was copied.
        self.held = current;
        mark(profiles, false)?;
        between()?;
        self.check_unchanged()?;
        self.remove_file()?;
        self.policy = SshPolicy::default();
        self.unusable = None;
        Ok(())
    }

    /// Fails when the file holds something other than what was last read or written. A file
    /// removed since is not a change that writing over would lose.
    fn check_unchanged(&self) -> Result<(), SshPolicyError> {
        match read(&self.path)? {
            Some(now) if self.held.as_ref() != Some(&now) => Err(SshPolicyError::ChangedOutside),
            _ => Ok(()),
        }
    }

    fn remove_file(&mut self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        self.held = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
