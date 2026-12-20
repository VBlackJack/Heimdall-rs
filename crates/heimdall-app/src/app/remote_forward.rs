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

//! The remote forward (`ssh -R`) a profile carries: it lets the far end connect to a port on
//! this computer, so it opens only once the user allowed it, as the C#
//! `ProfileExecutionTrust.RequiresRemoteForwardConfirmation` and
//! `ConnectionService.ResolveRemoteForwardAsync` decide.
//!
//! The approval is the store's ([`heimdall_core::store::ProfileStore::approve_remote_forward`]):
//! a profile from a file, an import or a shared session arrives without one. What decides
//! whether a forward opens is the pair the connection request carries as approved, which
//! the driver compares with the forward the profile asks for; the code here asks the
//! question where a person is present, and everywhere else leaves the forward closed and
//! says so.

use heimdall_core::profile::{Forwards, ProfileId, RdpProfile, SshProfile};
use heimdall_core::store::StoreError;

use super::reconnect::Reopen;
use super::{App, Dialog, Effect, Notice, TabId, TabProfile};
use crate::driver::Purpose;
use crate::text::server_text;

/// A shell asking to open a remote forward the user has not allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteForwardConfirmation {
    /// The profile to open, with its forward.
    pub profile: SshProfile,
    /// Its name, made safe.
    pub name: String,
    /// The port the gateway listens on.
    pub bind: u16,
    /// The port on this computer the connections go to.
    pub local: u16,
}

/// Forwards `forwards` with the remote forward taken out, as the C#
/// `ProfileExecutionTrust.WithoutUnconfirmedRemoteForward`.
fn without_remote(forwards: Forwards) -> Forwards {
    Forwards {
        remote_bind_port: None,
        remote_local_port: None,
        ..forwards
    }
}

impl App {
    /// The remote forward `forwards` of the stored profile `id` asks for, when the user
    /// allowed exactly that one.
    pub(super) fn approved_remote_forward(
        &self,
        id: &ProfileId,
        forwards: Forwards,
    ) -> Option<(u16, u16)> {
        forwards
            .remote()
            .filter(|pair| self.store.remote_forward_approved(id, *pair))
    }

    /// The remote forward the shell `profile` would open on this connection that the user
    /// did not allow, through a gateway or over the server's own connection, as the C# asks
    /// whatever the route. Only for a shell: a profile's files open none.
    pub(super) fn unapproved_remote_forward(
        &self,
        profile: &SshProfile,
        purpose: Purpose,
    ) -> Option<(u16, u16)> {
        if purpose != Purpose::Shell {
            return None;
        }
        let pair = profile.forwards.remote()?;
        (!self.store.remote_forward_approved(&profile.id, pair)).then_some(pair)
    }

    /// Takes out of `profile` the remote forward nobody allowed, for this connection and
    /// the ones the tab makes again; the name to say it was not opened for, when there was
    /// one.
    pub(super) fn without_unapproved_remote_forward(
        &self,
        profile: &mut SshProfile,
        purpose: Purpose,
    ) -> Option<String> {
        self.unapproved_remote_forward(profile, purpose)?;
        profile.forwards = without_remote(profile.forwards);
        Some(server_text(&profile.name))
    }

    /// Asks about the remote forward of `profile` alone, before its shell opens.
    pub(super) fn ask_remote_forward(&mut self, profile: SshProfile, pair: (u16, u16)) {
        self.dialog = Some(Dialog::ConfirmRemoteForward(Box::new(
            RemoteForwardConfirmation {
                name: server_text(&profile.name),
                bind: pair.0,
                local: pair.1,
                profile,
            },
        )));
    }

    /// Records that the user allowed the remote forward `pair` of the stored profile `id`;
    /// whether it was recorded, which it is only while the profile still carries that pair.
    ///
    /// # Errors
    ///
    /// The profile file could not be written.
    pub(super) fn record_remote_forward(
        &mut self,
        id: &ProfileId,
        pair: (u16, u16),
    ) -> Result<bool, StoreError> {
        self.store
            .apply(|store| store.approve_remote_forward(id, pair.0, pair.1))
    }

    /// Records the approval of the forward shown, then opens the shell with it. A profile
    /// edited while the question was open, or not saved at all, is not approved by the
    /// answer: the shell opens without the forward and says so.
    pub(super) fn confirm_remote_forward(
        &mut self,
        confirmation: RemoteForwardConfirmation,
    ) -> Vec<Effect> {
        let RemoteForwardConfirmation {
            profile,
            bind,
            local,
            ..
        } = confirmation;
        if let Err(error) = self.record_remote_forward(&profile.id, (bind, local)) {
            self.dialog = Some(Dialog::save_failed(&error));
            return Vec::new();
        }
        self.open_ssh_now(profile, Purpose::Shell)
    }

    /// Opens the shell without the forward asked about, as the C# answer No does; the next
    /// connection asks again.
    pub(super) fn skip_remote_forward(&mut self) -> Vec<Effect> {
        let Some(Dialog::ConfirmRemoteForward(confirmation)) = self.dialog.take() else {
            return Vec::new();
        };
        self.open_ssh_now(confirmation.profile, Purpose::Shell)
    }

    /// Opens the desktop of `profile` without its remote forward when the user did not
    /// allow it, as the C# never asks for a protocol other than SSH; the name to say it
    /// was not opened for, when there was one.
    pub(super) fn without_unapproved_rdp_forward(
        &self,
        profile: &mut RdpProfile,
    ) -> Option<String> {
        let pair = profile.forwards.remote()?;
        if profile.gateway.is_none() || self.store.remote_forward_approved(&profile.id, pair) {
            return None;
        }
        profile.forwards = without_remote(profile.forwards);
        Some(server_text(&profile.name))
    }

    /// The name of the profile tab `tab_id` would open again, when its auto-reconnect would
    /// have to ask about a remote forward: it never asks, so it stops, as the C# background
    /// connection does. The profile read is the one the tab opens again from.
    pub(super) fn reconnect_needs_remote_forward(&self, tab_id: TabId) -> Option<String> {
        let tab = self.tab(tab_id)?;
        let profile = match &tab.reopen {
            Reopen::Profile(id) => self
                .profiles()
                .iter()
                .find(|found| &found.id == id)?
                .clone(),
            Reopen::Transient(profile, ..) => match &**profile {
                TabProfile::Ssh(profile) => profile.clone(),
                _ => return None,
            },
            _ => return None,
        };
        self.unapproved_remote_forward(&profile, tab.purpose)?;
        Some(server_text(&profile.name))
    }

    /// Stops the auto-reconnect of `tab_id` and says why.
    pub(super) fn stop_for_remote_forward(&mut self, tab_id: TabId, name: String) {
        if let Some(tab) = self.tab_mut(tab_id) {
            tab.retry = None;
        }
        self.tell(Notice::ReconnectNeedsRemoteForward(name));
    }
}
