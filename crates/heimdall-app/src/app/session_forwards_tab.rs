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

//! A shell tab's port forwards, as the C# "Add session port forward": the panel shown on the
//! user's word, a forward added over the session's own connection, each removed on its own,
//! all closed with the session. The forwards the saved profile carries open the same way when
//! the connection arrives, as the C# opens a direct session's `-D`, `-R` and `-L`.

use std::net::{IpAddr, Ipv4Addr};

use heimdall_core::local_forward::LocalForward;
use heimdall_core::profile::SshProfile;
use heimdall_core::ssh_policy::ProfileChange;

use super::ssh_policy;
use super::{App, Dialog, Effect, Notice, TabProfile};
use crate::driver::Purpose;
use crate::ids::TabId;
use crate::session_forward::{
    ForwardEvent, ForwardFailure, ForwardField, ForwardId, ForwardMode, ForwardOrigin,
    ForwardProblem, ForwardSpec, ForwardState, SessionForwardRow,
};

/// The address the SOCKS proxy of a profile listens on, as the C# failure line names it.
const SOCKS_LISTEN_HOST: &str = "127.0.0.1";

/// A forward the profile asks for, ready to open.
struct Planned {
    spec: ForwardSpec,
    bind: IpAddr,
    /// How the failure line names it.
    item: String,
}

/// What the user does with the forwards of a tab, and what a forward reports.
#[derive(Debug, Clone)]
pub enum ForwardMessage {
    /// Shows or hides the tab's forwards panel.
    Toggle(TabId),
    /// The kind of forward to add was chosen.
    Mode {
        /// Tab.
        tab: TabId,
        /// The kind.
        mode: ForwardMode,
    },
    /// A field of the form was typed in.
    Field {
        /// Tab.
        tab: TabId,
        /// Which.
        field: ForwardField,
        /// Its text.
        value: String,
    },
    /// Adds the forward the form asks for.
    Add(TabId),
    /// Closes one forward.
    Remove {
        /// Tab.
        tab: TabId,
        /// Forward.
        id: ForwardId,
    },
    /// Keeps one forward as its profile's own, as the C# "Save as preset / profile" of a
    /// session forward row.
    SaveToProfile {
        /// Tab.
        tab: TabId,
        /// Forward.
        id: ForwardId,
    },
    /// What a forward reports.
    Event {
        /// Tab.
        tab: TabId,
        /// Forward.
        id: ForwardId,
        /// What happened.
        event: ForwardEvent,
    },
}

impl App {
    /// A message about the forwards of a tab.
    pub(super) fn forward_message(&mut self, message: ForwardMessage) -> Vec<Effect> {
        match message {
            ForwardMessage::Toggle(tab) => {
                if let Some(found) = self.tab_mut(tab) {
                    // Opened on a session that is open; closed whatever the session.
                    found.forwards.shown = !found.forwards.shown && found.forwards.available();
                }
                Vec::new()
            }
            ForwardMessage::Mode { tab, mode } => {
                if let Some(found) = self.tab_mut(tab) {
                    found.forwards.form.mode = mode;
                    found.forwards.problem = None;
                }
                Vec::new()
            }
            ForwardMessage::Field { tab, field, value } => {
                if let Some(found) = self.tab_mut(tab) {
                    found.forwards.form.set(field, value);
                    found.forwards.problem = None;
                }
                Vec::new()
            }
            ForwardMessage::Add(tab) => self.add_forward(tab),
            ForwardMessage::Remove { tab, id } => {
                self.close_forward(tab, id);
                self.tell_profile_failures(tab);
                Vec::new()
            }
            ForwardMessage::SaveToProfile { tab, id } => {
                self.save_forward_to_profile(tab, id);
                Vec::new()
            }
            ForwardMessage::Event { tab, id, event } => {
                let opened = matches!(
                    event,
                    ForwardEvent::Listening(_) | ForwardEvent::ServerListening
                );
                let port = self.forward_port(tab, id);
                let from_profile = self
                    .tab(tab)
                    .is_some_and(|found| found.forwards.is_from_profile(id));
                let still_listed = self
                    .tab_mut(tab)
                    .is_some_and(|found| found.forwards.apply(id, event));
                // As the C# `HotForwardStatusAdded`, once the forward holds its port; a
                // forward of the profile opens without a word, as the C# says only failures.
                if let (true, true, false, Some(port)) = (opened, still_listed, from_profile, port)
                {
                    self.tell(Notice::SessionForwardOpened(port));
                }
                self.tell_profile_failures(tab);
                Vec::new()
            }
        }
    }

    /// The port the status line names for forward `id` of `tab`, while it is listed.
    fn forward_port(&self, tab: TabId, id: ForwardId) -> Option<u16> {
        self.tab(tab)?
            .forwards
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.spec.status_port())
    }

    /// Says, once, the forwards of the profile that could not be opened for `tab`, when the
    /// last of the batch has answered: the C# one warning of a connection.
    fn tell_profile_failures(&mut self, tab: TabId) {
        let failures = self
            .tab_mut(tab)
            .and_then(|found| found.forwards.take_profile_failures());
        if let Some(failures) = failures {
            self.tell(Notice::ProfileForwardFailed(failures));
        }
    }

    /// Writes forward `id` of `tab` onto the saved profile the tab was opened from, as the C#
    /// `SaveSessionForwardToProfileAsync`: through the store, as the editor saves. A tab not
    /// opened from a saved profile has nowhere to keep it.
    fn save_forward_to_profile(&mut self, tab: TabId, id: ForwardId) {
        let Some(found) = self.tab(tab) else {
            return;
        };
        let Some(spec) = found
            .forwards
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.spec.clone())
        else {
            return;
        };
        let saved = self.saved_profile_for_forwards(tab);
        let Some(mut profile) = saved else {
            self.tell(Notice::SessionForwardSaveUnavailable);
            return;
        };
        if !keep_forward(&mut profile, &spec) {
            self.tell(Notice::SessionForwardSaveUnavailable);
            return;
        }
        // As the C#: the display name, or the host when it has none.
        let name = if profile.name.trim().is_empty() {
            profile.host.clone()
        } else {
            profile.name.clone()
        };
        let saved = profile.id.clone();
        // A remote forward the user just typed and opened is allowed by them: the next
        // connection does not ask about the pair they saved. A SOCKS forward allows nothing.
        let remote = matches!(spec, ForwardSpec::Remote { .. })
            .then(|| profile.forwards.remote())
            .flatten();
        let stored = self.follow(ProfileChange::Create(&[]), |store, following| {
            ssh_policy::save_ssh(store, following, profile);
            if let Some((bind, local)) = remote {
                store.approve_remote_forward(&saved, bind, local);
            }
        });
        match stored {
            Ok(()) => self.tell(Notice::SessionForwardSaved(name)),
            Err(error) => self.dialog = Some(Dialog::save_failed(&error)),
        }
    }

    /// Closes forward `id` of `tab` and says so, as the C# `HotForwardStatusRemoved`: the
    /// panel's button and the Tunnels page's both come here.
    fn close_forward(&mut self, tab: TabId, id: ForwardId) {
        let port = self.forward_port(tab, id);
        let closed = self
            .tab_mut(tab)
            .is_some_and(|found| found.forwards.remove(id));
        if let (true, Some(port)) = (closed, port) {
            self.tell(Notice::SessionForwardClosed(port));
        }
    }

    /// The saved profile `tab` was opened from, when it can keep a forward: whatever its
    /// route, as the C# keeps a session forward on a direct profile too.
    fn saved_profile_for_forwards(&self, tab: TabId) -> Option<SshProfile> {
        let TabProfile::Ssh(opened) = &self.tab(tab)?.profile else {
            return None;
        };
        self.store
            .ssh_profiles()
            .iter()
            .find(|saved| saved.id == opened.id)
            .cloned()
    }

    /// The live forwards of every open shell tab, in the tabs' order: the rows the Tunnels
    /// page lists beside the tunnels opened by hand. They go with their tab.
    #[must_use]
    pub fn session_forward_rows(&self) -> Vec<SessionForwardRow> {
        self.tabs
            .iter()
            .flat_map(|tab| {
                tab.forwards
                    .entries
                    .iter()
                    .filter(|entry| entry.state != ForwardState::Opening)
                    .map(|entry| SessionForwardRow {
                        tab: tab.id,
                        title: tab.display_title().to_owned(),
                        id: entry.id,
                        spec: entry.spec.clone(),
                        label: entry.label.clone(),
                        // One the profile opened is already its own.
                        savable: entry.origin == ForwardOrigin::User
                            && entry.spec.keeps_in_profile()
                            && self.saved_profile_for_forwards(tab.id).is_some(),
                    })
            })
            .collect()
    }

    /// Adds the forward the form of `tab` asks for, or says what refuses it.
    fn add_forward(&mut self, tab: TabId) -> Vec<Effect> {
        let Some(found) = self.tab_mut(tab) else {
            return Vec::new();
        };
        match found.forwards.add() {
            Ok((id, start)) => vec![Effect::OpenSessionForward {
                tab,
                id,
                start: Box::new(start),
            }],
            Err(problem) => {
                if problem == ForwardProblem::NotConnected {
                    // Nothing to add to: the entries of a session gone go with it.
                    found.forwards.clear();
                }
                found.forwards.problem = Some(ForwardFailure::Form(problem));
                Vec::new()
            }
        }
    }

    /// An SSH shell's connection: the forwards the session before had are closed with it, and
    /// new ones go over this one, the profile's own opened again, as the C# opens them for each
    /// session.
    pub(super) fn forwards_connection(
        &mut self,
        tab: TabId,
        connection: heimdall_ssh::WeakConnection,
    ) -> Vec<Effect> {
        let Some(found) = self.tab_mut(tab) else {
            return Vec::new();
        };
        found.forwards.clear();
        found.forwards.connection = Some(connection);
        let mut effects = Vec::new();
        for planned in self.profile_forward_plan(tab) {
            let Some(found) = self.tab_mut(tab) else {
                break;
            };
            match found
                .forwards
                .seed(planned.spec, planned.bind, planned.item)
            {
                Ok((id, start)) => effects.push(Effect::OpenSessionForward {
                    tab,
                    id,
                    start: Box::new(start),
                }),
                Err(problem) => {
                    log::warn!("a forward of the profile was not opened: {problem:?}");
                    break;
                }
            }
        }
        effects
    }

    /// The forwards the profile of shell `tab` opens over the server's own connection, in the
    /// C# order (`-D`, `-R`, then each `-L`): the `-L` rules on every route, the `-D` and `-R`
    /// only without a gateway, as through one the connection's own forwards open them at the
    /// gateway; the `-R` only when the user allowed that pair. Nothing for a tab that is not a
    /// shell of an SSH profile (its files open none).
    fn profile_forward_plan(&self, tab: TabId) -> Vec<Planned> {
        let Some(found) = self.tab(tab) else {
            return Vec::new();
        };
        let TabProfile::Ssh(profile) = &found.profile else {
            return Vec::new();
        };
        if found.purpose != Purpose::Shell || profile.sftp {
            return Vec::new();
        }
        let mut plan = Vec::new();
        if profile.gateway.is_none() {
            if let Some(port) = profile.forwards.socks_port {
                plan.push(Planned {
                    spec: ForwardSpec::Socks { local_port: port },
                    bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    item: format!("-D {SOCKS_LISTEN_HOST}:{port}"),
                });
            }
            if let Some((remote, local)) =
                self.approved_remote_forward(&profile.id, profile.forwards)
            {
                plan.push(Planned {
                    spec: ForwardSpec::Remote {
                        remote_port: remote,
                        local_port: local,
                    },
                    bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    item: format!("-R {remote}->{local}"),
                });
            }
        }
        for rule in &profile.local_forwards {
            // A rule this build cannot read is skipped when a session would open it, as the C#
            // does; only its kind is logged, never the text.
            match LocalForward::parse(rule) {
                Ok(forward) => plan.push(Planned {
                    bind: forward.bind.address(),
                    item: format!("-L {}", forward.canonical()),
                    spec: ForwardSpec::Local {
                        local_port: forward.local_port,
                        remote_host: forward.remote_host,
                        remote_port: forward.remote_port,
                    },
                }),
                Err(kind) => {
                    log::warn!("a local forward rule of the profile was skipped: {kind:?}");
                }
            }
        }
        plan
    }
}

/// Sets `spec` on `profile` as the C# `ApplyTunnelToServerProfile`: `-D` sets the SOCKS port,
/// `-R` the port the server listens on and the one it comes to, `-L` appends its rule to the
/// list of local forwards unless it is there already (compared without case, as written or
/// read); nothing else of the profile changes, execution-trust fields included. `false` for a
/// forward the profile has no field for, which no kind is.
fn keep_forward(profile: &mut SshProfile, spec: &ForwardSpec) -> bool {
    match spec {
        ForwardSpec::Socks { local_port } => {
            profile.forwards.socks_port = Some(*local_port);
            true
        }
        ForwardSpec::Remote {
            remote_port,
            local_port,
        } => {
            profile.forwards.remote_bind_port = Some(*remote_port);
            profile.forwards.remote_local_port = Some(*local_port);
            true
        }
        ForwardSpec::Local {
            local_port,
            remote_host,
            remote_port,
        } => {
            // A forward the user adds by hand listens on 127.0.0.1.
            let rule = LocalForward {
                bind: heimdall_core::local_forward::LoopbackBind::V4,
                local_port: *local_port,
                remote_host: remote_host.clone(),
                remote_port: *remote_port,
            }
            .canonical();
            let present = profile.local_forwards.iter().any(|existing| {
                existing.trim().eq_ignore_ascii_case(&rule)
                    || LocalForward::parse(existing)
                        .is_ok_and(|parsed| parsed.canonical().eq_ignore_ascii_case(&rule))
            });
            if !present {
                profile.local_forwards.push(rule);
            }
            true
        }
    }
}
