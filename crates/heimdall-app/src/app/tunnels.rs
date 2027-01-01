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

//! Tunnels the user opens by hand, as the C# tunnels panel: the "New tunnel" dialog, the
//! attempt, the open tunnels, and their closing.
//!
//! As in the C#, the dialog closes on "Open tunnel" and nothing is asked on the way: a
//! gateway's question is answered only from what is saved for that gateway, under the rules
//! a tab follows (the endpoint it was saved for, once an attempt), and anything else is
//! declined. Only a gateway's unknown host key is put to the user, in its own dialog; the
//! same dialog asks about the key of a server `PuTTY` is to open. A launch of `PuTTY` through
//! a gateway answers its route's questions the same way.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use heimdall_core::profile::{ProfileId, RdpProfile, SshGateway, SshProfile};
use heimdall_core::tunnel_preset::TunnelPreset;
use heimdall_ssh::known_hosts_import::{self, OtherAlgorithm, Trusting};
use heimdall_ssh::{HostKeySource, KnownHosts, PublicKey};
use tokio_util::sync::CancellationToken;

use super::{App, Dialog, Effect, Notice};
use crate::error::UiError;
use crate::event::{Answer, ConnectionEvent, QuestionKind};
use crate::ids::QuestionId;
use crate::session_forward::ForwardMode;
use crate::tunnel::{
    ConnectionCount, RECONNECT_MAX_ATTEMPTS, Reconnect, ReconnectStop, Tunnel, TunnelBadge,
    TunnelEvent, TunnelField, TunnelForm, TunnelId, TunnelSpec, reconnect_delay,
    reconnect_retryable,
};
use crate::tunnel_driver::TunnelRequest;

/// What the user does with tunnels, and what their attempts report.
#[derive(Debug, Clone)]
pub enum TunnelMessage {
    /// Opens the "New tunnel" dialog.
    New,
    /// A field of the dialog was typed in.
    Field {
        /// Which.
        field: TunnelField,
        /// Its text.
        value: String,
    },
    /// A gateway was chosen in the dialog.
    Gateway(ProfileId),
    /// A kind of tunnel was chosen in the dialog.
    Mode(ForwardMode),
    /// The dialog's "Reconnect automatically" box was set.
    AutoReconnect(bool),
    /// The dialog's "Save as favorite preset" box was set.
    SavePreset(bool),
    /// Opens the tunnel of a saved preset.
    StartPreset(ProfileId),
    /// Deletes a saved preset, without asking, as the C#.
    DeletePreset(ProfileId),
    /// The wait before reconnect attempt `attempt` of tunnel `id` is over.
    RetryDue {
        /// Tunnel.
        id: TunnelId,
        /// The attempt that comes.
        attempt: u32,
    },
    /// What a tunnel's attempt, then the tunnel, report.
    Event {
        /// Tunnel.
        id: TunnelId,
        /// What happened.
        event: TunnelEvent,
    },
    /// Closes a tunnel.
    Close(TunnelId),
    /// Selects a tunnel's row on the Tunnels page, as a click on a row of the C# grid.
    Select(TunnelId),
    /// Closes the tunnel selected on the Tunnels page, as the C# "Close Selected".
    CloseSelected,
    /// Closes every tunnel.
    CloseAll,
    /// Opens an interrupted tunnel again, as it was asked for.
    Reopen(TunnelId),
    /// Copies a tunnel's local port.
    CopyPort(TunnelId),
    /// Opens or closes the tunnels panel.
    TogglePanel,
    /// Trusts the gateway's key asked about for this run only, never recorded, as a tab's
    /// "Trust this session".
    TrustKeyOnce,
    /// Copies the fingerprint of the gateway's key asked about.
    CopyKeyFingerprint,
}

/// A tunnel being opened, or open: what it was asked for, and how to stop it.
#[derive(Debug)]
pub(super) struct TunnelRun {
    id: TunnelId,
    spec: TunnelSpec,
    cancel: CancellationToken,
    /// The gateways whose saved password this attempt gave.
    answered: Vec<ProfileId>,
}

/// A key the user was asked about, kept to learn it on Accept.
#[derive(Debug, Clone)]
pub(super) struct PendingTunnelKey {
    then: KeyFor,
    host: String,
    port: u16,
    key: Arc<PublicKey>,
    /// Why no host certificate of the server was trusted, as the question said it.
    certificate: Option<heimdall_ssh::HostCertificateProblem>,
}

/// What a key asked about lets go on once trusted.
#[derive(Debug, Clone)]
enum KeyFor {
    /// A tunnel, through the gateway that presented it.
    Tunnel(TunnelSpec),
    /// An SSH profile, opened in `PuTTY`.
    Putty(Box<SshProfile>),
    /// An RDP profile, its options the session's, opened in Remote Desktop Connection
    /// through the gateway that presented it.
    Mstsc(Box<RdpProfile>),
}

impl PendingTunnelKey {
    /// The key `host:port` presented when `profile` was to open in `PuTTY`.
    pub(super) fn for_putty(
        profile: SshProfile,
        host: String,
        port: u16,
        key: Arc<PublicKey>,
        certificate: Option<heimdall_ssh::HostCertificateProblem>,
    ) -> Self {
        Self {
            then: KeyFor::Putty(Box::new(profile)),
            host,
            port,
            key,
            certificate,
        }
    }

    /// The key the gateway `host:port` presented when `profile` was to open in Remote
    /// Desktop Connection through it.
    pub(super) fn for_mstsc(
        profile: RdpProfile,
        host: String,
        port: u16,
        key: Arc<PublicKey>,
        certificate: Option<heimdall_ssh::HostCertificateProblem>,
    ) -> Self {
        Self {
            then: KeyFor::Mstsc(Box::new(profile)),
            host,
            port,
            key,
            certificate,
        }
    }
}

impl App {
    /// The open sessions that go through gateways, in the tabs' order: the rows the C#
    /// tunnels panel shows for the forwards it opens for them.
    #[must_use]
    pub fn session_routes(&self) -> Vec<crate::tunnel::SessionRoute> {
        self.tabs
            .iter()
            .filter_map(|tab| {
                let route = self.tab_route(tab);
                let (host, port) = tab.profile.endpoint()?;
                (!route.is_empty()).then(|| crate::tunnel::SessionRoute {
                    tab: tab.id,
                    title: tab.display_title().to_owned(),
                    route,
                    remote: (host.to_owned(), port),
                    interrupted: route_interrupted(tab),
                    started: tab.opened,
                })
            })
            .collect()
    }

    /// The health of the gateways `tab` goes through, as the C# `TunnelBadgeStateResolver`
    /// says it for the tab's badge: hidden when it goes straight, unhealthy once its session
    /// failed, ended or waits to open again.
    #[must_use]
    pub fn tunnel_badge(&self, tab: &super::Tab) -> TunnelBadge {
        if self.tab_route(tab).is_empty() {
            TunnelBadge::Hidden
        } else if route_interrupted(tab) {
            TunnelBadge::Unhealthy
        } else {
            TunnelBadge::Healthy
        }
    }

    /// Opens or closes the tunnels panel, as the C# `TogglePanel`: the choice is the tab
    /// shown's, and its saved profile keeps it for the next time it is opened.
    fn toggle_tunnels_panel(&mut self) {
        let open = !self.tunnels_panel();
        // The tab of the strip shown keeps it, whichever of its panes has the keyboard.
        let Some(index) = self
            .shown_tab()
            .map(|tab| tab.id)
            .and_then(|id| self.tabs.iter().position(|tab| tab.id == id))
        else {
            self.tunnels_panel = open;
            return;
        };
        self.tabs[index].tunnels_panel = Some(open);
        let Some(id) = self.tabs[index].saved_profile().cloned() else {
            return;
        };
        let saved = self.store.apply(|store| {
            let metadata = heimdall_core::metadata::ProfileMetadata {
                tunnels_expanded: Some(open),
                ..store.metadata(&id).cloned().unwrap_or_default()
            };
            store.set_metadata(&id, metadata)
        });
        // As the C#: the tab keeps the choice, the next opening falls back to the default.
        if let Err(error) = saved {
            log::warn!("the tunnels panel's state was not kept: {error}");
        }
    }

    /// Applies a tunnel message.
    pub(super) fn tunnel_message(&mut self, message: TunnelMessage) -> Vec<Effect> {
        match message {
            TunnelMessage::New => {
                let first = self
                    .store
                    .gateways()
                    .first()
                    .map(|gateway| gateway.id.clone());
                self.dialog = Some(Dialog::NewTunnel(TunnelForm::new(first)));
                Vec::new()
            }
            TunnelMessage::Field { field, value } => {
                if let Some(Dialog::NewTunnel(form)) = &mut self.dialog {
                    form.set(field, value);
                }
                Vec::new()
            }
            TunnelMessage::Gateway(id) => {
                if let Some(Dialog::NewTunnel(form)) = &mut self.dialog {
                    form.gateway = Some(id);
                }
                Vec::new()
            }
            TunnelMessage::Mode(mode) => {
                if let Some(Dialog::NewTunnel(form)) = &mut self.dialog {
                    form.mode = mode;
                }
                Vec::new()
            }
            TunnelMessage::AutoReconnect(on) => {
                if let Some(Dialog::NewTunnel(form)) = &mut self.dialog {
                    form.auto_reconnect = on;
                }
                Vec::new()
            }
            preset @ (TunnelMessage::SavePreset(_)
            | TunnelMessage::StartPreset(_)
            | TunnelMessage::DeletePreset(_)) => self.tunnel_preset_message(preset),
            TunnelMessage::RetryDue { id, attempt } => self.tunnel_retry_due(id, attempt),
            TunnelMessage::Event { id, event } => self.tunnel_event(id, event),
            TunnelMessage::Close(id) => {
                if let Some(port) = self.close_tunnel(id) {
                    self.tell(Notice::TunnelClosed { port, error: None });
                }
                Vec::new()
            }
            TunnelMessage::Select(id) => {
                if self.tunnel(id).is_some() {
                    self.selected_tunnel = Some(id);
                }
                Vec::new()
            }
            TunnelMessage::CloseSelected => match self.selected_tunnel() {
                Some(id) => self.tunnel_message(TunnelMessage::Close(id)),
                None => Vec::new(),
            },
            TunnelMessage::Reopen(id) => self.reopen_tunnel(id),
            TunnelMessage::CloseAll => {
                self.close_all_tunnels();
                Vec::new()
            }
            TunnelMessage::TogglePanel => {
                self.toggle_tunnels_panel();
                Vec::new()
            }
            TunnelMessage::TrustKeyOnce => {
                if !matches!(self.dialog, Some(Dialog::TunnelHostKey { .. })) {
                    return Vec::new();
                }
                self.dialog = None;
                self.tunnel_host_key_decision(super::KeyTrust::Once)
            }
            TunnelMessage::CopyKeyFingerprint => {
                let Some(Dialog::TunnelHostKey {
                    host,
                    port,
                    fingerprint,
                    ..
                }) = &self.dialog
                else {
                    return Vec::new();
                };
                let fingerprint = fingerprint.clone();
                self.tell(Notice::FingerprintCopied(
                    heimdall_core::profile::display_address(host, *port),
                ));
                vec![Effect::WriteClipboard(fingerprint)]
            }
            TunnelMessage::CopyPort(id) => {
                let Some(port) = self.tunnel(id).map(|tunnel| tunnel.local.port()) else {
                    return Vec::new();
                };
                self.tell(Notice::PortCopied(port));
                vec![Effect::WriteClipboard(port.to_string())]
            }
        }
    }

    /// Opens interrupted tunnel `id` again, as it was asked for, its row replaced by the new
    /// attempt's; not one that is opening again by itself.
    fn reopen_tunnel(&mut self, id: TunnelId) -> Vec<Effect> {
        let Some(index) = self
            .tunnels
            .iter()
            .position(|tunnel| tunnel.id == id && tunnel.interrupted && tunnel.reconnect.is_none())
        else {
            return Vec::new();
        };
        let spec = self.tunnels.remove(index).spec;
        self.open_tunnel(spec)
    }

    /// Closes every tunnel, the interrupted ones and those waiting to reconnect too: their
    /// rows go.
    fn close_all_tunnels(&mut self) {
        let ids: Vec<TunnelId> = self
            .tunnel_runs
            .iter()
            .map(|run| run.id)
            .chain(self.tunnels.iter().map(|tunnel| tunnel.id))
            .collect();
        for id in ids {
            self.close_tunnel(id);
        }
        self.tell(Notice::AllTunnelsClosed);
    }

    /// The open tunnel `id`.
    #[must_use]
    pub fn tunnel(&self, id: TunnelId) -> Option<&Tunnel> {
        self.tunnels.iter().find(|tunnel| tunnel.id == id)
    }

    /// The tunnel selected on the Tunnels page, while it is listed.
    #[must_use]
    pub fn selected_tunnel(&self) -> Option<TunnelId> {
        self.selected_tunnel.filter(|id| self.tunnel(*id).is_some())
    }

    /// How many tunnels listen: the interrupted ones are not counted.
    #[must_use]
    pub fn live_tunnels(&self) -> usize {
        self.tunnels
            .iter()
            .filter(|tunnel| !tunnel.interrupted)
            .count()
    }

    /// What stops the "New tunnel" dialog's tunnel from being opened, if it is open and
    /// anything does.
    #[must_use]
    pub fn tunnel_problem(&self) -> Option<crate::tunnel::TunnelProblem> {
        let Some(Dialog::NewTunnel(form)) = &self.dialog else {
            return None;
        };
        self.checked_spec(form).err()
    }

    /// The tunnel `form` asks for, checked against the ports the tunnels hold.
    fn checked_spec(&self, form: &TunnelForm) -> Result<TunnelSpec, crate::tunnel::TunnelProblem> {
        let remote_taken: Vec<u16> = self
            .held_tunnel_specs()
            .filter(|spec| {
                spec.mode() == ForwardMode::Remote && Some(&spec.gateway) == form.gateway.as_ref()
            })
            .map(|spec| spec.remote_port)
            .collect();
        form.spec_among(&self.tunnel_ports(), &remote_taken)
    }

    /// The tunnels being opened, open, or waiting to open again.
    fn held_tunnel_specs(&self) -> impl Iterator<Item = &TunnelSpec> {
        let waiting = self
            .tunnels
            .iter()
            .filter(|tunnel| tunnel.reconnect.is_some())
            .map(|tunnel| &tunnel.spec);
        self.tunnel_runs.iter().map(|run| &run.spec).chain(waiting)
    }

    /// The local ports of the tunnels open or being opened: a new one may take none of them.
    /// A web console's tunnel, on a port the system picks, holds the one it listens on. A
    /// `-R` tunnel listens on the gateway alone: it holds none here.
    #[must_use]
    pub fn tunnel_ports(&self) -> Vec<u16> {
        // A tunnel waiting to open again keeps its port: a new one may not take it meanwhile.
        let waiting = self
            .tunnels
            .iter()
            .filter(|tunnel| {
                tunnel.reconnect.is_some() && tunnel.spec.mode() != ForwardMode::Remote
            })
            .map(|tunnel| tunnel.local.port());
        self.tunnel_runs
            .iter()
            .filter(|run| run.spec.mode() != ForwardMode::Remote)
            .map(|run| {
                self.tunnel(run.id)
                    .map_or(run.spec.local_port, |tunnel| tunnel.local.port())
            })
            .chain(waiting)
            .filter(|port| *port != crate::tunnel::SYSTEM_PICKED_PORT)
            .collect()
    }

    /// The open tunnel of the console `wanted` asks for, if one listens.
    pub(super) fn web_tunnel(&self, wanted: &TunnelSpec) -> Option<&Tunnel> {
        self.tunnels
            .iter()
            .find(|tunnel| !tunnel.interrupted && serves_same_console(&tunnel.spec, wanted))
    }

    /// Whether the tunnel of the console `wanted` asks for is being opened, or waits on its
    /// gateway's key being trusted.
    pub(super) fn web_tunnel_opening(&self, wanted: &TunnelSpec) -> bool {
        let opening = self
            .tunnel_runs
            .iter()
            .any(|run| self.tunnel(run.id).is_none() && serves_same_console(&run.spec, wanted));
        let asking = self.pending_tunnel_key.as_ref().is_some_and(|pending| {
            matches!(&pending.then, KeyFor::Tunnel(spec) if serves_same_console(spec, wanted))
        });
        opening || asking
    }

    /// Confirms the tunnel dialog open: "Open tunnel", or trusting the gateway's key.
    pub(super) fn confirm_tunnel_dialog(&mut self) -> Vec<Effect> {
        let Some(Dialog::NewTunnel(form)) = self.dialog.take() else {
            return self.tunnel_host_key_decision(super::KeyTrust::Always);
        };
        // The dialog closes and the attempt starts, when the form holds.
        if let Ok(spec) = self.checked_spec(&form) {
            if form.save_preset {
                self.save_tunnel_preset(&spec);
            }
            return self.open_tunnel(spec);
        }
        // Not openable: the dialog stays, saying why.
        self.dialog = Some(Dialog::NewTunnel(form));
        Vec::new()
    }

    /// What concerns the saved presets.
    fn tunnel_preset_message(&mut self, message: TunnelMessage) -> Vec<Effect> {
        match message {
            TunnelMessage::SavePreset(on) => {
                if let Some(Dialog::NewTunnel(form)) = &mut self.dialog {
                    form.save_preset = on;
                }
            }
            TunnelMessage::StartPreset(id) => return self.start_tunnel_preset(&id),
            TunnelMessage::DeletePreset(id) => self.delete_tunnel_preset(&id),
            _ => {}
        }
        Vec::new()
    }

    /// Keeps the tunnel `spec` asks for, to be opened again in one click.
    fn save_tunnel_preset(&mut self, spec: &TunnelSpec) {
        let preset = spec.preset(self.fresh_id());
        if let Err(error) = self
            .store
            .apply(|store| store.merge_tunnel_presets([preset]))
        {
            self.dialog = Some(Dialog::save_failed(&error));
        }
    }

    /// Opens the tunnel of the saved preset `id`, its gateway, ports and address checked as
    /// typed ones are; what stops it is said.
    fn start_tunnel_preset(&mut self, id: &ProfileId) -> Vec<Effect> {
        let Some(preset) = self
            .store
            .tunnel_presets()
            .iter()
            .find(|preset| preset.id == *id)
        else {
            return Vec::new();
        };
        let Some(gateway) = self.store.gateway_named(&preset.gateway) else {
            self.tell(Notice::TunnelPresetRefused(
                crate::tunnel::TunnelProblem::Gateway,
            ));
            return Vec::new();
        };
        let form = TunnelForm::of_preset(preset, gateway.id.clone());
        match self.checked_spec(&form) {
            Ok(spec) => self.open_tunnel(spec),
            Err(problem) => {
                self.tell(Notice::TunnelPresetRefused(problem));
                Vec::new()
            }
        }
    }

    fn delete_tunnel_preset(&mut self, id: &ProfileId) {
        if let Err(error) = self.store.apply(|store| store.remove_tunnel_preset(id)) {
            self.dialog = Some(Dialog::save_failed(&error));
        }
    }

    /// The saved tunnel presets, in the order saved.
    #[must_use]
    pub fn tunnel_presets(&self) -> &[TunnelPreset] {
        self.store.tunnel_presets()
    }

    /// The saved gateway `preset` goes through, while there is one.
    #[must_use]
    pub fn preset_gateway(&self, preset: &TunnelPreset) -> Option<&SshGateway> {
        self.store.gateway_named(&preset.gateway)
    }

    /// How many tunnel presets go through the gateway `id`.
    #[must_use]
    pub fn presets_using_gateway(&self, id: &ProfileId) -> usize {
        self.store.presets_using_gateway(id)
    }

    /// Starts the attempt of a tunnel `spec` asks for.
    pub(super) fn open_tunnel(&mut self, spec: TunnelSpec) -> Vec<Effect> {
        self.start_tunnel(None, spec).unwrap_or_default()
    }

    /// Starts the attempt of a tunnel `spec` asks for, under `again` when it is the one of a
    /// row that stays (an automatic reconnection), else under a new identifier. `None` when
    /// it cannot start, the user told why.
    fn start_tunnel(&mut self, again: Option<TunnelId>, spec: TunnelSpec) -> Option<Vec<Effect>> {
        let route = match self.store.route(Some(&spec.gateway)) {
            Ok(route) => route,
            Err(error) => {
                self.tell(Notice::TunnelFailed(UiError::Route(error)));
                return None;
            }
        };
        let mut hops: Vec<_> = route
            .iter()
            .map(heimdall_core::profile::SshGateway::as_hop)
            .collect();
        let Some(gateway) = hops.pop() else {
            self.tell(Notice::TunnelFailed(UiError::Cancelled));
            return None;
        };
        let id = again.unwrap_or_else(|| {
            let id = self.next_tunnel;
            self.next_tunnel = id.next();
            id
        });
        let cancel = CancellationToken::new();
        let request = TunnelRequest {
            before: hops,
            gateway,
            mode: spec.mode(),
            remote_host: spec.remote_host.clone(),
            remote_port: spec.remote_port,
            local_port: spec.local_port,
            bind: spec
                .browse
                .as_ref()
                .map_or(std::net::Ipv4Addr::LOCALHOST, |browse| browse.loopback),
            ssh: self.ssh_options_for(None, Some(&spec.gateway)),
            cancel: cancel.clone(),
        };
        self.tunnel_runs.push(TunnelRun {
            id,
            spec,
            cancel,
            answered: Vec::new(),
        });
        Some(vec![Effect::OpenTunnel {
            id,
            request: Box::new(request),
        }])
    }

    /// Waits for reconnect attempt `attempt` of tunnel `id`, after the backoff the C#
    /// `TunnelReconnectPolicy` gives it.
    fn schedule_reconnect(&mut self, id: TunnelId, attempt: u32) -> Vec<Effect> {
        let Some(tunnel) = self.tunnels.iter_mut().find(|tunnel| tunnel.id == id) else {
            return Vec::new();
        };
        let deadline = Instant::now() + reconnect_delay(attempt);
        // The setting is read at the first attempt of a drop: a change made while the
        // series runs is for the next one.
        let max = match tunnel.reconnect {
            Some(reconnect) if attempt > 1 => reconnect.max,
            _ => self.settings.tunnel_reconnect_attempts,
        };
        tunnel.reconnect = Some(Reconnect {
            attempt,
            max,
            due: Some(deadline),
        });
        vec![Effect::TunnelRetryAt {
            id,
            attempt,
            deadline,
        }]
    }

    /// The wait before attempt `attempt` of tunnel `id` is over: the attempt starts, unless
    /// the tunnel was closed, opened by hand again or its reconnection stopped meanwhile, the
    /// wait then being one nobody wants.
    fn tunnel_retry_due(&mut self, id: TunnelId, attempt: u32) -> Vec<Effect> {
        let Some(tunnel) = self.tunnels.iter_mut().find(|tunnel| tunnel.id == id) else {
            return Vec::new();
        };
        match &mut tunnel.reconnect {
            Some(reconnect) if reconnect.attempt == attempt && reconnect.due.is_some() => {
                reconnect.due = None;
            }
            _ => return Vec::new(),
        }
        let spec = tunnel.spec.clone();
        if let Some(effects) = self.start_tunnel(Some(id), spec) {
            return effects;
        }
        if let Some(tunnel) = self.tunnels.iter_mut().find(|tunnel| tunnel.id == id) {
            tunnel.reconnect = None;
        }
        Vec::new()
    }

    /// Reconnect attempt of tunnel `id` failed, for `error` when the way there said why: the
    /// next attempt is waited for, unless this was the last or the cause is one that retrying
    /// cannot mend (a host key, a sign-in, a refusal), as the C# stops on those. The row stays,
    /// interrupted, to be opened again by hand or closed.
    fn reconnect_failed(&mut self, id: TunnelId, error: UiError) -> Vec<Effect> {
        let Some(reconnect) = self
            .tunnels
            .iter()
            .find(|tunnel| tunnel.id == id)
            .and_then(|tunnel| tunnel.reconnect)
        else {
            return Vec::new();
        };
        if !reconnect_retryable(&error) {
            return self.stop_reconnect(id, ReconnectStop::Failed(error));
        }
        if reconnect.attempt >= reconnect.max {
            let reason = if reconnect.max == RECONNECT_MAX_ATTEMPTS {
                ReconnectStop::Exhausted
            } else {
                ReconnectStop::ExhaustedAfter(reconnect.max)
            };
            return self.stop_reconnect(id, reason);
        }
        self.schedule_reconnect(id, reconnect.attempt + 1)
    }

    /// Ends the automatic reconnection of tunnel `id` for `reason`, the user told: its row
    /// stays, interrupted, to be opened again by hand or closed.
    fn stop_reconnect(&mut self, id: TunnelId, reason: ReconnectStop) -> Vec<Effect> {
        let Some(tunnel) = self.tunnels.iter_mut().find(|tunnel| tunnel.id == id) else {
            return Vec::new();
        };
        tunnel.reconnect = None;
        let port = tunnel.spec.known_port(tunnel.local.port());
        self.tell(Notice::TunnelReconnectStopped { port, reason });
        Vec::new()
    }

    /// Applies what tunnel `id` reports.
    fn tunnel_event(&mut self, id: TunnelId, event: TunnelEvent) -> Vec<Effect> {
        if !self.tunnel_runs.iter().any(|run| run.id == id) {
            // Closed meanwhile: a question still waiting is declined.
            if let TunnelEvent::Route(ConnectionEvent::Question { question, .. }) = event {
                return vec![decline(question)];
            }
            return Vec::new();
        }
        match event {
            TunnelEvent::Route(ConnectionEvent::Question { question, kind }) => {
                let answer = self.tunnel_saved_answer(id, &kind);
                let needs_user = answer.is_none() && self.tunnels.iter().any(|row| row.id == id);
                let mut effects = vec![Effect::Answer { question, answer }];
                // Nobody is there to answer while a tunnel opens again by itself: the
                // reconnection stops, as the C# `StopReconnectNeedsUser`, the user to ask for
                // it again by hand.
                if needs_user {
                    if let Some(run) = self.take_run(id) {
                        run.cancel.cancel();
                    }
                    effects.extend(self.stop_reconnect(id, ReconnectStop::NeedsSignIn));
                }
                effects
            }
            TunnelEvent::Route(ConnectionEvent::UnknownHostKey {
                host,
                port,
                fingerprint,
                key,
                certificate,
            }) => {
                let Some(run) = self.take_run(id) else {
                    return Vec::new();
                };
                // Nobody is there to ask while a tunnel opens again by itself: the key stays
                // untrusted and the reconnection stops, as the C# `StopReconnectOnHostKey`.
                if self.tunnels.iter().any(|tunnel| tunnel.id == id) {
                    run.cancel.cancel();
                    return self.stop_reconnect(id, ReconnectStop::HostKey);
                }
                // Never queued behind another dialog, never accepted unseen.
                if self.dialog.is_some() {
                    self.tell(Notice::TunnelFailed(UiError::Cancelled));
                    return Vec::new();
                }
                self.dialog = Some(Dialog::TunnelHostKey {
                    host: host.clone(),
                    port,
                    fingerprint,
                    algorithm: key.algorithm().to_string(),
                    certificate,
                });
                self.pending_tunnel_key = Some(PendingTunnelKey {
                    then: KeyFor::Tunnel(run.spec),
                    host,
                    port,
                    key,
                    certificate,
                });
                Vec::new()
            }
            TunnelEvent::Route(ConnectionEvent::Failed(error)) => {
                if let Some(run) = self.take_run(id) {
                    // A saved password given on the way may be what the gateway refused.
                    self.refuse_saved(run.answered);
                }
                // A tunnel opening again by itself keeps its row, and says nothing of each
                // attempt that fails: the row counts them.
                if self.tunnels.iter().any(|tunnel| tunnel.id == id) {
                    return self.reconnect_failed(id, error);
                }
                self.tell(Notice::TunnelFailed(error));
                Vec::new()
            }
            TunnelEvent::Route(_) => Vec::new(),
            TunnelEvent::Opened(local) => self.tunnel_listening(id, local),
            TunnelEvent::Counting(live) => {
                if let Some(tunnel) = self.tunnels.iter_mut().find(|tunnel| tunnel.id == id) {
                    tunnel.connections.follow(live);
                }
                Vec::new()
            }
            TunnelEvent::Certificates(notes) => {
                self.tell(Notice::CertificateNotes(notes));
                Vec::new()
            }
            TunnelEvent::Closed => self.tunnel_dropped(id),
        }
    }

    /// Tunnel `id` listens at `local`: a new row, or the one of a tunnel that opened again.
    fn tunnel_listening(&mut self, id: TunnelId, local: SocketAddr) -> Vec<Effect> {
        let Some(run) = self.tunnel_runs.iter().find(|run| run.id == id) else {
            return Vec::new();
        };
        // Back after a drop: the row is the same, its attempts counted afresh at the
        // next one, as the C# `ApplyReconnectSuccess`.
        if let Some(tunnel) = self.tunnels.iter_mut().find(|tunnel| tunnel.id == id) {
            tunnel.local = local;
            tunnel.started = SystemTime::now();
            tunnel.interrupted = false;
            tunnel.reconnect = None;
            let port = tunnel.spec.known_port(local.port());
            self.tell(Notice::TunnelReconnected(port));
            return Vec::new();
        }
        let gateway_name = self
            .store
            .gateways()
            .iter()
            .find(|gateway| gateway.id == run.spec.gateway)
            .map_or_else(
                || run.spec.gateway.to_string(),
                |gateway| gateway.name.clone(),
            );
        let tunnel = Tunnel {
            id,
            spec: run.spec.clone(),
            gateway_name,
            local,
            started: SystemTime::now(),
            interrupted: false,
            reconnect: None,
            connections: ConnectionCount::default(),
        };
        self.tell(match tunnel.spec.mode() {
            ForwardMode::Local => Notice::TunnelOpened {
                port: local.port(),
                host: tunnel.spec.remote_host.clone(),
                remote_port: tunnel.spec.remote_port,
            },
            ForwardMode::Socks => Notice::TunnelProxyOpened(local.port()),
            ForwardMode::Remote => Notice::TunnelRemoteOpened {
                remote: tunnel.spec.remote_port,
                local: local.port(),
            },
        });
        let browse = tunnel.spec.browse.clone();
        self.tunnels.push(tunnel);
        // A web console's tunnel: the browser is pointed at it now that it listens.
        match browse {
            Some(browse) => self.browse_tunnel(&browse, local),
            None => Vec::new(),
        }
    }

    /// Tunnel `id` lost its gateway connection.
    fn tunnel_dropped(&mut self, id: TunnelId) -> Vec<Effect> {
        // Kept and said interrupted, as the C# row: which one went stays in sight,
        // to be opened again or closed.
        let Some(run) = self.take_run(id) else {
            return Vec::new();
        };
        run.cancel.cancel();
        let Some(tunnel) = self.tunnels.iter_mut().find(|tunnel| tunnel.id == id) else {
            return Vec::new();
        };
        tunnel.interrupted = true;
        tunnel.connections.settle();
        let port = tunnel.spec.known_port(tunnel.local.port());
        let reconnect = tunnel.spec.auto_reconnect;
        self.tell(Notice::TunnelClosed {
            port,
            error: Some(UiError::ConnectionLost),
        });
        // Dropped, not closed by the user: a tunnel that asked for it opens again by
        // itself, the first attempt after the shortest wait.
        if reconnect {
            return self.schedule_reconnect(id, 1);
        }
        Vec::new()
    }

    /// The answer to `kind` for tunnel `id`: what is saved for the gateway on the way that
    /// asks, given as a tab gives it, or nothing.
    fn tunnel_saved_answer(&mut self, id: TunnelId, kind: &QuestionKind) -> Option<Answer> {
        let run = self.tunnel_runs.iter().find(|run| run.id == id)?;
        let (gateway, answered) = (run.spec.gateway.clone(), run.answered.clone());
        let (answer, given) = self.route_saved_answer(&gateway, &answered, kind);
        if let Some(profile) = given
            && let Some(run) = self.tunnel_runs.iter_mut().find(|run| run.id == id)
        {
            run.answered.push(profile);
        }
        answer
    }

    /// The answer to `kind`, asked on the route through `gateway` with nobody there to ask:
    /// what is saved for the gateway on the way that asks, given as a tab gives it, or
    /// nothing. `answered` are the gateways whose saved password this attempt gave already;
    /// with the answer, the gateway whose saved password it is.
    pub(super) fn route_saved_answer(
        &mut self,
        gateway: &ProfileId,
        answered: &[ProfileId],
        kind: &QuestionKind,
    ) -> (Option<Answer>, Option<ProfileId>) {
        if let QuestionKind::Passphrase(question) = kind {
            let answer = self
                .route_key_owner(Some(gateway), &question.key_path)
                .and_then(|owner| {
                    self.saved_passphrase(&owner, &question.key_path, question.attempt)
                });
            return (answer, None);
        }
        let Some((profile, endpoint)) = self.route_endpoint(gateway, kind) else {
            return (None, None);
        };
        let answer = self.saved_password(&profile, &endpoint, kind, answered.contains(&profile));
        let given = answer.is_some().then_some(profile);
        (answer, given)
    }

    /// The user's answer about an unknown key: learnt, or trusted for this run only, and the
    /// tunnel, `PuTTY` or Remote Desktop Connection tried again; or refused, and none opened.
    pub(super) fn tunnel_host_key_decision(&mut self, trust: super::KeyTrust) -> Vec<Effect> {
        let Some(pending) = self.pending_tunnel_key.take() else {
            return Vec::new();
        };
        let target = heimdall_core::profile::display_address(&pending.host, pending.port);
        let presented = heimdall_ssh::fingerprint(&pending.key);
        match trust {
            super::KeyTrust::Refused => {
                log::info!("the host key of {target} was refused by the user");
                self.key_not_trusted(&pending.then, UiError::Cancelled);
                return Vec::new();
            }
            // Held in memory for this run: the file is not written, as a tab's.
            super::KeyTrust::Once => {
                log::info!(
                    "the host key of {target} is trusted by the user for this run: {presented}"
                );
                self.run_trust
                    .trust(&pending.host, pending.port, PublicKey::clone(&pending.key));
                return self.key_trusted(pending.then);
            }
            super::KeyTrust::Always => {}
        }
        let known_hosts = KnownHosts::new(&self.config.known_hosts);
        // Another tab may have recorded a key for this host meanwhile, or a pin been carried
        // over: checked again, and written, under the lock of the trust files. A key that
        // came to be contradicted is refused as a connection refuses it, never written.
        let learned = match known_hosts_import::trust(
            &known_hosts,
            &pending.host,
            pending.port,
            &pending.key,
            OtherAlgorithm::Conflicts,
            HostKeySource::User,
        ) {
            Ok(Trusting::Recorded) => Ok(()),
            Ok(Trusting::Learn | Trusting::LearnPinned) => {
                log::info!(
                    "the host key of {target} is trusted by the user and recorded: {presented}"
                );
                Ok(())
            }
            Ok(Trusting::Conflict(contradiction)) => Err(UiError::host_key_contradicted(
                contradiction,
                &pending.host,
                pending.port,
                &pending.key,
                pending.certificate,
            )),
            Err(error) => Err(UiError::from(&error)),
        };
        match learned {
            Ok(()) => self.key_trusted(pending.then),
            Err(error) => {
                self.key_not_trusted(&pending.then, error);
                Vec::new()
            }
        }
    }

    /// Forgets the key asked about for a launch of `profile`, or of any profile, and closes
    /// its question: nothing is learnt for a launch given up. What says that the launch was
    /// cancelled, `None` when no question was one of these.
    pub(super) fn forget_launch_key(&mut self, profile: Option<&ProfileId>) -> Option<Notice> {
        let launch = self
            .pending_tunnel_key
            .as_ref()
            .and_then(|pending| match &pending.then {
                KeyFor::Tunnel(_) => None,
                KeyFor::Putty(putty) => Some((&putty.id, true)),
                KeyFor::Mstsc(rdp) => Some((&rdp.id, false)),
            });
        let (id, putty) = launch?;
        if profile.is_some_and(|profile| profile != id) {
            return None;
        }
        self.pending_tunnel_key = None;
        if matches!(self.dialog, Some(Dialog::TunnelHostKey { .. })) {
            self.dialog = None;
        }
        Some(if putty {
            Notice::PuttyRefused(crate::putty::PuttyRefusal::HostKey(UiError::Cancelled))
        } else {
            Notice::RdpExternalRefused(crate::rdp_external::ExternalRefusal::Gateway(
                UiError::Cancelled,
            ))
        })
    }

    /// Goes on with what waited on a key now trusted.
    fn key_trusted(&mut self, then: KeyFor) -> Vec<Effect> {
        match then {
            KeyFor::Tunnel(spec) => self.open_tunnel(spec),
            KeyFor::Putty(profile) => self.probe_for_putty(*profile),
            KeyFor::Mstsc(profile) => match profile.gateway.clone() {
                Some(gateway) => self.open_mstsc_route(*profile, gateway),
                None => Vec::new(),
            },
        }
    }

    /// Says why what waited on a key does not go on.
    fn key_not_trusted(&mut self, then: &KeyFor, error: UiError) {
        self.tell(match then {
            KeyFor::Tunnel(_) => Notice::TunnelFailed(error),
            KeyFor::Putty(_) => Notice::PuttyRefused(crate::putty::PuttyRefusal::HostKey(error)),
            KeyFor::Mstsc(_) => {
                Notice::RdpExternalRefused(crate::rdp_external::ExternalRefusal::Gateway(error))
            }
        });
    }

    /// Stops tunnel `id`, open, being opened or interrupted, its row gone; the port it is
    /// named by when it was listening.
    fn close_tunnel(&mut self, id: TunnelId) -> Option<u16> {
        if let Some(run) = self.take_run(id) {
            run.cancel.cancel();
        }
        if self.selected_tunnel == Some(id) {
            self.selected_tunnel = None;
        }
        let index = self.tunnels.iter().position(|tunnel| tunnel.id == id)?;
        let tunnel = self.tunnels.remove(index);
        (!tunnel.interrupted).then(|| tunnel.spec.known_port(tunnel.local.port()))
    }

    fn take_run(&mut self, id: TunnelId) -> Option<TunnelRun> {
        let index = self.tunnel_runs.iter().position(|run| run.id == id)?;
        Some(self.tunnel_runs.remove(index))
    }

    /// Refuses the gateway's key the user was asked about, if that is the dialog open.
    pub(super) fn dismiss_tunnel_key(&mut self) -> Option<Vec<Effect>> {
        if !matches!(self.dialog, Some(Dialog::TunnelHostKey { .. })) {
            return None;
        }
        self.dialog = None;
        Some(self.tunnel_host_key_decision(super::KeyTrust::Refused))
    }
}

/// Whether tunnel `spec` serves the console `wanted` asks for: a web console's tunnel
/// through the same gateway, to the same host and port, on the same loopback address. A
/// tunnel of the "New tunnel" dialog never does: on `127.0.0.1`, the browser would give the
/// console the cookies of every other one there.
fn serves_same_console(spec: &TunnelSpec, wanted: &TunnelSpec) -> bool {
    spec.gateway == wanted.gateway
        && spec.remote_host == wanted.remote_host
        && spec.remote_port == wanted.remote_port
        && spec
            .browse
            .as_ref()
            .zip(wanted.browse.as_ref())
            .is_some_and(|(open, asked)| open.loopback == asked.loopback)
}

/// Whether the route of `tab` through its gateways is interrupted: its session failed,
/// ended or waits to open again.
fn route_interrupted(tab: &super::Tab) -> bool {
    tab.retry.is_some()
        || matches!(
            tab.phase,
            super::Phase::Failed(_) | super::Phase::Closed { .. }
        )
}

/// Declines `question`: nobody is there to answer it.
pub(super) fn decline(question: QuestionId) -> Effect {
    Effect::Answer {
        question,
        answer: None,
    }
}
