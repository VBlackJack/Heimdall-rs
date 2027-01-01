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

//! Tunnels the user opens by hand, as the C# "New tunnel" dialog, through a saved SSH
//! gateway, in its three modes: a port of this computer's loopback address whose connections
//! go to one host and port (`ssh -L`), a SOCKS5 proxy on such a port (`ssh -D`), or a port
//! the gateway listens on, on its own loopback address, whose connections come to a port of
//! this computer (`ssh -R`). A tunnel lasts until it is closed, its gateway goes, or the
//! application quits: it is not saved. A web console reached through a gateway opens an `-L`
//! one too, on a port the system picks, and the browser is pointed at it once it listens.
//!
//! A `-R` tunnel that dropped may find its old port still held by the server: each attempt
//! is then refused, and once they are spent the tunnel stays interrupted, to be opened again
//! by hand.

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use heimdall_core::profile::ProfileId;
use heimdall_core::tunnel_preset::{PresetMode, TunnelPreset};

use crate::error::{ProxyReason, UiError};
use crate::event::ConnectionEvent;
use crate::session_forward::ForwardMode;

/// Lowest remote port, as the C# check.
pub const REMOTE_PORT_MIN: u16 = 1;
/// Highest port of either side.
pub const PORT_MAX: u16 = u16::MAX;
/// Lowest local port: below it, ports are the system's, as the C# check.
pub const LOCAL_PORT_MIN: u16 = 1024;
/// The remote port a new tunnel starts with, as the C# dialog.
pub const DEFAULT_REMOTE_PORT: u16 = 22;
/// The local port a new tunnel starts with, as the C# dialog.
pub const DEFAULT_LOCAL_PORT: u16 = 9090;
/// The local port a web console's tunnel asks for: none, the system picks a free one, so
/// that a console never fails for a port another program holds.
pub const SYSTEM_PICKED_PORT: u16 = 0;

/// Wait before the first reconnect attempt of a tunnel that dropped, as the C#
/// `TunnelReconnectPolicy.BaseDelaySeconds`; each later attempt waits twice as long.
pub const RECONNECT_BASE_DELAY: Duration = Duration::from_secs(2);
/// The longest wait between two attempts, as the C# `TunnelReconnectPolicy.MaxDelaySeconds`.
pub const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(32);
/// Attempts made for one drop before giving up unless the settings say otherwise, as the
/// C# `TunnelAutoReconnectMaxAttempts` default.
pub const RECONNECT_MAX_ATTEMPTS: u32 = heimdall_core::settings::TUNNEL_RECONNECT_ATTEMPTS_DEFAULT;
/// The doubling stops after this many steps, as the C# `Math.Min(attempt - 1, 4)`: the wait
/// is then already past [`RECONNECT_MAX_DELAY`] and is cut to it.
const RECONNECT_MAX_DOUBLINGS: u32 = 4;

/// The wait before reconnect attempt `attempt`, counted from 1, as the C#
/// `TunnelReconnectPolicy.GetBackoffDelay`: 2, 4, 8, 16, then 32 seconds for every later one.
#[must_use]
pub fn reconnect_delay(attempt: u32) -> Duration {
    let doublings = attempt.saturating_sub(1).min(RECONNECT_MAX_DOUBLINGS);
    (RECONNECT_BASE_DELAY * 2u32.pow(doublings)).min(RECONNECT_MAX_DELAY)
}

/// Whether a tunnel that failed to come back for `error` may be tried again, as the C#
/// `TunnelReconnectPolicy.ShouldRetry`: everything but what retrying cannot mend or must not
/// repeat, which is a host key problem, a sign-in refusal (a disconnect during sign-in
/// included, since each try would offer the keys again), a cancellation or a question the
/// user would have to answer, and a configuration error.
#[must_use]
pub fn reconnect_retryable(error: &UiError) -> bool {
    match error {
        UiError::HostKeyChanged { .. }
        | UiError::HostKeyAlgorithmMismatch { .. }
        | UiError::HostKeyRevoked { .. }
        | UiError::PinnedCertificateInvalid { .. }
        | UiError::KnownHosts { .. }
        | UiError::TrustRules { .. }
        | UiError::AuthenticationFailed { .. }
        | UiError::AuthDisconnected { .. }
        | UiError::TooManyAuthFailures { .. }
        // The key is not in the agent, and the next try would find the agent the same.
        | UiError::AgentKeyNotLoaded { .. }
        // An unattended touch request stops after its time: asking again would only wait again.
        | UiError::AgentSignTimedOut { .. }
        | UiError::KeyFile { .. }
        | UiError::CertificateFile { .. }
        | UiError::Cancelled
        | UiError::PromptTimedOut
        | UiError::InvalidHost
        | UiError::InvalidUsername
        | UiError::Route(_)
        | UiError::ProxyPort { .. }
        // The crypto policy refuses again until the user changes it, or the server.
        | UiError::CryptoPolicyRefused { .. }
        | UiError::CryptoPolicyUnusable { .. }
        | UiError::CryptoPolicyHopUnusable { .. } => false,
        // A proxy that carried nothing for a transport reason may carry it next time; one
        // that wants or refused a sign-in, or whose settings are wrong, will not.
        UiError::OutboundProxy(reason) => matches!(
            reason,
            ProxyReason::Unreachable
                | ProxyReason::Timeout
                | ProxyReason::Closed
                | ProxyReason::TargetUnreachable
                | ProxyReason::TargetRefused
        ),
        _ => true,
    }
}

/// Whole seconds from `now` to `due`, rounded up so a countdown never shows 0 while it
/// waits.
#[must_use]
pub fn seconds_until(due: Instant, now: Instant) -> u64 {
    let left = due.saturating_duration_since(now);
    left.as_secs() + u64::from(left.subsec_nanos() > 0)
}

/// A tunnel, from its opening to its end; never given to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TunnelId(u64);

impl TunnelId {
    /// The identifier after `self`, for the next tunnel.
    #[must_use]
    pub(crate) fn next(self) -> Self {
        Self(self.0 + 1)
    }

    /// The raw value, for logs.
    #[must_use]
    pub fn value(self) -> u64 {
        self.0
    }
}

impl Default for TunnelId {
    fn default() -> Self {
        Self(1)
    }
}

/// A field of the "New tunnel" dialog the user types in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelField {
    /// Remote host.
    RemoteHost,
    /// Remote port.
    RemotePort,
    /// Local port.
    LocalPort,
    /// Label, optional.
    Label,
}

/// What stops a tunnel from being opened, the first one found, in the C# order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelProblem {
    /// No gateway is chosen.
    Gateway,
    /// No remote host is given.
    RemoteHost,
    /// The remote host is written with a port, or with brackets around no IPv6 address.
    RemoteHostInvalid,
    /// The remote port is not a number from [`REMOTE_PORT_MIN`] to [`PORT_MAX`].
    RemotePort,
    /// The local port is not a number from [`LOCAL_PORT_MIN`] to [`PORT_MAX`].
    LocalPort,
    /// The local port is an open tunnel's.
    LocalPortInUse(u16),
    /// The port of this computer a `-R` leads to is not a number from [`REMOTE_PORT_MIN`]
    /// to [`PORT_MAX`].
    TargetPort,
    /// The port asked of the gateway is one of a `-R` tunnel open through it.
    RemotePortInUse(u16),
}

/// The "New tunnel" dialog, as the user fills it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelForm {
    /// Which of the three kinds of tunnel.
    pub mode: ForwardMode,
    /// The gateway to go through: the first saved one to begin with, `None` when none is.
    pub gateway: Option<ProfileId>,
    /// Remote host, as typed.
    pub remote_host: String,
    /// Remote port, as typed.
    pub remote_port: String,
    /// Local port, as typed.
    pub local_port: String,
    /// Label, as typed.
    pub label: String,
    /// The "Reconnect automatically" box: the tunnel opens again by itself when its gateway
    /// connection drops. Saved only in a preset, the tunnel itself is not.
    pub auto_reconnect: bool,
    /// The "Save as favorite preset" box: opening the tunnel keeps it too.
    pub save_preset: bool,
}

/// A tunnel to open: the dialog's fields, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSpec {
    /// The gateway it goes through.
    pub gateway: ProfileId,
    /// Where its connections go, from the gateway; empty for a `-D` or `-R` tunnel.
    pub remote_host: String,
    /// The port there, or the one the gateway listens on for `-R`; 0 for `-D`.
    pub remote_port: u16,
    /// The port of this computer's loopback address it listens on, or the one its
    /// connections come to for `-R`.
    pub local_port: u16,
    /// What the user called it, if anything.
    pub label: Option<String>,
    /// The web console it was opened for, pointed at in the browser once it listens; `None`
    /// for a tunnel of the "New tunnel" dialog.
    pub browse: Option<TunnelBrowse>,
    /// It opens again by itself when its gateway connection drops, as the C# opt-in
    /// `AutoReconnect` of a manual tunnel.
    pub auto_reconnect: bool,
}

impl TunnelSpec {
    /// The preset `id` that opens this tunnel again.
    #[must_use]
    pub fn preset(&self, id: ProfileId) -> TunnelPreset {
        TunnelPreset {
            id,
            name: self.label.clone().unwrap_or_default(),
            gateway: self.gateway.clone(),
            mode: match self.mode() {
                ForwardMode::Local => PresetMode::Local,
                ForwardMode::Socks => PresetMode::Socks,
                ForwardMode::Remote => PresetMode::Remote,
            },
            local_port: self.local_port,
            remote_host: self.remote_host.clone(),
            remote_port: self.remote_port,
            auto_reconnect: self.auto_reconnect,
        }
    }

    /// Which kind of tunnel it is, as the C# tells them by their host and ports: with a
    /// remote host it is `-L`, as is a web console's; with none and no remote port, `-D`;
    /// with a remote port alone, `-R`. The one reader of that rule.
    #[must_use]
    pub fn mode(&self) -> ForwardMode {
        if self.browse.is_some() || !self.remote_host.is_empty() {
            ForwardMode::Local
        } else if self.remote_port == 0 {
            ForwardMode::Socks
        } else {
            ForwardMode::Remote
        }
    }

    /// The port the tunnel is named by, listening at `local`: the gateway's for `-R`, as
    /// the C# names it, else `local`.
    #[must_use]
    pub fn known_port(&self, local: u16) -> u16 {
        if self.mode() == ForwardMode::Remote {
            self.remote_port
        } else {
            local
        }
    }
}

/// A web console a tunnel carries: what the browser opens on the tunnel's own address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelBrowse {
    /// The profile's name, as the status bar says it.
    pub name: String,
    /// Plain HTTP rather than HTTPS.
    pub use_http: bool,
    /// The path, query and fragment it opens, as the profile has it.
    pub path: Option<String>,
    /// The loopback address its tunnel listens on, the console's own: the browser scopes
    /// cookies and saved sign-ins by host, not port, so two consoles on `127.0.0.1` would
    /// share theirs.
    pub loopback: std::net::Ipv4Addr,
}

impl TunnelForm {
    /// A new form, on gateway `first` when there is one, with the C# defaults.
    #[must_use]
    pub fn new(first: Option<ProfileId>) -> Self {
        Self {
            mode: ForwardMode::Local,
            gateway: first,
            remote_host: String::new(),
            remote_port: DEFAULT_REMOTE_PORT.to_string(),
            local_port: DEFAULT_LOCAL_PORT.to_string(),
            label: String::new(),
            auto_reconnect: false,
            save_preset: false,
        }
    }

    /// The form `preset` fills, through the saved gateway `gateway`.
    #[must_use]
    pub fn of_preset(preset: &TunnelPreset, gateway: ProfileId) -> Self {
        Self {
            mode: match preset.mode {
                PresetMode::Local => ForwardMode::Local,
                PresetMode::Socks => ForwardMode::Socks,
                PresetMode::Remote => ForwardMode::Remote,
            },
            gateway: Some(gateway),
            remote_host: preset.remote_host.clone(),
            remote_port: preset.remote_port.to_string(),
            local_port: preset.local_port.to_string(),
            label: preset.name.clone(),
            auto_reconnect: preset.auto_reconnect,
            save_preset: false,
        }
    }

    /// Sets `field` to `value`.
    pub fn set(&mut self, field: TunnelField, value: String) {
        let slot = match field {
            TunnelField::RemoteHost => &mut self.remote_host,
            TunnelField::RemotePort => &mut self.remote_port,
            TunnelField::LocalPort => &mut self.local_port,
            TunnelField::Label => &mut self.label,
        };
        *slot = value;
    }

    /// [`TunnelForm::spec_among`] with no `-R` tunnel open through the gateway.
    ///
    /// # Errors
    ///
    /// The first [`TunnelProblem`] found.
    pub fn spec(&self, taken: &[u16]) -> Result<TunnelSpec, TunnelProblem> {
        self.spec_among(taken, &[])
    }

    /// The tunnel the form asks for, or the first thing wrong with it, as the C# checks
    /// in this order: the gateway, then for `-L` the remote host, the remote port, the
    /// local port and whether an open tunnel already listens on it (one of `taken`); for
    /// `-D` the local port and the same question; for `-R` the gateway's port, the port
    /// here, then whether a tunnel through the same gateway already asks for that port
    /// (one of `remote_taken`).
    ///
    /// # Errors
    ///
    /// The first [`TunnelProblem`] found.
    pub fn spec_among(
        &self,
        taken: &[u16],
        remote_taken: &[u16],
    ) -> Result<TunnelSpec, TunnelProblem> {
        let gateway = self.gateway.clone().ok_or(TunnelProblem::Gateway)?;
        let remote_host = if self.mode == ForwardMode::Local {
            let typed = self.remote_host.trim();
            if typed.is_empty() {
                return Err(TunnelProblem::RemoteHost);
            }
            bare_host(typed)
                .ok_or(TunnelProblem::RemoteHostInvalid)?
                .to_owned()
        } else {
            String::new()
        };
        let remote_port = if self.mode == ForwardMode::Socks {
            0
        } else {
            port(&self.remote_port, REMOTE_PORT_MIN).ok_or(TunnelProblem::RemotePort)?
        };
        let local_port = if self.mode == ForwardMode::Remote {
            // It listens nowhere here: a port below the local ones is a fine target.
            let target =
                port(&self.local_port, REMOTE_PORT_MIN).ok_or(TunnelProblem::TargetPort)?;
            if remote_taken.contains(&remote_port) {
                return Err(TunnelProblem::RemotePortInUse(remote_port));
            }
            target
        } else {
            let local = port(&self.local_port, LOCAL_PORT_MIN).ok_or(TunnelProblem::LocalPort)?;
            if taken.contains(&local) {
                return Err(TunnelProblem::LocalPortInUse(local));
            }
            local
        };
        let label = self.label.trim();
        Ok(TunnelSpec {
            gateway,
            remote_host,
            remote_port,
            local_port,
            label: (!label.is_empty()).then(|| label.to_owned()),
            browse: None,
            auto_reconnect: self.auto_reconnect,
        })
    }
}

/// `text` as the host a tunnel's connections go to: an IPv6 address written in brackets
/// loses them. `None` for a host with a port, which has its own field, and for brackets
/// around anything else.
fn bare_host(text: &str) -> Option<&str> {
    if let Some(inner) = text.strip_prefix('[') {
        return inner.strip_suffix(']').filter(|address| is_ipv6(address));
    }
    (!text.contains(':') || is_ipv6(text)).then_some(text)
}

/// Whether `text` is an IPv6 address, a link-local one maybe naming its interface after a
/// `%`.
fn is_ipv6(text: &str) -> bool {
    let (address, zone) = match text.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (text, None),
    };
    address.parse::<Ipv6Addr>().is_ok()
        && zone.is_none_or(|zone| !zone.is_empty() && !zone.contains([':', '[', ']']))
}

/// `text` as a port from `min` to [`PORT_MAX`].
fn port(text: &str, min: u16) -> Option<u16> {
    text.trim().parse::<u16>().ok().filter(|port| *port >= min)
}

/// An open tunnel: a row of the tunnels panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    /// Identifier.
    pub id: TunnelId,
    /// What was asked for.
    pub spec: TunnelSpec,
    /// The gateway's name, as it was when the tunnel opened.
    pub gateway_name: String,
    /// Where it listens.
    pub local: SocketAddr,
    /// When it opened.
    pub started: SystemTime,
    /// Its gateway connection went: it listens no more. Its row stays, said interrupted as
    /// the C# one, until it is closed or opened again.
    pub interrupted: bool,
    /// Its automatic reconnection, while one is under way: waiting for its next attempt, or
    /// making it. `None` once it is back, was never asked for, or gave up.
    pub reconnect: Option<Reconnect>,
    /// How many clients it has carried, the C# "Connections" column.
    pub connections: ConnectionCount,
}

impl Tunnel {
    /// When it opened, in this computer's time, as the C# "Started" column: `HH:MM:SS`.
    #[must_use]
    pub fn started_clock(&self) -> String {
        clock(self.started)
    }

    /// What its row says of its state at `now`, as the C# `TunnelLifecycleState`: active,
    /// reconnecting (with the attempt, and the wait left before it), or interrupted for good.
    #[must_use]
    pub fn status(&self, now: Instant) -> TunnelStatus {
        match &self.reconnect {
            Some(reconnect) => TunnelStatus::Reconnecting {
                attempt: reconnect.attempt,
                max: reconnect.max,
                wait: reconnect.due.map(|due| seconds_until(due, now)),
            },
            None if self.interrupted => TunnelStatus::Interrupted,
            None => TunnelStatus::Active,
        }
    }
}

/// An automatic reconnection under way: attempt `attempt` of `max`, waiting until `due`, or
/// being made when there is no due time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reconnect {
    /// Which attempt, from 1.
    pub attempt: u32,
    /// The last one there will be.
    pub max: u32,
    /// When the attempt starts; `None` once it started.
    pub due: Option<Instant>,
}

/// Why a tunnel stops opening again by itself, as the C# says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconnectStop {
    /// Every attempt failed, there being [`RECONNECT_MAX_ATTEMPTS`] of them.
    Exhausted,
    /// Every attempt failed, there being that many, as the settings set it.
    ExhaustedAfter(u32),
    /// The gateway's key is not trusted, and nobody is there to ask.
    HostKey,
    /// A gateway asked a question nothing saved answers.
    NeedsSignIn,
    /// An attempt failed for a reason retrying does not mend.
    Failed(UiError),
}

/// A tunnel row's state, as the C# `TunnelLifecycleState` shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelStatus {
    /// It listens.
    Active,
    /// Its gateway connection went and it opens again by itself.
    Reconnecting {
        /// Which attempt, from 1.
        attempt: u32,
        /// The last one there will be.
        max: u32,
        /// Whole seconds before the attempt starts; `None` while it is being made.
        wait: Option<u64>,
    },
    /// Its gateway connection went and it stays so until it is closed or opened again.
    Interrupted,
}

/// The clients a tunnel has carried, kept across its reconnections: the count of the
/// listener now running, over those of the ones before it.
#[derive(Debug, Clone, Default)]
pub struct ConnectionCount {
    carried: u64,
    live: Option<Arc<AtomicU64>>,
}

impl ConnectionCount {
    /// The clients carried so far.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.carried
            + self
                .live
                .as_ref()
                .map_or(0, |live| live.load(Ordering::Relaxed))
    }

    /// Counts with `live` from now on, the total so far kept.
    pub(crate) fn follow(&mut self, live: Arc<AtomicU64>) {
        self.carried = self.total();
        self.live = Some(live);
    }

    /// Stops following the listener that went, its last count kept.
    pub(crate) fn settle(&mut self) {
        self.carried = self.total();
        self.live = None;
    }
}

impl PartialEq for ConnectionCount {
    fn eq(&self, other: &Self) -> bool {
        self.total() == other.total()
    }
}

impl Eq for ConnectionCount {}

/// A session going through gateways, listed beside the tunnels as the C# lists the forward
/// it opens for one. Here the gateway carries it inside Heimdall: it has no local port, and
/// it ends with its tab, never on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRoute {
    /// The tab it serves.
    pub tab: crate::ids::TabId,
    /// The tab's title.
    pub title: String,
    /// The gateways it goes through, the first hop first.
    pub route: Vec<String>,
    /// The server it reaches.
    pub remote: (String, u16),
    /// Its session failed, ended or waits to open again.
    pub interrupted: bool,
    /// When its tab opened.
    pub started: SystemTime,
}

impl SessionRoute {
    /// When its tab opened, as a tunnel's "Started" column says it.
    #[must_use]
    pub fn started_clock(&self) -> String {
        clock(self.started)
    }
}

/// `time` in this computer's time, as the C# "Started" column: `HH:MM:SS`.
fn clock(time: SystemTime) -> String {
    crate::time_zone::local_system_time(time)
        .map(|time| time.strftime(STARTED_FORMAT).to_string())
        .unwrap_or_default()
}

/// The C# "Started" column's format.
const STARTED_FORMAT: &str = "%H:%M:%S";

/// The tunnel badge of a tab, as the C# `TunnelBadgeState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelBadge {
    /// The tab goes through no gateway: no badge.
    Hidden,
    /// The tab goes through gateways and its session runs.
    Healthy,
    /// The tab goes through gateways and its session failed, ended or waits to open again.
    Unhealthy,
}

/// What a tunnel's attempt, then the tunnel, report.
#[derive(Debug, Clone)]
pub enum TunnelEvent {
    /// On the way through the gateway: a question, an unknown host key, a failure. Its
    /// attempt ends on anything but a question.
    Route(ConnectionEvent),
    /// The tunnel listens, there.
    Opened(SocketAddr),
    /// Right after [`TunnelEvent::Opened`]: the count of the clients the tunnel takes, which
    /// the panel reads as it draws.
    Counting(Arc<AtomicU64>),
    /// After the tunnel opened: what is found of the certificates of its gateways, to tell.
    Certificates(Vec<crate::certificate_notice::CertificateNote>),
    /// The tunnel ended by itself: its gateway connection is gone. Last event.
    Closed,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled() -> TunnelForm {
        TunnelForm {
            remote_host: "intranet.lab".to_owned(),
            ..TunnelForm::new(Some(ProfileId::new("bastion")))
        }
    }

    #[test]
    fn a_new_form_has_the_csharp_defaults_and_its_first_gateway() {
        let form = TunnelForm::new(Some(ProfileId::new("bastion")));
        assert_eq!(form.gateway, Some(ProfileId::new("bastion")));
        assert_eq!(form.remote_port, "22");
        assert_eq!(form.local_port, "9090");
        assert!(form.remote_host.is_empty() && form.label.is_empty());
    }

    #[test]
    fn a_form_filled_gives_its_tunnel_and_a_blank_label_is_none() {
        let mut form = filled();
        form.set(TunnelField::Label, "  ".to_owned());
        assert_eq!(
            form.spec(&[]),
            Ok(TunnelSpec {
                gateway: ProfileId::new("bastion"),
                remote_host: "intranet.lab".to_owned(),
                remote_port: 22,
                local_port: 9090,
                label: None,
                browse: None,
                auto_reconnect: false,
            })
        );
        form.set(TunnelField::Label, " wiki ".to_owned());
        assert_eq!(
            form.spec(&[]).map(|spec| spec.label),
            Ok(Some("wiki".to_owned()))
        );
    }

    #[test]
    fn the_first_problem_is_said_in_the_csharp_order() {
        let mut form = TunnelForm::new(None);
        form.set(TunnelField::RemotePort, "0".to_owned());
        assert_eq!(form.spec(&[]), Err(TunnelProblem::Gateway));
        form.gateway = Some(ProfileId::new("bastion"));
        assert_eq!(form.spec(&[]), Err(TunnelProblem::RemoteHost));
        form.set(TunnelField::RemoteHost, "intranet.lab".to_owned());
        assert_eq!(form.spec(&[]), Err(TunnelProblem::RemotePort));
        form.set(TunnelField::RemotePort, "443".to_owned());
        for local in ["1023", "65536", "port", ""] {
            form.set(TunnelField::LocalPort, local.to_owned());
            assert_eq!(form.spec(&[]), Err(TunnelProblem::LocalPort), "{local:?}");
        }
        form.set(TunnelField::LocalPort, "1024".to_owned());
        assert_eq!(form.spec(&[1024]), Err(TunnelProblem::LocalPortInUse(1024)));
        assert!(form.spec(&[9090]).is_ok());
    }

    #[test]
    fn a_remote_host_with_a_port_is_refused_before_the_remote_port() {
        let mut form = filled();
        form.set(TunnelField::RemotePort, "0".to_owned());
        for host in [
            "db:5432",
            "10.0.0.1:22",
            "[::1]:22",
            "[::1",
            "[db]",
            "fe80::1%eth0:5432",
            "fe80::1%",
            "[fe80::1%]",
        ] {
            form.set(TunnelField::RemoteHost, host.to_owned());
            assert_eq!(
                form.spec(&[]),
                Err(TunnelProblem::RemoteHostInvalid),
                "{host}"
            );
        }
    }

    #[test]
    fn a_remote_host_name_or_address_is_taken_and_brackets_are_removed() {
        let mut form = filled();
        for (typed, host) in [
            ("::1", "::1"),
            ("[2001:db8::10]", "2001:db8::10"),
            ("fe80::1%eth0", "fe80::1%eth0"),
            ("[fe80::1%eth0]", "fe80::1%eth0"),
            ("my_db", "my_db"),
        ] {
            form.set(TunnelField::RemoteHost, typed.to_owned());
            assert_eq!(
                form.spec(&[]).map(|spec| spec.remote_host),
                Ok(host.to_owned()),
                "{typed}"
            );
        }
    }

    #[test]
    fn the_remote_port_takes_any_port_and_the_local_one_none_of_the_system_s() {
        let mut form = filled();
        form.set(TunnelField::RemotePort, "1".to_owned());
        form.set(TunnelField::LocalPort, "65535".to_owned());
        assert!(form.spec(&[]).is_ok());
        form.set(TunnelField::RemotePort, "65536".to_owned());
        assert_eq!(form.spec(&[]), Err(TunnelProblem::RemotePort));
    }

    #[test]
    fn the_reconnect_waits_double_from_two_seconds_and_stop_at_thirty_two() {
        let secs: Vec<u64> = (1..=8).map(|n| reconnect_delay(n).as_secs()).collect();
        assert_eq!(secs, [2, 4, 8, 16, 32, 32, 32, 32]);
        assert_eq!(reconnect_delay(0).as_secs(), 2, "never before the first");
        assert_eq!(reconnect_delay(u32::MAX), RECONNECT_MAX_DELAY);
    }

    #[test]
    fn only_what_retrying_can_mend_is_tried_again() {
        for retried in [
            UiError::ConnectionLost,
            UiError::Timeout,
            UiError::Disconnected {
                server_message: None,
            },
            UiError::Network {
                failure: crate::error::NetworkFailure::Refused,
                detail: String::new(),
            },
            UiError::JumpRefused {
                host: "intranet.lab".to_owned(),
                port: 443,
            },
            UiError::OutboundProxy(ProxyReason::Unreachable),
            UiError::LocalPortUnavailable { port: 9090 },
        ] {
            assert!(reconnect_retryable(&retried), "{retried:?}");
        }
        for stopped in [
            UiError::AuthenticationFailed {
                tried: Vec::new(),
                agent_keys: None,
                certificates: Vec::new(),
            },
            // The server hung up while signing in: retrying would offer the keys again.
            UiError::AuthDisconnected {
                server_message: Some("Too many authentication failures".to_owned()),
            },
            // Every retry would offer the same keys and count them again.
            UiError::TooManyAuthFailures {
                agent_keys: 3,
                gateway: false,
            },
            // The agent would still not hold the key, and no other key may take its place.
            UiError::AgentKeyNotLoaded {
                fingerprint: "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".to_owned(),
                gateway: false,
            },
            UiError::AgentKeyNotLoaded {
                fingerprint: "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".to_owned(),
                gateway: true,
            },
            UiError::HostKeyChanged {
                target: None,
                recorded: String::new(),
                offered: String::new(),
                certificate: None,
            },
            // A certificate file that cannot be used stays so on the next try.
            UiError::CertificateFile {
                problem: crate::CertificateProblem::NotFound,
                path: "/k/id-cert.pub".to_owned(),
            },
            UiError::Cancelled,
            UiError::PromptTimedOut,
            UiError::AgentSignTimedOut { security_key: true },
            UiError::AgentSignTimedOut {
                security_key: false,
            },
            UiError::KeyFile {
                problem: crate::KeyProblem::SecurityKey,
                path: "/k/id_sk".to_owned(),
            },
            UiError::OutboundProxy(ProxyReason::AuthRefused),
        ] {
            assert!(!reconnect_retryable(&stopped), "{stopped:?}");
        }
    }

    #[test]
    fn a_tunnel_the_crypto_policy_refuses_is_not_tried_again() {
        use heimdall_core::ssh_policy::Refusal;

        for stopped in [
            // The next attempt would offer the same algorithms to the same server.
            UiError::CryptoPolicyRefused {
                host: "old.lab".to_owned(),
                port: 22,
                kind: heimdall_ssh::PolicyAlgorithm::KeyExchange,
                offered: Vec::new(),
            },
            // Only the user can mend the file or the value.
            UiError::CryptoPolicyUnusable {
                reason: Refusal::Own,
            },
            UiError::CryptoPolicyHopUnusable {
                host: "gw.lab".to_owned(),
                port: 22,
                reason: Refusal::Own,
            },
        ] {
            assert!(!reconnect_retryable(&stopped), "{stopped:?}");
        }
    }

    #[test]
    fn a_countdown_rounds_up_and_never_goes_below_zero() {
        let now = Instant::now();
        assert_eq!(seconds_until(now + Duration::from_millis(1500), now), 2);
        assert_eq!(seconds_until(now + Duration::from_secs(4), now), 4);
        assert_eq!(seconds_until(now, now), 0);
        assert_eq!(seconds_until(now, now + Duration::from_secs(3)), 0);
    }

    #[test]
    fn the_connections_survive_a_reconnection() {
        let mut count = ConnectionCount::default();
        assert_eq!(count.total(), 0);
        let first = Arc::new(AtomicU64::new(0));
        count.follow(Arc::clone(&first));
        first.fetch_add(3, Ordering::Relaxed);
        assert_eq!(count.total(), 3);
        count.settle();
        assert_eq!(count.total(), 3, "kept once its listener went");
        let second = Arc::new(AtomicU64::new(0));
        count.follow(Arc::clone(&second));
        second.fetch_add(2, Ordering::Relaxed);
        assert_eq!(count.total(), 5);
    }

    #[test]
    fn a_row_says_active_interrupted_or_reconnecting_with_its_wait() {
        let now = Instant::now();
        let mut tunnel = Tunnel {
            id: TunnelId::default(),
            spec: filled().spec(&[]).expect("spec"),
            gateway_name: "bastion".to_owned(),
            local: SocketAddr::from(([127, 0, 0, 1], 9090)),
            started: SystemTime::now(),
            interrupted: false,
            reconnect: None,
            connections: ConnectionCount::default(),
        };
        assert_eq!(tunnel.status(now), TunnelStatus::Active);
        tunnel.interrupted = true;
        assert_eq!(tunnel.status(now), TunnelStatus::Interrupted);
        tunnel.reconnect = Some(Reconnect {
            attempt: 2,
            max: RECONNECT_MAX_ATTEMPTS,
            due: Some(now + Duration::from_millis(3200)),
        });
        assert_eq!(
            tunnel.status(now),
            TunnelStatus::Reconnecting {
                attempt: 2,
                max: RECONNECT_MAX_ATTEMPTS,
                wait: Some(4)
            }
        );
        tunnel.reconnect = Some(Reconnect {
            attempt: 2,
            max: RECONNECT_MAX_ATTEMPTS,
            due: None,
        });
        assert_eq!(
            tunnel.status(now),
            TunnelStatus::Reconnecting {
                attempt: 2,
                max: RECONNECT_MAX_ATTEMPTS,
                wait: None
            }
        );
    }

    #[test]
    fn the_form_s_box_reaches_its_tunnel() {
        let mut form = filled();
        assert!(!form.spec(&[]).expect("spec").auto_reconnect);
        form.auto_reconnect = true;
        assert!(form.spec(&[]).expect("spec").auto_reconnect);
    }

    #[test]
    fn tunnel_identifiers_follow_each_other() {
        let first = TunnelId::default();
        assert_ne!(first, first.next());
        assert_eq!(first.next().value(), first.value() + 1);
    }

    fn in_mode(mode: ForwardMode) -> TunnelForm {
        TunnelForm { mode, ..filled() }
    }

    #[test]
    fn each_mode_gives_a_tunnel_that_says_it_and_asks_only_its_own_fields() {
        let local = filled().spec(&[]).expect("-L");
        assert_eq!(local.mode(), ForwardMode::Local);
        assert_eq!(local.known_port(9090), 9090);

        let mut form = in_mode(ForwardMode::Socks);
        form.set(TunnelField::RemoteHost, "not a host:1".to_owned());
        form.set(TunnelField::RemotePort, "none".to_owned());
        let socks = form.spec(&[]).expect("-D");
        assert_eq!(
            (socks.mode(), socks.remote_host.as_str(), socks.remote_port),
            (ForwardMode::Socks, "", 0)
        );
        assert_eq!(form.spec(&[9090]), Err(TunnelProblem::LocalPortInUse(9090)));
        form.set(TunnelField::LocalPort, "80".to_owned());
        assert_eq!(form.spec(&[]), Err(TunnelProblem::LocalPort));

        let mut form = in_mode(ForwardMode::Remote);
        form.set(TunnelField::RemotePort, "8022".to_owned());
        form.set(TunnelField::LocalPort, "80".to_owned());
        // A port listened on here does not stop a -R that leads to it.
        let remote = form.spec(&[80]).expect("-R");
        assert_eq!(
            (remote.mode(), remote.remote_port, remote.local_port),
            (ForwardMode::Remote, 8022, 80)
        );
        assert_eq!(remote.known_port(80), 8022);
        assert_eq!(
            form.spec_among(&[], &[8022]),
            Err(TunnelProblem::RemotePortInUse(8022))
        );
        form.set(TunnelField::LocalPort, "0".to_owned());
        assert_eq!(form.spec(&[]), Err(TunnelProblem::TargetPort));
        form.set(TunnelField::RemotePort, "0".to_owned());
        assert_eq!(form.spec(&[]), Err(TunnelProblem::RemotePort));
    }
}
