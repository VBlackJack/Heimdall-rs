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

//! Port forwards added to a live SSH shell, as the C# "Add session port forward" dialog
//! (`HotPortForwardDialogViewModel`, `SshShellSession.AddSessionPortForward`): a local forward
//! (`ssh -L`) or a SOCKS5 proxy (`ssh -D`) opened over the session's own connection, with no
//! second connection, each closed on its own without ending the shell.
//!
//! A forward lasts as long as the session: it closes with the connection, and a reconnection
//! opens none again, as in the C# where a session-bound forward belongs to the shell session
//! that opened it. The listener is on the loopback address only, as the C# restricts every
//! hot forward (`SshLocalForwardSpec.NormalizeLoopbackBindAddress`): the C# dialog offers no
//! other bind address.
//!
//! A forward can also come from the saved profile the shell opened from, as the C# opens a
//! profile's `-D`, `-R` and `-L` on a direct session: it is listed and closed like the others,
//! says nothing when it opens, and when it cannot be opened the failures of the batch are said
//! once, the shell staying up.
//!
//! A third kind, a remote forward (`ssh -R`), asks the server to listen on a port and sends
//! what it takes to a port of this computer. A user-typed live `-R` has no consent step, as in
//! the C# dialog: the consent there applies to a `-R` carried by a profile, not to one the
//! user asks for in the open session.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use heimdall_core::shared_sessions::is_valid_host;
use heimdall_ssh::socks::{self, Opener};
use heimdall_ssh::{ConnectError, RemoteForward, Tunnel, WeakConnection, local_forward};
use tokio::sync::mpsc;
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::error::UiError;

/// Lowest port, as the C# `InputValidator.ValidatePortRange`.
pub const PORT_MIN: u16 = 1;
/// Highest port.
pub const PORT_MAX: u16 = u16::MAX;
/// The remote host a new local forward starts with, as the C# dialog.
pub const DEFAULT_REMOTE_HOST: &str = "127.0.0.1";

/// Events held while the application reads them: a forward reports two or three.
const EVENT_BUFFER: usize = 4;

/// What a forward does with the connections it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ForwardMode {
    /// `-L`: each goes to one host and port, from the server.
    #[default]
    Local,
    /// `-D`: each says where it goes, as a SOCKS5 client does.
    Socks,
    /// `-R`: the server listens, and each connection it takes comes to a port of this
    /// computer.
    Remote,
}

/// A forward the user asked for, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ForwardSpec {
    /// A port of this computer whose connections go to `remote_host:remote_port`.
    Local {
        /// The port of the loopback address to listen on.
        local_port: u16,
        /// Where the connections go, from the server.
        remote_host: String,
        /// The port there.
        remote_port: u16,
    },
    /// A SOCKS5 proxy on a port of this computer.
    Socks {
        /// The port of the loopback address to listen on.
        local_port: u16,
    },
    /// A port the server listens on, on its own loopback address, whose connections come to
    /// `local_port` of this computer: the C# remote bind port and local target port.
    Remote {
        /// The port the server listens on.
        remote_port: u16,
        /// The port of this computer's loopback address the connections go to.
        local_port: u16,
    },
}

impl ForwardSpec {
    /// The port of this computer the forward names: the one it listens on for `-L` and
    /// `-D`, the one its connections go to for `-R`.
    #[must_use]
    pub fn local_port(&self) -> u16 {
        match self {
            Self::Local { local_port, .. }
            | Self::Socks { local_port }
            | Self::Remote { local_port, .. } => *local_port,
        }
    }

    /// The port of this computer the forward holds, when it holds one: a remote forward
    /// listens on the server alone.
    #[must_use]
    pub fn listening_port(&self) -> Option<u16> {
        match self {
            Self::Local { local_port, .. } | Self::Socks { local_port } => Some(*local_port),
            Self::Remote { .. } => None,
        }
    }

    /// Whether a profile has a field to keep the forward in, as the C# "Save as preset /
    /// profile": the SOCKS port for `-D`, the remote bind and target ports for `-R`, the list
    /// of local forwards for `-L`. Every kind has one.
    #[must_use]
    pub fn keeps_in_profile(&self) -> bool {
        matches!(
            self,
            Self::Local { .. } | Self::Socks { .. } | Self::Remote { .. }
        )
    }

    /// The port the status line names, as the C# `HotForwardStatusAdded`: the server's for a
    /// remote forward, this computer's otherwise.
    #[must_use]
    pub fn status_port(&self) -> u16 {
        match self {
            Self::Remote { remote_port, .. } => *remote_port,
            Self::Local { local_port, .. } | Self::Socks { local_port } => *local_port,
        }
    }

    /// The mode of the forward.
    #[must_use]
    pub fn mode(&self) -> ForwardMode {
        match self {
            Self::Local { .. } => ForwardMode::Local,
            Self::Socks { .. } => ForwardMode::Socks,
            Self::Remote { .. } => ForwardMode::Remote,
        }
    }
}

/// A field of the form the user types in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardField {
    /// The port of this computer: the listener of `-L` and `-D`, the target of `-R`.
    LocalPort,
    /// The host the connections go to, for a local forward.
    RemoteHost,
    /// The port the connections go to for a local forward, the one the server listens on for
    /// a remote forward.
    RemotePort,
    /// A name for the forward, optional.
    Label,
}

/// What stops a forward from being added, the first one found, in the C# order: the local
/// port, then the remote port, then the remote host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardProblem {
    /// A port is not a number from [`PORT_MIN`] to [`PORT_MAX`]: the C#
    /// `HotForwardErrInvalidPort`.
    Port,
    /// The remote host is not a host name or an address: the C# `HotForwardErrInvalidHost`.
    Host,
    /// The local port is one of a forward of this session already.
    LocalPortInUse(u16),
    /// The session is closed or gone: the C# "SSH session is not connected."
    NotConnected,
}

/// The form, as the user fills it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardForm {
    /// What the forward does.
    pub mode: ForwardMode,
    /// The port of this computer, as typed.
    pub local_port: String,
    /// The host the connections go to, as typed.
    pub remote_host: String,
    /// The port the connections go to, as typed.
    pub remote_port: String,
    /// A name, as typed.
    pub label: String,
}

impl Default for ForwardForm {
    fn default() -> Self {
        Self {
            mode: ForwardMode::Local,
            local_port: String::new(),
            remote_host: DEFAULT_REMOTE_HOST.to_owned(),
            remote_port: String::new(),
            label: String::new(),
        }
    }
}

/// A forward to add: what it does, and what the user called it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardRequest {
    /// What it does.
    pub spec: ForwardSpec,
    /// The name the user gave it, if any.
    pub label: Option<String>,
}

impl ForwardForm {
    /// Sets `field` to `value`.
    pub fn set(&mut self, field: ForwardField, value: String) {
        let slot = match field {
            ForwardField::LocalPort => &mut self.local_port,
            ForwardField::RemoteHost => &mut self.remote_host,
            ForwardField::RemotePort => &mut self.remote_port,
            ForwardField::Label => &mut self.label,
        };
        *slot = value;
    }

    /// The forward the form asks for, or the first thing wrong with it. `taken` are the local
    /// ports of the forwards the session has already.
    ///
    /// # Errors
    ///
    /// The first [`ForwardProblem`] found.
    pub fn request(&self, taken: &[u16]) -> Result<ForwardRequest, ForwardProblem> {
        let local_port = port(&self.local_port).ok_or(ForwardProblem::Port)?;
        let spec = match self.mode {
            ForwardMode::Socks => ForwardSpec::Socks { local_port },
            // Both ports are asked for, as the C# dialog: no default target.
            ForwardMode::Remote => ForwardSpec::Remote {
                remote_port: port(&self.remote_port).ok_or(ForwardProblem::Port)?,
                local_port,
            },
            ForwardMode::Local => {
                let remote_port = port(&self.remote_port).ok_or(ForwardProblem::Port)?;
                let remote_host = self.remote_host.trim();
                if !is_valid_host(remote_host) {
                    return Err(ForwardProblem::Host);
                }
                ForwardSpec::Local {
                    local_port,
                    remote_host: remote_host.to_owned(),
                    remote_port,
                }
            }
        };
        // A remote forward holds no port here: only a listener can clash.
        if spec.listening_port().is_some() && taken.contains(&local_port) {
            return Err(ForwardProblem::LocalPortInUse(local_port));
        }
        let label = self.label.trim();
        Ok(ForwardRequest {
            spec,
            label: (!label.is_empty()).then(|| label.to_owned()),
        })
    }
}

/// `text` as a port: digits alone, as the C# `NumberStyles.None`, from [`PORT_MIN`] to
/// [`PORT_MAX`].
fn port(text: &str) -> Option<u16> {
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|port| *port >= PORT_MIN)
}

/// Where a forward of a session came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardOrigin {
    /// The user added it in the panel.
    User,
    /// The saved profile the shell opened from carries it; the text says it as the C# does in
    /// its failure line (`-D 127.0.0.1:1080`, `-R 18091->18091`, `-L 8080:db:5432`).
    Profile(String),
}

/// A forward of a profile that could not be opened: what it was, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileForwardFailure {
    /// The forward, as the C# names it in its failure line.
    pub item: String,
    /// Why.
    pub reason: UiError,
}

/// A forward of a session, from its adding to its end; never given to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ForwardId(u64);

impl ForwardId {
    /// The identifier with this raw value, to name a forward in a row built elsewhere.
    #[must_use]
    pub fn new(value: u64) -> Self {
        Self(value)
    }

    /// The raw value, for logs.
    #[must_use]
    pub fn value(self) -> u64 {
        self.0
    }
}

/// Where a forward is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardState {
    /// Being opened: the port is not held yet.
    Opening,
    /// Listening at this address.
    Listening(SocketAddr),
    /// The server listens for it: a remote forward holds no address here.
    ServerListening,
}

/// A forward of the list: one row of the panel.
#[derive(Debug)]
pub struct SessionForward {
    /// Its identifier.
    pub id: ForwardId,
    /// What it does.
    pub spec: ForwardSpec,
    /// The name the user gave it.
    pub label: Option<String>,
    /// Where it is.
    pub state: ForwardState,
    /// Who asked for it.
    pub origin: ForwardOrigin,
    /// Closes the forward when it is dropped: removed from the list, or its tab closed.
    _stop: DropGuard,
    /// The fields as typed when it was added, put back in the form if it cannot be opened,
    /// so one value can be fixed instead of all typed again.
    typed: TypedFields,
}

/// A live forward of an open shell tab, as the Tunnels page lists it beside the tunnels
/// opened by hand: the C# session-bound rows, which only offer to close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionForwardRow {
    /// The tab whose session carries it.
    pub tab: crate::ids::TabId,
    /// The tab's title.
    pub title: String,
    /// The forward in that tab.
    pub id: ForwardId,
    /// What it does.
    pub spec: ForwardSpec,
    /// The name the user gave it.
    pub label: Option<String>,
    /// It can be kept as its profile's own: the user added it, the tab was opened from a saved
    /// profile, and the profile has a field for this kind. A forward the profile opened is
    /// already its own.
    pub savable: bool,
}

/// The fields of the form that adding a forward empties.
#[derive(Debug, Clone, Default)]
struct TypedFields {
    local_port: String,
    remote_port: String,
    label: String,
}

impl TypedFields {
    /// Whether none of the fields has anything typed in it.
    fn is_empty(&self) -> bool {
        self.local_port.is_empty() && self.remote_port.is_empty() && self.label.is_empty()
    }
}

/// What a forward reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardEvent {
    /// It listens at this address.
    Listening(SocketAddr),
    /// The server listens for it (`-R`).
    ServerListening,
    /// It could not be opened, for this reason.
    Failed(UiError),
    /// The connection it ran over ended: it is closed.
    Ended,
}

/// A forward to open over a session's connection.
#[derive(Debug)]
pub struct ForwardStart {
    /// The session's connection, held without keeping it open.
    pub connection: WeakConnection,
    /// What to open.
    pub spec: ForwardSpec,
    /// The loopback address a local forward listens on: `127.0.0.1` unless a profile's rule
    /// names `::1`.
    pub bind: IpAddr,
    /// Stops the forward.
    pub cancel: CancellationToken,
}

/// The forwards of a shell tab, and the form that adds one.
#[derive(Debug, Default)]
pub struct SessionForwards {
    /// The panel is shown.
    pub shown: bool,
    /// The session's connection, held without keeping it open; none for a tab that is not an
    /// SSH shell.
    pub connection: Option<WeakConnection>,
    /// The form.
    pub form: ForwardForm,
    /// Why the last attempt to add one was refused, or failed.
    pub problem: Option<ForwardFailure>,
    /// The forwards, in the order they were added.
    pub entries: Vec<SessionForward>,
    /// The forwards the profile asked for that have not answered yet, and what failed among
    /// the ones that have, said once when the last has answered.
    profile_batch: ProfileBatch,
    next: u64,
}

/// The forwards a profile opened for one connection, as they answer.
#[derive(Debug, Default)]
struct ProfileBatch {
    waiting: Vec<ForwardId>,
    failures: Vec<ProfileForwardFailure>,
}

/// Why a forward was not added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardFailure {
    /// The form was refused.
    Form(ForwardProblem),
    /// The forward could not be opened.
    Opening(UiError),
}

impl SessionForwards {
    /// Whether a forward can be added: an SSH shell whose session is open.
    #[must_use]
    pub fn available(&self) -> bool {
        self.connection
            .as_ref()
            .is_some_and(|connection| connection.upgrade().is_some())
    }

    /// The local ports the forwards of the session hold.
    #[must_use]
    pub fn ports(&self) -> Vec<u16> {
        self.entries
            .iter()
            .filter_map(|entry| entry.spec.listening_port())
            .collect()
    }

    /// Adds the forward the form asks for: its row, opening, and what opens it.
    ///
    /// # Errors
    ///
    /// The [`ForwardProblem`] that refuses it.
    pub fn add(&mut self) -> Result<(ForwardId, ForwardStart), ForwardProblem> {
        let connection = self
            .connection
            .clone()
            .filter(|connection| connection.upgrade().is_some())
            .ok_or(ForwardProblem::NotConnected)?;
        let request = self.form.request(&self.ports())?;
        self.next += 1;
        let id = ForwardId(self.next);
        let cancel = CancellationToken::new();
        self.entries.push(SessionForward {
            id,
            spec: request.spec.clone(),
            label: request.label,
            state: ForwardState::Opening,
            origin: ForwardOrigin::User,
            _stop: cancel.clone().drop_guard(),
            typed: TypedFields {
                local_port: std::mem::take(&mut self.form.local_port),
                remote_port: std::mem::take(&mut self.form.remote_port),
                label: std::mem::take(&mut self.form.label),
            },
        });
        // The next one is typed afresh: the ports and the name are its own.
        self.problem = None;
        Ok((
            id,
            ForwardStart {
                connection,
                spec: request.spec,
                bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                cancel,
            },
        ))
    }

    /// Adds a forward the saved profile carries, `item` naming it as the C# does in its failure
    /// line: its row, opening, and what opens it. The form is not touched, and a failure will
    /// not say itself there.
    ///
    /// # Errors
    ///
    /// [`ForwardProblem::NotConnected`] when the session is closed or gone.
    pub fn seed(
        &mut self,
        spec: ForwardSpec,
        bind: IpAddr,
        item: String,
    ) -> Result<(ForwardId, ForwardStart), ForwardProblem> {
        let connection = self
            .connection
            .clone()
            .filter(|connection| connection.upgrade().is_some())
            .ok_or(ForwardProblem::NotConnected)?;
        self.next += 1;
        let id = ForwardId(self.next);
        let cancel = CancellationToken::new();
        self.entries.push(SessionForward {
            id,
            spec: spec.clone(),
            label: None,
            state: ForwardState::Opening,
            origin: ForwardOrigin::Profile(item),
            _stop: cancel.clone().drop_guard(),
            typed: TypedFields::default(),
        });
        self.profile_batch.waiting.push(id);
        Ok((
            id,
            ForwardStart {
                connection,
                spec,
                bind,
                cancel,
            },
        ))
    }

    /// Whether forward `id` is one the profile asked for.
    #[must_use]
    pub fn is_from_profile(&self, id: ForwardId) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.id == id && matches!(entry.origin, ForwardOrigin::Profile(_)))
    }

    /// The forwards of the profile that failed, once every one of the batch has answered: one
    /// notice for the connection, as the C# one warning. `None` while one is still opening or
    /// when none failed.
    pub fn take_profile_failures(&mut self) -> Option<Vec<ProfileForwardFailure>> {
        let batch = &mut self.profile_batch;
        (batch.waiting.is_empty() && !batch.failures.is_empty())
            .then(|| std::mem::take(&mut batch.failures))
    }

    /// Applies what forward `id` reported. `true` when it still is in the list.
    pub fn apply(&mut self, id: ForwardId, event: ForwardEvent) -> bool {
        let Some(at) = self.entries.iter().position(|entry| entry.id == id) else {
            return false;
        };
        if let ForwardOrigin::Profile(item) = self.entries[at].origin.clone() {
            // Said once for the batch, never in the form and its problem line: the user typed
            // nothing, and the connection stays up.
            self.profile_batch.waiting.retain(|waiting| *waiting != id);
            match event {
                ForwardEvent::Listening(address) => {
                    self.entries[at].state = ForwardState::Listening(address);
                }
                ForwardEvent::ServerListening => {
                    self.entries[at].state = ForwardState::ServerListening;
                }
                ForwardEvent::Failed(reason) => {
                    self.entries.remove(at);
                    self.profile_batch
                        .failures
                        .push(ProfileForwardFailure { item, reason });
                }
                ForwardEvent::Ended => {
                    self.entries.remove(at);
                }
            }
            return true;
        }
        match event {
            ForwardEvent::Listening(address) => {
                self.entries[at].state = ForwardState::Listening(address);
            }
            ForwardEvent::ServerListening => {
                self.entries[at].state = ForwardState::ServerListening;
            }
            ForwardEvent::Failed(error) => {
                let failed = self.entries.remove(at);
                // Kept as typed so one value can be fixed, unless the next forward was
                // already started in the form.
                let current = TypedFields {
                    local_port: self.form.local_port.clone(),
                    remote_port: self.form.remote_port.clone(),
                    label: self.form.label.clone(),
                };
                if current.is_empty() {
                    self.form.local_port = failed.typed.local_port;
                    self.form.remote_port = failed.typed.remote_port;
                    self.form.label = failed.typed.label;
                }
                self.problem = Some(ForwardFailure::Opening(error));
            }
            ForwardEvent::Ended => {
                self.entries.remove(at);
            }
        }
        true
    }

    /// Closes forward `id`, the others and the shell staying. `false` when it is not there.
    pub fn remove(&mut self, id: ForwardId) -> bool {
        self.profile_batch.waiting.retain(|waiting| *waiting != id);
        let before = self.entries.len();
        self.entries.retain(|entry| entry.id != id);
        self.entries.len() != before
    }

    /// Closes every forward: the session ended.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.problem = None;
        self.profile_batch = ProfileBatch::default();
    }
}

/// Opens connections onward over a session's connection without keeping it open: a forward
/// that held it would keep a session its tab closed.
#[derive(Debug, Clone)]
struct SessionOpener(WeakConnection);

impl Opener for SessionOpener {
    type Stream = Tunnel;

    async fn open(&self, host: String, port: u16) -> Result<Tunnel, ConnectError> {
        // Held for this connection alone.
        let connection = self.0.upgrade().ok_or(ConnectError::Disconnected {
            server_message: None,
        })?;
        connection.open_tunnel(&host, port).await
    }
}

/// What a forward holds while it listens.
#[derive(Debug)]
enum Held {
    Local(local_forward::LocalForward),
    Socks(socks::Proxy),
    /// Dropped to tell the server to stop listening.
    Remote {
        _forward: RemoteForward,
    },
}

impl Held {
    /// The address this computer listens at; none for a remote forward.
    fn address(&self) -> Option<SocketAddr> {
        match self {
            Self::Local(forward) => Some(forward.address()),
            Self::Socks(proxy) => Some(proxy.address()),
            Self::Remote { .. } => None,
        }
    }
}

/// Opens the forward `start` asks for: [`ForwardEvent::Listening`] (or
/// [`ForwardEvent::ServerListening`] for a remote one), then
/// [`ForwardEvent::Ended`] should the connection go; or [`ForwardEvent::Failed`]. It ends
/// when the stream is dropped or `start.cancel` is.
pub fn forward_events(start: ForwardStart) -> impl Stream<Item = ForwardEvent> + Send + 'static {
    let (events, receiver) = mpsc::channel(EVENT_BUFFER);
    tokio::spawn(run(start, events));
    ReceiverStream::new(receiver)
}

/// Why this computer could not listen on `port`, said as the C# does.
fn not_listening(error: &std::io::Error, port: u16) -> UiError {
    log::warn!(
        "a session forward could not listen on port {port}: {:?}",
        error.kind()
    );
    if local_forward::port_unavailable(error) {
        UiError::LocalPortUnavailable { port }
    } else {
        UiError::network(error)
    }
}

async fn run(start: ForwardStart, events: mpsc::Sender<ForwardEvent>) {
    let ForwardStart {
        connection,
        spec,
        bind,
        cancel,
    } = start;
    let Some(strong) = connection.upgrade() else {
        let _ = events
            .send(ForwardEvent::Failed(UiError::ConnectionLost))
            .await;
        return;
    };
    let ended = strong.closed();
    let port = spec.status_port();
    let held = match spec {
        ForwardSpec::Remote {
            remote_port,
            local_port,
        } => {
            // The request goes over this connection; the guard it returns keeps the server
            // listening until it is dropped.
            let asked = strong.forward_remote(remote_port, local_port).await;
            drop(strong);
            asked
                .map(|forward| Held::Remote { _forward: forward })
                .map_err(|error| {
                    log::warn!("the server would not listen for a session forward on port {port}");
                    UiError::from(error)
                })
        }
        ForwardSpec::Local {
            remote_host,
            remote_port,
            local_port,
        } => {
            drop(strong);
            let opener = Arc::new(SessionOpener(connection));
            local_forward::start_on_address(
                opener,
                remote_host,
                remote_port,
                bind,
                Some(local_port),
            )
            .await
            .map(Held::Local)
            .map_err(|error| not_listening(&error, local_port))
        }
        ForwardSpec::Socks { local_port } => {
            drop(strong);
            let opener = Arc::new(SessionOpener(connection));
            socks::start(local_port, opener)
                .await
                .map(Held::Socks)
                .map_err(|error| not_listening(&error, local_port))
        }
    };
    let held = match held {
        Ok(held) => held,
        Err(failed) => {
            let _ = events.send(ForwardEvent::Failed(failed)).await;
            return;
        }
    };
    let opened = if let Some(address) = held.address() {
        log::info!("session forward listening at {address}");
        ForwardEvent::Listening(address)
    } else {
        log::info!("session forward on the server's port {port} in place");
        ForwardEvent::ServerListening
    };
    if events.send(opened).await.is_err() {
        return;
    }
    tokio::select! {
        () = cancel.cancelled() => log::info!("session forward on port {port} closed"),
        () = ended => {
            log::info!("session forward on port {port} closed: its connection ended");
            let _ = events.send(ForwardEvent::Ended).await;
        }
        () = events.closed() => {}
    }
    // The listener and every connection it carries end here.
    drop(held);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(mode: ForwardMode, local: &str, host: &str, remote: &str) -> ForwardForm {
        ForwardForm {
            mode,
            local_port: local.to_owned(),
            remote_host: host.to_owned(),
            remote_port: remote.to_owned(),
            label: String::new(),
        }
    }

    #[test]
    fn a_new_form_listens_for_a_local_forward_to_the_loopback_of_the_server() {
        let form = ForwardForm::default();
        assert_eq!(form.mode, ForwardMode::Local);
        assert_eq!(form.remote_host, "127.0.0.1");
        assert!(form.local_port.is_empty() && form.remote_port.is_empty());
    }

    #[test]
    fn a_local_forward_is_checked_and_its_text_trimmed() {
        let mut filled = form(ForwardMode::Local, " 8080 ", " db.internal ", "5432");
        filled.label = "  database ".to_owned();
        let request = filled.request(&[]).expect("valid");
        assert_eq!(
            request.spec,
            ForwardSpec::Local {
                local_port: 8080,
                remote_host: "db.internal".to_owned(),
                remote_port: 5432,
            }
        );
        assert_eq!(request.label.as_deref(), Some("database"));
        filled.label = "   ".to_owned();
        assert_eq!(filled.request(&[]).expect("valid").label, None);
    }

    #[test]
    fn a_socks_forward_needs_its_local_port_alone() {
        let request = form(ForwardMode::Socks, "1080", "", "")
            .request(&[])
            .expect("valid");
        assert_eq!(request.spec, ForwardSpec::Socks { local_port: 1080 });
        assert_eq!(request.spec.mode(), ForwardMode::Socks);
    }

    #[test]
    fn a_port_is_digits_from_1_to_65535_as_the_csharp_checks_it() {
        for refused in [
            "",
            "0",
            "65536",
            "-1",
            "+80",
            "80a",
            "8 0",
            "1.5",
            "99999999999",
        ] {
            assert_eq!(
                form(ForwardMode::Socks, refused, "", "").request(&[]),
                Err(ForwardProblem::Port),
                "{refused:?}"
            );
        }
        for accepted in ["1", "65535", "  22  "] {
            assert!(
                form(ForwardMode::Socks, accepted, "", "")
                    .request(&[])
                    .is_ok(),
                "{accepted:?}"
            );
        }
    }

    #[test]
    fn the_first_problem_is_said_in_the_csharp_order() {
        // Both ports wrong: said as a port; a wrong host after good ports.
        assert_eq!(
            form(ForwardMode::Local, "x", "bad host", "y").request(&[]),
            Err(ForwardProblem::Port)
        );
        assert_eq!(
            form(ForwardMode::Local, "8080", "bad host", "x").request(&[]),
            Err(ForwardProblem::Port)
        );
        assert_eq!(
            form(ForwardMode::Local, "8080", "bad host", "80").request(&[]),
            Err(ForwardProblem::Host)
        );
        assert_eq!(
            form(ForwardMode::Local, "8080", "", "80").request(&[]),
            Err(ForwardProblem::Host)
        );
    }

    #[test]
    fn a_remote_port_is_not_asked_for_a_socks_forward_and_a_host_neither() {
        assert!(
            form(ForwardMode::Socks, "1080", "not a host", "nope")
                .request(&[])
                .is_ok()
        );
    }

    #[test]
    fn a_host_is_a_name_or_an_address() {
        for accepted in ["db.internal", "10.0.0.5", "::1", "[::1]", "localhost"] {
            assert!(
                form(ForwardMode::Local, "8080", accepted, "80")
                    .request(&[])
                    .is_ok(),
                "{accepted:?}"
            );
        }
        for refused in ["a b", "-x.com", "a;b", "300.1.1.1", "db..internal"] {
            assert_eq!(
                form(ForwardMode::Local, "8080", refused, "80").request(&[]),
                Err(ForwardProblem::Host),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_local_port_a_forward_of_the_session_holds_is_refused() {
        assert_eq!(
            form(ForwardMode::Socks, "1080", "", "").request(&[8080, 1080]),
            Err(ForwardProblem::LocalPortInUse(1080))
        );
        assert!(
            form(ForwardMode::Socks, "1081", "", "")
                .request(&[8080, 1080])
                .is_ok()
        );
    }

    #[test]
    fn a_forward_is_added_to_a_session_that_is_open_only() {
        let mut forwards = SessionForwards {
            form: form(ForwardMode::Socks, "1080", "", ""),
            ..SessionForwards::default()
        };
        assert!(matches!(forwards.add(), Err(ForwardProblem::NotConnected)));
        assert!(forwards.entries.is_empty());
        assert!(!forwards.available());
    }

    #[test]
    fn a_remote_forward_needs_both_ports_the_target_here_first() {
        let remote = form(ForwardMode::Remote, "8080", "ignored host", "9000")
            .request(&[])
            .expect("valid");
        assert_eq!(
            remote.spec,
            ForwardSpec::Remote {
                remote_port: 9000,
                local_port: 8080,
            }
        );
        assert_eq!(remote.spec.mode(), ForwardMode::Remote);
        assert_eq!(remote.spec.local_port(), 8080);
        // The status line names the server's port, as the C#.
        assert_eq!(remote.spec.status_port(), 9000);
        for (local, remote) in [("", "9000"), ("8080", ""), ("0", "9000"), ("8080", "65536")] {
            assert_eq!(
                form(ForwardMode::Remote, local, "", remote).request(&[]),
                Err(ForwardProblem::Port),
                "{local:?} {remote:?}"
            );
        }
    }

    #[test]
    fn a_remote_forward_clashes_with_no_listener_of_the_session() {
        // Its local port is a target, not a port it holds.
        assert!(
            form(ForwardMode::Remote, "1080", "", "9000")
                .request(&[1080])
                .is_ok()
        );
        let spec = ForwardSpec::Remote {
            remote_port: 9000,
            local_port: 1080,
        };
        assert_eq!(spec.listening_port(), None);
        assert!(spec.keeps_in_profile());
        assert_eq!(
            ForwardSpec::Socks { local_port: 1080 }.listening_port(),
            Some(1080)
        );
    }

    #[test]
    fn every_kind_of_forward_has_a_field_in_the_profile_to_be_kept_in() {
        assert!(ForwardSpec::Socks { local_port: 1080 }.keeps_in_profile());
        assert!(
            ForwardSpec::Local {
                local_port: 1,
                remote_host: "db".to_owned(),
                remote_port: 2,
            }
            .keeps_in_profile()
        );
    }
}
