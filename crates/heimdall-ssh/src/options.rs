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

//! Connection settings and their defaults.

use crate::run_trust::RunTrust;
use crate::secret::Secret;
use crate::startup_gate::StartupGate;
use crate::x11::X11Display;
use heimdall_core::profile::ProfileId;
use heimdall_core::settings::AgentPreference;
use heimdall_core::ssh_policy::{CryptoPolicy, Refusal};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

/// Time allowed for the TCP connection plus the key exchange. No human wait falls inside it.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Time allowed for one answer from the user. Below the 120 s `LoginGraceTime` default of
/// OpenSSH, so the client gives up before the server silently drops the connection.
pub const DEFAULT_PROMPT_TIMEOUT: Duration = Duration::from_secs(110);

/// Time allowed to a security key to be touched once the agent was asked to sign. The C# waits
/// 30 s; a key that requires a PIN asks for it first, in a Windows dialog, so this is longer.
pub const DEFAULT_SECURITY_KEY_TIMEOUT: Duration = Duration::from_secs(60);

/// Interval between keepalive requests once authenticated.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Unanswered keepalives before the connection is considered dead.
pub const DEFAULT_KEEPALIVE_MAX: usize = 3;

/// `TERM` announced to the server.
pub const DEFAULT_TERMINAL_TYPE: &str = "xterm-256color";

/// Terminal size used until the UI reports the real one.
pub const DEFAULT_TERMINAL_SIZE: TerminalSize = TerminalSize {
    cols: 80,
    rows: 24,
    pixel_width: 0,
    pixel_height: 0,
};

/// Size of a terminal, in character cells and optionally in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSize {
    /// Columns.
    pub cols: u32,
    /// Rows.
    pub rows: u32,
    /// Width in pixels, 0 when unknown.
    pub pixel_width: u32,
    /// Height in pixels, 0 when unknown.
    pub pixel_height: u32,
}

/// Where to look for an SSH agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentSource {
    /// Do not use an agent.
    Disabled,
    /// The platform's usual places: `SSH_AUTH_SOCK` on Unix; on Windows `SSH_AUTH_SOCK` when
    /// it names a pipe, then the OpenSSH agent pipe and Pageant in the order, or alone, as
    /// the preference says. Every one reachable offers its keys.
    Auto(AgentPreference),
    /// A Unix socket or a Windows named pipe given explicitly.
    Path(PathBuf),
    /// Several agents given explicitly, their keys offered in this order.
    Paths(Vec<PathBuf>),
}

/// Settings of one connection.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// Limit on TCP connect plus key exchange.
    pub connect_timeout: Duration,
    /// Limit on each answer from the user.
    pub prompt_timeout: Duration,
    /// Limit on a security key's touch, once an agent was asked to sign for it. Any other
    /// agent signature is bounded by `prompt_timeout`: those agents may ask the user too.
    pub security_key_timeout: Duration,
    /// Keepalive interval once authenticated.
    pub keepalive_interval: Duration,
    /// Unanswered keepalives tolerated.
    pub keepalive_max: usize,
    /// `TERM` announced to the server.
    pub terminal_type: String,
    /// Size of the PTY at creation.
    pub initial_size: TerminalSize,
    /// The `known_hosts` file owned by Heimdall-rs.
    pub known_hosts: PathBuf,
    /// Where to look for an SSH agent.
    pub agent: AgentSource,
    /// Forward the agent to the server's shell (`ssh -A`), as the C# "Forward SSH agent".
    pub forward_agent: bool,
    /// Compress the traffic of every connection on the way (`ssh -C`), as the C# "Enable
    /// compression".
    pub compression: bool,
    /// Keys trusted for this run only, counted as recorded beside `known_hosts`.
    pub run_trust: RunTrust,
    /// Forward X11 to this display from the server's shell (`ssh -X`); `None` forwards
    /// nothing. Never asked on a gateway: only the shell of the server asks.
    pub x11: Option<X11Display>,
    /// The password of the outbound proxy each profile or gateway goes through, when one is
    /// saved for it; the profile file holds none. A proxy that asks for one it was not given
    /// refuses the connection, which is then said as a refused proxy.
    pub proxy_passwords: HashMap<ProfileId, Secret>,
    /// Time allowed to an outbound proxy for its handshake, once connected to it.
    pub proxy_handshake_timeout: Duration,
    /// Closed while the startup merge of the user's revocations runs: every dial waits for it
    /// to open first. Open unless the application closed it.
    pub startup_gate: StartupGate,

    /// The SSH agent key each profile or gateway is limited to, as its OpenSSH SHA-256
    /// fingerprint (`SHA256:...`, the form `ssh-add -l` prints). A hop with an entry offers
    /// that key alone from the agents, and fails when no agent holds it; a hop with none offers
    /// the agents' keys as before. A malformed value matches no key, so it limits to nothing
    /// rather than widening to every key.
    pub agent_keys: HashMap<ProfileId, String>,

    /// The resolved crypto policy of every hop, by the identifier of its profile or gateway.
    /// `None` offers what each profile says, as without policies; once given, a hop with no
    /// entry is refused before anything is dialled.
    pub crypto: Option<HashMap<ProfileId, CryptoPolicy>>,

    /// The hops no policy can be resolved for, and why: each is refused before anything is
    /// dialled.
    pub crypto_refused: HashMap<ProfileId, Refusal>,
}

impl ConnectOptions {
    /// Defaults, with host keys recorded in `known_hosts`.
    #[must_use]
    pub fn new(known_hosts: PathBuf) -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            prompt_timeout: DEFAULT_PROMPT_TIMEOUT,
            security_key_timeout: DEFAULT_SECURITY_KEY_TIMEOUT,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            keepalive_max: DEFAULT_KEEPALIVE_MAX,
            terminal_type: DEFAULT_TERMINAL_TYPE.to_owned(),
            initial_size: DEFAULT_TERMINAL_SIZE,
            known_hosts,
            agent: AgentSource::Auto(AgentPreference::default()),
            run_trust: RunTrust::default(),
            forward_agent: false,
            compression: false,
            x11: None,
            proxy_passwords: HashMap::new(),
            proxy_handshake_timeout: heimdall_net::proxy::DEFAULT_HANDSHAKE_TIMEOUT,
            startup_gate: StartupGate::default(),
            agent_keys: HashMap::new(),
            crypto: None,
            crypto_refused: HashMap::new(),
        }
    }
}
