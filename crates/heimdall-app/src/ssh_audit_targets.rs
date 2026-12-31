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

//! The servers an audit of several SSH servers reaches: the saved SSH and SFTP sessions that
//! were ticked, and the `host[:port]` lines typed, each with the route it is reached by.
//!
//! Only the user's own sessions are listed, never those of a shared source, and no secret is
//! read here. A gateway chosen is never replaced by a direct connection: a route that cannot
//! be made is said, not gone around.

use std::fmt;

use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::tools::net_host::checked_host;
use heimdall_core::tools::net_input::parse_port;

use crate::{App, visible_text};

/// The most servers audited at once; more are refused, never cut short.
pub const MAX_AUDIT_TARGETS: usize = 200;

/// The port of a typed line that names none.
const DEFAULT_PORT: u16 = 22;

/// A saved session the audit offers.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditSession {
    /// The session.
    pub id: ProfileId,
    /// Its name, or its host when unnamed.
    pub name: String,
    /// Its host and port, as shown.
    pub endpoint: String,
}

impl fmt::Debug for AuditSession {
    /// Names and hosts are not shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditSession").finish_non_exhaustive()
    }
}

/// A gateway of a route, as listed: who is signed in to on the way.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditHop {
    /// The gateway.
    pub id: ProfileId,
    /// Its name.
    pub name: String,
    /// Its host.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The account signed in with, when one is named.
    pub username: Option<String>,
}

impl fmt::Debug for AuditHop {
    /// Names and hosts are not shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditHop").finish_non_exhaustive()
    }
}

/// A host and port as shown, an IPv6 address in brackets.
#[must_use]
pub fn audit_endpoint(host: &str, port: u16) -> String {
    let host = visible_text(host);
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// How a server is reached.
#[derive(Clone, PartialEq, Eq)]
pub enum AuditPath {
    /// From this computer.
    Direct,
    /// Through a gateway.
    Via {
        /// The gateway.
        gateway: ProfileId,
        /// Its name.
        name: String,
        /// Every gateway signed in to, the first reached first, `gateway` last.
        chain: Vec<AuditHop>,
    },
    /// Through a gateway whose route cannot be made: the server is not reached.
    Missing(ProfileId),
    /// Through an outbound proxy, which the audit does not speak: the server is not reached.
    Proxy,
}

impl AuditPath {
    /// The gateway the server is reached through, or was to be.
    #[must_use]
    pub const fn gateway(&self) -> Option<&ProfileId> {
        match self {
            Self::Via { gateway, .. } | Self::Missing(gateway) => Some(gateway),
            Self::Direct | Self::Proxy => None,
        }
    }
}

impl fmt::Debug for AuditPath {
    /// Gateway names are not shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Direct => "Direct",
            Self::Via { .. } => "Via",
            Self::Missing(_) => "Missing",
            Self::Proxy => "Proxy",
        })
    }
}

/// A server to audit, as listed before the run starts.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditTarget {
    /// The session's name, or the typed server.
    pub name: String,
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
    /// How it is reached.
    pub path: AuditPath,
}

impl fmt::Debug for AuditTarget {
    /// Names and hosts are not shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditTarget")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Why no list of servers can be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    /// Nothing ticked and nothing typed.
    Nothing,
    /// More servers than [`MAX_AUDIT_TARGETS`]: how many.
    TooMany(usize),
    /// The typed line of this number is not a server.
    Line(usize),
}

/// A typed line as a host and port: `host`, `host:port`, `[v6]:port` or a bare IPv6 address.
fn typed_server(line: &str) -> Option<(String, u16)> {
    let (host, port) = if line.starts_with('[') {
        match line.split_once("]:") {
            Some((inner, port)) => (format!("{inner}]"), Some(port)),
            None => (line.to_owned(), None),
        }
    } else {
        match line.split_once(':') {
            // One colon separates the port; more are an IPv6 address.
            Some((host, port)) if !port.contains(':') => (host.to_owned(), Some(port)),
            _ => (line.to_owned(), None),
        }
    };
    let port = match port {
        Some(port) => parse_port(port)?,
        None => DEFAULT_PORT,
    };
    Some((checked_host(&host)?, port))
}

/// What a session or a typed server is called.
fn label(name: &str, host: &str) -> String {
    let name = name.trim();
    visible_text(if name.is_empty() { host } else { name })
}

impl App {
    /// The saved SSH and SFTP sessions an audit can tick.
    #[must_use]
    pub fn ssh_audit_sessions(&self) -> Vec<AuditSession> {
        self.profiles()
            .iter()
            .map(|profile| AuditSession {
                id: profile.id.clone(),
                name: label(&profile.name, &profile.host),
                endpoint: audit_endpoint(&profile.host, profile.port),
            })
            .collect()
    }

    /// The path through `gateway`.
    fn audit_path_via(&self, gateway: &ProfileId) -> AuditPath {
        let own = self.gateways().iter().find(|own| own.id == *gateway);
        match (own, self.gateway_chain(gateway)) {
            (Some(own), Some(chain)) => AuditPath::Via {
                gateway: gateway.clone(),
                name: label(&own.name, &own.host),
                chain: chain
                    .into_iter()
                    .map(|hop| AuditHop {
                        name: label(&hop.name, &hop.host),
                        host: hop.host,
                        port: hop.port,
                        username: hop.username.as_deref().map(visible_text),
                        id: hop.id,
                    })
                    .collect(),
            },
            _ => AuditPath::Missing(gateway.clone()),
        }
    }

    /// The path of a saved session: its own gateway, else `chosen`, else direct, and nothing
    /// for a session that leaves through a proxy and no gateway.
    fn audit_path_of(&self, profile: &SshProfile, chosen: Option<&ProfileId>) -> AuditPath {
        match profile.gateway.as_ref().or(chosen) {
            Some(gateway) => self.audit_path_via(gateway),
            None if profile.proxy.is_none() => AuditPath::Direct,
            None => AuditPath::Proxy,
        }
    }

    /// The servers to audit: the sessions of `ticked`, then the lines of `typed`, the latter
    /// through `chosen` when a gateway is picked.
    ///
    /// # Errors
    ///
    /// See [`TargetError`].
    pub fn ssh_audit_targets(
        &self,
        ticked: &[ProfileId],
        typed: &str,
        chosen: Option<&ProfileId>,
    ) -> Result<Vec<AuditTarget>, TargetError> {
        let mut targets: Vec<AuditTarget> = self
            .profiles()
            .iter()
            .filter(|profile| ticked.contains(&profile.id))
            .map(|profile| AuditTarget {
                name: label(&profile.name, &profile.host),
                host: checked_host(&profile.host).unwrap_or_else(|| profile.host.clone()),
                port: profile.port,
                path: self.audit_path_of(profile, chosen),
            })
            .collect();
        for (number, line) in typed.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (host, port) = typed_server(line).ok_or(TargetError::Line(number + 1))?;
            targets.push(AuditTarget {
                name: audit_endpoint(&host, port),
                host,
                port,
                path: chosen.map_or(AuditPath::Direct, |g| self.audit_path_via(g)),
            });
        }
        match targets.len() {
            0 => Err(TargetError::Nothing),
            count if count > MAX_AUDIT_TARGETS => Err(TargetError::TooMany(count)),
            _ => Ok(targets),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_line_is_a_host_with_an_optional_port() {
        let read = |line| typed_server(line);
        assert_eq!(read("srv.corp"), Some(("srv.corp".to_owned(), 22)));
        assert_eq!(read("srv.corp:2222"), Some(("srv.corp".to_owned(), 2222)));
        assert_eq!(read("[::1]:2222"), Some(("::1".to_owned(), 2222)));
        assert_eq!(read("[::1]"), Some(("::1".to_owned(), 22)));
        assert_eq!(read("fe80::1"), Some(("fe80::1".to_owned(), 22)));
        for bad in ["bad host", "srv:0", "srv:x", ":22", "-oProxyCommand=x"] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }
}
