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

//! The outbound proxy an SSH profile or gateway reaches its server through, as the C#
//! `SshProxyType`, `SshProxyHost`, `SshProxyPort` and `SshProxyUsername` of a server and of a
//! gateway.
//!
//! The password is not here: the profile file holds none. It is kept in the vault, in the
//! entry [`proxy_password_entry`] names, bound to the proxy it was saved for (see
//! [`crate::credentials`]).

use serde::{Deserialize, Serialize};

use crate::profile::ProfileId;

/// Prefix of the vault entries holding a profile's proxy password.
const PROXY_PASSWORD_ENTRY_PREFIX: &str = "proxy-password/";

/// The C# `SshProxyType` numbers: `None` 0, `Http` 1, `Socks5` 2, `Socks4` 3.
const CSHARP_HTTP: i64 = 1;
const CSHARP_SOCKS5: i64 = 2;
const CSHARP_SOCKS4: i64 = 3;

/// The protocol of an outbound proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyType {
    /// No proxy: the connection goes out directly, as the C# `None`.
    #[default]
    None,
    /// HTTP CONNECT, with Basic authentication when a user name is given.
    Http,
    /// SOCKS4: an IPv4 address and a user id.
    Socks4,
    /// `SOCKS4a`: as SOCKS4, a host name left to the proxy to look up. The C# has no such type.
    Socks4a,
    /// SOCKS5, with no authentication or a user name and password.
    Socks5,
}

impl ProxyType {
    /// Every type, in the order the form lists them.
    pub const ALL: [Self; 5] = [
        Self::None,
        Self::Http,
        Self::Socks4,
        Self::Socks4a,
        Self::Socks5,
    ];

    /// Whether it is [`ProxyType::None`].
    #[must_use]
    pub fn is_none(&self) -> bool {
        *self == Self::None
    }

    /// The type a C# `SshProxyType` number names; `None` for one the C# does not define.
    #[must_use]
    pub fn from_csharp_number(number: i64) -> Option<Self> {
        match number {
            0 => Some(Self::None),
            CSHARP_HTTP => Some(Self::Http),
            CSHARP_SOCKS5 => Some(Self::Socks5),
            CSHARP_SOCKS4 => Some(Self::Socks4),
            _ => None,
        }
    }

    /// The type a C# `SshProxyType` name gives, whatever its case; `None` for another name.
    #[must_use]
    pub fn from_csharp_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "http" => Some(Self::Http),
            "socks5" => Some(Self::Socks5),
            "socks4" => Some(Self::Socks4),
            _ => None,
        }
    }

    /// The C# `SshProxyType` number of this type, for an export the C# reads. `SOCKS4a`, which
    /// the C# lacks, goes as SOCKS4: read back, the server name is then looked up on this
    /// side, not by the proxy. The export dialog says so.
    #[must_use]
    pub fn csharp_number(self) -> i64 {
        match self {
            Self::None => 0,
            Self::Http => CSHARP_HTTP,
            Self::Socks5 => CSHARP_SOCKS5,
            Self::Socks4 | Self::Socks4a => CSHARP_SOCKS4,
        }
    }
}

/// The proxy a connection goes out through. Written down only when a type is chosen, so a
/// profile saved before the proxy existed reads, and is written, as having none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySettings {
    /// The protocol; [`ProxyType::None`] connects directly.
    #[serde(
        default,
        rename = "proxy_type",
        skip_serializing_if = "ProxyType::is_none"
    )]
    pub kind: ProxyType,
    /// The proxy's host name or address.
    #[serde(
        default,
        rename = "proxy_host",
        skip_serializing_if = "String::is_empty"
    )]
    pub host: String,
    /// The proxy's port; 0 is none chosen yet.
    #[serde(default, rename = "proxy_port", skip_serializing_if = "is_zero")]
    pub port: u16,
    /// The account the proxy asks for, if any; its password is in the vault.
    #[serde(
        default,
        rename = "proxy_username",
        skip_serializing_if = "Option::is_none"
    )]
    pub username: Option<String>,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature serde's skip_serializing_if calls"
)]
fn is_zero(port: &u16) -> bool {
    *port == 0
}

/// Why a proxy that is turned on cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyIncomplete {
    /// No host.
    Host,
    /// No port, or none a connection can use.
    Port,
}

impl ProxySettings {
    /// Whether the connection goes out directly.
    #[must_use]
    pub fn is_none(&self) -> bool {
        self.kind.is_none()
    }

    /// The proxy's host and port, or why a proxy that is on cannot be used: the C# refuses a
    /// connection then, it never goes out directly in its place. `Ok(None)` is no proxy.
    ///
    /// # Errors
    ///
    /// [`ProxyIncomplete`] for a proxy without a host or a port.
    pub fn endpoint(&self) -> Result<Option<(&str, u16)>, ProxyIncomplete> {
        if self.is_none() {
            return Ok(None);
        }
        let host = self.host.trim();
        if host.is_empty() {
            return Err(ProxyIncomplete::Host);
        }
        if self.port == 0 {
            return Err(ProxyIncomplete::Port);
        }
        Ok(Some((host, self.port)))
    }

    /// The account the proxy is given, when one is named.
    #[must_use]
    pub fn account(&self) -> Option<&str> {
        self.username.as_deref().filter(|name| !name.is_empty())
    }
}

/// Name of the vault entry holding the password of the proxy `profile` goes through.
#[must_use]
pub fn proxy_password_entry(profile: &ProfileId) -> String {
    format!("{PROXY_PASSWORD_ENTRY_PREFIX}{}", profile.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_without_a_proxy_writes_none_of_it() {
        let text = serde_json::to_string(&ProxySettings::default()).expect("json");
        assert_eq!(text, "{}");
        let back: ProxySettings = serde_json::from_str("{}").expect("old file");
        assert_eq!(back, ProxySettings::default());
        assert!(back.is_none());
        assert_eq!(back.endpoint(), Ok(None));
    }

    #[test]
    fn a_proxy_round_trips() {
        let proxy = ProxySettings {
            kind: ProxyType::Socks4a,
            host: "p.lab".to_owned(),
            port: 1080,
            username: Some("alice".to_owned()),
        };
        let text = serde_json::to_string(&proxy).expect("json");
        assert!(!text.contains("password"), "{text}");
        let back: ProxySettings = serde_json::from_str(&text).expect("back");
        assert_eq!(back, proxy);
        assert_eq!(back.endpoint(), Ok(Some(("p.lab", 1080))));
        assert_eq!(back.account(), Some("alice"));
    }

    #[test]
    fn a_proxy_that_is_on_without_host_or_port_is_incomplete_never_direct() {
        let mut proxy = ProxySettings {
            kind: ProxyType::Http,
            ..ProxySettings::default()
        };
        assert_eq!(proxy.endpoint(), Err(ProxyIncomplete::Host));
        proxy.host = "  ".to_owned();
        assert_eq!(proxy.endpoint(), Err(ProxyIncomplete::Host));
        proxy.host = "p.lab".to_owned();
        assert_eq!(proxy.endpoint(), Err(ProxyIncomplete::Port));
    }

    #[test]
    fn the_csharp_numbers_and_names_map_to_the_types() {
        assert_eq!(ProxyType::from_csharp_number(0), Some(ProxyType::None));
        assert_eq!(ProxyType::from_csharp_number(1), Some(ProxyType::Http));
        assert_eq!(ProxyType::from_csharp_number(2), Some(ProxyType::Socks5));
        assert_eq!(ProxyType::from_csharp_number(3), Some(ProxyType::Socks4));
        assert_eq!(ProxyType::from_csharp_number(4), None);
        assert_eq!(ProxyType::from_csharp_name("HTTP"), Some(ProxyType::Http));
        assert_eq!(
            ProxyType::from_csharp_name("Socks5"),
            Some(ProxyType::Socks5)
        );
        assert_eq!(
            ProxyType::from_csharp_name("socks4"),
            Some(ProxyType::Socks4)
        );
        assert_eq!(ProxyType::from_csharp_name("ssh"), None);
        assert_eq!(ProxyType::Socks4a.csharp_number(), 3);
        for kind in ProxyType::ALL {
            let _ = kind.csharp_number();
        }
    }

    #[test]
    fn the_password_entry_is_its_own() {
        let id = ProfileId::new("p1");
        assert_eq!(proxy_password_entry(&id), "proxy-password/p1");
        assert_ne!(
            proxy_password_entry(&id),
            crate::credentials::password_entry(&id)
        );
    }
}
