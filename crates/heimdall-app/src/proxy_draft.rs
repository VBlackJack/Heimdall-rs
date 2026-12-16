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

//! The outbound proxy fields of a profile form and of a gateway dialog, as the C#
//! "Outbound Proxy" group of its server and gateway dialogs: the type, the host and port, an
//! account and its password.
//!
//! The password is typed here and goes to the vault when the form is saved; it is never part
//! of the profile, and never shown in a `Debug` output.

use std::fmt;

use heimdall_core::proxy::{ProxySettings, ProxyType};
use zeroize::Zeroizing;

use crate::profile_draft::{DraftError, ProfileField, SavedSecret, host};

/// The port a new HTTP CONNECT proxy is given in the form: the one most proxies listen on.
pub const SUGGESTED_HTTP_PROXY_PORT: u16 = 8080;

/// The port a new SOCKS proxy is given in the form: the one SOCKS has been assigned.
pub const SUGGESTED_SOCKS_PROXY_PORT: u16 = 1080;

/// What was typed into a password field: wiped when dropped, and never in a `Debug` output.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TypedSecret(Zeroizing<String>);

impl TypedSecret {
    /// The text, for the one call that saves it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Replaces the text.
    pub fn set(&mut self, value: String) {
        self.0 = Zeroizing::new(value);
    }
}

impl fmt::Debug for TypedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TypedSecret(<redacted>)")
    }
}

/// The outbound proxy of a form, as typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyDraft {
    /// The protocol; [`ProxyType::None`] connects directly.
    pub kind: ProxyType,
    /// The proxy's host.
    pub host: String,
    /// The proxy's port.
    pub port: String,
    /// The account, empty for none.
    pub username: String,
    /// The password typed; empty keeps the saved one.
    pub password: TypedSecret,
    /// A password is saved for this proxy: the form says so, its field stays empty.
    pub saved: SavedSecret,
}

impl ProxyDraft {
    /// The form of a proxy already saved.
    #[must_use]
    pub fn of(settings: &ProxySettings) -> Self {
        Self {
            kind: settings.kind,
            host: settings.host.clone(),
            port: if settings.port == 0 {
                String::new()
            } else {
                settings.port.to_string()
            },
            username: settings.username.clone().unwrap_or_default(),
            password: TypedSecret::default(),
            saved: SavedSecret::Absent,
        }
    }

    /// The port a proxy of `kind` is suggested; `None` for none.
    #[must_use]
    pub fn suggested_port(kind: ProxyType) -> Option<u16> {
        match kind {
            ProxyType::None => None,
            ProxyType::Http => Some(SUGGESTED_HTTP_PROXY_PORT),
            ProxyType::Socks4 | ProxyType::Socks4a | ProxyType::Socks5 => {
                Some(SUGGESTED_SOCKS_PROXY_PORT)
            }
        }
    }

    /// Chooses the protocol. A port not yet typed takes the one suggested for it, and one
    /// that is still the suggestion of the type left follows the new type.
    pub fn choose(&mut self, kind: ProxyType) {
        let old = Self::suggested_port(self.kind).map(|port| port.to_string());
        let untouched = self.port.trim().is_empty() || Some(self.port.trim()) == old.as_deref();
        self.kind = kind;
        if untouched {
            self.port = Self::suggested_port(kind)
                .map(|port| port.to_string())
                .unwrap_or_default();
        }
    }

    /// Removes the saved password when the form is saved, and forgets one typed.
    pub fn clear_saved(&mut self) {
        self.saved = SavedSecret::Cleared;
        self.password.set(String::new());
    }

    /// Whether `field` is one of the proxy's.
    #[must_use]
    pub fn owns(field: ProfileField) -> bool {
        matches!(
            field,
            ProfileField::ProxyHost
                | ProfileField::ProxyPort
                | ProfileField::ProxyUsername
                | ProfileField::ProxyPassword
        )
    }

    /// The text of one of the proxy's fields; empty for another.
    #[must_use]
    pub fn value(&self, field: ProfileField) -> &str {
        match field {
            ProfileField::ProxyHost => &self.host,
            ProfileField::ProxyPort => &self.port,
            ProfileField::ProxyUsername => &self.username,
            ProfileField::ProxyPassword => self.password.expose(),
            _ => "",
        }
    }

    /// Replaces the text of one of the proxy's fields; another is ignored.
    pub fn set(&mut self, field: ProfileField, value: String) {
        match field {
            ProfileField::ProxyHost => self.host = value,
            ProfileField::ProxyPort => self.port = value,
            ProfileField::ProxyUsername => self.username = value,
            ProfileField::ProxyPassword => self.password.set(value),
            _ => {}
        }
    }

    /// The proxy as saved: nothing of it for a connection made directly, as the C# keeps
    /// no proxy fields then; else the type, the host and port, and the account.
    ///
    /// # Errors
    ///
    /// [`DraftError::ProxyHostInvalid`], [`DraftError::ProxyPortInvalid`] or
    /// [`DraftError::ProxyUsernameInvalid`], as the C# `ImportedProfileValidator` refuses a
    /// proxy that is on without a usable host and port.
    pub fn settings(&self) -> Result<ProxySettings, DraftError> {
        self.settings_to("")
    }

    /// As [`Self::settings`], for a connection to `target`, the server or gateway typed in
    /// the same form: a proxy that is on is sent the name as ASCII, so a name that is not
    /// is refused here, with [`DraftError::ProxyTargetNotAscii`].
    ///
    /// # Errors
    ///
    /// As [`Self::settings`], and the one above.
    pub fn settings_to(&self, target: &str) -> Result<ProxySettings, DraftError> {
        if self.kind.is_none() {
            return Ok(ProxySettings::default());
        }
        if !target.trim().is_ascii() {
            return Err(DraftError::ProxyTargetNotAscii);
        }
        let host = host(&self.host).map_err(|_| DraftError::ProxyHostInvalid)?;
        let port = self
            .port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or(DraftError::ProxyPortInvalid)?;
        let username = self.username.trim();
        if username.chars().any(char::is_control) {
            return Err(DraftError::ProxyUsernameInvalid);
        }
        Ok(ProxySettings {
            kind: self.kind,
            host,
            port,
            username: (!username.is_empty()).then(|| username.to_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(kind: ProxyType) -> ProxyDraft {
        ProxyDraft {
            kind,
            host: "proxy.lab".to_owned(),
            port: "3128".to_owned(),
            username: " alice ".to_owned(),
            ..ProxyDraft::default()
        }
    }

    #[test]
    fn no_proxy_saves_nothing_whatever_was_typed() {
        let mut draft = typed(ProxyType::None);
        draft.host = "bad host".to_owned();
        assert_eq!(draft.settings(), Ok(ProxySettings::default()));
    }

    #[test]
    fn a_proxy_is_saved_trimmed_and_round_trips_through_the_form() {
        let settings = typed(ProxyType::Socks5).settings().expect("settings");
        assert_eq!(settings.kind, ProxyType::Socks5);
        assert_eq!(settings.host, "proxy.lab");
        assert_eq!(settings.port, 3128);
        assert_eq!(settings.username.as_deref(), Some("alice"));
        assert_eq!(ProxyDraft::of(&settings).settings(), Ok(settings));
    }

    #[test]
    fn a_proxy_that_is_on_needs_a_usable_host_and_port() {
        for host in ["", "  ", "a b", "user@proxy", "proxy:8080"] {
            let mut draft = typed(ProxyType::Http);
            draft.host = host.to_owned();
            assert_eq!(
                draft.settings(),
                Err(DraftError::ProxyHostInvalid),
                "{host:?}"
            );
        }
        for port in ["", "0", "65536", "-1", "http"] {
            let mut draft = typed(ProxyType::Http);
            draft.port = port.to_owned();
            assert_eq!(
                draft.settings(),
                Err(DraftError::ProxyPortInvalid),
                "{port:?}"
            );
        }
        let mut draft = typed(ProxyType::Http);
        draft.username = "al\nice".to_owned();
        assert_eq!(draft.settings(), Err(DraftError::ProxyUsernameInvalid));
        let mut draft = typed(ProxyType::Socks5);
        draft.host = "::1".to_owned();
        assert!(draft.settings().is_ok());
    }

    #[test]
    fn choosing_a_type_suggests_its_port_until_one_is_typed() {
        let mut draft = ProxyDraft::default();
        draft.choose(ProxyType::Http);
        assert_eq!(draft.port, "8080");
        draft.choose(ProxyType::Socks5);
        assert_eq!(draft.port, "1080", "the suggestion follows the type");
        draft.port = "3128".to_owned();
        draft.choose(ProxyType::Http);
        assert_eq!(draft.port, "3128", "a port typed stays");
        draft.choose(ProxyType::None);
        assert_eq!(draft.port, "3128");
    }

    #[test]
    fn the_password_is_never_in_debug_output() {
        let mut draft = typed(ProxyType::Http);
        draft.set(ProfileField::ProxyPassword, "hunter2".to_owned());
        assert_eq!(draft.value(ProfileField::ProxyPassword), "hunter2");
        assert!(!format!("{draft:?}").contains("hunter2"));
        assert!(ProxyDraft::owns(ProfileField::ProxyPort));
        assert!(!ProxyDraft::owns(ProfileField::Host));
    }
}
