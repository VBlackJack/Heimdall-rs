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

//! What a password manager lookup of an imported session sends, and where its answer goes.
//! An import cannot approve itself: such a session waits for the user to allow it.

use std::fmt;

use crate::profile::{FtpProfile, ProfileId, RdpProfile, SshProfile, VncProfile, WinRmProfile};

/// The values of a session's lookup, as the user allows them.
#[derive(Clone, PartialEq, Eq)]
pub struct LookupTarget {
    /// The entry asked for.
    pub title: String,
    /// The host the password is sent to.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The account, with its domain when there is one.
    pub user: Option<String>,
    /// The gateway on the way.
    pub gateway: Option<ProfileId>,
}

// No host, user or name in a log.
impl fmt::Debug for LookupTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LookupTarget")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// The entry asked for: the profile's own when it names one, else its name.
fn title(entry: Option<&String>, name: &str) -> String {
    entry
        .map(|entry| entry.trim())
        .filter(|entry| !entry.is_empty())
        .unwrap_or(name)
        .to_owned()
}

impl From<&SshProfile> for LookupTarget {
    fn from(p: &SshProfile) -> Self {
        Self {
            title: title(p.vault_entry.as_ref(), &p.name),
            host: p.host.clone(),
            port: p.port,
            user: p.username.clone(),
            gateway: p.gateway.clone(),
        }
    }
}

impl From<&RdpProfile> for LookupTarget {
    fn from(p: &RdpProfile) -> Self {
        let user = match (&p.domain, &p.username) {
            (Some(domain), Some(user)) => Some(format!("{domain}\\{user}")),
            _ => p.username.clone(),
        };
        Self {
            title: title(p.vault_entry.as_ref(), &p.name),
            host: p.host.clone(),
            port: p.port,
            user,
            gateway: p.gateway.clone(),
        }
    }
}

impl From<&VncProfile> for LookupTarget {
    fn from(p: &VncProfile) -> Self {
        Self {
            title: title(p.vault_entry.as_ref(), &p.name),
            host: p.host.clone(),
            port: p.port,
            user: p.username.clone(),
            gateway: None,
        }
    }
}

impl From<&FtpProfile> for LookupTarget {
    fn from(p: &FtpProfile) -> Self {
        Self {
            title: title(p.vault_entry.as_ref(), &p.name),
            host: p.host.clone(),
            port: p.port,
            user: p.username.clone(),
            gateway: None,
        }
    }
}

impl From<&WinRmProfile> for LookupTarget {
    fn from(p: &WinRmProfile) -> Self {
        Self {
            title: p.name.clone(),
            host: p.host.clone(),
            port: p.port,
            user: p.username.clone(),
            gateway: p.gateway.clone(),
        }
    }
}

/// Sessions about to be written by an import, each as it was before: its lookup and whether
/// it waited.
#[derive(Debug)]
pub struct LookupsBefore(pub(crate) Vec<(ProfileId, Option<(LookupTarget, bool)>)>);
