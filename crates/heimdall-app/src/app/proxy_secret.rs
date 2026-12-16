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

//! The password of an outbound proxy: saved in the vault with the form, bound to the proxy it
//! was typed for, and handed to the connections that go through it.
//!
//! The C# stores it DPAPI-encrypted in the profile file (`SshProxyPasswordEncrypted`); here
//! the profile file holds none, like every other password.

use std::collections::HashMap;

use heimdall_core::credentials::{CredentialProtocol, Endpoint, SavedPassword, decode, encode};
use heimdall_core::profile::ProfileId;
use heimdall_core::proxy::{ProxySettings, proxy_password_entry};
use heimdall_ssh::Secret;
use zeroize::Zeroizing;

use super::App;
use crate::profile_draft::SavedSecret;
use crate::proxy_draft::ProxyDraft;

/// The server and account a password saved for `proxy` is for; `None` for no proxy.
fn endpoint(proxy: &ProxySettings) -> Option<Endpoint> {
    let (host, port) = proxy.endpoint().ok().flatten()?;
    Some(Endpoint {
        protocol: CredentialProtocol::Proxy,
        host: host.to_owned(),
        port,
        username: proxy.account().map(str::to_owned),
    })
}

impl App {
    /// The password saved for the proxy of `id`, only when it was saved for the proxy as
    /// `proxy` names it now: a proxy whose host, port or account changed gets none.
    fn saved_proxy_password(
        &self,
        id: &ProfileId,
        proxy: &ProxySettings,
    ) -> Option<Zeroizing<String>> {
        let wanted = endpoint(proxy)?;
        let saved = decode(&self.vault.read(&proxy_password_entry(id))?)?;
        saved.endpoint.is(&wanted).then_some(saved.password)
    }

    /// Whether a password is saved for the proxy of `id`, as far as can be read now.
    #[must_use]
    pub(super) fn proxy_password_saved(&self, id: &ProfileId, proxy: &ProxySettings) -> bool {
        self.saved_proxy_password(id, proxy).is_some()
    }

    /// What the form says about the proxy password of `id`, once saved as `proxy`: a new
    /// one typed is written; the saved one is removed when cleared, when the proxy is turned
    /// off, or when the proxy is another than the one it was saved for.
    pub(super) fn save_edited_proxy_password(
        &mut self,
        id: &ProfileId,
        proxy: &ProxySettings,
        draft: &ProxyDraft,
    ) {
        let entry = proxy_password_entry(id);
        let typed = draft.password.expose();
        let result = if let (Some(endpoint), false) = (endpoint(proxy), typed.is_empty()) {
            let saved = SavedPassword {
                endpoint,
                password: Zeroizing::new(typed.to_owned()),
            };
            self.vault.write(&entry, Some(&encode(&saved)))
        } else {
            let stale = self.vault.read(&entry).is_some()
                && (draft.saved == SavedSecret::Cleared
                    || endpoint(proxy).is_none()
                    || self.saved_proxy_password(id, proxy).is_none());
            if stale {
                self.vault.write(&entry, None)
            } else {
                return;
            }
        };
        if let Err(error) = result {
            self.password_save_failed(&error);
        }
    }

    /// The password of the proxy each profile and gateway goes through, for the connections
    /// that follow: only those saved for the proxy the profile names now.
    pub(super) fn proxy_passwords(&self) -> HashMap<ProfileId, Secret> {
        let store = &self.store;
        let proxies = store
            .ssh_profiles()
            .iter()
            .map(|profile| (&profile.id, &profile.proxy))
            .chain(
                store
                    .gateways()
                    .iter()
                    .map(|gateway| (&gateway.id, &gateway.proxy)),
            );
        proxies
            .filter(|(_, proxy)| !proxy.is_none())
            .filter_map(|(id, proxy)| {
                let password = self.saved_proxy_password(id, proxy)?;
                Some((id.clone(), Secret::new(password.to_string())))
            })
            .collect()
    }
}
