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
use heimdall_core::profile::{ProfileId, SshGateway, SshProfile};
use heimdall_core::proxy::{ProxySettings, proxy_password_entry};
use heimdall_ssh::{ConnectOptions, Secret};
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

    /// The passwords of the proxies one connection goes through, and no others: the proxy of
    /// `own` when it connects straight to its server (behind a gateway the profile's own
    /// proxy is not used), and the proxy of each gateway on the route that ends at
    /// `gateway`. Only those saved for the proxy the profile or gateway names now.
    fn proxy_passwords_for(
        &self,
        own: Option<&SshProfile>,
        gateway: Option<&ProfileId>,
    ) -> HashMap<ProfileId, Secret> {
        let mut passwords = HashMap::new();
        let mut give = |id: &ProfileId, proxy: &ProxySettings| {
            if proxy.is_none() {
                return;
            }
            if let Some(password) = self.saved_proxy_password(id, proxy) {
                passwords.insert(id.clone(), Secret::new(password.to_string()));
            }
        };
        if let (Some(profile), None) = (own, gateway) {
            give(&profile.id, &profile.proxy);
        }
        if gateway.is_some() {
            // A route that cannot be followed gets no connection at all, so none is needed.
            for hop in self.store.route(gateway).unwrap_or_default() {
                give(&hop.id, &hop.proxy);
            }
        }
        passwords
    }

    /// The SSH agent keys the hops of one connection are limited to, and no others: the key
    /// of `own` (when it is an SSH profile) and the key of each gateway on the route that ends
    /// at `gateway`. A hop with no chosen key has no entry.
    fn agent_keys_for(
        &self,
        own: Option<&SshProfile>,
        gateway: Option<&ProfileId>,
    ) -> HashMap<ProfileId, String> {
        let mut keys = HashMap::new();
        let mut give = |id: &ProfileId| {
            if let Some(key) = self.store.agent_key(id) {
                keys.insert(id.clone(), key.to_owned());
            }
        };
        if let Some(profile) = own {
            give(&profile.id);
        }
        if gateway.is_some() {
            // A route that cannot be followed gets no connection at all, so none is needed.
            for hop in self.store.route(gateway).unwrap_or_default() {
                give(&hop.id);
            }
        }
        keys
    }

    /// Whether `id` is a saved SSH profile.
    pub(super) fn saved_ssh(&self, id: &ProfileId) -> bool {
        self.store
            .ssh_profiles()
            .iter()
            .any(|profile| profile.id == *id)
    }

    /// Keeps the agent key the saved SSH profile `id` is limited to as it connects, a key
    /// cleared forgotten. Nothing changes for a session saved no more.
    pub(super) fn keep_agent_key(&mut self, id: &ProfileId) {
        if !self.saved_ssh(id) {
            return;
        }
        match self.store.agent_key(id).map(str::to_owned) {
            Some(key) => self.kept_agent_keys.insert(id.clone(), key),
            None => self.kept_agent_keys.remove(id),
        };
        // A file that cannot be used leaves what was kept.
        let _ = self.keep_policy_as(id, id);
    }

    /// Limits `options` to the key kept for `id` when its profile is not saved: the tab of a
    /// deleted session is not freed of its limit. A saved profile's choice is followed.
    pub(super) fn give_kept_agent_key(&self, options: &mut ConnectOptions, id: &ProfileId) {
        if !self.saved_ssh(id)
            && let Some(key) = self.kept_agent_keys.get(id)
        {
            options.agent_keys.insert(id.clone(), key.clone());
        }
    }

    /// The options of a connection of `own` (when it is an SSH profile) through `gateway`:
    /// [`App::ssh_options`], the proxy passwords of that route alone and the agent keys its
    /// hops are limited to.
    pub(super) fn ssh_options_for(
        &self,
        own: Option<&SshProfile>,
        gateway: Option<&ProfileId>,
    ) -> ConnectOptions {
        let mut options = self.ssh_options();
        options.proxy_passwords = self.proxy_passwords_for(own, gateway);
        options.agent_keys = self.agent_keys_for(own, gateway);
        // A route that cannot be followed gets no connection at all.
        let route = match gateway {
            Some(_) => self.store.route(gateway).unwrap_or_default(),
            None => Vec::new(),
        };
        self.give_policies(
            &mut options,
            own.map(|profile| &profile.id)
                .into_iter()
                .chain(route.iter().map(|hop| &hop.id)),
        );
        options
    }

    /// `options` with the password of the proxy of `gateway`, a gateway not saved yet, as
    /// typed in its form; else the one saved for it.
    pub(super) fn with_gateway_proxy_password(
        &self,
        mut options: ConnectOptions,
        gateway: &SshGateway,
        draft: &ProxyDraft,
    ) -> ConnectOptions {
        let typed = draft.password.expose();
        let password = if typed.is_empty() {
            self.saved_proxy_password(&gateway.id, &gateway.proxy)
                .map(|saved| saved.to_string())
        } else {
            Some(typed.to_owned())
        };
        if let Some(password) = password.filter(|_| !gateway.proxy.is_none()) {
            options
                .proxy_passwords
                .insert(gateway.id.clone(), Secret::new(password));
        }
        options
    }
}
