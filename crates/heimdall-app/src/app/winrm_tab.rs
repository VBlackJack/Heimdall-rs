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

//! `WinRM` tabs: a local `PowerShell` in a terminal, entering a remote session and ending
//! with it.
//!
//! Heimdall writes the command from the profile's checked fields, so nothing typed by the
//! user runs as such and no approval is asked. A failed sign-in, a remote `exit` or a dropped
//! connection ends the tab's `PowerShell` rather than leaving a prompt that runs on this
//! machine under the remote host's name; see [`winrm::session_command`].
//!
//! The password, for a profile naming an account: the one stored for its own host, port and
//! account, never a gateway's forward, given once an attempt, in `PowerShell`'s environment.
//! A session given it that is never entered takes it as refused, as the vault's rules do for
//! any saved password: until a new one is saved, `PowerShell` asks for it, so a stored
//! password cannot lock the account out. With none stored, the external credential provider
//! is asked when it is on, as the C# does for a profile in credential mode; without its
//! answer, `PowerShell` asks.

use heimdall_core::credential_provider::Lookup;
use heimdall_core::profile::{ProfileId, SshGateway, WinRmProfile};
use heimdall_core::winrm::{self, PasswordSource};
use heimdall_core::winrm_diagnostic::EarlyOutput;
use heimdall_ssh::Secret;
use heimdall_term::local::{self, LocalArguments};
use tokio_util::sync::CancellationToken;

use super::reconnect::Reopen;
use super::{App, Effect, Notice, Phase, Tab, TabProfile, terminal_size};
use crate::driver::Purpose;
use crate::error::UiError;
use crate::ids::{AttemptId, TabId};
use crate::local_driver::LocalShell;
use crate::winrm_driver::{WinRmProvider, WinRmRequest};

/// `PowerShell` 7, preferred where it is installed: the only one on Linux.
const POWERSHELL_CORE: &str = "pwsh";

impl App {
    /// Opens a `WinRM` tab for a saved profile.
    pub(super) fn open_winrm(&mut self, id: &ProfileId) -> Vec<Effect> {
        let Some(profile) = self.winrm_profiles().iter().find(|p| &p.id == id).cloned() else {
            return Vec::new();
        };
        let id = profile.id.clone();
        let effects = self.open_winrm_profile(profile);
        // Opened again from the profile, checked again: never the refused tab's empty shell.
        self.reopened_by(Reopen::Profile(id));
        effects
    }

    /// Opens a `WinRM` tab for `profile`: a local `PowerShell` entering the session, once the
    /// server is known to answer, through the profile's SSH gateway when it names one.
    pub(super) fn open_winrm_profile(&mut self, profile: WinRmProfile) -> Vec<Effect> {
        // Checked before anything connects, HTTPS through a gateway included.
        if let Err(error) = winrm::session_command(&profile, PasswordSource::Prompt) {
            self.open_refused(profile.name, UiError::from(&error));
            return Vec::new();
        }
        self.open_winrm_tab(profile)
    }

    /// A tab whose attempt probes the server or opens the route, then starts `PowerShell`.
    fn open_winrm_tab(&mut self, profile: WinRmProfile) -> Vec<Effect> {
        self.note_new_connection();
        let tab_id = TabId::fresh();
        let attempt = AttemptId::fresh();
        let cancel = CancellationToken::new();
        self.hold_lookup(&TabProfile::WinRm(profile.clone()));
        let request = self.winrm_request(&profile, cancel.clone());
        let given = stored_password_given(request.as_ref(), attempt);
        let mut tab = Tab::new(
            self.terminal_config(),
            tab_id,
            TabProfile::WinRm(profile),
            Purpose::Shell,
            self.viewport,
            attempt,
            cancel,
        );
        tab.winrm_password_given = given;
        let effects = match request {
            Ok(request) => vec![Effect::ConnectWinRm {
                tab: tab_id,
                attempt,
                request: Box::new(request),
            }],
            Err(error) => {
                tab.phase = Phase::Failed(error);
                Vec::new()
            }
        };
        let asked_for = tab.profile.clone();
        self.tabs.push(tab);
        self.active = Some(tab_id);
        if let TabProfile::WinRm(profile) = asked_for {
            self.tell_winrm_lookup_waiting(&profile);
        }
        effects
    }

    /// The attempt of `tab_id`'s `WinRM` session again, in place: once a gateway's key is
    /// trusted.
    pub(super) fn reconnect_winrm(&mut self, tab_id: TabId) -> Vec<Effect> {
        let Some(TabProfile::WinRm(profile)) = self.tab(tab_id).map(|tab| tab.profile.clone())
        else {
            return Vec::new();
        };
        let attempt = AttemptId::fresh();
        let cancel = CancellationToken::new();
        let request = self.winrm_request(&profile, cancel.clone());
        self.tell_winrm_lookup_waiting(&profile);
        let Some(tab) = self.tab_mut(tab_id) else {
            return Vec::new();
        };
        tab.begin_attempt(attempt);
        tab.cancel = cancel;
        tab.winrm_password_given = stored_password_given(request.as_ref(), attempt);
        // Read afresh: what the last attempt said is not this one's.
        tab.early_output = None;
        tab.winrm_diagnostic = None;
        match request {
            Ok(request) => {
                tab.phase = Phase::Connecting;
                vec![Effect::ConnectWinRm {
                    tab: tab_id,
                    attempt,
                    request: Box::new(request),
                }]
            }
            Err(error) => {
                tab.phase = Phase::Failed(error);
                Vec::new()
            }
        }
    }

    /// What reaching `profile` needs, its gateways included; an error when the route cannot
    /// be followed.
    fn winrm_request(
        &self,
        profile: &WinRmProfile,
        cancel: CancellationToken,
    ) -> Result<WinRmRequest, UiError> {
        let route = self
            .store
            .route(profile.gateway.as_ref())
            .map_err(UiError::Route)?;
        let ssh = self.ssh_options_for(None, profile.gateway.as_ref());
        let password = self.winrm_stored_password(profile);
        let provider = password
            .is_none()
            .then(|| self.winrm_provider(profile))
            .flatten();
        Ok(WinRmRequest {
            profile: profile.clone(),
            program: powershell(),
            route: route.iter().map(SshGateway::as_hop).collect(),
            ssh,
            size: terminal_size(self.viewport, None),
            fallback_directory: self.config.files_start.clone(),
            cancel,
            password,
            provider,
        })
    }

    /// Says why the password manager is not asked about an imported profile.
    fn tell_winrm_lookup_waiting(&mut self, profile: &WinRmProfile) {
        if profile.username.is_some()
            && self.provider_on()
            && self.lookup_waits(&TabProfile::WinRm(profile.clone()))
            && self.winrm_stored_password(profile).is_none()
        {
            self.tell(Notice::CredentialLookupWaiting);
        }
    }

    /// The external credential provider's question for `profile`'s password, when the
    /// profile names an account and the provider is on and ready, as the C#
    /// `ServerListViewModel` asks it for a `WinRM` profile in credential mode.
    fn winrm_provider(&self, profile: &WinRmProfile) -> Option<WinRmProvider> {
        profile.username.as_ref()?;
        if !self.provider_on() || self.lookup_waits(&TabProfile::WinRm(profile.clone())) {
            return None;
        }
        let settings = &self.settings.credential_provider;
        Some(WinRmProvider {
            settings: settings.clone(),
            lookup: Lookup {
                host: profile.host.clone(),
                port: profile.port,
                user: profile.username.clone(),
                title: profile.name.clone(),
            },
            unlock: self.provider_unlock_secret(),
        })
    }

    /// The password stored for `profile`'s own host, port and account, unless a server
    /// refused it in this run; `None` for the current Windows identity.
    pub(super) fn winrm_stored_password(&self, profile: &WinRmProfile) -> Option<Secret> {
        let endpoint = winrm::password_endpoint(profile)?;
        self.saved_password_for(&profile.id, &endpoint)
            .filter(|password| !password.expose().is_empty())
    }

    /// Once the session of `tab_id` is launched, the C# warning it gets: certificate checks
    /// skipped, else NTLM through a gateway.
    pub(super) fn warn_winrm(&mut self, tab_id: TabId) {
        let notice = match self.tab(tab_id) {
            Some(tab) if tab.phase == Phase::Connected => match &tab.profile {
                TabProfile::WinRm(profile) if profile.use_ssl && profile.skip_certificate_check => {
                    Notice::WinRmCertificateSkipped
                }
                TabProfile::WinRm(profile) if profile.gateway.is_some() => Notice::WinRmGatewayNtlm,
                _ => return,
            },
            _ => return,
        };
        self.tell(notice);
    }

    /// Reads `bytes`, output of `tab_id`'s session, for what a `WinRM` session's start says
    /// went wrong, until the user types, as the C# `WinRmEarlyOutputDiagnostic` reads it.
    pub(super) fn read_winrm_output(&mut self, tab_id: TabId, bytes: &[u8]) {
        let Some(tab) = self.tab_mut(tab_id) else {
            return;
        };
        if !matches!(tab.profile, TabProfile::WinRm(_)) {
            return;
        }
        let typed = tab.last_input.lock().map_or(true, |last| last.is_some());
        let early = tab.early_output.get_or_insert_with(EarlyOutput::new);
        if typed {
            early.stop();
        }
        if let Some(found) = early.observe(bytes) {
            tab.winrm_diagnostic = Some(found);
        }
    }

    /// `tab_id`'s session ended with `exit_status`: a `WinRM` session never entered, and
    /// nothing named why, says to read `PowerShell`'s message, as the C# does. Given its
    /// stored password in this attempt, never entered, the password is taken as refused.
    pub(super) fn winrm_ended(&mut self, tab_id: TabId, exit_status: Option<u32>) {
        let Some(tab) = self.tab_mut(tab_id) else {
            return;
        };
        let TabProfile::WinRm(profile) = &tab.profile else {
            return;
        };
        let not_entered = exit_status.and_then(|status| i32::try_from(status).ok())
            == Some(winrm::REMOTE_SESSION_NOT_ENTERED_EXIT_CODE);
        if !not_entered {
            return;
        }
        let refused = (tab.winrm_password_given == Some(tab.attempt))
            .then(|| (profile.id.clone(), profile.name.clone()));
        if tab.winrm_diagnostic.is_none() {
            tab.winrm_diagnostic =
                Some(heimdall_core::winrm_diagnostic::Diagnostic::SessionNotEntered);
        }
        if let Some((id, name)) = refused {
            log::info!("WinRM session {name}: stored password refused");
            self.refuse_saved(vec![id]);
        }
    }

    /// A tab that says why nothing was started.
    fn open_refused(&mut self, name: String, error: UiError) {
        let tab_id = TabId::fresh();
        let mut tab = Tab::new(
            self.terminal_config(),
            tab_id,
            TabProfile::Local(LocalShell {
                remote_os: heimdall_core::profile::RemoteOs::default(),
                name,
                program: None,
                arguments: LocalArguments::List(Vec::new()),
                working_directory: None,
                environment: Vec::new(),
            }),
            Purpose::Shell,
            self.viewport,
            AttemptId::fresh(),
            CancellationToken::new(),
        );
        tab.phase = Phase::Failed(error);
        self.tabs.push(tab);
        self.active = Some(tab_id);
    }
}

/// The attempt `request` gives a stored password in, when it gives one.
fn stored_password_given(
    request: Result<&WinRmRequest, &UiError>,
    attempt: AttemptId,
) -> Option<AttemptId> {
    request
        .ok()
        .and_then(|request| request.password.as_ref())
        .map(|_| attempt)
}

/// The `PowerShell` a `WinRM` tab runs: `pwsh` from `PATH`, else on Windows the one Windows
/// ships. When there is none the name is kept, and the tab says it was not found.
fn powershell() -> String {
    local::program_path(Some(POWERSHELL_CORE))
        .or_else(|error| {
            if cfg!(windows) {
                local::program_path(None)
            } else {
                Err(error)
            }
        })
        .map_or_else(
            |_| POWERSHELL_CORE.to_owned(),
            |path| path.to_string_lossy().into_owned(),
        )
}
