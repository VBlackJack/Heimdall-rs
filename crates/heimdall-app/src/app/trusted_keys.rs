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

//! The keys trusted for servers, as the C# Settings lists them: SSH host keys and RDP
//! certificates, each copied or forgotten from the Settings page; and the FTPS certificates,
//! which the C# keeps out of sight in its settings file, and the VNC ones, which the C# never
//! asks about, listed and forgotten the same way.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use heimdall_core::profile::display_address;
use heimdall_rdp::{KnownRdpHost, KnownRdpHosts};
use heimdall_ssh::{
    HostPolicy, KnownHostEntry, KnownHosts, KnownHostsError, PolicyEntry, RuleKind,
};

use super::{App, Dialog, Effect, Notice};
use crate::known_hosts_sync::MergeReport;

/// How the user's `known_hosts` is named when the platform reports no home folder.
const UNKNOWN_HOME_SOURCE: &str = "~/.ssh/known_hosts";

/// The format of the C# "Trusted since", "First seen" and "Last seen" columns: the day and
/// the minute, as its general format, in an order every language reads.
const TRUSTED_SINCE_FORMAT: &str = "%Y-%m-%d %H:%M";

/// `time` in this computer's time, as the C# lists of trusted keys show a date.
#[must_use]
pub fn local_date_time(time: SystemTime) -> String {
    crate::time_zone::local_system_time(time)
        .map(|time| time.strftime(TRUSTED_SINCE_FORMAT).to_string())
        .unwrap_or_default()
}

/// A key trusted for a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedKey {
    /// An SSH host key.
    Ssh(KnownHostEntry),
    /// An RDP server's certificate, by its key and, once pinned whole, its thumbprint.
    Rdp(KnownRdpHost),
    /// An FTPS server's certificate, pinned as an RDP one, in a file of its own.
    Ftps(KnownRdpHost),
    /// A VNC server's certificate, pinned as an FTPS one, in a file of its own.
    Vnc(KnownRdpHost),
}

impl TrustedKey {
    /// The server, as `host:port`.
    #[must_use]
    pub fn address(&self) -> String {
        match self {
            Self::Ssh(entry) => display_address(&entry.host, entry.port),
            Self::Rdp(entry) | Self::Ftps(entry) | Self::Vnc(entry) => {
                display_address(&entry.host, entry.port)
            }
        }
    }

    /// Its SHA-256 fingerprint; for a certificate carried over from the C# Heimdall
    /// without its key, the certificate's thumbprint.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        match self {
            Self::Ssh(entry) => entry.fingerprint.clone(),
            Self::Rdp(entry) | Self::Ftps(entry) | Self::Vnc(entry) => entry.pin_text(),
        }
    }

    /// When an RDP, FTPS or VNC certificate was trusted, in this computer's time, as the C#
    /// "Trusted since" column; `None` for an SSH key or a certificate recorded without the
    /// time.
    #[must_use]
    pub fn trusted_since(&self) -> Option<String> {
        match self {
            Self::Ssh(_) => None,
            Self::Rdp(entry) | Self::Ftps(entry) | Self::Vnc(entry) => {
                entry.trusted.map(local_date_time)
            }
        }
    }
}

/// The keys trusted, as last read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedKeys {
    /// SSH host keys, in the order of their file.
    pub ssh: Vec<KnownHostEntry>,
    /// RDP certificates, in the order of their file.
    pub rdp: Vec<KnownRdpHost>,
    /// FTPS certificates, in the order of their file.
    pub ftps: Vec<KnownRdpHost>,
    /// VNC certificates, in the order of their file.
    pub vnc: Vec<KnownRdpHost>,
    /// Why a file could not be read, when one could not: its list is then empty.
    pub unreadable: Option<String>,
    /// The certification authorities and revoked keys of the trust rules, each once, in the
    /// order of their file.
    pub rules: Vec<PolicyEntry>,
    /// Why the trust rules cannot be used, when they cannot: every SSH connection is then
    /// refused. It names the file.
    pub rules_unusable: Option<String>,
}

impl TrustedKeys {
    /// Whether a revocation names the key of the authority `rule`: it is then not trusted
    /// for the servers that revocation names.
    #[must_use]
    pub fn is_revoked_authority(&self, rule: &PolicyEntry) -> bool {
        rule.kind == RuleKind::CertAuthority
            && self.rules.iter().any(|other| {
                other.kind == RuleKind::Revoked && other.fingerprint == rule.fingerprint
            })
    }

    /// How many keys are trusted for the server of `key`, `key` among them, in its list.
    #[must_use]
    pub fn keys_of_server(&self, key: &TrustedKey) -> usize {
        let (list, host, port) = match key {
            TrustedKey::Ssh(entry) => {
                return self
                    .ssh
                    .iter()
                    .filter(|other| other.host == entry.host && other.port == entry.port)
                    .count();
            }
            TrustedKey::Rdp(entry) => (&self.rdp, &entry.host, entry.port),
            TrustedKey::Ftps(entry) => (&self.ftps, &entry.host, entry.port),
            TrustedKey::Vnc(entry) => (&self.vnc, &entry.host, entry.port),
        };
        list.iter()
            .filter(|other| &other.host == host && other.port == port)
            .count()
    }
}

/// A change from the lists of trusted keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedKeysMessage {
    /// Read the files again: the page is shown, or asked to.
    Refresh,
    /// Copy the whole fingerprint of a key.
    CopyFingerprint(TrustedKey),
    /// Copy the whole fingerprint of the key of a trust rule.
    CopyRuleFingerprint(PolicyEntry),
    /// Ask whether to remove a certification authority or a revocation.
    RequestRemoveRule(PolicyEntry),
    /// Show all that is known of an SSH host key, as the C# "Details" dialog.
    ShowDetails(KnownHostEntry),
    /// Ask whether to forget a key.
    RequestForget(TrustedKey),
    /// Ask whether to forget every certificate trusted for the server of a certificate: an
    /// RDP or FTPS server trusted with more than one. An SSH key is forgotten with its
    /// server's already.
    RequestForgetServer(TrustedKey),
    /// Import the keys of another `known_hosts` file, as the C# "Trusted SSH hosts...".
    Import(super::HostKeysMessage),
    /// Write the keys trusted into the user's OpenSSH `known_hosts`, as the C# "Export
    /// `known_hosts`".
    Export,
}

/// How long the startup merge of the user's revocations has been running.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum MergePace {
    /// Not long enough to say anything.
    #[default]
    Usual,
    /// Long enough for the connections waiting for it to say so.
    Slow,
}

/// Whether the startup copy of the user's revocations was asked in this run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum MergeAsked {
    /// Not yet.
    #[default]
    NotYet,
    /// Asked, whatever came of it: once a run.
    Asked,
}

impl App {
    /// The keys trusted, as last read.
    #[must_use]
    pub fn trusted_keys(&self) -> &TrustedKeys {
        &self.trusted_keys
    }

    /// Applies a change from the lists of trusted keys.
    pub(super) fn trusted_keys_message(&mut self, message: &TrustedKeysMessage) -> Vec<Effect> {
        match message {
            TrustedKeysMessage::Refresh => {
                self.read_trusted_keys();
                Vec::new()
            }
            TrustedKeysMessage::CopyFingerprint(key) => {
                self.tell(Notice::FingerprintCopied(key.address()));
                vec![Effect::WriteClipboard(key.fingerprint())]
            }
            TrustedKeysMessage::CopyRuleFingerprint(rule) => {
                self.tell(Notice::FingerprintCopied(crate::text::ascii_text(
                    &rule.patterns,
                )));
                vec![Effect::WriteClipboard(rule.fingerprint.clone())]
            }
            TrustedKeysMessage::RequestRemoveRule(rule) => {
                self.request_remove_rule(rule);
                Vec::new()
            }
            TrustedKeysMessage::ShowDetails(entry) => {
                self.dialog = Some(Dialog::TrustedHostKeyDetails(Box::new(entry.clone())));
                Vec::new()
            }
            TrustedKeysMessage::RequestForget(key) => {
                self.dialog = Some(Dialog::ForgetTrustedKey(key.clone()));
                Vec::new()
            }
            TrustedKeysMessage::RequestForgetServer(key) => {
                self.dialog = Some(match key {
                    TrustedKey::Ssh(_) => Dialog::ForgetTrustedKey(key.clone()),
                    TrustedKey::Rdp(_) | TrustedKey::Ftps(_) | TrustedKey::Vnc(_) => {
                        Dialog::ForgetTrustedServer {
                            key: key.clone(),
                            count: self.trusted_keys.keys_of_server(key),
                        }
                    }
                });
                Vec::new()
            }
            TrustedKeysMessage::Import(message) => self.hostkeys_message(message.clone()),
            TrustedKeysMessage::Export => {
                self.export_known_hosts();
                Vec::new()
            }
        }
    }

    /// Asks before removing `rule`; while the startup merge runs, only says that the file is
    /// still being read.
    fn request_remove_rule(&mut self, rule: &PolicyEntry) {
        if self.connections_wait_for_startup() {
            self.tell(Notice::StartupStillReading);
            return;
        }
        let authority_returns = rule.kind == RuleKind::Revoked
            && self.trusted_keys.rules.iter().any(|other| {
                other.kind == RuleKind::CertAuthority && other.fingerprint == rule.fingerprint
            });
        let still_trusted = self
            .trusted_keys
            .rules
            .iter()
            .filter(|other| {
                rule.kind == RuleKind::CertAuthority
                    && other.kind == RuleKind::CertAuthority
                    && other.fingerprint == rule.fingerprint
                    && other.patterns != rule.patterns
            })
            .map(|other| other.patterns.clone())
            .collect();
        self.dialog = Some(Dialog::RemoveTrustRule {
            rule: rule.clone(),
            authority_returns,
            still_trusted,
        });
    }

    /// Removes `rule` from the trust rules and from those held, as confirmed. When the file
    /// cannot be written, the rule stays in force.
    pub(super) fn remove_trust_rule(&mut self, rule: &PolicyEntry) {
        if self.connections_wait_for_startup() {
            self.tell(Notice::StartupStillReading);
            return;
        }
        let removed = HostPolicy::beside(&self.config.known_hosts).remove(
            rule.kind,
            &rule.patterns,
            &rule.fingerprint,
        );
        self.read_trusted_keys();
        if let Err(error) = removed {
            self.dialog = Some(Dialog::StoreError {
                detail: error.to_string(),
            });
        }
    }

    /// What the startup merge of the user's revocations reported, kept until the next start.
    #[must_use]
    pub fn startup_report(&self) -> Option<&MergeReport> {
        self.merge_report.as_deref()
    }

    /// How many authorities the user's `known_hosts` named at startup that the trust rules
    /// still do not hold.
    #[must_use]
    pub fn unimported_authorities(&self) -> usize {
        let Some(report) = &self.merge_report else {
            return 0;
        };
        let held = |patterns: &str, fingerprint: &str| {
            self.trusted_keys.rules.iter().any(|rule| {
                rule.kind == RuleKind::CertAuthority
                    && rule.patterns == patterns
                    && rule.fingerprint == fingerprint
            })
        };
        report
            .authorities
            .iter()
            .filter(|named| {
                named
                    .as_ref()
                    .is_none_or(|(patterns, fingerprint)| !held(patterns, fingerprint))
            })
            .count()
    }

    /// The import of the user's OpenSSH `known_hosts` at startup, as the C#
    /// `KnownHostsStartupSync`: once, when the settings choose it, in the background; asked
    /// again in the same run, or after it is chosen, nothing.
    pub fn sync_known_hosts_at_startup(&mut self) -> Vec<Effect> {
        let first = !std::mem::replace(&mut self.known_hosts_synced, true);
        if !first || !self.settings.sync_known_hosts_at_startup {
            return Vec::new();
        }
        let Some(source) = heimdall_core::paths::openssh_known_hosts() else {
            log::warn!("known_hosts startup sync failed: the home folder is unknown");
            return Vec::new();
        };
        vec![Effect::SyncKnownHosts {
            source,
            store: self.config.known_hosts.clone(),
        }]
    }

    /// The copy of the `@revoked` lines of the user's OpenSSH `known_hosts` into the trust
    /// rules, at every start whatever the import's setting says: once a run. The SSH
    /// connections wait for it: the gate they wait at is closed here and opened by the
    /// effect's release, whatever the copy comes to.
    pub fn merge_revocations_at_startup(&mut self) -> Vec<Effect> {
        self.merge_revocations_from(heimdall_core::paths::openssh_known_hosts())
    }

    /// Whether the SSH connections still wait for the startup merge of the user's revocations:
    /// closed from the moment it is asked until its effect ended, or was dropped unrun.
    #[must_use]
    pub fn connections_wait_for_startup(&self) -> bool {
        !self.startup_gate.is_open()
    }

    /// Whether the connecting card of a `profile` tab says that the startup merge still
    /// reads the user's `known_hosts`: it waits for it, and it has run long.
    #[must_use]
    pub fn says_startup_wait(&self, profile: &super::TabProfile) -> bool {
        self.merge_pace == MergePace::Slow
            && self.connections_wait_for_startup()
            && profile.waits_for_startup()
    }

    /// Says that an external launch asked now waits for the startup merge: it has no card.
    pub(super) fn tell_startup_wait(&mut self) {
        if self.connections_wait_for_startup() {
            self.tell(Notice::StartupStillReading);
        }
    }

    /// [`Self::merge_revocations_at_startup`], from the `known_hosts` at `source`; `None`
    /// when the home folder is unknown, and nothing is copied.
    pub fn merge_revocations_from(&mut self, source: Option<PathBuf>) -> Vec<Effect> {
        if std::mem::replace(&mut self.revocations_merge, MergeAsked::Asked) == MergeAsked::Asked {
            return Vec::new();
        }
        let Some(source) = source else {
            log::warn!("known_hosts revocations not merged: the home folder is unknown");
            // Said as a file that cannot be read: nothing of it is applied.
            let report = MergeReport {
                source: PathBuf::from(UNKNOWN_HOME_SOURCE),
                source_unreadable: true,
                ..MergeReport::default()
            };
            self.merge_report = Some(Box::new(report.clone()));
            self.tell(Notice::Revocations(Box::new(report)));
            return Vec::new();
        };
        let (gate, release) = heimdall_ssh::StartupGate::closed();
        self.startup_gate = gate;
        vec![Effect::MergeRevocations {
            source,
            store: self.config.known_hosts.clone(),
            release,
        }]
    }

    /// Writes the keys trusted into `~/.ssh/known_hosts`, as the C# export: in place of
    /// their own lines there, every other line kept; and says how it went.
    fn export_known_hosts(&mut self) {
        let Some(target) = heimdall_core::paths::openssh_known_hosts() else {
            self.tell(Notice::KnownHostsExportFailed(String::new()));
            return;
        };
        let notice = match KnownHosts::new(self.config.known_hosts.clone()).export_to(&target) {
            Ok(report) => Notice::KnownHostsExported {
                count: report.written,
                path: target.display().to_string(),
                skipped: report.skipped,
            },
            Err(error) => Notice::KnownHostsExportFailed(match error {
                KnownHostsError::Unreadable { path, source }
                | KnownHostsError::ExportFailed { path, source } => {
                    format!("{}: {source}", path.display())
                }
                _ => target.display().to_string(),
            }),
        };
        self.tell(notice);
    }

    /// Reads the four files of trusted keys, and the trust rules.
    pub(super) fn read_trusted_keys(&mut self) {
        let mut unreadable = Vec::new();
        let ssh = KnownHosts::new(&self.config.known_hosts)
            .entries()
            .unwrap_or_else(|error| {
                unreadable.push(error.to_string());
                Vec::new()
            });
        let rdp = read_certificates(&self.known_rdp_hosts(), &mut unreadable);
        let ftps = read_certificates(&self.known_ftps_hosts(), &mut unreadable);
        let vnc = read_certificates(&self.known_vnc_hosts(), &mut unreadable);
        let mut rules: Vec<PolicyEntry> = Vec::new();
        let mut rules_unusable = None;
        match HostPolicy::beside(&self.config.known_hosts).read() {
            Ok(snapshot) => {
                let mut seen = HashSet::new();
                rules = snapshot
                    .entries()
                    .into_iter()
                    .filter(|rule| {
                        seen.insert((rule.kind, rule.patterns.clone(), rule.fingerprint.clone()))
                    })
                    .collect();
            }
            Err(error) => rules_unusable = Some(error.to_string()),
        }
        self.trusted_keys = TrustedKeys {
            rules,
            rules_unusable,
            ssh,
            rdp,
            ftps,
            vnc,
            unreadable: (!unreadable.is_empty()).then(|| unreadable.join("\n")),
        };
    }

    /// The file the certificate `key` was read from; `None` for an SSH key.
    fn certificates_file(&self, key: &TrustedKey) -> Option<PathBuf> {
        match key {
            TrustedKey::Ssh(_) => None,
            TrustedKey::Rdp(_) => Some(self.known_rdp_hosts()),
            TrustedKey::Ftps(_) => Some(self.known_ftps_hosts()),
            TrustedKey::Vnc(_) => Some(self.known_vnc_hosts()),
        }
    }

    /// Forgets `key`, as confirmed: an SSH server's keys, or that one RDP or FTPS
    /// certificate. The next connection to it asks again, unless it presents another
    /// certificate still trusted for it.
    pub(super) fn forget_trusted_key(&mut self, key: &TrustedKey) {
        let (TrustedKey::Rdp(entry) | TrustedKey::Ftps(entry) | TrustedKey::Vnc(entry), Some(file)) =
            (key, self.certificates_file(key))
        else {
            // An SSH key goes with its server's, as the C# removes it.
            self.forget_server_of(key);
            return;
        };
        let known = KnownRdpHosts::new(file);
        // A certificate carried over from the C# Heimdall has no key: forgotten by itself.
        let forgotten = match (entry.fingerprint, entry.certificate) {
            (Some(key), _) => known.forget_key(&entry.host, entry.port, &key),
            (None, Some(certificate)) => {
                known.forget_certificate(&entry.host, entry.port, &certificate)
            }
            (None, None) => Ok(false),
        };
        self.read_trusted_keys();
        match forgotten {
            Ok(_) => self.tell(Notice::CertificateForgotten(key.address())),
            Err(error) => {
                self.dialog = Some(Dialog::StoreError {
                    detail: error.to_string(),
                });
            }
        }
    }

    /// Forgets every key trusted for the server of `key`, in the file it was read from, as
    /// confirmed, and for a certificate those trusted for it for this run: the next
    /// connection to it asks again.
    pub(super) fn forget_server_of(&mut self, key: &TrustedKey) {
        let forgotten = match (key, self.certificates_file(key)) {
            (
                TrustedKey::Rdp(entry) | TrustedKey::Ftps(entry) | TrustedKey::Vnc(entry),
                Some(file),
            ) => {
                self.forget_run_trust(&entry.host, entry.port);
                KnownRdpHosts::new(file)
                    .forget(&entry.host, entry.port)
                    .map_err(|error| error.to_string())
            }
            (TrustedKey::Ssh(entry), _) => KnownHosts::new(&self.config.known_hosts)
                .forget(&entry.host, entry.port)
                .map_err(|error| error.to_string()),
            (_, None) => return,
        };
        self.read_trusted_keys();
        match forgotten {
            Ok(_) => self.tell(match key {
                TrustedKey::Ssh(_) => Notice::HostKeyRemoved(key.address()),
                TrustedKey::Rdp(_) | TrustedKey::Ftps(_) | TrustedKey::Vnc(_) => {
                    Notice::ServerCertificatesForgotten(key.address())
                }
            }),
            Err(detail) => self.dialog = Some(Dialog::StoreError { detail }),
        }
    }
}

/// The certificates trusted in `file`; none when it cannot be read, and then why is pushed
/// onto `unreadable`.
fn read_certificates(file: &Path, unreadable: &mut Vec<String>) -> Vec<KnownRdpHost> {
    KnownRdpHosts::new(file).entries().unwrap_or_else(|error| {
        unreadable.push(format!("{}: {error}", file.display()));
        Vec::new()
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use heimdall_ssh::AgentSource;
    use heimdall_term::GridSize;

    use crate::{App, AppConfig, SystemCredentials};

    use super::Effect;

    fn app(dir: &Path) -> App {
        App::new(AppConfig {
            profiles_file: dir.join("profiles.toml"),
            known_hosts: dir.join("known_hosts"),
            legacy_dir: None,
            agent: AgentSource::Disabled,
            initial_grid: GridSize { cols: 80, rows: 24 },
            files_start: dir.to_owned(),
            system_credentials: SystemCredentials::memory(),
        })
    }

    #[test]
    fn connections_wait_while_the_merge_runs_and_go_on_when_its_release_is_gone() {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = app(dir.path());
        assert!(
            app.ssh_options().startup_gate.is_open(),
            "nothing to wait for yet"
        );
        let mut effects = app.merge_revocations_from(Some(dir.path().join("user_known_hosts")));
        assert!(
            !app.ssh_options().startup_gate.is_open(),
            "closed while the merge runs"
        );
        // The effect run, ended, or never run: the release is dropped.
        let Some(Effect::MergeRevocations { release, .. }) = effects.pop() else {
            panic!("one merge");
        };
        drop(release);
        assert!(app.ssh_options().startup_gate.is_open());
    }

    #[test]
    fn without_a_home_folder_the_gate_stays_open() {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = app(dir.path());
        assert!(app.merge_revocations_from(None).is_empty());
        assert!(app.ssh_options().startup_gate.is_open());
    }
}
