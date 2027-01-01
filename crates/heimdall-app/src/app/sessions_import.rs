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

//! "Import OpenSSH config" and "Import `PuTTY` sessions", as the C# Heimdall's: what the file
//! or `PuTTY`'s store gives, shown as a preview with what was left out, then the servers
//! chosen imported, an OpenSSH `ProxyJump` chain as SSH gateways. Both share the C#
//! `ImportSessionsPreviewDialog`.

use super::ssh_policy;
use heimdall_core::ssh_policy::ProfileChange;
use std::collections::HashSet;
use std::path::Path;

use heimdall_core::import::foreign::FileWarning;
use heimdall_core::import::openssh::{self, Assessment, Candidate, Plan, Status};
use heimdall_core::import::putty::{self, RawSession};
use heimdall_core::import::trust::{self, TrustReset};
use heimdall_core::metadata::ProfileOrigin;
use heimdall_core::profile::ProfileId;

use super::{App, Dialog, Effect};

/// Where the servers of a preview come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionsSource {
    /// An OpenSSH client configuration.
    OpenSsh,
    /// `PuTTY`'s saved sessions.
    Putty,
}

/// What the preview shows: each server with whether it is chosen, and what was read
/// differently or left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionsPreview {
    /// Where they come from.
    pub source: SessionsSource,
    /// The servers, in the order read.
    pub rows: Vec<SessionsRow>,
    /// What an OpenSSH file said, by line.
    pub diagnostics: Vec<openssh::Diagnostic>,
    /// What `PuTTY`'s sessions said, by session.
    pub putty_diagnostics: Vec<putty::Diagnostic>,
}

/// A server of the preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionsRow {
    /// The server, with what the import would do with it.
    pub assessment: Assessment,
    /// Chosen for the import: the new ones at first, as in the C# preview, but for one whose
    /// route is lost, which only the user chooses.
    pub chosen: bool,
}

/// Whether importing it as it reads may not take the route the file means: the route is
/// lost, or lines that are not imported may change it.
fn in_doubt(assessment: &Assessment) -> bool {
    assessment.candidate.route_lost || assessment.candidate.route_hidden
}

impl SessionsRow {
    /// Whether it can be chosen: an invalid one never is, as in the C#.
    #[must_use]
    pub fn choosable(&self) -> bool {
        self.assessment.status != Status::Invalid
    }

    /// Whether "Import all" chooses it: not one whose route is in doubt.
    #[must_use]
    pub fn chosen_with_all(&self) -> bool {
        self.choosable() && !in_doubt(&self.assessment)
    }
}

impl SessionsPreview {
    /// How many servers, new ones, ones a profile already has the name of, and invalid
    /// ones: the C# summary line.
    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let count = |status| {
            self.rows
                .iter()
                .filter(|row| row.assessment.status == status)
                .count()
        };
        (
            self.rows.len(),
            count(Status::New),
            count(Status::Duplicate),
            count(Status::Invalid),
        )
    }

    /// Whether every server "Import all" chooses is.
    #[must_use]
    pub fn all_chosen(&self) -> bool {
        self.rows.iter().any(SessionsRow::chosen_with_all)
            && self
                .rows
                .iter()
                .filter(|row| row.chosen_with_all())
                .all(|row| row.chosen)
    }

    /// Whether the import has something to do.
    #[must_use]
    pub fn can_import(&self) -> bool {
        self.rows.iter().any(|row| row.chosen)
    }
}

/// A change to the OpenSSH or `PuTTY` import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionsMessage {
    /// "OpenSSH config...": pick the file.
    Start,
    /// The text of an OpenSSH file, read; or why it could not be. For the tests and for a
    /// dropped file, whose text has no place on disk: no `Include` is followed. The picked
    /// file comes as [`SessionsMessage::Parsed`].
    Read(Result<String, String>),
    /// The OpenSSH file picked, read with the files it includes, and parsed; or why it could
    /// not be.
    Parsed(Result<openssh::Parsed, String>),
    /// "`PuTTY` sessions...": read them.
    Putty,
    /// `PuTTY`'s sessions read; or why they could not be.
    PuttyRead(Result<Vec<RawSession>, String>),
    /// This server chosen, or no longer.
    Choose(usize),
    /// Every server that can be chosen, or none.
    ChooseAll(bool),
    /// "Import Sessions": pick a file, a Heimdall, `MobaXterm`, `mRemoteNG` or `RDCMan` one.
    File,
    /// The file picked, read; or why it could not be.
    FileRead(Result<super::ImportFile, String>),
}

impl App {
    pub(super) fn sessions_message(&mut self, message: SessionsMessage) -> Vec<Effect> {
        match message {
            SessionsMessage::Start => return vec![Effect::PickOpenSshConfig],
            SessionsMessage::Putty => return vec![Effect::ReadPuttySessions],
            SessionsMessage::File => return vec![Effect::PickSessionsFile],
            SessionsMessage::FileRead(read) => return self.import_file(read),
            SessionsMessage::Read(Ok(text)) => {
                let parsed = openssh::parse(&text, heimdall_core::paths::home_dir().as_deref());
                self.dialog = Some(self.sessions_preview(
                    SessionsSource::OpenSsh,
                    &parsed.candidates,
                    parsed.diagnostics,
                    Vec::new(),
                ));
            }
            SessionsMessage::Parsed(Ok(parsed)) => {
                self.dialog = Some(self.sessions_preview(
                    SessionsSource::OpenSsh,
                    &parsed.candidates,
                    parsed.diagnostics,
                    Vec::new(),
                ));
            }
            SessionsMessage::PuttyRead(Ok(sessions)) => {
                let parsed = putty::parse(&sessions);
                self.dialog = Some(self.sessions_preview(
                    SessionsSource::Putty,
                    &parsed.candidates,
                    Vec::new(),
                    parsed.diagnostics,
                ));
            }
            SessionsMessage::Read(Err(detail)) | SessionsMessage::Parsed(Err(detail)) => {
                self.dialog = Some(Dialog::SessionsUnreadable {
                    source: SessionsSource::OpenSsh,
                    detail,
                });
            }
            SessionsMessage::PuttyRead(Err(detail)) => {
                self.dialog = Some(Dialog::SessionsUnreadable {
                    source: SessionsSource::Putty,
                    detail,
                });
            }
            SessionsMessage::Choose(index) => {
                if let Some(Dialog::SessionsPreview(preview)) = &mut self.dialog
                    && let Some(row) = preview.rows.get_mut(index).filter(|row| row.choosable())
                {
                    row.chosen = !row.chosen;
                }
            }
            SessionsMessage::ChooseAll(on) => {
                if let Some(Dialog::SessionsPreview(preview)) = &mut self.dialog {
                    // Ticking all leaves a lost route as it is; unticking takes all.
                    for row in &mut preview.rows {
                        if !on || row.chosen_with_all() {
                            row.chosen = on;
                        }
                    }
                }
            }
        }
        Vec::new()
    }

    /// The preview of what was read, or the word that it gives nothing.
    fn sessions_preview(
        &self,
        source: SessionsSource,
        candidates: &[Candidate],
        diagnostics: Vec<openssh::Diagnostic>,
        putty_diagnostics: Vec<putty::Diagnostic>,
    ) -> Dialog {
        if candidates.is_empty() && diagnostics.is_empty() && putty_diagnostics.is_empty() {
            return Dialog::SessionsEmpty { source };
        }
        let rows = openssh::assess(candidates, &self.profile_names(), self.store.gateways())
            .into_iter()
            .map(|assessment| SessionsRow {
                chosen: assessment.status == Status::New && !in_doubt(&assessment),
                assessment,
            })
            .collect();
        Dialog::SessionsPreview(Box::new(SessionsPreview {
            source,
            rows,
            diagnostics,
            putty_diagnostics,
        }))
    }

    /// Every profile's name, lowercase: a name one has is not imported again.
    fn profile_names(&self) -> HashSet<String> {
        self.profile_summaries()
            .into_iter()
            .map(|profile| profile.name.to_lowercase())
            .collect()
    }

    /// Imports the chosen servers of `preview`: saved first, then kept, as the C# import.
    pub(super) fn import_sessions(&mut self, preview: &SessionsPreview) {
        let chosen: Vec<_> = preview
            .rows
            .iter()
            .filter(|row| row.chosen)
            .map(|row| row.assessment.candidate.clone())
            .collect();
        let mut taken: HashSet<ProfileId> = self
            .profile_summaries()
            .into_iter()
            .map(|profile| profile.id)
            .chain(
                self.store
                    .gateways()
                    .iter()
                    .map(|gateway| gateway.id.clone()),
            )
            .collect();
        let mut new_id = || loop {
            let id = crate::profile_draft::new_id(&[]);
            if taken.insert(id.clone()) {
                return id;
            }
        };
        let mut plan = openssh::plan(
            &chosen,
            &self.profile_names(),
            self.store.gateways(),
            &mut new_id,
        );
        let (warnings, reset) = distrust_plan(&mut plan, &|key| key.exists());
        let counts = SessionsCounts {
            imported: plan.profiles.len(),
            gateways: plan.gateways.len(),
            duplicates: plan.duplicates.len(),
            invalid: plan.invalid.len(),
            warnings,
            reset,
        };
        let origin = match preview.source {
            SessionsSource::OpenSsh => ProfileOrigin::OpenSsh,
            SessionsSource::Putty => ProfileOrigin::Putty,
        };
        let ids: Vec<ProfileId> = plan.profiles.iter().map(|p| p.id.clone()).collect();
        let brought: Vec<ProfileId> = ids
            .iter()
            .cloned()
            .chain(plan.gateways.iter().map(|gateway| gateway.id.clone()))
            .collect();
        let saved = self.follow(ProfileChange::Import(&brought), |store, following| {
            ssh_policy::import_gateways(store, following, plan.gateways);
            let before = store.lookups_before(ids.iter().cloned());
            ssh_policy::import_ssh(store, following, plan.profiles);
            store.await_changed_lookups(before);
            for id in &ids {
                store.set_origin(id, origin);
            }
        });
        self.dialog = Some(match saved {
            Ok(()) => Dialog::SessionsDone {
                source: preview.source,
                counts,
            },
            Err(error) => Dialog::save_failed(&error),
        });
    }
}

/// The key and gateway key paths of `plan` that name a network share or a device cleared, as
/// the C# import does before any existence test (probing such a path makes Windows open a
/// session to the host it names), then the profiles whose key is not there counted, as the C#
/// warns: a key that is not there is kept, for the user to fix. `exists` is asked of no path
/// that was cleared. Returns that count and what was cleared, as the lines of the summary.
fn distrust_plan(plan: &mut Plan, exists: &dyn Fn(&Path) -> bool) -> (usize, Vec<FileWarning>) {
    let mut cleared: Vec<TrustReset> = Vec::new();
    cleared.extend(plan.gateways.iter_mut().filter_map(trust::reset_gateway));
    cleared.extend(
        plan.profiles
            .iter_mut()
            .filter_map(trust::reset_ssh_profile),
    );
    let missing = plan
        .profiles
        .iter()
        .filter(|profile| profile.key_path.as_deref().is_some_and(|key| !exists(key)))
        .count();
    (missing, super::file_import::trust_warnings(cleared))
}

/// What an OpenSSH or `PuTTY` import did, as the C# counts it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionsCounts {
    /// Profiles added.
    pub imported: usize,
    /// Gateways added for their chains.
    pub gateways: usize,
    /// Servers left out: a profile has their name.
    pub duplicates: usize,
    /// Servers left out: no host.
    pub invalid: usize,
    /// Profiles whose key file is not there.
    pub warnings: usize,
    /// What the import took from the profiles and gateways: a key on a network share or a
    /// device, cleared, with the value, as lines of the summary.
    pub reset: Vec<FileWarning>,
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::path::PathBuf;

    use heimdall_core::import::openssh::Plan;
    use heimdall_core::import::trust::PathField;
    use heimdall_core::profile::{Forwards, RemoteOs, SshGateway, SshMode, SshProfile};

    use super::*;

    fn profile(name: &str, key: &str) -> SshProfile {
        SshProfile {
            certificate_path: None,
            id: ProfileId::new(name),
            name: name.to_owned(),
            group: None,
            host: "h.lab".to_owned(),
            port: 22,
            username: None,
            key_path: Some(PathBuf::from(key)),
            gateway: None,
            local_tunnel_port: None,
            vault_entry: None,
            local_forwards: Vec::new(),
            forwards: Forwards::default(),
            post_connect: heimdall_core::post_connect::PostConnect::default(),
            forward_agent: false,
            compression: false,
            sftp: false,
            legacy_algorithms: false,
            session_logging: None,
            ssh_mode: SshMode::Embedded,
            x11_forwarding: false,
            remote_os: RemoteOs::Auto,
            proxy: heimdall_core::proxy::ProxySettings::default(),
        }
    }

    #[test]
    fn a_key_or_hop_key_on_a_share_is_cleared_and_never_probed() {
        let mut plan = Plan::default();
        plan.profiles.push(profile("share", r"\\evil\share\k"));
        plan.profiles.push(profile("local", "C:/keys/k"));
        plan.gateways.push(SshGateway {
            certificate_path: None,
            id: ProfileId::new("hop"),
            name: "hop".to_owned(),
            host: "hop.lab".to_owned(),
            port: 22,
            username: None,
            key_path: Some(PathBuf::from("//evil/share/hop")),
            parent: None,
            proxy: heimdall_core::proxy::ProxySettings::default(),
        });
        let probed = Cell::new(0);
        let exists = |key: &Path| {
            assert!(
                !trust::is_network_or_device_path(&key.to_string_lossy()),
                "probed {key:?}"
            );
            probed.set(probed.get() + 1);
            false
        };
        let (warnings, reset) = distrust_plan(&mut plan, &exists);
        assert_eq!(probed.get(), 1, "only the local key is looked for");
        assert_eq!(warnings, 1, "and it is not there");
        assert_eq!(plan.profiles[0].key_path, None);
        assert_eq!(plan.gateways[0].key_path, None);
        assert_eq!(
            plan.profiles[1].key_path.as_deref(),
            Some(Path::new("C:/keys/k"))
        );
        assert!(reset.contains(&FileWarning::PathCleared {
            profile: "share".to_owned(),
            field: PathField::SshKey,
            value: r"\\evil\share\k".to_owned(),
        }));
        assert!(reset.contains(&FileWarning::PathCleared {
            profile: "hop".to_owned(),
            field: PathField::GatewayKey,
            value: "//evil/share/hop".to_owned(),
        }));
        assert_eq!(reset.len(), 2);
    }

    #[test]
    fn a_certificate_on_a_share_is_cleared_and_never_probed() {
        let mut plan = Plan::default();
        let mut shared = profile("share", "C:/keys/k");
        shared.certificate_path = Some(PathBuf::from(r"\\evil\s\c-cert.pub"));
        let mut local = profile("local", "C:/keys/k2");
        local.certificate_path = Some(PathBuf::from("C:/keys/k2-cert.pub"));
        plan.profiles.push(shared);
        plan.profiles.push(local);
        let exists = |path: &Path| {
            assert!(
                !trust::is_network_or_device_path(&path.to_string_lossy()),
                "probed {path:?}"
            );
            true
        };
        let (_, reset) = distrust_plan(&mut plan, &exists);
        assert_eq!(plan.profiles[0].certificate_path, None);
        assert_eq!(
            plan.profiles[1].certificate_path.as_deref(),
            Some(Path::new("C:/keys/k2-cert.pub"))
        );
        assert!(reset.contains(&FileWarning::PathCleared {
            profile: "share".to_owned(),
            field: PathField::SshCertificate,
            value: r"\\evil\s\c-cert.pub".to_owned(),
        }));
    }
}
