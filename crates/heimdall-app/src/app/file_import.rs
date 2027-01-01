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

//! "Import Sessions", as the C# Heimdall's: a file picked, a Heimdall document or a
//! `MobaXterm`, `mRemoteNG` or `RDCMan` file, its kind told by its extension. A Heimdall
//! document is previewed profile by profile, each clash with a choice
//! ([`super::profile_import`]); for the other files the number of sessions is asked about,
//! then they are merged, with what was left out and, for `MobaXterm`, that passwords must be
//! entered again.
//!
//! A `MobaXterm` file names its sessions by folder and name, so reading it again merges into the
//! sessions already imported, as the C# `MobaXtermImportMerger`: only what the file owns (name,
//! host, port, account, route) is taken, what the user set since is kept, and a saved password
//! is forgotten when its session now points elsewhere. `mRemoteNG` and `RDCMan` files give each
//! session a new identifier, so importing one again adds its sessions again.
//!
//! Its SSH gateways are reconciled with those saved, as the C# `GatewayImportReconciler`: one
//! logging in to the same host, port and user as a saved one is that one, and the profiles
//! going through it are rewired to it.
//!
//! A file can be written by someone else, so a trust decision it carries is not taken: as the
//! C# `ImportedProfileSanitizer`, a `WinRM` profile comes in checking its host's certificate.
//! The C# Heimdall's own files on this machine, read by the home page's "Import Connections",
//! keep theirs: that decision was made here.

use super::ssh_policy::{self, Following};
use heimdall_core::ssh_policy::ProfileChange;
use std::collections::HashSet;
use std::fmt;

use heimdall_core::folder::{self, FolderColor};
use heimdall_core::folder_defaults::FolderDefaults;
use heimdall_core::import::csharp::{self, Dropped, DroppedSettings, ImportReport, StrictOwner};
use heimdall_core::import::foreign::{FileWarning, Parsed};
use heimdall_core::import::gateways;
use heimdall_core::import::trust::{
    self, Incoming, KeptProfile, KeptSetting, ResetSubject, TrustReset, TrustSwitch,
};
use heimdall_core::import::{mobaxterm, mremoteng, rdcman};
use heimdall_core::metadata::{ProfileMetadata, ProfileOrigin};
use heimdall_core::profile::{
    ProfileId, RdpDefaults, RdpProfile, SshMode, SshProfile, TelnetProfile, VncProfile,
};
use heimdall_core::store::{MergeReport, ProfileStore};

use super::{App, Dialog, Effect, ImportSummary, server_text};

/// Extensions of a `MobaXterm` file, compared without case.
const MOBAXTERM_EXTENSIONS: [&str; 3] = ["mxtsessions", "mobaconf", "ini"];

/// Extension of an `RDCMan` file.
const RDCMAN_EXTENSION: &str = "rdg";

/// Extension of an XML file, `mRemoteNG`'s or `RDCMan`'s by its root.
const XML_EXTENSION: &str = "xml";

/// Root elements of an `RDCMan` file, found in an XML one.
const RDCMAN_ROOTS: [&str; 2] = ["<RDCMan", "<file"];

/// What a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A Heimdall session document, the C# export or its `servers.json`.
    Heimdall,
    /// `MobaXterm` sessions.
    MobaXterm,
    /// `mRemoteNG` connections.
    MRemoteNg,
    /// Remote Desktop Connection Manager groups.
    RdcMan,
}

impl FileKind {
    /// The kind of the file named `name`, holding `text`: by extension, an XML file by its
    /// root, anything else a Heimdall document as the C# reads it.
    #[must_use]
    pub fn of(name: &str, text: &str) -> Self {
        let extension = name
            .rsplit_once('.')
            .map(|(_, extension)| extension.to_ascii_lowercase())
            .unwrap_or_default();
        if MOBAXTERM_EXTENSIONS.contains(&extension.as_str()) {
            Self::MobaXterm
        } else if extension == RDCMAN_EXTENSION {
            Self::RdcMan
        } else if extension == XML_EXTENSION {
            if RDCMAN_ROOTS.iter().any(|root| text.contains(root)) {
                Self::RdcMan
            } else {
                Self::MRemoteNg
            }
        } else {
            Self::Heimdall
        }
    }
}

/// A file read, to import.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportFile {
    /// Its name, which tells its kind.
    pub name: String,
    /// Its text.
    pub text: String,
    /// The `settings.json` beside a `servers.json`, whose group defaults and gateways it
    /// uses.
    pub settings: Option<String>,
    /// The words a profile renamed by the import takes, `{name}` and `{n}` in them, in the
    /// user's language, as the C# `DialogImportRdpRenameSuffix`.
    pub rename: String,
}

impl fmt::Debug for ImportFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Its text names servers and accounts: never shown.
        f.debug_struct("ImportFile")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// What a file gives, before it is imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingImport {
    /// What the file is.
    pub kind: FileKind,
    /// The sessions converted, and those left out.
    pub report: ImportReport,
    /// What the file says as a whole.
    pub warnings: Vec<FileWarning>,
    /// Passwords the file stores, never read.
    pub stored_credentials: usize,
    /// The folders of the file the store does not have yet, in the file's order; created with
    /// the sessions, or alone when the file holds no session, as the C# #825.
    pub folders: Vec<String>,
}

impl PendingImport {
    /// Sessions the import would add or update.
    #[must_use]
    pub fn count(&self) -> usize {
        report_count(&self.report)
    }

    /// Whether the import has nothing but empty folders to create.
    #[must_use]
    pub fn folders_only(&self) -> bool {
        self.count() == 0 && !self.folders.is_empty()
    }
}

impl App {
    /// A file picked for "Import Sessions", read.
    pub(super) fn import_file(&mut self, read: Result<ImportFile, String>) -> Vec<Effect> {
        let file = match read {
            Ok(file) => file,
            Err(detail) => {
                self.dialog = Some(Dialog::ImportFailed { detail });
                return Vec::new();
            }
        };
        let kind = FileKind::of(&file.name, &file.text);
        let mut pending = match kind {
            FileKind::Heimdall => match csharp::import(&file.text, file.settings.as_deref()) {
                Ok(report) => {
                    // What the import takes away is taken once the rows are chosen.
                    // As the C# `ImportJsonProfilesAsync`: nothing in the file is said, the
                    // rest previewed profile by profile.
                    if report_count(&report) == 0 {
                        self.import_without_sessions(report);
                    } else {
                        self.dialog = Some(Dialog::ProfileImportPreview(Box::new(
                            self.profile_preview(file.name, &file.text, file.rename, report),
                        )));
                    }
                    return Vec::new();
                }
                Err(error) => {
                    self.dialog = Some(Dialog::ImportFailed {
                        detail: error.to_string(),
                    });
                    return Vec::new();
                }
            },
            FileKind::MobaXterm => {
                // The user's variables fill in the `[NAME]` of the logins, as the C# import
                // does through `MobaXtermVariableResolver` (`SettingsViewModel.cs:3093`).
                let resolve = mobaxterm::variable_resolver(&self.settings.mobaxterm_variables);
                self.pending(kind, &mobaxterm::parse_with(&file.text, &resolve))
            }
            FileKind::MRemoteNg => self.pending(kind, &mremoteng::parse(&file.text)),
            FileKind::RdcMan => self.pending(kind, &rdcman::parse(&file.text)),
        };
        distrust(&mut pending.report);
        self.dialog = Some(if pending.count() == 0 && pending.folders.is_empty() {
            nothing(pending.report, pending.warnings)
        } else {
            Dialog::ConfirmImportFile(Box::new(pending))
        });
        Vec::new()
    }

    /// A foreign file's sessions, each kept one given its own identifier, as the C# gives
    /// each a new GUID.
    fn pending(&self, kind: FileKind, parsed: &Parsed) -> PendingImport {
        let mut report = parsed.report(&mut || self.fresh_id().as_str().to_owned());
        let origin = match kind {
            FileKind::MobaXterm => Some(ProfileOrigin::MobaXterm),
            FileKind::MRemoteNg => Some(ProfileOrigin::MRemoteNg),
            FileKind::RdcMan => Some(ProfileOrigin::RdcMan),
            // A Heimdall document says its own.
            FileKind::Heimdall => None,
        };
        if let Some(origin) = origin {
            report.stamp_origin(origin);
        }
        PendingImport {
            kind,
            report,
            warnings: parsed.warnings.clone(),
            stored_credentials: parsed.stored_credentials,
            folders: self.folders_to_create(&parsed.containers),
        }
    }

    /// The identifiers of the SSH, RDP, Telnet and VNC sessions saved.
    fn saved_session_ids(&self) -> HashSet<ProfileId> {
        let ssh = self.store.ssh_profiles().iter().map(|p| &p.id);
        let rdp = self.store.rdp_profiles().iter().map(|p| &p.id);
        let telnet = self.store.telnet_profiles().iter().map(|p| &p.id);
        let vnc = self.store.vnc_profiles().iter().map(|p| &p.id);
        ssh.chain(rdp).chain(telnet).chain(vnc).cloned().collect()
    }

    /// Forgets the password saved for each session of `moved`, which now points to another
    /// host, account or route than the one it was typed for. A session whose password could not
    /// be checked or cleared (a locked vault) is said, for the user to clear it.
    fn forget_moved_passwords(&mut self, moved: &[ProfileId]) -> Vec<FileWarning> {
        let mut warnings = Vec::new();
        for id in moved {
            if !self.drop_password_checked(id) {
                warnings.push(FileWarning::PasswordNotCleared {
                    profile: server_text(&self.session_name(id)),
                });
            }
        }
        warnings
    }

    /// The name of the saved session `id`; the identifier when none is saved.
    fn session_name(&self, id: &ProfileId) -> String {
        let found = self
            .store
            .ssh_profiles()
            .iter()
            .find(|p| p.id == *id)
            .map(|p| &p.name)
            .or_else(|| {
                self.store
                    .rdp_profiles()
                    .iter()
                    .find(|p| p.id == *id)
                    .map(|p| &p.name)
            })
            .or_else(|| {
                self.store
                    .telnet_profiles()
                    .iter()
                    .find(|p| p.id == *id)
                    .map(|p| &p.name)
            })
            .or_else(|| {
                self.store
                    .vnc_profiles()
                    .iter()
                    .find(|p| p.id == *id)
                    .map(|p| &p.name)
            });
        found.map_or_else(|| id.as_str().to_owned(), Clone::clone)
    }

    /// The folders among `containers` the store has not got, in order, each once.
    fn folders_to_create(&self, containers: &[String]) -> Vec<String> {
        // One set of lowercase paths, not a scan per container: a file may hold thousands.
        let mut known: HashSet<String> = self
            .store
            .folder_paths()
            .iter()
            .map(|path| path.to_lowercase())
            .collect();
        let mut missing: Vec<String> = Vec::new();
        for container in containers {
            let path = folder::normal(container);
            if known.insert(path.to_lowercase()) {
                missing.push(path);
            }
        }
        missing
    }

    /// A file with no session to preview: its saved tunnel presets alone are imported,
    /// with what they go through, else there is nothing to import.
    fn import_without_sessions(&mut self, mut report: ImportReport) {
        let without_gateway = keep_presets_only(&mut report, &self.store);
        let mut warnings = without_gateway_warning(without_gateway);
        if report.tunnel_presets.is_empty() {
            if report.tunnel_presets_left_out > 0 {
                warnings.push(FileWarning::TunnelPresetsLeftOut {
                    count: report.tunnel_presets_left_out,
                });
            }
            self.dialog = Some(nothing(report, warnings));
            return;
        }
        distrust(&mut report);
        if let Some(mut summary) = self.merge_import(report) {
            summary.warnings.extend(warnings);
            self.dialog = Some(Dialog::ImportDone(summary));
        }
    }

    /// An import's preview or question confirmed: what it chose imported.
    pub(super) fn confirm_import(&mut self, dialog: Dialog) {
        match dialog {
            Dialog::SessionsPreview(preview) => self.import_sessions(&preview),
            Dialog::RdpPreview(preview) => self.import_rdp(&preview),
            Dialog::HostKeysPreview(preview) if preview.chosen_authorities() == 0 => {
                self.import_hostkeys(&preview);
            }
            // A ticked authority is trusted only by the button that counts it.
            dialog @ Dialog::HostKeysPreview(_) => self.dialog = Some(dialog),
            Dialog::ConfirmImportFile(pending) => self.confirm_import_file(*pending),
            Dialog::ProfileImportPreview(preview) => self.import_profiles(*preview),
            _ => {}
        }
    }

    /// The sessions of `pending` merged, and what the merge did said.
    fn confirm_import_file(&mut self, pending: PendingImport) {
        let stored_credentials =
            (pending.kind == FileKind::MobaXterm).then_some(pending.stored_credentials);
        let warnings = pending.warnings.clone();
        let folders_only = pending.folders_only();
        let mobaxterm = pending.kind == FileKind::MobaXterm;
        if let Some(mut summary) =
            self.merge_import_in(pending.report, &pending.folders, &[], mobaxterm, true)
        {
            // What the file said, then what the import took from its profiles and the count of
            // folders made.
            let from_merge = std::mem::take(&mut summary.warnings);
            summary.warnings = warnings;
            summary.warnings.extend(from_merge);
            summary.stored_credentials = stored_credentials;
            let none_created = !summary
                .warnings
                .iter()
                .any(|warning| matches!(warning, FileWarning::EmptyFoldersCreated { .. }));
            // Only folders were asked for and none was made: nothing found, as the C#.
            self.dialog = Some(if folders_only && none_created {
                Dialog::ImportNothing {
                    skipped: Vec::new(),
                    warnings: summary.warnings,
                }
            } else {
                Dialog::ImportDone(summary)
            });
        }
    }

    /// Reconciles the gateways of `report` with those saved. No session of the file is left
    /// under a saved gateway's identifier, and no gateway of it under a session's, saved or
    /// of the file: what is kept by identifier, the chosen agent key among others, would
    /// pass from one to the other.
    fn reconcile_import(&self, report: &mut ImportReport) -> gateways::Reconciliation {
        self.keep_imported_sessions_off(report);
        let saved = self.saved_profile_ids();
        let existing = self.store.gateways();
        gateways::reconcile_avoiding(report, existing, &saved, &mut || self.fresh_id())
    }

    /// Gives each session of `report` under a saved gateway's identifier another. Done
    /// before anything is taken out of the report by identifier; a second time changes
    /// nothing.
    pub(super) fn keep_imported_sessions_off(&self, report: &mut ImportReport) {
        let saved = self.saved_profile_ids();
        gateways::keep_sessions_off(report, self.store.gateways(), &saved, &mut || {
            self.fresh_id()
        });
    }

    /// The saved SSH sessions limited to one agent key. What each is limited to now, a
    /// limit cleared included, is kept first: the import may remove a session whose tab is
    /// still open.
    fn limited_sessions(&mut self) -> Vec<ProfileId> {
        let sessions: Vec<ProfileId> = self
            .store
            .ssh_profiles()
            .iter()
            .map(|profile| profile.id.clone())
            .collect();
        for id in &sessions {
            self.keep_agent_key(id);
        }
        sessions
            .into_iter()
            .filter(|id| self.store.agent_key(id).is_some())
            .collect()
    }

    /// The lines of what is left out of the sessions and then of the gateways, without the
    /// strict policy where it was written.
    fn still_left_out(
        &self,
        (sessions, strict_sessions): (Vec<DroppedSettings>, &[StrictOwner]),
        (hops, strict_hops): (Vec<DroppedSettings>, &[StrictOwner]),
    ) -> Vec<(String, Vec<Dropped>)> {
        let written = |id: &ProfileId| self.written_strict(id);
        said_unless_written(sessions, strict_sessions, written)
            .into_iter()
            .chain(said_unless_written(hops, strict_hops, written))
            .map(|dropped| (server_text(&dropped.name), dropped.settings))
            .collect()
    }

    /// Merges `report` into the store, saved before it is kept, its gateways reconciled with
    /// those saved; the summary of what it did, or `None` with the store's error shown.
    pub(super) fn merge_import(&mut self, report: ImportReport) -> Option<ImportSummary> {
        self.merge_import_replacing(report, &[])
    }

    /// As [`Self::merge_import`], for the sessions of this user's own earlier Heimdall: the
    /// password manager is asked about them without waiting to be allowed.
    pub(super) fn merge_migration(&mut self, report: ImportReport) -> Option<ImportSummary> {
        self.merge_import_in(report, &[], &[], false, false)
    }

    /// As [`Self::merge_import`], the saved profiles of `replacing` first made ready for the
    /// file's profile written under their identifier: one of another protocol removed, one of
    /// the same protocol no longer a favorite nor described, so that what the file says of it
    /// is all it keeps, as the C# replace writes the file's profile in its place.
    pub(super) fn merge_import_replacing(
        &mut self,
        report: ImportReport,
        replacing: &[(ProfileId, bool)],
    ) -> Option<ImportSummary> {
        self.merge_import_in(report, &[], replacing, false, true)
    }

    /// The identifiers the policy follows an import of: every SSH profile and gateway of
    /// `report`. A saved session a `MobaXterm` file is merged into, one of `known`, keeps its
    /// switches, and so its policy.
    fn brought_ids(&self, report: &ImportReport, known: &HashSet<ProfileId>) -> Vec<ProfileId> {
        report
            .profiles
            .iter()
            .map(|profile| profile.id.clone())
            .filter(|id| !(known.contains(id) && self.saved_ssh(id)))
            .chain(report.gateways.iter().map(|gateway| gateway.id.clone()))
            .collect()
    }

    /// As [`Self::merge_import_replacing`], the empty `folders` of the file kept too: a folder
    /// the sessions have made already is left as it is. With `mobaxterm`, the file's sessions
    /// are merged into the saved ones that carry their identifiers instead of replacing them.
    fn merge_import_in(
        &mut self,
        mut report: ImportReport,
        folders: &[String],
        replacing: &[(ProfileId, bool)],
        mobaxterm: bool,
        await_lookups: bool,
    ) -> Option<ImportSummary> {
        // What the store held before, to tell a session added from one found again.
        let known: HashSet<ProfileId> = if mobaxterm {
            self.saved_session_ids()
        } else {
            HashSet::new()
        };
        // Before the report is read by identifier: a session or a gateway may be given another.
        let reconciled = self.reconcile_import(&mut report);
        // A session found again keeps the user's own switches and paths, so what the file
        // would have had turned off is not said of it.
        let mut resets = std::mem::take(&mut report.trust_reset);
        resets.retain(
            |item| !matches!(&item.subject, ResetSubject::Profile(id) if known.contains(id)),
        );
        let limited = self.limited_sessions();
        let brought = self.brought_ids(&report, &known);
        let strict = strict_among(&report, &brought);
        let defaults = self.settings.rdp_defaults;
        let presets = report.tunnel_presets.len();
        // Before anything is written or removed.
        let before = await_lookups.then(|| self.store.lookups_before(session_ids(&report)));
        let change = ProfileChange::ImportWith {
            brought: &brought,
            strict: &strict,
        };
        let merged = self.follow(change, |store, following| {
            let incoming = Incoming {
                ssh: &mut report.profiles,
                rdp: &mut report.rdp,
                telnet: &mut report.telnet,
                vnc: &mut report.vnc,
                local: &mut report.local,
            };
            let kept = make_room(store, following, replacing, incoming, &defaults);
            let (sessions, moved) = merge_sessions(
                store,
                following,
                mobaxterm,
                (report.profiles, report.rdp, report.telnet, report.vnc),
            );
            let local = store.merge_local(report.local);
            let winrm = store.merge_winrm(report.winrm);
            let ftp = store.merge_ftp(report.ftp);
            let citrix = store.merge_citrix(report.citrix);
            let web = store.merge_web(report.web);
            let tools = store.merge_tools(report.tools);
            // Counted on their own line, as the C# summary counts them.
            ssh_policy::import_gateways(store, following, report.gateways);
            store.merge_tunnel_presets(report.tunnel_presets);
            // C# #825: a folder of the file with no session is kept, once; one that is there
            // already (a session's, or an earlier import's) stays as it is.
            let created_folders = store.add_folders(folders);
            // A session found again keeps the favorite mark and the description the user gave it.
            for id in report.favorites.iter().filter(|id| !known.contains(id)) {
                store.set_favorite(id, true);
            }
            for (id, metadata) in report.metadata.iter().filter(|(id, _)| !known.contains(id)) {
                store.set_metadata(id, metadata.clone());
            }
            dress_folders(store, &report.folder_colors, &report.folder_defaults);
            if let Some(before) = before {
                store.await_changed_lookups(before);
            }
            let merged = [sessions, local, winrm, ftp, citrix, web, tools]
                .into_iter()
                .fold(MergeReport::default(), |total, one| MergeReport {
                    added: total.added + one.added,
                    updated: total.updated + one.updated,
                    unchanged: total.unchanged + one.unchanged,
                });
            (merged, created_folders, moved, kept)
        });
        match merged {
            Ok((merged, created_folders, moved, kept)) => Some(ImportSummary {
                merged,
                skipped: report
                    .skipped
                    .into_iter()
                    .map(|skipped| (server_text(&skipped.name), skipped.reason))
                    .collect(),
                warnings: summary_warnings(
                    reset_and_kept_warnings(resets, kept),
                    self.forget_moved_passwords(&moved),
                    (presets, report.tunnel_presets_left_out),
                    created_folders,
                ),
                stored_credentials: None,
                recording: Box::default(),
                dropped: self.still_left_out(
                    (report.dropped, &report.strict_sessions),
                    (report.gateway_dropped, &report.strict_gateways),
                ),
                host_keys: None,
                scheduled: None,
                settings_unreadable: None,
                preferences: None,
                certificates: None,
                gateways: reconciled,
                actions: None,
                unlimited: limited
                    .iter()
                    .filter(|id| self.store.agent_key(id).is_none())
                    .count(),
            }),
            Err(error) => {
                self.dialog = Some(Dialog::save_failed(&error));
                None
            }
        }
    }
}

/// What a file says of the folders: colours, and what each gives the sessions made in it
/// later. A folder no profile came into is not there to colour: left out.
fn dress_folders(
    store: &mut ProfileStore,
    colors: &[(String, FolderColor)],
    defaults: &[(String, FolderDefaults)],
) {
    for (path, color) in colors {
        let _ = store.set_folder_color(path, Some(*color));
    }
    for (path, defaults) in defaults {
        let _ = store.set_folder_defaults(path, defaults.clone());
    }
}

/// The lines of the summary: what was `reset` or kept, the passwords `moved` sessions lost,
/// the presets imported and left out, and the empty folders made.
fn summary_warnings(
    reset: Vec<FileWarning>,
    moved: Vec<FileWarning>,
    (presets, presets_left_out): (usize, usize),
    created_folders: usize,
) -> Vec<FileWarning> {
    let mut warnings = reset;
    warnings.extend(moved);
    if presets > 0 {
        warnings.push(FileWarning::TunnelPresetsImported { count: presets });
    }
    if presets_left_out > 0 {
        warnings.push(FileWarning::TunnelPresetsLeftOut {
            count: presets_left_out,
        });
    }
    if created_folders > 0 {
        warnings.push(FileWarning::EmptyFoldersCreated {
            count: created_folders,
        });
    }
    warnings
}

/// The sessions of `report` the password manager could be asked about.
fn session_ids(report: &ImportReport) -> Vec<ProfileId> {
    report
        .profiles
        .iter()
        .map(|profile| &profile.id)
        .chain(report.rdp.iter().map(|profile| &profile.id))
        .chain(report.vnc.iter().map(|profile| &profile.id))
        .chain(report.ftp.iter().map(|profile| &profile.id))
        .chain(report.winrm.iter().map(|profile| &profile.id))
        .cloned()
        .collect()
}

/// Makes the saved profiles of `replacing` ready for the file's profile written under their
/// identifier: one of another protocol is removed; one of the same protocol loses its favorite
/// mark and its description, and what is stricter on it goes onto the profile of `incoming`,
/// returned.
fn make_room(
    store: &mut ProfileStore,
    following: &Following,
    replacing: &[(ProfileId, bool)],
    incoming: Incoming<'_>,
    defaults: &RdpDefaults,
) -> Vec<KeptProfile> {
    let same_protocol: Vec<&ProfileId> = replacing
        .iter()
        .filter_map(|(id, elsewhere)| (!elsewhere).then_some(id))
        .collect();
    // Before anything is written: the saved profiles are read as they are.
    let kept = trust::keep_stricter(store, &same_protocol, incoming, defaults);
    for (id, elsewhere) in replacing {
        if *elsewhere {
            ssh_policy::remove_profile(store, following, id);
        } else {
            store.set_favorite(id, false);
            store.set_metadata(id, ProfileMetadata::default());
        }
    }
    kept
}

/// The lines of what `resets` took from the profiles, then of what each of `kept` keeps as
/// saved here. Session logging kept off is not also said to be back on Inherit.
fn reset_and_kept_warnings(
    mut resets: Vec<TrustReset>,
    kept: Vec<KeptProfile>,
) -> Vec<FileWarning> {
    for profile in kept
        .iter()
        .filter(|profile| profile.settings.contains(&KeptSetting::SessionLogging))
    {
        for reset in &mut resets {
            if matches!(&reset.subject, ResetSubject::Profile(id) if *id == profile.id) {
                reset
                    .switches
                    .retain(|switch| *switch != TrustSwitch::SessionLogging);
            }
        }
    }
    let mut warnings = trust_warnings(resets);
    warnings.extend(kept.into_iter().map(|profile| FileWarning::KeptAsSaved {
        profile: server_text(&profile.name),
        settings: profile.settings,
    }));
    warnings
}

/// The SSH, RDP, Telnet and VNC sessions of `report` merged into `store`, what was done in all,
/// and the sessions whose destination changed. A `MobaXterm` file is merged into the sessions
/// saved under the same identifiers; any other file replaces by identifier.
fn merge_sessions(
    store: &mut ProfileStore,
    following: &Following,
    mobaxterm: bool,
    (ssh, rdp, telnet, vnc): (
        Vec<SshProfile>,
        Vec<RdpProfile>,
        Vec<TelnetProfile>,
        Vec<VncProfile>,
    ),
) -> (MergeReport, Vec<ProfileId>) {
    if mobaxterm {
        return ssh_policy::merge_mobaxterm(store, following, (ssh, rdp, telnet, vnc));
    }
    let merged = [
        ssh_policy::import_ssh(store, following, ssh),
        store.merge_rdp_imported(rdp),
        store.merge_telnet(telnet),
        store.merge_vnc(vnc),
    ]
    .into_iter()
    .fold(MergeReport::default(), |total, one| MergeReport {
        added: total.added + one.added,
        updated: total.updated + one.updated,
        unchanged: total.unchanged + one.unchanged,
    });
    (merged, Vec::new())
}

/// The names, made safe, of the profiles of `report` whose sessions are recorded by their own
/// setting. Only a shell in a tab has a transcript: not an SFTP session, not a shell opened in
/// `PuTTY`, not one run as administrator in a window of its own.
pub(super) fn recording_names(report: &ImportReport) -> Vec<String> {
    let ssh = report
        .profiles
        .iter()
        .filter(|profile| !profile.sftp && profile.ssh_mode == SshMode::Embedded)
        .map(|profile| (&profile.name, profile.session_logging));
    let telnet = report
        .telnet
        .iter()
        .map(|profile| (&profile.name, profile.session_logging));
    let local = report
        .local
        .iter()
        .filter(|profile| !profile.command.run_as_administrator)
        .map(|profile| (&profile.name, profile.session_logging));
    ssh.chain(telnet)
        .chain(local)
        .filter(|(_, logging)| *logging == Some(true))
        .map(|(name, _)| server_text(name))
        .collect()
}

/// For an import that writes no session: keeps the tunnel presets whose gateway is saved
/// or in the file, and of the file's gateways only those they go through. What the file
/// says of sessions is dropped, and of folders too but for those new tool entries come
/// into, and those above, with the gateways they go through: it would change what is
/// saved already. How many presets are left out.
pub(super) fn keep_presets_only(report: &mut ImportReport, store: &ProfileStore) -> usize {
    let folded = |id: &ProfileId| id.as_str().trim().to_lowercase();
    let known: HashSet<String> = store
        .gateways()
        .iter()
        .chain(&report.gateways)
        .map(|gateway| folded(&gateway.id))
        .collect();
    let before = report.tunnel_presets.len();
    report
        .tunnel_presets
        .retain(|preset| known.contains(&folded(&preset.gateway)));
    let mut needed: HashSet<String> = report
        .tunnel_presets
        .iter()
        .map(|preset| folded(&preset.gateway))
        .collect();
    // Only the folders the new tool entries come into are described, with those above.
    let folders: Vec<&str> = report
        .tools
        .iter()
        .filter(|tool| {
            !store
                .tool_profiles()
                .iter()
                .any(|known| known.id == tool.id)
        })
        .filter_map(|tool| tool.group.as_deref())
        .collect();
    let holds_a_tool = |path: &str| {
        folders
            .iter()
            .any(|tool_folder| folder::is_within(tool_folder, path))
    };
    report.folder_colors.retain(|(path, _)| holds_a_tool(path));
    report
        .folder_defaults
        .retain(|(path, _)| holds_a_tool(path));
    needed.extend(
        report
            .folder_defaults
            .iter()
            .filter_map(|(_, defaults)| defaults.gateway.as_ref().map(folded)),
    );
    // A gateway needed needs those it goes through.
    loop {
        let parents: Vec<String> = report
            .gateways
            .iter()
            .filter(|gateway| needed.contains(&folded(&gateway.id)))
            .filter_map(|gateway| gateway.parent.as_ref().map(folded))
            .filter(|parent| !needed.contains(parent))
            .collect();
        if parents.is_empty() {
            break;
        }
        needed.extend(parents);
    }
    report
        .gateways
        .retain(|gateway| needed.contains(&folded(&gateway.id)));
    if report.gateways.is_empty() {
        report.gateway_dropped.clear();
    }
    report.favorites.clear();
    report.metadata.clear();
    before - report.tunnel_presets.len()
}

/// The summary's line for the presets left out for lack of a gateway.
pub(super) fn without_gateway_warning(count: usize) -> Vec<FileWarning> {
    (count > 0)
        .then_some(FileWarning::TunnelPresetsWithoutGateway { count })
        .into_iter()
        .collect()
}

/// How many sessions `report` would add or update.
fn report_count(report: &ImportReport) -> usize {
    report.profiles.len()
        + report.rdp.len()
        + report.telnet.len()
        + report.vnc.len()
        + report.local.len()
        + report.winrm.len()
        + report.ftp.len()
        + report.citrix.len()
        + report.web.len()
        + report.tools.len()
}

/// As the C#: nothing to import is said, with why when the file says it.
fn nothing(report: ImportReport, warnings: Vec<FileWarning>) -> Dialog {
    Dialog::ImportNothing {
        skipped: report
            .skipped
            .into_iter()
            .map(|skipped| (server_text(&skipped.name), skipped.reason))
            .collect(),
        warnings,
    }
}

/// As [`distrust`], for a copy of this user's own C# store made on another computer: its
/// gateways keep their strict level, which only ever refuses more.
pub(super) fn distrust_own_copy(report: &mut ImportReport) {
    let strict_gateways = std::mem::take(&mut report.strict_gateways);
    distrust(report);
    report.strict_gateways = strict_gateways;
}

/// Those of `brought` that `report` puts under the strict policy.
fn strict_among(report: &ImportReport, brought: &[ProfileId]) -> Vec<ProfileId> {
    report
        .strict_sessions
        .iter()
        .chain(&report.strict_gateways)
        .map(|owner| owner.id.clone())
        .filter(|id| brought.contains(id))
        .collect()
}

/// `lines` without the strict policy of those it was written for. Lines and `owners` match
/// by name alone, so a name loses its lines only when each of them has one written.
fn said_unless_written(
    mut lines: Vec<DroppedSettings>,
    owners: &[StrictOwner],
    written: impl Fn(&ProfileId) -> bool,
) -> Vec<DroppedSettings> {
    let strict = |line: &DroppedSettings| line.settings.contains(&Dropped::StrictCrypto);
    let done: HashSet<String> = owners
        .iter()
        .map(|owner| &owner.name)
        .filter(|name| {
            let said = lines
                .iter()
                .filter(|line| line.name == **name && strict(line))
                .count();
            let kept = owners
                .iter()
                .filter(|owner| owner.name == **name && written(&owner.id))
                .count();
            said == kept
        })
        .cloned()
        .collect();
    for line in &mut lines {
        if done.contains(&line.name) {
            line.settings
                .retain(|setting| *setting != Dropped::StrictCrypto);
        }
    }
    lines.retain(|line| !line.settings.is_empty());
    lines
}

/// What an import took from the profiles, as the lines of its summary: per profile, the paths
/// cleared and then the switches turned off.
pub(super) fn trust_warnings(reset: Vec<TrustReset>) -> Vec<FileWarning> {
    let mut warnings = Vec::new();
    for item in reset {
        let profile = server_text(&item.name);
        for cleared in item.cleared {
            warnings.push(FileWarning::PathCleared {
                profile: profile.clone(),
                field: cleared.field,
                // Shown as it is, every invisible character written out: the value is a
                // path the user may enter again, and a name that hides part of itself is
                // how a look-alike path passes.
                value: crate::text::visible_text(&cleared.value),
            });
        }
        if !item.switches.is_empty() {
            warnings.push(FileWarning::TrustSwitchesTurnedOff {
                profile,
                switches: item.switches,
            });
        }
    }
    warnings
}

/// `report` without the trust decisions made on the machine that wrote its file: skipping the
/// check of a `WinRM` host's certificate is decided here, by whoever imports, and so are the
/// switches that give a remote host a reach into this computer (agent and X11 forwarding,
/// drives, USB, webcam, serial ports, turned off), a profile's own session logging (put back to
/// the user's own setting) and a key or ICA path on a share or a device (cleared), listed in the
/// summary. This is the reset of every picked file, a `servers.json` or the C# export included:
/// re-importing your own export resets them.
pub(super) fn distrust(report: &mut ImportReport) {
    report.reset_trust();
    // A gateway of another's file is left as this computer would make it, its strict level
    // said to be left out.
    report.strict_gateways.clear();
    // Servers trusted elsewhere are not trusted here: only this computer's own C# store
    // carries its trust over.
    report.host_keys.clear();
    // Nor are connections opened unattended on another machine's schedule, as the C# never
    // exports them; and what was said of their times goes with them.
    report.scheduled.clear();
    report
        .dropped
        .retain(|dropped| !dropped.settings.contains(&Dropped::ScheduledTime));
    for profile in &mut report.winrm {
        profile.skip_certificate_check = false;
    }
}
