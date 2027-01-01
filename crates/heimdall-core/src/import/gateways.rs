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

//! The SSH gateways of an imported session file reconciled with those already saved, as the
//! C# `GatewayImportReconciler`: a gateway is the same as another when it logs in to the same
//! host (without case), port and user, whatever its identifier. The file's gateway is then
//! the one already there, and every imported profile going through it is rewired to it, so
//! that importing a colleague's file does not duplicate the bastions both use.
//!
//! A reference the import cannot resolve, to a gateway neither the file nor the saved ones
//! hold, does not keep a profile out: as the C# (`GatewayImportReconciler.cs:94-145`), the
//! profile is imported still naming it, so that connecting says the gateway is missing until
//! it is recreated or reassigned, and the reference is counted for the import's summary. A
//! gateway's parent the import cannot resolve, or that leads back to the gateway, is cleared
//! and counted the same way.

use std::collections::{HashMap, HashSet};

use super::csharp::ImportReport;
use super::trust::ResetSubject;
use crate::profile::{ProfileId, SshGateway};

/// What reconciling an import's gateways did, as the C# import counts it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reconciliation {
    /// Gateways the import adds.
    pub created: usize,
    /// Gateways of the file found already saved, or earlier in the file: not added, the
    /// profiles going through them rewired.
    pub merged: usize,
    /// References to a gateway neither the file nor the saved ones hold, as the C#
    /// `OrphanReferences`: a profile's, kept, and a gateway's parent, cleared, as is one that
    /// leads back to its gateway.
    pub orphans: usize,
}

/// What tells two gateways apart: the host without case and around spaces, the port, the user
/// without case, as the C# `GatewayIdentity`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Identity {
    host: String,
    port: u16,
    user: String,
}

impl Identity {
    fn of(gateway: &SshGateway) -> Self {
        let folded = |text: &str| text.trim().to_lowercase();
        Self {
            host: folded(&gateway.host),
            port: gateway.port,
            user: folded(gateway.username.as_deref().unwrap_or_default()),
        }
    }
}

/// Reconciles the gateways of `report` with `existing`, the gateways saved: a gateway of the
/// file that is one of them, or one earlier in the file, is left out and the profiles and
/// gateways going through it go through that one; one whose identifier is already taken by
/// another gateway is given a fresh one from `fresh_id`, as the C# gives a new GUID. A chain
/// of parents the rewiring closes on itself loses the parent that closes it. A reference to a
/// gateway neither saved nor added is counted: a profile keeps it, a gateway's parent is
/// cleared.
pub fn reconcile(
    report: &mut ImportReport,
    existing: &[SshGateway],
    fresh_id: &mut dyn FnMut() -> ProfileId,
) -> Reconciliation {
    reconcile_avoiding(report, existing, &HashSet::new(), fresh_id)
}

/// An identifier compared without case, as the C# compares them.
fn folded(id: &ProfileId) -> String {
    id.as_str().trim().to_lowercase()
}

/// The identifier of every session of `report`.
fn session_ids(report: &mut ImportReport) -> impl Iterator<Item = &mut ProfileId> {
    report
        .profiles
        .iter_mut()
        .map(|session| &mut session.id)
        .chain(report.rdp.iter_mut().map(|session| &mut session.id))
        .chain(report.telnet.iter_mut().map(|session| &mut session.id))
        .chain(report.vnc.iter_mut().map(|session| &mut session.id))
        .chain(report.local.iter_mut().map(|session| &mut session.id))
        .chain(report.winrm.iter_mut().map(|session| &mut session.id))
        .chain(report.ftp.iter_mut().map(|session| &mut session.id))
        .chain(report.citrix.iter_mut().map(|session| &mut session.id))
        .chain(report.web.iter_mut().map(|session| &mut session.id))
        .chain(report.tools.iter_mut().map(|session| &mut session.id))
}

/// Gives each session of `report` that comes under the identifier of a gateway of `existing`
/// a fresh one from `fresh_id`, with what the report keeps by it: written under the
/// gateway's, it would take what is kept by that identifier, such as its agent key. A session
/// whose identifier is one of `saved`, the saved sessions, keeps it: it is found again.
pub fn keep_sessions_off<S: std::hash::BuildHasher>(
    report: &mut ImportReport,
    existing: &[SshGateway],
    saved: &HashSet<ProfileId, S>,
    fresh_id: &mut dyn FnMut() -> ProfileId,
) {
    let gateways: HashSet<String> = existing.iter().map(|gateway| folded(&gateway.id)).collect();
    let mut renamed: HashMap<ProfileId, ProfileId> = HashMap::new();
    for id in session_ids(report) {
        if gateways.contains(&folded(id)) && !saved.contains(id) {
            let fresh = fresh_id();
            renamed.insert(std::mem::replace(id, fresh.clone()), fresh);
        }
    }
    let rewire = |id: &mut ProfileId| {
        if let Some(fresh) = renamed.get(id) {
            id.clone_from(fresh);
        }
    };
    for id in &mut report.favorites {
        rewire(id);
    }
    for owner in &mut report.strict_sessions {
        rewire(&mut owner.id);
    }
    for (id, _) in &mut report.metadata {
        rewire(id);
    }
    for task in &mut report.scheduled {
        if let Some(id) = task.server_id.as_mut() {
            rewire(id);
        }
    }
    for reset in &mut report.trust_reset {
        if let ResetSubject::Profile(id) = &mut reset.subject {
            rewire(id);
        }
    }
}

/// As [`reconcile`], and a gateway of the file never takes the identifier of a session of
/// the file, nor one in `taken` (the identifiers of the saved profiles), without case: it is
/// given a fresh one, so it cannot share what is kept by the identifier of a session, such
/// as its agent key.
pub fn reconcile_avoiding<S: std::hash::BuildHasher>(
    report: &mut ImportReport,
    existing: &[SshGateway],
    taken: &HashSet<ProfileId, S>,
    fresh_id: &mut dyn FnMut() -> ProfileId,
) -> Reconciliation {
    let mut saved: HashMap<Identity, ProfileId> = HashMap::new();
    for gateway in existing {
        saved
            .entry(Identity::of(gateway))
            .or_insert_with(|| gateway.id.clone());
    }
    let mut used: HashSet<ProfileId> = existing.iter().map(|gateway| gateway.id.clone()).collect();
    // What no gateway of the file may be written under, whatever its case.
    let mut blocked: HashSet<String> = session_ids(report).map(|id| folded(id)).collect();
    blocked.extend(taken.iter().map(folded));
    blocked.extend(used.iter().map(folded));
    let mut batch: HashMap<Identity, ProfileId> = HashMap::new();
    let mut renamed: HashMap<ProfileId, ProfileId> = HashMap::new();
    let mut counts = Reconciliation::default();
    let mut kept = Vec::new();
    // Gateways of the file found among those saved: theirs is not the file's to set.
    let mut found_again: HashSet<ProfileId> = HashSet::new();
    for mut gateway in std::mem::take(&mut report.gateways) {
        let identity = Identity::of(&gateway);
        if let Some(found) = saved.get(&identity).or_else(|| batch.get(&identity)) {
            if saved.contains_key(&identity) {
                found_again.insert(gateway.id.clone());
            }
            renamed.insert(gateway.id, found.clone());
            counts.merged += 1;
            continue;
        }
        let mut id = gateway.id.clone();
        while blocked.contains(&folded(&id)) {
            id = fresh_id();
        }
        blocked.insert(folded(&id));
        used.insert(id.clone());
        batch.insert(identity, id.clone());
        renamed.insert(std::mem::replace(&mut gateway.id, id.clone()), id);
        kept.push(gateway);
    }
    report
        .strict_gateways
        .retain(|owner| !found_again.contains(&owner.id));
    for owner in &mut report.strict_gateways {
        if let Some(id) = renamed.get(&owner.id) {
            owner.id.clone_from(id);
        }
    }
    let rewired = |gateway: &mut Option<ProfileId>| {
        if let Some(found) = gateway.as_ref().and_then(|id| renamed.get(id)) {
            *gateway = Some(found.clone());
        }
    };
    // `used` holds the saved gateways and those added: what a reference can resolve to.
    let orphan = |gateway: Option<&ProfileId>| gateway.is_some_and(|id| !used.contains(id));
    for gateway in &mut kept {
        rewired(&mut gateway.parent);
        if orphan(gateway.parent.as_ref()) {
            gateway.parent = None;
            counts.orphans += 1;
        }
    }
    counts.orphans += break_loops(&mut kept);
    let profiles = report
        .profiles
        .iter_mut()
        .map(|profile| &mut profile.gateway)
        .chain(report.rdp.iter_mut().map(|profile| &mut profile.gateway))
        .chain(report.winrm.iter_mut().map(|profile| &mut profile.gateway))
        .chain(report.web.iter_mut().map(|profile| &mut profile.gateway));
    for gateway in profiles {
        rewired(gateway);
        if orphan(gateway.as_ref()) {
            counts.orphans += 1;
        }
    }
    for (_, defaults) in &mut report.folder_defaults {
        rewired(&mut defaults.gateway);
    }
    // A preset names its gateway as the C# compares identifiers: without case.
    let written: HashMap<String, ProfileId> = used
        .iter()
        .map(|id| (folded(id), id.clone()))
        .chain(renamed.iter().map(|(old, new)| (folded(old), new.clone())))
        .collect();
    for preset in &mut report.tunnel_presets {
        if let Some(found) = written.get(&folded(&preset.gateway)) {
            preset.gateway = found.clone();
        }
    }
    counts.created = kept.len();
    report.gateways = kept;
    counts
}

/// Clears the parent of a gateway its parents lead back to, as the C# `BreakParentLoops`:
/// saved gateways never go through imported ones, so a loop runs through `added` alone. How
/// many were cleared, each counted as a parent not kept, as the C# counts it.
fn break_loops(added: &mut [SshGateway]) -> usize {
    let mut cleared = 0;
    let mut parents: HashMap<ProfileId, ProfileId> = added
        .iter()
        .filter_map(|gateway| Some((gateway.id.clone(), gateway.parent.clone()?)))
        .collect();
    for gateway in added {
        let mut seen = HashSet::from([gateway.id.clone()]);
        let mut next = parents.get(&gateway.id).cloned();
        while let Some(parent) = next {
            if parent == gateway.id {
                // Cleared for the gateways after it too: the first found loses its parent.
                parents.remove(&gateway.id);
                gateway.parent = None;
                cleared += 1;
                break;
            }
            next = parents.get(&parent).cloned();
            if !seen.insert(parent) {
                break;
            }
        }
    }
    cleared
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder_defaults::FolderDefaults;
    use crate::profile::SshProfile;

    fn gateway(id: &str, host: &str, parent: Option<&str>) -> SshGateway {
        SshGateway {
            certificate_path: None,
            id: ProfileId::new(id),
            name: id.to_owned(),
            host: host.to_owned(),
            port: 22,
            username: Some("ops".to_owned()),
            key_path: None,
            parent: parent.map(ProfileId::new),
            proxy: crate::proxy::ProxySettings::default(),
        }
    }

    #[test]
    fn two_gateways_of_the_file_one_through_the_other_and_the_same_lose_the_loop() {
        // "inner" goes through "outer", which is "inner" again by its address.
        let mut report = ImportReport {
            gateways: vec![
                gateway("inner", "bastion.lab", Some("outer")),
                gateway("outer", "BASTION.lab", None),
            ],
            ..ImportReport::default()
        };
        let counts = reconcile(&mut report, &[], &mut || ProfileId::new("fresh"));
        assert_eq!(
            counts,
            Reconciliation {
                created: 1,
                merged: 1,
                orphans: 1
            },
            "the parent cleared counted, as the C# BreakParentLoops reports it"
        );
        assert_eq!(report.gateways.len(), 1);
        assert_eq!(report.gateways[0].id, ProfileId::new("inner"));
        assert_eq!(report.gateways[0].parent, None, "through itself no more");
    }

    #[test]
    fn a_session_and_a_gateway_never_end_up_under_one_identifier() {
        let session = |id: &str| SshProfile {
            id: ProfileId::new(id),
            ..gateway(id, "web.lab", None).as_hop()
        };
        let mut next = 0;
        let mut fresh = || {
            next += 1;
            ProfileId::new(format!("fresh-{next}"))
        };

        // A file's session under the identifier of a saved gateway, in another case.
        let mut report = ImportReport {
            profiles: vec![session("Edge")],
            favorites: vec![ProfileId::new("Edge")],
            ..ImportReport::default()
        };
        let saved = [gateway("edge", "edge.lab", None)];
        keep_sessions_off(&mut report, &saved, &HashSet::new(), &mut fresh);
        assert_eq!(report.profiles[0].id, ProfileId::new("fresh-1"));
        assert_eq!(report.favorites, [ProfileId::new("fresh-1")]);

        // A file's gateway under the identifier of a session of the same file.
        let mut report = ImportReport {
            profiles: vec![session("both")],
            gateways: vec![gateway("BOTH", "jump.lab", None)],
            ..ImportReport::default()
        };
        reconcile(&mut report, &[], &mut fresh);
        assert_eq!(report.profiles[0].id, ProfileId::new("both"));
        assert_eq!(report.gateways[0].id, ProfileId::new("fresh-2"));
    }

    #[test]
    fn a_folder_default_follows_the_gateway_of_the_file() {
        let mut report = ImportReport {
            gateways: vec![gateway("theirs", "edge.lab", None)],
            folder_defaults: vec![(
                "Lab".to_owned(),
                FolderDefaults {
                    gateway: Some(ProfileId::new("theirs")),
                    ..FolderDefaults::default()
                },
            )],
            ..ImportReport::default()
        };
        // Found already saved: the file's identifier names nothing any more.
        let saved = [gateway("edge", "edge.lab", None)];
        reconcile(&mut report, &saved, &mut || ProfileId::new("fresh"));
        assert_eq!(
            report.folder_defaults[0].1.gateway,
            Some(ProfileId::new("edge"))
        );
    }
}
