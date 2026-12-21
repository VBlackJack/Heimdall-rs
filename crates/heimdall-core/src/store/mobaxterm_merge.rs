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

//! A `MobaXterm` re-import merged into the saved sessions, as the C# `MobaXtermImportMerger`:
//! a session the file names again (same identifier, see
//! [`crate::import::mobaxterm::stable_id`]) takes from the file only what the file owns
//! (name, host, port, account, route) and keeps everything the user set since; a session of
//! the file the store does not hold is added; none is removed for being absent from the file.

use super::{MergeReport, ProfileStore};
use crate::profile::{ProfileId, RdpProfile, SshProfile, TelnetProfile, VncProfile};

/// The four protocols a `MobaXterm` file gives sessions of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ssh,
    Rdp,
    Telnet,
    Vnc,
}

/// The folder of a profile taken out of the store: none for a profile in no folder.
struct TakenGroup(Option<String>);

/// Whether two hosts name the same destination: compared trimmed and without case.
fn same_host(left: &str, right: &str) -> bool {
    left.trim().eq_ignore_ascii_case(right.trim())
}

/// The inputs of a sequence of post-connect steps, in order.
fn inputs(steps: &[crate::post_connect::PostConnectStep]) -> Vec<&str> {
    steps.iter().map(|step| step.input.as_str()).collect()
}

impl ProfileStore {
    /// Merges the sessions of a `MobaXterm` file into the store, as the C#
    /// `MobaXtermImportMerger`. Returns what was added, updated and left unchanged, and the
    /// sessions whose destination changed (host, port, account, protocol or route): the caller
    /// forgets the password saved for each, which was typed for another destination.
    ///
    /// A session already saved under the same identifier and protocol keeps all it holds but
    /// what the file owns: SSH name, host, port, account, gateway and SFTP flag; RDP name,
    /// host, port, account, gateway and RD Gateway; Telnet and VNC name, host and port. Its
    /// folder, key, compression, agent forwarding, modes and the rest are the user's. Its
    /// post-connect steps stay as saved, and so does their approval unless the file brings
    /// steps whose inputs differ, which are not approved. An approval is never taken from the
    /// file.
    ///
    /// A session saved under the same identifier but another protocol is replaced by the
    /// file's, in the folder it had, its favorite mark and metadata kept.
    ///
    /// No session is removed for missing from the file. Whatever remote forward approval the
    /// store held for these identifiers is forgotten, as [`Self::merge_imported`] does.
    pub fn merge_mobaxterm(
        &mut self,
        ssh: impl IntoIterator<Item = SshProfile>,
        rdp: impl IntoIterator<Item = RdpProfile>,
        telnet: impl IntoIterator<Item = TelnetProfile>,
        vnc: impl IntoIterator<Item = VncProfile>,
    ) -> (MergeReport, Vec<ProfileId>) {
        let mut report = MergeReport::default();
        let mut moved = Vec::new();
        for profile in ssh {
            self.forget_remote_forward_approval(&profile.id);
            self.forget_agent_key(&profile.id);
            self.merge_mobaxterm_ssh(profile, &mut report, &mut moved);
        }
        for profile in rdp {
            self.forget_remote_forward_approval(&profile.id);
            self.forget_agent_key(&profile.id);
            self.merge_mobaxterm_rdp(profile, &mut report, &mut moved);
        }
        for profile in telnet {
            self.forget_remote_forward_approval(&profile.id);
            self.forget_agent_key(&profile.id);
            self.merge_mobaxterm_telnet(profile, &mut report, &mut moved);
        }
        for profile in vnc {
            self.forget_remote_forward_approval(&profile.id);
            self.forget_agent_key(&profile.id);
            self.merge_mobaxterm_vnc(profile, &mut report, &mut moved);
        }
        self.forget_stale_remote_forward_approvals();
        self.forget_stale_agent_keys();
        (report, moved)
    }

    /// Takes the profile `id` out of the list of every protocol but `keep`, without what
    /// [`Self::remove`] wipes (favorite mark, metadata). The folder it was in, when it was there.
    fn take_other_protocol(&mut self, id: &ProfileId, keep: Kind) -> Option<TakenGroup> {
        let mut found = None;
        if keep != Kind::Ssh
            && let Some(at) = self.ssh.iter().position(|p| p.id == *id)
        {
            found = Some(TakenGroup(self.ssh.remove(at).group));
        }
        if keep != Kind::Rdp
            && let Some(at) = self.rdp.iter().position(|p| p.id == *id)
        {
            found = Some(TakenGroup(self.rdp.remove(at).group));
        }
        if keep != Kind::Telnet
            && let Some(at) = self.telnet.iter().position(|p| p.id == *id)
        {
            found = Some(TakenGroup(self.telnet.remove(at).group));
        }
        if keep != Kind::Vnc
            && let Some(at) = self.vnc.iter().position(|p| p.id == *id)
        {
            found = Some(TakenGroup(self.vnc.remove(at).group));
        }
        found
    }

    fn merge_mobaxterm_ssh(
        &mut self,
        mut incoming: SshProfile,
        report: &mut MergeReport,
        moved: &mut Vec<ProfileId>,
    ) {
        if let Some(stored) = self.ssh.iter_mut().find(|p| p.id == incoming.id) {
            let mut merged = stored.clone();
            merged.name.clone_from(&incoming.name);
            merged.host.clone_from(&incoming.host);
            merged.port = incoming.port;
            merged.username.clone_from(&incoming.username);
            merged.gateway.clone_from(&incoming.gateway);
            merged.sftp = incoming.sftp;
            if !incoming.post_connect.steps.is_empty()
                && inputs(&incoming.post_connect.steps) != inputs(&stored.post_connect.steps)
            {
                merged.post_connect.approved = None;
            }
            if !same_host(&stored.host, &merged.host)
                || stored.port != merged.port
                || stored.username != merged.username
                || stored.gateway != merged.gateway
                || stored.sftp != merged.sftp
            {
                moved.push(merged.id.clone());
            }
            if merged == *stored {
                report.unchanged += 1;
            } else {
                *stored = merged;
                report.updated += 1;
            }
            return;
        }
        if let Some(group) = self.take_other_protocol(&incoming.id, Kind::Ssh) {
            incoming.group = group.0;
            moved.push(incoming.id.clone());
            report.updated += 1;
        } else {
            report.added += 1;
        }
        self.ssh.push(incoming);
    }

    fn merge_mobaxterm_rdp(
        &mut self,
        mut incoming: RdpProfile,
        report: &mut MergeReport,
        moved: &mut Vec<ProfileId>,
    ) {
        if let Some(stored) = self.rdp.iter_mut().find(|p| p.id == incoming.id) {
            let mut merged = stored.clone();
            merged.name.clone_from(&incoming.name);
            merged.host.clone_from(&incoming.host);
            merged.port = incoming.port;
            merged.username.clone_from(&incoming.username);
            merged.gateway.clone_from(&incoming.gateway);
            merged
                .extras
                .rd_gateway
                .clone_from(&incoming.extras.rd_gateway);
            if !same_host(&stored.host, &merged.host)
                || stored.port != merged.port
                || stored.username != merged.username
                || stored.gateway != merged.gateway
                || stored.extras.rd_gateway() != merged.extras.rd_gateway()
            {
                moved.push(merged.id.clone());
            }
            if merged == *stored {
                report.unchanged += 1;
            } else {
                *stored = merged;
                report.updated += 1;
            }
            return;
        }
        if let Some(group) = self.take_other_protocol(&incoming.id, Kind::Rdp) {
            incoming.group = group.0;
            moved.push(incoming.id.clone());
            report.updated += 1;
        } else {
            report.added += 1;
        }
        self.rdp.push(incoming);
    }

    fn merge_mobaxterm_telnet(
        &mut self,
        mut incoming: TelnetProfile,
        report: &mut MergeReport,
        moved: &mut Vec<ProfileId>,
    ) {
        if let Some(stored) = self.telnet.iter_mut().find(|p| p.id == incoming.id) {
            let mut merged = stored.clone();
            merged.name.clone_from(&incoming.name);
            merged.host.clone_from(&incoming.host);
            merged.port = incoming.port;
            if !same_host(&stored.host, &merged.host) || stored.port != merged.port {
                moved.push(merged.id.clone());
            }
            if merged == *stored {
                report.unchanged += 1;
            } else {
                *stored = merged;
                report.updated += 1;
            }
            return;
        }
        if let Some(group) = self.take_other_protocol(&incoming.id, Kind::Telnet) {
            incoming.group = group.0;
            moved.push(incoming.id.clone());
            report.updated += 1;
        } else {
            report.added += 1;
        }
        self.telnet.push(incoming);
    }

    fn merge_mobaxterm_vnc(
        &mut self,
        mut incoming: VncProfile,
        report: &mut MergeReport,
        moved: &mut Vec<ProfileId>,
    ) {
        if let Some(stored) = self.vnc.iter_mut().find(|p| p.id == incoming.id) {
            let mut merged = stored.clone();
            merged.name.clone_from(&incoming.name);
            merged.host.clone_from(&incoming.host);
            merged.port = incoming.port;
            if !same_host(&stored.host, &merged.host) || stored.port != merged.port {
                moved.push(merged.id.clone());
            }
            if merged == *stored {
                report.unchanged += 1;
            } else {
                *stored = merged;
                report.updated += 1;
            }
            return;
        }
        if let Some(group) = self.take_other_protocol(&incoming.id, Kind::Vnc) {
            incoming.group = group.0;
            moved.push(incoming.id.clone());
            report.updated += 1;
        } else {
            report.added += 1;
        }
        self.vnc.push(incoming);
    }
}
