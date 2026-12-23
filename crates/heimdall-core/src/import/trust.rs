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

//! What an import takes away before a profile of someone else's file is kept, as the C#
//! `ImportedProfileSanitizer` (commit 75dc0ebd and the `.rdp` import after it): the switches
//! that give a remote host a reach into this computer are turned off, and a key or ICA file
//! path that names a network share or a device is cleared, so a file written elsewhere
//! chooses neither. Each profile that lost something is listed, for the import summary.
//!
//! One switch is ours, which the C# has not: a profile's own session logging writes what the
//! terminal shows, typed input included, to a file in clear, so a file written elsewhere never
//! turns it on by itself. The profile then follows the user's own setting.

use super::csharp::ImportReport;
use crate::profile::{
    CitrixProfile, LocalProfile, ProfileId, RdpDefaults, RdpProfile, SshGateway, SshProfile,
    TelnetProfile,
};

/// The NT object-manager prefix, also accepted as a device path.
const NT_OBJECT_PREFIX: &str = r"\??\";

/// A switch the import of a file written elsewhere never leaves on. Those of the C#
/// `ImportedTrustFlags` denylist let the far end reach this computer; smart cards, printers and
/// the clipboard are kept. [`TrustSwitch::SessionLogging`] is an addition of ours that the C#
/// has not: it writes what the terminal shows, typed input included, to a file in clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustSwitch {
    /// SSH agent forwarding.
    AgentForwarding,
    /// X11 forwarding.
    X11Forwarding,
    /// The profile's own recording of its sessions in clear.
    SessionLogging,
    /// Drive redirection.
    Drives,
    /// USB device redirection.
    Usb,
    /// Webcam redirection.
    Webcam,
    /// Serial port redirection.
    ComPorts,
}

/// A file path of an imported profile that can be cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathField {
    /// An SSH profile's private key.
    SshKey,
    /// An SSH profile's user certificate.
    SshCertificate,
    /// An SSH gateway's private key.
    GatewayKey,
    /// An SSH gateway's user certificate.
    GatewayCertificate,
    /// A Citrix profile's ICA file.
    IcaFile,
    /// The key a folder gives the SSH sessions made in it.
    FolderKey,
}

/// A path cleared, with the value the file gave, so a user who trusts it can enter it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClearedPath {
    /// Which path it was.
    pub field: PathField,
    /// The value as written in the file.
    pub value: String,
}

/// What the thing an import took something from is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetSubject {
    /// A profile, by the identifier the file gave it.
    Profile(ProfileId),
    /// An SSH gateway: kept in the report only when a profile is written, as its gateways are.
    Gateway,
    /// A folder's defaults: kept whole, as they are.
    Folder,
}

/// What the import took away from one profile, gateway or folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustReset {
    /// What it was taken from.
    pub subject: ResetSubject,
    /// Its name, or the folder's path.
    pub name: String,
    /// The switches that were on and are now off.
    pub switches: Vec<TrustSwitch>,
    /// The paths cleared.
    pub cleared: Vec<ClearedPath>,
}

/// Whether `path` is a UNC path (`\\server\share`, with any mix of the two separators), a
/// Win32 device path (`\\?\`, `\\.\`) or an NT object path (`\??\`), as the C#
/// `ImportedPathPolicy.IsNetworkOrDevicePath`. Purely textual, so safe on a hostile value.
#[must_use]
pub fn is_network_or_device_path(path: &str) -> bool {
    let trimmed = path.trim_start();
    let mut chars = trimmed.chars();
    let two_separators = matches!(
        (chars.next(), chars.next()),
        (Some(first), Some(second)) if is_separator(first) && is_separator(second)
    );
    two_separators || trimmed.starts_with(NT_OBJECT_PREFIX)
}

fn is_separator(c: char) -> bool {
    c == '\\' || c == '/'
}

/// Puts a session logging choice turned on back to the user's own setting, saying whether it
/// was on. One turned off is kept.
fn reset_session_logging(session_logging: &mut Option<bool>) -> bool {
    let on = *session_logging == Some(true);
    if on {
        *session_logging = None;
    }
    on
}

/// Turns off the switches of `profile` that are on, returning them.
pub fn reset_ssh(profile: &mut SshProfile) -> Vec<TrustSwitch> {
    let mut turned_off = Vec::new();
    if std::mem::take(&mut profile.forward_agent) {
        turned_off.push(TrustSwitch::AgentForwarding);
    }
    if std::mem::take(&mut profile.x11_forwarding) {
        turned_off.push(TrustSwitch::X11Forwarding);
    }
    // An SFTP profile's form neither shows nor saves this choice: reset without listing it,
    // as there is nothing the user could turn back on.
    if reset_session_logging(&mut profile.session_logging) && !profile.sftp {
        turned_off.push(TrustSwitch::SessionLogging);
    }
    turned_off
}

/// Turns off the redirections of `profile` that are on, returning them.
pub fn reset_rdp(profile: &mut RdpProfile) -> Vec<TrustSwitch> {
    let mut turned_off = Vec::new();
    if std::mem::take(&mut profile.redirect_drives) {
        turned_off.push(TrustSwitch::Drives);
    }
    if std::mem::take(&mut profile.extras.redirect_usb) {
        turned_off.push(TrustSwitch::Usb);
    }
    if std::mem::take(&mut profile.extras.redirect_webcam) {
        turned_off.push(TrustSwitch::Webcam);
    }
    if std::mem::take(&mut profile.extras.redirect_com_ports) {
        turned_off.push(TrustSwitch::ComPorts);
    }
    turned_off
}

/// Turns off, on `after`, the redirections it has on that `before` did not, each as the
/// session would have it (a profile that follows the defaults takes the defaults'): a file
/// written onto a profile that already shared a drive leaves the user's own choice alone, as
/// the C# `ImportedTrustFlags.ResetTurnedOn`. Returns what was turned off.
pub fn reset_turned_on(
    before: &RdpProfile,
    after: &mut RdpProfile,
    defaults: &RdpDefaults,
) -> Vec<TrustSwitch> {
    let before = before.clone().effective(defaults);
    let now = after.clone().effective(defaults);
    let mut turned_off = Vec::new();
    if now.redirect_drives && !before.redirect_drives {
        after.redirect_drives = false;
        turned_off.push(TrustSwitch::Drives);
    }
    if now.extras.redirect_usb && !before.extras.redirect_usb {
        after.extras.redirect_usb = false;
        turned_off.push(TrustSwitch::Usb);
    }
    if now.extras.redirect_webcam && !before.extras.redirect_webcam {
        after.extras.redirect_webcam = false;
        turned_off.push(TrustSwitch::Webcam);
    }
    if now.extras.redirect_com_ports && !before.extras.redirect_com_ports {
        after.extras.redirect_com_ports = false;
        turned_off.push(TrustSwitch::ComPorts);
    }
    turned_off
}

/// Clears `path` when it names a network share or a device, saying so in `cleared`.
fn clear_path<T: AsRef<std::ffi::OsStr>>(
    path: &mut Option<T>,
    field: PathField,
    cleared: &mut Vec<ClearedPath>,
) {
    let Some(value) = path.as_ref().map(|path| path.as_ref().to_string_lossy()) else {
        return;
    };
    if is_network_or_device_path(&value) {
        cleared.push(ClearedPath {
            field,
            value: value.into_owned(),
        });
        *path = None;
    }
}

/// Clears the key of `gateway` when it names a share or a device, saying so.
pub fn reset_gateway(gateway: &mut SshGateway) -> Option<TrustReset> {
    let mut cleared = Vec::new();
    clear_path(&mut gateway.key_path, PathField::GatewayKey, &mut cleared);
    clear_path(
        &mut gateway.certificate_path,
        PathField::GatewayCertificate,
        &mut cleared,
    );
    (!cleared.is_empty()).then(|| TrustReset {
        subject: ResetSubject::Gateway,
        name: gateway.name.clone(),
        switches: Vec::new(),
        cleared,
    })
}

/// Turns off the switches of `profile` and clears its key when it names a share or a device,
/// saying what it took.
pub fn reset_ssh_profile(profile: &mut SshProfile) -> Option<TrustReset> {
    let mut cleared = Vec::new();
    clear_path(&mut profile.key_path, PathField::SshKey, &mut cleared);
    clear_path(
        &mut profile.certificate_path,
        PathField::SshCertificate,
        &mut cleared,
    );
    let switches = reset_ssh(profile);
    (!switches.is_empty() || !cleared.is_empty()).then(|| TrustReset {
        subject: ResetSubject::Profile(profile.id.clone()),
        name: profile.name.clone(),
        switches,
        cleared,
    })
}

/// What a Telnet or local shell profile lost: its own session logging, the only switch it has.
fn reset_logging_only(
    id: &ProfileId,
    name: &str,
    session_logging: &mut Option<bool>,
) -> Option<TrustReset> {
    reset_session_logging(session_logging).then(|| TrustReset {
        subject: ResetSubject::Profile(id.clone()),
        name: name.to_owned(),
        switches: vec![TrustSwitch::SessionLogging],
        cleared: Vec::new(),
    })
}

fn reset_telnet(profile: &mut TelnetProfile) -> Option<TrustReset> {
    reset_logging_only(&profile.id, &profile.name, &mut profile.session_logging)
}

fn reset_local(profile: &mut LocalProfile) -> Option<TrustReset> {
    reset_logging_only(&profile.id, &profile.name, &mut profile.session_logging)
}

fn reset_citrix(profile: &mut CitrixProfile) -> Option<TrustReset> {
    let mut cleared = Vec::new();
    clear_path(&mut profile.ica_file, PathField::IcaFile, &mut cleared);
    (!cleared.is_empty()).then(|| TrustReset {
        subject: ResetSubject::Profile(profile.id.clone()),
        name: profile.name.clone(),
        switches: Vec::new(),
        cleared,
    })
}

fn reset_folder(
    path: &str,
    defaults: &mut crate::folder_defaults::FolderDefaults,
) -> Option<TrustReset> {
    let mut cleared = Vec::new();
    clear_path(&mut defaults.key_path, PathField::FolderKey, &mut cleared);
    (!cleared.is_empty()).then(|| TrustReset {
        subject: ResetSubject::Folder,
        name: path.to_owned(),
        switches: Vec::new(),
        cleared,
    })
}

impl ImportReport {
    /// Takes away what a file written elsewhere may not decide: the trust switches are turned
    /// off, a profile's own session logging turned on is put back to the user's own setting, a
    /// key or ICA path on a network share or a device is cleared, and each profile or gateway
    /// that lost something is listed in [`ImportReport::trust_reset`].
    pub fn reset_trust(&mut self) {
        let mut listed = Vec::new();
        listed.extend(self.profiles.iter_mut().filter_map(reset_ssh_profile));
        for profile in &mut self.rdp {
            let switches = reset_rdp(profile);
            if !switches.is_empty() {
                listed.push(TrustReset {
                    subject: ResetSubject::Profile(profile.id.clone()),
                    name: profile.name.clone(),
                    switches,
                    cleared: Vec::new(),
                });
            }
        }
        listed.extend(self.telnet.iter_mut().filter_map(reset_telnet));
        listed.extend(self.local.iter_mut().filter_map(reset_local));
        listed.extend(self.citrix.iter_mut().filter_map(reset_citrix));
        listed.extend(self.gateways.iter_mut().filter_map(reset_gateway));
        listed.extend(
            self.folder_defaults
                .iter_mut()
                .filter_map(|(path, defaults)| reset_folder(path, defaults)),
        );
        self.trust_reset.extend(listed);
    }
}

#[cfg(test)]
mod tests {
    use super::is_network_or_device_path;

    #[test]
    fn shares_and_devices_are_told_from_local_paths() {
        for path in [
            r"\\server\share\id_rsa",
            "//server/share/id_rsa",
            r"\/server\share",
            r"\\?\C:\keys\id",
            r"\\.\pipe\x",
            r"\\?\UNC\server\share",
            r"\??\C:\x",
            r"  \\server\share",
        ] {
            assert!(is_network_or_device_path(path), "{path}");
        }
        for path in [
            r"C:\Users\me\id_rsa",
            "/home/me/.ssh/id_rsa",
            r"\single",
            "",
            "   ",
            "id_rsa",
        ] {
            assert!(!is_network_or_device_path(path), "{path}");
        }
    }
}
