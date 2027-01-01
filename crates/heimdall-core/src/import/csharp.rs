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

//! Import of the profiles of the C# Heimdall.
//!
//! Reads `servers.json` and, for the group defaults, `settings.json`. Group defaults are
//! resolved exactly as `GroupDefaultsDto.Resolve` and `GroupDefaultsDto.ApplyTo` do in the
//! C# Heimdall:
//!
//! - groups are `/`-separated paths; the deepest group that sets a field wins over its
//!   ancestors, and a group that sets a field to an empty string still stops the search;
//! - a profile keeps its own gateway unless it is blank, its own user name and key path
//!   unless they are empty, and its own port unless the `sshPort` field is absent;
//! - a profile marked for a direct connection goes through no gateway, even one its group
//!   supplies, as `SshGatewayRoute.GatewayIdFor` decides.
//!
//! Secrets are never imported: the C# Heimdall encrypts them with Windows DPAPI, which only
//! that Windows account can reverse.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::SystemTime;

use serde::Deserialize;
use thiserror::Error;

use crate::folder::FolderColor;
use crate::folder_defaults::FolderDefaults;
use crate::metadata::Environment;
use crate::post_connect::{DEFAULT_STEP_DELAY_MS, OnFailure, PostConnect, PostConnectStep};
use crate::profile::{
    Aspect, AudioPlayback, CitrixProfile, ColorDepth, DEFAULT_FIXED_SIZE, DEFAULT_FTP_PORT,
    DEFAULT_RDP_PORT, DEFAULT_SSH_PORT, DEFAULT_TELNET_PORT, DEFAULT_VNC_PORT,
    DEFAULT_WINRM_HTTP_PORT, DEFAULT_WINRM_HTTPS_PORT, Forwards, FtpProfile, LocalArguments,
    LocalCommand, LocalProfile, ProfileId, RdpExtras, RdpOptions, RdpProfile, RemoteOs, Resolution,
    SUGGESTED_RDP_TUNNEL_PORT, SUGGESTED_SSH_TUNNEL_PORT, SUGGESTED_WINRM_TUNNEL_PORT, SshGateway,
    SshMode, SshProfile, TelnetProfile, ToolProfile, VncProfile, WinRmProfile, fixed_desktop,
};
use crate::proxy::{ProxySettings, ProxyType};
use crate::scheduled::{
    DEFAULT_TIME_OF_DAY, FALLBACK_INTERVAL_MINUTES, Schedule, ScheduledTask, TimeOfDay, new_task_id,
};
use crate::settings::rdp_resize_enable_delay_accepted;
use crate::tunnel_preset::{PresetMode, TunnelPreset};

mod web;

/// `connectionType` of an SSH profile.
const SSH_CONNECTION_TYPE: &str = "SSH";

/// `connectionType` of an SFTP profile: the SSH fields, opening its files.
const SFTP_CONNECTION_TYPE: &str = "SFTP";

/// `connectionType` of an RDP profile.
const RDP_CONNECTION_TYPE: &str = "RDP";

/// `connectionType` of a Telnet profile, compared without case as the C# catalog does.
const TELNET_CONNECTION_TYPE: &str = "Telnet";

/// `connectionType` of a VNC profile, compared without case as the C# catalog does.
const VNC_CONNECTION_TYPE: &str = "VNC";

/// `connectionType` of an FTP profile, compared without case as the C# catalog does.
const FTP_CONNECTION_TYPE: &str = "FTP";

/// `connectionType` of a Citrix profile, compared without case as the C# catalog does.
const CITRIX_CONNECTION_TYPE: &str = "Citrix";

/// `connectionType` of a local shell profile, compared without case as the C# trust check
/// does.
const LOCAL_CONNECTION_TYPE: &str = "LOCAL";

/// `connectionType` of a `WinRM` profile, compared without case as the C# does.
const WINRM_CONNECTION_TYPE: &str = "WINRM";

/// The C# `WinRmIdentityMode` that logs in with a stored account, by name and by value.
const WINRM_CREDENTIAL_NAME: &str = "Credential";
const WINRM_CREDENTIAL_VALUE: i64 = 1;

/// The C# `WinRmIdentityMode` that logs in as the current user, by name and by value.
const WINRM_CURRENT_USER_NAME: &str = "CurrentUser";
const WINRM_CURRENT_USER_VALUE: i64 = 0;

/// The C# `ElevationMode` that asks for no elevation, by name and by value.
const NO_ELEVATION: &str = "None";
const NO_ELEVATION_VALUE: i64 = 0;

/// The C# `ElevationMode` "Auto", by name and by value.
const AUTO_ELEVATION: &str = "Auto";
const AUTO_ELEVATION_VALUE: i64 = 1;

/// The C# `ElevationMode` "gsudo only", by name and by value.
const GSUDO_ELEVATION: &str = "Gsudo";
const GSUDO_ELEVATION_VALUE: i64 = 2;

/// The C# `ElevationMode` "External window", by name and by value.
const RUNAS_ELEVATION: &str = "Runas";
const RUNAS_ELEVATION_VALUE: i64 = 3;

/// `connectionType` the C# Heimdall assumes when the field is absent.
const DEFAULT_CONNECTION_TYPE: &str = "RDP";

/// Separator of group paths.
const GROUP_SEPARATOR: char = '/';

/// Why a profile of the C# file was not imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    /// A protocol not supported yet; carries its `connectionType`.
    NotSsh(String),
    /// Has no host.
    MissingHost,
    /// Its host is neither a host name nor an address; carries the value found.
    InvalidHost(String),
    /// Has no identifier, so a later import could not update it.
    MissingId,
    /// Its port is outside 1 to 65535; carries the value found.
    InvalidPort(i64),
    /// Its local tunnel port, the C# `localPort`, is above 65535; carries the value found.
    /// Zero or less is the automatic choice, as the C# reads it.
    InvalidLocalTunnelPort(i64),
    /// A `WinRM` profile logging in with an account it does not name.
    MissingUsername,
    /// A `WinRM` identity mode the C# Heimdall does not define.
    UnknownIdentityMode,
    /// A local shell whose program, arguments or folder cannot be run as written: a quote or
    /// a NUL in the program, a NUL anywhere, a relative program path, or a folder on another
    /// machine, which Windows would reach, and hand its credentials to, on its own.
    UnsafeLocalCommand,
    /// An outbound proxy type the C# Heimdall does not define: connecting without it would
    /// leave the host directly, so the profile is not imported.
    UnknownProxyType,
}

/// A profile that was not imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// Identifier in the C# file, possibly empty.
    pub id: String,
    /// Display name in the C# file.
    pub name: String,
    /// Why it was left out.
    pub reason: SkipReason,
    /// Its place in the file's list of servers, from 1; `None` for a gateway.
    pub position: Option<usize>,
}

/// Result of an import.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// SSH profiles ready to be merged into the store.
    pub profiles: Vec<SshProfile>,
    /// RDP profiles ready to be merged into the store.
    pub rdp: Vec<RdpProfile>,
    /// Telnet profiles ready to be merged into the store.
    pub telnet: Vec<TelnetProfile>,
    /// VNC profiles ready to be merged into the store.
    pub vnc: Vec<VncProfile>,
    /// Local shell profiles ready to be merged into the store, none approved.
    pub local: Vec<LocalProfile>,
    /// `WinRM` profiles ready to be merged into the store.
    pub winrm: Vec<WinRmProfile>,
    /// FTP profiles ready to be merged into the store.
    pub ftp: Vec<FtpProfile>,
    /// Citrix profiles ready to be merged into the store, without their Workspace cache
    /// launch line, a secret the C# import and export drop too.
    pub citrix: Vec<CitrixProfile>,
    /// Web consoles ready to be merged into the store, without their password.
    pub web: Vec<crate::profile::WebProfile>,
    /// Tool entries (`TOOL:X`) ready to be merged into the store.
    pub tools: Vec<crate::profile::ToolProfile>,
    /// SSH gateways ready to be merged into the store, each one's parent as the file names
    /// it: [`super::gateways::reconcile`] resolves it, as the C# `GatewayImportReconciler`.
    pub gateways: Vec<SshGateway>,
    /// Profiles imported without some of their settings, which Heimdall-rs does not have.
    pub dropped: Vec<DroppedSettings>,
    /// The same for the gateways, apart: a gateway keeps its name when a profile of the same
    /// name is renamed.
    pub gateway_dropped: Vec<DroppedSettings>,
    /// The sessions under the strict SSH cryptographic policy. [`Self::dropped`] says it of
    /// each too, until whoever imports has written it.
    pub strict_sessions: Vec<StrictOwner>,
    /// The same for the gateways.
    pub strict_gateways: Vec<StrictOwner>,
    /// The SSH servers `settings.json` trusts, and its gateways' fingerprints: for the
    /// migration of this computer's own C# store only, never from a file picked.
    pub host_keys: Vec<TrustedHostKey>,
    /// Profiles left out, with the reason.
    pub skipped: Vec<Skipped>,
    /// The profiles among those imported marked as favorites.
    pub favorites: Vec<ProfileId>,
    /// What the profiles imported say of their servers: an environment or an address that
    /// does not read is left out, the rest kept.
    pub metadata: Vec<(ProfileId, crate::metadata::ProfileMetadata)>,
    /// The colours `settings.json` gives folders, by path: those of its palette only.
    pub folder_colors: Vec<(String, FolderColor)>,
    /// What `settings.json` gives the sessions of each folder, by path: the gateway, the
    /// account, the key, the port and the environment, a folder setting none left out.
    /// The profiles imported have them filled in already; this keeps them for the sessions
    /// made in those folders later.
    pub folder_defaults: Vec<(String, FolderDefaults)>,
    /// The scheduled connections `settings.json` keeps, each with its identifier, none
    /// timed yet: when one runs next is computed on this computer's clock as it is carried
    /// over. For the migration of this computer's own C# store only, never from a file
    /// picked.
    pub scheduled: Vec<ScheduledTask>,
    /// The tunnel presets `settings.json` keeps, each gateway as the file names it:
    /// [`super::gateways::reconcile`] resolves it.
    pub tunnel_presets: Vec<TunnelPreset>,
    /// Presets left out: reverse tunnels, and entries that do not read.
    pub tunnel_presets_left_out: usize,
    /// What [`ImportReport::reset_trust`] took away from the profiles and gateways: the
    /// switches turned off and the paths cleared, for the import summary.
    pub trust_reset: Vec<super::trust::TrustReset>,
}

impl ImportReport {
    /// Marks every profile of the report as come from `origin`, what else it says kept.
    pub fn stamp_origin(&mut self, origin: crate::metadata::ProfileOrigin) {
        let ids: Vec<ProfileId> = self
            .profiles
            .iter()
            .map(|p| p.id.clone())
            .chain(self.rdp.iter().map(|p| p.id.clone()))
            .chain(self.telnet.iter().map(|p| p.id.clone()))
            .chain(self.vnc.iter().map(|p| p.id.clone()))
            .chain(self.ftp.iter().map(|p| p.id.clone()))
            .chain(self.citrix.iter().map(|p| p.id.clone()))
            .chain(self.local.iter().map(|p| p.id.clone()))
            .chain(self.winrm.iter().map(|p| p.id.clone()))
            .chain(self.web.iter().map(|p| p.id.clone()))
            .chain(self.tools.iter().map(|p| p.id.clone()))
            .collect();
        for id in ids {
            match self.metadata.iter_mut().find(|(found, _)| *found == id) {
                Some((_, metadata)) => metadata.origin = Some(origin),
                None => self.metadata.push((
                    id,
                    crate::metadata::ProfileMetadata {
                        origin: Some(origin),
                        ..crate::metadata::ProfileMetadata::default()
                    },
                )),
            }
        }
    }
}

/// A session or a gateway under the strict SSH cryptographic policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictOwner {
    /// Its identifier, as the report holds it now.
    pub id: ProfileId,
    /// The name its line of what is left out bears.
    pub name: String,
}

/// A setting of a C# profile that Heimdall-rs does not have: the profile is imported
/// without it, and the user is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// Opened in an external program (`PuTTY`, `mstsc`) rather than in a tab.
    ExternalClient,
    /// Through a Remote Desktop Gateway.
    RdGateway,
    /// X11 forwarding.
    X11Forwarding,
    /// RDP printer redirection.
    RdpPrinters,
    /// RDP serial port redirection.
    RdpComPorts,
    /// RDP smart card redirection.
    RdpSmartCards,
    /// RDP webcam redirection.
    RdpWebcam,
    /// RDP USB device redirection.
    RdpUsb,
    /// RDP microphone capture.
    RdpMicrophone,
    /// RDP across several monitors.
    RdpMultiMonitor,
    /// The profile's wait before following the tab's size after connecting, this many
    /// milliseconds: neither 0 nor within the C# range, so the global setting applies.
    RdpResizeDelayOutOfRange(i64),
    /// A Citrix application's launch from the Workspace cache: a secret, never carried by a
    /// file, as the C# import drops it too.
    CitrixCacheLaunch,
    /// A local shell's post-connect sequence, of this many steps that would run: the C# runs
    /// a sequence on an SSH session only, so it never ran, and a local profile keeps none.
    LocalPostConnect(usize),
    /// Post-connect steps linked to an action of the C# Command Library, this many: each is
    /// imported with its own text only, without the link, which Heimdall-rs has nowhere to
    /// resolve.
    CommandLibraryLinks(usize),
    /// A local shell's elevation mode, this one: imported as "Run as administrator", which
    /// opens the shell in a window of its own, never elevated in a tab.
    Elevation(LegacyElevation),
    /// A daily scheduled connection's time, which is no time of day: carried over at
    /// [`DEFAULT_TIME_OF_DAY`], as the C# ran it.
    ScheduledTime,
    /// A web console opened with a program of its own: the system's browser opens it.
    WebExternalProgram,
    /// The strict modern SSH cryptographic policy of a session or a gateway.
    StrictCrypto,
    /// The legacy compatible SSH cryptographic policy of a session or a gateway.
    LegacyCrypto,
    /// The startup command of a session no post-connect step can carry; its text is never
    /// said, it may be a secret.
    StartupCommand,
    /// The environment variables an SSH session set (`SetEnv`), this many; neither their names
    /// nor their values are kept, they may be secrets.
    SetEnv(usize),
}

/// The elevation a C# local shell asked for: each now runs as administrator in a window of
/// its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyElevation {
    /// "Auto": gsudo in the tab, else a separate window. Also the old `localShellElevated`.
    Auto,
    /// "gsudo only": elevated in the tab.
    Gsudo,
    /// "External window": a separate window, through the Windows elevation prompt.
    Runas,
    /// A value the C# does not define: taken as a request, never as none.
    Unknown,
}

/// A profile or a gateway imported without some of its settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedSettings {
    /// The profile's display name, or the gateway's name.
    pub name: String,
    /// What was left out, in a fixed order.
    pub settings: Vec<Dropped>,
}

/// An SSH server the C# Heimdall trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedHostKey {
    /// Host, as the C# wrote it.
    pub host: String,
    /// Port.
    pub port: u16,
    /// The key's fingerprint, `SHA256:...` as OpenSSH writes it.
    pub fingerprint: String,
    /// The key's SSH wire form in base64, when the C# kept it.
    pub key: Option<String>,
    /// Where the C# said the key came from.
    pub source: TrustedHostKeySource,
    /// When the C# first trusted the key; `None` when it did not say.
    pub first_seen: Option<SystemTime>,
    /// When the C# last saw the server present it; `None` when it did not say.
    pub last_seen: Option<SystemTime>,
}

/// Where the C# Heimdall said a trusted key came from, as its `HostKeySource`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TrustedHostKeySource {
    /// `UserConfirmed`: the user accepted it.
    UserConfirmed,
    /// `ImportedKnownHosts`: imported from a `known_hosts` file.
    ImportedKnownHosts,
    /// `Unknown`, `Factory`, or nothing said: Heimdall-rs has no factory keys, so a key the
    /// C# shipped with is one whose origin is not known here.
    #[default]
    Unknown,
}

impl TrustedHostKeySource {
    /// The source the C# wrote, by name as its `JsonStringEnumConverter` writes it, any
    /// case, or by number.
    fn from_json(value: Option<&serde_json::Value>) -> Self {
        match value {
            Some(serde_json::Value::String(name)) if name.eq_ignore_ascii_case(USER_CONFIRMED) => {
                Self::UserConfirmed
            }
            Some(serde_json::Value::String(name))
                if name.eq_ignore_ascii_case(IMPORTED_KNOWN_HOSTS) =>
            {
                Self::ImportedKnownHosts
            }
            Some(serde_json::Value::Number(number)) => match number.as_u64() {
                Some(USER_CONFIRMED_NUMBER) => Self::UserConfirmed,
                Some(IMPORTED_KNOWN_HOSTS_NUMBER) => Self::ImportedKnownHosts,
                _ => Self::Unknown,
            },
            _ => Self::Unknown,
        }
    }
}

/// The name the C# writes for a key the user accepted.
const USER_CONFIRMED: &str = "UserConfirmed";
/// The name the C# writes for a key imported from a `known_hosts` file.
const IMPORTED_KNOWN_HOSTS: &str = "ImportedKnownHosts";
/// `HostKeySource.UserConfirmed` as a number.
const USER_CONFIRMED_NUMBER: u64 = 1;
/// `HostKeySource.ImportedKnownHosts` as a number.
const IMPORTED_KNOWN_HOSTS_NUMBER: u64 = 2;

/// A moment the C# wrote as a `DateTimeOffset`; `None` for anything else, and for the
/// `MinValue` it writes for a date it does not know.
fn date_of(value: Option<&serde_json::Value>) -> Option<SystemTime> {
    value
        .and_then(serde_json::Value::as_str)
        .and_then(crate::utc::parse_iso)
}

/// Why the C# files could not be read at all.
#[derive(Debug, Error)]
pub enum ImportError {
    /// `servers.json` is not valid for the expected shape.
    #[error("servers file: {0}")]
    Servers(#[source] serde_json::Error),
    /// `settings.json` is not valid for the expected shape.
    #[error("settings file: {0}")]
    Settings(#[source] serde_json::Error),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyServers {
    /// Each entry as the file has it: a `null` is kept as one, so that a server's place in
    /// the list, said when it is skipped, is its place in the file.
    #[serde(default, deserialize_with = "entries")]
    servers: Vec<Option<LegacyServer>>,
    /// The SSH gateways of an exported document (schema 2); the app's own file keeps them
    /// in `settings.json`.
    #[serde(default, deserialize_with = "present_entries")]
    gateways: Vec<LegacyGateway>,
}

/// The servers of the file that are not `null`, each with its place in the list: a `null`
/// entry is nothing to import, and not an error of the whole file.
fn present_servers(
    servers: Vec<Option<LegacyServer>>,
) -> impl Iterator<Item = (usize, LegacyServer)> {
    servers
        .into_iter()
        .enumerate()
        .filter_map(|(index, server)| server.map(|server| (index, server)))
}

/// The entries of a list of the file, a `null` one left as `None` and a `null` list empty:
/// as the C#, one empty entry never fails the whole file.
fn entries<'de, D, T>(deserializer: D) -> Result<Vec<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<Option<T>>>::deserialize(deserializer)?.unwrap_or_default())
}

/// The entries of a list of the file that are not `null`.
fn present_entries<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(entries(deserializer)?.into_iter().flatten().collect())
}

/// `servers.json` as the C# writes it: an object, or a bare array of servers in the first
/// export format (schema 1).
fn read_servers(text: &str) -> Result<LegacyServers, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(text)?;
    if value.is_array() {
        Ok(LegacyServers {
            servers: serde_json::from_value::<Vec<Option<LegacyServer>>>(value)?,
            gateways: Vec::new(),
        })
    } else {
        serde_json::from_value(value)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors the flags of the C# server JSON, one field per key"
)]
struct LegacyServer {
    #[serde(default)]
    id: String,
    /// Marked as a favorite in the C# tree.
    #[serde(default)]
    is_favorite: bool,
    /// The Metadata section: its environment by name, its tags, its MAC address.
    environment: Option<String>,
    tags: Option<String>,
    mac_address: Option<String>,
    /// Where it came from: the C# `ProfileOrigin`, a number or a name.
    origin: Option<serde_json::Value>,
    /// Its place among its folder's profiles; 0, the C# default, sorts by name.
    #[serde(default)]
    sort_order: i64,
    /// Its tunnels panel left open or closed; absent follows the setting.
    tunnels_panel_expanded: Option<bool>,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    remote_server: String,
    #[serde(default = "default_connection_type")]
    connection_type: String,
    group: Option<String>,
    ssh_gateway_id: Option<String>,
    ssh_username: Option<String>,
    ssh_port: Option<i64>,
    ssh_key_path: Option<String>,
    ssh_certificate_path: Option<String>,
    /// A name or a number, as the C# converter accepts both; absent is no proxy.
    ssh_proxy_type: Option<serde_json::Value>,
    ssh_proxy_host: Option<String>,
    ssh_proxy_port: Option<i64>,
    ssh_proxy_username: Option<String>,
    /// Encrypted by the C# Heimdall: never read, the password is typed again.
    #[serde(rename = "sshProxyPasswordEncrypted")]
    _ssh_proxy_password: Option<String>,
    remote_port: Option<i64>,
    rdp_username: Option<String>,
    rdp_domain: Option<String>,
    rdp_gateway: Option<String>,
    #[serde(default)]
    use_direct_connection: bool,
    /// Absent means the C# default: Network Level Authentication required.
    rdp_nla: Option<bool>,
    /// Absent means the C# default: the clipboard is shared.
    rdp_redirect_clipboard: Option<bool>,
    /// Absent means the C# default: no drive is shared.
    #[serde(default)]
    rdp_redirect_drives: bool,
    /// Absent means the C# default: the RDP choices of `settings.json` apply, not the
    /// profile's own.
    rdp_use_global_defaults: Option<bool>,
    /// Absent means the C# default, 32 bits.
    rdp_color_depth: Option<i64>,
    /// 0 not played (the C# default), 1 played here, 2 played on the server.
    #[serde(default)]
    rdp_audio_mode: i64,
    #[serde(default)]
    rdp_admin_mode: bool,
    /// `FitWindow`, `Fixed`, `SmartSizing`, `Multimon` or `Auto`; absent, derived as
    /// `RdpResolutionProfileMigration` does.
    rdp_resolution_mode: Option<String>,
    #[serde(rename = "rdpFixedResolutionWidth")]
    rdp_fixed_width: Option<i64>,
    #[serde(rename = "rdpFixedResolutionHeight")]
    rdp_fixed_height: Option<i64>,
    /// Older name of the fixed width, read when the current one is absent.
    rdp_default_resolution_width: Option<i64>,
    /// Older name of the fixed height.
    rdp_default_resolution_height: Option<i64>,
    /// Absent means the C# default: a fixed desktop is scaled into the pane.
    rdp_initial_smart_sizing: Option<bool>,
    /// Absent means the C# default: the desktop follows the pane.
    rdp_dynamic_resolution: Option<bool>,
    /// `Embedded` (the C# default) or `External`.
    ssh_mode: Option<String>,
    #[serde(default)]
    ssh_x11_forwarding: bool,
    /// The C# `SshCryptoPolicy`, a name or a number; absent or null follows the global one.
    /// Read only to say it is left out, as the two below: kept as written, so that a value of
    /// another shape never refuses the file.
    ssh_crypto_policy: Option<serde_json::Value>,
    ssh_startup_command: Option<serde_json::Value>,
    ssh_environment_variables: Option<serde_json::Value>,
    /// The C# `RemoteOs`: a name (`Auto`, `Windows`, `Linux`) or its number; absent is `Auto`.
    remote_os: Option<serde_json::Value>,
    /// `Embedded` (the C# default) or `External`.
    rdp_mode: Option<String>,
    #[serde(default)]
    rdp_redirect_printers: bool,
    #[serde(default)]
    rdp_redirect_com_ports: bool,
    #[serde(default)]
    rdp_redirect_smart_cards: bool,
    #[serde(default)]
    rdp_redirect_webcam: bool,
    #[serde(default)]
    rdp_redirect_usb: bool,
    #[serde(default)]
    rdp_audio_capture: bool,
    #[serde(default)]
    rdp_multi_monitor: bool,
    #[serde(default)]
    rdp_selected_monitor_indices: Vec<i64>,
    #[serde(default)]
    rdp_strict_server_authentication: bool,
    #[serde(default)]
    rdp_disable_udp: bool,
    /// Absent means the C# default: on.
    rdp_bitmap_caching: Option<bool>,
    /// Absent means the C# default: on.
    rdp_compression: Option<bool>,
    #[serde(default)]
    rdp_hardware_acceleration: bool,
    #[serde(default)]
    rdp_full_screen: bool,
    /// `Stretch` (the C# default), `Preserve`, `Auto`, `Dynamic`, `16:9`, `4:3` or `21:9`.
    rdp_aspect_ratio: Option<String>,
    /// Milliseconds the C# embedded session holds its size after connecting; absent takes
    /// the global setting.
    rdp_resize_enable_delay_ms: Option<i64>,
    #[serde(default)]
    rdp_anti_idle: bool,
    /// Absent means the C# default: on.
    rdp_auto_reconnect: Option<bool>,
    /// The C# `int`; kept whole, as the C# passes it to the control.
    #[serde(default)]
    rdp_performance_flags: i64,
    /// Zero or less means the default port, as `TelnetHandler` reads it.
    telnet_port: Option<i64>,
    /// Zero or less means the default port, as `VncHandler` reads it.
    vnc_port: Option<i64>,
    /// Encrypted by the C# Heimdall; only whether it is set is read.
    vnc_password: Option<String>,
    #[serde(default)]
    vnc_view_only: bool,
    /// Heimdall-rs's own key, written by its export: the C# derives it from the stored
    /// password, which no export carries.
    vnc_allow_no_password: Option<bool>,
    /// Heimdall-rs's own key, written by its export: the user name of `VeNCrypt` Plain.
    vnc_username: Option<String>,
    /// Heimdall-rs's own key, written by its export: TLS required.
    #[serde(default)]
    vnc_require_tls: bool,
    /// The entry in the external password manager, for the provider's `{Title}`.
    vault_entry_name: Option<String>,
    /// "Session logging": absent or null inherits the settings', else on or off.
    session_logging_override: Option<bool>,
    /// "Forward SSH agent"; absent is off.
    #[serde(default)]
    ssh_agent_forwarding: bool,
    /// "Enable compression"; absent is off.
    #[serde(default)]
    ssh_compression: bool,
    /// Zero or less means the default port.
    ftp_port: Option<i64>,
    ftp_username: Option<String>,
    /// Absent means the C# default: passive.
    ftp_passive_mode: Option<bool>,
    /// "Enable SSL/TLS (FTPS)"; absent is off.
    #[serde(default)]
    ftp_use_ssl: bool,
    citrix_store_front_url: Option<String>,
    citrix_app_name: Option<String>,
    citrix_ica_file_path: Option<String>,
    /// The resource identifier the Workspace cache gave it, which a re-import matches by.
    citrix_id: Option<String>,
    /// Absent is the C# default: on.
    citrix_seamless_mode: Option<bool>,
    /// Absent is the C# default: on.
    citrix_use_sso: Option<bool>,
    /// Read only to say it is left out: a secret, never kept from a file.
    citrix_launch_command_line: Option<String>,
    /// The SOCKS5 proxy's local port; 0 opens none.
    socks_proxy_port: Option<i64>,
    /// The local forwards (`-L`) of an SSH profile, as written; a null entry is dropped. A rule
    /// that does not parse is kept, as the C# keeps it and skips it only when a session opens it.
    ssh_local_forwards: Option<Vec<Option<String>>>,
    /// The port of this computer a program is pointed at through the gateway; zero or
    /// less, or the suggested port of the profile's type, lets the system choose.
    local_port: Option<i64>,
    /// The post-connect sequence; a null entry is dropped, as the C# migration does.
    #[serde(default)]
    post_connect_steps: Vec<Option<LegacyStep>>,
    /// The sequence before steps: one command per line.
    post_connect_command: Option<String>,
    /// The gateway's port of the remote forward; 0 opens none.
    remote_bind_port: Option<i64>,
    /// The local port of the remote forward; 0 is the same port.
    remote_local_port: Option<i64>,
    local_shell_executable: Option<String>,
    local_shell_arguments: Option<String>,
    local_shell_working_directory: Option<String>,
    /// Before `elevationMode`: `true` meant elevated.
    #[serde(default)]
    local_shell_elevated: bool,
    /// A name or a number: the C# does not tie the enum to its names.
    elevation_mode: Option<serde_json::Value>,
    /// Absent or zero or less is the default port of the transport.
    win_rm_port: Option<i64>,
    win_rm_username: Option<String>,
    #[serde(default)]
    win_rm_use_ssl: bool,
    #[serde(default)]
    win_rm_skip_certificate_check: bool,
    /// A name or a number, as the C# converter accepts both.
    win_rm_identity_mode: Option<serde_json::Value>,
    /// A web console's fields.
    #[serde(flatten)]
    web: web::LegacyWeb,
}

fn default_connection_type() -> String {
    DEFAULT_CONNECTION_TYPE.to_owned()
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacySettings {
    #[serde(default)]
    group_defaults: HashMap<String, LegacyGroupDefaults>,
    #[serde(default, deserialize_with = "present_entries")]
    ssh_gateways: Vec<LegacyGateway>,
    /// `host:port` or `[ipv6]:port` to the fingerprint and, when kept, the key.
    #[serde(default, rename = "trustedHostKeysV2")]
    trusted_host_keys_v2: HashMap<String, LegacyHostKey>,
    /// The first store, fingerprints alone, still written beside the second.
    #[serde(default)]
    trusted_host_keys: HashMap<String, String>,
    #[serde(flatten)]
    rdp_defaults: LegacyRdpDefaults,
    /// The suggested local tunnel port of an RDP profile, the C# `DefaultRdpTunnelPort`.
    default_rdp_tunnel_port: Option<i64>,
    /// The suggested local tunnel port of an SSH profile, the C# `DefaultSshTunnelPort`.
    default_ssh_tunnel_port: Option<i64>,
    /// The scheduled connections, the C# `ScheduledTasks`: read one by one, so an entry that
    /// does not read is left out without the rest of the file.
    #[serde(default)]
    scheduled_tasks: Option<serde_json::Value>,
    /// The saved tunnels, the C# `SavedTunnelPresets`, read one by one.
    #[serde(default)]
    saved_tunnel_presets: Option<serde_json::Value>,
}

/// A saved tunnel as the C# `SavedTunnelPresetDto` writes it.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct LegacyTunnelPreset {
    id: String,
    name: String,
    gateway_id: String,
    mode: String,
    local_port: i64,
    remote_host: String,
    remote_port: i64,
    auto_reconnect: bool,
}

/// The C# names of the two modes imported.
const PRESET_MODE_LOCAL: &str = "Local";
const PRESET_MODE_SOCKS: &str = "DynamicSocks5";

/// The presets of `saved`, the C# `SavedTunnelPresets`, into `report`, those left out
/// counted.
fn read_tunnel_presets(saved: Option<&serde_json::Value>, report: &mut ImportReport) {
    if let Some(serde_json::Value::Array(entries)) = saved {
        report.tunnel_presets = entries.iter().filter_map(tunnel_preset).collect();
        report.tunnel_presets_left_out = entries.len() - report.tunnel_presets.len();
    }
}

/// `entry` as a preset; `None` for a reverse tunnel and for one that does not read.
fn tunnel_preset(entry: &serde_json::Value) -> Option<TunnelPreset> {
    let legacy = LegacyTunnelPreset::deserialize(entry).ok()?;
    let port = |value: i64| u16::try_from(value).ok().filter(|port| *port != 0);
    let (mode, remote_host, remote_port) = if legacy.mode.eq_ignore_ascii_case(PRESET_MODE_SOCKS) {
        (PresetMode::Socks, String::new(), 0)
    } else if legacy.mode.is_empty() || legacy.mode.eq_ignore_ascii_case(PRESET_MODE_LOCAL) {
        let host = legacy.remote_host.trim();
        if host.is_empty() {
            return None;
        }
        (
            PresetMode::Local,
            host.to_owned(),
            port(legacy.remote_port)?,
        )
    } else {
        return None;
    };
    if legacy.id.trim().is_empty() || legacy.gateway_id.trim().is_empty() {
        return None;
    }
    Some(TunnelPreset {
        id: ProfileId::new(legacy.id),
        name: legacy.name.trim().to_owned(),
        gateway: ProfileId::new(legacy.gateway_id),
        mode,
        local_port: port(legacy.local_port)?,
        remote_host,
        remote_port,
        auto_reconnect: legacy.auto_reconnect,
    })
}

/// A scheduled connection as the C# `ScheduledTaskDto` writes it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyScheduledTask {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    connection_type: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    /// The display text, "Daily 08:00" or "Every 30 min": what an older file says of the
    /// schedule when it has no type, time or interval.
    #[serde(default)]
    schedule: Option<String>,
    #[serde(default)]
    schedule_type: Option<String>,
    #[serde(default)]
    time_of_day: Option<String>,
    #[serde(default)]
    interval_minutes: Option<i64>,
    #[serde(default)]
    last_run: Option<String>,
}

/// The C# `ScheduleType` of a task run every so many minutes, compared without case.
const INTERVAL_SCHEDULE_TYPE: &str = "Interval";

/// The C# display text of a daily schedule before its time.
const DAILY_SCHEDULE_PREFIX: &str = "Daily ";

/// The C# display text of an interval schedule, around its minutes.
const INTERVAL_SCHEDULE_PREFIX: &str = "Every ";
const INTERVAL_SCHEDULE_SUFFIX: &str = " min";

/// The C# `ConnectionType` of a task that does not say.
const DEFAULT_TASK_CONNECTION_TYPE: &str = "SSH";

/// The scheduled connections of `settings`, each with its identifier, or a new one when it
/// has none; an entry that does not read is left out. A daily time that is no time of day
/// is carried over at [`DEFAULT_TIME_OF_DAY`] and said in `dropped`.
fn scheduled_tasks(
    settings: &LegacySettings,
    dropped: &mut Vec<DroppedSettings>,
) -> Vec<ScheduledTask> {
    let Some(serde_json::Value::Array(entries)) = &settings.scheduled_tasks else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| serde_json::from_value::<LegacyScheduledTask>(entry.clone()).ok())
        .filter_map(|legacy| {
            let id = match legacy.id.clone().filter(|id| !id.trim().is_empty()) {
                Some(id) => id,
                None => new_task_id().ok()?,
            };
            let (schedule, time_read) = schedule_of(&legacy);
            let server_name = legacy.server_name.unwrap_or_default();
            if !time_read {
                dropped.push(DroppedSettings {
                    name: server_name.clone(),
                    settings: vec![Dropped::ScheduledTime],
                });
            }
            Some(ScheduledTask {
                id,
                server_id: legacy
                    .server_id
                    .filter(|id| !id.is_empty())
                    .map(ProfileId::new),
                server_name,
                connection_type: legacy
                    .connection_type
                    .filter(|kind| !kind.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_TASK_CONNECTION_TYPE.to_owned()),
                enabled: legacy.enabled.unwrap_or(true),
                schedule,
                last_run: legacy
                    .last_run
                    .as_deref()
                    .and_then(crate::utc::parse_iso)
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .and_then(|since| i64::try_from(since.as_secs()).ok()),
                next_run: None,
                last_outcome: None,
                failures: 0,
            })
        })
        .collect()
}

/// The schedule of `legacy`, as the C# `ComputeNextRun` reads it, and whether a daily time
/// was read: a type other than `Interval` is daily; an interval below one minute is
/// [`FALLBACK_INTERVAL_MINUTES`]. A file without a type, time or interval is read from its
/// display text.
fn schedule_of(legacy: &LegacyScheduledTask) -> (Schedule, bool) {
    let text = legacy
        .schedule
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    let shown_minutes = text
        .strip_prefix(INTERVAL_SCHEDULE_PREFIX)
        .and_then(|rest| rest.strip_suffix(INTERVAL_SCHEDULE_SUFFIX))
        .and_then(|minutes| minutes.trim().parse::<i64>().ok());
    let interval = match &legacy.schedule_type {
        Some(kind) => kind.trim().eq_ignore_ascii_case(INTERVAL_SCHEDULE_TYPE),
        None => shown_minutes.is_some(),
    };
    if interval {
        let minutes = legacy
            .interval_minutes
            .filter(|minutes| *minutes > 0)
            .or(shown_minutes)
            .and_then(|minutes| u32::try_from(minutes).ok())
            .filter(|minutes| *minutes > 0)
            .unwrap_or(FALLBACK_INTERVAL_MINUTES);
        return (Schedule::Interval { minutes }, true);
    }
    let written = legacy
        .time_of_day
        .as_deref()
        .or_else(|| text.strip_prefix(DAILY_SCHEDULE_PREFIX));
    match written.and_then(TimeOfDay::parse) {
        Some(time) => (Schedule::Daily { time: time.text() }, true),
        None => (
            Schedule::Daily {
                time: DEFAULT_TIME_OF_DAY.to_owned(),
            },
            false,
        ),
    }
}

/// The local tunnel port each type of profile is suggested, as the C#
/// `GetSuggestedTunnelPort` reads it: a profile on it lets the system choose.
#[derive(Debug, Clone, Copy)]
struct SuggestedTunnelPorts {
    rdp: u16,
    ssh: u16,
    winrm: u16,
}

impl SuggestedTunnelPorts {
    /// The ports `settings` gives, each one it does not, or gives out of range, the C#
    /// default, as the C# `SettingRange` brings it back.
    fn of(settings: &LegacySettings) -> Self {
        let port = |value: Option<i64>, default: u16| {
            value
                .and_then(|value| u16::try_from(value).ok())
                .filter(|port| *port != 0)
                .unwrap_or(default)
        };
        Self {
            rdp: port(settings.default_rdp_tunnel_port, SUGGESTED_RDP_TUNNEL_PORT),
            ssh: port(settings.default_ssh_tunnel_port, SUGGESTED_SSH_TUNNEL_PORT),
            // A constant in the C# too, `DefaultPorts.WinRmTunnel`.
            winrm: SUGGESTED_WINRM_TUNNEL_PORT,
        }
    }
}

/// The local tunnel port of `server`, whose type is suggested `suggested`: `None`, the
/// automatic choice, for zero or less or the suggested port, as the C#
/// `ShouldUseOsAssignedLocalPort` reads them.
///
/// # Errors
///
/// [`SkipReason::InvalidLocalTunnelPort`] above 65535, as the C# `ImportedProfileValidator`
/// refuses it.
fn local_tunnel_port_of(server: &LegacyServer, suggested: u16) -> Result<Option<u16>, SkipReason> {
    match server.local_port {
        None => Ok(None),
        Some(value) if value <= 0 => Ok(None),
        Some(value) => {
            let port =
                u16::try_from(value).map_err(|_| SkipReason::InvalidLocalTunnelPort(value))?;
            Ok(Some(port).filter(|port| *port != suggested))
        }
    }
}

/// The RDP choices of `settings.json`, which a profile on the global defaults takes, as
/// `RdpProfileResolver` does. Absent keys are the C# `AppSettings` defaults.
#[derive(Debug, Default, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the shape of the C# settings, one switch per redirection"
)]
struct LegacyRdpDefaults {
    #[serde(rename = "rdpDefaultRedirectClipboard")]
    clipboard: Option<bool>,
    #[serde(default, rename = "rdpDefaultRedirectDrives")]
    drives: bool,
    #[serde(rename = "rdpDefaultNla")]
    nla: Option<bool>,
    #[serde(rename = "rdpDefaultColorDepth")]
    color_depth: Option<i64>,
    #[serde(default, rename = "rdpDefaultAudioMode")]
    audio_mode: i64,
    #[serde(rename = "rdpDefaultMode")]
    mode: Option<String>,
    #[serde(default, rename = "rdpDefaultRedirectPrinters")]
    printers: bool,
    #[serde(default, rename = "rdpDefaultRedirectComPorts")]
    com_ports: bool,
    #[serde(default, rename = "rdpDefaultRedirectSmartCards")]
    smart_cards: bool,
    #[serde(default, rename = "rdpDefaultRedirectWebcam")]
    webcam: bool,
    #[serde(default, rename = "rdpDefaultRedirectUsb")]
    usb: bool,
    #[serde(default, rename = "rdpDefaultAudioCapture")]
    audio_capture: bool,
    #[serde(default, rename = "rdpDefaultMultiMonitor")]
    multi_monitor: bool,
    #[serde(rename = "rdpDefaultAutoReconnect")]
    auto_reconnect: Option<bool>,
}

/// What an RDP profile is given, from its own choices or from the global defaults.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per C# choice, each resolved on its own"
)]
struct RdpChoices {
    clipboard: bool,
    drives: bool,
    nla: bool,
    color_depth: Option<i64>,
    audio_mode: i64,
    auto_reconnect: bool,
    /// Opened in the Windows client.
    external: bool,
    printers: bool,
    com_ports: bool,
    smart_cards: bool,
    webcam: bool,
    usb: bool,
    microphone: bool,
    multi_monitor: bool,
}

impl RdpChoices {
    /// As `RdpProfileResolver`: the global defaults unless the profile turned them off.
    fn of(server: &LegacyServer, defaults: &LegacyRdpDefaults) -> Self {
        if server.rdp_use_global_defaults.unwrap_or(true) {
            Self {
                clipboard: defaults.clipboard.unwrap_or(true),
                drives: defaults.drives,
                nla: defaults.nla.unwrap_or(true),
                color_depth: defaults.color_depth,
                audio_mode: defaults.audio_mode,
                auto_reconnect: defaults.auto_reconnect.unwrap_or(true),
                external: is_external(defaults.mode.as_deref()),
                printers: defaults.printers,
                com_ports: defaults.com_ports,
                smart_cards: defaults.smart_cards,
                webcam: defaults.webcam,
                usb: defaults.usb,
                microphone: defaults.audio_capture,
                multi_monitor: defaults.multi_monitor,
            }
        } else {
            Self {
                clipboard: server.rdp_redirect_clipboard.unwrap_or(true),
                drives: server.rdp_redirect_drives,
                nla: server.rdp_nla.unwrap_or(true),
                color_depth: server.rdp_color_depth,
                audio_mode: server.rdp_audio_mode,
                auto_reconnect: server.rdp_auto_reconnect.unwrap_or(true),
                external: is_external(server.rdp_mode.as_deref()),
                printers: server.rdp_redirect_printers,
                com_ports: server.rdp_redirect_com_ports,
                smart_cards: server.rdp_redirect_smart_cards,
                webcam: server.rdp_redirect_webcam,
                usb: server.rdp_redirect_usb,
                microphone: server.rdp_audio_capture,
                multi_monitor: server.rdp_multi_monitor,
            }
        }
    }

    /// What the choices and `server` turn on that the built-in client does not do yet,
    /// kept in the profile.
    fn extras(&self, server: &LegacyServer) -> RdpExtras {
        RdpExtras {
            external: self.external,
            rd_gateway: server
                .rdp_gateway
                .as_deref()
                .map(str::trim)
                .filter(|host| !host.is_empty())
                .map(str::to_owned),
            redirect_printers: self.printers,
            redirect_com_ports: self.com_ports,
            redirect_smart_cards: self.smart_cards,
            redirect_webcam: self.webcam,
            redirect_usb: self.usb,
            microphone: self.microphone,
            multi_monitor: self.multi_monitor,
            monitors: server
                .rdp_selected_monitor_indices
                .iter()
                .filter_map(|index| u32::try_from(*index).ok())
                .collect(),
            strict_server_authentication: server.rdp_strict_server_authentication,
            disable_udp: server.rdp_disable_udp,
            bitmap_caching: server.rdp_bitmap_caching.unwrap_or(true),
            compression: server.rdp_compression.unwrap_or(true),
            hardware_acceleration: server.rdp_hardware_acceleration,
            full_screen: server.rdp_full_screen,
        }
    }

    /// What the choices and `server` turn on that the built-in client does not do yet, in
    /// a fixed order, for the import's summary.
    fn dropped(&self, server: &LegacyServer) -> Vec<Dropped> {
        turned_on(&[
            (self.external, Dropped::ExternalClient),
            (
                non_empty(server.rdp_gateway.as_ref()).is_some(),
                Dropped::RdGateway,
            ),
            (self.printers, Dropped::RdpPrinters),
            (self.com_ports, Dropped::RdpComPorts),
            (self.smart_cards, Dropped::RdpSmartCards),
            (self.webcam, Dropped::RdpWebcam),
            (self.usb, Dropped::RdpUsb),
            (self.microphone, Dropped::RdpMicrophone),
            (self.multi_monitor, Dropped::RdpMultiMonitor),
        ])
        .into_iter()
        .chain(
            server
                .rdp_resize_enable_delay_ms
                .filter(|ms| resize_delay_of(*ms).is_none())
                .map(Dropped::RdpResizeDelayOutOfRange),
        )
        .collect()
    }

    /// The C# audio mode: not played, played here, or played on the server.
    fn audio(&self) -> AudioPlayback {
        audio_playback(self.audio_mode)
    }
}

/// The C# audio mode `mode`: played here, played on the server, else not played.
pub(super) fn audio_playback(mode: i64) -> AudioPlayback {
    match mode {
        CSHARP_AUDIO_LOCAL => AudioPlayback::Local,
        CSHARP_AUDIO_ON_SERVER => AudioPlayback::OnServer,
        _ => AudioPlayback::Off,
    }
}

/// What an imported profile turned on that Heimdall-rs does not have.
fn dropped_settings(server: &LegacyServer, defaults: &LegacyRdpDefaults) -> Vec<Dropped> {
    let kind = server.connection_type.as_str();
    if kind == RDP_CONNECTION_TYPE {
        RdpChoices::of(server, defaults).dropped(server)
    } else if kind.eq_ignore_ascii_case(LOCAL_CONNECTION_TYPE) {
        let elevation = legacy_elevation(server).map(Dropped::Elevation);
        let steps = Some(dead_local_steps(server))
            .filter(|steps| *steps > 0)
            .map(Dropped::LocalPostConnect);
        elevation.into_iter().chain(steps).collect()
    } else if [
        WINRM_CONNECTION_TYPE,
        TELNET_CONNECTION_TYPE,
        VNC_CONNECTION_TYPE,
        FTP_CONNECTION_TYPE,
    ]
    .iter()
    .any(|other| kind.eq_ignore_ascii_case(other))
    {
        Vec::new()
    } else if ToolProfile::is_tool_type(kind) {
        // A tool entry keeps every key it has.
        Vec::new()
    } else if web::is_web(kind) {
        web::dropped(server)
    } else if kind.eq_ignore_ascii_case(CITRIX_CONNECTION_TYPE) {
        turned_on(&[(
            server
                .citrix_launch_command_line
                .as_deref()
                .is_some_and(|line| !line.trim().is_empty()),
            Dropped::CitrixCacheLaunch,
        )])
    } else {
        // A shell forwards X11, in a tab or in PuTTY, as the C# one; an SFTP profile opens
        // its files in a tab, where neither PuTTY nor X11 is.
        let shell = kind == SSH_CONNECTION_TYPE;
        let external = is_external(server.ssh_mode.as_deref());
        let mut dropped = turned_on(&[
            (external && !shell, Dropped::ExternalClient),
            (server.ssh_x11_forwarding && !shell, Dropped::X11Forwarding),
        ]);
        match library_links(server) {
            0 => {}
            links => dropped.push(Dropped::CommandLibraryLinks(links)),
        }
        dropped.extend(crypto_loss(server.ssh_crypto_policy.as_ref()));
        // A command and variables are a shell's: on an SFTP session they are inert leftovers.
        if shell {
            // Said only when no step carries it.
            if server.ssh_startup_command.as_ref().is_some_and(is_written)
                && carried_startup_command(server).is_none()
            {
                dropped.push(Dropped::StartupCommand);
            }
            let variables = server
                .ssh_environment_variables
                .as_ref()
                .and_then(serde_json::Value::as_array)
                .map_or(0, |entries| {
                    entries.iter().filter(|entry| is_written(entry)).count()
                });
            if variables > 0 {
                dropped.push(Dropped::SetEnv(variables));
            }
        }
        dropped
    }
}

/// The post-connect steps of `server` linked to the C# Command Library, on or off: each
/// loses its link in the import, as [`post_connect_of`] keeps only its own text.
fn library_links(server: &LegacyServer) -> usize {
    server
        .post_connect_steps
        .iter()
        .flatten()
        .filter(|step| !is_blank(step.command_library_id.as_deref()))
        .count()
}

/// What `server` says of itself besides how to reach it: an environment or an address that
/// does not read is left out, the rest kept.
fn metadata_of(server: &LegacyServer) -> crate::metadata::ProfileMetadata {
    crate::metadata::ProfileMetadata {
        environment: server
            .environment
            .as_deref()
            .and_then(crate::metadata::Environment::named),
        tags: server.tags.as_deref().unwrap_or_default().trim().to_owned(),
        mac_address: server
            .mac_address
            .as_deref()
            .and_then(|typed| typed.parse().ok()),
        origin: server
            .origin
            .as_ref()
            .and_then(crate::metadata::ProfileOrigin::csharp),
        // 0, the C# default, is no place of its own: sorted by name.
        sort_order: (server.sort_order != 0)
            .then(|| i32::try_from(server.sort_order).ok())
            .flatten(),
        tunnels_expanded: server.tunnels_panel_expanded,
    }
}

/// The settings whose flag is set, in the order given.
fn turned_on(flags: &[(bool, Dropped)]) -> Vec<Dropped> {
    flags
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, dropped)| *dropped)
        .collect()
}

/// Whether a C# mode opens the session in an external program.
fn is_external(mode: Option<&str>) -> bool {
    mode.is_some_and(|mode| mode.trim().eq_ignore_ascii_case(EXTERNAL_MODE))
}

/// The C# mode that opens a session in `PuTTY` or `mstsc`.
const EXTERNAL_MODE: &str = "External";

/// The C# audio mode "Local playback".
const CSHARP_AUDIO_LOCAL: i64 = 1;
/// The C# audio mode "Remote playback".
const CSHARP_AUDIO_ON_SERVER: i64 = 2;

/// A C# profile's wait after connecting, in milliseconds, when the range takes it: 0, or
/// within the C# range. Out of it, `None`: left out with a note rather than brought within
/// the range, which would make it a wait the user never chose.
fn resize_delay_of(ms: i64) -> Option<u32> {
    u32::try_from(ms)
        .ok()
        .filter(|ms| rdp_resize_enable_delay_accepted(*ms))
}

/// How the C# embedded session sizes the desktop of `server`: its resolution settings are
/// always the profile's own, never global defaults.
fn resolution_of(server: &LegacyServer) -> (Resolution, (u16, u16)) {
    let width = server
        .rdp_fixed_width
        .or(server.rdp_default_resolution_width)
        .unwrap_or(0);
    let height = server
        .rdp_fixed_height
        .or(server.rdp_default_resolution_height)
        .unwrap_or(0);
    let sized = width > 0 && height > 0;
    let mode = match server.rdp_resolution_mode.as_deref() {
        Some(mode) if mode.eq_ignore_ascii_case("Fixed") => Resolution::Fixed,
        Some(mode) if mode.eq_ignore_ascii_case("SmartSizing") => Resolution::SmartSizing,
        Some(mode) if mode.eq_ignore_ascii_case("Multimon") => Resolution::MultiMonitor,
        Some(mode) if mode.eq_ignore_ascii_case("Auto") => Resolution::Auto,
        None if sized => Resolution::Fixed,
        Some(_) | None => Resolution::FitWindow,
    };
    if !sized {
        // A fixed mode without its size follows the pane in the C# Heimdall.
        let mode = if mode == Resolution::Fixed {
            Resolution::FitWindow
        } else {
            mode
        };
        return (mode, DEFAULT_FIXED_SIZE);
    }
    let side = |value: i64| u16::try_from(value).unwrap_or(u16::MAX);
    (mode, fixed_desktop(side(width), side(height)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyHostKey {
    #[serde(default)]
    fingerprint: String,
    public_key_base64: Option<String>,
    /// Kept as written: a value of another shape reads as unknown, never refuses the file.
    first_seen: Option<serde_json::Value>,
    last_seen: Option<serde_json::Value>,
    source: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyGateway {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    host: String,
    /// Absent is the SSH default, as `SshGatewayDto` initialises it.
    port: Option<i64>,
    user: Option<String>,
    key_path: Option<String>,
    ssh_certificate_path: Option<String>,
    parent_gateway_id: Option<String>,
    /// The gateway's host key, pinned by fingerprint in its own settings.
    host_key_fingerprint: Option<String>,
    /// As on a server: a name or a number; absent is no proxy.
    ssh_proxy_type: Option<serde_json::Value>,
    ssh_proxy_host: Option<String>,
    ssh_proxy_port: Option<i64>,
    ssh_proxy_username: Option<String>,
    /// As on a server, read only to say it is left out.
    ssh_crypto_policy: Option<serde_json::Value>,
}

/// The C# `SshCryptoPolicy.StrictModern`, by name in any case and by number.
const STRICT_MODERN: (&str, u64) = ("StrictModern", 1);
/// The C# `SshCryptoPolicy.LegacyCompatible`, by name in any case and by number.
const LEGACY_COMPATIBLE: (&str, u64) = ("LegacyCompatible", 2);

/// The loss to say for an SSH cryptographic policy: none for the standard one, an absent one
/// or a value the C# does not define.
fn crypto_loss(value: Option<&serde_json::Value>) -> Option<Dropped> {
    let is = |(name, number): (&str, u64)| match value {
        Some(serde_json::Value::String(text)) => text.eq_ignore_ascii_case(name),
        Some(serde_json::Value::Number(written)) => written.as_u64() == Some(number),
        _ => false,
    };
    if is(STRICT_MODERN) {
        Some(Dropped::StrictCrypto)
    } else if is(LEGACY_COMPATIBLE) {
        Some(Dropped::LegacyCrypto)
    } else {
        None
    }
}

/// Whether `value` is a text that is not blank.
fn is_written(value: &serde_json::Value) -> bool {
    value.as_str().is_some_and(|text| !text.trim().is_empty())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyGroupDefaults {
    /// The folder's colour, `#RRGGBB`.
    color: Option<String>,
    ssh_gateway_id: Option<String>,
    ssh_username: Option<String>,
    ssh_key_path: Option<String>,
    ssh_port: Option<i64>,
    connection_type: Option<String>,
    environment: Option<String>,
}

/// Says in `report` that the session of `server` is imported without `left_out`, and notes it
/// when its policy is the strict one, for whoever imports to write.
fn say_left_out(report: &mut ImportReport, server: &LegacyServer, left_out: Vec<Dropped>) {
    let name = if server.display_name.is_empty() {
        server.remote_server.clone()
    } else {
        server.display_name.clone()
    };
    if left_out.contains(&Dropped::StrictCrypto) {
        report.strict_sessions.push(StrictOwner {
            id: ProfileId::new(server.id.clone()),
            name: name.clone(),
        });
    }
    report.dropped.push(DroppedSettings {
        name,
        settings: left_out,
    });
}

/// Imports the SSH profiles from the text of `servers.json` and, when available, of
/// `settings.json`.
///
/// # Errors
///
/// Returns [`ImportError`] when either text is not JSON of the expected shape. A profile that
/// cannot be imported is not an error: it is listed in [`ImportReport::skipped`].
pub fn import(
    servers_json: &str,
    settings_json: Option<&str>,
) -> Result<ImportReport, ImportError> {
    let mut servers = read_servers(servers_json).map_err(ImportError::Servers)?;
    let settings: LegacySettings = match settings_json {
        Some(text) => serde_json::from_str(text).map_err(ImportError::Settings)?,
        None => LegacySettings::default(),
    };

    let mut report = ImportReport {
        host_keys: trusted_host_keys(&settings),
        folder_colors: folder_colors(&settings.group_defaults),
        folder_defaults: folder_defaults(&settings.group_defaults),
        ..ImportReport::default()
    };
    report.scheduled = scheduled_tasks(&settings, &mut report.dropped);
    read_tunnel_presets(settings.saved_tunnel_presets.as_ref(), &mut report);
    let suggested = SuggestedTunnelPorts::of(&settings);
    // The document's gateways, then the settings' ones: an identifier seen twice is the
    // first one's.
    let mut legacy_gateways = std::mem::take(&mut servers.gateways);
    let mut seen: HashSet<String> = legacy_gateways.iter().map(|g| g.id.clone()).collect();
    for gateway in settings.ssh_gateways {
        if seen.insert(gateway.id.clone()) {
            legacy_gateways.push(gateway);
        }
    }
    let (gateways, skipped_gateways, dropped_gateways, strict_gateways) =
        convert_gateways(&legacy_gateways);
    for (index, mut server) in present_servers(servers.servers) {
        resolve_group_defaults(server.group.as_deref(), &settings.group_defaults)
            .apply_to(&mut server);
        let converted = if server
            .connection_type
            .eq_ignore_ascii_case(LOCAL_CONNECTION_TYPE)
        {
            convert_local(&server).map(|profile| report.local.push(profile))
        } else if server
            .connection_type
            .eq_ignore_ascii_case(WINRM_CONNECTION_TYPE)
        {
            convert_winrm(&server, suggested.winrm).map(|profile| report.winrm.push(profile))
        } else if server.connection_type == RDP_CONNECTION_TYPE {
            convert_rdp(&server, &settings.rdp_defaults, suggested.rdp)
                .map(|profile| report.rdp.push(profile))
        } else if server
            .connection_type
            .eq_ignore_ascii_case(TELNET_CONNECTION_TYPE)
        {
            convert_telnet(&server).map(|profile| report.telnet.push(profile))
        } else if server
            .connection_type
            .eq_ignore_ascii_case(VNC_CONNECTION_TYPE)
        {
            convert_vnc(&server).map(|profile| report.vnc.push(profile))
        } else if server
            .connection_type
            .eq_ignore_ascii_case(FTP_CONNECTION_TYPE)
        {
            convert_ftp(&server).map(|profile| report.ftp.push(profile))
        } else if server
            .connection_type
            .eq_ignore_ascii_case(CITRIX_CONNECTION_TYPE)
        {
            convert_citrix(&server).map(|profile| report.citrix.push(profile))
        } else if web::is_web(&server.connection_type) {
            web::convert(&server).map(|profile| report.web.push(profile))
        } else if crate::profile::ToolProfile::is_tool_type(&server.connection_type) {
            convert_tool(&server).map(|profile| report.tools.push(profile))
        } else {
            convert(&server, suggested.ssh).map(|profile| report.profiles.push(profile))
        };
        match converted {
            Ok(()) => {
                if server.is_favorite {
                    report.favorites.push(ProfileId::new(server.id.clone()));
                }
                let metadata = metadata_of(&server);
                if !metadata.is_empty() {
                    report
                        .metadata
                        .push((ProfileId::new(server.id.clone()), metadata));
                }
                let left_out = dropped_settings(&server, &settings.rdp_defaults);
                if !left_out.is_empty() {
                    say_left_out(&mut report, &server, left_out);
                }
            }
            Err(reason) => report.skipped.push(Skipped {
                id: server.id,
                name: server.display_name,
                reason,
                position: Some(index + 1),
            }),
        }
    }
    report.skipped.extend(skipped_gateways);
    report.strict_gateways = strict_gateways;
    report.gateway_dropped = dropped_gateways;
    report.gateways = gateways;
    Ok(report)
}

/// The servers `settings.json` trusts, sorted by host and port: the second store's entries,
/// the first store's for a server the second does not name, then a gateway's own
/// fingerprint for a server neither names. Entries without a host, a port or a fingerprint
/// are left out.
fn trusted_host_keys(settings: &LegacySettings) -> Vec<TrustedHostKey> {
    let mut trusted: Vec<TrustedHostKey> = Vec::new();
    let mut add = |host: &str, port: u16, fingerprint: &str, details: Option<&LegacyHostKey>| {
        let fingerprint = fingerprint.trim();
        if host.is_empty()
            || fingerprint.is_empty()
            || trusted
                .iter()
                .any(|known| known.host.eq_ignore_ascii_case(host) && known.port == port)
        {
            return;
        }
        trusted.push(TrustedHostKey {
            host: host.to_owned(),
            port,
            fingerprint: fingerprint.to_owned(),
            key: details
                .and_then(|details| details.public_key_base64.as_ref())
                .filter(|key| !key.trim().is_empty())
                .cloned(),
            source: TrustedHostKeySource::from_json(
                details.and_then(|details| details.source.as_ref()),
            ),
            first_seen: date_of(details.and_then(|details| details.first_seen.as_ref())),
            last_seen: date_of(details.and_then(|details| details.last_seen.as_ref())),
        });
    };
    let mut second: Vec<_> = settings.trusted_host_keys_v2.iter().collect();
    second.sort_by(|a, b| a.0.cmp(b.0));
    for (name, entry) in second {
        if let Some((host, port)) = host_and_port(name) {
            add(host, port, &entry.fingerprint, Some(entry));
        }
    }
    let mut first: Vec<_> = settings.trusted_host_keys.iter().collect();
    first.sort();
    for (name, fingerprint) in first {
        if let Some((host, port)) = host_and_port(name) {
            add(host, port, fingerprint, None);
        }
    }
    for gateway in &settings.ssh_gateways {
        let port = gateway.port.map_or(Some(DEFAULT_SSH_PORT), |port| {
            u16::try_from(port).ok().filter(|port| *port != 0)
        });
        if let (Some(port), Some(fingerprint)) = (port, &gateway.host_key_fingerprint) {
            add(gateway.host.trim(), port, fingerprint, None);
        }
    }
    trusted
}

/// `host:port` or `[ipv6]:port`, as the C# keys its trust store.
pub(super) fn host_and_port(name: &str) -> Option<(&str, u16)> {
    let (host, port) = match name.strip_prefix('[') {
        Some(bracketed) => bracketed.split_once("]:")?,
        None => name.rsplit_once(':')?,
    };
    let port = port.parse().ok().filter(|port| *port != 0)?;
    (!host.is_empty()).then_some((host, port))
}

/// The gateways that can be used, in the file's order: each with an identifier, a host and a
/// valid port. The others are listed with the reason. A parent is kept as the file names it,
/// even one the file does not hold or one leading back to the gateway: as the C#
/// `GatewayImportReconciler` (`GatewayImportReconciler.cs:98-121`), the import keeps the
/// gateway, and [`super::gateways::reconcile`] clears that parent and counts it. The last
/// list says what a gateway kept is imported without.
fn convert_gateways(
    legacy: &[LegacyGateway],
) -> (
    Vec<SshGateway>,
    Vec<Skipped>,
    Vec<DroppedSettings>,
    Vec<StrictOwner>,
) {
    let mut dropped = Vec::new();
    let mut strict = Vec::new();
    let mut skipped = Vec::new();
    let mut kept = Vec::new();
    for gateway in legacy {
        let port = match gateway.port {
            None => Ok(DEFAULT_SSH_PORT),
            Some(value) => u16::try_from(value)
                .ok()
                .filter(|port| *port != 0)
                .ok_or(SkipReason::InvalidPort(value)),
        };
        let checked = if gateway.id.is_empty() {
            Err(SkipReason::MissingId)
        } else if gateway.host.trim().is_empty() {
            Err(SkipReason::MissingHost)
        } else if !crate::shared_sessions::is_valid_host(gateway.host.trim()) {
            // As any other host a file gives: a gateway that is not a host or an address is
            // not one to route through.
            Err(SkipReason::InvalidHost(gateway.host.trim().to_owned()))
        } else {
            port
        };
        let proxy = proxy_of(
            gateway.ssh_proxy_type.as_ref(),
            gateway.ssh_proxy_host.as_ref(),
            gateway.ssh_proxy_port,
            gateway.ssh_proxy_username.as_ref(),
        );
        let checked = checked.and_then(|port| proxy.map(|proxy| (port, proxy)));
        match checked {
            Ok((port, proxy)) => {
                let converted = SshGateway {
                    certificate_path: trimmed_path(gateway.ssh_certificate_path.as_ref()),
                    id: ProfileId::new(gateway.id.clone()),
                    name: if gateway.name.is_empty() {
                        gateway.host.trim().to_owned()
                    } else {
                        gateway.name.clone()
                    },
                    host: gateway.host.trim().to_owned(),
                    port,
                    username: non_empty(gateway.user.as_ref()),
                    key_path: non_empty(gateway.key_path.as_ref()).map(PathBuf::from),
                    parent: non_empty(gateway.parent_gateway_id.as_ref()).map(ProfileId::new),
                    proxy,
                };
                if let Some(loss) = crypto_loss(gateway.ssh_crypto_policy.as_ref()) {
                    if loss == Dropped::StrictCrypto {
                        strict.push(StrictOwner {
                            id: converted.id.clone(),
                            name: converted.name.clone(),
                        });
                    }
                    dropped.push(DroppedSettings {
                        name: converted.name.clone(),
                        settings: vec![loss],
                    });
                }
                kept.push(converted);
            }
            Err(reason) => skipped.push(Skipped {
                id: gateway.id.clone(),
                name: gateway.name.clone(),
                reason,
                position: None,
            }),
        }
    }
    (kept, skipped, dropped, strict)
}

/// The folders' colours of `all`, in path order; a colour out of the C# palette is left out,
/// as a folder never takes one.
fn folder_colors(all: &HashMap<String, LegacyGroupDefaults>) -> Vec<(String, FolderColor)> {
    let mut colors: Vec<(String, FolderColor)> = all
        .iter()
        .filter_map(|(path, defaults)| {
            let path = crate::folder::normal(path);
            let color = FolderColor::from_hex(defaults.color.as_deref()?)?;
            (!path.is_empty()).then_some((path, color))
        })
        .collect();
    colors.sort_by(|(a, _), (b, _)| a.cmp(b));
    colors
}

/// What each folder of `all` gives its sessions, in path order: a blank value, a port out of
/// range and an environment not known are left out, as the C# reads them as unset.
fn folder_defaults(all: &HashMap<String, LegacyGroupDefaults>) -> Vec<(String, FolderDefaults)> {
    let mut folders: Vec<(String, FolderDefaults)> = all
        .iter()
        .filter_map(|(path, legacy)| {
            let path = crate::folder::normal(path);
            let defaults = FolderDefaults {
                gateway: legacy
                    .ssh_gateway_id
                    .as_ref()
                    .filter(|id| is_assigned(Some(id)))
                    .map(|id| ProfileId::new(id.trim().to_owned())),
                username: non_empty(legacy.ssh_username.as_ref()),
                key_path: non_empty(legacy.ssh_key_path.as_ref()).map(PathBuf::from),
                port: legacy
                    .ssh_port
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|port| *port != 0),
                environment: legacy.environment.as_deref().and_then(Environment::named),
            };
            (!path.is_empty() && !defaults.is_empty()).then_some((path, defaults))
        })
        .collect();
    folders.sort_by(|(a, _), (b, _)| a.cmp(b));
    folders
}

/// Group defaults in force for `group`, as `GroupDefaultsDto.Resolve` computes them.
fn resolve_group_defaults(
    group: Option<&str>,
    all: &HashMap<String, LegacyGroupDefaults>,
) -> LegacyGroupDefaults {
    let mut result = LegacyGroupDefaults::default();
    let Some(group) = group.filter(|group| !group.trim().is_empty()) else {
        return result;
    };
    for ancestor in ancestors(group) {
        if let Some(defaults) = all.get(ancestor) {
            // `??=` in the C#: only an absent value is filled, an empty string counts as set.
            fill(&mut result.ssh_gateway_id, defaults.ssh_gateway_id.as_ref());
            fill(&mut result.ssh_username, defaults.ssh_username.as_ref());
            fill(&mut result.ssh_key_path, defaults.ssh_key_path.as_ref());
            if result.ssh_port.is_none() {
                result.ssh_port = defaults.ssh_port;
            }
            fill(
                &mut result.connection_type,
                defaults.connection_type.as_ref(),
            );
        }
    }
    result
}

/// `"PROD/Linux/Web"` yields `PROD/Linux/Web`, `PROD/Linux`, `PROD`, deepest first.
fn ancestors(group: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(group), |path| match path.rfind(GROUP_SEPARATOR) {
        Some(index) if index > 0 => Some(&path[..index]),
        _ => None,
    })
    .filter(|path| !path.is_empty())
}

fn fill(target: &mut Option<String>, source: Option<&String>) {
    if target.is_none() {
        *target = source.cloned();
    }
}

fn is_null_or_empty(value: Option<&String>) -> bool {
    value.is_none_or(String::is_empty)
}

impl LegacyGroupDefaults {
    /// Fills the fields `server` leaves unset, as `GroupDefaultsDto.ApplyTo` does.
    fn apply_to(&self, server: &mut LegacyServer) {
        if !is_assigned(server.ssh_gateway_id.as_ref()) {
            server.ssh_gateway_id.clone_from(&self.ssh_gateway_id);
        }
        if is_null_or_empty(server.ssh_username.as_ref()) {
            server.ssh_username.clone_from(&self.ssh_username);
        }
        if is_null_or_empty(server.ssh_key_path.as_ref()) {
            server.ssh_key_path.clone_from(&self.ssh_key_path);
        }
        if server.ssh_port.is_none() {
            server.ssh_port = self.ssh_port;
        }
        if server.connection_type.is_empty()
            && let Some(connection_type) = self.connection_type.as_ref().filter(|c| !c.is_empty())
        {
            server.connection_type.clone_from(connection_type);
        }
    }
}

fn non_empty(value: Option<&String>) -> Option<String> {
    value.filter(|value| !value.is_empty()).cloned()
}

/// A path the C# trims and treats a blank one as unset (`IsNullOrWhiteSpace`, then `Trim`).
fn trimmed_path(value: Option<&String>) -> Option<PathBuf> {
    value
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// An SSH or SFTP profile, through the gateway [`routed_gateway`] decides. One the file does
/// not hold is kept, as the C# keeps it (`GatewayImportReconciler.cs:123-139`): the import is
/// not refused for it, [`super::gateways::reconcile`] counts it, and connecting says it is
/// missing.
fn convert(server: &LegacyServer, suggested_tunnel_port: u16) -> Result<SshProfile, SkipReason> {
    let sftp = server.connection_type == SFTP_CONNECTION_TYPE;
    if server.connection_type != SSH_CONNECTION_TYPE && !sftp {
        return Err(SkipReason::NotSsh(server.connection_type.clone()));
    }
    if server.id.is_empty() {
        return Err(SkipReason::MissingId);
    }
    if server.remote_server.trim().is_empty() {
        return Err(SkipReason::MissingHost);
    }
    // Not the identifier as the folder filled it: a profile marked direct opts out of the
    // folder's gateway, as `ServerDialogViewModel.cs:2429-2432` records it.
    let gateway = routed_gateway(server);
    let port = match server.ssh_port {
        None => DEFAULT_SSH_PORT,
        Some(value) => match u16::try_from(value) {
            Ok(port) if port != 0 => port,
            _ => return Err(SkipReason::InvalidPort(value)),
        },
    };
    Ok(SshProfile {
        certificate_path: trimmed_path(server.ssh_certificate_path.as_ref()),
        id: ProfileId::new(server.id.clone()),
        name: if server.display_name.is_empty() {
            server.remote_server.clone()
        } else {
            server.display_name.clone()
        },
        group: non_empty(server.group.as_ref()),
        host: server.remote_server.trim().to_owned(),
        port,
        username: non_empty(server.ssh_username.as_ref()),
        key_path: non_empty(server.ssh_key_path.as_ref()).map(PathBuf::from),
        gateway,
        local_tunnel_port: local_tunnel_port_of(server, suggested_tunnel_port)?,
        vault_entry: non_empty(server.vault_entry_name.as_ref()),
        forwards: forwards_of(server)?,
        local_forwards: server
            .ssh_local_forwards
            .iter()
            .flatten()
            .flatten()
            .cloned()
            .collect(),
        post_connect: PostConnect {
            steps: sequence_of(server),
            approved: None,
        },
        forward_agent: server.ssh_agent_forwarding,
        compression: server.ssh_compression,
        sftp,
        legacy_algorithms: false,
        session_logging: server.session_logging_override,
        // As the C# `SshMode` and `SshX11Forwarding`, for a shell: an SFTP profile opens its
        // files in a tab.
        ssh_mode: if !sftp && is_external(server.ssh_mode.as_deref()) {
            SshMode::External
        } else {
            SshMode::Embedded
        },
        x11_forwarding: !sftp && server.ssh_x11_forwarding,
        remote_os: remote_os_of(server),
        proxy: proxy_of(
            server.ssh_proxy_type.as_ref(),
            server.ssh_proxy_host.as_ref(),
            server.ssh_proxy_port,
            server.ssh_proxy_username.as_ref(),
        )?,
    })
}

/// The outbound proxy a server or gateway names, as the C# `SshProxyType` and its siblings.
/// A host or user name is trimmed; a port out of range is kept as none, which the connection
/// then refuses as the C# does (`ImportedProfileValidator`), rather than going out directly.
/// The password is never carried: the C# stores it encrypted for one machine.
fn proxy_of(
    kind: Option<&serde_json::Value>,
    host: Option<&String>,
    port: Option<i64>,
    username: Option<&String>,
) -> Result<ProxySettings, SkipReason> {
    let kind = match kind {
        None | Some(serde_json::Value::Null) => ProxyType::None,
        Some(serde_json::Value::Number(number)) => number
            .as_i64()
            .and_then(ProxyType::from_csharp_number)
            .ok_or(SkipReason::UnknownProxyType)?,
        Some(serde_json::Value::String(name)) => {
            ProxyType::from_csharp_name(name).ok_or(SkipReason::UnknownProxyType)?
        }
        Some(_) => return Err(SkipReason::UnknownProxyType),
    };
    if kind.is_none() {
        return Ok(ProxySettings::default());
    }
    Ok(ProxySettings {
        kind,
        host: host.map(|host| host.trim().to_owned()).unwrap_or_default(),
        port: port.and_then(|port| u16::try_from(port).ok()).unwrap_or(0),
        username: username
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty()),
    })
}

/// A post-connect step as the C# writes it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyStep {
    #[serde(default)]
    input: String,
    delay_ms: Option<i64>,
    /// Absent is on, as a new C# step is.
    enabled: Option<bool>,
    /// A command of the C# Command Library, which Heimdall-rs has not.
    command_library_id: Option<String>,
    /// 0 or `Continue`, 1 or `Stop`: the C# writes the number.
    on_failure: Option<serde_json::Value>,
}

/// The C# `PostConnectFailurePolicy` value meaning "stop".
const STOP_POLICY: i64 = 1;

/// The post-connect sequence as `PostConnectMigration` reads it: the steps, or else the old
/// command field, one step per line. A step linked to the C# Command Library keeps only its
/// own text, which is typed if there is any. Never approved: the user approves what arrives.
fn post_connect_of(server: &LegacyServer) -> Vec<PostConnectStep> {
    let steps: Vec<PostConnectStep> = server
        .post_connect_steps
        .iter()
        .flatten()
        .map(|step| PostConnectStep {
            untrusted: true,
            input: step.input.clone(),
            delay_ms: step.delay_ms.map_or(DEFAULT_STEP_DELAY_MS, |delay| {
                u32::try_from(delay.max(0)).unwrap_or(u32::MAX)
            }),
            enabled: step.enabled.unwrap_or(true),
            on_failure: match &step.on_failure {
                Some(serde_json::Value::Number(number)) if number.as_i64() == Some(STOP_POLICY) => {
                    OnFailure::Stop
                }
                Some(serde_json::Value::String(name)) if name.eq_ignore_ascii_case("stop") => {
                    OnFailure::Stop
                }
                _ => OnFailure::Continue,
            },
        })
        .collect();
    if !steps.is_empty() {
        return steps;
    }
    server
        .post_connect_command
        .as_deref()
        .unwrap_or_default()
        .split('\n')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| PostConnectStep::new(line).from_outside())
        .collect()
}

/// The steps of an imported profile: its startup command first, typed once as the C# sends it
/// when the shell opens, then its own sequence. Never approved, as the rest of what arrives.
fn sequence_of(server: &LegacyServer) -> Vec<PostConnectStep> {
    carried_startup_command(server)
        .map(|command| PostConnectStep::new(command).from_outside())
        .into_iter()
        .chain(post_connect_of(server))
        .collect()
}

/// The startup command a profile is imported with: a shell's, in a tab. An SFTP session has
/// no shell, and `PuTTY` types no step.
fn carried_startup_command(server: &LegacyServer) -> Option<&str> {
    if server.connection_type != SSH_CONNECTION_TYPE || is_external(server.ssh_mode.as_deref()) {
        return None;
    }
    server
        .ssh_startup_command
        .as_ref()
        .and_then(serde_json::Value::as_str)
        .and_then(super::startup_command)
}

/// The ports a profile opens through its gateway; a port out of range skips it, as the C#
/// import refuses it.
fn forwards_of(server: &LegacyServer) -> Result<Forwards, SkipReason> {
    let port = |value: Option<i64>| match value {
        None => Ok(None),
        Some(value) => match u16::try_from(value) {
            Ok(port) => Ok(Some(port).filter(|port| *port != 0)),
            Err(_) => Err(SkipReason::InvalidPort(value)),
        },
    };
    Ok(Forwards {
        socks_port: port(server.socks_proxy_port)?,
        remote_bind_port: port(server.remote_bind_port)?,
        remote_local_port: port(server.remote_local_port)?,
    })
}

/// An RDP profile, through the SSH gateway [`routed_gateway`] decides, kept as [`convert`]
/// keeps it.
fn convert_rdp(
    server: &LegacyServer,
    defaults: &LegacyRdpDefaults,
    suggested_tunnel_port: u16,
) -> Result<RdpProfile, SkipReason> {
    if server.id.is_empty() {
        return Err(SkipReason::MissingId);
    }
    if server.remote_server.trim().is_empty() {
        return Err(SkipReason::MissingHost);
    }
    let gateway = routed_gateway(server);
    let port = match server.remote_port {
        None => DEFAULT_RDP_PORT,
        Some(value) => match u16::try_from(value) {
            Ok(port) if port != 0 => port,
            _ => return Err(SkipReason::InvalidPort(value)),
        },
    };
    let choices = RdpChoices::of(server, defaults);
    let (resolution, (fixed_width, fixed_height)) = resolution_of(server);
    Ok(RdpProfile {
        remote_os: remote_os_of(server),
        id: ProfileId::new(server.id.clone()),
        name: if server.display_name.is_empty() {
            server.remote_server.clone()
        } else {
            server.display_name.clone()
        },
        group: non_empty(server.group.as_ref()),
        host: server.remote_server.trim().to_owned(),
        port,
        username: non_empty(server.rdp_username.as_ref()),
        domain: non_empty(server.rdp_domain.as_ref()),
        allow_tls_only: !choices.nla,
        gateway,
        local_tunnel_port: local_tunnel_port_of(server, suggested_tunnel_port)?,
        redirect_clipboard: choices.clipboard,
        redirect_drives: choices.drives,
        options: RdpOptions {
            color_depth: choices
                .color_depth
                .map_or_else(ColorDepth::default, ColorDepth::nearest),
            audio: choices.audio(),
            // Not one of the global defaults in the C# Heimdall: always the profile's.
            admin_session: server.rdp_admin_mode,
            resolution,
            fixed_width,
            fixed_height,
            scale_fixed: server.rdp_initial_smart_sizing.unwrap_or(true),
            dynamic_resolution: server.rdp_dynamic_resolution.unwrap_or(true),
            // Always the profile's in the C# Heimdall, never a global default. A negative
            // value is none the C# dialog writes: taken as no box ticked.
            performance_flags: u32::try_from(server.rdp_performance_flags).unwrap_or(0),
            aspect: server
                .rdp_aspect_ratio
                .as_deref()
                .map_or_else(Aspect::default, Aspect::csharp),
            // Always the profile's own; out of the range, the global setting, said in the
            // import's summary.
            resize_enable_delay_ms: server.rdp_resize_enable_delay_ms.and_then(resize_delay_of),
        },
        vault_entry: non_empty(server.vault_entry_name.as_ref()),
        forwards: forwards_of(server)?,
        follow_defaults: false,
        several_servers: false,
        // Not one of the global defaults in the C# Heimdall either.
        anti_idle: server.rdp_anti_idle,
        auto_reconnect: choices.auto_reconnect,
        extras: choices.extras(server),
    })
}

/// A Telnet profile as `TelnetHandler` connects it: directly, never through a gateway.
fn convert_telnet(server: &LegacyServer) -> Result<TelnetProfile, SkipReason> {
    if server.id.is_empty() {
        return Err(SkipReason::MissingId);
    }
    if server.remote_server.trim().is_empty() {
        return Err(SkipReason::MissingHost);
    }
    let port = match server.telnet_port {
        Some(value) if value > 0 => {
            u16::try_from(value).map_err(|_| SkipReason::InvalidPort(value))?
        }
        _ => DEFAULT_TELNET_PORT,
    };
    Ok(TelnetProfile {
        id: ProfileId::new(server.id.clone()),
        name: if server.display_name.is_empty() {
            server.remote_server.clone()
        } else {
            server.display_name.clone()
        },
        group: non_empty(server.group.as_ref()),
        host: server.remote_server.trim().to_owned(),
        port,
        session_logging: server.session_logging_override,
        remote_os: remote_os_of(server),
    })
}

/// The operating system the profile declares for its far end, as the C# `RemoteOs`: a name in
/// any case or its number; `Auto` when absent or not known, which keeps the protocol's guess.
fn remote_os_of(server: &LegacyServer) -> RemoteOs {
    match server.remote_os.as_ref() {
        Some(serde_json::Value::String(name)) => RemoteOs::named(name),
        Some(serde_json::Value::Number(number)) => match number.as_i64() {
            Some(CSHARP_REMOTE_OS_WINDOWS) => RemoteOs::Windows,
            Some(CSHARP_REMOTE_OS_LINUX) => RemoteOs::Linux,
            _ => RemoteOs::Auto,
        },
        _ => RemoteOs::Auto,
    }
}

/// The C# `RemoteOs` numbers (`Auto` is 0).
const CSHARP_REMOTE_OS_WINDOWS: i64 = 1;
const CSHARP_REMOTE_OS_LINUX: i64 = 2;

/// A VNC profile as `VncHandler` connects it: directly. The C# stored password is not
/// carried over; a profile that had none reached its server without one, and keeps doing so.
fn convert_vnc(server: &LegacyServer) -> Result<VncProfile, SkipReason> {
    if server.id.is_empty() {
        return Err(SkipReason::MissingId);
    }
    if server.remote_server.trim().is_empty() {
        return Err(SkipReason::MissingHost);
    }
    let port = match server.vnc_port {
        Some(value) if value > 0 => {
            u16::try_from(value).map_err(|_| SkipReason::InvalidPort(value))?
        }
        _ => DEFAULT_VNC_PORT,
    };
    Ok(VncProfile {
        remote_os: remote_os_of(server),
        id: ProfileId::new(server.id.clone()),
        name: if server.display_name.is_empty() {
            server.remote_server.clone()
        } else {
            server.display_name.clone()
        },
        group: non_empty(server.group.as_ref()),
        host: server.remote_server.trim().to_owned(),
        port,
        view_only: server.vnc_view_only,
        allow_no_password: server
            .vnc_allow_no_password
            .unwrap_or_else(|| is_null_or_empty(server.vnc_password.as_ref())),
        require_tls: server.vnc_require_tls,
        username: non_empty(server.vnc_username.as_ref()),
        vault_entry: non_empty(server.vault_entry_name.as_ref()),
    })
}

/// An FTP profile as `FtpHandler` connects it: directly, never through a gateway.
fn convert_ftp(server: &LegacyServer) -> Result<FtpProfile, SkipReason> {
    if server.id.is_empty() {
        return Err(SkipReason::MissingId);
    }
    if server.remote_server.trim().is_empty() {
        return Err(SkipReason::MissingHost);
    }
    let port = match server.ftp_port {
        None => DEFAULT_FTP_PORT,
        Some(value) if value <= 0 => DEFAULT_FTP_PORT,
        Some(value) => u16::try_from(value).map_err(|_| SkipReason::InvalidPort(value))?,
    };
    Ok(FtpProfile {
        remote_os: remote_os_of(server),
        id: ProfileId::new(server.id.clone()),
        name: if server.display_name.is_empty() {
            server.remote_server.clone()
        } else {
            server.display_name.clone()
        },
        group: non_empty(server.group.as_ref()),
        host: server.remote_server.trim().to_owned(),
        port,
        username: non_empty(server.ftp_username.as_ref()),
        passive: server.ftp_passive_mode.unwrap_or(true),
        tls: server.ftp_use_ssl,
        vault_entry: non_empty(server.vault_entry_name.as_ref()),
    })
}

/// A Citrix application as the C# profile describes it: its `StoreFront` and name, or an
/// ICA file. Its Workspace cache launch line is never read from a file.
fn convert_citrix(server: &LegacyServer) -> Result<CitrixProfile, SkipReason> {
    if server.id.is_empty() {
        return Err(SkipReason::MissingId);
    }
    // Blank is none, as the C# dialog saves it.
    let trimmed = |value: Option<&String>| {
        value
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let app_name = trimmed(server.citrix_app_name.as_ref());
    Ok(CitrixProfile {
        remote_os: remote_os_of(server),
        id: ProfileId::new(server.id.clone()),
        name: if server.display_name.trim().is_empty() {
            app_name
                .clone()
                .unwrap_or_else(|| server.remote_server.clone())
        } else {
            server.display_name.clone()
        },
        group: non_empty(server.group.as_ref()),
        store_front_url: trimmed(server.citrix_store_front_url.as_ref()),
        app_name,
        ica_file: trimmed(server.citrix_ica_file_path.as_ref()),
        seamless: server.citrix_seamless_mode.unwrap_or(true),
        sso: server.citrix_use_sso.unwrap_or(true),
        citrix_id: trimmed(server.citrix_id.as_ref()),
    })
}

/// A local shell profile as `LocalShellHandler` runs it, never approved: whatever the C# file
/// says was confirmed there, the user has not seen it here. The arguments stay the string the
/// C# handed to the program. Its post-connect sequence, which the C# never ran on a local
/// shell, is left out, and said by [`dropped_settings`]. Any elevation it asked for is run
/// as administrator in a window of its own, also said there.
fn convert_local(server: &LegacyServer) -> Result<LocalProfile, SkipReason> {
    if server.id.is_empty() {
        return Err(SkipReason::MissingId);
    }
    // Blank is absent, as `string.IsNullOrWhiteSpace` makes it in the C#.
    let program = trimmed(server.local_shell_executable.as_deref());
    let working_directory = trimmed(server.local_shell_working_directory.as_deref());
    let arguments = match server.local_shell_arguments.as_deref() {
        Some(line) if !line.trim().is_empty() => LocalArguments::WindowsLine(line.to_owned()),
        _ => LocalArguments::default(),
    };
    if !is_safe_local(program.as_deref(), &arguments, working_directory.as_deref()) {
        return Err(SkipReason::UnsafeLocalCommand);
    }
    Ok(LocalProfile {
        remote_os: remote_os_of(server),
        id: ProfileId::new(server.id.clone()),
        name: if server.display_name.is_empty() {
            program.clone().unwrap_or_else(|| server.id.clone())
        } else {
            server.display_name.clone()
        },
        group: non_empty(server.group.as_ref()),
        command: LocalCommand {
            program,
            arguments,
            working_directory: working_directory.map(PathBuf::from),
            run_as_administrator: legacy_elevation(server).is_some(),
        },
        approved: None,
        session_logging: server.session_logging_override,
    })
}

/// The steps of a local shell's post-connect sequence that would run, as
/// `PostConnectMigration` reads the sequence: the steps on, with a command of their own or one
/// of the Command Library, or else the old command field's lines. None ever ran: the C# runs
/// a sequence on an SSH session only.
fn dead_local_steps(server: &LegacyServer) -> usize {
    if server.post_connect_steps.iter().flatten().next().is_some() {
        return server
            .post_connect_steps
            .iter()
            .flatten()
            .filter(|step| {
                step.enabled.unwrap_or(true)
                    && (!step.input.trim().is_empty()
                        || !is_blank(step.command_library_id.as_deref()))
            })
            .count();
    }
    server
        .post_connect_command
        .as_deref()
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count()
}

/// The elevation the profile asks for, as `EffectiveElevationMode` reads it: its mode, else
/// "Auto" for the old `localShellElevated`; `None` for none.
fn legacy_elevation(server: &LegacyServer) -> Option<LegacyElevation> {
    let by_mode = match &server.elevation_mode {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Number(number)) => match number.as_i64() {
            Some(NO_ELEVATION_VALUE) => None,
            Some(AUTO_ELEVATION_VALUE) => Some(LegacyElevation::Auto),
            Some(GSUDO_ELEVATION_VALUE) => Some(LegacyElevation::Gsudo),
            Some(RUNAS_ELEVATION_VALUE) => Some(LegacyElevation::Runas),
            _ => Some(LegacyElevation::Unknown),
        },
        Some(serde_json::Value::String(name)) => [
            (NO_ELEVATION, None),
            (AUTO_ELEVATION, Some(LegacyElevation::Auto)),
            (GSUDO_ELEVATION, Some(LegacyElevation::Gsudo)),
            (RUNAS_ELEVATION, Some(LegacyElevation::Runas)),
        ]
        .into_iter()
        .find(|(known, _)| name.trim().eq_ignore_ascii_case(known))
        .map_or(Some(LegacyElevation::Unknown), |(_, mode)| mode),
        // Anything else is not a mode the C# wrote: taken as a request, never as none.
        Some(_) => Some(LegacyElevation::Unknown),
    };
    by_mode.or_else(|| server.local_shell_elevated.then_some(LegacyElevation::Auto))
}

/// Whether the command can be run as written, without a folder that depends on how the
/// program is started and without reaching another machine.
fn is_safe_local(
    program: Option<&str>,
    arguments: &LocalArguments,
    working_directory: Option<&str>,
) -> bool {
    let line = match arguments {
        LocalArguments::WindowsLine(line) => line.as_str(),
        LocalArguments::List(_) => "",
    };
    let program_ok = program.is_none_or(|program| {
        !program.contains(['"', '\0'])
            && (is_windows_absolute(program) || !program.contains(['\\', '/']))
    });
    // A drive letter is required: it also keeps out `\\host\share` and the `\\?\` forms.
    let folder_ok = working_directory
        .is_none_or(|folder| !folder.contains('\0') && is_windows_absolute(folder));
    program_ok && folder_ok && !line.contains('\0')
}

/// `C:\...` or `C:/...`: a path with a drive and a root, the only absolute form kept.
fn is_windows_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn is_blank(value: Option<&str>) -> bool {
    value.is_none_or(|value| value.trim().is_empty())
}

fn trimmed(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// The SSH gateway `server` goes through once its group defaults are applied: the one
/// decision of the import, for every protocol, as `SshGatewayRoute.GatewayIdFor`
/// (`SshGatewayRoute.cs:59-82`) makes it for the C# tunnel service and handlers. None for a
/// protocol whose handler never tunnels, for a profile marked for a direct connection even
/// when its folder supplies a gateway, and for a blank identifier. One the file does not hold
/// is kept, as the C# keeps it (`GatewayImportReconciler.cs:123-139`).
fn routed_gateway(server: &LegacyServer) -> Option<ProfileId> {
    if server.use_direct_connection || !supports_ssh_gateway(&server.connection_type) {
        return None;
    }
    server
        .ssh_gateway_id
        .as_ref()
        .filter(|id| is_assigned(Some(id)))
        .map(|id| ProfileId::new(id.clone()))
}

/// Whether the handler of `connection_type` routes through the SSH tunnel service, as
/// `ProtocolCapabilities.SupportsSshGateway`.
fn supports_ssh_gateway(connection_type: &str) -> bool {
    [
        SSH_CONNECTION_TYPE,
        SFTP_CONNECTION_TYPE,
        RDP_CONNECTION_TYPE,
        WINRM_CONNECTION_TYPE,
        web::WEB_CONNECTION_TYPE,
    ]
    .iter()
    .any(|routed| connection_type.eq_ignore_ascii_case(routed))
}

/// Whether a gateway identifier names one, as `SshGatewayRoute.IsAssigned`: blank is none.
fn is_assigned(gateway_id: Option<&String>) -> bool {
    gateway_id.is_some_and(|id| !id.trim().is_empty())
}

/// A tool entry as the C# saves it (`MainWindow.xaml.cs:945-952`): `TOOL:` and the tool's
/// identifier, the host in `remoteServer` and the port in `remotePort` when above zero. Before
/// this was handled such an entry was skipped as [`SkipReason::NotSsh`]. The tool is kept as
/// written, upper-cased, so one this build does not have is still carried; a tool with no
/// identifier names nothing and is skipped as an unknown type.
fn convert_tool(server: &LegacyServer) -> Result<ToolProfile, SkipReason> {
    if server.id.is_empty() {
        return Err(SkipReason::MissingId);
    }
    let tool = crate::profile::ToolProfile::tool_of(&server.connection_type)
        .ok_or_else(|| SkipReason::NotSsh(server.connection_type.clone()))?;
    let port = match server.remote_port {
        Some(value) if value > 0 => {
            Some(u16::try_from(value).map_err(|_| SkipReason::InvalidPort(value))?)
        }
        _ => None,
    };
    Ok(ToolProfile {
        id: ProfileId::new(server.id.clone()),
        name: if server.display_name.trim().is_empty() {
            tool.clone()
        } else {
            server.display_name.clone()
        },
        group: non_empty(server.group.as_ref()),
        tool,
        host: Some(server.remote_server.trim())
            .filter(|host| !host.is_empty())
            .map(str::to_owned),
        port,
    })
}

/// A `WinRM` profile as `WinRmHandler` connects it, through the SSH gateway [`routed_gateway`]
/// decides.
/// One over HTTPS keeps it: connecting then says why the C# refuses it, as the C# does.
fn convert_winrm(
    server: &LegacyServer,
    suggested_tunnel_port: u16,
) -> Result<WinRmProfile, SkipReason> {
    if server.id.is_empty() {
        return Err(SkipReason::MissingId);
    }
    if server.remote_server.trim().is_empty() {
        return Err(SkipReason::MissingHost);
    }
    let port = match server.win_rm_port {
        Some(value) if value > 0 => {
            u16::try_from(value).map_err(|_| SkipReason::InvalidPort(value))?
        }
        _ if server.win_rm_use_ssl => DEFAULT_WINRM_HTTPS_PORT,
        _ => DEFAULT_WINRM_HTTP_PORT,
    };
    let username = if winrm_uses_credential(server.win_rm_identity_mode.as_ref())? {
        Some(
            non_empty(server.win_rm_username.as_ref())
                .map(|name| name.trim().to_owned())
                .filter(|name| !name.is_empty())
                .ok_or(SkipReason::MissingUsername)?,
        )
    } else {
        None
    };
    Ok(WinRmProfile {
        remote_os: remote_os_of(server),
        id: ProfileId::new(server.id.clone()),
        name: if server.display_name.is_empty() {
            server.remote_server.clone()
        } else {
            server.display_name.clone()
        },
        group: non_empty(server.group.as_ref()),
        host: server.remote_server.trim().to_owned(),
        port,
        use_ssl: server.win_rm_use_ssl,
        skip_certificate_check: server.win_rm_use_ssl && server.win_rm_skip_certificate_check,
        username,
        gateway: routed_gateway(server),
        local_tunnel_port: local_tunnel_port_of(server, suggested_tunnel_port)?,
    })
}

/// Whether the identity mode logs in with a stored account; absent is the current user.
fn winrm_uses_credential(mode: Option<&serde_json::Value>) -> Result<bool, SkipReason> {
    match mode {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Number(number)) => match number.as_i64() {
            Some(WINRM_CURRENT_USER_VALUE) => Ok(false),
            Some(WINRM_CREDENTIAL_VALUE) => Ok(true),
            _ => Err(SkipReason::UnknownIdentityMode),
        },
        Some(serde_json::Value::String(name))
            if name.eq_ignore_ascii_case(WINRM_CURRENT_USER_NAME) =>
        {
            Ok(false)
        }
        Some(serde_json::Value::String(name))
            if name.eq_ignore_ascii_case(WINRM_CREDENTIAL_NAME) =>
        {
            Ok(true)
        }
        Some(_) => Err(SkipReason::UnknownIdentityMode),
    }
}
