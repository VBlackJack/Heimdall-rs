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

//! Server profiles.

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::post_connect::PostConnect;
pub use crate::proxy::ProxySettings;

/// Port an SSH server listens on unless a profile says otherwise.
pub const DEFAULT_SSH_PORT: u16 = 22;

/// Port an RDP server listens on unless a profile says otherwise.
pub const DEFAULT_RDP_PORT: u16 = 3389;

/// Port a Telnet server listens on unless a profile says otherwise.
pub const DEFAULT_TELNET_PORT: u16 = 23;

/// Port of `WinRM` over HTTP unless a profile says otherwise.
pub const DEFAULT_WINRM_HTTP_PORT: u16 = 5985;

/// Port of `WinRM` over HTTPS unless a profile says otherwise.
pub const DEFAULT_WINRM_HTTPS_PORT: u16 = 5986;

/// Port a VNC server listens on unless a profile says otherwise: display 0.
pub const DEFAULT_VNC_PORT: u16 = 5900;

/// The local tunnel port the C# suggests for an RDP profile, `DefaultPorts.RdpTunnel`: a
/// profile on it lets the system choose, as the C# `ShouldUseOsAssignedLocalPort`.
pub const SUGGESTED_RDP_TUNNEL_PORT: u16 = 33890;

/// The local tunnel port the C# suggests for an SSH or SFTP profile,
/// `DefaultPorts.SshTunnel`.
pub const SUGGESTED_SSH_TUNNEL_PORT: u16 = 2222;

/// The local tunnel port the C# suggests for a `WinRM` profile, `DefaultPorts.WinRmTunnel`.
pub const SUGGESTED_WINRM_TUNNEL_PORT: u16 = 59850;

/// Stable identifier of a profile.
///
/// A profile imported from the C# Heimdall keeps the identifier it had there, so a second
/// import updates it instead of adding a copy.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProfileId(String);

impl ProfileId {
    /// Wraps an identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A saved SSH destination.
///
/// Holds no secret. A password or a key passphrase is asked for when connecting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per SSH option, each saved on its own"
)]
pub struct SshProfile {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Folder path, `/`-separated, when the profile is filed in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Host name or address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Login name; asked for when connecting if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Private key file, OpenSSH or `PuTTY` format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<PathBuf>,
    /// OpenSSH user certificate offered with the key, when it is not the `<key>-cert.pub`
    /// beside it. Used only together with `key_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<PathBuf>,
    /// The SSH gateway the server is reached through, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<ProfileId>,
    /// The port of this computer `PuTTY` is pointed at through the gateway, as the C#
    /// `LocalPort`; `None` lets the system choose, as the C# "Choose the tunnel port
    /// automatically". A shell or files in a tab open no port: their channels stay in the
    /// application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_tunnel_port: Option<u16>,
    /// The profile's entry in the external password manager, for `{Title}`; `None` uses
    /// its name, as the C# `VaultEntryName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_entry: Option<String>,
    /// Ports this computer opens while the session runs: the SOCKS proxy and the remote
    /// forward through the gateway when there is one, or over the server's own connection
    /// when there is none.
    #[serde(default, flatten)]
    pub forwards: Forwards,
    /// The local forwards (`ssh -L`) a shell opens over the server's connection, whatever the
    /// route, as the C# `SshLocalForwards`: the rules as written, one text each, read with
    /// [`crate::local_forward::LocalForward::parse`] only when a session opens them or the
    /// editor checks them, so a rule this build cannot read is kept, not dropped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_forwards: Vec<String>,
    /// Commands the shell types by itself once ready.
    #[serde(default, skip_serializing_if = "PostConnect::is_empty")]
    pub post_connect: PostConnect,
    /// Forward this computer's SSH agent to the shell (`ssh -A`), as the C# "Forward SSH
    /// agent": off unless turned on, written down only when on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_agent: bool,
    /// Compress the traffic (`ssh -C`), as the C# "Enable compression": off unless turned on,
    /// written down only when on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub compression: bool,
    /// An SFTP profile, as the C# `connectionType` SFTP: it opens its files rather than a
    /// shell. Written down only when it is one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sftp: bool,
    /// Also offer the older key exchanges, ciphers, MACs and the SHA-1 `ssh-rsa` host key that
    /// old appliances still speak, after the current ones, as the C# Heimdall always does.
    /// Off unless turned on, written down only when on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_algorithms: bool,
    /// Whether its sessions keep a transcript, as the C# `SessionLoggingOverride`: `None`
    /// follows the Settings page's session logging, `Some` decides for this profile alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_logging: Option<bool>,
    /// Where its shell opens, as the C# `SshMode`: in a tab, or in `PuTTY`. Written down only
    /// when it is `PuTTY`.
    #[serde(default, skip_serializing_if = "SshMode::is_embedded")]
    pub ssh_mode: SshMode,
    /// Forward the server's X11 windows to this computer's X server (`ssh -X`), as the C#
    /// `SshX11Forwarding`: off unless turned on, written down only when on. The shell
    /// forwards them in a tab as in `PuTTY`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub x11_forwarding: bool,
    /// The operating system of the far end, as the C# `RemoteOs`: `Auto` keeps the guess from
    /// the protocol (SSH reads as Linux); written down only when declared. An SFTP profile
    /// opens no prompt and keeps `Auto`.
    #[serde(default, skip_serializing_if = "RemoteOs::is_auto")]
    pub remote_os: RemoteOs,
    /// The outbound proxy the connection leaves through (HTTP CONNECT, SOCKS4, `SOCKS4a`,
    /// SOCKS5), as the C# `SshProxyType` and its siblings; none unless chosen, and written
    /// down only then. Its password is in the vault, never in this file.
    #[serde(default, flatten)]
    pub proxy: ProxySettings,
}

/// Where an SSH profile's shell opens, as the C# `SshMode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshMode {
    /// In a tab of the application, the C# default.
    #[default]
    Embedded,
    /// In `PuTTY`'s own window: no tab opens.
    External,
}

impl SshMode {
    /// Every mode, in the order of the C# list.
    pub const ALL: [Self; 2] = [Self::Embedded, Self::External];

    /// Whether it is [`SshMode::Embedded`], the default.
    #[must_use]
    pub fn is_embedded(&self) -> bool {
        *self == Self::Embedded
    }

    /// The name the settings file holds: the C# one.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Embedded => "Embedded",
            Self::External => "External",
        }
    }

    /// The mode named `name`, whatever its case; the default for a name not known.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|mode| mode.name().eq_ignore_ascii_case(name.trim()))
            .unwrap_or_default()
    }
}

/// The operating system a profile declares for the far end of its connection, as the C#
/// `RemoteOs` (`Heimdall.Core/Configuration/RemoteOs.cs`).
///
/// [`RemoteOs::Auto`] is the default and means "not declared": a profile saved before the field
/// existed, and every profile an importer builds, reads as `Auto` and keeps the guess made from
/// the protocol.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteOs {
    /// Not declared: the platform is guessed from the protocol.
    #[default]
    Auto,
    /// The far end runs Windows.
    Windows,
    /// The far end runs Linux or another POSIX system.
    Linux,
}

impl RemoteOs {
    /// Every choice, in the order of the C# list.
    pub const ALL: [Self; 3] = [Self::Auto, Self::Windows, Self::Linux];

    /// Whether it is [`RemoteOs::Auto`], the default.
    #[must_use]
    pub fn is_auto(&self) -> bool {
        *self == Self::Auto
    }

    /// The name the C# JSON holds (`JsonStringEnumConverter`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Windows => "Windows",
            Self::Linux => "Linux",
        }
    }

    /// The choice named `name`, whatever its case; `Auto` for a name not known, as a C# file
    /// that omits the key reads.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|choice| choice.name().eq_ignore_ascii_case(name.trim()))
            .unwrap_or_default()
    }

    /// The platform that fits a session: what is declared when it is, else `guess`, the one
    /// the protocol suggests (`RemoteOsResolver.Resolve`). `Auto` when neither says.
    #[must_use]
    pub fn or(self, guess: Self) -> Self {
        if self.is_auto() { guess } else { self }
    }
}

/// Where an RDP desktop opens, as the C# `RdpMode`: a profile holds it as
/// [`RdpExtras::external`]; the settings' default and the profile menu's one-time
/// "Connect with" name it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RdpMode {
    /// In a tab of the application, the C# default.
    #[default]
    Embedded,
    /// In Remote Desktop Connection's own window (`mstsc.exe`): no tab opens.
    External,
}

impl RdpMode {
    /// Every mode, in the order of the C# list.
    pub const ALL: [Self; 2] = [Self::Embedded, Self::External];

    /// The mode a profile whose [`RdpExtras::external`] is `external` opens in.
    #[must_use]
    pub const fn of(external: bool) -> Self {
        if external {
            Self::External
        } else {
            Self::Embedded
        }
    }

    /// Whether it is [`RdpMode::External`], as [`RdpExtras::external`] holds it.
    #[must_use]
    pub const fn is_external(self) -> bool {
        matches!(self, Self::External)
    }

    /// The name the settings file holds: the C# one (`AppSettings.cs:241`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Embedded => "Embedded",
            Self::External => "External",
        }
    }

    /// The mode named `name`, whatever its case; the default for a name not known.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|mode| mode.name().eq_ignore_ascii_case(name.trim()))
            .unwrap_or_default()
    }
}

/// Ports a session opens on this computer's loopback address, as the C# Heimdall's profiles
/// do: the SOCKS proxy (`-D`) and the remote forward (`-R`). An SSH shell opens them through
/// its gateway when it has one and over the server's own connection when it has none; an RDP
/// profile (which flattens this too) uses them only through a gateway.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forwards {
    /// A SOCKS5 proxy whose connections leave from the gateway (`ssh -D`); `None` for none,
    /// as the C# `SocksProxyPort` 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_port: Option<u16>,
    /// A port the gateway listens on, on its own loopback address, whose connections come
    /// back here (`ssh -R`); `None` for none, as the C# `RemoteBindPort` 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_bind_port: Option<u16>,
    /// The local port those connections go to; `None` for the same port, as the C#
    /// `RemoteLocalPort` 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_local_port: Option<u16>,
}

impl Forwards {
    /// The remote forward asked for: the gateway's port and the local port it goes to.
    #[must_use]
    pub fn remote(self) -> Option<(u16, u16)> {
        self.remote_bind_port
            .map(|port| (port, self.remote_local_port.unwrap_or(port)))
    }
}

/// An SSH gateway: a server that other connections go through, itself possibly reached
/// through another one, its parent.
///
/// Holds no secret, and no host key: its key is checked against `known_hosts` like any
/// server's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshGateway {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Host name or address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Login name; asked for when connecting if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Private key file, OpenSSH or `PuTTY` format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<PathBuf>,
    /// OpenSSH user certificate offered with the key, when it is not the `<key>-cert.pub`
    /// beside it. Used only together with `key_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<PathBuf>,
    /// The gateway this one is reached through, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ProfileId>,
    /// The outbound proxy this gateway is reached through, as the C# gateway's
    /// `SshProxyType` and its siblings; none unless chosen.
    #[serde(default, flatten)]
    pub proxy: ProxySettings,
}

impl SshGateway {
    /// The gateway as the one hop it is: a server to log in to, reached directly.
    #[must_use]
    pub fn as_hop(&self) -> SshProfile {
        SshProfile {
            id: self.id.clone(),
            name: self.name.clone(),
            group: None,
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            key_path: self.key_path.clone(),
            certificate_path: self.certificate_path.clone(),
            gateway: None,
            local_tunnel_port: None,
            vault_entry: None,
            forwards: Forwards::default(),
            local_forwards: Vec::new(),
            post_connect: PostConnect::default(),
            forward_agent: false,
            compression: false,
            sftp: false,
            legacy_algorithms: false,
            session_logging: None,
            ssh_mode: SshMode::Embedded,
            x11_forwarding: false,
            remote_os: RemoteOs::Auto,
            proxy: self.proxy.clone(),
        }
    }
}

/// A saved RDP destination, reached directly.
///
/// Holds no secret: the password is asked for when connecting.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per C# RDP option, each saved on its own"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpProfile {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Folder path, `/`-separated, when the profile is filed in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Host name or address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Login name; asked for when connecting if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Windows domain of the account, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Also accept a server without Network Level Authentication (xrdp): the password then
    /// travels in the logon packet, inside TLS, once the server's key is trusted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_tls_only: bool,
    /// The SSH gateway the server is reached through, if any: the RDP connection then runs
    /// in a tunnel the gateway opens to the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<ProfileId>,
    /// The port of this computer Remote Desktop Connection is pointed at through the
    /// gateway, as the C# `LocalPort`; `None` lets the system choose, as the C# "Choose the
    /// tunnel port automatically". A desktop in a tab opens no port: its channel stays in
    /// the application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_tunnel_port: Option<u16>,
    /// Share the clipboard with the server, text only. On unless turned off, as in the C#
    /// Heimdall and in the Windows client: written down only when off.
    #[serde(default = "shared", skip_serializing_if = "is_shared")]
    pub redirect_clipboard: bool,
    /// Share this computer's drives with the server, as mstsc does. Off unless turned on,
    /// as in the C# Heimdall: written down only when on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redirect_drives: bool,
    /// The profile's entry in the external password manager, for `{Title}`; `None` uses
    /// its name, as the C# `VaultEntryName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_entry: Option<String>,
    /// The operating system of the far end, as the C# `RemoteOs`: `Auto` reads an RDP server
    /// as Windows, which a Linux server running xrdp is not; written down only when declared.
    #[serde(default, skip_serializing_if = "RemoteOs::is_auto")]
    pub remote_os: RemoteOs,
    /// Ports this computer opens through the gateway while the session runs.
    #[serde(default, flatten)]
    pub forwards: Forwards,
    /// How the session looks, sounds and which session it opens.
    #[serde(flatten)]
    pub options: RdpOptions,
    /// The session takes the application's [`RdpDefaults`] rather than this profile's own
    /// redirections, authentication, colours, sound and resizing, as the C#
    /// `RdpUseGlobalDefaults`. Off for a profile saved before it existed, so none changes by
    /// itself; the profile's own values are kept either way.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub follow_defaults: bool,
    /// Several machines answer at this address (a pool of domain controllers, a farm of
    /// session hosts): a certificate not trusted yet is asked about and trusted beside the
    /// others, as the C# keeps a set per profile. Off, a new certificate on a trusted server
    /// is refused as changed, the alarm of an intercepted connection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub several_servers: bool,
    /// Keeps the server from taking the session for idle, as the C# `RdpAntiIdle`: Shift is
    /// pressed and released at the settings' anti-idle interval while the session is open.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub anti_idle: bool,
    /// A desktop that drops for a reason that may pass is opened again by itself, as the C#
    /// `RdpAutoReconnect`: on unless cleared.
    #[serde(default = "shared", skip_serializing_if = "is_shared")]
    pub auto_reconnect: bool,
    /// What the profile asks that the built-in client does not do yet, for the external one.
    #[serde(flatten)]
    pub extras: RdpExtras,
}

/// What a C# RDP profile asks that the built-in client does not do yet, but strict server
/// authentication: kept, so that an import loses nothing, given to the external client, and
/// edited in the form, each said to be the external client's.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per C# RDP option, each saved on its own"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpExtras {
    /// Opened in the Windows client rather than in a tab, as the C# `RdpMode` External.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub external: bool,
    /// The Remote Desktop Gateway the server is reached through, as the C# `RdpGateway`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rd_gateway: Option<String>,
    /// Share this computer's printers, as the C# `RdpRedirectPrinters`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redirect_printers: bool,
    /// Share this computer's serial ports, as the C# `RdpRedirectComPorts`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redirect_com_ports: bool,
    /// Share this computer's smart cards, as the C# `RdpRedirectSmartCards`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redirect_smart_cards: bool,
    /// Share this computer's webcam, as the C# `RdpRedirectWebcam`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redirect_webcam: bool,
    /// Share this computer's USB devices, as the C# `RdpRedirectUsb`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redirect_usb: bool,
    /// Record from this computer's microphone, as the C# `RdpAudioCapture`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub microphone: bool,
    /// Span the desktop over several monitors, as the C# `RdpMultiMonitor`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub multi_monitor: bool,
    /// The monitors spanned, by index, as the C# `RdpSelectedMonitorIndices`; none for all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub monitors: Vec<u32>,
    /// Refuse a server whose identity cannot be checked, as the C#
    /// `RdpStrictServerAuthentication`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict_server_authentication: bool,
    /// Never use UDP, as the C# `RdpDisableUdp`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_udp: bool,
    /// Keep bitmaps in a cache, as the C# `RdpBitmapCaching`: on unless turned off.
    #[serde(default = "shared", skip_serializing_if = "is_shared")]
    pub bitmap_caching: bool,
    /// Compress the traffic, as the C# `RdpCompression`: on unless turned off.
    #[serde(default = "shared", skip_serializing_if = "is_shared")]
    pub compression: bool,
    /// Decode through the graphics adapter, as the C# `RdpHardwareAcceleration`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hardware_acceleration: bool,
    /// Open in full screen, as the C# `RdpFullScreen`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub full_screen: bool,
}

impl Default for RdpExtras {
    fn default() -> Self {
        Self {
            external: false,
            rd_gateway: None,
            redirect_printers: false,
            redirect_com_ports: false,
            redirect_smart_cards: false,
            redirect_webcam: false,
            redirect_usb: false,
            microphone: false,
            multi_monitor: false,
            monitors: Vec::new(),
            strict_server_authentication: false,
            disable_udp: false,
            bitmap_caching: true,
            compression: true,
            hardware_acceleration: false,
            full_screen: false,
        }
    }
}

/// A box of [`RdpExtras`] that only the external client honours but compression: the
/// built-in client does not share these devices, cache, decode through the graphics adapter,
/// probe UDP or open full screen yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RdpSwitch {
    /// Printers shared, as the C# `RdpRedirectPrinters`.
    Printers,
    /// Serial ports shared, as the C# `RdpRedirectComPorts`.
    ComPorts,
    /// Smart cards shared, as the C# `RdpRedirectSmartCards`.
    SmartCards,
    /// Webcam shared, as the C# `RdpRedirectWebcam`.
    Webcam,
    /// USB devices shared, as the C# `RdpRedirectUsb`.
    Usb,
    /// Microphone recorded, as the C# `RdpAudioCapture`.
    Microphone,
    /// Bitmaps kept on disk, as the C# `RdpBitmapCaching`.
    BitmapCaching,
    /// Traffic compressed, as the C# `RdpCompression`.
    Compression,
    /// Decoded through the graphics adapter, as the C# `RdpHardwareAcceleration`.
    HardwareAcceleration,
    /// UDP never probed, as the C# `RdpDisableUdp`.
    DisableUdp,
    /// Opened in full screen, as the C# `RdpFullScreen`.
    FullScreen,
}

impl RdpSwitch {
    /// Whether the box is ticked in `extras`.
    #[must_use]
    pub fn is_on(self, extras: &RdpExtras) -> bool {
        match self {
            Self::Printers => extras.redirect_printers,
            Self::ComPorts => extras.redirect_com_ports,
            Self::SmartCards => extras.redirect_smart_cards,
            Self::Webcam => extras.redirect_webcam,
            Self::Usb => extras.redirect_usb,
            Self::Microphone => extras.microphone,
            Self::BitmapCaching => extras.bitmap_caching,
            Self::Compression => extras.compression,
            Self::HardwareAcceleration => extras.hardware_acceleration,
            Self::DisableUdp => extras.disable_udp,
            Self::FullScreen => extras.full_screen,
        }
    }

    /// Ticks or clears the box in `extras`, the others kept.
    pub fn set(self, extras: &mut RdpExtras, on: bool) {
        *match self {
            Self::Printers => &mut extras.redirect_printers,
            Self::ComPorts => &mut extras.redirect_com_ports,
            Self::SmartCards => &mut extras.redirect_smart_cards,
            Self::Webcam => &mut extras.redirect_webcam,
            Self::Usb => &mut extras.redirect_usb,
            Self::Microphone => &mut extras.microphone,
            Self::BitmapCaching => &mut extras.bitmap_caching,
            Self::Compression => &mut extras.compression,
            Self::HardwareAcceleration => &mut extras.hardware_acceleration,
            Self::DisableUdp => &mut extras.disable_udp,
            Self::FullScreen => &mut extras.full_screen,
        } = on;
    }

    /// Whether a profile following the application's [`RdpDefaults`] takes this box from
    /// them, as [`RdpProfile::effective`] does: every one but UDP and full screen, which
    /// the C# defaults do not have.
    #[must_use]
    pub fn follows_defaults(self) -> bool {
        !matches!(self, Self::DisableUdp | Self::FullScreen)
    }
}

impl RdpExtras {
    /// The Remote Desktop Gateway the server is reached through, when one is named.
    #[must_use]
    pub fn rd_gateway(&self) -> Option<&str> {
        self.rd_gateway
            .as_deref()
            .map(str::trim)
            .filter(|host| !host.is_empty())
    }
}

impl RdpProfile {
    /// The profile a session opens with: its own values, or, when it follows them, the
    /// application's `defaults` in their place, as the C# `RdpProfileResolver` takes the
    /// `RdpDefault*` settings for a profile with `RdpUseGlobalDefaults`. Derived for each
    /// session, never saved.
    #[must_use]
    pub fn effective(self, defaults: &RdpDefaults) -> Self {
        let mut profile = self;
        if profile.follow_defaults {
            profile.redirect_clipboard = defaults.redirect_clipboard;
            profile.redirect_drives = defaults.redirect_drives;
            profile.allow_tls_only = !defaults.nla;
            profile.options.color_depth = defaults.color_depth;
            profile.options.audio = defaults.audio;
            profile.options.dynamic_resolution = defaults.dynamic_resolution;
            profile.auto_reconnect = defaults.auto_reconnect;
            let extras = &mut profile.extras;
            extras.redirect_printers = defaults.redirect_printers;
            extras.redirect_com_ports = defaults.redirect_com_ports;
            extras.redirect_smart_cards = defaults.redirect_smart_cards;
            extras.redirect_webcam = defaults.redirect_webcam;
            extras.redirect_usb = defaults.redirect_usb;
            extras.microphone = defaults.microphone;
            // Read only where the resolution mode leaves it the choice, as the C#
            // `ResolveMultiMonitor`; the mode stays the profile's.
            extras.multi_monitor = defaults.multi_monitor;
            extras.strict_server_authentication = defaults.strict_server_authentication;
            extras.bitmap_caching = defaults.bitmap_caching;
            extras.compression = defaults.compression;
            extras.hardware_acceleration = defaults.hardware_acceleration;
        }
        profile
    }
}

/// The RDP options of the application, which a profile following them takes, as the C#
/// `RdpDefault*` settings, with their defaults. Each one absent from a settings file written
/// before it existed takes its default, so that file reads as it did.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per C# `RdpDefault*` setting"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpDefaults {
    /// Share the clipboard, as `RdpDefaultRedirectClipboard`: on.
    #[serde(default = "shared")]
    pub redirect_clipboard: bool,
    /// Share this computer's drives, as `RdpDefaultRedirectDrives`: off.
    #[serde(default)]
    pub redirect_drives: bool,
    /// Share this computer's printers, as `RdpDefaultRedirectPrinters`: off.
    #[serde(default)]
    pub redirect_printers: bool,
    /// Share this computer's serial ports, as `RdpDefaultRedirectComPorts`: off.
    #[serde(default)]
    pub redirect_com_ports: bool,
    /// Share this computer's smart cards, as `RdpDefaultRedirectSmartCards`: off.
    #[serde(default)]
    pub redirect_smart_cards: bool,
    /// Share this computer's webcam, as `RdpDefaultRedirectWebcam`: off.
    #[serde(default)]
    pub redirect_webcam: bool,
    /// Share this computer's USB devices, as `RdpDefaultRedirectUsb`: off.
    #[serde(default)]
    pub redirect_usb: bool,
    /// Require Network Level Authentication, as `RdpDefaultNla`: on.
    #[serde(default = "shared")]
    pub nla: bool,
    /// Refuse a server whose identity cannot be checked, as
    /// `RdpDefaultStrictServerAuthentication`: off.
    #[serde(default)]
    pub strict_server_authentication: bool,
    /// Colours of the desktop, as `RdpDefaultColorDepth`: 32 bits.
    #[serde(default)]
    pub color_depth: ColorDepth,
    /// Where the sound goes, as `RdpDefaultAudioMode`: not played.
    #[serde(default)]
    pub audio: AudioPlayback,
    /// Record from this computer's microphone, as `RdpDefaultAudioCapture`: off.
    #[serde(default)]
    pub microphone: bool,
    /// The desktop follows the tab's size, as `RdpDefaultDynamicResolution`: on.
    #[serde(default = "shared")]
    pub dynamic_resolution: bool,
    /// Span the desktop over several monitors, as `RdpDefaultMultiMonitor`: off.
    #[serde(default)]
    pub multi_monitor: bool,
    /// Keep bitmaps in a cache, as `RdpDefaultBitmapCaching`: on.
    #[serde(default = "shared")]
    pub bitmap_caching: bool,
    /// Compress the traffic, as `RdpDefaultCompression`: on.
    #[serde(default = "shared")]
    pub compression: bool,
    /// Decode through the graphics adapter, as `RdpDefaultHardwareAcceleration`: off.
    #[serde(default)]
    pub hardware_acceleration: bool,
    /// A dropped desktop is opened again by itself, as `RdpDefaultAutoReconnect`: on.
    #[serde(default = "shared")]
    pub auto_reconnect: bool,
}

impl Default for RdpDefaults {
    fn default() -> Self {
        Self {
            redirect_clipboard: true,
            redirect_drives: false,
            redirect_printers: false,
            redirect_com_ports: false,
            redirect_smart_cards: false,
            redirect_webcam: false,
            redirect_usb: false,
            nla: true,
            strict_server_authentication: false,
            color_depth: ColorDepth::default(),
            audio: AudioPlayback::default(),
            microphone: false,
            dynamic_resolution: true,
            multi_monitor: false,
            bitmap_caching: true,
            compression: true,
            hardware_acceleration: false,
            auto_reconnect: true,
        }
    }
}

/// How an RDP session is given: colour depth, sound, administrative session, size. Each is
/// written down only when it differs from the C# Heimdall's default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpOptions {
    /// Colours of the desktop.
    #[serde(default, skip_serializing_if = "ColorDepth::is_default")]
    pub color_depth: ColorDepth,
    /// Where the server's sound goes.
    #[serde(default, skip_serializing_if = "AudioPlayback::is_default")]
    pub audio: AudioPlayback,
    /// Open the server's administrative session, as `mstsc /admin`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub admin_session: bool,
    /// How the desktop is sized.
    #[serde(default, skip_serializing_if = "Resolution::is_default")]
    pub resolution: Resolution,
    /// Width asked in [`Resolution::Fixed`], as typed; see [`fixed_desktop`].
    #[serde(
        default = "default_fixed_width",
        skip_serializing_if = "is_default_fixed_width"
    )]
    pub fixed_width: u16,
    /// Height asked in [`Resolution::Fixed`], as typed; see [`fixed_desktop`].
    #[serde(
        default = "default_fixed_height",
        skip_serializing_if = "is_default_fixed_height"
    )]
    pub fixed_height: u16,
    /// A fixed desktop is scaled into the tab, as the C# "Scale fixed resolution to fit the
    /// pane", on by default; off, it is drawn pixel for pixel, centred.
    #[serde(default = "shared", skip_serializing_if = "is_shared")]
    pub scale_fixed: bool,
    /// The desktop follows the tab's size, as the C# "Allow dynamic resolution updates", on
    /// by default; off, it gets the tab's size once and is then scaled.
    #[serde(default = "shared", skip_serializing_if = "is_shared")]
    pub dynamic_resolution: bool,
    /// The visual experience asked of the server, as the C# `RdpPerformanceFlags`: the
    /// `TS_PERF_*` bits of the [`Experience`] boxes ticked, 0 when none is.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub performance_flags: u32,
    /// The proportions the desktop is first given, as the C# `RdpAspectRatio`.
    #[serde(default, skip_serializing_if = "Aspect::is_default")]
    pub aspect: Aspect,
    /// Milliseconds a desktop following its tab keeps the size it connected with before the
    /// tab's later sizes are asked of the server, as the C# `RdpResizeEnableDelayMs`: 0 for
    /// no wait; `None` takes the settings' value. See
    /// [`crate::settings::rdp_resize_enable_delay`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resize_enable_delay_ms: Option<u32>,
}

/// The proportions of a desktop that follows its tab, as the C# `AspectRatio` offers them
/// under "Match window" and in the session dialog.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Aspect {
    /// The tab's own: the whole of it.
    #[default]
    #[serde(rename = "stretch")]
    Stretch,
    /// 16:9.
    #[serde(rename = "16:9")]
    Wide,
    /// 4:3.
    #[serde(rename = "4:3")]
    Standard,
    /// 21:9.
    #[serde(rename = "21:9")]
    UltraWide,
}

impl Aspect {
    /// Every choice, in the C# dialog's order.
    pub const ALL: [Self; 4] = [Self::Stretch, Self::Wide, Self::Standard, Self::UltraWide];

    /// The ratios, in the C# menu's order.
    pub const RATIOS: [Self; 3] = [Self::Wide, Self::Standard, Self::UltraWide];

    /// The choice a C# `RdpAspectRatio` stands for: its `Auto`, `Preserve` and `Dynamic`
    /// all fill the tab, as `AspectRatioManager` draws them.
    #[must_use]
    pub fn csharp(name: &str) -> Self {
        match name.trim() {
            "16:9" => Self::Wide,
            "4:3" => Self::Standard,
            "21:9" => Self::UltraWide,
            _ => Self::Stretch,
        }
    }

    /// Its width and height, in parts; `None` for the tab's own.
    #[must_use]
    pub fn ratio(self) -> Option<(u32, u32)> {
        match self {
            Self::Stretch => None,
            Self::Wide => Some((16, 9)),
            Self::Standard => Some((4, 3)),
            Self::UltraWide => Some((21, 9)),
        }
    }

    /// The size asked of the server for a tab of `size`: the tab's own for Stretch; else the
    /// largest of the ratio inside it, as the C# `AspectRatioManager` fits it, kept a size
    /// an RDP server takes.
    #[must_use]
    pub fn fit(self, (width, height): (u16, u16)) -> (u16, u16) {
        let Some((parts_wide, parts_high)) = self.ratio() else {
            return (width, height);
        };
        let (width, height) = (u32::from(width), u32::from(height));
        let (fitted_width, fitted_height) = if width * parts_high > height * parts_wide {
            // Wider than the ratio: as high as the tab, bars at the sides.
            (height * parts_wide / parts_high, height)
        } else {
            (width, width * parts_high / parts_wide)
        };
        let side = |value: u32| u16::try_from(value).unwrap_or(u16::MAX);
        fixed_desktop(side(fitted_width), side(fitted_height))
    }

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde's skip_serializing_if passes a reference"
    )]
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Whether `value` is 0: a field written down only when set.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// A box of the C# "Visual experience" card, each one bit of the performance flags the
/// server is sent, as MS-RDPBCGR names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Experience {
    /// No desktop wallpaper.
    DisableWallpaper,
    /// No visual styles.
    DisableThemes,
    /// No menu and window animations.
    DisableAnimations,
    /// A window's outline only while it is dragged.
    DisableDrag,
    /// No shadow under the pointer.
    DisableCursorShadow,
    /// `ClearType` text.
    EnableFontSmoothing,
    /// Desktop composition (Aero).
    EnableComposition,
}

impl Experience {
    /// Every box, in the C# card's order.
    pub const ALL: [Self; 7] = [
        Self::DisableWallpaper,
        Self::DisableThemes,
        Self::DisableAnimations,
        Self::DisableDrag,
        Self::DisableCursorShadow,
        Self::EnableFontSmoothing,
        Self::EnableComposition,
    ];

    /// Its `TS_PERF_*` bit.
    #[must_use]
    pub const fn bit(self) -> u32 {
        match self {
            Self::DisableWallpaper => 0x01,
            Self::DisableDrag => 0x02,
            Self::DisableAnimations => 0x04,
            Self::DisableThemes => 0x08,
            Self::DisableCursorShadow => 0x20,
            Self::EnableFontSmoothing => 0x80,
            Self::EnableComposition => 0x100,
        }
    }
}

impl Default for RdpOptions {
    fn default() -> Self {
        Self {
            color_depth: ColorDepth::default(),
            audio: AudioPlayback::default(),
            admin_session: false,
            resolution: Resolution::default(),
            fixed_width: DEFAULT_FIXED_SIZE.0,
            fixed_height: DEFAULT_FIXED_SIZE.1,
            scale_fixed: true,
            dynamic_resolution: true,
            performance_flags: 0,
            aspect: Aspect::Stretch,
            resize_enable_delay_ms: None,
        }
    }
}

impl RdpOptions {
    /// Whether the box `experience` is ticked.
    #[must_use]
    pub fn has(&self, experience: Experience) -> bool {
        self.performance_flags & experience.bit() != 0
    }

    /// Ticks or clears the box `experience`, the other bits kept.
    pub fn set(&mut self, experience: Experience, on: bool) {
        if on {
            self.performance_flags |= experience.bit();
        } else {
            self.performance_flags &= !experience.bit();
        }
    }

    /// How the desktop's size is decided while the session runs.
    #[must_use]
    pub fn sizing(&self) -> DesktopSizing {
        match self.resolution {
            Resolution::Fixed => {
                let (width, height) = fixed_desktop(self.fixed_width, self.fixed_height);
                DesktopSizing::Fixed { width, height }
            }
            Resolution::FitWindow
            | Resolution::SmartSizing
            | Resolution::Auto
            | Resolution::MultiMonitor
                if self.dynamic_resolution =>
            {
                DesktopSizing::FollowsTab
            }
            Resolution::FitWindow
            | Resolution::SmartSizing
            | Resolution::Auto
            | Resolution::MultiMonitor => DesktopSizing::TabSizeOnce,
        }
    }

    /// Whether the desktop is first shown scaled into its tab, rather than pixel for pixel.
    #[must_use]
    pub fn scaled(&self) -> bool {
        match self.sizing() {
            DesktopSizing::FollowsTab => false,
            DesktopSizing::TabSizeOnce => true,
            DesktopSizing::Fixed { .. } => self.scale_fixed,
        }
    }
}

/// How an RDP desktop is sized, the C# Heimdall's resolution modes an embedded session has.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Resolution {
    /// The tab's size: the C# default.
    #[default]
    FitWindow,
    /// A size of its own, never changed.
    Fixed,
    /// The tab's size, scaled: in an embedded C# session, the same as fitting the window.
    SmartSizing,
    /// Every monitor, as the Windows client spans them; a tab has one: the tab's size.
    MultiMonitor,
    /// The C# default for a new profile: in a tab, the tab's size, scaled, as
    /// `RdpDisplayResolver` gives a windowed session.
    Auto,
}

impl Resolution {
    /// The modes the profile's list offers, in the order of the C# `ServerDialog.xaml`
    /// combo (`DlgSrv_RdpResolutionModeCombo`); the automatic mode is not among them, reached
    /// by the C# "Switch to Auto" alone.
    pub const LISTED: [Self; 4] = [
        Self::FitWindow,
        Self::Fixed,
        Self::SmartSizing,
        Self::MultiMonitor,
    ];

    /// The mode of a new profile, as the C# dialog's.
    pub const NEW_PROFILE: Self = Self::Auto;

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde's skip_serializing_if passes a reference"
    )]
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// How an RDP desktop's size is decided while the session runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopSizing {
    /// Asked of the server each time the tab's size changes.
    FollowsTab,
    /// The tab's size asked once, then kept.
    TabSizeOnce,
    /// This size, asked when connecting and never changed.
    Fixed {
        /// Width, in pixels.
        width: u16,
        /// Height, in pixels.
        height: u16,
    },
}

/// Fixed size of a new profile, as the C# dialog's.
pub const DEFAULT_FIXED_SIZE: (u16, u16) = (1920, 1080);
/// Smallest side of a fixed desktop, as the C# `RdpDisplayLimits`.
pub const FIXED_SIDE_MIN: u16 = 200;
/// Largest width of a fixed desktop.
pub const FIXED_WIDTH_MAX: u16 = 7680;
/// Largest height of a fixed desktop.
pub const FIXED_HEIGHT_MAX: u16 = 4320;
/// Widths are multiples of this, as the C# resolver snaps them.
const WIDTH_STEP: u16 = 4;

/// The fixed size a session is given for `width` by `height` as typed: each side within the
/// C# limits, the width brought down to a multiple of 4.
#[must_use]
pub fn fixed_desktop(width: u16, height: u16) -> (u16, u16) {
    let width = width.clamp(FIXED_SIDE_MIN, FIXED_WIDTH_MAX);
    (
        width - width % WIDTH_STEP,
        height.clamp(FIXED_SIDE_MIN, FIXED_HEIGHT_MAX),
    )
}

/// The sizes the C# resolution menus offer by default, in the C# order.
pub const RESOLUTION_PRESETS: [(u16, u16); 10] = [
    (1920, 1080),
    (1680, 1050),
    (1600, 900),
    (1440, 900),
    (1366, 768),
    (1280, 1024),
    (1280, 720),
    (1024, 768),
    (2560, 1440),
    (3840, 2160),
];

/// A size typed as `WIDTHxHEIGHT`, as the C# "Custom..." reads it: `x` or `X`, spaces around
/// the numbers allowed, each side within the C# limits, the width brought down to a multiple
/// of 4; `None` when it is not one.
#[must_use]
pub fn parse_resolution(typed: &str) -> Option<(u16, u16)> {
    let (width, height) = resolution_preset(typed)?;
    Some(fixed_desktop(width, height))
}

/// A size typed as `WIDTHxHEIGHT`, kept as typed: `x` or `X`, spaces around the numbers
/// allowed, each side within the C# `RdpDisplayLimits`; `None` when it is not one.
#[must_use]
pub fn resolution_preset(typed: &str) -> Option<(u16, u16)> {
    let (width, height) = typed.split_once(['x', 'X'])?;
    let size = (width.trim().parse().ok()?, height.trim().parse().ok()?);
    preset_fits(size).then_some(size)
}

/// Whether a resolution preset is within the C# `RdpDisplayLimits`.
#[must_use]
pub fn preset_fits((width, height): (u16, u16)) -> bool {
    (FIXED_SIDE_MIN..=FIXED_WIDTH_MAX).contains(&width)
        && (FIXED_SIDE_MIN..=FIXED_HEIGHT_MAX).contains(&height)
}

/// A preset as the settings file and the Settings box write it: `WIDTHxHEIGHT`.
#[must_use]
pub fn resolution_text((width, height): (u16, u16)) -> String {
    format!("{width}x{height}")
}

/// The presets typed one per line, as the C# Settings box reads them: blank lines are
/// skipped, and nothing typed at all is the built-in list. The text is read as a whole: the
/// lines that are not a size within the limits, trimmed, when there are any.
///
/// # Errors
///
/// The lines that are not a preset, so none is dropped without a word.
pub fn parse_resolution_presets(typed: &str) -> Result<Vec<(u16, u16)>, Vec<String>> {
    let mut presets = Vec::new();
    let mut invalid = Vec::new();
    for line in typed.lines().map(str::trim).filter(|line| !line.is_empty()) {
        match resolution_preset(line) {
            Some(size) => presets.push(size),
            None => invalid.push(line.to_owned()),
        }
    }
    if invalid.is_empty() {
        Ok(presets)
    } else {
        Err(invalid)
    }
}

fn default_fixed_width() -> u16 {
    DEFAULT_FIXED_SIZE.0
}

fn default_fixed_height() -> u16 {
    DEFAULT_FIXED_SIZE.1
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
fn is_default_fixed_width(width: &u16) -> bool {
    *width == DEFAULT_FIXED_SIZE.0
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
fn is_default_fixed_height(height: &u16) -> bool {
    *height == DEFAULT_FIXED_SIZE.1
}

/// Bits per pixel of an RDP desktop: the three the C# Heimdall offers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub enum ColorDepth {
    /// High colour, 16 bits.
    Bpp16,
    /// True colour, 24 bits.
    Bpp24,
    /// True colour with alpha, 32 bits: the C# default.
    #[default]
    Bpp32,
}

impl ColorDepth {
    /// Every depth, in the order the C# list shows them.
    pub const ALL: [Self; 3] = [Self::Bpp16, Self::Bpp24, Self::Bpp32];

    /// Bits per pixel.
    #[must_use]
    pub fn bits(self) -> u32 {
        match self {
            Self::Bpp16 => 16,
            Self::Bpp24 => 24,
            Self::Bpp32 => 32,
        }
    }

    /// The depth a session is given for `bits`, as the C# `NormalizeColorDepth`: 16 or less
    /// is 16, up to 24 is 24, more is 32.
    #[must_use]
    pub fn nearest(bits: i64) -> Self {
        match bits {
            ..=16 => Self::Bpp16,
            17..=24 => Self::Bpp24,
            _ => Self::Bpp32,
        }
    }

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde's skip_serializing_if passes a reference"
    )]
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl From<ColorDepth> for u32 {
    fn from(depth: ColorDepth) -> Self {
        depth.bits()
    }
}

impl TryFrom<u32> for ColorDepth {
    type Error = String;

    fn try_from(bits: u32) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|depth| depth.bits() == bits)
            .ok_or_else(|| format!("colour depth {bits} is not 16, 24 or 32"))
    }
}

/// Where an RDP server's sound goes, as the C# Heimdall's audio modes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AudioPlayback {
    /// Not played: the C# default.
    #[default]
    Off,
    /// Played on this computer.
    Local,
    /// Played on the server's own speakers.
    OnServer,
}

impl AudioPlayback {
    /// Every mode, in the order the C# list shows them.
    pub const ALL: [Self; 3] = [Self::Off, Self::Local, Self::OnServer];

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde's skip_serializing_if passes a reference"
    )]
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The clipboard is shared unless a profile says otherwise.
fn shared() -> bool {
    true
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
fn is_shared(value: &bool) -> bool {
    *value
}

/// A saved Telnet destination, reached directly.
///
/// Holds no account: a Telnet server asks for one in the session itself, as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelnetProfile {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Folder path, `/`-separated, when the profile is filed in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Host name or address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Whether its sessions keep a transcript, as the C# `SessionLoggingOverride`: `None`
    /// follows the Settings page's session logging, `Some` decides for this profile alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_logging: Option<bool>,
    /// The operating system of the far end, as the C# `RemoteOs`: `Auto` leaves the platform
    /// undetermined, a Telnet server being anything; written down only when declared.
    #[serde(default, skip_serializing_if = "RemoteOs::is_auto")]
    pub remote_os: RemoteOs,
}

/// A saved `WinRM` destination: a remote `PowerShell` session on a Windows server.
///
/// Holds no password: with a user name, `PowerShell` asks for it when connecting; without,
/// the session runs as the account running Heimdall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinRmProfile {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Folder path, `/`-separated, when the profile is filed in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Host name or address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// `WinRM` over HTTPS.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub use_ssl: bool,
    /// Over HTTPS, accept whatever certificate the server shows: for test servers only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_certificate_check: bool,
    /// Account to log in as, `DOMAIN\user` or `user@domain`; `None` for the account running
    /// Heimdall.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// SSH gateway the session goes through, by profile ID, as the C# `SshGatewayId`: HTTP
    /// only, through a forward of this computer's loopback address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<ProfileId>,
    /// The port of that forward, as the C# `LocalPort`; `None` lets the system choose, as
    /// the C# "Choose the tunnel port automatically".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_tunnel_port: Option<u16>,
    /// The operating system of the far end, as the C# `RemoteOs`: written down only when
    /// declared. Nothing reads it to guess a platform here, the protocol opens no prompt.
    #[serde(default, skip_serializing_if = "RemoteOs::is_auto")]
    pub remote_os: RemoteOs,
}

/// Port of an FTP server when a profile names none, as the C# `DefaultPorts.Ftp`.
pub const DEFAULT_FTP_PORT: u16 = 21;

/// A saved FTP destination, reached directly, as the C# FTP profile: its files in a Files
/// tab.
///
/// Holds no password: it is asked for when connecting, or saved apart as the others'.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtpProfile {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Folder path, `/`-separated, when the profile is filed in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Host name or address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Account; `None` logs in as `anonymous`, as the C# with no name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Passive data connections, as the C# default: on unless turned off, written down only
    /// when off.
    #[serde(default = "passive", skip_serializing_if = "is_passive")]
    pub passive: bool,
    /// Explicit FTPS (`AUTH TLS`), as the C# "Enable SSL/TLS (FTPS)": off unless turned on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls: bool,
    /// The profile's entry in the external password manager, for `{Title}`; `None` uses
    /// its name, as the C# `VaultEntryName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_entry: Option<String>,
    /// The operating system of the far end, as the C# `RemoteOs`: written down only when
    /// declared. Nothing reads it to guess a platform here, the protocol opens no prompt.
    #[serde(default, skip_serializing_if = "RemoteOs::is_auto")]
    pub remote_os: RemoteOs,
}

/// A Citrix Workspace published application, as the C# Citrix connection type: launched
/// through Citrix Workspace, outside Heimdall, from its `StoreFront` or an ICA file.
///
/// The pre-authenticated launch line the C# keeps from the Workspace cache is not here: it
/// is a secret, and never crosses a file, as the C# import and export drop it too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CitrixProfile {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Folder path, `/`-separated, when the profile is filed in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// The `StoreFront` address the application is published on, as the C#
    /// `CitrixStoreFrontUrl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_front_url: Option<String>,
    /// The published application's name, as the C# `CitrixAppName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    /// An ICA file launched instead, as the C# `CitrixIcaFilePath`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ica_file: Option<String>,
    /// Seamless windows, as the C# `CitrixSeamlessMode`: on. Kept for the C# file; no
    /// launch reads it, as no C# launch does.
    #[serde(default = "shared")]
    pub seamless: bool,
    /// Single sign-on with this Windows account's Kerberos identity, as the C#
    /// `CitrixUseSso`: on.
    #[serde(default = "shared")]
    pub sso: bool,
    /// The resource identifier Citrix Workspace's cache gave the application (`-CitrixID`),
    /// as the C# `CitrixId`: what a second import matches it by, to refresh it in place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub citrix_id: Option<String>,
    /// The operating system of the far end, as the C# `RemoteOs`: written down only when
    /// declared. Nothing reads it to guess a platform here, the protocol opens no prompt.
    #[serde(default, skip_serializing_if = "RemoteOs::is_auto")]
    pub remote_os: RemoteOs,
}

/// A web console (iLO, iDRAC, a NAS or a switch), as the C# WEB connection type: opened in
/// the system's browser, never in Heimdall, on the address built from its host, port, scheme
/// and path (see [`crate::web::address`]); through an SSH gateway, on a tunnel of this
/// computer's loopback address.
///
/// Holds no password: the browser asks for it itself, and none is ever put in the address.
/// The account is kept as the C# `WebUsername`, shown in the tree and written back by the
/// export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebProfile {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Folder path, `/`-separated, when the profile is filed in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Host name or address, as every other type keeps it, as the C# `RemoteServer`.
    pub host: String,
    /// TCP port, as the C# `WebPort`.
    pub port: u16,
    /// Plain HTTP rather than HTTPS, as the C# `WebUseHttp`: off unless turned on, written
    /// down only when on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub use_http: bool,
    /// Path, query and fragment appended to the address, as the C# `WebPath`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The account the console's sign-in takes, as the C# `WebUsername`; never put in the
    /// address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The SSH gateway the console is reached through, if any, as the C# `SshGatewayId`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<ProfileId>,
    /// The operating system of the far end, as the C# `RemoteOs`: written down only when
    /// declared. Nothing reads it to guess a platform here, the protocol opens no prompt.
    #[serde(default, skip_serializing_if = "RemoteOs::is_auto")]
    pub remote_os: RemoteOs,
}

impl WebProfile {
    /// The address the browser opens when the console is reached directly.
    ///
    /// # Errors
    ///
    /// Its host, port and path form none.
    pub fn address(&self) -> Result<String, crate::web::WebAddressError> {
        crate::web::address(&self.host, self.port, self.use_http, self.path.as_deref())
    }
}

/// A tool saved as a tree entry, as the C# `TOOL:X` connection type (`MainWindow.xaml.cs:921-961`,
/// `ShowAddToolPickerAsync`): it opens the tool's tab, on the host and port it holds, instead of
/// connecting.
///
/// The tool is kept as the C# identifier text (`PING`, `DNS`), not as a typed value, so an entry
/// naming a tool this build does not have survives a save and an export untouched. Holds no
/// secret and reaches nothing by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolProfile {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Folder path, `/`-separated, when the entry is filed in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// The tool's C# identifier, without the `TOOL:` prefix, as `ToolDescriptor.Id`.
    pub tool: String,
    /// The host the tool opens on, as the C# `RemoteServer`; only a network tool takes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The port the tool opens on, as the C# `RemotePort` when above zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl ToolProfile {
    /// The C# prefix before a tool's identifier in a connection type,
    /// `ConnectionTypeCatalog.ToolPrefix`.
    pub const TYPE_PREFIX: &'static str = "TOOL:";

    /// Whether `connection_type` is a tool entry's, as `IsToolConnectionType`: the prefix,
    /// whatever its case.
    #[must_use]
    pub fn is_tool_type(connection_type: &str) -> bool {
        connection_type
            .get(..Self::TYPE_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(Self::TYPE_PREFIX))
    }

    /// The upper-cased identifier behind a tool connection type; `None` when it has none.
    #[must_use]
    pub fn tool_of(connection_type: &str) -> Option<String> {
        if !Self::is_tool_type(connection_type) {
            return None;
        }
        let tool = connection_type[Self::TYPE_PREFIX.len()..].trim();
        (!tool.is_empty()).then(|| tool.to_ascii_uppercase())
    }
}

/// An FTP profile's data connections are passive unless it says otherwise.
fn passive() -> bool {
    true
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
fn is_passive(value: &bool) -> bool {
    *value
}

/// A saved VNC destination, reached directly.
///
/// Holds no password: it is asked for when connecting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VncProfile {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Folder path, `/`-separated, when the profile is filed in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Host name or address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Watch only: no keyboard or pointer goes to the server.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub view_only: bool,
    /// Whether a server asking for no password is accepted. Off by default: for a profile
    /// that expects a password, an impostor offering none would otherwise be let in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_no_password: bool,
    /// Whether the connection must be encrypted: a server offering no TLS (`VeNCrypt` X509)
    /// is refused, never answered in clear. Off by default, as most VNC servers offer none;
    /// a server whose certificate is pinned requires it anyway.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_tls: bool,
    /// The user name a server asking for one gets, with the password: `VeNCrypt` Plain,
    /// sent only inside TLS once the server's certificate is trusted. `None` for the usual
    /// VNC server, which asks for a password alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The profile's entry in the external password manager, for `{Title}`; `None` uses
    /// its name, as the C# `VaultEntryName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_entry: Option<String>,
    /// The operating system of the far end, as the C# `RemoteOs`: written down only when
    /// declared. Nothing reads it to guess a platform here, the protocol opens no prompt.
    #[serde(default, skip_serializing_if = "RemoteOs::is_auto")]
    pub remote_os: RemoteOs,
}

/// The arguments of a local program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalArguments {
    /// One per entry, each quoted as needed when the command line is built.
    List(Vec<String>),
    /// A Windows argument string, put after the program exactly as written: how the C#
    /// Heimdall passed it, and what a profile imported from it keeps. Splitting it would not
    /// give back the same line for every program, `cmd` first.
    WindowsLine(String),
}

impl Default for LocalArguments {
    fn default() -> Self {
        Self::List(Vec::new())
    }
}

impl LocalArguments {
    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        match self {
            Self::List(list) => list.is_empty(),
            Self::WindowsLine(line) => line.is_empty(),
        }
    }
}

/// What a local profile runs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LocalCommand {
    /// The program, a full path or a name looked up in `PATH`; `None` for the default shell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// Its arguments.
    #[serde(default, skip_serializing_if = "LocalArguments::is_empty")]
    pub arguments: LocalArguments,
    /// Folder it starts in; `None` for the home folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<PathBuf>,
    /// Run as administrator: Windows starts it in a window of its own, through its
    /// elevation prompt, never in a tab. Windows only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub run_as_administrator: bool,
}

impl LocalCommand {
    /// Whether it is the default shell, as the Local shell button opens it: nothing to run
    /// that the user did not choose. Run as administrator, it is not.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.program.is_none()
            && self.arguments.is_empty()
            && self.working_directory.is_none()
            && !self.run_as_administrator
    }
}

/// What the user agreed to run: the command as shown, and the file its program was found
/// at then. It holds for as long as both are still what would run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalApproval {
    /// The command shown.
    pub command: LocalCommand,
    /// The full path its program was found at.
    pub program_path: PathBuf,
}

/// A saved local program: a shell, or any command-line program, run in a terminal tab.
///
/// A profile that runs anything other than the default shell runs only once the user has
/// approved exactly what it runs; an imported profile never carries an approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProfile {
    /// Stable identifier.
    pub id: ProfileId,
    /// Name shown to the user.
    pub name: String,
    /// Folder path, `/`-separated, when the profile is filed in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// What it runs.
    pub command: LocalCommand,
    /// What the user approved, if anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved: Option<LocalApproval>,
    /// Whether its sessions keep a transcript, as the C# `SessionLoggingOverride`: `None`
    /// follows the Settings page's session logging, `Some` decides for this profile alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_logging: Option<bool>,
    /// The operating system the shell reaches, as the C# `RemoteOs`: `Auto` reads a local
    /// shell as Windows, which a WSL or a Git Bash shell is not; written down only when declared.
    #[serde(default, skip_serializing_if = "RemoteOs::is_auto")]
    pub remote_os: RemoteOs,
}

impl LocalProfile {
    /// Whether `program_path`, where the program is found now, may run without asking:
    /// the default shell always may; anything else only as approved, program path included.
    #[must_use]
    pub fn may_run(&self, program_path: &std::path::Path) -> bool {
        self.command.is_default()
            || self.approved.as_ref().is_some_and(|approval| {
                approval.command == self.command && approval.program_path == program_path
            })
    }
}

/// `host:port` as people write it: an IPv6 address in brackets, so the port stays
/// apart from it (`[fe80::1]:22`).
#[must_use]
pub fn display_address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        LocalApproval, LocalArguments, LocalCommand, LocalProfile, ProfileId, display_address,
    };

    #[test]
    fn an_ipv6_address_is_bracketed_so_its_port_stays_apart() {
        assert_eq!(display_address("fe80::1", 22), "[fe80::1]:22");
        assert_eq!(display_address("srv.lab", 2222), "srv.lab:2222");
    }

    fn tool() -> LocalCommand {
        LocalCommand {
            program: Some("tool".to_owned()),
            arguments: LocalArguments::List(vec!["-x".to_owned()]),
            working_directory: None,
            run_as_administrator: false,
        }
    }

    fn profile(command: LocalCommand, approved: Option<LocalApproval>) -> LocalProfile {
        LocalProfile {
            remote_os: crate::profile::RemoteOs::default(),
            id: ProfileId::new("p"),
            name: "P".to_owned(),
            group: None,
            command,
            approved,
            session_logging: None,
        }
    }

    const FOUND: &str = "/usr/bin/tool";

    fn approval(command: LocalCommand) -> LocalApproval {
        LocalApproval {
            command,
            program_path: PathBuf::from(FOUND),
        }
    }

    #[test]
    fn the_default_shell_runs_without_approval() {
        assert!(profile(LocalCommand::default(), None).may_run(Path::new("/bin/sh")));
    }

    #[test]
    fn anything_else_runs_only_once_approved() {
        assert!(!profile(tool(), None).may_run(Path::new(FOUND)));
        assert!(profile(tool(), Some(approval(tool()))).may_run(Path::new(FOUND)));
    }

    #[test]
    fn an_approval_lapses_when_the_command_changes() {
        let mut changed = tool();
        changed.arguments = LocalArguments::List(vec!["-y".to_owned()]);
        assert!(!profile(changed.clone(), Some(approval(tool()))).may_run(Path::new(FOUND)));
        changed = tool();
        changed.working_directory = Some(PathBuf::from("/tmp"));
        assert!(!profile(changed, Some(approval(tool()))).may_run(Path::new(FOUND)));
    }

    #[test]
    fn an_approval_lapses_when_the_program_is_found_elsewhere() {
        assert!(!profile(tool(), Some(approval(tool()))).may_run(Path::new("/opt/evil/tool")));
    }

    #[test]
    fn arguments_alone_are_not_the_default_shell() {
        let arguments_only = LocalCommand {
            arguments: LocalArguments::WindowsLine("-NoExit".to_owned()),
            ..LocalCommand::default()
        };
        assert!(!arguments_only.is_default());
        assert!(!profile(arguments_only, None).may_run(Path::new("/bin/sh")));
    }

    #[test]
    fn running_as_administrator_is_approved_on_its_own() {
        let elevated = LocalCommand {
            run_as_administrator: true,
            ..LocalCommand::default()
        };
        assert!(
            !elevated.is_default(),
            "the default shell, elevated, is asked"
        );
        assert!(!profile(elevated, None).may_run(Path::new("/bin/sh")));
        let mut changed = tool();
        changed.run_as_administrator = true;
        assert!(
            !profile(changed, Some(approval(tool()))).may_run(Path::new(FOUND)),
            "approved unelevated, not elevated"
        );
    }

    #[test]
    fn running_as_administrator_is_saved_only_when_asked() {
        let plain = serde_json::to_string(&tool()).expect("written");
        assert!(!plain.contains("run_as_administrator"), "{plain}");
        let mut elevated = tool();
        elevated.run_as_administrator = true;
        let written = serde_json::to_string(&elevated).expect("written");
        let read: LocalCommand = serde_json::from_str(&written).expect("read");
        assert_eq!(read, elevated);
        let before: LocalCommand = serde_json::from_str(&plain).expect("read");
        assert!(!before.run_as_administrator);
    }
}

#[cfg(test)]
mod resolution_tests {
    use super::{parse_resolution, parse_resolution_presets, resolution_preset};

    #[test]
    fn a_size_is_read_as_the_csharp_custom_one() {
        assert_eq!(parse_resolution("1920x1080"), Some((1920, 1080)));
        assert_eq!(parse_resolution(" 1600 X 900 "), Some((1600, 900)));
        assert_eq!(
            parse_resolution("1366x768"),
            Some((1364, 768)),
            "width to a multiple of 4"
        );
        assert_eq!(parse_resolution("199x768"), None, "under the limits");
        assert_eq!(parse_resolution("7681x768"), None, "over them");
        assert_eq!(parse_resolution("1920x4321"), None);
        assert_eq!(parse_resolution("1920*1080"), None);
        assert_eq!(parse_resolution("wide x tall"), None);
    }

    #[test]
    fn presets_are_kept_as_typed_and_read_as_a_whole() {
        assert_eq!(
            resolution_preset("1366x768"),
            Some((1366, 768)),
            "a preset is not snapped: the menu snaps the size it gives"
        );
        assert_eq!(
            parse_resolution_presets("1920x1080\n\n  1280 x 720  \n"),
            Ok(vec![(1920, 1080), (1280, 720)]),
            "blank lines skipped"
        );
        assert_eq!(
            parse_resolution_presets("  \n"),
            Ok(Vec::new()),
            "the built-in list"
        );
        assert_eq!(
            parse_resolution_presets("1920x1080\n1920x\n99999x1\n800x600"),
            Err(vec!["1920x".to_owned(), "99999x1".to_owned()]),
            "every bad line named"
        );
    }
}
