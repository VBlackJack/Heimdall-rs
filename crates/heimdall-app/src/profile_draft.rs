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

//! A profile as typed into its form, and the checks that turn it into a saved profile.

use heimdall_core::folder_defaults::{InheritedField, ResolvedDefaults};
use heimdall_core::local_forward::LocalForward;
use heimdall_core::metadata::{Environment, MacAddress, ProfileMetadata};
use std::hash::{BuildHasher as _, RandomState};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use heimdall_core::post_connect::PostConnect;
use heimdall_core::profile::{
    Aspect, AudioPlayback, CitrixProfile, ColorDepth, DEFAULT_FTP_PORT, DEFAULT_RDP_PORT,
    DEFAULT_TELNET_PORT, DEFAULT_VNC_PORT, DEFAULT_WINRM_HTTP_PORT, DEFAULT_WINRM_HTTPS_PORT,
    DesktopSizing, Experience, FIXED_HEIGHT_MAX, FIXED_SIDE_MIN, FIXED_WIDTH_MAX, Forwards,
    FtpProfile, LocalCommand, LocalProfile, ProfileId, RdpExtras, RdpOptions, RdpProfile,
    RdpSwitch, RemoteOs, Resolution, SUGGESTED_RDP_TUNNEL_PORT, SUGGESTED_SSH_TUNNEL_PORT,
    SUGGESTED_WINRM_TUNNEL_PORT, SshMode, SshProfile, TelnetProfile, VncProfile, WebProfile,
    WinRmProfile, fixed_desktop,
};
use heimdall_core::proxy::ProxyType;
use heimdall_core::settings::rdp_resize_enable_delay_accepted;

use crate::crypto_draft::CryptoDraft;
use crate::local_draft;
use crate::proxy_draft::ProxyDraft;
use crate::reachability::{Reached, Unreached};
use crate::steps_draft::StepsDraft;

/// The port of a local shell, which has none.
const NO_PORT: u16 = 0;

/// Between the rules of the local forwards in the form: one per line, as the C# dialog.
const LOCAL_FORWARDS_SEPARATOR: &str = "\n";

/// Port when the field is left empty.
pub const DEFAULT_SSH_PORT: u16 = 22;

/// The longest name a Remote Desktop Gateway can have, as the C# `InputValidator` bounds a
/// DNS name.
const MAX_GATEWAY_NAME_LENGTH: usize = 255;

/// The longest label of a DNS name, between two dots.
const MAX_DNS_LABEL_LENGTH: usize = 63;

/// Prefix of the identifiers this application gives, apart from imported ones.
const ID_PREFIX: &str = "rs-";

/// A field of the profile form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileField {
    /// Name shown in the list.
    Name,
    /// Group it is listed under.
    Group,
    /// Server address.
    Host,
    /// Server port.
    Port,
    /// Citrix: the `StoreFront` address, as the C# `CitrixStoreFrontUrl`.
    StoreFrontUrl,
    /// Citrix: the published application's name, as the C# "Application name".
    AppName,
    /// Citrix: an ICA file launched instead, as the C# "ICA file path".
    IcaFile,
    /// Web: the path, query and fragment the address ends with, as the C# "Path
    /// (optional)".
    WebPath,
    /// User name.
    Username,
    /// Private key file.
    KeyPath,
    /// SSH: the user certificate offered with the key file; empty uses the one beside it.
    CertificatePath,
    /// Windows domain of an RDP account.
    Domain,
    /// Width of a fixed RDP desktop.
    FixedWidth,
    /// Height of a fixed RDP desktop.
    FixedHeight,
    /// Milliseconds an RDP desktop following its tab waits after connecting, as the C#
    /// "Dynamic resize delay (ms)"; empty takes the settings' value.
    ResizeDelay,
    /// The profile's entry in the external password manager.
    VaultEntry,
    /// The local port of the SOCKS proxy opened through the gateway.
    SocksPort,
    /// The gateway's port of the remote forward.
    RemoteBindPort,
    /// The local port of the remote forward.
    RemoteLocalPort,
    /// SSH: the local forwards (`-L`) the shell opens, one rule per line, as the C# "Direct SSH
    /// local port forwards".
    LocalForwards,
    /// The port of this computer a program started here is pointed at through the gateway,
    /// as the C# "Manual local port"; disabled while the port is chosen automatically.
    LocalTunnelPort,
    /// RDP: the Remote Desktop Gateway the server is reached through, as the C# "RD Gateway
    /// server"; empty goes straight to it.
    RdGateway,
    /// The program a local shell runs; empty is the default shell.
    LocalProgram,
    /// Its arguments, as one line.
    LocalArguments,
    /// The folder it starts in; empty is the current one.
    WorkingDirectory,
    /// Its tags, the words the search finds it by.
    Tags,
    /// The MAC address Wake-on-LAN wakes it with.
    MacAddress,
    /// SSH: the host of the outbound proxy the connection leaves through.
    ProxyHost,
    /// SSH: its port.
    ProxyPort,
    /// SSH: the account it asks for, if any.
    ProxyUsername,
    /// SSH: that account's password, kept in the vault.
    ProxyPassword,
}

impl ProfileField {
    /// Every field, in form order.
    pub const ALL: [Self; 31] = [
        Self::Name,
        Self::Group,
        Self::Host,
        Self::Port,
        Self::StoreFrontUrl,
        Self::AppName,
        Self::IcaFile,
        Self::WebPath,
        Self::Username,
        Self::Domain,
        Self::KeyPath,
        Self::CertificatePath,
        Self::FixedWidth,
        Self::FixedHeight,
        Self::ResizeDelay,
        Self::VaultEntry,
        Self::SocksPort,
        Self::RemoteBindPort,
        Self::RemoteLocalPort,
        Self::LocalForwards,
        Self::LocalTunnelPort,
        Self::RdGateway,
        Self::LocalProgram,
        Self::LocalArguments,
        Self::WorkingDirectory,
        Self::Tags,
        Self::MacAddress,
        Self::ProxyHost,
        Self::ProxyPort,
        Self::ProxyUsername,
        Self::ProxyPassword,
    ];
}

/// The protocol a form is for: every protocol the editor knows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DraftProtocol {
    /// SSH, with SFTP for its files.
    #[default]
    Ssh,
    /// SFTP: the SSH fields, opening the files.
    Sftp,
    /// Remote desktop.
    Rdp,
    /// VNC desktop.
    Vnc,
    /// Remote `PowerShell`.
    WinRm,
    /// Telnet terminal.
    Telnet,
    /// A web console, opened in the system's browser.
    Web,
    /// FTP, plain or explicit FTPS: a Files tab.
    Ftp,
    /// A Citrix Workspace published application, launched outside Heimdall.
    Citrix,
    /// A shell on this computer.
    Local,
}

impl DraftProtocol {
    /// Every protocol, in the order the picker shows them.
    pub const ALL: [Self; 10] = [
        Self::Rdp,
        Self::Ssh,
        Self::WinRm,
        Self::Sftp,
        Self::Vnc,
        Self::Telnet,
        Self::Web,
        Self::Ftp,
        Self::Citrix,
        Self::Local,
    ];

    /// Whether it is SSH or SFTP: the same fields, the same profile.
    #[must_use]
    pub fn is_ssh_family(self) -> bool {
        matches!(self, Self::Ssh | Self::Sftp)
    }

    /// Whether a form for this protocol shows `field`.
    #[must_use]
    pub fn shows(self, field: ProfileField) -> bool {
        match field {
            // The metadata, as the C# Metadata section: every protocol's.
            ProfileField::Name
            | ProfileField::Group
            | ProfileField::Tags
            | ProfileField::MacAddress => true,
            // A local shell has no server; a Citrix application names its own.
            ProfileField::Host | ProfileField::Port => !self.is_serverless(),
            ProfileField::StoreFrontUrl | ProfileField::AppName | ProfileField::IcaFile => {
                self == Self::Citrix
            }
            ProfileField::WebPath => self == Self::Web,
            ProfileField::LocalProgram
            | ProfileField::LocalArguments
            | ProfileField::WorkingDirectory => self == Self::Local,
            // A VNC server asks for one only with VeNCrypt Plain, inside TLS.
            ProfileField::Username => {
                matches!(
                    self,
                    Self::Ssh
                        | Self::Sftp
                        | Self::Rdp
                        | Self::WinRm
                        | Self::Ftp
                        | Self::Vnc
                        | Self::Web
                )
            }
            ProfileField::Domain
            | ProfileField::FixedWidth
            | ProfileField::FixedHeight
            | ProfileField::ResizeDelay
            | ProfileField::RdGateway => self == Self::Rdp,
            // The C# "Outbound Proxy" group is SSH's and SFTP's, and their gateways'.
            ProfileField::KeyPath
            | ProfileField::CertificatePath
            | ProfileField::ProxyHost
            | ProfileField::ProxyPort
            | ProfileField::ProxyUsername
            | ProfileField::ProxyPassword => self.is_ssh_family(),
            // The protocols whose password the external credential provider gives: not
            // `WinRM`'s, which no server question asks for.
            ProfileField::VaultEntry => self.saves_password() && self != Self::WinRm,
            // A WinRM session has the gateway carry it, and no ports of its own to open there;
            // nor has a web console, whose tunnel is the one port it needs.
            ProfileField::SocksPort
            | ProfileField::RemoteBindPort
            | ProfileField::RemoteLocalPort => {
                self.routes_through_gateway() && !matches!(self, Self::WinRm | Self::Web)
            }
            // The list of the local forwards is SSH's alone: an SFTP profile opens no shell.
            ProfileField::LocalForwards => self == Self::Ssh,
            // The C# shows it for every protocol a gateway carries; a web console's tunnel
            // takes a port the system picks, the C# SOCKS proxy having none to choose either.
            ProfileField::LocalTunnelPort => self.routes_through_gateway() && self != Self::Web,
        }
    }

    /// Whether its profiles have no host and port of their own: a local shell, and a Citrix
    /// application, which its `StoreFront` or ICA file names.
    #[must_use]
    pub fn is_serverless(self) -> bool {
        matches!(self, Self::Local | Self::Citrix)
    }

    /// Whether a password can be saved with this protocol's profiles. A `WinRM` profile's,
    /// only with a stored credential: see [`ProfileDraft::shows_password`].
    #[must_use]
    pub fn saves_password(self) -> bool {
        matches!(
            self,
            Self::Ssh | Self::Sftp | Self::Rdp | Self::Vnc | Self::Ftp | Self::WinRm
        )
    }

    /// Whether this protocol's sessions can go through an SSH gateway.
    #[must_use]
    pub fn routes_through_gateway(self) -> bool {
        matches!(
            self,
            Self::Ssh | Self::Sftp | Self::Rdp | Self::WinRm | Self::Web
        )
    }

    /// The local tunnel port the C# suggests for the protocol, which stands for the
    /// automatic choice: `None` for a protocol no gateway carries.
    #[must_use]
    pub fn suggested_tunnel_port(self) -> Option<u16> {
        match self {
            Self::Ssh | Self::Sftp => Some(SUGGESTED_SSH_TUNNEL_PORT),
            Self::Rdp => Some(SUGGESTED_RDP_TUNNEL_PORT),
            Self::WinRm => Some(SUGGESTED_WINRM_TUNNEL_PORT),
            Self::Vnc | Self::Telnet | Self::Web | Self::Ftp | Self::Citrix | Self::Local => None,
        }
    }

    /// Whether the protocol's profiles name a key file, whose passphrase can be saved.
    #[must_use]
    pub fn has_key_file(self) -> bool {
        matches!(self, Self::Ssh | Self::Sftp)
    }

    /// Whether a saved password belongs to an account, which the form must then name.
    #[must_use]
    pub fn password_needs_username(self) -> bool {
        matches!(self, Self::Ssh | Self::Sftp | Self::Rdp)
    }
}

/// An option of a form, shown as a box to tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileToggle {
    /// RDP: require Network Level Authentication, as the C# "Enable Network Level
    /// Authentication" box, ticked by default; cleared, a server with TLS alone is accepted.
    Nla,
    /// RDP: share the clipboard.
    RedirectClipboard,
    /// RDP: share this computer's drives.
    RedirectDrives,
    /// RDP: this computer's certificate authorities alone decide, a certificate trusted
    /// before included, and nothing is asked, as the C# "Require server identity validation";
    /// under Network Level Authentication only, as there.
    StrictServerAuthentication,
    /// `WinRM`: log in with a stored account rather than the current Windows identity.
    StoredCredential,
    /// `WinRM`: over HTTPS.
    UseSsl,
    /// `WinRM` over HTTPS: accept any certificate.
    SkipCertificateCheck,
    /// VNC: watch only.
    ViewOnly,
    /// VNC: connect to a server asking no password.
    AllowNoPassword,
    /// VNC: refuse a server that offers no TLS.
    RequireTls,
    /// SSH, RDP: connect directly, not through the gateway chosen, as the C# "Connect
    /// directly without an SSH gateway" box.
    DirectConnection,
    /// RDP: open the server's administrative session, as the C# "Run as administrator
    /// session (/admin)" box.
    AdminSession,
    /// SSH: forward this computer's SSH agent to the shell, as the C# "Forward SSH agent".
    ForwardAgent,
    /// SSH: compress the traffic, as the C# "Enable compression".
    Compression,
    /// SSH: forward the server's X11 windows to this computer's X server, as the C# "Enable
    /// X11 forwarding", in a tab as in `PuTTY`.
    X11Forwarding,
    /// FTP: passive data connections, as the C# "Passive mode", ticked by default.
    Passive,
    /// FTP: explicit FTPS, as the C# "Enable SSL/TLS (FTPS)".
    Tls,
    /// RDP: take the application's RDP options, as the C# "Use global RDP defaults", ticked
    /// for a new profile.
    FollowDefaults,
    /// SSH, SFTP: also offer the older algorithms old appliances speak, after the current
    /// ones.
    LegacyAlgorithms,
    /// RDP: several machines answer at the address; each new certificate is asked about.
    SeveralServers,
    /// RDP: keep the server from taking the session for idle, as the C# "Enable anti-idle
    /// keepalive".
    AntiIdle,
    /// RDP: open a dropped desktop again by itself, as the C# "Automatically reconnect",
    /// ticked for a new profile.
    AutoReconnect,
    /// Citrix: seamless windows, as the C# "Seamless mode", ticked for a new profile.
    Seamless,
    /// Citrix: single sign-on with this Windows account's Kerberos identity, as the C# "Use
    /// SSO (Kerberos)", ticked for a new profile.
    Sso,
    /// Web: plain HTTP rather than HTTPS, as the C# "Use plain HTTP (unencrypted)". Drawn
    /// by the web address's own card.
    PlainHttp,
    /// Every protocol: marked as a favorite, as the C# "Mark as favorite"; kept by the
    /// store beside the profile.
    Favorite,
    /// Local shell: run as administrator, in a window of its own that Windows opens through
    /// its elevation prompt, never in a tab. Drawn by the local shell's own card.
    RunAsAdministrator,
    /// Through a gateway: the system chooses the local tunnel port, as the C# "Choose the
    /// tunnel port automatically", ticked unless a port is chosen. Drawn by the tunnel port's
    /// own card.
    AutoTunnelPort,
}

impl ProfileToggle {
    /// The options of `protocol`'s form, in form order.
    #[must_use]
    pub fn of(protocol: DraftProtocol) -> &'static [Self] {
        match protocol {
            DraftProtocol::Rdp => &[
                Self::RedirectClipboard,
                Self::RedirectDrives,
                Self::AntiIdle,
                Self::AutoReconnect,
                Self::Nla,
                Self::StrictServerAuthentication,
                Self::AdminSession,
                Self::SeveralServers,
                Self::Favorite,
            ],
            DraftProtocol::WinRm => &[
                Self::StoredCredential,
                Self::UseSsl,
                Self::SkipCertificateCheck,
                Self::Favorite,
            ],
            DraftProtocol::Vnc => &[
                Self::ViewOnly,
                Self::AllowNoPassword,
                Self::RequireTls,
                Self::Favorite,
            ],
            DraftProtocol::Ssh => &[
                Self::Compression,
                Self::ForwardAgent,
                Self::X11Forwarding,
                Self::LegacyAlgorithms,
                Self::Favorite,
            ],
            // No shell to forward the agent to.
            DraftProtocol::Sftp => &[Self::Compression, Self::LegacyAlgorithms, Self::Favorite],
            DraftProtocol::Ftp => &[Self::Passive, Self::Tls, Self::Favorite],
            DraftProtocol::Citrix => &[Self::Seamless, Self::Sso, Self::Favorite],
            DraftProtocol::Web => &[Self::PlainHttp, Self::Favorite],
            DraftProtocol::Telnet | DraftProtocol::Local => &[Self::Favorite],
        }
    }
}

/// A secret saved for a profile or gateway, as its form shows it: its field stays empty
/// whatever is saved.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SavedSecret {
    /// None is saved.
    #[default]
    Absent,
    /// One is saved: the form says so.
    Saved,
    /// The saved one is to be removed when the form is saved.
    Cleared,
}

impl SavedSecret {
    /// `Saved` when one is, `Absent` otherwise.
    #[must_use]
    pub fn from_saved(saved: bool) -> Self {
        if saved { Self::Saved } else { Self::Absent }
    }
}

/// A value chosen from a list of an RDP profile's form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileChoice {
    /// The colour depth.
    ColorDepth(ColorDepth),
    /// Where the sound goes.
    Audio(AudioPlayback),
    /// How the desktop is sized.
    Resolution(Resolution),
    /// The proportions the desktop is first given.
    Aspect(Aspect),
    /// Opened in Remote Desktop Connection rather than in a tab, as the C# "Session mode"
    /// External.
    External(bool),
    /// SSH: where the shell opens, in a tab or in `PuTTY`, as the C# "SSH mode".
    SshMode(SshMode),
    /// SSH and Telnet: the operating system of the far end, as the C# list of that name.
    RemoteOs(RemoteOs),
    /// SSH: the type of the outbound proxy, as the C# "Outbound Proxy" list.
    ProxyType(ProxyType),
    /// SSH: the saved password of the outbound proxy is to be removed when the form is saved.
    ProxyPasswordCleared,
    /// A common size, written into the width and height.
    Preset(u16, u16),
    /// Whether a fixed desktop is scaled into the tab.
    ScaleFixed(bool),
    /// Whether the desktop follows the tab's size.
    DynamicResolution(bool),
    /// A box of the visual experience, ticked or cleared.
    Experience(Experience, bool),
    /// A box of the options only the external client honours, ticked or cleared.
    Extra(RdpSwitch, bool),
    /// The C# "Enable multi-monitor mode": on, the multi-monitor mode; off, the automatic
    /// one, as the C# toggle switches the resolution mode.
    MultiMonitor(bool),
    /// A monitor spanned, by index, ticked or cleared.
    Monitor(u32, bool),
    /// The environment, none for `None`.
    Environment(Option<Environment>),
    /// Whether its sessions keep a transcript; `None` follows the settings.
    SessionLogging(Option<bool>),
}

/// The profile a form saves, of its protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftProfile {
    /// SSH.
    Ssh(SshProfile),
    /// RDP.
    Rdp(RdpProfile),
    /// VNC.
    Vnc(VncProfile),
    /// `WinRM`.
    WinRm(WinRmProfile),
    /// Telnet.
    Telnet(TelnetProfile),
    /// A local shell.
    Local(LocalProfile),
    /// FTP.
    Ftp(FtpProfile),
    /// Citrix.
    Citrix(CitrixProfile),
    /// A web console.
    Web(WebProfile),
}

/// What the form holds, as typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileDraft {
    /// The profile being edited; `None` for a new one.
    pub editing: Option<ProfileId>,
    /// Name.
    pub name: String,
    /// Group.
    pub group: String,
    /// Address.
    pub host: String,
    /// Port; empty is [`DEFAULT_SSH_PORT`].
    pub port: String,
    /// User name.
    pub username: String,
    /// Key file.
    pub key_path: String,
    /// User certificate file.
    pub certificate_path: String,
    /// The SSH gateway of the profile being edited, which the form does not show: kept as it
    /// is, so that saving the form never drops it.
    pub gateway: Option<ProfileId>,
    /// Protocol.
    pub protocol: DraftProtocol,
    /// A new profile's protocol was chosen: the form shows its fields, not the picker.
    pub protocol_chosen: bool,
    /// Windows domain (RDP).
    pub domain: String,
    /// Options ticked.
    pub toggles: Vec<ProfileToggle>,
    /// A password is saved for the profile: the form says so, its field stays empty.
    pub password_saved: bool,
    /// The saved password is to be removed when the form is saved.
    pub clear_password: bool,
    /// The key passphrase saved for the profile, as the form shows it.
    pub passphrase: SavedSecret,
    /// RDP: the options chosen from lists and boxes of their own; the administrative session
    /// is a toggle, the fixed size is typed in `fixed_width` and `fixed_height`.
    pub rdp_options: RdpOptions,
    /// RDP: what the profile asks that the built-in client does not do yet, edited by its
    /// own boxes; the RD Gateway is typed in `rd_gateway`, strict server authentication is a
    /// toggle.
    pub rdp_extras: RdpExtras,
    /// RDP: the Remote Desktop Gateway, as typed.
    pub rd_gateway: String,
    /// What the profile's metadata says that the form does not show (where it came from,
    /// its place in its folder, its tunnels panel): kept as it is.
    pub metadata_kept: ProfileMetadata,
    /// RDP: width of a fixed desktop, as typed.
    pub fixed_width: String,
    /// RDP: height of a fixed desktop, as typed.
    pub fixed_height: String,
    /// RDP: the wait after connecting, in milliseconds, as typed; empty takes the settings'.
    pub resize_delay: String,
    /// The entry in the external password manager; empty uses the name.
    pub vault_entry: String,
    /// SSH: the outbound proxy the connection leaves through, as typed.
    pub proxy: ProxyDraft,
    /// SSH: the agent key the sign-in is limited to, by its fingerprint; `None` for any key
    /// of the agent. Kept apart from the profile, in the store's own table.
    pub agent_key: Option<String>,
    /// SSH: the session never saved this form was filled from, whose own SSH policy the new
    /// profile takes.
    pub policy_from: Option<ProfileId>,
    /// SSH: the "Crypto policy" list. Kept apart from the profile, in the policy file.
    pub crypto: CryptoDraft,
    /// The SOCKS proxy's local port, as typed; empty or 0 opens none, as the C# 0.
    pub socks_port: String,
    /// The remote forward's gateway port, as typed; empty or 0 opens none.
    pub remote_bind_port: String,
    /// The remote forward's local port, as typed; empty or 0 is the same port.
    pub remote_local_port: String,
    /// SSH: the local forwards (`-L`), one rule per line, as typed.
    pub local_forwards: String,
    /// SSH: the rules the profile had when the form was filled, as written: kept as they are
    /// while the text is left as it was, so saving a profile never rewrites a list nobody
    /// edited.
    pub local_forwards_kept: Vec<String>,
    /// SSH: the post-connect steps and the one selected.
    pub post_connect: StepsDraft,
    /// Local: the program, as typed.
    pub local_program: String,
    /// Local: the arguments, as one line.
    pub local_arguments: String,
    /// Local: the folder it starts in, as typed.
    pub working_directory: String,
    /// Citrix: the `StoreFront` address, as typed.
    pub store_front_url: String,
    /// Citrix: the published application's name, as typed.
    pub app_name: String,
    /// Citrix: the ICA file, as typed.
    pub ica_file: String,
    /// Citrix: the resource identifier the Workspace cache gave the profile, kept as it is
    /// when the form saves it: not a field of the form, so editing never drops it.
    pub citrix_id: Option<String>,
    /// Web: the path, as typed.
    pub web_path: String,
    /// "Test address": not run, running, or what it found for the address shown.
    pub address_test: AddressTest,
    /// The environment chosen, as the C# Metadata section's; `None` for none.
    pub environment: Option<Environment>,
    /// The tags, as typed.
    pub tags: String,
    /// The MAC address, as typed.
    pub mac_address: String,
    /// SSH, Telnet and local: whether its sessions keep a transcript; `None` follows the
    /// settings, as the C# "Inherit".
    pub session_logging: Option<bool>,
    /// SSH: where the shell opens, in a tab or in `PuTTY`.
    pub ssh_mode: SshMode,
    /// SSH and Telnet: the operating system of the far end, as the C# "Operating system of
    /// the far end"; `Auto` keeps the guess from the protocol.
    pub remote_os: RemoteOs,
    /// Through a gateway: how the local tunnel port is chosen, as the C# "Choose the tunnel
    /// port automatically".
    pub tunnel_port_choice: TunnelPortChoice,
    /// The local tunnel port, as typed; while the system chooses, the protocol's suggested
    /// port, as the C# dialog shows it.
    pub local_tunnel_port: String,
    /// The fields a new session's form took from its folder's defaults and the user has not
    /// changed since, each with the folder it came from. Changing a field takes it out.
    pub from_folder: Vec<(InheritedField, String)>,
    /// The fields the user has typed in or chosen: from then on each is a choice, not what
    /// the form started with, and a folder's value no longer replaces it. The port needs
    /// this: the form starts with the protocol's default, which a typed one can equal.
    pub edited: Vec<InheritedField>,
}

/// How a form's local tunnel port is chosen, as the C# "Choose the tunnel port
/// automatically" box.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TunnelPortChoice {
    /// The system chooses, the box ticked: a new profile's choice.
    #[default]
    Automatic,
    /// The port typed, the box cleared.
    Manual,
}

impl TunnelPortChoice {
    /// The choice of a profile saved with `port`: none is the automatic one.
    #[must_use]
    pub fn of(port: Option<u16>) -> Self {
        if port.is_some() {
            Self::Manual
        } else {
            Self::Automatic
        }
    }
}

/// The form's "Test address", as the C# chip.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AddressTest {
    /// Not run since the address last changed.
    #[default]
    Idle,
    /// Running.
    Running,
    /// What it found.
    Done(Result<Reached, Unreached>),
}

/// The fields every protocol's profile takes from the form, once checked.
struct Checked<'a> {
    id: ProfileId,
    name: String,
    group: Option<String>,
    host: String,
    port: u16,
    username: &'a str,
    key_path: &'a str,
    certificate_path: &'a str,
    domain: &'a str,
    vault_entry: &'a str,
}

/// Why a form cannot be saved yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftError {
    /// The password manager was allowed from the form, and that could not be saved.
    LookupNotSaved,
    /// The name is empty.
    NameMissing,
    /// The address is empty.
    HostMissing,
    /// The address holds a space or a control character.
    HostInvalid,
    /// The address holds `user@`: the user has its own field.
    HostHasUser,
    /// The address holds `:port`: the port has its own field.
    HostHasPort,
    /// The port is not a number from 1 to 65535.
    PortInvalid,
    /// The user name holds a space or a control character.
    UsernameInvalid,
    /// A text holds a control character.
    ControlCharacter,
    /// A password is typed but no user name: a password is for an account.
    UsernameForPassword,
    /// A crypto policy was chosen and the policy file cannot be used: nothing was saved.
    CryptoPolicyFile(heimdall_core::ssh_policy::Unusable),
    /// A stored `WinRM` credential names no account.
    UsernameMissing,
    /// The domain holds a space or a double quote.
    DomainInvalid,
    /// A fixed width is not a number from 200 to 7680.
    FixedWidthInvalid,
    /// A fixed height is not a number from 200 to 4320.
    FixedHeightInvalid,
    /// The wait after connecting is neither empty, 0, nor a number of milliseconds within
    /// the C# range.
    ResizeDelayInvalid,
    /// A gateway's parents lead back to it.
    GatewayLoop,
    /// The outbound proxy is on and its host is empty or not an address.
    ProxyHostInvalid,
    /// The outbound proxy is on and its port is not a number from 1 to 65535.
    ProxyPortInvalid,
    /// The outbound proxy's user name holds a control character.
    ProxyUsernameInvalid,
    /// The outbound proxy is on and the server's name is not ASCII.
    ProxyTargetNotAscii,
    /// The SOCKS port is not a number from 0 to 65535.
    SocksPortInvalid,
    /// The remote forward's gateway port is not a number from 0 to 65535.
    RemoteBindPortInvalid,
    /// The remote forward's local port is not a number from 0 to 65535.
    RemoteLocalPortInvalid,
    /// A line of the local forwards is not a rule; [`ProfileDraft::first_invalid_local_forward`]
    /// names it.
    LocalForwardInvalid,
    /// A local shell's arguments leave a quote open.
    ArgumentsInvalid,
    /// The MAC address typed is not twelve hexadecimal digits.
    MacAddressInvalid,
    /// The Remote Desktop Gateway is neither a host name nor an IPv4 address.
    RdGatewayInvalid,
    /// A local tunnel port is to be chosen but none is typed, or 0 or less, as the C#
    /// `ValidationTunnelPortRequired`.
    TunnelPortMissing,
    /// The local tunnel port typed is not a number from 1 to 65535, as the C#
    /// `ValidationLocalPortRange`.
    TunnelPortInvalid,
}

impl DraftError {
    /// The field to fix.
    #[must_use]
    pub fn field(self) -> ProfileField {
        match self {
            // Not a field's: said under the form, which opens on its first tab.
            Self::LookupNotSaved
            | Self::NameMissing
            | Self::ControlCharacter
            | Self::CryptoPolicyFile(_)
            | Self::GatewayLoop => ProfileField::Name,
            Self::HostMissing | Self::HostInvalid | Self::HostHasUser | Self::HostHasPort => {
                ProfileField::Host
            }
            Self::PortInvalid => ProfileField::Port,
            Self::UsernameInvalid | Self::UsernameForPassword | Self::UsernameMissing => {
                ProfileField::Username
            }
            Self::DomainInvalid => ProfileField::Domain,
            Self::FixedWidthInvalid => ProfileField::FixedWidth,
            Self::FixedHeightInvalid => ProfileField::FixedHeight,
            Self::ResizeDelayInvalid => ProfileField::ResizeDelay,
            Self::ProxyHostInvalid => ProfileField::ProxyHost,
            Self::ProxyPortInvalid => ProfileField::ProxyPort,
            Self::ProxyUsernameInvalid => ProfileField::ProxyUsername,
            Self::ProxyTargetNotAscii => ProfileField::Host,
            Self::SocksPortInvalid => ProfileField::SocksPort,
            Self::RemoteBindPortInvalid => ProfileField::RemoteBindPort,
            Self::RemoteLocalPortInvalid => ProfileField::RemoteLocalPort,
            Self::LocalForwardInvalid => ProfileField::LocalForwards,
            Self::ArgumentsInvalid => ProfileField::LocalArguments,
            Self::MacAddressInvalid => ProfileField::MacAddress,
            Self::RdGatewayInvalid => ProfileField::RdGateway,
            Self::TunnelPortMissing | Self::TunnelPortInvalid => ProfileField::LocalTunnelPort,
        }
    }
}

impl ProfileDraft {
    /// A form filled from a saved profile.
    #[must_use]
    pub fn from_profile(profile: &SshProfile) -> Self {
        Self {
            editing: Some(profile.id.clone()),
            name: profile.name.clone(),
            group: profile.group.clone().unwrap_or_default(),
            host: profile.host.clone(),
            port: profile.port.to_string(),
            username: profile.username.clone().unwrap_or_default(),
            key_path: profile
                .key_path
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            certificate_path: profile
                .certificate_path
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            gateway: profile.gateway.clone(),
            vault_entry: profile.vault_entry.clone().unwrap_or_default(),
            proxy: ProxyDraft::of(&profile.proxy),
            socks_port: port_text(profile.forwards.socks_port),
            remote_bind_port: port_text(profile.forwards.remote_bind_port),
            remote_local_port: port_text(profile.forwards.remote_local_port),
            local_forwards: profile.local_forwards.join(LOCAL_FORWARDS_SEPARATOR),
            local_forwards_kept: profile.local_forwards.clone(),
            post_connect: StepsDraft::of(&profile.post_connect.steps),
            toggles: [
                (profile.compression, ProfileToggle::Compression),
                (profile.forward_agent, ProfileToggle::ForwardAgent),
                (profile.x11_forwarding, ProfileToggle::X11Forwarding),
                (profile.legacy_algorithms, ProfileToggle::LegacyAlgorithms),
            ]
            .into_iter()
            .filter_map(|(on, toggle)| on.then_some(toggle))
            .collect(),
            protocol: if profile.sftp {
                DraftProtocol::Sftp
            } else {
                DraftProtocol::Ssh
            },
            protocol_chosen: true,
            session_logging: profile.session_logging,
            ssh_mode: profile.ssh_mode,
            remote_os: profile.remote_os,
            tunnel_port_choice: TunnelPortChoice::of(profile.local_tunnel_port),
            local_tunnel_port: profile
                .local_tunnel_port
                .unwrap_or(SUGGESTED_SSH_TUNNEL_PORT)
                .to_string(),
            ..Self::default()
        }
    }

    /// A form filled from a saved FTP profile.
    #[must_use]
    pub fn from_ftp(profile: &FtpProfile) -> Self {
        Self {
            remote_os: profile.remote_os,
            editing: Some(profile.id.clone()),
            name: profile.name.clone(),
            group: profile.group.clone().unwrap_or_default(),
            host: profile.host.clone(),
            port: profile.port.to_string(),
            username: profile.username.clone().unwrap_or_default(),
            vault_entry: profile.vault_entry.clone().unwrap_or_default(),
            protocol: DraftProtocol::Ftp,
            protocol_chosen: true,
            toggles: [
                (profile.passive, ProfileToggle::Passive),
                (profile.tls, ProfileToggle::Tls),
            ]
            .into_iter()
            .filter_map(|(on, toggle)| on.then_some(toggle))
            .collect(),
            ..Self::default()
        }
    }

    /// A form filled from a saved Citrix profile.
    #[must_use]
    pub fn from_citrix(profile: &CitrixProfile) -> Self {
        Self {
            remote_os: profile.remote_os,
            editing: Some(profile.id.clone()),
            name: profile.name.clone(),
            group: profile.group.clone().unwrap_or_default(),
            store_front_url: profile.store_front_url.clone().unwrap_or_default(),
            app_name: profile.app_name.clone().unwrap_or_default(),
            ica_file: profile.ica_file.clone().unwrap_or_default(),
            citrix_id: profile.citrix_id.clone(),
            protocol: DraftProtocol::Citrix,
            protocol_chosen: true,
            toggles: [
                (profile.seamless, ProfileToggle::Seamless),
                (profile.sso, ProfileToggle::Sso),
            ]
            .into_iter()
            .filter_map(|(on, toggle)| on.then_some(toggle))
            .collect(),
            ..Self::default()
        }
    }

    /// The Citrix profile this form describes, under `id`: a blank text saved as none, and
    /// none of them required, as the C# dialog saves them.
    fn saved_citrix(&self, id: ProfileId, name: String, group: Option<String>) -> DraftProfile {
        let optional = |text: &str| Some(text.trim().to_owned()).filter(|text| !text.is_empty());
        DraftProfile::Citrix(CitrixProfile {
            remote_os: self.remote_os,
            id,
            name,
            group,
            store_front_url: optional(&self.store_front_url),
            app_name: optional(&self.app_name),
            ica_file: optional(&self.ica_file),
            seamless: self.is_on(ProfileToggle::Seamless),
            sso: self.is_on(ProfileToggle::Sso),
            citrix_id: self.citrix_id.clone(),
        })
    }

    /// A form filled from a saved web console.
    #[must_use]
    pub fn from_web(profile: &WebProfile) -> Self {
        Self {
            remote_os: profile.remote_os,
            editing: Some(profile.id.clone()),
            name: profile.name.clone(),
            group: profile.group.clone().unwrap_or_default(),
            host: profile.host.clone(),
            port: profile.port.to_string(),
            username: profile.username.clone().unwrap_or_default(),
            web_path: profile.path.clone().unwrap_or_default(),
            gateway: profile.gateway.clone(),
            protocol: DraftProtocol::Web,
            protocol_chosen: true,
            toggles: if profile.use_http {
                vec![ProfileToggle::PlainHttp]
            } else {
                Vec::new()
            },
            ..Self::default()
        }
    }

    /// The address a web console's form describes, as the C# dialog previews it; `None`
    /// while its host, port or path form none.
    #[must_use]
    pub fn web_address(&self) -> Option<String> {
        let port = self.typed_port().ok()?;
        heimdall_core::web::address(
            &self.host,
            port,
            self.is_on(ProfileToggle::PlainHttp),
            Some(&self.web_path),
        )
        .ok()
    }

    /// A form filled from a saved local shell profile.
    #[must_use]
    pub fn from_local(profile: &LocalProfile) -> Self {
        Self {
            editing: Some(profile.id.clone()),
            name: profile.name.clone(),
            group: profile.group.clone().unwrap_or_default(),
            local_program: profile.command.program.clone().unwrap_or_default(),
            local_arguments: local_draft::line_of(&profile.command.arguments),
            working_directory: profile
                .command
                .working_directory
                .as_ref()
                .map(|folder| folder.display().to_string())
                .unwrap_or_default(),
            protocol: DraftProtocol::Local,
            protocol_chosen: true,
            session_logging: profile.session_logging,
            remote_os: profile.remote_os,
            toggles: if profile.command.run_as_administrator {
                vec![ProfileToggle::RunAsAdministrator]
            } else {
                Vec::new()
            },
            ..Self::default()
        }
    }

    /// Whether the form's command differs, as typed, from the form `original` fills: its
    /// program, argument line, folder or administrator box. Decided on the text, before any
    /// normalisation, so a form left as it was never counts as a command written.
    #[must_use]
    pub fn local_command_edited(&self, original: &LocalProfile) -> bool {
        let before = Self::from_local(original);
        self.local_program != before.local_program
            || self.local_arguments != before.local_arguments
            || self.working_directory != before.working_directory
            || self.is_on(ProfileToggle::RunAsAdministrator)
                != before.is_on(ProfileToggle::RunAsAdministrator)
    }

    /// Whether the form's remote forward ports differ, as typed, from those of the saved
    /// profile whose forwards are `original`. Decided on the text, so a form left as it was,
    /// a rename or a folder change included, never counts as a forward written.
    #[must_use]
    pub fn remote_forward_edited(&self, original: Forwards) -> bool {
        self.remote_bind_port != port_text(original.remote_bind_port)
            || self.remote_local_port != port_text(original.remote_local_port)
    }

    /// Whether the form's ICA file path differs, as typed, from the one the form `original`
    /// fills.
    #[must_use]
    pub fn ica_file_edited(&self, original: &CitrixProfile) -> bool {
        self.ica_file != Self::from_citrix(original).ica_file
    }

    /// The local shell profile this form describes, under `id`: never approved here; saving
    /// from the form approves it, the program found where it is now.
    ///
    /// # Errors
    ///
    /// [`DraftError::ArgumentsInvalid`] for a quote left open.
    fn saved_local(
        &self,
        id: ProfileId,
        name: String,
        group: Option<String>,
    ) -> Result<DraftProfile, DraftError> {
        let optional = |text: &str| Some(text.trim().to_owned()).filter(|text| !text.is_empty());
        let arguments =
            local_draft::arguments_of(&self.local_arguments).ok_or(DraftError::ArgumentsInvalid)?;
        Ok(DraftProfile::Local(LocalProfile {
            id,
            name,
            group,
            command: LocalCommand {
                program: optional(&self.local_program),
                arguments,
                working_directory: optional(&self.working_directory).map(PathBuf::from),
                run_as_administrator: self.is_on(ProfileToggle::RunAsAdministrator),
            },
            approved: None,
            session_logging: self.session_logging,
            remote_os: self.remote_os,
        }))
    }

    /// A form filled from a saved RDP profile.
    #[must_use]
    pub fn from_rdp(profile: &RdpProfile) -> Self {
        let mut toggles = Vec::new();
        if profile.redirect_clipboard {
            toggles.push(ProfileToggle::RedirectClipboard);
        }
        if profile.redirect_drives {
            toggles.push(ProfileToggle::RedirectDrives);
        }
        if !profile.allow_tls_only {
            toggles.push(ProfileToggle::Nla);
        }
        if profile.options.admin_session {
            toggles.push(ProfileToggle::AdminSession);
        }
        if profile.follow_defaults {
            toggles.push(ProfileToggle::FollowDefaults);
        }
        if profile.several_servers {
            toggles.push(ProfileToggle::SeveralServers);
        }
        if profile.extras.strict_server_authentication {
            toggles.push(ProfileToggle::StrictServerAuthentication);
        }
        if profile.anti_idle {
            toggles.push(ProfileToggle::AntiIdle);
        }
        if profile.auto_reconnect {
            toggles.push(ProfileToggle::AutoReconnect);
        }
        Self {
            editing: Some(profile.id.clone()),
            name: profile.name.clone(),
            group: profile.group.clone().unwrap_or_default(),
            host: profile.host.clone(),
            port: profile.port.to_string(),
            username: profile.username.clone().unwrap_or_default(),
            domain: profile.domain.clone().unwrap_or_default(),
            gateway: profile.gateway.clone(),
            vault_entry: profile.vault_entry.clone().unwrap_or_default(),
            socks_port: port_text(profile.forwards.socks_port),
            remote_bind_port: port_text(profile.forwards.remote_bind_port),
            remote_local_port: port_text(profile.forwards.remote_local_port),
            protocol: DraftProtocol::Rdp,
            protocol_chosen: true,
            remote_os: profile.remote_os,
            toggles,
            rdp_options: profile.options,
            rdp_extras: profile.extras.clone(),
            rd_gateway: profile.extras.rd_gateway.clone().unwrap_or_default(),
            fixed_width: profile.options.fixed_width.to_string(),
            fixed_height: profile.options.fixed_height.to_string(),
            resize_delay: profile
                .options
                .resize_enable_delay_ms
                .map(|ms| ms.to_string())
                .unwrap_or_default(),
            tunnel_port_choice: TunnelPortChoice::of(profile.local_tunnel_port),
            local_tunnel_port: profile
                .local_tunnel_port
                .unwrap_or(SUGGESTED_RDP_TUNNEL_PORT)
                .to_string(),
            ..Self::default()
        }
    }

    /// A form filled from a saved VNC profile.
    #[must_use]
    pub fn from_vnc(profile: &VncProfile) -> Self {
        let mut toggles = Vec::new();
        if profile.view_only {
            toggles.push(ProfileToggle::ViewOnly);
        }
        if profile.allow_no_password {
            toggles.push(ProfileToggle::AllowNoPassword);
        }
        if profile.require_tls {
            toggles.push(ProfileToggle::RequireTls);
        }
        Self {
            remote_os: profile.remote_os,
            editing: Some(profile.id.clone()),
            name: profile.name.clone(),
            group: profile.group.clone().unwrap_or_default(),
            host: profile.host.clone(),
            port: profile.port.to_string(),
            username: profile.username.clone().unwrap_or_default(),
            vault_entry: profile.vault_entry.clone().unwrap_or_default(),
            protocol: DraftProtocol::Vnc,
            protocol_chosen: true,
            toggles,
            ..Self::default()
        }
    }

    /// A form filled from a saved `WinRM` profile.
    #[must_use]
    pub fn from_winrm(profile: &WinRmProfile) -> Self {
        let mut toggles = Vec::new();
        if profile.username.is_some() {
            toggles.push(ProfileToggle::StoredCredential);
        }
        if profile.use_ssl {
            toggles.push(ProfileToggle::UseSsl);
        }
        if profile.skip_certificate_check {
            toggles.push(ProfileToggle::SkipCertificateCheck);
        }
        Self {
            remote_os: profile.remote_os,
            editing: Some(profile.id.clone()),
            name: profile.name.clone(),
            group: profile.group.clone().unwrap_or_default(),
            host: profile.host.clone(),
            port: profile.port.to_string(),
            username: profile.username.clone().unwrap_or_default(),
            protocol: DraftProtocol::WinRm,
            protocol_chosen: true,
            gateway: profile.gateway.clone(),
            toggles,
            tunnel_port_choice: TunnelPortChoice::of(profile.local_tunnel_port),
            local_tunnel_port: profile
                .local_tunnel_port
                .unwrap_or(SUGGESTED_WINRM_TUNNEL_PORT)
                .to_string(),
            ..Self::default()
        }
    }

    /// A form filled from a saved Telnet profile.
    #[must_use]
    pub fn from_telnet(profile: &TelnetProfile) -> Self {
        Self {
            editing: Some(profile.id.clone()),
            name: profile.name.clone(),
            group: profile.group.clone().unwrap_or_default(),
            host: profile.host.clone(),
            port: profile.port.to_string(),
            protocol: DraftProtocol::Telnet,
            protocol_chosen: true,
            session_logging: profile.session_logging,
            remote_os: profile.remote_os,
            ..Self::default()
        }
    }

    /// An empty form for `protocol`, as a new C# session starts: its default port written
    /// in, and for RDP the clipboard shared and Network Level Authentication required.
    #[must_use]
    pub fn new_for(protocol: DraftProtocol) -> Self {
        let options = RdpOptions {
            resolution: Resolution::NEW_PROFILE,
            ..RdpOptions::default()
        };
        let mut draft = Self {
            protocol,
            protocol_chosen: true,
            toggles: match protocol {
                DraftProtocol::Rdp => vec![
                    ProfileToggle::FollowDefaults,
                    ProfileToggle::RedirectClipboard,
                    ProfileToggle::AutoReconnect,
                    ProfileToggle::Nla,
                ],
                // Passive by default, as a new C# FTP profile.
                DraftProtocol::Ftp => vec![ProfileToggle::Passive],
                // Seamless and single sign-on by default, as a new C# Citrix profile.
                DraftProtocol::Citrix => vec![ProfileToggle::Seamless, ProfileToggle::Sso],
                _ => Vec::new(),
            },
            rdp_options: options,
            fixed_width: options.fixed_width.to_string(),
            fixed_height: options.fixed_height.to_string(),
            ..Self::default()
        };
        draft.port = draft.default_port().to_string();
        draft.local_tunnel_port = protocol
            .suggested_tunnel_port()
            .map(|port| port.to_string())
            .unwrap_or_default();
        draft
    }

    /// Whether the form shows the session logging choice: the sessions of text that keep a
    /// transcript, as the C# hint says `WinRM` does not.
    #[must_use]
    pub fn shows_session_logging(&self) -> bool {
        matches!(
            self.protocol,
            DraftProtocol::Ssh | DraftProtocol::Telnet | DraftProtocol::Local
        )
    }

    /// The session logging choice saved: an SFTP profile opens no shell to keep a
    /// transcript of.
    fn saved_session_logging(&self) -> Option<bool> {
        self.session_logging
            .filter(|_| self.shows_session_logging())
    }

    /// The metadata typed, as the profile keeps it.
    ///
    /// # Errors
    ///
    /// [`DraftError::MacAddressInvalid`] for an address typed that does not read.
    pub fn metadata(&self) -> Result<ProfileMetadata, DraftError> {
        let mac_address = match self.mac_address.trim() {
            "" => None,
            typed => Some(
                typed
                    .parse::<MacAddress>()
                    .map_err(|_| DraftError::MacAddressInvalid)?,
            ),
        };
        Ok(ProfileMetadata {
            environment: self.environment,
            tags: self.tags.trim().to_owned(),
            mac_address,
            ..self.metadata_kept.clone()
        })
    }

    /// The form filled with what a saved profile says of its server.
    pub fn show_metadata(&mut self, metadata: &ProfileMetadata) {
        self.metadata_kept = metadata.clone();
        self.environment = metadata.environment;
        self.tags.clone_from(&metadata.tags);
        self.mac_address = metadata
            .mac_address
            .map(|mac| mac.to_string())
            .unwrap_or_default();
    }

    /// Whether `toggle` is ticked.
    #[must_use]
    pub fn is_on(&self, toggle: ProfileToggle) -> bool {
        if toggle == ProfileToggle::AutoTunnelPort {
            return self.tunnel_port_choice == TunnelPortChoice::Automatic;
        }
        self.toggles.contains(&toggle)
    }

    /// Ticks or clears `toggle`. As in the C# dialog, "Use SSL" moves a `WinRM` port still
    /// on the other transport's default to its own default; a port typed by hand stays.
    pub fn toggle(&mut self, toggle: ProfileToggle, on: bool) {
        if toggle == ProfileToggle::AutoTunnelPort {
            self.choose_tunnel_port_automatically(on);
            return;
        }
        if toggle == ProfileToggle::DirectConnection && on {
            self.forget_inherited(InheritedField::Gateway);
        }
        let before = self.default_port();
        self.toggles.retain(|ticked| *ticked != toggle);
        if on {
            self.toggles.push(toggle);
        }
        let port = self.port.trim();
        // The same for a web console's scheme, as its C# port follows it.
        if matches!(toggle, ProfileToggle::UseSsl | ProfileToggle::PlainHttp)
            && (port.is_empty() || port == before.to_string())
        {
            self.port = self.default_port().to_string();
        }
    }

    /// Ticks or clears "Choose the tunnel port automatically". Ticked, the field shows the
    /// protocol's suggested port again, as the C# `OnUseAutomaticTunnelPortChanged`; cleared,
    /// it keeps what it shows, to be changed.
    fn choose_tunnel_port_automatically(&mut self, on: bool) {
        self.tunnel_port_choice = if on {
            TunnelPortChoice::Automatic
        } else {
            TunnelPortChoice::Manual
        };
        let suggested = self.protocol.suggested_tunnel_port();
        if on || self.local_tunnel_port.trim().is_empty() {
            self.local_tunnel_port = suggested.map(|port| port.to_string()).unwrap_or_default();
        }
    }

    /// The local tunnel port saved: `None` lets the system choose, as the C# reads a port
    /// set to the automatic choice, or to the protocol's suggested port. Checked only where
    /// it is shown; hidden, without a gateway, a port typed that does not read is dropped,
    /// as it could not be used, and one that reads is kept, as the C# keeps `LocalPort`.
    ///
    /// # Errors
    ///
    /// [`DraftError::TunnelPortMissing`] for none, or 0 or less, typed;
    /// [`DraftError::TunnelPortInvalid`] for anything else but a number from 1 to 65535.
    fn saved_local_tunnel_port(&self) -> Result<Option<u16>, DraftError> {
        if self.tunnel_port_choice == TunnelPortChoice::Automatic {
            return Ok(None);
        }
        let shown = self.shows(ProfileField::LocalTunnelPort);
        let typed = self.local_tunnel_port.trim();
        let port = match typed.parse::<i64>() {
            Ok(value) if value <= 0 => Err(DraftError::TunnelPortMissing),
            Ok(value) => u16::try_from(value).map_err(|_| DraftError::TunnelPortInvalid),
            Err(_) if typed.is_empty() => Err(DraftError::TunnelPortMissing),
            Err(_) => Err(DraftError::TunnelPortInvalid),
        };
        match port {
            Ok(port) => {
                Ok(Some(port).filter(|port| Some(*port) != self.protocol.suggested_tunnel_port()))
            }
            Err(error) if shown => Err(error),
            Err(_) => Ok(None),
        }
    }

    /// Routes the profile through gateway `id`, "Connect directly" cleared. A `WinRM` port
    /// still on the HTTPS default goes back to HTTP's, as HTTPS is refused through a gateway.
    pub fn choose_gateway(&mut self, id: ProfileId) {
        self.forget_inherited(InheritedField::Gateway);
        let before = self.default_port();
        self.gateway = Some(id);
        self.toggle(ProfileToggle::DirectConnection, false);
        let port = self.port.trim();
        if port.is_empty() || port == before.to_string() {
            self.port = self.default_port().to_string();
        }
    }

    /// Takes `choice` from an RDP list.
    pub fn choose(&mut self, choice: ProfileChoice) {
        match choice {
            ProfileChoice::ColorDepth(depth) => self.rdp_options.color_depth = depth,
            ProfileChoice::Audio(audio) => self.rdp_options.audio = audio,
            ProfileChoice::Resolution(resolution) => self.rdp_options.resolution = resolution,
            ProfileChoice::Aspect(aspect) => self.rdp_options.aspect = aspect,
            ProfileChoice::External(on) => self.rdp_extras.external = on,
            ProfileChoice::SshMode(mode) => self.ssh_mode = mode,
            ProfileChoice::RemoteOs(remote_os) => self.remote_os = remote_os,
            ProfileChoice::ProxyType(kind) => self.proxy.choose(kind),
            ProfileChoice::ProxyPasswordCleared => self.proxy.clear_saved(),
            ProfileChoice::Preset(width, height) => {
                self.fixed_width = width.to_string();
                self.fixed_height = height.to_string();
            }
            ProfileChoice::ScaleFixed(on) => self.rdp_options.scale_fixed = on,
            ProfileChoice::DynamicResolution(on) => self.rdp_options.dynamic_resolution = on,
            ProfileChoice::Experience(experience, on) => self.rdp_options.set(experience, on),
            ProfileChoice::Extra(switch, on) => switch.set(&mut self.rdp_extras, on),
            ProfileChoice::MultiMonitor(on) => {
                self.rdp_options.resolution = if on {
                    Resolution::MultiMonitor
                } else {
                    Resolution::Auto
                };
                self.rdp_extras.multi_monitor = on;
            }
            ProfileChoice::Monitor(index, on) => {
                let monitors = &mut self.rdp_extras.monitors;
                monitors.retain(|kept| *kept != index);
                if on {
                    monitors.push(index);
                    monitors.sort_unstable();
                }
            }
            ProfileChoice::Environment(environment) => {
                self.forget_inherited(InheritedField::Environment);
                self.environment = environment;
            }
            ProfileChoice::SessionLogging(logging) => self.session_logging = logging,
        }
    }

    /// The RDP options saved: the lists' choices, the administrative session ticked and, in
    /// the fixed mode, the size typed, brought within the limits as the C# dialog does.
    ///
    /// # Errors
    ///
    /// A fixed size that is not a number within the C# limits; checked in the fixed mode
    /// only, where it is shown.
    fn saved_rdp_options(&self) -> Result<RdpOptions, DraftError> {
        let mut options = RdpOptions {
            admin_session: self.is_on(ProfileToggle::AdminSession),
            ..self.rdp_options
        };
        if options.resolution == Resolution::Fixed {
            let width = self.fixed_width()?;
            let height = self.fixed_height()?;
            (options.fixed_width, options.fixed_height) = fixed_desktop(width, height);
        }
        options.resize_enable_delay_ms = self.resize_delay()?;
        Ok(options)
    }

    /// The wait after connecting typed, in milliseconds: `None` when empty, the settings'
    /// value then applying, as the C# `null`.
    ///
    /// # Errors
    ///
    /// [`DraftError::ResizeDelayInvalid`] for anything but 0 or a number within the C# range,
    /// while the field is shown; hidden, such a value is dropped, as it could not be used.
    fn resize_delay(&self) -> Result<Option<u32>, DraftError> {
        match self.resize_delay.trim() {
            "" => Ok(None),
            typed => match typed.parse::<u32>() {
                Ok(ms) if rdp_resize_enable_delay_accepted(ms) => Ok(Some(ms)),
                _ if self.shows(ProfileField::ResizeDelay) => Err(DraftError::ResizeDelayInvalid),
                _ => Ok(None),
            },
        }
    }

    /// The fixed width typed.
    ///
    /// # Errors
    ///
    /// [`DraftError::FixedWidthInvalid`] for anything but a number within the C# limits.
    fn fixed_width(&self) -> Result<u16, DraftError> {
        fixed_side(
            &self.fixed_width,
            FIXED_WIDTH_MAX,
            DraftError::FixedWidthInvalid,
        )
    }

    /// The fixed height typed.
    ///
    /// # Errors
    ///
    /// [`DraftError::FixedHeightInvalid`] for anything but a number within the C# limits.
    fn fixed_height(&self) -> Result<u16, DraftError> {
        fixed_side(
            &self.fixed_height,
            FIXED_HEIGHT_MAX,
            DraftError::FixedHeightInvalid,
        )
    }

    /// Whether the external client spans the monitors, as it reads the profile: always in the
    /// multi-monitor mode, never in the automatic one, and in the others when the profile
    /// asks for it, as the C# reads `RdpMultiMonitor` for a profile saved before its modes.
    #[must_use]
    pub fn spans_monitors(&self) -> bool {
        match self.rdp_options.resolution {
            Resolution::MultiMonitor => true,
            Resolution::Auto => false,
            Resolution::FitWindow | Resolution::Fixed | Resolution::SmartSizing => {
                self.rdp_extras.multi_monitor
            }
        }
    }

    /// The Remote Desktop Gateway saved: none when the field is empty.
    ///
    /// # Errors
    ///
    /// [`DraftError::RdGatewayInvalid`] for anything but a host name or an IPv4 address,
    /// as the C# dialog checks it with the rule the connection applies.
    fn saved_rd_gateway(&self) -> Result<Option<String>, DraftError> {
        match self.rd_gateway.trim() {
            "" => Ok(None),
            typed if is_gateway_address(typed) => Ok(Some(typed.to_owned())),
            _ => Err(DraftError::RdGatewayInvalid),
        }
    }

    /// Whether `field` is shown now: the `WinRM` account only for a stored credential, an RDP
    /// fixed size only in the fixed mode, the SOCKS port only through a gateway.
    #[must_use]
    pub fn shows(&self, field: ProfileField) -> bool {
        let fixed_size = matches!(field, ProfileField::FixedWidth | ProfileField::FixedHeight);
        // As the C# shows it only where it applies: a desktop following its tab.
        let delay_unused = field == ProfileField::ResizeDelay
            && self.rdp_options.sizing() != DesktopSizing::FollowsTab;
        self.protocol.shows(field)
            && !delay_unused
            && !(self.protocol == DraftProtocol::WinRm
                && field == ProfileField::Username
                && !self.is_on(ProfileToggle::StoredCredential))
            && !(fixed_size && self.rdp_options.resolution != Resolution::Fixed)
            // The SOCKS and remote forwards of an SSH shell open without a gateway too, over the
            // server's own connection; an SFTP or RDP profile has them through one only.
            && !(((Self::FORWARD_FIELDS.contains(&field) && self.protocol != DraftProtocol::Ssh)
                || field == ProfileField::LocalTunnelPort)
                && self.routed_gateway().is_none())
    }

    /// Whether the form shows a password field: a `WinRM` profile's only with a stored
    /// credential, as the C# dialog shows it, the current Windows identity having none.
    #[must_use]
    pub fn shows_password(&self) -> bool {
        self.protocol.saves_password()
            && (self.protocol != DraftProtocol::WinRm
                || self.is_on(ProfileToggle::StoredCredential))
    }

    /// The fields of the ports opened through the gateway, shown only through one (an SSH shell
    /// shows them whatever the route).
    const FORWARD_FIELDS: [ProfileField; 3] = [
        ProfileField::SocksPort,
        ProfileField::RemoteBindPort,
        ProfileField::RemoteLocalPort,
    ];

    /// The ports saved, as typed; 0 or empty is none. Checked only where they are shown;
    /// hidden, with no gateway, a value that does not read is dropped, as it could not be
    /// used.
    ///
    /// # Errors
    ///
    /// A shown port that is not a number from 0 to 65535.
    fn saved_forwards(&self) -> Result<Forwards, DraftError> {
        Ok(Forwards {
            socks_port: self.forward_port(ProfileField::SocksPort)?,
            remote_bind_port: self.forward_port(ProfileField::RemoteBindPort)?,
            remote_local_port: self.forward_port(ProfileField::RemoteLocalPort)?,
        })
    }

    /// The local forwards saved. A list left as the form was filled with it stays as written,
    /// an unreadable rule included; a list the user edited is read line by line and saved in
    /// the compact form, as the C# dialog saves it.
    ///
    /// # Errors
    ///
    /// [`DraftError::LocalForwardInvalid`] for a line that is not a rule, where the list is
    /// shown.
    fn saved_local_forwards(&self) -> Result<Vec<String>, DraftError> {
        if !self.shows(ProfileField::LocalForwards)
            || self.local_forwards == self.local_forwards_kept.join(LOCAL_FORWARDS_SEPARATOR)
        {
            return Ok(self.local_forwards_kept.clone());
        }
        let mut rules = Vec::new();
        for line in self.local_forward_lines() {
            match LocalForward::parse(line) {
                Ok(forward) => rules.push(forward.canonical()),
                Err(_) => return Err(DraftError::LocalForwardInvalid),
            }
        }
        Ok(rules)
    }

    /// The lines of the local forwards typed, trimmed, the empty ones left out.
    fn local_forward_lines(&self) -> impl Iterator<Item = &str> {
        self.local_forwards
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
    }

    /// The first line of the local forwards typed that is not a rule, as the C# names it in
    /// `ValidationSshLocalForwardInvalid`; `None` when the list is fine, or not shown.
    #[must_use]
    pub fn first_invalid_local_forward(&self) -> Option<&str> {
        if !self.shows(ProfileField::LocalForwards) {
            return None;
        }
        self.local_forward_lines()
            .find(|line| LocalForward::parse(line).is_err())
    }

    /// The port typed in `field`, one of [`Self::FORWARD_FIELDS`]; 0 or empty is none.
    ///
    /// # Errors
    ///
    /// The field's own error for a shown port that is not a number from 0 to 65535.
    fn forward_port(&self, field: ProfileField) -> Result<Option<u16>, DraftError> {
        let error = match field {
            ProfileField::RemoteBindPort => DraftError::RemoteBindPortInvalid,
            ProfileField::RemoteLocalPort => DraftError::RemoteLocalPortInvalid,
            _ => DraftError::SocksPortInvalid,
        };
        match self.value(field).trim() {
            "" => Ok(None),
            typed => match typed.parse::<u16>() {
                Ok(port) => Ok(Some(port).filter(|port| *port != 0)),
                Err(_) if self.shows(field) => Err(error),
                Err(_) => Ok(None),
            },
        }
    }

    /// Every reason the form cannot be saved, one per field to fix, in form order: what the
    /// C# server dialog counts on each tab's header once a save is refused. The first is
    /// the one [`Self::to_saved`], then [`Self::metadata`], give.
    #[must_use]
    pub fn errors(&self) -> Vec<DraftError> {
        let serverless = self.protocol.is_serverless();
        let mut errors: Vec<DraftError> = [
            self.name
                .trim()
                .is_empty()
                .then_some(DraftError::NameMissing),
            self.has_control_character()
                .then_some(DraftError::ControlCharacter),
            (!serverless).then(|| host(&self.host).err()).flatten(),
            (!serverless).then(|| self.typed_port().err()).flatten(),
            self.checked_username().err(),
            self.domain
                .trim()
                .chars()
                .any(|c| c.is_whitespace() || c == '"')
                .then_some(DraftError::DomainInvalid),
        ]
        .into_iter()
        .flatten()
        .collect();
        let forwards = Self::FORWARD_FIELDS
            .into_iter()
            .filter_map(|field| self.forward_port(field).err());
        let tunnel_port = self.saved_local_tunnel_port().err();
        match self.protocol {
            DraftProtocol::Ssh | DraftProtocol::Sftp => {
                errors.extend(forwards);
                errors.extend(self.saved_local_forwards().err());
                errors.extend(tunnel_port);
            }
            DraftProtocol::Rdp => {
                errors.extend(self.saved_rd_gateway().err());
                if self.rdp_options.resolution == Resolution::Fixed {
                    errors.extend(self.fixed_width().err());
                    errors.extend(self.fixed_height().err());
                }
                errors.extend(self.resize_delay().err());
                errors.extend(forwards);
                errors.extend(tunnel_port);
            }
            DraftProtocol::WinRm => {
                if self.is_on(ProfileToggle::StoredCredential)
                    && self.checked_username().is_ok_and(str::is_empty)
                {
                    errors.push(DraftError::UsernameMissing);
                }
                errors.extend(tunnel_port);
            }
            DraftProtocol::Web => errors.extend(self.web_host_error()),
            DraftProtocol::Local => {
                if local_draft::arguments_of(&self.local_arguments).is_none() {
                    errors.push(DraftError::ArgumentsInvalid);
                }
            }
            DraftProtocol::Vnc
            | DraftProtocol::Telnet
            | DraftProtocol::Ftp
            | DraftProtocol::Citrix => {}
        }
        errors.extend(self.metadata().err());
        // One per field, as the C# keeps one error per box.
        let mut fields = Vec::new();
        errors.retain(|error| {
            let field = error.field();
            let first = !fields.contains(&field);
            fields.push(field);
            first
        });
        errors
    }

    /// What a web console's host has against it, past what every host is checked for: a
    /// name or an address alone, as the C# `WebAddress.TryBuild` takes it.
    fn web_host_error(&self) -> Option<DraftError> {
        if host(&self.host).is_err() {
            // Said by the check every host goes through.
            return None;
        }
        heimdall_core::web::authority_host(&self.host)
            .err()
            .map(|_| DraftError::HostInvalid)
    }

    /// The post-connect steps saved, of an SSH form: approved by the store, which the user
    /// who wrote them does when saving, as the C# dialog confirms them.
    fn saved_post_connect(&self) -> PostConnect {
        PostConnect {
            steps: self.post_connect.steps.clone(),
            approved: None,
        }
    }

    /// The user name saved: the one typed where the form shows it, else none.
    ///
    /// # Errors
    ///
    /// [`DraftError::UsernameInvalid`] for a space, a control character or a double quote: a
    /// `WinRM` account is written into a command, and no account name holds one.
    fn checked_username(&self) -> Result<&str, DraftError> {
        let username = if self.shows(ProfileField::Username) {
            self.username.trim()
        } else {
            ""
        };
        if username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"')
        {
            return Err(DraftError::UsernameInvalid);
        }
        Ok(username)
    }

    /// Whether a text of the form, trimmed as it is saved, or a step's command holds a control
    /// character.
    fn has_control_character(&self) -> bool {
        [
            &self.name,
            &self.group,
            &self.key_path,
            &self.certificate_path,
            &self.domain,
            &self.vault_entry,
            &self.local_program,
            &self.local_arguments,
            &self.working_directory,
            &self.store_front_url,
            &self.app_name,
            &self.ica_file,
            &self.web_path,
        ]
        .iter()
        .any(|text| text.trim().chars().any(char::is_control))
            || self.post_connect_has_control()
    }

    /// Whether a step's command holds a control character, which a line typed into a shell
    /// cannot carry.
    fn post_connect_has_control(&self) -> bool {
        self.protocol == DraftProtocol::Ssh
            && self
                .post_connect
                .steps
                .iter()
                .any(|step| step.input.chars().any(char::is_control))
    }

    /// Whether `toggle` is shown now: skipping certificate checks only over HTTPS.
    #[must_use]
    pub fn shows_toggle(&self, toggle: ProfileToggle) -> bool {
        match toggle {
            // Through a gateway, HTTP only, as the C# dialog forces it.
            ProfileToggle::UseSsl => !self.winrm_routed(),
            ProfileToggle::SkipCertificateCheck => self.uses_ssl(),
            // Windows only; elsewhere shown only when ticked already, to be cleared.
            ProfileToggle::RunAsAdministrator => {
                crate::elevated_shell::SUPPORTED || self.is_on(ProfileToggle::RunAsAdministrator)
            }
            _ => true,
        }
    }

    /// A `WinRM` form with a gateway chosen.
    fn winrm_routed(&self) -> bool {
        self.protocol == DraftProtocol::WinRm && self.routed_gateway().is_some()
    }

    /// `WinRM` over HTTPS: ticked, and no gateway chosen, through which HTTPS is refused.
    #[must_use]
    pub fn uses_ssl(&self) -> bool {
        self.is_on(ProfileToggle::UseSsl) && !self.winrm_routed()
    }

    /// The SSH mode saved: `PuTTY` only for a shell, an SFTP profile always opening its files
    /// in a tab.
    fn saved_ssh_mode(&self) -> SshMode {
        if self.protocol == DraftProtocol::Ssh {
            self.ssh_mode
        } else {
            SshMode::Embedded
        }
    }

    /// X11 forwarding saved: for a shell only, as the C# box shows for SSH alone.
    fn saved_x11_forwarding(&self) -> bool {
        self.protocol == DraftProtocol::Ssh && self.is_on(ProfileToggle::X11Forwarding)
    }

    /// Whether the form warns that X11 forwarding lets the server see this computer's
    /// display: the box ticked on a shell.
    #[must_use]
    pub fn warns_x11(&self) -> bool {
        self.saved_x11_forwarding()
    }

    /// The gateway saved with the profile: none when "Connect directly" is ticked, the
    /// chosen one being kept in the form as the C# combo keeps its selection.
    #[must_use]
    pub fn routed_gateway(&self) -> Option<ProfileId> {
        if self.is_on(ProfileToggle::DirectConnection) {
            None
        } else {
            self.gateway.clone()
        }
    }

    /// The port typed, or the protocol's when the field is empty.
    fn typed_port(&self) -> Result<u16, DraftError> {
        match self.port.trim() {
            "" => Ok(self.default_port()),
            typed => typed
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or(DraftError::PortInvalid),
        }
    }

    /// The address and port "Test address" dials: what the form holds, checked as a save
    /// checks them; `None` for a local shell or a Citrix application, which have no address,
    /// or while they are wrong.
    #[must_use]
    pub fn test_target(&self) -> Option<(String, u16)> {
        if self.protocol.is_serverless() {
            return None;
        }
        Some((host(&self.host).ok()?, self.typed_port().ok()?))
    }

    /// Whether "Test address" reads an SSH server's banner too, as the C# does for the SSH
    /// family.
    #[must_use]
    pub fn tests_ssh(&self) -> bool {
        matches!(self.protocol, DraftProtocol::Ssh | DraftProtocol::Sftp)
    }

    /// The port an empty field stands for.
    #[must_use]
    pub fn default_port(&self) -> u16 {
        match self.protocol {
            DraftProtocol::Ssh | DraftProtocol::Sftp => DEFAULT_SSH_PORT,
            DraftProtocol::Rdp => DEFAULT_RDP_PORT,
            DraftProtocol::Vnc => DEFAULT_VNC_PORT,
            DraftProtocol::Telnet => DEFAULT_TELNET_PORT,
            DraftProtocol::WinRm if self.uses_ssl() => DEFAULT_WINRM_HTTPS_PORT,
            DraftProtocol::WinRm => DEFAULT_WINRM_HTTP_PORT,
            DraftProtocol::Local | DraftProtocol::Citrix => NO_PORT,
            DraftProtocol::Ftp => DEFAULT_FTP_PORT,
            DraftProtocol::Web => {
                heimdall_core::web::default_port_for(self.is_on(ProfileToggle::PlainHttp))
            }
        }
    }

    /// The profile this form describes, of its protocol, under `id`.
    ///
    /// # Errors
    ///
    /// The first [`DraftError`] in form order.
    pub fn to_saved(&self, id: ProfileId) -> Result<DraftProfile, DraftError> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(DraftError::NameMissing);
        }
        let group = self.group.trim();
        let key_path = self.key_path.trim();
        let certificate_path = self.certificate_path.trim();
        let domain = self.domain.trim();
        let vault_entry = self.vault_entry.trim();
        if self.has_control_character() {
            return Err(DraftError::ControlCharacter);
        }
        // A local shell has no server; a Citrix application names its own.
        let serverless = self.protocol.is_serverless();
        let host = if serverless {
            String::new()
        } else {
            host(&self.host)?
        };
        let port = if serverless {
            NO_PORT
        } else {
            self.typed_port()?
        };
        let username = self.checked_username()?;
        if domain.chars().any(|c| c.is_whitespace() || c == '"') {
            return Err(DraftError::DomainInvalid);
        }
        self.build(Checked {
            id,
            name: name.to_owned(),
            group: (!group.is_empty()).then(|| group.to_owned()),
            host,
            port,
            username,
            key_path,
            certificate_path,
            domain,
            vault_entry,
        })
    }

    /// The profile of the form's protocol, from its fields checked.
    ///
    /// # Errors
    ///
    /// What only one protocol checks: an RDP fixed size, a forwarded port, a `WinRM`
    /// account, a local shell's arguments.
    #[expect(clippy::too_many_lines, reason = "one profile literal per protocol")]
    fn build(&self, checked: Checked<'_>) -> Result<DraftProfile, DraftError> {
        let Checked {
            id,
            name,
            group,
            host,
            port,
            username,
            key_path,
            certificate_path,
            domain,
            vault_entry,
        } = checked;
        let optional = |text: &str| (!text.is_empty()).then(|| text.to_owned());
        Ok(match self.protocol {
            DraftProtocol::Ssh | DraftProtocol::Sftp => DraftProfile::Ssh(SshProfile {
                certificate_path: optional(certificate_path).map(PathBuf::from),
                id,
                name,
                group,
                host,
                port,
                username: optional(username),
                key_path: optional(key_path).map(PathBuf::from),
                gateway: self.routed_gateway(),
                local_tunnel_port: self.saved_local_tunnel_port()?,
                vault_entry: optional(vault_entry),
                local_forwards: self.saved_local_forwards()?,
                forwards: self.saved_forwards()?,
                post_connect: self.saved_post_connect(),
                forward_agent: self.protocol == DraftProtocol::Ssh
                    && self.is_on(ProfileToggle::ForwardAgent),
                compression: self.is_on(ProfileToggle::Compression),
                sftp: self.protocol == DraftProtocol::Sftp,
                legacy_algorithms: self.is_on(ProfileToggle::LegacyAlgorithms),
                session_logging: self.saved_session_logging(),
                ssh_mode: self.saved_ssh_mode(),
                x11_forwarding: self.saved_x11_forwarding(),
                remote_os: self.remote_os,
                proxy: self.proxy.settings_to(&self.host)?,
            }),
            DraftProtocol::Rdp => DraftProfile::Rdp(RdpProfile {
                extras: RdpExtras {
                    strict_server_authentication: self
                        .is_on(ProfileToggle::StrictServerAuthentication),
                    rd_gateway: self.saved_rd_gateway()?,
                    ..self.rdp_extras.clone()
                },
                id,
                name,
                group,
                host,
                port,
                username: optional(username),
                domain: optional(domain),
                allow_tls_only: !self.is_on(ProfileToggle::Nla),
                gateway: self.routed_gateway(),
                local_tunnel_port: self.saved_local_tunnel_port()?,
                remote_os: self.remote_os,
                redirect_clipboard: self.is_on(ProfileToggle::RedirectClipboard),
                redirect_drives: self.is_on(ProfileToggle::RedirectDrives),
                options: self.saved_rdp_options()?,
                vault_entry: optional(vault_entry),
                forwards: self.saved_forwards()?,
                follow_defaults: self.is_on(ProfileToggle::FollowDefaults),
                several_servers: self.is_on(ProfileToggle::SeveralServers),
                anti_idle: self.is_on(ProfileToggle::AntiIdle),
                auto_reconnect: self.is_on(ProfileToggle::AutoReconnect),
            }),
            DraftProtocol::Vnc => DraftProfile::Vnc(VncProfile {
                remote_os: self.remote_os,
                id,
                name,
                group,
                host,
                port,
                view_only: self.is_on(ProfileToggle::ViewOnly),
                allow_no_password: self.is_on(ProfileToggle::AllowNoPassword),
                require_tls: self.is_on(ProfileToggle::RequireTls),
                username: optional(username),
                vault_entry: optional(vault_entry),
            }),
            DraftProtocol::WinRm => {
                let stored = self.is_on(ProfileToggle::StoredCredential);
                if stored && username.is_empty() {
                    return Err(DraftError::UsernameMissing);
                }
                let use_ssl = self.uses_ssl();
                DraftProfile::WinRm(WinRmProfile {
                    remote_os: self.remote_os,
                    id,
                    name,
                    group,
                    host,
                    port,
                    use_ssl,
                    skip_certificate_check: use_ssl
                        && self.is_on(ProfileToggle::SkipCertificateCheck),
                    username: stored.then(|| username.to_owned()),
                    gateway: self.routed_gateway(),
                    local_tunnel_port: self.saved_local_tunnel_port()?,
                })
            }
            DraftProtocol::Local => self.saved_local(id, name, group)?,
            DraftProtocol::Citrix => self.saved_citrix(id, name, group),
            DraftProtocol::Web => {
                if let Some(error) = self.web_host_error() {
                    return Err(error);
                }
                DraftProfile::Web(WebProfile {
                    remote_os: self.remote_os,
                    id,
                    name,
                    group,
                    host,
                    port,
                    use_http: self.is_on(ProfileToggle::PlainHttp),
                    path: optional(self.web_path.trim()),
                    username: optional(username),
                    gateway: self.routed_gateway(),
                })
            }
            DraftProtocol::Ftp => DraftProfile::Ftp(FtpProfile {
                remote_os: self.remote_os,
                id,
                name,
                group,
                host,
                port,
                username: optional(username),
                passive: self.is_on(ProfileToggle::Passive),
                tls: self.is_on(ProfileToggle::Tls),
                vault_entry: optional(vault_entry),
            }),
            DraftProtocol::Telnet => DraftProfile::Telnet(TelnetProfile {
                id,
                name,
                group,
                host,
                port,
                session_logging: self.session_logging,
                remote_os: self.remote_os,
            }),
        })
    }

    /// The text of `field`.
    #[must_use]
    pub fn value(&self, field: ProfileField) -> &str {
        match field {
            ProfileField::Name => &self.name,
            ProfileField::Group => &self.group,
            ProfileField::Host => &self.host,
            ProfileField::Port => &self.port,
            ProfileField::StoreFrontUrl => &self.store_front_url,
            ProfileField::AppName => &self.app_name,
            ProfileField::IcaFile => &self.ica_file,
            ProfileField::WebPath => &self.web_path,
            ProfileField::Username => &self.username,
            ProfileField::KeyPath => &self.key_path,
            ProfileField::CertificatePath => &self.certificate_path,
            ProfileField::Domain => &self.domain,
            ProfileField::FixedWidth => &self.fixed_width,
            ProfileField::FixedHeight => &self.fixed_height,
            ProfileField::ResizeDelay => &self.resize_delay,
            ProfileField::VaultEntry => &self.vault_entry,
            ProfileField::Tags => &self.tags,
            ProfileField::MacAddress => &self.mac_address,
            ProfileField::SocksPort => &self.socks_port,
            ProfileField::RemoteBindPort => &self.remote_bind_port,
            ProfileField::RemoteLocalPort => &self.remote_local_port,
            ProfileField::LocalForwards => &self.local_forwards,
            ProfileField::LocalTunnelPort => &self.local_tunnel_port,
            ProfileField::RdGateway => &self.rd_gateway,
            ProfileField::LocalProgram => &self.local_program,
            ProfileField::LocalArguments => &self.local_arguments,
            ProfileField::WorkingDirectory => &self.working_directory,
            ProfileField::ProxyHost
            | ProfileField::ProxyPort
            | ProfileField::ProxyUsername
            | ProfileField::ProxyPassword => self.proxy.value(field),
        }
    }

    /// The folder `field` was taken from, while the user has not changed it.
    #[must_use]
    pub fn inherited_from(&self, field: InheritedField) -> Option<&str> {
        self.from_folder
            .iter()
            .find(|(inherited, _)| *inherited == field)
            .map(|(_, folder)| folder.as_str())
    }

    /// Takes `field` out of what came from the folder: the user chose it.
    fn forget_inherited(&mut self, field: InheritedField) {
        self.from_folder
            .retain(|(inherited, _)| *inherited != field);
    }

    /// Fills a new session's form from the defaults of the folder it is in: only what the
    /// user has not set, as the C# `GroupDefaultsDto.ApplyTo` fills only what is unset. What
    /// an earlier folder gave and the user has not touched is replaced first, so typing
    /// another folder in the form follows it.
    ///
    /// Unset means: no account, no key, no gateway and not "direct connection", no
    /// environment, and a port the user never typed in. The account, the key and the port
    /// are SSH and SFTP's; the gateway is every protocol's that goes through one. A form
    /// that edits a saved session is left as it is.
    pub fn apply_folder_defaults(
        &mut self,
        resolved: &ResolvedDefaults,
        gateway_exists: impl Fn(&ProfileId) -> bool,
    ) {
        if self.editing.is_some() || !self.protocol_chosen {
            return;
        }
        for (field, _) in std::mem::take(&mut self.from_folder) {
            match field {
                InheritedField::Username => self.username.clear(),
                InheritedField::KeyPath => self.key_path.clear(),
                InheritedField::Port => self.port = self.default_port().to_string(),
                InheritedField::Gateway => self.gateway = None,
                InheritedField::Environment => self.environment = None,
            }
        }
        let ssh = matches!(self.protocol, DraftProtocol::Ssh | DraftProtocol::Sftp);
        let mut taken = Vec::new();
        if self.protocol.routes_through_gateway()
            && self.gateway.is_none()
            && !self.is_on(ProfileToggle::DirectConnection)
            && let Some(inherited) = &resolved.gateway
            && gateway_exists(&inherited.value)
        {
            self.choose_gateway(inherited.value.clone());
            taken.push((InheritedField::Gateway, inherited.folder.clone()));
        }
        if ssh {
            if self.username.trim().is_empty()
                && let Some(inherited) = &resolved.username
            {
                self.username.clone_from(&inherited.value);
                taken.push((InheritedField::Username, inherited.folder.clone()));
            }
            if self.key_path.trim().is_empty()
                && let Some(inherited) = &resolved.key_path
            {
                self.key_path = inherited.value.to_string_lossy().into_owned();
                taken.push((InheritedField::KeyPath, inherited.folder.clone()));
            }
            if !self.edited.contains(&InheritedField::Port)
                && let Some(inherited) = &resolved.port
            {
                self.port = inherited.value.to_string();
                taken.push((InheritedField::Port, inherited.folder.clone()));
            }
        }
        if self.environment.is_none()
            && let Some(inherited) = &resolved.environment
        {
            self.environment = Some(inherited.value);
            taken.push((InheritedField::Environment, inherited.folder.clone()));
        }
        self.from_folder = taken;
    }

    /// Replaces the text of `field`.
    pub fn set(&mut self, field: ProfileField, value: String) {
        if ProxyDraft::owns(field) {
            self.proxy.set(field, value);
            return;
        }
        match field {
            ProfileField::Username => self.forget_inherited(InheritedField::Username),
            ProfileField::KeyPath => self.forget_inherited(InheritedField::KeyPath),
            ProfileField::Port => {
                self.forget_inherited(InheritedField::Port);
                if !self.edited.contains(&InheritedField::Port) {
                    self.edited.push(InheritedField::Port);
                }
            }
            _ => {}
        }
        // What the test found was about the address it dialled, not this one.
        if matches!(field, ProfileField::Host | ProfileField::Port) {
            self.address_test = AddressTest::Idle;
        }
        *match field {
            ProfileField::Name => &mut self.name,
            ProfileField::Group => &mut self.group,
            ProfileField::Host => &mut self.host,
            ProfileField::Port => &mut self.port,
            ProfileField::StoreFrontUrl => &mut self.store_front_url,
            ProfileField::AppName => &mut self.app_name,
            ProfileField::IcaFile => &mut self.ica_file,
            ProfileField::WebPath => &mut self.web_path,
            ProfileField::Username => &mut self.username,
            ProfileField::KeyPath => &mut self.key_path,
            ProfileField::CertificatePath => &mut self.certificate_path,
            ProfileField::Domain => &mut self.domain,
            ProfileField::FixedWidth => &mut self.fixed_width,
            ProfileField::FixedHeight => &mut self.fixed_height,
            ProfileField::ResizeDelay => &mut self.resize_delay,
            ProfileField::VaultEntry => &mut self.vault_entry,
            ProfileField::Tags => &mut self.tags,
            ProfileField::MacAddress => &mut self.mac_address,
            ProfileField::SocksPort => &mut self.socks_port,
            ProfileField::RemoteBindPort => &mut self.remote_bind_port,
            ProfileField::RemoteLocalPort => &mut self.remote_local_port,
            ProfileField::LocalForwards => &mut self.local_forwards,
            ProfileField::LocalTunnelPort => &mut self.local_tunnel_port,
            ProfileField::RdGateway => &mut self.rd_gateway,
            ProfileField::LocalProgram => &mut self.local_program,
            ProfileField::LocalArguments => &mut self.local_arguments,
            ProfileField::WorkingDirectory => &mut self.working_directory,
            // Taken by the proxy above.
            ProfileField::ProxyHost
            | ProfileField::ProxyPort
            | ProfileField::ProxyUsername
            | ProfileField::ProxyPassword => return,
        } = value;
    }

    /// The profile this form describes, under `id`.
    ///
    /// # Errors
    ///
    /// The first [`DraftError`] in form order.
    pub fn to_profile(&self, id: ProfileId) -> Result<SshProfile, DraftError> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(DraftError::NameMissing);
        }
        let group = self.group.trim();
        let key_path = self.key_path.trim();
        let certificate_path = self.certificate_path.trim();
        if [name, group, key_path, certificate_path]
            .iter()
            .any(|text| text.chars().any(char::is_control))
        {
            return Err(DraftError::ControlCharacter);
        }
        let host = host(&self.host)?;
        let port = match self.port.trim() {
            "" => DEFAULT_SSH_PORT,
            typed => typed
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or(DraftError::PortInvalid)?,
        };
        let username = self.username.trim();
        if username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(DraftError::UsernameInvalid);
        }
        let optional = |text: &str| (!text.is_empty()).then(|| text.to_owned());
        Ok(SshProfile {
            certificate_path: optional(certificate_path).map(PathBuf::from),
            id,
            name: name.to_owned(),
            group: optional(group),
            host,
            port,
            username: optional(username),
            key_path: optional(key_path).map(PathBuf::from),
            gateway: self.gateway.clone(),
            local_tunnel_port: self.saved_local_tunnel_port()?,
            vault_entry: optional(self.vault_entry.trim()),
            local_forwards: self.saved_local_forwards()?,
            forwards: self.saved_forwards()?,
            post_connect: self.saved_post_connect(),
            forward_agent: self.is_on(ProfileToggle::ForwardAgent),
            compression: self.is_on(ProfileToggle::Compression),
            sftp: false,
            legacy_algorithms: self.is_on(ProfileToggle::LegacyAlgorithms),
            session_logging: self.session_logging,
            ssh_mode: self.saved_ssh_mode(),
            x11_forwarding: self.saved_x11_forwarding(),
            remote_os: self.remote_os,
            proxy: self.proxy.settings_to(&self.host)?,
        })
    }
}

/// A port as the form shows it: empty for none.
fn port_text(port: Option<u16>) -> String {
    port.map(|port| port.to_string()).unwrap_or_default()
}

/// A side of a fixed RDP desktop typed: a number from the C# minimum to `max`.
///
/// # Errors
///
/// `error` for anything else.
fn fixed_side(typed: &str, max: u16, error: DraftError) -> Result<u16, DraftError> {
    typed
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|side| (FIXED_SIDE_MIN..=max).contains(side))
        .ok_or(error)
}

/// The address as saved: trimmed, and an IPv6 address without the brackets it may have
/// been typed with.
pub(crate) fn host(typed: &str) -> Result<String, DraftError> {
    let typed = typed.trim();
    if typed.is_empty() {
        return Err(DraftError::HostMissing);
    }
    if typed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DraftError::HostInvalid);
    }
    if typed.contains('@') {
        return Err(DraftError::HostHasUser);
    }
    let bare = typed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(typed);
    // One colon is a port; an IPv6 address has at least two.
    match bare.matches(':').count() {
        0 => Ok(bare.to_owned()),
        1 => Err(DraftError::HostHasPort),
        _ if bare.contains(['[', ']']) => Err(DraftError::HostHasPort),
        _ => Ok(bare.to_owned()),
    }
}

/// Whether `typed` names a Remote Desktop Gateway as the C# `InputValidator` "Address" rule
/// reads one: an IPv4 address, or a DNS name starting with a letter, of letters, digits and
/// hyphens, no label empty, longer than [`MAX_DNS_LABEL_LENGTH`] or starting or ending with a
/// hyphen, the whole at most [`MAX_GATEWAY_NAME_LENGTH`] long.
fn is_gateway_address(typed: &str) -> bool {
    if typed.len() > MAX_GATEWAY_NAME_LENGTH {
        return false;
    }
    if typed.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    typed.starts_with(|c: char| c.is_ascii_alphabetic())
        && typed.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_DNS_LABEL_LENGTH
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// An identifier none of `taken` holds.
#[must_use]
pub fn new_id(taken: &[SshProfile]) -> ProfileId {
    // Nanoseconds since the epoch, mixed with a per-process random key: unique across
    // processes in practice, and checked against what is saved here.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let mut seed = RandomState::new().hash_one(nanos);
    loop {
        let id = ProfileId::new(format!("{ID_PREFIX}{seed:016x}"));
        if !taken.iter().any(|profile| profile.id == id) {
            return id;
        }
        seed = seed.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(host: &str, port: &str) -> ProfileDraft {
        ProfileDraft {
            name: "web".to_owned(),
            host: host.to_owned(),
            port: port.to_owned(),
            ..ProfileDraft::default()
        }
    }

    fn id() -> ProfileId {
        ProfileId::new("x")
    }

    #[test]
    fn a_full_form_becomes_a_trimmed_profile() {
        let form = ProfileDraft {
            editing: None,
            name: "  web  ".to_owned(),
            group: " Prod ".to_owned(),
            host: " web.example.org ".to_owned(),
            port: " 2222 ".to_owned(),
            username: " admin ".to_owned(),
            key_path: " /home/me/.ssh/id_ed25519 ".to_owned(),
            ..ProfileDraft::default()
        };
        let profile = form.to_profile(id()).expect("valid");
        assert_eq!(profile.name, "web");
        assert_eq!(profile.group.as_deref(), Some("Prod"));
        assert_eq!(profile.host, "web.example.org");
        assert_eq!(profile.port, 2222);
        assert_eq!(profile.username.as_deref(), Some("admin"));
        assert_eq!(
            profile.key_path,
            Some(PathBuf::from("/home/me/.ssh/id_ed25519"))
        );
        assert_eq!(
            ProfileDraft::from_profile(&profile).to_profile(id()),
            Ok(profile)
        );
    }

    #[test]
    fn a_certificate_path_is_trimmed_saved_read_back_and_blank_means_none() {
        let mut profile = draft("host", "").to_profile(id()).expect("valid");
        profile.key_path = Some(PathBuf::from("/k/id"));
        profile.certificate_path = Some(PathBuf::from("/k/id-cert.pub"));
        let form = ProfileDraft::from_profile(&profile);
        assert_eq!(form.certificate_path, "/k/id-cert.pub");
        assert_eq!(form.to_profile(id()), Ok(profile.clone()));
        let mut form = ProfileDraft::from_profile(&profile);
        form.set(ProfileField::CertificatePath, "  /c/other.pub ".to_owned());
        assert_eq!(
            form.to_profile(id()).expect("valid").certificate_path,
            Some(PathBuf::from("/c/other.pub"))
        );
        form.set(ProfileField::CertificatePath, "   ".to_owned());
        assert_eq!(form.to_profile(id()).expect("valid").certificate_path, None);
        form.set(ProfileField::CertificatePath, "/c/a\tb.pub".to_owned());
        assert_eq!(form.to_profile(id()), Err(DraftError::ControlCharacter));
        assert_eq!(form.to_saved(id()), Err(DraftError::ControlCharacter));
    }

    #[test]
    fn the_save_path_keeps_the_certificate_for_ssh_and_sftp_and_blank_means_none() {
        for protocol in [DraftProtocol::Ssh, DraftProtocol::Sftp] {
            let mut form = ProfileDraft::new_for(protocol);
            form.set(ProfileField::Name, "web".to_owned());
            form.set(ProfileField::Host, "web.lab".to_owned());
            form.set(ProfileField::CertificatePath, " /k/id-cert.pub ".to_owned());
            let Ok(DraftProfile::Ssh(saved)) = form.to_saved(id()) else {
                panic!("an SSH profile for {protocol:?}");
            };
            assert_eq!(
                saved.certificate_path,
                Some(PathBuf::from("/k/id-cert.pub")),
                "{protocol:?}"
            );
            form.set(ProfileField::CertificatePath, "  ".to_owned());
            let Ok(DraftProfile::Ssh(blank)) = form.to_saved(id()) else {
                panic!("an SSH profile for {protocol:?}");
            };
            assert_eq!(blank.certificate_path, None, "{protocol:?}");
        }
    }

    #[test]
    fn the_certificate_field_is_the_ssh_familys_and_sits_on_the_general_tab() {
        for protocol in [
            DraftProtocol::Ssh,
            DraftProtocol::Sftp,
            DraftProtocol::Rdp,
            DraftProtocol::Ftp,
            DraftProtocol::Vnc,
            DraftProtocol::Web,
            DraftProtocol::Local,
        ] {
            let shown = ProfileDraft::new_for(protocol).shows(ProfileField::CertificatePath);
            assert_eq!(
                shown,
                matches!(protocol, DraftProtocol::Ssh | DraftProtocol::Sftp),
                "{protocol:?}"
            );
        }
    }

    #[test]
    fn empty_optional_fields_are_absent_and_the_port_defaults() {
        let profile = draft("host", "").to_profile(id()).expect("valid");
        assert_eq!(profile.port, DEFAULT_SSH_PORT);
        assert_eq!(
            (profile.group, profile.username, profile.key_path),
            (None, None, None)
        );
    }

    #[test]
    fn addresses_are_checked_and_ipv6_loses_its_brackets() {
        let host = |typed: &str| draft(typed, "").to_profile(id()).map(|p| p.host);
        assert_eq!(host("[2001:db8::1]"), Ok("2001:db8::1".to_owned()));
        assert_eq!(host("2001:db8::1"), Ok("2001:db8::1".to_owned()));
        assert_eq!(host("10.0.0.1"), Ok("10.0.0.1".to_owned()));
        assert_eq!(host("  "), Err(DraftError::HostMissing));
        assert_eq!(host("a b"), Err(DraftError::HostInvalid));
        assert_eq!(host("root@web"), Err(DraftError::HostHasUser));
        assert_eq!(host("web:2222"), Err(DraftError::HostHasPort));
        assert_eq!(host("[2001:db8::1]:22"), Err(DraftError::HostHasPort));
    }

    #[test]
    fn ports_are_one_to_65535() {
        let port = |typed: &str| draft("h", typed).to_profile(id()).map(|p| p.port);
        assert_eq!(port("1"), Ok(1));
        assert_eq!(port("65535"), Ok(65535));
        for bad in ["0", "65536", "-1", "22a", "2 2"] {
            assert_eq!(port(bad), Err(DraftError::PortInvalid), "{bad}");
        }
    }

    #[test]
    fn names_users_and_control_characters() {
        let mut form = draft("h", "");
        form.name = " ".to_owned();
        assert_eq!(form.to_profile(id()), Err(DraftError::NameMissing));
        form.name = "a\tb".to_owned();
        assert_eq!(form.to_profile(id()), Err(DraftError::ControlCharacter));
        form.name = "ok".to_owned();
        form.username = "two words".to_owned();
        assert_eq!(form.to_profile(id()), Err(DraftError::UsernameInvalid));
    }

    #[test]
    fn a_new_id_avoids_every_taken_one() {
        let first = new_id(&[]);
        assert!(first.as_str().starts_with(ID_PREFIX));
        let taken = SshProfile {
            certificate_path: None,
            id: first.clone(),
            name: "a".to_owned(),
            group: None,
            host: "h".to_owned(),
            port: 22,
            username: None,
            key_path: None,
            gateway: None,
            local_tunnel_port: None,
            vault_entry: None,
            local_forwards: Vec::new(),
            forwards: heimdall_core::profile::Forwards::default(),
            post_connect: heimdall_core::post_connect::PostConnect::default(),
            forward_agent: false,
            compression: false,
            sftp: false,
            legacy_algorithms: false,
            session_logging: None,
            ssh_mode: heimdall_core::profile::SshMode::Embedded,
            x11_forwarding: false,
            remote_os: heimdall_core::profile::RemoteOs::Auto,
            proxy: heimdall_core::proxy::ProxySettings::default(),
        };
        let second = new_id(std::slice::from_ref(&taken));
        assert_ne!(second, first);
    }

    #[test]
    fn a_new_session_starts_as_the_csharp_one() {
        let rdp = ProfileDraft::new_for(DraftProtocol::Rdp);
        assert_eq!(rdp.port, "3389");
        assert!(rdp.is_on(ProfileToggle::RedirectClipboard));
        assert!(
            !rdp.is_on(ProfileToggle::RedirectDrives),
            "drives kept unless shared"
        );
        assert!(rdp.is_on(ProfileToggle::Nla), "NLA required unless cleared");
        assert!(
            !rdp.is_on(ProfileToggle::AdminSession),
            "the ordinary session unless asked"
        );
        assert!(
            !rdp.is_on(ProfileToggle::SeveralServers),
            "one machine per address unless said"
        );
        assert!(!rdp.is_on(ProfileToggle::AntiIdle), "off, as the C#");
        assert!(rdp.is_on(ProfileToggle::AutoReconnect), "on, as the C#");
        assert_eq!(
            rdp.rdp_options,
            RdpOptions {
                resolution: Resolution::Auto,
                ..RdpOptions::default()
            },
            "sized automatically, as a new C# profile"
        );
        assert_eq!(
            ProfileToggle::of(DraftProtocol::Rdp),
            [
                ProfileToggle::RedirectClipboard,
                ProfileToggle::RedirectDrives,
                ProfileToggle::AntiIdle,
                ProfileToggle::AutoReconnect,
                ProfileToggle::Nla,
                ProfileToggle::StrictServerAuthentication,
                ProfileToggle::AdminSession,
                // Not in the C# dialog, which always asks: after its boxes.
                ProfileToggle::SeveralServers,
                // Every form's last, as the C# dialog's favorite box.
                ProfileToggle::Favorite,
            ],
            "in the C# dialog's order"
        );
        for (protocol, port) in [
            (DraftProtocol::Ssh, "22"),
            (DraftProtocol::WinRm, "5985"),
            (DraftProtocol::Vnc, "5900"),
            (DraftProtocol::Telnet, "23"),
        ] {
            assert_eq!(ProfileDraft::new_for(protocol).port, port, "{protocol:?}");
        }
    }

    #[test]
    fn a_socks_port_is_shown_for_ssh_whatever_the_route_and_for_rdp_only_through_a_gateway() {
        let socks = |draft: &ProfileDraft, typed: &str| {
            let mut draft = draft.clone();
            draft.set(ProfileField::SocksPort, typed.to_owned());
            draft.to_saved(id()).map(|saved| match saved {
                DraftProfile::Ssh(profile) => profile.forwards.socks_port,
                DraftProfile::Rdp(profile) => profile.forwards.socks_port,
                other => panic!("{other:?}"),
            })
        };
        let mut draft = ProfileDraft::new_for(DraftProtocol::Ssh);
        draft.set(ProfileField::Name, "web".to_owned());
        draft.set(ProfileField::Host, "web.lab".to_owned());
        // A direct SSH profile opens it over the server's own connection, as the C# does.
        assert!(draft.shows(ProfileField::SocksPort), "no gateway");
        assert_eq!(socks(&draft, "1080"), Ok(Some(1080)));
        assert_eq!(
            socks(&draft, "proxy"),
            Err(DraftError::SocksPortInvalid),
            "checked with no gateway too"
        );

        draft.gateway = Some(ProfileId::new("gw"));
        assert!(draft.shows(ProfileField::SocksPort));
        assert_eq!(socks(&draft, " 1080 "), Ok(Some(1080)));
        assert_eq!(socks(&draft, ""), Ok(None));
        assert_eq!(socks(&draft, "0"), Ok(None), "0 opens none, as in C#");
        assert_eq!(socks(&draft, "65535"), Ok(Some(65535)));
        for typed in ["65536", "-1", "proxy"] {
            assert_eq!(
                socks(&draft, typed),
                Err(DraftError::SocksPortInvalid),
                "{typed}"
            );
        }
        assert_eq!(
            DraftError::SocksPortInvalid.field(),
            ProfileField::SocksPort
        );

        draft.toggle(ProfileToggle::DirectConnection, true);
        assert!(draft.shows(ProfileField::SocksPort), "connecting directly");

        let mut rdp = ProfileDraft::new_for(DraftProtocol::Rdp);
        assert!(!rdp.shows(ProfileField::SocksPort), "RDP needs a gateway");
        rdp.gateway = Some(ProfileId::new("gw"));
        assert!(rdp.shows(ProfileField::SocksPort));
        let mut telnet = ProfileDraft::new_for(DraftProtocol::Telnet);
        telnet.gateway = Some(ProfileId::new("gw"));
        assert!(
            !telnet.shows(ProfileField::SocksPort),
            "never through a gateway"
        );
    }

    /// An SSH form with a name and a host, its local forwards read from `rules`.
    fn forwards_form(rules: &[&str]) -> ProfileDraft {
        let mut profile = match ProfileDraft::new_for(DraftProtocol::Ssh).to_saved(id()) {
            Err(_) => {
                let mut draft = ProfileDraft::new_for(DraftProtocol::Ssh);
                draft.set(ProfileField::Name, "web".to_owned());
                draft.set(ProfileField::Host, "web.lab".to_owned());
                match draft.to_saved(id()) {
                    Ok(DraftProfile::Ssh(profile)) => profile,
                    other => panic!("{other:?}"),
                }
            }
            other => panic!("{other:?}"),
        };
        profile.local_forwards = rules.iter().map(|rule| (*rule).to_owned()).collect();
        ProfileDraft::from_profile(&profile)
    }

    fn saved_rules(draft: &ProfileDraft) -> Vec<String> {
        match draft.to_saved(id()) {
            Ok(DraftProfile::Ssh(profile)) => profile.local_forwards,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn local_forwards_are_kept_as_written_until_the_box_is_edited() {
        // Written otherwise than the form writes them: a rename keeps them byte for byte.
        let written = [
            "localhost:8080:DB.lab:80",
            "  9090:127.0.0.1:90  ",
            "not a rule",
        ];
        let mut draft = forwards_form(&written);
        assert!(draft.shows(ProfileField::LocalForwards));
        draft.set(ProfileField::Name, "renamed".to_owned());
        assert_eq!(saved_rules(&draft), written);
        assert_eq!(
            draft.errors(),
            Vec::new(),
            "an entry kept as it was is not judged"
        );
    }

    #[test]
    fn edited_local_forwards_are_checked_and_saved_in_their_compact_form() {
        let mut draft = forwards_form(&["8080:127.0.0.1:80"]);
        draft.set(
            ProfileField::LocalForwards,
            "localhost:8080:127.0.0.1:80\n\n  [::1]:8443:db.lab:5432 ".to_owned(),
        );
        assert_eq!(
            saved_rules(&draft),
            ["8080:127.0.0.1:80", "[::1]:8443:db.lab:5432"]
        );

        draft.set(
            ProfileField::LocalForwards,
            "8080:127.0.0.1:80\n70000:x:80".to_owned(),
        );
        assert_eq!(draft.first_invalid_local_forward(), Some("70000:x:80"));
        assert_eq!(
            draft.to_saved(id()).map(|_| ()),
            Err(DraftError::LocalForwardInvalid)
        );
        assert!(draft.errors().contains(&DraftError::LocalForwardInvalid));
        assert_eq!(
            DraftError::LocalForwardInvalid.field(),
            ProfileField::LocalForwards
        );

        // Cleared: none is kept.
        draft.set(ProfileField::LocalForwards, String::new());
        assert!(saved_rules(&draft).is_empty());
    }

    #[test]
    fn only_an_ssh_form_has_a_box_of_local_forwards() {
        for protocol in [
            DraftProtocol::Rdp,
            DraftProtocol::Telnet,
            DraftProtocol::Sftp,
        ] {
            let mut form = ProfileDraft::new_for(protocol);
            form.gateway = Some(ProfileId::new("gw"));
            assert!(!form.shows(ProfileField::LocalForwards), "{protocol:?}");
        }
    }

    #[test]
    fn every_field_to_fix_is_listed_once_in_form_order_the_first_being_the_one_save_refuses() {
        let mut form = rdp_form();
        assert!(form.errors().is_empty(), "a form that saves");
        form.name = "  ".to_owned();
        form.host = "user@dc.lab".to_owned();
        form.port = "99999".to_owned();
        form.rd_gateway = "https://rdg".to_owned();
        form.rdp_options.resolution = Resolution::Fixed;
        form.fixed_width = "10".to_owned();
        form.fixed_height = "tall".to_owned();
        form.gateway = Some(ProfileId::new("gw"));
        form.set(ProfileField::SocksPort, "proxy".to_owned());
        form.mac_address = "not a mac".to_owned();
        let errors = form.errors();
        assert_eq!(
            errors,
            vec![
                DraftError::NameMissing,
                DraftError::HostHasUser,
                DraftError::PortInvalid,
                DraftError::RdGatewayInvalid,
                DraftError::FixedWidthInvalid,
                DraftError::FixedHeightInvalid,
                DraftError::SocksPortInvalid,
                DraftError::MacAddressInvalid,
            ]
        );
        assert_eq!(form.to_saved(id()).err(), errors.first().copied());

        // A name both empty and holding a control character is one box to fix.
        let mut ssh = draft("web.lab", "22");
        ssh.name = String::new();
        ssh.group = "a\u{7}b".to_owned();
        assert_eq!(ssh.errors(), vec![DraftError::NameMissing]);

        // What only one protocol checks is checked for it alone.
        let mut winrm = ProfileDraft::new_for(DraftProtocol::WinRm);
        winrm.name = "dc".to_owned();
        winrm.host = "dc.lab".to_owned();
        winrm.toggle(ProfileToggle::StoredCredential, true);
        assert_eq!(winrm.errors(), vec![DraftError::UsernameMissing]);
        assert_eq!(
            winrm.to_saved(id()).err(),
            Some(DraftError::UsernameMissing)
        );
        // Windows takes an argument line as written: only a POSIX shell's quoting can be
        // left open.
        if cfg!(not(windows)) {
            let mut local = ProfileDraft::new_for(DraftProtocol::Local);
            local.name = "shell".to_owned();
            local.local_arguments = "\"open".to_owned();
            assert_eq!(local.errors(), vec![DraftError::ArgumentsInvalid]);
            assert_eq!(
                local.to_saved(id()).err(),
                Some(DraftError::ArgumentsInvalid)
            );
        }
    }

    #[test]
    fn an_ftp_form_is_passive_by_default_and_reads_back() {
        let mut draft = ProfileDraft::new_for(DraftProtocol::Ftp);
        assert_eq!(draft.port, "21");
        assert!(
            draft.is_on(ProfileToggle::Passive),
            "as a new C# FTP profile"
        );
        assert_eq!(
            ProfileToggle::of(DraftProtocol::Ftp),
            [
                ProfileToggle::Passive,
                ProfileToggle::Tls,
                ProfileToggle::Favorite
            ]
        );
        for field in [ProfileField::Username, ProfileField::VaultEntry] {
            assert!(draft.shows(field), "{field:?}");
        }
        for field in [ProfileField::KeyPath, ProfileField::SocksPort] {
            assert!(!draft.shows(field), "{field:?}");
        }
        draft.set(ProfileField::Name, "files".to_owned());
        draft.set(ProfileField::Host, "ftp.lab".to_owned());
        let Ok(DraftProfile::Ftp(anonymous)) = draft.to_saved(id()) else {
            panic!("an FTP profile");
        };
        assert_eq!(anonymous.username, None, "blank: anonymous");
        draft.set(ProfileField::Username, "ops".to_owned());
        draft.toggle(ProfileToggle::Passive, false);
        draft.toggle(ProfileToggle::Tls, true);
        let Ok(DraftProfile::Ftp(profile)) = draft.to_saved(id()) else {
            panic!("an FTP profile");
        };
        assert_eq!(
            (profile.username.as_deref(), profile.passive, profile.tls),
            (Some("ops"), false, true)
        );
        assert_eq!(
            ProfileDraft::from_ftp(&profile).to_saved(id()),
            Ok(DraftProfile::Ftp(profile))
        );
    }

    #[test]
    fn a_local_form_has_no_server_and_saves_its_command() {
        let mut draft = ProfileDraft::new_for(DraftProtocol::Local);
        for field in [
            ProfileField::Name,
            ProfileField::Group,
            ProfileField::LocalProgram,
            ProfileField::LocalArguments,
            ProfileField::WorkingDirectory,
        ] {
            assert!(draft.shows(field), "{field:?}");
        }
        for field in [
            ProfileField::Host,
            ProfileField::Port,
            ProfileField::Username,
            ProfileField::VaultEntry,
        ] {
            assert!(!draft.shows(field), "{field:?}");
        }
        assert!(!DraftProtocol::Ssh.shows(ProfileField::LocalProgram));
        draft.set(ProfileField::Name, "Tool".to_owned());
        draft.set(ProfileField::Group, "Admin".to_owned());
        draft.set(ProfileField::LocalProgram, " bash ".to_owned());
        draft.set(ProfileField::WorkingDirectory, "/srv".to_owned());
        let Ok(DraftProfile::Local(profile)) = draft.to_saved(id()) else {
            panic!("a local profile");
        };
        assert_eq!(profile.command.program.as_deref(), Some("bash"));
        assert_eq!(
            profile.command.working_directory,
            Some(PathBuf::from("/srv"))
        );
        assert_eq!(profile.group.as_deref(), Some("Admin"));
        assert!(
            profile.approved.is_none(),
            "approved by the store, not here"
        );
        let reread = ProfileDraft::from_local(&profile);
        assert_eq!(
            (
                reread.protocol,
                reread.local_program.as_str(),
                reread.working_directory.as_str()
            ),
            (DraftProtocol::Local, "bash", "/srv")
        );
        // Empty: the default shell, in the current folder.
        draft.set(ProfileField::LocalProgram, String::new());
        draft.set(ProfileField::WorkingDirectory, String::new());
        let Ok(DraftProfile::Local(profile)) = draft.to_saved(id()) else {
            panic!("a local profile");
        };
        assert!(profile.command.is_default());
        draft.set(ProfileField::LocalProgram, "ba\u{7}sh".to_owned());
        assert_eq!(draft.to_saved(id()), Err(DraftError::ControlCharacter));
        assert_eq!(
            DraftError::ArgumentsInvalid.field(),
            ProfileField::LocalArguments
        );
    }

    #[test]
    fn run_as_administrator_is_saved_and_read_back_by_the_local_form() {
        let mut draft = ProfileDraft::new_for(DraftProtocol::Local);
        assert!(
            !draft.is_on(ProfileToggle::RunAsAdministrator),
            "off for a new one"
        );
        draft.set(ProfileField::Name, "Admin shell".to_owned());
        draft.set(ProfileField::LocalProgram, "pwsh.exe".to_owned());
        draft.toggle(ProfileToggle::RunAsAdministrator, true);
        let Ok(DraftProfile::Local(profile)) = draft.to_saved(id()) else {
            panic!("a local profile");
        };
        assert!(profile.command.run_as_administrator);
        let reread = ProfileDraft::from_local(&profile);
        assert!(reread.is_on(ProfileToggle::RunAsAdministrator));
        assert_eq!(reread.to_saved(id()), Ok(DraftProfile::Local(profile)));

        draft.toggle(ProfileToggle::RunAsAdministrator, false);
        let Ok(DraftProfile::Local(plain)) = draft.to_saved(id()) else {
            panic!("a local profile");
        };
        assert!(!plain.command.run_as_administrator);
        assert!(!ProfileDraft::from_local(&plain).is_on(ProfileToggle::RunAsAdministrator));
    }

    #[test]
    fn run_as_administrator_is_offered_on_windows_and_elsewhere_only_to_be_cleared() {
        let mut draft = ProfileDraft::new_for(DraftProtocol::Local);
        assert_eq!(
            draft.shows_toggle(ProfileToggle::RunAsAdministrator),
            cfg!(windows)
        );
        draft.toggle(ProfileToggle::RunAsAdministrator, true);
        assert!(draft.shows_toggle(ProfileToggle::RunAsAdministrator));
    }

    #[cfg(not(windows))]
    #[test]
    fn a_local_argument_line_with_a_quote_left_open_is_refused() {
        let mut draft = ProfileDraft::new_for(DraftProtocol::Local);
        draft.set(ProfileField::Name, "Tool".to_owned());
        draft.set(ProfileField::LocalArguments, "-c 'echo".to_owned());
        assert_eq!(draft.to_saved(id()), Err(DraftError::ArgumentsInvalid));
        draft.set(ProfileField::LocalArguments, "-c 'echo a'".to_owned());
        let Ok(DraftProfile::Local(profile)) = draft.to_saved(id()) else {
            panic!("a local profile");
        };
        assert_eq!(
            profile.command.arguments,
            heimdall_core::profile::LocalArguments::List(vec![
                "-c".to_owned(),
                "echo a".to_owned()
            ])
        );
    }

    #[test]
    fn an_sftp_form_saves_an_ssh_profile_that_opens_its_files() {
        assert_eq!(
            DraftProtocol::ALL,
            [
                DraftProtocol::Rdp,
                DraftProtocol::Ssh,
                DraftProtocol::WinRm,
                DraftProtocol::Sftp,
                DraftProtocol::Vnc,
                DraftProtocol::Telnet,
                DraftProtocol::Web,
                DraftProtocol::Ftp,
                DraftProtocol::Citrix,
                DraftProtocol::Local,
            ],
            "the C# picker's order"
        );
        let mut draft = ProfileDraft::new_for(DraftProtocol::Sftp);
        assert_eq!(draft.port, "22");
        for field in [
            ProfileField::Username,
            ProfileField::KeyPath,
            ProfileField::VaultEntry,
        ] {
            assert!(draft.shows(field), "{field:?}");
        }
        assert_eq!(
            ProfileToggle::of(DraftProtocol::Sftp),
            [
                ProfileToggle::Compression,
                ProfileToggle::LegacyAlgorithms,
                ProfileToggle::Favorite
            ],
            "no shell to forward the agent to"
        );
        assert!(DraftProtocol::Sftp.routes_through_gateway());
        draft.set(ProfileField::Name, "files".to_owned());
        draft.set(ProfileField::Host, "files.lab".to_owned());
        draft.set(ProfileField::Username, "ops".to_owned());
        draft.toggle(ProfileToggle::Compression, true);
        draft.toggle(ProfileToggle::ForwardAgent, true);
        let Ok(DraftProfile::Ssh(profile)) = draft.to_saved(id()) else {
            panic!("an SSH profile");
        };
        assert!(profile.sftp && profile.compression);
        assert!(!profile.forward_agent, "never for SFTP, even ticked");
        let reread = ProfileDraft::from_profile(&profile);
        assert_eq!(reread.protocol, DraftProtocol::Sftp);
        assert!(reread.is_on(ProfileToggle::Compression));
        let mut shell = ProfileDraft::new_for(DraftProtocol::Ssh);
        shell.set(ProfileField::Name, "web".to_owned());
        shell.set(ProfileField::Host, "web.lab".to_owned());
        let Ok(DraftProfile::Ssh(profile)) = shell.to_saved(id()) else {
            panic!("an SSH profile");
        };
        assert!(!profile.sftp);
    }

    #[test]
    fn forwarding_the_agent_is_an_ssh_option_that_reads_back() {
        assert_eq!(
            ProfileToggle::of(DraftProtocol::Ssh),
            [
                ProfileToggle::Compression,
                ProfileToggle::ForwardAgent,
                ProfileToggle::X11Forwarding,
                // Not in the C# dialog, which always offers them: after its boxes.
                ProfileToggle::LegacyAlgorithms,
                ProfileToggle::Favorite
            ],
            "in the C# order"
        );
        for protocol in [
            DraftProtocol::Rdp,
            DraftProtocol::Vnc,
            DraftProtocol::WinRm,
            DraftProtocol::Telnet,
        ] {
            assert!(!ProfileToggle::of(protocol).contains(&ProfileToggle::ForwardAgent));
        }
        let mut draft = ProfileDraft::new_for(DraftProtocol::Ssh);
        draft.set(ProfileField::Name, "web".to_owned());
        draft.set(ProfileField::Host, "web.lab".to_owned());
        let saved = |draft: &ProfileDraft| match draft.to_saved(id()) {
            Ok(DraftProfile::Ssh(profile)) => profile,
            other => panic!("{other:?}"),
        };
        assert!(!saved(&draft).forward_agent, "off by default, as in C#");
        draft.toggle(ProfileToggle::ForwardAgent, true);
        let profile = saved(&draft);
        assert!(profile.forward_agent);
        assert!(ProfileDraft::from_profile(&profile).is_on(ProfileToggle::ForwardAgent));
        assert!(draft.to_profile(id()).expect("profile").forward_agent);
        assert!(!profile.compression);
        draft.toggle(ProfileToggle::Compression, true);
        let profile = saved(&draft);
        assert!(profile.compression && profile.forward_agent);
        let reread = ProfileDraft::from_profile(&profile);
        assert!(
            reread.is_on(ProfileToggle::Compression) && reread.is_on(ProfileToggle::ForwardAgent)
        );
        assert!(draft.to_profile(id()).expect("profile").compression);
    }

    #[test]
    fn the_ssh_mode_and_x11_forwarding_are_saved_for_a_shell_and_read_back() {
        let mut draft = ProfileDraft::new_for(DraftProtocol::Ssh);
        draft.set(ProfileField::Name, "web".to_owned());
        draft.set(ProfileField::Host, "web.lab".to_owned());
        let saved = |draft: &ProfileDraft| match draft.to_saved(id()) {
            Ok(DraftProfile::Ssh(profile)) => profile,
            other => panic!("{other:?}"),
        };
        let profile = saved(&draft);
        assert_eq!(profile.ssh_mode, SshMode::Embedded, "the C# default");
        assert!(!profile.x11_forwarding && !draft.warns_x11());
        draft.choose(ProfileChoice::SshMode(SshMode::External));
        draft.toggle(ProfileToggle::X11Forwarding, true);
        assert!(draft.warns_x11());
        let profile = saved(&draft);
        assert_eq!(profile.ssh_mode, SshMode::External);
        assert!(profile.x11_forwarding);
        let reread = ProfileDraft::from_profile(&profile);
        assert_eq!(reread.ssh_mode, SshMode::External);
        assert!(reread.is_on(ProfileToggle::X11Forwarding));
        let direct = draft.to_profile(id()).expect("profile");
        assert_eq!(
            (direct.ssh_mode, direct.x11_forwarding),
            (SshMode::External, true)
        );
        // An SFTP profile opens its files in a tab: neither is kept, even chosen.
        draft.protocol = DraftProtocol::Sftp;
        let files = saved(&draft);
        assert_eq!(files.ssh_mode, SshMode::Embedded);
        assert!(!files.x11_forwarding && !draft.warns_x11());
        assert!(!ProfileToggle::of(DraftProtocol::Sftp).contains(&ProfileToggle::X11Forwarding));
    }

    #[test]
    fn the_far_end_os_is_offered_for_ssh_and_telnet_saved_and_read_back() {
        let mut ssh = ProfileDraft::new_for(DraftProtocol::Ssh);
        ssh.set(ProfileField::Name, "win".to_owned());
        ssh.set(ProfileField::Host, "win.lab".to_owned());
        let saved = |draft: &ProfileDraft| match draft.to_saved(id()) {
            Ok(DraftProfile::Ssh(profile)) => profile,
            other => panic!("{other:?}"),
        };
        assert_eq!(saved(&ssh).remote_os, RemoteOs::Auto, "nothing declared");
        ssh.choose(ProfileChoice::RemoteOs(RemoteOs::Windows));
        let profile = saved(&ssh);
        assert_eq!(profile.remote_os, RemoteOs::Windows);
        assert_eq!(
            ProfileDraft::from_profile(&profile).remote_os,
            RemoteOs::Windows
        );
        assert_eq!(
            ssh.to_profile(id()).expect("profile").remote_os,
            RemoteOs::Windows
        );
        // The C# list is there for SFTP too: kept as chosen.
        ssh.protocol = DraftProtocol::Sftp;
        assert_eq!(saved(&ssh).remote_os, RemoteOs::Windows);

        let mut telnet = ProfileDraft::new_for(DraftProtocol::Telnet);
        telnet.set(ProfileField::Name, "switch".to_owned());
        telnet.set(ProfileField::Host, "switch.lab".to_owned());
        telnet.choose(ProfileChoice::RemoteOs(RemoteOs::Linux));
        let Ok(DraftProfile::Telnet(profile)) = telnet.to_saved(id()) else {
            panic!("a Telnet profile");
        };
        assert_eq!(profile.remote_os, RemoteOs::Linux);
        assert_eq!(
            ProfileDraft::from_telnet(&profile).remote_os,
            RemoteOs::Linux
        );

        // As the C# list, every other protocol keeps what was chosen too.
        for protocol in [
            DraftProtocol::Vnc,
            DraftProtocol::Ftp,
            DraftProtocol::WinRm,
            DraftProtocol::Web,
        ] {
            let mut draft = ProfileDraft::new_for(protocol);
            draft.set(ProfileField::Name, "x".to_owned());
            draft.set(ProfileField::Host, "x.lab".to_owned());
            draft.choose(ProfileChoice::RemoteOs(RemoteOs::Linux));
            let saved = draft.to_saved(id()).expect("saved");
            let (kept, back) = match saved {
                DraftProfile::Vnc(p) => (p.remote_os, ProfileDraft::from_vnc(&p).remote_os),
                DraftProfile::Ftp(p) => (p.remote_os, ProfileDraft::from_ftp(&p).remote_os),
                DraftProfile::WinRm(p) => (p.remote_os, ProfileDraft::from_winrm(&p).remote_os),
                DraftProfile::Web(p) => (p.remote_os, ProfileDraft::from_web(&p).remote_os),
                other => panic!("{other:?}"),
            };
            assert_eq!(
                (kept, back),
                (RemoteOs::Linux, RemoteOs::Linux),
                "{protocol:?}"
            );
        }
    }

    #[test]
    fn the_far_end_of_an_rdp_or_a_local_shell_round_trips() {
        let mut rdp = ProfileDraft::new_for(DraftProtocol::Rdp);
        rdp.set(ProfileField::Name, "xrdp".to_owned());
        rdp.set(ProfileField::Host, "xrdp.lab".to_owned());
        let Ok(DraftProfile::Rdp(profile)) = rdp.to_saved(id()) else {
            panic!("an RDP profile");
        };
        assert_eq!(profile.remote_os, RemoteOs::Auto, "nothing declared");
        rdp.choose(ProfileChoice::RemoteOs(RemoteOs::Linux));
        let Ok(DraftProfile::Rdp(profile)) = rdp.to_saved(id()) else {
            panic!("an RDP profile");
        };
        assert_eq!(profile.remote_os, RemoteOs::Linux);
        assert_eq!(ProfileDraft::from_rdp(&profile).remote_os, RemoteOs::Linux);

        let mut local = ProfileDraft::new_for(DraftProtocol::Local);
        local.set(ProfileField::Name, "wsl".to_owned());
        local.choose(ProfileChoice::RemoteOs(RemoteOs::Linux));
        let Ok(DraftProfile::Local(profile)) = local.to_saved(id()) else {
            panic!("a local profile");
        };
        assert_eq!(profile.remote_os, RemoteOs::Linux);
        assert_eq!(
            ProfileDraft::from_local(&profile).remote_os,
            RemoteOs::Linux
        );
    }

    #[test]
    fn a_remote_forward_is_read_as_the_csharp_one_and_checked_whatever_the_route() {
        let remote = |draft: &ProfileDraft, bind: &str, local: &str| {
            let mut draft = draft.clone();
            draft.set(ProfileField::RemoteBindPort, bind.to_owned());
            draft.set(ProfileField::RemoteLocalPort, local.to_owned());
            draft.to_saved(id()).map(|saved| match saved {
                DraftProfile::Ssh(profile) => profile.forwards.remote(),
                other => panic!("{other:?}"),
            })
        };
        let mut draft = ProfileDraft::new_for(DraftProtocol::Ssh);
        draft.set(ProfileField::Name, "web".to_owned());
        draft.set(ProfileField::Host, "web.lab".to_owned());
        for field in [ProfileField::RemoteBindPort, ProfileField::RemoteLocalPort] {
            assert!(draft.shows(field), "no gateway");
        }
        assert_eq!(
            remote(&draft, "8080", "x"),
            Err(DraftError::RemoteLocalPortInvalid)
        );

        draft.gateway = Some(ProfileId::new("gw"));
        for field in [ProfileField::RemoteBindPort, ProfileField::RemoteLocalPort] {
            assert!(draft.shows(field));
        }
        assert_eq!(remote(&draft, "", ""), Ok(None));
        assert_eq!(remote(&draft, "0", "3000"), Ok(None), "0 opens none");
        assert_eq!(remote(&draft, "8080", ""), Ok(Some((8080, 8080))));
        assert_eq!(
            remote(&draft, "8080", "0"),
            Ok(Some((8080, 8080))),
            "0 is the same"
        );
        assert_eq!(remote(&draft, " 8080 ", "3000"), Ok(Some((8080, 3000))));
        assert_eq!(
            remote(&draft, "70000", ""),
            Err(DraftError::RemoteBindPortInvalid)
        );
        assert_eq!(
            remote(&draft, "8080", "local"),
            Err(DraftError::RemoteLocalPortInvalid)
        );
        assert_eq!(
            DraftError::RemoteBindPortInvalid.field(),
            ProfileField::RemoteBindPort
        );
        assert_eq!(
            DraftError::RemoteLocalPortInvalid.field(),
            ProfileField::RemoteLocalPort
        );
        let mut saved = draft.clone();
        saved.set(ProfileField::RemoteBindPort, "8080".to_owned());
        saved.set(ProfileField::RemoteLocalPort, "3000".to_owned());
        let Ok(DraftProfile::Ssh(profile)) = saved.to_saved(id()) else {
            panic!("saved");
        };
        let reread = ProfileDraft::from_profile(&profile);
        assert_eq!(
            (
                reread.remote_bind_port.as_str(),
                reread.remote_local_port.as_str()
            ),
            ("8080", "3000")
        );
    }

    #[test]
    fn saving_the_form_keeps_what_it_does_not_show() {
        use heimdall_core::metadata::ProfileOrigin;

        let saved = RdpProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            extras: RdpExtras {
                rd_gateway: Some("rdg.lab".to_owned()),
                redirect_printers: true,
                compression: false,
                ..RdpExtras::default()
            },
            options: RdpOptions {
                aspect: Aspect::UltraWide,
                ..RdpOptions::default()
            },
            id: id(),
            name: "dc".to_owned(),
            group: None,
            host: "dc.lab".to_owned(),
            port: 3389,
            username: None,
            domain: None,
            allow_tls_only: false,
            gateway: None,
            local_tunnel_port: None,
            redirect_clipboard: true,
            redirect_drives: false,
            vault_entry: None,
            forwards: Forwards::default(),
            follow_defaults: false,
            several_servers: false,
            anti_idle: false,
            auto_reconnect: true,
        };
        let mut form = ProfileDraft::from_rdp(&saved);
        form.show_metadata(&ProfileMetadata {
            tags: "dc".to_owned(),
            origin: Some(ProfileOrigin::RdpFile),
            sort_order: Some(7),
            tunnels_expanded: Some(true),
            ..ProfileMetadata::default()
        });
        form.name = "Renamed".to_owned();
        form.tags = "dc win".to_owned();
        assert_eq!(
            form.to_saved(id()),
            Ok(DraftProfile::Rdp(RdpProfile {
                remote_os: heimdall_core::profile::RemoteOs::default(),
                name: "Renamed".to_owned(),
                ..saved
            }))
        );
        assert_eq!(
            form.metadata(),
            Ok(ProfileMetadata {
                tags: "dc win".to_owned(),
                origin: Some(ProfileOrigin::RdpFile),
                sort_order: Some(7),
                tunnels_expanded: Some(true),
                ..ProfileMetadata::default()
            })
        );
        form.choose(ProfileChoice::Aspect(Aspect::Standard));
        assert_eq!(form.rdp_options.aspect, Aspect::Standard);
    }

    #[test]
    fn strict_server_authentication_is_a_box_of_the_form() {
        let mut form = ProfileDraft::new_for(DraftProtocol::Rdp);
        form.name = "dc".to_owned();
        form.host = "dc.lab".to_owned();
        form.toggle(ProfileToggle::StrictServerAuthentication, true);
        let Ok(DraftProfile::Rdp(saved)) = form.to_saved(id()) else {
            panic!("an RDP profile");
        };
        assert!(saved.extras.strict_server_authentication);
        assert!(ProfileDraft::from_rdp(&saved).is_on(ProfileToggle::StrictServerAuthentication));
    }

    /// A new RDP form for `dc.lab`, ready to save.
    fn rdp_form() -> ProfileDraft {
        let mut form = ProfileDraft::new_for(DraftProtocol::Rdp);
        form.name = "dc".to_owned();
        form.host = "dc.lab".to_owned();
        form
    }

    /// The RDP profile `form` saves.
    fn saved_rdp(form: &ProfileDraft) -> RdpProfile {
        let Ok(DraftProfile::Rdp(saved)) = form.to_saved(id()) else {
            panic!("an RDP profile");
        };
        saved
    }

    #[test]
    fn each_box_of_the_external_client_is_saved_and_read_back() {
        for switch in [
            RdpSwitch::Printers,
            RdpSwitch::ComPorts,
            RdpSwitch::SmartCards,
            RdpSwitch::Webcam,
            RdpSwitch::Usb,
            RdpSwitch::Microphone,
            RdpSwitch::BitmapCaching,
            RdpSwitch::Compression,
            RdpSwitch::HardwareAcceleration,
            RdpSwitch::DisableUdp,
            RdpSwitch::FullScreen,
        ] {
            let mut form = rdp_form();
            let on = !switch.is_on(&form.rdp_extras);
            form.choose(ProfileChoice::Extra(switch, on));
            let saved = saved_rdp(&form);
            assert_eq!(switch.is_on(&saved.extras), on, "{switch:?}");
            assert_eq!(
                switch.is_on(&ProfileDraft::from_rdp(&saved).rdp_extras),
                on,
                "{switch:?} read back"
            );
        }
    }

    #[test]
    fn the_multi_monitor_box_switches_the_mode_as_the_csharp_and_the_monitors_are_kept() {
        let mut form = rdp_form();
        assert!(!form.spans_monitors(), "the automatic mode");
        form.choose(ProfileChoice::MultiMonitor(true));
        assert!(form.spans_monitors());
        form.choose(ProfileChoice::Monitor(2, true));
        form.choose(ProfileChoice::Monitor(0, true));
        form.choose(ProfileChoice::Monitor(2, true));
        let saved = saved_rdp(&form);
        assert_eq!(saved.options.resolution, Resolution::MultiMonitor);
        assert!(saved.extras.multi_monitor);
        assert_eq!(saved.extras.monitors, [0, 2], "in order, once each");
        let mut again = ProfileDraft::from_rdp(&saved);
        again.choose(ProfileChoice::Monitor(0, false));
        again.choose(ProfileChoice::MultiMonitor(false));
        let saved = saved_rdp(&again);
        assert_eq!(saved.options.resolution, Resolution::Auto);
        assert!(!saved.extras.multi_monitor);
        assert_eq!(
            saved.extras.monitors,
            [2],
            "the others kept, as the C# keeps them"
        );
        // A profile saved before the modes spans them outside the automatic mode.
        let mut legacy = rdp_form();
        legacy.rdp_extras.multi_monitor = true;
        legacy.choose(ProfileChoice::Resolution(Resolution::FitWindow));
        assert!(legacy.spans_monitors());
    }

    #[test]
    fn the_rd_gateway_is_typed_checked_as_the_csharp_and_saved_trimmed() {
        let mut form = rdp_form();
        assert_eq!(saved_rdp(&form).extras.rd_gateway, None, "empty: direct");
        for good in ["rdg.lab", " rdg.corp.example ", "10.0.0.4", "a-b.c1"] {
            form.set(ProfileField::RdGateway, good.to_owned());
            assert_eq!(
                saved_rdp(&form).extras.rd_gateway.as_deref(),
                Some(good.trim()),
                "{good}"
            );
        }
        let long_label = "a".repeat(MAX_DNS_LABEL_LENGTH + 1);
        let long_name = format!("a{}", ".b".repeat(MAX_GATEWAY_NAME_LENGTH / 2 + 1));
        for bad in [
            "rdg.lab:443",
            "https://rdg.lab",
            "rdg..lab",
            "rdg.-lab",
            "rdg-.lab",
            "1rdg.lab",
            "rdg lab",
            "rdg.lab\r\nx",
            "rdg.lab.",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            form.set(ProfileField::RdGateway, bad.to_owned());
            assert_eq!(
                form.to_saved(id()),
                Err(DraftError::RdGatewayInvalid),
                "{bad}"
            );
        }
        assert_eq!(
            DraftError::RdGatewayInvalid.field(),
            ProfileField::RdGateway
        );
        assert!(DraftProtocol::Rdp.shows(ProfileField::RdGateway));
        assert!(!DraftProtocol::Ssh.shows(ProfileField::RdGateway));
    }

    #[test]
    fn the_session_mode_opens_the_profile_in_remote_desktop_connection_and_is_kept() {
        let mut form = ProfileDraft::new_for(DraftProtocol::Rdp);
        form.name = "dc".to_owned();
        form.host = "dc.lab".to_owned();
        assert!(
            !form.rdp_extras.external,
            "in a tab unless chosen, as the C#"
        );
        form.choose(ProfileChoice::External(true));
        let Ok(DraftProfile::Rdp(saved)) = form.to_saved(id()) else {
            panic!("an RDP profile");
        };
        assert!(saved.extras.external);
        let mut again = ProfileDraft::from_rdp(&saved);
        assert!(again.rdp_extras.external, "read back");
        again.choose(ProfileChoice::External(false));
        let Ok(DraftProfile::Rdp(saved)) = again.to_saved(id()) else {
            panic!("an RDP profile");
        };
        assert!(!saved.extras.external);
    }

    #[test]
    fn a_new_rdp_profile_sizes_its_desktop_automatically_as_the_csharp_dialog() {
        let form = ProfileDraft::new_for(DraftProtocol::Rdp);
        assert_eq!(form.rdp_options.resolution, Resolution::Auto);
        assert_eq!(form.rdp_extras, RdpExtras::default());
    }

    #[test]
    fn every_protocol_reads_back_from_its_form() {
        let rdp = RdpProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            extras: heimdall_core::profile::RdpExtras::default(),
            id: id(),
            name: "dc".to_owned(),
            group: Some("Win".to_owned()),
            host: "dc.lab".to_owned(),
            port: 3390,
            username: Some("admin".to_owned()),
            domain: Some("CORP".to_owned()),
            allow_tls_only: true,
            gateway: Some(ProfileId::new("gw")),
            local_tunnel_port: None,
            redirect_clipboard: false,
            redirect_drives: false,
            options: heimdall_core::profile::RdpOptions::default(),
            vault_entry: None,
            forwards: Forwards {
                socks_port: Some(1080),
                ..Forwards::default()
            },
            follow_defaults: false,
            several_servers: true,
            anti_idle: true,
            auto_reconnect: false,
        };
        assert_eq!(
            ProfileDraft::from_rdp(&rdp).to_saved(id()),
            Ok(DraftProfile::Rdp(rdp.clone()))
        );
        let nla = RdpProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            allow_tls_only: false,
            redirect_clipboard: true,
            redirect_drives: false,
            options: heimdall_core::profile::RdpOptions::default(),
            ..rdp
        };
        assert_eq!(
            ProfileDraft::from_rdp(&nla).to_saved(id()),
            Ok(DraftProfile::Rdp(nla))
        );
        let vnc = VncProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            id: id(),
            name: "kiosk".to_owned(),
            group: None,
            host: "kiosk.lab".to_owned(),
            port: 5901,
            view_only: true,
            allow_no_password: true,
            // Its box, kept both ways.
            require_tls: true,
            username: None,
            vault_entry: None,
        };
        assert_eq!(
            ProfileDraft::from_vnc(&vnc).to_saved(id()),
            Ok(DraftProfile::Vnc(vnc.clone()))
        );
        // The user name of VeNCrypt Plain.
        let plain = VncProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            username: Some("viewer".to_owned()),
            ..vnc
        };
        assert_eq!(
            ProfileDraft::from_vnc(&plain).to_saved(id()),
            Ok(DraftProfile::Vnc(plain))
        );
        let winrm = WinRmProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            id: id(),
            name: "ps".to_owned(),
            group: None,
            host: "ps.lab".to_owned(),
            port: 5986,
            use_ssl: true,
            skip_certificate_check: true,
            username: Some("LAB\\admin".to_owned()),
            gateway: None,
            local_tunnel_port: None,
        };
        assert_eq!(
            ProfileDraft::from_winrm(&winrm).to_saved(id()),
            Ok(DraftProfile::WinRm(winrm))
        );
        let telnet = TelnetProfile {
            id: id(),
            name: "sw".to_owned(),
            group: None,
            host: "sw.lab".to_owned(),
            port: 2323,
            session_logging: None,
            remote_os: heimdall_core::profile::RemoteOs::Auto,
        };
        assert_eq!(
            ProfileDraft::from_telnet(&telnet).to_saved(id()),
            Ok(DraftProfile::Telnet(telnet))
        );
    }

    #[test]
    fn use_ssl_moves_a_default_winrm_port_and_keeps_a_typed_one() {
        let mut form = ProfileDraft::new_for(DraftProtocol::WinRm);
        form.toggle(ProfileToggle::UseSsl, true);
        assert_eq!(form.port, "5986");
        form.toggle(ProfileToggle::UseSsl, false);
        assert_eq!(form.port, "5985");
        form.port = "6000".to_owned();
        form.toggle(ProfileToggle::UseSsl, true);
        assert_eq!(form.port, "6000", "a port typed by hand stays");
    }

    #[test]
    fn a_winrm_gateway_forces_http_as_the_csharp_dialog_and_reads_back() {
        let mut form = ProfileDraft::new_for(DraftProtocol::WinRm);
        form.name = "ps".to_owned();
        form.host = "ps.lab".to_owned();
        form.toggle(ProfileToggle::UseSsl, true);
        form.toggle(ProfileToggle::SkipCertificateCheck, true);
        assert_eq!(form.port, DEFAULT_WINRM_HTTPS_PORT.to_string());
        assert!(form.shows_toggle(ProfileToggle::UseSsl));
        form.choose_gateway(ProfileId::new("bastion"));
        assert!(!form.shows_toggle(ProfileToggle::UseSsl), "HTTP only");
        assert!(!form.shows_toggle(ProfileToggle::SkipCertificateCheck));
        assert_eq!(
            form.port,
            DEFAULT_WINRM_HTTP_PORT.to_string(),
            "the HTTPS default goes back to HTTP's"
        );
        // A WinRM session has no ports of its own to open at the gateway.
        assert!(!form.shows(ProfileField::SocksPort));
        let Ok(DraftProfile::WinRm(saved)) = form.to_saved(id()) else {
            panic!("winrm");
        };
        assert_eq!(saved.gateway, Some(ProfileId::new("bastion")));
        assert!(!saved.use_ssl && !saved.skip_certificate_check, "{saved:?}");
        assert_eq!(saved.port, DEFAULT_WINRM_HTTP_PORT);
        let back = ProfileDraft::from_winrm(&saved);
        assert_eq!(back.routed_gateway(), Some(ProfileId::new("bastion")));
        // Connecting directly again gives HTTPS its box back.
        form.toggle(ProfileToggle::DirectConnection, true);
        assert!(form.shows_toggle(ProfileToggle::UseSsl));
        // A port typed by hand stays when a gateway is chosen.
        let mut typed = ProfileDraft::new_for(DraftProtocol::WinRm);
        typed.port = "15985".to_owned();
        typed.choose_gateway(ProfileId::new("bastion"));
        assert_eq!(typed.port, "15985");
    }

    #[test]
    fn a_winrm_account_shows_and_counts_only_for_a_stored_credential() {
        let mut form = ProfileDraft::new_for(DraftProtocol::WinRm);
        form.name = "ps".to_owned();
        form.host = "ps.lab".to_owned();
        form.username = "ignored".to_owned();
        assert!(!form.shows(ProfileField::Username));
        let Ok(DraftProfile::WinRm(current)) = form.to_saved(id()) else {
            panic!("winrm");
        };
        assert_eq!(current.username, None, "the current Windows identity");
        form.toggle(ProfileToggle::StoredCredential, true);
        form.username = String::new();
        assert!(form.shows(ProfileField::Username));
        assert_eq!(form.to_saved(id()), Err(DraftError::UsernameMissing));
        form.username = "a\"b".to_owned();
        assert_eq!(form.to_saved(id()), Err(DraftError::UsernameInvalid));
        // Skipping certificate checks only over HTTPS.
        form.username = "admin".to_owned();
        form.toggle(ProfileToggle::SkipCertificateCheck, true);
        assert!(!form.shows_toggle(ProfileToggle::SkipCertificateCheck));
        let Ok(DraftProfile::WinRm(http)) = form.to_saved(id()) else {
            panic!("winrm");
        };
        assert!(!http.skip_certificate_check);
    }

    #[test]
    fn a_winrm_password_shows_only_for_a_stored_credential() {
        let mut form = ProfileDraft::new_for(DraftProtocol::WinRm);
        assert!(form.protocol.saves_password());
        assert!(!form.shows_password(), "the current Windows identity");
        form.toggle(ProfileToggle::StoredCredential, true);
        assert!(form.shows_password());
        // No question asks a password manager for it.
        assert!(!form.shows(ProfileField::VaultEntry));
        assert!(ProfileDraft::new_for(DraftProtocol::Ssh).shows_password());
        assert!(!ProfileDraft::new_for(DraftProtocol::Telnet).shows_password());
    }

    #[test]
    fn a_domain_is_checked_and_only_rdp_shows_one() {
        let mut form = ProfileDraft::new_for(DraftProtocol::Rdp);
        form.name = "dc".to_owned();
        form.host = "dc.lab".to_owned();
        form.domain = "CO RP".to_owned();
        assert_eq!(form.to_saved(id()), Err(DraftError::DomainInvalid));
        assert_eq!(DraftError::DomainInvalid.field(), ProfileField::Domain);
        assert!(form.shows(ProfileField::Domain));
        assert!(!ProfileDraft::new_for(DraftProtocol::Ssh).shows(ProfileField::Domain));
        // A VNC profile names a user only for VeNCrypt Plain, and no domain.
        assert!(ProfileDraft::new_for(DraftProtocol::Vnc).shows(ProfileField::Username));
        assert!(!ProfileDraft::new_for(DraftProtocol::Vnc).shows(ProfileField::Domain));
        assert!(!ProfileDraft::new_for(DraftProtocol::Telnet).shows(ProfileField::Username));
    }

    #[test]
    fn the_experience_boxes_ticked_are_saved_with_the_flags_no_box_shows() {
        let mut form = ProfileDraft::new_for(DraftProtocol::Rdp);
        form.name = "dc".to_owned();
        form.host = "dc.lab".to_owned();
        // As a C# .rdp import may bring it.
        form.rdp_options.performance_flags = 0x40;
        form.choose(ProfileChoice::Experience(
            Experience::DisableWallpaper,
            true,
        ));
        form.choose(ProfileChoice::Experience(
            Experience::EnableComposition,
            true,
        ));
        form.choose(ProfileChoice::Experience(
            Experience::DisableWallpaper,
            false,
        ));
        let Ok(DraftProfile::Rdp(saved)) = form.to_saved(id()) else {
            panic!("rdp");
        };
        assert_eq!(saved.options.performance_flags, 0x40 | 0x100);
        assert_eq!(
            ProfileDraft::from_rdp(&saved).rdp_options.performance_flags,
            0x140,
            "read back"
        );
    }

    #[test]
    fn session_logging_is_chosen_for_a_shell_and_never_saved_for_sftp() {
        let mut form = ProfileDraft::new_for(DraftProtocol::Ssh);
        form.set(ProfileField::Name, "web".to_owned());
        form.set(ProfileField::Host, "web.lab".to_owned());
        assert!(form.shows_session_logging());
        assert_eq!(form.session_logging, None, "Inherit by default, as the C#");
        form.choose(ProfileChoice::SessionLogging(Some(false)));
        let Ok(DraftProfile::Ssh(saved)) = form.to_saved(id()) else {
            panic!("an SSH profile");
        };
        assert_eq!(saved.session_logging, Some(false));
        assert_eq!(
            ProfileDraft::from_profile(&saved).session_logging,
            Some(false),
            "read back"
        );

        form.protocol = DraftProtocol::Sftp;
        assert!(
            !form.shows_session_logging(),
            "no shell to keep a transcript of"
        );
        let Ok(DraftProfile::Ssh(files)) = form.to_saved(id()) else {
            panic!("an SFTP profile");
        };
        assert_eq!(files.session_logging, None);
        for protocol in [DraftProtocol::Telnet, DraftProtocol::Local] {
            assert!(ProfileDraft::new_for(protocol).shows_session_logging());
        }
        for protocol in [DraftProtocol::Rdp, DraftProtocol::WinRm, DraftProtocol::Ftp] {
            assert!(!ProfileDraft::new_for(protocol).shows_session_logging());
        }
    }

    #[test]
    fn the_wait_after_connecting_is_shown_where_the_desktop_follows_its_tab_and_saved() {
        let mut form = rdp_form();
        assert!(form.shows(ProfileField::ResizeDelay), "follows its tab");
        assert_eq!(
            saved_rdp(&form).options.resize_enable_delay_ms,
            None,
            "empty: the settings' value"
        );
        for (typed, saved) in [
            ("0", Some(0)),
            (" 2500 ", Some(2_500)),
            ("60000", Some(60_000)),
        ] {
            form.set(ProfileField::ResizeDelay, typed.to_owned());
            assert_eq!(
                saved_rdp(&form).options.resize_enable_delay_ms,
                saved,
                "{typed}"
            );
            assert_eq!(
                ProfileDraft::from_rdp(&saved_rdp(&form)).value(ProfileField::ResizeDelay),
                typed.trim(),
                "read back"
            );
        }
        for typed in ["500", "60001", "-1", "soon"] {
            form.set(ProfileField::ResizeDelay, typed.to_owned());
            assert_eq!(form.errors(), [DraftError::ResizeDelayInvalid], "{typed}");
        }
        assert_eq!(
            DraftError::ResizeDelayInvalid.field(),
            ProfileField::ResizeDelay
        );

        // Hidden where the desktop keeps a size, its value out of the range dropped.
        form.rdp_options.dynamic_resolution = false;
        assert!(
            !form.shows(ProfileField::ResizeDelay),
            "the tab's size once"
        );
        assert!(form.errors().is_empty());
        assert_eq!(saved_rdp(&form).options.resize_enable_delay_ms, None);
        form.rdp_options.dynamic_resolution = true;
        form.rdp_options.resolution = Resolution::Fixed;
        assert!(!form.shows(ProfileField::ResizeDelay), "a size of its own");
        assert!(!ProfileDraft::new_for(DraftProtocol::Ssh).shows(ProfileField::ResizeDelay));
    }

    /// A new form for `protocol`, named and addressed, through gateway "gw".
    fn routed(protocol: DraftProtocol) -> ProfileDraft {
        let mut form = ProfileDraft::new_for(protocol);
        form.name = "far".to_owned();
        form.host = "far.lab".to_owned();
        form.choose_gateway(ProfileId::new("gw"));
        form
    }

    /// The local tunnel port `form` saves.
    fn saved_port(form: &ProfileDraft) -> Result<Option<u16>, DraftError> {
        Ok(match form.to_saved(id())? {
            DraftProfile::Ssh(profile) => profile.local_tunnel_port,
            DraftProfile::Rdp(profile) => profile.local_tunnel_port,
            DraftProfile::WinRm(profile) => profile.local_tunnel_port,
            other => panic!("{other:?}"),
        })
    }

    #[test]
    fn the_tunnel_port_is_shown_only_through_a_gateway_for_the_three_types() {
        for protocol in DraftProtocol::ALL {
            let mut form = ProfileDraft::new_for(protocol);
            assert!(!form.shows(ProfileField::LocalTunnelPort), "{protocol:?}");
            form.choose_gateway(ProfileId::new("gw"));
            assert_eq!(
                form.shows(ProfileField::LocalTunnelPort),
                matches!(
                    protocol,
                    DraftProtocol::Ssh
                        | DraftProtocol::Sftp
                        | DraftProtocol::Rdp
                        | DraftProtocol::WinRm
                ),
                "{protocol:?}"
            );
            form.toggle(ProfileToggle::DirectConnection, true);
            assert!(!form.shows(ProfileField::LocalTunnelPort), "{protocol:?}");
        }
    }

    #[test]
    fn a_new_form_chooses_automatically_showing_the_suggested_port() {
        for (protocol, suggested) in [
            (DraftProtocol::Rdp, "33890"),
            (DraftProtocol::Ssh, "2222"),
            (DraftProtocol::Sftp, "2222"),
            (DraftProtocol::WinRm, "59850"),
        ] {
            let form = routed(protocol);
            assert!(form.is_on(ProfileToggle::AutoTunnelPort), "{protocol:?}");
            assert_eq!(form.value(ProfileField::LocalTunnelPort), suggested);
            assert_eq!(saved_port(&form), Ok(None), "{protocol:?}");
        }
    }

    #[test]
    fn a_port_chosen_is_saved_and_shown_again() {
        let mut form = routed(DraftProtocol::Rdp);
        form.toggle(ProfileToggle::AutoTunnelPort, false);
        assert!(!form.is_on(ProfileToggle::AutoTunnelPort));
        assert_eq!(
            form.value(ProfileField::LocalTunnelPort),
            "33890",
            "the suggested port, to be changed"
        );
        form.set(ProfileField::LocalTunnelPort, " 40000 ".to_owned());
        assert_eq!(saved_port(&form), Ok(Some(40000)));
        let DraftProfile::Rdp(profile) = form.to_saved(id()).expect("valid") else {
            panic!("RDP");
        };
        let again = ProfileDraft::from_rdp(&profile);
        assert!(!again.is_on(ProfileToggle::AutoTunnelPort));
        assert_eq!(again.value(ProfileField::LocalTunnelPort), "40000");
        assert_eq!(again.to_saved(id()), Ok(DraftProfile::Rdp(profile)));

        // Ticked again: the system chooses, the suggested port shown.
        form.toggle(ProfileToggle::AutoTunnelPort, true);
        assert_eq!(form.value(ProfileField::LocalTunnelPort), "33890");
        assert_eq!(saved_port(&form), Ok(None));
    }

    #[test]
    fn the_suggested_port_chosen_by_hand_is_the_automatic_choice_as_the_csharp_reads_it() {
        for (protocol, suggested) in [
            (DraftProtocol::Rdp, "33890"),
            (DraftProtocol::Ssh, "2222"),
            (DraftProtocol::WinRm, "59850"),
        ] {
            let mut form = routed(protocol);
            form.toggle(ProfileToggle::AutoTunnelPort, false);
            form.set(ProfileField::LocalTunnelPort, suggested.to_owned());
            assert_eq!(saved_port(&form), Ok(None), "{protocol:?}");
        }
    }

    #[test]
    fn a_port_chosen_is_checked_with_the_csharp_messages() {
        for protocol in [DraftProtocol::Ssh, DraftProtocol::Rdp, DraftProtocol::WinRm] {
            for (typed, expected) in [
                ("", Err(DraftError::TunnelPortMissing)),
                ("0", Err(DraftError::TunnelPortMissing)),
                ("-3", Err(DraftError::TunnelPortMissing)),
                ("65536", Err(DraftError::TunnelPortInvalid)),
                ("70000", Err(DraftError::TunnelPortInvalid)),
                ("port", Err(DraftError::TunnelPortInvalid)),
                ("1", Ok(Some(1))),
                ("65535", Ok(Some(65535))),
            ] {
                let mut form = routed(protocol);
                form.toggle(ProfileToggle::AutoTunnelPort, false);
                form.set(ProfileField::LocalTunnelPort, typed.to_owned());
                assert_eq!(saved_port(&form), expected, "{protocol:?} {typed:?}");
                let listed = form.errors();
                match expected {
                    Err(error) => {
                        assert!(listed.contains(&error), "{protocol:?} {typed:?}");
                        assert_eq!(error.field(), ProfileField::LocalTunnelPort);
                    }
                    Ok(_) => assert!(listed.is_empty(), "{protocol:?} {typed:?} {listed:?}"),
                }
            }
        }
    }

    #[test]
    fn without_a_gateway_a_port_that_does_not_read_is_dropped_one_that_does_kept() {
        let mut form = routed(DraftProtocol::WinRm);
        form.toggle(ProfileToggle::AutoTunnelPort, false);
        form.set(ProfileField::LocalTunnelPort, "70000".to_owned());
        form.toggle(ProfileToggle::DirectConnection, true);
        assert!(form.errors().is_empty());
        assert_eq!(saved_port(&form), Ok(None));
        form.set(ProfileField::LocalTunnelPort, "40000".to_owned());
        assert_eq!(
            saved_port(&form),
            Ok(Some(40000)),
            "kept, as the C# keeps it"
        );
    }

    #[test]
    fn ssh_and_winrm_profiles_keep_their_port_through_the_form() {
        let mut ssh = routed(DraftProtocol::Ssh);
        ssh.toggle(ProfileToggle::AutoTunnelPort, false);
        ssh.set(ProfileField::LocalTunnelPort, "40022".to_owned());
        let DraftProfile::Ssh(profile) = ssh.to_saved(id()).expect("valid") else {
            panic!("SSH");
        };
        assert_eq!(profile.local_tunnel_port, Some(40022));
        let again = ProfileDraft::from_profile(&profile);
        assert_eq!(again.to_saved(id()), Ok(DraftProfile::Ssh(profile)));

        let mut winrm = routed(DraftProtocol::WinRm);
        winrm.toggle(ProfileToggle::AutoTunnelPort, false);
        winrm.set(ProfileField::LocalTunnelPort, "45985".to_owned());
        let DraftProfile::WinRm(profile) = winrm.to_saved(id()).expect("valid") else {
            panic!("WinRM");
        };
        assert_eq!(profile.local_tunnel_port, Some(45985));
        let again = ProfileDraft::from_winrm(&profile);
        assert_eq!(again.to_saved(id()), Ok(DraftProfile::WinRm(profile)));
    }
}
