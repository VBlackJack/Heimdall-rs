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

//! The settings of Heimdall-rs, beside its profiles: what the Settings page changes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::credential_provider::{MAX_TIMEOUT, MIN_TIMEOUT, ProviderKind, ProviderSettings};
use crate::external_tools::ExternalTool;
use crate::last_good_copy::{Document, Uncopied};
use crate::lockout::{LOCKOUT_DURATION, Lockout};
use crate::pin::PinHash;
use crate::post_connect::PostConnectStep;
use crate::profile::{
    ProfileId, RESOLUTION_PRESETS, RdpDefaults, RdpMode, SshMode, preset_fits, resolution_preset,
    resolution_text,
};
use crate::shared_sessions::SharedSource;
use crate::store::StoreError;
use crate::terminal_highlight::{
    MAX_RULE_COUNT as MAX_HIGHLIGHT_RULES, TerminalHighlightRule,
    default_rules as default_highlight_rules,
};

mod sensitive;

pub use sensitive::Sensitivity;

/// Name of the settings file, beside the profile file.
pub const SETTINGS_FILE_NAME: &str = "settings.toml";

/// Format version written into the settings file.
pub const SETTINGS_FILE_VERSION: u32 = 1;

/// The terminal's colours, as the C# Heimdall names its schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorScheme {
    /// The terminal's own: black, white text, the Tango colours.
    Standard,
    /// Dracula, the Heimdall design system's.
    #[default]
    Dracula,
    /// Solarized Dark.
    SolarizedDark,
    /// Monokai.
    Monokai,
    /// Nord.
    Nord,
}

impl ColorScheme {
    /// Every scheme, in the order the C# Settings page lists them.
    pub const ALL: [Self; 5] = [
        Self::Standard,
        Self::Dracula,
        Self::SolarizedDark,
        Self::Monokai,
        Self::Nord,
    ];

    /// The name the file holds, the C# one.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Standard => "Default",
            Self::Dracula => "Dracula",
            Self::SolarizedDark => "Solarized Dark",
            Self::Monokai => "Monokai",
            Self::Nord => "Nord",
        }
    }

    /// The scheme named `name`, whatever its case, as the C# Heimdall reads it; Dracula
    /// for a name it does not know.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|scheme| scheme.name().eq_ignore_ascii_case(name.trim()))
            .unwrap_or_default()
    }
}

/// Which terminals broadcast input reaches besides the one typed into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BroadcastScope {
    /// The panes of the tab typed into, as the C#'s default: it cannot reach a terminal not
    /// in sight.
    #[default]
    CurrentTab,
    /// Every terminal of every tab, asked before it starts.
    AllTabs,
    /// The tabs marked as targets.
    SelectedTabs,
}

impl BroadcastScope {
    /// The name the file holds.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CurrentTab => "CurrentTab",
            Self::AllTabs => "AllTabs",
            Self::SelectedTabs => "SelectedTabs",
        }
    }

    /// The scope named `name`, the C#'s `SelectedPanes` being the tabs marked; for a name
    /// not known, the current tab, the narrowest.
    #[must_use]
    pub fn named(name: &str) -> Self {
        let name = name.trim();
        if name.eq_ignore_ascii_case(Self::AllTabs.name()) {
            Self::AllTabs
        } else if name.eq_ignore_ascii_case(Self::SelectedTabs.name())
            || name.eq_ignore_ascii_case(SELECTED_PANES)
        {
            Self::SelectedTabs
        } else {
            Self::CurrentTab
        }
    }
}

/// The C#'s name for the tabs marked, read as [`BroadcastScope::SelectedTabs`].
const SELECTED_PANES: &str = "SelectedPanes";

/// What a folder shows on the session tab strip when the tabs are gathered by folder and the
/// folder has no name of its own for the tabs, as the C# `SessionTabGroupNaming`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TabGroupNaming {
    /// The name of the last folder of the path, as before: two folders can look alike.
    #[default]
    FolderName,
    /// The name of the last folder, with as many parent folders in front as it takes to tell
    /// the folders on the strip apart.
    ParentsWhenAmbiguous,
    /// The whole path of the folder, parents first.
    FullPath,
}

impl TabGroupNaming {
    /// Every choice, in the order of the tab menu.
    pub const ALL: [Self; 3] = [Self::FolderName, Self::ParentsWhenAmbiguous, Self::FullPath];

    /// The name the file holds, the C#'s.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FolderName => "FolderName",
            Self::ParentsWhenAmbiguous => "ParentsWhenAmbiguous",
            Self::FullPath => "FullPath",
        }
    }

    /// The choice named `name`, whatever its case; for a name not known, the folder name, which
    /// keeps today's display, as the C# tolerant reader.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|naming| naming.name().eq_ignore_ascii_case(name.trim()))
            .unwrap_or_default()
    }
}

/// The window's theme, as the C# `DefaultTheme` names the `ThemeForge` palettes. Apart
/// from the terminals' colour scheme, as in the C#.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AppTheme {
    /// The canonical Dracula palette.
    Dracula,
    /// Dracula with its comment colour lifted to be readable: the C# default.
    Drakul,
    /// Warm umber.
    Striga,
    /// Warm amber.
    Cinder,
    /// Fern green.
    Bracken,
    /// Petrol teal.
    Tarn,
    /// Slate cyan.
    Mortis,
    /// Slate blue.
    Slate,
    /// Navy with an indigo accent. The default here, by the owner's decision of
    /// 2026-10-25: an intentional divergence from the C# `DefaultTheme`, Drakul.
    #[default]
    Magellan,
    /// Deep indigo.
    Voivode,
    /// Velvet violet.
    Carmilla,
    /// Slate mauve.
    Whitby,
    /// Rose.
    Vesper,
    /// Warm cream, light.
    Parchment,
    /// Cool ivory, light.
    Folio,
    /// Green moved to viridian.
    Wormwood,
    /// Orange moved to amber.
    Sconce,
    /// White on black, yellow and cyan accents, every control outlined: the Windows "High
    /// Contrast Black" scheme. Taken by itself while Windows high contrast is on.
    HighContrast,
}

impl AppTheme {
    /// Every theme, in the order of the C# list, high contrast last.
    pub const ALL: [Self; 18] = [
        Self::Dracula,
        Self::Drakul,
        Self::Striga,
        Self::Cinder,
        Self::Bracken,
        Self::Tarn,
        Self::Mortis,
        Self::Slate,
        Self::Magellan,
        Self::Voivode,
        Self::Carmilla,
        Self::Whitby,
        Self::Vesper,
        Self::Parchment,
        Self::Folio,
        Self::Wormwood,
        Self::Sconce,
        Self::HighContrast,
    ];

    /// The name the file holds: the C# one.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Dracula => "Dracula",
            Self::Drakul => "Drakul",
            Self::Striga => "Striga",
            Self::Cinder => "Cinder",
            Self::Bracken => "Bracken",
            Self::Tarn => "Tarn",
            Self::Mortis => "Mortis",
            Self::Slate => "Slate",
            Self::Magellan => "Magellan",
            Self::Voivode => "Voivode",
            Self::Carmilla => "Carmilla",
            Self::Whitby => "Whitby",
            Self::Vesper => "Vesper",
            Self::Parchment => "Parchment",
            Self::Folio => "Folio",
            Self::Wormwood => "Wormwood",
            Self::Sconce => "Sconce",
            Self::HighContrast => "HighContrast",
        }
    }

    /// The theme named `name`, whatever its case; the default for a name not known, as the
    /// C# load.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|theme| theme.name().eq_ignore_ascii_case(name.trim()))
            .unwrap_or_default()
    }
}

/// The colour the window's accent takes, as the C# `AccentTint`: the theme's own, or one of
/// its colours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Accent {
    /// The theme's own accent.
    #[default]
    Default,
    /// The theme's blue.
    Blue,
    /// The theme's cyan.
    Cyan,
    /// The theme's green.
    Green,
    /// The theme's orange.
    Orange,
    /// The theme's pink.
    Pink,
    /// The theme's purple.
    Purple,
    /// The theme's red.
    Red,
    /// The theme's yellow.
    Yellow,
}

impl Accent {
    /// Every accent, in the order of the C# list.
    pub const ALL: [Self; 9] = [
        Self::Default,
        Self::Blue,
        Self::Cyan,
        Self::Green,
        Self::Orange,
        Self::Pink,
        Self::Purple,
        Self::Red,
        Self::Yellow,
    ];

    /// The name the file holds: the C# one.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::Blue => "Blue",
            Self::Cyan => "Cyan",
            Self::Green => "Green",
            Self::Orange => "Orange",
            Self::Pink => "Pink",
            Self::Purple => "Purple",
            Self::Red => "Red",
            Self::Yellow => "Yellow",
        }
    }

    /// The accent named `name`, whatever its case; the default for a name not known, as the
    /// C# load.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|accent| accent.name().eq_ignore_ascii_case(name.trim()))
            .unwrap_or_default()
    }
}

/// Which SSH agent's keys are offered first, or alone, as the C# `SshAgentPreference`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentPreference {
    /// Every agent running, the Windows OpenSSH agent's keys first.
    #[default]
    OpenSshFirst,
    /// Every agent running, Pageant's keys first.
    PageantFirst,
    /// The Windows OpenSSH agent alone.
    OpenSshOnly,
    /// Pageant alone.
    PageantOnly,
}

impl AgentPreference {
    /// Every preference, in the order of the C# list.
    pub const ALL: [Self; 4] = [
        Self::OpenSshFirst,
        Self::PageantFirst,
        Self::OpenSshOnly,
        Self::PageantOnly,
    ];

    /// The name the file holds: the C# one.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OpenSshFirst => "AutoOpenSshFirst",
            Self::PageantFirst => "AutoPageantFirst",
            Self::OpenSshOnly => "OpenSshOnly",
            Self::PageantOnly => "PageantOnly",
        }
    }

    /// The preference named `name`; the default for a name not known, as the C# load.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|preference| preference.name().eq_ignore_ascii_case(name.trim()))
            .unwrap_or_default()
    }
}

/// The execution policy a local `PowerShell` is started with, as the C#
/// `PowerShellExecutionPolicy`: its own unless another is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExecutionPolicy {
    /// `PowerShell`'s own: nothing is passed.
    #[default]
    Default,
    /// `-ExecutionPolicy Bypass`.
    Bypass,
    /// `-ExecutionPolicy RemoteSigned`.
    RemoteSigned,
    /// `-ExecutionPolicy Unrestricted`.
    Unrestricted,
    /// `-ExecutionPolicy AllSigned`.
    AllSigned,
}

impl ExecutionPolicy {
    /// Every policy, in the order of the C# list.
    pub const ALL: [Self; 5] = [
        Self::Default,
        Self::Bypass,
        Self::RemoteSigned,
        Self::Unrestricted,
        Self::AllSigned,
    ];

    /// The name the file holds and `PowerShell` takes: the C# one.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::Bypass => "Bypass",
            Self::RemoteSigned => "RemoteSigned",
            Self::Unrestricted => "Unrestricted",
            Self::AllSigned => "AllSigned",
        }
    }

    /// The policy named `name`; the default for a name not known, as the C# load.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|policy| policy.name().eq_ignore_ascii_case(name.trim()))
            .unwrap_or_default()
    }
}

/// What Ctrl+V does in a terminal. The C# pastes; vim and readline take ^V as "the next
/// key as it is", which full-screen programs use most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CtrlVPaste {
    /// Ctrl+V pastes, as the C# and Windows Terminal.
    Always,
    /// Ctrl+V pastes, except while a full-screen program (the alternate screen) is shown,
    /// which gets ^V.
    #[default]
    OutsideFullScreenPrograms,
    /// Ctrl+V is ^V for the session; Ctrl+Shift+V pastes.
    Never,
}

impl CtrlVPaste {
    /// Every choice, in the order the list shows them.
    pub const ALL: [Self; 3] = [Self::Always, Self::OutsideFullScreenPrograms, Self::Never];

    /// Its name in the settings file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::OutsideFullScreenPrograms => "outside-full-screen-programs",
            Self::Never => "never",
        }
    }

    /// The choice named `name`; the default for a name not known.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|choice| choice.name() == name.trim())
            .unwrap_or_default()
    }

    /// Whether Ctrl+V pastes, the alternate screen shown or not.
    #[must_use]
    pub const fn pastes(self, alternate_screen: bool) -> bool {
        match self {
            Self::Always => true,
            Self::OutsideFullScreenPrograms => !alternate_screen,
            Self::Never => false,
        }
    }
}

/// What Ctrl+K does in a terminal. The C# opens Quick Connect, wherever the keyboard is;
/// readline and emacs take ^K as "delete to the end of the line".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CtrlKTerminal {
    /// Ctrl+K opens Quick Connect, as the C#.
    #[default]
    QuickConnect,
    /// Ctrl+K is ^K for the session; Ctrl+Shift+K opens Quick Connect.
    SendToSession,
}

impl CtrlKTerminal {
    /// Every choice, in the order the list shows them.
    pub const ALL: [Self; 2] = [Self::QuickConnect, Self::SendToSession];

    /// Its name in the settings file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::QuickConnect => "quick-connect",
            Self::SendToSession => "send-to-session",
        }
    }

    /// The choice named `name`; the default for a name not known.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|choice| choice.name() == name.trim())
            .unwrap_or_default()
    }

    /// Whether Ctrl+K in a terminal opens Quick Connect rather than reaching the session.
    #[must_use]
    pub const fn opens_quick_connect(self) -> bool {
        matches!(self, Self::QuickConnect)
    }
}

/// Tenths of the ratio of the "low" minimum contrast: 3:1, the WCAG 2 level for large text
/// and interface parts.
pub const MINIMUM_CONTRAST_LOW_TENTHS: u16 = 30;

/// Tenths of the ratio of the "standard" minimum contrast: 4.5:1, the WCAG 2 AA level for
/// text.
pub const MINIMUM_CONTRAST_STANDARD_TENTHS: u16 = 45;

/// Tenths of the ratio of the "high" minimum contrast: 7:1, the WCAG 2 AAA level for text.
pub const MINIMUM_CONTRAST_HIGH_TENTHS: u16 = 70;

/// How much contrast terminal text keeps against its background. The C# Heimdall draws the
/// scheme's colours as they are, which is xterm.js's own default; Windows Terminal's
/// `adjustIndistinguishableColors` and xterm.js's `minimumContrastRatio` move a text colour
/// too close to its background lighter or darker, keeping its hue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TerminalMinimumContrast {
    /// The scheme's colours are drawn as they are, as the C#.
    #[default]
    Off,
    /// At least 3:1.
    Low,
    /// At least 4.5:1.
    Standard,
    /// At least 7:1.
    High,
}

impl TerminalMinimumContrast {
    /// Every choice, in the order the list shows them.
    pub const ALL: [Self; 4] = [Self::Off, Self::Low, Self::Standard, Self::High];

    /// Its name in the settings file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "3:1",
            Self::Standard => "4.5:1",
            Self::High => "7:1",
        }
    }

    /// The choice named `name`; the default for a name not known.
    #[must_use]
    pub fn named(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|choice| choice.name() == name.trim())
            .unwrap_or_default()
    }

    /// The least contrast ratio text keeps, in tenths (45 is 4.5:1); `None` when off.
    #[must_use]
    pub const fn tenths(self) -> Option<u16> {
        match self {
            Self::Off => None,
            Self::Low => Some(MINIMUM_CONTRAST_LOW_TENTHS),
            Self::Standard => Some(MINIMUM_CONTRAST_STANDARD_TENTHS),
            Self::High => Some(MINIMUM_CONTRAST_HIGH_TENTHS),
        }
    }
}

/// Where transcripts go when no folder is chosen, beside the settings, as the C# one.
pub const DEFAULT_SESSION_LOG_DIRECTORY: &str = "logs/sessions";

/// Days transcripts are kept by default: all of them, as the C# default. They can be audit
/// records, so deleting them is the user's choice to make.
pub const SESSION_LOG_RETENTION_DAYS_DEFAULT: u32 = 0;

/// Fewest days of transcript retention accepted besides 0, as the C# setting's range.
pub const SESSION_LOG_RETENTION_DAYS_MIN: u32 = 7;

/// Most days of transcript retention accepted, as the C# setting's range.
pub const SESSION_LOG_RETENTION_DAYS_MAX: u32 = 3650;

/// Whether `days` is a transcript retention the settings accept: 0 to keep every
/// transcript, or within the C# range.
#[must_use]
pub fn session_log_retention_days_accepted(days: u32) -> bool {
    days == 0 || (SESSION_LOG_RETENTION_DAYS_MIN..=SESSION_LOG_RETENTION_DAYS_MAX).contains(&days)
}

/// What the Settings page changes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent on/off settings, one per C# checkbox"
)]
pub struct Settings {
    /// The terminal's colours.
    pub color_scheme: ColorScheme,
    /// Which terminals broadcast input reaches.
    pub broadcast_scope: BroadcastScope,
    /// Every SSH, Telnet and local session keeps a transcript from when it connects.
    pub session_logging: bool,
    /// Where transcripts go: a folder, or one relative to the settings file's.
    pub session_log_directory: String,
    /// Days a transcript is kept after its last write, as the C# `SessionLogRetentionDays`:
    /// 0 keeps every one, else within [`SESSION_LOG_RETENTION_DAYS_MIN`] and
    /// [`SESSION_LOG_RETENTION_DAYS_MAX`].
    pub session_log_retention_days: u32,
    /// Size of the terminals' text a new tab starts at, and Ctrl+0 comes back to, within
    /// [`TERMINAL_FONT_SIZE_MIN`] and [`TERMINAL_FONT_SIZE_MAX`].
    pub terminal_font_size: u16,
    /// The family of the terminals' text, as the C# `TerminalFontFamily`: by name, never
    /// empty; [`TERMINAL_FONT_FAMILY_DEFAULT`] unless chosen. One the computer lacks is
    /// drawn in the default, said where it is chosen.
    pub terminal_font_family: String,
    /// The language chosen; `None` follows the desktop's.
    pub language: Option<Language>,
    /// The window's theme, Magellan unless chosen (the C# `DefaultTheme` is Drakul:
    /// an intentional divergence).
    pub theme: AppTheme,
    /// The window's accent, as the C# `AccentTint`: the theme's own unless chosen.
    pub accent: Accent,
    /// Wrong master passwords in a row when the application starts, kept across runs as
    /// the C# startup gate keeps them: quitting does not give the tries back.
    pub vault_unlock: Lockout,
    /// When the master password last opened the vault, on this computer, as the C#
    /// `VaultLastMasterUnlockUtc`: a Windows Hello unlock does not change it. It says when
    /// Windows Hello must give way to the master password again
    /// ([`WindowsHello::vault_max_days`]).
    pub vault_last_master_unlock: Option<SystemTime>,
    /// Minutes without any input on the computer after which the workspace locks, as the C#
    /// `AutoLockIdleMinutes`: [`AUTO_LOCK_IDLE_MINUTES_OFF`] never locks, else at most
    /// [`AUTO_LOCK_IDLE_MINUTES_MAX`]. Only with a master password set.
    pub auto_lock_idle_minutes: u32,
    /// Locking the workspace also closes every session, as the C# `DisconnectOnLock`: off,
    /// the sessions go on running hidden behind the lock.
    pub disconnect_on_lock: bool,
    /// The application PIN asked at start, as the C# one; `None` when none is set.
    pub pin: Option<PinHash>,
    /// Wrong PINs in a row, kept across runs as the master password's are.
    pub pin_unlock: Lockout,
    /// The external credential provider.
    pub credential_provider: ProviderSettings,
    /// An SSH session whose connection is lost opens again by itself, as the C#
    /// `SshAutoReconnect`: off unless chosen.
    pub ssh_auto_reconnect: bool,
    /// Attempts before the reconnect is left to the user, within
    /// [`SSH_AUTO_RECONNECT_ATTEMPTS_MIN`] and [`SSH_AUTO_RECONNECT_ATTEMPTS_MAX`].
    pub ssh_auto_reconnect_attempts: u32,
    /// Seconds before the first SSH auto-reconnect attempt, as the C#
    /// `SshAutoReconnectFirstDelaySeconds`, within [`RECONNECT_DELAY_SECONDS_MIN`] and
    /// [`RECONNECT_DELAY_SECONDS_MAX`].
    pub ssh_auto_reconnect_first_delay: u32,
    /// Seconds before the second attempt, as the C# `SshAutoReconnectSecondDelaySeconds`.
    pub ssh_auto_reconnect_second_delay: u32,
    /// Seconds before every attempt after the second, as the C#
    /// `SshAutoReconnectSubsequentDelaySeconds`.
    pub ssh_auto_reconnect_subsequent_delay: u32,
    /// Ask before the session bar's Disconnect ends an RDP desktop, as the C#
    /// `RdpConfirmDisconnect`: on unless cleared.
    pub rdp_confirm_disconnect: bool,
    /// Show every redirection on an RDP desktop's bar, the ones not shared too, instead of
    /// behind the "+N" badge, as the C# `RdpRedirectionIndicatorsAlwaysExpanded`: off
    /// unless chosen.
    pub rdp_redirection_indicators_expanded: bool,
    /// Attempts of an RDP desktop's auto-reconnect, as the C# `RdpAutoReconnectMaxAttempts`:
    /// within [`RDP_AUTO_RECONNECT_ATTEMPTS_MIN`] and [`RDP_AUTO_RECONNECT_ATTEMPTS_MAX`].
    pub rdp_auto_reconnect_attempts: u32,
    /// Seconds an RDP connection may take to log on before it is given up, 0 for no limit,
    /// as the C# `RdpConnectWatchdogTimeoutMs`.
    pub rdp_connect_timeout: u32,
    /// Milliseconds a desktop following its tab keeps the size it connected with before the
    /// tab's later sizes are asked of the server, as the C# `RdpResizeEnableDelayMs`: 0
    /// turns the wait off, else within [`RDP_RESIZE_ENABLE_DELAY_MIN_MS`] and
    /// [`RDP_RESIZE_ENABLE_DELAY_MAX_MS`]. A profile may set its own.
    pub rdp_resize_enable_delay_ms: u32,
    /// Milliseconds between two keep-alives of an embedded RDP connection, as the C#
    /// `RdpKeepAliveIntervalMs`: within [`RDP_KEEP_ALIVE_INTERVAL_MIN_MS`] and
    /// [`RDP_KEEP_ALIVE_INTERVAL_MAX_MS`].
    pub rdp_keep_alive_interval_ms: u32,
    /// Width of the desktop Remote Desktop Connection opens at when a profile asks for the
    /// default resolution, as the C# `DefaultResolutionWidth`: within
    /// [`RDP_DEFAULT_RESOLUTION_MIN`] and [`RDP_DEFAULT_RESOLUTION_MAX`].
    pub rdp_default_width: u32,
    /// Height of that desktop, as the C# `DefaultResolutionHeight`, within the same range.
    pub rdp_default_height: u32,
    /// Every RDP session, embedded or in Remote Desktop Connection (an RD Gateway included),
    /// opens only while Credential Guard runs on this computer, as the C#
    /// `RequireCredentialGuard` since 695eec82: off unless chosen.
    pub require_credential_guard: bool,
    /// The built-in RDP client offers bulk compression to the server, when the profile in
    /// effect asks for it: on by default ([`BUILTIN_RDP_COMPRESSION_DEFAULT`]), turned off
    /// here. No C# counterpart: the C# control compresses as `RdpCompression` says, and
    /// Remote Desktop Connection still does, whatever this says.
    pub builtin_rdp_compression: bool,
    /// The sizes RDP tabs' Resolution menus offer, as the C# `RdpResolutionPresets`; empty
    /// offers [`RESOLUTION_PRESETS`]. See [`Settings::resolution_presets`].
    pub rdp_resolution_presets: Vec<(u16, u16)>,
    /// Seconds between two anti-idle keys of an RDP session whose profile asks for them, as
    /// the C# `AntiIdleIntervalSeconds`: 0 turns them off, else within
    /// [`ANTI_IDLE_INTERVAL_MIN`] and [`ANTI_IDLE_INTERVAL_MAX`].
    pub anti_idle_interval: u32,
    /// Seconds between two SSH keep-alives of every connection (shells, files, tunnels,
    /// gateways), as the C# `SshKeepAliveIntervalSeconds`: within
    /// [`SSH_KEEP_ALIVE_INTERVAL_MIN`] and [`SSH_KEEP_ALIVE_INTERVAL_MAX`].
    pub ssh_keep_alive_interval: u32,
    /// Seconds of no input after which an SSH shell is sent a bare carriage return, so a
    /// remote `TMOUT` does not log the user out, as the C# `SshTmoutResetIntervalSeconds`: 0
    /// turns it off, at most [`SSH_TMOUT_RESET_INTERVAL_MAX`].
    pub ssh_tmout_reset_interval: u32,
    /// The RDP options profiles following the application's take.
    pub rdp_defaults: RdpDefaults,
    /// Where the desktop of a new RDP profile opens, as the C# `RdpDefaultMode`
    /// (`AppSettings.cs:241`): in a tab unless chosen. Only the profile form starts with it,
    /// as the C# "Add server" (`ServerListViewModel.cs:1531`); "Reset RDP defaults" puts it
    /// back, as the C# `ApplyRdpDefaults` (`SettingsViewModel.cs:2659`).
    pub rdp_default_mode: RdpMode,
    /// The program a server's file is edited with, as the C# `ExternalEditorPath`; empty
    /// takes the system's own text editor.
    pub external_editor: String,
    /// The user's external tools, in the order the menus list them, as the C#
    /// `ExternalTools` (`AppSettings.cs:562`): started for a session from its menus and from
    /// Quick Connect.
    pub external_tools: Vec<ExternalTool>,
    /// The values `[NAME]` takes in a `MobaXterm` session file's login fields, as the C#
    /// `MobaXtermUserVariables` (`AppSettings.cs:416`): name without brackets to login, with
    /// environment variables expanded when a file is read. Names match without case.
    pub mobaxterm_variables: BTreeMap<String, String>,
    /// `PuTTY`, which an SSH profile in the external mode opens in, as the C# `PuttyPath`;
    /// empty looks for it in the folders of `PATH`.
    pub putty_path: String,
    /// The `SelfService.exe` Citrix cache launches go through, as the C#
    /// `CitrixSelfServicePath`: an absolute local path to a file of that name, else empty,
    /// which tries the places Citrix Workspace installs it. Never taken from the cache.
    pub citrix_self_service_path: String,
    /// The folder the Citrix Workspace cache is read from, as the C#
    /// `CitrixCacheDirectory`: an absolute local path, else empty for the account's own.
    pub citrix_cache_directory: String,
    /// Only the store files named `<prefix>*_Cache.xml` are read, as the C#
    /// `CitrixCacheStorePrefix`; empty reads them all.
    pub citrix_cache_store_prefix: String,
    /// The Citrix settings a loaded file held that failed their check and were dropped to
    /// blank, said to the user where they are set and in the import report. Never saved.
    pub citrix_ignored: Vec<crate::import::citrix_cache::CitrixSetting>,
    /// Where the shell of a new SSH profile opens, as the C# `SshDefaultMode`: in a tab
    /// unless chosen. Only the profile form starts with it, as the C# "Add server".
    pub ssh_default_mode: SshMode,
    /// The X server started for X11 forwarding when none runs, as the C# `X11ServerPath`;
    /// empty tries the places the C# knows, then the folders of `PATH`.
    pub x11_server_path: String,
    /// An X server is started when X11 forwarding needs one and none runs, as the C#
    /// `X11AutoStart`: on.
    pub x11_auto_start: bool,
    /// Which SSH agent's keys are offered first, or alone; applied to the next connection.
    pub ssh_agent_preference: AgentPreference,
    /// The keys of the user's OpenSSH `known_hosts` are trusted at each start, as the C#
    /// `SyncKnownHostsAtStartup`: off unless chosen. A key that contradicts one trusted is
    /// never taken.
    pub sync_known_hosts_at_startup: bool,
    /// The execution policy a local `PowerShell` is started with.
    pub powershell_execution_policy: ExecutionPolicy,
    /// What Ctrl+V does in a terminal.
    pub ctrl_v_paste: CtrlVPaste,
    /// What Ctrl+K does in a terminal.
    pub ctrl_k_terminal: CtrlKTerminal,
    /// How much contrast terminal text keeps against its background.
    pub terminal_minimum_contrast: TerminalMinimumContrast,
    /// Terminal text matching a highlight rule is drawn in the rule's colour, as the C#
    /// `TerminalHighlightsEnabled`: off unless chosen.
    pub terminal_highlights: bool,
    /// The highlight rules, in priority order, as the C# `TerminalHighlightRules`: the
    /// built-in ones unless edited. An empty list is the user's choice of none.
    pub terminal_highlight_rules: Vec<TerminalHighlightRule>,
    /// Lines of history the terminals of a new tab keep, as the C#
    /// `TerminalScrollbackLines`: within [`TERMINAL_SCROLLBACK_LINES_MIN`] and
    /// [`TERMINAL_SCROLLBACK_LINES_MAX`].
    pub terminal_scrollback_lines: u32,
    /// A terminal's program, on a server included, may write to this computer's clipboard
    /// (OSC 52), as the C# `TerminalAllowOsc52Clipboard`: off unless chosen. It never reads.
    pub terminal_osc52_write: bool,
    /// Releasing a selection in a terminal copies it, as `PuTTY`: on unless chosen. Off, a
    /// right click or Ctrl+C copies the selection, then drops it.
    pub terminal_copy_on_select: bool,
    /// Attempts made to open a dropped tunnel again, as the C#
    /// `TunnelAutoReconnectMaxAttempts`: within [`TUNNEL_RECONNECT_ATTEMPTS_MIN`] and
    /// [`TUNNEL_RECONNECT_ATTEMPTS_MAX`].
    pub tunnel_reconnect_attempts: u32,
    /// Seconds between two questions of a server health panel shown, as the C#
    /// `SshHealthMonitorIntervalSeconds`: within [`SSH_HEALTH_INTERVAL_MIN`] and
    /// [`SSH_HEALTH_INTERVAL_MAX`].
    pub ssh_health_interval: u32,
    /// The tunnels panel starts collapsed, as the C# `CollapseTunnelsPanelByDefault`: on.
    pub collapse_tunnels_panel: bool,
    /// The computer kept from sleeping while a session is open, as the C#
    /// `PreventSleepDuringSession`: on.
    pub prevent_sleep: bool,
    /// The open sessions past which a banner says what they cost, as the C#
    /// `MaxEmbeddedSessions` (`AppSettings.cs:304-306`): a threshold, never a limit.
    pub max_sessions: u32,
    /// How far the pointer must move between two readings for the full-screen exit button
    /// to count it as moved, in logical pixels; 0 counts any change.
    pub fullscreen_pointer_tolerance: u32,
    /// The application writes its diagnostics log, as the C# `EnableLogging`: on.
    pub diagnostics_log: bool,
    /// Whether, and how often, every server is checked for an answer in the background.
    pub reachability: Reachability,
    /// The SFTP browser, the pane it docks beside an SSH shell, and the file browser docked
    /// beside a local shell.
    pub sftp_browser: SftpBrowser,
    /// The tree's rows show the gateway a profile goes through, as the C#
    /// `ShowGatewayBadge`: on. A view choice of the tree's filter menu, kept across runs.
    pub show_gateway_badge: bool,
    /// The read-only properties of the session selected docked under the tree, as the C#
    /// `ShowSessionPropertiesPanel`: off, so the tree keeps its height for whoever never
    /// asked for it. A view choice of the tree's filter menu and Ctrl+Shift+B, kept across
    /// runs.
    pub show_properties_panel: bool,
    /// The session tabs gathered by the folder of their profile, as the C#
    /// `GroupSessionTabsByFolder` (`AppSettings.cs:369`): off. Chosen from a tab's menu, kept
    /// across runs.
    pub group_tabs_by_folder: bool,
    /// The session tree's rows packed tighter, as the C# `CompactSessionTree`
    /// (`AppSettings.cs:438`): off. Chosen in the settings, kept across runs.
    pub compact_session_tree: bool,
    /// A single click on a session that has an open tab shows that tab, as the C#
    /// `ActivateOpenSessionOnTreeClick` (`AppSettings.cs:445`): off. Chosen in the settings,
    /// kept across runs.
    pub activate_open_session_on_tree_click: bool,
    /// The folders of the tab strip on a row of their own above it, as the C#
    /// `SessionTabGroupsOnOwnRow` (`AppSettings.cs:464`): off, and with no effect while the
    /// tabs are not gathered by folder. Chosen from a tab's menu, kept across runs.
    pub session_tab_groups_on_own_row: bool,
    /// The order of the folders in the session tree, as the C# `FolderOrder`
    /// (`AppSettings.cs:548`): the folder paths listed come first in this order, the siblings
    /// not listed follow alphabetically. Empty: all alphabetical. Paths are compared
    /// case-sensitively, as the tree keeps "Prod" and "prod" apart.
    pub folder_order: Vec<String>,
    /// What a folder without a name of its own shows on the tab strip while the tabs are
    /// gathered by folder, as the C# `SessionTabGroupNaming`: the folder name. Chosen from a
    /// tab's menu, kept across runs.
    pub session_tab_group_naming: TabGroupNaming,
    /// Whether, and how often, a newer release is looked for.
    pub updates: Updates,
    /// The last look for a newer release and the release skipped, kept across runs on
    /// this computer as the C# `UpdateLastCheckUtc` and `UpdateSkippedVersion`.
    pub update_check: UpdateCheck,
    /// Windows Hello asked before a connection uses what is saved for it.
    pub windows_hello: WindowsHello,
    /// The SSH gateway of the last profile saved from the profile form, as the C#
    /// `LastUsedGatewayId` (`AppSettings.cs:363`): a new profile's form starts on it while it
    /// still exists. This computer's own, as the C# settings transfer leaves it behind: never
    /// exported, and kept by a reset.
    pub last_used_gateway: Option<ProfileId>,
    /// The Tools area's own state: the tools pinned, the sidebar's tab and its categories.
    pub tools: ToolsSettings,
    /// The tool packs the user switched off, by name (`Audit`, ...), as the C#
    /// `DisabledToolPacks`; a pack not listed is on, and the machine policy can forbid a pack
    /// on top of the list (`crate::tool_packs`). A fresh install starts with the audit pack
    /// off, an existing settings file without the list keeps every pack on, as the C#. This
    /// computer's own: never exported, unlike the C#, so that a file from elsewhere cannot
    /// switch the audit tools on.
    pub disabled_tool_packs: Vec<String>,
    /// The offer to migrate from the legacy PowerShell Heimdall last declined, as the C#
    /// `LegacyMigrationDeclined*` (`AppSettings.cs:65-66`). This computer's own: never
    /// exported, and kept by a reset.
    pub legacy_migration: LegacyMigration,
    /// The welcome tour was finished or skipped, as the C# `OnboardingCompleted`
    /// (`AppSettings.cs:354`): off until then, and the tour shows at start while it is off.
    /// This computer's own: never exported, and kept by a reset.
    pub onboarding_completed: bool,
    /// The shared session files, as the C# `SharedSessionSources` (`AppSettings.cs`): read
    /// and never written. Carried by an export, shown first by an import as it decides which
    /// files this computer trusts to give it sessions; kept by a reset.
    pub shared_sources: Vec<SharedSource>,
    /// The post-connect commands of shared sessions the user allowed to run, as the C#
    /// `SharedPostConnectApprovals` (`AppSettings.cs:466`): by shared session identifier, the
    /// steps as they were approved, so a change to them in the shared file asks again. Kept
    /// here and not on the session, which is rebuilt from a file other people edit. This
    /// computer's own: never exported, and cleared by a reset.
    pub shared_post_connect_approvals: BTreeMap<String, SharedApproval>,
    /// The port "Share folder" listens on, as the C# `EphemeralHttpPort`
    /// (`AppSettings.cs:176`): 0 asks the system for a free one, else within
    /// [`FILE_SHARE_PORT_MAX`].
    pub file_share_port: u32,
    /// Minutes after which "Share folder" stops by itself, within
    /// [`FILE_SHARE_MINUTES_MIN`] and [`FILE_SHARE_MINUTES_MAX`]. The C# share had no limit.
    pub file_share_minutes: u32,
}

/// The offer to migrate from the legacy PowerShell Heimdall (`RDPManager`) the user declined,
/// as the C# `LegacyMigrationDecisionPolicy`: the version of the offer, and the fingerprint
/// of the files it offered. A newer offer, or the same folder with other files, is offered
/// again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyMigration {
    /// The version of the offer declined; 0 when none was.
    pub declined_offer_version: u32,
    /// The fingerprint of the legacy files of the offer declined, upper-case hexadecimal.
    pub declined_source_fingerprint: Option<String>,
}

impl LegacyMigration {
    /// Whether the offer of `version` for the files of `fingerprint` is made, as the C#
    /// `ShouldOffer`: unless that very offer was declined.
    #[must_use]
    pub fn should_offer(&self, version: u32, fingerprint: &str) -> bool {
        self.declined_offer_version < version
            || self.declined_source_fingerprint.as_deref() != Some(fingerprint)
    }

    /// Whether an offer was declined, as the C# `HasDeclineMarker`: what the Settings
    /// page's "Offer legacy migration at next startup" undoes.
    #[must_use]
    pub fn has_decline(&self) -> bool {
        self.declined_offer_version > 0
            || self
                .declined_source_fingerprint
                .as_deref()
                .is_some_and(|fingerprint| !fingerprint.trim().is_empty())
    }
}

/// What the Tools area keeps across runs on this computer, as the C# `FavoriteToolIds`,
/// `ShowToolsPanel` and `SidebarExpandedCategories` (`AppSettings.cs:344-353`). None of it is
/// edited by a C# Settings panel, so none of it is exported, as the C# settings transfer
/// leaves them behind (`SettingsTransfer.cs:46-62`); a reset keeps them, as it keeps the
/// tree's gateway badge. The tools used lately are not kept: the C# `RecentToolList` lives
/// for the run alone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ToolsSettings {
    /// The tools pinned, by their C# identifier (`BASE64`, `URLENC`...), in the order they
    /// were pinned. One not known to this version is kept, and not shown.
    pub favorites: Vec<String>,
    /// The sidebar shows its Tools tab rather than the sessions, as the C# `ShowToolsPanel`.
    pub show_tools_panel: bool,
    /// The sidebar's tool categories shown folded, by their key; the others are unfolded,
    /// as the C# `SidebarExpandedCategories` defaults to.
    pub collapsed_categories: Vec<String>,
}

/// The SFTP companion pane's width by default, in percent of the session area, as the C#
/// `DefaultSftpCompanionWidthPercent`.
pub const SFTP_COMPANION_WIDTH_DEFAULT: u8 = 33;
/// The narrowest share of the session area the SFTP companion pane takes, as the C# setting's
/// range.
pub const SFTP_COMPANION_WIDTH_MIN: u8 = 25;
/// The widest share of the session area the SFTP companion pane takes, as the C# setting's
/// range.
pub const SFTP_COMPANION_WIDTH_MAX: u8 = 80;
/// The whole session area, in percent: the terminal takes what the companion leaves.
const SFTP_COMPANION_TOTAL_PERCENT: f32 = 100.0;

/// Whether `percent` is a companion width the settings accept, within the C# range.
#[must_use]
pub fn sftp_companion_width_accepted(percent: u32) -> bool {
    (u32::from(SFTP_COMPANION_WIDTH_MIN)..=u32::from(SFTP_COMPANION_WIDTH_MAX)).contains(&percent)
}

/// The SFTP browser's settings, as the C# `SftpBrowserEnabled`, `SftpAutoOpenOnSsh` and
/// `SftpFollowSshDirectory`: the last two only apply while the first is on. With them, the
/// file browser docked beside a local shell, which the C# always docks, and whether it
/// follows the shell's working folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent on/off settings, one per checkbox of the card"
)]
pub struct SftpBrowser {
    /// A server's files can be browsed over SFTP, as the C# `SftpBrowserEnabled`: on. Off,
    /// no SFTP Files tab opens.
    pub enabled: bool,
    /// An SSH shell, once connected, gets its server's files in a pane beside it, as the C#
    /// `SftpAutoOpenOnSsh`: on.
    pub auto_open_on_ssh: bool,
    /// The SFTP pane beside a shell follows the working folder the shell reports (OSC 7),
    /// as the C# `SftpFollowSshDirectory`: off. It seeds each SFTP pane's "cwd" toggle when
    /// the pane opens; the toggle then acts on its pane alone.
    pub follow_ssh_directory: bool,
    /// A local shell, once started, gets this computer's files in a browser beside it: on,
    /// as the C# always docks it. Apart from the SFTP browser: no server is involved.
    pub dock_local_browser: bool,
    /// The file browser docked beside a local shell follows the working folder the shell
    /// reports (OSC 7, or OSC 9;9 on Windows): on. The C# makes the shell follow the
    /// browser instead, typing `cd` into it; nothing is typed into a shell here, and the
    /// browser starts in the shell's folder, so following it keeps the two together. A
    /// shell that never reports moves nothing. It seeds each local browser's "cwd" toggle
    /// when the browser docks.
    pub follow_local_directory: bool,
    /// The share of the session area, in percent, the SFTP pane docked beside an SSH shell
    /// takes, as the C# `SftpCompanionWidthPercent`: [`SFTP_COMPANION_WIDTH_DEFAULT`]. Read
    /// through [`SftpBrowser::companion_width`], which holds it in range; it applies to the
    /// panes docked after the change.
    pub companion_width_percent: u8,
}

impl SftpBrowser {
    /// The companion's width in percent, held within [`SFTP_COMPANION_WIDTH_MIN`] and
    /// [`SFTP_COMPANION_WIDTH_MAX`], as the C# clamps the stored value when it reads it.
    #[must_use]
    pub fn companion_width(self) -> u8 {
        self.companion_width_percent
            .clamp(SFTP_COMPANION_WIDTH_MIN, SFTP_COMPANION_WIDTH_MAX)
    }

    /// The share of a split the shell takes when the companion is docked beside it: what the
    /// companion's width leaves, as the C# stores the complement of the clamped setting.
    #[must_use]
    pub fn shell_share(self) -> f32 {
        (SFTP_COMPANION_TOTAL_PERCENT - f32::from(self.companion_width()))
            / SFTP_COMPANION_TOTAL_PERCENT
    }

    /// Whether an SSH shell connected opens its files beside it: the browser on, and the
    /// auto-open on.
    #[must_use]
    pub const fn auto_opens(self) -> bool {
        self.enabled && self.auto_open_on_ssh
    }
}

impl Default for SftpBrowser {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_open_on_ssh: true,
            follow_ssh_directory: false,
            dock_local_browser: true,
            follow_local_directory: true,
            companion_width_percent: SFTP_COMPANION_WIDTH_DEFAULT,
        }
    }
}

/// The background check of every server's address, as the C# session health monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reachability {
    /// It runs, as the C# `SessionHealthMonitorEnabled`: on.
    pub enabled: bool,
    /// Seconds between two checks, within [`REACHABILITY_INTERVAL_MIN`] and
    /// [`REACHABILITY_INTERVAL_MAX`].
    pub interval: u32,
    /// Milliseconds a server has to answer, within [`REACHABILITY_TIMEOUT_MIN`] and
    /// [`REACHABILITY_TIMEOUT_MAX`].
    pub timeout: u32,
    /// Servers checked at once, within [`REACHABILITY_PROBES_MIN`] and
    /// [`REACHABILITY_PROBES_MAX`].
    pub probes: u32,
}

impl Default for Reachability {
    fn default() -> Self {
        Self {
            enabled: true,
            interval: REACHABILITY_INTERVAL_DEFAULT,
            timeout: REACHABILITY_TIMEOUT_DEFAULT,
            probes: REACHABILITY_PROBES_DEFAULT,
        }
    }
}

/// Seconds between two reachability checks by default, as the C#
/// `SessionHealthCheckIntervalSeconds`.
pub const REACHABILITY_INTERVAL_DEFAULT: u32 = 60;

/// Shortest reachability interval accepted, in seconds, as the C# setting's range.
pub const REACHABILITY_INTERVAL_MIN: u32 = 15;

/// Longest reachability interval accepted, in seconds, as the C# setting's range.
pub const REACHABILITY_INTERVAL_MAX: u32 = 3600;

/// Whether `seconds` is a reachability interval the settings accept.
#[must_use]
pub fn reachability_interval_accepted(seconds: u32) -> bool {
    (REACHABILITY_INTERVAL_MIN..=REACHABILITY_INTERVAL_MAX).contains(&seconds)
}

/// Milliseconds a server has to answer a reachability check by default, as the C#
/// `SessionHealthProbeTimeoutMs`.
pub const REACHABILITY_TIMEOUT_DEFAULT: u32 = 2000;

/// Shortest reachability timeout accepted, in milliseconds, as the C# setting's range.
pub const REACHABILITY_TIMEOUT_MIN: u32 = 250;

/// Longest reachability timeout accepted, in milliseconds, as the C# setting's range.
pub const REACHABILITY_TIMEOUT_MAX: u32 = 30_000;

/// Whether `millis` is a reachability timeout the settings accept.
#[must_use]
pub fn reachability_timeout_accepted(millis: u32) -> bool {
    (REACHABILITY_TIMEOUT_MIN..=REACHABILITY_TIMEOUT_MAX).contains(&millis)
}

/// Servers checked at once by default, as the C# `SessionHealthMaxConcurrent`.
pub const REACHABILITY_PROBES_DEFAULT: u32 = 10;

/// Fewest servers checked at once accepted, as the C# setting's range.
pub const REACHABILITY_PROBES_MIN: u32 = 1;

/// Most servers checked at once accepted, as the C# setting's range.
pub const REACHABILITY_PROBES_MAX: u32 = 50;

/// Whether `count` is a number of servers checked at once the settings accept.
#[must_use]
pub fn reachability_probes_accepted(count: u32) -> bool {
    (REACHABILITY_PROBES_MIN..=REACHABILITY_PROBES_MAX).contains(&count)
}

/// The look for a newer release, as the C# `UpdateCheckEnabled` and
/// `UpdateCheckIntervalHours`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Updates {
    /// A newer release is looked for by itself: on, as the C#.
    pub enabled: bool,
    /// Hours between two looks, within [`UPDATE_INTERVAL_HOURS_MIN`] and
    /// [`UPDATE_INTERVAL_HOURS_MAX`].
    pub interval_hours: u32,
}

impl Default for Updates {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_hours: UPDATE_INTERVAL_HOURS_DEFAULT,
        }
    }
}

/// Hours between two looks for a newer release by default, as the C#.
pub const UPDATE_INTERVAL_HOURS_DEFAULT: u32 = 24;

/// Shortest interval accepted, in hours, as the C# setting's range.
pub const UPDATE_INTERVAL_HOURS_MIN: u32 = 1;

/// Longest interval accepted, in hours: a year, as the C# setting's range.
pub const UPDATE_INTERVAL_HOURS_MAX: u32 = 8760;

/// Whether `hours` is an update interval the settings accept.
#[must_use]
pub fn update_interval_accepted(hours: u32) -> bool {
    (UPDATE_INTERVAL_HOURS_MIN..=UPDATE_INTERVAL_HOURS_MAX).contains(&hours)
}

/// What this computer remembers of the looks for a newer release: not a preference, so an
/// export leaves it behind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateCheck {
    /// When the last look got an answer; `None` before the first one.
    pub last_check: Option<SystemTime>,
    /// The release tag the user chose to skip, as the release names it: `v2026.100901`.
    pub skipped: Option<String>,
}

/// Windows Hello asked before connecting, as the C# `RequireWindowsHelloOnConnect` and
/// `WindowsHelloGraceMinutes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsHello {
    /// A connection waits for a successful Windows Hello verification: off, as the C#.
    /// Where Windows Hello is unavailable, connections are refused while it is on.
    pub require_on_connect: bool,
    /// Minutes a successful verification still counts, within
    /// [`WINDOWS_HELLO_GRACE_MINUTES_MAX`]; [`WINDOWS_HELLO_GRACE_MINUTES_NONE`] asks every
    /// time. The verification itself is kept in memory only.
    pub grace_minutes: u32,
    /// Days Windows Hello unlocks the vault since the master password last did, as the C#
    /// `VaultHelloMaxDaysBeforeMasterPassword`: then the master password is asked once.
    /// [`WINDOWS_HELLO_VAULT_MAX_DAYS_NEVER`] never asks, as the C# default; at most
    /// [`WINDOWS_HELLO_VAULT_MAX_DAYS_MAX`].
    pub vault_max_days: u32,
}

impl Default for WindowsHello {
    fn default() -> Self {
        Self {
            require_on_connect: false,
            grace_minutes: WINDOWS_HELLO_GRACE_MINUTES_DEFAULT,
            vault_max_days: WINDOWS_HELLO_VAULT_MAX_DAYS_NEVER,
        }
    }
}

/// Minutes a Windows Hello verification counts by default, as the C#
/// `DefaultWindowsHelloGraceMinutes`.
pub const WINDOWS_HELLO_GRACE_MINUTES_DEFAULT: u32 = 5;

/// The Windows Hello grace that asks every time, as the C# `0 = always re-verify`.
pub const WINDOWS_HELLO_GRACE_MINUTES_NONE: u32 = 0;

/// Longest grace accepted, in minutes, as the C# setting's range: a day.
pub const WINDOWS_HELLO_GRACE_MINUTES_MAX: u32 = 1440;

/// Whether `minutes` is a Windows Hello grace the settings accept: none, which asks every
/// time, up to [`WINDOWS_HELLO_GRACE_MINUTES_MAX`].
#[must_use]
pub fn windows_hello_grace_minutes_accepted(minutes: u32) -> bool {
    minutes <= WINDOWS_HELLO_GRACE_MINUTES_MAX
}

/// The days Windows Hello unlocks the vault without the master password ever being asked
/// again, as the C# `0 disables the periodic re-authentication policy`; the default.
pub const WINDOWS_HELLO_VAULT_MAX_DAYS_NEVER: u32 = 0;

/// Most days accepted before the master password is asked again, as the C# setting's
/// range: ten years.
pub const WINDOWS_HELLO_VAULT_MAX_DAYS_MAX: u32 = 3650;

/// Whether `days` is a number of days before the master password is asked again that the
/// settings accept: never, up to [`WINDOWS_HELLO_VAULT_MAX_DAYS_MAX`].
#[must_use]
pub fn windows_hello_vault_max_days_accepted(days: u32) -> bool {
    days <= WINDOWS_HELLO_VAULT_MAX_DAYS_MAX
}

/// A language the application is written in, as the C# language list offers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    /// English, the language every text is written in first.
    English,
    /// French.
    French,
    /// Spanish.
    Spanish,
}

impl Language {
    /// Every language, in the order of the C# list.
    pub const ALL: [Self; 3] = [Self::English, Self::French, Self::Spanish];

    /// Its code, as the C# `DefaultLocale` and the translation folders name it.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::French => "fr",
            Self::Spanish => "es",
        }
    }

    /// The language of `code`, whatever its case; `None` for one not offered.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|language| language.code().eq_ignore_ascii_case(code.trim()))
    }
}

/// Size of the terminals' text unless chosen, as the C# `DefaultTerminalFontSize`
/// (`AppSettings.cs:204`): what a new installation starts at, and "Reset" gives back.
pub const TERMINAL_FONT_SIZE_DEFAULT: u16 = 14;

/// Size of the terminals' text a settings file written before it held one stands for: the
/// size its terminals were drawn at then, kept, the default having become the C#'s since.
pub const TERMINAL_FONT_SIZE_UNWRITTEN: u16 = 15;
/// Smallest terminal font size accepted, as the C# setting's range.
pub const TERMINAL_FONT_SIZE_MIN: u16 = 8;

/// Family of the font embedded in the application, which every terminal was drawn in before
/// the family could be chosen, and which draws any terminal whose chosen family the computer
/// lacks.
pub const TERMINAL_FONT_FAMILY_EMBEDDED: &str = "Source Code Pro";

/// Family of the terminals' text on a new installation, as the C# `DefaultTerminalFontFamily`
/// (`AppSettings.cs:210`, "Consolas"): the system font of Windows, where the C# runs; the
/// embedded family elsewhere, no other system having Consolas and the font being none this
/// application may carry. A settings file that never wrote a family keeps the embedded one
/// (see `Settings::load`), so an upgrade does not change the font under the user.
///
/// A family the computer lacks is handled differently from the C#: the C# falls back to
/// Courier New with no warning, while here the embedded font draws the terminal and the
/// Settings page says so.
pub const TERMINAL_FONT_FAMILY_DEFAULT: &str = if cfg!(windows) {
    "Consolas"
} else {
    TERMINAL_FONT_FAMILY_EMBEDDED
};

/// `family` as the settings keep it: trimmed, the default when nothing is left.
#[must_use]
pub fn terminal_font_family(family: &str) -> String {
    match family.trim() {
        "" => TERMINAL_FONT_FAMILY_DEFAULT.to_owned(),
        named => named.to_owned(),
    }
}
/// Attempts of an SSH auto-reconnect by default, as the C# `SshAutoReconnectAttempts`.
pub const SSH_AUTO_RECONNECT_ATTEMPTS_DEFAULT: u32 = 3;

/// Fewest attempts of an SSH auto-reconnect accepted, as the C# setting's range.
pub const SSH_AUTO_RECONNECT_ATTEMPTS_MIN: u32 = 1;

/// Most attempts of an SSH auto-reconnect accepted, as the C# setting's range.
pub const SSH_AUTO_RECONNECT_ATTEMPTS_MAX: u32 = 10;

/// Seconds before the first SSH auto-reconnect attempt by default, as the C#
/// `DefaultSshAutoReconnectFirstDelaySeconds`.
pub const SSH_AUTO_RECONNECT_FIRST_DELAY_DEFAULT: u32 = 2;

/// Seconds before the second attempt by default, as the C#
/// `DefaultSshAutoReconnectSecondDelaySeconds`.
pub const SSH_AUTO_RECONNECT_SECOND_DELAY_DEFAULT: u32 = 5;

/// Seconds before every later attempt by default, as the C#
/// `DefaultSshAutoReconnectSubsequentDelaySeconds`.
pub const SSH_AUTO_RECONNECT_SUBSEQUENT_DELAY_DEFAULT: u32 = 15;

/// Lines of history a terminal keeps by default, as the C# `TerminalScrollbackLines`.
pub const TERMINAL_SCROLLBACK_LINES_DEFAULT: u32 = 10_000;

/// Fewest lines of history accepted, as the C# setting's range.
pub const TERMINAL_SCROLLBACK_LINES_MIN: u32 = 1_000;

/// Most lines of history accepted, as the C# setting's range.
pub const TERMINAL_SCROLLBACK_LINES_MAX: u32 = 100_000;

/// Whether `lines` is a terminal history size the settings accept.
#[must_use]
pub fn terminal_scrollback_lines_accepted(lines: u32) -> bool {
    (TERMINAL_SCROLLBACK_LINES_MIN..=TERMINAL_SCROLLBACK_LINES_MAX).contains(&lines)
}

/// Attempts made for one dropped tunnel by default, as the C#
/// `TunnelAutoReconnectMaxAttempts`.
pub const TUNNEL_RECONNECT_ATTEMPTS_DEFAULT: u32 = 5;

/// Fewest attempts of a tunnel reconnection accepted, as the C# setting's range.
pub const TUNNEL_RECONNECT_ATTEMPTS_MIN: u32 = 1;

/// Most attempts of a tunnel reconnection accepted, as the C# setting's range.
pub const TUNNEL_RECONNECT_ATTEMPTS_MAX: u32 = 20;

/// Whether `attempts` is a number of tunnel reconnect attempts the settings accept.
#[must_use]
pub fn tunnel_reconnect_attempts_accepted(attempts: u32) -> bool {
    (TUNNEL_RECONNECT_ATTEMPTS_MIN..=TUNNEL_RECONNECT_ATTEMPTS_MAX).contains(&attempts)
}

/// Seconds between two server health questions by default, as the C#
/// `SshHealthMonitorIntervalSeconds`.
pub const SSH_HEALTH_INTERVAL_DEFAULT: u32 = 15;

/// Shortest server health interval accepted, in seconds, as the C# setting's range.
pub const SSH_HEALTH_INTERVAL_MIN: u32 = 5;

/// Longest server health interval accepted, in seconds, as the C# setting's range.
pub const SSH_HEALTH_INTERVAL_MAX: u32 = 300;

/// Whether `seconds` is a server health interval the settings accept.
#[must_use]
pub fn ssh_health_interval_accepted(seconds: u32) -> bool {
    (SSH_HEALTH_INTERVAL_MIN..=SSH_HEALTH_INTERVAL_MAX).contains(&seconds)
}

/// Fewest seconds a reconnect delay accepted, as the C# `SettingRange(1, 600)`.
pub const RECONNECT_DELAY_SECONDS_MIN: u32 = 1;

/// Most seconds a reconnect delay accepted, as the C# `SettingRange(1, 600)`.
pub const RECONNECT_DELAY_SECONDS_MAX: u32 = 600;

/// Whether `seconds` is a wait before an SSH auto-reconnect attempt the settings accept.
#[must_use]
pub fn reconnect_delay_accepted(seconds: u32) -> bool {
    (RECONNECT_DELAY_SECONDS_MIN..=RECONNECT_DELAY_SECONDS_MAX).contains(&seconds)
}

/// Most attempts of an RDP auto-reconnect, and their number by default, as the C#
/// `DefaultRdpAutoReconnectMaxAttempts`.
pub const RDP_AUTO_RECONNECT_ATTEMPTS_MAX: u32 = 20;

/// Fewest attempts of an RDP auto-reconnect accepted, as the C# setting's range.
pub const RDP_AUTO_RECONNECT_ATTEMPTS_MIN: u32 = 1;

/// Seconds an RDP connection may take by default, as the C# watchdog's 45 000 ms.
pub const RDP_CONNECT_TIMEOUT_DEFAULT: u32 = 45;
/// Fewest seconds accepted besides 0, as the C# range's 5 000 ms.
pub const RDP_CONNECT_TIMEOUT_MIN: u32 = 5;
/// Most seconds accepted, as the C# range's 600 000 ms.
pub const RDP_CONNECT_TIMEOUT_MAX: u32 = 600;

/// Whether `seconds` is an RDP connection timeout the settings accept: 0 for none, or within
/// the C# range.
#[must_use]
pub fn rdp_connect_timeout_accepted(seconds: u32) -> bool {
    seconds == 0 || (RDP_CONNECT_TIMEOUT_MIN..=RDP_CONNECT_TIMEOUT_MAX).contains(&seconds)
}

/// Milliseconds a desktop following its tab waits after connecting by default, as the C#
/// `DefaultRdpResizeEnableDelayMs`.
pub const RDP_RESIZE_ENABLE_DELAY_DEFAULT_MS: u32 = 10_000;
/// Fewest milliseconds accepted besides 0, as the C# range's.
pub const RDP_RESIZE_ENABLE_DELAY_MIN_MS: u32 = 1_000;
/// Most milliseconds accepted, as the C# range's.
pub const RDP_RESIZE_ENABLE_DELAY_MAX_MS: u32 = 60_000;

/// Milliseconds between two keep-alives of an RDP connection by default, as the C#
/// `RdpKeepAliveIntervalMs`.
pub const RDP_KEEP_ALIVE_INTERVAL_DEFAULT_MS: u32 = 60_000;
/// Fewest milliseconds between two RDP keep-alives accepted, as the C# range's.
pub const RDP_KEEP_ALIVE_INTERVAL_MIN_MS: u32 = 5_000;
/// Most milliseconds between two RDP keep-alives accepted, as the C# range's.
pub const RDP_KEEP_ALIVE_INTERVAL_MAX_MS: u32 = 300_000;

/// Width of the default resolution by default, as the C# `DefaultResolutionWidth`.
pub const RDP_DEFAULT_WIDTH_DEFAULT: u32 = 1920;
/// Height of the default resolution by default, as the C# `DefaultResolutionHeight`.
pub const RDP_DEFAULT_HEIGHT_DEFAULT: u32 = 1080;
/// Whether the built-in RDP client compresses by default: on since the live XCRUSH test
/// against a Windows server passed (issue #442); a server it cannot read still gets a
/// connection without compression.
pub const BUILTIN_RDP_COMPRESSION_DEFAULT: bool = true;
/// Smallest side of the default resolution accepted, as the C# `MinimumSessionResolution`.
pub const RDP_DEFAULT_RESOLUTION_MIN: u32 = 640;
/// Largest side of the default resolution accepted, as the C# `MaximumSessionResolution`.
pub const RDP_DEFAULT_RESOLUTION_MAX: u32 = 7680;

/// Whether `side` is a side of the default resolution the settings accept.
#[must_use]
pub fn rdp_default_resolution_accepted(side: u32) -> bool {
    (RDP_DEFAULT_RESOLUTION_MIN..=RDP_DEFAULT_RESOLUTION_MAX).contains(&side)
}

/// Whether `ms` is an RDP keep-alive interval the settings accept.
#[must_use]
pub fn rdp_keep_alive_interval_accepted(ms: u32) -> bool {
    (RDP_KEEP_ALIVE_INTERVAL_MIN_MS..=RDP_KEEP_ALIVE_INTERVAL_MAX_MS).contains(&ms)
}

/// Whether `ms` is a wait after connecting the settings and a profile accept: 0 for none, or
/// within the C# range.
#[must_use]
pub fn rdp_resize_enable_delay_accepted(ms: u32) -> bool {
    ms == 0 || (RDP_RESIZE_ENABLE_DELAY_MIN_MS..=RDP_RESIZE_ENABLE_DELAY_MAX_MS).contains(&ms)
}

/// How long a desktop following its tab waits after connecting before asking the server for
/// the tab's later sizes, as the C# `ResolveRdpResizeEnableDelayMs`: the profile's own value
/// when it sets one, else the settings' `global`. A value out of the range, which neither
/// the form nor an import writes and the C# refuses when it loads its profiles, is not
/// taken: the profile's falls back to the settings', the settings' to the default.
#[must_use]
pub fn rdp_resize_enable_delay(profile: Option<u32>, global: u32) -> Duration {
    let global = Some(global)
        .filter(|ms| rdp_resize_enable_delay_accepted(*ms))
        .unwrap_or(RDP_RESIZE_ENABLE_DELAY_DEFAULT_MS);
    let ms = profile
        .filter(|ms| rdp_resize_enable_delay_accepted(*ms))
        .unwrap_or(global);
    Duration::from_millis(u64::from(ms))
}

/// Whether `attempts` is a number of RDP auto-reconnect attempts the settings accept.
#[must_use]
pub fn rdp_auto_reconnect_attempts_accepted(attempts: u32) -> bool {
    (RDP_AUTO_RECONNECT_ATTEMPTS_MIN..=RDP_AUTO_RECONNECT_ATTEMPTS_MAX).contains(&attempts)
}

/// How far, in logical pixels, the pointer must move between two readings (100 ms apart) for
/// the full-screen exit button to count it as moved, by default. The C# compares exact
/// pixels of the computer's own pointer; a window sees the pointer through its events, and
/// the lab saw a still pointer creep a pixel every few seconds. 0 counts any change.
pub const FULLSCREEN_POINTER_TOLERANCE_DEFAULT: u32 = 3;
/// The largest tolerance accepted.
pub const FULLSCREEN_POINTER_TOLERANCE_MAX: u32 = 50;

/// Whether `pixels` is a full-screen pointer tolerance the settings accept.
#[must_use]
pub fn fullscreen_pointer_tolerance_accepted(pixels: u32) -> bool {
    pixels <= FULLSCREEN_POINTER_TOLERANCE_MAX
}

/// The open sessions threshold by default, as the C# `DefaultMaxEmbeddedSessions`.
pub const MAX_SESSIONS_DEFAULT: u32 = 10;
/// The lowest threshold, as the C# setting's range.
pub const MAX_SESSIONS_MIN: u32 = 1;
/// The highest threshold, as the C# setting's range.
pub const MAX_SESSIONS_MAX: u32 = 20;

/// Whether `max` is an open sessions threshold the settings accept, within the C# range:
/// a 0 of a file written when 0 meant "no limit" is not, and loads as the default.
#[must_use]
pub fn max_sessions_accepted(max: u32) -> bool {
    (MAX_SESSIONS_MIN..=MAX_SESSIONS_MAX).contains(&max)
}

/// `value` read from the file when `accepted`; `default` when absent or out of the range,
/// as the C# load warns and keeps the default.
fn within(value: Option<u32>, accepted: fn(u32) -> bool, default: u32) -> u32 {
    value.filter(|value| accepted(*value)).unwrap_or(default)
}

/// Whether `attempts` is a number of SSH auto-reconnect attempts the settings accept.
#[must_use]
pub fn ssh_auto_reconnect_attempts_accepted(attempts: u32) -> bool {
    (SSH_AUTO_RECONNECT_ATTEMPTS_MIN..=SSH_AUTO_RECONNECT_ATTEMPTS_MAX).contains(&attempts)
}

/// Seconds between two anti-idle keys by default, as the C# `AntiIdleIntervalSeconds`.
pub const ANTI_IDLE_INTERVAL_DEFAULT: u32 = 60;

/// Shortest anti-idle interval accepted, in seconds, as the C# setting's range.
pub const ANTI_IDLE_INTERVAL_MIN: u32 = 10;

/// Longest anti-idle interval accepted, in seconds, as the C# setting's range.
pub const ANTI_IDLE_INTERVAL_MAX: u32 = 3600;

/// Whether `seconds` is an anti-idle interval the settings accept: 0, which turns it off, or
/// one within the C# range.
#[must_use]
pub fn anti_idle_interval_accepted(seconds: u32) -> bool {
    seconds == 0 || (ANTI_IDLE_INTERVAL_MIN..=ANTI_IDLE_INTERVAL_MAX).contains(&seconds)
}

/// The port "Share folder" listens on by default, as the C# `EphemeralHttpPort`.
pub const FILE_SHARE_PORT_DEFAULT: u32 = 8080;

/// The highest port "Share folder" accepts, as the C# setting's range.
pub const FILE_SHARE_PORT_MAX: u32 = 65_535;

/// Minutes "Share folder" lasts by default.
pub const FILE_SHARE_MINUTES_DEFAULT: u32 = 30;

/// The shortest life of a share, in minutes.
pub const FILE_SHARE_MINUTES_MIN: u32 = 1;

/// The longest life of a share, in minutes: a day.
pub const FILE_SHARE_MINUTES_MAX: u32 = 1440;

/// Whether `port` is a port "Share folder" accepts; 0 asks the system for a free one.
#[must_use]
pub fn file_share_port_accepted(port: u32) -> bool {
    port <= FILE_SHARE_PORT_MAX
}

/// Whether `minutes` is a life of a share the settings accept.
#[must_use]
pub fn file_share_minutes_accepted(minutes: u32) -> bool {
    (FILE_SHARE_MINUTES_MIN..=FILE_SHARE_MINUTES_MAX).contains(&minutes)
}

/// Seconds between two SSH keep-alives by default, as the C#
/// `DefaultSshKeepAliveIntervalSeconds`.
pub const SSH_KEEP_ALIVE_INTERVAL_DEFAULT: u32 = 30;

/// Shortest SSH keep-alive interval accepted, in seconds, as the C# setting's range.
pub const SSH_KEEP_ALIVE_INTERVAL_MIN: u32 = 5;

/// Longest SSH keep-alive interval accepted, in seconds, as the C# setting's range.
pub const SSH_KEEP_ALIVE_INTERVAL_MAX: u32 = 600;

/// Whether `seconds` is an SSH keep-alive interval the settings accept.
#[must_use]
pub fn ssh_keep_alive_interval_accepted(seconds: u32) -> bool {
    (SSH_KEEP_ALIVE_INTERVAL_MIN..=SSH_KEEP_ALIVE_INTERVAL_MAX).contains(&seconds)
}

/// Seconds of no input before a TMOUT reset by default, as the C#
/// `DefaultSshTmoutResetIntervalSeconds`.
pub const SSH_TMOUT_RESET_INTERVAL_DEFAULT: u32 = 240;

/// Longest TMOUT reset interval accepted, in seconds, as the C# setting's range.
pub const SSH_TMOUT_RESET_INTERVAL_MAX: u32 = 3600;

/// Whether `seconds` is a TMOUT reset interval the settings accept: 0, which turns it off,
/// up to [`SSH_TMOUT_RESET_INTERVAL_MAX`].
#[must_use]
pub fn ssh_tmout_reset_interval_accepted(seconds: u32) -> bool {
    seconds <= SSH_TMOUT_RESET_INTERVAL_MAX
}

/// The idle auto-lock threshold that turns it off, and its default, as the C#.
pub const AUTO_LOCK_IDLE_MINUTES_OFF: u32 = 0;

/// Idle auto-lock threshold unless chosen: off.
pub const AUTO_LOCK_IDLE_MINUTES_DEFAULT: u32 = AUTO_LOCK_IDLE_MINUTES_OFF;

/// Longest idle auto-lock threshold accepted, in minutes, as the C# setting's range: a day.
pub const AUTO_LOCK_IDLE_MINUTES_MAX: u32 = 1440;

/// Whether `minutes` is an idle auto-lock threshold the settings accept: off, up to
/// [`AUTO_LOCK_IDLE_MINUTES_MAX`].
#[must_use]
pub fn auto_lock_idle_minutes_accepted(minutes: u32) -> bool {
    minutes <= AUTO_LOCK_IDLE_MINUTES_MAX
}

/// Largest terminal font size accepted, as the C# setting's range.
pub const TERMINAL_FONT_SIZE_MAX: u16 = 72;

/// Whether `size` is a terminal font size the settings accept.
#[must_use]
pub fn terminal_font_size_accepted(size: u16) -> bool {
    (TERMINAL_FONT_SIZE_MIN..=TERMINAL_FONT_SIZE_MAX).contains(&size)
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            color_scheme: ColorScheme::default(),
            broadcast_scope: BroadcastScope::default(),
            session_logging: false,
            session_log_directory: DEFAULT_SESSION_LOG_DIRECTORY.to_owned(),
            session_log_retention_days: SESSION_LOG_RETENTION_DAYS_DEFAULT,
            terminal_font_size: TERMINAL_FONT_SIZE_DEFAULT,
            terminal_font_family: TERMINAL_FONT_FAMILY_DEFAULT.to_owned(),
            // Deliberately not the C# `DefaultLocale` "en": a new installation follows the
            // desktop's language until one is chosen.
            language: None,
            theme: AppTheme::default(),
            accent: Accent::default(),
            vault_unlock: Lockout::default(),
            vault_last_master_unlock: None,
            auto_lock_idle_minutes: AUTO_LOCK_IDLE_MINUTES_DEFAULT,
            disconnect_on_lock: false,
            pin: None,
            pin_unlock: Lockout::default(),
            credential_provider: ProviderSettings::default(),
            ssh_auto_reconnect: false,
            ssh_auto_reconnect_attempts: SSH_AUTO_RECONNECT_ATTEMPTS_DEFAULT,
            ssh_auto_reconnect_first_delay: SSH_AUTO_RECONNECT_FIRST_DELAY_DEFAULT,
            ssh_auto_reconnect_second_delay: SSH_AUTO_RECONNECT_SECOND_DELAY_DEFAULT,
            ssh_auto_reconnect_subsequent_delay: SSH_AUTO_RECONNECT_SUBSEQUENT_DELAY_DEFAULT,
            rdp_confirm_disconnect: true,
            rdp_redirection_indicators_expanded: false,
            rdp_auto_reconnect_attempts: RDP_AUTO_RECONNECT_ATTEMPTS_MAX,
            rdp_connect_timeout: RDP_CONNECT_TIMEOUT_DEFAULT,
            rdp_resize_enable_delay_ms: RDP_RESIZE_ENABLE_DELAY_DEFAULT_MS,
            rdp_keep_alive_interval_ms: RDP_KEEP_ALIVE_INTERVAL_DEFAULT_MS,
            rdp_default_width: RDP_DEFAULT_WIDTH_DEFAULT,
            rdp_default_height: RDP_DEFAULT_HEIGHT_DEFAULT,
            require_credential_guard: false,
            builtin_rdp_compression: BUILTIN_RDP_COMPRESSION_DEFAULT,
            rdp_resolution_presets: RESOLUTION_PRESETS.to_vec(),
            anti_idle_interval: ANTI_IDLE_INTERVAL_DEFAULT,
            ssh_keep_alive_interval: SSH_KEEP_ALIVE_INTERVAL_DEFAULT,
            ssh_tmout_reset_interval: SSH_TMOUT_RESET_INTERVAL_DEFAULT,
            rdp_defaults: RdpDefaults::default(),
            rdp_default_mode: RdpMode::default(),
            external_editor: String::new(),
            external_tools: Vec::new(),
            mobaxterm_variables: default_mobaxterm_variables(),
            putty_path: String::new(),
            citrix_self_service_path: String::new(),
            citrix_cache_directory: String::new(),
            citrix_cache_store_prefix: String::new(),
            citrix_ignored: Vec::new(),
            ssh_default_mode: SshMode::default(),
            x11_server_path: String::new(),
            x11_auto_start: true,
            ssh_agent_preference: AgentPreference::default(),
            sync_known_hosts_at_startup: false,
            powershell_execution_policy: ExecutionPolicy::default(),
            ctrl_v_paste: CtrlVPaste::default(),
            ctrl_k_terminal: CtrlKTerminal::default(),
            terminal_minimum_contrast: TerminalMinimumContrast::default(),
            terminal_highlights: false,
            terminal_highlight_rules: default_highlight_rules(),
            terminal_scrollback_lines: TERMINAL_SCROLLBACK_LINES_DEFAULT,
            terminal_osc52_write: false,
            terminal_copy_on_select: true,
            tunnel_reconnect_attempts: TUNNEL_RECONNECT_ATTEMPTS_DEFAULT,
            ssh_health_interval: SSH_HEALTH_INTERVAL_DEFAULT,
            collapse_tunnels_panel: true,
            prevent_sleep: true,
            max_sessions: MAX_SESSIONS_DEFAULT,
            fullscreen_pointer_tolerance: FULLSCREEN_POINTER_TOLERANCE_DEFAULT,
            diagnostics_log: true,
            reachability: Reachability::default(),
            sftp_browser: SftpBrowser::default(),
            show_gateway_badge: true,
            show_properties_panel: false,
            group_tabs_by_folder: false,
            compact_session_tree: false,
            activate_open_session_on_tree_click: false,
            session_tab_groups_on_own_row: false,
            folder_order: Vec::new(),
            session_tab_group_naming: TabGroupNaming::default(),
            updates: Updates::default(),
            update_check: UpdateCheck::default(),
            windows_hello: WindowsHello::default(),
            last_used_gateway: None,
            tools: ToolsSettings::default(),
            disabled_tool_packs: crate::tool_packs::default_disabled(),
            legacy_migration: LegacyMigration::default(),
            onboarding_completed: false,
            shared_sources: Vec::new(),
            shared_post_connect_approvals: BTreeMap::new(),
            file_share_port: FILE_SHARE_PORT_DEFAULT,
            file_share_minutes: FILE_SHARE_MINUTES_DEFAULT,
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct SettingsFile {
    version: u32,
    #[serde(default)]
    terminal: TerminalSection,
    #[serde(default)]
    session_log: SessionLogSection,
    #[serde(default)]
    general: GeneralSection,
    #[serde(default)]
    vault_unlock: VaultUnlockSection,
    #[serde(default)]
    vault: VaultSection,
    #[serde(default)]
    pin: PinSection,
    #[serde(default)]
    credential_provider: ProviderSection,
    #[serde(default)]
    ssh: SshSection,
    #[serde(default)]
    rdp: RdpDefaults,
    #[serde(default)]
    rdp_session: RdpSessionSection,
    #[serde(default)]
    files: FilesSection,
    #[serde(default)]
    external_tools: ExternalToolsSection,
    #[serde(default)]
    mobaxterm: MobaxtermSection,
    #[serde(default)]
    reachability: ReachabilitySection,
    #[serde(default)]
    updates: UpdatesSection,
    #[serde(default)]
    update_check: UpdateCheckSection,
    #[serde(default)]
    windows_hello: WindowsHelloSection,
    #[serde(default)]
    profile_form: ProfileFormSection,
    #[serde(default)]
    tools: ToolsSection,
    #[serde(default)]
    tool_packs: ToolPacksSection,
    #[serde(default)]
    legacy_migration: LegacyMigrationSection,
    #[serde(default)]
    onboarding: OnboardingSection,
    #[serde(default)]
    session_tree: SessionTreeSection,
    #[serde(default)]
    shared_sessions: SharedSessionsSection,
    #[serde(default)]
    shared_approvals: SharedApprovalsSection,
    #[serde(default)]
    file_share: FileShareSection,
    #[serde(default)]
    citrix: CitrixSection,
}

/// The Citrix Workspace settings; blank is the default of each. A value that fails its check
/// is read as blank, so a file edited by hand or carried from elsewhere cannot make the
/// import read an unexpected folder or the launch run an unexpected program.
#[derive(Serialize, Deserialize, Default)]
struct CitrixSection {
    #[serde(default)]
    self_service_path: String,
    #[serde(default)]
    cache_directory: String,
    #[serde(default)]
    cache_store_prefix: String,
}

impl CitrixSection {
    /// The section `settings` write.
    fn of(settings: &Settings) -> Self {
        Self {
            self_service_path: settings.citrix_self_service_path.clone(),
            cache_directory: settings.citrix_cache_directory.clone(),
            cache_store_prefix: settings.citrix_cache_store_prefix.clone(),
        }
    }
}

impl CitrixSection {
    /// The settings of the section that are not blank and fail their check.
    fn ignored(&self) -> Vec<crate::import::citrix_cache::CitrixSetting> {
        use crate::import::citrix_cache::{
            CitrixSetting, cache_directory_valid, normalize_store_prefix, self_service_path_valid,
        };
        let mut ignored = Vec::new();
        let blank = |text: &str| text.trim().is_empty();
        if !blank(&self.self_service_path) && !self_service_path_valid(&self.self_service_path) {
            ignored.push(CitrixSetting::SelfServicePath);
        }
        if !blank(&self.cache_directory) && !cache_directory_valid(&self.cache_directory) {
            ignored.push(CitrixSetting::CacheDirectory);
        }
        if !blank(&self.cache_store_prefix)
            && normalize_store_prefix(&self.cache_store_prefix).is_none()
        {
            ignored.push(CitrixSetting::StorePrefix);
        }
        ignored
    }
}

/// `text` trimmed when `accepted` takes it, else empty.
fn checked_text(text: &str, accepted: fn(&str) -> bool) -> String {
    let trimmed = text.trim();
    if accepted(trimmed) {
        trimmed.to_owned()
    } else {
        String::new()
    }
}

/// The post-connect steps of shared sessions the user approved. This computer's own: never
/// exported.
#[derive(Serialize, Deserialize, Default)]
struct SharedApprovalsSection {
    #[serde(default)]
    post_connect: BTreeMap<String, SharedApproval>,
}

/// The "Share folder" settings; absent values are the defaults.
#[derive(Serialize, Deserialize, Default)]
struct FileShareSection {
    #[serde(default)]
    port: Option<u32>,
    #[serde(default)]
    minutes: Option<u32>,
}

impl FilesSection {
    /// The section `settings` write.
    fn of(settings: &Settings) -> Self {
        Self {
            external_editor: settings.external_editor.clone(),
            browser_enabled: Some(settings.sftp_browser.enabled),
            auto_open_on_ssh: Some(settings.sftp_browser.auto_open_on_ssh),
            follow_ssh_directory: Some(settings.sftp_browser.follow_ssh_directory),
            dock_local_browser: Some(settings.sftp_browser.dock_local_browser),
            follow_local_directory: Some(settings.sftp_browser.follow_local_directory),
            sftp_companion_width_percent: Some(u32::from(settings.sftp_browser.companion_width())),
        }
    }
}

impl FileShareSection {
    /// The section `settings` write.
    fn of(settings: &Settings) -> Self {
        Self {
            port: Some(settings.file_share_port),
            minutes: Some(settings.file_share_minutes),
        }
    }
}

/// The shared session files, carried by an export.
#[derive(Serialize, Deserialize, Default)]
struct SharedSessionsSection {
    #[serde(default)]
    sources: Vec<SharedSource>,
}

/// The C# default `MobaXtermUserVariables` name and value (`AppSettings.cs:418`).
const MOBAXTERM_DEFAULT_VARIABLE: (&str, &str) = ("DAS", "%USERNAME%");

/// The `MobaXterm` variables of a new installation, and of a file written before the setting
/// existed, as the C# initializer.
#[must_use]
pub fn default_mobaxterm_variables() -> BTreeMap<String, String> {
    BTreeMap::from([(
        MOBAXTERM_DEFAULT_VARIABLE.0.to_owned(),
        MOBAXTERM_DEFAULT_VARIABLE.1.to_owned(),
    )])
}

/// The `MobaXterm` variables, carried by an export as the C# exports `MobaXtermUserVariables`.
/// A section present with no variable is the user's choice of none; an absent one is a file
/// written before the setting, which takes the default.
#[derive(Serialize, Deserialize)]
struct MobaxtermSection {
    #[serde(default = "default_mobaxterm_variables")]
    variables: BTreeMap<String, String>,
}

impl Default for MobaxtermSection {
    fn default() -> Self {
        Self {
            variables: default_mobaxterm_variables(),
        }
    }
}

/// The external tools, carried by an export as the C# exports its `ExternalTools`.
#[derive(Serialize, Deserialize, Default)]
struct ExternalToolsSection {
    #[serde(default)]
    tools: Vec<ExternalTool>,
}

/// This computer's own: never exported, as the C# `SettingsTransfer` never exports
/// `FolderOrder`. Not part of any released file, so nothing reads the order from `[general]`.
#[derive(Serialize, Deserialize, Default)]
struct SessionTreeSection {
    /// Absent is no order of its own: all alphabetical.
    #[serde(default)]
    folder_order: Vec<String>,
}

/// This computer's own: never exported.
#[derive(Serialize, Deserialize, Default)]
struct OnboardingSection {
    /// Absent, from a file written before it, is the C# default: the tour not seen.
    #[serde(default)]
    completed: bool,
}

/// This computer's own: never exported.
#[derive(Serialize, Deserialize, Default)]
struct LegacyMigrationSection {
    #[serde(default)]
    declined_offer_version: u32,
    #[serde(default)]
    declined_source_fingerprint: Option<String>,
}

impl LegacyMigrationSection {
    fn of(declined: &LegacyMigration) -> Self {
        Self {
            declined_offer_version: declined.declined_offer_version,
            declined_source_fingerprint: declined.declined_source_fingerprint.clone(),
        }
    }

    fn settings(self) -> LegacyMigration {
        LegacyMigration {
            declined_offer_version: self.declined_offer_version,
            declined_source_fingerprint: self
                .declined_source_fingerprint
                .filter(|fingerprint| !fingerprint.trim().is_empty()),
        }
    }
}

/// This computer's own: never exported.
#[derive(Serialize, Deserialize, Default)]
struct ToolsSection {
    #[serde(default)]
    favorites: Vec<String>,
    #[serde(default)]
    show_tools_panel: bool,
    #[serde(default)]
    collapsed_categories: Vec<String>,
}

impl ToolsSection {
    fn of(tools: &ToolsSettings) -> Self {
        Self {
            favorites: tools.favorites.clone(),
            show_tools_panel: tools.show_tools_panel,
            collapsed_categories: tools.collapsed_categories.clone(),
        }
    }

    /// The settings it holds, blank names left out.
    fn settings(self) -> ToolsSettings {
        let named = |names: Vec<String>| -> Vec<String> {
            names
                .into_iter()
                .map(|name| name.trim().to_owned())
                .filter(|name| !name.is_empty())
                .collect()
        };
        ToolsSettings {
            favorites: named(self.favorites),
            show_tools_panel: self.show_tools_panel,
            collapsed_categories: named(self.collapsed_categories),
        }
    }
}

/// The tool packs switched off. This computer's own: never exported.
#[derive(Serialize, Deserialize, Default)]
struct ToolPacksSection {
    /// Absent in a file written before packs existed: every pack is then on, as the C# keeps
    /// the tools of an install that predates them.
    #[serde(default)]
    disabled: Option<Vec<String>>,
}

impl ToolPacksSection {
    /// The section holding `disabled`.
    fn of(disabled: &[String]) -> Self {
        Self {
            disabled: Some(disabled.to_vec()),
        }
    }
}

/// This computer's own: never exported.
#[derive(Serialize, Deserialize, Default)]
struct ProfileFormSection {
    /// The identifier of the gateway; absent when the last profile saved had none.
    #[serde(default)]
    last_used_gateway: Option<String>,
}

impl ProfileFormSection {
    fn of(last_used_gateway: Option<&ProfileId>) -> Self {
        Self {
            last_used_gateway: last_used_gateway.map(|id| id.as_str().to_owned()),
        }
    }
}

/// Absent values are the C# defaults.
#[derive(Serialize, Deserialize, Default)]
struct WindowsHelloSection {
    #[serde(default)]
    require_on_connect: Option<bool>,
    #[serde(default)]
    grace_minutes: Option<u32>,
    #[serde(default)]
    vault_max_days: Option<u32>,
}

/// Absent values are the C# defaults.
#[derive(Serialize, Deserialize, Default)]
struct UpdatesSection {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    interval_hours: Option<u32>,
}

/// This computer's own: never exported.
#[derive(Serialize, Deserialize, Default)]
struct UpdateCheckSection {
    /// Seconds since 1970, UTC.
    #[serde(default)]
    last_check: Option<u64>,
    #[serde(default)]
    skipped: Option<String>,
}

/// Absent values are the C# defaults.
#[derive(Serialize, Deserialize, Default)]
struct ReachabilitySection {
    #[serde(default)]
    enabled: Option<bool>,
    /// Seconds.
    #[serde(default)]
    interval: Option<u32>,
    /// Milliseconds.
    #[serde(default)]
    timeout: Option<u32>,
    #[serde(default)]
    probes: Option<u32>,
}

#[derive(Serialize, Deserialize, Default)]
struct RdpSessionSection {
    #[serde(default)]
    auto_reconnect_attempts: Option<u32>,
    /// Seconds, 0 for no limit.
    #[serde(default)]
    connect_timeout: Option<u32>,
    /// Milliseconds, 0 for no wait.
    #[serde(default)]
    resize_enable_delay_ms: Option<u32>,
    /// Milliseconds.
    #[serde(default)]
    keep_alive_interval_ms: Option<u32>,
    /// Pixels; absent is the C# default.
    #[serde(default)]
    default_width: Option<u32>,
    /// Pixels; absent is the C# default.
    #[serde(default)]
    default_height: Option<u32>,
    /// One `WIDTHxHEIGHT` per preset.
    #[serde(default)]
    resolution_presets: Option<Vec<String>>,
    /// The C# name of the default RDP mode; absent is the C# default, `Embedded`.
    #[serde(default)]
    default_mode: Option<String>,
    /// Absent is the C# default, off.
    #[serde(default)]
    require_credential_guard: Option<bool>,
    /// Absent is off: a settings file written before it existed does not compress.
    #[serde(default)]
    builtin_compression: Option<bool>,
    /// Absent is the C# default: on.
    #[serde(default)]
    confirm_disconnect: Option<bool>,
    /// Absent is the C# default: off.
    #[serde(default)]
    indicators_always_expanded: Option<bool>,
}

impl RdpSessionSection {
    /// The RDP session settings of `settings`, as their file holds them.
    fn of(settings: &Settings) -> Self {
        Self {
            auto_reconnect_attempts: Some(settings.rdp_auto_reconnect_attempts),
            connect_timeout: Some(settings.rdp_connect_timeout),
            resize_enable_delay_ms: Some(settings.rdp_resize_enable_delay_ms),
            keep_alive_interval_ms: Some(settings.rdp_keep_alive_interval_ms),
            default_width: Some(settings.rdp_default_width),
            default_height: Some(settings.rdp_default_height),
            resolution_presets: Some(
                settings
                    .rdp_resolution_presets
                    .iter()
                    .copied()
                    .map(resolution_text)
                    .collect(),
            ),
            default_mode: Some(settings.rdp_default_mode.name().to_owned()),
            require_credential_guard: Some(settings.require_credential_guard),
            builtin_compression: Some(settings.builtin_rdp_compression),
            confirm_disconnect: Some(settings.rdp_confirm_disconnect),
            indicators_always_expanded: Some(settings.rdp_redirection_indicators_expanded),
        }
    }
}

/// Absent flags are the C# defaults.
#[derive(Serialize, Deserialize, Default)]
struct FilesSection {
    #[serde(default)]
    external_editor: String,
    #[serde(default)]
    browser_enabled: Option<bool>,
    #[serde(default)]
    auto_open_on_ssh: Option<bool>,
    #[serde(default)]
    follow_ssh_directory: Option<bool>,
    #[serde(default)]
    dock_local_browser: Option<bool>,
    #[serde(default)]
    follow_local_directory: Option<bool>,
    /// Absent from a file written before the setting existed: the default.
    #[serde(default)]
    sftp_companion_width_percent: Option<u32>,
}

impl FilesSection {
    /// The SFTP browser's settings the section holds, each absent one its default.
    fn sftp_browser(&self) -> SftpBrowser {
        let defaults = SftpBrowser::default();
        SftpBrowser {
            enabled: self.browser_enabled.unwrap_or(defaults.enabled),
            auto_open_on_ssh: self.auto_open_on_ssh.unwrap_or(defaults.auto_open_on_ssh),
            follow_ssh_directory: self
                .follow_ssh_directory
                .unwrap_or(defaults.follow_ssh_directory),
            dock_local_browser: self
                .dock_local_browser
                .unwrap_or(defaults.dock_local_browser),
            follow_local_directory: self
                .follow_local_directory
                .unwrap_or(defaults.follow_local_directory),
            // Held within the range rather than reset to the default as the file's other
            // numbers are: the C# clamps the stored value when it reads it. Read as a wider
            // number so a hand-edited 300 cannot fail the whole file.
            companion_width_percent: self.sftp_companion_width_percent.map_or(
                defaults.companion_width_percent,
                |percent| {
                    u8::try_from(percent.clamp(
                        u32::from(SFTP_COMPANION_WIDTH_MIN),
                        u32::from(SFTP_COMPANION_WIDTH_MAX),
                    ))
                    .unwrap_or(SFTP_COMPANION_WIDTH_MAX)
                },
            ),
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct SshSection {
    #[serde(default)]
    auto_reconnect: bool,
    #[serde(default)]
    auto_reconnect_attempts: Option<u32>,
    /// Seconds; absent is the C# default.
    #[serde(default)]
    auto_reconnect_first_delay: Option<u32>,
    #[serde(default)]
    auto_reconnect_second_delay: Option<u32>,
    #[serde(default)]
    auto_reconnect_subsequent_delay: Option<u32>,
    /// Kept beside the SSH settings, where the C# Settings page shows it.
    #[serde(default)]
    anti_idle_interval: Option<u32>,
    #[serde(default)]
    keep_alive_interval: Option<u32>,
    #[serde(default)]
    tmout_reset_interval: Option<u32>,
    /// The C# name of the agent preference.
    #[serde(default)]
    agent_preference: Option<String>,
    #[serde(default)]
    putty_path: String,
    /// The C# name of the default SSH mode; absent is the C# default, `Embedded`.
    #[serde(default)]
    default_mode: Option<String>,
    #[serde(default)]
    x11_server_path: String,
    /// Absent is the C# default: on.
    #[serde(default)]
    x11_auto_start: Option<bool>,
    /// Absent is the C# default, off.
    #[serde(default)]
    sync_known_hosts_at_startup: Option<bool>,
    /// Absent is the C# default; the saved file leaves it out at that default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tunnel_reconnect_attempts: Option<u32>,
    /// Absent is the C# default; the saved file leaves it out at that default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    health_interval: Option<u32>,
}

impl SshSection {
    /// The SSH section `settings` write.
    fn of(settings: &Settings) -> Self {
        Self {
            auto_reconnect: settings.ssh_auto_reconnect,
            auto_reconnect_attempts: Some(settings.ssh_auto_reconnect_attempts),
            auto_reconnect_first_delay: Some(settings.ssh_auto_reconnect_first_delay),
            auto_reconnect_second_delay: Some(settings.ssh_auto_reconnect_second_delay),
            auto_reconnect_subsequent_delay: Some(settings.ssh_auto_reconnect_subsequent_delay),
            anti_idle_interval: Some(settings.anti_idle_interval),
            keep_alive_interval: Some(settings.ssh_keep_alive_interval),
            tmout_reset_interval: Some(settings.ssh_tmout_reset_interval),
            agent_preference: Some(settings.ssh_agent_preference.name().to_owned()),
            putty_path: settings.putty_path.clone(),
            default_mode: Some(settings.ssh_default_mode.name().to_owned()),
            x11_server_path: settings.x11_server_path.clone(),
            x11_auto_start: Some(settings.x11_auto_start),
            sync_known_hosts_at_startup: Some(settings.sync_known_hosts_at_startup),
            tunnel_reconnect_attempts: Some(settings.tunnel_reconnect_attempts),
            health_interval: Some(settings.ssh_health_interval),
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct ProviderSection {
    #[serde(default)]
    enabled: bool,
    /// The C# name of the kind.
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    command: String,
    #[serde(default)]
    username_command: String,
    #[serde(default)]
    database: String,
    #[serde(default)]
    key_file: String,
    #[serde(default)]
    first_line_only: bool,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

impl ProviderSection {
    fn settings(self) -> ProviderSettings {
        let defaults = ProviderSettings::default();
        ProviderSettings {
            enabled: self.enabled,
            kind: self
                .kind
                .as_deref()
                .map(ProviderKind::named)
                .unwrap_or_default(),
            command: self.command,
            username_command: self.username_command,
            database: self.database,
            key_file: self.key_file,
            first_line_only: self.first_line_only,
            // Out of the range, as the C# load keeps the default.
            timeout: self
                .timeout_ms
                .map(Duration::from_millis)
                .filter(|timeout| (MIN_TIMEOUT..=MAX_TIMEOUT).contains(timeout))
                .unwrap_or(defaults.timeout),
        }
    }

    fn of(settings: &ProviderSettings) -> Self {
        Self {
            enabled: settings.enabled,
            kind: Some(settings.kind.name().to_owned()),
            command: settings.command.clone(),
            username_command: settings.username_command.clone(),
            database: settings.database.clone(),
            key_file: settings.key_file.clone(),
            first_line_only: settings.first_line_only,
            timeout_ms: Some(u64::try_from(settings.timeout.as_millis()).unwrap_or(u64::MAX)),
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct PinSection {
    /// Base64; with the hash, a PIN is set.
    #[serde(default)]
    salt: Option<String>,
    /// Base64 of the Argon2id hash.
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    failures: u32,
    /// Seconds since 1970, UTC.
    #[serde(default)]
    locked_until: Option<u64>,
}

#[derive(Serialize, Deserialize, Default)]
struct VaultUnlockSection {
    #[serde(default)]
    failures: u32,
    /// Seconds since 1970, UTC.
    #[serde(default)]
    locked_until: Option<u64>,
    /// Seconds since 1970, UTC.
    #[serde(default)]
    last_master_unlock: Option<u64>,
}

/// The workspace lock's preferences; apart from the tries above, which stay on this
/// computer. Absent values are the C# defaults.
#[derive(Serialize, Deserialize, Default)]
struct VaultSection {
    #[serde(default)]
    auto_lock_idle_minutes: Option<u32>,
    #[serde(default)]
    disconnect_on_lock: Option<bool>,
}

#[derive(Serialize, Deserialize, Default)]
struct GeneralSection {
    /// Written only once chosen, as TOML leaves an absent value out: until then the
    /// desktop's language is followed.
    #[serde(default)]
    language: Option<String>,
    /// The window's theme by its C# name; absent is the default, Magellan (the C# one
    /// is Drakul: an intentional divergence).
    #[serde(default)]
    theme: Option<String>,
    /// The window's accent by its C# name; absent is the theme's own.
    #[serde(default)]
    accent: Option<String>,
    /// Absent is the C# default: collapsed.
    #[serde(default)]
    collapse_tunnels_panel: Option<bool>,
    /// Absent is the C# default: on.
    #[serde(default)]
    prevent_sleep: Option<bool>,
    /// Absent is no limit.
    #[serde(default)]
    max_sessions: Option<u32>,
    /// Absent is the default, 3 pixels.
    #[serde(default)]
    fullscreen_pointer_tolerance: Option<u32>,
    /// Absent is the C# default: written.
    #[serde(default)]
    diagnostics_log: Option<bool>,
    /// Absent, from a file written before it, is the C# default: shown.
    #[serde(default)]
    show_gateway_badge: Option<bool>,
    /// Absent, from a file written before it, is the C# default: hidden.
    #[serde(default)]
    show_properties_panel: Option<bool>,
    /// Absent, from a file written before it, is the C# default: off.
    #[serde(default)]
    group_tabs_by_folder: Option<bool>,
    /// Absent, from a file written before it, is the C# default: off.
    #[serde(default)]
    compact_session_tree: Option<bool>,
    /// Absent, from a file written before it, is the C# default: off.
    #[serde(default)]
    activate_open_session_on_tree_click: Option<bool>,
    /// Absent, from a file written before it, is the C# default: off.
    #[serde(default)]
    session_tab_groups_on_own_row: Option<bool>,
    /// Absent, from a file written before it, is the C# default: the folder name.
    #[serde(default)]
    session_tab_group_naming: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct SessionLogSection {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    directory: Option<String>,
    /// Absent, from a file written before it, is the C# default: every transcript kept.
    #[serde(default)]
    retention_days: Option<u32>,
}

#[derive(Serialize, Deserialize, Default)]
struct TerminalSection {
    #[serde(default)]
    color_scheme: Option<String>,
    #[serde(default)]
    broadcast_scope: Option<String>,
    #[serde(default)]
    font_size: Option<u16>,
    /// Absent, from a file written before it, is the default family.
    #[serde(default)]
    font_family: Option<String>,
    /// The C# name of the local `PowerShell` execution policy.
    #[serde(default)]
    powershell_execution_policy: Option<String>,
    /// What Ctrl+V does, by its name.
    #[serde(default)]
    ctrl_v_paste: Option<String>,
    /// What Ctrl+K does, by its name.
    #[serde(default)]
    ctrl_k: Option<String>,
    /// Absent, from a file written before it, is off.
    #[serde(default)]
    minimum_contrast: Option<String>,
    /// Absent, from a file written before it, is off.
    #[serde(default)]
    highlights: Option<bool>,
    /// Absent is the C# default; the saved file leaves it out at that default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scrollback_lines: Option<u32>,
    /// Absent is off; the saved file leaves it out when off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    osc52_write: Option<bool>,
    /// Absent is on; the saved file leaves it out when on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    copy_on_select: Option<bool>,
    /// Absent, from a file written before it, is the built-in rules; present and empty, none.
    /// Last: a list of tables is written after the plain values.
    #[serde(default)]
    highlight_rules: Option<Vec<TerminalHighlightRule>>,
}

impl TerminalSection {
    /// The section `settings` write.
    fn of(settings: &Settings) -> Self {
        Self {
            color_scheme: Some(settings.color_scheme.name().to_owned()),
            broadcast_scope: Some(settings.broadcast_scope.name().to_owned()),
            font_size: Some(settings.terminal_font_size),
            font_family: Some(settings.terminal_font_family.clone()),
            powershell_execution_policy: Some(
                settings.powershell_execution_policy.name().to_owned(),
            ),
            ctrl_v_paste: Some(settings.ctrl_v_paste.name().to_owned()),
            ctrl_k: Some(settings.ctrl_k_terminal.name().to_owned()),
            minimum_contrast: Some(settings.terminal_minimum_contrast.name().to_owned()),
            highlights: Some(settings.terminal_highlights),
            scrollback_lines: Some(settings.terminal_scrollback_lines),
            osc52_write: Some(settings.terminal_osc52_write),
            copy_on_select: Some(settings.terminal_copy_on_select),
            highlight_rules: Some(settings.terminal_highlight_rules.clone()),
        }
    }
}

/// The instant `seconds` after 1970, UTC; `None` past what this system's clock can say,
/// a value no run wrote.
fn from_epoch(seconds: u64) -> Option<SystemTime> {
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
}

/// The end of a lockout saved as `seconds` after 1970, read at `now`. Past what the clock can
/// say, it fails closed: a full lockout from `now`, never none.
fn lockout_until(seconds: u64, now: SystemTime) -> SystemTime {
    from_epoch(seconds).unwrap_or(now + LOCKOUT_DURATION)
}

/// Seconds from 1970, UTC, to `instant`; 0 for an instant before.
fn to_epoch(instant: SystemTime) -> u64 {
    instant
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The settings file of the profile file `profiles_file`: beside it.
#[must_use]
pub fn settings_path(profiles_file: &Path) -> PathBuf {
    profiles_file.with_file_name(SETTINGS_FILE_NAME)
}

impl Settings {
    /// The sizes the Resolution menus offer: the presets chosen, else the built-in ones, as
    /// the C# `ResolutionPresetCatalog`.
    #[must_use]
    pub fn resolution_presets(&self) -> &[(u16, u16)] {
        if self.rdp_resolution_presets.is_empty() {
            &RESOLUTION_PRESETS
        } else {
            &self.rdp_resolution_presets
        }
    }

    /// The default resolution as a size, each side within the accepted range.
    #[must_use]
    pub fn rdp_default_size(&self) -> (u16, u16) {
        let side = |side: u32| {
            u16::try_from(side.clamp(RDP_DEFAULT_RESOLUTION_MIN, RDP_DEFAULT_RESOLUTION_MAX))
                .unwrap_or(u16::MAX)
        };
        (side(self.rdp_default_width), side(self.rdp_default_height))
    }

    /// Whether `presets` can be the Resolution menus' presets: each within the limits.
    #[must_use]
    pub fn resolution_presets_accepted(presets: &[(u16, u16)]) -> bool {
        presets.iter().copied().all(preset_fits)
    }

    /// The RDP settings back to their own values, as the C# "Reset RDP defaults": the options
    /// profiles following the application take, the auto-reconnect attempts, the
    /// resolution presets and the default RDP mode; beyond the C#, the built-in client's
    /// compression. Nothing else changes, and no profile.
    pub fn reset_rdp(&mut self) {
        let defaults = Self::default();
        self.rdp_defaults = defaults.rdp_defaults;
        self.rdp_auto_reconnect_attempts = defaults.rdp_auto_reconnect_attempts;
        self.rdp_connect_timeout = defaults.rdp_connect_timeout;
        self.rdp_resize_enable_delay_ms = defaults.rdp_resize_enable_delay_ms;
        self.rdp_keep_alive_interval_ms = defaults.rdp_keep_alive_interval_ms;
        self.rdp_default_width = defaults.rdp_default_width;
        self.rdp_default_height = defaults.rdp_default_height;
        self.builtin_rdp_compression = defaults.builtin_rdp_compression;
        self.rdp_confirm_disconnect = defaults.rdp_confirm_disconnect;
        self.rdp_redirection_indicators_expanded = defaults.rdp_redirection_indicators_expanded;
        self.rdp_resolution_presets = defaults.rdp_resolution_presets;
        self.rdp_default_mode = defaults.rdp_default_mode;
    }

    /// Every setting back to its default, as the C# "Reset defaults"
    /// (`SettingsViewModel.cs:2376-2464`), but what the C# carries across: the language,
    /// the theme and the accent, which a reader of another language needs to find the way
    /// back; the PIN and the lockouts, which are state, not preferences; the release skipped
    /// and the last look for one; what no C# Settings panel edits (the tree's gateway badge,
    /// the broadcast scope, the gateway a new profile starts on, the Tools area's pins, tab
    /// and folded categories, which the C# resets but its tab, and the welcome tour seen);
    /// the properties panel under the tree, which the C# reset leaves as it is; the compact
    /// tree and the click that shows an open tab, saved on their own path as the gateway
    /// badge is, the folders on their own row and the order of the folders; and the
    /// external tools, the user's own entries, as the C# keeps them. The gateways, the
    /// profiles, the master password, the Windows Hello enrolment, the macros and the
    /// credential provider's unlock secret are kept elsewhere and are not touched.
    pub fn reset_all(&mut self) {
        let kept = Self {
            language: self.language,
            theme: self.theme,
            accent: self.accent,
            vault_unlock: self.vault_unlock,
            vault_last_master_unlock: self.vault_last_master_unlock,
            pin: self.pin.take(),
            pin_unlock: self.pin_unlock,
            broadcast_scope: self.broadcast_scope,
            show_gateway_badge: self.show_gateway_badge,
            show_properties_panel: self.show_properties_panel,
            group_tabs_by_folder: self.group_tabs_by_folder,
            compact_session_tree: self.compact_session_tree,
            activate_open_session_on_tree_click: self.activate_open_session_on_tree_click,
            session_tab_groups_on_own_row: self.session_tab_groups_on_own_row,
            folder_order: std::mem::take(&mut self.folder_order),
            session_tab_group_naming: self.session_tab_group_naming,
            update_check: std::mem::take(&mut self.update_check),
            last_used_gateway: self.last_used_gateway.take(),
            tools: std::mem::take(&mut self.tools),
            // The user's own entries, as the C# carries `ExternalTools` across
            // (`SettingsViewModel.cs:2483-2488`).
            external_tools: std::mem::take(&mut self.external_tools),
            // Kept like the tools, as the C# carries `MobaXtermUserVariables` across
            // (`SettingsViewModel.cs:2499`).
            mobaxterm_variables: std::mem::take(&mut self.mobaxterm_variables),
            legacy_migration: std::mem::take(&mut self.legacy_migration),
            onboarding_completed: self.onboarding_completed,
            shared_sources: std::mem::take(&mut self.shared_sources),
            ..Self::default()
        };
        *self = kept;
    }

    /// Reads the settings at `path`; a missing file with no readable copy holds the defaults.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the file exists and cannot be read, does not parse, or has
    /// a newer format version.
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        Self::load_recovering(path).map(|(settings, _)| settings)
    }

    /// Reads the settings at `path` as [`Self::load`] does, a file that is not readable or is
    /// missing read from its last good copy when there is one, as the C# `ConfigManager` reads
    /// `settings.json`; with whether it was, for the application to say so. The next save
    /// writes the file again.
    ///
    /// # Errors
    ///
    /// As [`Self::load`].
    pub fn load_recovering(path: &Path) -> Result<(Self, bool), StoreError> {
        let (text, recovered) = match crate::last_good_copy::read_document(path) {
            Ok(Document::Read(text)) => (text, false),
            Ok(Document::Recovered(text) | Document::Restored(text)) => (text, true),
            Ok(Document::Missing) => return Ok((Self::default(), false)),
            Err(source) => {
                return Err(StoreError::Io {
                    path: crate::last_good_copy::file_in_error(path, false),
                    source,
                });
            }
        };
        let file: SettingsFile = toml::from_str(&text).map_err(|source| StoreError::Parse {
            path: crate::last_good_copy::file_in_error(path, recovered),
            source,
        })?;
        if file.version > SETTINGS_FILE_VERSION {
            return Err(StoreError::UnsupportedVersion {
                path: crate::last_good_copy::file_in_error(path, recovered),
                found: file.version,
                expected: SETTINGS_FILE_VERSION,
            });
        }
        Ok((Self::from_file(file), recovered))
    }

    /// The settings `file` says; a value out of its range is the default.
    #[expect(clippy::too_many_lines, reason = "one field of the file per setting")]
    fn from_file(file: SettingsFile) -> Self {
        Self {
            color_scheme: file
                .terminal
                .color_scheme
                .as_deref()
                .map(ColorScheme::named)
                .unwrap_or_default(),
            broadcast_scope: file
                .terminal
                .broadcast_scope
                .as_deref()
                .map(BroadcastScope::named)
                .unwrap_or_default(),
            session_logging: file.session_log.enabled,
            session_log_directory: file
                .session_log
                .directory
                .filter(|directory| !directory.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_SESSION_LOG_DIRECTORY.to_owned()),
            // Out of the range, as the C# load warns and keeps the default.
            session_log_retention_days: within(
                file.session_log.retention_days,
                session_log_retention_days_accepted,
                SESSION_LOG_RETENTION_DAYS_DEFAULT,
            ),
            terminal_font_size: match file.terminal.font_size {
                // Never written: what the file's terminals were drawn at, not the new default.
                None => TERMINAL_FONT_SIZE_UNWRITTEN,
                Some(size) if terminal_font_size_accepted(size) => size,
                // Out of the range, as the C# load warns and keeps the default.
                Some(_) => TERMINAL_FONT_SIZE_DEFAULT,
            },
            // Never written: the font the file's terminals were drawn in, not the new default.
            terminal_font_family: match file.terminal.font_family.as_deref() {
                None => TERMINAL_FONT_FAMILY_EMBEDDED.to_owned(),
                Some(family) => terminal_font_family(family),
            },
            vault_unlock: Lockout::restored(
                file.vault_unlock.failures,
                file.vault_unlock
                    .locked_until
                    .map(|seconds| lockout_until(seconds, SystemTime::now())),
                SystemTime::now(),
            ),
            // Past what the clock can say, never typed: the master password is asked.
            vault_last_master_unlock: file.vault_unlock.last_master_unlock.and_then(from_epoch),
            // Out of the range, as the C# load warns and keeps the default.
            auto_lock_idle_minutes: within(
                file.vault.auto_lock_idle_minutes,
                auto_lock_idle_minutes_accepted,
                AUTO_LOCK_IDLE_MINUTES_DEFAULT,
            ),
            disconnect_on_lock: file.vault.disconnect_on_lock.unwrap_or_default(),
            // Half a PIN is still one: it takes nothing, and the application stays closed.
            pin: match (file.pin.salt, file.pin.hash) {
                (None, None) => None,
                (salt, hash) => Some(PinHash::saved(
                    salt.unwrap_or_default(),
                    hash.unwrap_or_default(),
                )),
            },
            pin_unlock: Lockout::restored(
                file.pin.failures,
                file.pin
                    .locked_until
                    .map(|seconds| lockout_until(seconds, SystemTime::now())),
                SystemTime::now(),
            ),
            credential_provider: file.credential_provider.settings(),
            ssh_auto_reconnect: file.ssh.auto_reconnect,
            // Out of the range, as the C# load warns and keeps the default.
            rdp_auto_reconnect_attempts: within(
                file.rdp_session.auto_reconnect_attempts,
                rdp_auto_reconnect_attempts_accepted,
                RDP_AUTO_RECONNECT_ATTEMPTS_MAX,
            ),
            rdp_connect_timeout: within(
                file.rdp_session.connect_timeout,
                rdp_connect_timeout_accepted,
                RDP_CONNECT_TIMEOUT_DEFAULT,
            ),
            rdp_resize_enable_delay_ms: within(
                file.rdp_session.resize_enable_delay_ms,
                rdp_resize_enable_delay_accepted,
                RDP_RESIZE_ENABLE_DELAY_DEFAULT_MS,
            ),
            rdp_default_width: within(
                file.rdp_session.default_width,
                rdp_default_resolution_accepted,
                RDP_DEFAULT_WIDTH_DEFAULT,
            ),
            rdp_default_height: within(
                file.rdp_session.default_height,
                rdp_default_resolution_accepted,
                RDP_DEFAULT_HEIGHT_DEFAULT,
            ),
            rdp_keep_alive_interval_ms: within(
                file.rdp_session.keep_alive_interval_ms,
                rdp_keep_alive_interval_accepted,
                RDP_KEEP_ALIVE_INTERVAL_DEFAULT_MS,
            ),
            require_credential_guard: file
                .rdp_session
                .require_credential_guard
                .unwrap_or_default(),
            builtin_rdp_compression: file
                .rdp_session
                .builtin_compression
                .unwrap_or(BUILTIN_RDP_COMPRESSION_DEFAULT),
            rdp_confirm_disconnect: file.rdp_session.confirm_disconnect.unwrap_or(true),
            rdp_redirection_indicators_expanded: file
                .rdp_session
                .indicators_always_expanded
                .unwrap_or_default(),
            // A line that is not a preset is left out, as the C# menu leaves it out.
            rdp_resolution_presets: file.rdp_session.resolution_presets.map_or_else(
                || RESOLUTION_PRESETS.to_vec(),
                |lines| {
                    lines
                        .iter()
                        .filter_map(|line| resolution_preset(line))
                        .collect()
                },
            ),
            ssh_auto_reconnect_attempts: within(
                file.ssh.auto_reconnect_attempts,
                ssh_auto_reconnect_attempts_accepted,
                SSH_AUTO_RECONNECT_ATTEMPTS_DEFAULT,
            ),
            ssh_auto_reconnect_first_delay: within(
                file.ssh.auto_reconnect_first_delay,
                reconnect_delay_accepted,
                SSH_AUTO_RECONNECT_FIRST_DELAY_DEFAULT,
            ),
            ssh_auto_reconnect_second_delay: within(
                file.ssh.auto_reconnect_second_delay,
                reconnect_delay_accepted,
                SSH_AUTO_RECONNECT_SECOND_DELAY_DEFAULT,
            ),
            ssh_auto_reconnect_subsequent_delay: within(
                file.ssh.auto_reconnect_subsequent_delay,
                reconnect_delay_accepted,
                SSH_AUTO_RECONNECT_SUBSEQUENT_DELAY_DEFAULT,
            ),
            anti_idle_interval: within(
                file.ssh.anti_idle_interval,
                anti_idle_interval_accepted,
                ANTI_IDLE_INTERVAL_DEFAULT,
            ),
            ssh_keep_alive_interval: within(
                file.ssh.keep_alive_interval,
                ssh_keep_alive_interval_accepted,
                SSH_KEEP_ALIVE_INTERVAL_DEFAULT,
            ),
            ssh_tmout_reset_interval: within(
                file.ssh.tmout_reset_interval,
                ssh_tmout_reset_interval_accepted,
                SSH_TMOUT_RESET_INTERVAL_DEFAULT,
            ),
            ssh_agent_preference: file
                .ssh
                .agent_preference
                .as_deref()
                .map(AgentPreference::named)
                .unwrap_or_default(),
            sync_known_hosts_at_startup: file.ssh.sync_known_hosts_at_startup.unwrap_or_default(),
            powershell_execution_policy: file
                .terminal
                .powershell_execution_policy
                .as_deref()
                .map(ExecutionPolicy::named)
                .unwrap_or_default(),
            ctrl_v_paste: file
                .terminal
                .ctrl_v_paste
                .as_deref()
                .map(CtrlVPaste::named)
                .unwrap_or_default(),
            ctrl_k_terminal: file
                .terminal
                .ctrl_k
                .as_deref()
                .map(CtrlKTerminal::named)
                .unwrap_or_default(),
            terminal_minimum_contrast: file
                .terminal
                .minimum_contrast
                .as_deref()
                .map(TerminalMinimumContrast::named)
                .unwrap_or_default(),
            terminal_highlights: file.terminal.highlights.unwrap_or_default(),
            terminal_scrollback_lines: within(
                file.terminal.scrollback_lines,
                terminal_scrollback_lines_accepted,
                TERMINAL_SCROLLBACK_LINES_DEFAULT,
            ),
            terminal_osc52_write: file.terminal.osc52_write.unwrap_or_default(),
            terminal_copy_on_select: file.terminal.copy_on_select.unwrap_or(true),
            tunnel_reconnect_attempts: within(
                file.ssh.tunnel_reconnect_attempts,
                tunnel_reconnect_attempts_accepted,
                TUNNEL_RECONNECT_ATTEMPTS_DEFAULT,
            ),
            ssh_health_interval: within(
                file.ssh.health_interval,
                ssh_health_interval_accepted,
                SSH_HEALTH_INTERVAL_DEFAULT,
            ),
            // Bounded as it is read: a file edited by hand cannot make every frame match
            // more rules than the page lets anyone add.
            terminal_highlight_rules: file.terminal.highlight_rules.map_or_else(
                default_highlight_rules,
                |mut rules| {
                    rules.truncate(MAX_HIGHLIGHT_RULES);
                    rules
                },
            ),
            rdp_defaults: file.rdp,
            rdp_default_mode: file
                .rdp_session
                .default_mode
                .as_deref()
                .map(RdpMode::named)
                .unwrap_or_default(),
            sftp_browser: file.files.sftp_browser(),
            external_editor: file.files.external_editor.trim().to_owned(),
            external_tools: file.external_tools.tools,
            mobaxterm_variables: file.mobaxterm.variables,
            putty_path: file.ssh.putty_path.trim().to_owned(),
            citrix_ignored: file.citrix.ignored(),
            citrix_self_service_path: checked_text(
                &file.citrix.self_service_path,
                crate::import::citrix_cache::self_service_path_valid,
            ),
            citrix_cache_directory: checked_text(
                &file.citrix.cache_directory,
                crate::import::citrix_cache::cache_directory_valid,
            ),
            citrix_cache_store_prefix: crate::import::citrix_cache::normalize_store_prefix(
                &file.citrix.cache_store_prefix,
            )
            .unwrap_or_default(),
            ssh_default_mode: file
                .ssh
                .default_mode
                .as_deref()
                .map(SshMode::named)
                .unwrap_or_default(),
            x11_server_path: file.ssh.x11_server_path.trim().to_owned(),
            x11_auto_start: file.ssh.x11_auto_start.unwrap_or(true),
            collapse_tunnels_panel: file.general.collapse_tunnels_panel.unwrap_or(true),
            prevent_sleep: file.general.prevent_sleep.unwrap_or(true),
            max_sessions: within(
                file.general.max_sessions,
                max_sessions_accepted,
                MAX_SESSIONS_DEFAULT,
            ),
            fullscreen_pointer_tolerance: within(
                file.general.fullscreen_pointer_tolerance,
                fullscreen_pointer_tolerance_accepted,
                FULLSCREEN_POINTER_TOLERANCE_DEFAULT,
            ),
            diagnostics_log: file.general.diagnostics_log.unwrap_or(true),
            show_gateway_badge: file.general.show_gateway_badge.unwrap_or(true),
            show_properties_panel: file.general.show_properties_panel.unwrap_or(false),
            group_tabs_by_folder: file.general.group_tabs_by_folder.unwrap_or(false),
            compact_session_tree: file.general.compact_session_tree.unwrap_or(false),
            activate_open_session_on_tree_click: file
                .general
                .activate_open_session_on_tree_click
                .unwrap_or(false),
            session_tab_groups_on_own_row: file
                .general
                .session_tab_groups_on_own_row
                .unwrap_or(false),
            folder_order: file.session_tree.folder_order,
            session_tab_group_naming: file
                .general
                .session_tab_group_naming
                .as_deref()
                .map(TabGroupNaming::named)
                .unwrap_or_default(),
            updates: Updates {
                enabled: file.updates.enabled.unwrap_or(true),
                interval_hours: within(
                    file.updates.interval_hours,
                    update_interval_accepted,
                    UPDATE_INTERVAL_HOURS_DEFAULT,
                ),
            },
            update_check: UpdateCheck {
                last_check: file.update_check.last_check.and_then(from_epoch),
                skipped: file
                    .update_check
                    .skipped
                    .filter(|tag| !tag.trim().is_empty()),
            },
            windows_hello: WindowsHello {
                require_on_connect: file.windows_hello.require_on_connect.unwrap_or_default(),
                // Out of the range, as the C# load warns and keeps the default.
                grace_minutes: within(
                    file.windows_hello.grace_minutes,
                    windows_hello_grace_minutes_accepted,
                    WINDOWS_HELLO_GRACE_MINUTES_DEFAULT,
                ),
                vault_max_days: within(
                    file.windows_hello.vault_max_days,
                    windows_hello_vault_max_days_accepted,
                    WINDOWS_HELLO_VAULT_MAX_DAYS_NEVER,
                ),
            },
            last_used_gateway: file
                .profile_form
                .last_used_gateway
                .filter(|id| !id.trim().is_empty())
                .map(ProfileId::new),
            tools: file.tools.settings(),
            disabled_tool_packs: crate::tool_packs::read_disabled(
                file.tool_packs.disabled.unwrap_or_default(),
            ),
            legacy_migration: file.legacy_migration.settings(),
            onboarding_completed: file.onboarding.completed,
            shared_sources: file.shared_sessions.sources,
            shared_post_connect_approvals: file.shared_approvals.post_connect,
            file_share_port: within(
                file.file_share.port,
                file_share_port_accepted,
                FILE_SHARE_PORT_DEFAULT,
            ),
            file_share_minutes: within(
                file.file_share.minutes,
                file_share_minutes_accepted,
                FILE_SHARE_MINUTES_DEFAULT,
            ),
            reachability: Reachability {
                enabled: file.reachability.enabled.unwrap_or(true),
                interval: within(
                    file.reachability.interval,
                    reachability_interval_accepted,
                    REACHABILITY_INTERVAL_DEFAULT,
                ),
                timeout: within(
                    file.reachability.timeout,
                    reachability_timeout_accepted,
                    REACHABILITY_TIMEOUT_DEFAULT,
                ),
                probes: within(
                    file.reachability.probes,
                    reachability_probes_accepted,
                    REACHABILITY_PROBES_DEFAULT,
                ),
            },
            // A language not offered is not guessed: the desktop's is followed.
            language: file
                .general
                .language
                .as_deref()
                .and_then(Language::from_code),
            theme: file
                .general
                .theme
                .as_deref()
                .map(AppTheme::named)
                .unwrap_or_default(),
            accent: file
                .general
                .accent
                .as_deref()
                .map(Accent::named)
                .unwrap_or_default(),
        }
    }

    /// The folder transcripts go to: the one chosen when absolute, else under the folder of
    /// `settings_file`.
    #[must_use]
    pub fn session_log_folder(&self, settings_file: &Path) -> PathBuf {
        // Rebuilt from its parts: the default "logs/sessions" takes the platform's separator.
        let chosen: PathBuf = Path::new(self.session_log_directory.trim())
            .components()
            .collect();
        if chosen.is_absolute() {
            return chosen;
        }
        settings_file
            .parent()
            .map_or_else(|| chosen.clone(), |base| base.join(&chosen))
    }

    /// Writes the settings to `path`, through a temporary file, the file it replaces kept
    /// as its last good copy when readable, as the C# `ConfigManager` keeps one. A damaged
    /// file is first copied aside; a copy that fails is logged and the settings are saved
    /// all the same, as the counts of wrong PINs and vault passwords are kept in them.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when serialisation or any file operation fails.
    pub fn save(&self, path: &Path) -> Result<(), StoreError> {
        let text = toml::to_string_pretty(&self.saved_file())?;
        crate::last_good_copy::write_keeping_copy(path, &text, Uncopied::SaveAnyway)
    }

    /// [`Settings::file`] as it is saved: a setting added after the first format is left
    /// out at its default, so a file at the defaults is written as before the setting
    /// existed. An export still carries it, for its import to put the default back.
    fn saved_file(&self) -> SettingsFile {
        let mut file = self.file();
        if self.terminal_scrollback_lines == TERMINAL_SCROLLBACK_LINES_DEFAULT {
            file.terminal.scrollback_lines = None;
        }
        if !self.terminal_osc52_write {
            file.terminal.osc52_write = None;
        }
        if self.terminal_copy_on_select {
            file.terminal.copy_on_select = None;
        }
        if self.tunnel_reconnect_attempts == TUNNEL_RECONNECT_ATTEMPTS_DEFAULT {
            file.ssh.tunnel_reconnect_attempts = None;
        }
        if self.ssh_health_interval == SSH_HEALTH_INTERVAL_DEFAULT {
            file.ssh.health_interval = None;
        }
        file
    }

    /// The settings as their file holds them.
    fn file(&self) -> SettingsFile {
        SettingsFile {
            version: SETTINGS_FILE_VERSION,
            terminal: TerminalSection::of(self),
            session_log: SessionLogSection {
                enabled: self.session_logging,
                directory: Some(self.session_log_directory.clone()),
                retention_days: Some(self.session_log_retention_days),
            },
            general: GeneralSection {
                language: self.language.map(|language| language.code().to_owned()),
                theme: Some(self.theme.name().to_owned()),
                accent: Some(self.accent.name().to_owned()),
                collapse_tunnels_panel: Some(self.collapse_tunnels_panel),
                prevent_sleep: Some(self.prevent_sleep),
                max_sessions: Some(self.max_sessions),
                fullscreen_pointer_tolerance: Some(self.fullscreen_pointer_tolerance),
                diagnostics_log: Some(self.diagnostics_log),
                show_gateway_badge: Some(self.show_gateway_badge),
                show_properties_panel: Some(self.show_properties_panel),
                group_tabs_by_folder: Some(self.group_tabs_by_folder),
                compact_session_tree: Some(self.compact_session_tree),
                activate_open_session_on_tree_click: Some(self.activate_open_session_on_tree_click),
                session_tab_groups_on_own_row: Some(self.session_tab_groups_on_own_row),
                session_tab_group_naming: Some(self.session_tab_group_naming.name().to_owned()),
            },
            vault_unlock: VaultUnlockSection {
                failures: self.vault_unlock.failures(),
                locked_until: self.vault_unlock.until().map(to_epoch),
                last_master_unlock: self.vault_last_master_unlock.map(to_epoch),
            },
            vault: VaultSection {
                auto_lock_idle_minutes: Some(self.auto_lock_idle_minutes),
                disconnect_on_lock: Some(self.disconnect_on_lock),
            },
            pin: PinSection {
                salt: self.pin.as_ref().map(|pin| pin.salt().to_owned()),
                hash: self.pin.as_ref().map(|pin| pin.hash().to_owned()),
                failures: self.pin_unlock.failures(),
                locked_until: self.pin_unlock.until().map(to_epoch),
            },
            credential_provider: ProviderSection::of(&self.credential_provider),
            ssh: SshSection::of(self),
            rdp: self.rdp_defaults,
            rdp_session: RdpSessionSection::of(self),
            files: FilesSection::of(self),
            external_tools: ExternalToolsSection {
                tools: self.external_tools.clone(),
            },
            mobaxterm: MobaxtermSection {
                variables: self.mobaxterm_variables.clone(),
            },
            reachability: ReachabilitySection {
                enabled: Some(self.reachability.enabled),
                interval: Some(self.reachability.interval),
                timeout: Some(self.reachability.timeout),
                probes: Some(self.reachability.probes),
            },
            updates: UpdatesSection {
                enabled: Some(self.updates.enabled),
                interval_hours: Some(self.updates.interval_hours),
            },
            update_check: UpdateCheckSection {
                last_check: self.update_check.last_check.map(to_epoch),
                skipped: self.update_check.skipped.clone(),
            },
            windows_hello: WindowsHelloSection {
                require_on_connect: Some(self.windows_hello.require_on_connect),
                grace_minutes: Some(self.windows_hello.grace_minutes),
                vault_max_days: Some(self.windows_hello.vault_max_days),
            },
            profile_form: ProfileFormSection::of(self.last_used_gateway.as_ref()),
            tools: ToolsSection::of(&self.tools),
            tool_packs: ToolPacksSection::of(&self.disabled_tool_packs),
            legacy_migration: LegacyMigrationSection::of(&self.legacy_migration),
            onboarding: OnboardingSection {
                completed: self.onboarding_completed,
            },
            session_tree: SessionTreeSection {
                folder_order: self.folder_order.clone(),
            },
            shared_sessions: SharedSessionsSection {
                sources: self.shared_sources.clone(),
            },
            shared_approvals: SharedApprovalsSection {
                post_connect: self.shared_post_connect_approvals.clone(),
            },
            file_share: FileShareSection::of(self),
            citrix: CitrixSection::of(self),
        }
    }

    /// The sections of the settings file that travel, as a table: every preference, none of
    /// the PIN, the master password's tries or the last look for a newer release.
    fn transferable(&self) -> toml::Table {
        toml::Table::try_from(self.file())
            .unwrap_or_default()
            .into_iter()
            .filter(|(section, _)| TRANSFERRED.contains(&section.as_str()))
            .collect()
    }

    /// What the review of a C# import compares: the sections that travel, and the order of the
    /// folders, which the C# file carries though a portable file of this one never does.
    fn reviewable(&self) -> toml::Table {
        let mut table = self.transferable();
        if let Some(order) = toml::Table::try_from(self.file())
            .unwrap_or_default()
            .remove(REVIEWED_ALONE)
        {
            table.insert(REVIEWED_ALONE.to_owned(), order);
        }
        table
    }

    /// The portable settings file, as the C# "Export settings": every preference, nothing
    /// secret and nothing of this computer's PIN, lockouts or update checks. A value naming
    /// a path under
    /// `home` belongs to this computer's user and stays behind unless `with_home`; how many
    /// stayed is returned with the text.
    #[must_use]
    pub fn export(&self, home: Option<&Path>, with_home: bool) -> (String, usize) {
        let mut sections = self.transferable();
        let mut held_back = 0;
        if let Some(home) = home.filter(|_| !with_home) {
            for (_, section) in &mut sections {
                if let toml::Value::Table(values) = section {
                    values.retain(|_, value| {
                        // A list of tables, the external tools: each one naming a path under
                        // the home folder stays behind whole, counted as one.
                        if let toml::Value::Array(items) = value {
                            let before = items.len();
                            items.retain(|item| !names_under(item, home));
                            held_back += before - items.len();
                            return true;
                        }
                        let names = value.as_str().is_some_and(|text| under(text, home));
                        held_back += usize::from(names);
                        !names
                    });
                }
            }
        }
        let mut document = toml::Table::new();
        document.insert(
            TRANSFER_FORMAT_KEY.to_owned(),
            toml::Value::String(TRANSFER_FORMAT.to_owned()),
        );
        document.insert(
            TRANSFER_VERSION_KEY.to_owned(),
            toml::Value::Integer(TRANSFER_VERSION),
        );
        document.insert(
            TRANSFER_SETTINGS_KEY.to_owned(),
            toml::Value::Table(sections),
        );
        (
            toml::to_string_pretty(&document).unwrap_or_default(),
            held_back,
        )
    }

    /// These settings with those of the portable settings file `text` laid over them, as the
    /// C# "Import settings", and what that changes. Only the preferences an export carries
    /// are taken: a PIN or a lockout written in by hand is not. A value out of its range is
    /// the default, as when the settings are read.
    ///
    /// # Errors
    ///
    /// [`TransferError`] when `text` is not a settings file this version reads.
    pub fn import(&self, text: &str) -> Result<SettingsImport, TransferError> {
        // The C# "Export settings" file, in JSON: its preferences read as the import from
        // the C# Heimdall reads them, none changed here overwritten, no secret taken.
        // A byte order mark, which an editor may have added, starts no TOML or JSON.
        let text = text.trim_start_matches(BYTE_ORDER_MARK);
        if text.trim_start().starts_with(JSON_OBJECT_START) {
            return match crate::import::csharp_settings::preferences(text, self) {
                Ok(read) if read.export_file => Ok(self.csharp_import(&read)),
                Err(crate::import::csharp_settings::CsharpSettingsError::Newer(_)) => {
                    Err(TransferError::Newer)
                }
                _ => Err(TransferError::NotSettings),
            };
        }
        let document: toml::Table = text.parse().map_err(|_| TransferError::NotSettings)?;
        if document
            .get(TRANSFER_FORMAT_KEY)
            .and_then(toml::Value::as_str)
            != Some(TRANSFER_FORMAT)
        {
            return Err(TransferError::NotSettings);
        }
        match document
            .get(TRANSFER_VERSION_KEY)
            .and_then(toml::Value::as_integer)
        {
            Some(TRANSFER_VERSION) => {}
            Some(found) if found > TRANSFER_VERSION => return Err(TransferError::Newer),
            _ => return Err(TransferError::NotSettings),
        }
        let Some(toml::Value::Table(incoming)) = document.get(TRANSFER_SETTINGS_KEY) else {
            return Err(TransferError::NotSettings);
        };
        let mut merged = toml::Table::try_from(self.file()).unwrap_or_default();
        let mut ignored = Vec::new();
        for (section, values) in incoming {
            let toml::Value::Table(values) = values else {
                ignored.push(section.clone());
                continue;
            };
            let target = merged
                .entry(section.clone())
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            for (key, value) in values {
                // Unknown, or this computer's own: not taken, and said so.
                if !sensitive::carried(section, key) {
                    ignored.push(format!("{section}.{key}"));
                } else if let toml::Value::Table(target) = target {
                    target.insert(key.clone(), value.clone());
                }
            }
        }
        let file: SettingsFile = merged.try_into().map_err(|_| TransferError::NotSettings)?;
        let settings = Self::from_file(file);
        let changes = changes(&self.transferable(), &settings.transferable());
        Ok(SettingsImport {
            settings,
            changes,
            ignored,
        })
    }
}

impl Settings {
    /// These settings with the changes of `read` laid over them, and nothing else of it:
    /// what changed here since it was read, a lockout or the last look for a newer release
    /// among them, is kept. `None` when the result does not read as settings.
    #[must_use]
    pub fn with_changes_of(&self, read: &SettingsImport) -> Option<Self> {
        let mut merged = toml::Table::try_from(self.file()).ok()?;
        let incoming = toml::Table::try_from(read.settings.file()).ok()?;
        for change in &read.changes {
            let (section, key) = change.key.split_once('.')?;
            let value = match incoming.get(section) {
                Some(toml::Value::Table(values)) => values.get(key).cloned(),
                _ => None,
            };
            let target = merged
                .entry(section.to_owned())
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            if let toml::Value::Table(target) = target {
                match value {
                    Some(value) => target.insert(key.to_owned(), value),
                    None => target.remove(key),
                };
            }
        }
        let file: SettingsFile = merged.try_into().ok()?;
        Some(Self::from_file(file))
    }

    /// What `laid`, these settings with those of another installation laid over them, would
    /// change, in two parts: first what is taken at once, then what weakens a security check
    /// or runs something here, taken only once reviewed. A setting changed here already, one
    /// that is not at its default, is in neither: the value here is kept, as
    /// [`Self::csharp_import`] keeps it, and its key is returned last.
    #[must_use]
    pub fn migration_import(&self, laid: Self) -> (SettingsImport, SettingsImport, Vec<String>) {
        let changed_here: Vec<String> = changes(&Self::default().reviewable(), &self.reviewable())
            .into_iter()
            .map(|change| change.key)
            .collect();
        let (kept, offered): (Vec<SettingChange>, Vec<SettingChange>) =
            changes(&self.reviewable(), &laid.reviewable())
                .into_iter()
                .partition(|change| changed_here.contains(&change.key));
        let (review, plain): (Vec<SettingChange>, Vec<SettingChange>) = offered
            .into_iter()
            .partition(|change| change.sensitivity.is_some());
        let part = |settings, changes| SettingsImport {
            settings,
            changes,
            ignored: Vec::new(),
        };
        let kept = kept.into_iter().map(|change| change.key).collect();
        (part(laid.clone(), plain), part(laid, review), kept)
    }

    /// The preferences of the C# Heimdall `read` as an import shows them before they are
    /// taken: what they change here, each with why it is shown first, and the C#
    /// preferences left out, by their C# name.
    #[must_use]
    pub fn csharp_import(
        &self,
        read: &crate::import::csharp_settings::Preferences,
    ) -> SettingsImport {
        use crate::import::csharp_settings::PreferenceOutcome;
        SettingsImport {
            settings: read.settings.clone(),
            changes: changes(&self.reviewable(), &read.settings.reviewable()),
            ignored: read
                .rows
                .iter()
                .filter(|row| row.outcome != PreferenceOutcome::Taken)
                .map(|row| row.key.clone())
                .collect(),
        }
    }
}

/// The byte order mark an editor may write at the start of a file.
const BYTE_ORDER_MARK: char = '\u{feff}';

/// How a JSON document starts: the C# "Export settings" file is one.
const JSON_OBJECT_START: char = '{';

/// What a portable settings file says it is.
const TRANSFER_FORMAT: &str = "heimdall-settings";

/// The version of the portable settings file this build writes and reads.
const TRANSFER_VERSION: i64 = 1;

/// Its keys.
const TRANSFER_FORMAT_KEY: &str = "format";
const TRANSFER_VERSION_KEY: &str = "version";
const TRANSFER_SETTINGS_KEY: &str = "settings";

/// The sections of the settings file a portable settings file carries.
const TRANSFERRED: [&str; 17] = [
    "terminal",
    "session_log",
    "general",
    "vault",
    "credential_provider",
    "ssh",
    "rdp",
    "rdp_session",
    "files",
    "external_tools",
    "mobaxterm",
    "reachability",
    "updates",
    "windows_hello",
    "shared_sessions",
    "file_share",
    "citrix",
];

/// The name a portable settings file is offered under.
pub const SETTINGS_EXPORT_FILE_NAME: &str = "heimdall-settings.toml";

/// What the user approved for a shared session: the commands, and everything they would run
/// against. The shared file is edited by other people, so an approval is for one place only:
/// the same commands against another host, port, account or gateway, or from another file,
/// are asked about again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedApproval {
    /// The resolved path of the source's file the session came from.
    pub source_path: String,
    /// The destination the commands were approved for: host, port, account and the gateway
    /// route with each hop's host, port and account, as one text.
    pub destination: String,
    /// The steps as approved: command, delay, whether it runs, what a failure does.
    pub steps: Vec<PostConnectStep>,
}

impl Settings {
    /// Whether the user approved `approval` for the shared session `id` exactly as it is, as
    /// the C# `SharedPostConnectTrust.AuthorizeAsync` compares fingerprints, and more: the
    /// destination and the source file are part of it.
    #[must_use]
    pub fn shared_post_connect_approved(&self, id: &ProfileId, approval: &SharedApproval) -> bool {
        self.shared_post_connect_approvals.get(id.as_str()) == Some(approval)
    }

    /// Records that the user approved `approval` for the shared session `id`.
    pub fn approve_shared_post_connect(&mut self, id: &ProfileId, approval: SharedApproval) {
        self.shared_post_connect_approvals
            .insert(id.as_str().to_owned(), approval);
    }

    /// Forgets the approvals of the sessions of every source not in `kept_sources`, given as
    /// (identifier, resolved path), as the C# `ForgetAllExceptAsync`. A source kept under
    /// another path is not the same source: a file put in its place inherits nothing. An
    /// approval whose key names no source is left alone. How many were forgotten.
    pub fn forget_shared_post_connect_approvals_except(
        &mut self,
        kept_sources: &[(&str, &str)],
    ) -> usize {
        let before = self.shared_post_connect_approvals.len();
        self.shared_post_connect_approvals.retain(|id, approval| {
            crate::shared_sessions::source_id_of(id).is_none_or(|source| {
                kept_sources
                    .iter()
                    .any(|(kept, path)| *kept == source && *path == approval.source_path)
            })
        });
        before - self.shared_post_connect_approvals.len()
    }
}

/// Settings read from a portable settings file, and what they change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsImport {
    /// The settings with the file's laid over them.
    pub settings: Settings,
    /// Each setting the file changes, in the file's order of sections and keys.
    pub changes: Vec<SettingChange>,
    /// Each setting the file holds that is not imported, as `section.key`: one this version
    /// does not know, or one that stays on this computer, such as the PIN. Said in the
    /// preview rather than dropped unseen.
    pub ignored: Vec<String>,
}

impl SettingsImport {
    /// The changes shown first, each with why, as the C# preview lists them before the
    /// others: every one of them, whatever the file's order.
    pub fn sensitive(&self) -> impl Iterator<Item = &SettingChange> {
        self.changes
            .iter()
            .filter(|change| change.sensitivity.is_some())
    }

    /// The changes shown first for `why`, in the file's order.
    pub fn flagged(&self, why: Sensitivity) -> impl Iterator<Item = &SettingChange> {
        self.changes
            .iter()
            .filter(move |change| change.sensitivity == Some(why))
    }

    /// The other changes, in the file's order.
    pub fn benign(&self) -> impl Iterator<Item = &SettingChange> {
        self.changes
            .iter()
            .filter(|change| change.sensitivity.is_none())
    }
}

/// One setting a portable settings file changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingChange {
    /// Its section and key, as the file names it: `ssh.keep_alive_interval`.
    pub key: String,
    /// Its value now; `None` when it has none.
    pub before: Option<SettingValue>,
    /// Its value from the file; `None` when it has none.
    pub after: Option<SettingValue>,
    /// Why it is shown first; `None` for a setting shown among the others.
    pub sensitivity: Option<Sensitivity>,
}

/// A setting's value, as a change shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingValue {
    /// On or off.
    Flag(bool),
    /// Text, a number among them; empty text is shown as such.
    Text(String),
    /// A list of this many items.
    List(usize),
    /// External tools, each named with its program and whether it runs as administrator,
    /// as the C# preview shows them tool by tool (`SettingsImportPreview.DescribeTool`): what
    /// an import would let run is never a mere count.
    Programs(Vec<ProgramShown>),
}

/// An external tool as an import's change shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramShown {
    /// Its name.
    pub name: String,
    /// Its program, as written.
    pub program: String,
    /// It runs as administrator.
    pub administrator: bool,
}

impl ProgramShown {
    /// The tool `item` of a list, when it is a table naming a program.
    fn of(item: &toml::Value) -> Option<Self> {
        let toml::Value::Table(fields) = item else {
            return None;
        };
        let text = |key: &str| {
            fields
                .get(key)
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        fields.contains_key(PROGRAM_KEY).then(|| Self {
            name: text(NAME_KEY),
            program: text(PROGRAM_KEY),
            administrator: fields
                .get(ADMINISTRATOR_KEY)
                .and_then(toml::Value::as_bool)
                .unwrap_or_default(),
        })
    }
}

/// The keys of an external tool in the settings file, as [`ExternalTool`] writes them.
const NAME_KEY: &str = "name";
const PROGRAM_KEY: &str = "executable_path";
const ADMINISTRATOR_KEY: &str = "run_as_administrator";

impl SettingValue {
    fn of(value: &toml::Value) -> Self {
        match value {
            toml::Value::Boolean(on) => Self::Flag(*on),
            toml::Value::String(text) => Self::Text(text.clone()),
            toml::Value::Array(items) if !items.is_empty() => {
                match items
                    .iter()
                    .map(ProgramShown::of)
                    .collect::<Option<Vec<_>>>()
                {
                    Some(programs) => Self::Programs(programs),
                    None => Self::List(items.len()),
                }
            }
            toml::Value::Array(items) => Self::List(items.len()),
            other => Self::Text(other.to_string()),
        }
    }
}

/// Why a file is not imported as settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferError {
    /// It is not a portable settings file, or not one that can be read.
    NotSettings,
    /// It was written by a newer version.
    Newer,
}

/// Whether `item`, a table of a list, holds a path under `home` in one of its texts.
fn names_under(item: &toml::Value, home: &Path) -> bool {
    match item {
        toml::Value::Table(fields) => fields
            .values()
            .any(|field| field.as_str().is_some_and(|text| under(text, home))),
        _ => false,
    }
}

/// Whether the path `text` is under `home`, whatever the case of either.
fn under(text: &str, home: &Path) -> bool {
    let text = text.trim().to_lowercase();
    let home = home.to_string_lossy().to_lowercase();
    !home.is_empty() && Path::new(&text).starts_with(Path::new(&home))
}

/// The section a C# import reviews though a portable file never carries it: the order of the
/// folders.
const REVIEWED_ALONE: &str = "session_tree";

/// Every value of `after` not the same in `before`, section by section.
fn changes(before: &toml::Table, after: &toml::Table) -> Vec<SettingChange> {
    let empty = toml::Table::new();
    let table = |all: &toml::Table, section: &str| match all.get(section) {
        Some(toml::Value::Table(values)) => values.clone(),
        _ => empty.clone(),
    };
    let mut changed = Vec::new();
    for section in TRANSFERRED.into_iter().chain([REVIEWED_ALONE]) {
        let (was, now) = (table(before, section), table(after, section));
        let mut keys: Vec<&String> = was.keys().chain(now.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let (old, new) = (was.get(key), now.get(key));
            if old != new {
                changed.push(SettingChange {
                    key: format!("{section}.{key}"),
                    before: old.map(SettingValue::of),
                    after: new.map(SettingValue::of),
                    sensitivity: sensitive::sensitivity(section, key, old, new),
                });
            }
        }
    }
    changed
}

#[cfg(test)]
mod transfer_tests {
    use super::{Settings, TRANSFERRED};

    /// The sections that never travel: this computer's PIN and lockouts, its last look for a
    /// newer release, the gateway its profile form starts on, the legacy migration it
    /// declined, the welcome tour it saw, the order of its folders, the tool packs it switched off (a file from elsewhere
    /// must not switch the audit tools on), and the file's own version.
    const HELD_BACK: [&str; 11] = [
        "version",
        "vault_unlock",
        "pin",
        "update_check",
        "profile_form",
        "tools",
        "tool_packs",
        "legacy_migration",
        "onboarding",
        "session_tree",
        "shared_approvals",
    ];

    #[test]
    fn every_section_of_the_settings_file_travels_or_is_held_back() {
        let sections = toml::Table::try_from(Settings::default().file()).expect("table");
        for section in sections.keys() {
            assert!(
                TRANSFERRED.contains(&section.as_str()) || HELD_BACK.contains(&section.as_str()),
                "{section}: travels with an export or not? Say so in TRANSFERRED or HELD_BACK."
            );
        }
    }
}

#[cfg(test)]
mod epoch_tests {
    use std::time::{Duration, SystemTime};

    use super::{LOCKOUT_DURATION, from_epoch, lockout_until};

    #[test]
    fn a_time_past_what_the_clock_can_say_is_absent_and_a_lockout_there_stays_locked() {
        assert_eq!(
            from_epoch(90),
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(90))
        );
        assert_eq!(from_epoch(u64::MAX), None, "read, never a panic");
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_001);
        // Fail closed: a full lockout from now, rather than none.
        assert_eq!(lockout_until(u64::MAX, now), now + LOCKOUT_DURATION);
        assert_eq!(
            lockout_until(1_700_000_101, now),
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_101)
        );
    }
}
