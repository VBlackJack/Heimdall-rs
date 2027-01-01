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

//! What the status bar says, as the C# Heimdall's: the state of the session shown, read
//! from it each time rather than kept; and a notice of what was just done, shown while
//! the same session is shown in the same state. What both said is kept a while, newest
//! first: what the C# live region announced to a screen reader, copied for one.

use std::collections::VecDeque;
use std::mem::Discriminant;
use std::time::SystemTime;

use heimdall_core::profile::ProfileId;
use heimdall_core::settings::BroadcastScope;

use super::reconnect::Reopen;
use super::{App, Phase, Tab};
use crate::credential_provider::LaunchReason;
use crate::error::UiError;
use crate::ids::TabId;

/// The state of the session shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStatus {
    /// No session shown.
    Ready,
    /// Connecting, or asking something before it can.
    Connecting(String),
    /// Connected.
    Connected(String),
    /// Waiting to connect again.
    Reconnecting(String),
    /// Ended.
    Disconnected(String),
    /// Failed.
    Error(String),
}

/// How many announcements are kept: the last ones a screen reader would have read.
pub const ANNOUNCEMENTS_KEPT: usize = 10;

/// How an announcement's time is written: this computer's clock, to the second.
const CLOCK_FORMAT: &str = "%H:%M:%S";

/// What the status bar said, as the C# `LiveRegionBehavior` announced its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Announcement {
    /// The session shown, or its state, changed.
    Status(SessionStatus),
    /// Something was just done.
    Notice(Notice),
}

/// An announcement and when it was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announced {
    /// What was said.
    pub what: Announcement,
    /// When.
    pub at: SystemTime,
}

impl Announced {
    /// When it was said, in this computer's time.
    #[must_use]
    pub fn clock(&self) -> String {
        crate::time_zone::local_system_time(self.at)
            .map(|at| at.strftime(CLOCK_FORMAT).to_string())
            .unwrap_or_default()
    }
}

/// The last announcements, newest first, and the state they last said.
#[derive(Debug, Default)]
pub(super) struct Announcements {
    /// At most [`ANNOUNCEMENTS_KEPT`], newest first.
    kept: VecDeque<Announced>,
    /// The tab shown and its kind of state when last looked at: a title the server
    /// changes is not a new state.
    status: Option<(Option<TabId>, Discriminant<SessionStatus>)>,
}

impl Announcements {
    /// Keeps `what`, said `at`, unless it repeats the last one, as a live region says the
    /// same text once.
    pub(super) fn push(&mut self, what: Announcement, at: SystemTime) {
        if self.kept.front().is_some_and(|last| last.what == what) {
            return;
        }
        self.kept.push_front(Announced { what, at });
        self.kept.truncate(ANNOUNCEMENTS_KEPT);
    }

    /// Notes the state of the session shown, kept as an announcement when it changed.
    fn look(&mut self, shown: Option<TabId>, status: SessionStatus, at: SystemTime) {
        let seen = Some((shown, std::mem::discriminant(&status)));
        if self.status == seen {
            return;
        }
        let first = self.status.is_none();
        self.status = seen;
        if !first {
            self.push(Announcement::Status(status), at);
        }
    }
}

/// What was just done, said while the same session is shown in the same state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// This text was copied.
    Copied(String),
    /// A tunnel opened on this local port, to this host and port.
    TunnelOpened {
        /// Local port.
        port: u16,
        /// Remote host.
        host: String,
        /// Remote port.
        remote_port: u16,
    },
    /// A tunnel could not be opened, for this reason.
    TunnelFailed(UiError),
    /// A saved tunnel preset could not be started.
    TunnelPresetRefused(crate::tunnel::TunnelProblem),
    /// The password manager was not asked: an imported profile waits to be allowed.
    CredentialLookupWaiting,
    /// A `-D` tunnel opened: a SOCKS5 proxy on this local port.
    TunnelProxyOpened(u16),
    /// A `-R` tunnel opened.
    TunnelRemoteOpened {
        /// The port the gateway listens on.
        remote: u16,
        /// The port of this computer its connections come to.
        local: u16,
    },
    /// The tunnel on this local port closed; by itself when there is an error.
    TunnelClosed {
        /// Local port.
        port: u16,
        /// Why, when it was not closed by the user.
        error: Option<UiError>,
    },
    /// Every tunnel was closed.
    AllTunnelsClosed,
    /// The tunnel on this local port is open again after its gateway connection dropped.
    TunnelReconnected(u16),
    /// The tunnel on this local port will not open again by itself: the reason, or none
    /// when every attempt failed.
    TunnelReconnectStopped {
        /// Local port.
        port: u16,
        /// Why.
        reason: crate::tunnel::ReconnectStop,
    },
    /// A forward of a session listens on this local port, as the C# `HotForwardStatusAdded`.
    SessionForwardOpened(u16),
    /// A forward of a session on this local port was closed, as the C# `HotForwardStatusRemoved`.
    SessionForwardClosed(u16),
    /// The remote forward of the profile of this name was not opened: the user did not allow
    /// it, as the C# `StatusRemoteForwardDeclined`.
    RemoteForwardDeclined(String),
    /// The auto-reconnect of the profile of this name stopped: its remote forward needs the
    /// user's confirmation, which only a Reconnect by hand asks for, as the C#
    /// `StatusSessionReconnectNeedsRemoteForwardConfirm`.
    ReconnectNeedsRemoteForward(String),
    /// Forwards the profile carries could not be opened over a connection, one notice for all
    /// of them, as the C# `StatusSshPortForwardFailed`; the connection stays up.
    ProfileForwardFailed(Vec<crate::session_forward::ProfileForwardFailure>),
    /// A forward of a session was kept as the saved profile's own, as the C#
    /// `StatusHotForwardSavedToProfile`: the profile's name, or its host.
    SessionForwardSaved(String),
    /// The forward cannot be kept in a profile, as the C# `StatusTunnelPromoteUnsupported`:
    /// the session was not opened from a saved profile, or the profile has no field for it.
    SessionForwardSaveUnavailable,
    /// A size typed in "Custom resolution" was not one.
    ResolutionInvalid,
    /// The session's size was kept as its profile's own.
    ResolutionSaved,
    /// The session has no saved profile to keep its size in.
    ResolutionSaveUnavailable,
    /// A profile that goes out through an outbound proxy is not tested from this computer.
    ReachabilityThroughProxy,
    /// A profile's address is being tested.
    ReachabilityTesting {
        /// Address.
        host: String,
        /// Port.
        port: u16,
    },
    /// It answered, in this many milliseconds.
    Reachable {
        /// Address.
        host: String,
        /// Port.
        port: u16,
        /// How long the connection took.
        millis: u64,
    },
    /// It did not answer, for this reason.
    Unreachable {
        /// Address.
        host: String,
        /// Port.
        port: u16,
        /// Why.
        failure: crate::reachability::Unreached,
    },
    /// This local port was copied.
    PortCopied(u16),
    /// A favorite could not be saved, as the C# says it.
    FavoriteSaveFailed,
    /// A tool was refused because its pack is switched off, or forbidden by the
    /// organisation's policy (`by_policy`), as the C# says why in the status bar.
    ToolPackRefused {
        /// The pack the tool belongs to.
        pack: heimdall_core::tool_packs::ToolPack,
        /// Forbidden by the machine policy rather than switched off by the user.
        by_policy: bool,
    },
    /// The port of this many profiles was set at once.
    BulkPortUpdated(usize),
    /// The port set at once was every profile's already.
    BulkPortUnchanged,
    /// The account of this many profiles was set at once.
    BulkUsernameUpdated(usize),
    /// The account set at once was every profile's already.
    BulkUsernameUnchanged,
    /// A password was saved for this many profiles at once.
    BulkPasswordUpdated {
        /// Profiles saved.
        count: usize,
        /// `WinRM` profiles selected and left alone.
        winrm_skipped: usize,
    },
    /// A password was saved for some of the profiles only: the system's store failed for
    /// the others.
    BulkPasswordPartial {
        /// Profiles saved.
        count: usize,
        /// Profiles it was to be saved for.
        total: usize,
    },
    /// No password was set at once: of those selected, only this many `WinRM` profiles
    /// could have taken one.
    BulkPasswordWinRmSkipped(usize),
    /// The route of this many profiles changed with the bulk "Set gateway"; none when they
    /// all went that way already.
    BulkGatewayUpdated(usize),
    /// The keys trusted were written into the user's OpenSSH `known_hosts`.
    KnownHostsExported {
        /// Keys written.
        count: usize,
        /// The file written.
        path: String,
        /// Servers trusted by a fingerprint alone, left out.
        skipped: usize,
    },
    /// The keys trusted could not be written there, for this reason: a file and what the
    /// system said, or nothing when the home folder is not known.
    KnownHostsExportFailed(String),
    /// An external launch waits for the startup merge of the user's revocations, still
    /// reading `known_hosts`.
    StartupStillReading,
    /// What the startup merge of the revocations of the user's OpenSSH `known_hosts` has to
    /// tell, every part of it together.
    Revocations(Box<crate::known_hosts_sync::MergeReport>),
    /// A tab was not split further: it shows this many panes already, the most it can, as
    /// the C# `SplitMaxPanesReached`.
    SplitMaxPanesReached(usize),
    /// A tab split, or a pane docked in a split, was not moved to a window of its own, as
    /// the C# `StatusDetachSplitTabRefused`.
    DetachSplitRefused,
    /// An image of the session shown was copied to the clipboard, as the C# says it.
    ScreenshotCopied,
    /// These keys of the session bar's menu were sent to the remote desktop, as the C#
    /// toast says it.
    KeysSent(crate::desktop::SpecialKeys),
    /// The keys of the session bar's menu could not be sent.
    KeysNotSent,
    /// No image of the session shown could be copied.
    ScreenshotFailed,
    /// A key is being removed from a server: the application exits once it ended.
    KeyReplacementBeforeExit,
    /// Text was not put on the clipboard: another program held it.
    ClipboardBusy,
    /// A secret was not put on the clipboard: the clipboard stayed held, or the markers that
    /// keep it out of the history and the cloud clipboard could not be set. The C#
    /// `SecretClipboardGuard.TryCopy` returns false there and the view shows no feedback;
    /// here the user is told, since a secret copied without them must not look copied.
    SecretCopyFailed,
    /// The masked text of a terminal was copied, as the C# `MaskedCopyCopied` says it.
    MaskedCopyCopied,
    /// The tab has no terminal text to copy, as the C# `MaskedCopyStatusNoTerminal`.
    MaskedCopyNoTerminal,
    /// Nothing is selected in the terminal to save to the command library.
    CaptureNothingSelected,
    /// No file dialog could be shown, or its answer could not be used: what the user is
    /// told, in their language.
    FileDialogFailed(String),
    /// This folder was created.
    FolderCreated(String),
    /// The full path of an entry of a Files tab was copied, as the C# says it.
    PathCopied(String),
    /// This many entries of a Files tab were cut.
    FilesCut(usize),
    /// The desktop was connected again at the size asked, the server unable to take it
    /// live.
    ResolutionReconnected,
    /// The size chosen is larger than the tab: the desktop is shown scaled.
    ResolutionScaled,
    /// The wait after connecting was skipped from the Resolution menu: the desktop follows
    /// its tab now, as the C# `RdpStabilizationSkippedToast`.
    StabilizationSkipped,
    /// The files copied were not offered to the RDP server: more files and folders than
    /// one copy takes.
    RdpFilesTooMany,
    /// The files copied were not offered to the RDP server: more bytes than one copy takes.
    RdpFilesTooLarge,
    /// Saving the RDP server's files ended so.
    RdpFilesSaveEnded(heimdall_rdp::SaveEnd),
    /// A server's file is open in the external editor: each save is sent.
    FilesEditing(String),
    /// A save of a file being edited was sent.
    FilesAutoUploaded(String),
    /// A save of a file being edited was sent with sudo.
    FilesSavedWithSudo(String),
    /// A Files tab's sudo mode was turned on, its folders listed as root, or off.
    FilesSudoMode(bool),
    /// A save of a file being edited was not sent, and is not tried again until saved
    /// again.
    FilesAutoUploadRefused {
        /// The file.
        name: String,
        /// Why.
        error: crate::files::FilesError,
    },
    /// "Paste from Explorer" found no files copied.
    ExplorerHoldsNoFiles,
    /// Entries of the local pane could not be dragged out of the window, for this reason.
    DragOutFailed(crate::files::DragOutFailure),
    /// The entries cut or copied were pasted.
    FilesPasted,
    /// A paste from another server ended, this many entries of its folders left out.
    FilesPastedLeftOut(usize),
    /// This many entries of a Files tab were copied, to be pasted.
    FilesCopied(usize),
    /// This many sessions were dropped into a folder, none for no folder.
    DroppedProfiles {
        /// How many.
        count: usize,
        /// The folder.
        folder: Option<String>,
    },
    /// A folder of this name was dropped into another.
    DroppedFolder(String),
    /// A folder was dropped where one of its name is already.
    DropRefused,
    /// A Files tab's listing on its way was given up with Escape.
    ListingCancelled,
    /// Nothing was put into a Files tab's folder shown: its listing is still on its way.
    ListingInProgress,
    /// The SFTP pane opened beside an SSH shell could not connect, for this reason, and
    /// was closed, as the C# `StatusSftpAutoOpenFailed`.
    SftpAutoOpenFailed(UiError),
    /// An SFTP Files tab was not opened: the SFTP browser is off in the settings, as the C#
    /// `ErrorSftpBrowserDisabled`.
    SftpBrowserDisabled,
    /// The unsent save of this external edit was kept, sealed, as the lock closed its tab.
    RecoveredExternalStored(String),
    /// As [`Self::RecoveredExternalStored`], the save being sent at that moment: it may have
    /// reached the server.
    RecoveredExternalMaybeSent(String),
    /// The unsent save of this external edit has no sealed copy: every place is taken.
    RecoveredExternalFull(String),
    /// An unsent save could not be sealed: the editor's own file holds it for about a day.
    RecoveredEditKeptInEditorFolder,
    /// Several external edits had an unsent save as the lock closed their tabs.
    RecoveredExternalSeveral {
        /// Saves sealed.
        kept: usize,
        /// Those of them that may have reached the server.
        maybe_sent: usize,
        /// Saves with no sealed copy.
        not_kept: usize,
    },
    /// Files dropped on a shell whose profile is not saved.
    TerminalDropNoProfile,
    /// Files dropped on a shell whose saved profile has no user name.
    TerminalDropNoUser,
    /// Files dropped on a shell whose saved profile names another server or account now.
    TerminalDropProfileChanged,
    /// Files dropped on a shell, not sent: the Files tab for them was closed.
    TerminalDropTabClosed,
    /// Files dropped on a shell, not sent: the Files tab for them could not connect.
    TerminalDropConnectFailed,
    /// Files dropped on a shell, not sent: the session they were for is not connected.
    TerminalDropLost,
    /// Files dropped on a shell, not sent: the workspace was locked.
    TerminalDropLocked,
    /// A save dialog answered while the workspace was locked: nothing was written.
    SaveDroppedByLock,
    /// Sessions were put before or after another, in this folder, none for no folder, as
    /// the C# "Moved ... within ..."; the session's name when it is one.
    Reordered {
        /// How many.
        count: usize,
        /// Its name, when one moved.
        name: Option<String>,
        /// The folder.
        folder: Option<String>,
    },
    /// The sessions of a folder were put back in alphabetical order, none for no folder, as
    /// the C# `StatusFolderSortedAlphabetically`.
    FolderSorted(Option<String>),
    /// The folders at the top were put back in alphabetical order, as the C#
    /// `StatusTopLevelSortedAlphabetically`.
    TopLevelSorted,
    /// The folders at the top could not be put back in alphabetical order, as the C#
    /// `StatusTopLevelSortFailed`.
    TopLevelSortFailed,
    /// The properties panel's form was dropped with changes typed in it, because the
    /// selection moved off its session; the session's name.
    PropertiesEditDiscarded(String),
    /// The properties panel's form was not saved: its session's protocol changed since the
    /// edit began; the session's name, as the C# `PropertiesEditProtocolChanged`.
    PropertiesEditProtocolChanged(String),
    /// The form's typed changes were dropped because they were not valid when the selection
    /// moved off its session; the session's name, as the C# `PropertiesEditDiscardedInvalid`.
    PropertiesEditDiscardedInvalid(String),
    /// The form's typed changes were dropped because their session is gone or is not one the
    /// form edits, as the C# `ErrorServerNotFound` says.
    PropertiesEditSessionGone,
    /// The last change of the tree's organization was undone.
    MoveUndone,
    /// The last "Sort A to Z" of a folder was undone.
    SortUndone,
    /// The last change could not be undone: what it changed has changed since.
    UndoConflict,
    /// No move made by a drop is there to undo.
    NothingToUndo,
    /// The Wake-on-LAN magic packet was sent, or why not, as the C# status says it.
    WakeOnLan(Result<(), String>),
    /// The external tool of this name was started.
    ExternalToolStarted(String),
    /// The external tool of this name did not start, and why, as the C#
    /// `ExternalToolLaunchError` says it.
    ExternalToolFailed {
        /// The tool.
        name: String,
        /// Why.
        failure: crate::external_tool::ToolFailure,
    },
    /// A macro recording ended with nothing typed.
    MacroNothingRecorded,
    /// The macro of this name was kept.
    MacroSaved(String),
    /// The macro of this name was forgotten.
    MacroDeleted(String),
    /// A macro typed into a session ended.
    MacroEnded {
        /// Its name.
        name: String,
        /// How.
        outcome: crate::macro_player::MacroOutcome,
    },
    /// The note of this file name was opened in the editor.
    NoteOpened(String),
    /// A note could not be written or opened, for this reason.
    NoteFailed(String),
    /// The legacy migration declined can be offered again at the next start.
    LegacyMigrationReoffered,
    /// The legacy migration declined could not be forgotten: nothing changed.
    LegacyMigrationReofferFailed,
    /// The settings were exported.
    SettingsExported,
    /// The settings could not be exported, for this reason.
    SettingsExportFailed(String),
    /// This many settings were imported.
    SettingsImported(usize),
    /// The settings file holds the settings already in use.
    SettingsImportNothing,
    /// The file is not a settings file, or not one this version reads.
    SettingsImportInvalid,
    /// The settings file was written by a newer version.
    SettingsImportNewer,
    /// The settings file could not be read, for this reason.
    SettingsImportFailed(String),
    /// The profiles were saved, the SSH policy file could not follow them.
    SshPolicyNotUpdated,
    /// The SSH policy is in force, the profile file could not record that there is one.
    SshPolicyNotRecorded,
    /// The reset of the SSH policy was not made: the file can be used again.
    SshPolicyKept,
    /// Nothing was opened: what the SSH policy says of the source cannot be read, for this
    /// reason.
    SshPolicyRefused(UiError),
    /// The gateway of this name was deleted.
    GatewayDeleted(String),
    /// This many sessions of a missing gateway were sent through another.
    GatewaysReassigned(usize),
    /// This many sessions of a missing gateway now connect directly.
    GatewaysCleared(usize),
    /// No session needed a change.
    GatewaysUnchanged,
    /// A delete or a change of permissions of entries did not do them all.
    FilesBatch(crate::files::BatchOutcome),
    /// The entries chosen were duplicated.
    FilesDuplicated,
    /// A transcript was started, in this file.
    TranscriptStarted(String),
    /// A transcript was stopped.
    TranscriptStopped,
    /// A transcript could not be written, for this reason, and stopped.
    TranscriptFailed(String),
    /// Something about a `.cast` recording.
    Cast(super::CastNotice),
    /// The server's folder at this path was bookmarked.
    Bookmarked(String),
    /// This folder of the server was taken off the bookmarks.
    BookmarkRemoved(String),
    /// The bookmarks file could not be written: the bookmarks are as they were.
    BookmarkNotSaved,
    /// Broadcast input is on, reaching this scope.
    BroadcastOn(BroadcastScope),
    /// Broadcast input is off.
    BroadcastOff,
    /// Broadcast input will reach this scope when on.
    BroadcastScope(BroadcastScope),
    /// "Share folder" started, stopped, failed or had its URL copied.
    Share(crate::share::ShareNotice),
    /// The whole fingerprint of this server's key was copied.
    FingerprintCopied(String),
    /// This server's SSH host key was forgotten.
    HostKeyRemoved(String),
    /// This server's RDP or FTPS certificate was forgotten.
    CertificateForgotten(String),
    /// Every certificate trusted for this RDP or FTPS server was forgotten.
    ServerCertificatesForgotten(String),
    /// The external credential provider gave no password for this session: the user is
    /// asked.
    ProviderNoPassword(String),
    /// The external credential provider could not run: the program's file name and why.
    /// Never the OS error text, which is English and may name a path.
    ProviderFailed {
        /// The program's file name.
        program: String,
        /// Why it could not run.
        reason: LaunchReason,
    },
    /// The external credential provider could not read the Windows Credential Manager.
    ProviderStoreUnreadable,
    /// The external credential provider printed far more than a password, for this server.
    ProviderOutputTooLong(String),
    /// The external credential provider took too long: the program's file name and the delay it
    /// was given, in milliseconds. Never its arguments, which may hold a token.
    ProviderTimedOut {
        /// The program's file name.
        program: String,
        /// The delay, in milliseconds.
        milliseconds: u64,
    },
    /// The external credential provider was not run: the value of this placeholder, for this
    /// server, cannot be held as one word by the shell that reads the command.
    ProviderUnquotableValue {
        /// The placeholder, braces included.
        placeholder: String,
        /// The server.
        name: String,
    },
    /// The external credential provider was not run: the value of this placeholder, for this
    /// server, starts with `-` and would have been read as an option of the tool.
    ProviderOptionLikeValue {
        /// The placeholder, braces included.
        placeholder: String,
        /// The server.
        name: String,
    },
    /// Windows Hello refused the connections waiting for it, for this reason.
    WindowsHelloRefused(crate::windows_hello::HelloRefusal),
    /// Embedded RDP sessions were refused: the settings require Credential Guard, which does
    /// not run on this computer or could not be found running, as the C#
    /// `ErrorEmbeddedCredentialGuardRequired`.
    CredentialGuardRequired,
    /// What a scheduled connection did.
    Scheduled(super::scheduled::ScheduledNotice),
    /// The master password opened the vault, but Windows Hello could not be enrolled again,
    /// as the C# `VaultHelloReenrollError`.
    VaultHelloEnrolAgainFailed,
    /// The link of this name, opened in a Files tab, points at no folder.
    LinkNotAFolder(String),
    /// A `WinRM` session started through an SSH gateway, where Kerberos is out of reach and
    /// the sign-in falls back to NTLM, as the C# Heimdall warns.
    WinRmGatewayNtlm,
    /// A `WinRM` session started with its TLS certificate checks skipped, as the C# warns.
    WinRmCertificateSkipped,
    /// An FTP session opened without TLS to this host and port: its credentials and files
    /// cross the network in clear, as the C# `WarnFtpCleartext` says
    /// (`FtpHandler.cs:136-161`).
    FtpCleartext {
        /// Host.
        host: String,
        /// Port.
        port: u16,
    },
    /// A Citrix application is being launched, as the C# "Launching Citrix session...".
    CitrixLaunching,
    /// The Citrix application of this profile name was launched, outside Heimdall.
    CitrixLaunched(String),
    /// A Citrix application was not launched, for this reason.
    CitrixRefused(crate::citrix::CitrixRefusal),
    /// The web console of this profile name was handed to the system's browser, directly.
    WebOpened(String),
    /// A web console was handed to the system's browser through its gateway's tunnel, on
    /// this computer's loopback address: the browser names the tunnel, not the console.
    WebOpenedThrough {
        /// The profile's name.
        name: String,
        /// The tunnel's local port.
        port: u16,
    },
    /// A web console was not opened, for this reason.
    WebRefused(crate::web_console::WebRefusal),
    /// A tool entry names a tool this build does not have; carries the identifier it holds.
    UnknownTool(String),
    /// The RDP profile of this name opened in Remote Desktop Connection; through this RD
    /// Gateway, which sent it there, when it did not ask for it.
    RdpExternalLaunched {
        /// The profile's name.
        name: String,
        /// The RD Gateway the built-in client does not go through.
        gateway: Option<String>,
    },
    /// An RDP profile opened in Remote Desktop Connection through its SSH gateway.
    RdpExternalLaunchedThrough {
        /// The profile's name.
        name: String,
        /// The SSH gateway's name.
        gateway: String,
    },
    /// An RDP profile did not open in Remote Desktop Connection, for this reason.
    RdpExternalRefused(crate::rdp_external::ExternalRefusal),
    /// The SSH profile of this name opened in `PuTTY`.
    PuttyLaunched(String),
    /// An SSH profile opened in `PuTTY` through its SSH gateway.
    PuttyLaunchedThrough {
        /// The profile's name.
        name: String,
        /// The gateway's name.
        gateway: String,
    },
    /// An SSH profile did not open in `PuTTY`, for this reason.
    PuttyRefused(crate::putty::PuttyRefusal),
    /// X11 forwarding was asked and no X server could be found or started: `PuTTY` started
    /// without it, as the C# `X11ServerNotFound` says.
    X11ServerNotFound,
    /// What is found of the SSH user certificates of a connection that opened: one about to
    /// expire, or one that was not offered.
    CertificateNotes(Vec<crate::certificate_notice::CertificateNote>),
    /// The session opened without the agent key chosen for it, or for a gateway of it.
    ChosenKeyUnused(Vec<heimdall_ssh::ChosenKeyUnused>),
    /// An RDP server sent what the built-in client could not read compressed: its tab
    /// connects without compression from now on.
    RdpCompressionOff,
}

/// A session's state: the one the status bar names, its tab's dot shows and its profile's
/// row in the tree, as the C# Heimdall's connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Connecting, or asking something before it can.
    Connecting,
    /// Waiting to connect again.
    Reconnecting,
    /// Connected.
    Connected,
    /// Ended.
    Ended,
    /// Failed.
    Failed,
}

impl SessionState {
    /// The state of `tab`.
    #[must_use]
    pub fn of(tab: &Tab) -> Self {
        if tab.retry.is_some() {
            return Self::Reconnecting;
        }
        match tab.phase {
            Phase::Connected => Self::Connected,
            // Given up by the user, at a prompt or a certificate: ended, not failed, as the
            // tab's own card and the RDP header say it.
            Phase::Closed { .. }
            | Phase::Failed(UiError::Cancelled | UiError::CertificateRefused) => Self::Ended,
            Phase::Failed(_) => Self::Failed,
            _ => Self::Connecting,
        }
    }

    /// What a profile's row says of its sessions: an open one before one on its way,
    /// before one that failed. An ended session says nothing: the row is as if none were
    /// open.
    fn rank(self) -> Option<u8> {
        match self {
            Self::Connected => Some(3),
            Self::Connecting | Self::Reconnecting => Some(2),
            Self::Failed => Some(1),
            Self::Ended => None,
        }
    }
}

/// The state of `tab`, named by its title.
fn tab_status(tab: &Tab) -> SessionStatus {
    let title = tab.display_title().to_owned();
    match SessionState::of(tab) {
        SessionState::Reconnecting => SessionStatus::Reconnecting(title),
        SessionState::Connected => SessionStatus::Connected(title),
        SessionState::Ended => SessionStatus::Disconnected(title),
        SessionState::Failed => SessionStatus::Error(title),
        SessionState::Connecting => SessionStatus::Connecting(title),
    }
}

impl App {
    /// What the row of profile `id` shows of the sessions opened from it: the most alive
    /// of their states, nothing when none is open or all have ended.
    #[must_use]
    pub fn profile_state(&self, id: &ProfileId) -> Option<SessionState> {
        self.tabs
            .iter()
            .filter(|tab| matches!(&tab.reopen, Reopen::Profile(opened) if opened == id))
            .map(SessionState::of)
            .filter_map(|state| state.rank().map(|rank| (rank, state)))
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, state)| state)
    }

    /// The tab a single click on session `id` of the tree shows, as the C#
    /// `TreeClickActivationDecision`: none when the tab shown already holds the session in
    /// one of its panes, or when no tab does; else the first tab of the strip, in the
    /// strip's order, that holds it in any pane (the host, not the pane), else the first
    /// window a tab holding it is detached to.
    #[must_use]
    pub fn tree_click_tab(&self, id: &ProfileId) -> Option<TabId> {
        if self.shown_tab_holds(id) {
            return None;
        }
        self.strip()
            .into_iter()
            .map(|tab| tab.id)
            .find(|tab| self.tab_holds(*tab, id))
            .or_else(|| {
                self.floating()
                    .iter()
                    .map(|floating| floating.tab)
                    .find(|tab| self.tab_holds(*tab, id))
            })
    }

    /// Whether the tab shown holds session `id` in one of its panes.
    #[must_use]
    pub fn shown_tab_holds(&self, id: &ProfileId) -> bool {
        self.active
            .and_then(|active| self.host_of(active))
            .is_some_and(|host| self.tab_holds(host, id))
    }

    /// Whether the tab of the strip, or detached, `tab` holds session `id` in one of its
    /// panes.
    fn tab_holds(&self, tab: TabId, id: &ProfileId) -> bool {
        self.panes_of(tab).into_iter().any(|pane| {
            self.tab(pane)
                .is_some_and(|pane| matches!(&pane.reopen, Reopen::Profile(opened) if opened == id))
        })
    }

    /// The state of the session shown; a tool's tab is no session, and says Ready, as the
    /// C# tool tab's status (`MainViewModel.cs:1280`).
    #[must_use]
    pub fn session_status(&self) -> SessionStatus {
        self.active_tab()
            .filter(|tab| tab.tool().is_none())
            .map_or(SessionStatus::Ready, tab_status)
    }

    /// The notice of what was just done, while the session shown is as it was then.
    #[must_use]
    pub fn notice(&self) -> Option<&Notice> {
        self.notice
            .as_ref()
            .filter(|(_, then)| *then == self.shown())
            .map(|(notice, _)| notice)
    }

    /// Forgets a notice once the session shown or its state changed: it is not said again
    /// on coming back.
    pub(super) fn forget_stale_notice(&mut self) {
        if self.notice.is_some() && self.notice().is_none() {
            self.notice = None;
        }
    }

    /// Says, once unlocked, that a save dialog answered behind the lock wrote nothing.
    pub fn report_dropped_save(&mut self) {
        self.tell(Notice::SaveDroppedByLock);
    }

    /// Says `notice` while the same session is shown in the same state.
    pub(super) fn tell(&mut self, notice: Notice) {
        self.announcements
            .push(Announcement::Notice(notice.clone()), SystemTime::now());
        self.notice = Some((notice, self.shown()));
    }

    /// The answer of a text copy. A failure takes the place of the notice said when the copy
    /// was asked for; a success only takes back an earlier failure.
    pub(super) fn clipboard_written(&mut self, written: bool) {
        if !written {
            self.tell(Notice::ClipboardBusy);
        } else if matches!(self.notice, Some((Notice::ClipboardBusy, _))) {
            self.notice = None;
        }
    }

    /// The last announcements, newest first: the states the status bar said and the
    /// notices told, at most [`ANNOUNCEMENTS_KEPT`].
    pub fn announcements(&self) -> impl Iterator<Item = &Announced> {
        self.announcements.kept.iter()
    }

    /// Notes the state of the session shown, once a message is applied.
    pub(super) fn note_status(&mut self) {
        let (shown, status) = self.shown();
        self.announcements.look(shown, status, SystemTime::now());
    }

    /// The tab of the strip shown, and its state: a notice stays while the keyboard moves
    /// between the panes of its split.
    fn shown(&self) -> (Option<TabId>, SessionStatus) {
        let shown = self.shown_tab();
        (
            shown.map(|tab| tab.id),
            shown.map_or(SessionStatus::Ready, tab_status),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn told(kept: &Announcements) -> Vec<Announcement> {
        kept.kept.iter().map(|each| each.what.clone()).collect()
    }

    #[test]
    fn the_announcements_are_kept_newest_first_and_bounded() {
        let mut kept = Announcements::default();
        let count = ANNOUNCEMENTS_KEPT + 3;
        for index in 0..count {
            let port = u16::try_from(index).expect("small");
            kept.push(
                Announcement::Notice(Notice::PortCopied(port)),
                at(index as u64),
            );
        }
        assert_eq!(kept.kept.len(), ANNOUNCEMENTS_KEPT, "the oldest dropped");
        let newest = u16::try_from(count - 1).expect("small");
        assert_eq!(
            told(&kept).first(),
            Some(&Announcement::Notice(Notice::PortCopied(newest)))
        );
        let oldest = u16::try_from(count - ANNOUNCEMENTS_KEPT).expect("small");
        assert_eq!(
            told(&kept).last(),
            Some(&Announcement::Notice(Notice::PortCopied(oldest)))
        );
        assert!(
            kept.kept
                .iter()
                .zip(kept.kept.iter().skip(1))
                .all(|(newer, older)| newer.at > older.at),
            "newest first"
        );
    }

    #[test]
    fn the_same_text_twice_in_a_row_is_announced_once() {
        let mut kept = Announcements::default();
        kept.push(Announcement::Notice(Notice::BroadcastOff), at(1));
        kept.push(Announcement::Notice(Notice::BroadcastOff), at(2));
        assert_eq!(kept.kept.len(), 1);
        assert_eq!(kept.kept[0].at, at(1));
        kept.push(Announcement::Notice(Notice::AllTunnelsClosed), at(3));
        kept.push(Announcement::Notice(Notice::BroadcastOff), at(4));
        assert_eq!(kept.kept.len(), 3, "again after another");
    }

    #[test]
    fn a_change_of_state_is_announced_and_a_new_title_is_not() {
        let mut kept = Announcements::default();
        kept.look(None, SessionStatus::Ready, at(1));
        assert!(kept.kept.is_empty(), "the state at start is not news");
        let tab = Some(TabId::fresh());
        kept.look(tab, SessionStatus::Connecting("a".to_owned()), at(2));
        kept.look(tab, SessionStatus::Connected("a".to_owned()), at(3));
        kept.look(tab, SessionStatus::Connected("a: ~/src".to_owned()), at(4));
        assert_eq!(
            told(&kept),
            [
                Announcement::Status(SessionStatus::Connected("a".to_owned())),
                Announcement::Status(SessionStatus::Connecting("a".to_owned())),
            ]
        );
    }
}
