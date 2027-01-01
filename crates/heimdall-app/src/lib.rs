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

//! The application core of Heimdall, independent of any UI toolkit.
//!
//! [`App::update`] applies a [`Message`] and returns [`Effect`]s: connecting, answering a
//! question, using the clipboard, waking at a deadline, quitting. The UI layer draws the
//! state and carries out the effects; everything the application decides is testable by
//! calling `update`.

mod app;
pub mod certificate_notice;
mod certificate_pins;
pub mod citrix;
pub mod citrix_session;
pub mod citrix_terminate;
pub mod credential_guard;
pub mod credential_provider;
pub mod crypto_draft;
mod desktop;
mod driver;
pub mod elevated_shell;
mod error;
mod event;
pub mod external_edit;
pub mod external_tool;
pub mod external_url;
pub mod files;
pub mod ftp_driver;
pub mod gateway_draft;
pub mod high_contrast;
mod ids;
pub mod integrated_edit;
pub mod key_replacement;
pub mod keyboard_layout;
pub mod known_hosts_sync;
pub mod launch_state;
pub mod local_draft;
pub mod local_driver;
pub mod local_open;
pub mod local_paste;
pub mod local_properties;
pub mod loss;
pub mod macro_player;
pub mod mstsc_driver;
pub mod net_tools;
pub mod notes;
mod paste_guard;
mod post_connect;
pub mod probe_policy;
pub mod profile_draft;
pub mod proxy_draft;
pub mod putty;
pub mod putty_driver;
pub mod putty_store;
pub mod rdp_driver;
pub mod rdp_external;
pub mod rdpmanager;
pub mod reachability;
pub mod recovered_edit;
pub mod reduced_motion;
pub mod root_log;
pub mod route_test;
pub mod scheduled_form;
pub mod script_shell;
pub mod server_health;
pub mod session_crypto;
pub mod session_forward;
pub mod session_log;
pub mod share;
pub mod shared_cache;
pub mod shared_report;
pub mod shared_sessions;
mod sink;
pub mod ssh_audit_targets;
pub mod ssh_fleet_audit;
pub mod steps_draft;
pub mod sudo_edit;
pub mod sudo_mode;
pub mod telnet_driver;
mod text;
pub mod text_codec;
pub mod time_zone;
pub mod tool_packs;
pub mod tool_route;
pub mod tools;
pub mod transcript;
pub mod tunnel;
pub mod tunnel_driver;
pub mod type_ahead;
pub mod update_check;
pub mod vault_hello;
pub mod vnc_driver;
pub mod wake_on_lan;
pub mod web_console;
pub mod windows_hello;
pub mod winrm_driver;
pub mod winrm_preflight;
pub mod x11_server;

pub use app::ExternalToolMessage;
pub use app::FindProblem;
pub use app::STARTUP_SLOW_AFTER;
pub use app::SavedCredentials;
pub use app::SessionLoadNotice;
pub use app::SettingsTransferMessage;
pub use app::SystemClipboard;
pub use app::split;
pub use app::tab_group_labels;
pub use app::{ANNOUNCEMENTS_KEPT, Announced, Announcement};
pub use app::{
    AddressChange, AgentChip, App, AppConfig, BroadcastConfirmation, BroadcastMessage, BulkField,
    BulkPasswordRefusal, BulkPasswordSkips, BulkRefusal, CertificateContext, CitrixConfirmation,
    CitrixImportOutcome, ClosedTab, ConflictRow, ConnectAs, Delivery, Dialog, DropTarget, Effect,
    ElevatedPane, ElevatedState, ExportOutcome, FileKind, FilesMessage, FilterMessage,
    FloatMessage, Floating, FolderMessage, FolderNaming, ForwardMessage, GatewayBadge, HostKeyRow,
    HostKeysMessage, HostKeysOutcome, HostKeysPreview, IDLE_POLL, ImportFile, ImportSummary,
    KeyInput, LONG_MASTER_PASSWORD_CHARS, LocalConfirmation, MIN_MASTER_PASSWORD_CHARS,
    MIN_MASTER_PASSWORD_CLASSES, Message, MovedProfile, NO_FOLDER, NameAction, Notice, OpenedVault,
    OrganizationChange, PendingImport, Phase, PinDialog, PinFailure, PinMessage, PinMode,
    PointerInput, PostConnectConfirmation, ProfileCopy, ProfileKind, ProfileMenuMessage,
    ProfileSummary, Prompt, PropertiesCapabilities, PropertiesEdit, PropertiesEditMessage,
    PropertiesField, PropertiesValues, ProviderAnswer, ProviderMessage, ProviderRequest,
    QuickGroup, QuickResult, QuickRow, RDP_EXTENSION, RECENTLY_CLOSED_CAPACITY, RdpMessage,
    RdpNames, RdpOutcome, RdpPreview, RdpRow, RecentlyClosed, RecoveredBlock, RecoveredDialog,
    RecoveredRow, RecoveryStart, RemoteForwardConfirmation, ResolutionChoice, RestoreDialog,
    RestoreRow, Retry, RuleRow, SavedPasswordFate, ScriptConfirmation, SelectionMessage,
    SendConfirmation, SendTarget, SentCommand, SessionState, SessionStatus, SessionsCounts,
    SessionsMessage, SessionsPreview, SessionsRow, SessionsSource, SettingsMessage, ShareMessage,
    ShareStatus, SudoAction, SystemCredentials, Tab, TabFolderLabel, TabGroup, TabGroupAttention,
    TabGroupHeader, TabGroupKey, TabMenuMessage, TabProfile, TerminalDrop, ToolWords, TreeFilter,
    TreeRow, TrustedKey, TrustedKeys, TrustedKeysMessage, TunnelMessage, UNLOCK_SECRET_ENTRY,
    UnusableFile, UpdateMessage, UpdateStatus, VAULT_FILE_NAME, VaultDialog, VaultHelloCard,
    VaultHelloMessage, VaultHelloStatus, VaultJob, VaultMode, VaultProblem, VaultStatus,
    VaultTicket, WHEEL_LINES, bulk_password_refusal, folder_label, local_date_time,
    master_password_problem, open_vault, search_folded, should_auto_lock,
};
pub use app::{CapturedCommand, capture_platform, clean_selection, to_command_line};
pub use app::{CarriedCertificates, ImportedPreferences};
pub use app::{
    CastChoice, CastDocument, CastEffect, CastExport, CastMessage, CastNotice, CastSaved, CastStage,
};
pub use app::{EntryDraft, EntryField, EntryProblem, MacroDraft, MacroEdit, MacroProblem};
pub use app::{GatewayEntry, GatewayOverview, GatewaysMessage, MissingGateway, RoutedSession};
pub use app::{ImportActions, ProfileImportMessage, ProfileImportPreview, ProfileImportRow};
pub use app::{LINUX_LINE_SEPARATOR, WINDOWS_LINE_SEPARATOR};
pub use app::{LegacyMigrationDone, LegacyMigrationMessage};
pub use app::{MacroMenu, MacroMessage, MacroPlaying, MacroRecording};
pub use app::{MaskedCopy, MaskedCopyMessage, MaskedView};
pub use app::{NetworkScan, NetworkScanMessage, NetworkScanRow};
pub use app::{
    NotStarted, PrepareRequest, PreparedSlot, ReplacementFacts, ReplacementMessage, ReplacementView,
};
pub use app::{
    SCHEDULED_TICK, ScheduledChoice, ScheduledMessage, ScheduledNotice, local_time_text,
};
pub use app::{ToolEntryEdit, ToolEntryForm, ToolsMessage};
pub use desktop::{
    Aspect, DesktopFramebuffer, DesktopInput, DesktopPane, PointerButton, SaveState, SpecialKeys,
};
pub use driver::{AnswerRegistry, ConnectRequest, Purpose, connection_events};
pub use error::{
    CertificateProblem, KeyProblem, NetworkFailure, ProxyReason, ServerAddress, UiError,
};
pub use event::{
    Answer, CertificateDetails, ConnectionEvent, PostConnectProgress, QuestionKind, Renewal,
    ServerPasswordQuestion, StepStatus,
};
/// The quality a VNC desktop is asked at, from its toolbar's "Quality" menu.
pub use heimdall_remote::vnc::Quality as VncQuality;
pub use ids::{AttemptId, EditorId, FloatId, QuestionId, TabId};
pub use paste_guard::{PastePreview, dangerous_command};
pub use sink::InputSink;
pub use text::ascii_text;
pub use text::visible_line;
pub use text::{MAX_SERVER_TEXT_CHARS, server_report_text, server_text, visible_text};
