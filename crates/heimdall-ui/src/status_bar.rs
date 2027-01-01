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

//! The status bar along the window's foot, as the C# Heimdall's: on the left the state of
//! the session shown, or what was just done, and the shortcuts' hint; on the right the
//! tunnels' and broadcast input's buttons, then how many sessions and tunnels there are.

use heimdall_app::files::DragOutFailure;
use heimdall_app::known_hosts_sync::{MergeFailure, MergeReport};
use heimdall_app::windows_hello::HelloRefusal;
use heimdall_app::{Announced, Announcement, Notice, SessionStatus, server_text};
use heimdall_core::settings::BroadcastScope;
use iced::widget::{Button, button, container, row, text, tooltip};
use iced::{Element, Length};

use crate::ellipsis;
use crate::i18n::fl;
use crate::icons::{self, Icon, Tint};
use crate::priority_row::PriorityRow;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{
    STATUS_PILL_GAP, STATUS_PILL_HEIGHT, STATUS_PILL_MARGIN, STATUS_PILL_PADDING, font_size,
    spacing,
};

/// Room around the bar's content, as the C# `Margin="8,0"` plus the pills' `3` margins
/// above and below: the bar is as high as a pill and its margins.
const PADDING: [f32; 2] = [STATUS_PILL_MARGIN, spacing::SM];

/// Space between a button's glyph and its words, as the C#'s.
const GLYPH_GAP: f32 = 3.0;

/// Most lines a notice takes in the bar. Ten: a notice that lists the numbers of lines and
/// also says why something could not be saved or used can need up to nine at 800 px in
/// French, and every number must show. The bar still stays bounded.
const NOTICE_LINES: u8 = 10;

/// Between the forwards of a profile that could not be opened, in the one notice that says
/// them, as the C# joins them.
const PROFILE_FORWARD_SEPARATOR: &str = ", ";

/// The name of broadcast input's `scope`, `targets` the tabs marked.
#[must_use]
pub fn scope_label(scope: BroadcastScope, targets: usize) -> String {
    match scope {
        BroadcastScope::CurrentTab => fl!("ui-broadcast-scope-current"),
        BroadcastScope::AllTabs => fl!("ui-broadcast-scope-all"),
        BroadcastScope::SelectedTabs => fl!("ui-broadcast-scope-selected", count = targets),
    }
}

/// What a delete or a change of permissions of entries came to, as the C# summary says
/// it, the first failure named.
fn batch_outcome(outcome: &heimdall_app::files::BatchOutcome) -> String {
    use heimdall_app::files::{BatchKind, BatchOutcome};
    match outcome {
        BatchOutcome::Failed {
            kind,
            failed,
            total,
            first,
            reason,
            not_tried_as_root,
        } => {
            let reason = crate::texts::files_error(reason);
            let summary = match (kind, *total) {
                (BatchKind::Delete, 1) => fl!(
                    "ui-status-files-delete-failed",
                    name = first.as_str(),
                    reason = reason
                ),
                (BatchKind::Permissions, 1) => fl!(
                    "ui-status-files-permissions-failed",
                    name = first.as_str(),
                    reason = reason
                ),
                (BatchKind::Delete, _) => fl!(
                    "ui-status-files-delete-partial",
                    failed = (*failed),
                    total = (*total),
                    name = first.as_str(),
                    reason = reason
                ),
                (BatchKind::Permissions, _) => fl!(
                    "ui-status-files-permissions-partial",
                    failed = (*failed),
                    total = (*total),
                    name = first.as_str(),
                    reason = reason
                ),
            };
            if *not_tried_as_root == 0 {
                summary
            } else {
                fl!(
                    "ui-status-files-sudo-batch-stopped",
                    summary = summary,
                    count = (*not_tried_as_root)
                )
            }
        }
        BatchOutcome::Stopped { kind, done, total } => match kind {
            BatchKind::Delete => fl!(
                "ui-status-files-delete-stopped",
                done = (*done),
                total = (*total)
            ),
            BatchKind::Permissions => fl!(
                "ui-status-files-permissions-stopped",
                done = (*done),
                total = (*total)
            ),
        },
    }
}

/// Why files were not sent: a drop on a shell, or the unsent saves of external edits as a
/// lock closed their tabs. Nothing for another notice.
fn not_sent_notice(notice: &Notice) -> String {
    match notice {
        Notice::RecoveredExternalStored(name) => {
            fl!("ui-recovered-external-stored", name = name.as_str())
        }
        Notice::RecoveredExternalMaybeSent(name) => {
            fl!("ui-recovered-external-maybe-sent", name = name.as_str())
        }
        Notice::RecoveredExternalFull(name) => {
            fl!("ui-recovered-external-full", name = name.as_str())
        }
        Notice::RecoveredExternalSeveral {
            kept,
            maybe_sent,
            not_kept,
        } => {
            let mut said = Vec::new();
            if *kept > 0 {
                said.push(fl!("ui-recovered-external-several-kept", count = (*kept)));
            }
            if *maybe_sent > 0 {
                said.push(fl!(
                    "ui-recovered-external-several-maybe-sent",
                    count = (*maybe_sent)
                ));
            }
            if *not_kept > 0 {
                said.push(fl!(
                    "ui-recovered-external-several-not-kept",
                    count = (*not_kept)
                ));
            }
            said.join(" ")
        }
        Notice::RecoveredEditKeptInEditorFolder => fl!("ui-recovered-external-in-folder"),
        Notice::TerminalDropNoProfile => fl!("ui-terminal-drop-no-profile"),
        Notice::TerminalDropNoUser => fl!("ui-terminal-drop-no-user"),
        Notice::TerminalDropProfileChanged => fl!("ui-terminal-drop-profile-changed"),
        Notice::TerminalDropTabClosed => fl!("ui-terminal-drop-tab-closed"),
        Notice::TerminalDropConnectFailed => fl!("ui-terminal-drop-connect-failed"),
        Notice::TerminalDropLost => fl!("ui-terminal-drop-lost"),
        Notice::TerminalDropLocked => fl!("ui-terminal-drop-locked"),
        Notice::SaveDroppedByLock => fl!("ui-save-dropped-by-lock"),
        _ => String::new(),
    }
}

/// What a Files tab's notice says.
fn files_notice(notice: &Notice) -> String {
    match notice {
        Notice::PathCopied(path) => fl!("ui-status-path-copied", path = path.as_str()),
        Notice::FilesCut(count) => fl!("ui-status-files-cut", count = (*count)),
        Notice::FilesPasted => fl!("ui-status-files-pasted"),
        Notice::FilesPastedLeftOut(count) => {
            fl!("ui-status-files-pasted-left-out", count = (*count))
        }
        Notice::FilesEditing(name) => fl!("ui-status-files-editing", name = name.as_str()),
        Notice::FilesAutoUploaded(name) => {
            fl!("ui-status-files-auto-uploaded", name = name.as_str())
        }
        Notice::FilesSavedWithSudo(name) => {
            fl!("ui-status-files-saved-sudo", name = name.as_str())
        }
        Notice::FilesSudoMode(true) => fl!("ui-files-sudo-on"),
        Notice::FilesSudoMode(false) => fl!("ui-files-sudo-off"),
        Notice::FilesAutoUploadRefused { name, error } => fl!(
            "ui-status-files-auto-upload-refused",
            name = name.as_str(),
            reason = crate::texts::files_error(error)
        ),
        Notice::FilesCopied(count) => fl!("ui-status-files-copied", count = (*count)),
        Notice::DroppedProfiles { count, folder } => match folder {
            Some(folder) => fl!(
                "ui-status-dropped-profiles",
                count = (*count),
                folder = server_text(folder)
            ),
            None => fl!("ui-status-dropped-profiles-none", count = (*count)),
        },
        Notice::DroppedFolder(name) => {
            fl!("ui-status-dropped-folder", name = server_text(name))
        }
        Notice::DropRefused => fl!("ui-status-drop-refused"),
        Notice::Reordered {
            count,
            name,
            folder,
        } => {
            let folder = folder
                .as_deref()
                .map_or_else(|| fl!("ui-sidebar-group-none"), server_text);
            match name {
                Some(name) => fl!(
                    "ui-status-reordered-one",
                    name = server_text(name),
                    folder = folder
                ),
                None => fl!("ui-status-reordered", count = (*count), folder = folder),
            }
        }
        Notice::FolderSorted(folder) => fl!(
            "ui-status-folder-sorted",
            folder = folder
                .as_deref()
                .map_or_else(|| fl!("ui-sidebar-group-none"), server_text)
        ),
        Notice::TopLevelSorted => fl!("ui-status-top-level-sorted"),
        Notice::TopLevelSortFailed => fl!("ui-status-top-level-sort-failed"),
        Notice::PropertiesEditDiscarded(name) => {
            fl!("ui-properties-edit-discarded", name = server_text(name))
        }
        Notice::PropertiesEditProtocolChanged(name) => {
            fl!(
                "ui-properties-edit-protocol-changed",
                name = server_text(name)
            )
        }
        Notice::PropertiesEditDiscardedInvalid(name) => {
            fl!(
                "ui-properties-edit-discarded-invalid",
                name = server_text(name)
            )
        }
        Notice::PropertiesEditSessionGone => fl!("ui-properties-edit-session-gone"),
        Notice::MoveUndone => fl!("ui-status-move-undone"),
        Notice::SortUndone => fl!("ui-status-sort-undone"),
        Notice::ListingCancelled => fl!("ui-status-listing-cancelled"),
        Notice::ListingInProgress => fl!("ui-status-listing-in-progress"),
        Notice::SftpAutoOpenFailed(error) => fl!(
            "ui-status-sftp-auto-open-failed",
            reason = crate::texts::error(error)
        ),
        Notice::SftpBrowserDisabled => fl!("ui-status-sftp-browser-disabled"),
        Notice::UndoConflict => fl!("ui-status-undo-conflict"),
        Notice::NothingToUndo => fl!("ui-status-nothing-to-undo"),
        Notice::WakeOnLan(Ok(())) => fl!("ui-status-wake-on-lan-sent"),
        Notice::WakeOnLan(Err(reason)) => {
            fl!("ui-status-wake-on-lan-failed", reason = reason.as_str())
        }
        Notice::FilesDuplicated => fl!("ui-status-files-duplicated"),
        Notice::FilesBatch(outcome) => batch_outcome(outcome),
        _ => not_sent_notice(notice),
    }
}

/// What carrying the settings did, as the C# messages say it.
fn settings_notice(notice: &Notice) -> String {
    match notice {
        Notice::SettingsExported => fl!("ui-status-settings-exported"),
        Notice::SettingsExportFailed(reason) => {
            fl!("ui-status-settings-export-failed", reason = reason.as_str())
        }
        Notice::SettingsImported(count) => fl!("ui-status-settings-imported", count = (*count)),
        Notice::SettingsImportNothing => fl!("ui-status-settings-import-nothing"),
        Notice::SettingsImportInvalid | Notice::SettingsImportNewer => {
            fl!("ui-status-settings-import-invalid")
        }
        Notice::SettingsImportFailed(reason) => {
            fl!("ui-status-settings-import-failed", reason = reason.as_str())
        }
        _ => String::new(),
    }
}

/// How saving the server's files ended, in the bar's words.
fn save_ended(end: heimdall_rdp::SaveEnd) -> String {
    match end {
        heimdall_rdp::SaveEnd::Saved(count) => fl!("ui-status-rdp-files-saved", count = count),
        heimdall_rdp::SaveEnd::Failed { saved, total } => fl!(
            "ui-status-rdp-files-save-failed",
            saved = saved,
            total = total
        ),
        heimdall_rdp::SaveEnd::Cancelled { saved, total } => fl!(
            "ui-status-rdp-files-save-cancelled",
            saved = saved,
            total = total
        ),
        heimdall_rdp::SaveEnd::Refused(heimdall_rdp::SaveRefusal::TooManyEntries) => fl!(
            "ui-status-rdp-files-not-saved-too-many",
            count = heimdall_rdp::MAX_COPY_ENTRIES
        ),
        heimdall_rdp::SaveEnd::Refused(heimdall_rdp::SaveRefusal::TooLarge) => fl!(
            "ui-status-rdp-files-not-saved-too-large",
            size = crate::texts::size(heimdall_rdp::MAX_COPY_BYTES)
        ),
        heimdall_rdp::SaveEnd::Refused(heimdall_rdp::SaveRefusal::UnknownSize) => {
            fl!("ui-status-rdp-files-not-saved-unknown-size")
        }
    }
}

/// What the bar says of a Citrix application's launch.
fn citrix_notice(notice: &Notice) -> String {
    match notice {
        Notice::CitrixLaunching => fl!("ui-status-citrix-launching"),
        Notice::CitrixLaunched(name) => {
            fl!("ui-status-citrix-launched", name = server_text(name))
        }
        Notice::CitrixRefused(refusal) => crate::texts::citrix_refusal(refusal),
        _ => String::new(),
    }
}

/// What the bar says of an RDP profile opened in Remote Desktop Connection, or not.
fn rdp_external_notice(notice: &Notice) -> String {
    use heimdall_app::rdp_external::ExternalRefusal;
    match notice {
        Notice::RdpExternalLaunched {
            name,
            gateway: None,
        } => fl!("ui-status-rdp-external-launched", name = server_text(name)),
        Notice::RdpExternalLaunched {
            name,
            gateway: Some(gateway),
        } => fl!(
            "ui-status-rdp-external-launched-gateway",
            name = server_text(name),
            gateway = server_text(gateway)
        ),
        Notice::RdpExternalLaunchedThrough { name, gateway } => fl!(
            "ui-status-rdp-external-launched-through",
            name = server_text(name),
            gateway = server_text(gateway)
        ),
        Notice::RdpExternalRefused(refusal) => match refusal {
            ExternalRefusal::NotWindows => fl!("ui-status-rdp-external-not-windows"),
            ExternalRefusal::Gateway(error) => fl!(
                "ui-status-rdp-external-gateway",
                reason = crate::texts::error(error)
            ),
            ExternalRefusal::Forward(reason) => {
                fl!(
                    "ui-status-rdp-external-forward",
                    reason = server_text(reason)
                )
            }
            ExternalRefusal::NotFound => fl!("ui-status-rdp-external-not-found"),
            ExternalRefusal::NotWritten(reason) => fl!(
                "ui-status-rdp-external-not-written",
                reason = server_text(reason)
            ),
            ExternalRefusal::NotStarted(reason) => fl!(
                "ui-status-rdp-external-not-started",
                reason = server_text(reason)
            ),
        },
        _ => String::new(),
    }
}

/// Which hops signed in without their chosen agent key, and why, a gateway named.
fn unused_keys_text(unused: &[heimdall_ssh::ChosenKeyUnused]) -> String {
    let said: Vec<String> = unused
        .iter()
        .map(|unused| {
            let reason = match unused.failure {
                heimdall_ssh::ChosenKeyFailure::Refused => fl!("ui-status-agent-key-refused"),
                heimdall_ssh::ChosenKeyFailure::NotSigned => {
                    fl!("ui-status-agent-key-not-signed")
                }
                heimdall_ssh::ChosenKeyFailure::NotAccepted => {
                    fl!("ui-status-agent-key-not-accepted")
                }
            };
            match &unused.gateway {
                Some(name) => fl!(
                    "ui-status-agent-key-at-gateway",
                    name = server_text(name),
                    reason = reason
                ),
                None => reason,
            }
        })
        .collect();
    said.join(" ")
}

/// What the bar says of an SSH profile opened in `PuTTY`, or not, and of its X server.
fn putty_notice(notice: &Notice) -> String {
    use heimdall_app::putty::PuttyRefusal;
    match notice {
        Notice::PuttyLaunched(name) => {
            fl!("ui-status-putty-launched", name = server_text(name))
        }
        Notice::PuttyLaunchedThrough { name, gateway } => fl!(
            "ui-status-putty-launched-through",
            name = server_text(name),
            gateway = server_text(gateway)
        ),
        Notice::X11ServerNotFound => fl!("ui-status-x11-server-not-found"),
        Notice::PuttyRefused(refusal) => match refusal {
            PuttyRefusal::Gateway(error) => fl!(
                "ui-status-putty-gateway",
                reason = crate::texts::error(error)
            ),
            PuttyRefusal::Forward(reason) => {
                fl!("ui-status-putty-forward", reason = server_text(reason))
            }
            PuttyRefusal::InvalidHost => fl!("ui-status-putty-invalid-host"),
            PuttyRefusal::InvalidUsername => fl!("ui-status-putty-invalid-username"),
            PuttyRefusal::KeyFile(path) => fl!(
                "ui-status-putty-key-file",
                path = server_text(&path.display().to_string())
            ),
            PuttyRefusal::HostKey(error) => fl!(
                "ui-status-putty-host-key",
                reason = crate::texts::error(error)
            ),
            PuttyRefusal::ProxyUnsupported => fl!("ui-status-putty-proxy"),
            PuttyRefusal::ChosenAgentKey => fl!("ui-status-putty-chosen-agent-key"),
            PuttyRefusal::StrictPolicy => fl!("ui-status-putty-strict-policy"),
            PuttyRefusal::Policy(error) => fl!(
                "ui-status-putty-policy",
                reason = crate::texts::error(error)
            ),
            PuttyRefusal::NotFound => fl!("ui-status-putty-not-found"),
            PuttyRefusal::NotStarted(reason) => {
                fl!("ui-status-putty-not-started", reason = server_text(reason))
            }
        },
        _ => String::new(),
    }
}

/// What the bar says of a desktop: its size, or the files copied not offered to it.
fn desktop_notice(notice: &Notice) -> String {
    match notice {
        Notice::ResolutionReconnected => fl!("ui-status-resolution-reconnected"),
        Notice::ResolutionScaled => fl!("ui-resolution-larger-than-window"),
        Notice::StabilizationSkipped => fl!("ui-status-stabilization-skipped"),
        Notice::RdpCompressionOff => fl!("ui-status-rdp-compression-off"),
        Notice::RdpFilesTooMany => fl!(
            "ui-status-rdp-files-too-many",
            count = heimdall_rdp::MAX_COPY_ENTRIES
        ),
        Notice::RdpFilesTooLarge => fl!(
            "ui-status-rdp-files-too-large",
            size = crate::texts::size(heimdall_rdp::MAX_COPY_BYTES)
        ),
        Notice::RdpFilesSaveEnded(end) => save_ended(*end),
        _ => String::new(),
    }
}

/// What the status bar says of a scheduled connection.
fn scheduled_notice(notice: &heimdall_app::ScheduledNotice) -> String {
    use heimdall_app::ScheduledNotice;
    match notice {
        ScheduledNotice::Triggered(name) => {
            fl!("ui-status-scheduled-triggered", name = server_text(name))
        }
        ScheduledNotice::Failed { name, failure } => fl!(
            "ui-status-scheduled-failed",
            reason = crate::texts::scheduled_failure(*failure, name)
        ),
        ScheduledNotice::Refused { name, refusal } => fl!(
            "ui-status-scheduled-refused",
            name = server_text(name),
            reason = crate::texts::scheduled_refusal(*refusal)
        ),
        ScheduledNotice::Suspended { name, failures } => fl!(
            "ui-status-scheduled-suspended",
            name = server_text(name),
            count = (*failures)
        ),
        ScheduledNotice::Added(name) => {
            fl!("ui-status-scheduled-added", name = server_text(name))
        }
        ScheduledNotice::Updated(name) => {
            fl!("ui-status-scheduled-updated", name = server_text(name))
        }
        ScheduledNotice::Deleted(name) => {
            fl!("ui-status-scheduled-deleted", name = server_text(name))
        }
        ScheduledNotice::Deferred(name) => {
            fl!("ui-status-scheduled-deferred", name = server_text(name))
        }
    }
}

/// What the left of the bar says; `targets` the tabs marked for broadcast input.
#[must_use]
#[expect(clippy::too_many_lines, reason = "one arm per notice")]
pub fn status_text(status: &SessionStatus, notice: Option<&Notice>, targets: usize) -> String {
    if let Some(notice) = notice {
        return match notice {
            Notice::Copied(copied) => fl!("ui-status-copied", text = copied.as_str()),
            Notice::FolderCreated(path) => fl!("ui-status-folder-created", path = path.as_str()),
            notice @ (Notice::PathCopied(_)
            | Notice::FilesCut(_)
            | Notice::FilesPasted
            | Notice::FilesPastedLeftOut(_)
            | Notice::FilesEditing(_)
            | Notice::FilesAutoUploaded(_)
            | Notice::FilesSavedWithSudo(_)
            | Notice::FilesSudoMode(_)
            | Notice::FilesAutoUploadRefused { .. }
            | Notice::FilesCopied(_)
            | Notice::DroppedProfiles { .. }
            | Notice::DroppedFolder(_)
            | Notice::DropRefused
            | Notice::Reordered { .. }
            | Notice::FolderSorted(_)
            | Notice::TopLevelSorted
            | Notice::TopLevelSortFailed
            | Notice::PropertiesEditDiscarded(_)
            | Notice::PropertiesEditProtocolChanged(_)
            | Notice::PropertiesEditDiscardedInvalid(_)
            | Notice::PropertiesEditSessionGone
            | Notice::MoveUndone
            | Notice::SortUndone
            | Notice::ListingCancelled
            | Notice::ListingInProgress
            | Notice::SftpAutoOpenFailed(_)
            | Notice::SftpBrowserDisabled
            | Notice::RecoveredExternalStored(_)
            | Notice::RecoveredExternalMaybeSent(_)
            | Notice::RecoveredExternalFull(_)
            | Notice::RecoveredEditKeptInEditorFolder
            | Notice::RecoveredExternalSeveral { .. }
            | Notice::TerminalDropNoProfile
            | Notice::TerminalDropNoUser
            | Notice::TerminalDropProfileChanged
            | Notice::TerminalDropConnectFailed
            | Notice::TerminalDropTabClosed
            | Notice::TerminalDropLost
            | Notice::TerminalDropLocked
            | Notice::SaveDroppedByLock
            | Notice::UndoConflict
            | Notice::NothingToUndo
            | Notice::WakeOnLan(_)
            | Notice::FilesBatch(_)
            | Notice::FilesDuplicated) => files_notice(notice),
            notice @ (Notice::MacroNothingRecorded
            | Notice::MacroSaved(_)
            | Notice::MacroDeleted(_)
            | Notice::MacroEnded { .. }) => crate::macros_view::notice(notice),
            Notice::NoteOpened(name) => fl!("ui-status-note-opened", name = server_text(name)),
            Notice::RemoteForwardDeclined(name) => {
                fl!(
                    "ui-status-remote-forward-declined",
                    name = server_text(name)
                )
            }
            Notice::ProfileForwardFailed(failures) => fl!(
                "ui-status-profile-forward-failed",
                items = failures
                    .iter()
                    .map(|failure| {
                        fl!(
                            "ui-status-profile-forward-item",
                            item = failure.item.as_str(),
                            reason = crate::texts::error(&failure.reason)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(PROFILE_FORWARD_SEPARATOR)
            ),
            Notice::ReconnectNeedsRemoteForward(name) => fl!(
                "ui-status-reconnect-needs-remote-forward",
                name = server_text(name)
            ),
            Notice::LegacyMigrationReoffered => fl!("ui-status-legacy-migration-reoffered"),
            Notice::LegacyMigrationReofferFailed => {
                fl!("ui-status-legacy-migration-reoffer-failed")
            }
            Notice::NoteFailed(reason) => {
                fl!("ui-status-note-failed", reason = server_text(reason))
            }
            notice @ (Notice::SettingsExported
            | Notice::SettingsExportFailed(_)
            | Notice::SettingsImported(_)
            | Notice::SettingsImportNothing
            | Notice::SettingsImportInvalid
            | Notice::SettingsImportNewer
            | Notice::SettingsImportFailed(_)) => settings_notice(notice),
            Notice::SshPolicyNotUpdated => fl!("ui-status-ssh-policy-not-updated"),
            Notice::SshPolicyNotRecorded => fl!("ui-status-ssh-policy-not-recorded"),
            Notice::SshPolicyKept => fl!("ui-ssh-policy-kept"),
            Notice::SshPolicyRefused(reason) => {
                fl!(
                    "ui-status-ssh-policy-refused",
                    reason = crate::texts::error(reason)
                )
            }
            Notice::GatewayDeleted(name) => {
                fl!("ui-status-gateway-deleted", name = server_text(name))
            }
            Notice::GatewaysReassigned(count) => {
                fl!("ui-status-gateways-reassigned", count = (*count))
            }
            Notice::GatewaysCleared(count) => fl!("ui-status-gateways-cleared", count = (*count)),
            Notice::GatewaysUnchanged => fl!("ui-status-gateways-unchanged"),
            Notice::TranscriptStarted(path) => {
                fl!("ui-status-transcript-started", path = path.as_str())
            }
            Notice::Cast(notice) => crate::cast_export::notice_text(notice),
            Notice::TranscriptStopped => fl!("ui-status-transcript-stopped"),
            Notice::TranscriptFailed(reason) => {
                fl!("ui-status-transcript-failed", reason = reason.as_str())
            }
            Notice::BroadcastOn(scope) => {
                fl!("ui-broadcast-on", scope = scope_label(*scope, targets))
            }
            Notice::BroadcastOff => fl!("ui-broadcast-off"),
            Notice::ResolutionInvalid => fl!("ui-resolution-custom-invalid"),
            Notice::ResolutionSaved => fl!("ui-resolution-save-default-done"),
            Notice::ResolutionSaveUnavailable => fl!("ui-resolution-save-default-unavailable"),
            Notice::ReachabilityThroughProxy => fl!("ui-status-reachability-proxy"),
            Notice::ReachabilityTesting { host, port } => fl!(
                "ui-status-reachability-testing",
                host = server_text(host),
                port = (*port)
            ),
            Notice::Reachable { host, port, millis } => fl!(
                "ui-status-reachability-success",
                host = server_text(host),
                port = (*port),
                millis = (*millis)
            ),
            Notice::Unreachable {
                host,
                port,
                failure,
            } => fl!(
                "ui-status-reachability-failed",
                host = server_text(host),
                port = (*port),
                reason = crate::address_test_view::reason(failure)
            ),
            notice @ (Notice::TunnelOpened { .. }
            | Notice::TunnelProxyOpened(_)
            | Notice::TunnelRemoteOpened { .. }
            | Notice::TunnelFailed(_)
            | Notice::TunnelPresetRefused(_)
            | Notice::TunnelClosed { .. }
            | Notice::AllTunnelsClosed
            | Notice::TunnelReconnected(_)
            | Notice::TunnelReconnectStopped { .. }
            | Notice::SessionForwardOpened(_)
            | Notice::SessionForwardClosed(_)
            | Notice::SessionForwardSaved(_)
            | Notice::SessionForwardSaveUnavailable
            | Notice::PortCopied(_)) => {
                crate::tunnels_view::notice_text(notice).unwrap_or_default()
            }
            Notice::CredentialLookupWaiting => fl!("ui-status-lookup-waiting"),
            Notice::Bookmarked(path) => fl!("ui-files-bookmark-added", path = path.as_str()),
            Notice::BookmarkRemoved(path) => {
                fl!("ui-files-bookmark-removed", path = path.as_str())
            }
            Notice::BookmarkNotSaved => fl!("ui-files-bookmark-not-saved"),
            Notice::FavoriteSaveFailed => fl!("ui-status-favorite-save-failed"),
            Notice::ToolPackRefused { pack, by_policy } => {
                crate::tools::packs::refusal_text(*pack, *by_policy)
            }
            Notice::BulkPortUpdated(count) => fl!("ui-status-bulk-port-updated", count = (*count)),
            Notice::BulkPortUnchanged => fl!("ui-status-bulk-port-unchanged"),
            Notice::BulkGatewayUpdated(0) => fl!("ui-status-bulk-gateway-unchanged"),
            Notice::BulkGatewayUpdated(count) => {
                fl!("ui-status-bulk-gateway-updated", count = (*count))
            }
            Notice::BulkUsernameUpdated(count) => {
                fl!("ui-status-bulk-username-updated", count = (*count))
            }
            Notice::BulkUsernameUnchanged => fl!("ui-status-bulk-username-unchanged"),
            Notice::BulkPasswordUpdated {
                count,
                winrm_skipped,
            } => {
                let updated = fl!("ui-status-bulk-password-updated", count = (*count));
                if *winrm_skipped == 0 {
                    updated
                } else {
                    fl!(
                        "ui-status-bulk-password-updated-with-skipped",
                        updated = updated,
                        skipped = fl!("ui-bulk-password-skipped-winrm", count = (*winrm_skipped))
                    )
                }
            }
            Notice::BulkPasswordPartial { count, total } => fl!(
                "ui-status-bulk-password-partial",
                count = (*count),
                total = (*total)
            ),
            Notice::BulkPasswordWinRmSkipped(count) => {
                fl!("ui-bulk-password-skipped-winrm", count = (*count))
            }
            Notice::KnownHostsExported {
                count,
                path,
                skipped,
            } => {
                let exported = fl!(
                    "ui-status-known-hosts-exported",
                    count = (*count),
                    path = path.as_str()
                );
                if *skipped == 0 {
                    exported
                } else {
                    let left_out = fl!("ui-status-known-hosts-export-skipped", count = (*skipped));
                    format!("{exported} {left_out}")
                }
            }
            Notice::KnownHostsExportFailed(detail) if detail.is_empty() => {
                fl!("ui-status-known-hosts-export-no-home")
            }
            Notice::KnownHostsExportFailed(detail) => {
                fl!(
                    "ui-status-known-hosts-export-failed",
                    detail = detail.as_str()
                )
            }
            Notice::StartupStillReading => fl!("ui-startup-reading-known-hosts"),
            Notice::Revocations(report) => revocations_text(report),
            Notice::SplitMaxPanesReached(max) => fl!("ui-split-max-panes-reached", max = (*max)),
            Notice::DetachSplitRefused => fl!("ui-status-detach-split-refused"),
            Notice::ScreenshotCopied => fl!("ui-status-screenshot-copied"),
            Notice::ScreenshotFailed => fl!("ui-status-screenshot-failed"),
            Notice::KeyReplacementBeforeExit => fl!("ui-status-key-replacement-exit"),
            Notice::ClipboardBusy => fl!("ui-status-clipboard-busy"),
            Notice::SecretCopyFailed => fl!("ui-status-secret-copy-failed"),
            Notice::MaskedCopyCopied => fl!("ui-masked-copy-copied"),
            Notice::MaskedCopyNoTerminal => fl!("ui-masked-copy-no-terminal"),
            Notice::CaptureNothingSelected => fl!("ui-status-capture-nothing-selected"),
            Notice::FileDialogFailed(said) => said.clone(),
            // As the C# toast after its Send keys menu.
            Notice::KeysSent(keys) => fl!(
                "ui-status-keys-sent",
                keys = crate::texts::special_keys(*keys)
            ),
            Notice::KeysNotSent => fl!("ui-status-keys-not-sent"),
            Notice::Share(share) => crate::share_view::notice_text(share),
            Notice::FingerprintCopied(server) => {
                fl!("ui-status-fingerprint-copied", server = server.as_str())
            }
            Notice::HostKeyRemoved(server) => {
                fl!("ui-status-host-key-removed", server = server.as_str())
            }
            Notice::CertificateForgotten(server) => {
                fl!("ui-status-certificate-forgotten", server = server.as_str())
            }
            Notice::ServerCertificatesForgotten(server) => {
                fl!(
                    "ui-status-server-certificates-forgotten",
                    server = server.as_str()
                )
            }
            Notice::ProviderNoPassword(name) => {
                fl!("ui-status-provider-no-password", name = name.as_str())
            }
            Notice::ProviderFailed { program, reason } => fl!(
                "ui-status-provider-failed",
                detail = crate::provider_view::launch_reason_text(program, *reason)
            ),
            Notice::ProviderTimedOut {
                program,
                milliseconds,
            } => {
                let milliseconds: u64 = *milliseconds;
                fl!(
                    "ui-status-provider-timed-out",
                    program = program.as_str(),
                    milliseconds = milliseconds
                )
            }
            Notice::ProviderStoreUnreadable => fl!(
                "ui-status-provider-failed",
                detail = crate::provider_view::credential_store_unreadable_text()
            ),
            Notice::ProviderOutputTooLong(name) => {
                fl!("ui-status-provider-output-too-long", name = name.as_str())
            }
            Notice::ProviderUnquotableValue { placeholder, name } => fl!(
                "ui-status-provider-unquotable-value",
                placeholder = placeholder.as_str(),
                name = name.as_str()
            ),
            Notice::ProviderOptionLikeValue { placeholder, name } => fl!(
                "ui-status-provider-option-like-value",
                placeholder = placeholder.as_str(),
                name = name.as_str()
            ),
            Notice::WindowsHelloRefused(refusal) => match refusal {
                HelloRefusal::Unavailable => fl!("ui-status-windows-hello-unavailable"),
                HelloRefusal::NotVerified => fl!("ui-status-windows-hello-failed"),
                HelloRefusal::Cancelled => fl!("ui-status-windows-hello-cancelled"),
            },
            Notice::CredentialGuardRequired => fl!("ui-status-credential-guard-required"),
            Notice::Scheduled(notice) => scheduled_notice(notice),
            Notice::VaultHelloEnrolAgainFailed => fl!("ui-status-vault-hello-enrol-again-failed"),
            Notice::LinkNotAFolder(name) => {
                fl!("ui-status-link-not-a-folder", name = name.as_str())
            }
            Notice::WinRmGatewayNtlm => fl!("ui-status-winrm-gateway-ntlm"),
            Notice::ExplorerHoldsNoFiles => fl!("ui-status-explorer-no-files"),
            Notice::DragOutFailed(failure) => match failure {
                DragOutFailure::SeveralFolders => fl!("ui-status-drag-out-several-folders"),
                DragOutFailure::Unavailable => fl!("ui-status-drag-out-unavailable"),
                DragOutFailure::Refused(reason) => {
                    fl!("ui-status-drag-out-failed", reason = reason.as_str())
                }
            },
            notice @ (Notice::ResolutionReconnected
            | Notice::ResolutionScaled
            | Notice::StabilizationSkipped
            | Notice::RdpCompressionOff
            | Notice::RdpFilesTooMany
            | Notice::RdpFilesTooLarge
            | Notice::RdpFilesSaveEnded(_)) => desktop_notice(notice),
            Notice::WinRmCertificateSkipped => fl!("ui-status-winrm-certificate-skipped"),
            Notice::FtpCleartext { host, port } => fl!(
                "ui-status-ftp-cleartext",
                host = host.as_str(),
                port = port.to_string()
            ),
            notice @ (Notice::CitrixLaunching
            | Notice::CitrixLaunched(_)
            | Notice::CitrixRefused(_)) => citrix_notice(notice),
            notice @ (Notice::RdpExternalLaunched { .. }
            | Notice::RdpExternalLaunchedThrough { .. }
            | Notice::RdpExternalRefused(_)) => rdp_external_notice(notice),
            Notice::WebOpened(name) => fl!("ui-status-web-opened", name = server_text(name)),
            // The browser names the tunnel, not the console: said, as the C# SOCKS route
            // had no such effect to warn of.
            Notice::WebOpenedThrough { name, port } => fl!(
                "ui-status-web-opened-through",
                name = server_text(name),
                port = port.to_string()
            ),
            Notice::WebRefused(refusal) => crate::texts::web_refusal(refusal),
            Notice::UnknownTool(tool) => fl!("ui-status-tool-unknown", tool = server_text(tool)),
            Notice::CertificateNotes(notes) => crate::certificate_view::notes_text(notes),
            Notice::ChosenKeyUnused(unused) => unused_keys_text(unused),
            notice @ (Notice::PuttyLaunched(_)
            | Notice::PuttyLaunchedThrough { .. }
            | Notice::PuttyRefused(_)
            | Notice::X11ServerNotFound) => putty_notice(notice),
            notice @ (Notice::ExternalToolStarted(_) | Notice::ExternalToolFailed { .. }) => {
                crate::external_tools_view::notice(notice)
            }
            Notice::BroadcastScope(scope) => {
                fl!(
                    "ui-broadcast-scope-status",
                    scope = scope_label(*scope, targets)
                )
            }
        };
    }
    let (name, state) = match status {
        SessionStatus::Ready => return fl!("ui-status-ready"),
        SessionStatus::Connected(name) => {
            return fl!("ui-status-connected", name = name.as_str());
        }
        SessionStatus::Connecting(name) => (name, fl!("ui-status-connecting")),
        SessionStatus::Reconnecting(name) => (name, fl!("ui-status-reconnecting")),
        SessionStatus::Disconnected(name) => (name, fl!("ui-status-disconnected")),
        SessionStatus::Error(name) => (name, fl!("ui-status-error")),
    };
    fl!("ui-status-state", name = name.as_str(), state = state)
}

/// [`status_text`], led by `tool`, the name of the tool whose tab is shown, when the bar says
/// nothing but that it is ready: the C# bar's "Hash Generator: Ready. ...". A notice or the
/// state of a session is said as it is.
#[must_use]
pub fn status_text_in(
    tool: Option<&str>,
    status: &SessionStatus,
    notice: Option<&Notice>,
    targets: usize,
) -> String {
    let said = status_text(status, notice, targets);
    match tool {
        Some(tool) if notice.is_none() && *status == SessionStatus::Ready => {
            fl!("ui-status-state", name = tool, state = said)
        }
        _ => said,
    }
}

/// What the bar said with `what`: a state of the session shown, or a notice.
#[must_use]
pub fn announcement_text(what: &Announcement, targets: usize) -> String {
    match what {
        Announcement::Status(status) => status_text(status, None, targets),
        Announcement::Notice(notice) => status_text(&SessionStatus::Ready, Some(notice), targets),
    }
}

/// What Ctrl+Shift+A copies for a screen reader, one plain line each: what the bar says
/// `now`, then each of the `announced`, newest first, with its time. What the C# live
/// region announced, read back.
#[must_use]
pub fn status_report<'a>(
    now: &str,
    announced: impl IntoIterator<Item = &'a Announced>,
    targets: usize,
) -> String {
    let lines = announced.into_iter().filter_map(|each| {
        let said = announcement_text(&each.what, targets);
        (!said.is_empty()).then(|| fl!("ui-status-report-line", time = each.clock(), text = said))
    });
    std::iter::once(fl!("ui-status-report-now", text = now))
        .chain(lines)
        .collect::<Vec<_>>()
        .join("\n")
}

/// What the right of the bar says: the sessions, and how many of them the search shows
/// while it filters.
#[must_use]
pub fn count_text(shown: usize, total: usize, filtering: bool) -> String {
    if filtering {
        fl!("ui-status-sessions-filtered", shown = shown, count = total)
    } else {
        fl!("ui-status-sessions", count = total)
    }
}

/// Everything the startup merge of the revocations has to tell, one sentence after the
/// other, so that no part hides another.
pub(crate) fn revocations_text(report: &MergeReport) -> String {
    let path = report.source.display().to_string();
    let mut parts = Vec::new();
    match &report.failure {
        Some(MergeFailure::Unusable(detail)) => parts.push(fl!(
            "ui-status-revocations-policy-unusable",
            detail = detail.as_str()
        )),
        Some(MergeFailure::NotWritten(detail)) => parts.push(fl!(
            "ui-status-revocations-not-saved",
            detail = detail.as_str()
        )),
        Some(MergeFailure::Panicked(detail)) => parts.push(fl!(
            "ui-status-revocations-not-merged",
            detail = detail.as_str()
        )),
        None => {}
    }
    if report.unread.count > 0 {
        let lines: Vec<String> = report
            .unread
            .lines
            .iter()
            .map(ToString::to_string)
            .collect();
        parts.push(fl!(
            "ui-status-revocations-lines",
            count = report.unread.count,
            path = path.as_str(),
            lines = lines.join(", ")
        ));
    }
    if report.source_unreadable {
        parts.push(fl!(
            "ui-status-revocations-source-unreadable",
            path = path.as_str()
        ));
    }
    if report.home_unknown {
        parts.push(fl!("ui-status-revocations-home-unknown"));
    }
    parts.join(" ")
}

/// A button of the bar's right, a pill as the C#'s: `icon` in `tint` before `label`, its
/// action its caller's. A pill is [`STATUS_PILL_HEIGHT`] high, its words centred in it.
#[must_use]
pub fn glyph_button(icon: Icon, tint: Tint, label: Element<'_, Message>) -> Button<'_, Message> {
    button(
        container(
            row![icons::icon(icon, tint, font_size::CAPTION), label]
                .spacing(GLYPH_GAP)
                .align_y(iced::Alignment::Center),
        )
        .center_y(Length::Fill),
    )
    .padding(STATUS_PILL_PADDING)
    .height(STATUS_PILL_HEIGHT)
    .style(styles::status_pill)
}

/// What the left of the bar draws of `said`. At rest it keeps to one line; a notice wraps on
/// [`NOTICE_LINES`] at most, its whole text in a tooltip.
fn message<'a>(said: String, notice: bool) -> Element<'a, Message> {
    let drawn = ellipsis::text(said.clone())
        .size(font_size::CAPTION)
        .style(text::secondary);
    if !notice {
        return drawn.into();
    }
    styles::tip(
        drawn.max_lines(NOTICE_LINES),
        text(said)
            .size(font_size::CAPTION)
            .wrapping(text::Wrapping::WordOrGlyph),
        tooltip::Position::Top,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip)
    .into()
}

/// The bar: `left`, a `notice` of what was just done or the state at rest, and the shortcuts'
/// hint, then at the right `controls`, the tunnels' and broadcast input's, and `sessions` and
/// `tunnels` counted, as the C# runs say them. The right keeps its width: the left has the
/// room that remains, the hint giving way before the message.
#[must_use]
pub fn view(
    left: String,
    notice: bool,
    controls: Element<'_, Message>,
    sessions: String,
    tunnels: String,
) -> Element<'_, Message> {
    // The counter is plain dim text, as the C#'s (`TextSecondaryBrush`, no fill, no border),
    // not a pill like the buttons beside it.
    let counts = container(
        row![
            text(sessions).size(font_size::CAPTION),
            text(fl!("ui-status-separator")).size(font_size::CAPTION),
            text(tunnels).size(font_size::CAPTION),
        ]
        .align_y(iced::Alignment::Center),
    )
    .padding(STATUS_PILL_PADDING)
    .center_y(Length::Fixed(STATUS_PILL_HEIGHT))
    .style(styles::status_counter);
    let said = PriorityRow::new(STATUS_PILL_GAP)
        .push(0, message(left, notice))
        .push(1, crate::shortcuts_view::hint(font_size::SMALL_CAPTION));
    // The C# status bar: the window's background, its edge above it.
    let bar = container(
        row![
            // The one part that fills: laid out after the right, in what it leaves.
            container(said).width(Length::Fill),
            controls,
            counts,
        ]
        .spacing(STATUS_PILL_GAP)
        .align_y(iced::Alignment::Center)
        .width(Length::Fill),
    )
    .padding(PADDING)
    .width(Length::Fill)
    .style(styles::bar);
    iced::widget::column![styles::edge_line(), bar].into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str) -> String {
        name.to_owned()
    }

    #[test]
    fn a_run_over_several_entries_is_summed_up_as_the_csharp_says_it() {
        use heimdall_app::files::{BatchKind, BatchOutcome, FilesError};

        let said = |outcome: BatchOutcome| {
            status_text(&SessionStatus::Ready, Some(&Notice::FilesBatch(outcome)), 0)
        };
        let failed = |kind, failed, total| BatchOutcome::Failed {
            kind,
            failed,
            total,
            first: "logs".to_owned(),
            reason: FilesError::Exists,
            not_tried_as_root: 0,
        };
        let one = said(failed(BatchKind::Delete, 1, 1));
        assert!(one.starts_with("Could not delete \"logs\": "), "{one}");
        let some = said(failed(BatchKind::Delete, 2, 5));
        assert!(
            some.starts_with("2 items out of 5 could not be deleted. First, \"logs\": "),
            "{some}"
        );
        let single = said(failed(BatchKind::Permissions, 1, 3));
        assert!(
            single.starts_with("Permissions could not be changed on 1 item out of 3."),
            "{single}"
        );
        let stopped = said(BatchOutcome::Failed {
            kind: BatchKind::Delete,
            failed: 4,
            total: 4,
            first: "logs".to_owned(),
            reason: FilesError::SudoPasswordRejected,
            not_tried_as_root: 3,
        });
        assert!(
            stopped.ends_with("Root was not tried again for the 3 remaining items that needed it."),
            "{stopped}"
        );
        let one_left = said(BatchOutcome::Failed {
            kind: BatchKind::Delete,
            failed: 2,
            total: 2,
            first: "logs".to_owned(),
            reason: FilesError::SudoPasswordRejected,
            not_tried_as_root: 1,
        });
        assert!(
            one_left.ends_with("Root was not tried again for the 1 remaining item that needed it."),
            "{one_left}"
        );
        assert_eq!(
            said(BatchOutcome::Stopped {
                kind: BatchKind::Delete,
                done: 1,
                total: 4
            }),
            "Deletion cancelled: 1 of 4 items deleted."
        );
    }

    #[test]
    fn a_scheduled_connection_says_the_server_it_opens_and_why_it_did_not() {
        use heimdall_app::ScheduledNotice;
        use heimdall_core::scheduled::{FailureKind, RefusalKind};

        let said = |notice: ScheduledNotice| {
            status_text(&SessionStatus::Ready, Some(&Notice::Scheduled(notice)), 0)
        };
        assert_eq!(
            said(ScheduledNotice::Triggered(named("web"))),
            "Scheduled task triggered. Connecting to web..."
        );
        let failed = |failure| {
            said(ScheduledNotice::Failed {
                name: named("web"),
                failure,
            })
        };
        assert_eq!(
            failed(FailureKind::ProfileNotFound),
            "Scheduled task error: Server \"web\" not found"
        );
        assert_eq!(
            failed(FailureKind::NameNotFound),
            failed(FailureKind::ProfileNotFound)
        );
        for failure in [
            FailureKind::NameAmbiguous,
            FailureKind::CredentialUnavailable,
            FailureKind::VerificationRequired,
            FailureKind::ConfirmationRequired,
            FailureKind::SessionLimit,
            FailureKind::ConnectionFailed,
        ] {
            assert!(
                failed(failure).starts_with("Scheduled task error: "),
                "{failure:?}"
            );
        }
        assert_eq!(
            said(ScheduledNotice::Refused {
                name: named("Tool"),
                refusal: RefusalKind::LocalProgram
            }),
            "Scheduled task error: a schedule does not open \"Tool\": it is a local shell or program"
        );
        for refusal in [
            RefusalKind::ExternalClient,
            RefusalKind::RdGateway,
            RefusalKind::Citrix,
            RefusalKind::WebConsole,
            RefusalKind::ToolEntry,
            RefusalKind::WinRmNoAccount,
            RefusalKind::WinRmPasswordNotStored,
            RefusalKind::X11Forwarding,
            RefusalKind::StepsNotApproved,
            RefusalKind::RemoteForwardNotApproved,
            RefusalKind::FilesBrowserOff,
        ] {
            let text = said(ScheduledNotice::Refused {
                name: named("web"),
                refusal,
            });
            assert!(
                text.starts_with("Scheduled task error: a schedule does not open \"web\": "),
                "{text}"
            );
        }
        assert_eq!(
            said(ScheduledNotice::Suspended {
                name: named("web"),
                failures: 3
            }),
            "The scheduled task for web was turned off after 3 failures in a row"
        );
        assert_eq!(
            said(ScheduledNotice::Deferred(named("web"))),
            "The scheduled connection to web waits for the workspace to be unlocked"
        );
    }

    #[test]
    fn an_rdp_profile_opened_in_remote_desktop_connection_is_said_with_its_reason() {
        use heimdall_app::rdp_external::ExternalRefusal;

        let said = |notice: Notice| status_text(&SessionStatus::Ready, Some(&notice), 0);
        assert_eq!(
            said(Notice::RdpExternalLaunched {
                name: named("dc"),
                gateway: None,
            }),
            "External client launched: dc opened in Remote Desktop Connection."
        );
        let gateway = said(Notice::RdpExternalLaunched {
            name: named("dc"),
            gateway: Some(named("rdg.lab")),
        });
        assert!(
            gateway.contains("rdg.lab")
                && gateway.ends_with("opened in Remote Desktop Connection."),
            "{gateway}"
        );
        assert_eq!(
            said(Notice::RdpExternalLaunchedThrough {
                name: named("dc"),
                gateway: named("bastion"),
            }),
            "External client launched: dc opened in Remote Desktop Connection through the SSH gateway bastion."
        );
        assert_eq!(
            said(Notice::RdpExternalRefused(ExternalRefusal::Gateway(
                heimdall_app::UiError::Cancelled
            )))
            .split_once(':')
            .map(|(head, _)| head),
            Some("Remote Desktop Connection was not opened, its SSH gateway not reached")
        );
        assert!(
            said(Notice::RdpExternalRefused(ExternalRefusal::Forward(named(
                "address in use"
            ))))
            .ends_with("address in use")
        );
        assert_eq!(
            said(Notice::RdpExternalRefused(ExternalRefusal::NotStarted(
                named("denied")
            ))),
            "mstsc.exe did not start: denied"
        );
        for refusal in [
            ExternalRefusal::NotWindows,
            ExternalRefusal::NotFound,
            ExternalRefusal::NotWritten(named("full")),
        ] {
            assert!(!said(Notice::RdpExternalRefused(refusal)).is_empty());
        }
    }

    #[test]
    fn an_ssh_profile_opened_in_putty_is_said_with_its_reason() {
        use heimdall_app::putty::PuttyRefusal;

        let said = |notice: Notice| status_text(&SessionStatus::Ready, Some(&notice), 0);
        assert_eq!(
            said(Notice::PuttyLaunched(named("web"))),
            "External client launched: web opened in PuTTY."
        );
        assert_eq!(
            said(Notice::PuttyLaunchedThrough {
                name: named("web"),
                gateway: named("bastion"),
            }),
            "External client launched: web opened in PuTTY through the SSH gateway bastion."
        );
        assert_eq!(
            said(Notice::PuttyRefused(PuttyRefusal::Gateway(
                heimdall_app::UiError::Cancelled
            )))
            .split_once(':')
            .map(|(head, _)| head),
            Some("PuTTY was not opened, its SSH gateway not reached")
        );
        assert!(
            said(Notice::PuttyRefused(PuttyRefusal::Forward(named(
                "address in use"
            ))))
            .ends_with("address in use")
        );
        assert_eq!(
            said(Notice::X11ServerNotFound),
            "No X11 server found. Install VcXsrv or Xming for X11 forwarding support."
        );
        assert_eq!(
            said(Notice::PuttyRefused(PuttyRefusal::InvalidUsername)),
            "Invalid SSH username (rejected by input validation)."
        );
        assert!(
            said(Notice::PuttyRefused(PuttyRefusal::NotStarted(named(
                "denied"
            ))))
            .ends_with("denied")
        );
        for refusal in [
            PuttyRefusal::InvalidHost,
            PuttyRefusal::KeyFile(std::path::PathBuf::from("keys/id")),
            PuttyRefusal::HostKey(heimdall_app::UiError::Cancelled),
            PuttyRefusal::NotFound,
        ] {
            assert!(!said(Notice::PuttyRefused(refusal)).is_empty());
        }
    }

    #[test]
    fn a_passed_over_agent_key_says_why_and_names_its_gateway() {
        use heimdall_ssh::{ChosenKeyFailure, ChosenKeyUnused};

        let said = |gateway: Option<&str>, failure| {
            let unused = ChosenKeyUnused {
                gateway: gateway.map(named),
                failure,
            };
            let notice = Notice::ChosenKeyUnused(vec![unused]);
            status_text(&SessionStatus::Ready, Some(&notice), 0)
        };
        let refused = said(None, ChosenKeyFailure::Refused);
        assert!(refused.contains("the server refused it"), "{refused}");
        let unsigned = said(None, ChosenKeyFailure::NotSigned);
        assert!(unsigned.contains("the agent did not sign"), "{unsigned}");
        let unaccepted = said(None, ChosenKeyFailure::NotAccepted);
        assert!(unaccepted.contains("does not accept keys"), "{unaccepted}");
        let gateway = said(Some("JUMP"), ChosenKeyFailure::Refused);
        assert!(gateway.starts_with("At the gateway JUMP: "), "{gateway}");
    }

    #[test]
    fn a_reachability_test_is_said_as_the_csharp_status_line() {
        let said = |notice: Notice| status_text(&SessionStatus::Ready, Some(&notice), 0);
        assert_eq!(
            said(Notice::ReachabilityTesting {
                host: "web.lab".to_owned(),
                port: 22,
            }),
            "Testing web.lab:22 ..."
        );
        assert_eq!(
            said(Notice::Reachable {
                host: "web.lab".to_owned(),
                port: 22,
                millis: 4,
            }),
            "web.lab:22 reachable in 4 ms"
        );
        assert_eq!(
            said(Notice::Unreachable {
                host: "web.lab".to_owned(),
                port: 22,
                failure: heimdall_app::reachability::Unreached::DnsNoResults,
            }),
            "web.lab:22 unreachable: DNS lookup returned no addresses."
        );
    }

    #[test]
    fn how_saving_the_servers_files_ended_is_said() {
        let said = |end| {
            status_text(
                &SessionStatus::Ready,
                Some(&Notice::RdpFilesSaveEnded(end)),
                0,
            )
        };
        assert_eq!(
            said(heimdall_rdp::SaveEnd::Saved(3)),
            "Server's files saved: 3."
        );
        assert_eq!(
            said(heimdall_rdp::SaveEnd::Failed { saved: 1, total: 4 }),
            "Server's files not all saved: 1 of 4 saved before it failed."
        );
        assert_eq!(
            said(heimdall_rdp::SaveEnd::Refused(
                heimdall_rdp::SaveRefusal::UnknownSize
            )),
            "Server's files not saved: the server did not say their size."
        );
    }

    #[test]
    fn files_not_offered_to_a_desktop_are_said_with_the_limit_they_pass() {
        let said = |notice: Notice| status_text(&SessionStatus::Ready, Some(&notice), 0);
        assert_eq!(
            said(Notice::RdpCompressionOff),
            "The server sent compressed data this client could not read: compression is off for this connection."
        );
        assert_eq!(
            said(Notice::RdpFilesTooMany),
            "Files not copied to the server: one copy takes 10000 files and folders at most."
        );
        assert_eq!(
            said(Notice::RdpFilesTooLarge),
            "Files not copied to the server: one copy takes 2.0 GiB at most."
        );
    }

    #[test]
    fn a_tool_tab_leads_the_ready_line_with_its_name() {
        let ready = status_text(&SessionStatus::Ready, None, 0);
        assert_eq!(
            status_text_in(Some("Hash Generator"), &SessionStatus::Ready, None, 0),
            format!("Hash Generator: {ready}"),
            "as the C# bar's prefix"
        );
        assert_eq!(
            status_text_in(None, &SessionStatus::Ready, None, 0),
            ready,
            "no tool, no prefix"
        );
        let said = status_text(
            &SessionStatus::Ready,
            Some(&Notice::Copied("x".to_owned())),
            0,
        );
        assert_eq!(
            status_text_in(
                Some("Hash Generator"),
                &SessionStatus::Ready,
                Some(&Notice::Copied("x".to_owned())),
                0
            ),
            said,
            "a notice is said as it is"
        );
    }

    #[test]
    fn the_left_says_the_csharp_sentences() {
        assert_eq!(
            status_text(&SessionStatus::Ready, None, 0),
            "Ready. Select a session or open a tool to get started."
        );
        assert_eq!(
            status_text(&SessionStatus::Connected(named("web")), None, 0),
            "Connected to: web"
        );
        for (status, said) in [
            (
                SessionStatus::Connecting(named("web")),
                "web: Connecting...",
            ),
            (
                SessionStatus::Reconnecting(named("web")),
                "web: Reconnecting...",
            ),
            (
                SessionStatus::Disconnected(named("web")),
                "web: Disconnected",
            ),
            (SessionStatus::Error(named("web")), "web: Error"),
        ] {
            assert_eq!(status_text(&status, None, 0), said);
        }
        let status = SessionStatus::Connected(named("web"));
        assert_eq!(
            status_text(&status, Some(&Notice::Copied(named("web.lab"))), 0),
            "Copied to clipboard: web.lab",
            "a notice first"
        );
        assert_eq!(
            status_text(
                &status,
                Some(&Notice::FolderCreated(named("Prod/Archive"))),
                0
            ),
            "Folder \"Prod/Archive\" created."
        );
        for (notice, said) in [
            (
                Notice::BroadcastOn(BroadcastScope::CurrentTab),
                "Broadcast mode ON - Current tab",
            ),
            (
                Notice::BroadcastOn(BroadcastScope::AllTabs),
                "Broadcast mode ON - All tabs",
            ),
            (
                Notice::BroadcastOn(BroadcastScope::SelectedTabs),
                "Broadcast mode ON - Selected tabs (2)",
            ),
            (Notice::BroadcastOff, "Broadcast mode OFF"),
            (
                Notice::BroadcastScope(BroadcastScope::SelectedTabs),
                "Broadcast scope: Selected tabs (2)",
            ),
        ] {
            assert_eq!(status_text(&status, Some(&notice), 2), said);
        }
    }

    #[test]
    fn the_status_report_says_now_then_each_announcement_newest_first_with_its_time() {
        use std::time::{Duration, UNIX_EPOCH};

        let announced = |what, seconds| Announced {
            what,
            at: UNIX_EPOCH + Duration::from_secs(seconds),
        };
        let newer = announced(Announcement::Notice(Notice::BroadcastOff), 90);
        let older = announced(
            Announcement::Status(SessionStatus::Connected(named("web"))),
            30,
        );
        let report = status_report("Broadcast mode OFF", [&newer, &older], 0);
        assert_eq!(
            report,
            format!(
                "Now: Broadcast mode OFF
{} Broadcast mode OFF
{} Connected to: web",
                newer.clock(),
                older.clock()
            )
        );
        assert_eq!(status_report("Ready", [], 0), "Now: Ready", "nothing yet");
    }

    #[test]
    fn the_right_counts_the_sessions_and_those_a_search_shows() {
        assert_eq!(count_text(1, 1, false), "1 session");
        assert_eq!(
            count_text(0, 3, false),
            "3 sessions",
            "no search: all of them"
        );
        assert_eq!(count_text(1, 3, true), "1 of 3 sessions");
        assert_eq!(count_text(0, 1, true), "0 of 1 session");
    }

    #[test]
    fn the_startup_merge_says_every_part_and_that_a_panic_is_not_enforced() {
        let report = MergeReport {
            source: "/home/ops/.ssh/known_hosts".into(),
            failure: Some(MergeFailure::Panicked("boom".to_owned())),
            unread: heimdall_ssh::UnreadRevocations::of("@revoked x\n@revoked y\n"),
            source_unreadable: true,
            home_unknown: false,
            authorities: Vec::new(),
        };
        let said = status_text(
            &SessionStatus::Ready,
            Some(&Notice::Revocations(Box::new(report))),
            0,
        );
        for part in [
            "may not be enforced in this session",
            "boom",
            "lines 1, 2",
            "exists but cannot be read",
            "/home/ops/.ssh/known_hosts",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }

    #[test]
    fn a_failed_save_and_an_unusable_file_of_rules_each_have_their_words() {
        for (failure, words) in [
            (
                MergeFailure::NotWritten("disk full".to_owned()),
                "could not be saved: disk full",
            ),
            (
                MergeFailure::Unusable("line 3".to_owned()),
                "no SSH connection is made until it is fixed: line 3",
            ),
        ] {
            let report = MergeReport {
                failure: Some(failure),
                ..MergeReport::default()
            };
            let said = status_text(
                &SessionStatus::Ready,
                Some(&Notice::Revocations(Box::new(report))),
                0,
            );
            assert!(said.contains(words), "{words}: {said}");
        }
    }
}
