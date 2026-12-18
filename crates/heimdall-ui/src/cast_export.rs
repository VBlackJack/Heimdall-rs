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

//! Exporting a `.cast` recording, as the C# `CastRecordingExporter`: the dialog that asks
//! whether to mask the secrets (masked is the default button and what Enter answers), the
//! serialization off the UI thread, the system's save dialog held by the main window, and the
//! file written readable by its owner alone: an unmasked recording holds whatever the server
//! echoed, and a masked one is best effort.

use std::path::Path;
use std::sync::Arc;

use heimdall_app::{
    CastChoice, CastDocument, CastEffect, CastExport, CastMessage, CastNotice, CastSaved,
    CastStage, Message as AppMessage,
};
use heimdall_core::cast::CAST_EXTENSION;
use heimdall_core::tools::private_file::write_private;
use iced::widget::{column, text};
use iced::{Element, Task, window};

use crate::dialog_parts::{self, Severity};
use crate::file_dialog::FileDialog;
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::spacing;

/// The dialog over `state`.
#[must_use]
pub fn dialog(state: &CastExport) -> Element<'_, Message> {
    let question = if state.from_kept {
        fl!("ui-cast-export-message-kept")
    } else {
        fl!("ui-cast-export-message")
    };
    let mut content = column![
        text(question),
        dialog_parts::warning_card(fl!("ui-cast-export-best-effort")),
    ]
    .spacing(spacing::SM);
    if state.truncated {
        content = content.push(dialog_parts::hint(fl!("ui-cast-export-truncated")));
    }
    let mut mask = dialog_parts::action(fl!("ui-cast-export-mask"), styles::primary);
    let mut unmasked = dialog_parts::action(fl!("ui-cast-export-unmasked"), styles::secondary);
    match state.stage {
        CastStage::Asking => {
            mask = mask.on_press(Message::App(AppMessage::Cast(CastMessage::Choose(
                CastChoice::Mask,
            ))));
            unmasked = unmasked.on_press(Message::App(AppMessage::Cast(CastMessage::Choose(
                CastChoice::Unmasked,
            ))));
        }
        CastStage::Working => {
            content = content.push(dialog_parts::hint(fl!("ui-cast-export-working")));
        }
    }
    dialog_parts::form(
        dialog_parts::header(
            Severity::Warning,
            dialog_parts::title(fl!("ui-cast-export-title")),
        ),
        content,
        dialog_parts::buttons([dialog_parts::cancel(), unmasked, mask]),
    )
}

/// Does what the application asks of the window for a recording.
pub fn run(effect: CastEffect, main: Option<window::Id>) -> Task<Message> {
    match effect {
        CastEffect::Serialize {
            run,
            recorder,
            mask,
        } => Task::future(async move {
            let serialized = tokio::task::spawn_blocking(move || {
                recorder.to_file(mask).map(|file| CastDocument {
                    text: Arc::new(zeroize::Zeroizing::new(file.document)),
                    title: file.title,
                })
            })
            .await;
            Message::App(AppMessage::Cast(match serialized {
                Ok(outcome) => CastMessage::Serialized { run, outcome },
                Err(_) => CastMessage::SerializeFailed { run },
            }))
        }),
        CastEffect::Save {
            serial,
            file_name,
            document,
            events,
        } => save(serial, file_name, document, events, main),
    }
}

/// Asks where to save `document`, over the main window, then writes it there.
fn save(
    serial: u64,
    file_name: String,
    document: Arc<zeroize::Zeroizing<String>>,
    events: usize,
    main: Option<window::Id>,
) -> Task<Message> {
    let (title, filter) = (
        fl!("ui-cast-export-save-title"),
        fl!("ui-cast-export-filter"),
    );
    crate::shell::main_window_task(main)
        .then(move |id| {
            let (title, filter, name) = (title.clone(), filter.clone(), file_name.clone());
            let dialog = move || {
                FileDialog::new()
                    .set_title(title)
                    .set_file_name(name)
                    .add_filter(filter, &[CAST_EXTENSION])
            };
            match id {
                Some(id) => window::run(id, move |window| dialog().set_parent(window).save_file()),
                None => Task::done(dialog().save_file()),
            }
        })
        .then(move |pick| {
            let document = Arc::clone(&document);
            Task::future(pick).then(move |picked| {
                let saved = |outcome| {
                    Task::done(Message::App(AppMessage::Cast(CastMessage::Saved {
                        serial,
                        outcome,
                    })))
                };
                match picked {
                    Ok(Some(path)) => {
                        let document = Arc::clone(&document);
                        Task::future(async move {
                            let written = tokio::task::spawn_blocking(move || {
                                write(&path, &document, events)
                            })
                            .await
                            .unwrap_or_else(|error| CastSaved::Failed(error.to_string()));
                            Message::App(AppMessage::Cast(CastMessage::Saved {
                                serial,
                                outcome: written,
                            }))
                        })
                    }
                    Ok(None) => saved(CastSaved::Cancelled),
                    Err(unavailable) => saved(CastSaved::Failed(unavailable.message())),
                }
            })
        })
}

/// Writes `document` at `path`, UTF-8 without a byte order mark, readable by its owner alone.
fn write(path: &Path, document: &str, events: usize) -> CastSaved {
    match write_private(path, document.as_bytes()) {
        Ok(()) => CastSaved::Written {
            path: path.display().to_string(),
            events,
        },
        Err(error) => CastSaved::Failed(error.to_string()),
    }
}

/// What the status bar says of `notice`.
#[must_use]
pub fn notice_text(notice: &CastNotice) -> String {
    match notice {
        CastNotice::Started => fl!("ui-status-cast-started"),
        CastNotice::EmptyNotKept => fl!("ui-status-cast-empty"),
        CastNotice::Kept(name) => fl!("ui-status-cast-kept", name = name.as_str()),
        CastNotice::CapReached => fl!("ui-status-cast-cap"),
        CastNotice::Saved { path, events } => {
            fl!(
                "ui-status-cast-saved",
                path = path.as_str(),
                events = (*events)
            )
        }
        CastNotice::SaveCancelled => fl!("ui-status-cast-cancelled"),
        CastNotice::Refused(rule) => fl!(
            "ui-status-cast-refused",
            rule = crate::masked_copy_view::rule_label(rule)
        ),
        CastNotice::TooLarge => fl!("ui-status-cast-too-large"),
        CastNotice::Failed(reason) => fl!("ui-status-cast-failed", reason = reason.as_str()),
        CastNotice::NotPrepared => fl!("ui-status-cast-not-prepared"),
    }
}

#[cfg(test)]
mod tests;
