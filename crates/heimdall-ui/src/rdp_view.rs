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

//! "Import .rdp files" in the window, as the C# one: files picked in the system's open
//! dialog or dropped on the window, then a preview of each, a choice for each name taken,
//! then what was imported.

use std::fmt;
use std::path::{Path, PathBuf};

use heimdall_app::{
    Dialog, Message as AppMessage, MovedProfile, RDP_EXTENSION, RdpMessage, RdpNames, RdpPreview,
    RdpRow, SavedPasswordFate, text_codec,
};
use heimdall_core::import::rdp_file::{Conflict, MAX_FILE_BYTES, Refusal};
use heimdall_core::import::trust::KeptSetting;
use iced::widget::{Column, button, checkbox, column, container, pick_list, row, text};
use iced::{Element, Length};

use crate::file_dialog::{self, FileDialog, Picked};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Tallest the list of files grows before it scrolls.
const ROWS_HEIGHT: f32 = 320.0;

/// Widths of the columns: tick, source, name, host, status, conflict.
const COLUMNS: [f32; 6] = [50.0, 170.0, 170.0, 170.0, 240.0, 150.0];

/// Every choice for a name taken, as the C# list offers them.
const CONFLICTS: [ConflictChoice; 3] = [
    ConflictChoice(Conflict::Skip),
    ConflictChoice(Conflict::Replace),
    ConflictChoice(Conflict::AutoRename),
];

/// A choice for a name taken, named in the user's language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConflictChoice(pub(crate) Conflict);

impl fmt::Display for ConflictChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&conflict_name(self.0))
    }
}

fn conflict_name(conflict: Conflict) -> String {
    match conflict {
        Conflict::Skip => fl!("ui-rdp-conflict-skip"),
        Conflict::Replace => fl!("ui-rdp-conflict-replace"),
        Conflict::AutoRename => fl!("ui-rdp-conflict-rename"),
    }
}

/// The words the import writes into names, in the user's language.
#[must_use]
pub fn names() -> RdpNames {
    RdpNames {
        rename: fl!("ui-rdp-rename", name = "{name}", n = "{n}"),
        fallback: fl!("ui-rdp-fallback-name"),
    }
}

/// The files the user picks in the open dialog, once it closes; none when cancelled.
pub type Pick = file_dialog::Pick<Vec<PathBuf>>;

/// Opens the system's open dialog for `.rdp` files, several at once, over `parent`.
#[must_use]
pub fn pick(title: String, filter: String, parent: Option<&dyn iced::window::Window>) -> Pick {
    let mut dialog = FileDialog::new()
        .set_title(title)
        .add_filter(filter, &[RDP_EXTENSION]);
    if let Some(parent) = parent {
        dialog = dialog.set_parent(parent);
    }
    dialog.pick_files()
}

/// The picked files read; `None` when none was picked.
///
/// # Errors
///
/// Why no dialog could be shown.
pub async fn read_picked(pick: Pick) -> Picked<Vec<(PathBuf, Result<String, String>)>> {
    match pick.await? {
        Some(paths) => Ok(Some(read_all(paths).await)),
        None => Ok(None),
    }
}

/// Each file's text, or its path and why it could not be read: a file bigger than the C#
/// limit is not read at all. The text is decoded as the C# `File.ReadAllTextAsync` decodes
/// it (`RdpImportService.cs:156`): mstsc saves a file in UTF-16LE with its byte order mark.
pub async fn read_all(paths: Vec<PathBuf>) -> Vec<(PathBuf, Result<String, String>)> {
    let mut read = Vec::with_capacity(paths.len());
    for path in paths {
        let text = read_file(&path).await;
        read.push((path, text));
    }
    read
}

async fn read_file(path: &Path) -> Result<String, String> {
    let reason = |error: &dyn fmt::Display| format!("{}: {error}", path.display());
    let size = tokio::fs::metadata(path)
        .await
        .map_err(|error| reason(&error))?
        .len();
    if size > MAX_FILE_BYTES {
        return Err(reason(&format_args!("{size} > {MAX_FILE_BYTES} bytes")));
    }
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|error| reason(&error))?;
    text_codec::decode_as_read_all_text(&bytes)
        .map_err(|undecodable| reason(&format_args!("{undecodable:?}")))
}

fn app(message: RdpMessage) -> Message {
    Message::App(AppMessage::Rdp(message))
}

fn cell<'a>(value: impl Into<String>, width: f32) -> Element<'a, Message> {
    container(
        text(value.into())
            .size(font_size::BODY)
            .wrapping(text::Wrapping::None),
    )
    .width(width)
    .clip(true)
    .into()
}

/// The preview, as the C# `RdpImportDialog`.
#[must_use]
pub fn preview(preview: &RdpPreview) -> Element<'_, Message> {
    let (chosen, files, conflicts, passwords) = preview.counts();
    let header = row![
        cell("", COLUMNS[0]),
        cell(fl!("ui-rdp-column-source"), COLUMNS[1]),
        cell(fl!("ui-rdp-column-name"), COLUMNS[2]),
        cell(fl!("ui-rdp-column-host"), COLUMNS[3]),
        cell(fl!("ui-rdp-column-status"), COLUMNS[4]),
        cell(fl!("ui-rdp-column-conflict"), COLUMNS[5]),
    ];
    let rows = Column::with_children(
        preview
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| file_row(index, row)),
    )
    .spacing(2.0);
    let mut content = column![
        crate::dialog_parts::list_title(fl!("ui-rdp-title")),
        crate::dialog_parts::note(fl!(
            "ui-rdp-summary",
            chosen = chosen,
            files = files,
            conflicts = conflicts,
            passwords = passwords
        )),
    ]
    .spacing(spacing::SM);
    if !preview.unreadable.is_empty() {
        content = content.push(
            text(fl!("ui-rdp-unreadable", count = preview.unreadable.len())).size(font_size::BODY),
        );
    }
    let mut choices = row![
        button(text(fl!("ui-rdp-select-all")).size(font_size::BODY))
            .padding(crate::tokens::BUTTON_PADDING)
            .style(styles::secondary)
            .on_press(app(RdpMessage::ChooseAll(true))),
        button(text(fl!("ui-rdp-select-none")).size(font_size::BODY))
            .padding(crate::tokens::BUTTON_PADDING)
            .style(styles::secondary)
            .on_press(app(RdpMessage::ChooseAll(false))),
    ]
    .spacing(spacing::SM)
    .align_y(iced::Alignment::Center);
    if conflicts > 0 {
        choices = choices.push(text(fl!("ui-rdp-apply-all")).size(font_size::BODY));
        for choice in CONFLICTS {
            choices = choices.push(
                button(text(choice.to_string()).size(font_size::BODY))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press(app(RdpMessage::ConflictAll(choice.0))),
            );
        }
    }
    content
        .push(choices)
        .push(header)
        .push(styles::scroll(rows).height(ROWS_HEIGHT))
        .push(crate::dialog_parts::buttons([
            crate::dialog_parts::cancel(),
            crate::dialog_parts::confirm(
                fl!("ui-rdp-import-button"),
                preview
                    .can_import()
                    .then_some(Message::App(AppMessage::ConfirmDialog)),
            ),
        ]))
        .width(Length::Shrink)
        .into()
}

fn file_row(index: usize, row: &RdpRow) -> Element<'_, Message> {
    let source = row
        .source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let host = row
        .patch
        .as_ref()
        .map(|patch| format!("{}:{}", patch.host, patch.port))
        .unwrap_or_default();
    let tick: Element<'_, Message> = if row.patch.is_ok() {
        checkbox(row.chosen)
            .style(styles::checkbox)
            .on_toggle(move |_| app(RdpMessage::Choose(index)))
            .into()
    } else {
        checkbox(false).style(styles::checkbox).into()
    };
    let conflict: Element<'_, Message> = if row.conflict_with.is_some() {
        pick_list(
            CONFLICTS,
            Some(ConflictChoice(row.conflict)),
            move |choice| app(RdpMessage::Conflict(index, choice.0)),
        )
        .style(styles::pick_list)
        .menu_style(styles::menu)
        .text_size(font_size::BODY)
        .into()
    } else {
        text("").into()
    };
    row![
        container(tick).width(COLUMNS[0]),
        cell(source, COLUMNS[1]),
        cell(row.name.clone(), COLUMNS[2]),
        cell(host, COLUMNS[3]),
        // Several things can be said of a file: they wrap rather than be cut.
        container(text(status(row)).size(font_size::BODY)).width(COLUMNS[4]),
        container(conflict).width(COLUMNS[5]),
    ]
    .align_y(iced::Alignment::Center)
    .into()
}

/// What the C# status column says of a file.
#[must_use]
pub fn status(row: &RdpRow) -> String {
    let mut said = Vec::new();
    match &row.patch {
        Err(Refusal::InvalidAddress) => said.push(fl!("ui-rdp-status-invalid-address")),
        Err(Refusal::NeedsRdGateway) => said.push(fl!("ui-rdp-status-rd-gateway")),
        Ok(_) => {}
    }
    if let Some(with) = &row.conflict_with {
        said.push(fl!("ui-rdp-status-conflict", name = with.as_str()));
    }
    if row.password {
        said.push(fl!("ui-rdp-status-password"));
    }
    if row.partial {
        said.push(fl!("ui-rdp-status-partial"));
    }
    // The C# preview flags a file that turns NLA off, and what the import will turn off.
    if row.turns_nla_off() {
        said.push(fl!("ui-rdp-status-nla-off"));
    }
    if !row.reset.is_empty() {
        said.push(fl!(
            "ui-rdp-status-reset",
            switches = crate::texts::trust_switches(&row.reset)
        ));
    }
    if row.unknown > 0 {
        said.push(fl!("ui-rdp-status-unknown", count = row.unknown));
    }
    if let Some(moved) = &row.moved {
        said.push(fl!(
            "ui-rdp-status-moved",
            from = moved.from.as_str(),
            to = moved.to.as_str()
        ));
    }
    if row.saved_password == SavedPasswordFate::Cleared {
        said.push(fl!("ui-rdp-status-clears-password"));
    }
    // Last: a whole sentence, with its full stop.
    if let Some((profile, settings)) = &row.kept {
        said.push(kept_line(profile, settings));
    }
    said.join(", ")
}

/// The line of a replaced profile that keeps `settings` as saved here.
fn kept_line(profile: &str, settings: &[KeptSetting]) -> String {
    fl!(
        "ui-import-kept-as-saved",
        profile = profile,
        settings = crate::texts::kept_settings(settings)
    )
}

/// The lines of a replaced profile that now points elsewhere: its address, then its password.
fn moved_lines(moved: &MovedProfile) -> Vec<String> {
    let profile = moved.name.as_str();
    let mut lines = Vec::new();
    if let Some(address) = &moved.address {
        lines.push(fl!(
            "ui-rdp-done-moved",
            profile = profile,
            from = address.from.as_str(),
            to = address.to.as_str()
        ));
    }
    match moved.password {
        SavedPasswordFate::Untouched => {}
        SavedPasswordFate::Cleared => {
            lines.push(fl!("ui-rdp-done-password-cleared", profile = profile));
        }
        SavedPasswordFate::NotCleared => {
            lines.push(fl!("ui-rdp-done-password-not-cleared", profile = profile));
        }
    }
    lines
}

/// What the import said when it ended, or that it found nothing: the lines under the title.
#[must_use]
pub fn report_lines(dialog: &Dialog) -> Option<Vec<String>> {
    match dialog {
        Dialog::RdpDone(done) => {
            let mut lines = vec![fl!(
                "ui-rdp-done",
                imported = done.imported,
                replaced = done.replaced,
                renamed = done.renamed,
                skipped = done.skipped,
                passwords = done.passwords
            )];
            // Per profile, the redirections turned off, as the other imports' summaries.
            lines.extend(done.reset.iter().map(|(name, switches)| {
                fl!(
                    "ui-import-trust-switches-off",
                    profile = name.as_str(),
                    switches = crate::texts::trust_switches(switches)
                )
            }));
            lines.extend(
                done.kept
                    .iter()
                    .map(|(name, settings)| kept_line(name, settings)),
            );
            lines.extend(done.moved.iter().flat_map(moved_lines));
            Some(lines)
        }
        Dialog::RdpNothing { unreadable } => {
            let mut lines = vec![fl!("ui-rdp-nothing")];
            if !unreadable.is_empty() {
                lines.push(fl!("ui-rdp-unreadable", count = unreadable.len()));
            }
            Some(lines)
        }
        _ => None,
    }
}
