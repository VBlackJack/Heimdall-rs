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

//! "Import OpenSSH config" in the window, as the C# one: the file picked in the system's
//! open dialog, from `~/.ssh`, then its preview, a row per server to tick, what was read
//! differently or left out below, then what was imported.

use std::path::{Path, PathBuf};

use heimdall_app::{
    Dialog, Message as AppMessage, SessionsMessage, SessionsPreview, SessionsRow, SessionsSource,
};
use heimdall_core::import::openssh::{
    self, Code, Diagnostic, ExpandError, GatewayStep, Level, Parsed, Status,
};
use heimdall_core::import::putty;
use heimdall_core::paths;
use iced::widget::{Column, checkbox, column, container, row, text, tooltip};
use iced::{Element, Length, Theme};

use crate::file_dialog::{self, FileDialog};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Bytes in a MiB, to say the size limit of a configuration as a person counts it.
const BYTES_PER_MIB: u64 = 1024 * 1024;

/// The file OpenSSH reads, offered first.
const CONFIG_FILE_NAME: &str = "config";

/// Tallest the list of servers grows before it scrolls.
const ROWS_HEIGHT: f32 = 300.0;

/// Tallest the diagnostics grow before they scroll.
const DIAGNOSTICS_HEIGHT: f32 = 130.0;

/// Widths of the columns: tick, alias, host, port, user, key, gateway chain, status.
const COLUMNS: [f32; 8] = [50.0, 130.0, 160.0, 55.0, 100.0, 130.0, 250.0, 85.0];

/// The file the user picks in the open dialog, once it closes; `None` when cancelled.
pub type Pick = file_dialog::Pick<PathBuf>;

/// Opens the system's open dialog titled `title`, in `~/.ssh` offering `config`, over
/// `parent` when there is one, as the C# `OpenFileDialog`.
#[must_use]
pub fn pick(title: String, parent: Option<&dyn iced::window::Window>) -> Pick {
    let mut dialog = FileDialog::new()
        .set_title(title)
        .set_file_name(CONFIG_FILE_NAME);
    if let Some(folder) = paths::home_dir()
        .map(|home| home.join(paths::OPENSSH_FOLDER))
        .filter(|folder| folder.is_dir())
    {
        dialog = dialog.set_directory(folder);
    }
    if let Some(parent) = parent {
        dialog = dialog.set_parent(parent);
    }
    dialog.pick_file()
}

/// The picked file read with the files it includes, and parsed, or why that could not be
/// done, or why no dialog could be shown; `None` when none was picked.
pub async fn read_parsed(pick: Pick) -> Option<Result<Parsed, String>> {
    match pick.await {
        Ok(Some(path)) => Some(parse_file(path).await),
        Ok(None) => None,
        Err(unavailable) => Some(Err(unavailable.message())),
    }
}

/// The file at `path` and the files it includes, parsed off the window's thread: following
/// an `Include` asks the file system many times.
///
/// # Errors
///
/// The path and why the file could not be read, or that it is too large.
pub async fn parse_file(path: PathBuf) -> Result<Parsed, String> {
    let home = paths::home_dir();
    tokio::task::spawn_blocking(move || {
        openssh::parse_file(&path, home.as_deref()).map_err(describe)
    })
    .await
    .unwrap_or_else(|error| Err(error.to_string()))
}

/// Why the file read first could not be given, in the user's language.
fn describe(error: ExpandError) -> String {
    match error {
        ExpandError::Unreadable { path, reason } => format!("{}: {reason}", path.display()),
        ExpandError::NotAFile { path } => {
            fl!("ui-openssh-not-file", path = path.display().to_string())
        }
        ExpandError::Insecure { path } => {
            fl!("ui-openssh-insecure", path = path.display().to_string())
        }
        ExpandError::TooLarge { path, limit } => {
            let mebibytes = limit / BYTES_PER_MIB;
            fl!(
                "ui-openssh-too-large",
                path = path.display().to_string(),
                limit = mebibytes
            )
        }
    }
}

/// The text of `path`, or its path and why it could not be read.
///
/// # Errors
///
/// The path and the system's reason when the file cannot be read as UTF-8 text.
pub async fn read_file(path: &Path) -> Result<String, String> {
    tokio::fs::read_to_string(path)
        .await
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn app(message: SessionsMessage) -> Message {
    Message::App(AppMessage::Sessions(message))
}

/// A cell of `width`, its text on one line and cut at its edge.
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

/// A [`cell`] whose whole text is its tooltip, so that a long name cannot hide its end.
fn whole_cell<'a>(value: String, width: f32) -> Element<'a, Message> {
    if value.is_empty() {
        return cell(value, width);
    }
    styles::tip(
        cell(value.clone(), width),
        text(value).size(font_size::CAPTION),
        tooltip::Position::FollowCursor,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip)
    .into()
}

/// The preview, as the C# `ImportSessionsPreviewDialog`.
#[must_use]
pub fn preview(preview: &SessionsPreview) -> Element<'_, Message> {
    let (total, new, duplicate, invalid) = preview.counts();
    let summary = if invalid > 0 {
        fl!(
            "ui-sessions-summary-invalid",
            total = total,
            new = new,
            duplicate = duplicate,
            invalid = invalid
        )
    } else {
        fl!(
            "ui-openssh-summary",
            total = total,
            new = new,
            duplicate = duplicate
        )
    };
    let header = row![
        cell("", COLUMNS[0]),
        cell(fl!("ui-openssh-column-alias"), COLUMNS[1]),
        cell(fl!("ui-openssh-column-host"), COLUMNS[2]),
        cell(fl!("ui-openssh-column-port"), COLUMNS[3]),
        cell(fl!("ui-openssh-column-user"), COLUMNS[4]),
        cell(fl!("ui-openssh-column-key"), COLUMNS[5]),
        cell(fl!("ui-openssh-column-chain"), COLUMNS[6]),
        cell(fl!("ui-openssh-column-status"), COLUMNS[7]),
    ];
    let rows = Column::with_children(
        preview
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| server_row(index, row)),
    )
    .spacing(2.0);
    let mut content = column![
        crate::dialog_parts::list_title(title(preview.source)),
        crate::dialog_parts::note(summary),
    ]
    .spacing(spacing::SM);
    // The C# hint is about ProxyJump, which only an OpenSSH file has.
    if preview.source == SessionsSource::OpenSsh {
        content = content.push(text(fl!("ui-openssh-hint")).size(font_size::BODY));
    }
    let mut content = content.push(
        column![
            checkbox(preview.all_chosen())
                .style(styles::checkbox)
                .label(fl!("ui-openssh-choose-all"))
                .text_size(font_size::BODY)
                .on_toggle(|on| app(SessionsMessage::ChooseAll(on))),
            header,
            styles::scroll(rows)
                .height(Length::Shrink)
                .height(ROWS_HEIGHT),
        ]
        .spacing(spacing::SM),
    );
    let said: Vec<Element<'_, Message>> = preview
        .diagnostics
        .iter()
        .map(diagnostic_line)
        .chain(preview.putty_diagnostics.iter().map(putty_line))
        .collect();
    if !said.is_empty() {
        content = content
            .push(text(fl!("ui-openssh-diagnostics", count = said.len())).size(font_size::BODY))
            .push(styles::scroll(Column::with_children(said)).height(DIAGNOSTICS_HEIGHT));
    }
    content
        .push(crate::dialog_parts::buttons([
            crate::dialog_parts::cancel(),
            crate::dialog_parts::confirm(
                fl!("ui-openssh-import-button"),
                preview
                    .can_import()
                    .then_some(Message::App(AppMessage::ConfirmDialog)),
            ),
        ]))
        .into()
}

fn server_row(index: usize, row: &SessionsRow) -> Element<'_, Message> {
    let candidate = &row.assessment.candidate;
    let status = match row.assessment.status {
        Status::New => fl!("ui-openssh-status-new"),
        Status::Duplicate => fl!("ui-openssh-status-duplicate"),
        Status::Invalid => fl!("ui-sessions-status-invalid"),
    };
    // As the C# preview: an invalid server has no tick to give.
    let tick = checkbox(row.chosen)
        .style(styles::checkbox)
        .on_toggle_maybe(
            row.choosable()
                .then_some(move |_| app(SessionsMessage::Choose(index))),
        );
    let host = if candidate.host_name.is_empty() {
        fl!("ui-sessions-no-host")
    } else {
        candidate.host_name.clone()
    };
    let route = if candidate.route_lost {
        fl!("ui-openssh-route-lost")
    } else if candidate.route_hidden {
        fl!("ui-openssh-route-hidden")
    } else {
        chain(&row.assessment.gateways)
    };
    row![
        container(tick).width(COLUMNS[0]),
        cell(candidate.alias.clone(), COLUMNS[1]),
        whole_cell(host, COLUMNS[2]),
        cell(candidate.port.to_string(), COLUMNS[3]),
        cell(candidate.user.clone().unwrap_or_default(), COLUMNS[4]),
        cell(
            candidate.identity_file.clone().unwrap_or_default(),
            COLUMNS[5]
        ),
        whole_cell(route, COLUMNS[6]),
        cell(status, COLUMNS[7]),
    ]
    .align_y(iced::Alignment::Center)
    .into()
}

/// The gateways on the way, `user@host:port -> ...`, a saved one named.
fn chain(steps: &[GatewayStep]) -> String {
    steps
        .iter()
        .map(|step| {
            let user = step
                .user
                .as_deref()
                .map(|user| format!("{user}@"))
                .unwrap_or_default();
            let hop = format!("{user}{}:{}", step.host, step.port);
            match &step.reused {
                Some(name) => format!(
                    "{hop} ({})",
                    fl!("ui-openssh-reusing", name = name.as_str())
                ),
                None => hop,
            }
        })
        .collect::<Vec<_>>()
        .join(" -> ")
}

fn diagnostic_line(diagnostic: &Diagnostic) -> Element<'_, Message> {
    let value = diagnostic.context.as_deref().unwrap_or_default();
    let said = match diagnostic.code {
        Code::MatchBlockIgnored => fl!("ui-openssh-diag-match"),
        Code::IncludeIgnored => fl!("ui-openssh-diag-include", value = value),
        Code::QuoteNotClosed => fl!("ui-openssh-diag-quote", value = value),
        Code::IncludeRefused => fl!("ui-openssh-diag-include-refused", value = value),
        Code::IncludeNoMatch => fl!("ui-openssh-diag-include-nomatch", value = value),
        Code::WildcardAliasIgnored => fl!("ui-openssh-diag-wildcard", value = value),
        Code::UnknownDirectiveIgnored => fl!("ui-openssh-diag-unknown", value = value),
        Code::InvalidPort => fl!("ui-openssh-diag-port", value = value),
        Code::DuplicateAlias => fl!("ui-openssh-diag-duplicate", value = value),
        Code::ProxyCommandUnsupported => fl!("ui-openssh-diag-proxycommand", value = value),
        Code::ProxyJumpWithProxyCommand => fl!("ui-openssh-diag-mixed", value = value),
        Code::ProxyJumpToken => fl!("ui-openssh-diag-jump-token", value = value),
        Code::ProxyJumpCycle => fl!("ui-openssh-diag-cycle", value = value),
        Code::ProxyJumpSyntax => fl!("ui-openssh-diag-syntax", value = value),
        Code::ProxyJumpTooLong => fl!("ui-openssh-diag-jump-long", value = value),
        Code::IdentityFileTildeExpanded => fl!("ui-openssh-diag-tilde", value = value),
        Code::IdentityFileToken => fl!("ui-openssh-diag-identity-token", value = value),
        Code::JumpCertificateNotImported => fl!("ui-openssh-diag-jump-certificate"),
        Code::CertificateFileDropped => fl!("ui-openssh-diag-certificate-dropped", value = value),
        Code::HostNameFallbackToAlias => fl!("ui-openssh-diag-fallback", value = value),
        Code::HostNameToken => fl!("ui-openssh-diag-host-token", value = value),
        Code::HostNameTooLong => fl!("ui-openssh-diag-host-long", value = value),
        Code::RemoteForwardNotImported => {
            fl!("ui-openssh-diag-rforward-not-imported", value = value)
        }
        Code::RemoteForwardExtraIgnored => fl!("ui-openssh-diag-rforward-extra", value = value),
        Code::RemoteForwardNeedsConsent => fl!("ui-openssh-diag-rforward-consent", value = value),
        Code::LocalForwardNotImported => {
            fl!("ui-openssh-diag-lforward-not-imported", value = value)
        }
        Code::LocalForwardBindAddressIgnored => {
            fl!("ui-openssh-diag-lforward-bind", value = value)
        }
        Code::RemoteForwardBindAddressIgnored => {
            fl!("ui-openssh-diag-rforward-bind", value = value)
        }
        Code::DynamicForwardNotImported => {
            fl!("ui-openssh-diag-dforward-not-imported", value = value)
        }
        Code::DynamicForwardBindAddressIgnored => {
            fl!("ui-openssh-diag-dforward-bind", value = value)
        }
        Code::DynamicForwardExtraIgnored => fl!("ui-openssh-diag-dforward-extra", value = value),
        Code::SharedForward { hosts } => {
            fl!(
                "ui-openssh-diag-shared-forward",
                value = value,
                count = hosts
            )
        }
        Code::TooLarge => fl!("ui-openssh-diag-too-large"),
        Code::MoreNotes { count } => fl!("ui-openssh-diag-more", count = count),
    };
    let warning = diagnostic.level == Level::Warning;
    // A line of an included file is told with the file it is in.
    let located = match &diagnostic.file {
        // About the whole file.
        None if diagnostic.line == 0 => said,
        Some(file) => fl!(
            "ui-openssh-diag-file-line",
            file = file.as_str(),
            line = diagnostic.line,
            said = said
        ),
        None => fl!("ui-openssh-diag-line", line = diagnostic.line, said = said),
    };
    text(located)
        .size(font_size::BODY)
        .style(move |theme: &Theme| text::Style {
            color: warning.then(|| styles::error_text_color(theme)),
        })
        .into()
}

/// What a `PuTTY` session said, as the C# preview names it.
fn putty_line(diagnostic: &putty::Diagnostic) -> Element<'_, Message> {
    let session = diagnostic.session.as_str();
    let value = diagnostic.context.as_deref().unwrap_or_default();
    let said = match diagnostic.code {
        putty::Code::DefaultSettingsSkipped => fl!("ui-putty-diag-default", session = session),
        putty::Code::NotSsh => fl!("ui-putty-diag-not-ssh", session = session, value = value),
        putty::Code::MissingHost => fl!("ui-putty-diag-missing-host", session = session),
        putty::Code::InvalidPort => fl!("ui-putty-diag-port", session = session, value = value),
        putty::Code::PpkKey => fl!("ui-putty-diag-ppk", session = session, value = value),
        putty::Code::ProxyNotMapped => fl!("ui-putty-diag-proxy", session = session, value = value),
        putty::Code::ForwardingsNotMapped => fl!(
            "ui-putty-diag-forwards",
            session = session,
            count = value.parse::<usize>().unwrap_or_default()
        ),
        putty::Code::RemoteCommandNotMapped => {
            fl!("ui-putty-diag-command", session = session, value = value)
        }
    };
    let warning = diagnostic.level == putty::Level::Warning;
    text(said)
        .size(font_size::BODY)
        .style(move |theme: &Theme| text::Style {
            color: warning.then(|| styles::error_text_color(theme)),
        })
        .into()
}

/// The title of an import's dialogs.
#[must_use]
pub fn title(source: SessionsSource) -> String {
    match source {
        SessionsSource::OpenSsh => fl!("ui-openssh-title"),
        SessionsSource::Putty => fl!("ui-putty-title"),
    }
}

/// What the import said when it ended, or why it did not start: the title and the lines
/// under it.
#[must_use]
pub fn report_lines(dialog: &Dialog) -> Option<(String, Vec<String>)> {
    let lines = match dialog {
        Dialog::SessionsDone { source, counts } => {
            let mut lines = vec![match source {
                SessionsSource::OpenSsh => fl!(
                    "ui-openssh-done",
                    imported = counts.imported,
                    duplicates = counts.duplicates,
                    warnings = counts.warnings
                ),
                SessionsSource::Putty => fl!(
                    "ui-putty-done",
                    imported = counts.imported,
                    duplicates = counts.duplicates,
                    invalid = counts.invalid,
                    warnings = counts.warnings
                ),
            }];
            if counts.gateways > 0 {
                lines.push(fl!("ui-openssh-done-gateways", count = counts.gateways));
            }
            (*source, lines)
        }
        Dialog::SessionsUnreadable { source, detail } => (
            *source,
            vec![match source {
                SessionsSource::OpenSsh => fl!("ui-openssh-unreadable", detail = detail.as_str()),
                SessionsSource::Putty => fl!("ui-putty-unreadable", detail = detail.as_str()),
            }],
        ),
        Dialog::SessionsEmpty { source } => (
            *source,
            vec![match source {
                SessionsSource::OpenSsh => fl!("ui-openssh-empty"),
                SessionsSource::Putty => fl!("ui-putty-empty"),
            }],
        ),
        _ => return None,
    };
    Some((title(lines.0), lines.1))
}
