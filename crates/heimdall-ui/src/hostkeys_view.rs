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

//! "Trusted SSH hosts..." in the window, as the C# one: a `known_hosts` file picked in the
//! system's open dialog, from `~/.ssh`, then its preview in one list that scrolls, the trust
//! rules first, a row per key to tick, what was left out below; then what was imported.

use std::path::Path;

use heimdall_app::{
    Dialog, HostKeyRow, HostKeysMessage, HostKeysPreview, Message as AppMessage, RuleRow,
    SettingsMessage, TrustedKeysMessage, ascii_text,
};
use heimdall_core::paths;
use heimdall_core::profile::display_address;
use heimdall_ssh::known_hosts_import::{
    HostKeyDiagnostic, HostKeyNote, HostKeyStatus, MAX_FILE_BYTES, Malformed,
};
use heimdall_ssh::{MAX_FILE_RULES, RuleKind, RuleStatus, RulesImported, is_broad};
use iced::widget::{Column, checkbox, column, container, row, text};
use iced::{Element, Length, Padding, Theme};

use crate::i18n::fl;
use crate::sessions_view::Pick;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};
use crate::trusted_keys_view::servers_text;

/// The file OpenSSH trusts its servers' keys in, offered first.
const KNOWN_HOSTS_FILE_NAME: &str = "known_hosts";

/// Height the dialog's title, summary, buttons and margins take beside its list.
const CHROME_HEIGHT: f32 = 190.0;

/// Least height the list keeps, however low the window is.
const LIST_MIN_HEIGHT: f32 = 120.0;

/// Most new revocations listed: the others are counted, and imported too.
const REVOCATIONS_SHOWN: usize = 100;

/// Width of the column of ticks.
const TICK_WIDTH: f32 = 30.0;

/// Shares of a row of keys: host, type, fingerprint, status, notes. A cell wraps rather
/// than being cut, so the table fits the window.
const COLUMNS: [u16; 5] = [3, 2, 4, 2, 3];

/// The application's message a change to the import is.
#[must_use]
pub fn app_message(message: HostKeysMessage) -> AppMessage {
    AppMessage::Settings(SettingsMessage::TrustedKeys(TrustedKeysMessage::Import(
        message,
    )))
}

/// The window's message a change to the import is.
#[must_use]
pub fn app(message: HostKeysMessage) -> Message {
    Message::App(app_message(message))
}

/// Opens the system's open dialog in `~/.ssh` offering `known_hosts`, over `parent` when
/// there is one, as the C# `OpenFileDialog`.
#[must_use]
pub fn pick(parent: Option<&dyn iced::window::Window>) -> Pick {
    let mut dialog = crate::file_dialog::FileDialog::new()
        .set_title(fl!("ui-hostkeys-pick-title"))
        .set_file_name(KNOWN_HOSTS_FILE_NAME);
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

/// The picked file's text, or why it could not be read, or why no dialog could be shown;
/// `None` when none was picked.
pub async fn read(pick: Pick) -> Option<Result<String, String>> {
    match pick.await {
        Ok(Some(path)) => Some(read_file(&path).await),
        Ok(None) => None,
        Err(unavailable) => Some(Err(unavailable.message())),
    }
}

/// The text of `path`, decoded as the import at startup decodes it, a byte order mark read
/// and left out: a first line `@revoked` must be seen. A file larger than the C# limit is
/// refused before it is read.
///
/// # Errors
///
/// Why, when the file is too large, cannot be read, or does not follow its byte order mark.
pub async fn read_file(path: &Path) -> Result<String, String> {
    let size = tokio::fs::metadata(path)
        .await
        .map_err(|error| format!("{}: {error}", path.display()))?
        .len();
    if size > MAX_FILE_BYTES {
        return Err(fl!("ui-hostkeys-too-large", size = size.to_string()));
    }
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|error| format!("{}: {error}", path.display()))?;
    heimdall_app::text_codec::decode_as_read_all_text(&bytes)
        .map_err(|_| fl!("ui-hostkeys-undecodable"))
}

/// A text of `size` wrapped within its width, never cut.
fn whole<'a>(value: String, size: f32) -> iced::widget::Text<'a> {
    text(value)
        .size(size)
        .width(Length::Fill)
        .wrapping(text::Wrapping::WordOrGlyph)
}

/// A cell taking `portion` shares of a row.
fn cell<'a>(value: impl Into<String>, portion: u16) -> Element<'a, Message> {
    container(whole(value.into(), font_size::BODY))
        .width(Length::FillPortion(portion))
        .into()
}

/// The preview, as the C# `ImportKnownHostsDialog`, in a window `room` high.
#[must_use]
pub fn preview(preview: &HostKeysPreview, room: f32) -> Element<'_, Message> {
    let mut content =
        column![crate::dialog_parts::list_title(fl!("ui-hostkeys-title"))].spacing(spacing::SM);
    if !preview.rows.is_empty() {
        let (total, new, existing, conflicts) = preview.counts();
        content = content.push(crate::dialog_parts::note(fl!(
            "ui-hostkeys-summary",
            total = total,
            new = new,
            existing = existing,
            conflicts = conflicts
        )));
        let revoked = preview
            .rows
            .iter()
            .filter(|row| row.status == HostKeyStatus::Revoked)
            .count();
        if revoked > 0 {
            content = content.push(crate::dialog_parts::note(fl!(
                "ui-hostkeys-summary-revoked",
                count = revoked
            )));
        }
    }
    let mut list = Column::new().spacing(spacing::SM);
    if let Some(rules) = rules_section(preview) {
        list = list.push(rules);
    }
    if !preview.rows.is_empty() {
        list = list.push(keys_section(preview));
    }
    if !preview.diagnostics.is_empty() {
        list = list
            .push(
                text(fl!(
                    "ui-openssh-diagnostics",
                    count = preview.diagnostics.len()
                ))
                .size(font_size::BODY),
            )
            .push(Column::with_children(
                preview.diagnostics.iter().map(diagnostic_line),
            ));
    }
    let authorities = preview.chosen_authorities();
    // The button says what it does.
    let label = if authorities == 0 {
        fl!("ui-openssh-import-button")
    } else {
        fl!("ui-hostkeys-import-and-trust", count = authorities)
    };
    // The scroll bar's width kept free on the right, so nothing is drawn under the bar.
    let list = container(list).padding(Padding {
        right: styles::SCROLLBAR_WIDTH,
        ..Padding::ZERO
    });
    let mut content = content.push(
        container(styles::scroll(list)).max_height((room - CHROME_HEIGHT).max(LIST_MIN_HEIGHT)),
    );
    // In the dialog: the status bar is under its veil.
    if preview.waits_for_startup {
        content = content.push(
            whole(fl!("ui-startup-reading-known-hosts"), font_size::BODY)
                .style(styles::warning_text),
        );
    }
    let confirmed = if authorities == 0 {
        Message::App(AppMessage::ConfirmDialog)
    } else {
        app(HostKeysMessage::Import { authorities })
    };
    content
        .push(crate::dialog_parts::buttons([
            crate::dialog_parts::cancel(),
            crate::dialog_parts::confirm(label, preview.can_import().then_some(confirmed)),
        ]))
        .into()
}

/// The keys and their table.
fn keys_section(preview: &HostKeysPreview) -> Element<'_, Message> {
    let header = row![
        container(text("")).width(TICK_WIDTH),
        cell(fl!("ui-hostkeys-column-host"), COLUMNS[0]),
        cell(fl!("ui-hostkeys-column-type"), COLUMNS[1]),
        cell(fl!("ui-hostkeys-column-fingerprint"), COLUMNS[2]),
        cell(fl!("ui-openssh-column-status"), COLUMNS[3]),
        cell(fl!("ui-hostkeys-column-notes"), COLUMNS[4]),
    ]
    .spacing(spacing::XS);
    let rows = Column::with_children(
        preview
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| key_row(index, row, preview)),
    )
    .spacing(2.0);
    column![
        checkbox(preview.all_chosen())
            .style(styles::checkbox)
            .label(fl!("ui-hostkeys-choose-all"))
            .text_size(font_size::BODY)
            .on_toggle(|on| app(HostKeysMessage::ChooseAll(on))),
        header,
        rows,
    ]
    .spacing(spacing::SM)
    .into()
}

/// The trust rules of the file: every authority, then the new revocations, then those that
/// would never be used, and how many are there already; `None` when the file has no rule.
fn rules_section(preview: &HostKeysPreview) -> Option<Element<'_, Message>> {
    if preview.rules.is_empty()
        && !preview.too_many_rules
        && preview.unread_revocations == 0
        && preview.unread_authorities == 0
    {
        return None;
    }
    let mut section = column![
        text(fl!("ui-hostkeys-rules-title"))
            .size(font_size::BODY_LARGE)
            .font(styles::SEMIBOLD),
        whole(fl!("ui-hostkeys-rules-intro"), font_size::CAPTION),
    ]
    .spacing(spacing::SM);
    let warned = |value: String| whole(value, font_size::BODY).style(styles::warning_text);
    if preview.too_many_rules {
        section = section.push(warned(fl!(
            "ui-hostkeys-rules-too-many",
            max = MAX_FILE_RULES.to_string()
        )));
    }
    // Above the authorities: one of them may be what a line not read revokes.
    if preview.unread_revocations > 0 {
        section = section.push(warned(fl!(
            "ui-hostkeys-rules-unread-revoked",
            count = preview.unread_revocations
        )));
    }
    if preview.unread_authorities > 0 {
        section = section.push(warned(fl!(
            "ui-hostkeys-rules-unread-authorities",
            count = preview.unread_authorities
        )));
    }
    let of = |kind: RuleKind, status: RuleStatus| {
        preview
            .rules
            .iter()
            .enumerate()
            .filter(move |(_, row)| row.rule.kind() == kind && row.rule.status() == status)
    };
    for (index, row) in preview
        .rules
        .iter()
        .enumerate()
        .filter(|(_, row)| row.rule.kind() == RuleKind::CertAuthority)
    {
        section = section.push(rule_row(index, row));
    }
    let new = of(RuleKind::Revoked, RuleStatus::New).count();
    for (index, row) in of(RuleKind::Revoked, RuleStatus::New).take(REVOCATIONS_SHOWN) {
        section = section.push(rule_row(index, row));
    }
    if new > REVOCATIONS_SHOWN {
        let more: usize = new - REVOCATIONS_SHOWN;
        section = section.push(whole(
            fl!("ui-hostkeys-rules-more-revoked", count = more),
            font_size::BODY,
        ));
    }
    for (index, row) in of(RuleKind::Revoked, RuleStatus::Unusable).take(REVOCATIONS_SHOWN) {
        section = section.push(rule_row(index, row));
    }
    let unusable = of(RuleKind::Revoked, RuleStatus::Unusable).count();
    if unusable > REVOCATIONS_SHOWN {
        let more: usize = unusable - REVOCATIONS_SHOWN;
        section = section.push(whole(
            fl!("ui-hostkeys-rules-more-unusable", count = more),
            font_size::BODY,
        ));
    }
    let existing = of(RuleKind::Revoked, RuleStatus::Existing).count();
    if existing > 0 {
        section = section.push(whole(
            fl!("ui-hostkeys-rules-existing", count = existing),
            font_size::BODY,
        ));
    }
    Some(section.into())
}

/// One trust rule: its tick, what it is, its key, its status, and for an authority that can
/// be ticked what ticking it does.
fn rule_row(index: usize, row: &RuleRow) -> Element<'_, Message> {
    let rule = &row.rule;
    let servers = servers_text(rule.patterns());
    let authority = rule.kind() == RuleKind::CertAuthority;
    let heading = if authority {
        fl!("ui-trust-rules-authority", servers = servers.as_str())
    } else {
        fl!("ui-trust-rules-revoked", servers = servers.as_str())
    };
    let status = match rule.status() {
        RuleStatus::New => fl!("ui-hostkeys-status-new"),
        RuleStatus::Existing => fl!("ui-hostkeys-rule-existing"),
        RuleStatus::Revoked => fl!("ui-hostkeys-rule-revoked"),
        RuleStatus::Unusable if rule.has_small_key() => fl!("ui-hostkeys-rule-small-key"),
        RuleStatus::Unusable => {
            let key_type = ascii_text(rule.key_type());
            fl!("ui-hostkeys-rule-key-type", kind = key_type.as_str())
        }
    };
    let new = rule.status() == RuleStatus::New;
    let tick = checkbox(row.chosen)
        .style(styles::checkbox)
        .on_toggle_maybe(new.then_some(move |_| app(HostKeysMessage::ChooseRule(index))));
    let mut block = column![].spacing(spacing::XS);
    // As the C#: what covers every server is said before anything else of the row.
    if authority && new && is_broad(rule.patterns()) {
        block = block.push(
            whole(fl!("ui-hostkeys-rule-broad"), font_size::CAPTION).style(styles::error_text),
        );
    }
    block = block
        .push(whole(heading, font_size::BODY))
        .push(whole(ascii_text(rule.key_type()), font_size::CAPTION));
    if let Some(fingerprint) = rule.fingerprint() {
        block = block.push(whole(fingerprint.to_owned(), font_size::CAPTION));
    }
    block = block.push(whole(status, font_size::CAPTION));
    if authority && new {
        block = block.push(
            whole(
                fl!("ui-hostkeys-rule-warning", servers = servers.as_str()),
                font_size::CAPTION,
            )
            .style(styles::warning_text),
        );
    }
    row![container(tick).width(TICK_WIDTH), block.width(Length::Fill)]
        .spacing(spacing::XS)
        .into()
}

fn key_row<'a>(
    index: usize,
    row: &'a HostKeyRow,
    preview: &HostKeysPreview,
) -> Element<'a, Message> {
    let candidate = &row.candidate;
    let (status, note) = match row.status {
        HostKeyStatus::New => (fl!("ui-hostkeys-status-new"), String::new()),
        HostKeyStatus::Revoked => (
            fl!("ui-hostkeys-status-revoked"),
            fl!("ui-hostkeys-note-revoked"),
        ),
        HostKeyStatus::Existing => (
            fl!("ui-hostkeys-status-existing"),
            fl!("ui-hostkeys-note-existing"),
        ),
        HostKeyStatus::Conflict => (
            fl!("ui-hostkeys-status-conflict"),
            if conflicts_in_file(row, preview) {
                fl!("ui-hostkeys-note-conflict-file")
            } else {
                fl!("ui-hostkeys-note-conflict-store")
            },
        ),
    };
    // As the C# preview: only a new key can be ticked.
    let tick = checkbox(row.chosen)
        .style(styles::checkbox)
        .on_toggle_maybe(
            (row.status == HostKeyStatus::New)
                .then_some(move |_| app(HostKeysMessage::Choose(index))),
        );
    row![
        container(tick).width(TICK_WIDTH),
        cell(
            ascii_text(&display_address(&candidate.host, candidate.port)),
            COLUMNS[0]
        ),
        cell(ascii_text(candidate.key.algorithm().as_str()), COLUMNS[1]),
        cell(row.fingerprint.clone(), COLUMNS[2]),
        cell(status, COLUMNS[3]),
        // The notes wrap rather than being cut: they are the reason a key is left out.
        cell(note, COLUMNS[4]),
    ]
    .spacing(spacing::XS)
    .align_y(iced::Alignment::Center)
    .into()
}

/// Whether the file gives another key of `row`'s kind for its server.
fn conflicts_in_file(row: &HostKeyRow, preview: &HostKeysPreview) -> bool {
    let key = &row.candidate;
    preview.rows.iter().any(|other| {
        let other = &other.candidate;
        other.host == key.host
            && other.port == key.port
            && other.key.algorithm() == key.key.algorithm()
            && other.key.key_data() != key.key.key_data()
    })
}

fn diagnostic_line(diagnostic: &HostKeyDiagnostic) -> Element<'_, Message> {
    let line = diagnostic.line;
    let said = match &diagnostic.note {
        HostKeyNote::HashedHost => fl!("ui-hostkeys-diag-hashed", line = line),
        // Offered as trust rules above: never among what is left out.
        HostKeyNote::CertAuthority | HostKeyNote::Revoked => String::new(),
        HostKeyNote::HostPattern(value) => {
            fl!(
                "ui-hostkeys-diag-pattern",
                line = line,
                value = ascii_text(value)
            )
        }
        HostKeyNote::UnsupportedKey(value) => {
            fl!(
                "ui-hostkeys-diag-key-type",
                line = line,
                value = ascii_text(value)
            )
        }
        HostKeyNote::Malformed(why) => {
            let value = match why {
                Malformed::TooLong => fl!("ui-hostkeys-malformed-too-long"),
                Malformed::Fields(count) => {
                    fl!("ui-hostkeys-malformed-fields", count = count.to_owned())
                }
                Malformed::BadKey => fl!("ui-hostkeys-malformed-bad-key"),
                Malformed::Marker(marker) => {
                    fl!("ui-hostkeys-malformed-marker", marker = ascii_text(marker))
                }
            };
            fl!("ui-hostkeys-diag-malformed", line = line, value = value)
        }
    };
    let warning = diagnostic.note.is_warning();
    // Split inside a word too: a long host pattern never runs under the scroll bar.
    whole(said, font_size::BODY)
        .style(move |theme: &Theme| text::Style {
            color: warning.then(|| styles::error_text_color(theme)),
        })
        .into()
}

/// The line counting the trust rules written.
fn rules_added(rules: RulesImported) -> String {
    let (authorities, revocations) = (rules.authorities, rules.revocations);
    fl!(
        "ui-hostkeys-done-rules",
        authorities = authorities,
        revocations = revocations
    )
}

/// The report of an import that wrote `rules` then failed: what was written first.
fn after_rules(rules: RulesImported, why: String) -> (String, Vec<String>) {
    (fl!("ui-hostkeys-title"), vec![rules_added(rules), why])
}

/// What the import said when it ended, or why it did not start: the title and the lines
/// under it.
#[must_use]
pub fn report_lines(dialog: &Dialog) -> Option<(String, Vec<String>)> {
    let line = match dialog {
        Dialog::HostKeysDone {
            done,
            warnings,
            rules,
            revoked,
            unwritten,
        } => {
            let mut lines = vec![fl!(
                "ui-hostkeys-done",
                imported = done.imported,
                existing = done.existing,
                conflicts = done.conflicts,
                warnings = warnings.to_owned()
            )];
            if *rules != RulesImported::default() {
                lines.push(rules_added(*rules));
            }
            let (revoked, unwritten) = (*revoked, *unwritten);
            if revoked > 0 {
                lines.push(fl!("ui-hostkeys-done-revoked", count = revoked));
            }
            if unwritten > 0 {
                lines.push(fl!("ui-hostkeys-done-unwritten", count = unwritten));
            }
            return Some((fl!("ui-hostkeys-title"), lines));
        }
        Dialog::HostKeysNotRecorded {
            recorded,
            detail,
            rules,
        } => {
            let (count, detail) = (*recorded, detail.as_str());
            let why = if count == 0 {
                fl!("ui-hostkeys-keys-not-saved", detail = detail)
            } else {
                fl!(
                    "ui-hostkeys-keys-partly-recorded",
                    count = count,
                    detail = detail
                )
            };
            if *rules != RulesImported::default() {
                return Some(after_rules(*rules, why));
            }
            why
        }
        Dialog::HostKeysRulesFailed { detail, rules } => {
            let detail = detail.as_str();
            if *rules != RulesImported::default() {
                return Some(after_rules(
                    *rules,
                    fl!("ui-hostkeys-keys-not-recorded-rules", detail = detail),
                ));
            }
            fl!("ui-hostkeys-rules-failed", detail = detail)
        }
        Dialog::HostKeysUnreadable { detail, rules } => {
            let detail = detail.as_str();
            if *rules != RulesImported::default() {
                return Some(after_rules(
                    *rules,
                    fl!("ui-hostkeys-keys-not-recorded", detail = detail),
                ));
            }
            fl!("ui-hostkeys-unreadable", detail = detail)
        }
        Dialog::HostKeysEmpty => fl!("ui-hostkeys-empty"),
        _ => return None,
    };
    Some((fl!("ui-hostkeys-title"), vec![line]))
}
