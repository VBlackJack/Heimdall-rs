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

//! The dialog offering the previous run's sessions again, as the C# "Restore previous
//! sessions": each ticked to reopen, a missing one named as such, "Select all", then
//! "Don't restore" or "Restore selected".

use heimdall_app::{Message as AppMessage, RestoreDialog};
use iced::widget::{Column, checkbox, column, row, text};
use iced::{Element, Length};

use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Height of the list before it scrolls.
const LIST_HEIGHT: f32 = 320.0;

fn choose(index: Option<usize>, chosen: bool) -> Message {
    Message::App(AppMessage::RestoreChoose { index, chosen })
}

/// When the previous run closed, in this computer's time and the format the other lists of
/// dates use, not as the raw ISO instant.
fn saved_text(saved_at: std::time::SystemTime) -> String {
    heimdall_app::local_date_time(saved_at)
}

/// The dialog.
pub fn view(dialog: &RestoreDialog) -> Element<'_, Message> {
    let saved_at = saved_text(dialog.saved_at);
    let reopenable = dialog.rows.iter().filter(|row| row.found.is_some());
    let all = reopenable.clone().all(|row| row.chosen) && reopenable.count() > 0;
    let chosen = dialog.rows.iter().any(|row| row.chosen);
    let rows = dialog.rows.iter().enumerate().map(|(index, row)| {
        let (label, protocol): (String, String) = match &row.found {
            Some((name, kind)) => (
                heimdall_app::server_text(name),
                if row.files {
                    fl!("ui-restore-files", protocol = kind.label())
                } else {
                    kind.label().to_owned()
                },
            ),
            None => (
                fl!("ui-restore-missing", id = row.profile.as_str()),
                String::new(),
            ),
        };
        let mut line = checkbox(row.chosen).style(styles::checkbox).label(label);
        if row.found.is_some() {
            line = line.on_toggle(move |on| choose(Some(index), on));
        }
        row![
            line.width(Length::Fill),
            text(protocol)
                .size(font_size::CAPTION)
                .style(text::secondary),
        ]
        .spacing(spacing::SM)
        .into()
    });
    column![
        crate::dialog_parts::list_title(fl!("ui-restore-title")),
        crate::dialog_parts::note(fl!("ui-restore-message")),
        crate::dialog_parts::hint(fl!("ui-restore-saved-at", time = saved_at)),
        checkbox(all)
            .style(styles::checkbox)
            .label(fl!("ui-restore-select-all"))
            .on_toggle(|on| choose(None, on)),
        styles::scroll(Column::with_children(rows).spacing(spacing::XS))
            .height(Length::Fixed(LIST_HEIGHT)),
        crate::dialog_parts::buttons([
            crate::dialog_parts::action(fl!("ui-restore-dont"), styles::secondary)
                .on_press(Message::App(AppMessage::DismissDialog)),
            crate::dialog_parts::confirm(
                fl!("ui-restore-selected"),
                chosen.then_some(Message::App(AppMessage::ConfirmDialog)),
            ),
        ]),
    ]
    .spacing(spacing::SM)
    .into()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::saved_text;

    #[test]
    fn the_save_time_is_a_local_day_and_minute_not_an_iso_instant() {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_766_044_882);
        let shown = saved_text(at);
        assert_eq!(shown, heimdall_app::local_date_time(at));
        assert_eq!(shown.len(), "2026-12-18 12:59".len(), "{shown}");
        assert!(!shown.contains('T') && !shown.contains('Z'), "{shown}");
    }
}
