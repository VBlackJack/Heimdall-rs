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

//! The dialog offering the unsaved text of integrated editors that a lock or an abnormal end
//! left sealed on disk, as the C# recovered edits dialog: each copy restored into an editor
//! or discarded. What a server said (host, path) is shown through the visible text.

use heimdall_app::{Message as AppMessage, RecoveredBlock, RecoveredDialog};
use iced::widget::{Column, column, row, text};
use iced::{Element, Length};

use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Height of the list before it scrolls.
const LIST_HEIGHT: f32 = 320.0;

/// When a copy was kept, in this computer's time and the format the other lists of dates
/// use (the day and the minute), never as the raw ISO instant.
fn kept_text(saved_at: std::time::SystemTime) -> String {
    fl!(
        "ui-recovered-saved-at",
        time = heimdall_app::local_date_time(saved_at)
    )
}

/// The dialog.
pub fn view(dialog: &RecoveredDialog) -> Element<'_, Message> {
    let rows = dialog.rows.iter().map(|copy| {
        let restore = crate::dialog_parts::action(fl!("ui-recovered-restore"), styles::primary)
            .on_press_maybe(
                copy.block
                    .is_none()
                    .then(|| Message::App(AppMessage::RecoveredRestore(copy.name.clone()))),
            );
        let discard = crate::dialog_parts::action(fl!("ui-recovered-discard"), styles::danger)
            .on_press(Message::App(AppMessage::RecoveredDiscard(Some(
                copy.name.clone(),
            ))));
        let mut details = column![
            text(heimdall_app::visible_text(&copy.file)),
            text(format!(
                "{}: {}",
                heimdall_app::visible_text(&copy.host),
                heimdall_app::visible_text(&copy.path)
            ))
            .size(font_size::CAPTION)
            .style(text::secondary),
            crate::dialog_parts::hint(kept_text(copy.saved_at)),
        ]
        .spacing(spacing::XS)
        .width(Length::Fill);
        if let Some(block) = copy.block {
            details = details.push(crate::dialog_parts::hint(match block {
                RecoveredBlock::ProfileMissing => fl!("ui-recovered-profile-missing"),
                RecoveredBlock::HostChanged => fl!("ui-recovered-host-changed"),
                RecoveredBlock::NeedsSudo => fl!("ui-recovered-needs-sudo"),
            }));
        }
        row![details, restore, discard]
            .spacing(spacing::SM)
            .align_y(iced::Alignment::Center)
            .into()
    });
    let mut page = column![
        crate::dialog_parts::list_title(fl!("ui-recovered-title")),
        crate::dialog_parts::note(fl!("ui-recovered-message")),
    ]
    .spacing(spacing::SM);
    if dialog.unreadable > 0 {
        page = page.push(crate::dialog_parts::note(fl!(
            "ui-recovered-unreadable",
            count = dialog.unreadable
        )));
    }
    page.push(
        styles::scroll(Column::with_children(rows).spacing(spacing::SM))
            .height(Length::Fixed(LIST_HEIGHT)),
    )
    .push(crate::dialog_parts::buttons([
        crate::dialog_parts::action(fl!("ui-recovered-close"), styles::secondary)
            .on_press(Message::App(AppMessage::DismissDialog)),
        crate::dialog_parts::action(fl!("ui-recovered-discard-all"), styles::danger)
            .on_press_maybe(
                (!dialog.rows.is_empty())
                    .then_some(Message::App(AppMessage::RecoveredDiscard(None))),
            ),
    ]))
    .into()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::kept_text;

    #[test]
    fn the_date_a_copy_was_kept_is_local_and_not_the_raw_iso_instant() {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_766_044_882);
        let shown = kept_text(at);
        assert!(
            shown.contains(&heimdall_app::local_date_time(at)),
            "{shown}"
        );
        assert!(
            !shown.contains(&heimdall_core::utc::UtcTime::of(at).iso()),
            "{shown}"
        );
        assert!(!shown.contains('T') && !shown.contains('Z'), "{shown}");
    }
}
