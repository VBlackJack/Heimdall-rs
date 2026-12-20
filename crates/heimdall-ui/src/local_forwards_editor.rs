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

//! The profile form's box of local forwards (`ssh -L`), as the C# "Direct SSH local port
//! forwards" box: one rule per line. The text lives in the form's draft; this holds the
//! editor widget over it and puts the draft's text back when the form shows another one.

use heimdall_app::server_text;
use iced::widget::text_editor::{Action, Content};
use iced::widget::{column, text, text_editor};
use iced::{Element, Length};

use crate::dialog_parts;
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Height of the box: a few rules in sight.
const BOX_HEIGHT: f32 = 110.0;

/// The box over the form's local forwards.
pub struct LocalForwardsEditor {
    content: Content,
}

impl Default for LocalForwardsEditor {
    fn default() -> Self {
        Self::new()
    }
}

/// `text` with one kind of line break, the draft's.
fn normalized(text: &str) -> String {
    text.replace("\r\n", "\n")
}

impl LocalForwardsEditor {
    /// An empty box.
    #[must_use]
    pub fn new() -> Self {
        Self {
            content: Content::new(),
        }
    }

    /// Shows `draft` again when the form holds other text than the box: another profile's
    /// form was opened, or the draft was changed from elsewhere. What is typed in the box is
    /// already in the draft, so it stays.
    pub fn sync(&mut self, draft: Option<&str>) {
        let wanted = draft.unwrap_or_default();
        if normalized(&self.content.text()) != wanted {
            self.content = Content::with_text(wanted);
        }
    }

    /// An action in the box: the text the draft holds from now, when the action edited it.
    pub fn perform(&mut self, action: Action) -> Option<String> {
        let edit = action.is_edit();
        self.content.perform(action);
        edit.then(|| normalized(&self.content.text()))
    }

    /// The box, its hint, and the first line that is not a rule when there is one.
    pub fn view<'a>(&'a self, invalid: Option<&str>) -> Element<'a, Message> {
        let mut card = column![
            dialog_parts::label(fl!("ui-profile-local-forwards-title")),
            text_editor(&self.content)
                .on_action(Message::LocalForwardsEdited)
                .height(Length::Fixed(BOX_HEIGHT))
                .style(styles::text_box),
            dialog_parts::hint(fl!("ui-profile-local-forwards-hint")),
        ]
        .spacing(spacing::XS);
        if let Some(line) = invalid {
            card = card.push(
                text(fl!(
                    "ui-profile-local-forwards-invalid",
                    line = server_text(line)
                ))
                .size(font_size::CAPTION)
                .style(styles::error_text),
            );
        }
        card.into()
    }
}
