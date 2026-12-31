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

//! The terminal's search bar, as the C# one: a field, match case, regular expression,
//! previous, next and close, at the top right of the terminal; the terminal itself finds. Each message names the tab searched,
//! and the field's identifier is made of it: a tab in its own window has a bar of its own,
//! which an operation meant for the main window's bar never reaches.

use heimdall_app::{FindProblem, TabId};
use heimdall_term::{FindDirection, Found};
use iced::widget::{button, container, row, text, tooltip};
use iced::{Element, Length};

use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Width of the field.
const FIELD_WIDTH: f32 = 220.0;

/// The search bar of one tab's terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finder {
    /// The tab whose terminal is searched.
    pub tab: TabId,
    /// What is typed.
    pub query: String,
    /// What was last looked for.
    pub searched: Option<String>,
    /// Only in the case typed.
    pub match_case: bool,
    /// What is typed is a regular expression.
    pub regex: bool,
}

/// An option of the search bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindOption {
    /// Only in the case typed.
    MatchCase,
    /// What is typed is a regular expression.
    Regex,
}

impl Finder {
    /// A bar for `tab`, empty.
    #[must_use]
    pub fn new(tab: TabId) -> Self {
        Self {
            tab,
            query: String::new(),
            searched: None,
            match_case: false,
            regex: false,
        }
    }
}

/// Widget identifier of the field of the bar over `tab`'s terminal.
#[must_use]
pub fn field_id(tab: TabId) -> iced::widget::Id {
    iced::widget::Id::from(format!("terminal-find-{}", tab.value()))
}

/// A toggle of the bar over `tab`'s terminal, `label`, lit when `on`, saying `tip`.
fn option_toggle<'a>(
    tab: TabId,
    option: FindOption,
    on: bool,
    label: String,
    tip: String,
) -> Element<'a, Message> {
    styles::tip(
        button(text(label))
            .padding(crate::tokens::BUTTON_PADDING)
            .style(styles::toggle(on))
            .on_press(Message::FinderToggle { tab, option }),
        text(tip).size(font_size::CAPTION),
        tooltip::Position::Bottom,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip)
    .into()
}

/// The bar; `found` where what is typed, once looked for, was found, none when it was not,
/// or `problem` why it was not looked for.
pub fn view<'a>(
    finder: &Finder,
    found: Option<Found>,
    problem: Option<FindProblem>,
    shift: bool,
) -> Element<'a, Message> {
    let tab = finder.tab;
    let direction = if shift {
        FindDirection::Up
    } else {
        FindDirection::Down
    };
    let mut bar = row![
        styles::field(&fl!("ui-find-placeholder"), &finder.query)
            .style(styles::text_input)
            .id(field_id(tab))
            .width(FIELD_WIDTH)
            .on_input(move |query| Message::FinderQuery { tab, query })
            .on_submit(Message::FinderFind { tab, direction }),
        option_toggle(
            tab,
            FindOption::MatchCase,
            finder.match_case,
            fl!("ui-find-case"),
            fl!("ui-find-case-tip"),
        ),
        option_toggle(
            tab,
            FindOption::Regex,
            finder.regex,
            fl!("ui-find-regex"),
            fl!("ui-find-regex-tip"),
        ),
    ]
    .spacing(spacing::XS)
    .align_y(iced::Alignment::Center);
    // Said only of what was looked for: typing more is a new search.
    if finder.searched.as_deref() == Some(finder.query.as_str()) {
        bar = bar.push(
            text(match (problem, found) {
                (Some(FindProblem::Invalid), _) => fl!("ui-find-invalid"),
                (Some(FindProblem::TooCostly), _) => fl!("ui-find-too-costly"),
                (None, Some(found)) => {
                    fl!("ui-find-count", index = found.index, total = found.total)
                }
                (None, None) => fl!("ui-find-nothing"),
            })
            .size(font_size::CAPTION),
        );
    }
    bar = bar
        .push(
            button(text(fl!("ui-find-previous")))
                .padding(crate::tokens::BUTTON_PADDING)
                .style(styles::secondary)
                .on_press(Message::FinderFind {
                    tab,
                    direction: FindDirection::Up,
                }),
        )
        .push(
            button(text(fl!("ui-find-next")))
                .padding(crate::tokens::BUTTON_PADDING)
                .style(styles::secondary)
                .on_press(Message::FinderFind {
                    tab,
                    direction: FindDirection::Down,
                }),
        )
        .push(
            button(text(fl!("ui-find-close")))
                .style(styles::subtle)
                .on_press(Message::FinderClose(tab)),
        );
    container(container(bar).padding(spacing::XS).style(styles::panel))
        .align_right(Length::Fill)
        .padding(spacing::XS)
        .into()
}
