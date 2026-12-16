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

//! The terminal highlight rules of the Settings page, as the C# "Highlight rules" expander
//! of its Terminal card (`SettingsViewModel` `AddHighlightRule`, `RemoveHighlightRule`,
//! `ResetHighlightRulesToDefault`): one row per rule with its box, name, pattern and colour,
//! Remove, and Add and "Reset to default rules" under them. Beyond the C#, a rule moves up or
//! down: the first rule in the list wins a stretch another also matches.
//!
//! Every choice applies at once on this page, where the C# waits for Save: a list in which
//! every rule passes the checks is applied as it is edited; one that does not stays edited
//! here, each row saying why, until it does. The rules are compiled here, once for each list
//! applied, for the terminals to draw with.

use std::sync::Arc;

use heimdall_core::terminal_highlight::{
    HighlightColor, HighlightRules, MAX_NAME_LENGTH, MAX_PATTERN_LENGTH, MAX_RULE_COUNT,
    PatternError, RuleProblem, TerminalHighlightRule, default_rules,
};
use iced::widget::{Column, button, checkbox, column, container, pick_list, row, text};
use iced::{Alignment, Element, Length};

use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Widest the card grows, as the other Settings cards.
const CARD_WIDTH: f32 = 720.0;

/// Width of the colour list.
const COLOR_WIDTH: f32 = 110.0;

/// A change in the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HighlightsEdit {
    /// Add an empty rule at the end, as the C# "Add".
    Add,
    /// Remove the rule at this place.
    Remove(usize),
    /// Move the rule at this place one up, toward the rules that win.
    Up(usize),
    /// Move the rule at this place one down.
    Down(usize),
    /// The name of the rule at this place typed.
    Name(usize, String),
    /// The pattern of the rule at this place typed.
    Pattern(usize, String),
    /// The colour of the rule at this place chosen.
    Color(usize, HighlightColor),
    /// The rule at this place switched on or off.
    Enabled(usize, bool),
    /// The built-in rules back, as the C# "Reset".
    Reset,
}

/// A colour in the list, named as the C# names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ColorChoice(HighlightColor);

impl std::fmt::Display for ColorChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self.0 {
            HighlightColor::Red => fl!("ui-terminal-highlight-color-red"),
            HighlightColor::Yellow => fl!("ui-terminal-highlight-color-yellow"),
            HighlightColor::Green => fl!("ui-terminal-highlight-color-green"),
            HighlightColor::Cyan => fl!("ui-terminal-highlight-color-cyan"),
            HighlightColor::Magenta => fl!("ui-terminal-highlight-color-magenta"),
            HighlightColor::Blue => fl!("ui-terminal-highlight-color-blue"),
        })
    }
}

/// What the page says of a rule that cannot be kept, as the C# `SettingsTerminalHighlight*`
/// messages.
#[must_use]
pub fn problem_text(problem: &RuleProblem) -> String {
    match problem {
        RuleProblem::NameTooLong => {
            fl!("ui-terminal-highlight-name-too-long", max = MAX_NAME_LENGTH)
        }
        RuleProblem::Pattern(PatternError::Empty) => fl!("ui-terminal-highlight-pattern-required"),
        RuleProblem::Pattern(PatternError::TooLong) => {
            fl!(
                "ui-terminal-highlight-pattern-too-long",
                max = MAX_PATTERN_LENGTH
            )
        }
        RuleProblem::Pattern(PatternError::Invalid(why)) => {
            fl!(
                "ui-terminal-highlight-pattern-invalid",
                reason = why.as_str()
            )
        }
    }
}

/// The rules as edited, what they last applied, and the rules compiled for drawing.
#[derive(Debug, Clone)]
pub struct HighlightsEditor {
    /// The rules as edited, in the order shown.
    rows: Vec<TerminalHighlightRule>,
    /// The rules the settings had when last read or applied.
    seen: Vec<TerminalHighlightRule>,
    /// `seen`, compiled; replaced, never changed, so a terminal can tell it is new.
    compiled: Arc<HighlightRules>,
    /// Why each of `rows` cannot be kept, found when the row last changed and never while
    /// drawing; `None` for a row that can.
    problems: Vec<Option<RuleProblem>>,
}

impl HighlightsEditor {
    /// The editor showing `rules`.
    #[must_use]
    pub fn new(rules: &[TerminalHighlightRule]) -> Self {
        Self {
            rows: rules.to_vec(),
            seen: rules.to_vec(),
            compiled: Arc::new(HighlightRules::compile(rules)),
            problems: rules.iter().map(TerminalHighlightRule::problem).collect(),
        }
    }

    /// Shows `rules` again when the settings changed them from elsewhere (an import, a reset,
    /// or a change that could not be saved); what is edited otherwise stays.
    pub fn sync(&mut self, rules: &[TerminalHighlightRule]) {
        if self.seen != rules {
            *self = Self::new(rules);
        }
    }

    /// The rules as edited.
    #[must_use]
    pub fn rows(&self) -> &[TerminalHighlightRule] {
        &self.rows
    }

    /// The applied rules, compiled: what the terminals draw with.
    #[must_use]
    pub fn compiled(&self) -> &Arc<HighlightRules> {
        &self.compiled
    }

    /// Why each rule cannot be kept, in order; `None` for one that can.
    #[must_use]
    pub fn problems(&self) -> &[Option<RuleProblem>] {
        &self.problems
    }

    /// Applies `edit`. The rules to apply when every one passes the checks and they differ
    /// from the ones applied; `None` otherwise.
    pub fn edit(&mut self, edit: HighlightsEdit) -> Option<Vec<TerminalHighlightRule>> {
        match edit {
            HighlightsEdit::Add => {
                if self.rows.len() >= MAX_RULE_COUNT {
                    return None;
                }
                let rule = TerminalHighlightRule::default();
                self.problems.push(rule.problem());
                self.rows.push(rule);
            }
            HighlightsEdit::Remove(at) => {
                if at >= self.rows.len() {
                    return None;
                }
                self.rows.remove(at);
                self.problems.remove(at);
            }
            HighlightsEdit::Up(at) => {
                if at == 0 || at >= self.rows.len() {
                    return None;
                }
                self.rows.swap(at - 1, at);
                self.problems.swap(at - 1, at);
            }
            HighlightsEdit::Down(at) => {
                if at + 1 >= self.rows.len() {
                    return None;
                }
                self.rows.swap(at, at + 1);
                self.problems.swap(at, at + 1);
            }
            HighlightsEdit::Name(at, name) => {
                let rule = self.rows.get_mut(at)?;
                rule.name = name;
                self.problems[at] = rule.problem();
            }
            HighlightsEdit::Pattern(at, pattern) => {
                let rule = self.rows.get_mut(at)?;
                rule.pattern = pattern;
                self.problems[at] = rule.problem();
            }
            HighlightsEdit::Color(at, color) => self.rows.get_mut(at)?.color = color,
            HighlightsEdit::Enabled(at, on) => self.rows.get_mut(at)?.enabled = on,
            HighlightsEdit::Reset => {
                self.rows = default_rules();
                self.problems = self
                    .rows
                    .iter()
                    .map(TerminalHighlightRule::problem)
                    .collect();
            }
        }
        self.checked()
    }

    /// The rules as the settings keep them, trimmed as the app trims them.
    fn saved(&self) -> Vec<TerminalHighlightRule> {
        self.rows
            .iter()
            .map(TerminalHighlightRule::trimmed)
            .collect()
    }

    /// The rules to apply when every one passes and they are not the ones applied.
    fn checked(&mut self) -> Option<Vec<TerminalHighlightRule>> {
        if self.rows.len() > MAX_RULE_COUNT || self.problems.iter().any(Option::is_some) {
            return None;
        }
        let saved = self.saved();
        if saved == self.seen {
            return None;
        }
        self.compiled = Arc::new(HighlightRules::compile(&saved));
        self.seen.clone_from(&saved);
        Some(saved)
    }

    /// The card: the hint, the rules with their errors, and Add and Reset.
    pub fn view(&self) -> Element<'_, Message> {
        let problems = self.problems();
        let last = self.rows.len().saturating_sub(1);
        let mut content = Column::new().spacing(spacing::SM);
        content = content.push(
            text(fl!(
                "ui-terminal-highlight-description",
                max = MAX_RULE_COUNT
            ))
            .size(font_size::CAPTION)
            .style(text::secondary),
        );
        for (at, rule) in self.rows.iter().enumerate() {
            content = content.push(
                row![
                    checkbox(rule.enabled)
                        .style(styles::checkbox)
                        .on_toggle(move |on| send(HighlightsEdit::Enabled(at, on))),
                    styles::field(&fl!("ui-terminal-highlight-name"), &rule.name)
                        .style(styles::text_input)
                        .width(Length::FillPortion(1))
                        .on_input(move |name| send(HighlightsEdit::Name(at, name))),
                    styles::field(&fl!("ui-terminal-highlight-pattern"), &rule.pattern)
                        .style(styles::text_input)
                        .width(Length::FillPortion(2))
                        .on_input(move |pattern| send(HighlightsEdit::Pattern(at, pattern))),
                    pick_list(
                        HighlightColor::ALL.map(ColorChoice).to_vec(),
                        Some(ColorChoice(rule.color)),
                        move |ColorChoice(color)| send(HighlightsEdit::Color(at, color)),
                    )
                    .style(styles::pick_list)
                    .menu_style(styles::menu)
                    .width(COLOR_WIDTH),
                    button(text(fl!("ui-terminal-highlight-up")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press_maybe((at > 0).then(|| send(HighlightsEdit::Up(at)))),
                    button(text(fl!("ui-terminal-highlight-down")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press_maybe((at < last).then(|| send(HighlightsEdit::Down(at)))),
                    button(text(fl!("ui-terminal-highlight-remove")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::danger)
                        .on_press(send(HighlightsEdit::Remove(at))),
                ]
                .spacing(spacing::SM)
                .align_y(Alignment::Center),
            );
            if let Some(problem) = problems.get(at).and_then(Option::as_ref) {
                content = content.push(
                    text(problem_text(problem))
                        .size(font_size::CAPTION)
                        .style(styles::error_text),
                );
            }
        }
        content = content.push(
            row![
                button(text(fl!("ui-terminal-highlight-add")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press_maybe(
                        (self.rows.len() < MAX_RULE_COUNT).then(|| send(HighlightsEdit::Add))
                    ),
                button(text(fl!("ui-terminal-highlight-reset")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press(send(HighlightsEdit::Reset)),
            ]
            .spacing(spacing::SM),
        );
        if self.rows.len() >= MAX_RULE_COUNT {
            content = content.push(column![
                text(fl!("ui-terminal-highlight-max-rules", max = MAX_RULE_COUNT))
                    .size(font_size::CAPTION)
                    .style(text::secondary)
            ]);
        }
        container(content)
            .padding(spacing::MD)
            .max_width(CARD_WIDTH)
            .width(Length::Fill)
            .style(styles::panel)
            .into()
    }
}

/// `edit` as the window's message.
fn send(edit: HighlightsEdit) -> Message {
    Message::TerminalHighlightsEdit(edit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(pattern: &str) -> TerminalHighlightRule {
        TerminalHighlightRule::new("", pattern, HighlightColor::Blue)
    }

    #[test]
    fn a_rule_is_applied_once_its_pattern_is_valid() {
        let mut editor = HighlightsEditor::new(&[]);
        assert_eq!(
            editor.edit(HighlightsEdit::Add),
            None,
            "an empty rule waits"
        );
        assert_eq!(
            editor.problems(),
            [Some(RuleProblem::Pattern(PatternError::Empty))]
        );
        assert_eq!(editor.edit(HighlightsEdit::Pattern(0, "[a".into())), None);
        assert!(matches!(
            editor.problems()[0],
            Some(RuleProblem::Pattern(PatternError::Invalid(_)))
        ));
        assert!(
            editor.compiled().is_empty(),
            "nothing compiled while refused"
        );
        let applied = editor
            .edit(HighlightsEdit::Pattern(0, " a+ ".into()))
            .expect("applied");
        assert_eq!(applied[0].pattern, "a+", "trimmed");
        assert_eq!(editor.compiled().len(), 1);
        assert_eq!(
            editor.edit(HighlightsEdit::Pattern(0, "a+".into())),
            None,
            "nothing changed"
        );
    }

    #[test]
    fn a_rule_is_switched_recoloured_and_moved_and_the_order_is_applied() {
        let mut editor = HighlightsEditor::new(&[rule("a"), rule("b")]);
        let applied = editor.edit(HighlightsEdit::Up(1)).expect("moved");
        assert_eq!(applied[0].pattern, "b");
        assert_eq!(editor.edit(HighlightsEdit::Up(0)), None, "already first");
        assert_eq!(editor.edit(HighlightsEdit::Down(1)), None, "already last");
        let applied = editor
            .edit(HighlightsEdit::Color(0, HighlightColor::Red))
            .expect("recoloured");
        assert_eq!(applied[0].color, HighlightColor::Red);
        let applied = editor
            .edit(HighlightsEdit::Enabled(1, false))
            .expect("switched off");
        assert!(!applied[1].enabled);
        assert_eq!(
            editor.compiled().len(),
            1,
            "a disabled rule is not compiled"
        );
    }

    #[test]
    fn rules_past_the_cap_cannot_be_added_and_a_list_over_it_is_not_applied() {
        let rules: Vec<_> = (0..MAX_RULE_COUNT)
            .map(|n| rule(&format!("w{n}")))
            .collect();
        let mut editor = HighlightsEditor::new(&rules);
        assert_eq!(editor.edit(HighlightsEdit::Add), None);
        assert_eq!(editor.rows().len(), MAX_RULE_COUNT);
        let too_many: Vec<_> = (0..=MAX_RULE_COUNT)
            .map(|n| rule(&format!("w{n}")))
            .collect();
        let mut over = HighlightsEditor::new(&too_many);
        assert_eq!(over.edit(HighlightsEdit::Name(0, "x".into())), None);
    }

    #[test]
    fn removing_the_last_rule_applies_an_empty_list_and_reset_brings_the_built_in_ones() {
        let mut editor = HighlightsEditor::new(&[rule("a")]);
        assert_eq!(editor.edit(HighlightsEdit::Remove(5)), None);
        assert_eq!(editor.edit(HighlightsEdit::Remove(0)), Some(Vec::new()));
        assert!(editor.compiled().is_empty());
        assert_eq!(editor.edit(HighlightsEdit::Reset), Some(default_rules()));
        assert_eq!(editor.compiled().len(), default_rules().len());
    }

    #[test]
    fn what_the_settings_change_from_elsewhere_is_shown_again_and_compiled_again() {
        let mut editor = HighlightsEditor::new(&[rule("a")]);
        let _ = editor.edit(HighlightsEdit::Add);
        let before = Arc::clone(editor.compiled());
        editor.sync(&[rule("x"), rule("y")]);
        assert_eq!(editor.rows().len(), 2);
        assert!(!Arc::ptr_eq(&before, editor.compiled()));
        // In step: what is being edited stays.
        let _ = editor.edit(HighlightsEdit::Add);
        editor.sync(&[rule("x"), rule("y")]);
        assert_eq!(editor.rows().len(), 3);
    }

    #[test]
    fn every_problem_has_a_text() {
        for problem in [
            RuleProblem::NameTooLong,
            RuleProblem::Pattern(PatternError::Empty),
            RuleProblem::Pattern(PatternError::TooLong),
            RuleProblem::Pattern(PatternError::Invalid("unclosed group".into())),
        ] {
            assert!(!problem_text(&problem).is_empty(), "{problem:?}");
        }
    }
}
