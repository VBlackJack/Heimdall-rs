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

//! Terminal highlight rules, as the C# `TerminalHighlightRuleDto` and
//! `TerminalHighlightRuleDefaults`: regular expressions whose matches are drawn in one of six
//! colours in a terminal's text.
//!
//! The C# injects ANSI colour codes into the stream with JavaScript regexes and so guards
//! against catastrophic backtracking by refusing nested quantifiers and back-references. The
//! `regex` crate matches in time linear in the line whatever the pattern, so no pattern is
//! refused for its shape; back-references and look-around are not in its syntax and are
//! refused as the syntax errors they are. Matching is done on the lines as drawn, never on the
//! stream: the terminal's buffer, the transcript and the clipboard keep the bytes the server
//! sent.
//!
//! Which match wins is the C#'s: from the start of a line, the match that begins earliest among
//! all the rules, the earlier rule on a tie, then on from its end. Two deliberate differences:
//! a list the user emptied stays empty (the C# reloads the built-in rules when its list is
//! empty), and matching is done on one terminal row at a time, so a line the terminal wrapped
//! over two rows is matched in two pieces.

use std::fmt;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Longest pattern accepted, in characters, as the C# `MaxPatternLength`.
pub const MAX_PATTERN_LENGTH: usize = 200;

/// Most rules kept, and compiled, as the C# `MaxRuleCount`.
pub const MAX_RULE_COUNT: usize = 32;

/// Longest rule name accepted, in characters. The C# has no limit; a name is only a label.
pub const MAX_NAME_LENGTH: usize = 64;

/// Largest compiled program a pattern may need, in bytes: bounds the memory a pattern such as
/// `\w{1000}` could take. The crate's own default is 10 MiB per rule, too much for 32 rules.
pub const REGEX_SIZE_LIMIT: usize = 256 * 1024;

/// Largest lazy-DFA cache a rule's matcher may grow to, in bytes.
pub const REGEX_DFA_SIZE_LIMIT: usize = 512 * 1024;

/// Longest stretch of a line looked at, in bytes; the rest of a longer line is left as it is.
/// A terminal row is a few hundred characters, so this only bounds a caller that passes more.
pub const MAX_LINE_BYTES: usize = 4096;

/// Most highlighted stretches kept for one line.
pub const MAX_SPANS_PER_LINE: usize = 64;

/// What a rule's colour is when the file names none the application knows, as the C#
/// `NormalizeColor`.
pub const FALLBACK_COLOR: HighlightColor = HighlightColor::Cyan;

/// The colour a rule draws its matches in, as the C# `SupportedColors`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HighlightColor {
    /// Red, drawn bold as the C# `1;31`.
    #[default]
    Red,
    /// Yellow.
    Yellow,
    /// Green.
    Green,
    /// Cyan.
    Cyan,
    /// Magenta.
    Magenta,
    /// Blue.
    Blue,
}

impl HighlightColor {
    /// Every colour, in the order the C# offers them.
    pub const ALL: [Self; 6] = [
        Self::Red,
        Self::Yellow,
        Self::Green,
        Self::Cyan,
        Self::Magenta,
        Self::Blue,
    ];

    /// Its name in the settings file, as the C# colour key.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Red => "red",
            Self::Yellow => "yellow",
            Self::Green => "green",
            Self::Cyan => "cyan",
            Self::Magenta => "magenta",
            Self::Blue => "blue",
        }
    }

    /// The colour named `name`, without regard to case or the spaces around it;
    /// [`FALLBACK_COLOR`] for a name not known, as the C# `NormalizeColor`.
    #[must_use]
    pub fn named(name: &str) -> Self {
        let name = name.trim();
        Self::ALL
            .into_iter()
            .find(|color| color.name().eq_ignore_ascii_case(name))
            .unwrap_or(FALLBACK_COLOR)
    }

    /// The slot of the terminal's 16-colour palette it is drawn with: the ANSI colour of the
    /// C# escape code (`31` to `36`), and for red, which the C# draws bold, the bright one,
    /// as xterm.js draws bold text in bright colours.
    #[must_use]
    pub const fn palette_slot(self) -> usize {
        match self {
            Self::Red => 9,
            Self::Green => 2,
            Self::Yellow => 3,
            Self::Blue => 4,
            Self::Magenta => 5,
            Self::Cyan => 6,
        }
    }

    /// Whether it is drawn in bold, as the C# `1;31` red.
    #[must_use]
    pub const fn bold(self) -> bool {
        matches!(self, Self::Red)
    }
}

impl Serialize for HighlightColor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for HighlightColor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Any text: a colour added by a later version reads as the fallback, never an error
        // that would fail the whole settings file.
        String::deserialize(deserializer).map(|name| Self::named(&name))
    }
}

/// One highlight rule, as the C# `TerminalHighlightRuleDto`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TerminalHighlightRule {
    /// What the list shows it as; the pattern when empty.
    pub name: String,
    /// The regular expression, in the syntax of the `regex` crate.
    pub pattern: String,
    /// The colour of its matches.
    pub color: HighlightColor,
    /// Whether it is applied.
    pub enabled: bool,
}

impl Default for TerminalHighlightRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            pattern: String::new(),
            color: HighlightColor::default(),
            enabled: true,
        }
    }
}

impl TerminalHighlightRule {
    /// A new rule, enabled.
    #[must_use]
    pub fn new(name: &str, pattern: &str, color: HighlightColor) -> Self {
        Self {
            name: name.to_owned(),
            pattern: pattern.to_owned(),
            color,
            enabled: true,
        }
    }

    /// The text its list row shows: the name, else the pattern.
    #[must_use]
    pub fn label(&self) -> &str {
        if self.name.trim().is_empty() {
            self.pattern.trim()
        } else {
            self.name.trim()
        }
    }

    /// The rule as it is saved: name and pattern trimmed.
    #[must_use]
    pub fn trimmed(&self) -> Self {
        Self {
            name: self.name.trim().to_owned(),
            pattern: self.pattern.trim().to_owned(),
            color: self.color,
            enabled: self.enabled,
        }
    }

    /// Why this rule cannot be kept; `None` when it can.
    #[must_use]
    pub fn problem(&self) -> Option<RuleProblem> {
        if self.name.trim().chars().count() > MAX_NAME_LENGTH {
            return Some(RuleProblem::NameTooLong);
        }
        validate_pattern(&self.pattern)
            .err()
            .map(RuleProblem::Pattern)
    }
}

/// The rules of a new installation, and of a file written before the setting, as the C#
/// `CreateDefaultRules`.
#[must_use]
pub fn default_rules() -> Vec<TerminalHighlightRule> {
    vec![
        TerminalHighlightRule::new(
            "Errors",
            r"\b(?:FATAL|CRITICAL|ERROR|FAILED|FAIL|EXCEPTION)\b",
            HighlightColor::Red,
        ),
        TerminalHighlightRule::new(
            "Warnings",
            r"\b(?:WARNING|WARN|DEPRECATED)\b",
            HighlightColor::Yellow,
        ),
        TerminalHighlightRule::new(
            "Success",
            r"\b(?:SUCCESS|PASSED|READY|ACTIVE|OK)\b",
            HighlightColor::Green,
        ),
        TerminalHighlightRule::new("IPv4", r"\b(?:\d{1,3}\.){3}\d{1,3}\b", HighlightColor::Cyan),
    ]
}

/// Why a pattern is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    /// No pattern.
    Empty,
    /// More than [`MAX_PATTERN_LENGTH`] characters.
    TooLong,
    /// Not a regular expression the matcher takes, or too large once compiled; what the
    /// parser said, on one line.
    Invalid(String),
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty pattern"),
            Self::TooLong => write!(f, "pattern longer than {MAX_PATTERN_LENGTH} characters"),
            Self::Invalid(why) => f.write_str(why),
        }
    }
}

/// Why a rule cannot be kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleProblem {
    /// Its name is longer than [`MAX_NAME_LENGTH`] characters.
    NameTooLong,
    /// Its pattern is refused.
    Pattern(PatternError),
}

/// The first line of what the parser said, without the pattern echoed back: the part after
/// its last `error:`.
fn one_line(error: &regex::Error) -> String {
    let text = error.to_string();
    let said = text
        .rsplit_once("error:")
        .map_or(text.as_str(), |(_, after)| after);
    said.trim().lines().next().unwrap_or_default().to_owned()
}

fn compile(pattern: &str) -> Result<Regex, PatternError> {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return Err(PatternError::Empty);
    }
    if pattern.chars().count() > MAX_PATTERN_LENGTH {
        return Err(PatternError::TooLong);
    }
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|error| PatternError::Invalid(one_line(&error)))
}

/// Checks `pattern` as the C# `TryValidateRule` does: not empty, within
/// [`MAX_PATTERN_LENGTH`], and one the matcher takes.
///
/// # Errors
///
/// Returns why the pattern is refused.
pub fn validate_pattern(pattern: &str) -> Result<(), PatternError> {
    compile(pattern).map(drop)
}

/// Whether `rules` can be kept: at most [`MAX_RULE_COUNT`] of them, each without a problem.
#[must_use]
pub fn rules_accepted(rules: &[TerminalHighlightRule]) -> bool {
    rules.len() <= MAX_RULE_COUNT && rules.iter().all(|rule| rule.problem().is_none())
}

/// A stretch of a line to draw in a colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighlightSpan {
    /// First byte.
    pub start: usize,
    /// Byte after the last.
    pub end: usize,
    /// Its colour.
    pub color: HighlightColor,
}

/// The rules compiled, ready to match lines. Compile once when the rules change and keep it:
/// compiling is the costly part, matching a line is not.
#[derive(Debug, Clone, Default)]
pub struct HighlightRules {
    compiled: Vec<(Regex, HighlightColor)>,
}

impl HighlightRules {
    /// Compiles the enabled rules of `rules`, in their order, the first [`MAX_RULE_COUNT`]
    /// only; one whose pattern is refused is left out, as the C# `ResolveEffectiveRules`
    /// leaves it out.
    #[must_use]
    pub fn compile(rules: &[TerminalHighlightRule]) -> Self {
        Self {
            compiled: rules
                .iter()
                .take(MAX_RULE_COUNT)
                .filter(|rule| rule.enabled)
                .filter_map(|rule| compile(&rule.pattern).ok().map(|regex| (regex, rule.color)))
                .collect(),
        }
    }

    /// Whether no rule is applied.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.compiled.is_empty()
    }

    /// How many rules are applied.
    #[must_use]
    pub fn len(&self) -> usize {
        self.compiled.len()
    }

    /// The stretches of `line` to colour, in order of position and never overlapping, chosen
    /// as the C# `terminal.html` chooses them: from the start of the line, the match that
    /// begins earliest among all the rules wins, a tie goes to the rule earlier in the list,
    /// and the search goes on after its end. An empty match is no match. Only the first
    /// [`MAX_LINE_BYTES`] of `line` are looked at, and at most [`MAX_SPANS_PER_LINE`]
    /// stretches are kept.
    #[must_use]
    pub fn spans(&self, line: &str) -> Vec<HighlightSpan> {
        let mut spans: Vec<HighlightSpan> = Vec::new();
        if self.compiled.is_empty() {
            return spans;
        }
        let line = &line[..floor_boundary(line, MAX_LINE_BYTES)];
        // Each rule's next match at or after the cursor, found again only once the cursor
        // has gone past it: the work stays bounded by the line, not by the stretches.
        let mut next: Vec<Option<(usize, usize)>> = vec![None; self.compiled.len()];
        let mut stale = vec![true; self.compiled.len()];
        let mut cursor = 0;
        while cursor < line.len() && spans.len() < MAX_SPANS_PER_LINE {
            let mut best: Option<(usize, usize, usize)> = None;
            for (at, (regex, _)) in self.compiled.iter().enumerate() {
                if stale[at] || next[at].is_some_and(|(start, _)| start < cursor) {
                    next[at] = next_non_empty(regex, line, cursor);
                    stale[at] = false;
                }
                if let Some((start, end)) = next[at]
                    && best.is_none_or(|(best_start, _, _)| start < best_start)
                {
                    best = Some((start, end, at));
                }
            }
            let Some((start, end, at)) = best else {
                break;
            };
            spans.push(HighlightSpan {
                start,
                end,
                color: self.compiled[at].1,
            });
            cursor = end;
        }
        spans
    }
}

/// The first match of `regex` in `line` that begins at or after `from` and is not empty.
fn next_non_empty(regex: &Regex, line: &str, from: usize) -> Option<(usize, usize)> {
    let mut at = from;
    while at <= line.len() {
        let found = regex.find_at(line, at)?;
        if found.start() != found.end() {
            return Some((found.start(), found.end()));
        }
        // Past the empty match, by one character.
        at = found.end() + line[found.end()..].chars().next().map_or(1, char::len_utf8);
    }
    None
}

/// The largest index at most `limit` that is a character boundary of `text`.
fn floor_boundary(text: &str, limit: usize) -> usize {
    let mut at = limit.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}
