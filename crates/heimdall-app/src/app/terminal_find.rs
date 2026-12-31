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

//! The terminal search bar's options, as the C# one's: match case and regular expression.
//! With both off the terminal searches by itself; else the pattern is compiled once for the
//! press and matched row by row, given up past a deadline. Neither the pattern nor the
//! error of one that does not compile, which quotes it, is ever logged.

use std::time::{Duration, Instant};

use heimdall_term::{FindDirection, Found, Terminal};
use regex::{Regex, RegexBuilder};

use super::App;
use crate::ids::TabId;

/// The most a compiled pattern, and the cache it matches with, may each take.
const PATTERN_SIZE_LIMIT: usize = 256 * 1024;

/// The most characters of a pattern compiled.
const PATTERN_MAX_CHARS: usize = 1024;

/// How long a search may take on the window's thread.
const SEARCH_DEADLINE: Duration = Duration::from_millis(500);

/// Why a search of a terminal's history was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindProblem {
    /// The regular expression does not compile.
    Invalid,
    /// The pattern is too large to compile, or took too long to search for.
    TooCostly,
}

/// `query` as a pattern, taken literally unless `regex`.
fn compile(query: &str, match_case: bool, regex: bool) -> Result<Regex, FindProblem> {
    if query.chars().count() > PATTERN_MAX_CHARS {
        return Err(FindProblem::TooCostly);
    }
    let pattern = if regex {
        query.to_owned()
    } else {
        regex::escape(query)
    };
    RegexBuilder::new(&pattern)
        .case_insensitive(!match_case)
        .size_limit(PATTERN_SIZE_LIMIT)
        .dfa_size_limit(PATTERN_SIZE_LIMIT)
        .build()
        .map_err(|error| match error {
            regex::Error::CompiledTooBig(_) => FindProblem::TooCostly,
            _ => FindProblem::Invalid,
        })
}

/// Looks for `pattern` in `terminal`, given up once `overdue`, asked before each row and
/// each match, says so. `padded` reads each row with its trailing blanks, as a literal
/// text is looked for; else they are trimmed, for `$` to be the end of what is written.
fn search(
    terminal: &mut Terminal,
    pattern: &Regex,
    padded: bool,
    direction: FindDirection,
    mut overdue: impl FnMut() -> bool,
) -> Result<Option<Found>, FindProblem> {
    let mut stopped = false;
    let matcher = |row: &str| {
        stopped = overdue();
        let mut ranges = Vec::new();
        let mut matches = pattern.find_iter(row);
        while !stopped {
            let Some(found) = matches.next() else {
                return Some(ranges);
            };
            ranges.push(found.range());
            stopped = overdue();
        }
        None
    };
    let found = if padded {
        terminal.find_padded(direction, matcher)
    } else {
        terminal.find_with(direction, matcher)
    };
    if stopped {
        Err(FindProblem::TooCostly)
    } else {
        Ok(found)
    }
}

impl App {
    /// A press of the search bar over `tab`'s terminal: `query` looked for that way. A
    /// search not made clears the selection, and the tab says why.
    pub(super) fn find_in_terminal(
        &mut self,
        tab: TabId,
        query: &str,
        match_case: bool,
        regex: bool,
        direction: FindDirection,
    ) {
        let Some(tab) = self.tab_mut(tab) else {
            return;
        };
        let searched = if query.is_empty() || !(match_case || regex) {
            Ok(tab.terminal.find(query, direction))
        } else {
            // The compilation counts too.
            let started = Instant::now();
            compile(query, match_case, regex).and_then(|pattern| {
                search(&mut tab.terminal, &pattern, !regex, direction, || {
                    started.elapsed() >= SEARCH_DEADLINE
                })
            })
        };
        tab.find_problem = searched.err();
        if tab.find_problem.is_some() {
            tab.terminal.clear_selection();
        }
        tab.find_found = searched.ok().flatten();
        tab.find_missed = tab.find_found.is_none();
    }

    /// Forgets the last search of `tab`'s terminal, its selection with it: the next one
    /// starts from the view.
    pub(super) fn reset_find(&mut self, tab: TabId) {
        if let Some(tab) = self.tab_mut(tab) {
            tab.terminal.clear_selection();
            tab.find_found = None;
            tab.find_missed = false;
            tab.find_problem = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use heimdall_term::{GridSize, TerminalConfig};

    use super::*;

    fn terminal(text: &str) -> Terminal {
        let mut terminal = Terminal::new(GridSize { cols: 40, rows: 6 }, TerminalConfig::default());
        terminal.feed(text.as_bytes());
        terminal
    }

    /// What `query` finds in `terminal`, going up from the view, and what is then selected.
    fn found(
        terminal: &mut Terminal,
        query: &str,
        match_case: bool,
        regex: bool,
    ) -> (Option<usize>, Option<String>) {
        terminal.clear_selection();
        let pattern = compile(query, match_case, regex).expect("pattern");
        let total = search(terminal, &pattern, !regex, FindDirection::Up, || false)
            .expect("searched")
            .map(|found| found.total);
        (total, terminal.selected_text())
    }

    #[test]
    fn match_case_and_regex_each_search_as_they_say() {
        let mut terminal = terminal("Error a.b\r\nerror axb\r\n\u{65e5}\u{672c} 42   \r\n");
        let text = |text: &str| Some(text.to_owned());
        assert_eq!(
            found(&mut terminal, "Error", true, false),
            (Some(1), text("Error"))
        );
        assert_eq!(
            found(&mut terminal, "a.b", true, false),
            (Some(1), text("a.b")),
            "taken literally"
        );
        assert_eq!(found(&mut terminal, "a.b", false, true).0, Some(2));
        assert_eq!(
            found(&mut terminal, "ERROR", false, true).0,
            Some(2),
            "whatever the case"
        );
        assert_eq!(found(&mut terminal, "ERROR", true, true), (None, None));
        assert_eq!(
            found(&mut terminal, "42$", false, true),
            (Some(1), text("42")),
            "the end of the row's text"
        );
        assert_eq!(
            found(&mut terminal, "x*", false, true),
            (Some(1), text("x")),
            "empty matches are none"
        );
        assert_eq!(
            found(&mut terminal, "\u{672c} \\d+", false, true),
            (Some(1), text("\u{672c} 42"))
        );
    }

    #[test]
    fn a_bad_or_costly_pattern_is_told_apart() {
        assert_eq!(compile("(", false, true).err(), Some(FindProblem::Invalid));
        assert_eq!(
            compile(r"\w{5000}", false, true).err(),
            Some(FindProblem::TooCostly)
        );
        assert!(compile("(", false, false).is_ok(), "literal");
    }

    #[test]
    fn a_long_pattern_is_too_costly_and_a_trailing_space_is_found_as_without_options() {
        let long = "a".repeat(PATTERN_MAX_CHARS + 1);
        assert_eq!(
            compile(&long, true, false).err(),
            Some(FindProblem::TooCostly)
        );
        assert!(compile(&long[1..], true, false).is_ok());
        let mut terminal = terminal("error\r\n");
        assert_eq!(found(&mut terminal, "error ", true, false).0, Some(1));
    }

    #[test]
    fn the_deadline_is_checked_between_the_matches_of_one_row() {
        let mut terminal = terminal("aaaaaaaa");
        let pattern = compile("a", true, false).expect("pattern");
        let mut asked = 0;
        let searched = search(&mut terminal, &pattern, true, FindDirection::Up, || {
            asked += 1;
            asked > 3
        });
        assert_eq!(searched, Err(FindProblem::TooCostly));
        assert_eq!(asked, 4, "no match after it");
    }

    #[test]
    fn a_search_past_its_deadline_is_too_costly_and_selects_nothing() {
        let mut terminal = terminal("aa\r\naa\r\naa\r\n");
        let pattern = compile("aa", true, false).expect("pattern");
        let mut rows = 0;
        let searched = search(&mut terminal, &pattern, true, FindDirection::Up, || {
            rows += 1;
            rows > 2
        });
        assert_eq!(searched, Err(FindProblem::TooCostly));
        assert_eq!(rows, 3, "no row after it");
        assert_eq!(terminal.selected_text(), None);
    }
}
