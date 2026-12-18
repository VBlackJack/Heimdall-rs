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

//! The terminal highlight rules: the matcher, the checks, and what the settings file keeps.

use std::fmt::Write as _;

use heimdall_core::settings::{SETTINGS_FILE_NAME, Settings};
use heimdall_core::terminal_highlight::{
    HighlightColor, HighlightRules, MAX_LINE_BYTES, MAX_NAME_LENGTH, MAX_PATTERN_LENGTH,
    MAX_RULE_COUNT, MAX_SPANS_PER_LINE, PatternError, RuleProblem, TerminalHighlightRule,
    default_rules, rules_accepted, validate_pattern,
};

fn rule(pattern: &str, color: HighlightColor) -> TerminalHighlightRule {
    TerminalHighlightRule::new("rule", pattern, color)
}

fn found(rules: &HighlightRules, line: &str) -> Vec<(String, HighlightColor)> {
    rules
        .spans(line)
        .into_iter()
        .map(|span| (line[span.start..span.end].to_owned(), span.color))
        .collect()
}

#[test]
fn the_built_in_rules_are_the_csharp_four_and_all_compile() {
    let rules = default_rules();
    let names: Vec<&str> = rules.iter().map(|rule| rule.name.as_str()).collect();
    assert_eq!(names, ["Errors", "Warnings", "Success", "IPv4"]);
    assert!(rules.iter().all(|rule| rule.enabled));
    assert!(rules_accepted(&rules));
    let compiled = HighlightRules::compile(&rules);
    assert_eq!(compiled.len(), 4);
    assert_eq!(
        found(&compiled, "ERROR: host 10.0.0.1 is WARN but OK"),
        [
            ("ERROR".to_owned(), HighlightColor::Red),
            ("10.0.0.1".to_owned(), HighlightColor::Cyan),
            ("WARN".to_owned(), HighlightColor::Yellow),
            ("OK".to_owned(), HighlightColor::Green),
        ]
    );
}

#[test]
fn the_earliest_match_wins_and_a_tie_goes_to_the_earlier_rule() {
    let rules = HighlightRules::compile(&[
        rule("error code", HighlightColor::Red),
        rule("error", HighlightColor::Blue),
        rule("code", HighlightColor::Green),
    ]);
    assert_eq!(
        found(&rules, "an error code, an error"),
        [
            ("error code".to_owned(), HighlightColor::Red),
            ("error".to_owned(), HighlightColor::Blue),
        ],
        "a tie at one position goes to the earlier rule, the rest is read on from its end"
    );
    // The match that begins first wins, whatever the order of the rules.
    let rules = HighlightRules::compile(&[
        rule("bc", HighlightColor::Red),
        rule("abc", HighlightColor::Blue),
    ]);
    assert_eq!(
        found(&rules, "abc"),
        [("abc".to_owned(), HighlightColor::Blue)]
    );
}

#[test]
fn an_empty_match_before_a_real_one_does_not_use_up_the_stretches() {
    let rules = HighlightRules::compile(&[rule(r"\d*", HighlightColor::Red)]);
    let line = "a1 ".repeat(MAX_SPANS_PER_LINE + 8);
    let spans = rules.spans(&line);
    assert_eq!(
        spans.len(),
        MAX_SPANS_PER_LINE,
        "every kept stretch is a real match"
    );
    assert!(spans.iter().all(|span| span.start < span.end));
    assert_eq!(
        found(&rules, "x 12 y 3"),
        [
            ("12".to_owned(), HighlightColor::Red),
            ("3".to_owned(), HighlightColor::Red),
        ]
    );
}

#[test]
fn a_later_rule_fills_the_gaps_between_earlier_matches_in_order_of_position() {
    let rules = HighlightRules::compile(&[
        rule("cc", HighlightColor::Red),
        rule("a", HighlightColor::Blue),
    ]);
    let spans = rules.spans("a cc a");
    let starts: Vec<usize> = spans.iter().map(|span| span.start).collect();
    assert_eq!(starts, [0, 2, 5], "sorted by position");
    // A match that only touches another is not an overlap.
    let touching = HighlightRules::compile(&[
        rule("ab", HighlightColor::Red),
        rule("cd", HighlightColor::Blue),
    ]);
    assert_eq!(touching.spans("abcd").len(), 2);
}

#[test]
fn a_disabled_or_refused_rule_is_left_out_and_the_others_still_apply() {
    let mut off = rule("b", HighlightColor::Red);
    off.enabled = false;
    let rules = HighlightRules::compile(&[
        off,
        rule("(", HighlightColor::Red),
        rule("", HighlightColor::Red),
        rule("a", HighlightColor::Green),
    ]);
    assert_eq!(rules.len(), 1);
    assert_eq!(found(&rules, "abab").len(), 2);
}

#[test]
fn an_empty_match_is_no_stretch() {
    let rules = HighlightRules::compile(&[rule("x*", HighlightColor::Red)]);
    assert_eq!(
        found(&rules, "abxxc"),
        [("xx".to_owned(), HighlightColor::Red)]
    );
}

#[test]
fn matches_are_byte_ranges_on_character_boundaries_for_any_unicode_text() {
    let rules = HighlightRules::compile(&[
        rule("\u{e9}t\u{e9}", HighlightColor::Green),
        rule("\u{4e2d}+", HighlightColor::Red),
        rule("(?i)ERREUR", HighlightColor::Red),
    ]);
    let line = "l'\u{e9}t\u{e9} \u{4e2d}\u{4e2d} erreur \u{1f600}";
    let shown = found(&rules, line);
    assert_eq!(
        shown,
        [
            ("\u{e9}t\u{e9}".to_owned(), HighlightColor::Green),
            ("\u{4e2d}\u{4e2d}".to_owned(), HighlightColor::Red),
            ("erreur".to_owned(), HighlightColor::Red),
        ]
    );
}

#[test]
fn a_pattern_that_backtracks_badly_elsewhere_runs_in_linear_time_here() {
    // The C# refuses these shapes; the matcher here cannot be stalled by them.
    let rules = HighlightRules::compile(&[rule("(a+)+$", HighlightColor::Red)]);
    assert_eq!(rules.len(), 1);
    let line = format!("{}!", "a".repeat(MAX_LINE_BYTES / 2));
    let started = std::time::Instant::now();
    assert!(rules.spans(&line).is_empty());
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn only_the_start_of_a_very_long_line_is_looked_at() {
    let rules = HighlightRules::compile(&[rule("needle", HighlightColor::Red)]);
    let line = format!("{}needle", "x".repeat(MAX_LINE_BYTES));
    assert!(rules.spans(&line).is_empty(), "past the bound");
    // A multi-byte character across the bound does not split.
    let split = format!("{}\u{e9}needle", "x".repeat(MAX_LINE_BYTES - 1));
    assert!(rules.spans(&split).is_empty());
    let inside = format!("needle{}", "x".repeat(MAX_LINE_BYTES * 2));
    assert_eq!(rules.spans(&inside).len(), 1);
}

#[test]
fn the_stretches_kept_for_one_line_are_bounded() {
    let rules = HighlightRules::compile(&[rule("a", HighlightColor::Red)]);
    let line = "a ".repeat(MAX_SPANS_PER_LINE * 3);
    assert_eq!(rules.spans(&line).len(), MAX_SPANS_PER_LINE);
}

#[test]
fn only_the_first_rules_up_to_the_cap_are_compiled() {
    let many: Vec<TerminalHighlightRule> = (0..MAX_RULE_COUNT + 5)
        .map(|n| rule(&format!("w{n}x"), HighlightColor::Red))
        .collect();
    assert!(!rules_accepted(&many), "too many to keep");
    assert_eq!(HighlightRules::compile(&many).len(), MAX_RULE_COUNT);
    assert!(rules_accepted(&many[..MAX_RULE_COUNT]));
}

#[test]
fn patterns_are_checked_and_refused_with_a_message_never_a_panic() {
    assert_eq!(validate_pattern(""), Err(PatternError::Empty));
    assert_eq!(validate_pattern("   "), Err(PatternError::Empty));
    let long = "a".repeat(MAX_PATTERN_LENGTH + 1);
    assert_eq!(validate_pattern(&long), Err(PatternError::TooLong));
    assert!(validate_pattern(&"a".repeat(MAX_PATTERN_LENGTH)).is_ok());
    for bad in ["[unterminated", "(", "*a", r"(a)\1", "(?=a)b", r"\p{Nope}"] {
        match validate_pattern(bad) {
            Err(PatternError::Invalid(why)) => {
                assert!(!why.is_empty() && !why.contains('\n'), "{bad}: {why}");
            }
            other => panic!("{bad}: {other:?}"),
        }
    }
    // Too large once compiled.
    assert!(matches!(
        validate_pattern(r"\w{1000}\w{1000}"),
        Err(PatternError::Invalid(_))
    ));
    assert!(validate_pattern(r"\bERROR\b").is_ok());
}

#[test]
fn a_rule_is_checked_for_its_name_and_its_pattern() {
    let mut long_name = rule("a", HighlightColor::Red);
    long_name.name = "n".repeat(MAX_NAME_LENGTH + 1);
    assert_eq!(long_name.problem(), Some(RuleProblem::NameTooLong));
    assert_eq!(
        rule("", HighlightColor::Red).problem(),
        Some(RuleProblem::Pattern(PatternError::Empty))
    );
    assert_eq!(rule("a", HighlightColor::Red).problem(), None);
    let spaced = TerminalHighlightRule::new("  n  ", "  a  ", HighlightColor::Red);
    assert_eq!(spaced.trimmed().name, "n");
    assert_eq!(spaced.trimmed().pattern, "a");
    assert_eq!(
        TerminalHighlightRule::new("", "a", HighlightColor::Red).label(),
        "a"
    );
}

#[test]
fn colours_are_named_as_the_csharp_keys_and_an_unknown_one_reads_as_cyan() {
    for color in HighlightColor::ALL {
        assert_eq!(HighlightColor::named(color.name()), color);
    }
    assert_eq!(HighlightColor::named(" RED "), HighlightColor::Red);
    assert_eq!(HighlightColor::named("orange"), HighlightColor::Cyan);
    assert_eq!(HighlightColor::named(""), HighlightColor::Cyan);
    assert!(HighlightColor::Red.bold());
    assert!(!HighlightColor::Blue.bold());
}

#[test]
fn highlights_are_off_with_the_built_in_rules_until_chosen() {
    let settings = Settings::default();
    assert!(!settings.terminal_highlights);
    assert_eq!(settings.terminal_highlight_rules, default_rules());
}

#[test]
fn the_choice_and_the_rules_round_trip_through_the_file_and_an_export() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(SETTINGS_FILE_NAME);
    let mut settings = Settings {
        terminal_highlights: true,
        ..Settings::default()
    };
    let mut off = TerminalHighlightRule::new("Todo", r"\bTODO\b", HighlightColor::Magenta);
    off.enabled = false;
    settings.terminal_highlight_rules = vec![
        rule("first", HighlightColor::Blue),
        off,
        TerminalHighlightRule::new("Unicode \u{e9}", "\u{e9}+", HighlightColor::Yellow),
    ];
    settings.save(&path).expect("save");

    let read = Settings::load(&path).expect("load");
    assert!(read.terminal_highlights);
    assert_eq!(
        read.terminal_highlight_rules,
        settings.terminal_highlight_rules
    );

    let text = std::fs::read_to_string(&path).expect("text");
    assert!(text.contains("highlights = true"), "{text}");
    assert!(text.contains("color = \"magenta\""), "{text}");

    let (exported, _) = settings.export(None, false);
    let imported = Settings::default().import(&exported).expect("read");
    assert!(imported.settings.terminal_highlights);
    assert_eq!(
        imported.settings.terminal_highlight_rules,
        settings.terminal_highlight_rules
    );
}

#[test]
fn an_empty_list_is_the_choice_of_none_and_is_not_the_built_in_rules() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(SETTINGS_FILE_NAME);
    let mut settings = Settings::default();
    settings.terminal_highlight_rules.clear();
    settings.save(&path).expect("save");
    assert!(
        Settings::load(&path)
            .expect("load")
            .terminal_highlight_rules
            .is_empty()
    );
}

#[test]
fn a_file_written_before_the_setting_reads_as_off_with_the_built_in_rules() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(SETTINGS_FILE_NAME);
    std::fs::write(
        &path,
        "version = 1\n\n[terminal]\ncolor_scheme = \"Nord\"\nfont_size = 14\n",
    )
    .expect("write");
    let read = Settings::load(&path).expect("old file");
    assert!(!read.terminal_highlights);
    assert_eq!(read.terminal_highlight_rules, default_rules());
}

#[test]
fn a_file_with_odd_rules_is_read_and_bounded_never_refused() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(SETTINGS_FILE_NAME);
    let mut text = String::from("version = 1\n\n[terminal]\nhighlights = true\n");
    // Missing fields take their defaults, an unknown colour reads as cyan, an unknown key is
    // ignored, and a bad pattern stays in the list (the editor shows it) but is never compiled.
    text.push_str("\n[[terminal.highlight_rules]]\npattern = \"a\"\n");
    text.push_str("\n[[terminal.highlight_rules]]\nname = \"x\"\npattern = \"b\"\ncolor = \"orange\"\nenabled = false\nfuture = 1\n");
    text.push_str("\n[[terminal.highlight_rules]]\npattern = \"(\"\n");
    for n in 0..MAX_RULE_COUNT {
        write!(text, "\n[[terminal.highlight_rules]]\npattern = \"w{n}\"\n").expect("string");
    }
    std::fs::write(&path, text).expect("write");
    let read = Settings::load(&path).expect("read");
    let rules = &read.terminal_highlight_rules;
    assert_eq!(rules.len(), MAX_RULE_COUNT, "bounded as it is read");
    assert!(rules[0].enabled && rules[0].color == HighlightColor::Red && rules[0].name.is_empty());
    assert_eq!(rules[1].color, HighlightColor::Cyan);
    assert!(!rules[1].enabled);
    assert_eq!(HighlightRules::compile(rules).len(), MAX_RULE_COUNT - 2);
}
