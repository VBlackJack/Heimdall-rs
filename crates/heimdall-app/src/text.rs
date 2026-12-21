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

//! Text chosen by a server (titles, prompts, disconnect messages) made safe to show.
//!
//! Control characters and Unicode bidirectional controls are removed: the latter can make a
//! prompt read differently from what it is (Trojan Source, CVE-2021-42574). Length is capped.
//!
//! The words of a keyboard-interactive question are held to a stricter rule, as the C#
//! `ServerPromptText`: they sit in a Heimdall dialog, so they must not be able to lay
//! themselves out as Heimdall's own text. See [`server_prompt_text`].
//!
//! A report a server wrote (a WHOIS reply, a service banner) keeps its lines: see
//! [`server_report_text`].
//!
//! A command about to be run is shown the other way: nothing removed, nothing cut, every
//! invisible character written out.

use std::fmt::Write as _;
use std::iter::Peekable;
use std::str::Chars;

/// Longest server text shown, in characters.
pub const MAX_SERVER_TEXT_CHARS: usize = 256;

/// Unicode bidirectional formatting characters.
const BIDI_CONTROLS: [char; 12] = [
    '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

/// `text` without control or bidi characters, at most [`MAX_SERVER_TEXT_CHARS`] long.
#[must_use]
pub fn server_text(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !BIDI_CONTROLS.contains(c))
        .take(MAX_SERVER_TEXT_CHARS)
        .collect()
}

/// Appended to a server prompt cut at [`MAX_SERVER_TEXT_CHARS`].
pub const TRUNCATION_MARKER: &str = "...";

/// `text`, sent by a server in a keyboard-interactive question, made unable to pass for
/// Heimdall's own words: a control character, a line or paragraph separator and any space
/// become one plain space, so words stay apart but no new line or paragraph can start;
/// format characters (bidirectional controls, zero-width characters, the byte order mark,
/// tags) are dropped; runs of spaces become one; the result is trimmed, and cut at
/// [`MAX_SERVER_TEXT_CHARS`] with [`TRUNCATION_MARKER`] after it.
#[must_use]
pub fn server_prompt_text(text: &str) -> String {
    let mut kept = String::with_capacity(text.len().min(MAX_SERVER_TEXT_CHARS));
    let mut pending_space = false;
    for c in text.chars() {
        if c.is_control() || c.is_whitespace() || is_separator(c) {
            pending_space = !kept.is_empty();
        } else if !is_invisible(c) {
            if pending_space {
                kept.push(' ');
                pending_space = false;
            }
            kept.push(c);
        }
    }
    match kept.char_indices().nth(MAX_SERVER_TEXT_CHARS) {
        Some((cut, _)) => {
            let mut capped = kept[..cut].trim_end().to_owned();
            capped.push_str(TRUNCATION_MARKER);
            capped
        }
        None => kept,
    }
}

/// The line and paragraph separators, which start a new line where they stand.
fn is_separator(c: char) -> bool {
    matches!(c, '\u{2028}' | '\u{2029}')
}

/// Whether `c` shows nothing, or changes how what follows shows; the list is the core's.
pub(crate) fn is_invisible(c: char) -> bool {
    heimdall_core::invisible::is_invisible(c)
}

/// `text` with every character that would not show as itself written out as `\u{...}`:
/// controls, format and separator characters, unassigned code points, the letters that draw
/// nothing, a variation selector with no base it can modify, and any space other than the plain
/// one. Nothing is removed and nothing is cut, so what is shown is what there is, for a command
/// someone is about to agree to run.
///
/// This is the form of a value to confirm (a command, a path, a paste): a run of more than
/// [`MAX_PLAIN_SPACE_RUN`] plain spaces is written out too, so a wide gap cannot push text out
/// of sight, and a long run of one written-out character is written once with its count
/// (`\u{200B*4000}`). A caller showing text that only has to be readable, not agreed to, uses
/// [`visible_chars`], which keeps spaces as they are and every escape written one by one.
#[must_use]
pub fn visible_text(text: &str) -> String {
    written_out(text, false, true)
}

/// [`visible_text`], and every character outside ASCII written out too: for a value read from
/// a file that names what is trusted, where a letter that looks like another must show.
#[must_use]
pub fn ascii_text(text: &str) -> String {
    let mut ascii = String::new();
    for character in visible_text(text).chars() {
        if character.is_ascii() {
            ascii.push(character);
        } else {
            // Writing into a string cannot fail.
            let _ = write!(ascii, "\\u{{{:04X}}}", u32::from(character));
        }
    }
    ascii
}

/// [`visible_text`] without the rules of a confirmation: spaces are shown as they are and no
/// run is counted, for a report whose columns are aligned with spaces.
#[must_use]
pub fn visible_chars(text: &str) -> String {
    written_out(text, false, false)
}

/// [`visible_chars`] for one line of a file shown as text, a log's: its tabs kept, as they
/// align its columns and show as what they are; every other control character (a lone
/// `\r`, an escape), and every format, separator or bidirectional one (`U+202A` to
/// `U+202E`, `U+2066` to `U+2069`), written out.
#[must_use]
pub fn visible_line(text: &str) -> String {
    written_out(text, true, false)
}

/// The longest run of plain spaces written as it is; a longer run is written out, as the C#
/// `UntrustedText.MaxPlainSpaceRun`, so a wide gap cannot push text out of sight.
const MAX_PLAIN_SPACE_RUN: usize = 16;

/// The longest run of one escaped character written one escape at a time; a longer run is
/// written once with its count, `\u{0020*300}` (the C# `MaxRepeatedEscapesWrittenOut`).
const MAX_REPEATED_ESCAPES_WRITTEN_OUT: usize = 3;

/// Separates the code point of an escape from its repeat count.
const REPEAT_SEPARATOR: char = '*';

/// Characters that draw nothing yet are letters or marks: combining grapheme joiner, Hangul
/// fillers, Khmer inherent vowels, Mongolian variation selectors, the braille blank, the
/// Khitan small script filler, the musical null notehead. The list is the C#'s; unassigned code
/// points are not covered (that needs a Unicode table).
const INVISIBLE_LETTERS: [char; 14] = [
    '\u{034F}',
    '\u{115F}',
    '\u{1160}',
    '\u{17B4}',
    '\u{17B5}',
    '\u{180B}',
    '\u{180C}',
    '\u{180D}',
    '\u{180F}',
    '\u{2800}',
    '\u{3164}',
    '\u{FFA0}',
    '\u{16FE4}',
    '\u{1D159}',
];

/// Format characters the shared [`is_invisible`] list lacks (Unicode category Cf): the
/// Duployan shorthand format controls, the musical symbol format controls, the Kaithi number
/// signs and the Egyptian hieroglyph format controls.
const HIDDEN_FORMAT_RANGES: [(char, char); 5] = [
    ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'),
    ('\u{110BD}', '\u{110BD}'),
    ('\u{110CD}', '\u{110CD}'),
    ('\u{13430}', '\u{1343F}'),
];

/// Whether `c` is one of the [`HIDDEN_FORMAT_RANGES`].
fn is_hidden_format(c: char) -> bool {
    HIDDEN_FORMAT_RANGES
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&c))
}

/// The code points unassigned (category Cn) in the Unicode tables of the regex crate; they draw
/// nothing, or whatever a later version gives them. Those tables may lag behind the standard
/// library's, so a newly assigned character can be written out too: over-escaping is safe.
static UNASSIGNED: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"^\p{Cn}$").expect("a valid pattern"));

/// Whether `c` is unassigned. ASCII never is.
fn is_unassigned(c: char) -> bool {
    !c.is_ascii() && UNASSIGNED.is_match(c.encode_utf8(&mut [0; 4]))
}

/// The ASCII characters a variation selector may follow: the bases of an emoji keycap sequence.
const KEYCAP_BASES: &str = "0123456789#*";

/// What a character written as it is offers a variation selector that follows it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BaseKind {
    /// Nothing: a space, an escape, a combining mark, a selector, an ordinary ASCII character.
    None,
    /// A character a basic selector may follow (emoji, symbol, keycap base).
    Basic,
    /// An ideograph: a supplementary selector may follow as well.
    Ideograph,
}

/// A basic variation selector (`FE00` to `FE0F`) or a supplementary one (`E0100` to `E01EF`).
fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// Whether `c` is a combining mark (the main blocks), which no selector may follow.
fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036F}'
        | '\u{1AB0}'..='\u{1AFF}'
        | '\u{1DC0}'..='\u{1DFF}'
        | '\u{20D0}'..='\u{20FF}'
        | '\u{FE20}'..='\u{FE2F}')
}

/// Whether `c` is an ideograph (the CJK blocks), the base of an ideographic variation sequence.
fn is_ideograph(c: char) -> bool {
    matches!(c,
        '\u{3400}'..='\u{4DBF}'
        | '\u{4E00}'..='\u{9FFF}'
        | '\u{F900}'..='\u{FAFF}'
        | '\u{20000}'..='\u{2FA1F}'
        | '\u{30000}'..='\u{323AF}')
}

/// What a character shown as itself offers a variation selector that follows.
fn base_kind(c: char) -> BaseKind {
    if is_combining_mark(c) {
        BaseKind::None
    } else if is_ideograph(c) {
        BaseKind::Ideograph
    } else if !c.is_ascii() || KEYCAP_BASES.contains(c) {
        BaseKind::Basic
    } else {
        BaseKind::None
    }
}

/// Whether a variation selector `selector` may stay as it is behind `preceding`.
fn selector_can_follow(preceding: BaseKind, selector: char) -> bool {
    if u32::from(selector) >= 0xE0100 {
        preceding == BaseKind::Ideograph
    } else {
        preceding != BaseKind::None
    }
}

/// Builds the shown text: merges a run of one escaped character into a pending escape and
/// remembers what the last piece offers a variation selector.
struct VisibleWriter {
    shown: String,
    pending: Option<(char, usize)>,
    preceding: BaseKind,
    /// A long run of one escape is written once with its count.
    count_runs: bool,
}

impl VisibleWriter {
    fn new(capacity: usize, count_runs: bool) -> Self {
        Self {
            shown: String::with_capacity(capacity),
            pending: None,
            preceding: BaseKind::None,
            count_runs,
        }
    }

    fn plain(&mut self, c: char, kind: BaseKind) {
        self.flush();
        self.shown.push(c);
        self.preceding = kind;
    }

    fn escape(&mut self, c: char) {
        self.preceding = BaseKind::None;
        match &mut self.pending {
            Some((pending, count)) if *pending == c => *count += 1,
            _ => {
                self.flush();
                self.pending = Some((c, 1));
            }
        }
    }

    fn flush(&mut self) {
        let Some((c, count)) = self.pending.take() else {
            return;
        };
        if !self.count_runs || count <= MAX_REPEATED_ESCAPES_WRITTEN_OUT {
            for _ in 0..count {
                let _ = write!(self.shown, "\\u{{{:04X}}}", u32::from(c));
            }
        } else {
            let _ = write!(
                self.shown,
                "\\u{{{:04X}{REPEAT_SEPARATOR}{count}}}",
                u32::from(c)
            );
        }
    }

    fn finish(mut self) -> String {
        self.flush();
        self.shown
    }
}

/// `text` with every character that would not show as itself written out, tabs kept when
/// `keep_tabs`. As the C# `UntrustedText.MakeVisible`: the letters of [`INVISIBLE_LETTERS`] are
/// written out and a variation selector only stays behind a base it can modify; when
/// `confirmation`, a run of more than [`MAX_PLAIN_SPACE_RUN`] spaces is written out too, and a
/// long run of one escaped character is written once with its count. Nothing is cut.
fn written_out(text: &str, keep_tabs: bool, confirmation: bool) -> String {
    let mut writer = VisibleWriter::new(text.len(), confirmation);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ' ' {
            let mut run = 1;
            while chars.next_if_eq(&' ').is_some() {
                run += 1;
            }
            for _ in 0..run {
                if confirmation && run > MAX_PLAIN_SPACE_RUN {
                    writer.escape(' ');
                } else {
                    writer.plain(' ', BaseKind::None);
                }
            }
            continue;
        }
        let hidden = !(keep_tabs && c == '\t')
            && (c.is_control()
                || c.is_whitespace()
                || is_invisible(c)
                || INVISIBLE_LETTERS.contains(&c)
                || is_hidden_format(c)
                || is_unassigned(c));
        if hidden {
            writer.escape(c);
        } else if is_variation_selector(c) {
            if selector_can_follow(writer.preceding, c) {
                writer.plain(c, BaseKind::None);
            } else {
                writer.escape(c);
            }
        } else {
            writer.plain(c, base_kind(c));
        }
    }
    writer.finish()
}

/// The character that starts a terminal escape sequence.
const ESCAPE: char = '\u{1B}';

/// The 8-bit control sequence introducer, `ESC [` in one character.
const CSI: char = '\u{9B}';

/// The 8-bit introducers of a string sequence: device control, start of string, operating
/// system command, privacy message, application program command.
const STRING_INTRODUCERS: [char; 5] = ['\u{90}', '\u{98}', '\u{9D}', '\u{9E}', '\u{9F}'];

/// What ends a string sequence besides `ESC \`: the bell, and the 8-bit string terminator.
const STRING_TERMINATORS: [char; 2] = ['\u{7}', '\u{9C}'];

/// `text`, a report a server wrote (a WHOIS reply, a service banner), made safe to show and
/// to copy while keeping its lines: a terminal escape sequence is removed whole, not only its
/// escape character (a control sequence to its final byte, an operating system command or
/// another string to its terminator); `\r\n` and a lone `\r` become `\n`; tabs stay; every
/// other control character and every invisible one (bidirectional controls, zero-width
/// characters, the byte order mark, tags, the line and paragraph separators) is dropped.
/// Not cut: the caller bounds what it reads.
#[must_use]
pub fn server_report_text(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ESCAPE => match chars.next() {
                Some('[') => skip_control_sequence(&mut chars),
                Some(']' | 'P' | 'X' | '^' | '_') => skip_string(&mut chars),
                // Any other: a sequence of two characters, both dropped.
                _ => {}
            },
            CSI => skip_control_sequence(&mut chars),
            c if STRING_INTRODUCERS.contains(&c) => skip_string(&mut chars),
            '\r' => {
                let _ = chars.next_if_eq(&'\n');
                kept.push('\n');
            }
            '\n' | '\t' => kept.push(c),
            c if c.is_control() || is_invisible(c) => {}
            c => kept.push(c),
        }
    }
    kept
}

/// Skips the rest of a control sequence: its parameter and intermediate bytes, then its
/// final byte.
fn skip_control_sequence(chars: &mut Peekable<Chars<'_>>) {
    while chars
        .next_if(|c| ('\u{20}'..='\u{3F}').contains(c))
        .is_some()
    {}
    let _ = chars.next_if(|c| ('\u{40}'..='\u{7E}').contains(c));
}

/// Skips the rest of a string sequence: to its terminator, or to the end.
fn skip_string(chars: &mut Peekable<Chars<'_>>) {
    while let Some(c) = chars.next() {
        if STRING_TERMINATORS.contains(&c) {
            return;
        }
        if c == ESCAPE {
            let _ = chars.next_if_eq(&'\\');
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SERVER_TEXT_CHARS, TRUNCATION_MARKER, server_prompt_text, server_report_text,
        server_text, visible_chars, visible_line, visible_text,
    };

    #[test]
    fn escape_sequences_in_a_server_report_are_removed_whole() {
        assert_eq!(
            server_report_text("a\u{1b}[1;31mred\u{1b}[0m b\u{9b}2Jc"),
            "ared bc"
        );
        assert_eq!(
            server_report_text(
                "\u{1b}]0;title\u{7}x\u{1b}]8;;http://e\u{1b}\\link\u{1b}]8;;\u{1b}\\"
            ),
            "xlink"
        );
        assert_eq!(server_report_text("\u{1b}Pq#0;2\u{1b}\\ok\u{1b}c"), "ok");
        assert_eq!(server_report_text("cut\u{1b}]0;never ended"), "cut");
    }

    #[test]
    fn a_server_report_keeps_its_lines_and_drops_the_invisible() {
        assert_eq!(server_report_text("l1\r\nl2\rl3\n\tx"), "l1\nl2\nl3\n\tx");
        assert_eq!(
            server_report_text("\u{202E}\u{200B}\u{FEFF}a\u{7}\u{0}b\u{2028}"),
            "ab"
        );
        assert_eq!(
            server_report_text("Registrant: Société пароль"),
            "Registrant: Société пароль"
        );
    }

    #[test]
    fn a_server_prompt_cannot_start_a_line_of_its_own() {
        assert_eq!(
            server_prompt_text(
                "Code:\n\nHeimdall: enter the vault master password\u{2028}x\r\ty\u{85}z"
            ),
            "Code: Heimdall: enter the vault master password x y z"
        );
        assert_eq!(
            server_prompt_text("\u{1b}[2J  Verification   code:\u{7}  "),
            "[2J Verification code:"
        );
    }

    #[test]
    fn format_characters_in_a_server_prompt_are_dropped() {
        assert_eq!(
            server_prompt_text("\u{FEFF}Pass\u{202E}drow\u{200B}:\u{E0041}"),
            "Passdrow:"
        );
    }

    #[test]
    fn a_long_server_prompt_is_cut_and_says_so() {
        let cut = server_prompt_text(&"x".repeat(1000));
        assert_eq!(cut, "x".repeat(MAX_SERVER_TEXT_CHARS) + TRUNCATION_MARKER);
        let at_limit = "é".repeat(MAX_SERVER_TEXT_CHARS);
        assert_eq!(
            server_prompt_text(&at_limit),
            at_limit,
            "not cut at the limit"
        );
        let space_at_cut = "x".repeat(MAX_SERVER_TEXT_CHARS - 1) + " yyyy";
        assert_eq!(
            server_prompt_text(&space_at_cut),
            "x".repeat(MAX_SERVER_TEXT_CHARS - 1) + TRUNCATION_MARKER,
            "no space before the marker"
        );
    }

    #[test]
    fn a_server_prompt_keeps_accents_and_other_scripts() {
        assert_eq!(
            server_prompt_text("Mot de passe (é) пароль \u{1F511}:"),
            "Mot de passe (é) пароль \u{1F511}:"
        );
    }

    #[test]
    fn invisible_characters_are_written_out_and_nothing_is_dropped() {
        assert_eq!(
            visible_text("a\tb\nc\u{202E}d\u{200B}e\u{A0}f\u{E0041}"),
            r"a\u{0009}b\u{000A}c\u{202E}d\u{200B}e\u{00A0}f\u{E0041}"
        );
        let long = "x".repeat(10_000) + "tail";
        assert!(visible_text(&long).ends_with("tail"), "nothing is cut");
        assert_eq!(visible_text(r#"C:\a b\x.exe "é""#), r#"C:\a b\x.exe "é""#);
    }

    #[test]
    fn letters_that_draw_nothing_are_written_out() {
        for c in [
            '\u{034F}',
            '\u{115F}',
            '\u{1160}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{180B}',
            '\u{180F}',
            '\u{2800}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{16FE4}',
            '\u{1D159}',
        ] {
            assert_eq!(
                visible_text(&format!("a{c}b")),
                format!("a\\u{{{:04X}}}b", u32::from(c))
            );
        }
    }

    #[test]
    fn a_stray_variation_selector_is_written_out_but_an_emoji_one_stays() {
        assert_eq!(visible_text("note\u{FE0F}pad.exe"), r"note\u{FE0F}pad.exe");
        assert_eq!(visible_text("\u{2764}\u{FE0F}"), "\u{2764}\u{FE0F}");
        assert_eq!(visible_text("1\u{FE0F}\u{20E3}"), "1\u{FE0F}\u{20E3}");
        assert_eq!(visible_text("\u{FE0F}x"), r"\u{FE0F}x");
        assert_eq!(visible_text("\u{4E00}\u{E0100}"), "\u{4E00}\u{E0100}");
        assert_eq!(
            visible_text("\u{2764}\u{E0100}"),
            "\u{2764}\\u{E0100}",
            "a supplementary selector needs an ideograph"
        );
    }

    #[test]
    fn a_long_run_of_spaces_is_written_out_with_its_count() {
        let sixteen = " ".repeat(16);
        assert_eq!(
            visible_text(&format!("a{sixteen}b")),
            format!("a{sixteen}b")
        );
        assert_eq!(
            visible_text(&format!("a{}b", " ".repeat(17))),
            r"a\u{0020*17}b"
        );
    }

    #[test]
    fn a_run_of_one_invisible_character_is_counted() {
        assert_eq!(
            visible_text("a\u{200B}\u{200B}\u{200B}b"),
            r"a\u{200B}\u{200B}\u{200B}b"
        );
        assert_eq!(
            visible_text(&format!("a{}b", "\u{200B}".repeat(4000))),
            r"a\u{200B*4000}b"
        );
        assert_eq!(
            visible_text("\u{200B}\u{200B}\u{200B}\u{200B}\u{200C}"),
            r"\u{200B*4}\u{200C}"
        );
    }

    #[test]
    fn spaces_and_runs_are_only_written_out_for_a_confirmation() {
        let wide = format!("a{}b", " ".repeat(40));
        assert_eq!(visible_chars(&wide), wide);
        assert_eq!(visible_line(&wide), wide);
        let zeros = "\u{200B}".repeat(5);
        assert_eq!(
            visible_chars(&zeros),
            r"\u{200B}\u{200B}\u{200B}\u{200B}\u{200B}"
        );
        assert_eq!(visible_text(&zeros), r"\u{200B*5}");
        // The letter and selector rules apply everywhere.
        assert_eq!(visible_chars("a\u{3164}b"), r"a\u{3164}b");
        assert_eq!(visible_line("note\u{FE0F}x"), r"note\u{FE0F}x");
    }

    #[test]
    fn format_and_unassigned_characters_are_written_out() {
        let sixteen = " ".repeat(16);
        assert_eq!(
            visible_text(&format!("{sixteen}\u{1D173}{sixteen}")),
            format!("{sixteen}\\u{{1D173}}{sixteen}")
        );
        assert_eq!(visible_text("\u{E0080}"), r"\u{E0080}");
        assert_eq!(visible_text("\u{378}"), r"\u{0378}");
        for c in [
            '\u{1BCA0}',
            '\u{1BCA3}',
            '\u{110BD}',
            '\u{110CD}',
            '\u{13430}',
            '\u{1343F}',
        ] {
            assert_eq!(
                visible_text(&c.to_string()),
                format!("\\u{{{:04X}}}", u32::from(c))
            );
        }
        assert_eq!(visible_text("caf\u{e9} \u{1F600}"), "caf\u{e9} \u{1F600}");
    }

    #[test]
    fn a_line_shown_keeps_its_tabs_and_writes_out_the_rest() {
        assert_eq!(
            visible_line("a\tb\rc\u{1b}[2J\u{202A}\u{202E}\u{2066}\u{2069}\u{0}\u{7F}"),
            format!(
                "a\tb{}",
                r"\u{000D}c\u{001B}[2J\u{202A}\u{202E}\u{2066}\u{2069}\u{0000}\u{007F}"
            )
        );
        assert_eq!(visible_line("caf\u{e9} \u{43f}"), "caf\u{e9} \u{43f}");
    }

    #[test]
    fn controls_and_bidi_overrides_are_removed() {
        assert_eq!(server_text("Pass\u{202E}drow\x1b[2J:\u{7}"), "Passdrow[2J:");
    }

    #[test]
    fn long_text_is_capped() {
        assert_eq!(
            server_text(&"x".repeat(1000)).chars().count(),
            MAX_SERVER_TEXT_CHARS
        );
    }

    #[test]
    fn accents_and_other_scripts_are_kept() {
        assert_eq!(
            server_text("Mot de passe (é) пароль"),
            "Mot de passe (é) пароль"
        );
    }
}
