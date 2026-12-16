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

//! Highlight rules applied to the rows being drawn.
//!
//! The C# injects colour codes into the stream before xterm.js sees it. Here the rules are
//! matched against each row as it is drawn, and only the copy of the row handed to the
//! drawing is recoloured: the terminal's buffer, its search, its selection and the
//! transcripts keep what the server sent. A row is matched on its own, so a line the terminal
//! wrapped is matched in pieces, and a full-screen program (the alternate screen) is left as
//! it draws itself.
//!
//! As in the C# (`inColor`), a cell the server coloured is never repainted: only cells drawn
//! in the default colours are recoloured. Hidden text (text colour equal to its background),
//! reverse video and selected cells are left as they are.

use std::sync::Arc;

use heimdall_core::terminal_highlight::{HighlightColor, HighlightRules, HighlightSpan};
use heimdall_term::{CellWidth, MinimumContrast, Palette, Rgb, ScreenCell, adjust_foreground};

/// The rules to draw with, and the colours they are drawn in.
#[derive(Debug, Clone)]
pub struct Highlighting {
    rules: Arc<HighlightRules>,
    colors: [Rgb; HighlightColor::ALL.len()],
    foreground: Rgb,
    minimum: Option<MinimumContrast>,
}

impl Highlighting {
    /// `rules` drawn in the ANSI colours of `palette`, kept at the palette's minimum contrast
    /// against the background of each cell as the terminal's own text is.
    #[must_use]
    pub fn new(rules: Arc<HighlightRules>, palette: &Palette) -> Self {
        Self {
            rules,
            colors: HighlightColor::ALL.map(|color| palette.ansi[color.palette_slot()]),
            foreground: palette.foreground,
            minimum: palette.minimum_contrast,
        }
    }

    /// Whether there is nothing to draw: no rule applies.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    fn color(&self, color: HighlightColor, background: Rgb) -> Rgb {
        let drawn = HighlightColor::ALL
            .iter()
            .position(|known| *known == color)
            .map_or(self.colors[0], |at| self.colors[at]);
        self.minimum.map_or(drawn, |minimum| {
            adjust_foreground(drawn, background, minimum)
        })
    }

    /// Whether `cell` may be recoloured: drawn in the default colours on the screen's own
    /// background, not hidden, not selected.
    fn paintable(&self, cell: &ScreenCell, background: Rgb) -> bool {
        cell.bg == background && cell.fg != cell.bg && cell.fg == self.foreground && !cell.selected
    }
}

/// What was last found for one row: its text and where each character sits, the rules it was
/// matched with, the spans.
#[derive(Debug, Default)]
struct RowMemo {
    text: String,
    places: Vec<Placed>,
    rules: Option<Arc<HighlightRules>>,
    spans: Vec<HighlightSpan>,
}

/// The rows' text matched last frame, so an unchanged row is not matched again.
#[derive(Debug, Default)]
pub struct HighlightMemo {
    rows: Vec<RowMemo>,
    text: String,
    places: Vec<Placed>,
}

/// Where a cell's character starts in the text of its row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Placed {
    byte: usize,
    col: usize,
}

/// Fills `text` with the text of `cells` and `places` with where each character sits; spacers
/// (the cell after a wide character) have no text.
fn row_text(cells: &[ScreenCell], text: &mut String, places: &mut Vec<Placed>) {
    text.clear();
    places.clear();
    for (col, cell) in cells.iter().enumerate() {
        if cell.width == CellWidth::Spacer {
            continue;
        }
        places.push(Placed {
            byte: text.len(),
            col,
        });
        text.push(cell.ch);
        text.extend(cell.zerowidth.iter());
    }
}

impl HighlightMemo {
    /// The cells of row `row` with their matches recoloured, or `None` when nothing in it
    /// matches (or this is the alternate screen, left as its program draws it): the caller
    /// then draws the row as it is, without a copy. `background` is the screen's.
    pub fn row(
        &mut self,
        highlighting: &Highlighting,
        row: usize,
        cells: &[ScreenCell],
        background: Rgb,
        alternate: bool,
    ) -> Option<Vec<ScreenCell>> {
        if highlighting.is_empty() || alternate {
            return None;
        }
        row_text(cells, &mut self.text, &mut self.places);
        if self.rows.len() <= row {
            self.rows.resize_with(row + 1, RowMemo::default);
        }
        let memo = &mut self.rows[row];
        let same_rules = memo
            .rules
            .as_ref()
            .is_some_and(|rules| Arc::ptr_eq(rules, &highlighting.rules));
        if !(same_rules && memo.text == self.text && memo.places == self.places) {
            memo.spans = highlighting.rules.spans(&self.text);
            std::mem::swap(&mut memo.text, &mut self.text);
            std::mem::swap(&mut memo.places, &mut self.places);
            memo.rules = Some(Arc::clone(&highlighting.rules));
        }
        if memo.spans.is_empty() {
            return None;
        }
        let mut drawn = cells.to_vec();
        let mut changed = false;
        for span in &memo.spans {
            // The character a match starts in, even when it starts on a combining mark.
            let first = memo
                .places
                .partition_point(|place| place.byte <= span.start)
                .saturating_sub(1);
            for place in memo.places[first..]
                .iter()
                .take_while(|place| place.byte < span.end)
            {
                let cell = &mut drawn[place.col];
                if !highlighting.paintable(&cells[place.col], background) {
                    continue;
                }
                cell.fg = highlighting.color(span.color, cell.bg);
                cell.bold |= span.color.bold();
                changed = true;
            }
        }
        changed.then_some(drawn)
    }
}

#[cfg(test)]
mod tests {
    use heimdall_core::terminal_highlight::{HighlightColor, TerminalHighlightRule};

    use super::*;

    const BG: Rgb = Rgb { r: 0, g: 0, b: 0 };
    const FG: Rgb = Rgb {
        r: 200,
        g: 200,
        b: 200,
    };
    const SERVER: Rgb = Rgb { r: 1, g: 2, b: 3 };

    fn palette() -> Palette {
        let mut palette = Palette::dracula();
        palette.foreground = FG;
        palette.background = BG;
        palette.minimum_contrast = None;
        palette
    }

    fn rules(pattern: &str, color: HighlightColor) -> Arc<HighlightRules> {
        Arc::new(HighlightRules::compile(&[TerminalHighlightRule::new(
            "r", pattern, color,
        )]))
    }

    fn cell(ch: char) -> ScreenCell {
        ScreenCell {
            ch,
            zerowidth: Vec::new(),
            fg: FG,
            bg: BG,
            bold: false,
            italic: false,
            underline: heimdall_term::Underline::None,
            underline_color: None,
            strikeout: false,
            width: CellWidth::Single,
            selected: false,
        }
    }

    fn line(text: &str) -> Vec<ScreenCell> {
        text.chars().map(cell).collect()
    }

    fn colored(cells: &[ScreenCell], palette: &Palette, color: HighlightColor) -> Vec<bool> {
        let want = palette.ansi[color.palette_slot()];
        cells.iter().map(|cell| cell.fg == want).collect()
    }

    #[test]
    fn a_matching_word_is_recoloured_and_the_rest_is_not() {
        let palette = palette();
        let highlighting = Highlighting::new(rules("err", HighlightColor::Red), &palette);
        let cells = line("an err!");
        let drawn = HighlightMemo::default()
            .row(&highlighting, 0, &cells, BG, false)
            .expect("matched");
        let hit = colored(&drawn, &palette, HighlightColor::Red);
        assert_eq!(hit, [false, false, false, true, true, true, false]);
        assert!(drawn[3].bold, "red is bold");
        assert!(!drawn[0].bold);
        assert_eq!(cells[3].fg, FG, "the buffer's cells are untouched");
    }

    #[test]
    fn a_wide_character_and_its_spacer_count_as_one_character() {
        let palette = palette();
        let highlighting = Highlighting::new(rules("b", HighlightColor::Green), &palette);
        let mut cells = line("a");
        let mut wide = cell('\u{4e2d}');
        wide.width = CellWidth::Wide;
        let mut spacer = cell(' ');
        spacer.width = CellWidth::Spacer;
        cells.extend([wide, spacer]);
        cells.extend(line("b"));
        let drawn = HighlightMemo::default()
            .row(&highlighting, 0, &cells, BG, false)
            .expect("matched");
        let hit = colored(&drawn, &palette, HighlightColor::Green);
        assert_eq!(hit, [false, false, false, true]);
    }

    #[test]
    fn a_wide_character_matched_colours_both_of_its_cells_only_as_the_character() {
        let palette = palette();
        let highlighting = Highlighting::new(rules("\u{4e2d}", HighlightColor::Blue), &palette);
        let mut wide = cell('\u{4e2d}');
        wide.width = CellWidth::Wide;
        let mut spacer = cell(' ');
        spacer.width = CellWidth::Spacer;
        let cells = vec![wide, spacer, cell('x')];
        let drawn = HighlightMemo::default()
            .row(&highlighting, 0, &cells, BG, false)
            .expect("matched");
        let hit = colored(&drawn, &palette, HighlightColor::Blue);
        assert_eq!(hit, [true, false, false], "the spacer draws nothing");
    }

    #[test]
    fn a_combining_mark_stays_with_its_base_character() {
        let palette = palette();
        let highlighting = Highlighting::new(rules("e\u{301}", HighlightColor::Cyan), &palette);
        let mut accented = cell('e');
        accented.zerowidth.push('\u{301}');
        let cells = vec![cell('a'), accented, cell('b')];
        let drawn = HighlightMemo::default()
            .row(&highlighting, 0, &cells, BG, false)
            .expect("matched");
        let hit = colored(&drawn, &palette, HighlightColor::Cyan);
        assert_eq!(hit, [false, true, false]);
    }

    #[test]
    fn a_match_starting_on_a_combining_mark_colours_its_base_cell() {
        let palette = palette();
        let highlighting = Highlighting::new(rules("\u{301}b", HighlightColor::Cyan), &palette);
        let mut accented = cell('e');
        accented.zerowidth.push('\u{301}');
        let cells = vec![accented, cell('b')];
        let drawn = HighlightMemo::default()
            .row(&highlighting, 0, &cells, BG, false)
            .expect("matched");
        let hit = colored(&drawn, &palette, HighlightColor::Cyan);
        assert_eq!(hit, [true, true]);
    }

    #[test]
    fn tab_cells_are_spaces() {
        let palette = palette();
        let highlighting = Highlighting::new(rules("a +b", HighlightColor::Cyan), &palette);
        let cells = line("a   b");
        let drawn = HighlightMemo::default()
            .row(&highlighting, 0, &cells, BG, false)
            .expect("a tab's cells read as spaces");
        assert!(
            colored(&drawn, &palette, HighlightColor::Cyan)
                .iter()
                .all(|on| *on)
        );
    }

    #[test]
    fn the_alternate_screen_is_left_alone() {
        let palette = palette();
        let highlighting = Highlighting::new(rules("err", HighlightColor::Red), &palette);
        let cells = line("err");
        assert!(
            HighlightMemo::default()
                .row(&highlighting, 0, &cells, BG, true)
                .is_none()
        );
    }

    #[test]
    fn a_new_rule_set_or_a_changed_text_is_matched_again() {
        let palette = palette();
        let first = Highlighting::new(rules("err", HighlightColor::Red), &palette);
        let second = Highlighting::new(rules("ok", HighlightColor::Green), &palette);
        let mut memo = HighlightMemo::default();
        let cells = line("err ok");
        let one = memo.row(&first, 0, &cells, BG, false).expect("first");
        assert_eq!(
            colored(&one, &palette, HighlightColor::Red),
            [true, true, true, false, false, false]
        );
        let two = memo.row(&second, 0, &cells, BG, false).expect("second");
        assert_eq!(
            colored(&two, &palette, HighlightColor::Green),
            [false, false, false, false, true, true]
        );
        let other = line("ok ok");
        let three = memo.row(&second, 0, &other, BG, false).expect("third");
        assert_eq!(
            colored(&three, &palette, HighlightColor::Green),
            [true, true, false, true, true]
        );
        assert!(memo.row(&second, 0, &line("none"), BG, false).is_none());
    }

    #[test]
    fn hidden_text_is_not_revealed() {
        let palette = palette();
        let highlighting = Highlighting::new(rules("secret", HighlightColor::Red), &palette);
        let mut cells = line("secret");
        for cell in &mut cells {
            cell.fg = cell.bg;
        }
        assert!(
            HighlightMemo::default()
                .row(&highlighting, 0, &cells, BG, false)
                .is_none()
        );
    }

    #[test]
    fn reverse_video_is_left_alone() {
        let palette = palette();
        let highlighting = Highlighting::new(rules("err", HighlightColor::Red), &palette);
        let mut cells = line("err");
        for cell in &mut cells {
            cell.fg = BG;
            cell.bg = FG;
        }
        assert!(
            HighlightMemo::default()
                .row(&highlighting, 0, &cells, BG, false)
                .is_none()
        );
    }

    #[test]
    fn server_colours_and_selected_cells_are_kept() {
        let palette = palette();
        let highlighting = Highlighting::new(rules("err", HighlightColor::Red), &palette);
        let mut cells = line("err");
        cells[0].fg = SERVER;
        cells[2].selected = true;
        let drawn = HighlightMemo::default()
            .row(&highlighting, 0, &cells, BG, false)
            .expect("the middle cell is still painted");
        assert_eq!(drawn[0].fg, SERVER);
        assert_eq!(
            drawn[1].fg,
            palette.ansi[HighlightColor::Red.palette_slot()]
        );
        assert_eq!(drawn[2].fg, FG);
    }
}
