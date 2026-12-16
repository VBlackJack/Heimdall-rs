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

use std::sync::Arc;

use heimdall_core::terminal_highlight::{HighlightColor, HighlightRules, HighlightSpan};
use heimdall_term::{CellWidth, MinimumContrast, Palette, Rgb, ScreenCell, adjust_foreground};

/// The rules to draw with, and the colours they are drawn in.
#[derive(Debug, Clone)]
pub struct Highlighting {
    rules: Arc<HighlightRules>,
    colors: [Rgb; HighlightColor::ALL.len()],
}

impl Highlighting {
    /// `rules` drawn in the ANSI colours of `palette`, kept at the palette's minimum contrast
    /// against its background as the terminal's own text is.
    #[must_use]
    pub fn new(rules: Arc<HighlightRules>, palette: &Palette) -> Self {
        let minimum: Option<MinimumContrast> = palette.minimum_contrast;
        let colors = HighlightColor::ALL.map(|color| {
            let drawn = palette.ansi[color.palette_slot()];
            minimum.map_or(drawn, |minimum| {
                adjust_foreground(drawn, palette.background, minimum)
            })
        });
        Self { rules, colors }
    }

    /// Whether there is nothing to draw: no rule applies.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    fn color(&self, color: HighlightColor) -> Rgb {
        HighlightColor::ALL
            .iter()
            .position(|known| *known == color)
            .map_or(self.colors[0], |at| self.colors[at])
    }
}

/// What was last found for one row: its text, the rules it was matched with, the spans.
#[derive(Debug, Default)]
struct RowMemo {
    text: String,
    rules: Option<Arc<HighlightRules>>,
    spans: Vec<HighlightSpan>,
}

/// The rows' text matched last frame, so an unchanged row is not matched again.
#[derive(Debug, Default)]
pub struct HighlightMemo {
    rows: Vec<RowMemo>,
}

/// Where a cell's character starts in the text of its row.
struct Placed {
    byte: usize,
    col: usize,
}

/// The text of `cells` as one string, and where each character sits; spacers and the cell
/// after a wide character have no text.
fn row_text(cells: &[ScreenCell]) -> (String, Vec<Placed>) {
    let mut text = String::with_capacity(cells.len());
    let mut places = Vec::with_capacity(cells.len());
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
    (text, places)
}

impl HighlightMemo {
    /// The cells of row `row` with their matches recoloured, or `None` when nothing in it
    /// matches (or this is the alternate screen, left as its program draws it): the caller then draws the row as it
    /// is, without a copy.
    pub fn row(
        &mut self,
        highlighting: &Highlighting,
        row: usize,
        cells: &[ScreenCell],
        alternate: bool,
    ) -> Option<Vec<ScreenCell>> {
        if highlighting.is_empty() || alternate {
            return None;
        }
        let (text, places) = row_text(cells);
        if self.rows.len() <= row {
            self.rows.resize_with(row + 1, RowMemo::default);
        }
        let memo = &mut self.rows[row];
        let same_rules = memo
            .rules
            .as_ref()
            .is_some_and(|rules| Arc::ptr_eq(rules, &highlighting.rules));
        if !(same_rules && memo.text == text) {
            memo.spans = highlighting.rules.spans(&text);
            memo.text = text;
            memo.rules = Some(Arc::clone(&highlighting.rules));
        }
        if memo.spans.is_empty() {
            return None;
        }
        let mut drawn = cells.to_vec();
        for span in &memo.spans {
            let first = places.partition_point(|place| place.byte < span.start);
            for place in places[first..]
                .iter()
                .take_while(|place| place.byte < span.end)
            {
                let cell = &mut drawn[place.col];
                cell.fg = highlighting.color(span.color);
                cell.bold |= span.color.bold();
            }
        }
        Some(drawn)
    }
}
