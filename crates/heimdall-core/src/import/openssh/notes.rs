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

//! What is said while a configuration is read, bounded whatever the file says.

use super::limits::MAX_DIAGNOSTICS;
use super::{Diagnostic, Level};

/// At most [`MAX_DIAGNOSTICS`] warnings and as many plain notes are kept, the others only
/// counted.
#[derive(Debug, Default)]
pub(super) struct Notes {
    pub(super) kept: Vec<Diagnostic>,
    warnings: usize,
    plain: usize,
    dropped: usize,
}

impl Notes {
    pub(super) fn push(&mut self, diagnostic: Diagnostic) {
        let count = match diagnostic.level {
            Level::Warning => &mut self.warnings,
            Level::Info => &mut self.plain,
        };
        if *count < MAX_DIAGNOSTICS {
            *count += 1;
            self.kept.push(diagnostic);
        } else {
            self.dropped += 1;
        }
    }

    /// Pushes `diagnostic` unless it is kept already.
    pub(super) fn say_once(&mut self, diagnostic: Diagnostic) {
        if !self.kept.contains(&diagnostic) {
            self.push(diagnostic);
        }
    }

    /// The notes to show, at most [`MAX_DIAGNOSTICS`], the warnings before the plain ones,
    /// and how many are not shown.
    pub(super) fn finish(mut self) -> (Vec<Diagnostic>, usize) {
        let over = self.kept.len().saturating_sub(MAX_DIAGNOSTICS);
        if over > 0 {
            self.kept
                .sort_by_key(|diagnostic| diagnostic.level == Level::Info);
            self.kept.truncate(MAX_DIAGNOSTICS);
        }
        (self.kept, self.dropped + over)
    }
}
