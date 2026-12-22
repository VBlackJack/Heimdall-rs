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

//! The limits of a configuration, which is a file nobody vouches for: every server is
//! matched against every pattern, so their numbers are bounded and a file past them is
//! refused whole. Each is far above what a file written by hand holds.

use super::hidden::{self, Scope};
use super::sections::Section;

/// Most lines read, the included files' counted.
pub(super) const MAX_LINES: usize = 100_000;
/// Longest line, in bytes.
pub(super) const MAX_LINE_BYTES: usize = 8_192;
/// Most servers.
const MAX_ALIASES: usize = 10_000;
/// Most patterns on `Host` lines, all counted.
const MAX_PATTERNS: usize = 20_000;
/// Longest alias, pattern or jump host name, in bytes.
pub(super) const MAX_NAME_BYTES: usize = 255;
/// Most `LocalForward` lines.
const MAX_LOCAL_FORWARD_LINES: usize = 1_000;
/// Most `LocalForward` rules once given to every server they apply to.
pub(super) const MAX_LOCAL_FORWARD_COPIES: usize = 100_000;
/// Most gateways on the way to all the servers, each counted once for each server.
pub(super) const MAX_TOTAL_HOPS: usize = 20_000;
/// Most things not imported that may hold a route, and most patterns of their `Match` lines.
const MAX_HIDDEN: usize = 1_000;
/// Most notes said about a file.
pub(super) const MAX_DIAGNOSTICS: usize = 1_000;
/// Longest pattern list or value shown in a note, in characters.
pub(super) const MAX_SHOWN_CHARS: usize = 200;
/// Most matching work: for each name, one for each section and each literal pattern, and for
/// the wildcard ones a fixed cost each plus the name's length against each character.
const MAX_COST: usize = 500_000_000;
/// What a wildcard pattern costs whatever its length: both sides are read into characters.
const WILDCARD_COST: usize = 16;

/// Whether the sections read are within the limits of counts and lengths.
pub(super) fn within(sections: &[Section]) -> bool {
    let aliases: usize = sections.iter().map(|section| section.aliases.len()).sum();
    let patterns: usize = sections.iter().map(|section| section.patterns.len()).sum();
    let forwards: usize = sections
        .iter()
        .map(|section| section.values.local_forwards.len())
        .sum();
    aliases <= MAX_ALIASES
        && patterns <= MAX_PATTERNS
        && forwards <= MAX_LOCAL_FORWARD_LINES
        && sections
            .iter()
            .flat_map(|section| section.patterns.iter())
            .all(|pattern| pattern.len() <= MAX_NAME_BYTES)
}

/// Whether what may hold a route is within the limits of counts and lengths.
pub(super) fn hidden_within(lines: &[Scope]) -> bool {
    lines.len() <= MAX_HIDDEN
        && hidden::patterns(lines).count() <= MAX_HIDDEN
        && hidden::patterns(lines).all(|pattern| pattern.len() <= MAX_NAME_BYTES)
}

/// The matching work done so far.
#[derive(Debug)]
pub(super) struct Budget {
    /// What every name costs whatever its length.
    fixed: usize,
    wildcard_bytes: usize,
    spent: usize,
}

impl Budget {
    pub(super) fn new(sections: &[Section]) -> Self {
        let (mut fixed, mut wildcard_bytes) = (sections.len(), 0);
        for pattern in sections.iter().flat_map(|section| section.patterns.iter()) {
            if pattern.contains(['*', '?']) {
                fixed += WILDCARD_COST;
                wildcard_bytes += pattern.len();
            } else {
                fixed += 1;
            }
        }
        Self {
            fixed,
            wildcard_bytes,
            spent: 0,
        }
    }

    /// Counts the scopes each name is read against, whatever their kind.
    pub(super) fn scopes(&mut self, count: usize) {
        self.fixed = self.fixed.saturating_add(count);
    }

    /// Counts more patterns each name is read against.
    pub(super) fn also<'a>(&mut self, patterns: impl Iterator<Item = &'a str>) {
        for pattern in patterns {
            self.fixed = self.fixed.saturating_add(WILDCARD_COST);
            self.wildcard_bytes = self.wildcard_bytes.saturating_add(pattern.len());
        }
    }

    /// Counts `name` read against every section.
    pub(super) fn name(&mut self, name: &str) {
        let cost = self
            .fixed
            .saturating_add(self.wildcard_bytes.saturating_mul(name.len()));
        self.spent = self.spent.saturating_add(cost);
    }

    pub(super) fn exhausted(&self) -> bool {
        self.spent > MAX_COST
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_costs_each_section_and_each_wildcard_whatever_its_length() {
        let mut section = Section::everywhere();
        section.patterns = vec!["ab*".to_owned(), "plain".to_owned()];
        let mut budget = Budget::new(&[section, Section::everywhere()]);
        budget.name("name");
        // Two sections, one literal, and two wildcards of three and one characters.
        let fixed = 2 + 1 + 2 * WILDCARD_COST;
        assert_eq!(budget.spent, fixed + (3 + 1) * 4);
    }
}
