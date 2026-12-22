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

//! What is not imported and may give a server a route: the `ProxyJump` or `ProxyCommand` of
//! a `Match` block, an `Include` refused or left inside a block, and, with
//! `CanonicalizeHostname`, a section matching a longer name. A server with no route of its
//! own that one of these may reach is marked, not chosen for the user.

use super::sections::{Proxy, Section, glob};

/// Which servers a line that is not imported can apply to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Scope {
    /// Any of them.
    Everywhere,
    /// Those of the section at this place.
    Section(usize),
    /// Those a `Match` with `host` and `originalhost` only names: its pattern lists,
    /// lowercased.
    Names(Vec<String>),
}

/// One thing not imported that may hold a route.
#[derive(Debug)]
pub(super) struct Line {
    /// How many sections are read before it: what they set, it cannot replace.
    pub(super) after: usize,
    pub(super) scope: Scope,
    /// Whether it may hold a `ProxyCommand`, which `ProxyJump none` does not keep out.
    pub(super) command: bool,
}

/// Adds `line`, unless an earlier one for every server already says as much.
pub(super) fn add(lines: &mut Vec<Line>, line: Line) {
    let said = line.scope == Scope::Everywhere
        && lines.iter().any(|one| {
            one.scope == Scope::Everywhere
                && one.after <= line.after
                && (one.command || !line.command)
        });
    if !said {
        lines.push(line);
    }
}

/// The patterns the `Match` lines of `lines` test a name against.
pub(super) fn patterns(lines: &[Line]) -> impl Iterator<Item = &str> {
    lines
        .iter()
        .filter_map(|line| match &line.scope {
            Scope::Names(lists) => Some(lists),
            Scope::Everywhere | Scope::Section(_) => None,
        })
        .flatten()
        .flat_map(|list| list.split(','))
}

/// Whether one of `lines` may give `alias`, reached at `host_name`, a route: the server has
/// none of its own, and no section before the line settles that it has none.
pub(super) fn may_reach(
    lines: &[Line],
    sections: &[Section],
    alias: &str,
    host_name: &str,
) -> bool {
    if lines.is_empty() {
        return false;
    }
    let first = |sets: fn(&Proxy) -> bool| {
        sections
            .iter()
            .position(|section| section.matches(alias) && sets(&section.values.proxy))
            .unwrap_or(usize::MAX)
    };
    let command = first(|proxy| proxy.command.is_some());
    let jump = first(|proxy| proxy.jump.is_some());
    let names = [alias.to_lowercase(), host_name.to_lowercase()];
    lines.iter().any(|line| {
        let settled = command < line.after || (!line.command && jump < line.after);
        !settled
            && match &line.scope {
                Scope::Everywhere => true,
                Scope::Section(index) => sections
                    .get(*index)
                    .is_some_and(|section| section.matches(alias)),
                Scope::Names(lists) => lists
                    .iter()
                    .any(|list| names.iter().any(|name| listed(list, name))),
            }
    })
}

/// A comma-separated pattern list against `name`, as OpenSSH's `match_pattern_list`: a
/// negated pattern that matches takes the whole list out.
fn listed(list: &str, name: &str) -> bool {
    let mut found = false;
    for pattern in list.split(',') {
        if let Some(negated) = pattern.strip_prefix('!') {
            if glob(negated, name) {
                return false;
            }
        } else {
            found = found || glob(pattern, name);
        }
    }
    found
}
