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
//! a `Match` block, an `Include` refused or left inside a block, a `Host` line not read, and,
//! when the file has names read again, a section matching another name. A server with no route of its
//! own that one of these may reach is marked, not chosen for the user.

use super::sections::{Section, glob};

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
}

/// Whether a line of `lines` already applies to the servers of `scope`; the first one does,
/// with the fewest sections before it.
pub(super) fn says(lines: &[Line], scope: &Scope) -> bool {
    lines.iter().any(|line| line.scope == *scope)
}

/// Adds `line` unless its scope is there; whether it was added.
pub(super) fn add(lines: &mut Vec<Line>, line: Line) -> bool {
    let added = !says(lines, &line.scope);
    if added {
        lines.push(line);
    }
    added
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
    // The first of `ProxyJump` and `ProxyCommand` read settles the route, `none` included.
    let settled = sections
        .iter()
        .position(|section| {
            let proxy = &section.values.proxy;
            (proxy.jump.is_some() || proxy.command.is_some()) && section.matches(alias)
        })
        .unwrap_or(usize::MAX);
    let names = [alias.to_lowercase(), host_name.to_lowercase()];
    lines.iter().any(|line| {
        settled >= line.after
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
