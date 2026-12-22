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

/// Adds `scope` unless it is there; whether it was added.
pub(super) fn add(scopes: &mut Vec<Scope>, scope: Scope) -> bool {
    let added = !scopes.contains(&scope);
    if added {
        scopes.push(scope);
    }
    added
}

/// The patterns the `Match` lines of `scopes` test a name against.
pub(super) fn patterns(scopes: &[Scope]) -> impl Iterator<Item = &str> {
    scopes
        .iter()
        .filter_map(|scope| match scope {
            Scope::Names(lists) => Some(lists),
            Scope::Everywhere | Scope::Section(_) => None,
        })
        .flatten()
        .flat_map(|list| list.split(','))
}

/// Whether one of `scopes` may give `alias`, reached at `host_name`, a route, wherever the
/// line stands in the file. With `named_only`, what applies to any server is left aside.
pub(super) fn may_reach(
    scopes: &[Scope],
    sections: &[Section],
    alias: &str,
    host_name: &str,
    named_only: bool,
) -> bool {
    let names = [alias.to_lowercase(), host_name.to_lowercase()];
    scopes.iter().any(|scope| match scope {
        Scope::Everywhere => !named_only,
        Scope::Section(index) => sections
            .get(*index)
            .is_some_and(|section| section.matches(alias)),
        Scope::Names(lists) => lists
            .iter()
            .any(|list| names.iter().any(|name| listed(list, name))),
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
