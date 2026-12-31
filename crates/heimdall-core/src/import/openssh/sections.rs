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

//! The sections of a configuration and what they give a name, as OpenSSH reads them: every
//! section whose patterns match, in file order, the first value of each keyword kept, as the
//! C# `ResolveFirstMatch` merges them.
//!
//! A pattern knows `*` and `?` only, and is compared with its case, as OpenSSH's
//! `match_pattern` compares a `Host` pattern with the name typed (`readconf.c`, `oHost`). A
//! `!` pattern that matches takes the whole line out.

use std::sync::Arc;

use super::limits::MAX_SHOWN_CHARS;
use super::{Code, Diagnostic, Level};

/// A value and where it was written.
#[derive(Debug, Clone)]
pub(super) struct At<T> {
    pub(super) value: T,
    /// The file it is in, `None` for the first one.
    pub(super) file: Option<Arc<str>>,
    pub(super) line: usize,
}

/// A forward kept, and `patterns: value` as a diagnostic names it.
#[derive(Debug, Clone)]
pub(super) struct Forward<T> {
    pub(super) ports: T,
    pub(super) described: String,
}

/// `ProxyJump` and `ProxyCommand`, which OpenSSH reads into one slot.
#[derive(Debug, Clone, Default)]
pub(super) struct Proxy {
    /// The value and whether it was quoted.
    pub(super) jump: Option<At<(String, bool)>>,
    pub(super) command: Option<At<String>>,
}

/// The first `CertificateFile` of a section, which decides whether it is kept or not.
#[derive(Debug, Clone)]
pub(super) enum Certificate {
    /// An absolute path, and where it is written.
    Named(At<String>),
    /// Not one: said where it was read, and no later section replaces it.
    Dropped,
}

/// What a section, or the sections that match a name, set.
#[derive(Debug, Clone, Default)]
pub(super) struct Values {
    pub(super) host_name: Option<At<String>>,
    pub(super) port: Option<u16>,
    pub(super) user: Option<String>,
    pub(super) identity_file: Option<String>,
    pub(super) certificate_file: Option<Certificate>,
    pub(super) proxy: Proxy,
    pub(super) dynamic_forward: Option<At<Forward<u16>>>,
    /// The gateway's port and the local port.
    pub(super) remote_forward: Option<At<Forward<(u16, u16)>>>,
    pub(super) local_forwards: Vec<String>,
    /// The `RemoteCommand`, empty for `none`.
    pub(super) remote_command: Option<String>,
}

impl Values {
    /// The command to type, when `RemoteCommand` names one.
    pub(super) fn typed_command(&self) -> Option<String> {
        self.remote_command
            .clone()
            .filter(|command| !command.is_empty())
    }
}

/// The lines under one `Host` line, or the lines that apply to every host.
#[derive(Debug)]
pub(super) struct Section {
    /// The file of its `Host` line, `None` for the first one.
    pub(super) file: Option<Arc<str>>,
    /// The line of its `Host`, 0 for the lines that apply to every host.
    pub(super) line: usize,
    /// The patterns of its `Host` line, `!` kept.
    pub(super) patterns: Vec<String>,
    /// The servers it gives a profile.
    pub(super) aliases: Vec<String>,
    pub(super) values: Values,
    /// Its `LocalForward` lines that read, when it is shared.
    pub(super) local_lines: Vec<At<String>>,
}

impl Section {
    /// The lines before the first `Host`, or after an included file ends: every host.
    pub(super) fn everywhere() -> Self {
        Self {
            file: None,
            line: 0,
            patterns: vec!["*".to_owned()],
            aliases: Vec::new(),
            values: Values::default(),
            local_lines: Vec::new(),
        }
    }

    /// Whether its lines can be read by several servers: every host's, or a `Host` line with
    /// a wildcard or several names.
    pub(super) fn is_shared(&self) -> bool {
        let mut positive = self
            .patterns
            .iter()
            .filter(|pattern| !pattern.starts_with('!'));
        positive
            .next()
            .is_some_and(|first| first.contains(['*', '?']) || positive.next().is_some())
    }

    /// Whether `name` reads this section.
    pub(super) fn matches(&self, name: &str) -> bool {
        let mut found = false;
        for pattern in &self.patterns {
            if let Some(negated) = pattern.strip_prefix('!') {
                if glob(negated, name) {
                    return false;
                }
            } else if !found {
                found = glob(pattern, name);
            }
        }
        found
    }

    /// `aliases: value`, how a diagnostic names a value of this section, as the C#
    /// `DescribeBlockValue`; the patterns when it gives no server.
    pub(super) fn describe(&self, value: &str) -> String {
        let names = if self.aliases.is_empty() {
            &self.patterns
        } else {
            &self.aliases
        };
        format!("{}: {}", shown(&names.join(", ")), shown(value))
    }
}

/// `text`, cut with `...` when too long to be shown: a note is kept for every line it is
/// about, so a long `Host` line must not be copied whole into each.
pub(super) fn shown(text: &str) -> String {
    match text.char_indices().nth(MAX_SHOWN_CHARS) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

/// `pattern` against `text`: `*` is any run of characters, `?` one character, everything
/// else itself. Iterative, so a pattern full of `*` cannot make it slow.
pub(super) fn glob(pattern: &str, text: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return pattern == text;
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    let mut resume: Option<(usize, usize)> = None;
    while t < text.len() {
        if pattern.get(p) == Some(&'*') {
            resume = Some((p, t));
            p += 1;
        } else if pattern.get(p).is_some_and(|c| *c == '?' || *c == text[t]) {
            p += 1;
            t += 1;
        } else if let Some((star, matched)) = resume {
            p = star + 1;
            t = matched + 1;
            resume = Some((star, matched + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// A forward line left aside, borrowed until it is known not to have been said.
#[derive(Debug)]
pub(super) struct Extra<'a> {
    pub(super) code: Code,
    pub(super) file: &'a Option<Arc<str>>,
    pub(super) line: usize,
    described: &'a str,
}

impl Extra<'_> {
    pub(super) fn diagnostic(&self) -> Diagnostic {
        Diagnostic {
            level: Level::Info,
            file: self.file.as_deref().map(str::to_owned),
            line: self.line,
            code: self.code,
            context: Some(self.described.to_owned()),
        }
    }
}

/// What a name is read for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reading {
    /// A server: everything.
    Server,
    /// A jump host: no forward, which it never opens and which a file can give by the
    /// thousand to as many names.
    Hop,
}

/// What `name` reads from `sections` for `reading`, and the forwards left aside.
pub(super) fn merge<'a>(
    name: &str,
    sections: &'a [Section],
    reading: Reading,
) -> (Values, Vec<Extra<'a>>) {
    let mut merged = Values::default();
    let mut extras = Vec::new();
    for values in sections
        .iter()
        .filter(|section| section.matches(name))
        .map(|section| &section.values)
    {
        first(&mut merged.host_name, values.host_name.as_ref());
        first(&mut merged.port, values.port.as_ref());
        first(&mut merged.user, values.user.as_ref());
        first(&mut merged.identity_file, values.identity_file.as_ref());
        first(
            &mut merged.certificate_file,
            values.certificate_file.as_ref(),
        );
        one_slot(&mut merged.proxy, &values.proxy);
        if reading == Reading::Hop {
            continue;
        }
        first(&mut merged.remote_command, values.remote_command.as_ref());
        one_forward(
            &mut merged.dynamic_forward,
            values.dynamic_forward.as_ref(),
            Code::DynamicForwardExtraIgnored,
            &mut extras,
        );
        one_forward(
            &mut merged.remote_forward,
            values.remote_forward.as_ref(),
            Code::RemoteForwardExtraIgnored,
            &mut extras,
        );
        merged
            .local_forwards
            .extend_from_slice(&values.local_forwards);
    }
    (merged, extras)
}

/// Fills the slot `ProxyJump` and `ProxyCommand` share: the first section that sets either
/// one fills it, `none` included, as OpenSSH keeps the first of the two it reads.
fn one_slot(slot: &mut Proxy, section: &Proxy) {
    if slot.command.is_none() && slot.jump.is_none() {
        slot.clone_from(section);
    }
}

/// Keeps the first value obtained.
fn first<T: Clone>(slot: &mut Option<T>, value: Option<&T>) {
    if slot.is_none() {
        *slot = value.cloned();
    }
}

/// Keeps the first forward, and says the next ones, as Heimdall keeps one per host.
fn one_forward<'a, T: Clone>(
    slot: &mut Option<At<Forward<T>>>,
    value: Option<&'a At<Forward<T>>>,
    code: Code,
    extras: &mut Vec<Extra<'a>>,
) {
    let Some(value) = value else {
        return;
    };
    if slot.is_none() {
        *slot = Some(value.clone());
    } else {
        extras.push(Extra {
            code,
            file: &value.file,
            line: value.line,
            described: &value.value.described,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_jump_host_is_read_without_any_forward() {
        let mut section = Section::everywhere();
        section.values.user = Some("bob".to_owned());
        section.values.local_forwards = vec!["80 x.lab:80".to_owned(); 3];
        let sections = [section];
        let server = merge("app", &sections, Reading::Server).0;
        assert_eq!(server.local_forwards.len(), 3);
        let hop = merge("gw", &sections, Reading::Hop).0;
        assert_eq!(hop.user.as_deref(), Some("bob"));
        assert!(hop.local_forwards.is_empty());
    }
}
