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

//! Import of an OpenSSH client configuration (`~/.ssh/config`), as the C# Heimdall reads
//! it (`OpenSshConfigParser`, `OpenSshConfigImporter`).
//!
//! The subset read: `Host` blocks and, in them, `HostName`, `Port`, `User`, `IdentityFile`,
//! `CertificateFile`, `ProxyJump`, `ProxyCommand` and `RemoteCommand`, which becomes the
//! server's first post-connect step, never approved. A `Host` line gives one profile per
//! alias; a wildcard or negated pattern gives none, nor does an alias seen before, whose
//! later block is merged, as OpenSSH reads it (the C# leaves it out).
//!
//! What a server is made of comes from every section that applies to its alias, in file
//! order, the first value of each keyword kept, as OpenSSH keeps it: its own block, the
//! `Host` lines whose patterns match it (`*`, `?` and `!`, with their case), `Host *`, and
//! the lines before the first `Host` or after an included file ends. `ProxyJump` and
//! `ProxyCommand` share one slot, `none` taking it. A jump host is read the same way under
//! the name `ProxyJump` gives it.
//!
//! `Match` blocks are not followed, and `Include` only by
//! [`expand_file`], at the top of a file. `HostName` expands
//! `%h` and `%%`, the only tokens that need no running state. A `ProxyJump` of
//! `[user@]host[:port]` hops becomes a chain of SSH gateways, preceded by the own route of
//! its first hop, the only one OpenSSH reads. A server whose route cannot be imported is
//! marked so, and one whose jump host has a `HostName` that cannot be expanded is left out,
//! never imported to be dialled directly. `LocalForward`, `DynamicForward` and
//! `RemoteForward` are read as the C# reader does: every `-L` kept, the first `-D` and the
//! first `-R` kept (a `-R` only to a loopback port). Everything left out is said, with its
//! line.
//!
//! Beyond the C# reader: `Keyword=value` is read as OpenSSH reads it, the wildcard sections
//! other than `Host *` are applied too, and a gateway is reused only when its parent is the
//! same, so one host reached two ways gets two gateways. A forward of a section shared by
//! several servers is said once with their number, and a file past the limits of the
//! `limits` module is refused whole.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use crate::gateway_parents::MAX_GATEWAY_CHAIN_DEPTH;
use crate::local_forward::{LocalForward, dotnet_ip_address};
use crate::post_connect::{PostConnect, PostConnectStep};
use crate::profile::{DEFAULT_SSH_PORT, Forwards, ProfileId, SshGateway, SshProfile};

mod hidden;
mod include;
mod limits;
mod notes;
mod sections;

use hidden::Scope;
use limits::Budget;
use notes::Notes;
use sections::{At, Certificate, Forward, Reading, Section, Values, merge};

pub use include::{
    ExpandError, MAX_INCLUDE_DEPTH, MAX_INCLUDE_TOTAL_BYTES, MAX_INCLUDED_FILES, expand_file,
    parse_file,
};

/// Starts a token in `HostName` and `ProxyJump`.
const TOKEN: char = '%';

/// The `HostName` token standing for the alias.
const ALIAS_TOKEN: char = 'h';

/// The value that switches `ProxyJump` or `ProxyCommand` off, taking its slot.
const NO_PROXY: &str = "none";
/// The letters that make a token `ssh` expands in a `RemoteCommand` (`ssh_config(5)`).
const REMOTE_COMMAND_TOKENS: &str = "CdhijkLlnpru";
/// What some editors write in front of a file: not a character of its first line.
const BYTE_ORDER_MARK: char = '\u{feff}';
/// The one value of `CanonicalizeHostname` that leaves names as typed.
const CANONICALIZE_OFF: &str = "no";
/// What follows a key's name in the certificate that is found beside it.
const CERTIFICATE_SUFFIX: &str = "-cert.pub";
/// What starts a jump host written as a URI.
const SSH_SCHEME: &str = "ssh://";

/// Lowest port a forward directive may carry, as the C# `TryParseTrailingPort`.
const FORWARD_PORT_MIN: u32 = 1;

/// Highest port a forward directive may carry.
const FORWARD_PORT_MAX: u32 = 65535;

/// The host name that always means this computer, whatever its case.
const LOCALHOST_NAME: &str = "localhost";
/// The address a listener of `*` is kept on.
const LOOPBACK_V4: &str = "127.0.0.1";

/// The address a remote forward's connections come back to, as the C# consent line says it.
const REMOTE_FORWARD_TARGET_HOST: &str = "127.0.0.1";

/// How much a diagnostic matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Read differently from the file, as intended.
    Info,
    /// Left out, or read in a way the user should check.
    Warning,
}

/// What a diagnostic says, as the C# `OpenSshDiagnosticCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// A `Match` block, not read.
    MatchBlockIgnored,
    /// An `Include`, not followed: inside a `Host` or `Match` block.
    IncludeIgnored,
    /// A `Host` or `Include` line with a quote left open: not read, and the block of such a
    /// `Host` line gives no server.
    QuoteNotClosed,
    /// An `Include` or an included file refused: a path outside the allowed folders, a
    /// network path, a link, a file another user owns or others can write, or a limit.
    IncludeRefused,
    /// An `Include` that matches no file.
    IncludeNoMatch,
    /// A wildcard or negated pattern whose lines apply to no server or jump host of the
    /// file.
    WildcardAliasIgnored,
    /// A directive not read.
    UnknownDirectiveIgnored,
    /// A `RemoteCommand` that cannot be a post-connect step: too long, or holding a tab or
    /// another control character. Not imported.
    RemoteCommandNotImported,
    /// A `RemoteCommand` with a token `ssh` expands: imported as written.
    RemoteCommandToken,
    /// A port that is not 1 to 65535: 22 is used.
    InvalidPort,
    /// An alias already given by an earlier `Host` line.
    DuplicateAlias,
    /// `ProxyCommand`, which runs a program: not imported.
    ProxyCommandUnsupported,
    /// `ProxyJump` beside `ProxyCommand`: neither is imported.
    ProxyJumpWithProxyCommand,
    /// A token in `ProxyJump`, which needs running state.
    ProxyJumpToken,
    /// A `ProxyJump` chain that comes back to itself.
    ProxyJumpCycle,
    /// A route of more gateways than a chain takes.
    ProxyJumpTooLong,
    /// A `ProxyJump` that is not `[user@]host[:port]` hops.
    ProxyJumpSyntax,
    /// `~` in `IdentityFile` replaced by the home folder.
    IdentityFileTildeExpanded,
    /// An `IdentityFile` with a token that is not expanded: kept as written.
    IdentityFileToken,
    /// A `CertificateFile` of a jump host: its gateway gets none, as with the C# importer.
    JumpCertificateNotImported,
    /// A `CertificateFile` that is not an absolute path once `~` is replaced, or that holds a
    /// `%` token other than `%%`: not imported, since the tokens need running state.
    CertificateFileDropped,
    /// No `HostName`: the alias is the host.
    HostNameFallbackToAlias,
    /// A token in `HostName` other than `%h` and `%%`: the alias is not imported.
    HostNameToken,
    /// A `HostName` longer than a host name can be, once expanded: the server, or the one
    /// behind the jump host, is left out.
    HostNameTooLong,
    /// A `RemoteForward` that is not a listener port and a loopback target: not imported.
    RemoteForwardNotImported,
    /// A `RemoteForward` after the one kept: Heimdall keeps one per host.
    RemoteForwardExtraIgnored,
    /// A `RemoteForward` kept: the first connection asks before it opens.
    RemoteForwardNeedsConsent,
    /// A `LocalForward` that is not a valid listener and target: not imported.
    LocalForwardNotImported,
    /// A `LocalForward` bind address that is not the one kept: the forward listens on loopback.
    LocalForwardBindAddressIgnored,
    /// A `RemoteForward` bind address that is not loopback: dropped, the server deciding
    /// where it listens.
    RemoteForwardBindAddressIgnored,
    /// A `DynamicForward` with no valid port: not imported.
    DynamicForwardNotImported,
    /// A `DynamicForward` bind address that is not loopback: dropped, the port kept.
    DynamicForwardBindAddressIgnored,
    /// A `DynamicForward` after the one kept: Heimdall keeps one SOCKS port per host.
    DynamicForwardExtraIgnored,
    /// A `LocalForward` or `DynamicForward` of a section shared by several servers: each
    /// session of `hosts` of them listens.
    SharedForward {
        /// How many servers it is given to.
        hosts: usize,
    },
    /// The file is past a limit: nothing of it is imported. About the whole file, line 0.
    TooLarge,
    /// Notes past the most that are kept. About the whole file, line 0.
    MoreNotes {
        /// How many are not shown.
        count: usize,
    },
}

/// Something the import says about a line of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// How much it matters.
    pub level: Level,
    /// The file it is about, when not the one read first; its line is in that file.
    pub file: Option<String>,
    /// Its line, from 1.
    pub line: usize,
    /// What it says.
    pub code: Code,
    /// The value or name concerned, when there is one.
    pub context: Option<String>,
}

/// A gateway on the way to a server, from `ProxyJump`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    /// The host as `ProxyJump` names it: an alias, or a host.
    pub host: String,
    /// The host reached: the alias's `HostName` when it names a block.
    pub host_name: String,
    /// Its port.
    pub port: u16,
    /// Its account.
    pub user: Option<String>,
    /// Its key, from the block the alias names.
    pub identity_file: Option<String>,
}

/// A server of the file, one per alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The alias: the profile's name.
    pub alias: String,
    /// The host reached.
    pub host_name: String,
    /// Its port.
    pub port: u16,
    /// Its account.
    pub user: Option<String>,
    /// Its key.
    pub identity_file: Option<String>,
    /// Its user certificate, when `CertificateFile` names an absolute path.
    pub certificate_file: Option<String>,
    /// The line of its `Host`.
    pub line: usize,
    /// The gateways on the way, first one first.
    pub proxy_jump: Vec<Hop>,
    /// The file gives a route that is not imported: connecting would be direct, so the
    /// server is not chosen for the user.
    pub route_lost: bool,
    /// Lines that are not imported may give it a route, or change the one it has.
    pub route_hidden: bool,
    /// The SOCKS port of its first `DynamicForward`.
    pub dynamic_forward: Option<u16>,
    /// The gateway's port and the local port of its first acceptable `RemoteForward`.
    pub remote_forward: Option<(u16, u16)>,
    /// Every non-blank `LocalForward` value as written, in order, invalid ones included; the
    /// import keeps the ones that read.
    pub local_forwards: Vec<String>,
    /// Its `RemoteCommand`, when it can be typed as a post-connect step.
    pub remote_command: Option<String>,
}

/// What a file gives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    /// The servers, in the file's order.
    pub candidates: Vec<Candidate>,
    /// What was read differently or left out.
    pub diagnostics: Vec<Diagnostic>,
}

/// A `ProxyJump` hop as written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawHop {
    host: String,
    user: Option<String>,
    port: Option<u16>,
}

/// One step of what the reader is given: a line with where it came from, the end of an
/// included file, or something already said about the expansion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// A line of a file, its text as read.
    Line {
        /// The file, `None` for the first one.
        file: Option<Arc<str>>,
        /// Its line in that file, from 1.
        line: usize,
        /// The line.
        text: String,
    },
    /// An included file ends: the block it left open ends with it, so the lines of the file
    /// that included it do not join that block.
    ScopeEnd,
    /// A diagnostic of the expansion, kept at its place among the lines.
    Diagnostic(Diagnostic),
}

/// Reads `contents`; `home` replaces a leading `~` of `IdentityFile`. No `Include` is
/// followed: the text has no file to be relative to.
#[must_use]
pub fn parse(contents: &str, home: Option<&Path>) -> Parsed {
    let contents = contents.strip_prefix(BYTE_ORDER_MARK).unwrap_or(contents);
    let text = contents.replace("\r\n", "\n").replace('\r', "\n");
    parse_lines(
        text.split('\n').enumerate().map(|(index, raw)| Item::Line {
            file: None,
            line: index + 1,
            text: raw.to_owned(),
        }),
        home,
    )
}

/// Reads `items`, the lines of one file or of a file and the files it includes.
#[must_use]
pub fn parse_lines(items: impl IntoIterator<Item = Item>, home: Option<&Path>) -> Parsed {
    let mut reader = Reader {
        home,
        diagnostics: Notes::default(),
        sections: Vec::new(),
        seen: HashMap::new(),
        current: Some(Section::everywhere()),
        skipping: None,
        hidden: Vec::new(),
        resolved_again: false,
        over: false,
    };
    let mut lines = 0;
    let mut too_long = false;
    // Where each line is in the stream, to say what was found in the order it was read.
    let mut positions: HashMap<(Option<Arc<str>>, usize), usize> = HashMap::new();
    for (position, item) in items.into_iter().enumerate() {
        match item {
            Item::ScopeEnd => {
                reader.close();
                reader.current = Some(Section::everywhere());
                reader.skipping = None;
            }
            Item::Diagnostic(diagnostic) => {
                // A file not followed may hold any route.
                if matches!(diagnostic.code, Code::IncludeRefused | Code::QuoteNotClosed) {
                    reader.hide(Scope::Everywhere);
                }
                let key = (diagnostic.file.as_deref().map(Arc::from), diagnostic.line);
                positions.entry(key).or_insert(position);
                reader.diagnostics.push(diagnostic);
            }
            Item::Line { file, line, text } => {
                lines += 1;
                if lines > limits::MAX_LINES || text.len() > limits::MAX_LINE_BYTES {
                    too_long = true;
                    break;
                }
                positions.entry((file.clone(), line)).or_insert(position);
                let before = reader.diagnostics.kept.len();
                reader.read(file.as_ref(), line, &text);
                for diagnostic in &mut reader.diagnostics.kept[before..] {
                    diagnostic.file = file.as_deref().map(str::to_owned);
                }
            }
        }
        // Stopped at once: reading on would keep growing what is past its limit.
        if reader.over {
            too_long = true;
            break;
        }
    }
    let Reader {
        mut diagnostics,
        mut sections,
        current,
        mut hidden,
        resolved_again,
        ..
    } = reader;
    sections.extend(current.filter(|section| !section.patterns.is_empty()));
    if too_long || !limits::within(&sections) || !limits::hidden_within(&hidden) {
        return refused();
    }
    if resolved_again {
        routes_of_other_names(&sections, &mut hidden);
    }
    let Some(candidates) = candidates(&sections, &hidden, &mut diagnostics) else {
        return refused();
    };
    let (mut diagnostics, dropped) = diagnostics.finish();
    // Said in the order read, whenever each was found.
    diagnostics.sort_by_key(|diagnostic| {
        let key = (diagnostic.file.as_deref().map(Arc::from), diagnostic.line);
        positions.get(&key).copied().unwrap_or(usize::MAX)
    });
    if dropped > 0 {
        diagnostics.push(Diagnostic {
            level: Level::Info,
            file: None,
            line: 0,
            code: Code::MoreNotes { count: dropped },
            context: None,
        });
    }
    Parsed {
        candidates,
        diagnostics,
    }
}

/// When names are read again (`CanonicalizeHostname`, `Match final` or `canonical`, a
/// `HostName` in a `Match` block), a route anywhere in the file may reach a server none of
/// whose sections gives one. What the first reading set stays.
fn routes_of_other_names(sections: &[Section], hidden: &mut Vec<Scope>) {
    let route = !hidden.is_empty()
        || sections.iter().any(|section| {
            let proxy = &section.values.proxy;
            proxy.command.as_ref().is_some_and(|at| is_set(&at.value))
                || proxy.jump.as_ref().is_some_and(|at| is_set(&at.value.0))
        });
    if route {
        hidden::add(hidden, Scope::Everywhere);
    }
}

/// What a file past a limit gives: no server, and the word why.
fn refused() -> Parsed {
    Parsed {
        candidates: Vec::new(),
        diagnostics: vec![Diagnostic {
            level: Level::Warning,
            file: None,
            line: 0,
            code: Code::TooLarge,
            context: None,
        }],
    }
}

/// What reading the lines has found so far.
struct Reader<'a> {
    home: Option<&'a Path>,
    diagnostics: Notes,
    sections: Vec<Section>,
    /// Each alias given a profile, lowercased, with its first spelling.
    seen: HashMap<String, String>,
    current: Option<Section>,
    /// The block whose lines are skipped, if one is.
    skipping: Option<Skip>,
    hidden: Vec<Scope>,
    /// The file has names read a second time.
    resolved_again: bool,
    /// Past a limit: nothing more is read.
    over: bool,
}

/// A block whose lines are not imported.
enum Skip {
    /// A `Match` block, with the servers it can apply to.
    Match(Scope),
    /// The block of a `Host` line that could not be read: any server's, for all we know.
    Host,
}

impl Reader<'_> {
    fn say(&mut self, level: Level, line: usize, code: Code, context: Option<&str>) {
        self.diagnostics.push(Diagnostic {
            level,
            file: None,
            line,
            code,
            context: context.map(str::to_owned),
        });
    }

    /// Ends the block being read. One without any pattern matches nothing: not kept.
    fn close(&mut self) {
        self.sections.extend(
            self.current
                .take()
                .filter(|section| !section.patterns.is_empty()),
        );
    }

    /// Notes something not imported that may hold a route.
    fn hide(&mut self, scope: Scope) {
        if hidden::add(&mut self.hidden, scope) {
            self.over |= !limits::hidden_within(&self.hidden);
        }
    }

    /// A `Match` line starts a block that is skipped, and said.
    fn skip_match(&mut self, raw: &str, line: usize) {
        self.say(Level::Warning, line, Code::MatchBlockIgnored, None);
        let arguments = split_keyword(raw.trim()).map_or("", |(_, rest)| rest);
        self.resolved_again |= reads_again(arguments);
        self.skipping = Some(Skip::Match(match_scope(arguments)));
    }

    /// A line of a skipped block: the route it may hold.
    fn skipped(&mut self, keyword: &str, value: &str) {
        let (scope, unread_host) = match &self.skipping {
            Some(Skip::Match(scope)) => (scope, false),
            Some(Skip::Host) => (&Scope::Everywhere, true),
            None => return,
        };
        let route = match keyword {
            "proxyjump" | "proxycommand" => is_set(value),
            // A `Match final` in it counts even when the block does not match.
            "include" => {
                self.resolved_again = true;
                true
            }
            // It may name a host whose route the file gives.
            "hostname" => {
                self.resolved_again |= !unread_host;
                unread_host
            }
            _ => false,
        };
        if route && !self.hidden.contains(scope) {
            let scope = scope.clone();
            self.hide(scope);
        }
    }

    /// A line whose keyword OpenSSH may join or split otherwise than here: it may start a
    /// block, or give any server a route.
    fn unread(&mut self, line: usize, text: &str) {
        let shown = sections::shown(text);
        self.say(
            Level::Warning,
            line,
            Code::UnknownDirectiveIgnored,
            Some(&shown),
        );
        self.close();
        self.hide(Scope::Everywhere);
        self.skipping = Some(Skip::Host);
    }

    /// One line, `file` being where it is.
    fn read(&mut self, file: Option<&Arc<str>>, line: usize, raw: &str) {
        let text = strip_comment(raw).trim();
        if !has_plain_keyword(text) {
            self.unread(line, text);
            return;
        }
        let Some((directive, value, quoted)) = split_directive(text) else {
            return;
        };
        // Matched whatever its case; named as written.
        let keyword = directive.to_ascii_lowercase();
        let value = match keyword.as_str() {
            "proxyjump" | "proxycommand" => whole_route(raw, value),
            _ => value,
        };
        // Anything but `no` turns it on, or may.
        if keyword == "canonicalizehostname" {
            self.resolved_again |= !value.eq_ignore_ascii_case(CANONICALIZE_OFF);
        }
        if self.skipping.is_some() {
            match keyword.as_str() {
                "host" => self.skipping = None,
                "match" => {
                    self.skip_match(raw, line);
                    return;
                }
                _ => {
                    self.skipped(&keyword, &value);
                    return;
                }
            }
        }
        match keyword.as_str() {
            "host" => {
                self.close();
                let arguments = split_keyword(raw.trim()).map_or("", |(_, rest)| rest);
                let Some(words) = split_arguments(arguments) else {
                    self.say(Level::Warning, line, Code::QuoteNotClosed, Some(&directive));
                    // Its lines are nobody's.
                    self.skipping = Some(Skip::Host);
                    return;
                };
                self.current = Some(host_section(
                    words,
                    file,
                    line,
                    &mut self.diagnostics,
                    &mut self.seen,
                ));
            }
            "match" => {
                self.close();
                self.skip_match(raw, line);
            }
            "include" => {
                let shown = sections::shown(&value);
                self.say(Level::Warning, line, Code::IncludeIgnored, Some(&shown));
                self.resolved_again = true;
                // Read only by the servers of the block it stands in, when it has any.
                if self
                    .current
                    .as_ref()
                    .is_some_and(|block| !block.patterns.is_empty())
                {
                    self.hide(Scope::Section(self.sections.len()));
                }
            }
            _ => match self.current.as_mut() {
                Some(section) => {
                    // Read as OpenSSH splits them; a path keeps its backslashes.
                    let value = match keyword.as_str() {
                        "user" | "hostname" | "port" => first_argument(raw).unwrap_or(value),
                        "remotecommand" => command_line(raw),
                        _ => value,
                    };
                    let at = At {
                        value,
                        file: file.cloned(),
                        line,
                    };
                    apply(
                        section,
                        &directive,
                        at,
                        quoted,
                        self.home,
                        &mut self.diagnostics,
                    );
                }
                None => self.say(
                    Level::Info,
                    line,
                    Code::UnknownDirectiveIgnored,
                    Some(&directive),
                ),
            },
        }
    }
}

/// A `Host` line's section. An alias seen before gets no second profile; the block is read
/// all the same, as OpenSSH reads every block that matches. An alias spelled with another
/// case is another name to OpenSSH and cannot be a second profile: that is said.
fn host_section(
    words: Vec<Argument<'_>>,
    file: Option<&Arc<str>>,
    line: usize,
    diagnostics: &mut Notes,
    seen: &mut HashMap<String, String>,
) -> Section {
    let patterns: Vec<String> = words
        .into_iter()
        .map(|word| word.text)
        .filter(|word| !word.is_empty())
        .collect();
    let mut aliases = Vec::new();
    for token in patterns.iter().filter(|token| !is_wildcard(token)) {
        match seen.get(&token.to_lowercase()) {
            None => {
                seen.insert(token.to_lowercase(), token.clone());
                aliases.push(token.clone());
            }
            Some(first) if first == token => {}
            Some(_) => diagnostics.push(Diagnostic {
                level: Level::Warning,
                file: None,
                line,
                code: Code::DuplicateAlias,
                context: Some(token.clone()),
            }),
        }
    }
    Section {
        file: file.cloned(),
        line,
        patterns,
        aliases,
        values: Values::default(),
        local_lines: Vec::new(),
    }
}

/// One directive of a section, `at` being its value and where it is: the first value of
/// each is kept, as OpenSSH keeps it.
fn apply(
    section: &mut Section,
    directive: &str,
    at: At<String>,
    quoted: bool,
    home: Option<&Path>,
    diagnostics: &mut Notes,
) {
    let line = at.line;
    let mut say = |level, code, context: String| {
        diagnostics.push(Diagnostic {
            level,
            file: None,
            line,
            code,
            context: Some(context),
        });
    };
    let keyword = directive.to_ascii_lowercase();
    match keyword.as_str() {
        "hostname" => {
            section.values.host_name.get_or_insert(at);
        }
        "port" if section.values.port.is_none() => {
            section.values.port = Some(match at.value.parse::<u16>() {
                Ok(port) if port != 0 => port,
                _ => {
                    say(Level::Warning, Code::InvalidPort, at.value);
                    DEFAULT_SSH_PORT
                }
            });
        }
        "user" => {
            section.values.user.get_or_insert(at.value);
        }
        // `none` names no key; a later line still gives one, as `ssh -G` lists both.
        "identityfile"
            if section.values.identity_file.is_none()
                && !at.value.eq_ignore_ascii_case(NO_PROXY) =>
        {
            let expanded = expand_tilde(&at.value, home);
            if expanded != at.value {
                say(Level::Info, Code::IdentityFileTildeExpanded, at.value);
            }
            if expanded.replace("%%", "").contains(TOKEN) {
                say(Level::Warning, Code::IdentityFileToken, expanded.clone());
            }
            section.values.identity_file = Some(expanded);
        }
        "certificatefile" if section.values.certificate_file.is_none() => {
            section.values.certificate_file =
                Some(if let Some(path) = certificate_path(&at.value, home) {
                    Certificate::Named(At {
                        value: path,
                        file: at.file,
                        line,
                    })
                } else {
                    say(Level::Warning, Code::CertificateFileDropped, at.value);
                    Certificate::Dropped
                });
        }
        "proxyjump" | "proxycommand" => {
            apply_proxy(&mut section.values.proxy, &keyword, at, quoted);
        }
        "dynamicforward" | "remoteforward" | "localforward" => {
            apply_forward(section, &keyword, at, diagnostics);
        }
        "remotecommand" => apply_remote_command(section, &at, diagnostics),
        "port" | "identityfile" | "certificatefile" => {}
        _ => say(
            Level::Info,
            Code::UnknownDirectiveIgnored,
            directive.to_owned(),
        ),
    }
}

/// `ProxyJump` or `ProxyCommand` of a section. They share one slot, so a `none` of one read
/// first keeps the other out: the host is reached directly.
fn apply_proxy(proxy: &mut sections::Proxy, keyword: &str, mut at: At<String>, quoted: bool) {
    if keyword == "proxyjump" {
        let closed = proxy
            .command
            .as_ref()
            .is_some_and(|command| !is_set(&command.value));
        if !closed {
            proxy.jump.get_or_insert(At {
                value: (at.value, quoted),
                file: at.file,
                line: at.line,
            });
        }
        return;
    }
    // A command in quotes is one, whatever it says.
    if quoted {
        at.value = format!("\"{}\"", at.value);
    }
    let closed = proxy
        .jump
        .as_ref()
        .is_some_and(|jump| !jump.value.1 && !is_set(&jump.value.0));
    if !closed {
        proxy.command.get_or_insert(at);
    }
}

/// The `RemoteCommand` of a section: the first one that can be typed, as the C# keeps it.
/// `none` takes the slot with nothing to type, as OpenSSH reads it. A refused one is said
/// without its text.
fn apply_remote_command(section: &mut Section, at: &At<String>, diagnostics: &mut Notes) {
    if section.values.remote_command.is_some() || at.value.is_empty() {
        return;
    }
    if at.value.eq_ignore_ascii_case(NO_PROXY) {
        section.values.remote_command = Some(At {
            value: String::new(),
            file: at.file.clone(),
            line: at.line,
        });
        return;
    }
    if super::startup_command(&unescape_percent(&at.value)).is_some() {
        section.values.remote_command = Some(at.clone());
    } else {
        diagnostics.push(about(
            at,
            Level::Warning,
            Code::RemoteCommandNotImported,
            &sections::shown(&section.patterns.join(", ")),
        ));
    }
}

/// `%%` as `%`, the only token the C# reads in a command.
fn unescape_percent(written: &str) -> String {
    written.replace("%%", "%")
}

/// Whether `written` holds a token `ssh` expands in a `RemoteCommand`, `%%` apart.
fn has_ssh_token(written: &str) -> bool {
    let mut chars = written.chars();
    while let Some(c) = chars.next() {
        if c == TOKEN
            && chars
                .next()
                .is_some_and(|next| REMOTE_COMMAND_TOKENS.contains(next))
        {
            return true;
        }
    }
    false
}

/// The command `alias` types when its shell opens, when `RemoteCommand` names one. A token
/// left in it is said under the alias, without the command.
fn typed_command(alias: &str, values: &Values, diagnostics: &mut Notes) -> Option<String> {
    let at = values.remote_command.as_ref()?;
    let command = unescape_percent(&at.value);
    let command = super::startup_command(&command)?;
    if has_ssh_token(&at.value) {
        diagnostics.push(about(at, Level::Warning, Code::RemoteCommandToken, alias));
    }
    Some(command.to_owned())
}

/// A `LocalForward`, `DynamicForward` or `RemoteForward` of a section.
fn apply_forward(section: &mut Section, keyword: &str, at: At<String>, diagnostics: &mut Notes) {
    let described = section.describe(&at.value);
    let line = at.line;
    let mut say = |level, code, context: String| {
        diagnostics.push(Diagnostic {
            level,
            file: None,
            line,
            code,
            context: Some(context),
        });
    };
    // `*` is every interface to OpenSSH: a `LocalForward` there is kept on loopback, and
    // said.
    let loopback = at
        .value
        .strip_prefix("*:")
        .filter(|_| keyword == "localforward")
        .map(|rest| format!("{LOOPBACK_V4}:{rest}"));
    let value = loopback.as_deref().unwrap_or(&at.value);
    match keyword {
        "dynamicforward" => {
            // The slot is tested before the value, as the C#: once filled, any later line is extra.
            if section.values.dynamic_forward.is_some() {
                say(Level::Info, Code::DynamicForwardExtraIgnored, described);
            } else if let Some(port) = first_token_port(value) {
                if has_non_loopback_bind(value) {
                    say(
                        Level::Warning,
                        Code::DynamicForwardBindAddressIgnored,
                        described.clone(),
                    );
                }
                section.values.dynamic_forward = Some(At {
                    value: Forward {
                        ports: port,
                        described,
                    },
                    file: at.file,
                    line,
                });
            } else {
                say(Level::Warning, Code::DynamicForwardNotImported, described);
            }
        }
        "remoteforward" => {
            if section.values.remote_forward.is_some() {
                say(Level::Info, Code::RemoteForwardExtraIgnored, described);
            } else if let Some(ports) = parse_remote_forward(value) {
                if has_non_loopback_bind(value) {
                    let code = Code::RemoteForwardBindAddressIgnored;
                    say(Level::Info, code, described.clone());
                }
                section.values.remote_forward = Some(At {
                    value: Forward { ports, described },
                    file: at.file,
                    line,
                });
            } else {
                say(Level::Warning, Code::RemoteForwardNotImported, described);
            }
        }
        // A blank value adds nothing and says nothing, as the C#.
        _ if !value.trim().is_empty() => {
            match LocalForward::parse_noting_bind(value) {
                Ok((_, false)) if loopback.is_none() => {}
                Ok(_) => say(
                    Level::Warning,
                    Code::LocalForwardBindAddressIgnored,
                    described,
                ),
                Err(_) => say(Level::Warning, Code::LocalForwardNotImported, described),
            }
            if LocalForward::parse(value).is_ok() && section.is_shared() {
                section.local_lines.push(At {
                    value: format!("LocalForward {value}"),
                    file: at.file.clone(),
                    line,
                });
            }
            let kept = value.to_owned();
            section.values.local_forwards.push(kept);
        }
        _ => {}
    }
}

/// The port after the last colon of `spec` (or all of it), 1 to 65535, as the C#
/// `TryParseTrailingPort`.
fn trailing_port(spec: &str) -> Option<u16> {
    if spec.trim().is_empty() {
        return None;
    }
    let text = spec.rsplit_once(':').map_or(spec, |(_, port)| port);
    let digits = text.strip_prefix('+').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = digits.parse::<u32>().ok()?;
    if (FORWARD_PORT_MIN..=FORWARD_PORT_MAX).contains(&port) {
        u16::try_from(port).ok()
    } else {
        None
    }
}

/// The port of the first word of `value`, as the C# `TryParseBindPort`.
fn first_token_port(value: &str) -> Option<u16> {
    trailing_port(split_tokens(value).first()?)
}

/// Whether a `DynamicForward` value names a bind address that is not loopback, as the C#
/// `HasNonLoopbackBindAddress`: an empty one listens everywhere.
fn has_non_loopback_bind(value: &str) -> bool {
    let tokens = split_tokens(value);
    let Some(first) = tokens.first() else {
        return false;
    };
    let Some((host, _)) = first.rsplit_once(':') else {
        return false;
    };
    host.is_empty() || !is_loopback_host(unbracket(host))
}

/// `host` without one pair of brackets around it.
fn unbracket(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

/// `localhost`, or an address .NET reads as loopback, as the C# `IsLoopbackHost`.
fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case(LOCALHOST_NAME)
        || dotnet_ip_address(host).is_some_and(|address| address.is_loopback())
}

/// A `RemoteForward` value as Heimdall keeps it: a listener `[bind:]port` and a target that
/// is a bare port or a loopback `host:port`, as the C# `TryParseRemoteForward`. The listener's
/// bind address is dropped, as the C# drops it.
fn parse_remote_forward(value: &str) -> Option<(u16, u16)> {
    let tokens = split_tokens(value);
    let [listener, target, ..] = tokens.as_slice() else {
        return None;
    };
    if listener.contains('/') || target.contains('/') {
        return None;
    }
    let bind = trailing_port(listener)?;
    let local = match target.rsplit_once(':') {
        None => trailing_port(target)?,
        Some((host, _)) => {
            if !is_loopback_host(unbracket(host)) {
                return None;
            }
            trailing_port(target)?
        }
    };
    Some((bind, local))
}

/// The `CertificateFile` value as a path: `~` replaced, `%%` read as `%`; `None` when it is
/// not absolute then, or holds another `%` token, which needs running state.
fn certificate_path(value: &str, home: Option<&Path>) -> Option<String> {
    let expanded = expand_tilde(value, home);
    let literal = expanded.replace("%%", "");
    if literal.contains('%') {
        return None;
    }
    is_absolute_text(&expanded).then(|| expanded.replace("%%", "%"))
}

/// Whether `value` reads as an absolute path, the same on every platform: a drive and a
/// separator, a UNC or device path (cleared later by the trust reset), or `/...` where the
/// file can have been written for this computer (Unix). A single leading `\` is not absolute,
/// as the engine on Windows refuses it.
fn is_absolute_text(value: &str) -> bool {
    let bytes = value.as_bytes();
    let drive = matches!(bytes, [letter, b':', b'\\' | b'/', ..] if letter.is_ascii_alphabetic());
    drive
        || value.starts_with(r"\\")
        || value.starts_with("//")
        || (cfg!(unix) && value.starts_with('/'))
}

/// `~` or `~/...` under `home`; anything else, `~user` included, as written.
fn expand_tilde(value: &str, home: Option<&Path>) -> String {
    let Some(home) = home else {
        return value.to_owned();
    };
    let Some(rest) = value.strip_prefix('~') else {
        return value.to_owned();
    };
    if !rest.is_empty() && !rest.starts_with(['/', '\\']) {
        return value.to_owned();
    }
    let rest = rest.trim_start_matches(['/', '\\']);
    if rest.is_empty() {
        return home.to_string_lossy().into_owned();
    }
    home.join(rest.replace(['/', '\\'], std::path::MAIN_SEPARATOR_STR))
        .to_string_lossy()
        .into_owned()
}

/// What each name reads from the sections, kept: a jump host is asked for once per chain.
struct Resolver<'a> {
    sections: &'a [Section],
    known: HashMap<String, Rc<Values>>,
    budget: Budget,
    /// The `CertificateFile` lines of jump hosts already said, by file and line.
    certificates_said: HashSet<(Option<Arc<str>>, usize)>,
}

impl Resolver<'_> {
    fn values(&mut self, name: &str) -> Rc<Values> {
        if let Some(values) = self.known.get(name) {
            return Rc::clone(values);
        }
        self.budget.name(name);
        // Past the limit the file is refused: nothing more is worth reading.
        if self.budget.exhausted() {
            return Rc::default();
        }
        let values = Rc::new(merge(name, self.sections, Reading::Hop).0);
        self.known.insert(name.to_owned(), Rc::clone(&values));
        values
    }
}

/// The servers each shared `DynamicForward` is given to, by the file and line of it.
type Given = HashMap<(Option<Arc<str>>, usize), usize>;

/// A diagnostic about the value `at`.
fn about<T>(at: &At<T>, level: Level, code: Code, context: &str) -> Diagnostic {
    Diagnostic {
        level,
        file: at.file.as_deref().map(str::to_owned),
        line: at.line,
        code,
        context: Some(context.to_owned()),
    }
}

/// The servers of `sections`; `None` when they are past a limit.
fn candidates(
    sections: &[Section],
    hidden: &[Scope],
    diagnostics: &mut Notes,
) -> Option<Vec<Candidate>> {
    let mut resolver = Resolver {
        sections,
        known: HashMap::new(),
        budget: Budget::new(sections),
        certificates_said: HashSet::new(),
    };
    resolver.budget.scopes(hidden.len());
    resolver.budget.also(hidden::patterns(hidden));
    let mut found = Vec::new();
    let mut told = HashSet::new();
    let mut given = Given::new();
    let mut copies = 0_usize;
    let mut hops = 0_usize;
    for section in sections {
        for alias in &section.aliases {
            resolver.budget.name(alias);
            if resolver.budget.exhausted() {
                return None;
            }
            let (values, extras) = merge(alias, sections, Reading::Server);
            for extra in extras {
                // Told once: most servers leave the same lines aside.
                if told.insert((extra.code, extra.file.clone(), extra.line)) {
                    diagnostics.push(extra.diagnostic());
                }
            }
            copies = copies.saturating_add(values.local_forwards.len());
            if copies > limits::MAX_LOCAL_FORWARD_COPIES {
                return None;
            }
            let block = At {
                value: (),
                file: section.file.clone(),
                line: section.line,
            };
            let Some(host_name) = host_name(alias, &block, &values, diagnostics) else {
                continue;
            };
            // Matched too, against what may hide a route.
            resolver.budget.name(&host_name);
            let port = values.port.unwrap_or(DEFAULT_SSH_PORT);
            let server = (host_name.as_str(), port);
            let Some(route) = chain(alias, server, &values.proxy, &mut resolver, diagnostics)
            else {
                continue;
            };
            hops = hops.saturating_add(route.hops.len());
            if hops > limits::MAX_TOTAL_HOPS {
                return None;
            }
            let remote_forward = values.remote_forward.as_ref().map(|at| {
                let (bind, local) = at.value.ports;
                // Kept, but the first connection asks: say so, as the C# does.
                diagnostics.push(about(
                    at,
                    Level::Warning,
                    Code::RemoteForwardNeedsConsent,
                    &format!("{alias}: {bind} -> {REMOTE_FORWARD_TARGET_HOST}:{local}"),
                ));
                (bind, local)
            });
            if let Some(at) = &values.dynamic_forward {
                *given.entry((at.file.clone(), at.line)).or_default() += 1;
            }
            let route_hidden = is_doubted(hidden, sections, (alias, &host_name), &route);
            found.push(Candidate {
                alias: alias.clone(),
                host_name,
                port: values.port.unwrap_or(DEFAULT_SSH_PORT),
                user: values.user.clone(),
                identity_file: values.identity_file.clone(),
                certificate_file: match &values.certificate_file {
                    Some(Certificate::Named(at)) => Some(at.value.clone()),
                    Some(Certificate::Dropped) | None => None,
                },
                line: section.line,
                proxy_jump: route.hops,
                route_lost: route.lost,
                route_hidden,
                dynamic_forward: values.dynamic_forward.as_ref().map(|at| at.value.ports),
                remote_forward,
                local_forwards: values.local_forwards.clone(),
                remote_command: typed_command(alias, &values, diagnostics),
            });
        }
    }
    if resolver.budget.exhausted() {
        return None;
    }
    say_unused_patterns(sections, &resolver, diagnostics);
    say_shared_forwards(sections, &found, &given, diagnostics);
    Some(found)
}

/// Whether what is not imported may change how a server is reached: any route for one that
/// has none, and for a chain, what names its first gateway.
fn is_doubted(
    hidden: &[Scope],
    sections: &[Section],
    (alias, host_name): (&str, &str),
    route: &Route,
) -> bool {
    let (alias, host_name, named_only) = match route.hops.first() {
        Some(first) => (first.host.as_str(), first.host_name.as_str(), true),
        None => (alias, host_name, false),
    };
    !route.lost && hidden::may_reach(hidden, sections, alias, host_name, named_only)
}

/// Says each `LocalForward` and `DynamicForward` of a section shared by several servers,
/// once, with how many of them listen.
fn say_shared_forwards(
    sections: &[Section],
    found: &[Candidate],
    given: &Given,
    diagnostics: &mut Notes,
) {
    for section in sections.iter().filter(|section| section.is_shared()) {
        let mut say = |at: &At<String>, hosts: usize| {
            if hosts > 0 {
                let code = Code::SharedForward { hosts };
                diagnostics.push(about(at, Level::Info, code, &at.value));
            }
        };
        if let Some(at) = &section.values.dynamic_forward {
            let hosts = given.get(&(at.file.clone(), at.line)).copied();
            let line = At {
                value: format!("DynamicForward {}", at.value.ports),
                file: at.file.clone(),
                line: at.line,
            };
            say(&line, hosts.unwrap_or_default());
        }
        if !section.local_lines.is_empty() {
            let hosts = found
                .iter()
                .filter(|candidate| section.matches(&candidate.alias))
                .count();
            for at in &section.local_lines {
                say(at, hosts);
            }
        }
    }
}

/// Says each wildcard or negated pattern whose lines apply to no name the file asks for: a
/// server, or a jump host.
fn say_unused_patterns(sections: &[Section], resolver: &Resolver<'_>, diagnostics: &mut Notes) {
    let names: HashSet<&str> = sections
        .iter()
        .flat_map(|section| section.aliases.iter())
        .chain(resolver.known.keys())
        .map(String::as_str)
        .collect();
    // `Host *` on its own is the usual place for defaults: nothing to say about it, as the C#.
    for section in sections
        .iter()
        .filter(|section| section.line > 0 && section.patterns != ["*"])
    {
        let reached: Vec<&str> = names
            .iter()
            .copied()
            .filter(|name| section.matches(name))
            .collect();
        for pattern in section.patterns.iter().filter(|p| is_wildcard(p)) {
            let used = if pattern.starts_with('!') {
                !reached.is_empty()
            } else {
                reached.iter().any(|name| sections::glob(pattern, name))
            };
            if !used {
                diagnostics.push(Diagnostic {
                    level: Level::Warning,
                    file: section.file.as_deref().map(str::to_owned),
                    line: section.line,
                    code: Code::WildcardAliasIgnored,
                    context: Some(pattern.clone()),
                });
            }
        }
    }
}

/// The host of `alias`: its `HostName`, `%h` expanded, or the alias itself; `None` when a
/// token needs running state.
fn host_name(
    alias: &str,
    block: &At<()>,
    values: &Values,
    diagnostics: &mut Notes,
) -> Option<String> {
    let Some(at) = values
        .host_name
        .as_ref()
        .filter(|at| !at.value.trim().is_empty())
    else {
        diagnostics.push(about(
            block,
            Level::Info,
            Code::HostNameFallbackToAlias,
            alias,
        ));
        return Some(alias.to_owned());
    };
    expand_tokens(&at.value, alias)
        .map_err(|code| {
            diagnostics.say_once(about(at, Level::Warning, code, &at.value));
        })
        .ok()
}

/// `value` with `%h` as `alias` and `%%` as `%`. Refused with what to say: any other token,
/// or a result longer than a name can be, stopped as soon as it is: `%h` repeated on a line makes a
/// megabyte for each server.
fn expand_tokens(value: &str, alias: &str) -> Result<String, Code> {
    let mut expanded = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == TOKEN {
            match chars.next() {
                Some(TOKEN) => expanded.push(TOKEN),
                Some(ALIAS_TOKEN) => expanded.push_str(alias),
                _ => return Err(Code::HostNameToken),
            }
        } else {
            expanded.push(c);
        }
        if expanded.len() > limits::MAX_NAME_BYTES {
            return Err(Code::HostNameTooLong);
        }
    }
    Ok(expanded)
}

/// Whether a `ProxyJump` or `ProxyCommand` value asks for a route: everything but `none`,
/// a blank one included, which is a route that cannot be read.
fn is_set(value: &str) -> bool {
    !value.trim().eq_ignore_ascii_case(NO_PROXY)
}

/// The way to a server.
#[derive(Debug, Default)]
struct Route {
    /// Its gateways, first one first.
    hops: Vec<Hop>,
    /// A route the file gives is not in `hops`.
    lost: bool,
}

/// What a server gets when the route it is given cannot be imported whole (`ProxyCommand`,
/// alone or beside `ProxyJump`, a token or bad syntax in `ProxyJump`, a cycle, too many
/// gateways, one of these on the first hop): no gateway, and the word that the route is
/// lost.
fn without_route() -> Route {
    Route {
        hops: Vec::new(),
        lost: true,
    }
}

/// The hops a server's own settings write.
struct Written<'a> {
    /// Its `ProxyJump`.
    jump: &'a At<(String, bool)>,
    hops: Vec<RawHop>,
}

/// The route `proxy` writes: none when the connection is direct, `Err` with the word why
/// when it cannot be imported.
fn written(proxy: &sections::Proxy) -> Result<Option<Written<'_>>, Diagnostic> {
    let command = proxy.command.as_ref().filter(|at| is_set(&at.value));
    // In quotes, `none` is read by OpenSSH as a host, quotes and all: not as `none`.
    let names_a_route = |at: &&At<(String, bool)>| at.value.1 || is_set(&at.value.0);
    let Some(jump) = proxy.jump.as_ref().filter(names_a_route) else {
        return match command {
            Some(at) => Err(about(
                at,
                Level::Warning,
                Code::ProxyCommandUnsupported,
                &at.value,
            )),
            None => Ok(None),
        };
    };
    let value = &jump.value.0;
    let refused = |code| Err(about(jump, Level::Warning, code, value));
    if command.is_some() {
        return refused(Code::ProxyJumpWithProxyCommand);
    }
    if value.contains(TOKEN) {
        return refused(Code::ProxyJumpToken);
    }
    match parse_jump(value, jump.value.1) {
        Some(hops) => Ok(Some(Written { jump, hops })),
        None => refused(Code::ProxyJumpSyntax),
    }
}

/// The gateways on the way to `alias`, as OpenSSH opens them: the route of the first hop's
/// own settings, then the hops written. The first hop alone is opened by an `ssh` with
/// nothing on its command line, so the own route of a later hop is never read (`ssh.c`,
/// `ProxyJump a,b` runs `ssh -J a -W target b`). The route is lost, and said, when it, or a
/// first hop's, cannot be imported, comes back on itself, or holds more gateways than a
/// chain takes. `None`, said, when the server itself must not be imported: without a
/// gateway it cannot reach it would be dialled directly.
fn chain(
    alias: &str,
    (host_name, port): (&str, u16),
    proxy: &sections::Proxy,
    resolver: &mut Resolver<'_>,
    diagnostics: &mut Notes,
) -> Option<Route> {
    let (jump, mut next) = match written(proxy) {
        Ok(Some(route)) => (route.jump, route.hops),
        Ok(None) => return Some(Route::default()),
        Err(said) => {
            diagnostics.say_once(said);
            return Some(without_route());
        }
    };
    let refused = |code, context: &str| about(jump, Level::Warning, code, context);
    // Every name and host on the way, with its port, so that a loop ends.
    let mut seen: HashSet<(String, u16)> = [
        (alias.to_lowercase(), port),
        (host_name.to_lowercase(), port),
    ]
    .into();
    // The gateways, the last one first.
    let mut hops = Vec::new();
    // Said only if the route is kept: a lost one makes no gateway.
    let mut missed = Vec::new();
    loop {
        if hops.len() + next.len() > MAX_GATEWAY_CHAIN_DEPTH {
            diagnostics.push(refused(Code::ProxyJumpTooLong, alias));
            return Some(without_route());
        }
        let first = next.first().map(|hop| hop.host.clone())?;
        let mut segment = Vec::with_capacity(next.len());
        for hop in next {
            let values = resolver.values(&hop.host);
            let name = hop.host.to_lowercase();
            let gateway = match resolve(hop, &values) {
                Ok(gateway) => gateway,
                Err(code) => {
                    diagnostics.push(refused(code, alias));
                    return None;
                }
            };
            // The host behind the name, when it is another one: `HostName %h` names itself.
            let reached = gateway.host_name.to_lowercase();
            let other = reached != name;
            if !seen.insert((name, gateway.port))
                || (other && !seen.insert((reached, gateway.port)))
            {
                diagnostics.push(refused(Code::ProxyJumpCycle, alias));
                return Some(without_route());
            }
            missed.extend(missed_certificate(&values).cloned());
            segment.push(gateway);
        }
        hops.extend(segment.into_iter().rev());
        let values = resolver.values(&first);
        next = match written(&values.proxy) {
            Ok(Some(route)) => route.hops,
            Ok(None) => break,
            Err(said) => {
                diagnostics.say_once(said);
                return Some(without_route());
            }
        };
    }
    hops.reverse();
    for at in missed {
        if resolver
            .certificates_said
            .insert((at.file.clone(), at.line))
        {
            diagnostics.push(about(
                &at,
                Level::Warning,
                Code::JumpCertificateNotImported,
                &at.value,
            ));
        }
    }
    Some(Route { hops, lost: false })
}

/// The certificate a jump host's sections give, when its gateway would miss it: not the one
/// found by itself beside the key.
fn missed_certificate(values: &Values) -> Option<&At<String>> {
    let Some(Certificate::Named(at)) = &values.certificate_file else {
        return None;
    };
    let beside_key = values
        .identity_file
        .as_ref()
        .is_some_and(|key| at.value == format!("{key}{CERTIFICATE_SUFFIX}"));
    (!beside_key).then_some(at)
}

/// A hop with what its name reads from the sections; refused as [`expand_tokens`] refuses
/// its `HostName`.
fn resolve(raw: RawHop, values: &Values) -> Result<Hop, Code> {
    let host_name = match &values.host_name {
        Some(at) if !at.value.trim().is_empty() => expand_tokens(&at.value, &raw.host)?,
        _ => raw.host.clone(),
    };
    Ok(Hop {
        host_name,
        port: raw.port.or(values.port).unwrap_or(DEFAULT_SSH_PORT),
        user: raw
            .user
            .filter(|user| !user.trim().is_empty())
            .or_else(|| values.user.clone()),
        identity_file: values.identity_file.clone(),
        host: raw.host,
    })
}

/// `[user@]host[:port]` hops, comma separated; `None` for anything else.
fn parse_jump(value: &str, quoted: bool) -> Option<Vec<RawHop>> {
    if quoted || value.trim().is_empty() || has_unsafe_character(value) {
        return None;
    }
    value.split(',').map(parse_hop).collect()
}

fn has_unsafe_character(value: &str) -> bool {
    value.chars().any(char::is_whitespace) || value.contains(['"', '\'', '\\'])
}

fn parse_hop(value: &str) -> Option<RawHop> {
    if value.is_empty() || has_unsafe_character(value) || value.contains(TOKEN) {
        return None;
    }
    let (value, uri) = match value.strip_prefix(SSH_SCHEME) {
        Some(rest) => (rest.strip_suffix('/').unwrap_or(rest), true),
        None => (value, false),
    };
    let (user, host_port) = match value.split_once('@') {
        Some((user, rest)) if !user.is_empty() && !rest.is_empty() && !rest.contains('@') => {
            (Some(user.to_owned()), rest)
        }
        Some(_) => return None,
        None => (None, value),
    };
    // In a URI, what follows a `;` in the account is not of it.
    let user = if uri {
        user.map(|user| user.split(';').next().unwrap_or_default().to_owned())
    } else {
        user
    };
    if user.as_deref() == Some("") {
        return None;
    }
    let (host, after) = match host_port.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?,
        None => host_port.split_at(host_port.find(':').unwrap_or(host_port.len())),
    };
    let port = match after.strip_prefix(':') {
        Some(port) => Some(port.parse::<u16>().ok().filter(|port| *port != 0)?),
        None if after.is_empty() => None,
        None => return None,
    };
    // A path, and in a URI a host that is not a name, are refused as OpenSSH refuses them.
    let named = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    if host.contains('/') || (uri && !host.chars().all(named)) {
        return None;
    }
    (!host.is_empty() && host.len() <= limits::MAX_NAME_BYTES).then(|| RawHop {
        host: host.to_owned(),
        user,
        port,
    })
}

/// A line without its comment: `#` outside double quotes ends it.
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (index, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted => return &line[..index],
            _ => {}
        }
    }
    line
}

/// The value of a `RemoteCommand`, read from its raw line as the C# `ReadCommandValue`: it is
/// shell text, so a hash in quotes is part of it, and double quotes are removed only when one
/// pair wraps the whole of it.
fn command_line(raw: &str) -> String {
    let line = raw[..command_end(raw)].trim();
    let rest = split_keyword(line).map_or("", |(_, rest)| rest);
    rest.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .filter(|inner| !inner.contains('"'))
        .unwrap_or(rest)
        .to_owned()
}

/// Where the comment of a `RemoteCommand` line starts: a `#` after a blank, outside single
/// and double quotes. A backslash escapes the next character, except in single quotes.
fn command_end(line: &str) -> usize {
    let mut quote = None;
    let mut escaped = false;
    let mut after_blank = false;
    for (index, c) in line.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quote != Some('\'') {
            escaped = true;
        } else if quote.is_some() {
            if quote == Some(c) {
                quote = None;
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c == '#' && after_blank {
            return index;
        }
        after_blank = c.is_whitespace();
    }
    line.len()
}

/// The keyword of a line and what follows it, untouched; `Keyword value`, `Keyword=value` or
/// `Keyword = value`, as OpenSSH reads them.
fn split_keyword(line: &str) -> Option<(&str, &str)> {
    let (directive, rest) = if let Some(quoted) = line.strip_prefix('"') {
        quoted.split_once('"')?
    } else {
        line.split_at(line.find([' ', '\t', '=', '"']).unwrap_or(line.len()))
    };
    if directive.is_empty() {
        return None;
    }
    let rest = rest.trim_start();
    Some((directive, rest.strip_prefix('=').unwrap_or(rest).trim()))
}

/// The directive and its value. A value in double quotes loses them, and says it had them.
fn split_directive(line: &str) -> Option<(String, String, bool)> {
    let (directive, rest) = split_keyword(line)?;
    let quoted = rest.len() >= 2 && rest.starts_with('"') && rest.ends_with('"');
    let value = if quoted {
        &rest[1..rest.len() - 1]
    } else {
        rest
    };
    Some((directive.to_owned(), value.to_owned(), quoted))
}

/// Whether the keyword of a line, up to a space or `=`, is ASCII letters and digits only,
/// in quotes or not. OpenSSH joins `Ho"st"` and passes over a leading `=`; neither is guessed
/// at here. A blank line has nothing to refuse.
fn has_plain_keyword(line: &str) -> bool {
    if line.is_empty() {
        return true;
    }
    let word = line.split([' ', '\t', '=']).next().unwrap_or_default();
    let word = word
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(word);
    !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric())
}

/// The value of a `ProxyJump` or `ProxyCommand`. OpenSSH takes the rest of the line for them,
/// so a `none` followed by a comment is not `none`.
fn whole_route(raw: &str, value: String) -> String {
    if is_set(&value) {
        return value;
    }
    split_keyword(raw.trim())
        .map(|(_, rest)| rest)
        .filter(|rest| rest.contains('#'))
        .map_or(value, str::to_owned)
}

/// Whether a `Match` line with these arguments has the file read a second time.
fn reads_again(arguments: &str) -> bool {
    split_arguments(arguments).is_none_or(|words| {
        words.iter().any(|word| {
            let criterion = word.text.trim_start_matches('!');
            criterion.eq_ignore_ascii_case("final") || criterion.eq_ignore_ascii_case("canonical")
        })
    })
}

/// The servers the arguments of a `Match` line can apply to: those its `host` and
/// `originalhost` lists name when it has no other criterion, any of them otherwise.
fn match_scope(arguments: &str) -> Scope {
    let Some(arguments) = split_arguments(arguments) else {
        return Scope::Everywhere;
    };
    let mut words = arguments.into_iter().map(|argument| argument.text);
    let mut lists = Vec::new();
    while let Some(criterion) = words.next() {
        let named = criterion.eq_ignore_ascii_case("host")
            || criterion.eq_ignore_ascii_case("originalhost");
        match words.next() {
            Some(list) if named => lists.push(list.to_lowercase()),
            _ => return Scope::Everywhere,
        }
    }
    if lists.is_empty() {
        Scope::Everywhere
    } else {
        Scope::Names(lists)
    }
}

/// One argument of a line.
struct Argument<'a> {
    /// What it says, its quotes and escapes read.
    text: String,
    /// As the line writes it.
    written: &'a str,
}

/// The arguments of a `Host` or `Include` line, as OpenSSH's `argv_split` reads them
/// (`misc.c`): words end at a space or a tab outside quotes, single or double; a backslash
/// escapes a quote, a backslash and, outside quotes, a space; `#` starts a comment only
/// where a word would start. `None` when a quote is left open.
fn split_arguments(raw: &str) -> Option<Vec<Argument<'_>>> {
    let mut arguments = Vec::new();
    let mut chars = raw.char_indices().peekable();
    while let Some(&(start, first)) = chars.peek() {
        if matches!(first, ' ' | '\t') {
            chars.next();
            continue;
        }
        if first == '#' {
            break;
        }
        let mut text = String::new();
        let mut quote = None;
        let mut end = raw.len();
        while let Some((index, c)) = chars.next() {
            match c {
                '\\' => match chars.peek() {
                    Some(&(_, next))
                        if matches!(next, '\'' | '"' | '\\')
                            || (quote.is_none() && next == ' ') =>
                    {
                        text.push(next);
                        chars.next();
                    }
                    _ => text.push(c),
                },
                ' ' | '\t' if quote.is_none() => {
                    end = index;
                    break;
                }
                '"' | '\'' if quote.is_none() => quote = Some(c),
                _ if quote == Some(c) => quote = None,
                _ => text.push(c),
            }
        }
        if quote.is_some() {
            return None;
        }
        arguments.push(Argument {
            text,
            written: &raw[start..end],
        });
    }
    Some(arguments)
}

/// What each argument of `raw` says, as OpenSSH reads them; `None` when a quote is left
/// open.
pub(crate) fn read_arguments(raw: &str) -> Option<Vec<String>> {
    let arguments = split_arguments(raw)?;
    Some(
        arguments
            .into_iter()
            .map(|argument| argument.text)
            .collect(),
    )
}

/// The first argument of a line, its quotes and escapes read; `None` when there is none or
/// a quote is left open.
fn first_argument(line: &str) -> Option<String> {
    let (_, rest) = split_keyword(line.trim())?;
    let argument = split_arguments(rest)?.into_iter().next()?;
    Some(argument.text)
}

/// Space-separated words; double quotes group words and are dropped.
fn split_tokens(value: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for c in value.chars() {
        if c == '"' {
            quoted = !quoted;
        } else if c.is_whitespace() && !quoted {
            if !word.is_empty() {
                tokens.push(std::mem::take(&mut word));
            }
        } else {
            word.push(c);
        }
    }
    if !word.is_empty() {
        tokens.push(word);
    }
    tokens
}

fn is_wildcard(alias: &str) -> bool {
    alias.starts_with('!') || alias.contains(['*', '?'])
}

/// Whether a candidate is new, or its name is already a profile's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// No profile has its name.
    New,
    /// A profile has its name: not imported, as the C# import leaves it.
    Duplicate,
    /// No host to reach, as a `PuTTY` session can be: never imported.
    Invalid,
}

/// A gateway on the way to a candidate, as the preview shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayStep {
    /// Host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Account.
    pub user: Option<String>,
    /// The saved gateway it will be, when one already is.
    pub reused: Option<String>,
}

/// A candidate with what the import would do with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// The candidate.
    pub candidate: Candidate,
    /// New or already there.
    pub status: Status,
    /// The gateways on its way.
    pub gateways: Vec<GatewayStep>,
}

/// What importing the chosen candidates adds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// The new profiles.
    pub profiles: Vec<SshProfile>,
    /// The new gateways, each after its parent.
    pub gateways: Vec<SshGateway>,
    /// The names left out: a profile already has them.
    pub duplicates: Vec<String>,
    /// The names left out: no host to reach.
    pub invalid: Vec<String>,
}

/// Finds and makes the gateways of chains: a saved one when host, port, account and parent
/// are the same, one made earlier in the same import likewise, a new one otherwise, named
/// `user@host` or `host`, unique among gateway names.
struct Gateways {
    /// The saved gateways by what makes one the one a hop asks for, with their names.
    saved: HashMap<GatewayKey, (ProfileId, String)>,
    /// The saved gateways by their key file too: the one a hop's key asks for is reused first.
    keyed: HashMap<(GatewayKey, Option<PathBuf>), (ProfileId, String)>,
    /// The gateways made here, told apart by their key file too.
    new: HashMap<(GatewayKey, Option<PathBuf>), ProfileId>,
    made: Vec<SshGateway>,
    names: HashSet<String>,
    /// The next number to try after a name already taken.
    suffixes: HashMap<String, u32>,
}

/// Host (lowercased), port, account and parent.
type GatewayKey = (String, u16, Option<String>, Option<ProfileId>);

impl Gateways {
    fn new(saved: &[SshGateway]) -> Self {
        let mut reusable = HashMap::new();
        let mut keyed = HashMap::new();
        for gateway in saved {
            let user = gateway
                .username
                .as_deref()
                .map(str::trim)
                .filter(|user| !user.is_empty());
            let key = gateway_key(&gateway.host, gateway.port, user, gateway.parent.clone());
            // The first saved one is the one reused.
            keyed
                .entry((key.clone(), gateway.key_path.clone()))
                .or_insert_with(|| (gateway.id.clone(), gateway.name.clone()));
            reusable
                .entry(key)
                .or_insert_with(|| (gateway.id.clone(), gateway.name.clone()));
        }
        Self {
            saved: reusable,
            keyed,
            new: HashMap::new(),
            made: Vec::new(),
            suffixes: HashMap::new(),
            names: saved
                .iter()
                .map(|gateway| gateway.name.to_lowercase())
                .collect(),
        }
    }

    /// The last gateway of `hops`, and the steps on the way; `new_id` names the made ones.
    fn walk(
        &mut self,
        hops: &[Hop],
        new_id: &mut dyn FnMut() -> ProfileId,
    ) -> (Option<ProfileId>, Vec<GatewayStep>) {
        let mut parent: Option<ProfileId> = None;
        let mut steps = Vec::new();
        for hop in hops {
            let user = hop
                .user
                .as_deref()
                .map(str::trim)
                .filter(|user| !user.is_empty());
            let key = gateway_key(&hop.host_name, hop.port, user, parent.clone());
            let own = (key, hop.identity_file.as_ref().map(PathBuf::from));
            let found = self.keyed.get(&own).or_else(|| self.saved.get(&own.0));
            let (id, reused) = if let Some((id, name)) = found {
                (id.clone(), Some(name.clone()))
            } else if let Some(id) = self.new.get(&own) {
                (id.clone(), None)
            } else {
                let id = new_id();
                let base = user.map_or_else(
                    || hop.host_name.clone(),
                    |user| format!("{user}@{}", hop.host_name),
                );
                let name = self.unique(&base);
                self.made.push(SshGateway {
                    certificate_path: None,
                    id: id.clone(),
                    name,
                    host: hop.host_name.clone(),
                    port: hop.port,
                    username: user.map(str::to_owned),
                    key_path: hop.identity_file.as_ref().map(PathBuf::from),
                    parent: parent.clone(),
                    proxy: crate::proxy::ProxySettings::default(),
                });
                self.new.insert(own, id.clone());
                (id, None)
            };
            steps.push(GatewayStep {
                host: hop.host_name.clone(),
                port: hop.port,
                user: user.map(str::to_owned),
                reused,
            });
            parent = Some(id);
        }
        (parent, steps)
    }

    /// `base`, or `base (2)`, `base (3)`... the first no gateway has.
    fn unique(&mut self, base: &str) -> String {
        let lowercased = base.to_lowercase();
        if self.names.insert(lowercased.clone()) {
            return base.to_owned();
        }
        let suffix = self.suffixes.entry(lowercased).or_insert(2);
        loop {
            let name = format!("{base} ({suffix})");
            *suffix += 1;
            if self.names.insert(name.to_lowercase()) {
                return name;
            }
        }
    }
}

fn gateway_key(host: &str, port: u16, user: Option<&str>, parent: Option<ProfileId>) -> GatewayKey {
    (
        host.to_ascii_lowercase(),
        port,
        user.map(str::to_owned),
        parent,
    )
}

/// What the import would do with each candidate, against the saved profile names and
/// gateways, as the C# preview shows it.
#[must_use]
pub fn assess<S: BuildHasher>(
    candidates: &[Candidate],
    names: &HashSet<String, S>,
    gateways: &[SshGateway],
) -> Vec<Assessment> {
    let mut planner = Gateways::new(gateways);
    let mut count = 0_u64;
    let mut placeholder = || {
        count += 1;
        ProfileId::new(format!("planned-{count}"))
    };
    candidates
        .iter()
        .map(|candidate| Assessment {
            status: if candidate.host_name.trim().is_empty() {
                Status::Invalid
            } else if names.contains(&candidate.alias.to_lowercase()) {
                Status::Duplicate
            } else {
                Status::New
            },
            gateways: planner.walk(&candidate.proxy_jump, &mut placeholder).1,
            candidate: candidate.clone(),
        })
        .collect()
}

/// The `-L` rules that read, in their compact form, one of each whatever its case, in the
/// order written, as the C# importer keeps them.
fn kept_local_forwards(raw: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    raw.iter()
        .filter_map(|rule| LocalForward::parse(rule).ok())
        .map(|forward| forward.canonical())
        .filter(|canonical| seen.insert(canonical.to_lowercase()))
        .collect()
}

/// The profiles and gateways importing `chosen` adds, a name already taken left out;
/// `names` are the saved profiles' names, lowercase.
pub fn plan<S: BuildHasher>(
    chosen: &[Candidate],
    names: &HashSet<String, S>,
    gateways: &[SshGateway],
    new_id: &mut dyn FnMut() -> ProfileId,
) -> Plan {
    let mut taken = HashSet::new();
    let mut planner = Gateways::new(gateways);
    let mut plan = Plan::default();
    for candidate in chosen {
        if candidate.host_name.trim().is_empty() {
            plan.invalid.push(candidate.alias.clone());
            continue;
        }
        let name = candidate.alias.to_lowercase();
        if names.contains(&name) || !taken.insert(name) {
            plan.duplicates.push(candidate.alias.clone());
            continue;
        }
        let (gateway, _) = planner.walk(&candidate.proxy_jump, new_id);
        plan.profiles.push(SshProfile {
            certificate_path: candidate.certificate_file.as_ref().map(PathBuf::from),
            id: new_id(),
            name: candidate.alias.clone(),
            group: None,
            host: candidate.host_name.clone(),
            port: candidate.port,
            username: candidate
                .user
                .clone()
                .filter(|user| !user.trim().is_empty()),
            key_path: candidate
                .identity_file
                .as_ref()
                .filter(|path| !path.trim().is_empty())
                .map(PathBuf::from),
            gateway,
            local_tunnel_port: None,
            vault_entry: None,
            local_forwards: kept_local_forwards(&candidate.local_forwards),
            forwards: Forwards {
                socks_port: candidate.dynamic_forward,
                remote_bind_port: candidate.remote_forward.map(|(bind, _)| bind),
                remote_local_port: candidate.remote_forward.map(|(_, local)| local),
            },
            post_connect: PostConnect {
                steps: candidate
                    .remote_command
                    .iter()
                    .map(|command| PostConnectStep::new(command.as_str()).from_outside())
                    .collect(),
                approved: None,
            },
            forward_agent: false,
            compression: false,
            sftp: false,
            legacy_algorithms: false,
            session_logging: None,
            ssh_mode: crate::profile::SshMode::Embedded,
            x11_forwarding: false,
            remote_os: crate::profile::RemoteOs::Auto,
            proxy: crate::proxy::ProxySettings::default(),
        });
    }
    plan.gateways = planner.made;
    plan
}
