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

//! `Include` of an OpenSSH configuration, as the C# `OpenSshConfigParser.Includes` follows
//! it (`ParseFile`), with the same limits.
//!
//! An `Include` is followed at the top of a file only, before its first `Host` or `Match`
//! line, as OpenSSH reads it outside a block; one inside a block stays unfollowed and the
//! reader says so. After each included file the block it left open ends. A path is
//! relative to the folder of the file read first (`~/.ssh` for the user's configuration),
//! and a glob is on the file name only.
//!
//! Beyond the C#: on Unix a file another user owns, or that group or others can write, is
//! refused, as OpenSSH's `secure_permissions` does; the user is taken to be the owner of the
//! file read first, no system call being needed for it.

use std::collections::HashSet;
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use super::{
    Code, Diagnostic, Item, Level, Parsed, parse_lines, split_directive, split_tokens,
    strip_comment,
};

/// How deep `Include` goes: the file read first is at depth 0.
pub const MAX_INCLUDE_DEPTH: usize = 4;

/// How many files `Include` brings in, the one read first not counted.
pub const MAX_INCLUDED_FILES: usize = 32;

/// How many bytes all the files together may have, the one read first counted.
pub const MAX_INCLUDE_TOTAL_BYTES: u64 = 2 * 1024 * 1024;

/// The characters that make a file name a pattern.
const GLOB_CHARS: [char; 3] = ['*', '?', '['];

/// A network path starts with two separators, whichever way they lean.
const NETWORK_PREFIX: &str = "//";

/// The folder of the user, in a pattern.
const HOME_PREFIX: &str = "~/";

/// The Windows file attribute of a symbolic link, a junction or any other reparse point.
#[cfg(windows)]
const REPARSE_POINT_ATTRIBUTE: u32 = 0x400;

/// The mode bits that let group or others write.
#[cfg(unix)]
const GROUP_OTHERS_WRITE: u32 = 0o022;

/// The owner every user trusts.
#[cfg(unix)]
const ROOT_UID: u32 = 0;

/// Why the file read first could not be given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpandError {
    /// The file could not be read as UTF-8 text.
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The system's reason.
        reason: String,
    },
    /// The file is larger than [`MAX_INCLUDE_TOTAL_BYTES`].
    TooLarge {
        /// The file.
        path: PathBuf,
        /// What it may have.
        limit: u64,
    },
}

/// The file at `path` and every file it includes, read and parsed; `home` replaces `~`.
///
/// Reads the file system, as many times as the file names others: run it off the UI thread.
///
/// # Errors
///
/// [`ExpandError`] when the file at `path` cannot be read or is too large; an included file
/// that cannot be read is left out, and a diagnostic says so when it is refused.
pub fn parse_file(path: &Path, home: Option<&Path>) -> Result<Parsed, ExpandError> {
    Ok(parse_lines(expand_file(path, home)?, home))
}

/// The lines of the file at `path`, and of the files it includes in their place.
///
/// # Errors
///
/// As [`parse_file`].
pub fn expand_file(path: &Path, home: Option<&Path>) -> Result<Vec<Item>, ExpandError> {
    let unreadable = |error: &std::io::Error| ExpandError::Unreadable {
        path: path.to_path_buf(),
        reason: error.to_string(),
    };
    let root = std::path::absolute(path).map_err(|error| unreadable(&error))?;
    let file = fs::File::open(&root).map_err(|error| unreadable(&error))?;
    let meta = file.metadata().map_err(|error| unreadable(&error))?;
    let too_large = || ExpandError::TooLarge {
        path: path.to_path_buf(),
        limit: MAX_INCLUDE_TOTAL_BYTES,
    };
    if meta.len() > MAX_INCLUDE_TOTAL_BYTES {
        return Err(too_large());
    }
    let mut text = String::new();
    file.take(MAX_INCLUDE_TOTAL_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| unreadable(&error))?;
    let size = text.len() as u64;
    if size > MAX_INCLUDE_TOTAL_BYTES {
        return Err(too_large());
    }
    let mut expander = Expander {
        root_dir: normalize(root.parent().unwrap_or(&root)),
        home: home
            .and_then(|home| std::path::absolute(home).ok())
            .map(|home| normalize(&home)),
        trusted_uid: owner(&meta),
        active: HashSet::from([key(&root)]),
        files: 0,
        bytes: size,
        items: Vec::new(),
    };
    expander.read_text(&text, None, 0);
    Ok(expander.items)
}

/// Where an `Include` is, to say what became of it.
struct Site {
    file: Option<Arc<str>>,
    line: usize,
}

/// What a pattern gives.
enum Resolved {
    /// The pattern, or a file it names, is not allowed.
    Refused,
    /// A glob that matches no file.
    NoMatch,
    /// A file that is not there: OpenSSH ignores it.
    Missing,
    /// The files, and how many links were left out.
    Files(Vec<PathBuf>, usize),
}

/// What reading an included file gave.
enum Included {
    Text(String),
    Refused,
    /// Unreadable or not a file: OpenSSH ignores it.
    Silent,
}

struct Expander {
    root_dir: PathBuf,
    home: Option<PathBuf>,
    trusted_uid: Option<u32>,
    /// The files being read, to stop a cycle.
    active: HashSet<String>,
    files: usize,
    bytes: u64,
    items: Vec<Item>,
}

impl Expander {
    /// The lines of `text`, an `Include` before the first block followed.
    fn read_text(&mut self, text: &str, file: Option<&Arc<str>>, depth: usize) {
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        let mut in_block = false;
        for (index, raw) in text.split('\n').enumerate() {
            let line = index + 1;
            let directive = split_directive(strip_comment(raw).trim());
            let keyword = directive
                .as_ref()
                .map(|(directive, ..)| directive.to_ascii_lowercase());
            match (keyword.as_deref(), directive) {
                (Some("include"), Some((_, value, _))) if !in_block => {
                    let site = Site {
                        file: file.cloned(),
                        line,
                    };
                    self.follow(&value, &site, depth);
                    continue;
                }
                (Some("host" | "match"), _) => in_block = true,
                _ => {}
            }
            self.items.push(Item::Line {
                file: file.cloned(),
                line,
                text: raw.to_owned(),
            });
        }
    }

    fn follow(&mut self, value: &str, site: &Site, depth: usize) {
        if depth >= MAX_INCLUDE_DEPTH {
            self.say(Level::Warning, Code::IncludeRefused, site, value);
            return;
        }
        for pattern in split_tokens(value) {
            if self.files >= MAX_INCLUDED_FILES {
                self.say(Level::Warning, Code::IncludeRefused, site, &pattern);
                return;
            }
            match self.resolve(&pattern) {
                Resolved::Refused => self.say(Level::Warning, Code::IncludeRefused, site, &pattern),
                Resolved::NoMatch => self.say(Level::Info, Code::IncludeNoMatch, site, &pattern),
                Resolved::Missing => {}
                Resolved::Files(paths, links) => {
                    if links > 0 {
                        self.say(Level::Warning, Code::IncludeRefused, site, &pattern);
                    }
                    for path in paths {
                        if self.files >= MAX_INCLUDED_FILES {
                            self.say(Level::Warning, Code::IncludeRefused, site, &pattern);
                            return;
                        }
                        self.include(&path, depth + 1, site);
                    }
                }
            }
        }
    }

    /// One included file: its lines in place, then the end of its scope.
    fn include(&mut self, path: &Path, depth: usize, site: &Site) {
        let key = key(path);
        // A file that includes itself, however far round: left out without a word, as the C#.
        if !self.active.insert(key.clone()) {
            return;
        }
        match self.read_included(path) {
            Included::Text(text) => {
                self.files += 1;
                self.bytes += text.len() as u64;
                let name: Arc<str> = Arc::from(path.to_string_lossy().as_ref());
                self.read_text(&text, Some(&name), depth);
                self.items.push(Item::ScopeEnd);
            }
            Included::Refused => self.say(
                Level::Warning,
                Code::IncludeRefused,
                site,
                &path.to_string_lossy(),
            ),
            Included::Silent => {}
        }
        self.active.remove(&key);
    }

    fn read_included(&self, path: &Path) -> Included {
        let Ok(link) = fs::symlink_metadata(path) else {
            return Included::Silent;
        };
        if is_link(&link) {
            return Included::Refused;
        }
        if !link.is_file() {
            return Included::Silent;
        }
        let Ok(file) = fs::File::open(path) else {
            return Included::Silent;
        };
        let Ok(meta) = file.metadata() else {
            return Included::Silent;
        };
        if !secure(&meta, self.trusted_uid) {
            return Included::Refused;
        }
        let room = MAX_INCLUDE_TOTAL_BYTES.saturating_sub(self.bytes);
        if meta.len() > room {
            return Included::Refused;
        }
        let mut bytes = Vec::new();
        if file.take(room + 1).read_to_end(&mut bytes).is_err() {
            return Included::Silent;
        }
        if bytes.len() as u64 > room {
            return Included::Refused;
        }
        Included::Text(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn say(&mut self, level: Level, code: Code, site: &Site, context: &str) {
        self.items.push(Item::Diagnostic(Diagnostic {
            level,
            file: site.file.as_deref().map(str::to_owned),
            line: site.line,
            code,
            context: Some(context.to_owned()),
        }));
    }

    /// The files `pattern` names, or why none.
    fn resolve(&self, pattern: &str) -> Resolved {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            return Resolved::Missing;
        }
        // Before any call to the file system: a network path would be asked for, and answer
        // with the user's credentials.
        let unified = pattern.replace('\\', "/");
        if unified.starts_with(NETWORK_PREFIX) {
            return Resolved::Refused;
        }
        let (path, allowed) = if let Some(rest) = unified.strip_prefix(HOME_PREFIX) {
            let Some(home) = &self.home else {
                return Resolved::Refused;
            };
            (home.join(rest), home.clone())
        } else {
            let given = Path::new(pattern);
            if given.has_root() || given.is_absolute() {
                // A root without a drive, on Windows, is not a place.
                if !given.is_absolute() {
                    return Resolved::Refused;
                }
                let given = normalize(given);
                let allowed = if under(&given, &self.root_dir) {
                    self.root_dir.clone()
                } else if let Some(home) = self.home.as_ref().filter(|home| under(&given, home)) {
                    home.clone()
                } else {
                    return Resolved::Refused;
                };
                (given, allowed)
            } else if given
                .components()
                .any(|component| matches!(component, Component::Prefix(_)))
            {
                return Resolved::Refused;
            } else {
                (self.root_dir.join(given), self.root_dir.clone())
            }
        };
        let path = normalize(&path);
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Resolved::Refused;
        };
        let name = name.to_string_lossy();
        if dir.to_string_lossy().contains(GLOB_CHARS) || !under(dir, &allowed) {
            return Resolved::Refused;
        }
        let is_glob = name.contains(GLOB_CHARS);
        match ancestors(dir, &allowed) {
            Ancestors::Link => return Resolved::Refused,
            Ancestors::Missing if is_glob => return Resolved::NoMatch,
            Ancestors::Missing => return Resolved::Missing,
            Ancestors::Plain => {}
        }
        if !is_glob {
            let file = dir.join(&*name);
            return match fs::symlink_metadata(&file) {
                Ok(meta) if is_link(&meta) => Resolved::Refused,
                Ok(meta) if meta.is_file() => Resolved::Files(vec![file], 0),
                _ => Resolved::Missing,
            };
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return Resolved::NoMatch;
        };
        let pattern: Vec<char> = fold(&name);
        let mut found = Vec::new();
        let mut links = 0;
        for entry in entries.flatten() {
            let entry_name = entry.file_name().to_string_lossy().into_owned();
            if !glob_match(&pattern, &fold(&entry_name)) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if is_link(&meta) {
                links += 1;
            } else if meta.is_file() {
                found.push((entry_name, entry.path()));
            }
        }
        // As the shell sorts a glob.
        found.sort();
        if found.is_empty() && links == 0 {
            return Resolved::NoMatch;
        }
        Resolved::Files(found.into_iter().map(|(_, path)| path).collect(), links)
    }
}

/// What lies between a folder and the folder it is allowed in.
enum Ancestors {
    Plain,
    Missing,
    Link,
}

/// Whether a folder from `dir` up to `allowed`, `allowed` left out, is missing or a link: a
/// link there could lead anywhere.
fn ancestors(dir: &Path, allowed: &Path) -> Ancestors {
    let mut current = dir;
    while !same_path(current, allowed) {
        match fs::symlink_metadata(current) {
            Err(_) => return Ancestors::Missing,
            Ok(meta) if is_link(&meta) => return Ancestors::Link,
            Ok(_) => {}
        }
        match current.parent() {
            Some(parent) => current = parent,
            None => break,
        }
    }
    Ancestors::Plain
}

/// `path` without `.` and `..`, by its text: nothing is asked of the file system.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => out.push(Component::ParentDir),
            },
            other => out.push(other),
        }
    }
    out
}

/// Whether two names are the same, case ignored where the file system ignores it.
fn same_name(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    if cfg!(windows) {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    } else {
        a == b
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    let (mut a, mut b) = (a.components(), b.components());
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) if same_name(a.as_os_str(), b.as_os_str()) => {}
            _ => return false,
        }
    }
}

/// Whether `path` is `base` or in it.
fn under(path: &Path, base: &Path) -> bool {
    let mut path = path.components();
    base.components().all(|part| {
        path.next()
            .is_some_and(|c| same_name(c.as_os_str(), part.as_os_str()))
    })
}

/// What names a file for the cycle check: where it really is, case ignored on Windows.
fn key(path: &Path) -> String {
    let real = fs::canonicalize(path).unwrap_or_else(|_| normalize(path));
    let text = real.to_string_lossy().into_owned();
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text
    }
}

/// Whether `meta` is of a link: a symbolic link, or on Windows a junction or any other
/// reparse point.
#[cfg(windows)]
fn is_link(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    meta.file_attributes() & REPARSE_POINT_ATTRIBUTE != 0
}

#[cfg(not(windows))]
fn is_link(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(unix)]
fn owner(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    Some(meta.uid())
}

#[cfg(not(unix))]
fn owner(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// Whether a file is one OpenSSH reads: its owner is root or the user, and neither group
/// nor others can write it.
#[cfg(unix)]
fn secure(meta: &fs::Metadata, trusted: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let owned = meta.uid() == ROOT_UID || trusted.is_none_or(|uid| meta.uid() == uid);
    owned && meta.mode() & GROUP_OTHERS_WRITE == 0
}

#[cfg(not(unix))]
fn secure(_meta: &fs::Metadata, _trusted: Option<u32>) -> bool {
    true
}

/// The characters of `text`, lowercase where the file system ignores the case.
fn fold(text: &str) -> Vec<char> {
    text.chars()
        .map(|c| {
            if cfg!(windows) {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect()
}

/// Whether `name` matches `pattern`: `*`, `?` and `[...]`, as the shell reads them; a name
/// that starts with a dot is matched by a dot only.
fn glob_match(pattern: &[char], name: &[char]) -> bool {
    if name.first() == Some(&'.') && pattern.first() != Some(&'.') {
        return false;
    }
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    loop {
        if p == pattern.len() && n == name.len() {
            return true;
        }
        if p < pattern.len() {
            match pattern[p] {
                '*' => {
                    star = Some((p, n));
                    p += 1;
                    continue;
                }
                '?' if n < name.len() => {
                    p += 1;
                    n += 1;
                    continue;
                }
                '[' if n < name.len() => match class(&pattern[p..], name[n]) {
                    Some((true, used)) => {
                        p += used;
                        n += 1;
                        continue;
                    }
                    Some((false, _)) => {}
                    None if name[n] == '[' => {
                        p += 1;
                        n += 1;
                        continue;
                    }
                    None => {}
                },
                c if c != '?' && c != '[' && n < name.len() && c == name[n] => {
                    p += 1;
                    n += 1;
                    continue;
                }
                _ => {}
            }
        }
        match star {
            Some((star_p, star_n)) if star_n < name.len() => {
                star = Some((star_p, star_n + 1));
                p = star_p + 1;
                n = star_n + 1;
            }
            _ => return false,
        }
    }
}

/// Whether `c` is in the class at the start of `pattern` (`[abc]`, `[a-z]`, `[!a]`), and how
/// many characters the class takes; `None` when it is not closed.
fn class(pattern: &[char], c: char) -> Option<(bool, usize)> {
    let mut i = 1;
    let negated = matches!(pattern.get(i), Some('!' | '^'));
    if negated {
        i += 1;
    }
    let first = i;
    let mut matched = false;
    loop {
        let item = *pattern.get(i)?;
        // A `]` first is itself.
        if item == ']' && i > first {
            return Some((matched != negated, i + 1));
        }
        if pattern.get(i + 1) == Some(&'-') && pattern.get(i + 2).is_some_and(|end| *end != ']') {
            let end = pattern[i + 2];
            matched |= item <= c && c <= end;
            i += 3;
        } else {
            matched |= item == c;
            i += 1;
        }
    }
}
