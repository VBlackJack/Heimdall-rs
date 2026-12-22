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
//! refused, as OpenSSH's `secure_permissions` does ("Bad owner or permissions"), the file
//! read first included; the user is taken to be the owner of the home folder, or of the file
//! read first when no home is known, no system call being needed for it. On Windows nothing
//! of the kind is checked (ACLs are not read), as the C#: the user's folders are trusted.
//!
//! One `IncludeRefused` is said per `Include` pattern, however many files it refused, and
//! every file tried, refused or not, counts toward [`MAX_INCLUDED_FILES`], so a pattern over
//! a folder of refused files stops at the cap. An included file is decoded lossily (an
//! invalid byte becomes U+FFFD), the limits counting its raw bytes; the file read first must
//! be UTF-8.

use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use super::limits;
use super::sections::shown;
use super::{
    Argument, BYTE_ORDER_MARK, Code, Diagnostic, Item, Level, Parsed, has_plain_keyword,
    parse_lines, split_arguments, split_directive, split_keyword, strip_comment,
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

/// The names Windows reserves for devices, whatever their extension or case; a name ending in
/// `COM` or `LPT` followed by a digit from 1 to 9 is one too.
const DEVICE_NAMES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

/// The names Windows reserves for devices that take a number.
const NUMBERED_DEVICE_PREFIXES: [&str; 2] = ["COM", "LPT"];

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
    /// The path is not a regular file.
    NotAFile {
        /// The path.
        path: PathBuf,
    },
    /// On Unix, the file belongs to another user or group or others can write it: OpenSSH
    /// refuses it ("Bad owner or permissions").
    Insecure {
        /// The file.
        path: PathBuf,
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
    // Before opening: opening a pipe would wait for a writer.
    let before = fs::metadata(&root).map_err(|error| unreadable(&error))?;
    if !before.is_file() {
        return Err(ExpandError::NotAFile {
            path: path.to_path_buf(),
        });
    }
    let file = fs::File::open(&root).map_err(|error| unreadable(&error))?;
    let meta = file.metadata().map_err(|error| unreadable(&error))?;
    let home = home
        .and_then(|home| std::path::absolute(home).ok())
        .map(|home| normalize(&home));
    // The user is who owns the home folder; failing that, who owns the file.
    let trusted_uid = home
        .as_ref()
        .and_then(|home| fs::metadata(home).ok())
        .map_or_else(|| owner(&meta), |home| owner(&home));
    if !secure(&meta, trusted_uid) {
        return Err(ExpandError::Insecure {
            path: path.to_path_buf(),
        });
    }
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
        home,
        trusted_uid,
        active: HashSet::from([key(&root)]),
        tried: 0,
        bytes: size,
        lines: 0,
        over: false,
        full: false,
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
    /// Its text, and the bytes it had before decoding.
    Text(String, u64),
    Refused,
    /// Unreadable or not a file: OpenSSH ignores it.
    Silent,
}

/// What became of a file an `Include` named.
#[derive(PartialEq, Eq)]
enum Outcome {
    Read,
    Refused,
    Silent,
}

struct Expander {
    root_dir: PathBuf,
    home: Option<PathBuf>,
    trusted_uid: u32,
    /// The files being read, to stop a cycle.
    active: HashSet<String>,
    /// The files tried: read or refused, so a folder of refused files has an end.
    tried: usize,
    bytes: u64,
    /// The lines kept.
    lines: usize,
    /// A limit of lines is passed: nothing more is read.
    over: bool,
    /// The refusal of what comes past the most files is said.
    full: bool,
    items: Vec<Item>,
}

impl Expander {
    /// The lines of `text`, an `Include` before the first block followed.
    fn read_text(&mut self, text: &str, file: Option<&Arc<str>>, depth: usize) {
        let text = text.strip_prefix(BYTE_ORDER_MARK).unwrap_or(text);
        // Only `\n` ends a line, as for OpenSSH.
        let text = text.replace("\r\n", "\n");
        let mut in_block = false;
        for (index, raw) in text.split('\n').enumerate() {
            if self.over {
                break;
            }
            let line = index + 1;
            let meant = strip_comment(raw).trim();
            // A line that is not understood may open a block.
            in_block |= !has_plain_keyword(meant);
            let directive = split_directive(meant);
            let keyword = directive
                .as_ref()
                .map(|(directive, ..)| directive.to_ascii_lowercase());
            match (keyword.as_deref(), directive) {
                (Some("include"), Some(_)) if !in_block => {
                    let site = Site {
                        file: file.cloned(),
                        line,
                    };
                    let arguments = split_keyword(raw.trim()).map_or("", |(_, rest)| rest);
                    self.follow(arguments, &site, depth);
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
            // The line that passes a limit is the last one kept: the file is refused for it.
            self.lines += 1;
            self.over |= self.lines > limits::MAX_LINES || raw.len() > limits::MAX_LINE_BYTES;
        }
    }

    /// The files the arguments of one `Include` line name.
    fn follow(&mut self, arguments: &str, site: &Site, depth: usize) {
        let Some(arguments) = split_arguments(arguments) else {
            if !self.spent(site, "Include") {
                self.tried += 1;
                self.say(Level::Warning, Code::QuoteNotClosed, site, "Include");
            }
            return;
        };
        if depth >= MAX_INCLUDE_DEPTH {
            let named: Vec<&str> = arguments.iter().map(|one| one.text.as_str()).collect();
            let named = named.join(" ");
            if !self.spent(site, &named) {
                self.tried += 1;
                self.say(Level::Warning, Code::IncludeRefused, site, &named);
            }
            return;
        }
        for argument in arguments {
            if self.spent(site, &argument.text) {
                return;
            }
            // One that names no file is tried all the same: looking is not free.
            let before = self.tried;
            self.follow_one(&argument, site, depth);
            self.tried = self.tried.max(before + 1);
        }
    }

    /// Whether as many patterns and files as allowed have been tried; said the first time.
    fn spent(&mut self, site: &Site, pattern: &str) -> bool {
        if self.tried < MAX_INCLUDED_FILES {
            return false;
        }
        if !self.full {
            self.full = true;
            self.say(Level::Warning, Code::IncludeRefused, site, pattern);
        }
        true
    }

    /// The files one pattern of an `Include` line names.
    fn follow_one(&mut self, argument: &Argument<'_>, site: &Site, depth: usize) {
        let Argument {
            text: pattern,
            written,
        } = argument;
        // A network path is one as written too: reading its backslashes as escapes must
        // not turn it into an ordinary name.
        if written
            .trim_start_matches(['"', '\''])
            .replace('\\', "/")
            .starts_with(NETWORK_PREFIX)
        {
            self.say(Level::Warning, Code::IncludeRefused, site, written);
            return;
        }
        // OpenSSH expands tokens and variables here: not done, so not read as a name.
        if pattern.contains('%') || pattern.contains("${") {
            self.say(Level::Warning, Code::IncludeRefused, site, pattern);
            return;
        }
        // Said once for the pattern, whatever number of files it refused.
        let mut refused = false;
        match self.resolve(pattern) {
            Resolved::Refused => refused = true,
            Resolved::NoMatch => self.say(Level::Info, Code::IncludeNoMatch, site, pattern),
            Resolved::Missing => {}
            Resolved::Files(paths, links) => {
                refused = links > 0;
                for path in paths {
                    if self.tried >= MAX_INCLUDED_FILES {
                        refused = true;
                        break;
                    }
                    refused |= self.include(&path, depth + 1) == Outcome::Refused;
                }
            }
        }
        if refused {
            self.say(Level::Warning, Code::IncludeRefused, site, pattern);
        }
    }

    /// One included file: its lines in place, then the end of its scope.
    fn include(&mut self, path: &Path, depth: usize) -> Outcome {
        let key = key(path);
        // A file that includes itself, however far round: left out without a word, as the C#.
        if !self.active.insert(key.clone()) {
            return Outcome::Silent;
        }
        self.tried += 1;
        let outcome = match self.read_included(path) {
            Included::Text(text, raw_bytes) => {
                self.bytes += raw_bytes;
                let name: Arc<str> = Arc::from(path.to_string_lossy().as_ref());
                self.read_text(&text, Some(&name), depth);
                self.items.push(Item::ScopeEnd);
                Outcome::Read
            }
            Included::Refused => Outcome::Refused,
            Included::Silent => Outcome::Silent,
        };
        self.active.remove(&key);
        outcome
    }

    fn read_included(&self, path: &Path) -> Included {
        let link = match fs::symlink_metadata(path) {
            Ok(link) => link,
            Err(error) => return unopened(&error),
        };
        if is_link(&link) {
            return Included::Refused;
        }
        if !link.is_file() {
            return Included::Refused;
        }
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(error) => return unopened(&error),
        };
        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(error) => return unopened(&error),
        };
        // What was opened is what was looked at: not a pipe, not a file put in its place.
        if !meta.is_file() || !same_file(&link, &meta) {
            return Included::Refused;
        }
        if !secure(&meta, self.trusted_uid) {
            return Included::Refused;
        }
        let room = MAX_INCLUDE_TOTAL_BYTES.saturating_sub(self.bytes);
        if meta.len() > room {
            return Included::Refused;
        }
        let mut bytes = Vec::new();
        if let Err(error) = file.take(room + 1).read_to_end(&mut bytes) {
            return unopened(&error);
        }
        if bytes.len() as u64 > room {
            return Included::Refused;
        }
        Included::Text(
            String::from_utf8_lossy(&bytes).into_owned(),
            bytes.len() as u64,
        )
    }

    fn say(&mut self, level: Level, code: Code, site: &Site, context: &str) {
        self.items.push(Item::Diagnostic(Diagnostic {
            level,
            file: site.file.as_deref().map(str::to_owned),
            line: site.line,
            code,
            context: Some(shown(context)),
        }));
    }

    /// Where `pattern` leads, `unified` being it with `/` alone, and the folder it has to stay
    /// in; `None` when it is refused.
    fn placed(&self, pattern: &str, unified: &str) -> Option<(PathBuf, PathBuf)> {
        // A backslash is a separator on Windows only.
        let home_rest = if cfg!(windows) {
            unified.strip_prefix(HOME_PREFIX)
        } else {
            pattern.strip_prefix(HOME_PREFIX)
        };
        // Another user's home, which OpenSSH would read: not looked for.
        if home_rest.is_none() && pattern.starts_with('~') {
            return None;
        }
        let placed = if let Some(rest) = home_rest {
            let home = self.home.as_ref()?;
            (home.join(rest), home.clone())
        } else {
            let given = Path::new(pattern);
            if given.has_root() || given.is_absolute() {
                // A root without a drive, on Windows, is not a place.
                if !given.is_absolute() {
                    return None;
                }
                let given = normalize(given);
                let allowed = if under(&given, &self.root_dir) {
                    self.root_dir.clone()
                } else {
                    self.home
                        .as_ref()
                        .filter(|home| under(&given, home))?
                        .clone()
                };
                (given, allowed)
            } else if given
                .components()
                .any(|component| matches!(component, Component::Prefix(_)))
            {
                return None;
            } else {
                (self.root_dir.join(given), self.root_dir.clone())
            }
        };
        Some(placed)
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
        // A device name opened as a file would reach the device, not a file.
        if cfg!(windows) && unified.split('/').any(is_device_name) {
            return Resolved::Refused;
        }
        let Some((path, allowed)) = self.placed(pattern, &unified) else {
            return Resolved::Refused;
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
                Err(error) if error.kind() == ErrorKind::NotFound => Resolved::Missing,
                _ => Resolved::Refused,
            };
        }
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Resolved::NoMatch,
            Err(_) => return Resolved::Refused,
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
                links += 1;
                continue;
            };
            if is_link(&meta) {
                links += 1;
            } else if meta.is_file() {
                found.push((entry_name, entry.path()));
            }
        }
        // As the shell sorts a glob on Unix; case ignored on Windows, as the C#.
        if cfg!(windows) {
            found.sort_by_cached_key(|(name, _)| (name.to_lowercase(), name.clone()));
        } else {
            found.sort();
        }
        if found.is_empty() && links == 0 {
            return Resolved::NoMatch;
        }
        Resolved::Files(found.into_iter().map(|(_, path)| path).collect(), links)
    }
}

/// A file that could not be looked at or read: silent only when it is not there.
fn unopened(error: &std::io::Error) -> Included {
    if error.kind() == ErrorKind::NotFound {
        Included::Silent
    } else {
        Included::Refused
    }
}

/// Whether a path component names a Windows device, whatever its case, extension or trailing
/// dots and spaces.
fn is_device_name(component: &str) -> bool {
    let trimmed = component.trim_end_matches(['.', ' ']);
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    DEVICE_NAMES.contains(&stem.as_str())
        || NUMBERED_DEVICE_PREFIXES.iter().any(|prefix| {
            stem.strip_prefix(prefix)
                .is_some_and(|digit| matches!(digit.as_bytes(), [b'1'..=b'9']))
        })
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
            Err(error) if error.kind() == ErrorKind::NotFound => return Ancestors::Missing,
            // One that cannot be looked at is refused as a link is.
            Err(_) => return Ancestors::Link,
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
fn owner(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    meta.uid()
}

/// No owner is checked off Unix.
#[cfg(not(unix))]
fn owner(_meta: &fs::Metadata) -> u32 {
    0
}

/// Whether the file opened is the one looked at before: the same device and inode.
#[cfg(unix)]
fn same_file(link: &fs::Metadata, opened: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    link.dev() == opened.dev() && link.ino() == opened.ino()
}

/// Nothing to compare off Unix.
#[cfg(not(unix))]
fn same_file(_link: &fs::Metadata, _opened: &fs::Metadata) -> bool {
    true
}

/// Whether a file is one OpenSSH reads: its owner is root or the user, and neither group
/// nor others can write it.
#[cfg(unix)]
fn secure(meta: &fs::Metadata, trusted: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let owned = meta.uid() == ROOT_UID || meta.uid() == trusted;
    owned && meta.mode() & GROUP_OTHERS_WRITE == 0
}

#[cfg(not(unix))]
fn secure(_meta: &fs::Metadata, _trusted: u32) -> bool {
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
                    None if name[n] == '[' => {
                        p += 1;
                        n += 1;
                        continue;
                    }
                    _ => {}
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

#[cfg(test)]
mod tests {
    use super::is_device_name;

    #[cfg(unix)]
    #[test]
    fn a_file_is_secure_when_root_or_the_user_owns_it_and_others_cannot_write() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("f");
        std::fs::write(&path, "x").expect("file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let meta = std::fs::metadata(&path).expect("meta");
        let uid = meta.uid();
        assert!(super::secure(&meta, uid));
        // Owned by someone who is neither root nor the user: only root can be that owner of
        // a file it made, so the check is made as an ordinary user, and root's own run is
        // covered by the ignored `chown` test.
        if uid != super::ROOT_UID {
            assert!(!super::secure(&meta, uid + 1));
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).expect("mode");
        let loose = std::fs::metadata(&path).expect("meta");
        assert!(!super::secure(&loose, uid));
    }

    #[test]
    fn windows_device_names_are_known_whatever_their_case_extension_or_tail() {
        for name in [
            "CON",
            "con",
            "Prn",
            "AUX.conf",
            "nul",
            "COM1",
            "com9.txt",
            "LPT5",
            "CONIN$",
            "conout$",
            "con.",
            "CON ",
            "NUL . .",
            "aux.tar.gz",
        ] {
            assert!(is_device_name(name), "{name}");
        }
        for name in [
            "config", "COM0", "COM10", "LPT", "COM", "console", "xcon", "aux1", "a.con", "",
        ] {
            assert!(!is_device_name(name), "{name}");
        }
    }
}
