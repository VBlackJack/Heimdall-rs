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

//! Terminal macros, as the C# ones: what was typed into a session, with the pause before
//! each input, kept to be typed again into any session. An input can wait first for text
//! the session shows, as the C# "expect", for a while, then stop or go on.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::store::{StoreError, write_atomic};

/// Name of the macros' file, beside the profiles.
pub const MACROS_FILE_NAME: &str = "macros.toml";

/// Version of the macros' file this build writes and reads.
const MACROS_FILE_VERSION: u32 = 1;

/// Name of the first copy of a macros' file set aside, without its extension; the next ones
/// are numbered from 2.
const COPY_STEM: &str = "macros.unreadable";

/// Copies of a macros' file kept beside it at most.
const COPIES_MAX: u32 = 99;

/// Milliseconds an expectation waits by default, as the C# `DefaultExpectTimeoutMs`.
pub const EXPECT_TIMEOUT_DEFAULT: u32 = 30_000;

/// Shortest wait of an expectation, in milliseconds, as the C#.
pub const EXPECT_TIMEOUT_MIN: u32 = 100;

/// Longest wait of an expectation, in milliseconds, as the C#.
pub const EXPECT_TIMEOUT_MAX: u32 = 600_000;

/// What a macro does when the text it waits for does not come in time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnTimeout {
    /// Stop there, as the C# default.
    #[default]
    Abort,
    /// Type the input anyway, and go on.
    Continue,
}

/// Text a macro waits for before an input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expect {
    /// The text, or a regular expression.
    pub pattern: String,
    /// `pattern` is a regular expression.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub regex: bool,
    /// How long it is waited for, in milliseconds; held within [`EXPECT_TIMEOUT_MIN`] and
    /// [`EXPECT_TIMEOUT_MAX`] when waited.
    #[serde(default = "default_timeout")]
    pub timeout_ms: u32,
    /// What then.
    #[serde(default)]
    pub on_timeout: OnTimeout,
}

fn default_timeout() -> u32 {
    EXPECT_TIMEOUT_DEFAULT
}

impl Expect {
    /// How long it is waited for, within the C# range.
    #[must_use]
    pub fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(u64::from(
            self.timeout_ms
                .clamp(EXPECT_TIMEOUT_MIN, EXPECT_TIMEOUT_MAX),
        ))
    }
}

/// One input of a macro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroEntry {
    /// What is typed, as the keys sent it: a new line is a carriage return.
    pub input: String,
    /// The pause before it, in milliseconds, as it was recorded.
    #[serde(default)]
    pub delay_ms: u32,
    /// Text waited for before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<Expect>,
}

/// A macro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalMacro {
    /// Its name.
    pub name: String,
    /// Its inputs, in order.
    #[serde(default)]
    pub entries: Vec<MacroEntry>,
}

/// The macros kept, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Macros {
    macros: Vec<TerminalMacro>,
    /// Why the file these were last read from or changed beside is not in use.
    unusable: Option<Unusable>,
}

/// Why a macros' file is not in use. It never holds anything of the file: an input can be a
/// password typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unusable {
    /// It is not the TOML of this format.
    Damaged {
        /// The line at fault, from 1, when known.
        line: Option<usize>,
    },
    /// A newer version wrote it.
    Newer {
        /// The format version it says.
        version: u32,
    },
    /// Its bytes cannot be read.
    Unreadable(io::ErrorKind),
}

/// Where a change of the macros is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// In the macros' file.
    InFile,
    /// In the macros' file, what it held before first copied to this one.
    InFileAfterCopy(PathBuf),
    /// Nowhere: it lasts as long as the run.
    ForTheRun,
}

#[derive(Serialize, Deserialize, Default)]
struct MacrosFile {
    version: u32,
    #[serde(default, rename = "macro")]
    macros: Vec<TerminalMacro>,
}

/// The version of the file, read alone.
#[derive(Deserialize)]
struct FileVersion {
    #[serde(default)]
    version: u32,
}

/// Why the bytes of a macros' file give no macros.
enum Refused {
    NotText,
    Parse {
        line: Option<usize>,
        source: toml::de::Error,
    },
    Newer(u32),
}

impl Refused {
    fn unusable(&self) -> Unusable {
        match self {
            Self::NotText => Unusable::Damaged { line: None },
            Self::Parse { line, .. } => Unusable::Damaged { line: *line },
            Self::Newer(version) => Unusable::Newer { version: *version },
        }
    }
}

/// The macros `bytes` list, as they are listed: two of one name both.
fn parse(bytes: &[u8]) -> Result<Vec<TerminalMacro>, Refused> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refused::NotText)?;
    let refused = |source: toml::de::Error| Refused::Parse {
        line: source.span().map(|span| {
            let before = &text.as_bytes()[..span.start.min(text.len())];
            before.split(|byte| *byte == b'\n').count()
        }),
        source,
    };
    // The version first: a newer file need not have a shape this build reads.
    let version = toml::from_str::<FileVersion>(text)
        .map_err(refused)?
        .version;
    if version > MACROS_FILE_VERSION {
        return Err(Refused::Newer(version));
    }
    let file: MacrosFile = toml::from_str(text).map_err(refused)?;
    Ok(file.macros)
}

/// Copies `bytes` beside `path` under a name of [`COPY_STEM`], replacing no file; a copy
/// that already holds them is used again. The copy is private to its owner, as a macro can
/// hold a password.
fn copy_aside(path: &Path, bytes: &[u8]) -> Result<PathBuf, StoreError> {
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    let mut copy = path.to_owned();
    for number in 1..=COPIES_MAX {
        copy = path.with_file_name(if number == 1 {
            format!("{COPY_STEM}.toml")
        } else {
            format!("{COPY_STEM}-{number}.toml")
        });
        let failed = |source| StoreError::Io {
            path: copy.clone(),
            source,
        };
        match fs::read(&copy) {
            Ok(there) if there == bytes => return Ok(copy),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            // Something else is there, or what cannot be read: left alone.
            _ => continue,
        }
        let mut file = NamedTempFile::new_in(folder).map_err(failed)?;
        file.write_all(bytes).map_err(failed)?;
        file.as_file().sync_all().map_err(failed)?;
        match file.persist_noclobber(&copy) {
            Ok(_) => {
                log::warn!("{}: copied to {}", path.display(), copy.display());
                return Ok(copy);
            }
            Err(refused) if refused.error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(refused) => return Err(failed(refused.error)),
        }
    }
    Err(StoreError::Io {
        path: copy,
        source: io::ErrorKind::AlreadyExists.into(),
    })
}

impl Macros {
    /// The macros a file lists; of two of one name, the last is kept.
    fn from_listed(listed: Vec<TerminalMacro>) -> Self {
        let mut macros = Self::default();
        for found in listed {
            macros.put(found);
        }
        macros
    }

    /// The macros at `path`; none when there is no file.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the file is there and cannot be read, does not parse, or
    /// was written by a newer version.
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        let failed = |source| StoreError::Io {
            path: path.to_owned(),
            source,
        };
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => return Err(failed(source)),
        };
        match parse(&bytes) {
            Ok(listed) => Ok(Self::from_listed(listed)),
            Err(Refused::NotText) => Err(failed(io::ErrorKind::InvalidData.into())),
            Err(Refused::Parse { source, .. }) => Err(StoreError::Parse {
                path: path.to_owned(),
                source,
            }),
            Err(Refused::Newer(found)) => Err(StoreError::UnsupportedVersion {
                path: path.to_owned(),
                found,
                expected: MACROS_FILE_VERSION,
            }),
        }
    }

    /// The macros at `path` as [`Macros::load`] reads them; a file that cannot be used gives
    /// none, says why in [`Macros::unusable`], and is logged without its content.
    #[must_use]
    pub fn open(path: &Path) -> Self {
        let unusable = match fs::read(path) {
            Ok(bytes) => match parse(&bytes) {
                Ok(listed) => return Self::from_listed(listed),
                Err(refused) => refused.unusable(),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Self::default(),
            Err(error) => Unusable::Unreadable(error.kind()),
        };
        log::warn!("{}: macros not in use: {unusable:?}", path.display());
        Self {
            macros: Vec::new(),
            unusable: Some(unusable),
        }
    }

    /// Why the macros' file is not in use, when it is not.
    #[must_use]
    pub fn unusable(&self) -> Option<Unusable> {
        self.unusable
    }

    /// Applies `change` to what the file at `path` holds now, not to what was read before,
    /// and writes it: a file repaired or changed meanwhile keeps its macros. A damaged file
    /// is first copied beside itself; so is a file when the change drops one of its macros
    /// that was not among these. A file of a newer version is left as it is.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the file cannot be read, copied or written; the file and
    /// these macros are then as they were.
    pub fn change(
        &mut self,
        path: &Path,
        change: impl FnOnce(&mut Self),
    ) -> Result<Kept, StoreError> {
        let bytes = match fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(source) => {
                return Err(StoreError::Io {
                    path: path.to_owned(),
                    source,
                });
            }
        };
        let mut copy = None;
        let (mut base, listed) = match bytes.as_deref().map(|bytes| (bytes, parse(bytes))) {
            None => (self.clone(), Vec::new()),
            Some((_, Ok(listed))) => {
                let mut held = Self::from_listed(listed.clone());
                // What is in memory was promised to last for the run, and wins over the
                // file's of the same name.
                if matches!(self.unusable, Some(Unusable::Newer { .. })) {
                    for made in &self.macros {
                        held.put(made.clone());
                    }
                }
                (held, listed)
            }
            Some((_, Err(Refused::Newer(version)))) => {
                change(self);
                self.unusable = Some(Unusable::Newer { version });
                return Ok(Kept::ForTheRun);
            }
            Some((bytes, Err(_))) => {
                copy = Some(copy_aside(path, bytes)?);
                (self.clone(), Vec::new())
            }
        };
        change(&mut base);
        // A macro of the file that was not among these, and would be in no file any more.
        let dropped = listed.iter().any(|found| {
            self.get(&found.name) != Some(found) && base.get(&found.name) != Some(found)
        });
        if let Some(bytes) = bytes.as_deref().filter(|_| dropped) {
            copy = Some(copy_aside(path, bytes)?);
        }
        base.save(path)?;
        base.unusable = None;
        *self = base;
        Ok(copy.map_or(Kept::InFile, Kept::InFileAfterCopy))
    }

    /// Writes the macros to `path`, through a temporary file, over whatever the file holds:
    /// [`Macros::change`] is what looks at it first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when serialisation or any file operation fails.
    pub fn save(&self, path: &Path) -> Result<(), StoreError> {
        let text = toml::to_string_pretty(&MacrosFile {
            version: MACROS_FILE_VERSION,
            macros: self.macros.clone(),
        })?;
        write_atomic(path, &text)
    }

    /// The macros, by name whatever its case.
    #[must_use]
    pub fn all(&self) -> &[TerminalMacro] {
        &self.macros
    }

    /// The macro named `name`, whatever its case.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&TerminalMacro> {
        self.macros
            .iter()
            .find(|found| found.name.eq_ignore_ascii_case(name))
    }

    /// Keeps `kept`, in place of one of the same name whatever its case; the list stays
    /// sorted by name.
    pub fn put(&mut self, kept: TerminalMacro) {
        self.remove(&kept.name);
        self.macros.push(kept);
        self.macros.sort_by_key(|found| found.name.to_lowercase());
    }

    /// Forgets the macro named `name`; whether there was one.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.macros.len();
        self.macros
            .retain(|found| !found.name.eq_ignore_ascii_case(name));
        self.macros.len() != before
    }
}

/// Why an input as written cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    /// It ends with a lone backslash.
    TrailingEscape,
    /// A `\x` is not followed by two hexadecimal digits.
    BadHex,
    /// A backslash is followed by something it does not escape.
    UnknownEscape(char),
}

/// `input` as the macro editor shows it, as the C# `MacroInputEscaper`: a backslash, a new
/// line, a carriage return and a tab written `\\`, `\n`, `\r` and `\t`, any other control
/// character `\xNN`.
#[must_use]
pub fn written_input(input: &str) -> String {
    let mut written = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\\' => written.push_str("\\\\"),
            '\r' => written.push_str("\\r"),
            '\n' => written.push_str("\\n"),
            '\t' => written.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(written, "\\x{:02X}", u32::from(c));
            }
            c => written.push(c),
        }
    }
    written
}

/// The input written as [`written_input`] writes it.
///
/// # Errors
///
/// [`InputError`] when a backslash starts nothing it escapes.
pub fn read_input(written: &str) -> Result<String, InputError> {
    let mut input = String::with_capacity(written.len());
    let mut chars = written.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            input.push(c);
            continue;
        }
        match chars.next() {
            None => return Err(InputError::TrailingEscape),
            Some('\\') => input.push('\\'),
            Some('r') => input.push('\r'),
            Some('n') => input.push('\n'),
            Some('t') => input.push('\t'),
            Some('x') => {
                let digits: String = chars.by_ref().take(2).collect();
                let value = (digits.len() == 2)
                    .then(|| u8::from_str_radix(&digits, 16).ok())
                    .flatten()
                    .ok_or(InputError::BadHex)?;
                input.push(char::from(value));
            }
            Some(other) => return Err(InputError::UnknownEscape(other)),
        }
    }
    Ok(input)
}

/// The macros' file beside `profiles_file`.
#[must_use]
pub fn macros_path(profiles_file: &Path) -> PathBuf {
    profiles_file.with_file_name(MACROS_FILE_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(input: &str, delay_ms: u32) -> MacroEntry {
        MacroEntry {
            input: input.to_owned(),
            delay_ms,
            expect: None,
        }
    }

    #[test]
    fn macros_are_kept_by_name_and_read_back() {
        let dir = tempfile::tempdir().expect("dir");
        let path = macros_path(&dir.path().join("profiles.toml"));
        assert_eq!(Macros::load(&path).expect("none"), Macros::default());
        let mut macros = Macros::default();
        macros.put(TerminalMacro {
            name: "uptime".to_owned(),
            entries: vec![entry("uptime\r", 0)],
        });
        macros.put(TerminalMacro {
            name: "Deploy".to_owned(),
            entries: vec![
                MacroEntry {
                    expect: Some(Expect {
                        pattern: r"\$ $".to_owned(),
                        regex: true,
                        timeout_ms: 5000,
                        on_timeout: OnTimeout::Continue,
                    }),
                    ..entry("cd /srv\r", 300)
                },
                entry("\u{1b}[A\r", 1200),
            ],
        });
        let names: Vec<&str> = macros
            .all()
            .iter()
            .map(|found| found.name.as_str())
            .collect();
        assert_eq!(names, ["Deploy", "uptime"], "by name");
        macros.save(&path).expect("save");
        assert_eq!(Macros::load(&path).expect("load"), macros);

        // The same name, whatever its case, replaces.
        macros.put(TerminalMacro {
            name: "UPTIME".to_owned(),
            entries: Vec::new(),
        });
        assert_eq!(macros.all().len(), 2);
        assert!(
            macros
                .get("uptime")
                .is_some_and(|found| found.entries.is_empty())
        );
        assert!(macros.remove("deploy"));
        assert!(!macros.remove("deploy"));
    }

    #[test]
    fn an_input_is_written_with_its_control_characters_escaped_and_read_back() {
        let input = "cd C:\\tmp\r\u{1b}[A\tx\n";
        let written = written_input(input);
        assert_eq!(written, r"cd C:\\tmp\r\x1B[A\tx\n");
        assert_eq!(read_input(&written), Ok(input.to_owned()));
        assert_eq!(read_input(r"ok\"), Err(InputError::TrailingEscape));
        assert_eq!(read_input(r"\xZ1"), Err(InputError::BadHex));
        assert_eq!(read_input(r"\x1"), Err(InputError::BadHex));
        assert_eq!(read_input(r"\q"), Err(InputError::UnknownEscape('q')));
        assert_eq!(read_input("plain"), Ok("plain".to_owned()));
    }

    #[test]
    fn an_expectation_waits_within_the_csharp_range() {
        let expect = |timeout_ms| Expect {
            pattern: "$".to_owned(),
            regex: false,
            timeout_ms,
            on_timeout: OnTimeout::Abort,
        };
        assert_eq!(expect(1).timeout().as_millis(), 100);
        assert_eq!(expect(2000).timeout().as_millis(), 2000);
        assert_eq!(expect(u32::MAX).timeout().as_millis(), 600_000);
        let read: Expect = toml::from_str("pattern = \"$\"").expect("read");
        assert_eq!(read.timeout_ms, EXPECT_TIMEOUT_DEFAULT);
        assert_eq!(read.on_timeout, OnTimeout::Abort);
    }

    /// A folder with the path of a macros' file in it, holding `bytes`.
    fn file(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("dir");
        let path = macros_path(&dir.path().join("profiles.toml"));
        fs::write(&path, bytes).expect("written");
        (dir, path)
    }

    fn named(name: &str) -> TerminalMacro {
        TerminalMacro {
            name: name.to_owned(),
            entries: vec![entry("id\r", 0)],
        }
    }

    fn add(macros: &mut Macros, path: &Path, name: &str) -> Kept {
        macros
            .change(path, |macros| macros.put(named(name)))
            .expect("kept")
    }

    fn names(macros: &Macros) -> Vec<&str> {
        macros
            .all()
            .iter()
            .map(|found| found.name.as_str())
            .collect()
    }

    const DAMAGED: &str = "version = 1\n\n[[macro]]\nname = \"Deploy\n";

    const NEWER: &str = "version = 99\n\n[[macro]]\nname = \"Deploy\"\n";

    #[test]
    fn a_damaged_file_is_copied_byte_for_byte_then_replaced() {
        for bytes in [DAMAGED.as_bytes(), b"version = 1\n# \xff\xfe\n".as_slice()] {
            let (_dir, path) = file(bytes);
            let mut macros = Macros::open(&path);
            assert!(matches!(macros.unusable(), Some(Unusable::Damaged { .. })));
            let copy = path.with_file_name("macros.unreadable.toml");
            assert_eq!(
                add(&mut macros, &path, "who"),
                Kept::InFileAfterCopy(copy.clone())
            );
            assert_eq!(fs::read(&copy).expect("copy"), bytes);
            assert_eq!(names(&Macros::load(&path).expect("replaced")), ["who"]);
            assert_eq!(macros.unusable(), None);
        }
    }

    #[test]
    fn the_line_at_fault_is_said() {
        let text = "version = 1\n\n[[macro]]\nname = \"a\"\n\n[[macro.entries]]\ninput = \"id\n";
        let (_dir, path) = file(text.as_bytes());
        assert_eq!(
            Macros::open(&path).unusable(),
            Some(Unusable::Damaged { line: Some(7) })
        );
        fs::write(&path, b"\xff").expect("written");
        assert_eq!(
            Macros::open(&path).unusable(),
            Some(Unusable::Damaged { line: None })
        );
    }

    #[test]
    fn a_newer_file_is_left_byte_for_byte_and_the_change_lasts_for_the_run() {
        // The second has a shape this build cannot read: still newer, not damaged.
        for text in [NEWER, "version = 99\nmacro = \"moved\"\n"] {
            let (dir, path) = file(text.as_bytes());
            assert_eq!(
                Macros::open(&path).unusable(),
                Some(Unusable::Newer { version: 99 })
            );
            assert!(matches!(
                Macros::load(&path),
                Err(StoreError::UnsupportedVersion { found: 99, .. })
            ));
            let mut macros = Macros::default();
            assert_eq!(add(&mut macros, &path, "who"), Kept::ForTheRun);
            assert_eq!(fs::read_to_string(&path).expect("there"), text);
            assert_eq!(names(&macros), ["who"]);
            assert_eq!(macros.unusable(), Some(Unusable::Newer { version: 99 }));
            assert_eq!(fs::read_dir(dir.path()).expect("listing").count(), 1);
        }
    }

    #[test]
    fn the_macros_of_the_run_are_added_once_the_file_is_usable() {
        let (_dir, path) = file(NEWER.as_bytes());
        let mut macros = Macros::default();
        add(&mut macros, &path, "run");
        let mut held = Macros::default();
        held.put(named("held"));
        held.save(&path).expect("saved");
        assert_eq!(add(&mut macros, &path, "who"), Kept::InFile);
        assert_eq!(names(&macros), ["held", "run", "who"]);
        assert_eq!(Macros::load(&path).expect("load"), macros);
    }

    #[test]
    fn a_file_repaired_or_changed_outside_keeps_its_macros() {
        let (_dir, path) = file(DAMAGED.as_bytes());
        let mut macros = Macros::open(&path);
        let mut repaired = Macros::default();
        repaired.put(named("repaired"));
        repaired.save(&path).expect("saved");
        assert_eq!(add(&mut macros, &path, "who"), Kept::InFile);
        assert_eq!(names(&macros), ["repaired", "who"]);
        let mut outside = macros.clone();
        outside.put(named("outside"));
        outside.save(&path).expect("saved");
        add(&mut macros, &path, "last");
        assert_eq!(names(&macros), ["last", "outside", "repaired", "who"]);
    }

    #[test]
    fn a_taken_copy_name_is_never_overwritten_and_the_same_bytes_make_one_copy() {
        let (dir, path) = file(DAMAGED.as_bytes());
        let first = path.with_file_name("macros.unreadable.toml");
        fs::write(&first, "another").expect("written");
        let second = path.with_file_name("macros.unreadable-2.toml");
        let mut macros = Macros::default();
        assert_eq!(
            add(&mut macros, &path, "who"),
            Kept::InFileAfterCopy(second.clone())
        );
        assert_eq!(fs::read_to_string(&first).expect("first"), "another");
        assert_eq!(fs::read_to_string(&second).expect("second"), DAMAGED);
        fs::write(&path, DAMAGED).expect("written");
        assert_eq!(
            add(&mut macros, &path, "who"),
            Kept::InFileAfterCopy(second)
        );
        assert_eq!(fs::read_dir(dir.path()).expect("listing").count(), 3);
    }

    #[test]
    fn a_file_naming_two_macros_alike_is_copied() {
        let text = "version = 1\n[[macro]]\nname = \"a\"\n[[macro]]\nname = \"A\"\n";
        let (_dir, path) = file(text.as_bytes());
        let mut macros = Macros::load(&path).expect("usable");
        let Kept::InFileAfterCopy(copy) = add(&mut macros, &path, "who") else {
            panic!("no copy");
        };
        assert_eq!(fs::read_to_string(copy).expect("copy"), text);
    }

    /// A macro named `name` typing something else than [`named`] does.
    fn other(name: &str) -> TerminalMacro {
        TerminalMacro {
            name: name.to_owned(),
            entries: vec![entry("who\r", 0)],
        }
    }

    /// Writes to `path` a file holding the macro [`named`] `name`; its bytes.
    fn written_outside(path: &Path, name: &str) -> Vec<u8> {
        let mut outside = Macros::default();
        outside.put(named(name));
        outside.save(path).expect("saved");
        fs::read(path).expect("there")
    }

    #[test]
    fn a_macro_of_a_repaired_file_replaced_unseen_is_copied() {
        let (_dir, path) = file(DAMAGED.as_bytes());
        let mut macros = Macros::open(&path);
        let bytes = written_outside(&path, "repaired");
        let kept = macros
            .change(&path, |macros| macros.put(other("repaired")))
            .expect("kept");
        let Kept::InFileAfterCopy(copy) = kept else {
            panic!("no copy: {kept:?}");
        };
        assert_eq!(fs::read(copy).expect("copy"), bytes);
        assert_eq!(macros.get("repaired"), Some(&other("repaired")));
    }

    #[test]
    fn a_rename_onto_a_macro_added_outside_is_copied() {
        let (_dir, path) = file(b"version = 1\n");
        let mut macros = Macros::open(&path);
        add(&mut macros, &path, "who");
        let mut outside = macros.clone();
        outside.put(named("outside"));
        outside.save(&path).expect("saved");
        let bytes = fs::read(&path).expect("there");
        let kept = macros
            .change(&path, |macros| {
                macros.remove("who");
                macros.put(other("outside"));
            })
            .expect("kept");
        let Kept::InFileAfterCopy(copy) = kept else {
            panic!("no copy: {kept:?}");
        };
        assert_eq!(fs::read(copy).expect("copy"), bytes);
        assert_eq!(names(&macros), ["outside"]);
    }

    #[test]
    fn an_edit_a_rename_and_a_delete_make_no_copy() {
        let (dir, path) = file(b"version = 1\n");
        let mut macros = Macros::open(&path);
        add(&mut macros, &path, "who");
        let edited = macros.change(&path, |macros| macros.put(other("who")));
        assert_eq!(edited.expect("edited"), Kept::InFile);
        let renamed = macros.change(&path, |macros| {
            macros.remove("who");
            macros.put(other("whoami"));
        });
        assert_eq!(renamed.expect("renamed"), Kept::InFile);
        let deleted = macros.change(&path, |macros| {
            macros.remove("whoami");
        });
        assert_eq!(deleted.expect("deleted"), Kept::InFile);
        assert_eq!(fs::read_dir(dir.path()).expect("listing").count(), 1);
    }

    #[test]
    fn an_edit_made_beside_a_newer_file_wins_over_the_older_one() {
        let (_dir, path) = file(b"version = 1\n");
        let bytes = written_outside(&path, "who");
        let mut macros = Macros::open(&path);
        fs::write(&path, NEWER).expect("written");
        let edited = macros.change(&path, |macros| macros.put(other("who")));
        assert_eq!(edited.expect("edited"), Kept::ForTheRun);
        fs::write(&path, &bytes).expect("written");
        let kept = add(&mut macros, &path, "last");
        assert_eq!(macros.get("who"), Some(&other("who")));
        assert_eq!(Macros::load(&path).expect("load"), macros);
        let Kept::InFileAfterCopy(copy) = kept else {
            panic!("no copy: {kept:?}");
        };
        assert_eq!(fs::read(copy).expect("copy"), bytes);
    }

    #[test]
    fn a_folder_in_place_of_the_file_is_an_error_and_nothing_changes() {
        let dir = tempfile::tempdir().expect("dir");
        let path = macros_path(&dir.path().join("profiles.toml"));
        fs::create_dir(&path).expect("folder");
        let mut macros = Macros::open(&path);
        assert!(matches!(macros.unusable(), Some(Unusable::Unreadable(_))));
        let before = macros.clone();
        let refused = macros.change(&path, |macros| macros.put(named("who")));
        assert!(matches!(refused, Err(StoreError::Io { .. })), "{refused:?}");
        assert_eq!(macros, before);
        assert!(path.is_dir());
    }

    #[test]
    fn with_every_copy_name_taken_the_file_is_left_alone() {
        let (_dir, path) = file(DAMAGED.as_bytes());
        fs::write(path.with_file_name("macros.unreadable.toml"), "taken").expect("written");
        for number in 2..=COPIES_MAX {
            let name = format!("macros.unreadable-{number}.toml");
            fs::write(path.with_file_name(name), "taken").expect("written");
        }
        let mut macros = Macros::default();
        let refused = macros.change(&path, |macros| macros.put(named("who")));
        assert!(matches!(refused, Err(StoreError::Io { .. })), "{refused:?}");
        assert_eq!(macros, Macros::default());
        assert_eq!(fs::read_to_string(&path).expect("there"), DAMAGED);
    }
}
