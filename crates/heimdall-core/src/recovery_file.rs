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

//! The file changes are saved to while the profiles or the settings cannot be used, opened
//! again at each start until the original can be used.
//!
//! Beside `<stem>.toml`, the first one is `<stem>.recovered.toml` and the next ones
//! `<stem>.recovered-2.toml`, `<stem>.recovered-3.toml`... The highest number there is the
//! one opened, as it holds the latest changes; one that cannot be used either is left as it
//! is and the next number taken. Nothing here renames, removes, merges or writes a file.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::last_good_copy::{BACKUP_SUFFIX, backup_path, last_good_text};
use crate::store::StoreError;

/// What a recovery file's name has after the original's stem, before its number.
const MARK: &str = "recovered";

/// The extension of a recovery file, as of the original.
const EXTENSION: &str = "toml";

/// What opening a recovery file found.
#[derive(Debug)]
pub struct RecoveryFile<T> {
    /// The file changes are saved to.
    pub path: PathBuf,
    /// What it held or starts with; `None` when nothing can be read or saved there (a folder
    /// of that name).
    pub content: Option<T>,
    /// It was there already, saved after an earlier start like this one.
    pub reopened: bool,
    /// The recovery file that could not be used either, left as it is.
    pub unusable: Option<PathBuf>,
}

/// Opens with `read` the recovery file of `original`: the one with the highest number, or
/// the next number when that one cannot be used.
pub fn open_recovery<T>(
    original: &Path,
    read: impl Fn(&Path) -> Result<T, StoreError>,
) -> RecoveryFile<T> {
    let mut number = highest_number(original);
    let mut unusable = None;
    loop {
        let path = numbered(original, number);
        let copy = backup_path(&path);
        let reopened = is_file(&path) || is_file(&copy);
        // A copy that cannot be used, alone, is a file that cannot be used, not no file.
        let copy_alone_unusable = matches!(
            fs::metadata(&path),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        ) && is_file(&copy)
            && last_good_text(&path).is_none();
        let found = if copy_alone_unusable {
            Err(format!("{}: the copy cannot be used", copy.display()))
        } else {
            read(&path).map_err(|error| error.loggable())
        };
        match found {
            Ok(content) => {
                return RecoveryFile {
                    path,
                    content: Some(content),
                    reopened,
                    unusable,
                };
            }
            Err(error) => {
                // Not by the kind of error: on Windows reading a folder is refused as
                // reading a protected file is.
                let a_file = is_file(&path) || is_file(&copy);
                log::error!("the recovery file could not be used: {error}");
                match number.checked_add(1) {
                    Some(next) if a_file => {
                        unusable = Some(path);
                        number = next;
                    }
                    _ => {
                        return RecoveryFile {
                            path,
                            content: None,
                            reopened: false,
                            unusable,
                        };
                    }
                }
            }
        }
    }
}

/// Whether there is a plain file at `path`.
fn is_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}

/// The recovery file of `original` numbered `number`, the first one being number 1.
fn numbered(original: &Path, number: u64) -> PathBuf {
    if number <= 1 {
        original.with_extension(format!("{MARK}.{EXTENSION}"))
    } else {
        original.with_extension(format!("{MARK}-{number}.{EXTENSION}"))
    }
}

/// The folder of `original`.
fn folder_of(original: &Path) -> &Path {
    match original.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    }
}

/// The stem of `original`, which its recovery files' names start with.
fn stem_of(original: &Path) -> String {
    original
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// The numbers of the recovery files of `original` that are there, or whose last good copy
/// is.
fn numbers(original: &Path) -> io::Result<BTreeSet<u64>> {
    let stem = stem_of(original);
    let mut found = BTreeSet::new();
    for entry in fs::read_dir(folder_of(original))? {
        let name = entry?.file_name();
        found.extend(name.to_str().and_then(|name| number_of(&stem, name)));
    }
    Ok(found)
}

/// The highest number among the recovery files of `original` and their last good copies, 1
/// when there is none. When the folder cannot be listed, the current time in seconds: a
/// number far above any Heimdall gives, so that nothing unseen is replaced.
fn highest_number(original: &Path) -> u64 {
    match numbers(original) {
        Ok(found) => found.last().copied().unwrap_or(1),
        Err(error) if error.kind() == io::ErrorKind::NotFound => 1,
        Err(error) => {
            log::error!("could not list {}: {error}", folder_of(original).display());
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(u64::MAX, |elapsed| elapsed.as_secs())
        }
    }
}

/// The names of the recovery files of `original` left unopened, `opened` being the file read:
/// every one when that is the original, else those of a lower number. None when the folder
/// cannot be listed.
fn unopened(original: &Path, opened: &Path) -> Vec<String> {
    let stem = stem_of(original);
    let below = opened
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| number_of(&stem, name))
        .unwrap_or(u64::MAX);
    numbers(original)
        .unwrap_or_default()
        .range(..below)
        .filter_map(|number| {
            let path = numbered(original, *number);
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .collect()
}

/// Logs, in one line of names, the recovery files of `original` left unopened, `opened` being
/// the file read; nothing when there is none.
pub fn log_unopened(original: &Path, opened: &Path) {
    let names = unopened(original, opened);
    if !names.is_empty() {
        log::warn!("recovery files left unopened: {}", names.join(", "));
    }
}

/// The number of the recovery file named `name`, or whose last good copy it is, for an
/// original of stem `stem`; only the names [`numbered`] gives count.
fn number_of(stem: &str, name: &str) -> Option<u64> {
    let middle = |name: &str| -> Option<u64> {
        let middle = name
            .strip_prefix(stem)?
            .strip_prefix('.')?
            .strip_prefix(MARK)?
            .strip_suffix(EXTENSION)?
            .strip_suffix('.')?;
        if middle.is_empty() {
            return Some(1);
        }
        let digits = middle.strip_prefix('-')?;
        let number: u64 = digits.parse().ok()?;
        (number >= 2 && number.to_string() == digits).then_some(number)
    };
    middle(name.strip_suffix(BACKUP_SUFFIX).unwrap_or(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ProfileStore;

    /// The recovery file of `dir/profiles.toml`, opened as the profiles are.
    fn open(dir: &Path) -> RecoveryFile<ProfileStore> {
        open_recovery(&dir.join("profiles.toml"), |path| ProfileStore::open(path))
    }

    /// A readable profile file.
    fn readable() -> String {
        format!("version = {}\n", crate::store::PROFILE_FILE_VERSION)
    }

    #[test]
    fn none_yet_gives_the_first_number_and_it_is_reopened_once_there() {
        let dir = tempfile::tempdir().expect("dir");
        let first = dir.path().join("profiles.recovered.toml");
        let found = open(dir.path());
        assert_eq!(found.path, first);
        assert!(found.content.is_some());
        assert!(!found.reopened);
        assert_eq!(found.unusable, None);
        fs::write(&first, readable()).expect("written");
        let found = open(dir.path());
        assert_eq!(found.path, first);
        assert!(found.reopened);
        let missing = open(&dir.path().join("missing"));
        assert_eq!(
            missing.path,
            dir.path().join("missing").join("profiles.recovered.toml")
        );
    }

    #[test]
    fn the_highest_number_wins_over_a_readable_lower_one_and_when_it_is_gone() {
        let dir = tempfile::tempdir().expect("dir");
        let first = dir.path().join("profiles.recovered.toml");
        let third = dir.path().join("profiles.recovered-3.toml");
        fs::write(&first, readable()).expect("written");
        fs::write(&third, readable()).expect("written");
        assert_eq!(open(dir.path()).path, third);
        fs::remove_file(&first).expect("removed");
        assert_eq!(open(dir.path()).path, third);
    }

    #[test]
    fn a_last_good_copy_alone_counts() {
        let dir = tempfile::tempdir().expect("dir");
        let second = dir.path().join("profiles.recovered-2.toml");
        fs::write(backup_path(&second), readable()).expect("written");
        let found = open(dir.path());
        assert_eq!(found.path, second);
        assert!(found.reopened);
        assert!(found.content.expect("read").recovered_from_backup());
    }

    #[test]
    fn one_that_cannot_be_used_gives_the_next_number_and_is_left_as_it_is() {
        for broken in [
            "version = [".to_owned(),
            format!("version = {}\n", crate::store::PROFILE_FILE_VERSION + 1),
        ] {
            let dir = tempfile::tempdir().expect("dir");
            let first = dir.path().join("profiles.recovered.toml");
            fs::write(&first, &broken).expect("written");
            let found = open(dir.path());
            assert_eq!(found.path, dir.path().join("profiles.recovered-2.toml"));
            assert!(found.content.is_some());
            assert!(!found.reopened);
            assert_eq!(found.unusable.as_deref(), Some(first.as_path()));
            assert_eq!(fs::read(&first).expect("there"), broken.as_bytes());
        }
    }

    #[test]
    fn names_that_are_not_the_canonical_ones_do_not_count() {
        let dir = tempfile::tempdir().expect("dir");
        for name in [
            "profiles.recovered-1.toml",
            "profiles.recovered-02.toml",
            "profiles.recovered-x.toml",
            "profiles.recovered-+3.toml",
            "settings.recovered-9.toml",
        ] {
            fs::write(dir.path().join(name), readable()).expect("written");
        }
        assert_eq!(
            open(dir.path()).path,
            dir.path().join("profiles.recovered.toml")
        );
    }

    #[test]
    fn the_files_left_unopened_are_all_of_them_or_those_below_the_one_read() {
        let dir = tempfile::tempdir().expect("dir");
        let original = dir.path().join("profiles.toml");
        assert!(unopened(&original, &original).is_empty());
        fs::write(dir.path().join("profiles.recovered.toml"), readable()).expect("written");
        fs::write(dir.path().join("profiles.recovered-3.toml.bak"), readable()).expect("written");
        assert_eq!(
            unopened(&original, &original),
            ["profiles.recovered.toml", "profiles.recovered-3.toml"]
        );
        assert_eq!(
            unopened(&original, &dir.path().join("profiles.recovered-3.toml")),
            ["profiles.recovered.toml"]
        );
        assert!(unopened(&dir.path().join("gone").join("profiles.toml"), &original).is_empty());
    }

    #[test]
    fn what_may_be_logged_of_a_file_that_does_not_parse_holds_none_of_it() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("profiles.toml");
        fs::write(&path, "LINE-MARKER = [").expect("written");
        let error = ProfileStore::open(&path).expect_err("broken");
        assert!(error.to_string().contains("LINE-MARKER"), "{error}");
        let logged = error.loggable();
        assert!(!logged.contains("LINE-MARKER"), "{logged}");
        assert!(logged.contains("profiles.toml"), "{logged}");
    }

    #[test]
    fn a_folder_in_that_place_keeps_the_name_with_nothing_to_save_to() {
        let dir = tempfile::tempdir().expect("dir");
        let first = dir.path().join("profiles.recovered.toml");
        fs::create_dir(&first).expect("folder");
        let found = open(dir.path());
        assert_eq!(found.path, first);
        assert!(found.content.is_none());
        assert_eq!(found.unusable, None);
    }

    #[test]
    fn the_copy_set_aside_of_a_recovery_file_is_not_a_recovery_file() {
        let dir = tempfile::tempdir().expect("dir");
        let first = dir.path().join("profiles.recovered.toml");
        fs::write(&first, "version = [").expect("damaged");
        ProfileStore::empty(&first).save().expect("saves");
        assert!(
            dir.path()
                .join("profiles.recovered.unreadable.toml")
                .is_file(),
            "named after the recovery file"
        );
        let found = open(dir.path());
        assert_eq!(found.path, first);
        assert!(unopened(&dir.path().join("profiles.toml"), &first).is_empty());
    }
}
