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

//! What the Files tabs keep between runs, as the C# `SftpBrowserStateStore`: the folders
//! bookmarked on each server, and the folder the last download went to. One small file
//! beside the profiles; losing it loses no session.
//!
//! A damaged file is copied aside before it is written over; a blank one is just written
//! over. A file of a newer version, or one that cannot be read, is never written over.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::set_aside::{blank, copy_aside};
use crate::store::{StoreError, write_atomic};

/// Name of the file, beside the profile file.
pub const FILES_STATE_FILE_NAME: &str = "files-state.toml";

/// Format version written into the file.
const FILES_STATE_VERSION: u32 = 1;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FilesStateFile {
    #[serde(default)]
    version: u32,
    /// The folders bookmarked, by server.
    #[serde(default)]
    bookmarks: BTreeMap<String, Vec<String>>,
    /// The folder of this computer the last download went to.
    #[serde(default)]
    last_download_folder: Option<PathBuf>,
}

/// The version of the file, read alone.
#[derive(Deserialize)]
struct FileVersion {
    #[serde(default)]
    version: u32,
}

/// Why the bytes of a file give no state. It never holds anything of the file.
enum Refused {
    Damaged,
    Newer(u32),
}

/// The state `bytes` hold.
fn parse(bytes: &[u8]) -> Result<FilesStateFile, Refused> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refused::Damaged)?;
    // The version first: a newer file need not have a shape this build reads.
    let version = toml::from_str::<FileVersion>(text)
        .map_err(|_| Refused::Damaged)?
        .version;
    if version > FILES_STATE_VERSION {
        return Err(Refused::Newer(version));
    }
    toml::from_str(text).map_err(|_| Refused::Damaged)
}

/// The Files tabs' state, read once and written on each change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesState {
    path: PathBuf,
    file: FilesStateFile,
}

impl FilesState {
    /// The state kept at `path`: empty when there is none yet, or when it cannot be read,
    /// as the C# store treats a failed read. A file of a newer version, or one that cannot
    /// be read, is left as it is for the whole run. What is logged holds none of the file.
    #[must_use]
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let mut path = path.into();
        let mut ours = true;
        let file = match fs::read(&path) {
            Ok(bytes) => match parse(&bytes) {
                Ok(file) => file,
                Err(Refused::Newer(version)) => {
                    log::warn!(
                        "{}: format version {version}, left as it is",
                        path.display()
                    );
                    ours = false;
                    FilesStateFile::default()
                }
                Err(Refused::Damaged) => {
                    if !blank(&bytes) {
                        log::warn!("{}: the file does not parse", path.display());
                    }
                    FilesStateFile::default()
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => FilesStateFile::default(),
            Err(error) => {
                log::warn!("{}: {error}, left as it is", path.display());
                ours = false;
                FilesStateFile::default()
            }
        };
        if !ours {
            path = PathBuf::new();
        }
        Self { path, file }
    }

    /// The file it is kept in; empty while what it remembers lasts as long as the run.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The folders bookmarked on `server`, in the order they were.
    #[must_use]
    pub fn bookmarks(&self, server: &str) -> &[String] {
        self.file.bookmarks.get(server).map_or(&[], Vec::as_slice)
    }

    /// Bookmarks `path` on `server`, after the others, and writes the file when it changed.
    ///
    /// # Errors
    ///
    /// The file could not be written; the bookmarks are as they were.
    pub fn add_bookmark(&mut self, server: &str, path: &str) -> Result<(), StoreError> {
        let mut bookmarks = self.bookmarks(server).to_vec();
        if bookmarks.iter().any(|kept| kept == path) {
            return Ok(());
        }
        bookmarks.push(path.to_owned());
        self.set_bookmarks(server, bookmarks)
    }

    /// Takes `path` off the bookmarks of `server`, and writes the file when it changed.
    ///
    /// # Errors
    ///
    /// The file could not be written; the bookmarks are as they were.
    pub fn remove_bookmark(&mut self, server: &str, path: &str) -> Result<(), StoreError> {
        let mut bookmarks = self.bookmarks(server).to_vec();
        let before = bookmarks.len();
        bookmarks.retain(|kept| kept != path);
        if bookmarks.len() == before {
            return Ok(());
        }
        self.set_bookmarks(server, bookmarks)
    }

    /// Replaces the folders bookmarked on `server`, and writes the file, unless it is one
    /// this build does not write over.
    ///
    /// # Errors
    ///
    /// The file could not be written; the bookmarks are as they were.
    pub fn set_bookmarks(
        &mut self,
        server: &str,
        bookmarks: Vec<String>,
    ) -> Result<(), StoreError> {
        let before = if bookmarks.is_empty() {
            self.file.bookmarks.remove(server)
        } else {
            self.file.bookmarks.insert(server.to_owned(), bookmarks)
        };
        self.save().inspect_err(|_| {
            match before {
                Some(before) => self.file.bookmarks.insert(server.to_owned(), before),
                None => self.file.bookmarks.remove(server),
            };
        })
    }

    /// The folder the last download went to, while it still is one.
    #[must_use]
    pub fn last_download_folder(&self) -> Option<&Path> {
        self.file
            .last_download_folder
            .as_deref()
            .filter(|folder| folder.is_dir())
    }

    /// Remembers the folder a download went to, and writes the file when it changed.
    ///
    /// # Errors
    ///
    /// The file could not be written.
    pub fn set_last_download_folder(&mut self, folder: &Path) -> Result<(), StoreError> {
        if self.file.last_download_folder.as_deref() == Some(folder) {
            return Ok(());
        }
        let before = self.file.last_download_folder.replace(folder.to_owned());
        // Not written: put back, so that choosing the folder again tries again.
        self.save()
            .inspect_err(|_| self.file.last_download_folder = before)
    }

    fn save(&mut self) -> Result<(), StoreError> {
        // Kept nowhere.
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        // What the file holds now, not at start, says whether it may be written over.
        match fs::read(&self.path) {
            Ok(bytes) => match parse(&bytes) {
                Ok(_) => {}
                Err(Refused::Newer(version)) => {
                    log::warn!(
                        "{}: format version {version}, left as it is",
                        self.path.display()
                    );
                    self.path = PathBuf::new();
                    return Ok(());
                }
                Err(Refused::Damaged) => {
                    if !blank(&bytes) {
                        copy_aside(&self.path, &bytes)?;
                    }
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(StoreError::Io {
                    path: self.path.clone(),
                    source,
                });
            }
        }
        self.file.version = FILES_STATE_VERSION;
        let text = toml::to_string_pretty(&self.file)?;
        write_atomic(&self.path, &text)
    }
}

impl Default for FilesState {
    /// A state kept nowhere: what it remembers lasts as long as the run.
    fn default() -> Self {
        Self {
            path: PathBuf::new(),
            file: FilesStateFile::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FILES_STATE_FILE_NAME, FilesState};

    #[test]
    fn bookmarks_are_kept_by_server_and_the_last_download_folder_while_it_is_one() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(FILES_STATE_FILE_NAME);
        let mut state = FilesState::open(&path);
        assert!(state.bookmarks("sftp://a").is_empty());
        state
            .set_bookmarks("sftp://a", vec!["/srv".to_owned(), "/var/log".to_owned()])
            .expect("saved");
        state.set_last_download_folder(dir.path()).expect("saved");
        let reread = FilesState::open(&path);
        assert_eq!(reread.bookmarks("sftp://a"), ["/srv", "/var/log"]);
        assert!(reread.bookmarks("sftp://b").is_empty(), "another server");
        assert_eq!(reread.last_download_folder(), Some(dir.path()));

        let mut state = reread;
        state.set_bookmarks("sftp://a", Vec::new()).expect("saved");
        assert!(FilesState::open(&path).bookmarks("sftp://a").is_empty());
        state
            .set_last_download_folder(&dir.path().join("gone"))
            .expect("saved");
        assert_eq!(
            FilesState::open(&path).last_download_folder(),
            None,
            "a folder no longer there"
        );
    }

    #[test]
    fn a_bookmark_change_whose_save_fails_is_put_back() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(FILES_STATE_FILE_NAME);
        let mut state = FilesState::open(&path);
        state.add_bookmark("sftp://a", "/srv").expect("saved");
        state.add_bookmark("sftp://a", "/etc").expect("saved");
        std::fs::remove_file(&path).expect("removed");
        // A folder of that name: the file can no longer be written.
        std::fs::create_dir(&path).expect("folder");
        assert!(state.add_bookmark("sftp://a", "/tmp").is_err());
        assert!(state.remove_bookmark("sftp://a", "/srv").is_err());
        assert!(state.set_bookmarks("sftp://a", Vec::new()).is_err());
        assert!(state.add_bookmark("sftp://b", "/tmp").is_err());
        assert_eq!(state.bookmarks("sftp://a"), ["/srv", "/etc"]);
        assert!(state.bookmarks("sftp://b").is_empty());
    }

    #[test]
    fn a_file_that_does_not_read_is_an_empty_state() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(FILES_STATE_FILE_NAME);
        std::fs::write(&path, "not = [toml").expect("written");
        assert!(FilesState::open(&path).bookmarks("sftp://a").is_empty());
    }

    fn remember(state: &mut FilesState) -> Result<(), crate::store::StoreError> {
        state.set_bookmarks("sftp://a", vec!["/srv".to_owned()])
    }

    #[test]
    fn a_damaged_file_is_copied_before_being_replaced_and_a_blank_one_is_not() {
        for (held, copied) in [
            (&b"not = [toml"[..], true),
            (b"version = 1\nbookmarks = 3\n", true),
            (&[0xff, 0xfe, b'v', 0x00], true),
            (b"\0\0\0\0", false),
            (b" \n", false),
        ] {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join(FILES_STATE_FILE_NAME);
            std::fs::write(&path, held).expect("written");
            let mut state = FilesState::open(&path);
            let copy = path.with_file_name("files-state.unreadable.toml");
            assert!(!copy.exists(), "copied at the save, not at start");
            remember(&mut state).expect("saved");
            assert_eq!(std::fs::read(&copy).ok(), copied.then(|| held.to_vec()));
            assert_eq!(FilesState::open(&path).bookmarks("sftp://a"), ["/srv"]);
        }
    }

    #[test]
    fn a_save_whose_copy_fails_leaves_the_file_and_is_tried_again() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(FILES_STATE_FILE_NAME);
        std::fs::write(&path, "not = [toml").expect("written");
        let taken: Vec<_> = (1..=crate::set_aside::COPIES_MAX)
            .map(|number| {
                path.with_file_name(if number == 1 {
                    "files-state.unreadable.toml".to_owned()
                } else {
                    format!("files-state.unreadable-{number}.toml")
                })
            })
            .collect();
        for copy in &taken {
            std::fs::write(copy, "taken").expect("written");
        }
        let mut state = FilesState::open(&path);
        let refused = state.set_last_download_folder(dir.path());
        assert!(refused.is_err(), "{refused:?}");
        assert_eq!(
            std::fs::read_to_string(&path).expect("there"),
            "not = [toml"
        );
        std::fs::remove_file(&taken[0]).expect("removed");
        state
            .set_last_download_folder(dir.path())
            .expect("the same folder again is written");
        assert_eq!(
            FilesState::open(&path).last_download_folder(),
            Some(dir.path())
        );
    }

    #[test]
    fn a_newer_file_is_never_written_over_whenever_it_appears() {
        let newer = "version = 2\nbookmarks = 3\n";
        for at_start in [true, false] {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join(FILES_STATE_FILE_NAME);
            if at_start {
                std::fs::write(&path, newer).expect("written");
            }
            let mut state = FilesState::open(&path);
            std::fs::write(&path, newer).expect("written");
            remember(&mut state).expect("kept for the run");
            state.set_last_download_folder(dir.path()).expect("kept");
            assert_eq!(state.bookmarks("sftp://a"), ["/srv"]);
            assert_eq!(std::fs::read_to_string(&path).expect("there"), newer);
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_at_start_is_never_written_over() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(FILES_STATE_FILE_NAME);
        // A folder of that name is there and refuses to be read.
        std::fs::create_dir(&path).expect("folder");
        let mut state = FilesState::open(&path);
        std::fs::remove_dir(&path).expect("removed");
        std::fs::write(&path, "version = 1\n").expect("readable again");
        remember(&mut state).expect("kept for the run");
        assert_eq!(state.bookmarks("sftp://a"), ["/srv"]);
        assert_eq!(
            std::fs::read_to_string(&path).expect("there"),
            "version = 1\n"
        );
    }
}
