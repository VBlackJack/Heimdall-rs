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

//! Keeping a copy of a file that cannot be used before it is written over.
//!
//! Beside `<stem>.toml`, the first copy is `<stem>.unreadable.toml` and the next ones
//! `<stem>.unreadable-2.toml`, `<stem>.unreadable-3.toml`...

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

use crate::store::StoreError;

/// What a copy's name has after the original's stem, before its number.
const MARK: &str = "unreadable";

/// The extension of a copy, as of the original.
const EXTENSION: &str = "toml";

/// Copies of one file kept beside it at most.
pub(crate) const COPIES_MAX: u32 = 99;

/// Whether `bytes` hold nothing to keep: empty, or only whitespace and the zeros a power cut
/// leaves.
pub(crate) fn blank(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| *byte == 0 || byte.is_ascii_whitespace())
}

/// Copies `bytes` beside `path` under a name made of its stem, replacing no file; a copy
/// that already holds them is used again. The copy is private to its owner, as what is
/// copied can hold a password or a hash of one.
///
/// # Errors
///
/// [`StoreError`] when the copy cannot be written, or every name is taken.
pub(crate) fn copy_aside(path: &Path, bytes: &[u8]) -> Result<PathBuf, StoreError> {
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let mut copy = path.to_owned();
    for number in 1..=COPIES_MAX {
        copy = path.with_file_name(if number == 1 {
            format!("{stem}.{MARK}.{EXTENSION}")
        } else {
            format!("{stem}.{MARK}-{number}.{EXTENSION}")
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
