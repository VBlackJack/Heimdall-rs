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

//! Names made from another file's name for a part, temporary, backup or staging file. The
//! additions would take a long name past what a file system accepts, so such a name is cut
//! and told apart by a hash of it whole.
//!
//! A file system allowing less than 255 still refuses.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Longest name: 255 bytes on Unix file systems, 255 UTF-16 units on Windows.
const MAX_NAME_LENGTH: usize = 255;

/// FNV-1a 64, written out: a resume finds its part file by this hash in a later release,
/// which the standard library's hasher does not promise.
fn hash(data: impl IntoIterator<Item = u8>) -> u64 {
    data.into_iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// `~` and the hash: what follows the stem of a shortened name.
fn tag(data: impl IntoIterator<Item = u8>) -> String {
    format!("~{:016x}", hash(data))
}

/// `prefix`, `name` and `suffix` joined. Past 255 bytes, `name` is cut at a character
/// boundary and followed by `~` and a hash of it whole; up to there nothing changes.
#[must_use]
pub fn fitted(prefix: &[u8], name: &[u8], suffix: &[u8]) -> Vec<u8> {
    if prefix.len() + name.len() + suffix.len() <= MAX_NAME_LENGTH {
        return [prefix, name, suffix].concat();
    }
    let tag = tag(name.iter().copied());
    let room = MAX_NAME_LENGTH.saturating_sub(prefix.len() + tag.len() + suffix.len());
    let mut end = room.min(name.len());
    // Not between the bytes of a UTF-8 character.
    while end > 0 && end < name.len() && name[end] & 0xC0 == 0x80 {
        end -= 1;
    }
    [prefix, &name[..end], tag.as_bytes(), suffix].concat()
}

/// The local file `path` with `suffix` after its name, the name cut as [`fitted`] does it
/// when this computer would not take it: counted in UTF-16 units on Windows.
#[must_use]
pub fn fitted_local(path: &Path, suffix: &str) -> PathBuf {
    if let Some(short) = path.file_name().and_then(|name| shortened(name, suffix)) {
        return path.with_file_name(short);
    }
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// The name to use instead of `name` and `suffix`; `None` when they fit.
#[cfg(windows)]
fn shortened(name: &std::ffi::OsStr, suffix: &str) -> Option<OsString> {
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};

    let units: Vec<u16> = name.encode_wide().collect();
    let added = suffix.encode_utf16().count();
    if units.len() + added <= MAX_NAME_LENGTH {
        return None;
    }
    let tag = tag(units.iter().flat_map(|unit| unit.to_le_bytes()));
    let mut end = MAX_NAME_LENGTH
        .saturating_sub(tag.len() + added)
        .min(units.len());
    // Not between the two units of one character.
    if end > 0 && (0xD800..0xDC00).contains(&units[end - 1]) {
        end -= 1;
    }
    let mut short = units[..end].to_vec();
    short.extend(tag.encode_utf16());
    short.extend(suffix.encode_utf16());
    Some(OsString::from_wide(&short))
}

/// The name to use instead of `name` and `suffix`; `None` when they fit.
#[cfg(unix)]
fn shortened(name: &std::ffi::OsStr, suffix: &str) -> Option<OsString> {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

    let name = name.as_bytes();
    (name.len() + suffix.len() > MAX_NAME_LENGTH)
        .then(|| OsString::from_vec(fitted(b"", name, suffix.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_fits_is_joined_as_it_is() {
        let name = vec![b'a'; 255 - 7];
        assert_eq!(
            fitted(b".x-", &name, b".tmp"),
            [&b".x-"[..], &name, b".tmp"].concat()
        );
        assert_eq!(
            fitted_local(Path::new("dir/file.bin"), ".part"),
            PathBuf::from("dir/file.bin.part")
        );
    }

    #[test]
    fn a_long_name_is_cut_to_255_bytes_between_characters() {
        let name = "\u{e9}".repeat(127);
        let short = fitted(b".", name.as_bytes(), b".suffix");
        assert!(short.len() <= 255, "{}", short.len());
        assert!(short.starts_with(b".\xc3\xa9"));
        assert!(short.ends_with(b".suffix"));
        assert!(std::str::from_utf8(&short).is_ok());
    }

    #[test]
    fn two_long_names_sharing_a_start_stay_apart() {
        let start = "a".repeat(250);
        assert_ne!(
            fitted(b".", format!("{start}-1").as_bytes(), b".t"),
            fitted(b".", format!("{start}-2").as_bytes(), b".t")
        );
    }

    #[test]
    fn a_long_local_name_fits_with_its_suffix() {
        let path = Path::new("dir").join("a".repeat(250));
        let part = fitted_local(&path, ".heimdall-part.resume");
        let name = part.file_name().expect("name").to_string_lossy();
        assert_eq!(name.encode_utf16().count(), 255);
        assert!(name.ends_with(".heimdall-part.resume"));
        assert_eq!(part.parent(), path.parent());
    }

    /// The hash of a release is that of the next: a resume finds its part file by it.
    #[test]
    fn the_hash_is_fnv_1a_64() {
        assert_eq!(hash(*b"a"), 0xaf63_dc4c_8601_ec8c);
    }
}
