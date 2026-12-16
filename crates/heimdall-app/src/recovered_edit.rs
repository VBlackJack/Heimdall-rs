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

//! The copies of the integrated editor's unsaved text, kept sealed on disk, as the C#
//! `RecoveredEditStore` keeps a remote edit a teardown would lose. The C# seals with DPAPI;
//! here every copy is AES-256-GCM (through `sealvault`) under one random key that lives in
//! the system's credential store, or in the vault when a master password is set.
//!
//! A copy is one file with a random name in a private folder: its magic, its nonce, a tag
//! of where the text came from (host, path, profile), then the sealed part. The sealed part
//! holds the host, the path, the profile, how the file is stored and the text; the tag
//! is authenticated with it, so a copy moved to another file, or cut and pasted from one
//! place to another, opens nothing. Nothing that describes a copy is ever logged.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use sealvault::aead::{self, FreshNonce, Key, NONCE_LEN};
use sealvault::mac::{self, Algorithm};

use crate::text_codec::TextEncoding;

/// How long a copy is kept after its last seal.
pub const RETENTION_DAYS: u64 = 7;

/// Seconds in a day.
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

/// How long a copy is kept after its last seal: a week, as the C# `RecoveredEditsRetentionDays`.
pub const RETENTION: Duration = Duration::from_secs(RETENTION_DAYS * SECONDS_PER_DAY);

/// How long a copy being written stays before it is taken for a stray and removed.
pub const STRAY_RETENTION: Duration = Duration::from_hours(1);

/// Largest text, in bytes, a copy keeps: eight times what the editor opens
/// ([`crate::integrated_edit::INTEGRATED_EDIT_LIMIT`]), to leave room to edit. A larger text
/// is refused, never cut.
pub const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;

/// Most copies kept at once; making room for a new one removes the oldest.
pub const MAX_COPIES: usize = 32;

/// How long the text must stay unchanged before it is sealed.
pub const SEAL_DEBOUNCE: Duration = Duration::from_secs(3);

/// How long the text may keep changing before it is sealed all the same: someone typing
/// without a pause for this long still has a copy.
pub const SEAL_MAX_DELAY: Duration = Duration::from_secs(30);

/// Name of the entry of the credential store, or of the vault, holding the key.
pub const KEY_ENTRY: &str = "recovered-edits/key";

/// Extension of a kept copy.
const COPY_EXTENSION: &str = "hrec";

/// Extension of a copy being written.
const TEMP_EXTENSION: &str = "tmp";

/// Start of every copy: what it is, and its format's version.
const MAGIC: &[u8; 4] = b"HRE1";

/// Version of what the sealed part holds.
const PLAIN_VERSION: u8 = 1;

/// What the tag of the origin is derived with.
const TAG_INFO: &[u8] = b"Heimdall-rs recovered edit origin v1";

/// Bytes of the origin's tag (HMAC-SHA256).
const TAG_LEN: usize = 32;

/// Bytes of a length written in the sealed part.
const LENGTH_BYTES: usize = 4;

/// Bytes of a copy's name, before its hexadecimal writing.
const NAME_RANDOM_BYTES: usize = 16;

/// Where a text came from: the sealed part and the authenticated data of its copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The server's host.
    pub host: String,
    /// The file's path on the server, as its bytes.
    pub path: Vec<u8>,
    /// The profile's id.
    pub profile: String,
}

/// An unsaved text and what is needed to put it back.
#[derive(Clone, PartialEq, Eq)]
pub struct Draft {
    /// Where it came from.
    pub origin: Origin,
    /// How the file is stored.
    pub encoding: TextEncoding,
    /// The text.
    pub text: String,
}

// The text is never shown.
impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Draft(..)")
    }
}

/// Why a copy was not made or not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftError {
    /// The text is larger than [`MAX_TEXT_BYTES`].
    TooLarge,
    /// The system gave no random bytes.
    Randomness,
    /// The copy is not one, was cut or changed, or was sealed under another key.
    Unreadable,
    /// The folder or the file could not be used.
    Io,
}

/// The tag of `origin` under a key derived from `key`: it binds the sealed part to where
/// the text came from, and says nothing of it to whoever has no key.
fn origin_tag(key: &Key, origin: &Origin) -> [u8; TAG_LEN] {
    let subkey = sealvault::kdf::hkdf_sha256::<TAG_LEN>(key.as_bytes(), &[], TAG_INFO);
    let mut framed = Vec::new();
    push_field(&mut framed, origin.host.as_bytes());
    push_field(&mut framed, &origin.path);
    push_field(&mut framed, origin.profile.as_bytes());
    let tag = mac::compute(Algorithm::HmacSha256, subkey.as_bytes(), &framed);
    let mut out = [0; TAG_LEN];
    out.copy_from_slice(tag.as_bytes());
    out
}

/// Appends `field` with its length.
fn push_field(into: &mut Vec<u8>, field: &[u8]) {
    let length = u32::try_from(field.len()).unwrap_or(u32::MAX);
    into.extend_from_slice(&length.to_le_bytes());
    into.extend_from_slice(field);
}

/// What follows the magic as authenticated data: the magic itself, then the origin's tag.
fn authenticated(tag: &[u8; TAG_LEN]) -> Vec<u8> {
    let mut data = MAGIC.to_vec();
    data.extend_from_slice(tag);
    data
}

fn encoding_code(encoding: TextEncoding) -> u8 {
    match encoding {
        TextEncoding::Utf8 { bom: false } => 0,
        TextEncoding::Utf8 { bom: true } => 1,
        TextEncoding::Utf16Le => 2,
        TextEncoding::Utf16Be => 3,
        TextEncoding::Utf32Le => 4,
        TextEncoding::Utf32Be => 5,
        TextEncoding::Latin1 => 6,
    }
}

fn encoding_of(code: u8) -> Option<TextEncoding> {
    Some(match code {
        0 => TextEncoding::Utf8 { bom: false },
        1 => TextEncoding::Utf8 { bom: true },
        2 => TextEncoding::Utf16Le,
        3 => TextEncoding::Utf16Be,
        4 => TextEncoding::Utf32Le,
        5 => TextEncoding::Utf32Be,
        6 => TextEncoding::Latin1,
        _ => return None,
    })
}

/// `draft` as the bytes of a copy, sealed under `key`.
///
/// # Errors
///
/// [`DraftError::TooLarge`], or [`DraftError::Randomness`].
pub fn seal(key: &Key, draft: &Draft) -> Result<Vec<u8>, DraftError> {
    if draft.text.len() > MAX_TEXT_BYTES {
        return Err(DraftError::TooLarge);
    }
    let mut plain = vec![PLAIN_VERSION, encoding_code(draft.encoding)];
    push_field(&mut plain, draft.origin.host.as_bytes());
    push_field(&mut plain, &draft.origin.path);
    push_field(&mut plain, draft.origin.profile.as_bytes());
    plain.extend_from_slice(draft.text.as_bytes());
    let tag = origin_tag(key, &draft.origin);
    let nonce = FreshNonce::random().map_err(|_| DraftError::Randomness)?;
    let nonce_bytes = nonce.bytes();
    let sealed =
        aead::seal(key, nonce, &plain, &authenticated(&tag)).map_err(|_| DraftError::Unreadable)?;
    let mut file = MAGIC.to_vec();
    file.extend_from_slice(&nonce_bytes);
    file.extend_from_slice(&tag);
    file.extend_from_slice(&sealed);
    Ok(file)
}

/// The draft sealed in `bytes`, opened with `key`.
///
/// # Errors
///
/// [`DraftError::Unreadable`] for anything that is not a copy sealed under `key`, whole and
/// unchanged, one answer for all.
pub fn open(key: &Key, bytes: &[u8]) -> Result<Draft, DraftError> {
    let header = MAGIC.len() + NONCE_LEN + TAG_LEN;
    if bytes.len() < header || &bytes[..MAGIC.len()] != MAGIC {
        return Err(DraftError::Unreadable);
    }
    let nonce: [u8; NONCE_LEN] = bytes[MAGIC.len()..MAGIC.len() + NONCE_LEN]
        .try_into()
        .map_err(|_| DraftError::Unreadable)?;
    let tag: [u8; TAG_LEN] = bytes[MAGIC.len() + NONCE_LEN..header]
        .try_into()
        .map_err(|_| DraftError::Unreadable)?;
    let plain = aead::open(key, &nonce, &bytes[header..], &authenticated(&tag))
        .map_err(|_| DraftError::Unreadable)?;
    let draft = parse(plain.as_bytes()).ok_or(DraftError::Unreadable)?;
    // The tag said where the text came from before it was opened: it must be so.
    if !sealvault::compare::equal(&origin_tag(key, &draft.origin), &tag) {
        return Err(DraftError::Unreadable);
    }
    Ok(draft)
}

/// What the sealed part holds, read back.
fn parse(plain: &[u8]) -> Option<Draft> {
    let (&version, rest) = plain.split_first()?;
    if version != PLAIN_VERSION {
        return None;
    }
    let (&code, rest) = rest.split_first()?;
    let encoding = encoding_of(code)?;
    let (host, rest) = take_field(rest)?;
    let (path, rest) = take_field(rest)?;
    let (profile, rest) = take_field(rest)?;
    Some(Draft {
        origin: Origin {
            host: String::from_utf8(host.to_vec()).ok()?,
            path: path.to_vec(),
            profile: String::from_utf8(profile.to_vec()).ok()?,
        },
        encoding,
        text: String::from_utf8(rest.to_vec()).ok()?,
    })
}

/// The field at the start of `bytes`, and what follows it.
fn take_field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_at_checked(LENGTH_BYTES)?;
    let length = usize::try_from(u32::from_le_bytes(length.try_into().ok()?)).ok()?;
    rest.split_at_checked(length)
}

/// The folder the copies are kept in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// A store in `dir`; nothing is made until a copy is written.
    #[must_use]
    pub fn in_folder(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// The folder.
    #[must_use]
    pub fn folder(&self) -> &Path {
        &self.dir
    }

    /// Makes the folder, or finds it, the user's own only.
    fn prepare(&self) -> Result<(), DraftError> {
        std::fs::create_dir_all(&self.dir).map_err(|_| DraftError::Io)?;
        crate::external_edit::private_base(&self.dir).map_err(|_| DraftError::Io)?;
        // Windows: restricted to the user, the Administrators and SYSTEM, as the edit folders.
        heimdall_core::folder_acl::restrict(&self.dir).map_err(|error| {
            log::warn!("the folder of the recovered edits is not restricted: {error}");
            DraftError::Io
        })
    }

    /// A new name for a copy: random, saying nothing of what it holds.
    fn fresh_name() -> Option<String> {
        let bytes: [u8; NAME_RANDOM_BYTES] = sealvault::random::array().ok()?;
        Some(bytes.iter().fold(String::new(), |mut name, byte| {
            use std::fmt::Write as _;
            let _ = write!(name, "{byte:02x}");
            name
        }))
    }

    fn copy_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.{COPY_EXTENSION}"))
    }

    /// Writes the copy `name` (a new one for `None`) as `bytes`, replacing what it held,
    /// and the name it has. A new copy removes the oldest ones past [`MAX_COPIES`].
    ///
    /// # Errors
    ///
    /// [`DraftError::Io`], [`DraftError::Randomness`].
    pub fn write(&self, name: Option<&str>, bytes: &[u8]) -> Result<String, DraftError> {
        self.prepare()?;
        let name = match name {
            Some(name) if valid_name(name) => name.to_owned(),
            _ => {
                self.make_room();
                Self::fresh_name().ok_or(DraftError::Randomness)?
            }
        };
        let temp = self.dir.join(format!("{name}.{TEMP_EXTENSION}"));
        // Never taken over: a half-written one of an earlier try is replaced.
        let _ = std::fs::remove_file(&temp);
        write_private(&temp, bytes).map_err(|_| DraftError::Io)?;
        std::fs::rename(&temp, self.copy_path(&name)).map_err(|_| {
            let _ = std::fs::remove_file(&temp);
            DraftError::Io
        })?;
        Ok(name)
    }

    /// The names of the copies, oldest first, with when each was last sealed.
    #[must_use]
    pub fn names(&self) -> Vec<(String, SystemTime)> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut found: Vec<(String, SystemTime)> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let path = entry.path();
                if path.extension()?.to_str()? != COPY_EXTENSION {
                    return None;
                }
                let name = path.file_stem()?.to_str()?.to_owned();
                let modified = entry.metadata().ok()?.modified().ok()?;
                valid_name(&name).then_some((name, modified))
            })
            .collect();
        found.sort_by_key(|(_, modified)| *modified);
        found
    }

    /// The bytes of the copy `name`.
    ///
    /// # Errors
    ///
    /// [`DraftError::Io`].
    pub fn read(&self, name: &str) -> Result<Vec<u8>, DraftError> {
        if !valid_name(name) {
            return Err(DraftError::Io);
        }
        std::fs::read(self.copy_path(name)).map_err(|_| DraftError::Io)
    }

    /// Deletes the copy `name`; one already gone is not a failure.
    pub fn remove(&self, name: &str) {
        if valid_name(name) {
            let _ = std::fs::remove_file(self.copy_path(name));
        }
    }

    /// Deletes the copies last sealed before `now` less [`RETENTION`], and the strays of
    /// writes that did not finish. The names of those deleted.
    pub fn purge(&self, now: SystemTime) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut gone = Vec::new();
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            let Some(modified) = entry
                .metadata()
                .ok()
                .and_then(|found| found.modified().ok())
            else {
                continue;
            };
            let age = now.duration_since(modified).unwrap_or_default();
            match path.extension().and_then(|extension| extension.to_str()) {
                Some(COPY_EXTENSION) if age > RETENTION => {
                    if std::fs::remove_file(&path).is_ok()
                        && let Some(name) = path.file_stem().and_then(|stem| stem.to_str())
                    {
                        gone.push(name.to_owned());
                    }
                }
                Some(TEMP_EXTENSION) if age > STRAY_RETENTION => {
                    let _ = std::fs::remove_file(&path);
                }
                _ => {}
            }
        }
        gone
    }

    /// Removes the oldest copies until one more fits in [`MAX_COPIES`].
    fn make_room(&self) {
        let names = self.names();
        let excess = (names.len() + 1).saturating_sub(MAX_COPIES);
        for (name, _) in names.into_iter().take(excess) {
            self.remove(&name);
        }
    }
}

/// Whether `name` is one this store makes: hexadecimal only, so no path can be written into
/// it.
fn valid_name(name: &str) -> bool {
    name.len() == NAME_RANDOM_BYTES * 2 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Writes `bytes` to a file that must not exist, readable by the user only.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key {
        sealvault::random::secret_key().expect("a key")
    }

    fn draft(text: &str) -> Draft {
        Draft {
            origin: Origin {
                host: "srv.example".to_owned(),
                path: b"/etc/app.conf".to_vec(),
                profile: "profile-1".to_owned(),
            },
            encoding: TextEncoding::Utf8 { bom: false },
            text: text.to_owned(),
        }
    }

    #[test]
    fn a_draft_seals_and_opens_again() {
        let key = key();
        let sealed = seal(&key, &draft("listen 80;\n")).expect("sealed");
        assert!(
            !sealed.windows(6).any(|window| window == b"listen"),
            "the text is not in the file"
        );
        assert!(
            !sealed.windows(3).any(|window| window == b"srv"),
            "nor is the host"
        );
        assert_eq!(open(&key, &sealed), Ok(draft("listen 80;\n")));
    }

    #[test]
    fn every_encoding_comes_back() {
        let key = key();
        for encoding in [
            TextEncoding::Utf8 { bom: false },
            TextEncoding::Utf8 { bom: true },
            TextEncoding::Utf16Le,
            TextEncoding::Utf16Be,
            TextEncoding::Utf32Le,
            TextEncoding::Utf32Be,
            TextEncoding::Latin1,
        ] {
            let mut kept = draft("x");
            kept.encoding = encoding;
            let sealed = seal(&key, &kept).expect("sealed");
            assert_eq!(open(&key, &sealed).expect("opened").encoding, encoding);
        }
    }

    #[test]
    fn a_changed_byte_or_a_cut_copy_is_refused() {
        let key = key();
        let sealed = seal(&key, &draft("text")).expect("sealed");
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert_eq!(open(&key, &changed), Err(DraftError::Unreadable), "{at}");
        }
        assert_eq!(
            open(&key, &sealed[..sealed.len() - 1]),
            Err(DraftError::Unreadable)
        );
        assert_eq!(open(&key, &[]), Err(DraftError::Unreadable));
    }

    #[test]
    fn another_key_opens_nothing() {
        let sealed = seal(&key(), &draft("text")).expect("sealed");
        assert_eq!(open(&key(), &sealed), Err(DraftError::Unreadable));
    }

    #[test]
    fn the_origin_is_authenticated_with_the_text() {
        let key = key();
        let sealed = seal(&key, &draft("text")).expect("sealed");
        // The tag of another origin, in this copy's header: refused before and after opening.
        let other = origin_tag(
            &key,
            &Origin {
                host: "other.example".to_owned(),
                path: b"/etc/app.conf".to_vec(),
                profile: "profile-1".to_owned(),
            },
        );
        let mut swapped = sealed.clone();
        let from = MAGIC.len() + NONCE_LEN;
        swapped[from..from + TAG_LEN].copy_from_slice(&other);
        assert_eq!(open(&key, &swapped), Err(DraftError::Unreadable));
        assert_ne!(origin_tag(&key, &draft("").origin), other);
    }

    #[test]
    fn a_text_past_the_cap_is_refused_not_cut() {
        let key = key();
        let at_cap = "a".repeat(MAX_TEXT_BYTES);
        assert!(seal(&key, &draft(&at_cap)).is_ok());
        let over = "a".repeat(MAX_TEXT_BYTES + 1);
        assert_eq!(seal(&key, &draft(&over)), Err(DraftError::TooLarge));
    }

    #[test]
    fn a_copy_is_written_read_and_removed() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().join("copies"));
        let name = store.write(None, b"one").expect("written");
        assert!(valid_name(&name));
        assert_eq!(store.read(&name), Ok(b"one".to_vec()));
        let again = store.write(Some(&name), b"two").expect("replaced");
        assert_eq!(again, name);
        assert_eq!(store.read(&name), Ok(b"two".to_vec()));
        assert_eq!(store.names().len(), 1);
        store.remove(&name);
        assert!(store.names().is_empty());
        // Gone already: not a failure.
        store.remove(&name);
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_and_the_copies_are_the_users_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().join("copies"));
        let name = store.write(None, b"x").expect("written");
        let folder = std::fs::metadata(store.folder()).expect("folder");
        assert_eq!(folder.permissions().mode() & 0o077, 0);
        let file = std::fs::metadata(store.copy_path(&name)).expect("file");
        assert_eq!(file.permissions().mode() & 0o077, 0);
    }

    #[test]
    fn a_name_that_is_not_ours_is_never_followed() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().to_path_buf());
        assert_eq!(store.read("../escape"), Err(DraftError::Io));
        store.remove("../escape");
        assert!(
            store
                .write(Some("../escape"), b"x")
                .is_ok_and(|name| valid_name(&name))
        );
    }

    #[test]
    fn a_copy_older_than_a_week_is_removed() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().to_path_buf());
        let old = store.write(None, b"old").expect("written");
        let fresh = store.write(None, b"fresh").expect("written");
        let now = SystemTime::now();
        let aged = std::fs::File::options()
            .write(true)
            .open(store.copy_path(&old))
            .expect("open");
        aged.set_modified(now - RETENTION - Duration::from_secs(60))
            .expect("aged");
        drop(aged);
        assert_eq!(store.purge(now), vec![old.clone()]);
        assert_eq!(store.names().len(), 1);
        assert_eq!(store.names()[0].0, fresh);
        assert_eq!(store.read(&old), Err(DraftError::Io));
    }

    #[test]
    fn the_count_is_bounded_and_the_oldest_goes() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().to_path_buf());
        let now = SystemTime::now();
        let mut first = None;
        for index in 0..MAX_COPIES {
            let name = store.write(None, b"x").expect("written");
            let file = std::fs::File::options()
                .write(true)
                .open(store.copy_path(&name))
                .expect("open");
            let age = u64::try_from(MAX_COPIES - index).expect("small");
            file.set_modified(now - Duration::from_secs(age * 60))
                .expect("dated");
            first.get_or_insert(name);
        }
        assert_eq!(store.names().len(), MAX_COPIES);
        store.write(None, b"one more").expect("written");
        let names = store.names();
        assert_eq!(names.len(), MAX_COPIES);
        assert!(names.iter().all(|(name, _)| Some(name) != first.as_ref()));
    }
}
