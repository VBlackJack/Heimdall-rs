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
//! here every copy is AES-256-GCM (through `sealvault`) under a key derived from one random
//! key that lives in the system's credential store, or in the vault when a master password
//! is set.
//!
//! A copy is one file with a random name in a private folder: its magic, its nonce, then the
//! sealed part. The sealed part holds the host, the path, the profile, how the file is
//! stored, the server's file as the editor last knew it, whether the pane was in sudo mode
//! and the text. The magic and the copy's name are authenticated with it, so a copy renamed
//! or moved to the name of another opens nothing. Nothing that describes a copy is ever
//! logged, and nothing of it is readable without the key.
//!
//! Accepted limit: whoever can write to the folder can put back an older copy of the same
//! name, which opens as it did; the folder is the user's own, and that is the user's access.

use std::io::Read as _;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use heimdall_core::folder_acl::RestrictError;
use heimdall_files::Fingerprint;
use sealvault::aead::{self, FreshNonce, Key, NONCE_LEN};
use zeroize::Zeroizing;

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

/// What a copy's file may hold beyond its text: the magic, the nonce, the tag and the
/// description of where the text came from. A file larger than the text's cap and this is
/// not read.
pub const COPY_OVERHEAD_BYTES: usize = 64 * 1024;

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

/// What every copy starts with, and the version of its layout.
const MAGIC: &[u8; 4] = b"HRE2";

/// What every version of the layout starts with.
const MAGIC_FAMILY: &[u8; 3] = b"HRE";

/// Version of what the sealed part holds.
const PLAIN_VERSION: u8 = 1;

/// What the key the copies are sealed under is derived with.
const SEAL_INFO: &[u8] = b"Heimdall-rs recovered edit seal v2";

/// Bytes of a length written in the sealed part.
const LENGTH_BYTES: usize = 4;

/// Bytes of a copy's name, before its hexadecimal writing.
const NAME_RANDOM_BYTES: usize = 16;

/// Where a text came from: the sealed part of its copy.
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
    /// The server's file as the editor last read or saved it: a copy put back is compared
    /// with the file as it is then.
    pub fingerprint: Fingerprint,
    /// The pane was in sudo mode: a copy goes back only into a pane that is too.
    pub sudo: bool,
    /// The text, wiped when dropped.
    pub text: Zeroizing<String>,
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
    /// The copy is not one, was cut or changed, was sealed under another key or is too large.
    Unreadable,
    /// The copy is one of another version of the layout: left alone, not deleted.
    UnknownVersion,
    /// The folder or the file could not be used.
    Io,
}

/// Whether `bytes` is a copy of another version of the layout than this one: left alone.
#[must_use]
pub fn is_other_version(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC_FAMILY) && !bytes.starts_with(MAGIC)
}

/// The key a copy is sealed under: derived from the stored one, so that the stored key
/// seals nothing itself.
fn seal_key(key: &Key) -> Key {
    sealvault::kdf::hkdf_sha256::<{ aead::KEY_LEN }>(key.as_bytes(), &[], SEAL_INFO)
}

/// What is authenticated with a copy but not sealed: its magic and its name.
fn authenticated(name: &str) -> Vec<u8> {
    let mut data = MAGIC.to_vec();
    data.extend_from_slice(name.as_bytes());
    data
}

/// Appends `field` with its length.
fn push_field(into: &mut Vec<u8>, field: &[u8]) {
    let length = u32::try_from(field.len()).unwrap_or(u32::MAX);
    into.extend_from_slice(&length.to_le_bytes());
    into.extend_from_slice(field);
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

/// Appends an optional number: a byte saying whether it is there, then it.
fn push_optional(into: &mut Vec<u8>, value: Option<u64>) {
    into.push(u8::from(value.is_some()));
    if let Some(value) = value {
        into.extend_from_slice(&value.to_le_bytes());
    }
}

fn push_fingerprint(into: &mut Vec<u8>, fingerprint: &Fingerprint) {
    push_optional(into, fingerprint.size);
    push_optional(into, fingerprint.modified.map(u64::from));
    push_optional(into, fingerprint.permissions.map(u64::from));
    let (uid, gid) = match fingerprint.uid_gid {
        Some((uid, gid)) => (Some(u64::from(uid)), Some(u64::from(gid))),
        None => (None, None),
    };
    push_optional(into, uid);
    push_optional(into, gid);
}

/// An optional number written by [`push_optional`], and what follows it.
fn take_optional(bytes: &[u8]) -> Option<(Option<u64>, &[u8])> {
    let (&present, rest) = bytes.split_first()?;
    match present {
        0 => Some((None, rest)),
        1 => {
            let (number, rest) = rest.split_at_checked(size_of::<u64>())?;
            Some((Some(u64::from_le_bytes(number.try_into().ok()?)), rest))
        }
        _ => None,
    }
}

fn take_fingerprint(bytes: &[u8]) -> Option<(Fingerprint, &[u8])> {
    let (size, rest) = take_optional(bytes)?;
    let (modified, rest) = take_optional(rest)?;
    let (permissions, rest) = take_optional(rest)?;
    let (uid, rest) = take_optional(rest)?;
    let (gid, rest) = take_optional(rest)?;
    let narrow = |value: Option<u64>| value.map(u32::try_from).transpose().ok();
    Some((
        Fingerprint {
            size,
            modified: narrow(modified)?,
            permissions: narrow(permissions)?,
            uid_gid: match (narrow(uid)?, narrow(gid)?) {
                (Some(uid), Some(gid)) => Some((uid, gid)),
                _ => None,
            },
        },
        rest,
    ))
}

/// `draft` as the bytes of the copy `name`, sealed under `key`.
///
/// # Errors
///
/// [`DraftError::TooLarge`], or [`DraftError::Randomness`].
pub fn seal(key: &Key, name: &str, draft: &Draft) -> Result<Vec<u8>, DraftError> {
    if draft.text.len() > MAX_TEXT_BYTES {
        return Err(DraftError::TooLarge);
    }
    let mut plain = Zeroizing::new(vec![
        PLAIN_VERSION,
        encoding_code(draft.encoding),
        u8::from(draft.sudo),
    ]);
    push_fingerprint(&mut plain, &draft.fingerprint);
    push_field(&mut plain, draft.origin.host.as_bytes());
    push_field(&mut plain, &draft.origin.path);
    push_field(&mut plain, draft.origin.profile.as_bytes());
    plain.extend_from_slice(draft.text.as_bytes());
    let nonce = FreshNonce::random().map_err(|_| DraftError::Randomness)?;
    let nonce_bytes = nonce.bytes();
    let sealed = aead::seal(&seal_key(key), nonce, &plain, &authenticated(name))
        .map_err(|_| DraftError::Unreadable)?;
    let mut file = MAGIC.to_vec();
    file.extend_from_slice(&nonce_bytes);
    file.extend_from_slice(&sealed);
    Ok(file)
}

/// The draft sealed in `bytes`, the copy `name`, opened with `key`.
///
/// # Errors
///
/// [`DraftError::UnknownVersion`] for a copy of another version of the layout, and
/// [`DraftError::Unreadable`] for anything else that is not a copy of this name sealed under
/// `key`, whole and unchanged: one answer for all.
pub fn open(key: &Key, name: &str, bytes: &[u8]) -> Result<Draft, DraftError> {
    let header = MAGIC.len() + NONCE_LEN;
    if bytes.len() < header || !bytes.starts_with(MAGIC_FAMILY) {
        return Err(DraftError::Unreadable);
    }
    if &bytes[..MAGIC.len()] != MAGIC {
        return Err(DraftError::UnknownVersion);
    }
    let nonce: [u8; NONCE_LEN] = bytes[MAGIC.len()..header]
        .try_into()
        .map_err(|_| DraftError::Unreadable)?;
    let plain = aead::open(
        &seal_key(key),
        &nonce,
        &bytes[header..],
        &authenticated(name),
    )
    .map_err(|_| DraftError::Unreadable)?;
    parse(plain.as_bytes()).ok_or(DraftError::Unreadable)
}

/// What the sealed part holds, read back.
fn parse(plain: &[u8]) -> Option<Draft> {
    let (&version, rest) = plain.split_first()?;
    if version != PLAIN_VERSION {
        return None;
    }
    let (&code, rest) = rest.split_first()?;
    let encoding = encoding_of(code)?;
    let (&sudo, rest) = rest.split_first()?;
    let (fingerprint, rest) = take_fingerprint(rest)?;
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
        fingerprint,
        sudo: sudo != 0,
        text: Zeroizing::new(String::from_utf8(rest.to_vec()).ok()?),
    })
}

/// The field at the start of `bytes`, and what follows it.
fn take_field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_at_checked(LENGTH_BYTES)?;
    let length = usize::try_from(u32::from_le_bytes(length.try_into().ok()?)).ok()?;
    rest.split_at_checked(length)
}

/// The folder the copies are kept in.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
    /// Set once the folder is restricted to the user: that runs a program on Windows, so it
    /// is not run again, a lock least of all.
    restricted: Arc<AtomicBool>,
}

impl Store {
    /// A store in `dir`; nothing is made until a copy is written.
    #[must_use]
    pub fn in_folder(dir: PathBuf) -> Self {
        Self {
            dir,
            restricted: Arc::default(),
        }
    }

    /// The folder.
    #[must_use]
    pub fn folder(&self) -> &Path {
        &self.dir
    }

    /// Makes the folder, or finds it, the user's own only.
    fn prepare(&self) -> Result<(), DraftError> {
        self.prepare_by(heimdall_core::folder_acl::restrict)
    }

    /// [`Store::prepare`], the folder restricted by `restrict` the first time only.
    fn prepare_by(
        &self,
        restrict: impl FnOnce(&Path) -> Result<(), RestrictError>,
    ) -> Result<(), DraftError> {
        // A folder made now is a new one, whatever was restricted before it was removed.
        if !self.dir.exists() {
            self.restricted.store(false, Ordering::Release);
        }
        make_private_folder(&self.dir).map_err(|_| DraftError::Io)?;
        crate::external_edit::private_base(&self.dir).map_err(|_| DraftError::Io)?;
        if self.restricted.load(Ordering::Acquire) {
            return Ok(());
        }
        // Windows: restricted to the user, the Administrators and SYSTEM, as the edit folders.
        restrict(&self.dir).map_err(|error| {
            log::warn!("the folder of the recovered edits is not restricted: {error}");
            DraftError::Io
        })?;
        self.restricted.store(true, Ordering::Release);
        Ok(())
    }

    /// A new name for a copy: random, saying nothing of what it holds.
    #[must_use]
    pub fn new_name() -> Option<String> {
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

    /// Writes the copy `name` as `bytes`, replacing what it held. A new copy removes the
    /// oldest ones past [`MAX_COPIES`].
    ///
    /// # Errors
    ///
    /// [`DraftError::Io`].
    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<(), DraftError> {
        if !valid_name(name) {
            return Err(DraftError::Io);
        }
        self.prepare()?;
        if !self.copy_path(name).exists() {
            self.make_room();
        }
        let temp = self.dir.join(format!("{name}.{TEMP_EXTENSION}"));
        // Never taken over: a half-written one of an earlier try is replaced.
        let _ = std::fs::remove_file(&temp);
        write_private(&temp, bytes).map_err(|_| DraftError::Io)?;
        std::fs::rename(&temp, self.copy_path(name)).map_err(|_| {
            let _ = std::fs::remove_file(&temp);
            DraftError::Io
        })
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
    /// [`DraftError::Unreadable`] for a file larger than a copy can be, which is not read;
    /// [`DraftError::Io`] otherwise.
    pub fn read(&self, name: &str) -> Result<Vec<u8>, DraftError> {
        if !valid_name(name) {
            return Err(DraftError::Io);
        }
        let path = self.copy_path(name);
        let most = u64::try_from(MAX_TEXT_BYTES + COPY_OVERHEAD_BYTES).unwrap_or(u64::MAX);
        // Only a regular file is opened: a link, a pipe or a device is not a copy, and
        // opening a pipe would wait for a writer.
        let listed = std::fs::symlink_metadata(&path).map_err(|_| DraftError::Io)?;
        if !listed.is_file() {
            return Err(DraftError::Unreadable);
        }
        let file = std::fs::File::open(&path).map_err(|_| DraftError::Io)?;
        let opened = file.metadata().map_err(|_| DraftError::Io)?;
        if !opened.is_file() || opened.len() > most {
            return Err(DraftError::Unreadable);
        }
        // Never more than the cap, whatever the file has grown to since.
        let mut bytes = Vec::new();
        file.take(most + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| DraftError::Io)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > most {
            return Err(DraftError::Unreadable);
        }
        Ok(bytes)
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
            // Only what this store makes: nothing else in the folder is touched.
            let Some(stem) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .filter(|stem| valid_name(stem))
            else {
                continue;
            };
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
                    if std::fs::remove_file(&path).is_ok() {
                        gone.push(stem.to_owned());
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

/// Makes `dir`, and what leads to it, readable by its owner alone where the mode says so.
fn make_private_folder(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Whether `name` is one this store makes: lowercase hexadecimal only, so no path can be
/// written into it.
fn valid_name(name: &str) -> bool {
    name.len() == NAME_RANDOM_BYTES * 2
        && name
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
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

    const NAME: &str = "00112233445566778899aabbccddeeff";
    const OTHER_NAME: &str = "ffeeddccbbaa99887766554433221100";

    fn key() -> Key {
        sealvault::random::secret_key().expect("a key")
    }

    fn fingerprint() -> Fingerprint {
        Fingerprint {
            size: Some(11),
            modified: Some(1_700_000_000),
            permissions: Some(0o100_644),
            uid_gid: Some((1000, 1000)),
        }
    }

    fn draft(text: &str) -> Draft {
        Draft {
            origin: Origin {
                host: "srv.example".to_owned(),
                path: b"/etc/app.conf".to_vec(),
                profile: "profile-1".to_owned(),
            },
            encoding: TextEncoding::Utf8 { bom: false },
            fingerprint: fingerprint(),
            sudo: true,
            text: Zeroizing::new(text.to_owned()),
        }
    }

    fn named(store: &Store, bytes: &[u8]) -> String {
        let name = Store::new_name().expect("a name");
        store.write(&name, bytes).expect("written");
        name
    }

    #[test]
    fn a_draft_seals_and_opens_again() {
        let key = key();
        let sealed = seal(&key, NAME, &draft("listen 80;\n")).expect("sealed");
        assert!(
            !sealed.windows(6).any(|window| window == b"listen"),
            "the text is not in the file"
        );
        assert!(
            !sealed.windows(3).any(|window| window == b"srv"),
            "nor is the host"
        );
        assert_eq!(open(&key, NAME, &sealed), Ok(draft("listen 80;\n")));
    }

    #[test]
    fn the_server_file_and_the_sudo_mode_come_back() {
        let key = key();
        let sealed = seal(&key, NAME, &draft("x")).expect("sealed");
        let back = open(&key, NAME, &sealed).expect("opened");
        assert_eq!(back.fingerprint, fingerprint());
        assert!(back.sudo);
        let mut bare = draft("x");
        bare.fingerprint = Fingerprint {
            size: None,
            modified: None,
            permissions: None,
            uid_gid: None,
        };
        bare.sudo = false;
        let sealed = seal(&key, NAME, &bare).expect("sealed");
        assert_eq!(open(&key, NAME, &sealed), Ok(bare));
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
            let sealed = seal(&key, NAME, &kept).expect("sealed");
            assert_eq!(
                open(&key, NAME, &sealed).expect("opened").encoding,
                encoding
            );
        }
    }

    #[test]
    fn a_changed_byte_or_a_cut_copy_is_refused() {
        let key = key();
        let sealed = seal(&key, NAME, &draft("text")).expect("sealed");
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(open(&key, NAME, &changed).is_err(), "{at}");
        }
        assert_eq!(
            open(&key, NAME, &sealed[..sealed.len() - 1]),
            Err(DraftError::Unreadable)
        );
        assert_eq!(open(&key, NAME, &[]), Err(DraftError::Unreadable));
    }

    #[test]
    fn another_key_opens_nothing() {
        let sealed = seal(&key(), NAME, &draft("text")).expect("sealed");
        assert_eq!(open(&key(), NAME, &sealed), Err(DraftError::Unreadable));
    }

    #[test]
    fn a_copy_renamed_to_another_name_opens_nothing() {
        let key = key();
        let sealed = seal(&key, NAME, &draft("text")).expect("sealed");
        assert_eq!(open(&key, OTHER_NAME, &sealed), Err(DraftError::Unreadable));
    }

    #[test]
    fn another_version_of_the_layout_is_told_from_garbage() {
        let key = key();
        let mut later = b"HRE9".to_vec();
        later.extend_from_slice(&[0; 64]);
        assert_eq!(open(&key, NAME, &later), Err(DraftError::UnknownVersion));
        assert_eq!(
            open(&key, NAME, b"garbage garbage garbage garbage"),
            Err(DraftError::Unreadable)
        );
        // The first copies of this feature: another version, left alone.
        let mut first = b"HRE1".to_vec();
        first.extend_from_slice(&[0; 64]);
        assert_eq!(open(&key, NAME, &first), Err(DraftError::UnknownVersion));
    }

    #[test]
    fn a_text_past_the_cap_is_refused_not_cut() {
        let key = key();
        let at_cap = "a".repeat(MAX_TEXT_BYTES);
        assert!(seal(&key, NAME, &draft(&at_cap)).is_ok());
        let over = "a".repeat(MAX_TEXT_BYTES + 1);
        assert_eq!(seal(&key, NAME, &draft(&over)), Err(DraftError::TooLarge));
    }

    #[test]
    fn a_copy_is_written_read_and_removed() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().join("copies"));
        let name = named(&store, b"one");
        assert!(valid_name(&name));
        assert_eq!(store.read(&name), Ok(b"one".to_vec()));
        store.write(&name, b"two").expect("replaced");
        assert_eq!(store.read(&name), Ok(b"two".to_vec()));
        assert_eq!(store.names().len(), 1);
        store.remove(&name);
        assert!(store.names().is_empty());
        // Gone already: not a failure.
        store.remove(&name);
    }

    #[test]
    fn a_file_too_large_to_be_a_copy_is_not_read() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().to_path_buf());
        let name = named(&store, &vec![0; MAX_TEXT_BYTES + COPY_OVERHEAD_BYTES + 1]);
        assert_eq!(store.read(&name), Err(DraftError::Unreadable));
        let name = named(&store, &vec![0; MAX_TEXT_BYTES + COPY_OVERHEAD_BYTES]);
        assert!(store.read(&name).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_and_the_copies_are_the_users_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().join("copies"));
        let name = named(&store, b"x");
        let folder = std::fs::metadata(store.folder()).expect("folder");
        assert_eq!(folder.permissions().mode() & 0o077, 0);
        let file = std::fs::metadata(store.copy_path(&name)).expect("file");
        assert_eq!(file.permissions().mode() & 0o077, 0);
    }

    #[test]
    fn the_folder_is_restricted_once() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().join("copies"));
        let mut runs = 0;
        for _ in 0..3 {
            store
                .prepare_by(|_| {
                    runs += 1;
                    Ok(())
                })
                .expect("prepared");
        }
        assert_eq!(runs, 1);
        // A failure is not remembered: the next write tries again.
        let again = Store::in_folder(dir.path().join("more"));
        let refused =
            again.prepare_by(|_| Err(RestrictError::NotMade(io::Error::other("refused"))));
        assert_eq!(refused, Err(DraftError::Io));
        assert!(again.prepare_by(|_| Ok(())).is_ok());
    }

    #[test]
    fn a_folder_made_again_is_restricted_again() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().join("copies"));
        let mut runs = 0;
        let mut count = |_: &Path| {
            runs += 1;
            Ok(())
        };
        store.prepare_by(&mut count).expect("prepared");
        std::fs::remove_dir_all(store.folder()).expect("removed");
        store.prepare_by(&mut count).expect("prepared");
        assert_eq!(runs, 2);
    }

    #[test]
    fn only_lowercase_hexadecimal_names_are_ours() {
        assert!(valid_name(NAME));
        assert!(!valid_name(&NAME.to_uppercase()));
        assert!(!valid_name("../escape"));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_device_is_not_read() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().to_path_buf());
        std::os::unix::fs::symlink("/dev/zero", store.copy_path(NAME)).expect("link");
        assert_eq!(store.read(NAME), Err(DraftError::Unreadable));
    }

    #[test]
    fn a_name_that_is_not_ours_is_never_followed() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().to_path_buf());
        assert_eq!(store.read("../escape"), Err(DraftError::Io));
        store.remove("../escape");
        assert_eq!(store.write("../escape", b"x"), Err(DraftError::Io));
    }

    #[test]
    fn the_purge_touches_only_what_the_store_makes() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().to_path_buf());
        store.prepare_by(|_| Ok(())).expect("prepared");
        let foreign = dir.path().join("notes.hrec");
        std::fs::write(&foreign, b"mine").expect("written");
        let aged = std::fs::File::options()
            .write(true)
            .open(&foreign)
            .expect("open");
        let now = SystemTime::now();
        aged.set_modified(now - RETENTION - Duration::from_secs(60))
            .expect("aged");
        drop(aged);
        assert!(store.purge(now).is_empty());
        assert!(foreign.exists());
    }

    #[test]
    fn a_copy_older_than_a_week_is_removed() {
        let dir = tempfile::tempdir().expect("folder");
        let store = Store::in_folder(dir.path().to_path_buf());
        let old = named(&store, b"old");
        let fresh = named(&store, b"fresh");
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
            let name = named(&store, b"x");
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
        named(&store, b"one more");
        let names = store.names();
        assert_eq!(names.len(), MAX_COPIES);
        assert!(names.iter().all(|(name, _)| Some(name) != first.as_ref()));
    }
}
