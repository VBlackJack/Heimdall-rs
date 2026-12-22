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

//! The vault: a file of named secrets sealed with a password, built on [`crate::kdf`],
//! [`crate::aead`] and [`crate::random`].
//!
//! - The password gives a key-encryption key through Argon2id; its cost is written in the
//!   file, and a file asking for less than [`KdfParams::FLOOR`] or more than
//!   [`KdfParams::CEILING`] is refused before the derivation runs.
//! - A random data key, wrapped by that key with AES-256-GCM, seals the whole body with
//!   AES-256-GCM: names, values and their number are hidden, and no entry can be moved or
//!   swapped without breaking the seal. Changing the password wraps the same data key again.
//! - Every header byte is authenticated, each use under its own context string, and every
//!   encryption takes a fresh random nonce.
//! - Whatever is wrong (the password, a changed byte, a cut file) is one [`VaultError::Unreadable`]:
//!   nothing tells which, and nothing is ever read as an empty vault.
//! - The data key itself opens the vault too, without the password ([`Vault::open_with_data_key`]):
//!   a copy kept elsewhere under another lock, Windows Hello for one. The file is the same
//!   either way, and changing the password keeps that copy good, the data key being the same.
//!
//! What it does not do: anyone who can copy the file can try passwords offline, at the
//! Argon2id cost, as often as they like; and without `unsafe`, keys and secrets can reach
//! swap or a crash dump while the vault is open. Keep it open briefly.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::Error;
use crate::aead::{self, FreshNonce};
use crate::body;
use crate::format::{Header, KEY_LEN, NONCE_LEN, SALT_LEN};
use crate::kdf::{self, KdfParams};
use crate::random;
use crate::secret::SecretKey;

/// Bytes of the data key, as [`Vault::data_key`] gives it and [`Vault::open_with_data_key`]
/// takes it.
pub const DATA_KEY_LEN: usize = KEY_LEN;

/// Context of the data key's wrapping, so no other sealing can pass for it.
const WRAP_CONTEXT: &[u8] = b"sealvault v1 data key";

/// Context of the body's sealing.
const BODY_CONTEXT: &[u8] = b"sealvault v1 body";

/// Extension added to the vault's file name for the copy kept before each save.
const BACKUP_SUFFIX: &str = ".bak";

/// Why a vault could not be used.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    /// The file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// File or folder concerned.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// A vault is already there: creating one would replace it.
    #[error("{0}: a vault is already there")]
    AlreadyExists(PathBuf),
    /// Wrong password, or a file that is not a vault, has been changed, or was cut short:
    /// deliberately one answer.
    #[error("the vault cannot be opened with this password")]
    Unreadable,
    /// The operating system gave no random bytes.
    #[error("no random bytes: {0}")]
    Randomness(String),
}

impl VaultError {
    /// A failure of the cryptography as the vault reports it: no randomness is said as
    /// such, and anything else is the one [`VaultError::Unreadable`].
    fn from_crypto(error: Error) -> Self {
        match error {
            Error::Randomness(reason) => Self::Randomness(reason),
            Error::KeyLength { .. }
            | Error::Unauthentic
            | Error::KdfParameters
            | Error::Encoding(_) => Self::Unreadable,
        }
    }
}

/// An open vault: its secrets in memory, sealed again on [`Vault::save`].
pub struct Vault {
    path: PathBuf,
    params: KdfParams,
    salt: [u8; SALT_LEN],
    wrap_nonce: [u8; NONCE_LEN],
    wrapped_key: Vec<u8>,
    /// On the heap: the vault moved, only the pointer is copied.
    data_key: SecretKey<KEY_LEN>,
    entries: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Neither keys, nor values, nor names.
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Creates an empty vault at `path`, sealed with `password`, and saves it.
    ///
    /// # Errors
    ///
    /// [`VaultError::AlreadyExists`] when a file is there, [`VaultError::Io`] when it cannot
    /// be written, [`VaultError::Randomness`].
    pub fn create(path: impl Into<PathBuf>, password: &[u8]) -> Result<Self, VaultError> {
        Self::create_with(path.into(), password, KdfParams::FLOOR)
    }

    fn create_with(path: PathBuf, password: &[u8], params: KdfParams) -> Result<Self, VaultError> {
        if path.exists() {
            return Err(VaultError::AlreadyExists(path));
        }
        let data_key = random::secret_key().map_err(VaultError::from_crypto)?;
        let mut vault = Self {
            path,
            params,
            salt: [0; SALT_LEN],
            wrap_nonce: [0; NONCE_LEN],
            wrapped_key: Vec::new(),
            data_key,
            entries: BTreeMap::new(),
        };
        vault.wrap(password)?;
        vault.save()?;
        Ok(vault)
    }

    /// Opens the vault at `path` with `password`.
    ///
    /// # Errors
    ///
    /// [`VaultError::Unreadable`] for a wrong password or a file that is not an intact vault,
    /// [`VaultError::Io`] when it cannot be read.
    pub fn open(path: impl Into<PathBuf>, password: &[u8]) -> Result<Self, VaultError> {
        let path = path.into();
        let bytes = read(&path)?;
        let (header, sealed_body) = Header::parse(&bytes).ok_or(VaultError::Unreadable)?;
        // Before the derivation: a file must not choose a weak one, nor one that exhausts.
        if !header.params.is_acceptable() {
            return Err(VaultError::Unreadable);
        }
        let wrapping_key = kdf::argon2id(password, &header.salt, &header.params)
            .map_err(VaultError::from_crypto)?;
        let data_key = aead::open(
            &wrapping_key,
            &header.wrap_nonce,
            &header.wrapped_key,
            &[
                WRAP_CONTEXT,
                &Header::wrap_authenticated_for(&header.params, &header.salt, &header.wrap_nonce),
            ]
            .concat(),
        )
        .map_err(VaultError::from_crypto)?;
        let key = SecretKey::from_slice(data_key.as_bytes()).map_err(VaultError::from_crypto)?;
        Self::unsealed(path, header, sealed_body, key)
    }

    /// Opens the vault at `path` with its data key, as [`Vault::data_key`] gave it, instead
    /// of the password: no derivation runs. The whole header is authenticated by the body's
    /// seal, so a key of another vault, a changed byte or a cut file is
    /// [`VaultError::Unreadable`], as for a wrong password. The vault opened is the same: the
    /// password still seals it again, and saving keeps its wrapping.
    ///
    /// # Errors
    ///
    /// [`VaultError::Unreadable`], [`VaultError::Io`].
    pub fn open_with_data_key(
        path: impl Into<PathBuf>,
        data_key: &[u8; DATA_KEY_LEN],
    ) -> Result<Self, VaultError> {
        let path = path.into();
        let bytes = read(&path)?;
        let (header, sealed_body) = Header::parse(&bytes).ok_or(VaultError::Unreadable)?;
        // The same file only: one the password path would refuse is refused here too.
        if !header.params.is_acceptable() {
            return Err(VaultError::Unreadable);
        }
        Self::unsealed(path, header, sealed_body, SecretKey::from_array(data_key))
    }

    /// The vault of `header`, its body unsealed with `data_key`.
    fn unsealed(
        path: PathBuf,
        header: Header,
        sealed_body: &[u8],
        data_key: SecretKey<KEY_LEN>,
    ) -> Result<Self, VaultError> {
        let plain = aead::open(
            &data_key,
            &header.body_nonce,
            sealed_body,
            &[BODY_CONTEXT, &header.to_bytes()].concat(),
        )
        .map_err(VaultError::from_crypto)?;
        let entries = body::decode(plain.as_bytes()).ok_or(VaultError::Unreadable)?;
        Ok(Self {
            path,
            params: header.params,
            salt: header.salt,
            wrap_nonce: header.wrap_nonce,
            wrapped_key: header.wrapped_key,
            data_key,
            entries,
        })
    }

    /// A copy of the data key, for [`Vault::open_with_data_key`]: whoever holds it opens
    /// this vault, whatever its password becomes, until a new vault replaces it. Written
    /// straight onto the heap, so moving it copies only the pointer, and zeroed when dropped;
    /// kept only under another lock, and dropped as soon as it is.
    #[must_use]
    pub fn data_key(&self) -> Box<Zeroizing<[u8; DATA_KEY_LEN]>> {
        let mut key = Box::new(Zeroizing::new([0; DATA_KEY_LEN]));
        key.copy_from_slice(self.data_key.as_bytes());
        key
    }

    /// The secret named `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.entries.get(name).map(|value| value.as_slice())
    }

    /// Sets the secret named `name`; saved on [`Vault::save`].
    pub fn set(&mut self, name: impl Into<String>, secret: impl Into<Vec<u8>>) {
        self.entries
            .insert(name.into(), Zeroizing::new(secret.into()));
    }

    /// Removes the secret named `name`; whether it was there.
    pub fn remove(&mut self, name: &str) -> bool {
        self.entries.remove(name).is_some()
    }

    /// Whether a secret is named `name`, without reading it.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// Sets each named secret to its value, or removes it for `None`, in order, and saves
    /// once: all or nothing. When the save fails, every entry is as it was before.
    ///
    /// # Errors
    ///
    /// As [`Vault::save`].
    pub fn write(&mut self, changes: &[(&str, Option<&[u8]>)]) -> Result<(), VaultError> {
        let mut previous = Vec::with_capacity(changes.len());
        for &(name, value) in changes {
            let value = value.map(|value| Zeroizing::new(value.to_vec()));
            previous.push((name, self.replace(name, value)));
        }
        let saved = self.save();
        if saved.is_err() {
            // Moved back, last first: a name changed twice ends as it began.
            for (name, before) in previous.into_iter().rev() {
                self.replace(name, before);
            }
        }
        saved
    }

    /// Puts `value` at `name`, or nothing for `None`; what was there.
    fn replace(
        &mut self,
        name: &str,
        value: Option<Zeroizing<Vec<u8>>>,
    ) -> Option<Zeroizing<Vec<u8>>> {
        match value {
            Some(value) => self.entries.insert(name.to_owned(), value),
            None => self.entries.remove(name),
        }
    }

    /// Names of the secrets, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Seals the vault again with `password`: a new salt and a new wrapping of the same data
    /// key, saved at once. The old password no longer opens it.
    ///
    /// # Errors
    ///
    /// [`VaultError::Io`], [`VaultError::Randomness`]; the file is then unchanged.
    pub fn change_password(&mut self, password: &[u8]) -> Result<(), VaultError> {
        let before = (self.salt, self.wrap_nonce, self.wrapped_key.clone());
        self.wrap(password)?;
        if let Err(error) = self.save() {
            (self.salt, self.wrap_nonce, self.wrapped_key) = before;
            return Err(error);
        }
        Ok(())
    }

    /// Writes the vault, sealed under a fresh nonce. The file is replaced whole, never left
    /// half written, and the previous one is kept beside it with `.bak` added to its name.
    ///
    /// # Errors
    ///
    /// [`VaultError::Io`], [`VaultError::Randomness`].
    pub fn save(&self) -> Result<(), VaultError> {
        let body_nonce = FreshNonce::random().map_err(VaultError::from_crypto)?;
        let header = Header {
            params: self.params,
            salt: self.salt,
            wrap_nonce: self.wrap_nonce,
            wrapped_key: self.wrapped_key.clone(),
            body_nonce: body_nonce.bytes(),
        };
        let header_bytes = header.to_bytes();
        let plain = body::encode(&self.entries);
        let sealed = aead::seal(
            &self.data_key,
            body_nonce,
            &plain,
            &[BODY_CONTEXT, &header_bytes].concat(),
        )
        .map_err(VaultError::from_crypto)?;
        self.write(&[header_bytes.as_slice(), &sealed].concat())
    }

    /// A new salt, a key derived from `password` with it, and the data key wrapped by it.
    fn wrap(&mut self, password: &[u8]) -> Result<(), VaultError> {
        let salt: [u8; SALT_LEN] = random::array().map_err(VaultError::from_crypto)?;
        let wrap_nonce = FreshNonce::random().map_err(VaultError::from_crypto)?;
        let wrap_nonce_bytes: [u8; NONCE_LEN] = wrap_nonce.bytes();
        let wrapping_key =
            kdf::argon2id(password, &salt, &self.params).map_err(VaultError::from_crypto)?;
        let authenticated = Header::wrap_authenticated_for(&self.params, &salt, &wrap_nonce_bytes);
        self.wrapped_key = aead::seal(
            &wrapping_key,
            wrap_nonce,
            self.data_key.as_bytes(),
            &[WRAP_CONTEXT, &authenticated].concat(),
        )
        .map_err(VaultError::from_crypto)?;
        self.salt = salt;
        self.wrap_nonce = wrap_nonce_bytes;
        Ok(())
    }

    fn write(&self, bytes: &[u8]) -> Result<(), VaultError> {
        let io_error = |path: &Path| {
            let path = path.to_owned();
            move |source| VaultError::Io { path, source }
        };
        let dir = self
            .path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(dir).map_err(io_error(dir))?;
        if self.path.exists() {
            let backup = backup_path(&self.path);
            fs::copy(&self.path, &backup).map_err(io_error(&backup))?;
        }
        let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(io_error(dir))?;
        temp.write_all(bytes).map_err(io_error(temp.path()))?;
        temp.as_file().sync_all().map_err(io_error(temp.path()))?;
        rename_over(temp, &self.path).map_err(io_error(&self.path))
    }
}

/// Renames the written and synced `temp` over `target`, the temporary file removed when the
/// rename fails.
///
/// Through [`fs::rename`], not `NamedTempFile::persist`: on Windows persist is a bare
/// `MoveFileExW`, which refuses to replace a file any other program holds open (an editor, an
/// antivirus, a backup or sync client), while std retries a refused move as a rename with
/// POSIX semantics (`FileRenameInfoEx`), which replaces a file opened with delete sharing.
/// The C# save does the same (`PosixFileReplace.TryReplace`), and so does the profile store
/// (`heimdall-core`, `store::rename_over`). On Unix both are the same `rename(2)`, followed
/// here by a sync of the folder so the new name survives a power cut.
fn rename_over(temp: tempfile::NamedTempFile, target: &Path) -> io::Result<()> {
    // The handle stays open until the rename is done, as persist kept it: closed earlier, an
    // antivirus scanning the file on close could hold it without delete sharing and fail the
    // move. Opened with every sharing flag, it never blocks the rename itself.
    let (file, path) = temp.into_parts();
    // Kept, the path is no longer removed on drop: the rename below moves it away, and the
    // failure path removes it by hand. A failed keep drops it, which removes it.
    let kept = path.keep().map_err(|error| error.error)?;
    let renamed = fs::rename(&kept, target);
    drop(file);
    if renamed.is_err() {
        // Best effort: the rename's error is the one the caller needs.
        let _ = fs::remove_file(&kept);
    }
    #[cfg(unix)]
    if renamed.is_ok() {
        // Best effort too: the vault is already replaced, a folder that cannot be synced
        // (some network file systems) must not report the save as failed.
        let dir = target
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let _ = fs::File::open(dir).and_then(|dir| dir.sync_all());
    }
    renamed
}

/// Where the copy of the previous file goes.
#[must_use]
pub fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(BACKUP_SUFFIX);
    path.with_file_name(name)
}

/// The bytes of the file at `path`.
fn read(path: &Path) -> Result<Vec<u8>, VaultError> {
    fs::read(path).map_err(|source| VaultError::Io {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{KdfParams, Vault, VaultError};

    const PASSWORD: &[u8] = b"correct horse battery staple";

    /// Makes `changes` in a vault of the entries `a` and `b` while nothing can be written,
    /// checks that both are as before, then that a later save keeps them.
    fn a_failed_write_keeps_the_old_values(changes: &[(&str, Option<&[u8]>)]) {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("secrets.svlt");
        let mut vault = Vault::create(&path, PASSWORD).expect("created");
        vault
            .write(&[
                ("a", Some(b"first".as_slice())),
                ("b", Some(b"second".as_slice())),
            ])
            .expect("written");
        // A file where the folder should be: the save cannot write there.
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"").expect("blocker");
        vault.path = blocker.join("secrets.svlt");
        assert!(matches!(vault.write(changes), Err(VaultError::Io { .. })));
        holds_the_old_values(&vault);
        vault.path.clone_from(&path);
        vault.save().expect("saved");
        holds_the_old_values(&Vault::open(&path, PASSWORD).expect("opens"));
    }

    fn holds_the_old_values(vault: &Vault) {
        assert_eq!(vault.names().collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(vault.get("a"), Some(b"first".as_slice()));
        assert_eq!(vault.get("b"), Some(b"second".as_slice()));
    }

    #[test]
    fn a_failed_save_puts_a_replaced_entry_back() {
        a_failed_write_keeps_the_old_values(&[("a", Some(b"new".as_slice()))]);
    }

    #[test]
    fn a_failed_save_puts_a_removed_entry_back() {
        a_failed_write_keeps_the_old_values(&[("a", None)]);
    }

    #[test]
    fn a_failed_save_puts_back_a_name_changed_twice_and_drops_an_added_one() {
        a_failed_write_keeps_the_old_values(&[
            ("a", Some(b"new".as_slice())),
            ("a", None),
            ("c", Some(b"added".as_slice())),
            ("c", Some(b"again".as_slice())),
        ]);
    }

    #[test]
    fn a_written_batch_is_on_disk_and_contains_says_what_is_there() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("secrets.svlt");
        let mut vault = Vault::create(&path, PASSWORD).expect("created");
        vault
            .write(&[
                ("a", Some(b"first".as_slice())),
                ("b", Some(b"".as_slice())),
            ])
            .expect("written");
        vault.write(&[("a", None)]).expect("removed");
        for vault in [&vault, &Vault::open(&path, PASSWORD).expect("opens")] {
            assert!(!vault.contains("a"));
            assert!(vault.contains("b"));
        }
    }

    #[test]
    fn a_file_asking_for_a_weak_derivation_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("weak.svlt");
        // Derivable at all, but under the vault's floor: sealed properly, so only the
        // floor check can refuse it.
        let weak = KdfParams::MINIMUM;
        assert!(!weak.is_acceptable());
        Vault::create_with(path.clone(), b"pw", weak).expect("written");
        assert!(matches!(
            Vault::open(&path, b"pw"),
            Err(VaultError::Unreadable)
        ));
    }
}
