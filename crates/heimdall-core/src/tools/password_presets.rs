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

//! What the Password Generator keeps between runs, as the C# `PasswordPreset`
//! (`PasswordGeneratorViewModel.cs:40-98`) and `PasswordPresetStorage`
//! (`PasswordPresetStorage.cs:35-178`): the presets the user named, whether the tool reopens
//! where it was left, and where that was, in `password-presets.json`.
//!
//! The file is the C#'s JSON, its property names and its defaults, so a preset written by
//! the C# reads here. It lives beside the profiles, in the configuration folder restricted to
//! the user on Windows, written with mode 0600 on Unix.
//!
//! While a master password is set the file is sealed with the vault's key (AES-256-GCM
//! through `sealvault`, under a key derived from the vault's data key); without one it stays
//! plain JSON. The C# seals with the vault's key or else the Windows account's (DPAPI); there
//! is no DPAPI here, and a file the C# sealed is not read (it is left as it is, reported
//! unreadable). As in the C#, a sealed file is told from a plain one by its first byte, which
//! is never `{` or `[`, and a plain file found while the vault is on is read and written back
//! sealed. The data key does not change when the master password does, so a change of
//! password leaves the file readable; enabling and disabling the vault seal and unseal it
//! ([`seal_existing`], [`unseal_existing`]).

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sealvault::aead::{self, FreshNonce, Key, NONCE_LEN};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::password_rules::DEFAULT_CASE_BLOCKS;
use super::private_file;

/// The file's name, as the C# `PresetsFileName`.
pub const PRESETS_FILE_NAME: &str = "password-presets.json";

/// The byte order mark a file may start with, as the C# `ByteOrderMark`.
const BYTE_ORDER_MARK: char = '\u{feff}';

/// What every sealed presets file starts with, and the version of its layout. Distinct from
/// the recovered edits' `HRE2`: a file of one kind never opens as the other.
const SEALED_MAGIC: &[u8; 4] = b"HRP1";

/// What every version of the sealed layout starts with.
const SEALED_FAMILY: &[u8; 3] = b"HRP";

/// What the key the file is sealed under is derived with from the vault's data key.
const SEAL_INFO: &[u8] = b"Heimdall-rs password presets seal v1";

/// The default length of a random password, as the C#'s 24.
pub const DEFAULT_LENGTH: i32 = 24;

/// The default length of a syllable password, as the C#'s 16.
pub const DEFAULT_SYLLABLE_LENGTH: i32 = 16;

/// The default word count, as the C#'s 4.
pub const DEFAULT_WORD_COUNT: i32 = 4;

/// The default separator of a passphrase, as the C# `DefaultPassphraseSeparator`.
pub const DEFAULT_PASSPHRASE_SEPARATOR: &str = "-";

fn yes() -> bool {
    true
}
fn default_length() -> i32 {
    DEFAULT_LENGTH
}
fn default_syllable_length() -> i32 {
    DEFAULT_SYLLABLE_LENGTH
}
fn two() -> i32 {
    2
}
fn one() -> i32 {
    1
}
fn not_written() -> i32 {
    -1
}
fn default_word_count() -> i32 {
    DEFAULT_WORD_COUNT
}
fn default_separator() -> String {
    DEFAULT_PASSPHRASE_SEPARATOR.to_owned()
}
fn default_case_blocks() -> String {
    DEFAULT_CASE_BLOCKS.to_owned()
}

/// A preset, every setting of the tool under a name, as the C# `PasswordPreset`: its
/// properties named and defaulted as the C# writes and reads them.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the C# preset's shape, one switch per box of the tool"
)]
pub struct PasswordPreset {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mode: i32,
    #[serde(default = "default_length")]
    pub length: i32,
    #[serde(default = "yes")]
    pub upper: bool,
    #[serde(default = "yes")]
    pub lower: bool,
    #[serde(default = "yes")]
    pub digits: bool,
    #[serde(default)]
    pub symbols: bool,
    #[serde(default)]
    pub layout_safe: bool,
    #[serde(default)]
    pub exclude_ambiguous: bool,
    #[serde(default)]
    pub cli_safe: bool,
    #[serde(default)]
    pub custom_specials: String,
    #[serde(default = "default_syllable_length")]
    pub syl_length: i32,
    #[serde(default)]
    pub syl_case: i32,
    #[serde(default = "two")]
    pub syl_digits: i32,
    #[serde(default = "one")]
    pub syl_specials: i32,
    #[serde(default)]
    pub syl_placement: i32,
    #[serde(default)]
    pub syl_separator: String,
    #[serde(default)]
    pub syl_cvc: bool,
    /// Written since the length covers the digits and the specials; a file written before
    /// carries false, and the counts are added back to the length.
    #[serde(default)]
    pub syl_length_includes_extras: bool,
    #[serde(default = "default_word_count")]
    pub pp_word_count: i32,
    #[serde(default = "default_separator")]
    pub pp_separator: String,
    #[serde(default)]
    pub pp_language: i32,
    #[serde(default = "yes")]
    pub pp_capitalize: bool,
    #[serde(default = "yes")]
    pub pp_digit: bool,
    #[serde(default = "yes")]
    pub pp_special: bool,
    /// Counts, written since the passphrase took more than one of each; -1 when absent.
    #[serde(default = "not_written")]
    pub pp_digits: i32,
    #[serde(default = "not_written")]
    pub pp_specials: i32,
    #[serde(default = "not_written")]
    pub pp_case: i32,
    #[serde(default)]
    pub pp_placement: i32,
    #[serde(default)]
    pub leet_base_word: String,
    #[serde(default = "yes")]
    pub leet_random_word: bool,
    #[serde(default = "yes")]
    pub leet_full_substitution: bool,
    #[serde(default = "two")]
    pub leet_digits: i32,
    #[serde(default = "one")]
    pub leet_specials: i32,
    #[serde(default)]
    pub leet_placement: i32,
    #[serde(default)]
    pub leet_case: i32,
    #[serde(default)]
    pub entropy_floor: i32,
    #[serde(default = "default_case_blocks")]
    pub case_blocks: String,
    #[serde(default = "yes")]
    pub case_blocks_auto_sync: bool,
    #[serde(default)]
    pub digit_positions: String,
    #[serde(default)]
    pub special_positions: String,
    #[serde(default = "one")]
    pub batch_count: i32,
}

impl fmt::Debug for PasswordPreset {
    /// The leet base word, typed by the user, is never written out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordPreset")
            .field("name", &self.name)
            .field("mode", &self.mode)
            .field("leet_base_word", &"..")
            .finish_non_exhaustive()
    }
}

impl Default for PasswordPreset {
    /// A preset with the C#'s defaults, as `new PasswordPreset()`.
    fn default() -> Self {
        serde_json::from_str("{}").expect("every property has a default")
    }
}

/// Everything kept between runs, as the C# `PasswordGeneratorStore`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PasswordGeneratorStore {
    /// The presets named.
    #[serde(default)]
    pub presets: Vec<PasswordPreset>,
    /// Whether the tool reopens where it was left.
    #[serde(default)]
    pub remember_settings: bool,
    /// Where it was left, written only while [`Self::remember_settings`] is on.
    #[serde(default)]
    pub settings: Option<PasswordPreset>,
}

/// The file of the presets beside the profiles file `profiles_file`.
#[must_use]
pub fn presets_path(profiles_file: &Path) -> PathBuf {
    profiles_file.with_file_name(PRESETS_FILE_NAME)
}

/// What reading the presets file found.
#[derive(Debug, Clone, PartialEq)]
pub enum PresetsLoad {
    /// The store, read; an empty file reads as an empty store.
    Loaded(PasswordGeneratorStore),
    /// No file: nothing was ever kept.
    Missing,
    /// A file is there and cannot be read (sealed by the C# for another account, damaged, not
    /// readable now). It must be left as it is: writing the tool's own state over it would
    /// destroy presets that may still be recoverable.
    Unreadable,
}

impl PresetsLoad {
    /// The store to work with: the one read, or an empty one.
    #[must_use]
    pub fn into_store(self) -> PasswordGeneratorStore {
        match self {
            Self::Loaded(store) => store,
            Self::Missing | Self::Unreadable => PasswordGeneratorStore::default(),
        }
    }
}

/// How the presets file is kept now, told by the vault.
pub enum PresetsSeal {
    /// No master password: plain JSON.
    Plain,
    /// A master password is set and the vault is open: sealed under this key.
    Sealed(Key),
    /// A master password is set and the vault is closed: the file cannot be read or written.
    Locked,
}

impl fmt::Debug for PresetsSeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Plain => "PresetsSeal::Plain",
            Self::Sealed(_) => "PresetsSeal::Sealed(..)",
            Self::Locked => "PresetsSeal::Locked",
        })
    }
}

impl PresetsSeal {
    /// The seal of an open vault whose data key is `data_key`.
    #[must_use]
    pub fn from_data_key(data_key: &[u8]) -> Self {
        Self::Sealed(seal_key(data_key))
    }

    /// Whether `self` and `other` are the same way of keeping the file, whatever the key.
    #[must_use]
    pub fn same_kind(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}

/// The key a file is sealed under, derived from the vault's data key so that the data key
/// seals nothing itself.
fn seal_key(data_key: &[u8]) -> Key {
    sealvault::kdf::hkdf_sha256::<{ aead::KEY_LEN }>(data_key, &[], SEAL_INFO)
}

/// `json` as the bytes of a sealed file: its magic, its nonce, then the sealed part. The
/// magic is authenticated with it.
fn seal_bytes(key: &Key, json: &[u8]) -> io::Result<Vec<u8>> {
    let nonce = FreshNonce::random().map_err(io::Error::other)?;
    let nonce_bytes = nonce.bytes();
    let sealed = aead::seal(key, nonce, json, SEALED_MAGIC).map_err(io::Error::other)?;
    let mut file = SEALED_MAGIC.to_vec();
    file.extend_from_slice(&nonce_bytes);
    file.extend_from_slice(&sealed);
    Ok(file)
}

/// The JSON sealed in `bytes`, or `None` for a file that is not one of this layout, was
/// sealed under another key, was cut or changed.
fn open_bytes(key: &Key, bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let rest = bytes.strip_prefix(SEALED_MAGIC.as_slice())?;
    let (nonce, sealed) = rest.split_at_checked(NONCE_LEN)?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
    let plain = aead::open(key, &nonce, sealed, SEALED_MAGIC).ok()?;
    Some(Zeroizing::new(plain.as_bytes().to_vec()))
}

/// Whether `bytes` (already trimmed) is plain JSON: the C#'s test, `raw[0] is '{' or '['`.
fn is_plain(bytes: &[u8]) -> bool {
    matches!(bytes.first(), Some(b'{' | b'['))
}

/// The bytes of the file at `path` without a byte order mark and the white space around
/// them; `Err(NotFound)` for no file.
fn read_trimmed(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    // Wiped when dropped: the plain shapes hold what the user typed.
    let raw = Zeroizing::new(fs::read(path)?);
    let bom = BYTE_ORDER_MARK.to_string();
    let raw_bytes = raw.strip_prefix(bom.as_bytes()).unwrap_or(&raw);
    // Only the plain shapes are text: a sealed file is binary, and its bytes are not trimmed.
    if raw_bytes.starts_with(SEALED_FAMILY) {
        return Ok(Zeroizing::new(raw_bytes.to_vec()));
    }
    Ok(Zeroizing::new(raw_bytes.trim_ascii().to_vec()))
}

/// The store parsed from plain JSON `json`, in either shape.
fn parse(json: &[u8]) -> Option<PasswordGeneratorStore> {
    let text = std::str::from_utf8(json).ok()?;
    let text = text.trim_start_matches(BYTE_ORDER_MARK).trim();
    if text.starts_with('[') {
        serde_json::from_str::<Vec<PasswordPreset>>(text)
            .map(|presets| PasswordGeneratorStore {
                presets,
                ..PasswordGeneratorStore::default()
            })
            .ok()
    } else if text.starts_with('{') {
        serde_json::from_str(text).ok()
    } else {
        None
    }
}

/// The store read from `path` as plain JSON: [`load_with`] with [`PresetsSeal::Plain`].
#[must_use]
pub fn load(path: &Path) -> PresetsLoad {
    load_with(path, &PresetsSeal::Plain)
}

/// The store read from `path`, as the C# `Load`: a file missing gives [`PresetsLoad::Missing`],
/// an empty one an empty store; a bare array of presets, the shape before the settings were
/// kept, is read as the presets. A file that cannot be read, is damaged, or is sealed and
/// cannot be opened (sealed by the C#, sealed under another key, the vault closed, or sealed
/// while no master password is set) is [`PresetsLoad::Unreadable`], as the C# `IsUnreadable`:
/// it is never written over. A plain file found while `seal` is a key is read and written
/// back sealed, as the C# does; should that write fail the store is still returned.
#[must_use]
pub fn load_with(path: &Path, seal: &PresetsSeal) -> PresetsLoad {
    let raw = match read_trimmed(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return PresetsLoad::Missing,
        Err(_) => return PresetsLoad::Unreadable,
    };
    if raw.is_empty() {
        return PresetsLoad::Loaded(PasswordGeneratorStore::default());
    }
    if is_plain(&raw) {
        let Some(store) = parse(&raw) else {
            return PresetsLoad::Unreadable;
        };
        match seal {
            // Read in the clear once, written back sealed: the old file is replaced rather
            // than left beside the new one.
            PresetsSeal::Sealed(_) => {
                let _ = save_with(path, &store, seal);
            }
            // A closed vault is not written to, and its plain file is not offered: whoever
            // unlocks it reads it then.
            PresetsSeal::Locked => return PresetsLoad::Unreadable,
            PresetsSeal::Plain => {}
        }
        return PresetsLoad::Loaded(store);
    }
    let PresetsSeal::Sealed(key) = seal else {
        // Sealed by the C#, or by a vault now gone or closed: nothing this can read.
        return PresetsLoad::Unreadable;
    };
    open_bytes(key, &raw)
        .and_then(|json| parse(&json))
        .map_or(PresetsLoad::Unreadable, PresetsLoad::Loaded)
}

/// Writes `store` at `path` as plain JSON: [`save_with`] with [`PresetsSeal::Plain`].
///
/// # Errors
///
/// The encoding's or the write's error.
pub fn save(path: &Path, store: &PasswordGeneratorStore) -> io::Result<()> {
    save_with(path, store, &PresetsSeal::Plain)
}

/// Writes `store` at `path`, indented as the C# writes it, readable by the user alone;
/// sealed when `seal` is a key. Nothing is written while the vault is closed.
///
/// # Errors
///
/// The encoding's or the write's error; an error of kind `PermissionDenied` for a closed
/// vault.
pub fn save_with(
    path: &Path,
    store: &PasswordGeneratorStore,
    seal: &PresetsSeal,
) -> io::Result<()> {
    if matches!(seal, PresetsSeal::Locked) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the vault is closed",
        ));
    }
    if let Some(folder) = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
    {
        fs::create_dir_all(folder)?;
    }
    let json = Zeroizing::new(serde_json::to_vec_pretty(store).map_err(io::Error::other)?);
    match seal {
        PresetsSeal::Sealed(key) => private_file::write_private(path, &seal_bytes(key, &json)?),
        _ => private_file::write_private(path, &json),
    }
}

/// The extension added to a presets file that cannot be opened when it is moved aside.
const UNREADABLE_SUFFIX: &str = ".unreadable";

/// Moves the presets file at `path`, which cannot be opened, aside to the same name with
/// `.unreadable` added (replacing an older one), so that the tool starts clean and the bytes
/// are still there. Returns where it went.
///
/// # Errors
///
/// The rename's error; the file is then where it was.
pub fn move_aside_unreadable(path: &Path) -> io::Result<PathBuf> {
    let mut aside = path.as_os_str().to_owned();
    aside.push(UNREADABLE_SUFFIX);
    let aside = PathBuf::from(aside);
    // A rename does not replace a file on every system.
    match fs::remove_file(&aside) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    fs::rename(path, &aside)?;
    Ok(aside)
}

/// What [`seal_existing`] and [`unseal_existing`] did to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Converted {
    /// There was nothing to change: no file, an empty one, or one already in the wanted form.
    Unchanged,
    /// The file was rewritten in the wanted form.
    Done,
    /// The file is sealed and does not open with this key, or is neither shape: left as it is.
    Unreadable,
}

/// The plain file at `path` sealed under the key of `data_key`, as the C# store's forward
/// pass does when the master password is set.
///
/// # Errors
///
/// The read's or the write's error; the file is then unchanged.
pub fn seal_existing(path: &Path, data_key: &[u8]) -> io::Result<Converted> {
    let raw = match read_trimmed(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Converted::Unchanged),
        Err(error) => return Err(error),
    };
    if raw.is_empty() || raw.starts_with(SEALED_FAMILY) {
        return Ok(Converted::Unchanged);
    }
    let Some(store) = parse(&raw).filter(|_| is_plain(&raw)) else {
        return Ok(Converted::Unreadable);
    };
    save_with(path, &store, &PresetsSeal::from_data_key(data_key))?;
    Ok(Converted::Done)
}

/// The sealed file at `path` written back as plain JSON, as the C# store's reverse pass does
/// when the master password is removed.
///
/// # Errors
///
/// The read's or the write's error; the file is then unchanged.
pub fn unseal_existing(path: &Path, data_key: &[u8]) -> io::Result<Converted> {
    let raw = match read_trimmed(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Converted::Unchanged),
        Err(error) => return Err(error),
    };
    if raw.is_empty() || is_plain(&raw) {
        return Ok(Converted::Unchanged);
    }
    let Some(store) = open_bytes(&seal_key(data_key), &raw).and_then(|json| parse(&json)) else {
        return Ok(Converted::Unreadable);
    };
    save_with(path, &store, &PresetsSeal::Plain)?;
    Ok(Converted::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_preset_written_by_the_csharp_reads_with_its_defaults() {
        let preset: PasswordPreset =
            serde_json::from_str(r#"{"Name":"Mine","Mode":2,"PpWordCount":6}"#).expect("read");
        assert_eq!(preset.name, "Mine");
        assert_eq!(preset.mode, 2);
        assert_eq!(preset.pp_word_count, 6);
        assert_eq!(preset.length, 24);
        assert_eq!(preset.pp_digits, -1, "not written: the flags decide");
        assert_eq!(preset.case_blocks, "Tl");
        assert!(preset.upper && !preset.symbols);
        assert_eq!(preset.batch_count, 1);
        assert_eq!(PasswordPreset::default().syl_length, 16);
    }

    #[test]
    fn the_store_round_trips_and_the_older_array_reads_as_its_presets() {
        let dir = tempfile::tempdir().expect("dir");
        let path = presets_path(&dir.path().join("profiles.toml"));
        assert_eq!(load(&path), PresetsLoad::Missing);
        let store = PasswordGeneratorStore {
            presets: vec![PasswordPreset {
                name: "A".to_owned(),
                ..PasswordPreset::default()
            }],
            remember_settings: true,
            settings: Some(PasswordPreset::default()),
        };
        save(&path, &store).expect("saved");
        let written = fs::read_to_string(&path).expect("read");
        assert!(written.contains("\"RememberSettings\": true"), "{written}");
        assert_eq!(load(&path), PresetsLoad::Loaded(store));
        fs::write(&path, "\u{feff}[{\"Name\":\"Old\"}]").expect("written");
        let old = load(&path).into_store();
        assert_eq!(old.presets.len(), 1);
        assert_eq!(old.presets[0].name, "Old");
        assert!(!old.remember_settings);
        fs::write(&path, "  \n").expect("written");
        assert_eq!(
            load(&path),
            PresetsLoad::Loaded(PasswordGeneratorStore::default()),
            "empty"
        );
    }

    #[test]
    fn a_sealed_or_damaged_file_is_unreadable_not_empty() {
        // Was "sealed reads as default": the file is now told apart so it is never overwritten.
        let dir = tempfile::tempdir().expect("dir");
        let path = presets_path(&dir.path().join("profiles.toml"));
        for content in ["AQAAANCMnd8BFdERjHoAwE", "{\"Presets\": [", "[1, 2]"] {
            fs::write(&path, content).expect("written");
            assert_eq!(load(&path), PresetsLoad::Unreadable, "{content}");
        }
        // A folder where the file should be cannot be read either, and is not "missing".
        let folder = dir.path().join("folder");
        fs::create_dir(&folder).expect("dir");
        assert_eq!(load(&folder), PresetsLoad::Unreadable);
    }

    const DATA_KEY: [u8; 32] = [7; 32];
    const OTHER_KEY: [u8; 32] = [9; 32];

    fn sample_store() -> PasswordGeneratorStore {
        PasswordGeneratorStore {
            presets: vec![PasswordPreset {
                name: "Mine".to_owned(),
                leet_base_word: "hunter2".to_owned(),
                ..PasswordPreset::default()
            }],
            remember_settings: true,
            settings: None,
        }
    }

    fn path_in(dir: &tempfile::TempDir) -> PathBuf {
        presets_path(&dir.path().join("profiles.toml"))
    }

    #[test]
    fn a_sealed_file_round_trips_and_holds_nothing_in_the_clear() {
        let dir = tempfile::tempdir().expect("dir");
        let path = path_in(&dir);
        let seal = PresetsSeal::from_data_key(&DATA_KEY);
        save_with(&path, &sample_store(), &seal).expect("saved");
        let bytes = fs::read(&path).expect("read");
        assert!(bytes.starts_with(b"HRP1"));
        assert!(!bytes.windows(7).any(|window| window == b"hunter2"));
        assert!(!bytes.windows(4).any(|window| window == b"Mine"));
        assert_eq!(load_with(&path, &seal), PresetsLoad::Loaded(sample_store()));
    }

    #[test]
    fn a_plain_file_is_read_then_written_back_sealed() {
        let dir = tempfile::tempdir().expect("dir");
        let path = path_in(&dir);
        save(&path, &sample_store()).expect("saved plain");
        let seal = PresetsSeal::from_data_key(&DATA_KEY);
        assert_eq!(load_with(&path, &seal), PresetsLoad::Loaded(sample_store()));
        let bytes = fs::read(&path).expect("read");
        assert!(bytes.starts_with(b"HRP1"), "rewritten sealed");
        assert_eq!(load_with(&path, &seal), PresetsLoad::Loaded(sample_store()));
        // The older bare array migrates the same way.
        fs::write(&path, "[{\"Name\":\"Old\"}]").expect("written");
        assert_eq!(load_with(&path, &seal).into_store().presets[0].name, "Old");
        assert!(fs::read(&path).expect("read").starts_with(b"HRP1"));
    }

    #[test]
    fn a_wrong_key_or_a_damaged_sealed_file_is_unreadable_and_never_overwritten() {
        let dir = tempfile::tempdir().expect("dir");
        let path = path_in(&dir);
        save_with(
            &path,
            &sample_store(),
            &PresetsSeal::from_data_key(&DATA_KEY),
        )
        .expect("saved");
        let sealed = fs::read(&path).expect("read");
        let other = PresetsSeal::from_data_key(&OTHER_KEY);
        assert_eq!(load_with(&path, &other), PresetsLoad::Unreadable);
        // Without a key, whether the vault is off or closed.
        assert_eq!(load(&path), PresetsLoad::Unreadable);
        assert_eq!(
            load_with(&path, &PresetsSeal::Locked),
            PresetsLoad::Unreadable
        );
        // A changed byte, a cut file, another version of the layout.
        let mut changed = sealed.clone();
        *changed.last_mut().expect("bytes") ^= 1;
        let cut = sealed[..sealed.len() / 2].to_vec();
        let mut other_version = sealed.clone();
        other_version[3] = b'9';
        let seal = PresetsSeal::from_data_key(&DATA_KEY);
        for damaged in [changed, cut, other_version] {
            fs::write(&path, &damaged).expect("written");
            assert_eq!(load_with(&path, &seal), PresetsLoad::Unreadable);
            assert_eq!(fs::read(&path).expect("read"), damaged, "left untouched");
        }
    }

    #[test]
    fn a_closed_vault_neither_reads_a_plain_file_nor_writes() {
        let dir = tempfile::tempdir().expect("dir");
        let path = path_in(&dir);
        save(&path, &sample_store()).expect("saved plain");
        let before = fs::read(&path).expect("read");
        assert_eq!(
            load_with(&path, &PresetsSeal::Locked),
            PresetsLoad::Unreadable
        );
        assert!(save_with(&path, &sample_store(), &PresetsSeal::Locked).is_err());
        assert_eq!(fs::read(&path).expect("read"), before);
    }

    #[test]
    fn an_unopenable_file_is_moved_aside_replacing_an_older_one() {
        let dir = tempfile::tempdir().expect("dir");
        let path = path_in(&dir);
        fs::write(&path, b"HRP1 first").expect("written");
        let aside = move_aside_unreadable(&path).expect("moved");
        assert!(
            aside
                .to_string_lossy()
                .ends_with("password-presets.json.unreadable")
        );
        assert_eq!(load(&path), PresetsLoad::Missing);
        fs::write(&path, b"HRP1 second").expect("written");
        move_aside_unreadable(&path).expect("moved again");
        assert_eq!(fs::read(&aside).expect("read"), b"HRP1 second");
    }

    #[test]
    fn with_no_vault_the_file_stays_plain_json() {
        let dir = tempfile::tempdir().expect("dir");
        let path = path_in(&dir);
        save_with(&path, &sample_store(), &PresetsSeal::Plain).expect("saved");
        let written = fs::read_to_string(&path).expect("plain text");
        assert!(written.starts_with('{') && written.contains("hunter2"));
    }

    #[test]
    fn enabling_and_disabling_the_vault_seal_and_unseal_the_file() {
        let dir = tempfile::tempdir().expect("dir");
        let path = path_in(&dir);
        assert_eq!(
            seal_existing(&path, &DATA_KEY).expect("none"),
            Converted::Unchanged
        );
        assert_eq!(
            unseal_existing(&path, &DATA_KEY).expect("none"),
            Converted::Unchanged
        );
        save(&path, &sample_store()).expect("saved plain");
        assert_eq!(
            seal_existing(&path, &DATA_KEY).expect("sealed"),
            Converted::Done
        );
        assert!(fs::read(&path).expect("read").starts_with(b"HRP1"));
        assert_eq!(
            seal_existing(&path, &DATA_KEY).expect("again"),
            Converted::Unchanged
        );
        // Another key does not open it, and it stays as it is.
        let sealed = fs::read(&path).expect("read");
        assert_eq!(
            unseal_existing(&path, &OTHER_KEY).expect("refused"),
            Converted::Unreadable
        );
        assert_eq!(fs::read(&path).expect("read"), sealed);
        assert_eq!(
            unseal_existing(&path, &DATA_KEY).expect("unsealed"),
            Converted::Done
        );
        assert_eq!(load(&path), PresetsLoad::Loaded(sample_store()));
        assert_eq!(
            unseal_existing(&path, &DATA_KEY).expect("again"),
            Converted::Unchanged
        );
    }
}
