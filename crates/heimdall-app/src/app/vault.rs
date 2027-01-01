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

//! Saved passwords, as the C# Heimdall keeps them: typed in the profile editor, kept in the
//! system's credential store, or in a vault sealed with a master password once one is set,
//! and given to the server when it asks.
//!
//! The rules, each a guard against sending a password where it does not belong or against
//! locking an account out:
//! - a saved password answers only a question from the server and account it was saved for,
//!   compared with the tab's profile as it is now: not a gateway on the way, not a host the
//!   profile was changed to outside the editor (an import); a change made in the editor
//!   carries the password along, since the user made it;
//! - it answers the first try of an attempt only, once; asked again, or the attempt failing
//!   in any way, it is taken as refused, and until a new one is saved the user is asked;
//! - it is never given to an RDP server reached without Network Level Authentication, which
//!   would show a logon screen rather than refuse a wrong one.
//!
//! What it does not do: two Heimdall windows each save their own copy of the vault, and the
//! last one saved wins; a vault replaced on disk while open is overwritten by the next save.
//! On Linux, a Secret Service that asks the user to unlock its keyring does so while the
//! window waits.
//!
//! The diagnostics log says what the C# `FileLogger` says, the unlock gate taken or not, the
//! workspace locked and unlocked, and besides each wrong master password, each lockout and
//! each change of the master password; never a password.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use heimdall_core::credentials::{
    CredentialProtocol, Endpoint, SavedPassphrase, SavedPassword, citrix_launch_entry, decode,
    decode_citrix_launch, decode_passphrase, encode, encode_citrix_launch, encode_passphrase,
    passphrase_entry, password_entry, rdp_account,
};
use heimdall_core::lockout::{Lockout, minutes_left};
use heimdall_core::profile::ProfileId;
use heimdall_core::proxy::proxy_password_entry;
use heimdall_core::tools::password_presets::{self, Converted, PresetsSeal};
use heimdall_keyring::SystemKeyring;
use heimdall_ssh::Secret;
use sealvault::{Vault, VaultError};
use zeroize::Zeroizing;

use super::provider_connect::lookup_of;
use super::vault_hello::{VaultHelloMessage, VaultHelloState};
use super::{App, Dialog, Effect, Message, Tab, TabProfile, UNLOCK_SECRET_ENTRY};
use crate::citrix::CitrixRefusal;
use crate::event::{Answer, QuestionKind};
use crate::ids::TabId;
use crate::vault_hello::{self, Envelope};

/// Name of the vault file, beside the profiles.
pub const VAULT_FILE_NAME: &str = "vault.hvlt";

/// Fewest characters of a new master password. The vault's key derivation makes each guess
/// cost, but a short password still falls to a patient attacker who copied the file.
pub const MIN_MASTER_PASSWORD_CHARS: usize = 12;

/// Kinds of character (lower case, upper case, digit, other) a master password shorter than
/// [`LONG_MASTER_PASSWORD_CHARS`] mixes at least, as the C# Heimdall asks.
pub const MIN_MASTER_PASSWORD_CLASSES: usize = 3;

/// Length from which a master password needs no mix of characters: a passphrase.
pub const LONG_MASTER_PASSWORD_CHARS: usize = 20;

/// Where the vault stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultStatus {
    /// There is no vault yet.
    Missing,
    /// There is one, closed.
    Locked,
    /// It is open: saved passwords are used, new ones can be saved.
    Open,
}

/// What the vault dialog does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultMode {
    /// Open the existing vault at start: cancelled, the application quits, as the C#
    /// Heimdall's gate does.
    Unlock,
    /// The workspace was locked: it opens again with the master password, and cannot be
    /// dismissed.
    Locked,
    /// Create a vault: the password is typed twice. Passwords saved in the system's store
    /// move into it.
    Create,
    /// Seal the open vault with a new password: the current one, then the new one twice.
    Change,
    /// Remove the master password: typed once, the saved passwords go back to the system's
    /// store and the vault is deleted.
    Disable,
}

/// What is done with the vault file away from the application's thread. Keys are derived
/// and the file is read there, never written: only the application's thread writes it, so a
/// result nobody waits for any more leaves nothing behind.
pub enum VaultJob {
    /// Open it.
    Open,
    /// Prepare a new one.
    Create,
    /// Open it, then wrap its key again with this password.
    Rekey(Secret),
}

impl VaultJob {
    /// What it does, for logs: never the password.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Create => "create",
            Self::Rekey(_) => "rekey",
        }
    }
}

/// Which submission of the vault dialog a vault job answers: each try has its own, so the
/// result of a try no longer shown (dismissed, or another dialog in its place) opens nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultTicket(u64);

/// Why the vault could not be opened or created, or a new master password was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultProblem {
    /// Wrong password, or a file that is not an intact vault: deliberately one answer.
    Unreadable,
    /// The two passwords typed differ.
    Mismatch,
    /// Shorter than [`MIN_MASTER_PASSWORD_CHARS`].
    TooShort,
    /// Shorter than [`LONG_MASTER_PASSWORD_CHARS`] and mixing fewer than
    /// [`MIN_MASTER_PASSWORD_CLASSES`] kinds of character.
    TooSimple,
    /// The master password cannot be removed: this system has no credential store to put
    /// the saved passwords back in.
    NoSystemStore,
    /// A vault appeared where one was to be created.
    AlreadyExists,
    /// A saved secret of the open vault no longer opens in memory: nothing to do with the
    /// master password.
    SecretDamaged,
    /// Windows Hello's security device is locked for a while, as the C#
    /// `VaultHelloUnlockSecurityDeviceLocked`.
    HelloLocked,
    /// Windows Hello's credential is gone, reset or removed: enrolling again is offered
    /// after the master password, as the C# `VaultHelloUnlockNotFound`.
    HelloNotFound,
    /// Windows Hello did not unlock, for any other reason, as the C#
    /// `VaultHelloUnlockGenericFailure`.
    HelloFailed,
    /// Too many wrong master passwords in a row: no try is taken until then, as the C#
    /// unlock dialogs lock out.
    LockedOut {
        /// When tries are taken again.
        until: SystemTime,
    },
    /// The file could not be read or written, or no random bytes were given.
    System {
        /// Technical detail.
        detail: String,
    },
}

impl From<&VaultError> for VaultProblem {
    fn from(error: &VaultError) -> Self {
        match error {
            VaultError::Unreadable => Self::Unreadable,
            VaultError::AlreadyExists(_) => Self::AlreadyExists,
            VaultError::SecretDamaged => Self::SecretDamaged,
            other => Self::System {
                detail: other.to_string(),
            },
        }
    }
}

/// The vault dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultDialog {
    /// Unlock or create.
    pub mode: VaultMode,
    /// Why the last try failed.
    pub problem: Option<VaultProblem>,
    /// The password is being checked: the key derivation takes a moment.
    pub busy: bool,
    /// "Unlock with Windows Hello" is offered: an unlock, with Windows Hello enrolled and the
    /// master password not due again.
    pub hello: bool,
    /// What [`VaultDialog::busy`] waits for is Windows Hello.
    pub hello_waiting: bool,
    /// The try [`VaultDialog::busy`] waits for, when it is a master password's.
    ticket: Option<VaultTicket>,
}

impl VaultDialog {
    /// The dialog for `mode`, nothing typed yet; `hello` offers Windows Hello.
    fn new(mode: VaultMode, hello: bool) -> Self {
        Self {
            mode,
            problem: None,
            busy: false,
            hello,
            hello_waiting: false,
            ticket: None,
        }
    }
}

/// A vault opened away from the application's thread, handed over once.
#[derive(Clone)]
pub struct OpenedVault(Arc<Mutex<Option<Vault>>>);

impl OpenedVault {
    /// `vault`, to be handed over.
    pub(crate) fn new(vault: Vault) -> Self {
        Self(Arc::new(Mutex::new(Some(vault))))
    }

    pub(super) fn take(&self) -> Option<Vault> {
        self.0.lock().ok().and_then(|mut vault| vault.take())
    }
}

impl std::fmt::Debug for OpenedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenedVault(..)")
    }
}

/// Opens or prepares the vault at `path` with `password`, or wraps its key for a new one:
/// the key derivations run on a blocking thread, and nothing is written.
///
/// # Errors
///
/// [`VaultProblem`].
pub async fn open_vault(
    path: PathBuf,
    password: Secret,
    job: VaultJob,
) -> Result<OpenedVault, VaultProblem> {
    tokio::task::spawn_blocking(move || {
        let password = password.expose().as_bytes();
        let vault = match job {
            VaultJob::Open => Vault::open(path, password),
            VaultJob::Create => Vault::prepare(path, password),
            VaultJob::Rekey(new) => Vault::open(path, password).and_then(|mut vault| {
                vault.rewrap(new.expose().as_bytes())?;
                Ok(vault)
            }),
        };
        vault
            .map(OpenedVault::new)
            .map_err(|error| VaultProblem::from(&error))
    })
    .await
    .unwrap_or_else(|error| {
        Err(VaultProblem::System {
            detail: error.to_string(),
        })
    })
}

/// What a test credential store holds, by entry name.
pub type MemoryEntries = Arc<Mutex<HashMap<String, Zeroizing<Vec<u8>>>>>;

/// Where saved passwords go while no master password is set.
#[derive(Clone)]
pub enum SystemCredentials {
    /// This system has no credential store: saving a password needs a master password.
    Unavailable,
    /// The system's credential store, under this application's name.
    Keyring(SystemKeyring),
    /// Kept in this process only, lost on exit: for tests.
    Memory(MemoryEntries),
    /// As [`SystemCredentials::Memory`], with switches that make reads or deletions fail, as a
    /// credential store that refuses can: for tests.
    MemoryFaulty {
        /// What is held.
        entries: MemoryEntries,
        /// The failures asked for.
        faults: Arc<StoreFaults>,
    },
}

/// The failures a faulty test credential store is asked to show.
#[derive(Debug, Default)]
pub struct StoreFaults {
    /// While set, a read fails.
    pub reads: std::sync::atomic::AtomicBool,
    /// While set, a read of an entry whose name starts with it fails.
    pub reads_under: Mutex<Option<String>>,
    /// While set, a deletion fails.
    pub removals: std::sync::atomic::AtomicBool,
    /// While set, a write of an entry whose name starts with it fails.
    pub writes_under: Mutex<Option<String>>,
    /// While set, a deletion of an entry whose name starts with it fails.
    pub removals_under: Mutex<Option<String>>,
}

impl StoreFaults {
    /// Makes reads fail, or work again.
    pub fn fail_reads(&self, on: bool) {
        self.reads.store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Makes the reads of entries named from `prefix` fail; `None` makes them work again.
    pub fn fail_reads_under(&self, prefix: Option<&str>) {
        if let Ok(mut held) = self.reads_under.lock() {
            *held = prefix.map(str::to_owned);
        }
    }

    /// Makes deletions fail, or work again.
    pub fn fail_removals(&self, on: bool) {
        self.removals.store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Makes the writes of entries named from `prefix` fail; `None` makes them work again.
    pub fn fail_writes_under(&self, prefix: Option<&str>) {
        if let Ok(mut held) = self.writes_under.lock() {
            *held = prefix.map(str::to_owned);
        }
    }

    /// Makes the deletions of entries named from `prefix` fail; `None` makes them work again.
    pub fn fail_removals_under(&self, prefix: Option<&str>) {
        if let Ok(mut held) = self.removals_under.lock() {
            *held = prefix.map(str::to_owned);
        }
    }

    fn refuses_removal(&self, name: &str) -> bool {
        self.removals_under.lock().is_ok_and(|held| {
            held.as_deref()
                .is_some_and(|prefix| name.starts_with(prefix))
        })
    }

    fn refuses_read(&self, name: &str) -> bool {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
            || self.reads_under.lock().is_ok_and(|held| {
                held.as_deref()
                    .is_some_and(|prefix| name.starts_with(prefix))
            })
    }

    fn refuses_write(&self, name: &str) -> bool {
        self.writes_under.lock().is_ok_and(|held| {
            held.as_deref()
                .is_some_and(|prefix| name.starts_with(prefix))
        })
    }
}

impl SystemCredentials {
    /// The system's store under `service`, or [`SystemCredentials::Unavailable`] when this
    /// system has none.
    #[must_use]
    pub fn keyring(service: &str) -> Self {
        match SystemKeyring::open(service) {
            Ok(keyring) => Self::Keyring(keyring),
            Err(error) => {
                log::info!("no system credential store: {error}");
                Self::Unavailable
            }
        }
    }

    /// An empty store kept in this process.
    #[must_use]
    pub fn memory() -> Self {
        Self::Memory(Arc::default())
    }

    /// An empty store kept in this process whose reads and deletions fail while the returned
    /// switches are set: for tests of what happens when the store misbehaves.
    #[must_use]
    pub fn memory_faulty() -> (Self, Arc<StoreFaults>) {
        let faults = Arc::new(StoreFaults::default());
        let store = Self::MemoryFaulty {
            entries: Arc::default(),
            faults: Arc::clone(&faults),
        };
        (store, faults)
    }

    /// The map a test store keeps its entries in.
    fn held(&self) -> Option<&MemoryEntries> {
        match self {
            Self::Memory(entries) | Self::MemoryFaulty { entries, .. } => Some(entries),
            Self::Unavailable | Self::Keyring(_) => None,
        }
    }

    fn available(&self) -> bool {
        !matches!(self, Self::Unavailable)
    }

    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match self {
            Self::Unavailable => Ok(None),
            Self::Keyring(keyring) => keyring.get(name).map_err(|error| error.to_string()),
            Self::MemoryFaulty { faults, .. } if faults.refuses_read(name) => {
                Err("the credential store could not be read".to_owned())
            }
            Self::Memory(_) | Self::MemoryFaulty { .. } => Ok(self
                .held()
                .into_iter()
                .filter_map(|entries| entries.lock().ok())
                .find_map(|entries| entries.get(name).cloned())),
        }
    }

    fn set(&self, name: &str, secret: &[u8]) -> Result<(), String> {
        match self {
            Self::Unavailable => Err("no system credential store".to_owned()),
            Self::Keyring(keyring) => keyring.set(name, secret).map_err(|error| error.to_string()),
            Self::MemoryFaulty { faults, .. } if faults.refuses_write(name) => {
                Err("the credential store refused the write".to_owned())
            }
            Self::Memory(entries) | Self::MemoryFaulty { entries, .. } => {
                entries
                    .lock()
                    .map_err(|error| error.to_string())?
                    .insert(name.to_owned(), Zeroizing::new(secret.to_vec()));
                Ok(())
            }
        }
    }

    fn remove(&self, name: &str) -> Result<(), String> {
        match self {
            Self::Unavailable => Ok(()),
            Self::Keyring(keyring) => keyring
                .remove(name)
                .map(|_| ())
                .map_err(|error| error.to_string()),
            Self::Memory(entries) => {
                entries
                    .lock()
                    .map_err(|error| error.to_string())?
                    .remove(name);
                Ok(())
            }
            Self::MemoryFaulty { entries, faults } => {
                if faults.removals.load(std::sync::atomic::Ordering::SeqCst)
                    || faults.refuses_removal(name)
                {
                    return Err("the credential store refused the deletion".to_owned());
                }
                entries
                    .lock()
                    .map_err(|error| error.to_string())?
                    .remove(name);
                Ok(())
            }
        }
    }
}

impl std::fmt::Debug for SystemCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "SystemCredentials::Unavailable",
            Self::Keyring(_) => "SystemCredentials::Keyring",
            Self::Memory(_) => "SystemCredentials::Memory",
            Self::MemoryFaulty { .. } => "SystemCredentials::MemoryFaulty",
        })
    }
}

/// Where passwords are saved and what this session learnt about them.
#[derive(Debug)]
pub(super) struct VaultState {
    path: PathBuf,
    open: Option<Vault>,
    system: SystemCredentials,
    /// Profiles whose saved password a server refused in this session: the user is asked.
    refused: HashSet<ProfileId>,
    /// Profiles and gateways whose saved key passphrase did not unlock their key in this
    /// session: the user is asked.
    refused_passphrases: HashSet<ProfileId>,
    /// Wrong master passwords in a row at the lock screen, for this run only, as the C#
    /// overlay counts them; those at start are kept in the settings.
    lock_screen: Lockout,
    /// The last vault job's ticket.
    last_ticket: u64,
    /// The passwords of shared sessions remembered in it, and what is known of them.
    pub(super) shared: super::shared_passwords::Remembered,
    /// The workspace locked.
    lock: LockState,
}

/// The master password asked, on the lock screen or at start: a state of its own, which no
/// dialog raised over it ends.
#[derive(Debug, Default)]
struct LockState {
    /// The lock screen, or the start's unlock, as it was last shown, to be put back; `Some`
    /// while the workspace is locked or the start waits for the master password.
    screen: Option<VaultDialog>,
    /// The last dialog raised meanwhile, shown once unlocked.
    held: Option<Dialog>,
    /// That dialog as the unlock showed it, while the user has changed nothing in it.
    released: Option<Dialog>,
}

impl VaultState {
    /// Whether a server refused `profile`'s password in this session.
    pub(super) fn is_refused(&self, profile: &ProfileId) -> bool {
        self.refused.contains(profile)
    }

    pub(super) fn beside(profiles_file: &std::path::Path, system: SystemCredentials) -> Self {
        Self {
            path: profiles_file.with_file_name(VAULT_FILE_NAME),
            open: None,
            system,
            refused: HashSet::new(),
            refused_passphrases: HashSet::new(),
            lock_screen: Lockout::default(),
            last_ticket: 0,
            shared: super::shared_passwords::Remembered::default(),
            lock: LockState::default(),
        }
    }

    /// Whether a master password is set: the vault is then where passwords are, and the
    /// system's store is not used.
    pub(super) fn exists(&self) -> bool {
        self.path.is_file()
    }

    /// The vault file.
    pub(super) fn file(&self) -> &Path {
        &self.path
    }

    /// The vault, while open.
    pub(super) fn opened(&self) -> Option<&Vault> {
        self.open.as_ref()
    }

    /// Takes `vault`, opened another way than with the master password, as the open one.
    pub(super) fn put_open(&mut self, vault: Vault) {
        self.open = Some(vault);
    }

    /// Ends the wait for the master password: the vault is open.
    pub(super) fn end_lock(&mut self) {
        self.lock.screen = None;
    }

    /// The Windows Hello envelope the system's store keeps for this vault, when it reads.
    /// Where Windows Hello does not exist, the system's own store is not asked: nothing put
    /// one there, and a Secret Service would ask to be unlocked for nothing.
    pub(super) fn hello_record(&self) -> Option<Envelope> {
        if !self.exists()
            || (matches!(self.system, SystemCredentials::Keyring(_))
                && !crate::windows_hello::SUPPORTED)
        {
            return None;
        }
        let bytes = self
            .system
            .get(&vault_hello::entry_name(&self.path))
            .inspect_err(|error| {
                log::warn!("the Windows Hello envelope could not be read: {error}");
            })
            .ok()??;
        let envelope = Envelope::parse(&bytes);
        if envelope.is_none() {
            log::warn!("the Windows Hello envelope kept for the vault is not one: ignored");
        }
        envelope
    }

    /// Keeps `envelope` in the system's store for this vault.
    pub(super) fn save_hello_record(&self, envelope: &Envelope) -> Result<(), String> {
        self.system
            .set(&vault_hello::entry_name(&self.path), &envelope.to_bytes())
    }

    /// Removes this vault's Windows Hello envelope from the system's store.
    pub(super) fn remove_hello_record(&self) -> Result<(), String> {
        self.system.remove(&vault_hello::entry_name(&self.path))
    }

    /// Whether nothing keeps a secret: no master password, and no credential store.
    pub(super) fn keeps_nothing(&self) -> bool {
        !self.exists() && !self.system.available()
    }

    /// The key the copies of the integrated editor's unsaved text are sealed under, in the
    /// vault when a master password is set and in the system's store otherwise; made on
    /// first use when `create`.
    pub(super) fn draft_key(&mut self, create: bool) -> super::recovered_edits::DraftKey {
        use super::recovered_edits::DraftKey;
        use crate::recovered_edit::KEY_ENTRY;
        if self.keeps_nothing() {
            return DraftKey::NoStore;
        }
        match self.read_checked(KEY_ENTRY) {
            Err(error) => {
                log::warn!("the key of the recovered edits could not be read: {error}");
                DraftKey::Failed
            }
            Ok(Some(bytes)) => match sealvault::aead::Key::from_slice(&bytes) {
                Ok(key) => DraftKey::Ready(key),
                Err(_) => DraftKey::Failed,
            },
            Ok(None) if !create => DraftKey::Missing,
            Ok(None) => {
                let Ok(key) = sealvault::random::secret_key::<{ sealvault::aead::KEY_LEN }>()
                else {
                    return DraftKey::Failed;
                };
                match self.write(KEY_ENTRY, Some(key.as_bytes())) {
                    Ok(()) => DraftKey::Ready(key),
                    Err(error) => {
                        log::warn!("the key of the recovered edits could not be kept: {error}");
                        DraftKey::Failed
                    }
                }
            }
        }
    }

    /// How the Password Generator's presets file is kept now: sealed with the open vault's
    /// key, left closed with a closed vault, plain JSON with no master password.
    pub(super) fn presets_seal(&self) -> PresetsSeal {
        match (&self.open, self.exists()) {
            (Some(vault), _) => PresetsSeal::from_data_key(&vault.data_key()[..]),
            (None, true) => PresetsSeal::Locked,
            (None, false) => PresetsSeal::Plain,
        }
    }

    /// The presets file written back as plain JSON before the vault is removed; whether it
    /// was rewritten. A file the vault's key does not open is moved aside, to
    /// `password-presets.json.unreadable`, and logged: nothing can read it, and left in place
    /// it would block the presets for good. An error of the rewrite is returned.
    fn unseal_presets(&self, vault: &Vault) -> Result<bool, VaultProblem> {
        let presets = password_presets::presets_path(&self.path);
        match password_presets::unseal_existing(&presets, &vault.data_key()[..]) {
            Ok(Converted::Done) => Ok(true),
            Ok(Converted::Unchanged) => Ok(false),
            Ok(Converted::Unreadable) => {
                match password_presets::move_aside_unreadable(&presets) {
                    Ok(aside) => log::warn!(
                        "the saved password presets could not be opened: moved to {}",
                        aside.display()
                    ),
                    Err(error) => log::warn!(
                        "the saved password presets could not be opened, nor moved aside: {error}"
                    ),
                }
                Ok(false)
            }
            Err(error) => Err(VaultProblem::System {
                detail: error.to_string(),
            }),
        }
    }

    /// The presets file sealed once a vault is made, so it is not left in the clear until
    /// the tool is next opened. Logged, not fatal: the tool seals it when it reads it.
    fn seal_presets(&self, vault: &Vault) {
        let presets = password_presets::presets_path(&self.path);
        if let Err(error) = password_presets::seal_existing(&presets, &vault.data_key()[..]) {
            log::warn!("the saved password presets could not be sealed: {error}");
        }
    }

    /// Whether passwords can be read and saved now.
    pub(super) fn usable(&self) -> bool {
        if self.exists() {
            self.open.is_some()
        } else {
            self.system.available()
        }
    }

    /// The entry `name`; nothing when it cannot be read (a closed vault, a failing store).
    pub(super) fn read(&self, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        if self.exists() {
            return self
                .open
                .as_ref()?
                .get(name)
                .inspect_err(|error| log::warn!("a saved password could not be read: {error}"))
                .ok()?
                .map(|bytes| Zeroizing::new(bytes.as_bytes().to_vec()));
        }
        self.system
            .get(name)
            .inspect_err(|error| log::warn!("a saved password could not be read: {error}"))
            .ok()
            .flatten()
    }

    /// The entry `name`, telling a failure to read (a locked vault, a failing store) from an
    /// entry that is not there: what is then done to its index must not take a read that
    /// failed for an index that is empty.
    pub(super) fn read_checked(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        if self.exists() {
            let vault = self
                .open
                .as_ref()
                .ok_or_else(|| "the vault is locked".to_owned())?;
            let value = vault.get(name).map_err(|error| error.to_string())?;
            return Ok(value.map(|bytes| Zeroizing::new(bytes.as_bytes().to_vec())));
        }
        self.system.get(name)
    }

    /// Whether the entry `name` is there, as far as can be told now: the open vault is
    /// asked without reading the value, the system's store is read as for [`Self::read`].
    /// Not for deciding that a value which cannot be read may be deleted.
    pub(super) fn has(&self, name: &str) -> bool {
        if self.exists() {
            return self.open.as_ref().is_some_and(|vault| vault.contains(name));
        }
        self.read(name).is_some()
    }

    /// The entry `name` of the system's store, whether or not a vault exists: for what is
    /// moved into a vault being created. A store that cannot be read is an error, never an
    /// entry that is not there.
    pub(super) fn read_system(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        self.system.get(name)
    }

    /// Writes entry `name`, or removes it for `None`.
    pub(super) fn write(&mut self, name: &str, bytes: Option<&[u8]>) -> Result<(), String> {
        if !self.exists() {
            return match bytes {
                Some(bytes) => self.system.set(name, bytes),
                None => self.system.remove(name),
            };
        }
        let Some(vault) = self.open.as_mut() else {
            return Err("the vault is locked".to_owned());
        };
        // Not saved is not used either: the vault in memory stays as on disk.
        vault
            .commit(&[(name, bytes)])
            .map_err(|error| error.to_string())
    }

    /// Writes every entry of `entries`. In the vault, all are set and the vault saved once:
    /// on a failure none is kept, the vault in memory put back as on disk. In the system's
    /// store, each is written on its own, and those written stay when another fails.
    pub(super) fn write_many(&mut self, entries: &[Entry]) -> ManyWritten {
        if !self.exists() {
            let mut written = Vec::new();
            let mut failure = None;
            for (index, (name, bytes)) in entries.iter().enumerate() {
                match self.system.set(name, bytes) {
                    Ok(()) => written.push(index),
                    Err(error) => {
                        failure.get_or_insert(error);
                    }
                }
            }
            return ManyWritten { written, failure };
        }
        let Some(vault) = self.open.as_mut() else {
            return ManyWritten {
                written: Vec::new(),
                failure: Some("the vault is locked".to_owned()),
            };
        };
        // Not saved is not used either: none is kept when the save fails.
        let changes: Vec<(&str, Option<&[u8]>)> = entries
            .iter()
            .map(|(name, bytes)| (name.as_str(), Some(bytes.as_slice())))
            .collect();
        match vault.commit(&changes) {
            Ok(()) => ManyWritten {
                written: (0..entries.len()).collect(),
                failure: None,
            },
            Err(error) => ManyWritten {
                written: Vec::new(),
                failure: Some(error.to_string()),
            },
        }
    }
}

/// An entry of the vault or of the system's store: its name and its bytes.
pub(super) type Entry = (String, Zeroizing<Vec<u8>>);

/// What writing several entries at once did.
#[derive(Debug, Default)]
pub(super) struct ManyWritten {
    /// The entries written, by their place in those given.
    written: Vec<usize>,
    /// Why the others were not: the first failure.
    failure: Option<String>,
}

impl VaultState {
    /// Takes `vault`, just prepared and not yet written, as where passwords are: those
    /// saved in the system's store under `names` move into it, then it is saved. Nothing is
    /// written nor deleted before that: on a failure the system's store and the files stay
    /// as they were.
    fn move_in(&mut self, mut vault: Vault, names: &[String]) -> Result<(), VaultProblem> {
        let mut moved = Vec::new();
        names
            .iter()
            .try_for_each(|name| {
                if let Some(bytes) = self.system.get(name)? {
                    vault
                        .set(name.clone(), bytes.to_vec())
                        .map_err(|error| error.to_string())?;
                    moved.push(name.as_str());
                }
                Ok::<(), String>(())
            })
            .map_err(|detail| VaultProblem::System { detail })?;
        // A vault that appeared since this one was prepared is not replaced.
        if self.path.exists() {
            return Err(VaultProblem::AlreadyExists);
        }
        vault.save().map_err(|error| VaultProblem::from(&error))?;
        settle_backup(&vault);
        // Read back before the only other copies go: a file that vanished keeps them.
        vault.reload().map_err(|error| VaultProblem::from(&error))?;
        self.remove_copies(&moved);
        self.open = Some(vault);
        Ok(())
    }

    /// Takes `vault`, opened and wrapped again with the new master password, as where
    /// passwords are: it reads what was saved since it was opened, then is saved. On a
    /// failure the open vault and the file stay as they were.
    fn change_over(&mut self, mut vault: Vault) -> Result<(), VaultProblem> {
        vault
            .reload()
            .and_then(|()| vault.save())
            .map_err(|error| VaultProblem::from(&error))?;
        settle_backup(&vault);
        self.open = Some(vault);
        Ok(())
    }

    /// Puts every password of `vault`, just opened with its master password and read again,
    /// back in the system's store, then deletes the vault. On a failure the vault stays
    /// where passwords are, whole, and what was written is taken out again.
    fn move_out(&mut self, mut vault: Vault) -> Result<(), VaultProblem> {
        vault.reload().map_err(|error| VaultProblem::from(&error))?;
        let mut written = Vec::new();
        if let Err(problem) = self.give_back(&vault, &mut written) {
            self.roll_back(&written);
            return Err(problem);
        }
        self.remove_files();
        self.open = None;
        Ok(())
    }

    /// Takes out of the system's store what a removal of the vault that failed wrote there,
    /// only while the vault file is still there: without it, those are the passwords left.
    fn roll_back(&self, written: &[&str]) {
        if self.path.is_file() {
            self.remove_copies(written);
        } else {
            log::warn!(
                "the vault file is gone: what was written to the system's store stays there"
            );
        }
    }

    /// The steps of [`Self::move_out`] that can fail; `written` takes the name of every
    /// entry given to the system's store, the one that failed included.
    fn give_back<'a>(
        &self,
        vault: &'a Vault,
        written: &mut Vec<&'a str>,
    ) -> Result<(), VaultProblem> {
        let system = |detail| VaultProblem::System { detail };
        // Copies of remembered passwords a past `move_in` could not delete: forgotten in the
        // vault since, they must not come back to life in the system's store.
        let stale: Vec<String> = super::shared_passwords::system_entry_names(self)
            .map_err(system)?
            .into_iter()
            .filter(|name| !vault.contains(name))
            .collect();
        for name in vault.names() {
            // Nothing is stored empty in place of a value that is not there: the move
            // stops before anything is deleted.
            let bytes = vault
                .get(name)
                .map_err(|error| VaultProblem::from(&error))?
                .ok_or_else(|| VaultProblem::System {
                    detail: "a saved password of the vault could not be read".to_owned(),
                })?;
            written.push(name);
            self.system.set(name, bytes.as_bytes()).map_err(system)?;
        }
        for name in &stale {
            self.system.remove(name).map_err(system)?;
        }
        // The Password Generator's presets go back to plain JSON while the key still opens
        // them, as the C# store's reverse pass: a file left sealed would be unreadable once
        // the vault is gone. As late as possible, so that a step before it failing never
        // leaves plain text beside a vault; a write error here aborts the removal.
        let presets_unsealed = self.unseal_presets(vault)?;
        // Already gone, deleted by another program, is what was asked for.
        if let Err(error) = std::fs::remove_file(&self.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            // The vault stays: so does the seal.
            if presets_unsealed {
                self.seal_presets(vault);
            }
            return Err(VaultProblem::System {
                detail: error.to_string(),
            });
        }
        Ok(())
    }

    /// Deletes from the system's store the entries under `names` that the vault holds too.
    /// Last first: the entries before the indexes that list them, so that a deletion that
    /// fails leaves the listing a later clean-up follows. A copy that cannot be deleted is
    /// logged, and every other password is still tried.
    fn remove_copies(&self, names: &[&str]) {
        // Once a remembered password's copy stays, the indexes that list it stay too (and
        // the list of sources): a later clean-up follows them to the copy.
        let mut listing_kept = false;
        for name in names.iter().rev() {
            if listing_kept && super::shared_passwords::is_shared_password_listing(name) {
                continue;
            }
            // Left behind, it is only a copy the vault makes unused.
            if let Err(error) = self.system.remove(name) {
                log::warn!(
                    "a copy of a password in the vault stays in the system's store: {error}"
                );
                listing_kept |= super::shared_passwords::is_shared_password_entry(name);
            }
        }
    }

    /// Deletes the vault and the copy kept beside it, whichever are there.
    fn remove_files(&self) {
        for path in [self.path.clone(), sealvault::backup_path(&self.path)] {
            if let Err(error) = std::fs::remove_file(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                log::warn!("{} could not be deleted: {error}", path.display());
            }
        }
    }
}

/// Makes the copy kept beside `vault`, just saved, the same as it, or deletes it; logged
/// when neither can be done.
fn settle_backup(vault: &Vault) {
    if let Err(error) = vault.refresh_backup() {
        log::warn!("the copy beside the vault could not be made the same as it: {error}");
    }
}

/// Why a new master password typed with `confirm` is refused, if it is: the C# Heimdall's
/// rules, then the two typed alike.
/// Where the vault dialog's try was, for the diagnostics log.
fn vault_step(mode: VaultMode) -> &'static str {
    match mode {
        VaultMode::Unlock => "at start",
        VaultMode::Locked => "at the lock screen",
        VaultMode::Create => "creating the vault",
        VaultMode::Change => "changing the master password",
        VaultMode::Disable => "removing the master password",
    }
}

/// Says in the diagnostics log how the vault dialog's try ended, in the C# words for the
/// unlock gate and the workspace lock.
fn log_vault_outcome(mode: VaultMode, done: &Result<(), VaultProblem>) {
    match (mode, done) {
        (VaultMode::Unlock, Ok(())) => log::info!("Vault unlock gate satisfied."),
        (VaultMode::Locked, Ok(())) => log::info!("Workspace unlocked."),
        (VaultMode::Create, Ok(())) => log::info!("vault created with a master password"),
        (VaultMode::Change, Ok(())) => log::info!("master password changed"),
        (VaultMode::Disable, Ok(())) => {
            log::info!("master password removed, the vault deleted");
        }
        (_, Err(VaultProblem::Unreadable)) => {
            log::warn!("a wrong master password was typed {}", vault_step(mode));
        }
        (_, Err(VaultProblem::LockedOut { until })) => log::warn!(
            "a wrong master password was typed {}: tries locked out for {} minute(s)",
            vault_step(mode),
            minutes_left(*until, SystemTime::now())
        ),
        (_, Err(problem)) => log::warn!("the vault failed {}: {problem:?}", vault_step(mode)),
    }
}

fn new_password_problem(password: &Secret, confirm: Option<&Secret>) -> Option<VaultProblem> {
    let password = password.expose();
    master_password_problem(password).or_else(|| {
        (confirm.map(Secret::expose) != Some(password)).then_some(VaultProblem::Mismatch)
    })
}

/// Why `password` is refused as a new master password by the C# Heimdall's rules, if it
/// is: [`VaultProblem::TooShort`] or [`VaultProblem::TooSimple`]. The dialog says it as the
/// password is typed, with the same rule the core applies.
#[must_use]
pub fn master_password_problem(password: &str) -> Option<VaultProblem> {
    let length = password.chars().count();
    let classes = [
        password.chars().any(char::is_lowercase),
        password.chars().any(char::is_uppercase),
        password.chars().any(char::is_numeric),
        password
            .chars()
            .any(|c| !(c.is_lowercase() || c.is_uppercase() || c.is_numeric())),
    ]
    .into_iter()
    .filter(|&present| present)
    .count();
    if length < MIN_MASTER_PASSWORD_CHARS {
        Some(VaultProblem::TooShort)
    } else if length < LONG_MASTER_PASSWORD_CHARS && classes < MIN_MASTER_PASSWORD_CLASSES {
        Some(VaultProblem::TooSimple)
    } else {
        None
    }
}

/// The profile and server a question in a tab is about, when it is the tab's own server
/// asking for its account's password; `None` for anything else (a gateway, a passphrase, a
/// keyboard-interactive round).
pub(super) fn asked_endpoint(
    profile: &TabProfile,
    kind: &QuestionKind,
) -> Option<(ProfileId, Endpoint)> {
    let (id, protocol, host, port, username) = match (profile, kind) {
        (TabProfile::Ssh(profile), QuestionKind::Password(question)) => (
            &profile.id,
            CredentialProtocol::Ssh,
            (&profile.host, profile.port),
            (question.host.as_str(), question.port),
            Some(question.username.clone()),
        ),
        (TabProfile::Rdp(profile), QuestionKind::Password(question)) => (
            &profile.id,
            CredentialProtocol::Rdp,
            (&profile.host, profile.port),
            (question.host.as_str(), question.port),
            // The domain names the account as much as the user name does.
            Some(rdp_account(profile.domain.as_deref(), &question.username)),
        ),
        (TabProfile::Ftp(profile), QuestionKind::Password(question)) => (
            &profile.id,
            CredentialProtocol::Ftp,
            (&profile.host, profile.port),
            (question.host.as_str(), question.port),
            Some(question.username.clone()),
        ),
        (TabProfile::Vnc(profile), QuestionKind::ServerPassword(question)) => (
            &profile.id,
            CredentialProtocol::Vnc,
            (&profile.host, profile.port),
            (question.host.as_str(), question.port),
            None,
        ),
        _ => return None,
    };
    let ((profile_host, profile_port), (asked_host, asked_port)) = (host, port);
    // Another server on the way (a gateway) asks with its own host and port.
    if !asked_host.eq_ignore_ascii_case(profile_host) || asked_port != profile_port {
        return None;
    }
    Some((
        id.clone(),
        Endpoint {
            protocol,
            host: profile_host.clone(),
            port: profile_port,
            username,
        },
    ))
}

/// Which try of the attempt a question is: only passwords count them.
pub(super) fn try_number(kind: &QuestionKind) -> u32 {
    match kind {
        QuestionKind::Password(question) => question.attempt,
        _ => 1,
    }
}

impl App {
    /// Where the vault stands.
    #[must_use]
    pub fn vault_status(&self) -> VaultStatus {
        if self.vault.open.is_some() {
            VaultStatus::Open
        } else if self.vault.exists() {
            VaultStatus::Locked
        } else {
            VaultStatus::Missing
        }
    }

    /// How the Password Generator's presets file is kept now, for the tool.
    #[must_use]
    pub fn presets_seal(&self) -> PresetsSeal {
        self.vault.presets_seal()
    }

    /// Whether passwords can be saved now: in the open vault, or in the system's store while
    /// no master password is set.
    #[must_use]
    pub fn can_save_passwords(&self) -> bool {
        self.vault.usable()
    }

    /// Whether a password is saved for `profile`, as far as can be read now.
    #[must_use]
    pub(super) fn password_saved(&self, profile: &ProfileId) -> bool {
        self.vault.has(&password_entry(profile))
    }

    /// Whether `profile` is known to have no saved password: a locked vault, or a store
    /// that cannot be read, does not say so.
    pub(super) fn no_password_saved(&self, profile: &ProfileId) -> bool {
        self.vault.keeps_nothing()
            || matches!(self.vault.read_checked(&password_entry(profile)), Ok(None))
    }

    /// Whether a gateway on the way of `tab` has the host and port of `endpoint`: a
    /// question of that gateway could not be told from the server's.
    pub(super) fn hop_shares_address(&self, tab: &Tab, endpoint: &Endpoint) -> bool {
        route_gateway(&tab.profile)
            .and_then(|id| self.gateway_chain(id))
            .into_iter()
            .flatten()
            .any(|hop| hop.host.eq_ignore_ascii_case(&endpoint.host) && hop.port == endpoint.port)
    }

    /// Whether a key passphrase is saved for `profile`, as far as can be read now.
    #[must_use]
    pub(super) fn passphrase_saved(&self, profile: &ProfileId) -> bool {
        self.vault.has(&passphrase_entry(profile))
    }

    /// Applies a message about the vault.
    pub(super) fn vault_message(&mut self, message: Message) -> Vec<Effect> {
        match message {
            Message::ShowVault => {
                self.show_vault();
                Vec::new()
            }
            Message::ChangeMasterPassword => {
                self.show_master_password(VaultMode::Change);
                Vec::new()
            }
            Message::DisableMasterPassword => {
                self.show_master_password(VaultMode::Disable);
                Vec::new()
            }
            Message::SubmitVault {
                password,
                new,
                confirm,
            } => self.submit_vault(password, new, confirm.as_ref()),
            Message::VaultOpened(ticket, result) => self.vault_opened(ticket, result),
            Message::LockVault => {
                self.lock_vault();
                Vec::new()
            }
            Message::Idle(idle) => {
                self.idle_measured(idle);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Opens the unlock dialog when a vault is there, closed.
    pub(super) fn show_vault_if_locked(&mut self) {
        if self.vault_status() == VaultStatus::Locked {
            self.show_vault();
        }
    }

    /// Opens the vault dialog: unlock when there is a vault, create when there is none.
    pub(super) fn show_vault(&mut self) {
        let mode = match self.vault_status() {
            VaultStatus::Open => return,
            VaultStatus::Locked => VaultMode::Unlock,
            VaultStatus::Missing => VaultMode::Create,
        };
        let dialog = self.vault_dialog(mode);
        self.dialog = Some(Dialog::Vault(dialog));
    }

    /// The vault dialog for `mode`: Windows Hello offered to an unlock when enrolled and not
    /// due for the master password; a lockout of the tries, as saved, said at once, so the
    /// dialog shown after a restart is as locked out as the one before it.
    fn vault_dialog(&mut self, mode: VaultMode) -> VaultDialog {
        let hello =
            matches!(mode, VaultMode::Unlock | VaultMode::Locked) && self.vault_hello_offered();
        let locked_until = self
            .unlock_lockout(mode)
            .and_then(|lockout| lockout.locked_until(SystemTime::now()));
        let mut dialog = VaultDialog::new(mode, hello);
        dialog.problem = locked_until.map(|until| VaultProblem::LockedOut { until });
        dialog
    }

    /// Opens the dialog changing the master password, or removing it: only when there is
    /// one, open, as the C# settings offer them.
    fn show_master_password(&mut self, mode: VaultMode) {
        // Not while Windows Hello is being enrolled with the data key: it would be kept for a
        // vault changed or gone.
        if self.vault_hello.enrolling() {
            log::info!("the master password waits for the Windows Hello enrolment to end");
            return;
        }
        if self.vault_status() == VaultStatus::Open {
            self.dialog = Some(Dialog::Vault(VaultDialog::new(mode, false)));
        }
    }

    /// Refuses to create a vault while the profile file could not be read at start: the
    /// entries of its profiles are not known, so their passwords would stay in the system's
    /// store, no longer read. Whether it refused; the dialog then says why.
    fn refused_creation_on_recovery_store(&mut self) -> bool {
        let creating = matches!(
            &self.dialog,
            Some(Dialog::Vault(dialog)) if dialog.mode == VaultMode::Create
        );
        let profiles_file = &self.config.profiles_file;
        if !creating || self.store.path() == profiles_file {
            return false;
        }
        // The profiles are not in their file: their entry is the first.
        self.dialog = Some(Dialog::StoreUnreadable {
            files: self.unusable_files.first().cloned().into_iter().collect(),
            restored: Vec::new(),
            vault_refused: true,
        });
        true
    }

    /// Checks what was typed into the vault dialog, then has the vault opened, created or
    /// sealed again. `password` is the dialog's first field: the master password, or the new
    /// one when creating; `new` is the new one when changing it.
    fn submit_vault(
        &mut self,
        password: Secret,
        new: Option<Secret>,
        confirm: Option<&Secret>,
    ) -> Vec<Effect> {
        if self.refused_creation_on_recovery_store() {
            return Vec::new();
        }
        let system_available = self.vault.system.available();
        let enrolling = self.vault_hello.enrolling();
        let waiting = match &self.dialog {
            Some(Dialog::Vault(dialog)) if !dialog.busy => Some(dialog.mode),
            _ => None,
        };
        let locked_until = waiting
            .and_then(|mode| self.unlock_lockout(mode))
            .and_then(|lockout| lockout.locked_until(SystemTime::now()));
        let Some(Dialog::Vault(dialog)) = self.dialog.as_mut() else {
            return Vec::new();
        };
        if dialog.busy
            || (enrolling && matches!(dialog.mode, VaultMode::Change | VaultMode::Disable))
        {
            return Vec::new();
        }
        if let Some(until) = locked_until {
            log::warn!(
                "a master password was not checked: tries locked out for {} more minute(s)",
                minutes_left(until, SystemTime::now())
            );
            dialog.problem = Some(VaultProblem::LockedOut { until });
            return Vec::new();
        }
        let (problem, job) = match dialog.mode {
            VaultMode::Unlock | VaultMode::Locked => (None, VaultJob::Open),
            VaultMode::Create => (new_password_problem(&password, confirm), VaultJob::Create),
            VaultMode::Change => {
                let new = new.unwrap_or_else(|| Secret::new(String::new()));
                (new_password_problem(&new, confirm), VaultJob::Rekey(new))
            }
            VaultMode::Disable => (
                (!system_available).then_some(VaultProblem::NoSystemStore),
                VaultJob::Open,
            ),
        };
        if problem.is_some() {
            dialog.problem = problem;
            return Vec::new();
        }
        self.vault.last_ticket += 1;
        let ticket = VaultTicket(self.vault.last_ticket);
        dialog.busy = true;
        dialog.problem = None;
        dialog.ticket = Some(ticket);
        vec![Effect::OpenVault {
            path: self.vault.path.clone(),
            password,
            job,
            ticket,
        }]
    }

    /// The vault was opened, created or sealed again, or could not be: finishes what the
    /// dialog was for. The workspace unlocked, the auto-reconnects that waited for it are
    /// attempted.
    pub(super) fn vault_opened(
        &mut self,
        ticket: VaultTicket,
        result: Result<OpenedVault, VaultProblem>,
    ) -> Vec<Effect> {
        let mode = match &self.dialog {
            // Only the try the dialog shown waits for: not one cancelled while the key was
            // derived, nor one of another dialog, nor while Windows Hello is asked.
            Some(Dialog::Vault(dialog))
                if dialog.busy && !dialog.hello_waiting && dialog.ticket == Some(ticket) =>
            {
                dialog.mode
            }
            _ => {
                log::info!("a vault job's result is no longer waited for: nothing was written");
                return Vec::new();
            }
        };
        let done = result.and_then(|opened| {
            let vault = opened.take().ok_or_else(|| VaultProblem::System {
                detail: "the vault was handed over twice".to_owned(),
            })?;
            self.finish_vault_job(mode, vault)
        });
        if mode == VaultMode::Create
            && done.is_ok()
            && let Some(vault) = self.vault.open.as_ref()
        {
            self.vault.seal_presets(vault);
        }
        let done = self.count_unlock(mode, done);
        log_vault_outcome(mode, &done);
        match done {
            Ok(()) => {
                self.dialog = None;
                self.vault.end_lock();
                match mode {
                    VaultMode::Unlock => self.vault_opened_with_master_password(),
                    VaultMode::Locked => {
                        self.vault_opened_with_master_password();
                        return self.resume_reconnects();
                    }
                    // A new data key: an envelope left from a vault deleted outside the
                    // application unwraps nothing that opens it, and goes.
                    VaultMode::Create => {
                        self.vault_hello = VaultHelloState::with(self.vault.hello_record());
                        return self.forget_vault_hello();
                    }
                    // Removing the master password removes Windows Hello with it, as the C#
                    // `DisableAsync`.
                    VaultMode::Disable => return self.forget_vault_hello(),
                    VaultMode::Change => {}
                }
            }
            Err(problem) => {
                if let Some(Dialog::Vault(dialog)) = self.dialog.as_mut() {
                    dialog.busy = false;
                    dialog.ticket = None;
                    dialog.problem = Some(problem);
                }
            }
        }
        Vec::new()
    }

    /// What the job's `vault` is for in `mode`, done on the application's thread, the only
    /// one that writes the vault file.
    fn finish_vault_job(&mut self, mode: VaultMode, vault: Vault) -> Result<(), VaultProblem> {
        match mode {
            VaultMode::Unlock | VaultMode::Locked => {
                self.vault.open = Some(vault);
                Ok(())
            }
            VaultMode::Change => self.vault.change_over(vault),
            VaultMode::Create => {
                let names = self
                    .password_entries()
                    .map_err(|detail| VaultProblem::System { detail })?;
                self.vault.move_in(vault, &names)
            }
            VaultMode::Disable => self.vault.move_out(vault),
        }
    }

    /// The count of wrong master passwords `mode` keeps: at start, kept across runs; at the
    /// lock screen, for this run. `None` for the dialogs that are not unlocking.
    pub(super) fn unlock_lockout(&mut self, mode: VaultMode) -> Option<&mut Lockout> {
        match mode {
            VaultMode::Unlock => Some(&mut self.settings.vault_unlock),
            VaultMode::Locked => Some(&mut self.vault.lock_screen),
            VaultMode::Create | VaultMode::Change | VaultMode::Disable => None,
        }
    }

    /// Counts the try `done` was, when `mode` unlocks: a right one starts the count again, a
    /// wrong one adds to it and, the last allowed, locks the tries out, said instead of the
    /// wrong password. The count at start is saved at once, as the C# gate saves it.
    fn count_unlock(
        &mut self,
        mode: VaultMode,
        done: Result<(), VaultProblem>,
    ) -> Result<(), VaultProblem> {
        let now = SystemTime::now();
        let Some(lockout) = self.unlock_lockout(mode) else {
            return done;
        };
        let done = match done {
            Ok(()) => {
                lockout.reset();
                Ok(())
            }
            Err(VaultProblem::Unreadable) => {
                lockout.register_failure(now);
                Err(lockout
                    .locked_until(now)
                    .map_or(VaultProblem::Unreadable, |until| VaultProblem::LockedOut {
                        until,
                    }))
            }
            other => other,
        };
        if mode == VaultMode::Unlock {
            // Not saved, the count still holds for this run: the unlock is not refused for it.
            let _ = self.settings.save(&self.settings_file);
        }
        done
    }

    /// The entry of every secret this application may have saved: a profile's or gateway's
    /// password, key passphrase and proxy password, a Citrix profile's cache launch line, the
    /// remembered shared passwords, the recovered edits' key and the credential provider's
    /// unlock secret. The system's store cannot be listed.
    fn password_entries(&self) -> Result<Vec<String>, String> {
        let store = &self.store;
        let mut names: Vec<String> = store
            .ssh_profiles()
            .iter()
            .map(|profile| &profile.id)
            .chain(store.rdp_profiles().iter().map(|profile| &profile.id))
            .chain(store.vnc_profiles().iter().map(|profile| &profile.id))
            .chain(store.ftp_profiles().iter().map(|profile| &profile.id))
            .chain(store.winrm_profiles().iter().map(|profile| &profile.id))
            .chain(store.gateways().iter().map(|gateway| &gateway.id))
            .flat_map(|id| {
                [
                    password_entry(id),
                    passphrase_entry(id),
                    proxy_password_entry(id),
                ]
            })
            .chain(
                store
                    .citrix_profiles()
                    .iter()
                    .map(|profile| citrix_launch_entry(&profile.id)),
            )
            .collect();
        names.extend(self.shared_password_entries()?);
        // The key of the recovered edits moves with the passwords, into the vault being
        // made and back out of it.
        names.push(crate::recovered_edit::KEY_ENTRY.to_owned());
        names.push(UNLOCK_SECRET_ENTRY.to_owned());
        Ok(names)
    }

    /// Closes the vault: its saved passwords leave memory, and nothing is answered from it.
    /// Locks the workspace, as Ctrl+L does in the C# Heimdall: the vault closes, and the
    /// master password is asked for before anything else; every session closes too when the
    /// settings ask, a tool with unsaved text excepted. Without an open vault, nothing happens.
    pub(super) fn lock_vault(&mut self) {
        if self.vault_status() != VaultStatus::Open {
            self.release_held_texts();
            return;
        }
        // The text not saved is sealed first: the vault holds the key, and the sessions hold
        // the editors.
        self.seal_dirty_editors();
        // The saves of external edits are lost only where the tabs close with the lock.
        let unsent = if self.settings.disconnect_on_lock {
            self.seal_unsent_edits()
        } else {
            None
        };
        self.vault.open = None;
        self.release_held_texts();
        self.drop_replacement_question();
        self.forget_vault_key();
        self.cancel_external_launches(None);
        if self.settings.disconnect_on_lock {
            self.close_all_for_lock();
            self.keep_closed_drafts();
        }
        // Files dropped on a shell are never sent once locked. After the sessions closed, so
        // that what is said of it is still shown after the unlock.
        self.cancel_terminal_drops();
        // Said after the sessions closed, so that it is still shown after the unlock.
        if let Some(notice) = unsent {
            self.tell(notice);
        }
        // Whoever unlocks it finds nothing of what was closed before, as nothing of the
        // sessions shown is drawn behind the lock screen.
        self.recently_closed.clear();
        // The lock screen takes the place of the dialog shown: a paste asked about goes
        // with its question.
        self.pending_paste = None;
        log::info!("Workspace locked.");
        let dialog = self.vault_dialog(VaultMode::Locked);
        self.vault.lock.screen = Some(dialog.clone());
        self.dialog = Some(Dialog::Vault(dialog));
    }

    /// Whether the workspace is locked: the vault closed behind the lock screen.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        matches!(&self.vault.lock.screen, Some(screen) if screen.mode == VaultMode::Locked)
    }

    /// Before `message` is applied: notes the lock screen, or the start's unlock, as it is,
    /// to put it back as it was. The answer to a try under way goes to it: it takes the place
    /// of a question about quitting asked over it meanwhile.
    pub(super) fn note_lock_screen(&mut self, message: &Message) {
        let lock = &mut self.vault.lock;
        match &self.dialog {
            Some(Dialog::Vault(shown))
                if matches!(shown.mode, VaultMode::Unlock | VaultMode::Locked) =>
            {
                lock.screen = Some(shown.clone());
            }
            Some(Dialog::ConfirmExit { .. }) => {
                if let Some(screen) = &lock.screen
                    && matches!(
                        message,
                        Message::VaultOpened(..)
                            | Message::VaultHello(VaultHelloMessage::Unlocked(_))
                    )
                {
                    self.dialog = Some(Dialog::Vault(screen.clone()));
                }
            }
            // The start's unlock lasts as long as it is the dialog shown; the lock does not.
            _ => {
                if matches!(&lock.screen, Some(screen) if screen.mode == VaultMode::Unlock) {
                    lock.screen = None;
                }
            }
        }
    }

    /// After a message is applied. While the master password is awaited, only its dialog, or
    /// a question about quitting, which names nothing, is shown: any other dialog is kept
    /// aside, neither drawn nor answered, and the password's goes back. Once unlocked, what
    /// was kept aside is shown once no other dialog is.
    pub(super) fn keep_lock_screen(&mut self) {
        let Some(screen) = &self.vault.lock.screen else {
            if self.dialog.is_none() {
                self.dialog = self.vault.lock.held.take();
                self.vault.lock.released.clone_from(&self.dialog);
            } else if self.vault.lock.released != self.dialog {
                self.vault.lock.released = None;
            }
            return;
        };
        let kept = match &self.dialog {
            Some(Dialog::Vault(shown)) => shown.mode == screen.mode,
            Some(Dialog::ConfirmExit { .. }) => true,
            _ => false,
        };
        if kept {
            return;
        }
        let screen = Dialog::Vault(screen.clone());
        match self.dialog.replace(screen) {
            // A vault's dialog asks what the lock screen asks, or needs the vault open:
            // nothing is left of it after the unlock.
            None | Some(Dialog::Vault(_)) => {}
            raised => self.vault.lock.held = raised,
        }
    }

    /// Whether the dialog shown was put back by an unlock and nothing in it changed since:
    /// Enter, which may be one more meant for the master password, must not answer it.
    #[must_use]
    pub fn enter_waits(&self) -> bool {
        self.dialog.is_some() && self.dialog == self.vault.lock.released
    }

    /// Drops the card of a share that ended while kept aside: it has nothing left to show.
    pub(super) fn drop_held_share_card(&mut self) {
        if matches!(self.vault.lock.held, Some(Dialog::ShareStarted)) {
            self.vault.lock.held = None;
        }
    }

    /// Dismisses the vault dialog as its Cancel does: at start the application quits, the
    /// lock screen stays, anything else closes. `None` when the dialog is not the vault's.
    pub(super) fn dismiss_vault(&mut self) -> Option<Vec<Effect>> {
        let Some(Dialog::Vault(dialog)) = &self.dialog else {
            return None;
        };
        match dialog.mode {
            VaultMode::Locked => Some(Vec::new()),
            VaultMode::Unlock => {
                log::info!("Vault unlock gate not satisfied; exiting.");
                self.dialog = None;
                // Nothing kept aside is shown on the way out.
                self.vault.lock = LockState::default();
                Some(vec![Effect::Exit])
            }
            VaultMode::Create | VaultMode::Change | VaultMode::Disable => {
                self.dialog = None;
                Some(Vec::new())
            }
        }
    }

    /// The saved password answering `kind` in `tab_id`, if the rules allow one.
    pub(super) fn saved_answer(&mut self, tab_id: TabId, kind: &QuestionKind) -> Option<Answer> {
        if let QuestionKind::Passphrase(question) = kind {
            let owner = self.key_owner(tab_id, &question.key_path)?;
            return self.saved_passphrase(&owner, &question.key_path, question.attempt);
        }
        if let Some(answer) = self.shared_stored_answer(tab_id, kind) {
            return Some(answer);
        }
        let tab = self.tab(tab_id)?;
        let (profile, endpoint) = usable_endpoint(tab, kind).or_else(|| {
            route_gateway(&tab.profile).and_then(|gateway| self.route_endpoint(gateway, kind))
        })?;
        let answered_before = tab
            .auto_answered
            .iter()
            .any(|(attempt, answered)| *attempt == tab.attempt && *answered == profile);
        let answer = self.saved_password(&profile, &endpoint, kind, answered_before)?;
        let tab = self.tab_mut(tab_id)?;
        let attempt = tab.attempt;
        tab.auto_answered.retain(|(earlier, _)| *earlier == attempt);
        tab.auto_answered.push((attempt, profile));
        Some(answer)
    }

    /// `profile`'s saved password, for `kind` asked at `endpoint`: only to the endpoint it
    /// was saved for, and once an attempt. Given already in this attempt (`answered_before`),
    /// or asked again, the server refused it: the user is asked from then on.
    pub(super) fn saved_password(
        &mut self,
        profile: &ProfileId,
        endpoint: &Endpoint,
        kind: &QuestionKind,
        answered_before: bool,
    ) -> Option<Answer> {
        if try_number(kind) > 1 || answered_before {
            // Asked again after a saved password: the server refused it.
            if answered_before {
                self.vault.refused.insert(profile.clone());
            }
            return None;
        }
        if self.vault.refused.contains(profile) {
            return None;
        }
        let saved = decode(&self.vault.read(&password_entry(profile))?)?;
        if !saved.endpoint.is(endpoint) {
            return None;
        }
        Some(Answer::Secret(Secret::new(String::clone(&saved.password))))
    }

    /// The gateway of the route through `gateway` that `kind` comes from, when it is one:
    /// same host, port and account as a gateway of the route. Its own saved password is
    /// then given, never the server's.
    pub(super) fn route_endpoint(
        &self,
        gateway: &ProfileId,
        kind: &QuestionKind,
    ) -> Option<(ProfileId, Endpoint)> {
        let QuestionKind::Password(question) = kind else {
            return None;
        };
        let route = self.store.route(Some(gateway)).ok()?;
        route
            .into_iter()
            .find(|hop| {
                hop.host.eq_ignore_ascii_case(&question.host)
                    && hop.port == question.port
                    && hop.username.as_deref() == Some(question.username.as_str())
            })
            .map(|hop| {
                (
                    hop.id,
                    Endpoint {
                        protocol: CredentialProtocol::Ssh,
                        host: hop.host,
                        port: hop.port,
                        username: hop.username,
                    },
                )
            })
    }

    /// Saves what the profile editor says about `profile`'s password, now at `endpoint`: a
    /// new one typed, the saved one cleared, or the saved one carried to the endpoint the
    /// user just changed the profile to.
    pub(super) fn save_edited_password(
        &mut self,
        profile: &ProfileId,
        endpoint: Endpoint,
        typed: Option<&Secret>,
        clear: bool,
    ) {
        let entry = password_entry(profile);
        let result = if let Some(typed) = typed.filter(|typed| !typed.expose().is_empty()) {
            let saved = SavedPassword {
                endpoint,
                password: Zeroizing::new(typed.expose().to_owned()),
            };
            self.vault.write(&entry, Some(&encode(&saved)))
        } else if clear {
            self.vault.write(&entry, None)
        } else {
            match self.vault.read(&entry).and_then(|bytes| decode(&bytes)) {
                Some(saved) if !saved.endpoint.is(&endpoint) => {
                    let moved = SavedPassword { endpoint, ..saved };
                    self.vault.write(&entry, Some(&encode(&moved)))
                }
                _ => return,
            }
        };
        match result {
            // A new password, or none: whatever the server refused is no longer it.
            Ok(()) => {
                self.vault.refused.remove(profile);
            }
            Err(error) => self.password_save_failed(&error),
        }
    }

    /// Forgets `profile`'s saved password alone: a `WinRM` profile now signing in as the
    /// current Windows identity, which has none.
    pub(super) fn drop_password(&mut self, profile: &ProfileId) {
        let entry = password_entry(profile);
        if !self.vault.has(&entry) {
            return;
        }
        match self.vault.write(&entry, None) {
            Ok(()) => {
                self.vault.refused.remove(profile);
            }
            Err(error) => self.password_save_failed(&error),
        }
    }

    /// As [`Self::drop_password`], but telling a vault that could not be read (locked, a
    /// failing store) from a profile that has no password: `false` when the password may still
    /// be there, for the caller to say so.
    pub(super) fn drop_password_checked(&mut self, profile: &ProfileId) -> bool {
        let entry = password_entry(profile);
        match self.vault.read_checked(&entry) {
            Ok(None) => true,
            Ok(Some(_)) => match self.vault.write(&entry, None) {
                Ok(()) => {
                    self.vault.refused.remove(profile);
                    true
                }
                Err(error) => {
                    // Said in the import's summary, which the dialog would only hide.
                    log::warn!("a saved password could not be forgotten: {error}");
                    false
                }
            },
            Err(error) => {
                log::warn!("a saved password could not be checked: {error}");
                false
            }
        }
    }

    /// Saves `password` for each of `profiles`, at the server and account each one names
    /// now, as its editor would; a profile whose password is not saved is passed over. In
    /// the vault, all are saved at once or none; in the system's store, each on its own.
    /// What a server refused before no longer holds for a profile saved.
    ///
    /// The count saved, or with the reason, the count saved before the failure.
    pub(super) fn save_passwords(
        &mut self,
        profiles: &[ProfileId],
        password: &Secret,
    ) -> Result<usize, (usize, String)> {
        let (written_for, entries): (Vec<&ProfileId>, Vec<Entry>) = profiles
            .iter()
            .filter_map(|profile| {
                let endpoint = self.stored_password_endpoint(profile)?;
                let saved = SavedPassword {
                    endpoint,
                    password: Zeroizing::new(password.expose().to_owned()),
                };
                Some((profile, (password_entry(profile), encode(&saved))))
            })
            .unzip();
        let done = self.vault.write_many(&entries);
        for &index in &done.written {
            self.vault.refused.remove(written_for[index]);
        }
        let count = done.written.len();
        log::info!(
            "a password was saved for {count} of {} profile(s) at once",
            entries.len()
        );
        match done.failure {
            None => Ok(count),
            Some(detail) => Err((count, detail)),
        }
    }

    /// Saves `from`'s password, key passphrase and Citrix launch line for `to` as well, a
    /// copy of the profile.
    pub(super) fn copy_password(&mut self, from: &ProfileId, to: &ProfileId) {
        for entry in [
            password_entry,
            passphrase_entry,
            citrix_launch_entry,
            proxy_password_entry,
        ] {
            if let Some(bytes) = self.vault.read(&entry(from))
                && let Err(error) = self.vault.write(&entry(to), Some(&bytes))
            {
                self.password_save_failed(&error);
            }
        }
    }

    /// Forgets the saved password, key passphrase and Citrix launch line of a profile being
    /// deleted.
    pub(super) fn forget_password(&mut self, profile: &ProfileId) {
        for entry in [
            password_entry(profile),
            passphrase_entry(profile),
            citrix_launch_entry(profile),
            proxy_password_entry(profile),
        ] {
            if self.vault.has(&entry)
                && let Err(error) = self.vault.write(&entry, None)
            {
                self.password_save_failed(&error);
            }
        }
    }

    /// The line Citrix Workspace's cache gave Citrix profile `profile`, saved at its import.
    /// A locked vault may hold one it cannot give: refused, as the C#
    /// `CitrixLaunchVaultLocked`, rather than launched another way.
    pub(super) fn citrix_launch_line(
        &self,
        profile: &ProfileId,
    ) -> Result<Option<Zeroizing<String>>, CitrixRefusal> {
        if self.vault_status() == VaultStatus::Locked {
            return Err(CitrixRefusal::VaultLocked);
        }
        Ok(self
            .vault
            .read(&citrix_launch_entry(profile))
            .and_then(|bytes| decode_citrix_launch(&bytes)))
    }

    /// Saves `line` as Citrix profile `profile`'s cache launch line.
    pub(super) fn save_citrix_launch_line(
        &mut self,
        profile: &ProfileId,
        line: &str,
    ) -> Result<(), String> {
        self.vault.write(
            &citrix_launch_entry(profile),
            Some(&encode_citrix_launch(line)),
        )
    }

    /// The saved passphrase of the key file at `key_path`, for the first question of an
    /// attempt, when `owner`, a profile or a gateway, has that key and saved it. Asked
    /// again, the saved passphrase did not unlock the key: the user is asked from then on.
    pub(super) fn saved_passphrase(
        &mut self,
        owner: &ProfileId,
        key_path: &Path,
        attempt: u32,
    ) -> Option<Answer> {
        let owner = owner.clone();
        let saved = decode_passphrase(&self.vault.read(&passphrase_entry(&owner))?)?;
        if Path::new(&saved.key_path) != key_path {
            return None;
        }
        if attempt > 1 {
            self.vault.refused_passphrases.insert(owner);
            return None;
        }
        if self.vault.refused_passphrases.contains(&owner) {
            return None;
        }
        Some(Answer::Secret(Secret::new(String::clone(
            &saved.passphrase,
        ))))
    }

    /// The profile or gateway whose key file is `key_path`, in `tab_id`'s route.
    fn key_owner(&self, tab_id: TabId, key_path: &Path) -> Option<ProfileId> {
        let TabProfile::Ssh(profile) = &self.tab(tab_id)?.profile else {
            return None;
        };
        if profile.key_path.as_deref() == Some(key_path) {
            return Some(profile.id.clone());
        }
        self.route_key_owner(profile.gateway.as_ref(), key_path)
    }

    /// The gateway of the route through `gateway` whose key file is `key_path`.
    pub(super) fn route_key_owner(
        &self,
        gateway: Option<&ProfileId>,
        key_path: &Path,
    ) -> Option<ProfileId> {
        let route = self.store.route(gateway).ok()?;
        route
            .into_iter()
            .find(|hop| hop.key_path.as_deref() == Some(key_path))
            .map(|hop| hop.id)
    }

    /// Saves what an editor says about the passphrase of `profile`'s key, now `key_path`: a
    /// new one typed, the saved one cleared, or the saved one dropped when the profile names
    /// another key file or none.
    pub(super) fn save_edited_passphrase(
        &mut self,
        profile: &ProfileId,
        key_path: Option<&Path>,
        typed: Option<&Secret>,
        clear: bool,
    ) {
        let entry = passphrase_entry(profile);
        let typed = typed.filter(|typed| !typed.expose().is_empty());
        // A passphrase typed wins over a clear, as a password typed does.
        let result = if let (Some(key_path), Some(typed)) = (key_path, typed) {
            let saved = SavedPassphrase {
                key_path: key_path.to_string_lossy().into_owned(),
                passphrase: Zeroizing::new(typed.expose().to_owned()),
            };
            self.vault.write(&entry, Some(&encode_passphrase(&saved)))
        } else {
            let stale = self
                .vault
                .read(&entry)
                .and_then(|bytes| decode_passphrase(&bytes))
                .is_some_and(|saved| key_path != Some(Path::new(&saved.key_path)));
            if clear || stale {
                self.vault.write(&entry, None)
            } else {
                return;
            }
        };
        match result {
            Ok(()) => {
                self.vault.refused_passphrases.remove(profile);
            }
            Err(error) => self.password_save_failed(&error),
        }
    }

    /// Says a save failed, unless another dialog is open: what the user is doing there is
    /// not thrown away for it.
    pub(super) fn password_save_failed(&mut self, detail: &str) {
        log::warn!("a password could not be saved: {detail}");
        if self.dialog.is_none() {
            self.dialog = Some(Dialog::PasswordSaveFailed {
                detail: detail.to_owned(),
            });
        }
    }

    /// `profile`'s saved password, for `endpoint` only, read without counting it as given:
    /// a route test signs in with it and nothing is learnt from the outcome.
    pub(super) fn saved_password_for(
        &self,
        profile: &ProfileId,
        endpoint: &Endpoint,
    ) -> Option<Secret> {
        if self.vault.refused.contains(profile) {
            return None;
        }
        let saved = decode(&self.vault.read(&password_entry(profile))?)?;
        saved
            .endpoint
            .is(endpoint)
            .then(|| Secret::new(String::clone(&saved.password)))
    }

    /// `owner`'s saved passphrase, for the key file at `key_path` only, read the same way.
    pub(super) fn saved_passphrase_for(
        &self,
        owner: &ProfileId,
        key_path: &Path,
    ) -> Option<Secret> {
        if self.vault.refused_passphrases.contains(owner) {
            return None;
        }
        let saved = decode_passphrase(&self.vault.read(&passphrase_entry(owner))?)?;
        (Path::new(&saved.key_path) == key_path)
            .then(|| Secret::new(String::clone(&saved.passphrase)))
    }

    /// Takes `profiles`' saved passwords as refused: the user is asked for them next time.
    pub(super) fn refuse_saved(&mut self, profiles: Vec<ProfileId>) {
        self.vault.refused.extend(profiles);
    }

    /// The connection of `tab_id` failed. After a saved password, whatever the reason: a
    /// server tired of wrong passwords disconnects rather than refuses, and asking the user
    /// once too often costs less than a locked account.
    pub(super) fn credentials_failed(&mut self, tab_id: TabId) {
        let Some(tab) = self.tab_mut(tab_id) else {
            return;
        };
        // Which one was wrong is not known: every saved password given in the attempt is
        // taken as refused, the user asked for each next time.
        let attempt = tab.attempt;
        // A user name the provider gave counts too: with a key, its password is never
        // asked, and the same name would be sent again at every attempt.
        let named = (tab.name_given == Some(attempt))
            .then(|| lookup_of(&tab.profile).map(|(id, _)| id.clone()))
            .flatten();
        let given: Vec<ProfileId> = tab
            .auto_answered
            .iter()
            .filter(|(answered, _)| *answered == attempt)
            .map(|(_, profile)| profile.clone())
            .chain(named)
            .collect();
        self.vault.refused.extend(given);
    }
}

/// The gateway `profile`'s server is reached through, if any.
fn route_gateway(profile: &TabProfile) -> Option<&ProfileId> {
    match profile {
        TabProfile::Ssh(profile) => profile.gateway.as_ref(),
        TabProfile::Rdp(profile) => profile.gateway.as_ref(),
        TabProfile::WinRm(profile) => profile.gateway.as_ref(),
        _ => None,
    }
}

/// The endpoint a password for `kind` is given to, when there is one: never an
/// RDP server reached without Network Level Authentication, where a desktop shown proves
/// nothing about the password and a wrong one is never refused.
pub(super) fn usable_endpoint(tab: &Tab, kind: &QuestionKind) -> Option<(ProfileId, Endpoint)> {
    if let TabProfile::Rdp(profile) = &tab.profile
        && profile.allow_tls_only
    {
        return None;
    }
    asked_endpoint(&tab.profile, kind)
}

#[cfg(test)]
mod tests {
    use heimdall_core::profile::RdpProfile;
    use heimdall_ssh::PasswordQuestion;

    use super::*;

    fn rdp(domain: Option<&str>) -> TabProfile {
        TabProfile::Rdp(RdpProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            extras: heimdall_core::profile::RdpExtras::default(),
            id: ProfileId::new("r"),
            name: "r".to_owned(),
            group: None,
            host: "dc.lab".to_owned(),
            port: 3389,
            username: Some("admin".to_owned()),
            domain: domain.map(str::to_owned),
            allow_tls_only: false,
            gateway: None,
            local_tunnel_port: None,
            redirect_clipboard: false,
            redirect_drives: false,
            options: heimdall_core::profile::RdpOptions::default(),
            vault_entry: None,
            forwards: heimdall_core::profile::Forwards::default(),
            follow_defaults: false,
            several_servers: false,
            anti_idle: false,
            auto_reconnect: true,
        })
    }

    fn asked(port: u16) -> QuestionKind {
        QuestionKind::Password(PasswordQuestion {
            host: "DC.lab".to_owned(),
            port,
            username: "admin".to_owned(),
            attempt: 1,
        })
    }

    #[test]
    fn an_rdp_account_is_named_with_its_domain() {
        let account = |domain| {
            asked_endpoint(&rdp(domain), &asked(3389)).and_then(|(_, endpoint)| endpoint.username)
        };
        assert_eq!(account(Some("CORP")).as_deref(), Some("CORP\\admin"));
        assert_eq!(account(None).as_deref(), Some("admin"));
    }

    #[test]
    fn another_port_on_the_same_host_is_another_server() {
        assert!(asked_endpoint(&rdp(None), &asked(3389)).is_some());
        assert!(asked_endpoint(&rdp(None), &asked(22)).is_none());
    }

    /// A vault state beside `dir`, over a faulty test store, and that store.
    fn state_over(dir: &std::path::Path) -> (VaultState, SystemCredentials, Arc<StoreFaults>) {
        let (system, faults) = SystemCredentials::memory_faulty();
        let state = VaultState::beside(&dir.join("profiles.toml"), system.clone());
        (state, system, faults)
    }

    #[test]
    fn a_vault_file_gone_before_its_deletion_is_no_failure() {
        let dir = tempfile::tempdir().expect("dir");
        let (state, system, _) = state_over(dir.path());
        let mut vault = Vault::create(&state.path, b"master").expect("vault");
        vault.set("profile/a", b"secret".to_vec()).expect("sealed");
        std::fs::remove_file(&state.path).expect("removed");
        let mut written = Vec::new();
        state.give_back(&vault, &mut written).expect("given back");
        assert!(system.get("profile/a").expect("read").is_some());
    }

    #[test]
    fn a_vault_file_that_cannot_be_deleted_is_a_failure() {
        let dir = tempfile::tempdir().expect("dir");
        let (state, _, _) = state_over(dir.path());
        let vault = Vault::create(dir.path().join("other.hvlt"), b"master").expect("vault");
        // A folder where the vault file goes: no system deletes it as a file.
        std::fs::create_dir(&state.path).expect("folder");
        let mut written = Vec::new();
        assert!(matches!(
            state.give_back(&vault, &mut written),
            Err(VaultProblem::System { .. })
        ));
    }

    #[test]
    fn what_a_failed_removal_wrote_is_taken_out_only_while_the_vault_file_is_there() {
        let dir = tempfile::tempdir().expect("dir");
        let (state, system, _) = state_over(dir.path());
        system.set("profile/a", b"secret").expect("set");
        state.roll_back(&["profile/a"]);
        assert!(
            system.get("profile/a").expect("read").is_some(),
            "the last one"
        );
        std::fs::write(&state.path, b"vault").expect("file");
        state.roll_back(&["profile/a"]);
        assert!(system.get("profile/a").expect("read").is_none());
    }

    #[test]
    fn a_refused_deletion_keeps_the_listings_and_still_tries_every_password() {
        let dir = tempfile::tempdir().expect("dir");
        let (state, system, faults) = state_over(dir.path());
        let names = [
            "shared-password-sources",
            "shared-password-index/team",
            "shared-password/team/a",
            "shared-password/team/b",
        ];
        for name in names {
            system.set(name, b"value").expect("set");
        }
        // The last name is tried first.
        faults.fail_removals_under(Some(names[3]));
        state.remove_copies(&names);
        let held = names.map(|name| system.get(name).expect("read").is_some());
        assert_eq!(held, [true, true, false, true]);
    }
}
