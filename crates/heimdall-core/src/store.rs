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

//! The profile file of Heimdall-rs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::credential_lookup::{LookupTarget, LookupsBefore};
use crate::folder::{self, FolderColor, FolderError};
use crate::folder_defaults::{DefaultsEntry, FolderDefaults, InheritedField, ResolvedDefaults};
use crate::gateway_parents::MAX_GATEWAY_CHAIN_DEPTH;
use crate::last_good_copy::{self, Document, Uncopied};
use crate::metadata::{Environment, MacAddress, ProfileMetadata, ProfileOrigin};
use crate::post_connect::PostConnectStep;
use crate::profile::{
    CitrixProfile, Forwards, FtpProfile, LocalApproval, LocalProfile, ProfileId, RdpMode,
    RdpProfile, RemoteOs, SshGateway, SshMode, SshProfile, TelnetProfile, ToolProfile, VncProfile,
    WebProfile, WinRmProfile,
};
use crate::tunnel_preset::TunnelPreset;

mod mobaxterm_merge;

/// Format version written into the profile file.
///
/// 2 added RDP profiles, 3 Telnet profiles, 4 VNC profiles, 5 local profiles, 6 SSH
/// gateways and the gateway an SSH profile goes through, 8 folders of their own, empty ones
/// included, 9 the favorites, 10 the folders' colours and a profile's own session logging,
/// 11 the profiles' metadata, 12 Citrix profiles, 13 web consoles, 14 tool entries, 15 the
/// defaults a folder gives its sessions, 16 the operating system an SSH or Telnet profile
/// declares for its far end, 17 the local forwards an SSH profile carries. A build that knows an
/// older version refuses a newer file rather than reading it, dropping what it does not
/// know, and saving it back.
pub const PROFILE_FILE_VERSION: u32 = 17;

/// Oldest format version still read; its files hold SSH profiles only.
const OLDEST_READ_VERSION: u32 = 1;

/// On-disk shape of the profile file.
#[derive(Debug, Serialize, Deserialize)]
struct ProfileFile {
    version: u32,
    /// There is an SSH policy file beside this one, see [`crate::ssh_policy`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ssh_policy_file: bool,
    #[serde(default)]
    ssh: Vec<SshProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rdp: Vec<RdpProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    telnet: Vec<TelnetProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    vnc: Vec<VncProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    local: Vec<LocalProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    gateway: Vec<SshGateway>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    winrm: Vec<WinRmProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ftp: Vec<FtpProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    citrix: Vec<CitrixProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    web: Vec<WebProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tool: Vec<ToolProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    folder: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    favorite: Vec<ProfileId>,
    /// A folder's colour by its path, the colour by name; one not known is left out.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    folder_color: BTreeMap<String, String>,
    /// The name a folder carries on the session tab strip, by its path, as the C#
    /// `GroupDefaultsDto.TabGroupName`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    folder_tab_name: BTreeMap<String, String>,
    /// What a folder gives the sessions put in it, by its path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    folder_default: BTreeMap<String, DefaultsEntry>,
    /// What each profile says of its server, by identifier.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    metadata: BTreeMap<String, MetadataEntry>,
    /// The ICA file the user approved for each Citrix profile, by identifier. Always written,
    /// even empty, so its presence marks the format; a file without it approves nothing, as
    /// the C# reads a profile serialized before `ExecutionConfirmed` existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    citrix_ica_approved: Option<BTreeMap<String, String>>,
    /// The remote forward the user allowed for each SSH or RDP profile, by identifier. A file
    /// without it approves nothing.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    remote_forward_approved: BTreeMap<String, ForwardApproval>,
    /// The SSH agent key each SSH profile or gateway is limited to, by identifier: the
    /// fingerprint text. Machine-local, like the approvals above. A file without it limits
    /// nothing.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    agent_key: BTreeMap<String, String>,
    /// The tunnels kept to be opened in one click.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tunnel_preset: Vec<TunnelPreset>,
    /// Imported sessions the password manager is not asked about until allowed.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    credential_lookup_waiting: BTreeSet<ProfileId>,
}

/// The remote forward approvals a file holds, as the store keeps them.
fn forward_approvals(held: BTreeMap<String, ForwardApproval>) -> BTreeMap<ProfileId, (u16, u16)> {
    held.into_iter()
        .map(|(id, approval)| (ProfileId::new(id), (approval.bind, approval.local)))
        .collect()
}

/// The agent keys a file holds, as the store keeps them.
fn agent_keys_read(held: BTreeMap<String, String>) -> BTreeMap<ProfileId, String> {
    held.into_iter()
        // A blank value limits nothing, as `set_agent_key` takes it; a malformed one is kept.
        .filter(|(_, key)| !key.trim().is_empty())
        .map(|(id, key)| (ProfileId::new(id), key))
        .collect()
}

/// The remote forward the user allowed for a profile, as the file keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct ForwardApproval {
    /// The port the far end listens on.
    bind: u16,
    /// The port on this computer the connections go to.
    local: u16,
}

/// A profile's metadata as the file keeps it: words, read leniently.
#[derive(Debug, Default, Serialize, Deserialize)]
struct MetadataEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    environment: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tags: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sort_order: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tunnels_expanded: Option<bool>,
}

impl MetadataEntry {
    /// What it says that is known: an environment or an address that does not read is
    /// left out, the rest kept.
    fn read(&self) -> ProfileMetadata {
        ProfileMetadata {
            environment: self.environment.as_deref().and_then(Environment::named),
            tags: self.tags.trim().to_owned(),
            mac_address: self
                .mac_address
                .as_deref()
                .and_then(|typed| typed.parse::<MacAddress>().ok()),
            origin: self.origin.as_deref().and_then(ProfileOrigin::named),
            sort_order: self.sort_order,
            tunnels_expanded: self.tunnels_expanded,
        }
    }

    fn of(metadata: &ProfileMetadata) -> Self {
        Self {
            environment: metadata.environment.map(|e| e.name().to_owned()),
            tags: metadata.tags.clone(),
            mac_address: metadata.mac_address.map(|mac| mac.to_string()),
            origin: metadata.origin.map(|origin| origin.name().to_owned()),
            sort_order: metadata.sort_order,
            tunnels_expanded: metadata.tunnels_expanded,
        }
    }
}

/// What the profile file held when a store last read or wrote it: a content found there
/// since was written by something else, another instance or an editor.
#[derive(Clone)]
enum OnDisk {
    /// Not known, the store having been made without reading its file: whatever is there is
    /// replaced.
    Unknown,
    /// These bytes, not usable: the store holds the last good copy instead.
    Damaged(Vec<u8>),
    /// There was no file.
    Absent,
    /// This text.
    Text(String),
}

impl fmt::Debug for OnDisk {
    /// Its kind and length only: the text is the whole profile file.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => f.write_str("Unknown"),
            Self::Damaged(bytes) => write!(f, "Damaged({} bytes)", bytes.len()),
            Self::Absent => f.write_str("Absent"),
            Self::Text(text) => write!(f, "Text({} bytes)", text.len()),
        }
    }
}

/// Why the profile file could not be read or written.
#[derive(Debug, Error)]
pub enum StoreError {
    /// The file or its directory could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// File or directory concerned.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// The file is not valid TOML for this format.
    #[error("{path}: {source}")]
    Parse {
        /// File concerned.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: toml::de::Error,
    },
    /// The file's content could not be serialised.
    #[error("could not be serialised: {0}")]
    Serialize(#[from] toml::ser::Error),
    /// The file was written by a newer or unknown format.
    #[error("{path}: format version {found}, expected {expected}")]
    UnsupportedVersion {
        /// File concerned.
        path: PathBuf,
        /// Version found in the file.
        found: u32,
        /// Version this build reads.
        expected: u32,
    },
    /// The file was changed by something else since this store read or wrote it, and is
    /// left as it is rather than overwritten with what this store holds.
    #[error("{path}: changed outside this instance since it was read, so it was not overwritten")]
    ChangedOutside {
        /// File concerned.
        path: PathBuf,
    },
}

impl StoreError {
    /// What may be written to the log: as the error reads, but for a file that does not
    /// parse, whose error quotes the line, and so what the file holds.
    #[must_use]
    pub fn loggable(&self) -> String {
        match self {
            Self::Parse { path, .. } => {
                format!("{}: the file does not parse", path.display())
            }
            Self::Io { .. }
            | Self::Serialize(_)
            | Self::UnsupportedVersion { .. }
            | Self::ChangedOutside { .. } => self.to_string(),
        }
    }
}

/// Outcome of [`ProfileStore::merge`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeReport {
    /// Profiles whose identifier was not in the store.
    pub added: usize,
    /// Profiles whose identifier was in the store with different content.
    pub updated: usize,
    /// Profiles already in the store with the same content.
    pub unchanged: usize,
}

/// What reading a profile file gave.
struct ReadFile {
    /// Its content.
    file: ProfileFile,
    /// The text it was read from.
    text: String,
    /// That text is the last good copy's.
    recovered: bool,
    /// The file itself was not there.
    missing: bool,
}

/// Reads the profile file at `path`, or its last good copy; `None` when neither is there.
///
/// # Errors
///
/// As [`ProfileStore::open`], naming the copy when it is the one at fault.
fn read_profile_file(path: &Path) -> Result<Option<ReadFile>, StoreError> {
    let (text, recovered, missing) = match last_good_copy::read_document(path) {
        Ok(Document::Read(text)) => (text, false, false),
        Ok(Document::Recovered(text)) => (text, true, false),
        Ok(Document::Restored(text)) => (text, true, true),
        Ok(Document::Missing) => return Ok(None),
        Err(source) => {
            let path = last_good_copy::file_in_error(path, false);
            return Err(StoreError::Io { path, source });
        }
    };
    let file: ProfileFile = match toml::from_str(&text) {
        Ok(file) => file,
        Err(source) => {
            let path = last_good_copy::file_in_error(path, recovered);
            return Err(StoreError::Parse { path, source });
        }
    };
    if !(OLDEST_READ_VERSION..=PROFILE_FILE_VERSION).contains(&file.version) {
        return Err(StoreError::UnsupportedVersion {
            path: last_good_copy::file_in_error(path, recovered),
            found: file.version,
            expected: PROFILE_FILE_VERSION,
        });
    }
    Ok(Some(ReadFile {
        file,
        text,
        recovered,
        missing,
    }))
}

/// Profiles held in one file.
#[derive(Debug, Clone)]
pub struct ProfileStore {
    path: PathBuf,
    ssh_policy_file: bool,
    ssh: Vec<SshProfile>,
    rdp: Vec<RdpProfile>,
    telnet: Vec<TelnetProfile>,
    vnc: Vec<VncProfile>,
    local: Vec<LocalProfile>,
    gateways: Vec<SshGateway>,
    /// The gateways of the shared sources, read-only and in memory: reached by [`Self::route`]
    /// so that a shared session crosses the bastion its file names, and in no list, no
    /// export and no save.
    shared_gateways: Vec<SshGateway>,
    winrm: Vec<WinRmProfile>,
    ftp: Vec<FtpProfile>,
    citrix: Vec<CitrixProfile>,
    web: Vec<WebProfile>,
    tools: Vec<ToolProfile>,
    /// Folders kept for themselves, as the C# Heimdall's empty groups: normalised.
    folders: Vec<String>,
    /// The profiles marked as favorites, as the C# `IsFavorite`: each once.
    favorites: Vec<ProfileId>,
    /// What each profile says of its server, as the C# Metadata section; none empty.
    metadata: BTreeMap<ProfileId, ProfileMetadata>,
    /// The colours given to folders, by normalised path, as the C# group colour.
    folder_colors: BTreeMap<String, FolderColor>,
    /// The names given to folders for the session tab strip, by normalised path, kept as
    /// stored: a label only, never inherited by the folders inside.
    folder_tab_names: BTreeMap<String, String>,
    /// What folders give the sessions put in them, by normalised path, as the C#
    /// `GroupDefaultsDto`; none empty.
    folder_defaults: BTreeMap<String, FolderDefaults>,
    /// The ICA file the user approved for each Citrix profile, as the C# `ExecutionConfirmed`
    /// for a profile that runs one: an approval names what it approved, so it holds only
    /// while the profile still names the same file. Kept here, not on the profile, so that
    /// nothing a file brings can carry one.
    citrix_ica_approved: BTreeMap<ProfileId, String>,
    /// The remote forward (`-R`: far end port, local port) the user allowed for each SSH or
    /// RDP profile, as the C# `ExecutionConfirmed` for a profile that carries one: an
    /// approval names what it approved, so it holds only while the profile still carries
    /// the same pair. Kept here, not on the profile, so that nothing a file brings, an
    /// import or a shared session included, can carry one.
    remote_forward_approved: BTreeMap<ProfileId, (u16, u16)>,
    /// The SSH agent key (its fingerprint text, kept as typed) each SSH profile or own
    /// gateway is limited to. Kept here, not on the profile, so that nothing a file brings,
    /// an import, an export or a shared session included, can carry one.
    agent_keys: BTreeMap<ProfileId, String>,
    /// The tunnels kept to be opened in one click, in the order saved.
    tunnel_presets: Vec<TunnelPreset>,
    /// Imported sessions the password manager is not asked about until allowed.
    credential_lookup_waiting: BTreeSet<ProfileId>,
    /// What the file held when last read or written here, for a change made outside to be
    /// kept rather than overwritten.
    on_disk: OnDisk,
    /// The file was unreadable or missing and its last good copy was read instead.
    recovered: bool,
}

/// What removing a gateway changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayRemoval {
    /// Servers that went through it, now connecting directly.
    pub servers: usize,
    /// Gateways reached through it, now reached directly.
    pub gateways: usize,
    /// Folders whose defaults named it, now naming none, as the C# delete clears them.
    pub folders: usize,
}

/// Why an SSH profile's gateways cannot be followed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouteError {
    /// A gateway named on the way is not in the store.
    #[error("the SSH gateway {0} is not in the profiles")]
    MissingGateway(ProfileId),
    /// A gateway is reached through itself.
    #[error("the SSH gateway {0} is reached through itself")]
    Loop(ProfileId),
    /// The chain is deeper than [`MAX_GATEWAY_CHAIN_DEPTH`] gateways, as the C#
    /// `GatewayChainResolver` refuses it; carries the gateway that would be one too many.
    #[error("the SSH gateway {0} makes a chain deeper than {MAX_GATEWAY_CHAIN_DEPTH} gateways")]
    TooDeep(ProfileId),
}

impl ProfileStore {
    /// An empty store that will save to `path`, without reading it: whatever is there is
    /// replaced at the first save.
    #[must_use]
    pub fn empty(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            ssh_policy_file: false,
            ssh: Vec::new(),
            rdp: Vec::new(),
            telnet: Vec::new(),
            vnc: Vec::new(),
            local: Vec::new(),
            gateways: Vec::new(),
            shared_gateways: Vec::new(),
            winrm: Vec::new(),
            ftp: Vec::new(),
            citrix: Vec::new(),
            web: Vec::new(),
            tools: Vec::new(),
            folders: Vec::new(),
            favorites: Vec::new(),
            metadata: BTreeMap::new(),
            folder_colors: BTreeMap::new(),
            folder_tab_names: BTreeMap::new(),
            folder_defaults: BTreeMap::new(),
            citrix_ica_approved: BTreeMap::new(),
            remote_forward_approved: BTreeMap::new(),
            agent_keys: BTreeMap::new(),
            tunnel_presets: Vec::new(),
            credential_lookup_waiting: BTreeSet::new(),
            on_disk: OnDisk::Unknown,
            recovered: false,
        }
    }

    /// An empty store over `path`, where nothing can be read or saved now: a file that
    /// appears there meanwhile is refused at the next save rather than overwritten.
    #[must_use]
    pub fn absent(path: impl Into<PathBuf>) -> Self {
        Self {
            on_disk: OnDisk::Absent,
            ..Self::empty(path)
        }
    }

    /// Opens the store at `path`; a missing file with no readable copy is an empty store. A
    /// file that is not readable, or that is missing, is read from its last good copy when
    /// there is one, as the C# `ConfigManager` reads `servers.json`:
    /// [`Self::recovered_from_backup`] then says so, and the next save writes the file again.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the file exists and cannot be read, does not parse, or has
    /// another format version.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        // Taken before the file is read: should it change in between, the next save is
        // refused rather than the change lost.
        let held = fs::read(&path).ok();
        let Some(ReadFile {
            file,
            text,
            recovered,
            missing,
        }) = read_profile_file(&path)?
        else {
            return Ok(Self::absent(path));
        };
        let approved_ica = file.citrix_ica_approved;
        let mut store = Self {
            path,
            ssh_policy_file: file.ssh_policy_file,
            ssh: file.ssh,
            rdp: file.rdp,
            telnet: file.telnet,
            vnc: file.vnc,
            local: file.local,
            gateways: file.gateway,
            shared_gateways: Vec::new(),
            winrm: file.winrm,
            ftp: file.ftp,
            citrix: file.citrix,
            web: file.web,
            tools: file.tool,
            folders: file
                .folder
                .iter()
                .map(|path| folder::normal(path))
                .filter(|path| !path.is_empty())
                .collect(),
            favorites: {
                let mut favorites = file.favorite;
                favorites.sort();
                favorites.dedup();
                favorites
            },
            metadata: file
                .metadata
                .iter()
                .map(|(id, entry)| (ProfileId::new(id.clone()), entry.read()))
                .filter(|(_, metadata)| !metadata.is_empty())
                .collect(),
            folder_colors: file
                .folder_color
                .iter()
                .filter_map(|(path, name)| {
                    let path = folder::normal(path);
                    let color = FolderColor::named(name)?;
                    (!path.is_empty()).then_some((path, color))
                })
                .collect(),
            folder_tab_names: file
                .folder_tab_name
                .iter()
                .filter_map(|(path, name)| {
                    let path = folder::normal(path);
                    let name = name.trim();
                    (!path.is_empty() && !name.is_empty()).then(|| (path, name.to_owned()))
                })
                .collect(),
            folder_defaults: file
                .folder_default
                .iter()
                .filter_map(|(path, entry)| {
                    let path = folder::normal(path);
                    let defaults = entry.read();
                    (!path.is_empty() && !defaults.is_empty()).then_some((path, defaults))
                })
                .collect(),
            // A file created where none was is not overwritten; a damaged one is replaced
            // at the next save, unless it changed meanwhile: repaired by hand, say.
            on_disk: if missing {
                OnDisk::Absent
            } else if recovered {
                held.map_or(OnDisk::Unknown, OnDisk::Damaged)
            } else {
                OnDisk::Text(text)
            },
            recovered,
            citrix_ica_approved: BTreeMap::new(),
            remote_forward_approved: forward_approvals(file.remote_forward_approved),
            agent_keys: agent_keys_read(file.agent_key),
            tunnel_presets: file.tunnel_preset,
            credential_lookup_waiting: file.credential_lookup_waiting,
        };
        store.forget_stale_agent_keys();
        // A file without the table approves nothing: the profiles ask once.
        store.citrix_ica_approved = approved_ica
            .unwrap_or_default()
            .into_iter()
            .map(|(id, file)| (ProfileId::new(id), file))
            .collect();
        Ok(store)
    }

    /// Whether Citrix profile `profile` may launch without asking: it runs no ICA file, or
    /// the user approved this very file for it. A profile that came from a file is never
    /// approved by arriving.
    #[must_use]
    pub fn citrix_ica_approved(&self, profile: &CitrixProfile) -> bool {
        match profile
            .ica_file
            .as_deref()
            .filter(|file| !file.trim().is_empty())
        {
            None => true,
            Some(file) => self
                .citrix_ica_approved
                .get(&profile.id)
                .is_some_and(|approved| approved == file),
        }
    }

    /// Records that the user approved ICA file `file` for the Citrix profile `id`, only if
    /// the stored profile still names that file; whether it was recorded. A profile edited
    /// while the question was open is not approved by the answer.
    pub fn approve_citrix_ica(&mut self, id: &ProfileId, file: &str) -> bool {
        let holds = self
            .citrix
            .iter()
            .any(|profile| profile.id == *id && profile.ica_file.as_deref() == Some(file));
        if holds {
            self.citrix_ica_approved.insert(id.clone(), file.to_owned());
        }
        holds
    }

    /// The remote forward (far end port, local port) the stored SSH or RDP profile `id`
    /// carries.
    fn stored_remote_forward(&self, id: &ProfileId) -> Option<(u16, u16)> {
        self.ssh
            .iter()
            .find(|profile| profile.id == *id)
            .map(|profile| profile.forwards)
            .or_else(|| {
                self.rdp
                    .iter()
                    .find(|profile| profile.id == *id)
                    .map(|profile| profile.forwards)
            })
            .and_then(Forwards::remote)
    }

    /// Whether the user allowed profile `id` to open the remote forward `pair` (far end
    /// port, local port): it was approved for exactly that pair, and the stored profile
    /// still carries it. A profile that came from a file is never approved by arriving, and
    /// a port changed asks again.
    #[must_use]
    pub fn remote_forward_approved(&self, id: &ProfileId, pair: (u16, u16)) -> bool {
        self.remote_forward_approved.get(id) == Some(&pair)
            && self.stored_remote_forward(id) == Some(pair)
    }

    /// Records that the user allowed the remote forward `bind` to `local` for the stored
    /// SSH or RDP profile `id`, only if the stored profile still carries that exact pair;
    /// whether it was recorded. A profile edited while the question was open is not
    /// approved by the answer.
    pub fn approve_remote_forward(&mut self, id: &ProfileId, bind: u16, local: u16) -> bool {
        let holds = self.stored_remote_forward(id) == Some((bind, local));
        if holds {
            self.remote_forward_approved
                .insert(id.clone(), (bind, local));
        }
        holds
    }

    /// The SSH agent key profile or gateway `id` is limited to: its fingerprint text, as
    /// typed (it may be malformed, and the engine refuses it at connect).
    #[must_use]
    pub fn agent_key(&self, id: &ProfileId) -> Option<&str> {
        self.agent_keys.get(id).map(String::as_str)
    }

    /// Limits the SSH profile or own gateway `id` to the agent key `key`, trimmed; a blank
    /// one, or `None`, takes the limit away. Whether the limit is held afterwards: `false`
    /// for an identifier that is not an SSH profile or a gateway of this store, which keeps
    /// nothing. A malformed value is kept: dropping it would widen the session to every key
    /// the agent holds.
    pub fn set_agent_key(&mut self, id: &ProfileId, key: Option<String>) -> bool {
        let key = key
            .map(|key| key.trim().to_owned())
            .filter(|key| !key.is_empty());
        match key {
            Some(key) if self.holds_agent_key_owner(id) => {
                self.agent_keys.insert(id.clone(), key);
                true
            }
            _ => {
                self.agent_keys.remove(id);
                false
            }
        }
    }

    /// The agent keys as the file keeps them: only what still names an SSH profile or a
    /// gateway.
    fn agent_keys_to_save(&self) -> BTreeMap<String, String> {
        self.agent_keys
            .iter()
            .filter(|(id, _)| self.holds_agent_key_owner(id))
            .map(|(id, key)| (id.as_str().to_owned(), key.clone()))
            .collect()
    }

    /// Forgets the agent key of `id`, if it had one.
    pub fn forget_agent_key(&mut self, id: &ProfileId) {
        self.agent_keys.remove(id);
    }

    /// Whether `id` is an SSH profile or an own gateway: what an agent key can limit.
    pub(crate) fn holds_agent_key_owner(&self, id: &ProfileId) -> bool {
        self.ssh.iter().any(|profile| profile.id == *id)
            || self.gateways.iter().any(|gateway| gateway.id == *id)
    }

    /// Forgets the agent keys of identifiers that are no longer an SSH profile or a gateway:
    /// one removed, or replaced by a profile of another protocol.
    fn forget_stale_agent_keys(&mut self) {
        let stale: Vec<ProfileId> = self
            .agent_keys
            .keys()
            .filter(|id| !self.holds_agent_key_owner(id))
            .cloned()
            .collect();
        for id in stale {
            self.agent_keys.remove(&id);
        }
    }

    /// Whether the file was unreadable or missing when opened and its last good copy was read
    /// instead, as the C# `DocumentsRecoveredFromBackup` says it.
    #[must_use]
    pub fn recovered_from_backup(&self) -> bool {
        self.recovered
    }

    /// Whether the file says there is an SSH policy file beside it.
    #[must_use]
    pub fn ssh_policy_file(&self) -> bool {
        self.ssh_policy_file
    }

    /// The marker the profile file holds now; `None` when it cannot be told.
    pub(crate) fn ssh_policy_file_on_disk(&self) -> Option<bool> {
        let table: toml::Table = fs::read_to_string(&self.path).ok()?.parse().ok()?;
        table.get("version")?;
        Some(
            table
                .get("ssh_policy_file")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false),
        )
    }

    /// Reads the file again, the shared gateways, which it does not hold, kept. A missing file,
    /// or one only its last good copy can be read for, leaves the store as it is.
    pub(crate) fn reload(&mut self) -> Result<(), StoreError> {
        if !self.path.exists() {
            return Ok(());
        }
        let mut read = Self::open(self.path.clone())?;
        if read.recovered {
            return Ok(());
        }
        read.shared_gateways = std::mem::take(&mut self.shared_gateways);
        *self = read;
        Ok(())
    }

    /// Sets the SSH policy marker in memory; [`crate::ssh_policy`] alone calls it.
    pub(crate) fn set_ssh_policy_file(&mut self, marked: bool) {
        self.ssh_policy_file = marked;
    }

    /// File this store reads and writes.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// SSH profiles, in file order.
    #[must_use]
    pub fn ssh_profiles(&self) -> &[SshProfile] {
        &self.ssh
    }

    /// RDP profiles, in file order.
    #[must_use]
    pub fn rdp_profiles(&self) -> &[RdpProfile] {
        &self.rdp
    }

    /// Telnet profiles, in file order.
    #[must_use]
    pub fn telnet_profiles(&self) -> &[TelnetProfile] {
        &self.telnet
    }

    /// VNC profiles, in file order.
    #[must_use]
    pub fn vnc_profiles(&self) -> &[VncProfile] {
        &self.vnc
    }

    /// Local profiles, in file order.
    #[must_use]
    pub fn local_profiles(&self) -> &[LocalProfile] {
        &self.local
    }

    /// `WinRM` profiles, in file order.
    #[must_use]
    pub fn winrm_profiles(&self) -> &[WinRmProfile] {
        &self.winrm
    }

    /// Adds or replaces `WinRM` profiles by identifier; the order of existing ones is kept.
    pub fn merge_winrm(&mut self, incoming: impl IntoIterator<Item = WinRmProfile>) -> MergeReport {
        merge_into(&mut self.winrm, incoming, |profile| &profile.id)
    }

    /// FTP profiles, in file order.
    #[must_use]
    pub fn ftp_profiles(&self) -> &[FtpProfile] {
        &self.ftp
    }

    /// Adds or replaces FTP profiles by identifier; the order of existing ones is kept.
    pub fn merge_ftp(&mut self, incoming: impl IntoIterator<Item = FtpProfile>) -> MergeReport {
        merge_into(&mut self.ftp, incoming, |profile| &profile.id)
    }

    /// Citrix profiles, in file order.
    #[must_use]
    pub fn citrix_profiles(&self) -> &[CitrixProfile] {
        &self.citrix
    }

    /// Adds or replaces Citrix profiles by identifier; the order of existing ones is kept.
    pub fn merge_citrix(
        &mut self,
        incoming: impl IntoIterator<Item = CitrixProfile>,
    ) -> MergeReport {
        merge_into(&mut self.citrix, incoming, |profile| &profile.id)
    }

    /// Web consoles, in file order.
    #[must_use]
    pub fn web_profiles(&self) -> &[WebProfile] {
        &self.web
    }

    /// Adds or replaces web consoles by identifier; the order of existing ones is kept.
    pub fn merge_web(&mut self, incoming: impl IntoIterator<Item = WebProfile>) -> MergeReport {
        merge_into(&mut self.web, incoming, |profile| &profile.id)
    }

    /// Tool entries, in file order.
    #[must_use]
    pub fn tool_profiles(&self) -> &[ToolProfile] {
        &self.tools
    }

    /// Adds or replaces tool entries by identifier; the order of existing ones is kept.
    pub fn merge_tools(&mut self, incoming: impl IntoIterator<Item = ToolProfile>) -> MergeReport {
        merge_into(&mut self.tools, incoming, |profile| &profile.id)
    }

    /// SSH gateways, in file order.
    #[must_use]
    pub fn gateways(&self) -> &[SshGateway] {
        &self.gateways
    }

    /// Replaces the gateways of the shared sources. Only those in the shared namespace are
    /// kept, and a parent outside it is dropped, as the C# `SharedProfileSanitizer`: a shared
    /// file can neither name nor shadow a gateway of the user's own. Nothing is saved.
    pub fn set_shared_gateways(&mut self, gateways: impl IntoIterator<Item = SshGateway>) {
        self.shared_gateways = gateways
            .into_iter()
            .filter(|gateway| crate::shared_sessions::is_shared(gateway.id.as_str()))
            .map(|mut gateway| {
                if gateway
                    .parent
                    .as_ref()
                    .is_some_and(|parent| !crate::shared_sessions::is_shared(parent.as_str()))
                {
                    gateway.parent = None;
                }
                gateway
            })
            .collect();
    }

    /// The gateways to go through to reach a server whose gateway is `gateway`, nearest to
    /// this machine first: the gateway's parents from the farthest back, then the gateway.
    ///
    /// # Errors
    ///
    /// [`RouteError`] when a gateway on the way is not in the store, or comes back, or when
    /// there are more than [`MAX_GATEWAY_CHAIN_DEPTH`] of them, as the C# refuses at connect.
    pub fn route(&self, gateway: Option<&ProfileId>) -> Result<Vec<SshGateway>, RouteError> {
        let mut route = Vec::new();
        let mut next = gateway;
        while let Some(id) = next {
            if route.iter().any(|seen: &SshGateway| &seen.id == id) {
                return Err(RouteError::Loop(id.clone()));
            }
            if route.len() >= MAX_GATEWAY_CHAIN_DEPTH {
                return Err(RouteError::TooDeep(id.clone()));
            }
            // A shared identifier is never a saved gateway's: the saved ones are looked at
            // first all the same.
            let found = self
                .gateways
                .iter()
                .chain(&self.shared_gateways)
                .find(|candidate| &candidate.id == id)
                .ok_or_else(|| RouteError::MissingGateway(id.clone()))?;
            route.push(found.clone());
            next = found.parent.as_ref();
        }
        route.reverse();
        Ok(route)
    }

    /// Removes the SSH gateway `id`, as the C# delete does: the servers that went through
    /// it connect directly, and the gateways reached through it are reached directly. What
    /// it changed; `None` when there was no such gateway.
    pub fn remove_gateway(&mut self, id: &ProfileId) -> Option<GatewayRemoval> {
        if !self.gateways.iter().any(|gateway| gateway.id == *id) {
            return None;
        }
        let mut servers = 0;
        let routes = self
            .ssh
            .iter_mut()
            .map(|profile| &mut profile.gateway)
            .chain(self.rdp.iter_mut().map(|profile| &mut profile.gateway))
            .chain(self.winrm.iter_mut().map(|profile| &mut profile.gateway))
            .chain(self.web.iter_mut().map(|profile| &mut profile.gateway));
        for route in routes.filter(|route| route.as_ref() == Some(id)) {
            *route = None;
            servers += 1;
        }
        let mut gateways = 0;
        for parent in self
            .gateways
            .iter_mut()
            .map(|gateway| &mut gateway.parent)
            .filter(|parent| parent.as_ref() == Some(id))
        {
            *parent = None;
            gateways += 1;
        }
        let mut folders = 0;
        for defaults in self.folder_defaults.values_mut() {
            if defaults.gateway.as_ref() == Some(id) {
                defaults.gateway = None;
                folders += 1;
            }
        }
        self.folder_defaults
            .retain(|_, defaults| !defaults.is_empty());
        self.gateways.retain(|gateway| gateway.id != *id);
        self.agent_keys.remove(id);
        Some(GatewayRemoval {
            servers,
            gateways,
            folders,
        })
    }

    /// The tunnels kept to be opened in one click.
    #[must_use]
    pub fn tunnel_presets(&self) -> &[TunnelPreset] {
        &self.tunnel_presets
    }

    /// Adds or replaces tunnel presets by identifier; the order of existing ones is kept.
    pub fn merge_tunnel_presets(&mut self, incoming: impl IntoIterator<Item = TunnelPreset>) {
        let _ = merge_into(&mut self.tunnel_presets, incoming, |preset| &preset.id);
    }

    /// Removes the tunnel preset `id`; whether it was there.
    pub fn remove_tunnel_preset(&mut self, id: &ProfileId) -> bool {
        let before = self.tunnel_presets.len();
        self.tunnel_presets.retain(|preset| preset.id != *id);
        self.tunnel_presets.len() != before
    }

    /// The saved gateway `id` names, its case ignored when none matches exactly.
    #[must_use]
    pub fn gateway_named(&self, id: &ProfileId) -> Option<&SshGateway> {
        let folded = |id: &ProfileId| id.as_str().trim().to_lowercase();
        self.gateways
            .iter()
            .find(|gateway| gateway.id == *id)
            .or_else(|| {
                self.gateways
                    .iter()
                    .find(|gateway| folded(&gateway.id) == folded(id))
            })
    }

    /// How many tunnel presets go through the saved gateway `id`.
    #[must_use]
    pub fn presets_using_gateway(&self, id: &ProfileId) -> usize {
        self.tunnel_presets
            .iter()
            .filter(|preset| {
                self.gateway_named(&preset.gateway)
                    .is_some_and(|gateway| gateway.id == *id)
            })
            .count()
    }

    /// Adds or replaces SSH gateways by identifier; the order of existing ones is kept.
    pub fn merge_gateways(
        &mut self,
        incoming: impl IntoIterator<Item = SshGateway>,
    ) -> MergeReport {
        let report = merge_into(&mut self.gateways, incoming, |gateway| &gateway.id);
        self.forget_stale_agent_keys();
        report
    }

    /// As [`Self::merge_gateways`], for gateways that came from a file: whatever agent key
    /// the store held for an identifier the file reuses is forgotten, so a file never
    /// inherits one.
    pub fn merge_gateways_imported(
        &mut self,
        incoming: impl IntoIterator<Item = SshGateway>,
    ) -> MergeReport {
        let incoming: Vec<SshGateway> = incoming.into_iter().collect();
        for gateway in &incoming {
            self.forget_agent_key(&gateway.id);
        }
        self.merge_gateways(incoming)
    }

    /// Adds or replaces SSH profiles by identifier; the order of existing profiles is kept.
    ///
    /// A profile already in the store keeps the approval of its post-connect steps: an
    /// approval names what it approved, so it still holds only if the incoming steps are the
    /// same. An approval is never taken from the incoming profile.
    pub fn merge(&mut self, incoming: impl IntoIterator<Item = SshProfile>) -> MergeReport {
        let incoming: Vec<SshProfile> = incoming
            .into_iter()
            .map(|mut profile| {
                profile.post_connect.approved = self
                    .ssh
                    .iter()
                    .find(|existing| existing.id == profile.id)
                    .and_then(|existing| existing.post_connect.approved.clone());
                profile
            })
            .collect();
        let report = merge_into(&mut self.ssh, incoming, |profile| &profile.id);
        self.forget_stale_remote_forward_approvals();
        self.forget_stale_agent_keys();
        report
    }

    /// Records that the user approved `steps` as the post-connect steps of the SSH profile
    /// `id`; whether it was there. Steps changed since the user saw them are not approved by
    /// this: the approval names the steps shown.
    pub fn approve_post_connect(&mut self, id: &ProfileId, steps: &[PostConnectStep]) -> bool {
        match self.ssh.iter_mut().find(|profile| profile.id == *id) {
            Some(profile) => {
                // What each step does is approved; a step that arrived from outside keeps
                // its mark until the user says yes to it (`trust_post_connect`).
                profile.post_connect.approved = Some(
                    steps
                        .iter()
                        .map(|step| PostConnectStep {
                            untrusted: false,
                            ..step.clone()
                        })
                        .collect(),
                );
                true
            }
            None => false,
        }
    }

    /// Records the user's yes to the steps `steps` of profile `id`, shown to them as they
    /// are: approved, and none of them waits for a Run any more.
    ///
    /// Recorded only when the stored profile still holds exactly the steps that were shown, as
    /// the C# checks before it saves the approval: when they changed while the question was
    /// open, nothing is written and the next connect asks again. Whether it was recorded.
    pub fn trust_post_connect(&mut self, id: &ProfileId, steps: &[PostConnectStep]) -> bool {
        match self.ssh.iter_mut().find(|profile| profile.id == *id) {
            Some(profile) if profile.post_connect.steps != steps => false,
            Some(profile) => {
                profile.post_connect =
                    crate::post_connect::PostConnect::approved_as(steps.to_vec());
                true
            }
            None => false,
        }
    }

    /// Adds or replaces RDP profiles by identifier; the order of existing profiles is kept.
    pub fn merge_rdp(&mut self, incoming: impl IntoIterator<Item = RdpProfile>) -> MergeReport {
        let report = merge_into(&mut self.rdp, incoming, |profile| &profile.id);
        self.forget_stale_remote_forward_approvals();
        self.forget_stale_agent_keys();
        report
    }

    /// As [`Self::merge`], for SSH profiles that came from a file: whatever remote forward
    /// approval the store held for an identifier the file reuses is forgotten, as the C#
    /// import marks every profile it brings unconfirmed (`ImportedProfileSanitizer`).
    pub fn merge_imported(
        &mut self,
        incoming: impl IntoIterator<Item = SshProfile>,
    ) -> MergeReport {
        let incoming: Vec<SshProfile> = incoming.into_iter().collect();
        for profile in &incoming {
            self.forget_remote_forward_approval(&profile.id);
            self.forget_agent_key(&profile.id);
        }
        self.merge(incoming)
    }

    /// As [`Self::merge_rdp`], for RDP profiles that came from a file; see
    /// [`Self::merge_imported`].
    pub fn merge_rdp_imported(
        &mut self,
        incoming: impl IntoIterator<Item = RdpProfile>,
    ) -> MergeReport {
        let incoming: Vec<RdpProfile> = incoming.into_iter().collect();
        for profile in &incoming {
            self.forget_remote_forward_approval(&profile.id);
            self.forget_agent_key(&profile.id);
        }
        self.merge_rdp(incoming)
    }

    /// Forgets the remote forward approval of profile `id`, if it had one.
    pub fn forget_remote_forward_approval(&mut self, id: &ProfileId) {
        self.remote_forward_approved.remove(id);
    }

    /// Forgets the remote forward approvals of profiles that no longer carry the pair
    /// approved: a port changed asks again, even when it is changed back.
    fn forget_stale_remote_forward_approvals(&mut self) {
        let held: Vec<ProfileId> = self
            .remote_forward_approved
            .iter()
            .filter(|(id, pair)| self.stored_remote_forward(id) != Some(**pair))
            .map(|(id, _)| id.clone())
            .collect();
        for id in held {
            self.remote_forward_approved.remove(&id);
        }
    }

    /// Adds or replaces Telnet profiles by identifier; the order of existing profiles is
    /// kept.
    pub fn merge_telnet(
        &mut self,
        incoming: impl IntoIterator<Item = TelnetProfile>,
    ) -> MergeReport {
        merge_into(&mut self.telnet, incoming, |profile| &profile.id)
    }

    /// Adds or replaces VNC profiles by identifier; the order of existing profiles is kept.
    pub fn merge_vnc(&mut self, incoming: impl IntoIterator<Item = VncProfile>) -> MergeReport {
        merge_into(&mut self.vnc, incoming, |profile| &profile.id)
    }

    /// Adds or replaces local profiles by identifier; the order of existing profiles is kept.
    ///
    /// A profile already in the store keeps its approval: an approval names what it approved,
    /// so it still holds only if the incoming profile runs the same thing. An approval is
    /// never taken from the incoming profile.
    pub fn merge_local(&mut self, incoming: impl IntoIterator<Item = LocalProfile>) -> MergeReport {
        let incoming: Vec<LocalProfile> = incoming
            .into_iter()
            .map(|mut profile| {
                profile.approved = self
                    .local
                    .iter()
                    .find(|existing| existing.id == profile.id)
                    .and_then(|existing| existing.approved.clone());
                profile
            })
            .collect();
        merge_into(&mut self.local, incoming, |profile| &profile.id)
    }

    /// Records what the user approved for the local profile `id`; whether it was there.
    pub fn approve_local(&mut self, id: &ProfileId, approval: LocalApproval) -> bool {
        match self.local.iter_mut().find(|profile| profile.id == *id) {
            Some(profile) => {
                profile.approved = Some(approval);
                true
            }
            None => false,
        }
    }

    /// The operating system profile `id` declares for its far end, as the C# `RemoteOs`;
    /// `Auto` for a profile that declares none, has no such field, or is not in the store.
    #[must_use]
    pub fn remote_os_of(&self, id: &ProfileId) -> RemoteOs {
        self.ssh
            .iter()
            .find(|profile| &profile.id == id)
            .map(|profile| profile.remote_os)
            .or_else(|| {
                self.telnet
                    .iter()
                    .find(|profile| &profile.id == id)
                    .map(|profile| profile.remote_os)
            })
            .or_else(|| {
                self.rdp
                    .iter()
                    .find(|profile| &profile.id == id)
                    .map(|profile| profile.remote_os)
            })
            .or_else(|| {
                self.local
                    .iter()
                    .find(|profile| &profile.id == id)
                    .map(|profile| profile.remote_os)
            })
            .or_else(|| {
                self.vnc
                    .iter()
                    .find(|profile| &profile.id == id)
                    .map(|profile| profile.remote_os)
            })
            .or_else(|| {
                self.ftp
                    .iter()
                    .find(|profile| &profile.id == id)
                    .map(|profile| profile.remote_os)
            })
            .or_else(|| {
                self.web
                    .iter()
                    .find(|profile| &profile.id == id)
                    .map(|profile| profile.remote_os)
            })
            .or_else(|| {
                self.citrix
                    .iter()
                    .find(|profile| &profile.id == id)
                    .map(|profile| profile.remote_os)
            })
            .or_else(|| {
                self.winrm
                    .iter()
                    .find(|profile| &profile.id == id)
                    .map(|profile| profile.remote_os)
            })
            .unwrap_or_default()
    }

    /// Whether profile `id` is marked as a favorite.
    #[must_use]
    pub fn is_favorite(&self, id: &ProfileId) -> bool {
        self.favorites.binary_search(id).is_ok()
    }

    /// Marks profile `id` as a favorite, or no longer, as the C# tree menu and server form
    /// do; whether that changed anything. A profile not in the store is not marked.
    pub fn set_favorite(&mut self, id: &ProfileId, favorite: bool) -> bool {
        match (self.favorites.binary_search(id), favorite) {
            (Err(at), true) if self.holds(id) => {
                self.favorites.insert(at, id.clone());
                true
            }
            (Ok(at), false) => {
                self.favorites.remove(at);
                true
            }
            _ => false,
        }
    }

    /// What profile `id` says of its server; nothing for one that says nothing.
    #[must_use]
    pub fn metadata(&self, id: &ProfileId) -> Option<&ProfileMetadata> {
        self.metadata.get(id)
    }

    /// Keeps `metadata` for profile `id`, taken away when it says nothing; a profile not in
    /// the store keeps none. Whether it is kept.
    pub fn set_metadata(&mut self, id: &ProfileId, metadata: ProfileMetadata) -> bool {
        if metadata.is_empty() || !self.holds(id) {
            self.metadata.remove(id);
            return false;
        }
        self.metadata.insert(id.clone(), metadata);
        true
    }

    /// Marks profile `id` as come from `origin`, what else it says kept; whether it is kept.
    pub fn set_origin(&mut self, id: &ProfileId, origin: ProfileOrigin) -> bool {
        let metadata = ProfileMetadata {
            origin: Some(origin),
            ..self.metadata.get(id).cloned().unwrap_or_default()
        };
        self.set_metadata(id, metadata)
    }

    /// Whether a profile of any protocol is `id`.
    fn holds(&self, id: &ProfileId) -> bool {
        self.ssh.iter().any(|profile| profile.id == *id)
            || self.rdp.iter().any(|profile| profile.id == *id)
            || self.telnet.iter().any(|profile| profile.id == *id)
            || self.vnc.iter().any(|profile| profile.id == *id)
            || self.local.iter().any(|profile| profile.id == *id)
            || self.winrm.iter().any(|profile| profile.id == *id)
            || self.ftp.iter().any(|profile| profile.id == *id)
            || self.citrix.iter().any(|profile| profile.id == *id)
            || self.web.iter().any(|profile| profile.id == *id)
            || self.tools.iter().any(|profile| profile.id == *id)
    }

    /// Removes the profile `id`, of any protocol; whether it was there. A favorite no
    /// longer.
    pub fn remove(&mut self, id: &ProfileId) -> bool {
        self.set_favorite(id, false);
        self.metadata.remove(id);
        self.citrix_ica_approved.remove(id);
        self.remote_forward_approved.remove(id);
        self.agent_keys.remove(id);
        let before = self.len();
        self.ssh.retain(|profile| profile.id != *id);
        self.rdp.retain(|profile| profile.id != *id);
        self.telnet.retain(|profile| profile.id != *id);
        self.vnc.retain(|profile| profile.id != *id);
        self.local.retain(|profile| profile.id != *id);
        self.winrm.retain(|profile| profile.id != *id);
        self.ftp.retain(|profile| profile.id != *id);
        self.citrix.retain(|profile| profile.id != *id);
        self.web.retain(|profile| profile.id != *id);
        self.tools.retain(|profile| profile.id != *id);
        self.credential_lookup_waiting.remove(id);
        self.len() != before
    }

    /// The folders kept for themselves, empty ones included.
    #[must_use]
    pub fn folders(&self) -> &[String] {
        &self.folders
    }

    /// The folder of every profile, of any protocol.
    fn groups(&self) -> impl Iterator<Item = Option<&str>> {
        self.ssh
            .iter()
            .map(|p| p.group.as_deref())
            .chain(self.rdp.iter().map(|p| p.group.as_deref()))
            .chain(self.telnet.iter().map(|p| p.group.as_deref()))
            .chain(self.vnc.iter().map(|p| p.group.as_deref()))
            .chain(self.local.iter().map(|p| p.group.as_deref()))
            .chain(self.winrm.iter().map(|p| p.group.as_deref()))
            .chain(self.ftp.iter().map(|p| p.group.as_deref()))
            .chain(self.citrix.iter().map(|p| p.group.as_deref()))
            .chain(self.web.iter().map(|p| p.group.as_deref()))
            .chain(self.tools.iter().map(|p| p.group.as_deref()))
    }

    /// The folder of every profile, of any protocol, to change.
    fn groups_mut(&mut self) -> impl Iterator<Item = &mut Option<String>> {
        self.ssh
            .iter_mut()
            .map(|p| &mut p.group)
            .chain(self.rdp.iter_mut().map(|p| &mut p.group))
            .chain(self.telnet.iter_mut().map(|p| &mut p.group))
            .chain(self.vnc.iter_mut().map(|p| &mut p.group))
            .chain(self.local.iter_mut().map(|p| &mut p.group))
            .chain(self.winrm.iter_mut().map(|p| &mut p.group))
            .chain(self.ftp.iter_mut().map(|p| &mut p.group))
            .chain(self.citrix.iter_mut().map(|p| &mut p.group))
            .chain(self.web.iter_mut().map(|p| &mut p.group))
            .chain(self.tools.iter_mut().map(|p| &mut p.group))
    }

    /// Every folder the tree shows: those kept for themselves, those of the profiles, and
    /// every folder on the way to them; each once, normalised.
    #[must_use]
    pub fn folder_paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = self
            .groups()
            .filter_map(|group| group.map(folder::normal))
            .chain(self.folders.iter().cloned())
            .filter(|path| !path.is_empty())
            .flat_map(|path| {
                let parts: Vec<String> = folder::parts(&path)
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                (1..=parts.len())
                    .map(|end| parts[..end].join("/"))
                    .collect::<Vec<_>>()
            })
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// Keeps folder `name` under `parent` for itself; its path.
    ///
    /// # Errors
    ///
    /// [`FolderError::InvalidName`] for an empty name or one with a `/`,
    /// [`FolderError::Collision`] when a folder of that name is already there.
    pub fn add_folder(&mut self, parent: &str, name: &str) -> Result<String, FolderError> {
        let path = folder::child(parent, name)?;
        if self
            .folder_paths()
            .iter()
            .any(|existing| folder::same_folder(existing, &path))
        {
            return Err(FolderError::Collision);
        }
        self.folders.push(path.clone());
        Ok(path)
    }

    /// Keeps every folder of `paths` for itself, the ones the tree has not got yet, in order:
    /// the tree's folders are worked out once, not once per folder. The number kept.
    pub fn add_folders(&mut self, paths: &[String]) -> usize {
        let mut known: std::collections::HashSet<String> = self
            .folder_paths()
            .iter()
            .map(|path| path.to_lowercase())
            .collect();
        let mut kept = 0;
        for path in paths {
            let path = folder::normal(path);
            if path.is_empty() || !known.insert(path.to_lowercase()) {
                continue;
            }
            // Its way there is the tree's from now on, as `folder_paths` lists it.
            let parts = folder::parts(&path);
            for end in 1..parts.len() {
                known.insert(parts[..end].join("/").to_lowercase());
            }
            self.folders.push(path);
            kept += 1;
        }
        kept
    }

    /// Renames folder `path` to `name`, at the same level: its profiles and its folders
    /// follow. Its new path.
    ///
    /// # Errors
    ///
    /// As [`Self::add_folder`], and [`FolderError::Missing`] for no such folder.
    pub fn rename_folder(&mut self, path: &str, name: &str) -> Result<String, FolderError> {
        let renamed = folder::child(&folder::parent(path), name)?;
        self.relocate(path, &renamed)
    }

    /// Moves folder `path` under `parent`, the top level for an empty one: its profiles and
    /// its folders follow. Its new path.
    ///
    /// # Errors
    ///
    /// [`FolderError::IntoItself`] when `parent` is the folder or inside it,
    /// [`FolderError::Collision`] when a folder of its name is already there,
    /// [`FolderError::Missing`] for no such folder.
    pub fn move_folder(&mut self, path: &str, parent: &str) -> Result<String, FolderError> {
        if folder::is_within(parent, path) {
            return Err(FolderError::IntoItself);
        }
        let moved = folder::child(parent, &folder::name(path))?;
        self.relocate(path, &moved)
    }

    /// Gives folder `path`, and all it holds, the path `to`.
    fn relocate(&mut self, path: &str, to: &str) -> Result<String, FolderError> {
        let path = folder::normal(path);
        if path.is_empty() || !self.folder_paths().contains(&path) {
            return Err(FolderError::Missing);
        }
        if path == to {
            return Ok(path);
        }
        let taken = self.folder_paths().iter().any(|existing| {
            folder::same_folder(existing, to) && !folder::same_folder(existing, &path)
        });
        if taken {
            return Err(FolderError::Collision);
        }
        for group in self.groups_mut() {
            if let Some(current) = group
                .as_deref()
                .filter(|current| folder::is_within(current, &path))
            {
                *group = Some(folder::relabel(current, &path, to));
            }
        }
        for kept in &mut self.folders {
            if folder::is_within(kept, &path) {
                *kept = folder::relabel(kept, &path, to);
            }
        }
        // Their colours follow them.
        let colors = std::mem::take(&mut self.folder_colors);
        self.folder_colors = colors
            .into_iter()
            .map(|(colored, color)| {
                if folder::is_within(&colored, &path) {
                    (folder::relabel(&colored, &path, to), color)
                } else {
                    (colored, color)
                }
            })
            .collect();
        // And the names they carry on the tabs.
        let names = std::mem::take(&mut self.folder_tab_names);
        self.folder_tab_names = names
            .into_iter()
            .map(|(named, name)| {
                if folder::is_within(&named, &path) {
                    (folder::relabel(&named, &path, to), name)
                } else {
                    (named, name)
                }
            })
            .collect();
        // So do their defaults, as `FolderRenameService` moves the group defaults.
        let defaults = std::mem::take(&mut self.folder_defaults);
        self.folder_defaults = defaults
            .into_iter()
            .map(|(named, set)| {
                if folder::is_within(&named, &path) {
                    (folder::relabel(&named, &path, to), set)
                } else {
                    (named, set)
                }
            })
            .collect();
        Ok(to.to_owned())
    }

    /// Puts profile `id`, of any protocol, in folder `group`, none for `None`; whether it is
    /// saved.
    pub fn set_group(&mut self, id: &ProfileId, group: Option<String>) -> bool {
        let group = group
            .map(|path| folder::normal(&path))
            .filter(|path| !path.is_empty());
        self.profile_fields_mut(id)
            .map(|(_, current)| *current = group)
            .is_some()
    }

    /// Moves profile `id` into folder `group` as [`Self::set_group`] does and, when that
    /// changes its folder, fills what it leaves unset from the folder's defaults
    /// ([`Self::apply_folder_defaults`]); what it filled. `None` when the profile is not
    /// there, an empty list when nothing was filled.
    pub fn move_into_folder(
        &mut self,
        id: &ProfileId,
        group: Option<String>,
    ) -> Option<Vec<InheritedField>> {
        let target = group
            .as_deref()
            .map(folder::normal)
            .filter(|path| !path.is_empty());
        let (_, current) = self.profile_fields_mut(id)?;
        let unchanged = current.as_deref().map(folder::normal) == target;
        self.set_group(id, group);
        Some(if unchanged {
            Vec::new()
        } else {
            self.apply_folder_defaults(id)
        })
    }

    /// Sets the port profile `id` connects to, as the C# bulk edit does; whether it changed.
    /// A local shell has none.
    pub fn set_port(&mut self, id: &ProfileId, port: u16) -> bool {
        match self.port_mut(id) {
            Some(current) if *current != port => {
                *current = port;
                true
            }
            _ => false,
        }
    }

    /// Sets the account profile `id` logs in with, as the C# bulk edit does for SSH, SFTP,
    /// RDP, FTP and `WinRM`; whether it changed. The other protocols name none.
    pub fn set_username(&mut self, id: &ProfileId, username: &str) -> bool {
        let username = Some(username.to_owned());
        match self.username_mut(id) {
            Some(current) if *current != username => {
                *current = username;
                true
            }
            _ => false,
        }
    }

    /// Sets the gateway profile `id` goes through, none for a direct connection, as the C#
    /// bulk "Set gateway" does for SSH, SFTP, RDP, `WinRM` and web consoles; whether it
    /// changed. The other protocols go through none, and a gateway not in the store is not
    /// set.
    pub fn set_gateway(&mut self, id: &ProfileId, gateway: Option<&ProfileId>) -> bool {
        if gateway.is_some_and(|gateway| !self.gateways.iter().any(|known| known.id == *gateway)) {
            return false;
        }
        let gateway = gateway.cloned();
        let current = if let Some(profile) = self.ssh.iter_mut().find(|p| p.id == *id) {
            &mut profile.gateway
        } else if let Some(profile) = self.rdp.iter_mut().find(|p| p.id == *id) {
            &mut profile.gateway
        } else if let Some(profile) = self.winrm.iter_mut().find(|p| p.id == *id) {
            &mut profile.gateway
        } else if let Some(profile) = self.web.iter_mut().find(|p| p.id == *id) {
            &mut profile.gateway
        } else {
            return false;
        };
        if *current == gateway {
            return false;
        }
        *current = gateway;
        true
    }

    /// The SSH profiles that are not in `mode`, and the SSH profiles there are, as the C#
    /// "Apply to all" counts them: shells only, an SFTP profile always opening its files in
    /// a tab.
    #[must_use]
    pub fn ssh_mode_changes(&self, mode: SshMode) -> (usize, usize) {
        let shells = self.ssh.iter().filter(|profile| !profile.sftp);
        let total = shells.clone().count();
        let changes = shells.filter(|profile| profile.ssh_mode != mode).count();
        (changes, total)
    }

    /// Sets `mode` on every SSH profile, as the C# "Apply to all" rewrites every saved SSH
    /// session; SFTP profiles are left as they are. How many changed.
    pub fn set_ssh_modes(&mut self, mode: SshMode) -> usize {
        let mut changed = 0;
        for profile in &mut self.ssh {
            if !profile.sftp && profile.ssh_mode != mode {
                profile.ssh_mode = mode;
                changed += 1;
            }
        }
        changed
    }

    /// The RDP profiles that are not in `mode`, and the RDP profiles there are, as the C#
    /// "Apply to all" counts them (`SettingsViewModel.cs:1671-1675`): every saved RDP
    /// session.
    #[must_use]
    pub fn rdp_mode_changes(&self, mode: RdpMode) -> (usize, usize) {
        let changes = self
            .rdp
            .iter()
            .filter(|profile| RdpMode::of(profile.extras.external) != mode)
            .count();
        (changes, self.rdp.len())
    }

    /// Sets `mode` on every RDP profile, as the C# "Apply to all" rewrites every saved RDP
    /// session (`SettingsViewModel.cs:1690-1708`). How many changed.
    pub fn set_rdp_modes(&mut self, mode: RdpMode) -> usize {
        let mut changed = 0;
        for profile in &mut self.rdp {
            if RdpMode::of(profile.extras.external) != mode {
                profile.extras.external = mode.is_external();
                changed += 1;
            }
        }
        changed
    }

    fn port_mut(&mut self, id: &ProfileId) -> Option<&mut u16> {
        if let Some(profile) = self.ssh.iter_mut().find(|profile| profile.id == *id) {
            return Some(&mut profile.port);
        }
        if let Some(profile) = self.rdp.iter_mut().find(|profile| profile.id == *id) {
            return Some(&mut profile.port);
        }
        if let Some(profile) = self.telnet.iter_mut().find(|profile| profile.id == *id) {
            return Some(&mut profile.port);
        }
        if let Some(profile) = self.vnc.iter_mut().find(|profile| profile.id == *id) {
            return Some(&mut profile.port);
        }
        if let Some(profile) = self.winrm.iter_mut().find(|profile| profile.id == *id) {
            return Some(&mut profile.port);
        }
        if let Some(profile) = self.web.iter_mut().find(|profile| profile.id == *id) {
            return Some(&mut profile.port);
        }
        self.ftp
            .iter_mut()
            .find(|profile| profile.id == *id)
            .map(|profile| &mut profile.port)
    }

    fn username_mut(&mut self, id: &ProfileId) -> Option<&mut Option<String>> {
        if let Some(profile) = self.ssh.iter_mut().find(|profile| profile.id == *id) {
            return Some(&mut profile.username);
        }
        if let Some(profile) = self.rdp.iter_mut().find(|profile| profile.id == *id) {
            return Some(&mut profile.username);
        }
        if let Some(profile) = self.winrm.iter_mut().find(|profile| profile.id == *id) {
            return Some(&mut profile.username);
        }
        self.ftp
            .iter_mut()
            .find(|profile| profile.id == *id)
            .map(|profile| &mut profile.username)
    }

    /// Names profile `id`, of any protocol, `name`, trimmed; whether it is saved and the
    /// name is not empty. A profile the password manager knows by its name keeps being
    /// found: its old name becomes its vault entry name, as the C# rename freezes it.
    pub fn rename_profile(&mut self, id: &ProfileId, name: &str) -> bool {
        let name = name.trim();
        if name.is_empty() {
            return false;
        }
        let Some((current, _)) = self.profile_fields_mut(id) else {
            return false;
        };
        let old = std::mem::replace(current, name.to_owned());
        if old != name {
            self.freeze_vault_entry(id, &old);
        }
        true
    }

    /// The lookup the password manager would make for profile `id`; `None` for a protocol
    /// it is not asked about.
    #[must_use]
    pub fn lookup_target(&self, id: &ProfileId) -> Option<LookupTarget> {
        macro_rules! find {
            ($list:expr) => {
                if let Some(profile) = $list.iter().find(|profile| profile.id == *id) {
                    return Some(LookupTarget::from(profile));
                }
            };
        }
        find!(self.ssh);
        find!(self.rdp);
        find!(self.vnc);
        find!(self.ftp);
        find!(self.winrm);
        None
    }

    /// Whether the password manager waits to be allowed for profile `id`.
    #[must_use]
    pub fn awaits_credential_lookup(&self, id: &ProfileId) -> bool {
        self.credential_lookup_waiting.contains(id)
    }

    /// Makes profile `id` wait; nothing for one not saved.
    pub fn await_credential_lookup(&mut self, id: &ProfileId) {
        if self.holds(id) {
            self.credential_lookup_waiting.insert(id.clone());
        }
    }

    /// The profiles `ids` as they are, before an import writes them.
    #[must_use]
    pub fn lookups_before(&self, ids: impl IntoIterator<Item = ProfileId>) -> LookupsBefore {
        LookupsBefore(
            ids.into_iter()
                .map(|id| {
                    let before = self
                        .lookup_target(&id)
                        .map(|target| (target, self.awaits_credential_lookup(&id)));
                    (id, before)
                })
                .collect(),
        )
    }

    /// After an import: a new profile, or one whose lookup changed, waits; the others are as
    /// they were.
    pub fn await_changed_lookups(&mut self, before: LookupsBefore) {
        for (id, before) in before.0 {
            let Some(now) = self.lookup_target(&id) else {
                continue;
            };
            let waits = before.is_none_or(|(target, waited)| waited || target != now);
            if waits {
                self.credential_lookup_waiting.insert(id);
            } else {
                self.credential_lookup_waiting.remove(&id);
            }
        }
    }

    /// Lets the password manager be asked about profile `id`, while its lookup is still the
    /// one `shown`; whether it is allowed.
    pub fn allow_credential_lookup(&mut self, id: &ProfileId, shown: &LookupTarget) -> bool {
        if self.lookup_target(id).as_ref() != Some(shown) {
            return false;
        }
        self.credential_lookup_waiting.remove(id);
        true
    }

    /// Makes `old_name` the vault entry name of profile `id` when it has none: the password
    /// manager's entry keeps the name the profile had. Not for a profile still waiting to be
    /// allowed: its name came from a file.
    pub fn freeze_vault_entry(&mut self, id: &ProfileId, old_name: &str) {
        if self.awaits_credential_lookup(id) {
            return;
        }
        let entry = if let Some(profile) = self.ssh.iter_mut().find(|p| p.id == *id) {
            &mut profile.vault_entry
        } else if let Some(profile) = self.rdp.iter_mut().find(|p| p.id == *id) {
            &mut profile.vault_entry
        } else if let Some(profile) = self.vnc.iter_mut().find(|p| p.id == *id) {
            &mut profile.vault_entry
        } else {
            return;
        };
        if entry.as_deref().is_none_or(|entry| entry.trim().is_empty()) {
            *entry = Some(old_name.to_owned());
        }
    }

    /// The name and the folder of profile `id`, of any protocol, to change.
    fn profile_fields_mut(&mut self, id: &ProfileId) -> Option<(&mut String, &mut Option<String>)> {
        macro_rules! find {
            ($list:expr) => {
                if let Some(profile) = $list.iter_mut().find(|profile| profile.id == *id) {
                    return Some((&mut profile.name, &mut profile.group));
                }
            };
        }
        find!(self.ssh);
        find!(self.rdp);
        find!(self.telnet);
        find!(self.vnc);
        find!(self.local);
        find!(self.winrm);
        find!(self.ftp);
        find!(self.citrix);
        find!(self.web);
        find!(self.tools);
        None
    }

    /// Deletes folder `path` and the folders in it; their profiles go to no folder, as the
    /// C# Heimdall moves them. How many profiles moved.
    pub fn delete_folder(&mut self, path: &str) -> usize {
        let mut moved = 0;
        for group in self.groups_mut() {
            if group
                .as_deref()
                .is_some_and(|current| folder::is_within(current, path))
            {
                *group = None;
                moved += 1;
            }
        }
        self.folders.retain(|kept| !folder::is_within(kept, path));
        self.folder_colors
            .retain(|colored, _| !folder::is_within(colored, path));
        self.folder_tab_names
            .retain(|named, _| !folder::is_within(named, path));
        // And their defaults, as `FolderDeletionService` removes the group defaults.
        self.folder_defaults
            .retain(|named, _| !folder::is_within(named, path));
        moved
    }

    /// The colour folder `path` was given itself; `None` when it takes its parent's, or none.
    #[must_use]
    pub fn own_folder_color(&self, path: &str) -> Option<FolderColor> {
        self.folder_colors.get(&folder::normal(path)).copied()
    }

    /// The colour folder `path` is shown in: its own, else the nearest one of the folders it
    /// is in, as the C# folders inherit theirs.
    #[must_use]
    pub fn folder_color(&self, path: &str) -> Option<FolderColor> {
        let mut path = folder::normal(path);
        while !path.is_empty() {
            if let Some(color) = self.folder_colors.get(&path) {
                return Some(*color);
            }
            path = folder::parent(&path);
        }
        None
    }

    /// Gives folder `path` `color`, or takes its own away for `None`, so it shows its
    /// parent's again.
    ///
    /// # Errors
    ///
    /// [`FolderError::Missing`] for no such folder.
    pub fn set_folder_color(
        &mut self,
        path: &str,
        color: Option<FolderColor>,
    ) -> Result<(), FolderError> {
        let path = folder::normal(path);
        if path.is_empty() || !self.folder_paths().contains(&path) {
            return Err(FolderError::Missing);
        }
        match color {
            Some(color) => self.folder_colors.insert(path, color),
            None => self.folder_colors.remove(&path),
        };
        Ok(())
    }

    /// The name folder `path` carries on the session tab strip, as stored; `None` when it has
    /// none. Its own only: the folders inside it do not inherit it. Paths compare without case,
    /// as the tree's do.
    #[must_use]
    pub fn folder_tab_name(&self, path: &str) -> Option<&str> {
        self.folder_tab_names
            .iter()
            .find(|(named, _)| folder::same_folder(named, path))
            .map(|(_, name)| name.as_str())
    }

    /// Gives folder `path` the name `name` on the session tab strip, or takes it away for
    /// `None`. The name is stored as given: the caller checks what may be typed. Taking away a
    /// name the folder never had writes nothing.
    ///
    /// # Errors
    ///
    /// [`FolderError::Missing`] for no such folder.
    pub fn set_folder_tab_name(
        &mut self,
        path: &str,
        name: Option<&str>,
    ) -> Result<(), FolderError> {
        let path = folder::normal(path);
        let Some(held) = self
            .folder_paths()
            .into_iter()
            .find(|held| folder::same_folder(held, &path))
        else {
            return Err(FolderError::Missing);
        };
        // Whatever case an older spelling of the path was filed under goes with it.
        self.folder_tab_names
            .retain(|named, _| !folder::same_folder(named, &held));
        if let Some(name) = name.map(str::trim).filter(|name| !name.is_empty()) {
            self.folder_tab_names.insert(held, name.to_owned());
        }
        Ok(())
    }

    /// What folder `path` gives itself; `None` when it sets nothing.
    #[must_use]
    pub fn own_folder_defaults(&self, path: &str) -> Option<&FolderDefaults> {
        self.folder_defaults.get(&folder::normal(path))
    }

    /// Every folder that sets defaults and what it sets, in path order.
    pub fn folder_defaults(&self) -> impl Iterator<Item = (&str, &FolderDefaults)> {
        self.folder_defaults
            .iter()
            .map(|(path, defaults)| (path.as_str(), defaults))
    }

    /// The defaults in force for folder `path`, each from the nearest folder that sets it,
    /// as the C# `GroupDefaultsDto.Resolve`.
    #[must_use]
    pub fn resolve_folder_defaults(&self, path: &str) -> ResolvedDefaults {
        ResolvedDefaults::resolve(path, |named| self.folder_defaults.get(named))
    }

    /// Gives folder `path` `defaults`, or takes them away when they set nothing.
    ///
    /// # Errors
    ///
    /// [`FolderError::Missing`] for no such folder.
    pub fn set_folder_defaults(
        &mut self,
        path: &str,
        defaults: FolderDefaults,
    ) -> Result<(), FolderError> {
        let path = folder::normal(path);
        if path.is_empty() || !self.folder_paths().contains(&path) {
            return Err(FolderError::Missing);
        }
        if defaults.is_empty() {
            self.folder_defaults.remove(&path);
        } else {
            self.folder_defaults.insert(path, defaults);
        }
        Ok(())
    }

    /// The folders whose own defaults send their sessions through gateway `id`, in path
    /// order, as the C# `GatewayReferenceAnalyzer` lists them.
    #[must_use]
    pub fn folders_using_gateway(&self, id: &ProfileId) -> Vec<String> {
        self.folder_defaults
            .iter()
            .filter(|(_, defaults)| defaults.gateway.as_ref() == Some(id))
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// Fills what profile `id` leaves unset from the folder it is in, each field from the
    /// nearest folder that sets it, as the C# `GroupDefaultsDto.ApplyTo`; what it filled.
    ///
    /// Unset is what the C# calls unset where the profile can tell: no account, no key, no
    /// gateway, no environment. The port is a plain number, so it is never touched here
    /// (the editor fills it while it was never edited). A profile in no folder, and one not
    /// in the store (a shared session is never in it), get nothing.
    pub fn apply_folder_defaults(&mut self, id: &ProfileId) -> Vec<InheritedField> {
        let Some(group) = self
            .profile_fields_mut(id)
            .and_then(|(_, group)| group.clone())
        else {
            return Vec::new();
        };
        let resolved = self.resolve_folder_defaults(&group);
        if resolved.is_empty() {
            return Vec::new();
        }
        let mut filled = Vec::new();
        if let Some(profile) = self.ssh.iter_mut().find(|p| p.id == *id) {
            if profile.username.as_deref().is_none_or(str::is_empty)
                && let Some(inherited) = &resolved.username
            {
                profile.username = Some(inherited.value.clone());
                filled.push(InheritedField::Username);
            }
            if profile
                .key_path
                .as_ref()
                .is_none_or(|path| path.as_os_str().is_empty())
                && let Some(inherited) = &resolved.key_path
            {
                profile.key_path = Some(inherited.value.clone());
                filled.push(InheritedField::KeyPath);
            }
        }
        if let Some(inherited) = &resolved.gateway
            && self.gateways.iter().any(|g| g.id == inherited.value)
            && let Some(current) = self.gateway_slot_mut(id)
            && current.is_none()
        {
            *current = Some(inherited.value.clone());
            filled.push(InheritedField::Gateway);
        }
        if let Some(inherited) = &resolved.environment
            && self.metadata.get(id).and_then(|m| m.environment).is_none()
        {
            let metadata = ProfileMetadata {
                environment: Some(inherited.value),
                ..self.metadata.get(id).cloned().unwrap_or_default()
            };
            self.set_metadata(id, metadata);
            filled.push(InheritedField::Environment);
        }
        filled
    }

    /// The gateway of profile `id`, for the protocols that go through one.
    fn gateway_slot_mut(&mut self, id: &ProfileId) -> Option<&mut Option<ProfileId>> {
        if let Some(profile) = self.ssh.iter_mut().find(|p| p.id == *id) {
            Some(&mut profile.gateway)
        } else if let Some(profile) = self.rdp.iter_mut().find(|p| p.id == *id) {
            Some(&mut profile.gateway)
        } else if let Some(profile) = self.winrm.iter_mut().find(|p| p.id == *id) {
            Some(&mut profile.gateway)
        } else {
            self.web
                .iter_mut()
                .find(|p| p.id == *id)
                .map(|profile| &mut profile.gateway)
        }
    }

    /// Number of profiles, all protocols together.
    fn len(&self) -> usize {
        self.ssh.len()
            + self.rdp.len()
            + self.telnet.len()
            + self.vnc.len()
            + self.local.len()
            + self.winrm.len()
            + self.ftp.len()
            + self.citrix.len()
            + self.web.len()
            + self.tools.len()
    }

    /// Applies `change` to a copy, saves the copy, and only then keeps it: a save that fails
    /// leaves the store as it was, the same as its file. A file changed by something else
    /// since this store read or wrote it is not overwritten: another instance on the same
    /// file, the single-instance guard notwithstanding, or an editor, would otherwise lose
    /// its changes without a word.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the save fails, [`StoreError::ChangedOutside`] when the
    /// file changed; the store is then unchanged.
    pub fn apply<T>(&mut self, change: impl FnOnce(&mut Self) -> T) -> Result<T, StoreError> {
        let mut next = self.clone();
        let result = change(&mut next);
        self.check_unchanged()?;
        next.on_disk = OnDisk::Text(next.write()?);
        *self = next;
        Ok(result)
    }

    /// Fails when the file holds something other than what this store last read or wrote:
    /// a file created since it was found missing, or one whose content changed. A file
    /// removed since, or one that cannot be read now, is written as before: nothing of it is
    /// lost, or the write tells what is wrong.
    fn check_unchanged(&self) -> Result<(), StoreError> {
        let Ok(now) = fs::read(&self.path) else {
            return Ok(());
        };
        let changed = match &self.on_disk {
            OnDisk::Unknown => false,
            OnDisk::Absent => true,
            OnDisk::Damaged(known) => *known != now,
            OnDisk::Text(known) => known.as_bytes() != now,
        };
        if changed {
            return Err(StoreError::ChangedOutside {
                path: self.path.clone(),
            });
        }
        Ok(())
    }

    /// Writes the store to its file, creating the directory if needed, whatever the file
    /// holds now: [`Self::apply`] is what looks for a change made outside.
    ///
    /// The content goes to a temporary file in the same directory, which then replaces the
    /// profile file, so an interruption never leaves a truncated file behind. A damaged file
    /// is first copied aside, and is not replaced when that fails.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when serialisation or any file operation fails.
    pub fn save(&self) -> Result<(), StoreError> {
        self.write().map(drop)
    }

    /// Writes the store to its file as [`Self::save`] does, and returns the text written.
    fn write(&self) -> Result<String, StoreError> {
        let text = toml::to_string_pretty(&ProfileFile {
            version: PROFILE_FILE_VERSION,
            ssh_policy_file: self.ssh_policy_file,
            ssh: self.ssh.clone(),
            rdp: self.rdp.clone(),
            telnet: self.telnet.clone(),
            vnc: self.vnc.clone(),
            local: self.local.clone(),
            gateway: self.gateways.clone(),
            winrm: self.winrm.clone(),
            ftp: self.ftp.clone(),
            citrix: self.citrix.clone(),
            web: self.web.clone(),
            tool: self.tools.clone(),
            folder: self.folders.clone(),
            favorite: self.favorites.clone(),
            metadata: self
                .metadata
                .iter()
                .map(|(id, metadata)| (id.as_str().to_owned(), MetadataEntry::of(metadata)))
                .collect(),
            folder_color: self
                .folder_colors
                .iter()
                .map(|(path, color)| (path.clone(), color.name().to_owned()))
                .collect(),
            folder_tab_name: self.folder_tab_names.clone(),
            folder_default: self
                .folder_defaults
                .iter()
                .map(|(path, defaults)| (path.clone(), DefaultsEntry::of(defaults)))
                .collect(),
            citrix_ica_approved: Some(
                self.citrix_ica_approved
                    .iter()
                    // Only what a profile still names: an approval of a profile deleted and
                    // added again with the same file is not one.
                    .filter(|(id, file)| {
                        self.citrix.iter().any(|profile| {
                            profile.id == **id && profile.ica_file.as_ref() == Some(*file)
                        })
                    })
                    .map(|(id, file)| (id.as_str().to_owned(), file.clone()))
                    .collect(),
            ),
            remote_forward_approved: self
                .remote_forward_approved
                .iter()
                // Only what a profile still carries, as the Citrix approvals.
                .filter(|(id, pair)| self.stored_remote_forward(id) == Some(**pair))
                .map(|(id, (bind, local))| {
                    (
                        id.as_str().to_owned(),
                        ForwardApproval {
                            bind: *bind,
                            local: *local,
                        },
                    )
                })
                .collect(),
            tunnel_preset: self.tunnel_presets.clone(),
            credential_lookup_waiting: self.credential_lookup_waiting.clone(),
            agent_key: self.agent_keys_to_save(),
        })?;
        last_good_copy::write_keeping_copy(&self.path, &text, Uncopied::Refuse)?;
        Ok(text)
    }
}

/// Writes `text` to `path` through a temporary file beside it, so an interruption never
/// leaves a truncated file behind.
pub(crate) fn write_atomic(path: &Path, text: &str) -> Result<(), StoreError> {
    replace(path, text.as_bytes(), None).map_err(|source| StoreError::Io {
        path: path.to_owned(),
        source,
    })
}

/// Writes `bytes` to `path` through a temporary file beside it, synced, then renamed over
/// the file: an interruption leaves the old file or the new one, never a truncated one. The
/// folder is made when missing; the file written is private to its owner.
///
/// # Errors
///
/// The folder, the temporary file or the rename fails.
pub fn replace_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace(path, bytes, None)
}

/// [`replace_file`] for a file the user picked: written where a link at `path` leads, its
/// permissions (its mode, on Unix) kept, and a read-only one refused, as writing over it in
/// place would; only the truncation is gone.
///
/// # Errors
///
/// The file is read-only, or the folder, the temporary file or the rename fails.
pub fn replace_user_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let target = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => fs::canonicalize(path)?,
        _ => path.to_owned(),
    };
    let permissions = match fs::metadata(&target) {
        Ok(metadata) => Some(metadata.permissions()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    if permissions.as_ref().is_some_and(fs::Permissions::readonly) {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    replace(&target, bytes, permissions)
}

/// The write of [`replace_file`], the temporary file given `permissions` before the rename.
fn replace(path: &Path, bytes: &[u8], permissions: Option<fs::Permissions>) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    // Before the sync, so the mode change is on disk with the content.
    if let Some(permissions) = permissions {
        temp.as_file().set_permissions(permissions)?;
    }
    temp.as_file().sync_all()?;
    rename_over(temp, path)
}

/// Renames the written and synced `temp` over `target`, the temporary file removed when the
/// rename fails.
///
/// Through [`fs::rename`], not `NamedTempFile::persist`: on Windows persist is a bare
/// `MoveFileExW`, which refuses to replace a file any other program holds open (an editor, an
/// antivirus, a sync client, a second Heimdall), while std retries a refused move as a rename
/// with POSIX semantics (`FileRenameInfoEx`), which replaces a file opened with delete
/// sharing, the reader keeping the content it opened. The C# save does the same
/// (`PosixFileReplace.TryReplace`, used by `SecureFileWriter.WriteAllTextAtomicAsync`). On
/// Unix both are the same `rename(2)`, followed here by a sync of the folder so the new name
/// survives a power cut.
///
/// # Errors
///
/// The temporary file cannot be kept (made a plain file, on Windows) or the rename fails.
pub(crate) fn rename_over(temp: tempfile::NamedTempFile, target: &Path) -> io::Result<()> {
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
        // Best effort too: the file is already replaced, a folder that cannot be synced (some
        // network file systems) must not report the save as failed.
        let dir = target
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let _ = fs::File::open(dir).and_then(|dir| dir.sync_all());
    }
    renamed
}

/// Adds or replaces `incoming` in `list` by identifier, keeping the order of `list`.
fn merge_into<T: PartialEq>(
    list: &mut Vec<T>,
    incoming: impl IntoIterator<Item = T>,
    id: impl Fn(&T) -> &ProfileId,
) -> MergeReport {
    let mut report = MergeReport::default();
    for profile in incoming {
        match list
            .iter_mut()
            .find(|existing| id(existing) == id(&profile))
        {
            Some(existing) if *existing == profile => report.unchanged += 1,
            Some(existing) => {
                *existing = profile;
                report.updated += 1;
            }
            None => {
                list.push(profile);
                report.added += 1;
            }
        }
    }
    report
}
