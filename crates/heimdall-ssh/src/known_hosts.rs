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

//! The `known_hosts` file owned by Heimdall-rs, and the decision it drives.
//!
//! Every failure refuses the connection. russh's own reader treats a file it cannot open as
//! an empty one, which would turn a known host into a first contact; this module checks
//! readability itself before handing the file to russh.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use russh::keys::known_hosts::{known_host_keys_path, learn_known_hosts_path};
use russh::keys::{Algorithm, HashAlg, PublicKey};
use thiserror::Error;

use crate::host_key_details::{self, Change, DetailsFile, HostKeyDetails};
use crate::host_policy::HostRules;
use crate::pins::Pins;
use crate::trust_files::{self, TrustLock};

/// Characters refused in a host name: they carry meaning in a `known_hosts` line, and could
/// otherwise add or alter entries.
const REFUSED_HOST_CHARACTERS: [char; 9] = [',', '#', '[', ']', '|', '*', '?', '!', '@'];

/// Why the `known_hosts` file could not be used.
#[derive(Debug, Error)]
pub enum KnownHostsError {
    /// The host name contains characters that are not safe in a `known_hosts` line.
    #[error("host name not usable in known_hosts")]
    InvalidHost,
    /// The file exists and cannot be read.
    #[error("{path}: {source}")]
    Unreadable {
        /// File concerned.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// A line for this host could not be parsed.
    #[error("{path}: an entry for this host is corrupt")]
    Corrupt {
        /// File concerned.
        path: PathBuf,
    },
    /// The key could not be recorded.
    #[error("{path}: the key could not be recorded")]
    WriteFailed {
        /// File concerned.
        path: PathBuf,
    },
    /// The keys trusted could not be written into another `known_hosts` file.
    #[error("{path}: {source}")]
    ExportFailed {
        /// File concerned.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// The file of trust rules beside `known_hosts` exists and cannot be read. Every
    /// connection is refused: no rules would lift every revocation.
    #[error("{path}: {source}")]
    PolicyUnreadable {
        /// File concerned.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// A line of the file of trust rules is not valid. Every connection is refused.
    #[error("{path}: line {line} of the trust rules is not valid")]
    PolicyCorrupt {
        /// File concerned.
        path: PathBuf,
        /// The line, counted from 1.
        line: usize,
    },
    /// The trust rules could not be written.
    #[error("{path}: the trust rules could not be written")]
    PolicyWriteFailed {
        /// File concerned.
        path: PathBuf,
    },
    /// The host patterns or the key of a trust rule are not valid.
    #[error("the trust rule is not valid")]
    PolicyRuleInvalid,
    /// An entry still names the host after its own lines were removed: a hashed or
    /// wildcard line, which only a person can tell apart from other hosts' entries.
    #[error("{path}: an entry for this host is hashed or shared with others: edit the file")]
    NotForgotten {
        /// File concerned.
        path: PathBuf,
    },
}

/// What the recorded keys say about the key a server presents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The presented key is recorded for this host.
    Trusted,
    /// Nothing is recorded for this host and port.
    Unknown,
    /// A different key of the same algorithm is recorded.
    Changed {
        /// The recorded key.
        recorded: Box<PublicKey>,
    },
    /// Keys are recorded, none of the presented algorithm.
    OtherAlgorithm {
        /// Algorithms recorded for the host.
        recorded: Vec<Algorithm>,
    },
}

/// Compares a presented key with the keys recorded for its host.
#[must_use]
pub fn verdict(recorded: &[PublicKey], offered: &PublicKey) -> Verdict {
    if recorded.is_empty() {
        return Verdict::Unknown;
    }
    if recorded
        .iter()
        .any(|key| key.key_data() == offered.key_data())
    {
        return Verdict::Trusted;
    }
    if let Some(same_algorithm) = recorded
        .iter()
        .find(|key| key.algorithm() == offered.algorithm())
    {
        return Verdict::Changed {
            recorded: Box::new(same_algorithm.clone()),
        };
    }
    Verdict::OtherAlgorithm {
        recorded: recorded.iter().map(PublicKey::algorithm).collect(),
    }
}

/// SHA-256 fingerprint in the OpenSSH form, `SHA256:...`.
#[must_use]
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// Normalises a host name for `known_hosts`: trimmed, ASCII-lowercased, and refused when it
/// contains whitespace, control characters or characters meaningful in the file.
///
/// # Errors
///
/// Returns [`KnownHostsError::InvalidHost`] for an empty or unsafe name.
pub fn validate_host(host: &str) -> Result<String, KnownHostsError> {
    let host = host.trim();
    let unsafe_character =
        |c: char| c.is_whitespace() || c.is_control() || REFUSED_HOST_CHARACTERS.contains(&c);
    if host.is_empty() || host.chars().any(unsafe_character) {
        return Err(KnownHostsError::InvalidHost);
    }
    Ok(host.to_ascii_lowercase())
}

/// The `known_hosts` file of Heimdall-rs.
#[derive(Debug, Clone)]
pub struct KnownHosts {
    path: PathBuf,
}

impl KnownHosts {
    /// The file at `path`; it need not exist yet.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// File read and written.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Keys recorded for `host` on `port`.
    ///
    /// # Errors
    ///
    /// Refuses, rather than answering "nothing recorded", when the host name is unsafe, the
    /// file exists but cannot be read, or an entry for the host is corrupt.
    pub fn recorded(&self, host: &str, port: u16) -> Result<Vec<PublicKey>, KnownHostsError> {
        let host = validate_host(host)?;
        match File::open(&self.path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(KnownHostsError::Unreadable {
                    path: self.path.clone(),
                    source,
                });
            }
        }
        known_host_keys_path(&host, port, &self.path)
            .map(|entries| entries.into_iter().map(|(_, key)| key).collect())
            .map_err(|_| KnownHostsError::Corrupt {
                path: self.path.clone(),
            })
    }

    /// Records `key` for `host` on `port`, creating the file and its directory if needed;
    /// one writer of the trust files at a time.
    ///
    /// # Errors
    ///
    /// Returns [`KnownHostsError`] for an unsafe host name or a failed write.
    pub fn learn(&self, host: &str, port: u16, key: &PublicKey) -> Result<(), KnownHostsError> {
        self.learn_locked(&trust_files::lock(), host, port, key)
    }

    /// [`Self::learn`], the lock of the trust files held by the caller.
    pub(crate) fn learn_locked(
        &self,
        _lock: &TrustLock,
        host: &str,
        port: u16,
        key: &PublicKey,
    ) -> Result<(), KnownHostsError> {
        let host = validate_host(host)?;
        if let Some(dir) = self.path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            fs::create_dir_all(dir).map_err(|_| KnownHostsError::WriteFailed {
                path: self.path.clone(),
            })?;
        }
        learn_known_hosts_path(&host, port, key, &self.path).map_err(|_| {
            KnownHostsError::WriteFailed {
                path: self.path.clone(),
            }
        })
    }

    /// Forgets the keys recorded for `host` on `port`, as they are written when learnt:
    /// the host's own lines go, and its name leaves a line it shares with other hosts;
    /// every other line stays as it is. Whether something was removed. The next connection
    /// asks about the server again. The file is rewritten whole through a file beside it,
    /// as the C# `HostKeyStore` saves its own: a failed write leaves it as it was.
    ///
    /// # Errors
    ///
    /// [`KnownHostsError::NotForgotten`] when a hashed or wildcard entry still names the
    /// host: the file is left for a person to edit rather than the host said forgotten.
    /// Otherwise an unsafe host name, or a file that cannot be read or written.
    pub fn forget(&self, host: &str, port: u16) -> Result<bool, KnownHostsError> {
        let host = validate_host(host)?;
        let lock = trust_files::lock();
        let forgotten = self.forget_locked(&lock, &host, port);
        // The details of its keys go with them, whatever became of the file.
        host_key_details::record(&lock, self, &[Change::Forget { host: &host, port }]);
        forgotten
    }

    /// [`Self::forget`], `host` checked and the lock of the trust files held by the caller.
    fn forget_locked(
        &self,
        lock: &TrustLock,
        host: &str,
        port: u16,
    ) -> Result<bool, KnownHostsError> {
        // A fingerprint pinned for the server goes with its keys.
        let unpinned = Pins::beside(&self.path).unpin_locked(lock, host, port)?;
        let wanted = if port == DEFAULT_SSH_PORT {
            host.to_owned()
        } else {
            format!("[{host}]:{port}")
        };
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(unpinned),
            Err(source) => {
                return Err(KnownHostsError::Unreadable {
                    path: self.path.clone(),
                    source,
                });
            }
        };
        let mut removed = unpinned;
        let mut kept = Vec::new();
        for line in text.lines() {
            match without_host(line, &wanted) {
                Some(rest) if rest.is_empty() => removed = true,
                Some(rest) => {
                    removed = true;
                    kept.push(rest);
                }
                None => kept.push(line.to_owned()),
            }
        }
        if removed {
            let mut rewritten = kept.join("\n");
            if !rewritten.is_empty() {
                rewritten.push('\n');
            }
            trust_files::replace(&self.path, &rewritten).map_err(|_| {
                KnownHostsError::WriteFailed {
                    path: self.path.clone(),
                }
            })?;
        }
        if !self.recorded(host, port)?.is_empty() {
            return Err(KnownHostsError::NotForgotten {
                path: self.path.clone(),
            });
        }
        Ok(removed)
    }
}

/// A key the file trusts for a server, as the C# Heimdall's list of trusted host keys shows
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostEntry {
    /// Host, as written in the file.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Key algorithm, `ssh-ed25519` for one; empty for a fingerprint pinned without its
    /// key.
    pub algorithm: String,
    /// SHA-256 fingerprint, `SHA256:...`.
    pub fingerprint: String,
    /// The key in base64, its SSH wire form as `known_hosts` writes it; `None` for a
    /// fingerprint pinned without its key.
    pub public_key: Option<String>,
    /// Where it came from, when it was first trusted and last seen, as kept beside the
    /// file: unknown when nothing is kept for it.
    pub details: HostKeyDetails,
}

impl KnownHostEntry {
    /// Whether `rules` revoke its key. A fingerprint pinned without its key is not looked at.
    #[must_use]
    pub fn is_revoked_by(&self, rules: &HostRules) -> bool {
        self.public_key
            .as_ref()
            .and_then(|blob| PublicKey::from_openssh(&format!("{} {blob}", self.algorithm)).ok())
            .is_some_and(|key| rules.revoked_key(&key).is_some())
    }
}

impl KnownHosts {
    /// How many host patterns of the file name no host that can be shown (hashed, wildcard or
    /// negated), and so are in no entry of [`Self::entries`].
    ///
    /// # Errors
    ///
    /// The file exists and cannot be read.
    pub fn unnamed(&self) -> Result<usize, KnownHostsError> {
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(source) => {
                return Err(KnownHostsError::Unreadable {
                    path: self.path.clone(),
                    source,
                });
            }
        };
        Ok(text
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with(['#', '@']))
            .filter_map(|line| line.split_once(char::is_whitespace))
            .map(|(patterns, _)| {
                patterns
                    .split(',')
                    .filter(|pattern| plain_host(pattern).is_none())
                    .count()
            })
            .sum())
    }

    /// The keys the file trusts, one per host named plainly, in the order of the file, then
    /// the fingerprints pinned, their algorithm unknown; each with the details kept beside
    /// the file for its host, port and fingerprint, unknown when none are. A hashed or
    /// wildcard pattern names no host that can be shown, and a line whose key cannot be
    /// read trusts nothing: both are left out.
    ///
    /// # Errors
    ///
    /// The file exists and cannot be read. Details that cannot be read are unknown.
    pub fn entries(&self) -> Result<Vec<KnownHostEntry>, KnownHostsError> {
        let mut entries = self.listed()?;
        if entries.is_empty() {
            return Ok(entries);
        }
        let details = DetailsFile::beside(&self.path).details();
        for entry in &mut entries {
            if let Some(found) = details.get(&(
                entry.host.to_ascii_lowercase(),
                entry.port,
                entry.fingerprint.clone(),
            )) {
                entry.details = *found;
            }
        }
        Ok(entries)
    }

    /// [`Self::entries`] without their details: what decides which details are kept.
    pub(crate) fn listed(&self) -> Result<Vec<KnownHostEntry>, KnownHostsError> {
        let pinned = Pins::beside(&self.path)
            .all()?
            .into_iter()
            .map(|(host, port, pin)| KnownHostEntry {
                host,
                port,
                algorithm: String::new(),
                fingerprint: pin,
                public_key: None,
                details: HostKeyDetails::default(),
            });
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(pinned.collect()),
            Err(source) => {
                return Err(KnownHostsError::Unreadable {
                    path: self.path.clone(),
                    source,
                });
            }
        };
        let mut entries = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
                continue;
            }
            let Some((patterns, key)) = line.split_once(char::is_whitespace) else {
                continue;
            };
            let key = key.trim();
            let Ok(parsed) = PublicKey::from_openssh(key) else {
                continue;
            };
            // The base64 of the key as the file writes it, after its type.
            let blob = key.split_whitespace().nth(1).map(str::to_owned);
            for (host, port) in patterns.split(',').filter_map(plain_host) {
                entries.push(KnownHostEntry {
                    host,
                    port,
                    algorithm: parsed.algorithm().to_string(),
                    fingerprint: fingerprint(&parsed),
                    public_key: blob.clone(),
                    details: HostKeyDetails::default(),
                });
            }
        }
        entries.extend(pinned);
        Ok(entries)
    }
}

/// The host and port a pattern names plainly: `host`, or `[host]:port`. `None` for a hashed
/// pattern, a wildcard or a negation.
pub(crate) fn plain_host(pattern: &str) -> Option<(String, u16)> {
    if pattern.is_empty() || pattern.starts_with(['|', '!']) || pattern.contains(['*', '?']) {
        return None;
    }
    match pattern.strip_prefix('[') {
        Some(bracketed) => {
            let (host, port) = bracketed.split_once("]:")?;
            Some((host.to_owned(), port.parse().ok()?))
        }
        None => Some((pattern.to_owned(), DEFAULT_SSH_PORT)),
    }
}

/// Port a `known_hosts` line leaves out of the host name.
pub(crate) const DEFAULT_SSH_PORT: u16 = 22;

/// `line` without the host pattern `wanted`: `None` when the line does not name it (a
/// comment, a marked line, another host), else what is left, empty when nothing is.
fn without_host(line: &str, wanted: &str) -> Option<String> {
    let trimmed = line.trim_start();
    // Comments and marked lines (`@cert-authority`, `@revoked`) are never touched.
    if trimmed.starts_with('#') || trimmed.starts_with('@') {
        return None;
    }
    let (patterns, rest) = trimmed.split_once(char::is_whitespace)?;
    let others: Vec<&str> = patterns
        .split(',')
        .filter(|pattern| !pattern.eq_ignore_ascii_case(wanted))
        .collect();
    if others.len() == patterns.split(',').count() {
        return None;
    }
    if others.is_empty() {
        return Some(String::new());
    }
    Some(format!("{} {rest}", others.join(",")))
}
