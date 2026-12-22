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

//! The import of the user's OpenSSH `known_hosts` at startup, as the C#
//! `KnownHostsStartupSync`: when chosen, once, in the background, its keys trusted as
//! [`known_hosts_import::sync`] decides, and what it did said in the log only.
//!
//! The file is read as the C# `KnownHostsImporter.ImportFile` reads it: a missing file is
//! nothing to import, a larger one than [`MAX_FILE_BYTES`] is refused whole, and its byte
//! order mark is read as .NET's `StreamReader` reads it. Only a file is read: a folder, a
//! device or a pipe in its place is said and left.

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use heimdall_ssh::KnownHostsError;
use heimdall_ssh::known_hosts_import::{
    self, HostKeyDiagnostic, HostKeyNote, HostKeysSynced, MAX_FILE_BYTES, Malformed,
};
use heimdall_ssh::{
    GateRelease, HostPolicy, KnownHosts, RevocationMerge, RuleKind, RuleStatus, UnreadRevocations,
};
use tokio::sync::oneshot;

use crate::text_codec;

/// The marker of a line naming a certification authority.
const AUTHORITY_MARKER: &str = "@cert-authority";

/// Why the file to import was not read.
#[derive(Debug)]
pub enum SourceProblem {
    /// Something else than a file has its name.
    NotAFile,
    /// Larger than [`MAX_FILE_BYTES`].
    TooLarge,
    /// The system refused to read it.
    Unreadable(io::Error),
    /// Its byte order mark names an encoding its bytes do not follow.
    Undecodable,
}

/// The text of the `known_hosts` at `path`: `None` when there is none, as the C# finds
/// nothing to import.
///
/// # Errors
///
/// [`SourceProblem`] when it is no file, too large, or cannot be read.
pub fn read_source(path: &Path) -> Result<Option<String>, SourceProblem> {
    match fs::metadata(path) {
        Ok(metadata) if !metadata.is_file() => return Err(SourceProblem::NotAFile),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(SourceProblem::Unreadable(error)),
    }
    let file = File::open(path).map_err(SourceProblem::Unreadable)?;
    // What was opened, not only what the name pointed at a moment before.
    if !file
        .metadata()
        .map_err(SourceProblem::Unreadable)?
        .is_file()
    {
        return Err(SourceProblem::NotAFile);
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(SourceProblem::Unreadable)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(SourceProblem::TooLarge);
    }
    text_codec::decode_as_read_all_text(&bytes)
        .map(Some)
        .map_err(|_| SourceProblem::Undecodable)
}

/// The text of the `known_hosts` at `source`, or nothing when there is none or it cannot be
/// read: said in the log, prefixed with `what`, and never an error, so that a file that is
/// missing or unreadable blocks nothing.
fn text_or_nothing(source: &Path, what: &str) -> String {
    source_text(source, what).0
}

/// [`text_or_nothing`], and whether the file is there and could not be read.
fn source_text(source: &Path, what: &str) -> (String, bool) {
    let shown = source.display();
    match read_source(source) {
        Ok(Some(text)) => (text, false),
        Ok(None) => {
            log::info!("{what}: '{shown}' does not exist");
            (String::new(), false)
        }
        Err(problem) => {
            match problem {
                SourceProblem::NotAFile => {
                    log::warn!("{what} skipped: '{shown}' is not a file");
                }
                SourceProblem::TooLarge => {
                    log::warn!("{what} refused: file '{shown}' exceeds {MAX_FILE_BYTES} bytes.");
                }
                SourceProblem::Unreadable(error) => {
                    log::warn!("{what} skipped: I/O error reading '{shown}': {error}");
                }
                SourceProblem::Undecodable => {
                    log::warn!("{what} skipped: decoding error in '{shown}'");
                }
            }
            (String::new(), true)
        }
    }
}

/// Why the revocations of the user's file could not be applied at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeFailure {
    /// The rules file could not be written: connections go on, and the revocations of the
    /// user's file are enforced in this run from memory. Carries what went wrong.
    NotWritten(String),
    /// The merge ended without saying anything, having panicked or had no thread to run on:
    /// the revocations of the user's file may not be enforced in this run. Carries what went wrong.
    Panicked(String),
    /// The rules file cannot be read or is corrupt: every SSH connection is refused until it
    /// is fixed. Carries what went wrong, which names the file.
    Unusable(String),
}

impl MergeFailure {
    /// What `error` of [`merge_revocations`] means for the connections.
    #[must_use]
    pub fn of(error: &KnownHostsError) -> Self {
        match error {
            KnownHostsError::PolicyUnreadable { .. } | KnownHostsError::PolicyCorrupt { .. } => {
                Self::Unusable(error.to_string())
            }
            // Listed one by one: a new variant must be given its wording here. The merge
            // fails on the three `Policy*` errors of reading and writing only; the others
            // leave the rules readable, so the connections go on.
            KnownHostsError::PolicyWriteFailed { .. }
            | KnownHostsError::PolicyRuleInvalid
            | KnownHostsError::InvalidHost
            | KnownHostsError::Unreadable { .. }
            | KnownHostsError::Corrupt { .. }
            | KnownHostsError::WriteFailed { .. }
            | KnownHostsError::ExportFailed { .. }
            | KnownHostsError::NotForgotten { .. } => Self::NotWritten(error.to_string()),
        }
    }
}

/// What the startup merge of the user's revocations has to tell, all of it at once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeReport {
    /// The user's `known_hosts`.
    pub source: PathBuf,
    /// Why the rules could not be written or used.
    pub failure: Option<MergeFailure>,
    /// The `@revoked` lines that could not be read.
    pub unread: UnreadRevocations,
    /// The file is there and could not be read: its revocations apply only as they were last
    /// read, if they ever were.
    pub source_unreadable: bool,
    /// The home folder is unknown: the user's file was not looked for.
    pub home_unknown: bool,
    /// The authorities the file names that the trust rules do not hold, each by its patterns
    /// and fingerprint; `None` for one that cannot be identified. None of them is trusted: a
    /// person imports an authority, the startup never does.
    pub authorities: Vec<Option<(String, String)>>,
}

impl MergeReport {
    /// Whether there is nothing to tell.
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.failure.is_none()
            && self.unread.count == 0
            && !self.source_unreadable
            && !self.home_unknown
    }
}

/// [`merge_revocations`] as the startup runs it: the connections waiting at `release`'s gate
/// go on once it ended, however it ended, and never before.
#[must_use]
pub fn merge_revocations_releasing(
    source: &Path,
    store: &Path,
    release: GateRelease,
) -> MergeReport {
    releasing(release, || {
        let (text, source_unreadable) = source_text(source, "known_hosts revocations merge");
        let failure = merge_text(&text, store)
            .err()
            .map(|error| MergeFailure::of(&error));
        MergeReport {
            source: source.to_owned(),
            failure,
            unread: UnreadRevocations::of(&text),
            source_unreadable,
            authorities: unimported_authorities(&text, store),
            home_unknown: false,
        }
    })
}

/// The authorities `text`, the user's `known_hosts`, names that the trust rules beside
/// `store` do not hold, as [`MergeReport::authorities`] lists them; all unidentified when
/// the rules cannot be read or the file has too many.
fn unimported_authorities(text: &str, store: &Path) -> Vec<Option<(String, String)>> {
    match HostPolicy::beside(store).file_rules(text) {
        Ok(found) if !found.too_many => found
            .rules
            .iter()
            .filter(|rule| {
                rule.kind() == RuleKind::CertAuthority && rule.status() != RuleStatus::Existing
            })
            .map(|rule| {
                rule.fingerprint()
                    .map(|fingerprint| (rule.patterns().to_owned(), fingerprint.to_owned()))
            })
            .chain(std::iter::repeat_n(None, found.unread_authorities))
            .collect(),
        Ok(_) | Err(_) => text
            .lines()
            .filter(|line| line.split_whitespace().next() == Some(AUTHORITY_MARKER))
            .map(|_| None)
            .collect(),
    }
}

/// Runs `work` on a thread of its own, started at the first poll, that nothing waits for: a
/// file whose reading never ends keeps neither the runtime nor the process alive, where a
/// blocking task of the runtime would hold both.
///
/// # Errors
///
/// What `work` panicked with, or why the system refused the thread: `work` is then dropped
/// unrun, with all it holds.
async fn detached<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    detached_on(|job| std::thread::Builder::new().spawn(job).map(drop), work).await
}

/// What a thread is given to run.
type Job = Box<dyn FnOnce() + Send>;

/// [`detached`], `spawn` starting the thread.
async fn detached_on<T: Send + 'static>(
    spawn: impl FnOnce(Job) -> io::Result<()>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let (sender, receiver) = oneshot::channel();
    spawn(Box::new(move || {
        let done = panic::catch_unwind(AssertUnwindSafe(work)).map_err(|panicked| {
            panicked
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
                .or_else(|| panicked.downcast_ref::<String>().cloned())
                .unwrap_or_default()
        });
        // Nobody left to tell: the application closed meanwhile.
        let _ = sender.send(done);
    }))
    .map_err(|error| error.to_string())?;
    receiver.await.unwrap_or_else(|gone| Err(gone.to_string()))
}

/// [`merge_revocations_releasing`] off the caller's thread, as [`detached`]: the gate opens
/// when the work ended or its thread died, and not before.
pub async fn merge_revocations_detached(
    source: PathBuf,
    store: PathBuf,
    release: GateRelease,
) -> MergeReport {
    detached(move || merge_revocations_releasing(&source, &store, release))
        .await
        .unwrap_or_else(panicked_report)
}

/// The report of a merge that panicked with `detail`.
fn panicked_report(detail: String) -> MergeReport {
    MergeReport {
        failure: Some(MergeFailure::Panicked(detail)),
        ..MergeReport::default()
    }
}

/// [`run`] off the caller's thread, as [`detached`]; how it went is in the log.
pub async fn run_detached(source: PathBuf, store: PathBuf) {
    let synced = detached(move || {
        // What went wrong is already in the log, said by `run`; nothing else waits for it.
        let _ = run(&source, &KnownHosts::new(store));
    });
    if let Err(detail) = synced.await {
        log::warn!("known_hosts startup sync panicked: {detail}");
    }
}

/// Runs `work`, and only then opens the gate `release` belongs to.
fn releasing<T>(release: GateRelease, work: impl FnOnce() -> T) -> T {
    let _release = release;
    work()
}

/// Copies the `@revoked` lines of the user's OpenSSH `known_hosts` at `source` into the trust
/// rules beside `store`, at every start whatever the import's setting says: a key the user
/// revoked for OpenSSH must not be trusted here either. A file that is missing or cannot be
/// read gives nothing to copy, and is said in the log. `@cert-authority` lines are counted
/// and said in the log, never trusted nor written. What it did is said in the log, counts
/// only.
///
/// # Errors
///
/// [`KnownHostsError`] when the rules file cannot be read, is corrupt, or cannot be written:
/// the revocations of `source` are then held in memory only, for this run.
pub fn merge_revocations(source: &Path, store: &Path) -> Result<RevocationMerge, KnownHostsError> {
    merge_text(
        &text_or_nothing(source, "known_hosts revocations merge"),
        store,
    )
}

/// [`merge_revocations`], the text of the user's file read.
fn merge_text(text: &str, store: &Path) -> Result<RevocationMerge, KnownHostsError> {
    let unread = UnreadRevocations::of(text);
    if unread.count > 0 {
        log::warn!(
            "known_hosts revocations: {} @revoked line(s) could not be read and are not \
             applied, first at lines {:?}",
            unread.count,
            unread.lines
        );
    }
    let done = HostPolicy::beside(store).merge_revoked(text);
    match &done {
        Ok(merged) => log::info!(
            "known_hosts revocations merged: added={}, already={}, inert={}, refused={}, \
             ignored={}, cert-authority lines not trusted={}",
            merged.added,
            merged.already,
            merged.inert,
            merged.refused,
            merged.ignored,
            merged.authorities
        ),
        Err(error) => {
            log::warn!("known_hosts revocations not saved, held in memory for this run: {error}");
        }
    }
    done
}

/// Imports the keys of the `known_hosts` at `source` into `store`, as the C# does at
/// startup, and says in the log what it did, in the C# words: each line left out, each
/// conflict with both fingerprints, then a summary. A file that cannot be read imports
/// nothing.
///
/// # Errors
///
/// [`KnownHostsError`] when `store` or its pins cannot be read, or a key recorded: said in
/// the log as well.
pub fn run(source: &Path, store: &KnownHosts) -> Result<HostKeysSynced, KnownHostsError> {
    let text = text_or_nothing(source, "known_hosts import");
    let parsed = known_hosts_import::parse(&text);
    for diagnostic in &parsed.diagnostics {
        log_diagnostic(diagnostic);
    }
    // A file that revokes a key does not also vouch for it.
    let (candidates, revoked) = known_hosts_import::without_revoked(&text, parsed.candidates);
    if revoked > 0 {
        log::info!("known_hosts import left out {revoked} key(s) that the file itself revokes");
    }
    match known_hosts_import::sync(&candidates, store) {
        Ok(done) => {
            for conflict in &done.conflicts {
                if conflict.within_file {
                    log::warn!(
                        "known_hosts import conflict for {}:{}: the file gives another key of the same algorithm: other={} imported={}",
                        conflict.host,
                        conflict.port,
                        conflict.existing,
                        conflict.imported
                    );
                } else {
                    log::warn!(
                        "known_hosts import conflict for {}:{}: existing={} imported={}",
                        conflict.host,
                        conflict.port,
                        conflict.existing,
                        conflict.imported
                    );
                }
            }
            log::info!(
                "known_hosts startup sync completed: imported={}, matched={}, conflicts={}",
                done.imported,
                done.matched,
                done.conflicts.len()
            );
            Ok(done)
        }
        Err(error) => {
            log::warn!("known_hosts startup sync failed: {error}");
            Err(error)
        }
    }
}

/// A line left out, said as the C# `LogDiagnostic` says it: a line it could not read as a
/// warning, one it read and chose not to import as information.
fn log_diagnostic(diagnostic: &HostKeyDiagnostic) {
    let (code, context) = match &diagnostic.note {
        HostKeyNote::HashedHost => ("HashedEntryNotSupported", None),
        HostKeyNote::CertAuthority => ("CertAuthorityNotSupported", None),
        HostKeyNote::Revoked => ("RevokedEntryNotSupported", None),
        HostKeyNote::HostPattern(pattern) => ("UnsupportedHostPattern", Some(pattern.clone())),
        HostKeyNote::UnsupportedKey(kind) => ("UnsupportedKeyType", Some(kind.clone())),
        HostKeyNote::Malformed(why) => (
            "MalformedLine",
            match why {
                Malformed::TooLong | Malformed::BadKey => None,
                Malformed::Fields(count) => Some(count.to_string()),
                Malformed::Marker(marker) => Some(marker.clone()),
            },
        ),
    };
    let line = diagnostic.line;
    let message = context.map_or_else(
        || format!("known_hosts line {line}: {code}"),
        |context| format!("known_hosts line {line}: {code} ({context})"),
    );
    if diagnostic.note.is_warning() {
        log::warn!("{message}");
    } else {
        log::info!("{message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_opens_after_the_work_and_never_before() {
        let (gate, release) = heimdall_ssh::StartupGate::closed();
        let seen_closed = releasing(release, || !gate.is_open());
        assert!(seen_closed, "closed while the work ran");
        assert!(gate.is_open(), "open once it ended");
    }

    #[test]
    fn what_cannot_be_read_is_told_apart_from_what_cannot_be_written() {
        let path = std::path::PathBuf::from("known_hosts.policy");
        let unusable = KnownHostsError::PolicyCorrupt {
            path: path.clone(),
            line: 3,
        };
        let unreadable = KnownHostsError::PolicyUnreadable {
            path: path.clone(),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        };
        let not_written = KnownHostsError::PolicyWriteFailed { path };
        assert!(matches!(
            MergeFailure::of(&unreadable),
            MergeFailure::Unusable(_)
        ));
        assert!(
            matches!(MergeFailure::of(&unusable), MergeFailure::Unusable(text) if text.contains("known_hosts.policy"))
        );
        assert!(matches!(
            MergeFailure::of(&not_written),
            MergeFailure::NotWritten(_)
        ));
    }

    #[test]
    fn a_missing_file_is_nothing_and_a_folder_is_no_file() {
        let dir = tempfile::tempdir().expect("dir");
        assert!(matches!(
            read_source(&dir.path().join("known_hosts")),
            Ok(None)
        ));
        assert!(matches!(
            read_source(dir.path()),
            Err(SourceProblem::NotAFile)
        ));
    }

    #[test]
    fn a_byte_order_mark_is_read_and_left_out() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("known_hosts");
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "web.lab ssh-ed25519 AAAA\n".encode_utf16() {
            bytes.extend(unit.to_le_bytes());
        }
        fs::write(&path, bytes).expect("written");
        assert_eq!(
            read_source(&path).expect("read").as_deref(),
            Some("web.lab ssh-ed25519 AAAA\n")
        );
        fs::write(&path, b"\xEF\xBB\xBFdb.lab ssh-ed25519 BBBB\n").expect("written");
        assert_eq!(
            read_source(&path).expect("read").as_deref(),
            Some("db.lab ssh-ed25519 BBBB\n")
        );
        // A UTF-16 mark with half a character after it.
        fs::write(&path, [0xFF, 0xFE, 0x41]).expect("written");
        assert!(matches!(
            read_source(&path),
            Err(SourceProblem::Undecodable)
        ));
    }

    #[test]
    fn a_file_larger_than_the_limit_is_refused_whole() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("known_hosts");
        let file = File::create(&path).expect("created");
        file.set_len(MAX_FILE_BYTES + 1).expect("sized");
        drop(file);
        assert!(matches!(read_source(&path), Err(SourceProblem::TooLarge)));
        let store = KnownHosts::new(dir.path().join("store").join("known_hosts"));
        let done = run(&path, &store).expect("ran");
        assert_eq!(done, HostKeysSynced::default());
        assert!(!store.path().exists(), "nothing written");
    }

    #[test]
    fn a_stuck_merge_keeps_neither_the_runtime_nor_the_process_waiting() {
        let (unstick, stuck) = std::sync::mpsc::channel::<()>();
        let (gate, release) = heimdall_ssh::StartupGate::closed();
        let (down, shut) = std::sync::mpsc::channel();
        let closing = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("runtime");
            let (started, has_started) = std::sync::mpsc::channel();
            runtime.block_on(async {
                tokio::spawn(detached(move || {
                    let _release = release;
                    let _ = started.send(());
                    let _ = stuck.recv();
                }));
                while has_started.try_recv().is_err() {
                    tokio::task::yield_now().await;
                }
            });
            drop(runtime);
            let _ = down.send(());
        });
        let closed = shut.recv_timeout(std::time::Duration::from_secs(20));
        let waiting = !gate.is_open();
        drop(unstick);
        closing.join().expect("joined");
        assert!(closed.is_ok(), "the runtime shut down on a stuck merge");
        assert!(waiting, "the gate stays closed while the merge is stuck");
    }

    #[tokio::test]
    async fn a_merge_whose_thread_panics_opens_the_gate_and_says_why() {
        let (gate, release) = heimdall_ssh::StartupGate::closed();
        let failed = detached(move || {
            releasing::<()>(release, || panic!("merge broke"));
        })
        .await;
        assert!(gate.is_open());
        let report = failed.map_or_else(panicked_report, |()| MergeReport::default());
        assert_eq!(
            report.failure,
            Some(MergeFailure::Panicked("merge broke".to_owned()))
        );
    }

    #[tokio::test]
    async fn a_thread_refused_is_an_error_and_drops_the_work_with_the_gate_s_release() {
        let (gate, release) = heimdall_ssh::StartupGate::closed();
        let done = detached_on(
            |job| {
                drop(job);
                Err(io::Error::other("no thread"))
            },
            move || releasing(release, || ()),
        )
        .await;
        assert_eq!(done, Err("no thread".to_owned()));
        assert!(gate.is_open(), "as after any other failure of the merge");
    }
}
