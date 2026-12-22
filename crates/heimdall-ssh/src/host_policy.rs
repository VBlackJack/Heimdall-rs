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

//! The trust rules kept beside `known_hosts`: which keys are revoked, and which certification
//! authorities sign the host certificates of which servers.
//!
//! They live in a file of their own, `known_hosts.policy`, never inside `known_hosts`: the
//! export copies that file to `~/.ssh`, and what a person trusted here is not what OpenSSH
//! should be told to trust. The lines are OpenSSH's:
//!
//! ```text
//! @revoked        patterns ssh-ed25519 AAAA...
//! @cert-authority patterns ssh-ed25519 AAAA...
//! @cert-authority patterns SHA256:...
//! ```
//!
//! The last form, a SHA-256 fingerprint instead of the key, is what the C# Heimdall kept; it
//! names an authority as well as a key does, since a certificate is checked against the
//! fingerprint of its signer.
//!
//! The file is read fail-closed: a file that cannot be read, or has a line that is not
//! structurally sound (an unknown marker, bad base64, a pattern field that does not parse),
//! refuses every connection, because "no rules" would silently lift every revocation. A key of
//! an algorithm this client never negotiates (DSA, one it does not know) is the one exception:
//! its rule can never apply, so it is kept as it is, counted and ignored.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use data_encoding::BASE64;
use russh::keys::ssh_key::{Certificate, Fingerprint};
use russh::keys::{Algorithm, HashAlg, PublicKey};

use crate::host_pattern::HostPatterns;
use crate::known_hosts::KnownHostsError;
use crate::known_hosts_import::MAX_LINE;
use crate::pins::is_fingerprint;
use crate::rsa_probe::modulus_bits;
use crate::trust_files::{self, TrustLock};

/// Added to the `known_hosts` file name for the file of rules.
const POLICY_SUFFIX: &str = ".policy";

/// What revokes a key.
const REVOKED_MARKER: &str = "@revoked";

/// What names a certification authority.
const AUTHORITY_MARKER: &str = "@cert-authority";

/// What a file may start with.
const BYTE_ORDER_MARK: char = '\u{feff}';

/// Most rules of a picked file that are offered: a file with more has none of them offered.
pub const MAX_FILE_RULES: usize = 10_000;

/// The smallest RSA key an authority may sign with, as OpenSSH's default `RequiredRSASize`.
const MIN_AUTHORITY_RSA_BITS: u32 = 1024;

/// What a host pattern may be made of and still name no server.
const NAMELESS: [char; 6] = ['*', '?', '.', ':', '[', ']'];

/// `text` without its byte order mark.
pub(crate) fn without_mark(text: &str) -> &str {
    text.strip_prefix(BYTE_ORDER_MARK).unwrap_or(text)
}

/// Whether `patterns`, the patterns field of a rule, name servers without naming any: an
/// element that is not negated whose name, inside its brackets and without its port, is
/// wildcards and punctuation only (`*`, `*.*`, `[*]:2222`), or that has no letter at all and
/// starts with a wildcard (`*2222`, `*:22*`). An authority with such a pattern vouches for
/// every server, or for more than a person reads in it.
#[must_use]
pub fn is_broad(patterns: &str) -> bool {
    patterns
        .split(',')
        .filter(|element| !element.starts_with('!'))
        .any(|element| {
            if element.parse::<Ipv6Addr>().is_ok() {
                return false;
            }
            let bracketed = element
                .strip_prefix('[')
                .and_then(|rest| rest.split_once(']'));
            let name = match bracketed {
                Some((name, _)) => name,
                None => element
                    .rsplit_once(':')
                    .filter(|(_, port)| {
                        !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .map_or(element, |(name, _)| name),
            };
            let wild_start = element
                .strip_prefix('[')
                .unwrap_or(element)
                .starts_with(['*', '?']);
            (wild_start && !element.chars().any(char::is_alphabetic))
                || (!name.is_empty()
                    && name.parse::<Ipv6Addr>().is_err()
                    && name.chars().all(|c| NAMELESS.contains(&c)))
        })
}

/// The revocations of the user's file, held for this run whatever becomes of the file of
/// rules, by the path of that file. One Heimdall-rs runs per configuration folder, so a map of
/// the process is the file's, as the lock of [`trust_files`] is.
static HELD: Mutex<BTreeMap<PathBuf, Vec<Rule>>> = Mutex::new(BTreeMap::new());

fn held() -> MutexGuard<'static, BTreeMap<PathBuf, Vec<Rule>>> {
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleKind {
    /// The key is refused for the servers the patterns name, wherever it comes from.
    Revoked,
    /// The key signs the host certificates of the servers the patterns name.
    CertAuthority,
}

impl RuleKind {
    fn marker(self) -> &'static str {
        match self {
            Self::Revoked => REVOKED_MARKER,
            Self::CertAuthority => AUTHORITY_MARKER,
        }
    }

    fn of(marker: &str) -> Option<Self> {
        match marker {
            REVOKED_MARKER => Some(Self::Revoked),
            AUTHORITY_MARKER => Some(Self::CertAuthority),
            _ => None,
        }
    }
}

/// One rule of the file, as a person is shown it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEntry {
    /// What it does.
    pub kind: RuleKind,
    /// The host patterns, as written.
    pub patterns: String,
    /// The key's algorithm, `ssh-ed25519` for one; `None` for a rule that holds a
    /// fingerprint only.
    pub algorithm: Option<String>,
    /// The SHA-256 fingerprint of the key, `SHA256:...`.
    pub fingerprint: String,
}

/// A rule read from the file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    kind: RuleKind,
    /// The patterns field as written, to write it back as it was.
    field: String,
    patterns: HostPatterns,
    fingerprint: Fingerprint,
    /// The key as the line writes it, its algorithm and its base64; `None` for a
    /// fingerprint-only rule.
    key: Option<String>,
}

impl Rule {
    fn entry(&self) -> PolicyEntry {
        PolicyEntry {
            kind: self.kind,
            patterns: self.field.clone(),
            algorithm: self.key_type().map(str::to_owned),
            fingerprint: self.fingerprint.to_string(),
        }
    }

    fn line(&self) -> String {
        let key = self
            .key
            .clone()
            .unwrap_or_else(|| self.fingerprint.to_string());
        format!("{} {} {key}", self.kind.marker(), self.field)
    }

    fn is(&self, kind: RuleKind, field: &str, fingerprint: &Fingerprint) -> bool {
        self.kind == kind && self.field == field && self.fingerprint == *fingerprint
    }

    fn identity(&self) -> (RuleKind, String, Fingerprint) {
        (self.kind, self.field.clone(), self.fingerprint)
    }

    /// The key type the line names, when it holds a key.
    fn key_type(&self) -> Option<&str> {
        self.key
            .as_deref()
            .and_then(|key| key.split_once(' '))
            .map(|(key_type, _)| key_type)
    }

    /// Whether it holds an RSA key too small to sign for a server.
    fn has_small_rsa_key(&self) -> bool {
        self.key
            .as_deref()
            .and_then(|key| PublicKey::from_openssh(key).ok())
            .is_some_and(|key| {
                key.key_data().rsa().is_some_and(|rsa| {
                    modulus_bits(rsa).is_none_or(|bits| bits < MIN_AUTHORITY_RSA_BITS)
                })
            })
    }
}

/// A line of the file, kept as it is when it is not a rule that applies.
#[derive(Debug, Clone)]
enum Line {
    /// A blank line or a comment.
    Plain(String),
    /// A rule of a key type never negotiated: kept, never applied.
    Inert(String),
    Rule(Box<Rule>),
}

/// What the rules say of one server: read once, then every decision about it is taken from
/// this.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostRules {
    revoked: Vec<Fingerprint>,
    /// The authorities that sign this server's certificates and are not revoked for it.
    authorities: Vec<Fingerprint>,
}

impl HostRules {
    /// The SHA-256 fingerprint of `key` when it is revoked for the server.
    #[must_use]
    pub fn revoked_key(&self, key: &PublicKey) -> Option<String> {
        self.revoked_fingerprint(&key.fingerprint(HashAlg::Sha256))
    }

    /// `fingerprint`, in text, when it is revoked for the server.
    #[must_use]
    pub(crate) fn revoked_fingerprint(&self, fingerprint: &Fingerprint) -> Option<String> {
        self.revoked
            .contains(fingerprint)
            .then(|| fingerprint.to_string())
    }

    /// Whether a certification authority that is not revoked signs this server's
    /// certificates.
    #[must_use]
    pub fn has_authority(&self) -> bool {
        !self.authorities.is_empty()
    }

    /// The fingerprints of those authorities.
    #[must_use]
    pub(crate) fn authorities(&self) -> &[Fingerprint] {
        &self.authorities
    }
}

/// What importing a rule of a picked file would do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleStatus {
    /// It can be added.
    New,
    /// The rules hold it already.
    Existing,
    /// An authority whose key is revoked, for any server, by the file or by the rules: it
    /// cannot be trusted.
    Revoked,
    /// A rule of a key type never negotiated, or an authority with an RSA key too small: it
    /// would never be used.
    Unusable,
}

/// A rule of a picked `known_hosts` file. Only the reader of this module makes one, so its
/// status cannot be written by a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRule {
    kind: RuleKind,
    patterns: String,
    key_type: String,
    fingerprint: Option<String>,
    line: usize,
    status: RuleStatus,
    /// `None` for a rule of a key type never negotiated.
    rule: Option<Box<Rule>>,
}

impl FileRule {
    /// What it does.
    #[must_use]
    pub fn kind(&self) -> RuleKind {
        self.kind
    }

    /// The host patterns, as written.
    #[must_use]
    pub fn patterns(&self) -> &str {
        &self.patterns
    }

    /// The key type the line names.
    #[must_use]
    pub fn key_type(&self) -> &str {
        &self.key_type
    }

    /// The SHA-256 fingerprint of the key, `SHA256:...`; `None` for a key type that cannot
    /// be read.
    #[must_use]
    pub fn fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }

    /// Its line, from 1.
    #[must_use]
    pub fn line(&self) -> usize {
        self.line
    }

    /// What importing it would do.
    #[must_use]
    pub fn status(&self) -> RuleStatus {
        self.status
    }

    /// Whether it is [`RuleStatus::Unusable`] for the size of its RSA key, not for its type.
    #[must_use]
    pub fn has_small_key(&self) -> bool {
        self.status == RuleStatus::Unusable && self.rule.is_some()
    }

    fn read(line: usize, rule: Box<Rule>) -> Self {
        Self {
            kind: rule.kind,
            patterns: rule.field.clone(),
            key_type: rule.key_type().unwrap_or_default().to_owned(),
            fingerprint: Some(rule.fingerprint.to_string()),
            line,
            status: RuleStatus::New,
            rule: Some(rule),
        }
    }

    /// A rule of a key type never negotiated, `kept` being its line.
    fn inert(kind: RuleKind, line: usize, kept: &str) -> Self {
        let mut fields = kept.split_whitespace().skip(1);
        Self {
            kind,
            patterns: fields.next().unwrap_or_default().to_owned(),
            key_type: fields.next().unwrap_or_default().to_owned(),
            fingerprint: None,
            line,
            status: RuleStatus::Unusable,
            rule: None,
        }
    }

    /// The rule to write, when it may be written.
    fn writable(&self) -> Option<&Rule> {
        match self.status {
            RuleStatus::New | RuleStatus::Existing => self.rule.as_deref(),
            RuleStatus::Revoked | RuleStatus::Unusable => None,
        }
    }
}

/// The rules of a picked `known_hosts` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileRules {
    /// The rules, in the order of the file, each once.
    pub rules: Vec<FileRule>,
    /// `@revoked` lines that could not be read: what they revoke is not refused.
    pub unread_revocations: usize,
    /// `@cert-authority` lines that could not be read.
    pub unread_authorities: usize,
    /// The file has more than [`MAX_FILE_RULES`] rules: none is offered.
    pub too_many: bool,
}

/// What an import of rules added.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RulesImported {
    /// Revocations written.
    pub revocations: usize,
    /// Authorities written.
    pub authorities: usize,
}

/// The line `raw` of a user's `known_hosts` read as a rule of `kind`; `None` when it is too
/// long or not sound. A revocation is read as OpenSSH reads it, an authority as strictly as
/// a line of the rules file.
fn users_rule(kind: RuleKind, raw: &str) -> Option<Line> {
    if raw.len() > MAX_LINE {
        return None;
    }
    let line = raw.trim();
    match kind {
        RuleKind::Revoked => as_openssh_reads(line).as_deref().and_then(parse_line),
        RuleKind::CertAuthority => parse_line(line),
    }
}

/// Adds `lines`, each ended by a newline, after `whole`, the file as it is.
fn append(whole: &mut String, lines: &str) {
    let body = without_mark(whole);
    if !body.is_empty() && !body.ends_with('\n') {
        whole.push('\n');
    }
    whole.push_str(lines);
}

/// The rules of the file at one moment.
#[derive(Debug, Clone, Default)]
pub struct PolicySnapshot {
    lines: Vec<Line>,
}

impl PolicySnapshot {
    /// The rules, in the order of the file; those of a key type never negotiated are left
    /// out.
    #[must_use]
    pub fn entries(&self) -> Vec<PolicyEntry> {
        self.rules().map(Rule::entry).collect()
    }

    /// How many rules name a key type this client never negotiates: they never apply.
    #[must_use]
    pub fn inert(&self) -> usize {
        self.lines
            .iter()
            .filter(|line| matches!(line, Line::Inert(_)))
            .count()
    }

    /// What the rules say of `host` on `port`.
    #[must_use]
    pub fn for_host(&self, host: &str, port: u16) -> HostRules {
        let naming = |kind: RuleKind| {
            self.rules()
                .filter(move |rule| rule.kind == kind && rule.patterns.matches(host, port))
                .map(|rule| rule.fingerprint)
        };
        let revoked: Vec<Fingerprint> = naming(RuleKind::Revoked).collect();
        let authorities = naming(RuleKind::CertAuthority)
            .filter(|authority| !revoked.contains(authority))
            .collect();
        HostRules {
            revoked,
            authorities,
        }
    }

    /// The `@revoked` lines of `text`, a user's OpenSSH `known_hosts`, as a snapshot of
    /// rules, each line checked as a line of the rules file is; and what was left out of it.
    /// `added` and `already` are left at zero.
    pub(crate) fn of_revocations(text: &str) -> (Self, RevocationMerge) {
        let (snapshot, counts, _) = Self::scan_revocations(text);
        (snapshot, counts)
    }

    /// [`Self::of_revocations`], with where the `@revoked` lines not read are.
    fn scan_revocations(text: &str) -> (Self, RevocationMerge, UnreadRevocations) {
        let mut snapshot = Self::default();
        let mut counts = RevocationMerge::default();
        let mut unread = UnreadRevocations::default();
        // A mark left in front would hide a first line's marker.
        for (index, raw) in without_mark(text).lines().enumerate() {
            let line = raw.trim();
            let Some(marker) = line.split_whitespace().next() else {
                continue;
            };
            if !marker.starts_with('@') {
                continue;
            }
            match RuleKind::of(marker) {
                Some(RuleKind::Revoked) => {
                    match users_rule(RuleKind::Revoked, raw) {
                        // A fingerprint instead of a key is not OpenSSH's: not read from
                        // there.
                        Some(Line::Rule(rule)) if rule.key.is_some() => {
                            snapshot.lines.push(Line::Rule(rule));
                        }
                        Some(Line::Inert(_)) => {
                            snapshot.lines.push(Line::Inert(line.to_owned()));
                            counts.inert += 1;
                        }
                        Some(Line::Rule(_) | Line::Plain(_)) | None => {
                            counts.refused += 1;
                            unread.note(index + 1);
                        }
                    }
                }
                Some(RuleKind::CertAuthority) if raw.len() <= MAX_LINE => counts.authorities += 1,
                Some(RuleKind::CertAuthority) | None => counts.ignored += 1,
            }
        }
        (snapshot, counts, unread)
    }

    /// Every key revoked by a rule, for whatever server.
    pub(crate) fn revoked_fingerprints(&self) -> HashSet<Fingerprint> {
        self.rules()
            .filter(|rule| rule.kind == RuleKind::Revoked)
            .map(|rule| rule.fingerprint)
            .collect()
    }

    fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.lines.iter().filter_map(|line| match line {
            Line::Rule(rule) => Some(rule.as_ref()),
            Line::Plain(_) | Line::Inert(_) => None,
        })
    }

    fn text(&self) -> String {
        let mut text = String::new();
        for line in &self.lines {
            match line {
                Line::Plain(raw) | Line::Inert(raw) => text.push_str(raw),
                Line::Rule(rule) => text.push_str(&rule.line()),
            }
            text.push('\n');
        }
        text
    }
}

/// How many line numbers [`UnreadRevocations`] keeps, the first ones.
pub const UNREAD_LINES_KEPT: usize = 5;

/// The `@revoked` lines of a user's `known_hosts` that could not be read: what they revoke is
/// not refused here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnreadRevocations {
    /// How many.
    pub count: usize,
    /// The numbers of the first [`UNREAD_LINES_KEPT`] of them, counted from 1.
    pub lines: Vec<usize>,
}

impl UnreadRevocations {
    /// Those of `text`, the whole file.
    #[must_use]
    pub fn of(text: &str) -> Self {
        PolicySnapshot::scan_revocations(text).2
    }

    fn note(&mut self, line: usize) {
        self.count += 1;
        if self.lines.len() < UNREAD_LINES_KEPT {
            self.lines.push(line);
        }
    }
}

/// What copying the `@revoked` lines of another `known_hosts` file into the rules did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RevocationMerge {
    /// Revocations written to the rules.
    pub added: usize,
    /// Revocations the rules held already, or that the file repeats.
    pub already: usize,
    /// Revocations of a key type never negotiated: they can never apply, so they are left
    /// out.
    pub inert: usize,
    /// `@revoked` lines that are not structurally sound: never written, so not enforced.
    pub refused: usize,
    /// Lines of an unknown marker, and `@cert-authority` lines longer than a line may be:
    /// they revoke nothing, and are only said in the log.
    pub ignored: usize,
    /// `@cert-authority` lines: counted, never trusted nor written. Only a person's consent
    /// makes an authority trusted.
    pub authorities: usize,
}

/// The rules kept beside a `known_hosts` file.
#[derive(Debug, Clone)]
pub struct HostPolicy {
    path: PathBuf,
}

impl HostPolicy {
    /// The rules kept beside `known_hosts`.
    #[must_use]
    pub fn beside(known_hosts: &Path) -> Self {
        let mut name = known_hosts.as_os_str().to_owned();
        name.push(POLICY_SUFFIX);
        Self {
            path: PathBuf::from(name),
        }
    }

    /// File read and written.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The rules in the file, joined with the revocations held in memory for this run; the
    /// memory's only when there is no such file.
    ///
    /// # Errors
    ///
    /// Refuses, rather than answering "no rules", when the file exists and cannot be read, or
    /// a line of it is not structurally sound: [`KnownHostsError::PolicyUnreadable`] and
    /// [`KnownHostsError::PolicyCorrupt`], both naming the file.
    pub fn read(&self) -> Result<PolicySnapshot, KnownHostsError> {
        let mut snapshot = self.read_file()?;
        self.join_held(&mut snapshot);
        Ok(snapshot)
    }

    /// Adds to `snapshot` the revocations held in memory that it does not have.
    fn join_held(&self, snapshot: &mut PolicySnapshot) {
        if let Some(rules) = held().get(&self.path) {
            let missing: Vec<_> = {
                // A set, as this runs at each dial and both may be long.
                let known: HashSet<_> = snapshot
                    .rules()
                    .map(|rule| (rule.kind, rule.field.as_str(), rule.fingerprint))
                    .collect();
                rules
                    .iter()
                    .filter(|rule| {
                        !known.contains(&(rule.kind, rule.field.as_str(), rule.fingerprint))
                    })
                    .map(|rule| Line::Rule(Box::new(rule.clone())))
                    .collect()
            };
            snapshot.lines.extend(missing);
        }
    }

    /// The rules of the file alone, what a writer starts from: a revocation held in memory
    /// only is still to be written.
    fn read_file(&self) -> Result<PolicySnapshot, KnownHostsError> {
        match self.text()? {
            Some(text) => self.parse(&text),
            None => Ok(PolicySnapshot::default()),
        }
    }

    /// The file as it is, a byte order mark included; `None` when there is none.
    fn text(&self) -> Result<Option<String>, KnownHostsError> {
        match fs::read_to_string(&self.path) {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(KnownHostsError::PolicyUnreadable {
                path: self.path.clone(),
                source,
            }),
        }
    }

    /// The rules `text`, the whole file, holds.
    fn parse(&self, text: &str) -> Result<PolicySnapshot, KnownHostsError> {
        let text = without_mark(text);
        let mut lines = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            let line = parse_line(raw).ok_or_else(|| KnownHostsError::PolicyCorrupt {
                path: self.path.clone(),
                line: index + 1,
            })?;
            lines.push(line);
        }
        let snapshot = PolicySnapshot { lines };
        if snapshot.inert() > 0 {
            log::info!(
                "{} rule(s) of the trust rules name a key type that is never negotiated: ignored",
                snapshot.inert()
            );
        }
        Ok(snapshot)
    }

    /// Adds a rule: `patterns` and `key`, either a key as `known_hosts` writes it
    /// (`ssh-ed25519 AAAA...`) or a SHA-256 fingerprint. Whether it was added: not when the
    /// same rule is there already. One writer of the trust files at a time.
    ///
    /// # Errors
    ///
    /// The patterns or the key are not valid, the file cannot be read or is corrupt, or it
    /// cannot be written.
    pub fn add(&self, kind: RuleKind, patterns: &str, key: &str) -> Result<bool, KnownHostsError> {
        self.add_locked(&trust_files::lock(), kind, patterns, key)
    }

    /// [`Self::add`], the lock of the trust files held by the caller.
    pub(crate) fn add_locked(
        &self,
        _lock: &TrustLock,
        kind: RuleKind,
        patterns: &str,
        key: &str,
    ) -> Result<bool, KnownHostsError> {
        let candidate = format!("{} {patterns} {key}", kind.marker());
        let Some(Line::Rule(rule)) = parse_line(&candidate) else {
            return Err(KnownHostsError::PolicyRuleInvalid);
        };
        let mut whole = self.text()?.unwrap_or_default();
        if self
            .parse(&whole)?
            .rules()
            .any(|known| known.is(kind, &rule.field, &rule.fingerprint))
        {
            return Ok(false);
        }
        append(&mut whole, &format!("{}\n", rule.line()));
        self.replace(&whole)?;
        Ok(true)
    }

    /// The rules of `text`, a `known_hosts` file a person picked, each with what importing it
    /// would do. Nothing is written.
    ///
    /// # Errors
    ///
    /// The file of rules cannot be read or is corrupt.
    pub fn file_rules(&self, text: &str) -> Result<FileRules, KnownHostsError> {
        let mut found = FileRules::default();
        let mut read = Vec::new();
        let mut seen = HashSet::new();
        for (index, raw) in without_mark(text).lines().enumerate() {
            let Some(kind) = raw.split_whitespace().next().and_then(RuleKind::of) else {
                continue;
            };
            let entry = match users_rule(kind, raw) {
                // A fingerprint instead of a key is not OpenSSH's: not read from there.
                Some(Line::Rule(rule)) if rule.key.is_some() => FileRule::read(index + 1, rule),
                Some(Line::Inert(kept)) => FileRule::inert(kind, index + 1, &kept),
                Some(Line::Rule(_) | Line::Plain(_)) | None => {
                    match kind {
                        RuleKind::Revoked => found.unread_revocations += 1,
                        RuleKind::CertAuthority => found.unread_authorities += 1,
                    }
                    continue;
                }
            };
            let identity = (
                entry.kind,
                entry.patterns.clone(),
                entry.key_type.clone(),
                entry.fingerprint.clone(),
            );
            if seen.insert(identity) {
                read.push(entry);
                if read.len() > MAX_FILE_RULES {
                    found.too_many = true;
                    return Ok(found);
                }
            }
        }
        self.assess_rules(&mut read)?;
        found.rules = read;
        Ok(found)
    }

    /// Sets the status of each rule of `read`, against the file of rules, the revocations
    /// held, and the revocations of `read` itself.
    fn assess_rules(&self, read: &mut [FileRule]) -> Result<(), KnownHostsError> {
        let written = self.read_file()?;
        let mut all = written.clone();
        self.join_held(&mut all);
        let mut revoked = all.revoked_fingerprints();
        revoked.extend(
            read.iter()
                .filter_map(|entry| entry.rule.as_deref())
                .filter(|rule| rule.kind == RuleKind::Revoked)
                .map(|rule| rule.fingerprint),
        );
        // What is held in memory only is not in the rules: still to be added.
        let known: HashSet<_> = written.rules().map(Rule::identity).collect();
        for entry in read {
            let Some(rule) = entry.rule.as_deref() else {
                continue;
            };
            let authority = rule.kind == RuleKind::CertAuthority;
            // Revoked before anything else: being there already must not hide it.
            entry.status = if authority && revoked.contains(&rule.fingerprint) {
                RuleStatus::Revoked
            } else if authority && rule.has_small_rsa_key() {
                RuleStatus::Unusable
            } else if known.contains(&rule.identity()) {
                RuleStatus::Existing
            } else {
                RuleStatus::New
            };
        }
        Ok(())
    }

    /// Writes the `chosen` rules of a picked file, under one lock and in one write: the
    /// revocations first, then the authorities, each checked again against every revocation
    /// of the file of rules, of those held and of `chosen`. A rule that is
    /// [`RuleStatus::Revoked`] or [`RuleStatus::Unusable`] is never written.
    ///
    /// # Errors
    ///
    /// The file of rules cannot be read or is corrupt, or cannot be written: then nothing is
    /// written.
    pub fn import_rules(&self, chosen: &[FileRule]) -> Result<RulesImported, KnownHostsError> {
        let _lock = trust_files::lock();
        let mut whole = self.text()?.unwrap_or_default();
        let written = self.parse(&whole)?;
        let mut present: HashSet<_> = written.rules().map(Rule::identity).collect();
        let mut all = written;
        self.join_held(&mut all);
        let mut revoked = all.revoked_fingerprints();
        let of_kind = |kind: RuleKind| {
            chosen
                .iter()
                .filter_map(FileRule::writable)
                .filter(move |rule| rule.kind == kind)
        };
        let mut lines = String::new();
        let mut done = RulesImported::default();
        for rule in of_kind(RuleKind::Revoked) {
            revoked.insert(rule.fingerprint);
            if present.insert(rule.identity()) {
                lines.push_str(&rule.line());
                lines.push('\n');
                done.revocations += 1;
            }
        }
        for rule in of_kind(RuleKind::CertAuthority) {
            if !revoked.contains(&rule.fingerprint) && present.insert(rule.identity()) {
                lines.push_str(&rule.line());
                lines.push('\n');
                done.authorities += 1;
            }
        }
        if !lines.is_empty() {
            append(&mut whole, &lines);
            self.replace(&whole)?;
        }
        Ok(done)
    }

    /// Copies the `@revoked` lines of `text`, a user's OpenSSH `known_hosts`, into the rules:
    /// each line is checked first as a line of the rules is, and written only when sound;
    /// a revocation the rules hold already is not written again, so a second run writes
    /// nothing. `@cert-authority` lines are only counted: an authority is trusted by a
    /// person's consent, never by being in a file. One writer of the trust files at a time.
    ///
    /// The revocations are held in memory too, before the file is read or written: see
    /// [`Self::read`]. What the file held is kept byte for byte, comments and spacing of its rules included:
    /// the new lines are appended to it, and the file is replaced whole, or left as it was.
    ///
    /// # Errors
    ///
    /// The file of rules cannot be read or is corrupt, or cannot be written.
    pub fn merge_revoked(&self, text: &str) -> Result<RevocationMerge, KnownHostsError> {
        let (found, mut counts) = PolicySnapshot::of_revocations(text);
        let _lock = trust_files::lock();
        // Before anything that can fail: what the user revoked is refused in this run even
        // when the file of rules cannot be read or written.
        self.hold(&found);
        // Read once: what is checked for the revocations held is what is appended to.
        let mut whole = self.text()?.unwrap_or_default();
        let known = self.parse(&whole)?;
        let mut appended = PolicySnapshot::default();
        for rule in found.rules() {
            let present = known
                .rules()
                .chain(appended.rules())
                .any(|held| held.is(rule.kind, &rule.field, &rule.fingerprint));
            if present {
                counts.already += 1;
            } else {
                appended.lines.push(Line::Rule(Box::new(rule.clone())));
                counts.added += 1;
            }
        }
        if counts.added > 0 {
            append(&mut whole, &appended.text());
            self.replace(&whole)?;
        }
        Ok(counts)
    }

    /// Removes the rule of `kind` with these `patterns` and this `fingerprint`; whether there
    /// was one. One writer of the trust files at a time.
    ///
    /// # Errors
    ///
    /// The fingerprint is not valid, the file cannot be read or is corrupt, or it cannot be
    /// written.
    pub fn remove(
        &self,
        kind: RuleKind,
        patterns: &str,
        fingerprint: &str,
    ) -> Result<bool, KnownHostsError> {
        self.remove_locked(&trust_files::lock(), kind, patterns, fingerprint)
    }

    /// [`Self::remove`], the lock of the trust files held by the caller.
    pub(crate) fn remove_locked(
        &self,
        _lock: &TrustLock,
        kind: RuleKind,
        patterns: &str,
        fingerprint: &str,
    ) -> Result<bool, KnownHostsError> {
        let fingerprint = fingerprint
            .parse::<Fingerprint>()
            .map_err(|_| KnownHostsError::PolicyRuleInvalid)?;
        let whole = self.text()?.unwrap_or_default();
        // Sound first: a corrupt file is never rewritten.
        self.parse(&whole)?;
        // Cut out of the file as it is: every other byte stays.
        let body = without_mark(&whole);
        let mut kept = whole[..whole.len() - body.len()].to_owned();
        let mut in_file = false;
        for raw in body.split_inclusive('\n') {
            if matches!(parse_line(raw), Some(Line::Rule(rule)) if rule.is(kind, patterns, &fingerprint))
            {
                in_file = true;
            } else {
                kept.push_str(raw);
            }
        }
        if in_file {
            self.replace(&kept)?;
        }
        // After the file: a rule that could not be removed from it keeps applying.
        let mut in_memory = false;
        if let Some(rules) = held().get_mut(&self.path) {
            let held_before = rules.len();
            rules.retain(|rule| !rule.is(kind, patterns, &fingerprint));
            in_memory = rules.len() != held_before;
        }
        Ok(in_file || in_memory)
    }

    /// Keeps the rules of `found` in memory, each once.
    fn hold(&self, found: &PolicySnapshot) {
        let mut all = held();
        let rules = all.entry(self.path.clone()).or_default();
        for rule in found.rules() {
            if !rules
                .iter()
                .any(|known| known.is(rule.kind, &rule.field, &rule.fingerprint))
            {
                rules.push(rule.clone());
            }
        }
    }

    fn replace(&self, text: &str) -> Result<(), KnownHostsError> {
        trust_files::replace(&self.path, text).map_err(|_| KnownHostsError::PolicyWriteFailed {
            path: self.path.clone(),
        })
    }
}

/// The end of the key type names of host and user certificates.
const CERTIFICATE_SUFFIX: &str = "-cert-v01@openssh.com";

/// The signature names OpenSSH reads as a key type, with that type (`sshkey.c`,
/// `peek_type_nid` as `sshkey_read` uses it): the RSA ones and the `WebAuthn` ones of
/// `sk-ecdsa`. Its `nistp384` ones are of a key type the library does not read.
const SIGNATURE_NAMES: [(&str, &str); 6] = [
    (
        "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    ),
    (
        "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    ),
    ("rsa-sha2-256", "ssh-rsa"),
    ("rsa-sha2-512", "ssh-rsa"),
    (
        "rsa-sha2-256-cert-v01@openssh.com",
        "ssh-rsa-cert-v01@openssh.com",
    ),
    (
        "rsa-sha2-512-cert-v01@openssh.com",
        "ssh-rsa-cert-v01@openssh.com",
    ),
];

/// An `@revoked` line of a user's `known_hosts` rewritten as this file takes it, so that
/// what OpenSSH enforces is enforced here too; `None` when nothing is left to name a server.
/// For that file only: a line of the rules file is read as strictly as ever.
///
/// - An empty element of a pattern list, `!` alone included, matches no name in OpenSSH
///   (`match.c`, `match_pattern_list`): dropped. A negation that has a pattern is never
///   dropped.
/// - Only a field that starts with `|` is a hashed name (`hostfile.c`,
///   `match_maybe_hashed`); a later element starting with `|`, negated or not, matches no
///   name: dropped.
/// - The names of [`SIGNATURE_NAMES`] are read as their key type, and checked against the
///   key as such.
fn as_openssh_reads(line: &str) -> Option<String> {
    let mut fields = line.split_whitespace();
    let (marker, field, name) = (fields.next()?, fields.next()?, fields.next()?);
    let field = if field.starts_with('|') {
        field.to_owned()
    } else {
        field
            .split(',')
            .filter(|element| {
                let pattern = element.strip_prefix('!').unwrap_or(element);
                !(pattern.is_empty() || pattern.starts_with('|'))
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    if field.is_empty() {
        return None;
    }
    let name = SIGNATURE_NAMES
        .iter()
        .find(|(written, _)| *written == name)
        .map_or(name, |(_, read)| read);
    let mut whole = format!("{marker} {field} {name}");
    for rest in fields {
        whole.push(' ');
        whole.push_str(rest);
    }
    Some(whole)
}

/// One line of the file; `None` when it is not structurally sound.
fn parse_line(raw: &str) -> Option<Line> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Some(Line::Plain(raw.to_owned()));
    }
    let mut fields = trimmed.split_whitespace();
    let kind = RuleKind::of(fields.next()?)?;
    let field = fields.next()?;
    let patterns = HostPatterns::parse(field).ok()?;
    let first = fields.next()?;
    let (fingerprint, key) = if first.starts_with("SHA256:") {
        if !is_fingerprint(first) {
            return None;
        }
        (first.parse::<Fingerprint>().ok()?, None)
    } else {
        let blob = BASE64.decode(fields.next()?.as_bytes()).ok()?;
        // The algorithm the base64 names is the one the line names.
        if algorithm_of(&blob)? != first {
            return None;
        }
        let key = format!("{first} {}", BASE64.encode(&blob));
        if first.ends_with(CERTIFICATE_SUFFIX) {
            // OpenSSH revokes the key a certificate certifies, whatever wraps it, and an
            // authority is a key, never a certificate.
            if kind == RuleKind::CertAuthority {
                return None;
            }
            let certificate = Certificate::from_bytes(&blob).ok()?;
            let subject = certificate.public_key();
            if subject.algorithm().to_certificate_type() != first {
                return None;
            }
            if matches!(subject.algorithm(), Algorithm::Dsa | Algorithm::Other(_)) {
                return Some(Line::Inert(trimmed.to_owned()));
            }
            return Some(Line::Rule(Box::new(Rule {
                kind,
                field: field.to_owned(),
                patterns,
                fingerprint: subject.fingerprint(HashAlg::Sha256),
                key: Some(key),
            })));
        }
        match Algorithm::new(first) {
            Ok(Algorithm::Dsa | Algorithm::Other(_)) | Err(_) => {
                return Some(Line::Inert(trimmed.to_owned()));
            }
            Ok(_) => {}
        }
        let parsed = PublicKey::from_openssh(&key).ok()?;
        (parsed.fingerprint(HashAlg::Sha256), Some(key))
    };
    Some(Line::Rule(Box::new(Rule {
        kind,
        field: field.to_owned(),
        patterns,
        fingerprint,
        key,
    })))
}

/// The algorithm a key blob starts with: its first SSH string.
fn algorithm_of(blob: &[u8]) -> Option<&str> {
    let (length, rest) = blob.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    std::str::from_utf8(rest.get(..length)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str = include_str!("../tests/fixtures/hostkeys/host-ed25519.pub");
    const OTHER: &str = include_str!("../tests/fixtures/hostkeys/host-ed25519-other.pub");

    fn key(text: &str) -> PublicKey {
        PublicKey::from_openssh(text.trim()).expect("key")
    }

    fn key_text(text: &str) -> String {
        text.split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn policy(text: &str) -> (tempfile::TempDir, HostPolicy) {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        fs::write(policy.path(), text).expect("written");
        (dir, policy)
    }

    #[test]
    fn the_file_sits_beside_known_hosts_under_its_own_name() {
        let policy = HostPolicy::beside(Path::new("/c/known_hosts"));
        assert_eq!(policy.path(), Path::new("/c/known_hosts.policy"));
    }

    #[test]
    fn no_file_is_no_rules() {
        let dir = tempfile::tempdir().expect("dir");
        let snapshot = HostPolicy::beside(&dir.path().join("known_hosts"))
            .read()
            .expect("read");
        assert!(snapshot.entries().is_empty());
        assert!(!snapshot.for_host("web.corp", 22).has_authority());
    }

    #[test]
    fn rules_of_both_kinds_are_read_with_a_key_or_a_fingerprint() {
        let fingerprint = key(OTHER).fingerprint(HashAlg::Sha256).to_string();
        let (_dir, policy) = policy(&format!(
            "# a comment\n\n@cert-authority *.corp {} ca of the corp\n@revoked web.corp {fingerprint}\n",
            key_text(ED25519)
        ));
        let entries = policy.read().expect("read").entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].kind, RuleKind::CertAuthority);
        assert_eq!(entries[0].patterns, "*.corp");
        assert_eq!(entries[0].algorithm.as_deref(), Some("ssh-ed25519"));
        assert_eq!(entries[1].kind, RuleKind::Revoked);
        assert_eq!(entries[1].algorithm, None, "a fingerprint only");
        assert_eq!(entries[1].fingerprint, fingerprint);
    }

    #[test]
    fn a_rule_applies_to_the_servers_its_patterns_name_only() {
        let (_dir, policy) = policy(&format!(
            "@cert-authority *.corp,!old.corp {}\n@revoked [web.corp]:2222 {}\n",
            key_text(ED25519),
            key_text(OTHER)
        ));
        let snapshot = policy.read().expect("read");
        assert!(snapshot.for_host("web.corp", 22).has_authority());
        assert!(!snapshot.for_host("old.corp", 22).has_authority());
        assert!(!snapshot.for_host("web.corp", 2222).has_authority(), "port");
        assert!(
            snapshot
                .for_host("web.corp", 2222)
                .revoked_key(&key(OTHER))
                .is_some()
        );
        assert!(
            snapshot
                .for_host("web.corp", 22)
                .revoked_key(&key(OTHER))
                .is_none()
        );
        assert!(
            snapshot
                .for_host("db.corp", 2222)
                .revoked_key(&key(OTHER))
                .is_none()
        );
    }

    #[test]
    fn an_authority_that_is_revoked_for_a_server_no_longer_signs_for_it() {
        let (_dir, policy) = policy(&format!(
            "@cert-authority * {ca}\n@revoked web.corp {ca}\n",
            ca = key_text(ED25519)
        ));
        let snapshot = policy.read().expect("read");
        assert!(!snapshot.for_host("web.corp", 22).has_authority());
        assert!(snapshot.for_host("db.corp", 22).has_authority());
    }

    #[test]
    fn a_hashed_pattern_applies_to_its_server() {
        let (_dir, policy) = policy(&format!(
            "@revoked |1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY= {}\n",
            key_text(ED25519)
        ));
        let snapshot = policy.read().expect("read");
        assert!(
            snapshot
                .for_host("web.corp", 22)
                .revoked_key(&key(ED25519))
                .is_some()
        );
        assert!(
            snapshot
                .for_host("db.corp", 22)
                .revoked_key(&key(ED25519))
                .is_none()
        );
    }

    #[test]
    fn a_file_that_is_not_sound_refuses_everything_and_names_its_line() {
        let ok = format!("@revoked web.corp {}", key_text(ED25519));
        let ed = key_text(ED25519);
        let wrong_algorithm = format!(
            "@revoked web.corp ssh-rsa {}",
            ed.split_whitespace().nth(1).expect("base64")
        );
        for bad in [
            format!("web.corp {ed}"),
            format!("@gibberish web.corp {ed}"),
            "@revoked web.corp ssh-ed25519 not-base64!".to_owned(),
            "@revoked web.corp ssh-ed25519".to_owned(),
            "@revoked web.corp".to_owned(),
            "@revoked".to_owned(),
            format!("@revoked |1|bad|field {ed}"),
            format!("@revoked ,, {ed}"),
            "@revoked web.corp SHA256:short".to_owned(),
            wrong_algorithm,
            // A type nobody knows must not hide a key that is known: the blob says Ed25519.
            format!(
                "@revoked web.corp x-unknown@example.com {}",
                ed.split_whitespace().nth(1).expect("base64")
            ),
            format!(
                "@revoked web.corp ssh-dss {}",
                ed.split_whitespace().nth(1).expect("base64")
            ),
            "@revoked web.corp ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA".to_owned(),
        ] {
            let (_dir, policy) = policy(&format!("{ok}\n{bad}\n"));
            let error = policy.read().expect_err(&bad);
            let KnownHostsError::PolicyCorrupt { path, line } = error else {
                panic!("expected PolicyCorrupt for {bad:?}, got {error:?}");
            };
            assert_eq!(line, 2, "{bad:?}");
            assert_eq!(path, policy.path(), "the error names the file");
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_is_not_an_empty_one() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        fs::create_dir(policy.path()).expect("a folder where the file should be");
        let error = policy.read().expect_err("a folder is not a file");
        assert!(
            matches!(error, KnownHostsError::PolicyUnreadable { .. }),
            "{error:?}"
        );
        fs::remove_dir(policy.path()).expect("removed");
        fs::write(policy.path(), [0xff, 0xfe, 0x00]).expect("not text");
        let error = policy.read().expect_err("not text");
        assert!(
            matches!(error, KnownHostsError::PolicyUnreadable { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn a_key_type_never_negotiated_is_inert_and_kept_not_fatal() {
        // The shape of a DSA line and of a type nobody knows: well-formed base64 naming its
        // own algorithm.
        let blob = |name: &str| {
            let mut bytes = u32::try_from(name.len())
                .expect("short")
                .to_be_bytes()
                .to_vec();
            bytes.extend(name.as_bytes());
            bytes.extend([0, 0, 0, 1, 7]);
            BASE64.encode(&bytes)
        };
        let text = format!(
            "@revoked web.corp ssh-dss {}\n@cert-authority web.corp x-unknown@example.com {}\n@revoked web.corp {}\n",
            blob("ssh-dss"),
            blob("x-unknown@example.com"),
            key_text(ED25519)
        );
        let (_dir, policy) = policy(&text);
        let snapshot = policy.read().expect("not fatal");
        assert_eq!(snapshot.inert(), 2);
        assert_eq!(snapshot.entries().len(), 1, "only the Ed25519 rule applies");
        assert!(
            !snapshot.for_host("web.corp", 22).has_authority(),
            "the unknown authority is inert"
        );
        // A rewrite keeps the inert lines as they were.
        policy
            .add(RuleKind::Revoked, "db.corp", &key_text(OTHER))
            .expect("added");
        let rewritten = fs::read_to_string(policy.path()).expect("read");
        assert!(rewritten.contains(&blob("ssh-dss")));
        assert!(rewritten.contains(&blob("x-unknown@example.com")));
    }

    #[test]
    fn a_rule_added_is_written_once_and_removed_by_its_fingerprint() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        assert!(
            policy
                .add(RuleKind::CertAuthority, "*.corp", &key_text(ED25519))
                .expect("added")
        );
        assert!(
            !policy
                .add(RuleKind::CertAuthority, "*.corp", &key_text(ED25519))
                .expect("again"),
            "once"
        );
        assert!(
            policy
                .add(RuleKind::Revoked, "*.corp", &key_text(ED25519))
                .expect("other kind")
        );
        let fingerprint = key(ED25519).fingerprint(HashAlg::Sha256).to_string();
        assert!(
            !policy
                .remove(RuleKind::Revoked, "*.lab", &fingerprint)
                .expect("other patterns")
        );
        assert!(
            policy
                .remove(RuleKind::CertAuthority, "*.corp", &fingerprint)
                .expect("removed")
        );
        let left = policy.read().expect("read").entries();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].kind, RuleKind::Revoked);
        let names: Vec<_> = fs::read_dir(dir.path())
            .expect("listed")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["known_hosts.policy"], "no file left beside it");
    }

    #[test]
    fn a_rule_that_is_not_valid_is_not_written() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        for (patterns, key) in [
            ("", "SHA256:short"),
            ("web.corp", "ssh-ed25519 not-base64!"),
            ("web.corp", "ssh-ed25519"),
            (",,", "SHA256:short"),
        ] {
            let error = policy
                .add(RuleKind::Revoked, patterns, key)
                .expect_err("refused");
            assert!(
                matches!(error, KnownHostsError::PolicyRuleInvalid),
                "{error:?}"
            );
        }
        assert!(!policy.path().exists());
    }

    #[test]
    fn a_corrupt_file_is_not_rewritten() {
        let (_dir, policy) = policy("@gibberish web.corp x\n");
        let error = policy
            .add(RuleKind::Revoked, "web.corp", &key_text(ED25519))
            .expect_err("refused");
        assert!(
            matches!(error, KnownHostsError::PolicyCorrupt { .. }),
            "{error:?}"
        );
        assert_eq!(
            fs::read_to_string(policy.path()).expect("read"),
            "@gibberish web.corp x\n"
        );
    }

    /// A user's `known_hosts`: a plain key, an authority, a revocation with a comment.
    fn users_file() -> String {
        format!(
            "# mine\nweb.lab {key}\n@cert-authority *.corp {key}\n@revoked web.lab {key}\n\
             @revoked db.lab,*.lab {other} some comment\n",
            key = key_text(ED25519),
            other = key_text(OTHER),
        )
    }

    fn merged(policy: &HostPolicy, text: &str) -> RevocationMerge {
        policy.merge_revoked(text).expect("merged")
    }

    #[test]
    fn the_merge_writes_the_revoked_lines_only_and_counts_the_authorities() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        let done = merged(&policy, &users_file());
        assert_eq!(
            done,
            RevocationMerge {
                added: 2,
                authorities: 1,
                ..RevocationMerge::default()
            }
        );
        let written = fs::read_to_string(policy.path()).expect("read");
        assert!(!written.contains("@cert-authority"), "{written}");
        assert!(!written.contains("some comment"), "{written}");
        assert_eq!(written.lines().count(), 2, "{written}");
        assert!(written.lines().all(|line| line.starts_with("@revoked ")));
        let entries = policy.read().expect("read").entries();
        assert!(entries.iter().all(|entry| entry.kind == RuleKind::Revoked));
        assert!(
            !policy
                .read()
                .expect("read")
                .for_host("web.corp", 22)
                .has_authority()
        );
        assert!(
            policy
                .read()
                .expect("read")
                .for_host("web.lab", 22)
                .revoked_key(&key(ED25519))
                .is_some()
        );
    }

    #[test]
    fn a_second_merge_writes_nothing() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        merged(&policy, &users_file());
        let first = fs::read(policy.path()).expect("read");
        let again = merged(&policy, &users_file());
        assert_eq!(again.added, 0);
        assert_eq!(again.already, 2);
        assert_eq!(fs::read(policy.path()).expect("read"), first);
        // The same line twice in one file is one rule.
        let twice = format!("@revoked x.lab {0}\n@revoked x.lab {0}\n", key_text(OTHER));
        let dir = tempfile::tempdir().expect("dir");
        let other = HostPolicy::beside(&dir.path().join("known_hosts"));
        let done = merged(&other, &twice);
        assert_eq!((done.added, done.already), (1, 1));
    }

    #[test]
    fn a_line_that_is_not_sound_is_refused_and_never_written() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        let fingerprint = key(OTHER).fingerprint(HashAlg::Sha256);
        let text = format!(
            "@revoked web.lab ssh-ed25519 !!!notbase64\n@revoked\n@bogus web.lab {key}\n\
             @revoked web.lab {fingerprint}\n@revoked [bad web.lab {key}\n",
            key = key_text(ED25519),
        );
        let done = merged(&policy, &text);
        assert_eq!((done.refused, done.ignored), (4, 1), "{done:?}");
        assert_eq!(done.added, 0);
        assert!(!policy.path().exists(), "nothing written");
    }

    #[test]
    fn a_revocation_of_a_key_type_never_negotiated_is_inert_and_not_written() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        let mut blob = 7_u32.to_be_bytes().to_vec();
        blob.extend_from_slice(b"ssh-dss");
        let text = format!("@revoked web.lab ssh-dss {}\n", BASE64.encode(&blob));
        let done = merged(&policy, &text);
        assert_eq!((done.inert, done.refused, done.added), (1, 0, 0));
        assert!(!policy.path().exists());
    }

    #[test]
    fn the_merge_keeps_what_the_file_held_and_refuses_a_corrupt_one() {
        let (_dir, kept) = policy(&format!(
            "# kept\n@cert-authority web.corp {}\n",
            key_text(OTHER)
        ));
        let done = merged(&kept, &users_file());
        assert_eq!(done.added, 2);
        let written = fs::read_to_string(kept.path()).expect("read");
        assert!(written.starts_with("# kept\n@cert-authority web.corp "));
        let (_dir, corrupt) = policy("@gibberish web.corp x\n");
        let error = corrupt.merge_revoked(&users_file()).expect_err("refused");
        assert!(
            matches!(error, KnownHostsError::PolicyCorrupt { .. }),
            "{error:?}"
        );
        assert_eq!(
            fs::read_to_string(corrupt.path()).expect("read"),
            "@gibberish web.corp x\n"
        );
    }

    #[test]
    fn a_file_that_cannot_be_written_is_an_error_naming_it() {
        let (_dir, policy) = policy("");
        let original = fs::metadata(policy.path()).expect("meta").permissions();
        let mut read_only = original.clone();
        read_only.set_readonly(true);
        fs::set_permissions(policy.path(), read_only).expect("read-only");
        let error = policy.merge_revoked(&users_file()).expect_err("refused");
        let named = matches!(
            &error,
            KnownHostsError::PolicyWriteFailed { path } if path == policy.path()
        );
        fs::set_permissions(policy.path(), original).expect("writable again");
        assert!(named, "{error:?}");
    }

    #[test]
    fn the_merge_appends_to_what_the_file_held_and_changes_none_of_its_bytes() {
        // Comments, spacing, CRLF, a line without its newline: all as the person left them.
        let held = format!(
            "# mine, kept\r\n  @cert-authority   web.corp   {}  a comment\r\n@revoked old.lab {} # why",
            key_text(OTHER),
            key_text(OTHER),
        );
        let (_dir, kept) = policy(&held);
        let done = merged(&kept, &users_file());
        assert_eq!(done.added, 2);
        let written = fs::read_to_string(kept.path()).expect("read");
        assert!(written.starts_with(&held), "{written}");
        let appended = &written[held.len()..];
        assert!(appended.starts_with('\n'), "{appended:?}");
        assert_eq!(appended.lines().filter(|line| !line.is_empty()).count(), 2);
        assert!(
            appended
                .lines()
                .skip(1)
                .all(|line| line.starts_with("@revoked "))
        );
    }

    #[test]
    fn a_source_with_authorities_only_leaves_the_file_as_it_was() {
        let held = format!("# mine\n@cert-authority web.corp {}\n", key_text(OTHER));
        let (_dir, kept) = policy(&held);
        let text = format!("@cert-authority *.corp {}\n", key_text(ED25519));
        let done = merged(&kept, &text);
        assert_eq!((done.added, done.authorities), (0, 1));
        assert_eq!(fs::read_to_string(kept.path()).expect("read"), held);
        let dir = tempfile::tempdir().expect("dir");
        let none = HostPolicy::beside(&dir.path().join("known_hosts"));
        merged(&none, &text);
        assert!(!none.path().exists(), "no file made for nothing");
    }

    #[test]
    fn a_line_longer_than_the_limit_is_refused_and_a_crlf_or_indented_line_is_read() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        // A sound line, made too long by its comment alone.
        let long = format!(
            "@revoked web.lab {} {}\n",
            key_text(ED25519),
            "c".repeat(MAX_LINE)
        );
        let done = merged(&policy, &long);
        assert_eq!((done.refused, done.added), (1, 0));
        assert!(!policy.path().exists());
        let text = format!("  \t@revoked web.lab {}\r\n", key_text(ED25519));
        let done = merged(&policy, &text);
        assert_eq!((done.refused, done.added), (0, 1));
    }

    /// The file of rules made read-only, so that it cannot be written; restored on drop.
    struct ReadOnly {
        path: PathBuf,
        before: fs::Permissions,
    }

    impl ReadOnly {
        fn new(path: &Path) -> Self {
            let before = fs::metadata(path).expect("metadata").permissions();
            let mut only = before.clone();
            only.set_readonly(true);
            fs::set_permissions(path, only).expect("read-only");
            Self {
                path: path.to_owned(),
                before,
            }
        }
    }

    impl Drop for ReadOnly {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.path, self.before.clone());
        }
    }

    fn refuses(policy: &HostPolicy) -> bool {
        policy
            .read()
            .expect("read")
            .for_host("web.lab", 22)
            .revoked_key(&key(ED25519))
            .is_some()
    }

    #[test]
    fn a_revocation_that_cannot_be_written_is_still_applied_and_written_by_a_retry() {
        let (_dir, policy) = policy("# mine\n");
        {
            let _only = ReadOnly::new(policy.path());
            let error = policy.merge_revoked(&users_file()).expect_err("read-only");
            assert!(
                matches!(error, KnownHostsError::PolicyWriteFailed { .. }),
                "{error:?}"
            );
            assert!(refuses(&policy));
        }
        assert_eq!(merged(&policy, &users_file()).added, 2, "written now");
        assert!(
            fs::read_to_string(policy.path())
                .expect("read")
                .contains("@revoked web.lab")
        );
    }

    #[test]
    fn a_revocation_merged_while_the_rules_cannot_be_read_applies_once_they_can() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        fs::create_dir(policy.path()).expect("a folder where the file should be");
        policy.merge_revoked(&users_file()).expect_err("unreadable");
        assert!(
            policy.read().is_err(),
            "still refused while it cannot be read"
        );
        fs::remove_dir(policy.path()).expect("removed");
        assert!(refuses(&policy));
    }

    #[test]
    fn a_revocation_merged_outlives_the_file_and_drops_a_revoked_authority() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        merged(&policy, &users_file());
        fs::remove_file(policy.path()).expect("removed");
        assert!(refuses(&policy));
        fs::write(
            policy.path(),
            format!("@cert-authority web.lab {}\n", key_text(ED25519)),
        )
        .expect("written");
        assert!(
            !policy
                .read()
                .expect("read")
                .for_host("web.lab", 22)
                .has_authority(),
            "the authority is revoked in memory"
        );
    }

    #[test]
    fn a_rule_removed_leaves_the_file_and_the_memory() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        merged(&policy, &users_file());
        let fingerprint = key(ED25519).fingerprint(HashAlg::Sha256).to_string();
        assert!(
            policy
                .remove(RuleKind::Revoked, "web.lab", &fingerprint)
                .expect("removed")
        );
        assert!(!refuses(&policy));
    }

    /// Merges one `@revoked` line, and says whether `key` is then refused for `host`.
    fn revokes(line: &str, host: &str, key: &PublicKey) -> bool {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        let done = merged(&policy, line);
        assert_eq!(done.added + done.refused, 1, "{line}: {done:?}");
        policy
            .read()
            .expect("the file written is sound")
            .for_host(host, 22)
            .revoked_key(key)
            .is_some()
    }

    /// `match.c`, `match_pattern_list`: an empty element matches no name.
    #[test]
    fn empty_elements_of_a_pattern_list_are_dropped_as_openssh_ignores_them() {
        let ed = key_text(ED25519);
        for field in [
            "web.lab,,db.lab",
            "web.lab,",
            ",web.lab",
            "web.lab,!",
            // `hostfile.c`, `match_maybe_hashed`: only a field starting with `|` is a hash.
            "web.lab,|1|x|y",
            "web.lab,!|1|x|y",
        ] {
            assert!(
                revokes(&format!("@revoked {field} {ed}"), "web.lab", &key(ED25519)),
                "{field}"
            );
        }
    }

    #[test]
    fn a_negation_that_has_a_pattern_is_never_dropped() {
        let line = format!("@revoked *,,!bastion, {}", key_text(ED25519));
        assert!(revokes(&line, "web.lab", &key(ED25519)));
        assert!(!revokes(&line, "bastion", &key(ED25519)));
    }

    #[test]
    fn a_field_with_nothing_left_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        let done = merged(&policy, &format!("@revoked ,!, {}", key_text(ED25519)));
        assert_eq!((done.added, done.refused), (0, 1));
    }

    /// `sshkey.c`: an RSA signature name names the key type `ssh-rsa`.
    #[test]
    fn an_rsa_signature_name_is_read_as_the_key_type_and_written_as_it() {
        let rsa = include_str!("../tests/fixtures/hostkeys/host-rsa-2048.pub");
        let blob = key_text(rsa);
        let blob = blob.split_once(' ').expect("type and blob").1;
        for name in ["rsa-sha2-256", "rsa-sha2-512"] {
            let line = format!("@revoked web.lab {name} {blob}");
            assert!(revokes(&line, "web.lab", &key(rsa)), "{name}");
        }
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        merged(&policy, &format!("@revoked web.lab rsa-sha2-512 {blob}"));
        let written = fs::read_to_string(policy.path()).expect("read");
        assert_eq!(written, format!("@revoked web.lab ssh-rsa {blob}\n"));
    }

    #[test]
    fn an_rsa_certificate_named_by_a_signature_name_revokes_the_key_it_certifies() {
        use russh::keys::PrivateKey;
        use russh::keys::ssh_key::certificate::{Builder, CertType};

        let rsa = include_str!("../tests/fixtures/hostkeys/host-rsa-2048.pub");
        let authority = PrivateKey::from_openssh(include_str!(
            "../tests/fixtures/hostkeys/host-ed25519-other"
        ))
        .expect("authority");
        let mut builder =
            Builder::new([7; 16], key(rsa).key_data().clone(), 0, 1).expect("builder");
        builder.cert_type(CertType::Host).expect("type");
        builder.all_principals_valid().expect("principals");
        let certificate = builder.sign(&authority).expect("signed");
        let blob = BASE64.encode(&certificate.to_bytes().expect("bytes"));
        for name in [
            "rsa-sha2-256-cert-v01@openssh.com",
            "rsa-sha2-512-cert-v01@openssh.com",
        ] {
            let line = format!("@revoked web.lab {name} {blob}");
            assert!(revokes(&line, "web.lab", &key(rsa)), "{name}");
        }
    }

    #[test]
    fn a_signature_name_on_another_key_type_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        let ed = key_text(ED25519);
        let blob = ed.split_once(' ').expect("type and blob").1;
        let done = merged(&policy, &format!("@revoked web.lab rsa-sha2-512 {blob}"));
        assert_eq!((done.added, done.refused), (0, 1));
    }

    #[test]
    fn the_revoked_lines_not_read_are_counted_with_their_first_line_numbers() {
        let ed = key_text(ED25519);
        let text = format!(
            "# mine\n@revoked web.lab {ed}\n@bogus web.lab {ed}\n{}@cert-authority *.lab {}\n",
            "@revoked web.lab\n".repeat(UNREAD_LINES_KEPT + 2),
            "a".repeat(MAX_LINE)
        );
        let unread = UnreadRevocations::of(&text);
        assert_eq!(unread.count, UNREAD_LINES_KEPT + 2);
        assert_eq!(unread.lines, [4, 5, 6, 7, 8]);
        let long = format!("@revoked web.lab {ed} {}\n", "c".repeat(MAX_LINE));
        assert_eq!(UnreadRevocations::of(&long).lines, [1]);
        assert_eq!(
            UnreadRevocations::of("@bogus x\n"),
            UnreadRevocations::default()
        );
    }

    #[test]
    fn a_webauthn_name_is_read_as_the_sk_ecdsa_key_type() {
        use russh::keys::PrivateKey;
        use russh::keys::ssh_key::certificate::{Builder, CertType};

        const SK: &str = "sk-ecdsa-sha2-nistp256@openssh.com";
        let string = |bytes: &[u8]| {
            let length = u32::try_from(bytes.len()).expect("short");
            [&length.to_be_bytes()[..], bytes].concat()
        };
        // The point of an ECDSA key, given an application: a security key's blob.
        let ecdsa = include_str!("../tests/fixtures/hostkeys/host-ecdsa.pub");
        let written = ecdsa.split_whitespace().nth(1).expect("blob");
        let written = BASE64.decode(written.as_bytes()).expect("base64");
        let point = &written[string(b"ecdsa-sha2-nistp256").len()..];
        let blob = [string(SK.as_bytes()), point.to_vec(), string(b"ssh:")].concat();
        let blob = BASE64.encode(&blob);
        let subject = key(&format!("{SK} {blob}"));
        let line = format!("@revoked web.lab webauthn-{SK} {blob}");
        assert!(revokes(&line, "web.lab", &subject));

        let authority = PrivateKey::from_openssh(include_str!(
            "../tests/fixtures/hostkeys/host-ed25519-other"
        ))
        .expect("authority");
        let mut builder = Builder::new([7; 16], subject.key_data().clone(), 0, 1).expect("builder");
        builder.cert_type(CertType::Host).expect("type");
        builder.all_principals_valid().expect("principals");
        let certificate = builder.sign(&authority).expect("signed");
        let blob = BASE64.encode(&certificate.to_bytes().expect("bytes"));
        let line =
            format!("@revoked web.lab webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com {blob}");
        assert!(revokes(&line, "web.lab", &subject));
    }

    #[test]
    fn a_rule_held_and_written_is_read_once() {
        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        merged(&policy, &users_file());
        assert_eq!(policy.read().expect("read").rules().count(), 2);
    }

    #[test]
    fn an_import_of_thousands_of_rules_replaces_the_file_once() {
        use crate::trust_files::REPLACED;
        use std::fmt::Write as _;

        let dir = tempfile::tempdir().expect("dir");
        let policy = HostPolicy::beside(&dir.path().join("known_hosts"));
        let ed = key_text(ED25519);
        let text = (0..5_000).fold(String::new(), |mut text, index| {
            let _ = writeln!(text, "@revoked h{index}.lab {ed}");
            text
        });
        let found = policy.file_rules(&text).expect("read");
        let before = REPLACED.with(std::cell::Cell::get);
        let done = policy.import_rules(&found.rules).expect("written");
        assert_eq!(done.revocations, 5_000);
        assert_eq!(REPLACED.with(std::cell::Cell::get) - before, 1);
    }
}
