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

//! The remote `authorized_keys` manager for one host, as the C# `SshAuthorizedKeysService`,
//! `AuthorizedKeysFileResolver`, `AuthorizedKeysAddPlanner`, `AuthorizedKeysScopeRules` and
//! `AuthorizedKeysRemovalScript`: which files the server's sshd really reads for the connected
//! account, the keys in them, adding a key and removing one.
//!
//! Everything here is pure text work and a sequence of scripts handed to a [`RemoteShell`], so
//! it is tested without a server (a test shell runs the scripts on this computer, in a scratch
//! home). What the remote side receives is fixed text and Base64 payloads: nothing typed is ever
//! interpolated into a script. What it answers is the server's: a key comment, an option string
//! or a file name may be hostile, so the window shows them written out, and no error carries the
//! remote's own words, only a fixed [`KeysError`].
//!
//! Left to the next steps of the port: the restricted replacement of a key already there with
//! other options, the removal of every line of a key whose line is not valid UTF-8, the fleet
//! search and revoke, and the key rotation.

pub mod replace;

use std::pin::Pin;

use data_encoding::{BASE64, HEXUPPER};

/// The file new keys go to when nothing else is known.
pub const DEFAULT_PRIMARY_PATH: &str = ".ssh/authorized_keys";

/// The legacy secondary file OpenSSH also reads by default on older releases.
pub const DEFAULT_SECONDARY_PATH: &str = ".ssh/authorized_keys2";

/// Longest option string accepted, as the C#.
pub const MAX_OPTIONS_LENGTH: usize = 512;

/// Largest number of file patterns honoured from the `AuthorizedKeysFile` setting.
const MAX_FILE_PATTERNS: usize = 4;

/// Bytes read of one file; a longer one is reported, never silently cut.
const MAX_REMOTE_READ_BYTES: usize = 512 * 1024;

/// A key blob shorter than this is not a key.
const MIN_BLOB_LENGTH: usize = 16;

/// Bytes of the random nonce of the listing's section markers.
const NONCE_BYTES: usize = 16;

/// Fields of a public key line: type, blob, comment.
const KEY_LINE_FIELDS: usize = 3;

const SYMLINK_REFUSED_MARKER: &str = "HEIMDALL_AK_SYMLINK";
const NO_AWK_MARKER: &str = "HEIMDALL_AK_NO_AWK";
const KEY_NOT_FOUND_MARKER: &str = "HEIMDALL_AK_NOT_FOUND";
const LAST_KEY_REFUSED_MARKER: &str = "HEIMDALL_AK_LAST_KEY";
const UNSAFE_FILE_MARKER: &str = "HEIMDALL_AK_UNSAFE_FILE";
const AWK_FAILED_MARKER: &str = "HEIMDALL_AK_AWK_FAILED";
const KEY_ADDED_MARKER: &str = "HEIMDALL_AK_ADDED";
const KEY_EXISTS_MARKER: &str = "HEIMDALL_AK_EXISTS";
const KEY_REMOVED_MARKER: &str = "HEIMDALL_AK_REMOVED";
const FILE_SECTION_MARKER: &str = "HEIMDALL_AK_FILE";
const CONTEXT_MARKER: &str = "HEIMDALL_AK_CTX";

/// The awk exit codes of the removal script.
const AWK_EXIT_NOT_FOUND: u32 = 3;

/// The key types the manager reads and writes, as the C#.
const SUPPORTED_KEY_TYPES: [&str; 8] = [
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Where the list of inspected `authorized_keys` files came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesSource {
    /// The effective configuration could not be read: the default files are inspected.
    Default,
    /// The list comes from the server's effective `AuthorizedKeysFile` setting.
    Effective,
    /// The server's setting points outside the user's home: the default files are inspected.
    EffectiveUnsupported,
    /// The server's setting is `none`: no file is read by sshd.
    Disabled,
}

/// The files, relative to the remote home, a listing, an add or a removal works on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSet {
    /// Paths relative to the remote home; the first one receives new keys.
    pub relative_paths: Vec<String>,
    /// The same paths as they may be shown: a `%u` of the server's setting stays unexpanded, so
    /// the remote user name never appears.
    pub display_paths: Vec<String>,
    /// Where the list came from.
    pub source: FilesSource,
}

impl FileSet {
    /// The files inspected when the effective configuration cannot be used.
    #[must_use]
    pub fn default_files() -> Self {
        let paths = vec![
            DEFAULT_PRIMARY_PATH.to_owned(),
            DEFAULT_SECONDARY_PATH.to_owned(),
        ];
        Self {
            display_paths: paths.clone(),
            relative_paths: paths,
            source: FilesSource::Default,
        }
    }

    /// The file new keys are written to, or `None` when sshd reads no file.
    #[must_use]
    pub fn primary(&self) -> Option<&str> {
        self.relative_paths.first().map(String::as_str)
    }

    fn display_of(&self, relative: &str) -> String {
        self.relative_paths
            .iter()
            .position(|path| path == relative)
            .and_then(|index| self.display_paths.get(index))
            .cloned()
            .unwrap_or_else(|| relative.to_owned())
    }
}

/// One parsed key line of a remote `authorized_keys` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKeyEntry {
    /// The line's number in its file, from 1.
    pub line_number: usize,
    /// The options before the key type, as written; empty for none.
    pub options: String,
    /// The key type, one of the supported ones.
    pub key_type: String,
    /// The key blob, Base64.
    pub key_base64: String,
    /// The SHA-256 fingerprint, `SHA256:` then unpadded Base64.
    pub fingerprint: String,
    /// The comment after the key, the server's text.
    pub comment: String,
    /// The line, trimmed: what an exact removal matches.
    pub raw_line: String,
    /// The file it was read from, relative to the remote home.
    pub source_file: String,
    /// That file as it may be shown (`%u` unexpanded).
    pub source_file_display: String,
}

impl AuthorizedKeyEntry {
    /// The file as shown to the user, for example `~/.ssh/authorized_keys`.
    #[must_use]
    pub fn display_file_path(&self) -> String {
        format_display_path(&self.source_file_display)
    }
}

/// What a listing found: the keys, and which files were looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyList {
    /// The key lines of every inspected file, in the order of the files.
    pub entries: Vec<AuthorizedKeyEntry>,
    /// The files read, as they may be shown.
    pub inspected_files: Vec<String>,
    /// Where the file list came from.
    pub files_source: FilesSource,
    /// The files that exist but were not read (a symbolic link is never followed, an
    /// unreadable or too large file is not guessed at), as they may be shown.
    pub not_inspected: Vec<String>,
}

/// Why an operation did not happen. Fixed categories: the remote's own words are never kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysError {
    /// The public key line is not a usable OpenSSH one.
    InvalidPublicKey,
    /// The options are not a usable option string.
    InvalidOptions,
    /// The remote file is a symbolic link and was left untouched.
    SymlinkRefused,
    /// Refused to remove the last remaining key without confirmation.
    LastKeyProtected,
    /// The file is not one this account can safely replace: not writable, owned by someone
    /// else, hard-linked elsewhere, or not a regular file. Nothing was changed.
    UnsafeFile,
    /// The server answered but the command failed; its exit status when it gave one.
    RemoteCommandFailed {
        /// The command's exit status.
        exit_status: Option<u32>,
    },
    /// The command could not be run over the connection.
    ConnectionFailed,
    /// The key was not found in the file: nothing was removed.
    KeyNotFound,
    /// `awk` is not available on the host.
    NoAwk,
    /// The selected line cannot be used as a removal target.
    InvalidTarget,
    /// The remote shell ran nothing useful: nothing was changed.
    NoRemoteResult,
    /// The server reads no `authorized_keys` file.
    FilesDisabled,
    /// The selected line holds a carriage return or a NUL character.
    InvalidTargetControlCharacter,
    /// The remote's listing was not in the form asked for.
    MalformedListing,
    /// No randomness for the listing's markers.
    Unavailable,
}

/// What a successful add or removal did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationKind {
    /// The key was appended.
    Added,
    /// The key was already there (with these options, or none requested): nothing was written.
    AlreadyPresent,
    /// The key is there with other options than the requested ones: nothing was written.
    PresentWithOtherOptions,
    /// The line was removed.
    Removed,
}

/// The end of a mutation: what happened, and the list read again when it could be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mutation {
    /// What happened.
    pub result: Result<MutationKind, KeysError>,
    /// The list as it is now. Also given for a key that was not found: the view was stale.
    pub list: Option<KeyList>,
    /// The file the operation was about, as it may be shown (a `%u` stays unexpanded); `None`
    /// when it did not get as far as one.
    pub file: Option<String>,
    /// Where the file list came from, when the operation got as far as resolving it.
    pub files_source: Option<FilesSource>,
}

/// What a script run on the server left.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteOutput {
    /// The exit status; `None` when it gave none.
    pub status: Option<u32>,
    /// What it wrote, as text.
    pub stdout: String,
    /// What it wrote on its error stream.
    pub stderr: String,
}

/// The command could not be run on the server (connection closed, timeout, refused).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunFailure;

/// A boxed future, as a [`RemoteShell`] answers.
pub type RunFuture<'a> =
    Pin<Box<dyn Future<Output = Result<RemoteOutput, RunFailure>> + Send + 'a>>;

/// Where scripts are run: the connected account's shell on the server.
pub trait RemoteShell: Sync {
    /// Runs `script` with a POSIX shell on the server and gives what it left.
    fn run<'a>(&'a self, script: &'a str) -> RunFuture<'a>;
}

/// `~/` before `relative_path`, as shown.
#[must_use]
pub fn format_display_path(relative_path: &str) -> String {
    format!("~/{relative_path}")
}

/// `arg` quoted for a POSIX shell, as the C# `EscapeShellArg`.
fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

fn base64_of(text: &str) -> String {
    BASE64.encode(text.as_bytes())
}

// ---------------------------------------------------------------------------------------
// Public key lines and options
// ---------------------------------------------------------------------------------------

fn is_supported_key_type(key_type: &str) -> bool {
    SUPPORTED_KEY_TYPES.contains(&key_type)
}

/// A character that must not be typed into a key line or an option string: a control
/// character, or one that shows nothing or reorders what shows (bidirectional controls,
/// zero-width characters): what is written to the server is what the user sees.
fn is_hostile(c: char) -> bool {
    c.is_control() || crate::invisible::is_invisible(c)
}

/// The first `count` fields of `text` split on single spaces, empty ones dropped, the last one
/// holding the rest, as the C# `Split(' ', count, RemoveEmptyEntries)`.
fn split_fields(text: &str, count: usize) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut rest = text;
    while fields.len() + 1 < count {
        rest = rest.trim_start_matches(' ');
        if rest.is_empty() {
            return fields;
        }
        match rest.split_once(' ') {
            Some((field, tail)) => {
                fields.push(field);
                rest = tail;
            }
            None => {
                fields.push(rest);
                return fields;
            }
        }
    }
    let rest = rest.trim_start_matches(' ');
    if !rest.is_empty() {
        fields.push(rest);
    }
    fields
}

/// Validates a public key line as the C# `SshPublicKeyDeployer.TryValidatePublicKeyLine`: a
/// supported type, a Base64 blob of a plausible size, no control character (and, on top of the
/// C#, no character that shows nothing). The line is returned normalised: single spaces, the
/// comment trimmed.
#[must_use]
pub fn validate_public_key_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.chars().any(is_hostile) {
        return None;
    }
    let parts = split_fields(trimmed, KEY_LINE_FIELDS);
    if parts.len() < 2 || !is_supported_key_type(parts[0]) {
        return None;
    }
    let blob = BASE64.decode(parts[1].as_bytes()).ok()?;
    if blob.len() < MIN_BLOB_LENGTH {
        return None;
    }
    Some(match parts.get(2) {
        Some(comment) => format!("{} {} {}", parts[0], parts[1], comment.trim()),
        None => format!("{} {}", parts[0], parts[1]),
    })
}

/// Validates the optional key options as the C# `TryValidateOptions`: no control character,
/// no unquoted whitespace, quotes closed, at most [`MAX_OPTIONS_LENGTH`]. The options are
/// returned trimmed; empty for none.
#[must_use]
pub fn validate_options(options: &str) -> Option<String> {
    let trimmed = options.trim();
    if trimmed.is_empty() {
        return Some(String::new());
    }
    if trimmed.chars().count() > MAX_OPTIONS_LENGTH {
        return None;
    }
    let mut in_quotes = false;
    let mut escaped = false;
    for c in trimmed.chars() {
        if is_hostile(c) {
            return None;
        }
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' && in_quotes {
            escaped = true;
        } else if c == '"' {
            in_quotes = !in_quotes;
        } else if c.is_whitespace() && !in_quotes {
            // Unquoted whitespace separates the options from the key type.
            return None;
        }
    }
    (!in_quotes && !escaped).then(|| trimmed.to_owned())
}

// ---------------------------------------------------------------------------------------
// Parsing a file's lines
// ---------------------------------------------------------------------------------------

/// The key lines of `content`, options kept (quoted values such as `from="10.0.0.0/8"` or
/// `command="/usr/bin/rrsync /srv"` included) with their SHA-256 fingerprints; blank lines,
/// comments and lines that are not a key are skipped. Entries carry the default file: the
/// listing sets the real one.
#[must_use]
pub fn parse_lines(content: &str) -> Vec<AuthorizedKeyEntry> {
    let normalised = content.replace("\r\n", "\n");
    normalised
        .split('\n')
        .enumerate()
        .filter_map(|(index, line)| {
            let raw = line.trim();
            if raw.is_empty() || raw.starts_with('#') {
                return None;
            }
            parse_single_line(raw, index + 1)
        })
        .collect()
}

fn parse_single_line(line: &str, line_number: usize) -> Option<AuthorizedKeyEntry> {
    let mut position = 0;
    let first = read_token(line, &mut position)?;
    let (options, key_type) = if is_supported_key_type(first) {
        (String::new(), first)
    } else {
        // A leading options field, which may hold quoted text with spaces.
        let next = read_token(line, &mut position)?;
        if !is_supported_key_type(next) {
            return None;
        }
        (first.to_owned(), next)
    };
    let key_base64 = read_token(line, &mut position)?;
    let blob = BASE64.decode(key_base64.as_bytes()).ok()?;
    if blob.len() < MIN_BLOB_LENGTH {
        return None;
    }
    let digest = sealvault::hash::sha256(&blob);
    let fingerprint = format!("SHA256:{}", BASE64.encode(&digest).trim_end_matches('='));
    let comment = line[position..].trim().to_owned();
    Some(AuthorizedKeyEntry {
        line_number,
        options,
        key_type: key_type.to_owned(),
        key_base64: key_base64.to_owned(),
        fingerprint,
        comment,
        raw_line: line.to_owned(),
        source_file: DEFAULT_PRIMARY_PATH.to_owned(),
        source_file_display: DEFAULT_PRIMARY_PATH.to_owned(),
    })
}

/// The next whitespace-separated token of `line` from `position`, a double-quoted run (with
/// backslash escapes) kept whole.
fn read_token<'a>(line: &'a str, position: &mut usize) -> Option<&'a str> {
    let rest = &line[*position..];
    let skipped = rest.len() - rest.trim_start().len();
    *position += skipped;
    let rest = &line[*position..];
    if rest.is_empty() {
        return None;
    }
    let mut in_quotes = false;
    let mut escaped = false;
    let mut end = rest.len();
    for (index, c) in rest.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' && in_quotes {
            escaped = true;
        } else if c == '"' {
            in_quotes = !in_quotes;
        } else if c.is_whitespace() && !in_quotes {
            end = index;
            break;
        }
    }
    let token = &rest[..end];
    *position += end;
    Some(token)
}

// ---------------------------------------------------------------------------------------
// Which files sshd reads
// ---------------------------------------------------------------------------------------

/// Whether `relative` is a plain path below the remote home: segments of letters, digits and
/// `._@+-`, no `.` or `..`.
#[must_use]
pub fn is_safe_relative_path(relative: &str) -> bool {
    !relative.is_empty()
        && relative.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '+' | '-'))
        })
}

/// The resolver script. It never uses sudo: it asks the plain sshd binary for its effective
/// settings, with the connection keys (user, client address, local address and port) taken from
/// the session, and prints the connection context first. Fixed text, as the C#.
const RESOLVE_SCRIPT: &str = concat!(
    "p=; for c in \"$(command -v sshd 2>/dev/null)\" /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd; do [ -n \"$c\" ] && [ -x \"$c\" ] && { p=$c; break; }; done; ",
    "u=$(id -un); i=$(id -u); set -- $SSH_CONNECTION; ",
    "printf 'HEIMDALL_AK_CTX\\t%s\\t%s\\t%s\\t%s\\n' \"$HOME\" \"$u\" \"$i\" \"$4\"; ",
    "case \"$u$1$3\" in ''|*[!A-Za-z0-9._@:-]*) exit 0;; esac; ",
    "case \"$4\" in ''|*[!0-9]*) exit 0;; esac; ",
    "[ -n \"$p\" ] || exit 0; ",
    "t=; command -v timeout >/dev/null 2>&1 && t=\"timeout 10\"; ",
    "$t \"$p\" -T -C \"user=$u,host=$1,addr=$1,laddr=$3,lport=$4\" </dev/null 2>/dev/null | grep -iE '^(authorizedkeysfile|port) '"
);

/// Turns the output of the resolver script into the file set to inspect. Any answer that is
/// not clearly usable falls back to the default files.
#[must_use]
pub fn parse_resolver_output(output: &str) -> FileSet {
    if output.trim().is_empty() {
        return FileSet::default_files();
    }
    let mut context: Option<(String, String, String, String)> = None;
    let mut setting: Option<String> = None;
    let mut ports: Vec<String> = Vec::new();
    for raw in output.replace("\r\n", "\n").split('\n') {
        let line = raw.trim_end();
        if let Some(fields) = line
            .strip_prefix(CONTEXT_MARKER)
            .and_then(|rest| rest.strip_prefix('\t'))
        {
            let fields: Vec<&str> = fields.split('\t').collect();
            if fields.len() >= 4 && context.is_none() {
                context = Some((
                    fields[0].to_owned(),
                    fields[1].to_owned(),
                    fields[2].to_owned(),
                    fields[3].to_owned(),
                ));
            }
            continue;
        }
        let lowered = line.to_ascii_lowercase();
        if setting.is_none() && lowered.starts_with("authorizedkeysfile ") {
            setting = Some(line["authorizedkeysfile ".len()..].trim().to_owned());
            continue;
        }
        if lowered.starts_with("port ") {
            ports.push(line["port ".len()..].trim().to_owned());
        }
    }
    let Some(((home, user, uid, server_port), setting)) = context.zip(setting) else {
        return FileSet::default_files();
    };
    if server_port.is_empty() || setting.is_empty() {
        return FileSet::default_files();
    }
    // The answer must describe the sshd instance that served this very session.
    if !ports.contains(&server_port) {
        return FileSet::default_files();
    }
    let home_dir = home.trim_end_matches('/');
    if home_dir.is_empty() || !home_dir.starts_with('/') || home_dir.chars().any(char::is_control) {
        return FileSet::default_files();
    }
    if setting.eq_ignore_ascii_case("none") {
        return FileSet {
            relative_paths: Vec::new(),
            display_paths: Vec::new(),
            source: FilesSource::Disabled,
        };
    }
    if setting.contains('"') || setting.contains('\'') {
        return FileSet::default_files();
    }
    let tokens: Vec<&str> = setting.split_whitespace().collect();
    if tokens.is_empty() || tokens.len() > MAX_FILE_PATTERNS {
        return FileSet::default_files();
    }
    let prefix = format!("{home_dir}/");
    let mut paths: Vec<String> = Vec::new();
    let mut displays: Vec<String> = Vec::new();
    for token in tokens {
        let (Some(expanded), Some(display_expanded)) = (
            expand_token(token, home_dir, &user, &uid, false),
            expand_token(token, home_dir, &user, &uid, true),
        ) else {
            return FileSet::default_files();
        };
        let relative = if expanded.starts_with('/') {
            match expanded.strip_prefix(&prefix) {
                Some(below) => below.to_owned(),
                None => {
                    return FileSet {
                        source: FilesSource::EffectiveUnsupported,
                        ..FileSet::default_files()
                    };
                }
            }
        } else {
            expanded
        };
        if !is_safe_relative_path(&relative) {
            return FileSet::default_files();
        }
        let display = display_expanded
            .strip_prefix(&prefix)
            .map_or(display_expanded.clone(), str::to_owned);
        if !paths.contains(&relative) {
            paths.push(relative);
            displays.push(display);
        }
    }
    FileSet {
        relative_paths: paths,
        display_paths: displays,
        source: FilesSource::Effective,
    }
}

/// `token` with the `sshd_config` percent escapes expanded: `%%`, `%h`, `%u` (kept as `%u`
/// when `keep_user_token`, so the name never shows) and `%U`; any other escape refuses.
fn expand_token(
    token: &str,
    home: &str,
    user: &str,
    uid: &str,
    keep_user_token: bool,
) -> Option<String> {
    let mut out = String::new();
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '%' => out.push('%'),
            'h' => out.push_str(home),
            'u' => out.push_str(if keep_user_token { "%u" } else { user }),
            'U' => out.push_str(uid),
            _ => return None,
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------
// Listing
// ---------------------------------------------------------------------------------------

/// The listing script for `files`: one section per file, each introduced by a marker line with
/// a per-call nonce, so a line inside a file can never forge it. A symbolic link as the first
/// file stops everything; as a later file it is reported and never read.
fn list_script(files: &FileSet, nonce: &str) -> Option<String> {
    let marker = format!("{FILE_SECTION_MARKER}_{nonce}");
    let mut script = String::new();
    for (index, relative) in files.relative_paths.iter().enumerate() {
        if !is_safe_relative_path(relative) {
            return None;
        }
        // A file longer than the read limit is reported, never silently cut: a key past the
        // limit must not be missed.
        let read = format!(
            "n=$(wc -c < \"$ak\" | tr -d ' \\t'); case $n in ''|*[!0-9]*) echo '{marker} {index} UNREADABLE';; \
             *) if [ \"$n\" -le {MAX_REMOTE_READ_BYTES} ]; then head -c {MAX_REMOTE_READ_BYTES} \"$ak\" || {{ echo; echo '{marker} {index} UNREADABLE'; }}; \
             else echo '{marker} {index} TRUNCATED'; fi;; esac; echo; "
        );
        script.push_str(&format!("ak=\"$HOME/\"{}; ", shell_quote(relative)));
        if index == 0 {
            script.push_str(&format!(
                "if [ -L \"$ak\" ]; then echo {SYMLINK_REFUSED_MARKER}_{nonce}; exit 1; fi; "
            ));
            script.push_str(&format!("echo {marker} {index}; "));
            script.push_str(&format!("if [ -f \"$ak\" ]; then {read}fi; "));
        } else {
            script.push_str(&format!(
                "if [ -L \"$ak\" ]; then echo '{marker} {index} SYMLINK'; "
            ));
            script.push_str(&format!(
                "elif [ -f \"$ak\" ]; then echo {marker} {index}; {read}fi; "
            ));
        }
    }
    Some(script.trim_end().to_owned())
}

/// One section marker line of a listing.
enum Section {
    Plain,
    Symlink,
    Unreadable,
    Truncated,
}

fn parse_section_line(line: &str, nonce: &str) -> Option<(usize, Section)> {
    let trimmed = line.trim_end();
    let prefix = format!("{FILE_SECTION_MARKER}_{nonce} ");
    let fields: Vec<&str> = trimmed.strip_prefix(&prefix)?.split(' ').collect();
    if fields.is_empty() || fields.len() > 2 {
        return None;
    }
    if fields[0].is_empty() || !fields[0].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let index = fields[0].parse::<usize>().ok()?;
    let kind = match fields.get(1) {
        None => Section::Plain,
        Some(&"SYMLINK") => Section::Symlink,
        Some(&"UNREADABLE") => Section::Unreadable,
        Some(&"TRUNCATED") => Section::Truncated,
        Some(_) => return None,
    };
    Some((index, kind))
}

/// Parses the output of the listing script: every key line is attributed to the file of its
/// section, a later file that is a symbolic link or cannot be read is reported instead of
/// read, and only a marker carrying this call's nonce counts.
#[cfg(test)]
fn parse_list_response(
    output: &RemoteOutput,
    files: &FileSet,
    nonce: &str,
) -> Result<KeyList, KeysError> {
    parse_list_counting(output, files, nonce).map(|(list, _)| list)
}

/// How many lines of `content` are neither blank, a comment, nor a key that can be read.
fn unread_lines(content: &str) -> usize {
    let written = content
        .replace("\r\n", "\n")
        .split('\n')
        .filter(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))
        .count();
    written - parse_lines(content).len()
}

/// The listing of `output`, with the number of lines of its files that could not be read as
/// keys.
fn parse_list_counting(
    output: &RemoteOutput,
    files: &FileSet,
    nonce: &str,
) -> Result<(KeyList, usize), KeysError> {
    let lines: Vec<String> = output
        .stdout
        .replace("\r\n", "\n")
        .split('\n')
        .map(str::to_owned)
        .collect();
    if output.status != Some(0) {
        let refused = format!("{SYMLINK_REFUSED_MARKER}_{nonce}");
        if output.status == Some(1) && lines.iter().any(|line| line.trim_end() == refused) {
            return Err(KeysError::SymlinkRefused);
        }
        return Err(KeysError::RemoteCommandFailed {
            exit_status: output.status,
        });
    }
    let count = files.relative_paths.len();
    // Text before the first section marker (a banner, say) belongs to no file and is dropped:
    // a section exists only once its own marker has been read.
    let mut contents: Vec<Option<String>> = vec![None; count];
    let mut symlinks = vec![false; count];
    let mut unreadable = vec![false; count];
    let mut current = 0_usize;
    let mut last: Option<usize> = None;
    for line in &lines {
        if let Some((index, kind)) = parse_section_line(line, nonce) {
            let in_range = index < count;
            let is_note = matches!(kind, Section::Unreadable | Section::Truncated);
            // A note must repeat the section it belongs to, once. A new section must come
            // strictly later; the first one is the plain index 0, never a symlink.
            let valid = in_range
                && if is_note {
                    index == current
                        && last.is_some()
                        && contents[index].is_some()
                        && !unreadable[index]
                } else {
                    match last {
                        Some(previous) => index > previous,
                        None => index == 0 && matches!(kind, Section::Plain),
                    }
                };
            if !valid {
                return Err(KeysError::MalformedListing);
            }
            if is_note {
                unreadable[index] = true;
                continue;
            }
            last = Some(index);
            current = index;
            if matches!(kind, Section::Symlink) {
                symlinks[index] = true;
            } else {
                contents[index] = Some(String::new());
            }
            continue;
        }
        if let Some(Some(section)) = contents.get_mut(current) {
            section.push_str(line);
            section.push('\n');
        }
    }
    let mut entries = Vec::new();
    let mut inspected = Vec::new();
    let mut not_inspected = Vec::new();
    let mut unread = 0;
    for (index, relative) in files.relative_paths.iter().enumerate() {
        let display = files.display_of(relative);
        if symlinks[index] || unreadable[index] {
            not_inspected.push(display);
            continue;
        }
        inspected.push(display.clone());
        let Some(content) = &contents[index] else {
            continue;
        };
        unread += unread_lines(content);
        for mut parsed in parse_lines(content) {
            parsed.source_file.clone_from(relative);
            parsed.source_file_display.clone_from(&display);
            entries.push(parsed);
        }
    }
    let list = KeyList {
        entries,
        inspected_files: inspected,
        files_source: files.source,
        not_inspected,
    };
    Ok((list, unread))
}

// ---------------------------------------------------------------------------------------
// Adding a key
// ---------------------------------------------------------------------------------------

/// What adding a key would find in the inspected files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddClassification {
    /// The key is in no inspected file: it can be appended.
    Absent,
    /// The key is there, and every line that carries it has the requested options (or none were
    /// requested).
    AlreadyPresent,
    /// The key is there with options other than the requested ones.
    PresentWithOtherOptions,
}

/// Classifies `normalized_key` (`type blob [comment]`) against every inspected line, as the C#
/// `AuthorizedKeysAddPlanner`: an unrestricted request never offers to loosen an existing line.
#[must_use]
pub fn classify_add(
    entries: &[AuthorizedKeyEntry],
    normalized_key: &str,
    normalized_options: &str,
) -> AddClassification {
    let parts = split_fields(normalized_key, KEY_LINE_FIELDS);
    if parts.len() < 2 {
        return AddClassification::Absent;
    }
    let carriers: Vec<&AuthorizedKeyEntry> = entries
        .iter()
        .filter(|entry| entry.key_type == parts[0] && entry.key_base64 == parts[1])
        .collect();
    if carriers.is_empty() {
        return AddClassification::Absent;
    }
    let requested = normalized_options.trim();
    if requested.is_empty() || carriers.iter().all(|entry| entry.options == requested) {
        AddClassification::AlreadyPresent
    } else {
        AddClassification::PresentWithOtherOptions
    }
}

/// The shell text that refuses (marker, exit 1) when a folder on the way to `relative` below
/// the home is a symbolic link, so no `chmod`, `mkdir`, `mktemp` or `mv` follows it. The home
/// itself may be a link (`/home` is one on some systems); only the folders under it count.
fn folder_symlink_guard(relative: &str) -> String {
    let mut guard = String::new();
    let mut prefix = String::new();
    let segments: Vec<&str> = relative.split('/').collect();
    for segment in &segments[..segments.len().saturating_sub(1)] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(segment);
        guard.push_str(&format!(
            "if [ -L \"$HOME/\"{} ]; then echo {SYMLINK_REFUSED_MARKER}; exit 1; fi; ",
            shell_quote(&prefix)
        ));
    }
    guard
}

/// The shell text that refuses (marker, exit 1) a file this account cannot safely replace: not
/// a regular file, not writable, owned by someone else, or hard-linked elsewhere (a rename
/// would silently detach the link and a write would change the other name). With
/// `may_be_missing` a file that does not exist is accepted (an add creates it). POSIX `find`
/// only, so it also runs on BusyBox.
fn file_safety_guard(may_be_missing: bool) -> String {
    // One positive check: the file is a regular file of this user with a single name, and
    // `find` said so. A `find` that fails, is missing or lacks an option prints nothing, which
    // is a refusal, never a pass.
    let checks = "[ ! -f \"$ak\" ] || [ ! -w \"$ak\" ] \
         || [ \"$(find \"$ak\" -prune -type f -user \"$(id -u)\" -links 1 2>/dev/null)\" != \"$ak\" ]";
    if may_be_missing {
        format!(
            "if [ -e \"$ak\" ] && {{ {checks}; }}; then echo {UNSAFE_FILE_MARKER}; exit 1; fi; "
        )
    } else {
        format!("if {checks}; then echo {UNSAFE_FILE_MARKER}; exit 1; fi; ")
    }
}

/// The awk check of the add script: succeeds when a non-comment line of its input carries the
/// key as its own type and blob fields (options and comment are tokenised as sshd does), never
/// when the pair only appears inside a comment or an option value.
const AWK_ADD_BEGIN: &str = concat!(
    r#"BEGIN { q = "\042"; bs = "\134"; split("", f); ty = ENVIRON["ktype"]; kb = ENVIRON["kblob"] }; "#,
    r##"{ n = trim($0); if (n != "" && substr(n, 1, 1) != "#") { k = tok(n, f); if ((f[1] == ty && f[2] == kb) || (k >= 3 && f[2] == ty && f[3] == kb)) { found = 1; exit } }; split("", f) }; "##,
    r#"END { exit (found ? 0 : 1) }"#
);

/// The add script: the key line travels as Base64, the first file is created with mode 600 (its
/// folder 700 when it is `.ssh`), a symbolic link (the file or a folder above it) and any file
/// this account cannot safely write are refused, and a key that is in any inspected file (as
/// its own type and blob fields) is not appended a second time.
fn add_script(key_line: &str, options: &str, files: &FileSet) -> Option<String> {
    let primary = files.primary()?;
    if !is_safe_relative_path(primary)
        || !files
            .relative_paths
            .iter()
            .all(|p| is_safe_relative_path(p))
    {
        return None;
    }
    let full_line = if options.is_empty() {
        key_line.to_owned()
    } else {
        format!("{options} {key_line}")
    };
    let parts = split_fields(key_line, KEY_LINE_FIELDS);
    let (key_type, key_blob) = if parts.len() >= 2 {
        (parts[0].to_owned(), parts[1].to_owned())
    } else {
        return None;
    };
    let directory = primary
        .rfind('/')
        .filter(|slash| *slash > 0)
        .map(|slash| &primary[..slash]);
    let prepare = match directory {
        None => String::new(),
        Some(".ssh") => "mkdir -p \"$HOME/.ssh\" && chmod 700 \"$HOME/.ssh\" && ".to_owned(),
        Some(dir) => format!("mkdir -p \"$HOME/\"{} && ", shell_quote(dir)),
    };
    let mut others = String::new();
    for other in files.relative_paths.iter().skip(1) {
        others.push_str(&format!(" \"$HOME/\"{}", shell_quote(other)));
    }
    let awk = format!("{AWK_HELPERS}{AWK_ADD_BEGIN}");
    Some(format!(
        "command -v awk >/dev/null 2>&1 || {{ echo {NO_AWK_MARKER}; exit 1; }}; \
         key=$(printf '%s' '{payload}' | base64 -d) && \
         ktype=$(printf '%s' '{ktype}' | base64 -d) && \
         kblob=$(printf '%s' '{kblob}' | base64 -d) && \
         ak=\"$HOME/\"{primary_quoted} && \
         {{ {folders}{safety}true; }} && \
         {prepare}\
         if [ -L \"$ak\" ]; then echo {SYMLINK_REFUSED_MARKER}; exit 1; fi && \
         touch \"$ak\" && chmod 600 \"$ak\" && \
         {{ {{ for f in \"$ak\"{others}; do if [ -f \"$f\" ] && [ ! -L \"$f\" ]; then \
         cat \"$f\"; echo; fi; done; }} | ktype=\"$ktype\" kblob=\"$kblob\" LC_ALL=C awk '{awk}'; \
         rc=$?; \
         if [ \"$rc\" -eq 0 ]; then echo {KEY_EXISTS_MARKER}; \
         elif [ \"$rc\" -eq 1 ]; then \
         (! [ -s \"$ak\" ] || [ -z \"$(tail -c 1 \"$ak\")\" ] || printf '\\n' >> \"$ak\") && \
         printf '%s\\n' \"$key\" >> \"$ak\" && echo {KEY_ADDED_MARKER}; \
         else echo {AWK_FAILED_MARKER}; exit 1; fi; }}",
        payload = base64_of(&full_line),
        ktype = base64_of(&key_type),
        kblob = base64_of(&key_blob),
        folders = folder_symlink_guard(primary),
        safety = file_safety_guard(true),
        primary_quoted = shell_quote(primary),
    ))
}

fn parse_add_response(output: &RemoteOutput) -> Result<MutationKind, KeysError> {
    if output.stdout.contains(SYMLINK_REFUSED_MARKER) {
        return Err(KeysError::SymlinkRefused);
    }
    if output.stdout.contains(UNSAFE_FILE_MARKER) {
        return Err(KeysError::UnsafeFile);
    }
    if output.stdout.contains(NO_AWK_MARKER) {
        return Err(KeysError::NoAwk);
    }
    if output.status == Some(0) && output.stdout.contains(KEY_EXISTS_MARKER) {
        return Ok(MutationKind::AlreadyPresent);
    }
    if output.status == Some(0) && output.stdout.contains(KEY_ADDED_MARKER) {
        return Ok(MutationKind::Added);
    }
    Err(KeysError::RemoteCommandFailed {
        exit_status: output.status,
    })
}

// ---------------------------------------------------------------------------------------
// Removing a key
// ---------------------------------------------------------------------------------------

// The awk program, one segment per concern; octal escapes (011 tab, 013 VT, 014 FF, 015 CR,
// 042 quote, 134 backslash) behave the same in every awk, and whitespace is trimmed with plain
// character comparisons (no regex classes) so mawk, gawk and BusyBox awk agree. Lines whose
// edges hold non-ASCII whitespace never match: the removal fails closed.
const AWK_HELPERS: &str = concat!(
    r#"function isws(c) { return c == " " || c == "\011" || c == "\015" || c == "\013" || c == "\014" }; "#,
    r#"function trim(s,   i, j) { i = 1; j = length(s); while (i <= j && isws(substr(s, i, 1))) i++; while (j >= i && isws(substr(s, j, 1))) j--; return substr(s, i, j - i + 1) }; "#,
    r#"function tok(s, out,   n, i, len, c, cur, has, inq, esc) { n = 0; cur = ""; has = 0; inq = 0; esc = 0; len = length(s); "#,
    r#"for (i = 1; i <= len; i++) { c = substr(s, i, 1); "#,
    r#"if (esc) { esc = 0; cur = cur c; has = 1; continue }; "#,
    r#"if (c == bs && inq) { esc = 1; cur = cur c; has = 1; continue }; "#,
    r#"if (c == q) { inq = !inq; cur = cur c; has = 1; continue }; "#,
    r#"if (!inq && isws(c)) { if (has) { out[++n] = cur; cur = ""; has = 0; if (n >= 3) return n }; continue }; "#,
    r#"cur = cur c; has = 1 }; if (has) out[++n] = cur; return n }; "#
);

const AWK_BEGIN: &str = concat!(
    r#"BEGIN { q = "\042"; bs = "\134"; split("", f); mode = ENVIRON["mode"]; t = trim(ENVIRON["target"]); ty = ENVIRON["ktype"]; kb = ENVIRON["kblob"]; "#,
    r#"if (mode == "exact") { if (t == "") { bad = 1; exit 4 } } "#,
    r#"else if (mode == "identity") { if (ty == "" || kb == "") { bad = 1; exit 4 } } "#,
    r#"else { bad = 1; exit 4 } }; "#
);

const AWK_MAIN: &str = concat!(
    r##"{ n = trim($0); h = 0; "##,
    r##"if (mode == "exact") { h = (n == t) } "##,
    r##"else if (n != "" && substr(n, 1, 1) != "#") { k = tok(n, f); if ((f[1] == ty && f[2] == kb) || (k >= 3 && f[2] == ty && f[3] == kb)) h = 1 }; "##,
    r##"split("", f); if (h) removed++; else { print $0; printed++ } }; "##
);

const AWK_END: &str = r#"END { if (bad) exit 4; print printed + 0 > "/dev/stderr"; if (removed > 0) exit 0; exit 3 }"#;

/// The guard run on the staged file: refuse to leave `authorized_keys` without any usable key
/// line. With `other_files` (the files whose keys also keep the host reachable) the list is only
/// considered empty when none of them holds a non-comment line either.
fn last_key_guard(other_files: &[String]) -> String {
    let staged_has_key = "if ! grep -Eq '^[[:space:]]*[^[:space:]#]' \"$tmp\"; then ";
    if other_files.is_empty() {
        return format!(
            "{staged_has_key}rm -f \"$tmp\"; echo {LAST_KEY_REFUSED_MARKER}; exit 1; fi; "
        );
    }
    let mut list = String::new();
    for other in other_files {
        list.push_str(&format!(" \"$HOME/\"{}", shell_quote(other)));
    }
    format!(
        "{staged_has_key}others=0; for o in{list}; do \
         if [ -f \"$o\" ] && [ ! -L \"$o\" ] && grep -Eq '^[[:space:]]*[^[:space:]#]' \"$o\"; then others=1; break; fi; done; \
         if [ \"$others\" -eq 0 ]; then rm -f \"$tmp\"; echo {LAST_KEY_REFUSED_MARKER}; exit 1; fi; fi; "
    )
}

/// The script that removes one line of `relative_path`, the line given exactly when `exact_line`
/// is set, else every line carrying `key_type` and `key_base64`. The file is replaced only when
/// at least one line was really removed: awk's stdout is the staged file (same folder, mode
/// 600, so the final `mv` is one atomic rename), its exit code says what it found, and the
/// number of lines it printed (on stderr) is checked against the staged file's, so a write that
/// failed silently is caught. A key that is not there is reported, never a success.
fn removal_script(
    key_type: &str,
    key_base64: &str,
    exact_line: Option<&str>,
    relative_path: &str,
    guard: &str,
) -> Result<String, KeysError> {
    if !is_safe_relative_path(relative_path) {
        return Err(KeysError::InvalidTarget);
    }
    let (mode, target, identity_type, identity_blob) = match exact_line {
        Some(line) => {
            let trimmed = line.trim();
            if trimmed.is_empty() || line.contains('\n') {
                return Err(KeysError::InvalidTarget);
            }
            if line.contains('\r') || line.contains('\0') {
                return Err(KeysError::InvalidTargetControlCharacter);
            }
            ("exact", trimmed, "", "")
        }
        None => {
            if !is_supported_key_type(key_type)
                || key_base64.is_empty()
                || BASE64.decode(key_base64.as_bytes()).is_err()
            {
                return Err(KeysError::InvalidPublicKey);
            }
            ("identity", "", key_type, key_base64)
        }
    };
    let awk = format!("{AWK_HELPERS}{AWK_BEGIN}{AWK_MAIN}{AWK_END}");
    Ok(format!(
        "command -v awk >/dev/null 2>&1 || {{ echo {NO_AWK_MARKER}; exit 1; }}; \
         mode={mode}; \
         target=$(printf '%s' '{target}' | base64 -d); \
         ktype=$(printf '%s' '{ktype}' | base64 -d); \
         kblob=$(printf '%s' '{kblob}' | base64 -d); \
         ak=\"$HOME/\"{file}; \
         {folders}\
         if [ -L \"$ak\" ]; then echo {SYMLINK_REFUSED_MARKER}; exit 1; fi; \
         if [ ! -f \"$ak\" ]; then echo {KEY_NOT_FOUND_MARKER}; exit 1; fi; \
         {safety}\
         tmp=$(mktemp \"${{ak%/*}}/.authorized_keys.heimdall.XXXXXX\") || exit 1; \
         chmod 600 \"$tmp\" || {{ rm -f \"$tmp\"; exit 1; }}; \
         cnt=$(mode=\"$mode\" target=\"$target\" ktype=\"$ktype\" kblob=\"$kblob\" LC_ALL=C \
         awk '{awk}' \"$ak\" 2>&1 >\"$tmp\"); rc=$?; \
         if [ \"$rc\" -eq {AWK_EXIT_NOT_FOUND} ]; then rm -f \"$tmp\"; echo {KEY_NOT_FOUND_MARKER}; exit 1; fi; \
         if [ \"$rc\" -ne 0 ]; then rm -f \"$tmp\"; printf '%s\\n' \"$cnt\" >&2; exit 1; fi; \
         lines=$(wc -l < \"$tmp\" | tr -d ' '); \
         if [ \"$cnt\" != \"$lines\" ]; then rm -f \"$tmp\"; printf '%s\\n' \"$cnt\" >&2; exit 1; fi; \
         {guard}\
         mv -f \"$tmp\" \"$ak\" || {{ rm -f \"$tmp\"; exit 1; }}; \
         echo {KEY_REMOVED_MARKER}; chmod 600 \"$ak\" || true",
        target = base64_of(target),
        ktype = base64_of(identity_type),
        kblob = base64_of(identity_blob),
        file = shell_quote(relative_path),
        folders = folder_symlink_guard(relative_path),
        safety = file_safety_guard(false),
    ))
}

fn parse_remove_response(output: &RemoteOutput) -> Result<MutationKind, KeysError> {
    let stdout = &output.stdout;
    if stdout.contains(SYMLINK_REFUSED_MARKER) {
        return Err(KeysError::SymlinkRefused);
    }
    if stdout.contains(UNSAFE_FILE_MARKER) {
        return Err(KeysError::UnsafeFile);
    }
    if stdout.contains(LAST_KEY_REFUSED_MARKER) {
        return Err(KeysError::LastKeyProtected);
    }
    if stdout.contains(NO_AWK_MARKER) {
        return Err(KeysError::NoAwk);
    }
    if stdout.contains(KEY_NOT_FOUND_MARKER) {
        return Err(KeysError::KeyNotFound);
    }
    if output.status == Some(0) && stdout.contains(KEY_REMOVED_MARKER) {
        return Ok(MutationKind::Removed);
    }
    if output.status == Some(0) {
        // The remote shell ran nothing useful (base64 missing, so sh read an empty script).
        return Err(KeysError::NoRemoteResult);
    }
    Err(KeysError::RemoteCommandFailed {
        exit_status: output.status,
    })
}

// ---------------------------------------------------------------------------------------
// The last-key rule
// ---------------------------------------------------------------------------------------

/// Whether a key held in `other_file` keeps the host reachable when the last key of
/// `target_file` is removed: every inspected file when the server really reads them all
/// (effective configuration), the file itself, and, for the default configuration only, the
/// primary file when the target is the secondary one (sshd reads both by default; the reverse
/// does not hold).
#[must_use]
pub fn counts_for_last_key(target_file: &str, other_file: &str, source: FilesSource) -> bool {
    source == FilesSource::Effective
        || other_file == target_file
        || (source == FilesSource::Default
            && target_file == DEFAULT_SECONDARY_PATH
            && other_file == DEFAULT_PRIMARY_PATH)
}

/// The number of key lines that count for the last-key guard of a line in `source_file`.
#[must_use]
pub fn keys_in_scope(
    entries: &[AuthorizedKeyEntry],
    source_file: &str,
    source: FilesSource,
) -> usize {
    entries
        .iter()
        .filter(|entry| counts_for_last_key(source_file, &entry.source_file, source))
        .count()
}

/// Whether removing `target` would leave no key in scope.
#[must_use]
pub fn is_last_key(
    entries: &[AuthorizedKeyEntry],
    target: &AuthorizedKeyEntry,
    source: FilesSource,
) -> bool {
    keys_in_scope(entries, &target.source_file, source) <= 1
}

/// The files inspected next to `current_file` whose keys also count for its last-key guard;
/// `None` when it is not one of the inspected files or none counts.
fn other_files_in_last_key_scope(files: &FileSet, current_file: &str) -> Option<Vec<String>> {
    if !files.relative_paths.iter().any(|path| path == current_file) {
        return None;
    }
    let others: Vec<String> = files
        .relative_paths
        .iter()
        .filter(|path| {
            path.as_str() != current_file && counts_for_last_key(current_file, path, files.source)
        })
        .cloned()
        .collect();
    (!others.is_empty()).then_some(others)
}

// ---------------------------------------------------------------------------------------
// Running it
// ---------------------------------------------------------------------------------------

async fn run(shell: &dyn RemoteShell, script: &str) -> Result<RemoteOutput, KeysError> {
    shell
        .run(script)
        .await
        .map_err(|RunFailure| KeysError::ConnectionFailed)
}

/// The files sshd reads for the connected account; any doubt falls back to the defaults, and a
/// command that cannot even run does too (the listing then fails on its own).
pub async fn resolve_files(shell: &dyn RemoteShell) -> FileSet {
    match shell.run(RESOLVE_SCRIPT).await {
        Ok(output) => parse_resolver_output(&output.stdout),
        Err(RunFailure) => FileSet::default_files(),
    }
}

async fn list_on(shell: &dyn RemoteShell, files: &FileSet) -> Result<KeyList, KeysError> {
    read_files(shell, files).await.map(|(list, _)| list)
}

/// [`list_on`], with the number of lines that could not be read as keys.
async fn read_files(
    shell: &dyn RemoteShell,
    files: &FileSet,
) -> Result<(KeyList, usize), KeysError> {
    if files.relative_paths.is_empty() {
        let list = KeyList {
            entries: Vec::new(),
            inspected_files: Vec::new(),
            files_source: files.source,
            not_inspected: Vec::new(),
        };
        return Ok((list, 0));
    }
    let mut bytes = [0_u8; NONCE_BYTES];
    sealvault::random::fill(&mut bytes).map_err(|_| KeysError::Unavailable)?;
    let nonce = HEXUPPER.encode(&bytes);
    let script = list_script(files, &nonce).ok_or(KeysError::InvalidTarget)?;
    let output = run(shell, &script).await?;
    parse_list_counting(&output, files, &nonce)
}

/// Lists the keys of the files the server reads for the connected account.
///
/// # Errors
///
/// A [`KeysError`] for a symbolic link as the first file, a failing command, or a listing that
/// is not in the form asked for.
pub async fn list_keys(shell: &dyn RemoteShell) -> Result<KeyList, KeysError> {
    let files = resolve_files(shell).await;
    list_on(shell, &files).await
}

/// [`list_keys`], with the number of lines of the files that are neither a comment nor a key
/// that can be read (an unsupported type, or not a key line): a key looked for and not listed
/// may be on one of them.
///
/// # Errors
///
/// As [`list_keys`].
pub async fn list_keys_counting(shell: &dyn RemoteShell) -> Result<(KeyList, usize), KeysError> {
    let files = resolve_files(shell).await;
    read_files(shell, &files).await
}

/// Adds `public_key_line` (with `options`, empty for none) to the first file the server reads,
/// then reads the list again. A key already there is never appended a second time, and one
/// there with other options is reported, not changed.
pub async fn add_key(shell: &dyn RemoteShell, public_key_line: &str, options: &str) -> Mutation {
    let mut about = About::default();
    let outcome = add_key_inner(shell, public_key_line, options, &mut about).await;
    fail_with(outcome, about)
}

/// What an operation learnt on the way, so its end can say which file and where the list of
/// files came from, also when it failed after resolving them.
#[derive(Default)]
struct About {
    file: Option<String>,
    files_source: Option<FilesSource>,
}

async fn add_key_inner(
    shell: &dyn RemoteShell,
    public_key_line: &str,
    options: &str,
    about: &mut About,
) -> Result<(MutationKind, Option<KeyList>), KeysError> {
    let key = validate_public_key_line(public_key_line).ok_or(KeysError::InvalidPublicKey)?;
    let options = validate_options(options).ok_or(KeysError::InvalidOptions)?;
    let files = resolve_files(shell).await;
    about.files_source = Some(files.source);
    let Some(primary) = files.primary() else {
        return Err(KeysError::FilesDisabled);
    };
    about.file = Some(files.display_of(primary));
    // Look first, on this same connection: a key that is already there is never appended again.
    let before = list_on(shell, &files).await?;
    match classify_add(&before.entries, &key, &options) {
        AddClassification::AlreadyPresent | AddClassification::PresentWithOtherOptions => {
            let parts = split_fields(&key, KEY_LINE_FIELDS);
            if let Some(carrier) = before
                .entries
                .iter()
                .find(|entry| entry.key_type == parts[0] && entry.key_base64 == parts[1])
            {
                about.file = Some(carrier.source_file_display.clone());
            }
            let kind = if classify_add(&before.entries, &key, &options)
                == AddClassification::AlreadyPresent
            {
                MutationKind::AlreadyPresent
            } else {
                MutationKind::PresentWithOtherOptions
            };
            return Ok((kind, Some(before)));
        }
        AddClassification::Absent => {}
    }
    let script = add_script(&key, &options, &files).ok_or(KeysError::InvalidTarget)?;
    let kind = parse_add_response(&run(shell, &script).await?)?;
    Ok((kind, list_on(shell, &files).await.ok()))
}

/// Removes the line of `target` (the exact line, from the file it was read from), then reads the
/// list again, also when the key was not found: the caller's view was stale. Unless
/// `allow_remove_last_key`, a removal that would leave no key in scope is refused on the
/// server, on the staged file; the caller asks the user first and passes `true` only after a yes.
pub async fn remove_key(
    shell: &dyn RemoteShell,
    target: &AuthorizedKeyEntry,
    allow_remove_last_key: bool,
) -> Mutation {
    let mut about = About {
        file: Some(target.source_file_display.clone()),
        files_source: None,
    };
    // Checked before anything runs.
    if let Err(error) = removal_script(
        &target.key_type,
        &target.key_base64,
        Some(&target.raw_line),
        &target.source_file,
        "",
    ) {
        return fail_with(Err(error), about);
    }
    let files = resolve_files(shell).await;
    about.files_source = Some(files.source);
    let guard = if allow_remove_last_key {
        String::new()
    } else {
        last_key_guard(
            &other_files_in_last_key_scope(&files, &target.source_file).unwrap_or_default(),
        )
    };
    let script = match removal_script(
        &target.key_type,
        &target.key_base64,
        Some(&target.raw_line),
        &target.source_file,
        &guard,
    ) {
        Ok(script) => script,
        Err(error) => return fail_with(Err(error), about),
    };
    let result = match run(shell, &script).await {
        Ok(output) => parse_remove_response(&output),
        Err(error) => Err(error),
    };
    let fresh = matches!(result, Ok(_) | Err(KeysError::KeyNotFound));
    let list = if fresh {
        list_on(shell, &files).await.ok()
    } else {
        None
    };
    Mutation {
        result,
        list,
        file: about.file,
        files_source: about.files_source,
    }
}

fn fail_with(result: Result<(MutationKind, Option<KeyList>), KeysError>, about: About) -> Mutation {
    match result {
        Ok((kind, list)) => Mutation {
            result: Ok(kind),
            list,
            file: about.file,
            files_source: about.files_source,
        },
        Err(error) => Mutation {
            result: Err(error),
            list: None,
            file: about.file,
            files_source: about.files_source,
        },
    }
}

#[cfg(test)]
mod tests;
