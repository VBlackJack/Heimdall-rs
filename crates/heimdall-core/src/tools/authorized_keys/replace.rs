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

//! An old key removed from the files of one server once another is proven to sign in: the
//! scripts of that removal, of its check and of its undoing.
//!
//! The files are surveyed once ([`survey`]), before the user is asked: what they held then is
//! what may be changed. [`remove`] checks every file before the first one is replaced, and
//! keeps each original beside its file under a name chosen here, so that it can be named even
//! when the server stops answering. [`is_the_same_server`] looks for those originals from
//! another sign-in, [`put_back`] moves them back and [`discard_originals`] deletes them.

use data_encoding::HEXLOWER;

use super::{
    AWK_ADD_BEGIN, AWK_BEGIN, AWK_END, AWK_HELPERS, AWK_MAIN, AuthorizedKeyEntry, FileSet,
    FilesSource, KeysError, NONCE_BYTES, RemoteShell, base64_of, file_safety_guard,
    folder_symlink_guard, format_display_path, is_safe_relative_path, read_files, resolve_files,
    shell_quote,
};
use super::{SYMLINK_REFUSED_MARKER, UNSAFE_FILE_MARKER};

/// What the name of a kept original adds to its file's.
const ORIGINAL_INFIX: &str = ".heimdall-original-";

/// The option that makes a line name an authority rather than a key that signs in.
const CERT_AUTHORITY: &str = "cert-authority";

const SUM_MARKER: &str = "HEIMDALL_KR_SUM";
const END_MARKER: &str = "HEIMDALL_KR_END";
const NO_TOOL_MARKER: &str = "HEIMDALL_KR_NO_TOOL";
const CHANGED_MARKER: &str = "HEIMDALL_KR_CHANGED";
const FAILED_MARKER: &str = "HEIMDALL_KR_FAILED";
const NO_STAYING_MARKER: &str = "HEIMDALL_KR_NO_STAYING";
const HALF_MARKER: &str = "HEIMDALL_KR_HALF";
const NEW_MARKER: &str = "HEIMDALL_KR_NEW";
const DONE_MARKER: &str = "HEIMDALL_KR_DONE";
const SAME_MARKER: &str = "HEIMDALL_KR_SAME";
const LEFT_MARKER: &str = "HEIMDALL_KR_LEFT";

/// A key as an `authorized_keys` line names it.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// Its type, `ssh-ed25519`.
    pub key_type: String,
    /// Its blob, as Base64.
    pub key_base64: String,
}

// A key is not written to a log.
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key")
    }
}

impl Key {
    fn is_on(&self, entry: &AuthorizedKeyEntry) -> bool {
        entry.key_type == self.key_type && entry.key_base64 == self.key_base64
    }
}

/// Why nothing is removed. Whatever it is, the files are as they were.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The files the server reads are not known, or one of them was not read.
    FilesNotRead,
    /// The key that stays is in none of the files.
    StayingAbsent,
    /// A line of the key that stays has options, which may limit what it can do.
    StayingHasOptions,
    /// The key to remove is in none of the files.
    TargetAbsent,
    /// The key to remove is the key that stays.
    SameKey,
    /// A line of the key to remove names a certification authority.
    CertAuthority,
    /// A file changed since it was read.
    Changed,
    /// A file, or a folder above it, is a symbolic link.
    Symlink,
    /// A file cannot be safely replaced by this account.
    Unsafe,
    /// The server has no `awk` or no `cksum`.
    NoTool,
    /// The server could not do it.
    Failed,
    /// The files could not be read.
    Unreadable,
    /// The session and the new sign-in do not see the same files.
    OtherServer,
}

/// One file the server reads, as it was surveyed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Surveyed {
    path: String,
    /// What `cksum` said of it; `None` when it did not exist.
    sum: Option<String>,
    holds_target: bool,
}

/// What may be changed: the files as they were read, and the two keys.
#[derive(Clone, PartialEq, Eq)]
pub struct Survey {
    files: Vec<Surveyed>,
    set: FileSet,
    target: Key,
    staying: Key,
    nonce: String,
}

// Neither the keys nor the files are written to a log.
impl std::fmt::Debug for Survey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Survey")
    }
}

impl Survey {
    /// The files the key is removed from, as they may be shown.
    #[must_use]
    pub fn changed_files(&self) -> Vec<String> {
        self.targets().map(|file| self.shown(&file.path)).collect()
    }

    /// Whether the server's setting could not be read and the usual files are assumed.
    #[must_use]
    pub fn assumed(&self) -> bool {
        self.set.source == FilesSource::Default
    }

    /// The names under which the originals of [`Survey::changed_files`] are kept.
    #[must_use]
    pub fn originals(&self) -> Vec<String> {
        self.targets()
            .map(|file| self.original(&self.shown(&file.path)))
            .collect()
    }

    /// `path` as it may be shown: a user name the server's setting stands for stays out.
    fn shown(&self, path: &str) -> String {
        format_display_path(&self.set.display_of(path))
    }

    fn targets(&self) -> impl Iterator<Item = &Surveyed> {
        self.files.iter().filter(|file| file.holds_target)
    }

    fn original(&self, path: &str) -> String {
        format!("{path}{ORIGINAL_INFIX}{}", self.nonce)
    }
}

/// What [`remove`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Removal {
    /// The key left every file that held it; what each holds now.
    Removed(Removed),
    /// Nothing was changed.
    Refused(Refusal),
    /// The server did not say: the files may or may not be changed, the originals may or may
    /// not be there.
    Unknown,
}

/// The files as [`remove`] left them.
#[derive(Clone, PartialEq, Eq)]
pub struct Removed {
    /// The new sum of each changed file, in the order of the survey's targets.
    sums: Vec<String>,
}

impl std::fmt::Debug for Removed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Removed")
    }
}

/// What [`put_back`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutBack {
    /// Every file is as it was.
    Done,
    /// These originals stay beside their files, not moved back.
    Left(Vec<String>),
    /// The server did not say.
    Unknown,
}

/// Whether `entry` lines allow `target` to be removed while `staying` remains.
fn check(entries: &[AuthorizedKeyEntry], target: &Key, staying: &Key) -> Result<(), Refusal> {
    if target == staying {
        return Err(Refusal::SameKey);
    }
    if !entries.iter().any(|entry| staying.is_on(entry)) {
        return Err(Refusal::StayingAbsent);
    }
    if entries
        .iter()
        .any(|entry| staying.is_on(entry) && !entry.options.is_empty())
    {
        return Err(Refusal::StayingHasOptions);
    }
    if !entries.iter().any(|entry| target.is_on(entry)) {
        return Err(Refusal::TargetAbsent);
    }
    if entries.iter().any(|entry| {
        target.is_on(entry) && entry.options.to_ascii_lowercase().contains(CERT_AUTHORITY)
    }) {
        return Err(Refusal::CertAuthority);
    }
    Ok(())
}

/// The shell text that names `path` under the home.
fn at_home(path: &str) -> String {
    format!("\"$HOME/\"{}", shell_quote(path))
}

/// A function printing what `cksum` says of a file, `-` for one that does not exist.
const SUM_FUNCTION: &str =
    "sum() { if [ -f \"$1\" ]; then cksum < \"$1\" | tr ' ' ':'; else echo -; fi; }; ";

/// What `sum` prints for `file`.
fn expected(sum: Option<&String>) -> &str {
    sum.map_or("-", String::as_str)
}

fn sums_script(set: &FileSet) -> Option<String> {
    let mut script = format!(
        "command -v cksum >/dev/null 2>&1 || {{ echo {NO_TOOL_MARKER}; exit 1; }}; {SUM_FUNCTION}"
    );
    for path in &set.relative_paths {
        if !is_safe_relative_path(path) {
            return None;
        }
        script.push_str(&format!(
            "printf '{SUM_MARKER} %s\\n' \"$(sum {})\"; ",
            at_home(path)
        ));
    }
    script.push_str(&format!("echo {END_MARKER}"));
    Some(script)
}

/// The sum of each file of `set`, `None` for one that does not exist.
async fn sums(shell: &dyn RemoteShell, set: &FileSet) -> Result<Vec<Option<String>>, Refusal> {
    let script = sums_script(set).ok_or(Refusal::Unreadable)?;
    let output = shell.run(&script).await.map_err(|_| Refusal::Unreadable)?;
    let lines: Vec<&str> = output.stdout.lines().map(str::trim_end).collect();
    if lines.contains(&NO_TOOL_MARKER) {
        return Err(Refusal::NoTool);
    }
    let sums: Vec<Option<String>> = lines
        .iter()
        .filter_map(|line| line.strip_prefix(SUM_MARKER))
        .map(str::trim)
        .filter(|sum| !sum.is_empty())
        .map(|sum| (sum != "-").then(|| sum.to_owned()))
        .collect();
    if !lines.contains(&END_MARKER) || sums.len() != set.relative_paths.len() {
        return Err(Refusal::Unreadable);
    }
    Ok(sums)
}

/// Reads the files the server reads for the account and says whether `target` can be removed
/// while `staying` remains. Nothing is changed.
///
/// # Errors
///
/// The [`Refusal`] that keeps every file as it is.
pub async fn survey(shell: &dyn RemoteShell, target: Key, staying: Key) -> Result<Survey, Refusal> {
    let set = resolve_files(shell).await;
    if matches!(
        set.source,
        FilesSource::Disabled | FilesSource::EffectiveUnsupported
    ) || set.relative_paths.is_empty()
    {
        return Err(Refusal::FilesNotRead);
    }
    let before = sums(shell, &set).await?;
    let (list, _) = read_files(shell, &set).await.map_err(|error| match error {
        KeysError::SymlinkRefused => Refusal::Symlink,
        _ => Refusal::Unreadable,
    })?;
    if !list.not_inspected.is_empty() {
        return Err(Refusal::FilesNotRead);
    }
    // The sums say what was listed only when nothing moved while it was read.
    if sums(shell, &set).await? != before {
        return Err(Refusal::Changed);
    }
    check(&list.entries, &target, &staying)?;
    let files = set
        .relative_paths
        .iter()
        .zip(before)
        .map(|(path, sum)| Surveyed {
            path: path.clone(),
            sum,
            holds_target: list
                .entries
                .iter()
                .any(|entry| target.is_on(entry) && entry.source_file == *path),
        })
        .collect();
    let mut bytes = [0_u8; NONCE_BYTES];
    sealvault::random::fill(&mut bytes).map_err(|_| Refusal::Failed)?;
    Ok(Survey {
        files,
        set,
        target,
        staying,
        nonce: HEXLOWER.encode(&bytes),
    })
}

/// The one script of the removal. Each original is kept as a second name of the file
/// itself, so that putting it back gives its owner, rights and label too. Every file is checked and every new content written and
/// checked before the first file is replaced; a file that cannot be replaced after another
/// was puts that one back.
fn removal_script(survey: &Survey) -> String {
    let unchanged: Vec<String> = survey
        .files
        .iter()
        .map(|file| {
            format!(
                "[ \"$(sum {})\" = {} ]",
                at_home(&file.path),
                shell_quote(expected(file.sum.as_ref()))
            )
        })
        .collect();
    let mut script = format!(
        "command -v awk >/dev/null 2>&1 && command -v cksum >/dev/null 2>&1 \
         || {{ echo {NO_TOOL_MARKER}; exit 1; }}; {SUM_FUNCTION}\
         unchanged() {{ {}; }}; unchanged || {{ echo {CHANGED_MARKER}; exit 1; }}; ",
        unchanged.join(" && ")
    );
    for file in survey.targets() {
        script.push_str(&format!(
            "ak={}; {}if [ -L \"$ak\" ]; then echo {SYMLINK_REFUSED_MARKER}; exit 1; fi; {}",
            at_home(&file.path),
            folder_symlink_guard(&file.path),
            file_safety_guard(false)
        ));
    }
    let count = survey.targets().count();
    let staged: String = (0..count).map(|i| format!(" \"$t{i}\"")).collect();
    let kept: String = (0..count).map(|i| format!(" \"$k{i}\"")).collect();
    script.push_str(&format!(
        "clear() {{ rm -f{staged}{kept}; }}; fail() {{ clear; echo {FAILED_MARKER}; exit 1; }}; "
    ));
    let awk = format!("{AWK_HELPERS}{AWK_BEGIN}{AWK_MAIN}{AWK_END}");
    for (i, file) in survey.targets().enumerate() {
        script.push_str(&format!(
            "a{i}={ak}; k{i}={keep}; [ ! -e \"$k{i}\" ] || {{ k{i}=; fail; }}; \
             ln \"$a{i}\" \"$k{i}\" || fail; \
             t{i}=$(mktemp \"${{a{i}%/*}}/.authorized_keys.heimdall.XXXXXX\") || fail; \
             chmod 600 \"$t{i}\" || fail; \
             cnt=$(mode=identity target= ktype=$(printf '%s' '{ktype}' | base64 -d) \
             kblob=$(printf '%s' '{kblob}' | base64 -d) LC_ALL=C \
             awk '{awk}' \"$a{i}\" 2>&1 >\"$t{i}\") || fail; \
             [ \"$cnt\" = \"$(wc -l < \"$t{i}\" | tr -d ' ')\" ] || fail; ",
            ak = at_home(&file.path),
            keep = at_home(&survey.original(&file.path)),
            ktype = base64_of(&survey.target.key_type),
            kblob = base64_of(&survey.target.key_base64),
        ));
    }
    // What the server will read once the files are replaced still holds the staying key.
    let mut read_after = String::new();
    let mut index = 0;
    for file in &survey.files {
        if file.holds_target {
            read_after.push_str(&format!("cat \"$t{index}\"; echo; "));
            index += 1;
        } else if file.sum.is_some() {
            read_after.push_str(&format!("cat {}; echo; ", at_home(&file.path)));
        }
    }
    let found = format!("{AWK_HELPERS}{AWK_ADD_BEGIN}");
    script.push_str(&format!(
        "{{ {read_after}}} | ktype=$(printf '%s' '{ktype}' | base64 -d) \
         kblob=$(printf '%s' '{kblob}' | base64 -d) LC_ALL=C awk '{found}' \
         || {{ clear; echo {NO_STAYING_MARKER}; exit 1; }}; \
         unchanged || {{ clear; echo {CHANGED_MARKER}; exit 1; }}; ",
        ktype = base64_of(&survey.staying.key_type),
        kblob = base64_of(&survey.staying.key_base64),
    ));
    for i in 0..count {
        // Those already replaced go back; one that cannot keeps its original.
        let mut undo = String::new();
        for done in 0..i {
            undo.push_str(&format!(
                "mv -f \"$k{done}\" \"$a{done}\" || {{ rm -f{staged}; echo {HALF_MARKER}; exit 1; }}; "
            ));
        }
        script.push_str(&format!("mv -f \"$t{i}\" \"$a{i}\" || {{ {undo}fail; }}; "));
    }
    for i in 0..count {
        script.push_str(&format!(
            "printf '{NEW_MARKER} %s\\n' \"$(sum \"$a{i}\")\"; "
        ));
    }
    script.push_str(&format!("echo {DONE_MARKER}"));
    script
}

/// Removes the key from every file that held it when surveyed, the originals kept.
pub async fn remove(shell: &dyn RemoteShell, survey: &Survey) -> Removal {
    let Ok(output) = shell.run(&removal_script(survey)).await else {
        return Removal::Unknown;
    };
    let lines: Vec<&str> = output.stdout.lines().map(str::trim_end).collect();
    let said = |marker: &str| lines.contains(&marker);
    if said(HALF_MARKER) {
        return Removal::Unknown;
    }
    for (marker, refusal) in [
        (NO_TOOL_MARKER, Refusal::NoTool),
        (CHANGED_MARKER, Refusal::Changed),
        (SYMLINK_REFUSED_MARKER, Refusal::Symlink),
        (UNSAFE_FILE_MARKER, Refusal::Unsafe),
        (NO_STAYING_MARKER, Refusal::StayingAbsent),
        (FAILED_MARKER, Refusal::Failed),
    ] {
        if said(marker) {
            return Removal::Refused(refusal);
        }
    }
    let sums: Vec<String> = lines
        .iter()
        .filter_map(|line| line.strip_prefix(NEW_MARKER))
        .map(|sum| sum.trim().to_owned())
        .collect();
    if said(DONE_MARKER) && sums.len() == survey.targets().count() {
        Removal::Removed(Removed { sums })
    } else {
        Removal::Unknown
    }
}

/// Whether `shell` reads the files as `survey` found them: a shell on another machine
/// behind the same name does not, unless it holds the same files.
pub async fn is_seen_by(shell: &dyn RemoteShell, survey: &Survey) -> bool {
    sums(shell, &survey.set)
        .await
        .is_ok_and(|now| now.iter().eq(survey.files.iter().map(|file| &file.sum)))
}

/// Whether `shell` sees the files [`remove`] left and the originals it kept: a shell on
/// another machine does not. `None` when it did not say.
pub async fn is_the_same_server(
    shell: &dyn RemoteShell,
    survey: &Survey,
    removed: &Removed,
) -> Option<bool> {
    if resolve_files(shell).await.relative_paths != survey.set.relative_paths {
        return Some(false);
    }
    let mut new = removed.sums.iter();
    let mut checks = Vec::new();
    for file in &survey.files {
        let now = if file.holds_target {
            checks.push(format!("[ -f {} ]", at_home(&survey.original(&file.path))));
            new.next()?
        } else {
            expected(file.sum.as_ref())
        };
        checks.push(format!(
            "[ \"$(sum {})\" = {} ]",
            at_home(&file.path),
            shell_quote(now)
        ));
    }
    let script = format!(
        "{SUM_FUNCTION}if {}; then echo {SAME_MARKER}; fi; echo {END_MARKER}",
        checks.join(" && ")
    );
    let output = shell.run(&script).await.ok()?;
    let lines: Vec<&str> = output.stdout.lines().map(str::trim_end).collect();
    lines
        .contains(&END_MARKER)
        .then(|| lines.contains(&SAME_MARKER))
}

/// Moves each original back over its file, unless the file changed since the removal. It
/// may be run again after a run nobody answered: a file already back is left as it is.
pub async fn put_back(shell: &dyn RemoteShell, survey: &Survey, removed: &Removed) -> PutBack {
    let mut script = SUM_FUNCTION.to_owned();
    for (i, (file, new)) in survey.targets().zip(&removed.sums).enumerate() {
        script.push_str(&format!(
            "a={ak}; k={keep}; if [ -f \"$k\" ] && [ \"$(sum \"$a\")\" = {new} ]; \
             then mv -f \"$k\" \"$a\" || echo {LEFT_MARKER} {i}; \
             elif [ -e \"$k\" ] || [ \"$(sum \"$a\")\" != {old} ]; then echo {LEFT_MARKER} {i}; fi; ",
            ak = at_home(&file.path),
            keep = at_home(&survey.original(&file.path)),
            new = shell_quote(new),
            old = shell_quote(expected(file.sum.as_ref())),
        ));
    }
    script.push_str(&format!("echo {DONE_MARKER}"));
    let Ok(output) = shell.run(&script).await else {
        return PutBack::Unknown;
    };
    let lines: Vec<&str> = output.stdout.lines().map(str::trim_end).collect();
    if !lines.contains(&DONE_MARKER) {
        return PutBack::Unknown;
    }
    let originals = survey.originals();
    let left: Vec<String> = lines
        .iter()
        .filter_map(|line| line.strip_prefix(LEFT_MARKER))
        .filter_map(|index| originals.get(index.trim().parse::<usize>().ok()?))
        .cloned()
        .collect();
    if left.is_empty() {
        PutBack::Done
    } else {
        PutBack::Left(left)
    }
}

/// Deletes the originals [`remove`] kept; `false` when one may still be there.
pub async fn discard_originals(shell: &dyn RemoteShell, survey: &Survey) -> bool {
    let names: String = survey
        .targets()
        .map(|file| format!(" {}", at_home(&survey.original(&file.path))))
        .collect();
    let script = format!("rm -f{names} && echo {DONE_MARKER}");
    shell.run(&script).await.is_ok_and(|output| {
        output
            .stdout
            .lines()
            .any(|line| line.trim_end() == DONE_MARKER)
    })
}
