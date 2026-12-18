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

//! The one scrubber every log line passes through before it is written.
//!
//! Two steps, both linear in the length of the line:
//!
//! 1. Secrets, by the masked-copy engine ([`crate::redaction`]): passwords and tokens in
//!    `key=value` form, URL user information (`user:pass@`), `Authorization` and `Cookie`
//!    headers, private key blocks, JWTs and cloud tokens become `[masked:<rule-id>]`. The C#
//!    logger does not scrub secrets centrally (its call sites format none); this is the Rust
//!    safety net below them. Fail closed: when the engine cannot finish, the whole line is
//!    replaced by [`SCRUB_FAILED_MARKER`], never written partly masked.
//! 2. Personal paths, a port of the C# `LogPathMasker` (applied by `FileLogger.Log`): the
//!    current profile folder becomes `%USERPROFILE%`, the current account name inside a local
//!    path `%USERNAME%`, another account's folder `<user>` or `~`.
//!
//! Best effort, as the engine says: a secret of a shape no rule knows stays. The call sites
//! that log it must not (a later lot).

use std::cell::Cell;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use crate::redaction::{self, RedactionOptions};

/// Written in place of a whole line the secret scrubber could not finish.
pub const SCRUB_FAILED_MARKER: &str = "[log line withheld: scrubber timed out]";

/// Written in place of a crash report the scrubber could not finish (the report is then kept
/// to its location and backtrace, paths masked, without the panic message).
pub const CRASH_SCRUB_FAILED_MARKER: &str = "[crash message withheld: scrubber failed]";

/// Appended to a line cut at [`MAX_LOG_LINE_BYTES`].
pub const TRUNCATED_SUFFIX: &str = " [truncated]";

/// Longest log line scrubbed, in bytes: a longer one is cut (at a character boundary) before
/// the rules run, so a huge message cannot hold the logger for long.
pub const MAX_LOG_LINE_BYTES: usize = 64 * 1024;

/// Time a rule may take on one log line. Fail closed past it.
pub const LOG_RULE_BUDGET: Duration = Duration::from_millis(100);

/// What the scrubber is allowed to spend on a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubLimits {
    /// Bytes kept before the rules run; the rest is replaced by [`TRUNCATED_SUFFIX`].
    pub max_bytes: usize,
    /// Time each rule may take.
    pub rule_budget: Duration,
}

/// The limits of a log line.
pub const LOG_LIMITS: ScrubLimits = ScrubLimits {
    max_bytes: MAX_LOG_LINE_BYTES,
    rule_budget: LOG_RULE_BUDGET,
};

/// The limits of a crash report, which is written once and holds a backtrace: those of the
/// masked-copy engine.
pub const CRASH_LIMITS: ScrubLimits = ScrubLimits {
    max_bytes: redaction::MAX_INPUT_BYTES,
    rule_budget: redaction::RULE_TIME_BUDGET,
};

/// The engine caps its output as its input; a mask token can be longer than the secret it
/// replaces, so it is given this many times the text's cap to leave the output whole.
const ENGINE_CAP_FACTOR: usize = 8;

/// Stands for `::` while the secret rules run: `token::refresh` in a backtrace frame or a Rust
/// path reads as `token:` and a value to the key-value rules. A private-use character, used only
/// when the text holds none.
const PATH_SEPARATOR_STAND_IN: char = '\u{E000}';

/// The Rust and C++ path separator the stand-in replaces.
const PATH_SEPARATOR: &str = "::";

/// Characters that can start a path the masker rewrites; a text without one is returned as is.
const PATH_CHARS: [char; 3] = ['\\', '/', '~'];

/// Written in place of the current profile folder on Windows.
pub const PROFILE_TOKEN: &str = "%USERPROFILE%";

/// Written in place of the current account name inside a local path.
pub const USER_NAME_TOKEN: &str = "%USERNAME%";

/// Written in place of another account's folder name on Windows.
pub const OTHER_USER_TOKEN: &str = "<user>";

/// Written in place of a POSIX or macOS home folder.
pub const HOME_TOKEN: &str = "~";

/// Shortest profile folder that is masked: a shorter one would hit unrelated text.
const MIN_PROFILE_LENGTH: usize = 4;

/// Shortest account name that is masked, for the same reason.
const MIN_USER_NAME_LENGTH: usize = 2;

/// How far back a root is looked for from an account name hit, in characters.
const MAX_ROOT_DISTANCE: usize = 1024;

/// Words an account name may span after the first one ("John Smith").
const MAX_EXTRA_ACCOUNT_WORDS: usize = 2;

/// Characters other than letters and digits that continue a name.
const NAME_SYMBOLS: &str = "._~-";

/// Characters an account segment never holds.
const INVALID_SEGMENT_CHARS: &str = "\\/\"'<>|:*?,;";

/// Characters that may precede a POSIX path or `~user`, besides white space.
const POSIX_LEFT_CHARS: &str = "\"'([=:,;<";

/// Characters a POSIX segment never holds, besides `/` and white space.
const POSIX_SEGMENT_STOPS: &str = "\"'<>)],;:";

/// Account folders every machine has, left as they are.
const SHARED_ACCOUNTS: [&str; 4] = ["Public", "Default", "Default User", "All Users"];

/// Marker of a network-mounted POSIX home: `/net/<host>/home/<name>`.
const NET_MARKER: &str = "/net/";

/// Folders a POSIX home can sit under.
const POSIX_HOME_PARENTS: [&str; 6] = ["var", "usr", "export", "data", "nfs", "mnt"];

/// Masks the personal paths of a line. `Vec<char>` indexes keep the C# index arithmetic.
#[derive(Debug, Clone, Default)]
pub struct PathMasker {
    profile_needles: Vec<Vec<char>>,
    user_name: Vec<char>,
    /// What the user's own profile becomes: `%USERPROFILE%` on Windows, `~` elsewhere.
    profile_token: &'static str,
}

/// The token the user's own profile folder becomes on this platform.
const fn default_profile_token() -> &'static str {
    if cfg!(windows) {
        PROFILE_TOKEN
    } else {
        HOME_TOKEN
    }
}

impl PathMasker {
    /// A masker for `profile` (the user's profile or home folder) and `user_name`. Pass the
    /// 8.3 alias of the profile in `short_profile` when there is one.
    #[must_use]
    pub fn new(
        profile: Option<&str>,
        short_profile: Option<&str>,
        user_name: Option<&str>,
    ) -> Self {
        Self::with_profile_token(profile, short_profile, user_name, default_profile_token())
    }

    /// [`PathMasker::new`], naming the token the user's own profile becomes.
    #[must_use]
    pub fn with_profile_token(
        profile: Option<&str>,
        short_profile: Option<&str>,
        user_name: Option<&str>,
        profile_token: &'static str,
    ) -> Self {
        let mut profile_needles: Vec<Vec<char>> = Vec::new();
        for candidate in [profile, short_profile].into_iter().flatten() {
            let trimmed = candidate.trim_end_matches(['\\', '/']);
            if trimmed.chars().count() < MIN_PROFILE_LENGTH {
                continue;
            }
            for form in [trimmed.to_owned(), trimmed.replace('\\', "/")] {
                let chars: Vec<char> = form.chars().collect();
                if !profile_needles
                    .iter()
                    .any(|known| equal_ignore_case(known, &chars))
                {
                    profile_needles.push(chars);
                }
            }
        }
        let user_name: Vec<char> = user_name.unwrap_or_default().chars().collect();
        Self {
            profile_needles,
            user_name: if user_name.len() >= MIN_USER_NAME_LENGTH {
                user_name
            } else {
                Vec::new()
            },
            profile_token,
        }
    }

    /// A masker for the current user, from the environment.
    #[must_use]
    pub fn from_environment() -> Self {
        let profile = resolve_profile(
            |name| std::env::var(name).ok(),
            crate::paths::home_dir(),
            cfg!(windows),
        );
        let user = env_text(&["USERNAME", "USER"]);
        let short = profile
            .as_deref()
            .zip(crate::paths::temp_dir())
            .and_then(|(profile, temp)| short_form_of(profile, &temp.to_string_lossy()));
        Self::new(profile.as_deref(), short.as_deref(), user.as_deref())
    }

    /// `text` with the personal paths masked.
    #[must_use]
    pub fn mask(&self, text: &str) -> String {
        if !text.contains(PATH_CHARS) {
            return text.to_owned();
        }
        let mut chars: Vec<char> = text.chars().collect();
        for needle in &self.profile_needles {
            let len = needle.len();
            chars = replace_bounded(&chars, needle, self.profile_token, |value, index| {
                !continues_as_longer_account_name(value, index + len)
            });
        }
        if !self.user_name.is_empty() {
            for separator in ['\\', '/'] {
                let mut needle = vec![separator];
                needle.extend_from_slice(&self.user_name);
                let replacement = format!("{separator}{USER_NAME_TOKEN}");
                chars = replace_bounded(&chars, &needle, &replacement, is_inside_local_path);
            }
        }
        if contains_ignore_case(&chars, &['u', 's', 'e', 'r', 's']) {
            chars = replace_other_accounts(&chars);
        }
        if contains(&chars, &['/', 'h', 'o', 'm', 'e']) {
            chars = replace_matches(&chars, posix_home_end);
        }
        if contains(&chars, &['/', 'U', 's', 'e', 'r', 's', '/']) {
            chars = replace_matches(&chars, mac_home_end);
        }
        if chars.contains(&'~') {
            chars = replace_matches(&chars, tilde_user_end);
        }
        chars.into_iter().collect()
    }
}

/// The user's profile folder: `USERPROFILE` on Windows, `HOME` elsewhere, the platform's home
/// folder when that variable is unset or empty.
fn resolve_profile(
    var: impl Fn(&str) -> Option<String>,
    home_dir: Option<PathBuf>,
    windows: bool,
) -> Option<String> {
    let name = if windows { "USERPROFILE" } else { "HOME" };
    var(name)
        .filter(|value| !value.is_empty())
        .or_else(|| home_dir.map(|home| home.to_string_lossy().into_owned()))
}

fn env_text(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
}

/// The 8.3 alias of `profile` when the temporary folder shows one (`C:\Users\ZQXOTH~1`), as the
/// C# `LogPathMasker.ShortFormOf`.
fn short_form_of(profile: &str, temp: &str) -> Option<String> {
    let marker = "\\users\\";
    let users_at = temp.to_ascii_lowercase().find(marker)?;
    let seg_start = users_at + marker.len();
    let seg_end = seg_start + temp[seg_start..].find('\\')?;
    let alias = &temp[..seg_end];
    (alias.contains('~') && !alias.eq_ignore_ascii_case(profile.trim_end_matches(['\\', '/'])))
        .then(|| alias.to_owned())
}

fn same_char(a: char, b: char) -> bool {
    if a.is_ascii() && b.is_ascii() {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b || a.to_lowercase().eq(b.to_lowercase())
    }
}

fn equal_ignore_case(a: &[char], b: &[char]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same_char(*x, *y))
}

fn starts_with_at(text: &[char], at: usize, needle: &[char], ignore_case: bool) -> bool {
    text.get(at..at + needle.len()).is_some_and(|window| {
        window.iter().zip(needle).all(|(x, y)| {
            if ignore_case {
                same_char(*x, *y)
            } else {
                x == y
            }
        })
    })
}

fn starts_with_str(text: &[char], at: usize, needle: &str, ignore_case: bool) -> bool {
    let needle: Vec<char> = needle.chars().collect();
    starts_with_at(text, at, &needle, ignore_case)
}

fn contains(text: &[char], needle: &[char]) -> bool {
    (0..text.len()).any(|at| starts_with_at(text, at, needle, false))
}

fn contains_ignore_case(text: &[char], needle: &[char]) -> bool {
    (0..text.len()).any(|at| starts_with_at(text, at, needle, true))
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || NAME_SYMBOLS.contains(c)
}

fn is_account_segment_char(c: char) -> bool {
    !c.is_whitespace() && !INVALID_SEGMENT_CHARS.contains(c)
}

fn is_separator(c: char) -> bool {
    c == '\\' || c == '/'
}

/// `needle` replaced in `text` where nothing name-like follows it and `accept` agrees. After
/// a hit, accepted or not, the search resumes behind it, as the C# `ReplaceBounded`.
fn replace_bounded(
    text: &[char],
    needle: &[char],
    replacement: &str,
    accept: impl Fn(&[char], usize) -> bool,
) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    let mut last = 0;
    let mut index = 0;
    while index + needle.len() <= text.len() {
        if !starts_with_at(text, index, needle, true) {
            index += 1;
            continue;
        }
        let end = index + needle.len();
        if text.get(end).is_none_or(|c| !is_name_char(*c)) && accept(text, index) {
            out.extend_from_slice(&text[last..index]);
            out.extend(replacement.chars());
            last = end;
        }
        index = end;
    }
    out.extend_from_slice(&text[last..]);
    out
}

/// True when a space-separated run of at most [`MAX_EXTRA_ACCOUNT_WORDS`] words after `end`
/// leads to a separator: the profile name was the start of a longer account name.
fn continues_as_longer_account_name(text: &[char], end: usize) -> bool {
    let mut pos = end;
    let mut runs = 0;
    while runs < MAX_EXTRA_ACCOUNT_WORDS && text.get(pos) == Some(&' ') {
        pos += 1;
        let run_start = pos;
        pos = run_end(text, pos, is_account_segment_char);
        if pos == run_start {
            return false;
        }
        runs += 1;
        if text.get(pos).is_some_and(|c| is_separator(*c)) {
            return true;
        }
    }
    false
}

/// True when the hit at `index` sits inside a local Windows path, so a URL or a POSIX path that
/// merely holds the account name is left alone (the C# `IsInsideLocalPath`).
fn is_inside_local_path(text: &[char], index: usize) -> bool {
    let token: Vec<char> = PROFILE_TOKEN.chars().collect();
    let lowest = index.saturating_sub(MAX_ROOT_DISTANCE);
    let mut i = index;
    while i > lowest {
        i -= 1;
        let c = text[i];
        if matches!(c, '"' | '\'' | '<' | '>' | '|' | '\r' | '\n') {
            return false;
        }
        let (root_separator, root_end);
        if c == '\\' && i + 1 < index && text[i + 1] == '\\' && (i == 0 || text[i - 1] != '\\') {
            root_separator = '\\';
            root_end = i + 2;
        } else if c == '%' && i + token.len() <= index && starts_with_at(text, i, &token, false) {
            root_separator = if text.get(i + token.len()) == Some(&'/') {
                '/'
            } else {
                '\\'
            };
            root_end = i + token.len();
        } else if c.is_ascii_alphabetic()
            && i + 2 <= index
            && text[i + 1] == ':'
            && is_separator(text[i + 2])
            && (i == 0 || !text[i - 1].is_ascii_alphanumeric())
        {
            root_separator = text[i + 2];
            root_end = i + 3;
        } else {
            continue;
        }
        let between = &text[root_end.min(index)..index];
        if contains(between, &[':', '/', '/']) {
            return false;
        }
        if root_separator == '\\' {
            let slash_after_space = text[index] == '/' && between.iter().any(|c| c.is_whitespace());
            return !between.contains(&'/') && !slash_after_space;
        }
        return !between.iter().any(|c| c.is_whitespace());
    }
    false
}

/// `text` with every match of `end_of` (the end of a match starting at the index, if any)
/// replaced by [`HOME_TOKEN`]. Linear: a failed attempt costs at most the length of one segment.
fn replace_matches(text: &[char], end_of: impl Fn(&[char], usize) -> Option<usize>) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if let Some(end) = end_of(text, i).filter(|end| *end > i) {
            out.extend(HOME_TOKEN.chars());
            i = end;
        } else {
            out.push(text[i]);
            i += 1;
        }
    }
    out
}

/// True when what precedes `at` allows a POSIX path or `~user` to start there.
fn posix_left_ok(text: &[char], at: usize) -> bool {
    at == 0 || {
        let prev = text[at - 1];
        prev.is_whitespace() || POSIX_LEFT_CHARS.contains(prev)
    }
}

fn is_posix_segment_char(c: char) -> bool {
    c != '/' && !c.is_whitespace() && !POSIX_SEGMENT_STOPS.contains(c)
}

/// End of a run of characters satisfying `accept` from `from`.
fn run_end(text: &[char], from: usize, accept: impl Fn(char) -> bool) -> usize {
    let mut end = from;
    while text.get(end).is_some_and(|c| accept(*c)) {
        end += 1;
    }
    end
}

/// `/home<digits>/<segment>` at `at`: the end of the segment.
fn home_directory_end(text: &[char], at: usize) -> Option<usize> {
    const HOME: &str = "/home";
    if !starts_with_str(text, at, HOME, false) {
        return None;
    }
    let digits_end = run_end(text, at + HOME.len(), |c| c.is_ascii_digit());
    if text.get(digits_end) != Some(&'/') {
        return None;
    }
    let end = run_end(text, digits_end + 1, is_posix_segment_char);
    (end > digits_end + 1).then_some(end)
}

/// A POSIX home, `/home/bob`, `/var/home/bob`, `/net/host/home/bob`: the end of the match.
fn posix_home_end(text: &[char], at: usize) -> Option<usize> {
    if text[at] != '/' || !posix_left_ok(text, at) {
        return None;
    }
    for parent in POSIX_HOME_PARENTS {
        let prefix = format!("/{parent}");
        if starts_with_str(text, at, &prefix, false)
            && let Some(end) = home_directory_end(text, at + prefix.chars().count())
        {
            return Some(end);
        }
    }
    if starts_with_str(text, at, NET_MARKER, false) {
        let host_start = at + NET_MARKER.len();
        let host_end = run_end(text, host_start, |c| c != '/' && !c.is_whitespace());
        if host_end > host_start
            && let Some(end) = home_directory_end(text, host_end)
        {
            return Some(end);
        }
    }
    home_directory_end(text, at)
}

/// True when the two characters before `at` are a drive letter and `marker`, the letter
/// starting a word.
fn drive_before(text: &[char], at: usize, marker: char) -> bool {
    at >= 2
        && text[at - 1] == marker
        && text[at - 2].is_ascii_alphabetic()
        && (at == 2 || {
            let before = text[at - 3];
            !(before.is_ascii_alphanumeric() || before == '.' || before == '-')
        })
}

/// A macOS home, `/Users/bob`, that is not the folder of a Windows drive: the end of the match.
fn mac_home_end(text: &[char], at: usize) -> Option<usize> {
    const MARKER: &str = "/Users/";
    if !starts_with_str(text, at, MARKER, false)
        || !posix_left_ok(text, at)
        || drive_before(text, at, ':')
        || drive_before(text, at, '$')
    {
        return None;
    }
    let start = at + MARKER.len();
    let end = run_end(text, start, is_posix_segment_char);
    (end > start).then_some(end)
}

/// `~bob` followed by `/`: the end of the match.
fn tilde_user_end(text: &[char], at: usize) -> Option<usize> {
    if text[at] != '~' || !posix_left_ok(text, at) {
        return None;
    }
    let first = *text.get(at + 1)?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    let end = run_end(text, at + 2, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
    });
    (text.get(end) == Some(&'/')).then_some(end)
}

/// The end of `Users<sep>` after a root that starts at `at`, and the separator.
fn users_root_end(text: &[char], at: usize) -> Option<(usize, char)> {
    const USERS: &str = "Users";
    let users = |from: usize| -> Option<(usize, char)> {
        let sep = *text.get(from + USERS.len())?;
        (starts_with_str(text, from, USERS, true) && is_separator(sep))
            .then_some((from + USERS.len() + 1, sep))
    };
    let first = text[at];
    // A drive or an administrative share: `C:\` or `C$\`.
    if first.is_ascii_alphabetic()
        && matches!(text.get(at + 1), Some(':' | '$'))
        && text.get(at + 2).is_some_and(|c| is_separator(*c))
        && let Some(found) = users(at + 3)
    {
        return Some(found);
    }
    // A UNC root: `\\host\` and an optional share, `\\host\share\`.
    if first == '\\' && text.get(at + 1) == Some(&'\\') {
        let is_name = |c: char| !is_separator(c) && !c.is_whitespace();
        let host_end = run_end(text, at + 2, is_name);
        if host_end > at + 2 && text.get(host_end) == Some(&'\\') {
            let share_start = host_end + 1;
            let share_end = run_end(text, share_start, is_name);
            if share_end > share_start
                && text.get(share_end) == Some(&'\\')
                && let Some(found) = users(share_end + 1)
            {
                return Some(found);
            }
            return users(share_start);
        }
    }
    None
}

/// The other accounts' folders under `Users`, as the C# `OtherAccount` pattern: the segment is
/// up to three space-separated words when a separator follows them, else one word.
fn replace_other_accounts(text: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let allowed = i == 0 || !text[i - 1].is_ascii_alphanumeric();
        if allowed
            && let Some((seg_start, sep)) = users_root_end(text, i)
            && let Some(seg_end) = account_segment_end(text, seg_start, sep)
        {
            let segment: String = text[seg_start..seg_end].iter().collect();
            if is_shared_account(&segment, text, seg_end) {
                out.extend_from_slice(&text[i..seg_end]);
            } else {
                out.extend_from_slice(&text[i..seg_start]);
                out.extend(OTHER_USER_TOKEN.chars());
            }
            i = seg_end;
        } else {
            out.push(text[i]);
            i += 1;
        }
    }
    out
}

/// The end of the account segment at `start`: the longest run of up to three words that a
/// `sep` follows, else the first word; `None` when there is no word.
fn account_segment_end(text: &[char], start: usize, sep: char) -> Option<usize> {
    let first_end = run_end(text, start, is_account_segment_char);
    if first_end == start {
        return None;
    }
    let mut ends = vec![first_end];
    while ends.len() <= MAX_EXTRA_ACCOUNT_WORDS {
        let end = *ends.last().unwrap_or(&first_end);
        if text.get(end) != Some(&' ') {
            break;
        }
        let word_end = run_end(text, end + 1, is_account_segment_char);
        if word_end == end + 1 {
            break;
        }
        ends.push(word_end);
    }
    Some(
        ends.iter()
            .rev()
            .copied()
            .find(|end| text.get(*end) == Some(&sep))
            .unwrap_or(first_end),
    )
}

fn is_shared_account(segment: &str, text: &[char], end: usize) -> bool {
    SHARED_ACCOUNTS
        .iter()
        .any(|shared| segment.eq_ignore_ascii_case(shared))
        || (segment.eq_ignore_ascii_case("All") && starts_with_str(text, end, " Users", true))
}

/// The masker of the current user, built once.
fn current_masker() -> &'static PathMasker {
    static MASKER: OnceLock<PathMasker> = OnceLock::new();
    MASKER.get_or_init(PathMasker::from_environment)
}

/// Builds the masker and compiles the redaction patterns now, so the first line logged is not
/// charged for it. Meant for a background thread at start.
pub fn warm_up() {
    let _ = current_masker();
    redaction::warm_up();
}

/// `text` cut to `max_bytes` at a character boundary, and whether it was cut.
fn cut_at_boundary(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

/// `text` scrubbed with `masker` within `limits`: cut to the cap, secrets masked, then
/// personal paths. `None` when the engine ran out of time: nothing partly masked is returned.
#[must_use]
pub fn try_scrub_with(masker: &PathMasker, text: &str, limits: ScrubLimits) -> Option<String> {
    if text.is_empty() {
        return Some(String::new());
    }
    let (kept, cut) = cut_at_boundary(text, limits.max_bytes);
    let options = RedactionOptions {
        log_line: true,
        ..RedactionOptions::default()
    };
    let protect = !kept.contains(PATH_SEPARATOR_STAND_IN) && kept.contains(PATH_SEPARATOR);
    let shielded;
    let input = if protect {
        shielded = kept.replace(
            PATH_SEPARATOR,
            PATH_SEPARATOR_STAND_IN.encode_utf8(&mut [0; 4]),
        );
        shielded.as_str()
    } else {
        kept
    };
    let redacted = redaction::redact_with_limits(
        input,
        options,
        limits.max_bytes.saturating_mul(ENGINE_CAP_FACTOR),
        limits.rule_budget,
    )
    .ok()?;
    let unshielded = if protect {
        redacted
            .text
            .replace(PATH_SEPARATOR_STAND_IN, PATH_SEPARATOR)
    } else {
        redacted.text
    };
    let mut scrubbed = masker.mask(&unshielded);
    if cut {
        scrubbed.push_str(TRUNCATED_SUFFIX);
    }
    Some(scrubbed)
}

/// [`try_scrub_with`], the whole line replaced by [`SCRUB_FAILED_MARKER`] on failure.
#[must_use]
pub fn scrub_with_limits(masker: &PathMasker, text: &str, limits: ScrubLimits) -> String {
    try_scrub_with(masker, text, limits).unwrap_or_else(|| SCRUB_FAILED_MARKER.to_owned())
}

/// `text` scrubbed with `masker` within the limits of a log line.
#[must_use]
pub fn scrub_with(masker: &PathMasker, text: &str) -> String {
    scrub_with_limits(masker, text, LOG_LIMITS)
}

thread_local! {
    /// True while this thread is inside the scrubber: a line logged from within it (a rule
    /// that logs, a panic) must not run the scrubber again.
    static IN_SCRUB: Cell<bool> = const { Cell::new(false) };
}

/// Clears [`IN_SCRUB`] when dropped, panic included.
struct ScrubGuard;

impl Drop for ScrubGuard {
    fn drop(&mut self) {
        IN_SCRUB.with(|flag| flag.set(false));
    }
}

/// Runs `work` unless this thread is already inside the scrubber (`None` then).
fn guarded<T>(work: impl FnOnce() -> T) -> Option<T> {
    if IN_SCRUB.with(|flag| flag.replace(true)) {
        return None;
    }
    let _guard = ScrubGuard;
    Some(work())
}

/// `text` scrubbed for the current user: what every log line goes through before it is
/// written. A re-entrant call returns [`SCRUB_FAILED_MARKER`].
#[must_use]
pub fn scrub(text: &str) -> String {
    guarded(|| scrub_with(current_masker(), text)).unwrap_or_else(|| SCRUB_FAILED_MARKER.to_owned())
}

/// A crash report scrubbed for the current user within [`CRASH_LIMITS`]; `None` when the
/// scrubber failed or was re-entered, and the caller falls back to [`mask_paths`].
#[must_use]
pub fn try_scrub_crash_report(report: &str) -> Option<String> {
    guarded(|| try_scrub_with(current_masker(), report, CRASH_LIMITS)).flatten()
}

/// `text` with personal paths masked for the current user, no secret rule: the fallback for a
/// crash report whose scrubbing failed.
#[must_use]
pub fn mask_paths(text: &str) -> String {
    current_masker().mask(text)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{
        HOME_TOKEN, LOG_LIMITS, MAX_LOG_LINE_BYTES, PROFILE_TOKEN, PathMasker, SCRUB_FAILED_MARKER,
        ScrubLimits, TRUNCATED_SUFFIX, guarded, resolve_profile, scrub_with, scrub_with_limits,
        short_form_of, try_scrub_with,
    };

    const PROFILE: &str = "C:\\Users\\Tester";

    fn masker() -> PathMasker {
        PathMasker::with_profile_token(Some(PROFILE), None, Some("tester"), PROFILE_TOKEN)
    }

    fn none() -> PathMasker {
        PathMasker::new(None, None, None)
    }

    #[test]
    fn the_other_accounts_rows_of_the_csharp_tests_hold() {
        let rows = [
            (
                r"open C:\Users\alice\Documents\k.ppk failed",
                r"open C:\Users\<user>\Documents\k.ppk failed",
            ),
            (r"C:\users\ALICE\x", r"C:\users\<user>\x"),
            ("C:/Users/alice/x", "C:/Users/<user>/x"),
            ("/C:/Users/alice/x", "/C:/Users/<user>/x"),
            (r"\\?\C:\Users\alice\x", r"\\?\C:\Users\<user>\x"),
            (r"\\host\C$\Users\alice\x", r"\\host\C$\Users\<user>\x"),
            (
                r"\\?\UNC\host\C$\Users\alice\x",
                r"\\?\UNC\host\C$\Users\<user>\x",
            ),
            (
                r"\\host\share\Users\alice\x",
                r"\\host\share\Users\<user>\x",
            ),
            (r"\\fs\Users\alice\x", r"\\fs\Users\<user>\x"),
            (
                r"C:\Users\ZQXOTH~1\AppData\Local\Temp\x",
                r"C:\Users\<user>\AppData\Local\Temp\x",
            ),
            (r"C:\Users\John Smith\Docs\x", r"C:\Users\<user>\Docs\x"),
            (r"C:\Users\bob, retry", r"C:\Users\<user>, retry"),
            (r"C:\users\all users\x", r"C:\users\all users\x"),
            (r"C:\Users\DEFAULT USER\x", r"C:\Users\DEFAULT USER\x"),
            (
                r"copied C:\Users\bob to the folder\sub",
                r"copied C:\Users\<user> to the folder\sub",
            ),
            (
                "C:\\Users\\bob is missing from conf/x",
                "C:\\Users\\<user> is missing from conf/x",
            ),
            ("C:\\Users\\bob is on/x", "C:\\Users\\<user> is on/x"),
            (r"C:\users\all users", r"C:\users\all users"),
            (r"C:\Users\Public\x", r"C:\Users\Public\x"),
            (r"C:\Users\Default\x", r"C:\Users\Default\x"),
            (r"C:\Users\Default User\x", r"C:\Users\Default User\x"),
            (r"C:\Users\All Users\x", r"C:\Users\All Users\x"),
            (r"C:\Users", r"C:\Users"),
        ];
        for (input, expected) in rows {
            assert_eq!(none().mask(input), expected, "{input}");
        }
    }

    #[test]
    fn posix_and_mac_homes_become_a_tilde() {
        let rows = [
            ("mac:/Users/bob/x", "mac:~/x"),
            ("denied for /home/bob, retry", "denied for ~, retry"),
            ("/home/alice/x", "~/x"),
            ("/home/alice", "~"),
            (
                "failed for /home/bob/.ssh/id (denied)",
                "failed for ~/.ssh/id (denied)",
            ),
            ("host:/home/bob/x", "host:~/x"),
            ("\"/home/bob/x\"", "\"~/x\""),
            ("/var/home/bob/x", "~/x"),
            ("/export/home/bob/x", "~/x"),
            ("/net/nas/home/bob/x", "~/x"),
            ("/home2/bob/x", "~/x"),
            ("/Users/bob/Library/x", "~/Library/x"),
            ("~bob/x", "~/x"),
        ];
        for (input, expected) in rows {
            assert_eq!(none().mask(input), expected, "{input}");
        }
    }

    #[test]
    fn paths_that_name_no_account_are_left_alone() {
        for text in [
            "/srv/home/bob/x",
            "/homepage/bob/x",
            "/root/.ssh/authorized_keys",
            "~/.ssh/known_hosts",
            "/etc/ssh/sshd_config",
            r"C:\Windows\System32\x.dll",
            r"relative\dir\file.txt",
            "plain sentence with no path",
        ] {
            assert_eq!(masker().mask(text), text, "{text}");
        }
        assert_eq!(masker().mask(""), "");
    }

    #[test]
    fn the_current_profile_is_replaced_in_every_form() {
        let m = masker();
        assert_eq!(
            m.mask(r"read C:\Users\Tester\Documents\k.ppk"),
            r"read %USERPROFILE%\Documents\k.ppk"
        );
        assert_eq!(
            m.mask(r"c:\users\TESTER\Documents"),
            r"%USERPROFILE%\Documents"
        );
        assert_eq!(
            m.mask("C:/Users/Tester/Documents/k"),
            "%USERPROFILE%/Documents/k"
        );
        assert_eq!(m.mask(r"\\?\C:\Users\Tester\k"), r"\\?\%USERPROFILE%\k");
        assert_eq!(m.mask("dir C:\\Users\\Tester"), "dir %USERPROFILE%");
    }

    #[test]
    fn a_sibling_profile_is_not_the_current_one() {
        let sibling = masker().mask(r"C:\Users\Testerx\k");
        assert!(!sibling.contains("%USERPROFILE%"), "{sibling}");
        let spaced = masker().mask(r"C:\Users\Tester Sibling\k.pem");
        assert!(spaced.contains("<user>"), "{spaced}");
        assert!(!spaced.contains("Sibling"), "{spaced}");
        assert!(!spaced.contains("%USERPROFILE%"), "{spaced}");
    }

    #[test]
    fn the_account_name_is_masked_inside_a_local_path_only() {
        let m = masker();
        assert_eq!(
            m.mask(r"\\fs\home$\tester\docs"),
            r"\\fs\home$\%USERNAME%\docs"
        );
        assert_eq!(
            m.mask("open \"D:\\data\\tester\\x\""),
            "open \"D:\\data\\%USERNAME%\\x\""
        );
        assert_eq!(
            m.mask("path=D:\\data\\tester\\x"),
            "path=D:\\data\\%USERNAME%\\x"
        );
        assert_eq!(
            m.mask("url=file:///D:/data/tester"),
            "url=file:///D:/data/%USERNAME%"
        );
        assert_eq!(
            m.mask("D:\\My Data\\tester\\x"),
            "D:\\My Data\\%USERNAME%\\x"
        );
        for text in [
            "https://api.example.com/tester/42",
            "/srv/data/tester/x",
            "C:\\tmp\\x copied to /tester/y",
            "C:/a,https://h/tester",
            "C:/a then /srv/tester",
            "C:\\a\"x/tester\"",
            "copied C:\\a then https://api.example.com/tester/1",
        ] {
            assert_eq!(m.mask(text), text, "{text}");
        }
    }

    #[test]
    fn masking_never_adds_a_line_break_and_is_idempotent() {
        let m = masker();
        let masked = m.mask(r"a C:\Users\Tester\k /home/bob/x C:\Users\zed\y");
        assert!(!masked.contains('\n') && !masked.contains('\r'));
        assert_eq!(m.mask(&masked), masked);
    }

    #[test]
    fn the_short_alias_of_the_profile_is_found_from_the_temp_folder() {
        assert_eq!(
            short_form_of(
                r"C:\Users\Tester Long",
                r"C:\Users\TESTER~1\AppData\Local\Temp"
            )
            .as_deref(),
            Some(r"C:\Users\TESTER~1")
        );
        assert_eq!(
            short_form_of(r"C:\Users\Tester", r"C:\Users\Tester\Temp"),
            None
        );
        let m = PathMasker::with_profile_token(
            Some(r"C:\Users\Tester Long"),
            Some(r"C:\Users\TESTER~1"),
            None,
            PROFILE_TOKEN,
        );
        assert_eq!(m.mask(r"C:\Users\TESTER~1\x"), r"%USERPROFILE%\x");
    }

    #[test]
    fn a_long_pathological_line_is_masked_in_bounded_time() {
        let line = format!("{}{}", r"\\a".repeat(20_000), " /home".repeat(20_000));
        let started = std::time::Instant::now();
        let _ = masker().mask(&line);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn a_secret_in_a_key_value_pair_is_masked() {
        let out = scrub_with(&none(), "login failed password=hunter2 for the account");
        assert!(!out.contains("hunter2"), "{out}");
        let out = scrub_with(&none(), "retry with api_key=abcd1234efgh now");
        assert!(!out.contains("abcd1234efgh"), "{out}");
    }

    #[test]
    fn user_information_in_a_url_is_masked() {
        let out = scrub_with(
            &none(),
            "clone https://deploy:hunter2@git.example.com/x.git failed",
        );
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains("git.example.com"), "{out}");
    }

    #[test]
    fn authorization_values_are_masked() {
        let out = scrub_with(&none(), "sent Authorization: Bearer abcdef0123456789abcdef");
        assert!(!out.contains("abcdef0123456789abcdef"), "{out}");
        let out = scrub_with(&none(), "sent Authorization: Basic dXNlcjpodW50ZXIy");
        assert!(!out.contains("dXNlcjpodW50ZXIy"), "{out}");
    }

    #[test]
    fn a_private_key_block_is_masked() {
        let text = "loaded\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU\nAAAAB3NzaC1lZDI1NTE5\n-----END OPENSSH PRIVATE KEY-----\ndone";
        let out = scrub_with(&none(), text);
        assert!(!out.contains("b3BlbnNzaC1rZXktdjE"), "{out}");
        assert!(!out.contains("AAAAB3NzaC1lZDI1NTE5"), "{out}");
        assert!(out.contains("loaded") && out.contains("done"), "{out}");
    }

    #[test]
    fn a_jwt_and_a_cloud_token_are_masked() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r";
        let out = scrub_with(&none(), &format!("token {jwt} rejected"));
        assert!(!out.contains("eyJzdWIi"), "{out}");
        let out = scrub_with(&none(), "key AKIAIOSFODNN7EXAMPLE seen");
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"), "{out}");
    }

    #[test]
    fn ordinary_lines_pass_unchanged_and_secrets_and_paths_combine() {
        let plain = "connected to host-1 in 12 ms";
        assert_eq!(scrub_with(&masker(), plain), plain);
        let out = scrub_with(
            &masker(),
            r"cannot read C:\Users\Tester\k.pem password=hunter2",
        );
        assert!(!out.contains("hunter2") && !out.contains("Tester"), "{out}");
        assert!(out.contains("%USERPROFILE%"), "{out}");
    }

    #[test]
    fn a_folder_named_like_the_user_under_the_profile_is_masked() {
        assert_eq!(
            masker().mask(r"C:\Users\Tester\src\tester\x"),
            r"%USERPROFILE%\src\%USERNAME%\x"
        );
    }

    #[test]
    fn the_account_name_follows_a_prefix_or_a_space_before_the_root() {
        let m = masker();
        assert_eq!(m.mask(r"(D:\data\tester\x)"), r"(D:\data\%USERNAME%\x)");
        assert_eq!(
            m.mask(r"a.txt,D:\data\tester\x"),
            r"a.txt,D:\data\%USERNAME%\x"
        );
        assert_eq!(
            m.mask("\"\\\\nas\\Team Share\\tester\\x\""),
            "\"\\\\nas\\Team Share\\%USERNAME%\\x\""
        );
        let kept = r"C:\keys\id copied to ./tester/x";
        assert_eq!(m.mask(kept), kept);
    }

    #[test]
    fn non_ascii_account_names_are_masked() {
        assert_eq!(none().mask(r"C:\Users\Jérôme\x"), r"C:\Users\<user>\x");
        let m = PathMasker::with_profile_token(
            Some(r"C:\Users\ÖLAF"),
            None,
            Some("Jérôme"),
            PROFILE_TOKEN,
        );
        assert_eq!(m.mask(r"c:\users\ölaf\x"), r"%USERPROFILE%\x");
        assert_eq!(m.mask(r"D:\data\JÉRÔME\x"), r"D:\data\%USERNAME%\x");
    }

    #[test]
    fn off_windows_the_own_home_becomes_a_tilde() {
        let m = PathMasker::with_profile_token(Some("/home/julien"), None, None, HOME_TOKEN);
        assert_eq!(m.mask("read /home/julien/.ssh/id"), "read ~/.ssh/id");
        assert_eq!(m.mask("read /home/other/x"), "read ~/x");
    }

    #[test]
    fn the_profile_comes_from_the_variable_then_from_the_home_folder() {
        let home = Some(PathBuf::from("/home/fallback"));
        let env = |name: &str| match name {
            "USERPROFILE" => Some(r"C:\Users\Win".to_owned()),
            "HOME" => Some("/home/posix".to_owned()),
            _ => None,
        };
        assert_eq!(
            resolve_profile(env, home.clone(), true).as_deref(),
            Some(r"C:\Users\Win")
        );
        assert_eq!(
            resolve_profile(env, home.clone(), false).as_deref(),
            Some("/home/posix")
        );
        let unset = |_: &str| None;
        assert_eq!(
            resolve_profile(unset, home.clone(), true).as_deref(),
            Some("/home/fallback")
        );
        let empty = |_: &str| Some(String::new());
        assert_eq!(
            resolve_profile(empty, home, false).as_deref(),
            Some("/home/fallback")
        );
        assert_eq!(resolve_profile(unset, None, true), None);
    }

    #[test]
    fn a_text_without_a_path_character_is_returned_as_is() {
        assert_eq!(masker().mask("nothing to see here"), "nothing to see here");
    }

    #[test]
    fn a_failure_message_naming_a_password_is_not_masked_as_a_prompt() {
        // The shape of the warning of the credential provider (provider_connect.rs).
        let line = r#"the credential provider gave no password for web-01: Launch { program: "pass.exe", reason: "not found" }"#;
        assert_eq!(scrub_with(&none(), line), line);
        let out = scrub_with(
            &none(),
            "the credential provider gave no password for db: CredentialStoreUnreadable",
        );
        assert!(out.contains("CredentialStoreUnreadable"), "{out}");
    }

    #[test]
    fn a_backtrace_with_secret_sounding_modules_survives() {
        let trace = "   3: heimdall_core::token::refresh\n             at ./crates/heimdall-core/src/password/token.rs:12:5\n   4: heimdall_app::password::prompt::ask";
        assert_eq!(scrub_with(&none(), trace), trace);
    }

    #[test]
    fn a_rule_out_of_time_fails_the_whole_line_closed() {
        let limits = ScrubLimits {
            max_bytes: MAX_LOG_LINE_BYTES,
            rule_budget: Duration::ZERO,
        };
        let line = "password=hunter2 and more";
        assert_eq!(try_scrub_with(&none(), line, limits), None);
        let out = scrub_with_limits(&none(), line, limits);
        assert_eq!(out, SCRUB_FAILED_MARKER);
        assert!(!out.contains("hunter2"));
    }

    #[test]
    fn a_line_over_the_cap_is_cut_at_a_character_boundary_and_marked() {
        let limits = ScrubLimits {
            max_bytes: 10,
            rule_budget: LOG_LIMITS.rule_budget,
        };
        // 'é' is two bytes: the cap falls inside the sixth one.
        let out = scrub_with_limits(&none(), "ééééééééé tail", limits);
        assert_eq!(out, format!("ééééé{TRUNCATED_SUFFIX}"));
        let all_cut = scrub_with_limits(&none(), "aaaaaaaaaaaaaaaaaaaa", limits);
        assert_eq!(all_cut, format!("aaaaaaaaaa{TRUNCATED_SUFFIX}"));
        let huge = "x".repeat(MAX_LOG_LINE_BYTES * 2);
        let out = scrub_with(&none(), &huge);
        assert!(out.ends_with(TRUNCATED_SUFFIX));
        assert_eq!(out.len(), MAX_LOG_LINE_BYTES + TRUNCATED_SUFFIX.len());
    }

    #[test]
    fn a_secret_inside_the_kept_part_of_a_long_line_is_still_masked() {
        let line = format!("password=hunter2 {}", "x".repeat(MAX_LOG_LINE_BYTES));
        let out = scrub_with(&none(), &line);
        assert!(!out.contains("hunter2"), "{}", &out[..80]);
        assert!(out.ends_with(TRUNCATED_SUFFIX));
    }

    #[test]
    fn a_re_entrant_scrub_is_refused_and_the_flag_is_cleared_after() {
        let outcome = guarded(|| guarded(|| "inner".to_owned()));
        assert_eq!(outcome, Some(None));
        assert_eq!(guarded(|| 1), Some(1), "the flag is cleared again");
        let panicked = std::panic::catch_unwind(|| guarded(|| panic!("inside")));
        assert!(panicked.is_err());
        assert_eq!(guarded(|| 2), Some(2), "a panic clears the flag too");
        assert_eq!(super::scrub("plain"), "plain");
    }

    #[test]
    fn a_secret_holding_a_path_separator_is_still_masked_whole() {
        let out = scrub_with(&none(), "retry password=ab::cd1234 now");
        assert!(!out.contains("ab::cd") && !out.contains("cd1234"), "{out}");
        assert!(!out.contains('\u{E000}'), "{out}");
        let kept = "module a::b::c failed";
        assert_eq!(scrub_with(&none(), kept), kept);
    }
}
