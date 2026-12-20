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

//! Log privacy at the call sites (owner question Q7): no log macro of this crate names a
//! host, an address, a user, a path, a title, a credential, or the raw text of an error.
//! A short id (`log_id`) or an error kind says it instead.
//!
//! A source scan: every log macro call under `src/`, recursively, is cut into its string
//! literals and its code. A placeholder in a literal (`{host}`) and an identifier in the
//! code (`config.host`) are both checked against [`FORBIDDEN`]. The scan reads the source
//! with a small lexer, so a quote inside a char literal or a raw string, or a macro name
//! inside a comment or a string, does not fool it.

use std::fs;
use std::path::{Path, PathBuf};

/// The crate whose sources are scanned.
const CRATE_SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

/// The macros of the `log` crate, with or without the `log::` prefix.
const LOG_MACROS: [&str; 6] = ["log", "trace", "debug", "info", "warn", "error"];

/// Identifiers a log call must not mention: the value is a name, an address, a path, a
/// credential, or error text that may carry one. Log an id or a kind bound to another name.
const FORBIDDEN: [&str; 29] = [
    "host",
    "hostname",
    "addr",
    "address",
    "ip",
    "peer",
    "user",
    "username",
    "domain",
    "path",
    "file_name",
    "filename",
    "folder",
    "share",
    "title",
    "name",
    "password",
    "token",
    "secret",
    "credentials",
    "clipboard",
    "e",
    "err",
    "error",
    "description",
    "display",
    "display_address",
    "link",
    "temporary",
];

/// Call sites allowed to name a forbidden identifier, as `(file suffix, identifier, reason)`.
/// Empty: every site of this crate logs ids, kinds and counts.
const ALLOWED: [(&str, &str, &str); 0] = [];

/// The scan must reach at least one subdirectory, or it proves nothing.
const MIN_SUBDIRECTORIES: usize = 1;

/// The exact number of log sites under `src/`. A new site changes it on purpose: the author
/// then reads the rules above.
const EXPECTED_SITES: usize = 42;

/// What a character of a source file is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Code,
    Comment,
    Literal,
}

fn is_identifier(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// Classifies every character of `text` as code, comment or literal (string, raw string or
/// char, delimiters included).
fn classify(text: &[char]) -> Vec<Kind> {
    let mut kinds = vec![Kind::Code; text.len()];
    let mut at = 0;
    while at < text.len() {
        let start = at;
        let character = text[at];
        let kind;
        if character == '/' && text.get(at + 1) == Some(&'/') {
            while at < text.len() && text[at] != '\n' {
                at += 1;
            }
            kind = Kind::Comment;
        } else if character == '/' && text.get(at + 1) == Some(&'*') {
            at += 2;
            while at < text.len() && !(text[at] == '*' && text.get(at + 1) == Some(&'/')) {
                at += 1;
            }
            at = (at + 2).min(text.len());
            kind = Kind::Comment;
        } else if (character == 'r' || character == 'b')
            && (start == 0 || !is_identifier(text[start - 1]))
            && raw_string_hashes(text, at).is_some()
        {
            let (hashes, quote) = raw_string_hashes(text, at).unwrap_or((0, at));
            at = quote + 1;
            while at < text.len() {
                if text[at] == '"' && (1..=hashes).all(|n| text.get(at + n) == Some(&'#')) {
                    at += 1 + hashes;
                    break;
                }
                at += 1;
            }
            kind = Kind::Literal;
        } else if character == '"' {
            at += 1;
            while at < text.len() && text[at] != '"' {
                at += if text[at] == '\\' { 2 } else { 1 };
            }
            at = (at + 1).min(text.len());
            kind = Kind::Literal;
        } else if character == '\'' && is_char_literal(text, at) {
            at += 1;
            while at < text.len() && text[at] != '\'' {
                at += if text[at] == '\\' { 2 } else { 1 };
            }
            at = (at + 1).min(text.len());
            kind = Kind::Literal;
        } else {
            at += 1;
            continue;
        }
        for slot in &mut kinds[start..at.min(text.len())] {
            *slot = kind;
        }
    }
    kinds
}

/// For a raw string (`r"`, `r#"`, `br"`...) starting at `at`: its number of `#` and the
/// index of its opening quote.
fn raw_string_hashes(text: &[char], at: usize) -> Option<(usize, usize)> {
    let mut cursor = at;
    if text[cursor] == 'b' {
        cursor += 1;
    }
    if text.get(cursor) != Some(&'r') {
        return None;
    }
    cursor += 1;
    let mut hashes = 0;
    while text.get(cursor) == Some(&'#') {
        hashes += 1;
        cursor += 1;
    }
    (text.get(cursor) == Some(&'"')).then_some((hashes, cursor))
}

/// Whether the `'` at `at` opens a char literal, not a lifetime.
fn is_char_literal(text: &[char], at: usize) -> bool {
    match text.get(at + 1) {
        Some('\\') => true,
        Some(_) => text.get(at + 2) == Some(&'\''),
        None => false,
    }
}

/// One log call: where it is and what it names.
struct Site {
    line: usize,
    names: Vec<String>,
}

/// Every log macro call of `source`, with the identifiers its body names.
fn sites(source: &str) -> Vec<Site> {
    let text: Vec<char> = source.chars().collect();
    let kinds = classify(&text);
    let mut found = Vec::new();
    let mut at = 0;
    while at < text.len() {
        if kinds[at] != Kind::Code
            || !text[at].is_alphabetic()
            || at > 0 && is_identifier(text[at - 1])
        {
            at += 1;
            continue;
        }
        let mut end = at;
        while end < text.len() && is_identifier(text[end]) {
            end += 1;
        }
        let word: String = text[at..end].iter().collect();
        let mut cursor = end;
        while cursor < text.len() && text[cursor].is_whitespace() {
            cursor += 1;
        }
        let is_macro = LOG_MACROS.contains(&word.as_str()) && text.get(cursor) == Some(&'!');
        if is_macro {
            cursor += 1;
            while cursor < text.len() && text[cursor].is_whitespace() {
                cursor += 1;
            }
            if let Some(open) = text.get(cursor).filter(|c| matches!(c, '(' | '[' | '{')) {
                let close = match open {
                    '(' => ')',
                    '[' => ']',
                    _ => '}',
                };
                let (body_start, mut depth, mut body_end) = (cursor + 1, 1_usize, cursor + 1);
                while body_end < text.len() {
                    if kinds[body_end] == Kind::Code {
                        if text[body_end] == *open {
                            depth += 1;
                        } else if text[body_end] == close {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                    }
                    body_end += 1;
                }
                assert!(depth == 0, "unbalanced log call");
                found.push(Site {
                    line: text[..at].iter().filter(|c| **c == '\n').count() + 1,
                    names: identifiers(&text[body_start..body_end], &kinds[body_start..body_end]),
                });
                at = body_end;
                continue;
            }
        }
        at = end;
    }
    found
}

/// The identifiers a call body names: placeholders of its literals and tokens of its code.
fn identifiers(body: &[char], kinds: &[Kind]) -> Vec<String> {
    let (mut literal, mut code) = (String::new(), String::new());
    for (character, kind) in body.iter().zip(kinds) {
        // Each text keeps the position of every character: the other one gets a blank.
        let (in_literal, in_code) = match kind {
            Kind::Literal => (*character, ' '),
            Kind::Code => (' ', *character),
            Kind::Comment => (' ', ' '),
        };
        literal.push(in_literal);
        code.push(in_code);
    }
    let mut found = Vec::new();
    // Inline placeholders: `{name}`, `{name:?}`; positional `{}` and `{{` name nothing.
    let mut rest = literal.as_str();
    while let Some(open) = rest.find('{') {
        rest = &rest[open + 1..];
        if let Some(stripped) = rest.strip_prefix('{') {
            rest = stripped;
            continue;
        }
        let name: String = rest.chars().take_while(|c| is_identifier(*c)).collect();
        if !name.is_empty() {
            found.push(name);
        }
    }
    found.extend(
        code.split(|c: char| !is_identifier(c))
            .filter(|token| !token.is_empty())
            .map(str::to_owned),
    );
    found
}

fn sources(dir: &Path, found: &mut Vec<PathBuf>, subdirectories: &mut usize) {
    for entry in fs::read_dir(dir).expect("source folder readable") {
        let path = entry.expect("entry readable").path();
        if path.is_dir() {
            *subdirectories += 1;
            sources(&path, found, subdirectories);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn no_log_site_names_a_host_a_path_a_credential_or_error_text() {
    let (mut files, mut subdirectories) = (Vec::new(), 0);
    sources(Path::new(CRATE_SRC), &mut files, &mut subdirectories);
    assert!(
        subdirectories >= MIN_SUBDIRECTORIES,
        "the scan reached {subdirectories} subdirectories"
    );

    let (mut count, mut violations) = (0_usize, Vec::new());
    for file in &files {
        let text = fs::read_to_string(file).expect("source readable");
        let shown = file.to_string_lossy().replace('\\', "/");
        for site in sites(&text) {
            count += 1;
            for name in &site.names {
                let allowed = ALLOWED.iter().any(|(suffix, allowed_name, _)| {
                    shown.ends_with(suffix) && allowed_name == name
                });
                if FORBIDDEN.contains(&name.as_str()) && !allowed {
                    violations.push(format!("{shown}:{}: {name}", site.line));
                }
            }
        }
    }
    assert_eq!(
        count, EXPECTED_SITES,
        "the number of log sites changed: read the rules of this file, then update EXPECTED_SITES"
    );
    assert!(
        violations.is_empty(),
        "log sites naming forbidden values:\n{}",
        violations.join("\n")
    );
}

#[test]
fn the_scan_reads_the_forms_a_regex_would_miss() {
    let source = r##"
fn demo() {
    // log::warn!("{host}") in a comment is not a site
    let quote = '"';
    let raw = r#"warn!("{path}") in a string is not a site"#;
    log::log!(level, "{secret}");
    warn! (
        "{}", config.host
    );
    log::info!["{token}"];
    error! { "{ip}" }
    let lifetime: &'static str = "x";
    log::debug!("{kept} {{braces}}", quote);
}
"##;
    let found = sites(source);
    assert_eq!(
        found.len(),
        5,
        "log! and warn! with a space, brackets, braces, debug!"
    );
    let all: Vec<&String> = found.iter().flat_map(|site| &site.names).collect();
    for name in ["secret", "host", "token", "ip", "kept"] {
        assert!(all.iter().any(|found| found.as_str() == name), "{name}");
    }
    assert!(!all.iter().any(|found| found.as_str() == "braces"));
    assert!(!all.iter().any(|found| found.as_str() == "path"));
}
