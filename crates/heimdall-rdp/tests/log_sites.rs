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
//! A source scan: every `log::<level>!` call under `src/`, recursively, is cut into its
//! string literals and its code. A placeholder in a literal (`{host}`) and an identifier in
//! the code (`config.host`) are both checked against [`FORBIDDEN`].

use std::fs;
use std::path::{Path, PathBuf};

/// The crate whose sources are scanned.
const CRATE_SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

/// The log macros of the `log` crate, as written at the call sites.
const LOG_MACROS: [&str; 5] = [
    "log::trace!(",
    "log::debug!(",
    "log::info!(",
    "log::warn!(",
    "log::error!(",
];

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
/// Empty: every site of this crate logs ids, kinds, counts and sizes.
const ALLOWED: [(&str, &str, &str); 0] = [];

/// The scan must reach at least one subdirectory, or it proves nothing.
const MIN_SUBDIRECTORIES: usize = 1;

/// The scan must find at least this many log sites (39 at the time of writing).
const MIN_SITES: usize = 30;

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

/// The text between the parentheses of the call opened at `start` (just after the `(`).
fn call_body(text: &str, start: usize) -> &str {
    let (mut depth, mut in_literal, mut escaped) = (1_usize, false, false);
    for (offset, character) in text[start..].char_indices() {
        if in_literal {
            match (escaped, character) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_literal = false,
                _ => {}
            }
            continue;
        }
        match character {
            '"' => in_literal = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &text[start..start + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced log call");
}

/// The identifiers a call body names: placeholders of its literals and tokens of its code.
fn identifiers(body: &str) -> Vec<String> {
    let mut found = Vec::new();
    let (mut literal, mut code) = (String::new(), String::new());
    let (mut in_literal, mut escaped) = (false, false);
    for character in body.chars() {
        if in_literal {
            match (escaped, character) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_literal = false,
                _ => literal.push(character),
            }
            if !in_literal {
                literal.push('\n');
            }
        } else if character == '"' {
            in_literal = true;
            code.push(' ');
        } else {
            code.push(character);
        }
    }
    // Inline placeholders: `{name}`, `{name:?}`; positional `{}` and `{{` name nothing.
    let mut rest = literal.as_str();
    while let Some(open) = rest.find('{') {
        rest = &rest[open + 1..];
        if let Some(stripped) = rest.strip_prefix('{') {
            rest = stripped;
            continue;
        }
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            found.push(name);
        }
    }
    found.extend(
        code.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|token| !token.is_empty())
            .map(str::to_owned),
    );
    found
}

#[test]
fn no_log_site_names_a_host_a_path_a_credential_or_error_text() {
    let (mut files, mut subdirectories) = (Vec::new(), 0);
    sources(Path::new(CRATE_SRC), &mut files, &mut subdirectories);
    assert!(
        subdirectories >= MIN_SUBDIRECTORIES,
        "the scan reached {subdirectories} subdirectories"
    );

    let (mut sites, mut violations) = (0_usize, Vec::new());
    for file in &files {
        let text = fs::read_to_string(file).expect("source readable");
        for macro_call in LOG_MACROS {
            for (at, _) in text.match_indices(macro_call) {
                sites += 1;
                let line = text[..at].matches('\n').count() + 1;
                let body = call_body(&text, at + macro_call.len());
                for name in identifiers(body) {
                    let allowed = ALLOWED.iter().any(|(suffix, allowed_name, _)| {
                        file.to_string_lossy().replace('\\', "/").ends_with(suffix)
                            && *allowed_name == name
                    });
                    if FORBIDDEN.contains(&name.as_str()) && !allowed {
                        violations.push(format!("{}:{line}: {name}", file.display()));
                    }
                }
            }
        }
    }
    assert!(sites >= MIN_SITES, "the scan found only {sites} log sites");
    assert!(
        violations.is_empty(),
        "log sites naming forbidden values:\n{}",
        violations.join("\n")
    );
}

/// A log macro imported and called bare would escape the scan above.
#[test]
fn every_log_call_is_written_with_its_crate_prefix() {
    let (mut files, mut subdirectories) = (Vec::new(), 0);
    sources(Path::new(CRATE_SRC), &mut files, &mut subdirectories);
    for file in &files {
        let text = fs::read_to_string(file).expect("source readable");
        for line in text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
        {
            for bare in ["trace!(", "debug!(", "info!(", "warn!(", "error!("] {
                if let Some(at) = line.find(bare) {
                    assert!(
                        line[..at].ends_with("log::"),
                        "{}: a bare log macro: {line}",
                        file.display()
                    );
                }
            }
        }
    }
}

#[test]
fn the_scan_cuts_a_call_into_literals_and_code() {
    let body = r#""share {name:?} {{kept}} {}", config.host, count"#;
    let names = identifiers(body);
    assert!(names.contains(&"name".to_owned()));
    assert!(names.contains(&"host".to_owned()));
    assert!(names.contains(&"count".to_owned()));
    assert!(!names.contains(&"kept".to_owned()));
}
