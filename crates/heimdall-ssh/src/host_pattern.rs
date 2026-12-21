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

//! Which servers a rule of the policy file names: OpenSSH's `known_hosts` host patterns, and
//! the principals of a host certificate.
//!
//! The matcher is written by hand and knows `*` and `?` only: `[` is a literal character (a
//! bracketed `[host]:port` is the name a server on another port than 22 is given), and there
//! are no classes and no escapes. A `!` pattern of a list vetoes the whole list, and a list
//! of `!` patterns alone matches nothing. Both sides are lowercased.

use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use thiserror::Error;

/// How a hashed pattern starts, as `ssh-keygen -H` writes it.
const HASHED_PREFIX: &str = "|1|";

/// Port a name is written without.
const DEFAULT_PORT: u16 = 22;

/// Bytes of an HMAC-SHA1 tag, the hash a hashed pattern holds.
const HASH_LENGTH: usize = 20;

/// A host pattern field that cannot be read: the file holding it is corrupt.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("a host pattern is not valid")]
pub(crate) struct PatternError;

/// One element of a pattern list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Element {
    /// The glob, lowercased.
    glob: Vec<char>,
    /// Written with a leading `!`: a match vetoes the list.
    negated: bool,
}

/// The host patterns of one line: a comma separated list, or one hashed name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostPatterns {
    /// `web.corp,*.lab,!old.lab`
    List(Vec<Element>),
    /// `|1|salt|hash`: one exact name, never a wildcard or a negation.
    Hashed {
        /// The key of the HMAC.
        salt: Vec<u8>,
        /// HMAC-SHA1 of the name.
        hash: [u8; HASH_LENGTH],
    },
}

impl HostPatterns {
    /// Reads the patterns field of a line.
    ///
    /// # Errors
    ///
    /// The field is empty, has an empty element, a hashed element inside a list, a negated
    /// hash, or a hash that is not `|1|salt|hash` in base64.
    pub(crate) fn parse(field: &str) -> Result<Self, PatternError> {
        if let Some(hashed) = field.strip_prefix(HASHED_PREFIX) {
            return Self::hashed(hashed);
        }
        if field.is_empty() {
            return Err(PatternError);
        }
        let mut elements = Vec::new();
        for text in field.split(',') {
            let (negated, glob) = match text.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, text),
            };
            if glob.is_empty() || glob.starts_with('|') {
                return Err(PatternError);
            }
            elements.push(Element {
                glob: glob.to_ascii_lowercase().chars().collect(),
                negated,
            });
        }
        Ok(Self::List(elements))
    }

    /// `salt|hash`, both base64, the hash exactly the length of an HMAC-SHA1 tag: the `ssh-key`
    /// crate's own reader pads a short hash with zeros and takes it, which would name a
    /// server by a hash that is not the server's.
    fn hashed(field: &str) -> Result<Self, PatternError> {
        let (salt, hash) = field.split_once('|').ok_or(PatternError)?;
        let salt = BASE64.decode(salt.as_bytes()).map_err(|_| PatternError)?;
        let hash = BASE64.decode(hash.as_bytes()).map_err(|_| PatternError)?;
        let hash: [u8; HASH_LENGTH] = hash.try_into().map_err(|_| PatternError)?;
        if salt.is_empty() {
            return Err(PatternError);
        }
        Ok(Self::Hashed { salt, hash })
    }

    /// Whether the patterns name `host` on `port`: the name a server on port 22 is given, or
    /// `[host]:port` on another one.
    pub(crate) fn matches(&self, host: &str, port: u16) -> bool {
        let name = server_name(host, port);
        match self {
            Self::List(elements) => {
                let characters: Vec<char> = name.chars().collect();
                let mut named = false;
                for element in elements {
                    if glob(&element.glob, &characters) {
                        if element.negated {
                            return false;
                        }
                        named = true;
                    }
                }
                named
            }
            Self::Hashed { salt, hash } => {
                Hmac::<Sha1>::new_from_slice(salt).is_ok_and(|mut mac| {
                    mac.update(name.as_bytes());
                    mac.verify_slice(hash).is_ok()
                })
            }
        }
    }
}

/// The name `host` is matched under: lowercased, bracketed with its port unless it is 22.
fn server_name(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if port == DEFAULT_PORT {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

/// Whether `principal` of a host certificate names `host`: one glob, `*` and `?` only. It is
/// no list and has no negation: a comma or a `!` in it stands for itself. `host` is
/// lowercased as the connection normalises it, the principal is compared as written, as
/// OpenSSH does.
pub(crate) fn principal_matches(principal: &str, host: &str) -> bool {
    let principal: Vec<char> = principal.chars().collect();
    let host: Vec<char> = host.to_ascii_lowercase().chars().collect();
    glob(&principal, &host)
}

/// `pattern` against `text`: `*` is any run of characters, `?` one character, everything
/// else itself. Iterative, so a pattern full of `*` cannot make it slow.
fn glob(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut resume: Option<(usize, usize)> = None;
    while t < text.len() {
        if pattern.get(p) == Some(&'*') {
            resume = Some((p, t));
            p += 1;
        } else if pattern.get(p).is_some_and(|c| *c == '?' || *c == text[t]) {
            p += 1;
            t += 1;
        } else if let Some((star, matched)) = resume {
            p = star + 1;
            t = matched + 1;
            resume = Some((star, matched + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made by `ssh-keygen -H` on OpenSSH, not by this code: the line `web.corp ssh-ed25519 ...`
    // hashed, and the line `[web.corp]:2222 ssh-ed25519 ...` hashed.
    const HASHED_WEB_CORP: &str = "|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY=";
    const HASHED_WEB_CORP_2222: &str =
        "|1|45S+DkY2T3KSXrkiqGCqfMUYKGk=|cNcEFZAiCYUZw8FSVGydK0AQ/cM=";

    fn names(field: &str, host: &str, port: u16) -> bool {
        HostPatterns::parse(field)
            .expect("a valid field")
            .matches(host, port)
    }

    #[test]
    fn a_plain_name_is_a_server_on_port_22_only() {
        assert!(names("web.corp", "web.corp", 22));
        assert!(!names("web.corp", "web.corp", 2222));
        assert!(!names("web.corp", "db.corp", 22));
    }

    #[test]
    fn a_bracketed_pattern_names_a_server_on_another_port() {
        assert!(names("[web.corp]:2222", "web.corp", 2222));
        assert!(!names("[web.corp]:2222", "web.corp", 22));
        assert!(!names("[web.corp]:2222", "web.corp", 2223));
        assert!(names("[*.corp]:*", "web.corp", 2222));
        assert!(names("[::1]:2222", "::1", 2222));
    }

    #[test]
    fn a_wildcard_name_does_not_name_a_server_on_another_port() {
        assert!(names("*.corp", "web.corp", 22));
        assert!(
            !names("*.corp", "web.corp", 2222),
            "its name is [web.corp]:2222"
        );
    }

    #[test]
    fn star_and_question_mark_are_the_only_wildcards_and_bracket_is_a_literal() {
        assert!(names("*", "anything", 22));
        assert!(names("w?b.corp", "web.corp", 22));
        assert!(!names("w?b.corp", "wb.corp", 22));
        assert!(names("a*b*c", "aXXbYYc", 22));
        assert!(!names("a*b*c", "aXXbYY", 22));
        assert!(
            !names("w[a-z]b.corp", "web.corp", 22),
            "no character classes"
        );
        assert!(!names("w[b.corp", "wxb.corp", 22), "[ is no wildcard");
        assert!(!names("[b", "xb", 22), "[ is no wildcard");
        assert!(
            names("w[e]b.corp", "w[e]b.corp", 22),
            "a bracket stands for itself"
        );
        assert!(
            !names("w\\*b", "w*b", 22),
            "no escapes: the backslash stands for itself"
        );
    }

    #[test]
    fn both_sides_are_lowercased() {
        assert!(names("WEB.Corp", "web.corp", 22));
        assert!(names("web.corp", "WEB.CORP", 22));
    }

    #[test]
    fn a_negated_pattern_vetoes_the_whole_list_wherever_it_stands() {
        assert!(names("*.corp,!old.corp", "web.corp", 22));
        assert!(!names("*.corp,!old.corp", "old.corp", 22));
        assert!(
            !names("!old.corp,*.corp", "old.corp", 22),
            "before or after"
        );
        assert!(!names("web.corp,!web.corp", "web.corp", 22));
    }

    #[test]
    fn a_list_of_negations_alone_names_nothing() {
        assert!(!names("!old.corp", "web.corp", 22));
        assert!(!names("!old.corp,!older.corp", "web.corp", 22));
        assert!(!names("!old.corp", "old.corp", 22));
    }

    #[test]
    fn a_pattern_made_of_stars_is_not_slow() {
        let field = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        assert!(!names(field, &"a".repeat(2000), 22));
    }

    #[test]
    fn a_hashed_name_made_by_ssh_keygen_matches_its_server_only() {
        assert!(names(HASHED_WEB_CORP, "web.corp", 22));
        assert!(names(HASHED_WEB_CORP, "WEB.corp", 22), "lowercased");
        assert!(!names(HASHED_WEB_CORP, "db.corp", 22));
        assert!(
            !names(HASHED_WEB_CORP, "web.corp", 2222),
            "its name is [web.corp]:2222"
        );
        assert!(names(HASHED_WEB_CORP_2222, "web.corp", 2222));
        assert!(!names(HASHED_WEB_CORP_2222, "web.corp", 22));
    }

    #[test]
    fn a_pattern_field_that_cannot_be_read_is_refused() {
        for field in [
            "",
            ",",
            "a,,b",
            "a,",
            "!",
            "|1|only-one-field",
            "|1|!!!|!!!",
            "|1|BCGj42NTgv14xqQHmJXYVzCuooc=|AAAA",
            "|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY=AAAA",
            "|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY=|extra",
            "|1||TpFdR3Oe3vKiEzA7t0XPQT3r1sY=",
            "!|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY=",
            "web.corp,|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY=",
        ] {
            assert_eq!(HostPatterns::parse(field), Err(PatternError), "{field:?}");
        }
    }

    #[test]
    fn a_principal_is_one_glob_with_no_list_and_no_negation() {
        assert!(principal_matches("web.corp", "web.corp"));
        assert!(principal_matches("*.corp", "web.corp"));
        assert!(principal_matches("w?b.corp", "web.corp"));
        assert!(principal_matches("*", "web.corp"));
        assert!(!principal_matches("db.corp", "web.corp"));
        assert!(
            !principal_matches("web.corp,db.corp", "web.corp"),
            "a comma stands for itself"
        );
        assert!(!principal_matches("!db.corp", "web.corp"));
        assert!(
            !principal_matches("!web.corp", "web.corp"),
            "a ! is no negation"
        );
        assert!(!principal_matches("", "web.corp"));
        assert!(!principal_matches("web.corp", "web.corp.evil"));
    }

    #[test]
    fn a_principal_is_compared_as_written_against_the_lowercased_host() {
        assert!(principal_matches("web.corp", "WEB.CORP"));
        assert!(
            !principal_matches("Web.Corp", "web.corp"),
            "as OpenSSH does"
        );
    }
}
