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

//! What a log line may say about a server or a failure: a short id, never the name.
//!
//! The C# `LogIdentity.ShortId` rule (owner question Q7): a host, an address, a path or the
//! raw text of an error that may carry one never reaches a log line. The id is `#` and the
//! first [`SHORT_ID_LEN`] hex digits of the SHA-256 of a per-process random salt followed by
//! the text. **An id correlates the lines of one run only**: the salt is drawn again at each
//! start, so an id read in a log says nothing across runs and cannot be guessed back from a
//! list of likely host names. Where an error carries no host or path, its type and kind are
//! logged as they are ([`variant_name`], [`io_kind`]), as the C# `ExceptionLogText.Describe`
//! keeps the type and the codes.

use std::fmt::Write as _;
use std::sync::OnceLock;

/// Hex digits kept of the digest: the C# `ShortIdLength`.
pub(crate) const SHORT_ID_LEN: usize = 8;

/// What an id starts with, as the C# `HashedIdPrefix`.
const ID_PREFIX: char = '#';

/// Bytes of the per-process salt.
const SALT_LEN: usize = 16;

/// The salt of this run, random, drawn at the first id.
fn process_salt() -> &'static [u8; SALT_LEN] {
    static SALT: OnceLock<[u8; SALT_LEN]> = OnceLock::new();
    SALT.get_or_init(|| {
        let mut salt = [0_u8; SALT_LEN];
        if sealvault::random::fill(&mut salt).is_err() {
            // No system randomness: the clock still differs from one run to the next.
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            salt.copy_from_slice(&nanos.to_le_bytes());
        }
        salt
    })
}

/// `#` and the first [`SHORT_ID_LEN`] hex digits of the SHA-256 of `salt` then `text`.
fn short_id_with(salt: &[u8], text: &str) -> String {
    let mut input = Vec::with_capacity(salt.len() + text.len());
    input.extend_from_slice(salt);
    input.extend_from_slice(text.as_bytes());
    let digest = sealvault::hash::sha256(&input);
    let mut id = String::with_capacity(SHORT_ID_LEN + 1);
    id.push(ID_PREFIX);
    for byte in digest.iter().take(SHORT_ID_LEN.div_ceil(2)) {
        // Writing to a String cannot fail.
        let _ = write!(id, "{byte:02x}");
    }
    id.truncate(SHORT_ID_LEN + ID_PREFIX.len_utf8());
    id
}

/// The id of `text` in this run.
pub(crate) fn short_id(text: &str) -> String {
    short_id_with(process_salt(), text)
}

/// `server=#1a2b3c4d`: the id of the server at `host`:`port`.
pub(crate) fn server(host: &str, port: u16) -> String {
    format!(
        "server={}",
        short_id(&heimdall_core::profile::display_address(host, port))
    )
}

/// `error=#1a2b3c4d`: the id of an error's text, which may name a host or a path.
pub(crate) fn error_id(error: &dyn std::fmt::Display) -> String {
    format!("error={}", short_id(&error.to_string()))
}

/// The kind of an I/O error, without the path or the OS message it may carry.
pub(crate) fn io_kind(error: &std::io::Error) -> String {
    format!("{:?}", error.kind())
}

/// The type or variant name an error's `Debug` starts with (`BackendSpecific`, `PduError`),
/// without the fields, which may carry a host or a path.
pub(crate) fn variant_name(error: &dyn std::fmt::Debug) -> String {
    format!("{error:?}")
        .chars()
        .take_while(|character| character.is_alphanumeric() || *character == '_')
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_stable_in_a_run_short_and_not_the_text() {
        let id = short_id("rdp.example.test:3389");
        assert_eq!(id, short_id("rdp.example.test:3389"));
        assert_eq!(id.len(), SHORT_ID_LEN + 1);
        assert!(id.starts_with('#'));
        assert!(id[1..].bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(id, short_id("other.example.test:3389"));
    }

    #[test]
    fn two_runs_give_two_ids_to_the_same_host() {
        let first = short_id_with(&[1; SALT_LEN], "rdp.example.test:3389");
        let second = short_id_with(&[2; SALT_LEN], "rdp.example.test:3389");
        assert_ne!(first, second);
        assert_eq!(
            first,
            short_id_with(&[1; SALT_LEN], "rdp.example.test:3389")
        );
    }

    #[test]
    fn a_log_form_carries_no_name() {
        let line = server("rdp.example.test", 3389);
        assert!(line.starts_with("server=#"));
        assert!(!line.contains("example"));
        let line = error_id(&"cannot open C:\\Users\\someone\\file");
        assert!(!line.contains("someone"));
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "C:\\Users\\someone");
        assert_eq!(io_kind(&io), "NotFound");
    }

    #[test]
    fn a_variant_name_drops_the_fields() {
        let sample = std::io::Error::other("C:\\Users\\someone");
        assert_eq!(variant_name(&sample), "Custom");
    }
}
