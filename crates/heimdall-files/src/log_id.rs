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

//! What a log line may say about a server or a failure: a short stable id, never the name.
//!
//! The C# `LogIdentity.ShortId` rule (owner question Q7): a host, an address, a path or the
//! raw text of an error that may carry one never reaches a log line. The same server or the
//! same text always gives the same id, so lines still correlate; the id cannot be turned
//! back into the text.

use std::fmt::Write as _;

/// Hex digits kept of the digest: the C# `ShortIdLength`.
pub(crate) const SHORT_ID_LEN: usize = 8;

/// The first [`SHORT_ID_LEN`] hex digits of the SHA-256 of `text`.
pub(crate) fn short_id(text: &str) -> String {
    let digest = sealvault::hash::sha256(text.as_bytes());
    let mut id = String::with_capacity(SHORT_ID_LEN);
    for byte in digest.iter().take(SHORT_ID_LEN.div_ceil(2)) {
        // Writing to a String cannot fail.
        let _ = write!(id, "{byte:02x}");
    }
    id.truncate(SHORT_ID_LEN);
    id
}

/// `client=1a2b3c4d`: the id of the peer at `address`.
pub(crate) fn client(address: std::net::IpAddr) -> String {
    format!("client={}", short_id(&address.to_string()))
}

/// `error=1a2b3c4d`: the id of an error's text, which may name a host or a path.
pub(crate) fn error_id(error: &dyn std::fmt::Display) -> String {
    format!("error={}", short_id(&error.to_string()))
}

/// The kind of an I/O error, without the path or the OS message it may carry.
pub(crate) fn io_kind(error: &std::io::Error) -> String {
    format!("{:?}", error.kind())
}

#[cfg(test)]
mod tests {
    use super::{SHORT_ID_LEN, client, error_id, io_kind, short_id};

    #[test]
    fn an_id_is_stable_short_and_not_the_text() {
        let id = short_id("192.0.2.7:3389");
        assert_eq!(id, short_id("192.0.2.7:3389"));
        assert_eq!(id.len(), SHORT_ID_LEN);
        assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(id, short_id("other.example.test:3389"));
    }

    #[test]
    fn a_log_form_carries_no_name() {
        let line = client(std::net::Ipv4Addr::new(192, 0, 2, 7).into());
        assert!(line.starts_with("client="));
        assert!(!line.contains("192"));
        let line = error_id(&"cannot open C:\\Users\\someone\\file");
        assert!(!line.contains("someone"));
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "C:\\Users\\someone");
        assert_eq!(io_kind(&io), "NotFound");
    }
}
