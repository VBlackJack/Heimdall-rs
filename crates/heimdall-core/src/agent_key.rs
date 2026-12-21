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

//! The text form of the SSH agent key a session is limited to: the OpenSSH SHA-256
//! fingerprint of the plain public key, as `ssh-add -l` and `ssh-keygen -lf` print it.

/// What every such fingerprint starts with.
pub const FINGERPRINT_PREFIX: &str = "SHA256:";

/// Characters of the unpadded base64 of a 32-byte SHA-256 digest.
pub const FINGERPRINT_DIGEST_LEN: usize = 43;

/// Whether `text` is an OpenSSH SHA-256 fingerprint: `SHA256:` then 43 characters of
/// unpadded standard base64. The text is not trimmed.
#[must_use]
pub fn is_well_formed(text: &str) -> bool {
    let Some(digest) = text.strip_prefix(FINGERPRINT_PREFIX) else {
        return false;
    };
    digest.len() == FINGERPRINT_DIGEST_LEN
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
}

#[cfg(test)]
mod tests {
    use super::is_well_formed;

    /// A value as `ssh-keygen -lf` prints it for an ed25519 key.
    const REAL: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";

    #[test]
    fn a_real_fingerprint_is_well_formed() {
        assert!(is_well_formed(REAL));
    }

    #[test]
    fn a_wrong_prefix_is_refused() {
        assert!(!is_well_formed(
            "uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"
        ));
        assert!(!is_well_formed(
            "sha256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"
        ));
        assert!(!is_well_formed(
            "MD5:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s"
        ));
    }

    #[test]
    fn a_wrong_length_is_refused() {
        assert!(!is_well_formed("SHA256:"));
        assert!(!is_well_formed(&REAL[..REAL.len() - 1]));
        assert!(!is_well_formed(&format!("{REAL}A")));
    }

    #[test]
    fn padding_and_foreign_characters_are_refused() {
        assert!(!is_well_formed(
            "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2="
        ));
        assert!(!is_well_formed(
            "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD_s"
        ));
        assert!(!is_well_formed(
            "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD-s"
        ));
    }

    #[test]
    fn surrounding_space_is_refused() {
        assert!(!is_well_formed(&format!(" {REAL}")));
        assert!(!is_well_formed(&format!("{REAL}\n")));
    }

    #[test]
    fn an_empty_text_is_refused() {
        assert!(!is_well_formed(""));
    }
}
