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

//! The colour of a session's negotiated algorithms.

use heimdall_app::session_crypto::{CryptoTone, crypto_tone};
use heimdall_ssh::Negotiated;

fn agreed(kex: &str, cipher: &str, mac: &str, strict_kex: bool) -> Negotiated {
    Negotiated {
        server: "SSH-2.0-test".to_owned(),
        kex: kex.to_owned(),
        host_key: "ssh-ed25519".to_owned(),
        cipher: cipher.to_owned(),
        client_mac: mac.to_owned(),
        server_mac: mac.to_owned(),
        client_compression: "none".to_owned(),
        server_compression: "none".to_owned(),
        strict_kex,
    }
}

const CURVE: &str = "curve25519-sha256";
const HYBRID: &str = "mlkem768x25519-sha256";
const GCM: &str = "aes256-gcm@openssh.com";
const CHACHA: &str = "chacha20-poly1305@openssh.com";

#[test]
fn the_tone_follows_the_audit_tables() {
    for (kex, cipher, mac, strict, tone) in [
        // An AEAD cipher ignores the MAC, whatever is reported.
        (CURVE, GCM, "none", true, CryptoTone::Plain),
        (HYBRID, GCM, "none", true, CryptoTone::PostQuantum),
        (
            "an-unknown-kex",
            "an-unknown-cipher",
            "hmac-sha2-256",
            true,
            CryptoTone::Plain,
        ),
        (CURVE, "aes256-cbc", "hmac-sha2-256", true, CryptoTone::Weak),
        (CURVE, "aes256-ctr", "hmac-sha1", true, CryptoTone::Weak),
        (
            "diffie-hellman-group14-sha1",
            GCM,
            "none",
            true,
            CryptoTone::Weak,
        ),
        // Terrapin: ChaCha20-Poly1305 without strict key exchange.
        (HYBRID, CHACHA, "none", false, CryptoTone::Weak),
        (CURVE, CHACHA, "none", true, CryptoTone::Plain),
        (CURVE, GCM, "none", false, CryptoTone::Plain),
    ] {
        assert_eq!(
            crypto_tone(&agreed(kex, cipher, mac, strict)),
            tone,
            "{kex} {cipher} {mac} {strict}"
        );
    }
}
