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

//! How the algorithms of an SSH session are to be shown: amber for weak ones, green for a
//! post-quantum key exchange, no colour otherwise.

use heimdall_core::tools::ssh_server_audit::{KexInitSnapshot, Rating, evaluate};
use heimdall_ssh::Negotiated;

/// The colour of a session's algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoTone {
    /// Nothing to say: acceptable and unknown names included.
    Plain,
    /// A post-quantum key exchange, and nothing weak.
    PostQuantum,
    /// A weak or insecure algorithm, or one Terrapin reaches.
    Weak,
}

/// Whether `cipher` authenticates its packets itself: the MAC negotiated is then not used.
#[must_use]
pub fn is_aead(cipher: &str) -> bool {
    cipher.contains("gcm") || cipher.contains("poly1305")
}

/// Whether `kex` is a hybrid post-quantum key exchange, by the audit tables.
#[must_use]
pub fn is_post_quantum(kex: &str) -> bool {
    let report = evaluate(&KexInitSnapshot {
        host: String::new(),
        port: 0,
        server_banner: String::new(),
        key_exchange: vec![kex.to_owned()],
        host_keys: Vec::new(),
        encryption_c2s: Vec::new(),
        encryption_s2c: Vec::new(),
        mac_c2s: Vec::new(),
        mac_s2c: Vec::new(),
        compression_c2s: Vec::new(),
        compression_s2c: Vec::new(),
    });
    report
        .algorithms
        .iter()
        .any(|found| found.rating == Rating::PostQuantum)
}

/// The colour `agreed` is shown in, by the tables of the SSH server audit. Compression is
/// not rated.
#[must_use]
pub fn crypto_tone(agreed: &Negotiated) -> CryptoTone {
    let macs = |mac: &str| {
        if is_aead(&agreed.cipher) {
            Vec::new()
        } else {
            vec![mac.to_owned()]
        }
    };
    let report = evaluate(&KexInitSnapshot {
        host: String::new(),
        port: 0,
        server_banner: String::new(),
        key_exchange: vec![agreed.kex.clone()],
        host_keys: vec![agreed.host_key.clone()],
        encryption_c2s: vec![agreed.cipher.clone()],
        encryption_s2c: vec![agreed.cipher.clone()],
        mac_c2s: macs(&agreed.client_mac),
        mac_s2c: macs(&agreed.server_mac),
        compression_c2s: Vec::new(),
        compression_s2c: Vec::new(),
    });
    let rated = |wanted: Rating| report.algorithms.iter().any(|found| found.rating == wanted);
    // Without strict key exchange, Terrapin reaches these.
    let etm = agreed.client_mac.contains("-etm") || agreed.server_mac.contains("-etm");
    let terrapin = !agreed.strict_kex
        && (agreed.cipher.contains("chacha20-poly1305") || (agreed.cipher.contains("-cbc") && etm));
    if terrapin || rated(Rating::Weak) || rated(Rating::Insecure) {
        CryptoTone::Weak
    } else if is_post_quantum(&agreed.kex) {
        CryptoTone::PostQuantum
    } else {
        CryptoTone::Plain
    }
}
