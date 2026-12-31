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

//! What a connection's key exchange agreed on: the algorithms' names and the server's
//! identification, read at each exchange, the first and every rekey.

use std::fmt;

use russh::compression::Compression;

/// The algorithms of a connection, and what its server says it is.
#[derive(Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// The server's identification string, as received: untrusted text.
    pub server: String,
    /// Key exchange.
    pub kex: String,
    /// Host key algorithm; a certificate shows as its plain algorithm.
    pub host_key: String,
    /// Cipher, the one russh keeps for both directions.
    pub cipher: String,
    /// MAC, client to server; unused under an AEAD cipher.
    pub client_mac: String,
    /// MAC, server to client; unused under an AEAD cipher.
    pub server_mac: String,
    /// Compression, client to server.
    pub client_compression: String,
    /// Compression, server to client.
    pub server_compression: String,
    /// Whether strict key exchange is in force, against Terrapin.
    pub strict_kex: bool,
}

// The server's identification is not written to a log.
impl fmt::Debug for Negotiated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Negotiated")
            .field("kex", &self.kex)
            .field("host_key", &self.host_key)
            .field("cipher", &self.cipher)
            .field("client_mac", &self.client_mac)
            .field("server_mac", &self.server_mac)
            .field("client_compression", &self.client_compression)
            .field("server_compression", &self.server_compression)
            .field("strict_kex", &self.strict_kex)
            .finish_non_exhaustive()
    }
}

impl Negotiated {
    pub(crate) fn new(names: &russh::Names, server: &[u8]) -> Self {
        Self {
            server: String::from_utf8_lossy(server).into_owned(),
            kex: names.kex.as_ref().to_owned(),
            host_key: names.key.as_str().to_owned(),
            cipher: names.cipher.as_ref().to_owned(),
            client_mac: names.client_mac.as_ref().to_owned(),
            server_mac: names.server_mac.as_ref().to_owned(),
            client_compression: compression_name(&names.client_compression).to_owned(),
            server_compression: compression_name(&names.server_compression).to_owned(),
            strict_kex: names.strict_kex(),
        }
    }
}

/// The wire name of `compression`.
fn compression_name(compression: &Compression) -> &'static str {
    match compression {
        Compression::None => "none",
        Compression::Zlib => "zlib",
        Compression::ZlibOpenSSH => "zlib@openssh.com",
    }
}
