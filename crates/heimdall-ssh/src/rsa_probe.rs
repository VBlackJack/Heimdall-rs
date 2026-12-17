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

//! The size in bits of an SSH server's RSA host key, read the way the C# `SecNumCloud` audit
//! reads it (`ReadRsaHostKeyBitsAsync`): a key exchange asking for RSA host keys only, the
//! key refused as soon as it arrives. Nobody signs in, nothing is trusted, nothing is
//! recorded: no trust file is read or written.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::Preferred;
use russh::client;
use russh::keys::ssh_key::public::RsaPublicKey;
use russh::keys::{Algorithm, HashAlg, PublicKeyOrCertificate};
use tokio::io::{AsyncRead, AsyncWrite};

/// The host key algorithms asked for: every RSA one, as the C# keeps `ssh-rsa` and
/// `rsa-sha2-*` only. The key is refused, so no SHA-1 signature is ever relied on.
const RSA_HOST_KEY_ALGORITHMS: [Algorithm; 3] = [
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    Algorithm::Rsa { hash: None },
];

/// Keeps the size of the RSA key the server presents, and refuses the key.
struct Reader {
    bits: Arc<Mutex<Option<u32>>>,
}

impl client::Handler for Reader {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        let bits = match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.key_data().rsa().map(RsaPublicKey::key_size)
            }
            PublicKeyOrCertificate::Certificate(_) => None,
        };
        if let Ok(mut slot) = self.bits.lock() {
            *slot = bits;
        }
        std::future::ready(Ok(false))
    }
}

/// The size in bits of the RSA host key of the server at the other end of `stream`; `None`
/// when the server has no RSA host key, refuses to offer it, or does not answer within
/// `timeout`. No credential is sent.
pub async fn rsa_host_key_bits<S>(stream: S, timeout: Duration) -> Option<u32>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let bits = Arc::new(Mutex::new(None));
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(timeout),
        preferred: Preferred {
            key: std::borrow::Cow::Borrowed(&RSA_HOST_KEY_ALGORITHMS),
            ..Preferred::DEFAULT
        },
        ..client::Config::default()
    });
    let handler = Reader { bits: bits.clone() };
    // The refused key ends the exchange: the size was kept before that, or not at all.
    let outcome =
        tokio::time::timeout(timeout, client::connect_stream(config, stream, handler)).await;
    if let Ok(Err(error)) = &outcome {
        log::debug!("ssh rsa host key probe ended: {error:?}");
    }
    bits.lock().ok().and_then(|slot| *slot)
}
