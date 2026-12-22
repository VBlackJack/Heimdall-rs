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

use std::borrow::Cow;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use russh::Preferred;
use russh::client;
use russh::keys::ssh_key::public::RsaPublicKey;
use russh::keys::{Algorithm, HashAlg, PublicKeyOrCertificate};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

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

/// The exact size in bits of an RSA modulus: its significant bytes, less the leading zero
/// bits of the first (a 2047-bit key is not rounded up to 2048).
pub(crate) fn modulus_bits(rsa: &RsaPublicKey) -> Option<u32> {
    let bytes = rsa.n().as_positive_bytes()?;
    let first = *bytes.first()?;
    u32::try_from(bytes.len())
        .ok()?
        .checked_mul(8)?
        .checked_sub(first.leading_zeros())
}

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
                key.key_data().rsa().and_then(modulus_bits)
            }
            PublicKeyOrCertificate::Certificate(_) => None,
        };
        if let Ok(mut slot) = self.bits.lock() {
            *slot = bits;
        }
        std::future::ready(Ok(false))
    }
}

/// A stream that fails once its deadline passes, whatever the other end does: russh runs the
/// session on a task of its own that outlives the caller's timeout, and a server that keeps
/// sending `SSH_MSG_IGNORE` would keep it alive; the failed read ends it.
struct Deadline<S> {
    inner: S,
    sleep: Pin<Box<Sleep>>,
}

impl<S> Deadline<S> {
    fn expired(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.sleep.as_mut().poll(cx).is_ready() {
            Err(io::Error::new(io::ErrorKind::TimedOut, "probe deadline"))
        } else {
            Ok(())
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Deadline<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(error) = self.expired(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Deadline<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(error) = self.expired(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.expired(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The size in bits of the RSA host key of the server at the other end of `stream`; `None`
/// when the server has no RSA host key, refuses to offer it, or does not answer within
/// `timeout`, after which the connection is closed. No credential is sent.
pub async fn rsa_host_key_bits<S>(stream: S, timeout: Duration) -> Option<u32>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let bits = Arc::new(Mutex::new(None));
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(timeout),
        preferred: Preferred {
            key: Cow::Borrowed(&RSA_HOST_KEY_ALGORITHMS),
            ..Preferred::DEFAULT
        },
        ..client::Config::default()
    });
    let handler = Reader { bits: bits.clone() };
    let stream = Deadline {
        inner: stream,
        sleep: Box::pin(tokio::time::sleep(timeout)),
    };
    // The refused key ends the exchange: the size was kept before that, or not at all.
    let outcome =
        tokio::time::timeout(timeout, client::connect_stream(config, stream, handler)).await;
    match outcome {
        // The refusal of the key is the normal end: nothing to say.
        Ok(Err(russh::Error::UnknownKey) | Ok(_)) => {}
        // Only a fixed kind is logged: the error carries what the server sent.
        Ok(Err(russh::Error::NoCommonAlgo { .. })) => {
            log::debug!("ssh rsa host key probe ended: no common algorithm");
        }
        Ok(Err(_)) => log::debug!("ssh rsa host key probe ended: failed"),
        Err(_) => log::debug!("ssh rsa host key probe ended: timed out"),
    }
    bits.lock().ok().and_then(|slot| *slot)
}
