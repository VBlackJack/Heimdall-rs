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

//! The keys the running agents hold, listed one by one with what is needed to remove them,
//! and their removal: the agent protocol's requests, framed here. russh's own remove-all
//! request sends no length, its listing fails whole on one unreadable key, and it reads a
//! refusal as an empty list.
//!
//! Nothing here logs a comment, a path or a pipe.

use std::fmt;
use std::time::Duration;

use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Certificate, PublicKey};
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::agent::{AGENT_REQUEST_TIMEOUT, Agent, bounded, fingerprint_of, name, places, reach};
use crate::options::AgentSource;

/// The messages of the agent protocol used here.
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const REMOVE_IDENTITY: u8 = 18;
const REMOVE_ALL_IDENTITIES: u8 = 19;

/// The longest reply read.
const MAX_REPLY_LEN: usize = 256 * 1024;

/// How the algorithm name of a certificate ends.
const CERTIFICATE_SUFFIX: &[u8] = b"-cert-v01@openssh.com";

/// What each level of certificate nesting carries in its algorithm name.
const CERTIFICATE_MARKER: &[u8] = b"-cert-v01@";

/// The most of those a blob may hold, as russh's own guard: ssh-key decodes a certificate
/// within a certificate without a limit, and a deep one overflows the stack.
const MAX_CERTIFICATE_NESTING: usize = 8;

/// Why an agent did not do what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AgentOpError {
    /// It answered that it would not.
    #[error("the agent refused")]
    Refused,
    /// It did not answer in time: whether it did it is not known.
    #[error("the agent did not answer in time")]
    TimedOut,
    /// It could not be reached, or the connection to it failed.
    #[error("the agent could not be reached")]
    Unreachable,
    /// The connection failed once the request was sent: whether it was done is not known.
    #[error("the connection to the agent was lost")]
    Lost,
    /// Its answer could not be read.
    #[error("the agent answered something else")]
    Protocol,
}

/// A key, or a certificate, an agent holds.
#[derive(Clone, PartialEq, Eq)]
pub struct LoadedKey {
    /// Its algorithm, as `ssh-ed25519`; a certificate's, the certified key's.
    pub kind: String,
    /// The OpenSSH SHA-256 fingerprint of the key.
    pub fingerprint: String,
    /// The comment the agent lists it with: the agent's own text, untrusted.
    pub comment: String,
    /// The blob the agent lists, which names it to be removed.
    pub blob: Vec<u8>,
    /// The public key as an `authorized_keys` line, without a comment.
    pub public_line: String,
    /// Whether it is a certificate.
    pub certificate: bool,
}

// The comment is not written to a log.
impl fmt::Debug for LoadedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedKey")
            .field("kind", &self.kind)
            .field("fingerprint", &self.fingerprint)
            .field("certificate", &self.certificate)
            .finish_non_exhaustive()
    }
}

/// An agent that answered, and what it listed.
#[derive(Clone, PartialEq, Eq)]
pub struct LoadedAgent {
    /// Its place among those of the source listed.
    pub place: usize,
    /// Its name, as [`crate::AgentSurvey::name`].
    pub name: String,
    /// What it holds, or why it did not say.
    pub keys: Result<Vec<LoadedKey>, AgentOpError>,
    /// How many of its entries could not be read.
    pub unreadable: usize,
}

// The name of a socket is part of a path: not written to a log.
impl fmt::Debug for LoadedAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedAgent")
            .field("place", &self.place)
            .field("keys", &self.keys)
            .field("unreadable", &self.unreadable)
            .finish_non_exhaustive()
    }
}

/// Every agent `source` designates that answers the connection, with what it holds.
pub async fn list_loaded(source: &AgentSource) -> Vec<LoadedAgent> {
    let mut found = Vec::new();
    for (index, place) in places(source).into_iter().enumerate() {
        if let Some(agent) = bounded(reach(&place)).await {
            found.push(listing(agent, index, name(&place), AGENT_REQUEST_TIMEOUT).await);
        }
    }
    found
}

/// Removes from the agent at `place` of `source` the identity it lists as `blob`.
///
/// # Errors
///
/// An [`AgentOpError`].
pub async fn remove_key(
    source: &AgentSource,
    place: usize,
    blob: &[u8],
) -> Result<(), AgentOpError> {
    let agent = agent_at(source, place).await?;
    remove_from(agent, blob, AGENT_REQUEST_TIMEOUT).await
}

/// Removes every identity of the agent at `place` of `source`.
///
/// # Errors
///
/// An [`AgentOpError`].
pub async fn clear(source: &AgentSource, place: usize) -> Result<(), AgentOpError> {
    let agent = agent_at(source, place).await?;
    done(&request(agent, &[REMOVE_ALL_IDENTITIES], AGENT_REQUEST_TIMEOUT).await?)
}

async fn agent_at(source: &AgentSource, place: usize) -> Result<Agent, AgentOpError> {
    let place = places(source)
        .into_iter()
        .nth(place)
        .ok_or(AgentOpError::Unreachable)?;
    bounded(reach(&place))
        .await
        .ok_or(AgentOpError::Unreachable)
}

async fn listing(agent: Agent, place: usize, name: String, limit: Duration) -> LoadedAgent {
    let listed = request(agent, &[REQUEST_IDENTITIES], limit)
        .await
        .and_then(|reply| identities(&reply));
    let (keys, unreadable) = match listed {
        Ok((keys, unreadable)) => (Ok(keys), unreadable),
        Err(error) => (Err(error), 0),
    };
    LoadedAgent {
        place,
        name,
        keys,
        unreadable,
    }
}

async fn remove_from(agent: Agent, blob: &[u8], limit: Duration) -> Result<(), AgentOpError> {
    let length = u32::try_from(blob.len()).map_err(|_| AgentOpError::Protocol)?;
    let mut body = vec![REMOVE_IDENTITY];
    body.extend_from_slice(&length.to_be_bytes());
    body.extend_from_slice(blob);
    done(&request(agent, &body, limit).await?)
}

/// What a request that only succeeds or not was answered.
fn done(reply: &[u8]) -> Result<(), AgentOpError> {
    match reply.first() {
        Some(&SUCCESS) => Ok(()),
        Some(&FAILURE) => Err(AgentOpError::Refused),
        _ => Err(AgentOpError::Protocol),
    }
}

/// Sends `body` to `agent`, length first, and reads its reply within `limit`. The agent is
/// used up: one left silent would be out of step.
async fn request(agent: Agent, body: &[u8], limit: Duration) -> Result<Vec<u8>, AgentOpError> {
    let length = u32::try_from(body.len()).map_err(|_| AgentOpError::Protocol)?;
    let mut frame = length.to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    let mut stream = agent.into_inner();
    let exchange = async {
        let unsent = |_| AgentOpError::Unreachable;
        let failed = |_| AgentOpError::Lost;
        stream.write_all(&frame).await.map_err(unsent)?;
        stream.flush().await.map_err(failed)?;
        let mut head = [0; 4];
        stream.read_exact(&mut head).await.map_err(failed)?;
        let length = usize::try_from(u32::from_be_bytes(head))
            .ok()
            .filter(|length| *length <= MAX_REPLY_LEN)
            .ok_or(AgentOpError::Protocol)?;
        let mut reply = vec![0; length];
        stream.read_exact(&mut reply).await.map_err(failed)?;
        Ok(reply)
    };
    tokio::time::timeout(limit, exchange)
        .await
        .unwrap_or(Err(AgentOpError::TimedOut))
}

/// The next length-prefixed string of `rest`.
fn string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, after) = rest.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    let (taken, after) = after.split_at_checked(length)?;
    *rest = after;
    Some(taken)
}

/// The identities of a listing's `reply`, and how many entries could not be read.
fn identities(reply: &[u8]) -> Result<(Vec<LoadedKey>, usize), AgentOpError> {
    let mut rest = match reply.split_first() {
        Some((&IDENTITIES_ANSWER, rest)) => rest,
        Some((&FAILURE, _)) => return Err(AgentOpError::Refused),
        _ => return Err(AgentOpError::Protocol),
    };
    let (count, after) = rest
        .split_first_chunk::<4>()
        .ok_or(AgentOpError::Protocol)?;
    rest = after;
    let mut keys = Vec::new();
    let mut unreadable = 0;
    for _ in 0..u32::from_be_bytes(*count) {
        let blob = string(&mut rest).ok_or(AgentOpError::Protocol)?;
        let comment = string(&mut rest).ok_or(AgentOpError::Protocol)?;
        match identity(blob, comment) {
            Some(key) => keys.push(key),
            None => unreadable += 1,
        }
    }
    Ok((keys, unreadable))
}

/// The entry of `blob`, or `None` when it cannot be read.
fn identity(blob: &[u8], comment: &[u8]) -> Option<LoadedKey> {
    // Before anything decodes it.
    let nesting = blob
        .windows(CERTIFICATE_MARKER.len())
        .filter(|window| *window == CERTIFICATE_MARKER)
        .count();
    if nesting > MAX_CERTIFICATE_NESTING {
        return None;
    }
    let certificate = string(&mut &*blob)?.ends_with(CERTIFICATE_SUFFIX);
    let data: KeyData = if certificate {
        Certificate::from_bytes(blob).ok()?.public_key().clone()
    } else {
        PublicKey::from_bytes(blob).ok()?.key_data().clone()
    };
    Some(LoadedKey {
        kind: data.algorithm().as_str().to_owned(),
        fingerprint: fingerprint_of(&data),
        comment: String::from_utf8_lossy(comment).into_owned(),
        blob: blob.to_vec(),
        public_line: PublicKey::from(data).to_openssh().ok()?,
        certificate,
    })
}

#[cfg(test)]
mod tests {
    use russh::keys::PrivateKey;
    use russh::keys::agent::client::AgentClient;
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use tokio::sync::oneshot;

    use super::*;

    const LIMIT: Duration = Duration::from_secs(5);

    fn framed(string: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(string.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(string);
        out
    }

    /// A fake agent answering one request with `reply`, or never; and the frame it read.
    fn fake(reply: Option<Vec<u8>>) -> (Agent, oneshot::Receiver<Vec<u8>>) {
        let (client, mut server) = tokio::io::duplex(MAX_REPLY_LEN);
        let (seen, read) = oneshot::channel();
        tokio::spawn(async move {
            let mut frame = vec![0; 4];
            server.read_exact(&mut frame).await.expect("length");
            let length = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
            frame.resize(4 + length as usize, 0);
            server.read_exact(&mut frame[4..]).await.expect("body");
            seen.send(frame).expect("wanted");
            match reply {
                Some(reply) => {
                    server.write_all(&framed(&reply)).await.expect("replied");
                }
                None => std::future::pending().await,
            }
        });
        (AgentClient::connect(client).dynamic(), read)
    }

    fn key() -> PublicKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[2; 32]))
            .public_key()
            .clone()
    }

    fn certificate_blob() -> Vec<u8> {
        let mut builder =
            Builder::new([0; 16], key().key_data().clone(), 0, u64::MAX).expect("builder");
        builder.cert_type(CertType::User).expect("type");
        builder.valid_principal("alice").expect("principal");
        builder
            .sign(&PrivateKey::from(Ed25519Keypair::from_seed(&[3; 32])))
            .expect("signed")
            .to_bytes()
            .expect("encoded")
    }

    #[tokio::test]
    async fn one_unreadable_entry_does_not_hide_the_others() {
        let plain = key().to_bytes().expect("encoded");
        let certificate = certificate_blob();
        let mut reply = vec![IDENTITIES_ANSWER, 0, 0, 0, 3];
        for (blob, comment) in [
            (&plain[..], "work"),
            (&framed(b"ssh-unknown")[..], "odd"),
            (&certificate[..], "cert"),
        ] {
            reply.extend(framed(blob));
            reply.extend(framed(comment.as_bytes()));
        }
        let (agent, read) = fake(Some(reply));
        let listed = listing(agent, 1, "agent".to_owned(), LIMIT).await;
        assert_eq!(read.await.expect("asked"), [0, 0, 0, 1, REQUEST_IDENTITIES]);
        assert_eq!(listed.unreadable, 1);
        let keys = listed.keys.expect("listed");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].comment, "work");
        assert_eq!(keys[0].blob, plain);
        assert!(keys[0].public_line.starts_with("ssh-ed25519 "));
        assert!(!keys[0].certificate);
        assert!(keys[1].certificate);
        assert_eq!(keys[1].blob, certificate);
        assert_eq!(
            keys[1].fingerprint, keys[0].fingerprint,
            "the certified key"
        );
        assert!(!format!("{keys:?}").contains("work"), "comment not logged");
    }

    #[tokio::test]
    async fn a_removal_names_the_blob_and_a_refusal_is_said() {
        let (agent, read) = fake(Some(vec![SUCCESS]));
        assert_eq!(remove_from(agent, b"blob", LIMIT).await, Ok(()));
        assert_eq!(
            read.await.expect("asked"),
            [
                0,
                0,
                0,
                9,
                REMOVE_IDENTITY,
                0,
                0,
                0,
                4,
                b'b',
                b'l',
                b'o',
                b'b'
            ]
        );
        let (agent, _read) = fake(Some(vec![FAILURE]));
        assert_eq!(
            remove_from(agent, b"blob", LIMIT).await,
            Err(AgentOpError::Refused)
        );
        let (agent, _read) = fake(Some(vec![FAILURE]));
        let listed = listing(agent, 0, String::new(), LIMIT).await;
        assert_eq!(listed.keys, Err(AgentOpError::Refused), "not an empty list");
    }

    #[tokio::test]
    async fn remove_all_is_framed_and_silence_times_out() {
        let (agent, read) = fake(Some(vec![SUCCESS]));
        let reply = request(agent, &[REMOVE_ALL_IDENTITIES], LIMIT).await;
        assert_eq!(reply.and_then(|reply| done(&reply)), Ok(()));
        assert_eq!(
            read.await.expect("asked"),
            [0, 0, 0, 1, REMOVE_ALL_IDENTITIES]
        );
        let (agent, _read) = fake(None);
        assert_eq!(
            remove_from(agent, b"blob", Duration::from_millis(50)).await,
            Err(AgentOpError::TimedOut)
        );
    }

    #[test]
    fn a_blob_naming_too_many_certificates_is_not_decoded() {
        let naming = |more: usize| {
            let mut builder =
                Builder::new([0; 16], key().key_data().clone(), 0, u64::MAX).expect("builder");
            builder.cert_type(CertType::User).expect("type");
            builder.valid_principal("alice").expect("principal");
            builder.key_id("-cert-v01@".repeat(more)).expect("key id");
            builder
                .sign(&PrivateKey::from(Ed25519Keypair::from_seed(&[3; 32])))
                .expect("signed")
                .to_bytes()
                .expect("encoded")
        };
        // The certificate's own name is one of them.
        assert!(identity(&naming(7), b"eight").is_some());
        assert!(identity(&naming(8), b"nine").is_none());
    }

    #[tokio::test]
    async fn a_connection_lost_after_the_request_leaves_the_outcome_unknown() {
        let (client, mut server) = tokio::io::duplex(MAX_REPLY_LEN);
        tokio::spawn(async move {
            let mut frame = [0; 13];
            server.read_exact(&mut frame).await.expect("asked");
        });
        let agent = AgentClient::connect(client).dynamic();
        assert_eq!(
            remove_from(agent, b"blob", LIMIT).await,
            Err(AgentOpError::Lost)
        );
    }
}
