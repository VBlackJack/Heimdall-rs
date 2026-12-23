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

//! An SSH agent that lists keys and certificates in the order it was given, signs for either,
//! and remembers what it was asked to sign.
//!
//! russh's own agent holds keys only. This one speaks the two messages a client needs, on a
//! Unix socket or, on Windows, a named pipe, so the agent tests run on both.
//!
//! It also holds security keys (FIDO/U2F), signing as a device does: over the SHA-256 of the
//! application, the flags, the counter and the SHA-256 of the data. What it answers, or how
//! long it waits, is a [`SignMode`]; no touch is needed, none is simulated.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heimdall_ssh::AgentSource;
use russh::keys::signature::Signer as _;
use russh::keys::ssh_encoding::Encode as _;
use russh::keys::ssh_key::Signature;
use russh::keys::ssh_key::private::{self, KeypairData};
use russh::keys::ssh_key::public::{self, KeyData};
use russh::keys::ssh_key::sha2::{Digest as _, Sha256};
use russh::keys::{Certificate, HashAlg, PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// Longest message the agent reads: a client asking for more is hanging up on it.
const MAX_MESSAGE_BYTES: usize = 256 * 1024;

/// `SSH_AGENT_FAILURE`.
const FAILURE: u8 = 5;
/// `SSH_AGENTC_REQUEST_IDENTITIES`.
const REQUEST_IDENTITIES: u8 = 11;
/// `SSH_AGENT_IDENTITIES_ANSWER`.
const IDENTITIES_ANSWER: u8 = 12;
/// `SSH_AGENTC_SIGN_REQUEST`.
const SIGN_REQUEST: u8 = 13;
/// `SSH_AGENT_SIGN_RESPONSE`.
const SIGN_RESPONSE: u8 = 14;
/// `SSH_AGENT_RSA_SHA2_256`.
pub const FLAG_RSA_SHA2_256: u32 = 2;
/// `SSH_AGENT_RSA_SHA2_512`.
pub const FLAG_RSA_SHA2_512: u32 = 4;

/// Fixed handle of the security keys the tests make: a device finds its key by it.
const KEY_HANDLE: &[u8] = b"fake-key-handle";

/// Where a log of what happened, across the agent and the prompter, is kept.
pub type EventLog = Arc<Mutex<Vec<&'static str>>>;

/// What the agent does with a sign request, once it has noted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignMode {
    /// Signs.
    Answer,
    /// Fails, as an agent that cannot sign does.
    Refuse,
    /// Never answers, as a security key nobody touches.
    Hang,
    /// Signs after this long, as a user taking a while to touch the key.
    Delay(Duration),
}

/// How the agent behaves, beyond what it holds.
#[derive(Debug, Clone, Default)]
pub struct Behaviour {
    /// What it does with a sign request.
    pub sign: Option<SignMode>,
    /// Never answers the request for its keys.
    pub silent_listing: bool,
    /// Where it writes "sign-request" when one arrives, to be told from what a prompter saw.
    pub log: Option<EventLog>,
    /// Stops listing its first entry once it was asked for its keys this many times, as an
    /// agent whose key was removed between two listings.
    pub forget_first_after_listings: Option<usize>,
}

/// What the agent holds: a key listed as a plain public key, or a key listed through its
/// certificate (signed for with the key the certificate certifies), or a security key.
pub struct Entry {
    key: Box<PrivateKey>,
    certificate: Option<Box<Certificate>>,
    security_key: Option<SecurityKey>,
}

/// A security key: a device key that signs the way FIDO does.
struct SecurityKey {
    public: PublicKey,
    flags: u8,
    counter: u32,
}

/// The public half of a security key whose device key is `device`, held for `application`,
/// and its private half as an OpenSSH key file holds it: only a handle, never the secret.
///
/// # Panics
///
/// When `device` is neither an Ed25519 nor an ECDSA P-256 key.
pub fn security_key_pair(
    device: &PrivateKey,
    application: &str,
    flags: u8,
) -> (PublicKey, PrivateKey) {
    match device.public_key().key_data() {
        KeyData::Ed25519(device_public) => {
            let public = public::SkEd25519::new(*device_public, application);
            let file = private::SkEd25519::new(public.clone(), flags, KEY_HANDLE).expect("handle");
            (
                PublicKey::from(KeyData::SkEd25519(public)),
                PrivateKey::new(KeypairData::SkEd25519(file), "").expect("security key file"),
            )
        }
        KeyData::Ecdsa(public::EcdsaPublicKey::NistP256(point)) => {
            let public = public::SkEcdsaSha2NistP256::new(*point, application);
            let file = private::SkEcdsaSha2NistP256::new(public.clone(), flags, KEY_HANDLE)
                .expect("handle");
            (
                PublicKey::from(KeyData::SkEcdsaSha2NistP256(public)),
                PrivateKey::new(KeypairData::SkEcdsaSha2NistP256(file), "")
                    .expect("security key file"),
            )
        }
        _ => panic!("an Ed25519 or ECDSA P-256 device key"),
    }
}

impl Entry {
    /// A key, listed as a plain public key.
    pub fn key(key: PrivateKey) -> Self {
        Self {
            key: Box::new(key),
            certificate: None,
            security_key: None,
        }
    }

    /// A security key, listed as a plain public key of its `sk-` type, signing with `device`
    /// over what a device signs, with these `flags` and this `counter`.
    pub fn security_key(device: PrivateKey, application: &str, flags: u8, counter: u32) -> Self {
        let (public, _file) = security_key_pair(&device, application, flags);
        Self {
            key: Box::new(device),
            certificate: None,
            security_key: Some(SecurityKey {
                public,
                flags,
                counter,
            }),
        }
    }

    /// A security key listed through `certificate`, which certifies its public key, signing
    /// as a device does.
    pub fn certified_security_key(
        device: PrivateKey,
        application: &str,
        flags: u8,
        counter: u32,
        certificate: Certificate,
    ) -> Self {
        Self {
            certificate: Some(Box::new(certificate)),
            ..Self::security_key(device, application, flags, counter)
        }
    }

    /// The public key the agent lists for it, whatever lists it: what a server authorizes.
    pub fn public(&self) -> PublicKey {
        match &self.security_key {
            Some(security_key) => security_key.public.clone(),
            None => self.key.public_key().clone(),
        }
    }

    /// A certificate, listed as such, signed for with `key`.
    pub fn certified(certificate: Certificate, key: PrivateKey) -> Self {
        Self {
            key: Box::new(key),
            certificate: Some(Box::new(certificate)),
            security_key: None,
        }
    }

    fn blob(&self) -> Vec<u8> {
        match &self.certificate {
            Some(certificate) => certificate.to_bytes().expect("certificate blob"),
            None => self.public().to_bytes().expect("key blob"),
        }
    }

    fn key_ref(&self) -> &PrivateKey {
        &self.key
    }
}

/// A request to sign, as the agent received it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignRequest {
    /// The key or certificate blob the client named.
    pub blob: Vec<u8>,
    /// The signature flags.
    pub flags: u32,
}

struct State {
    entries: Vec<Entry>,
    behaviour: Behaviour,
    requests: Mutex<Vec<SignRequest>>,
    /// How many times the agent was asked for its keys.
    listings: AtomicUsize,
}

/// A running agent.
pub struct FakeAgent {
    /// Where to reach it.
    pub source: AgentSource,
    state: Arc<State>,
}

impl FakeAgent {
    /// Every sign request received so far, in order.
    pub fn sign_requests(&self) -> Vec<SignRequest> {
        self.state.requests.lock().expect("requests").clone()
    }
}

/// Starts an agent in `dir` listing `entries` in this order.
pub fn start(dir: &Path, entries: Vec<Entry>) -> FakeAgent {
    start_with(dir, entries, Behaviour::default())
}

/// Starts an agent that lists `entries` and refuses to sign anything.
pub fn start_refusing(dir: &Path, entries: Vec<Entry>) -> FakeAgent {
    start_signing(dir, entries, SignMode::Refuse)
}

/// Starts an agent that lists `entries` and answers sign requests as `mode` says.
pub fn start_signing(dir: &Path, entries: Vec<Entry>, mode: SignMode) -> FakeAgent {
    start_with(
        dir,
        entries,
        Behaviour {
            sign: Some(mode),
            ..Behaviour::default()
        },
    )
}

/// Starts an agent that lists `entries` and behaves as `behaviour` says.
pub fn start_with(dir: &Path, entries: Vec<Entry>, behaviour: Behaviour) -> FakeAgent {
    let state = Arc::new(State {
        entries,
        behaviour,
        requests: Mutex::new(Vec::new()),
        listings: AtomicUsize::new(0),
    });
    let source = listen(dir, state.clone());
    FakeAgent { source, state }
}

#[cfg(unix)]
fn listen(dir: &Path, state: Arc<State>) -> AgentSource {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let socket = dir.join(format!(
        "fake-agent-{}.sock",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let listener = tokio::net::UnixListener::bind(&socket).expect("bind agent socket");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream, state.clone()));
        }
    });
    AgentSource::Path(socket)
}

#[cfg(windows)]
fn listen(_dir: &Path, state: Arc<State>) -> AgentSource {
    use tokio::net::windows::named_pipe::ServerOptions;

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = format!(
        r"\\.\pipe\heimdall-fake-agent-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .expect("create agent pipe");
    let pipe = name.clone();
    tokio::spawn(async move {
        loop {
            if server.connect().await.is_err() {
                return;
            }
            let Ok(next) = ServerOptions::new().create(&pipe) else {
                return;
            };
            let connected = std::mem::replace(&mut server, next);
            tokio::spawn(serve(connected, state.clone()));
        }
    });
    AgentSource::Path(name.into())
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, state: Arc<State>) {
    loop {
        let mut length = [0; 4];
        if stream.read_exact(&mut length).await.is_err() {
            return;
        }
        let Ok(size) = usize::try_from(u32::from_be_bytes(length)) else {
            return;
        };
        if size > MAX_MESSAGE_BYTES {
            return;
        }
        let mut body = vec![0; size];
        if stream.read_exact(&mut body).await.is_err() {
            return;
        }
        let reply = state.answer(&body).await;
        let mut framed = u32::try_from(reply.len())
            .expect("reply length")
            .to_be_bytes()
            .to_vec();
        framed.extend(reply);
        if stream.write_all(&framed).await.is_err() {
            return;
        }
    }
}

impl State {
    async fn answer(&self, body: &[u8]) -> Vec<u8> {
        match body.split_first() {
            Some((&REQUEST_IDENTITIES, _)) => {
                if self.behaviour.silent_listing {
                    std::future::pending::<()>().await;
                }
                self.identities()
            }
            Some((&SIGN_REQUEST, rest)) => self.sign_after_waiting(rest).await,
            _ => vec![FAILURE],
        }
    }

    /// A sign request, noted when it arrives and answered as the mode says.
    async fn sign_after_waiting(&self, rest: &[u8]) -> Vec<u8> {
        let mode = self.behaviour.sign.unwrap_or(SignMode::Answer);
        let Some(request) = self.note(rest) else {
            return vec![FAILURE];
        };
        match mode {
            SignMode::Refuse => return vec![FAILURE],
            SignMode::Hang => std::future::pending::<()>().await,
            SignMode::Delay(wait) => tokio::time::sleep(wait).await,
            SignMode::Answer => {}
        }
        self.sign(&request).unwrap_or_else(|| vec![FAILURE])
    }

    fn note(&self, mut rest: &[u8]) -> Option<(Vec<u8>, Vec<u8>, u32)> {
        let blob = take_string(&mut rest)?.to_vec();
        let data = take_string(&mut rest)?.to_vec();
        let flags = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?);
        self.requests.lock().expect("requests").push(SignRequest {
            blob: blob.clone(),
            flags,
        });
        if let Some(log) = &self.behaviour.log {
            log.lock().expect("log").push("sign-request");
        }
        Some((blob, data, flags))
    }

    fn identities(&self) -> Vec<u8> {
        let asked = self.listings.fetch_add(1, Ordering::SeqCst);
        let forgotten = usize::from(
            self.behaviour
                .forget_first_after_listings
                .is_some_and(|listings| asked >= listings),
        );
        let listed = &self.entries[forgotten.min(self.entries.len())..];
        let mut reply = vec![IDENTITIES_ANSWER];
        reply.extend(u32::try_from(listed.len()).expect("count").to_be_bytes());
        for entry in listed {
            put_string(&mut reply, &entry.blob());
            put_string(&mut reply, b"");
        }
        reply
    }

    fn sign(&self, (blob, data, flags): &(Vec<u8>, Vec<u8>, u32)) -> Option<Vec<u8>> {
        let entry = self.entries.iter().find(|entry| entry.blob() == *blob)?;
        let hash = match *flags {
            FLAG_RSA_SHA2_256 => Some(HashAlg::Sha256),
            FLAG_RSA_SHA2_512 => Some(HashAlg::Sha512),
            _ => None,
        };
        let signature = match (&entry.security_key, entry.key_ref().key_data()) {
            (Some(security_key), _) => device_signature(entry, security_key, data)?,
            (None, KeypairData::Rsa(pair)) => (pair, hash).try_sign(data).ok()?,
            (None, _) => entry.key_ref().try_sign(data).ok()?,
        };
        let mut encoded = Vec::new();
        signature.encode(&mut encoded).ok()?;
        let mut reply = vec![SIGN_RESPONSE];
        put_string(&mut reply, &encoded);
        Some(reply)
    }
}

/// What a FIDO device signs: the SHA-256 of the application, the flags, the counter and the
/// SHA-256 of the data, with the device key; the flags and counter follow the signature.
fn device_signature(entry: &Entry, security_key: &SecurityKey, data: &[u8]) -> Option<Signature> {
    let application = match security_key.public.key_data() {
        KeyData::SkEd25519(key) => key.application(),
        KeyData::SkEcdsaSha2NistP256(key) => key.application(),
        _ => return None,
    };
    let mut trailer = vec![security_key.flags];
    trailer.extend(security_key.counter.to_be_bytes());
    let mut signed = Sha256::digest(application).to_vec();
    signed.extend(&trailer);
    signed.extend(Sha256::digest(data));
    let device = entry.key_ref().try_sign(&signed).ok()?;
    let mut bytes = device.as_bytes().to_vec();
    bytes.extend(trailer);
    Signature::new(security_key.public.algorithm(), bytes).ok()
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(
        u32::try_from(bytes.len())
            .expect("string length")
            .to_be_bytes(),
    );
    out.extend(bytes);
}

fn take_string<'a>(buffer: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = buffer.split_first_chunk::<4>()?;
    let (string, rest) =
        rest.split_at_checked(usize::try_from(u32::from_be_bytes(*length)).ok()?)?;
    *buffer = rest;
    Some(string)
}
