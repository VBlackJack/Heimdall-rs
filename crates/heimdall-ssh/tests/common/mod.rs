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

//! In-process SSH server and scripted prompter for the heimdall-ssh tests.

#![allow(dead_code)]
// The test server answers synchronously; `async fn` keeps its handler readable next to the
// trait it implements, where `std::future::ready` wrappers would only add noise.
#![allow(clippy::unused_async_trait_impl)]

use std::borrow::Cow;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_ssh::{
    ConnectOptions, KeyboardInteractiveQuestion, PassphraseQuestion, PasswordQuestion, Prompter,
    Secret, SecurityKeyTouch, UsernameQuestion,
};
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::{Algorithm, Certificate, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, PublicKeyOffer, Response, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Preferred};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

pub mod fake_agent;

pub const USER: &str = "tester";
pub const PASSWORD: &str = "correct horse";
pub const FIXTURE_PASSPHRASE: &str = "fixture-passphrase";
pub const LOOPBACK: &str = "127.0.0.1";
/// Sent by a test to make the server end the shell with its configured exit status.
pub const EXIT_COMMAND: &[u8] = b"exit\n";

/// What makes the server drop the connection at once, without closing the session.
pub const DROP_COMMAND: &[u8] = b"drop\n";

/// What makes the server say the shell's exit status, then drop the connection without
/// closing the session.
pub const EXIT_THEN_DROP_COMMAND: &[u8] = b"exit-drop\n";

/// Subsystem the test server accepts.
pub const SUBSYSTEM_ACCEPTED: &str = "sftp";

/// Subsystem the test server never answers.
pub const SUBSYSTEM_SILENT: &str = "silent";
/// Upper bound for any single test step; generous, it only catches hangs.
/// A command the server refuses to run.
pub const COMMAND_REFUSED: &str = "refuse";

/// A command that, once its input ends, writes it back on its output, writes
/// [`COMMAND_ERROR`] on its error stream, and exits with the spec's status.
pub const COMMAND_ECHO: &str = "echo";

/// What [`COMMAND_ECHO`] writes on its error stream.
pub const COMMAND_ERROR: &[u8] = b"on stderr";

/// A command that, once its input ends, writes [`FLOOD_BYTES`] bytes and exits with no
/// status.
pub const COMMAND_FLOOD: &str = "flood";

/// How much [`COMMAND_FLOOD`] writes: well past what a reader keeps.
pub const FLOOD_BYTES: usize = 256 * 1024;

/// A command that never ends.
pub const COMMAND_HANG: &str = "hang";

/// A POSIX shell reading its script on its input: this computer's own `sh`, run on its own
/// file system, as a server's would be.
pub const COMMAND_SHELL: &str = "sh -s";

pub const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// Server-side delay after a refused attempt; small so tests stay fast.
const AUTH_REJECTION_TIME: Duration = Duration::from_millis(10);

/// The fixtures, found from any crate of the workspace that includes this module.
pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("heimdall-ssh")
        .join("tests")
        .join("fixtures")
}

pub fn client_key_path(name: &str) -> PathBuf {
    fixtures().join("keys").join(name)
}

pub fn client_public_key(name: &str) -> PublicKey {
    let text = std::fs::read_to_string(client_key_path(&format!("{name}.pub"))).expect("fixture");
    PublicKey::from_openssh(text.trim()).expect("valid public key")
}

pub fn host_private_key(name: &str) -> PrivateKey {
    let text = std::fs::read_to_string(fixtures().join("hostkeys").join(name)).expect("fixture");
    PrivateKey::from_openssh(text).expect("valid host key")
}

pub fn host_public_key(name: &str) -> PublicKey {
    host_private_key(name).public_key().clone()
}

/// One keyboard-interactive round: prompts with their echo flag and the expected answers.
#[derive(Clone, Debug, Default)]
pub struct KbdRound {
    pub prompts: Vec<(String, bool)>,
    pub expected: Vec<String>,
    /// Instructions sent with the prompts, often empty.
    pub instructions: String,
}

/// What the test server accepts and how it behaves.
#[derive(Clone, Debug)]
pub struct Spec {
    pub host_keys: Vec<&'static str>,
    pub methods: Vec<MethodKind>,
    pub password: Option<String>,
    pub kbd_rounds: Vec<KbdRound>,
    pub authorized: Vec<PublicKey>,
    pub max_auth_attempts: usize,
    pub exit_status: u32,
    /// Host key algorithms the server offers; also the signature algorithms it accepts.
    pub key_algorithms: Option<Vec<Algorithm>>,
    /// Closes a connection idle this long, authenticated or not, as OpenSSH's
    /// `LoginGraceTime` does before authentication.
    pub inactivity_timeout: Option<Duration>,
    /// Connects onward when a client asks, as a gateway does; off, as `AllowTcpForwarding no`.
    pub forwarding: bool,
    /// What it opens to the client once the shell starts, unasked.
    pub unasked: Unasked,
    /// Speaks only what an old appliance does: SHA-1 Diffie-Hellman, a CBC cipher,
    /// HMAC-SHA1.
    pub legacy_only: bool,
    /// The only key exchanges it offers, when set.
    pub kex: Option<Vec<russh::kex::Name>>,
    /// X11 channels it opens to the client once the shell starts, one after the other.
    pub x11_opens: Vec<X11Open>,
    /// Opens them once the client closed the shell instead.
    pub x11_on_close: bool,
    /// The certification authority whose user certificates it accepts: none, none accepted.
    pub trusted_user_ca: Option<PublicKey>,
    /// Keys it lets reach the signature check without authorizing them: the probe of a
    /// certificate names the certified key, which a server trusting only a CA does not list.
    /// What follows is told apart by [`Observed::attempts`].
    pub certified: Vec<PublicKey>,
    /// What a valid certificate is worth.
    pub certificates: CertificateMode,
    /// Host certificates it presents to a client that advertises their algorithms, for the
    /// host keys it holds. `key_algorithms`, when set, must include the families of these.
    pub host_certificates: Vec<Certificate>,
    /// Makes keyboard-interactive a first factor only, these methods listed after it.
    pub after_keyboard: Option<Vec<MethodKind>>,
    /// The methods listed once keyboard-interactive answers were refused, without partial
    /// success, when they are not the ones listed before.
    pub after_refused_keyboard: Option<Vec<MethodKind>>,
    /// The methods listed once a key reached the signature check and was refused, when
    /// they are not the ones listed before.
    pub after_refused_key: Option<Vec<MethodKind>>,
    /// Takes a key that is authorized as a first factor only, these methods listed after it.
    pub after_accepted_key: Option<Vec<MethodKind>>,
    /// What it lets in that it should not.
    pub lax: Lax,
    /// Where the keys it authorizes are read from.
    pub keys_from: KeysFrom,
    /// The home its commands run in; `None`, a temporary one of its own, never this
    /// computer's.
    pub home: Option<PathBuf>,
    /// What it does with a session channel asked for.
    pub sessions: Sessions,
}

/// What the test server does with a session channel a client asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sessions {
    /// Takes it.
    Open,
    /// Refuses the one of this number, the first being 1: it allows no more just then.
    Refused(usize),
    /// Never answers, neither taking nor refusing it.
    Silent,
    /// Takes it after this long.
    Late(Duration),
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            host_keys: vec!["host-ed25519"],
            methods: vec![
                MethodKind::PublicKey,
                MethodKind::KeyboardInteractive,
                MethodKind::Password,
            ],
            password: Some(PASSWORD.to_owned()),
            kbd_rounds: Vec::new(),
            authorized: Vec::new(),
            max_auth_attempts: 10,
            exit_status: 0,
            key_algorithms: None,
            inactivity_timeout: None,
            forwarding: false,
            unasked: Unasked::Nothing,
            legacy_only: false,
            kex: None,
            x11_opens: Vec::new(),
            x11_on_close: false,
            trusted_user_ca: None,
            certified: Vec::new(),
            certificates: CertificateMode::Login,
            host_certificates: Vec::new(),
            after_keyboard: None,
            after_refused_keyboard: None,
            after_refused_key: None,
            after_accepted_key: None,
            lax: Lax::Nothing,
            home: None,
            keys_from: KeysFrom::Spec,
            sessions: Sessions::Open,
        }
    }
}

/// Where the test server reads the keys it authorizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeysFrom {
    /// [`Spec::authorized`].
    Spec,
    /// `.ssh/authorized_keys` in its home, as it is at each sign-in.
    Home,
}

/// What the test server lets in that no server should.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lax {
    /// Nothing.
    Nothing,
    /// Every key, offered or signed with.
    AnyKey,
    /// The account, without asking for anything.
    NoAuthentication,
}

/// What a valid user certificate from the trusted authority is worth to the test server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateMode {
    /// A login.
    Login,
    /// The first factor only: the other methods come next.
    FirstFactor,
}

/// A public key authentication that reached the signature check, in the order they came.
#[derive(Debug, Clone)]
pub enum Attempt {
    /// A certificate, by its key identifier.
    Cert { key_id: String },
    /// A plain key.
    Key(PublicKey),
}

/// Keys are compared by their material: russh's `PublicKey` equality includes the comment,
/// which the fixtures carry and the wire does not.
impl PartialEq for Attempt {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Cert { key_id: left }, Self::Cert { key_id: right }) => left == right,
            (Self::Key(left), Self::Key(right)) => left.key_data() == right.key_data(),
            _ => false,
        }
    }
}

/// Channels the test server opens to a client that did not ask for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unasked {
    Nothing,
    /// An agent channel.
    Agent,
    /// One of every other kind a client never asks for.
    Channels,
}

/// The authorization protocol an X11 client presents.
pub const MIT_MAGIC_COOKIE: &[u8] = b"MIT-MAGIC-COOKIE-1";

/// The byte order bytes of an X11 setup message: most, then least significant byte first.
pub const X11_MSB_FIRST: u8 = b'B';
pub const X11_LSB_FIRST: u8 = b'l';

/// The X11 protocol version a client asks for.
pub const X11_MAJOR: u16 = 11;
pub const X11_MINOR: u16 = 0;

/// What an X11 channel sends after its setup message, as a program's requests.
pub const X11_CLIENT_BYTES: &[u8] = b"from-the-x11-program";

/// An X11 channel the server opens, as an X11 program on it would.
#[derive(Clone, Debug)]
pub enum X11Open {
    /// A setup in byte `order` presenting the cookie the client gave, under `name`.
    Given { order: u8, name: &'static [u8] },
    /// A setup presenting `data` as a `MIT-MAGIC-COOKIE-1` cookie.
    Other { data: Vec<u8> },
    /// The setup of [`X11Open::Given`], most significant byte first, cut after `keep` bytes.
    Cut { keep: usize },
    /// A header announcing an authorization name and data of these lengths, then the bytes.
    Oversize { name_length: u16, data_length: u16 },
    /// The cookie the client gave, its last byte changed, or with one byte more.
    Tampered { longer: bool },
    /// The setup of [`X11Open::Given`] and what follows it written at once, in one packet.
    Joined { order: u8 },
    /// Opened, then nothing sent and the channel kept open.
    Silent,
}

/// How a channel sends its setup and what follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sending {
    Apart,
    Joined,
    Nothing,
}

/// An X11 connection setup message: header, then the name and data, each padded to 4.
pub fn x11_setup(order: u8, name: &[u8], data: &[u8]) -> Vec<u8> {
    let encode = |value: u16| {
        if order == X11_MSB_FIRST {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let length = |bytes: &[u8]| u16::try_from(bytes.len()).expect("short");
    let mut message = vec![order, 0];
    for value in [X11_MAJOR, X11_MINOR, length(name), length(data)] {
        message.extend(encode(value));
    }
    message.extend([0, 0]);
    for field in [name, data] {
        message.extend(field);
        message.resize(message.len().next_multiple_of(4), 0);
    }
    message
}

impl X11Open {
    /// What the channel sends after its setup: nothing after a setup cut short.
    fn after(&self) -> &'static [u8] {
        if matches!(self, Self::Cut { .. } | Self::Silent) {
            &[]
        } else {
            X11_CLIENT_BYTES
        }
    }

    fn sending(&self) -> Sending {
        match self {
            Self::Joined { .. } => Sending::Joined,
            Self::Silent => Sending::Nothing,
            _ => Sending::Apart,
        }
    }

    /// The bytes this channel sends, `cookie` being the one the client gave.
    fn bytes(&self, cookie: &[u8]) -> Vec<u8> {
        match self {
            Self::Given { order, name } => x11_setup(*order, name, cookie),
            Self::Joined { order } => x11_setup(*order, MIT_MAGIC_COOKIE, cookie),
            Self::Silent => Vec::new(),
            Self::Tampered { longer } => {
                let mut data = cookie.to_vec();
                if *longer {
                    data.push(0);
                } else if let Some(last) = data.last_mut() {
                    *last ^= 1;
                }
                x11_setup(X11_MSB_FIRST, MIT_MAGIC_COOKIE, &data)
            }
            Self::Other { data } => x11_setup(X11_MSB_FIRST, MIT_MAGIC_COOKIE, data),
            Self::Cut { keep } => {
                let mut whole = x11_setup(X11_MSB_FIRST, MIT_MAGIC_COOKIE, cookie);
                whole.truncate(*keep);
                whole
            }
            Self::Oversize {
                name_length,
                data_length,
            } => {
                let mut header = vec![X11_MSB_FIRST, 0];
                for value in [X11_MAJOR, X11_MINOR, *name_length, *data_length] {
                    header.extend(value.to_be_bytes());
                }
                header.extend([0, 0]);
                header.extend(vec![b'n'; usize::from(*name_length)]);
                header.extend(vec![b'd'; usize::from(*data_length)]);
                header
            }
        }
    }
}

/// Sends the end of what `stream` writes, then reads what comes back until it closes.
async fn exchange_end(stream: &mut russh::ChannelStream<Msg>, reply: &mut Vec<u8>) {
    let _ = stream.shutdown().await;
    let _ = tokio::time::timeout(STEP_TIMEOUT, stream.read_to_end(reply)).await;
}

/// `text`, hexadecimal digits, as bytes; what is not hexadecimal ends it.
fn from_hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map_while(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// What the server observed, for assertions.
#[derive(Debug, Default, Clone)]
pub struct Observed {
    /// TCP connections the server accepted, whatever became of them.
    pub connections_opened: usize,
    /// Channels clients closed.
    pub channels_closed: usize,
    pub password_attempts: usize,
    /// Keys offered for public key authentication, accepted or not.
    pub publickey_offers: Vec<PublicKey>,
    /// Keys whose signature the server checked.
    pub publickey_checks: Vec<PublicKey>,
    /// The algorithm named by each offer of `publickey_offers`, in the same order.
    pub offered_algorithms: Vec<Algorithm>,
    /// Keys and certificates whose signature was valid and that the server judged, in order.
    pub attempts: Vec<Attempt>,
    pub kbd_answers: Vec<Vec<String>>,
    pub pty: Option<(String, u32, u32)>,
    pub resizes: Vec<(u32, u32)>,
    pub bytes_received: usize,
    /// Connections whose session ended, by disconnect or by the socket closing.
    pub connections_ended: usize,
    /// How each ended connection's session finished, as russh reported it.
    pub endings: Vec<String>,
    /// Where clients asked to be connected onward, accepted or not.
    pub forwards: Vec<(String, u32)>,
    /// Ports clients asked the server to listen on, accepted or not.
    pub listened: Vec<u32>,
    /// Forwarded channels the server opened back, by port, and whether the client took
    /// each: one on the port asked for, one on the next, never asked for.
    pub forwarded_opens: Vec<(u32, bool)>,
    /// What came through the forwarded channel the client took.
    pub forwarded_reply: Vec<u8>,
    /// Ports whose listening clients cancelled.
    pub cancelled: Vec<u32>,
    /// Shells whose client asked to forward its agent.
    pub agent_asked: usize,
    /// Agent channels the server opened, and whether the client took each.
    pub agent_opens: Vec<bool>,
    /// What the client's agent answered through the forwarded channel.
    pub agent_reply: Vec<u8>,
    /// Channels of kinds a client never asks for that the server opened, by kind, and
    /// whether the client took each.
    pub unasked_opens: Vec<(&'static str, bool)>,
    /// Each command run, and the input it was given.
    pub commands: Vec<(String, Vec<u8>)>,
    /// Signals clients sent to their commands.
    pub signals: Vec<String>,
    /// X11 requests: single connection, authorization protocol, cookie, screen.
    pub x11_requests: Vec<(bool, String, String, u32)>,
    /// X11 channels the server opened, whether the client took each, and what came back
    /// through it.
    pub x11_opens: Vec<(bool, Vec<u8>)>,
}

/// An agent request for the identities it holds: length 1, `SSH_AGENTC_REQUEST_IDENTITIES`.
pub const AGENT_REQUEST: &[u8] = &[0, 0, 0, 1, 11];

/// What the server sends through a forwarded channel the client takes.
pub const FORWARDED_GREETING: &[u8] = b"from-the-server\n";

pub struct TestServer {
    pub port: u16,
    pub observed: Arc<Mutex<Observed>>,
}

pub async fn start(spec: Spec) -> TestServer {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let observed = Arc::new(Mutex::new(Observed::default()));
    let mut preferred = Preferred::default();
    if let Some(kex) = &spec.kex {
        let mut offered = kex.clone();
        offered.extend([
            russh::kex::EXTENSION_SUPPORT_AS_SERVER,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]);
        preferred.kex = Cow::Owned(offered);
    }
    if let Some(algorithms) = &spec.key_algorithms {
        preferred.key = Cow::Owned(algorithms.clone());
    }
    if spec.legacy_only {
        preferred.kex = Cow::Owned(vec![
            russh::kex::DH_G14_SHA1,
            russh::kex::EXTENSION_SUPPORT_AS_SERVER,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]);
        preferred.cipher = Cow::Owned(vec![russh::cipher::AES_128_CBC]);
        preferred.mac = Cow::Owned(vec![russh::mac::HMAC_SHA1]);
    }
    let config = Arc::new(server::Config {
        keys: spec
            .host_keys
            .iter()
            .map(|name| host_private_key(name))
            .collect(),
        methods: MethodSet::from(spec.methods.as_slice()),
        certificates: spec.host_certificates.clone(),
        auth_rejection_time: AUTH_REJECTION_TIME,
        auth_rejection_time_initial: Some(Duration::ZERO),
        max_auth_attempts: spec.max_auth_attempts,
        inactivity_timeout: spec.inactivity_timeout,
        preferred,
        ..server::Config::default()
    });
    let temporary = match spec.home {
        Some(_) => None,
        None => Some(tempfile::tempdir().expect("a home")),
    };
    let home = Arc::new(ServerHome {
        path: spec
            .home
            .clone()
            .or_else(|| temporary.as_ref().map(|dir| dir.path().to_owned()))
            .expect("a home"),
        _temporary: temporary,
    });
    let spec = Arc::new(spec);
    let shared = observed.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            shared.lock().expect("observed").connections_opened += 1;
            let handler = Connection {
                spec: spec.clone(),
                observed: shared.clone(),
                kbd_round: 0,
                relayed: std::collections::HashSet::new(),
                commands: std::collections::HashMap::new(),
                x11_cookie: Vec::new(),
                shell: None,
                home: home.clone(),
                sessions: 0,
            };
            let config = config.clone();
            tokio::spawn(async move {
                let ended = handler.observed.clone();
                let outcome = match server::run_stream(config, stream, handler).await {
                    Ok(session) => format!("{:?}", session.await),
                    Err(error) => format!("setup: {error:?}"),
                };
                let mut observed = ended.lock().expect("observed");
                observed.connections_ended += 1;
                observed.endings.push(outcome);
            });
        }
    });
    TestServer { port, observed }
}

/// The home of the account the server runs commands for.
struct ServerHome {
    path: PathBuf,
    /// Removed once the server is.
    _temporary: Option<tempfile::TempDir>,
}

struct Connection {
    home: Arc<ServerHome>,
    spec: Arc<Spec>,
    observed: Arc<Mutex<Observed>>,
    kbd_round: usize,
    /// Channels relayed onward: their data goes to the relay, never to the echo.
    relayed: std::collections::HashSet<ChannelId>,
    /// Channels running a command: its name and the input given so far.
    commands: std::collections::HashMap<ChannelId, (String, Vec<u8>)>,
    /// The X11 cookie the client gave, as bytes.
    x11_cookie: Vec<u8>,
    /// The channel of the shell, once started.
    shell: Option<ChannelId>,
    /// Session channels asked for so far.
    sessions: usize,
}

fn reject() -> Auth {
    Auth::Reject {
        proceed_with_methods: None,
        partial_success: false,
    }
}

impl Connection {
    fn observe(&self, change: impl FnOnce(&mut Observed)) {
        change(&mut self.observed.lock().expect("observed"));
    }

    fn round(&self, index: usize) -> Auth {
        let round = &self.spec.kbd_rounds[index];
        Auth::Partial {
            name: Cow::Borrowed(""),
            instructions: Cow::Owned(round.instructions.clone()),
            prompts: Cow::Owned(
                round
                    .prompts
                    .iter()
                    .map(|(text, echo)| (Cow::Owned(text.clone()), *echo))
                    .collect(),
            ),
        }
    }

    /// Compares key material only: russh's `PublicKey` equality includes the comment, which
    /// the fixtures carry and the wire does not.
    fn is_authorized(&self, user: &str, key: &PublicKey) -> bool {
        let authorized = if self.spec.keys_from == KeysFrom::Home {
            keys_of(&self.home.path)
        } else {
            self.spec.authorized.clone()
        };
        user == USER
            && authorized
                .iter()
                .any(|authorized| authorized.key_data() == key.key_data())
    }

    /// Whether the key may reach the signature check.
    fn may_sign(&self, user: &str, key: &PublicKey) -> bool {
        self.spec.lax == Lax::AnyKey
            || self.is_authorized(user, key)
            || (user == USER
                && self
                    .spec
                    .certified
                    .iter()
                    .any(|certified| certified.key_data() == key.key_data()))
    }

    /// Judges a certificate whose signature and window russh already checked: a user
    /// certificate from the trusted authority, naming the user among its principals.
    fn check_certificate(&self, user: &str, cert: &Certificate) -> Auth {
        self.observe(|o| {
            o.attempts.push(Attempt::Cert {
                key_id: cert.key_id().to_owned(),
            });
        });
        let trusted = self
            .spec
            .trusted_user_ca
            .as_ref()
            .is_some_and(|ca| ca.key_data() == cert.signature_key());
        let named = cert
            .valid_principals()
            .iter()
            .any(|principal| principal == user);
        if user != USER || !trusted || cert.cert_type() != CertType::User || !named {
            return reject();
        }
        if self.spec.certificates == CertificateMode::FirstFactor {
            return Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(self.spec.methods.as_slice())),
                partial_success: true,
            };
        }
        Auth::Accept
    }

    fn check_key(&self, user: &str, key: &PublicKey) -> Auth {
        self.observe(|o| o.publickey_checks.push(key.clone()));
        let authorized = self.spec.lax == Lax::AnyKey || self.is_authorized(user, key);
        if let Some(methods) = self.spec.after_accepted_key.as_ref().filter(|_| authorized) {
            Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(methods.as_slice())),
                partial_success: true,
            }
        } else if authorized {
            Auth::Accept
        } else if let Some(methods) = &self.spec.after_refused_key {
            Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(methods.as_slice())),
                partial_success: false,
            }
        } else {
            reject()
        }
    }
}

impl Connection {
    /// Opens to the client, one after the other, a channel of each kind it never asks for,
    /// and records whether it took each.
    fn open_unasked(&self, session: &Session) {
        let handle = session.handle();
        let observed = self.observed.clone();
        tokio::spawn(async move {
            let record = |kind: &'static str, opened: bool| {
                observed
                    .lock()
                    .expect("observed")
                    .unasked_opens
                    .push((kind, opened));
            };
            record("session", handle.channel_open_session().await.is_ok());
            record("x11", handle.channel_open_x11(LOOPBACK, 0).await.is_ok());
            record(
                "direct-tcpip",
                handle
                    .channel_open_direct_tcpip(LOOPBACK, 22, LOOPBACK, 0)
                    .await
                    .is_ok(),
            );
            record(
                "direct-streamlocal",
                handle
                    .channel_open_direct_streamlocal("/tmp/socket")
                    .await
                    .is_ok(),
            );
            record(
                "forwarded-streamlocal",
                handle
                    .channel_open_forwarded_streamlocal("/tmp/socket")
                    .await
                    .is_ok(),
            );
        });
    }

    /// Opens to the client, one after the other, the X11 channels of the spec: each sends
    /// its setup, then [`X11_CLIENT_BYTES`] unless cut short, then its end, and records what
    /// comes back. A silent one is recorded at once and kept open until the test ends.
    fn open_x11(&self, session: &Session) {
        let handle = session.handle();
        let observed = self.observed.clone();
        let opens: Vec<(Vec<u8>, &'static [u8], Sending)> = self
            .spec
            .x11_opens
            .iter()
            .map(|open| (open.bytes(&self.x11_cookie), open.after(), open.sending()))
            .collect();
        tokio::spawn(async move {
            let mut held = Vec::new();
            for (bytes, after, sending) in opens {
                let opened = handle.channel_open_x11(LOOPBACK, 0).await;
                let took = opened.is_ok();
                let mut reply = Vec::new();
                if let Ok(channel) = opened {
                    let mut stream = channel.into_stream();
                    match sending {
                        Sending::Nothing => held.push(stream),
                        Sending::Joined => {
                            let mut whole = bytes;
                            whole.extend(after);
                            let _ = stream.write_all(&whole).await;
                            exchange_end(&mut stream, &mut reply).await;
                        }
                        Sending::Apart => {
                            let _ = stream.write_all(&bytes).await;
                            let _ = stream.write_all(after).await;
                            exchange_end(&mut stream, &mut reply).await;
                        }
                    }
                }
                observed
                    .lock()
                    .expect("observed")
                    .x11_opens
                    .push((took, reply));
            }
            if !held.is_empty() {
                std::future::pending::<()>().await;
            }
        });
    }

    /// Opens an agent channel to the client, sends [`AGENT_REQUEST`] and records the answer.
    fn open_agent(&self, session: &Session) {
        let handle = session.handle();
        let observed = self.observed.clone();
        tokio::spawn(async move {
            let opened = handle.channel_open_agent().await;
            observed
                .lock()
                .expect("observed")
                .agent_opens
                .push(opened.is_ok());
            if let Ok(channel) = opened {
                let mut stream = channel.into_stream();
                let _ = stream.write_all(AGENT_REQUEST).await;
                let mut length = [0; 4];
                if stream.read_exact(&mut length).await.is_ok() {
                    let mut body = vec![0; u32::from_be_bytes(length) as usize];
                    if stream.read_exact(&mut body).await.is_ok() {
                        let mut reply = length.to_vec();
                        reply.extend(body);
                        observed.lock().expect("observed").agent_reply = reply;
                    }
                }
            }
        });
    }
}

impl server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        if self.spec.lax == Lax::NoAuthentication {
            return Ok(Auth::Accept);
        }
        Ok(reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.observe(|o| o.password_attempts += 1);
        let accepted = user == USER && self.spec.password.as_deref() == Some(password);
        if accepted {
            return Ok(Auth::Accept);
        }
        // Behave like OpenSSH: password stays allowed after a wrong one. The russh server,
        // left to itself, removes it from the list (server/encrypted.rs:770 in 0.63.3).
        Ok(Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(self.spec.methods.as_slice())),
            partial_success: false,
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let key = offer.public_key;
        self.observe(|o| {
            o.publickey_offers.push(key.clone());
            o.offered_algorithms.push(offer.algorithm.clone());
        });
        Ok(if self.may_sign(user, key) {
            Auth::Accept
        } else {
            reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.observe(|o| o.attempts.push(Attempt::Key(key.public_key.clone())));
        Ok(self.check_key(user, key.public_key))
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> Result<Auth, Self::Error> {
        Ok(self.check_certificate(user, certificate))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if user != USER || self.spec.kbd_rounds.is_empty() {
            return Ok(reject());
        }
        let Some(response) = response else {
            self.kbd_round = 0;
            return Ok(self.round(0));
        };
        let answers: Vec<String> = response
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect();
        self.observe(|o| o.kbd_answers.push(answers.clone()));
        if answers != self.spec.kbd_rounds[self.kbd_round].expected {
            if let Some(methods) = &self.spec.after_refused_keyboard {
                return Ok(Auth::Reject {
                    proceed_with_methods: Some(MethodSet::from(methods.as_slice())),
                    partial_success: false,
                });
            }
            return Ok(reject());
        }
        self.kbd_round += 1;
        if self.kbd_round == self.spec.kbd_rounds.len() {
            if let Some(methods) = &self.spec.after_keyboard {
                return Ok(Auth::Reject {
                    proceed_with_methods: Some(MethodSet::from(methods.as_slice())),
                    partial_success: true,
                });
            }
            Ok(Auth::Accept)
        } else {
            Ok(self.round(self.kbd_round))
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.sessions += 1;
        match self.spec.sessions {
            Sessions::Silent => std::future::pending::<()>().await,
            Sessions::Late(delay) => tokio::time::sleep(delay).await,
            Sessions::Open | Sessions::Refused(_) => {}
        }
        if self.spec.sessions == Sessions::Refused(self.sessions) {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        } else {
            reply.accept().await;
        }
        Ok(())
    }

    /// Listens when forwarding is on, refuses otherwise. Listening, it opens a forwarded
    /// channel back on the port asked for, then on the next, never asked for, and records
    /// which the client took.
    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let asked = *port;
        self.observe(|o| o.listened.push(asked));
        if !self.spec.forwarding {
            return Ok(false);
        }
        let handle = session.handle();
        let address = address.to_owned();
        let observed = self.observed.clone();
        tokio::spawn(async move {
            for opened_port in [asked, asked + 1] {
                let opened = handle
                    .channel_open_forwarded_tcpip(address.clone(), opened_port, LOOPBACK, 0)
                    .await;
                observed
                    .lock()
                    .expect("observed")
                    .forwarded_opens
                    .push((opened_port, opened.is_ok()));
                if let Ok(channel) = opened {
                    let mut stream = channel.into_stream();
                    let _ = stream.write_all(FORWARDED_GREETING).await;
                    let mut reply = Vec::new();
                    let _ = stream.read_to_end(&mut reply).await;
                    observed.lock().expect("observed").forwarded_reply = reply;
                }
            }
        });
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        _address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.observe(|o| o.cancelled.push(port));
        Ok(true)
    }

    /// Connects onward and relays both ways when forwarding is on; refuses otherwise, as a
    /// gateway with forwarding off does.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.observe(|o| {
            o.forwards
                .push((host_to_connect.to_owned(), port_to_connect));
        });
        let target = u16::try_from(port_to_connect)
            .ok()
            .filter(|_| self.spec.forwarding);
        let Some(port) = target else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        match tokio::net::TcpStream::connect((host_to_connect, port)).await {
            Ok(mut onward) => {
                self.relayed.insert(channel.id());
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut onward).await;
                });
            }
            Err(_) => {
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            }
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _pixel_width: u32,
        _pixel_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.observe(|o| o.pty = Some((term.to_owned(), cols, rows)));
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.spec.unasked {
            Unasked::Nothing => {}
            Unasked::Agent => self.open_agent(session),
            Unasked::Channels => self.open_unasked(session),
        }
        self.shell = Some(channel);
        if !self.spec.x11_opens.is_empty() && !self.spec.x11_on_close {
            self.open_x11(session);
        }
        session.channel_success(channel)
    }

    /// The client closed a channel: when it is the shell and the spec says so, the X11
    /// channels are opened now.
    async fn channel_close(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.observe(|o| o.channels_closed += 1);
        if self.spec.x11_on_close && self.shell == Some(channel) {
            self.open_x11(session);
        }
        Ok(())
    }

    /// Records the request and takes it, keeping the cookie for the X11 channels it opens.
    async fn x11_request(
        &mut self,
        channel: ChannelId,
        single_connection: bool,
        protocol: &str,
        cookie: &str,
        screen: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.x11_cookie = from_hex(cookie);
        self.observe(|o| {
            o.x11_requests.push((
                single_connection,
                protocol.to_owned(),
                cookie.to_owned(),
                screen,
            ));
        });
        session.channel_success(channel)
    }

    /// Records the request and, as `sshd` does when a program asks the agent, opens the agent
    /// channel back and asks for the identities.
    async fn agent_request(
        &mut self,
        _channel: ChannelId,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.observe(|o| o.agent_asked += 1);
        self.open_agent(session);
        Ok(true)
    }

    /// `sftp` is accepted and echoes like the shell; `silent` gets no answer at all; any
    /// other name is refused.
    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match name {
            SUBSYSTEM_ACCEPTED => session.channel_success(channel),
            SUBSYSTEM_SILENT => Ok(()),
            _ => session.channel_failure(channel),
        }
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        if command == COMMAND_REFUSED {
            return session.channel_failure(channel);
        }
        self.commands.insert(channel, (command, Vec::new()));
        session.channel_success(channel)
    }

    /// The end of a command's input: it answers as its name says, and is recorded.
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some((command, input)) = self.commands.get(&channel).cloned() else {
            return Ok(());
        };
        self.observe(|o| o.commands.push((command.clone(), input.clone())));
        match command.as_str() {
            COMMAND_ECHO => {
                session.data(channel, input)?;
                session.extended_data(channel, 1, COMMAND_ERROR.to_vec())?;
                session.exit_status_request(channel, self.spec.exit_status)?;
            }
            COMMAND_FLOOD => session.data(channel, vec![b'x'; FLOOD_BYTES])?,
            COMMAND_SHELL => {
                let ran = run_shell(&input, &self.home.path);
                session.data(channel, ran.stdout)?;
                session.extended_data(channel, 1, ran.stderr)?;
                if let Some(code) = ran.status.code().and_then(|code| u32::try_from(code).ok()) {
                    session.exit_status_request(channel, code)?;
                }
            }
            _ => return Ok(()),
        }
        self.commands.remove(&channel);
        session.eof(channel)?;
        session.close(channel)
    }

    async fn signal(
        &mut self,
        _channel: ChannelId,
        signal: russh::Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.observe(|o| o.signals.push(format!("{signal:?}")));
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        cols: u32,
        rows: u32,
        _pixel_width: u32,
        _pixel_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.observe(|o| o.resizes.push((cols, rows)));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.relayed.contains(&channel) {
            return Ok(());
        }
        if let Some((_, input)) = self.commands.get_mut(&channel) {
            input.extend_from_slice(data);
            return Ok(());
        }
        self.observe(|o| o.bytes_received += data.len());
        if data == DROP_COMMAND {
            return Err(russh::Error::Disconnect);
        }
        if data == EXIT_THEN_DROP_COMMAND {
            session.exit_status_request(channel, self.spec.exit_status)?;
            // The status reaches the client first; the connection goes a moment later, the
            // session never closed.
            let handle = session.handle();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = handle
                    .disconnect(
                        russh::Disconnect::ByApplication,
                        String::new(),
                        String::new(),
                    )
                    .await;
            });
            return Ok(());
        }
        if data == EXIT_COMMAND {
            session.exit_status_request(channel, self.spec.exit_status)?;
            session.close(channel)?;
            return Ok(());
        }
        session.data(channel, data.to_vec())
    }
}

/// The keys of `.ssh/authorized_keys` under `home`, as it is now.
fn keys_of(home: &Path) -> Vec<PublicKey> {
    let text = std::fs::read_to_string(home.join(".ssh/authorized_keys")).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let mut words = line
                .split_whitespace()
                .skip_while(|w| !w.starts_with("ssh-"));
            let key = format!("{} {}", words.next()?, words.next()?);
            PublicKey::from_openssh(&key).ok()
        })
        .collect()
}

/// Runs `script` with this computer's `sh`, as [`COMMAND_SHELL`] does on the server.
fn run_shell(script: &[u8], home: &Path) -> std::process::Output {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut child = Command::new("sh")
        .arg("-s")
        .env("HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sh");
    let mut input = child.stdin.take().expect("stdin");
    input.write_all(script).expect("script");
    drop(input);
    child.wait_with_output().expect("ran")
}

/// Answers questions from queues filled by the test; an empty queue answers "cancel".
#[derive(Default)]
pub struct ScriptedPrompter {
    pub username: Option<String>,
    pub passwords: Mutex<VecDeque<Option<String>>>,
    pub passphrases: Mutex<VecDeque<Option<String>>>,
    pub kbd: Mutex<VecDeque<Option<Vec<String>>>>,
    /// Every question asked, in order: "username", "password", "passphrase", "kbd".
    pub asked: Mutex<Vec<&'static str>>,
    /// Every password question asked, in order.
    pub password_questions: Mutex<Vec<PasswordQuestion>>,
    /// Never answer, to test deadlines and cancellation.
    pub hang: bool,
    /// Wait this long before each answer, as a user slow to type.
    pub delay: Duration,
    /// Every touch notice, in order: `Some` when a security key waits, `None` when it no
    /// longer does.
    pub touches: Mutex<Vec<Option<SecurityKeyTouch>>>,
    /// Where "touch" and "touch-done" are written as the notices come, to be put in order
    /// with what an agent saw.
    pub events: Option<fake_agent::EventLog>,
}

impl ScriptedPrompter {
    pub fn passwords(values: &[&str]) -> Self {
        Self {
            passwords: Mutex::new(values.iter().map(|v| Some((*v).to_owned())).collect()),
            ..Self::default()
        }
    }

    pub fn passphrases(values: &[&str]) -> Self {
        Self {
            passphrases: Mutex::new(values.iter().map(|v| Some((*v).to_owned())).collect()),
            ..Self::default()
        }
    }

    pub fn asked(&self) -> Vec<&'static str> {
        self.asked.lock().expect("asked").clone()
    }

    /// Writes the touch notices to `events`.
    pub fn logging_to(mut self, events: fake_agent::EventLog) -> Self {
        self.events = Some(events);
        self
    }

    /// The touch notices so far.
    pub fn touches(&self) -> Vec<Option<SecurityKeyTouch>> {
        self.touches.lock().expect("touches").clone()
    }

    async fn answer<T>(&self, kind: &'static str, next: Option<T>) -> Option<T> {
        self.asked.lock().expect("asked").push(kind);
        if self.hang {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(self.delay).await;
        next
    }
}

fn pop<T>(queue: &Mutex<VecDeque<Option<T>>>) -> Option<T> {
    queue.lock().expect("queue").pop_front().flatten()
}

impl Prompter for ScriptedPrompter {
    async fn username(&self, _question: UsernameQuestion) -> Option<String> {
        let next = self.username.clone();
        self.answer("username", next).await
    }

    async fn password(&self, question: PasswordQuestion) -> Option<Secret> {
        self.password_questions
            .lock()
            .expect("password questions")
            .push(question);
        let next = pop(&self.passwords).map(Secret::new);
        self.answer("password", next).await
    }

    async fn key_passphrase(&self, _question: PassphraseQuestion) -> Option<Secret> {
        let next = pop(&self.passphrases).map(Secret::new);
        self.answer("passphrase", next).await
    }

    async fn keyboard_interactive(
        &self,
        _question: KeyboardInteractiveQuestion,
    ) -> Option<Vec<Secret>> {
        let next = pop(&self.kbd).map(|answers| answers.into_iter().map(Secret::new).collect());
        self.answer("kbd", next).await
    }

    fn security_key_touch(&self, touch: Option<SecurityKeyTouch>) {
        if let Some(events) = &self.events {
            events.lock().expect("events").push(if touch.is_some() {
                "touch"
            } else {
                "touch-done"
            });
        }
        self.touches.lock().expect("touches").push(touch);
    }
}

pub fn profile(port: u16, key: Option<&str>) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new("test"),
        name: "test".to_owned(),
        group: None,
        host: LOOPBACK.to_owned(),
        port,
        username: Some(USER.to_owned()),
        key_path: key.map(client_key_path),
        gateway: None,
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: Vec::new(),
        forwards: heimdall_core::profile::Forwards::default(),
        post_connect: heimdall_core::post_connect::PostConnect::default(),
        forward_agent: false,
        compression: false,
        sftp: false,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: heimdall_core::profile::SshMode::Embedded,
        x11_forwarding: false,
        remote_os: heimdall_core::profile::RemoteOs::Auto,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

/// Options with a fresh `known_hosts` that already trusts `host_key` for the server.
pub fn options_trusting(dir: &Path, port: u16, host_key: &str) -> ConnectOptions {
    let options = options_empty(dir);
    heimdall_ssh::KnownHosts::new(&options.known_hosts)
        .learn(LOOPBACK, port, &host_public_key(host_key))
        .expect("learn");
    options
}

/// Options with an empty `known_hosts` and no agent.
pub fn options_empty(dir: &Path) -> ConnectOptions {
    let mut options = ConnectOptions::new(dir.join("known_hosts"));
    options.agent = heimdall_ssh::AgentSource::Disabled;
    options
}
