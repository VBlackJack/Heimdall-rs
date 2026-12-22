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

//! Logging in with a security key (FIDO/U2F) through an SSH agent: the notice while the key
//! waits for its touch, the bounds on that wait, the fourth agent key, and a key file that
//! names a security key. No hardware: the agent in `common::fake_agent` signs as a device
//! does, at once, after a delay, or never.
//!
//! Every test names its agent: none reaches the machine's own.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::fake_agent::{self, Behaviour, Entry, EventLog, SignMode, security_key_pair};
use common::{
    Attempt, FIXTURE_PASSPHRASE, LOOPBACK, PASSWORD, STEP_TIMEOUT, ScriptedPrompter, Spec, USER,
    host_private_key, options_trusting, profile, start,
};
use heimdall_ssh::{AgentSource, ConnectError, ConnectOptions, KeyFileError, connect};
use russh::MethodKind;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{Cipher, Kdf, LineEnding};
use russh::keys::{Certificate, PrivateKey, PublicKey};
use tokio_util::sync::CancellationToken;

/// What a security key is made for, as `ssh-keygen -t ed25519-sk` makes it.
const APPLICATION: &str = "ssh:";

/// Flags of a security key that wanted a touch: user presence.
const FLAGS_USER_PRESENT: u8 = 1;

/// Counter a device reports.
const COUNTER: u32 = 7;

/// What the agent's sign request carries for a signature that is not RSA.
const NO_SIGNATURE_FLAGS: u32 = 0;

/// A short wait on a security key's touch, to see it end.
const SHORT_TOUCH_LIMIT: Duration = Duration::from_millis(200);

/// What a test that waits for a limit to pass allows it: well past the limit, well under a
/// hang.
const PROMPTLY: Duration = Duration::from_secs(5);

/// Time a device takes to answer when the user is slow to touch it.
const SLOW_TOUCH: Duration = Duration::from_millis(300);

/// When the connection is cancelled, in a test of the cancellation.
const CANCEL_AFTER: Duration = Duration::from_millis(100);

/// A limit nothing reaches: a wait that ends must end for another reason.
const FAR_LIMIT: Duration = Duration::from_secs(30);

/// Rounds of the key derivation of the encrypted key files the tests write: the minimum,
/// as the derivation is slow in a debug build and nothing here tests it.
const KDF_ROUNDS: u32 = 2;

/// Salt of the key derivation.
const KDF_SALT: [u8; 16] = [5; 16];

/// Check value of an encrypted key file.
const CHECK_INT: u32 = 0x0102_0304;

/// The nonce of the certificates the tests mint.
const NONCE: [u8; 16] = [3; 16];

/// What the certificates are signed by, and what the server trusts.
const CA: &str = "host-ed25519-other";

/// Key identifier of the certificates the tests mint.
const KEY_ID: &str = "tester@example";

/// Seconds in an hour, and in a day.
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

/// A device key of the Ed25519 kind.
fn ed25519_device(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

/// A device key of the ECDSA P-256 kind.
fn ecdsa_device() -> PrivateKey {
    host_private_key("host-ecdsa")
}

/// A software key that no test server authorizes unless it says so.
fn software(seed: u8) -> PrivateKey {
    ed25519_device(seed)
}

/// A server that logs in with a key of `keys`, or the password.
fn trusting(keys: &[PublicKey]) -> Spec {
    Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        authorized: keys.to_vec(),
        ..Spec::default()
    }
}

fn options(dir: &Path, port: u16, agent: AgentSource) -> ConnectOptions {
    let mut options = options_trusting(dir, port, "host-ed25519");
    options.agent = agent;
    options
}

async fn login_with(
    port: u16,
    key: Option<&Path>,
    options: &ConnectOptions,
    prompter: &Arc<ScriptedPrompter>,
) -> Result<(), ConnectError> {
    let mut profile = profile(port, None);
    profile.key_path = key.map(Path::to_path_buf);
    tokio::time::timeout(
        STEP_TIMEOUT,
        connect(
            &profile,
            options,
            prompter.clone(),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connect finished in time")
    .map(drop)
}

async fn login(
    port: u16,
    dir: &Path,
    key: Option<&Path>,
    agent: AgentSource,
    prompter: &Arc<ScriptedPrompter>,
) -> Result<(), ConnectError> {
    login_with(port, key, &options(dir, port, agent), prompter).await
}

fn offers(server: &common::TestServer) -> Vec<PublicKey> {
    server
        .observed
        .lock()
        .expect("observed")
        .publickey_offers
        .clone()
}

fn attempts(server: &common::TestServer) -> Vec<Attempt> {
    server.observed.lock().expect("observed").attempts.clone()
}

/// Writes `key` where a profile can name it, encrypted with `passphrase` when given.
fn write_key_file(dir: &Path, key: &PrivateKey, passphrase: Option<&str>) -> PathBuf {
    let key = match passphrase {
        Some(passphrase) => key
            .encrypt_with(
                Cipher::Aes256Ctr,
                Kdf::Bcrypt {
                    salt: KDF_SALT.to_vec(),
                    rounds: KDF_ROUNDS,
                },
                CHECK_INT,
                passphrase,
            )
            .expect("encrypted"),
        None => key.clone(),
    };
    let path = dir.join("id_sk");
    std::fs::write(&path, key.to_openssh(LineEnding::LF).expect("key text")).expect("write key");
    path
}

/// A user certificate for `subject`, from the authority the server trusts.
fn certificate_for(subject: &PublicKey) -> Certificate {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    let mut builder = Builder::new(
        NONCE,
        subject.key_data().clone(),
        now - HOUR,
        now + 30 * DAY,
    )
    .expect("builder");
    builder.cert_type(CertType::User).expect("type");
    builder.key_id(KEY_ID).expect("key id");
    builder.valid_principal(USER).expect("principal");
    builder
        .sign(&host_private_key(CA))
        .expect("signed by the authority")
}

#[tokio::test]
async fn a_security_key_held_by_an_agent_signs_in_as_a_device_signs_whatever_its_type() {
    for device in [ed25519_device(9), ecdsa_device()] {
        let entry = Entry::security_key(device, APPLICATION, FLAGS_USER_PRESENT, COUNTER);
        let server = start(trusting(&[entry.public()])).await;
        let dir = tempfile::tempdir().expect("dir");
        let agent = fake_agent::start(dir.path(), vec![entry]);
        let prompter = Arc::new(ScriptedPrompter::default());

        let result = login(
            server.port,
            dir.path(),
            None,
            agent.source.clone(),
            &prompter,
        )
        .await;
        assert!(result.is_ok(), "{:?}", result.err());
        let requests = agent.sign_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].flags, NO_SIGNATURE_FLAGS);
        assert!(prompter.asked().is_empty(), "asked {:?}", prompter.asked());
        let touches = prompter.touches();
        assert_eq!(touches.len(), 2, "{touches:?}");
        let touch = touches[0].as_ref().expect("the notice");
        assert_eq!((touch.host.as_str(), touch.port), (LOOPBACK, server.port));
        assert!(touches[1].is_none(), "and its end");
    }
}

#[tokio::test]
async fn the_notice_comes_before_the_agent_is_asked_and_ends_once_it_signed() {
    let entry = Entry::security_key(ed25519_device(9), APPLICATION, FLAGS_USER_PRESENT, COUNTER);
    let server = start(trusting(&[entry.public()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let log: EventLog = Arc::new(Mutex::new(Vec::new()));
    let agent = fake_agent::start_with(
        dir.path(),
        vec![entry],
        Behaviour {
            sign: Some(SignMode::Delay(SLOW_TOUCH)),
            log: Some(log.clone()),
            ..Behaviour::default()
        },
    );
    let prompter = Arc::new(ScriptedPrompter::default().logging_to(log.clone()));

    let result = login(
        server.port,
        dir.path(),
        None,
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        *log.lock().expect("log"),
        ["touch", "sign-request", "touch-done"]
    );
}

#[tokio::test]
async fn a_software_key_held_by_an_agent_raises_no_notice() {
    let key = software(3);
    let server = start(trusting(&[key.public_key().clone()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(key)]);
    let prompter = Arc::new(ScriptedPrompter::default());

    let result = login(
        server.port,
        dir.path(),
        None,
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(agent.sign_requests().len(), 1);
    assert!(prompter.touches().is_empty(), "{:?}", prompter.touches());
}

#[tokio::test]
async fn a_security_key_the_server_does_not_know_is_never_asked_to_sign_nor_announced() {
    let entry = Entry::security_key(ed25519_device(9), APPLICATION, FLAGS_USER_PRESENT, COUNTER);
    let server = start(trusting(&[])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![entry]);
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));

    let result = login(
        server.port,
        dir.path(),
        None,
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(offers(&server).len(), 1, "the key was offered");
    assert!(
        agent.sign_requests().is_empty(),
        "the server's refusal comes before any signature"
    );
    assert!(prompter.touches().is_empty(), "{:?}", prompter.touches());
    assert_eq!(prompter.asked(), vec!["password"]);
}

#[tokio::test]
async fn a_security_key_nobody_touches_ends_the_attempt_in_time_and_asks_nothing_else() {
    let entry = Entry::security_key(ed25519_device(9), APPLICATION, FLAGS_USER_PRESENT, COUNTER);
    let server = start(trusting(&[entry.public()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start_signing(dir.path(), vec![entry], SignMode::Hang);
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));
    let mut options = options(dir.path(), server.port, agent.source.clone());
    options.security_key_timeout = SHORT_TOUCH_LIMIT;
    options.prompt_timeout = FAR_LIMIT;

    let started = Instant::now();
    let result = login_with(server.port, None, &options, &prompter).await;
    assert!(
        matches!(
            result,
            Err(ConnectError::AgentSignTimedOut { security_key: true })
        ),
        "{result:?}"
    );
    assert!(started.elapsed() < PROMPTLY, "{:?}", started.elapsed());
    assert!(prompter.asked().is_empty(), "no password question after it");
    let touches = prompter.touches();
    assert_eq!(touches.len(), 2, "the notice, then its end: {touches:?}");
    assert!(touches[0].is_some() && touches[1].is_none());
}

#[tokio::test]
async fn cancelling_while_a_security_key_waits_ends_the_connection_at_once() {
    let entry = Entry::security_key(ed25519_device(9), APPLICATION, FLAGS_USER_PRESENT, COUNTER);
    let server = start(trusting(&[entry.public()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start_signing(dir.path(), vec![entry], SignMode::Hang);
    let prompter = Arc::new(ScriptedPrompter::default());
    let mut options = options(dir.path(), server.port, agent.source.clone());
    options.security_key_timeout = FAR_LIMIT;
    options.prompt_timeout = FAR_LIMIT;
    let cancel = CancellationToken::new();
    let stopper = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(CANCEL_AFTER).await;
        stopper.cancel();
    });

    let started = Instant::now();
    let result = tokio::time::timeout(
        STEP_TIMEOUT,
        connect(
            &profile(server.port, None),
            &options,
            prompter.clone(),
            cancel,
        ),
    )
    .await
    .expect("connect finished in time");
    assert!(
        matches!(result, Err(ConnectError::Cancelled)),
        "{:?}",
        result.err()
    );
    assert!(started.elapsed() < PROMPTLY, "{:?}", started.elapsed());
    let touches = prompter.touches();
    assert!(
        touches.last().is_some_and(Option::is_none),
        "the notice ends too: {touches:?}"
    );
}

#[tokio::test]
async fn a_software_key_an_agent_does_not_sign_is_bounded_by_the_prompt_limit_without_a_notice() {
    let key = software(3);
    let server = start(trusting(&[key.public_key().clone()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start_signing(dir.path(), vec![Entry::key(key)], SignMode::Hang);
    let prompter = Arc::new(ScriptedPrompter::default());
    let mut options = options(dir.path(), server.port, agent.source.clone());
    options.prompt_timeout = SHORT_TOUCH_LIMIT;
    options.security_key_timeout = FAR_LIMIT;

    let started = Instant::now();
    let result = login_with(server.port, None, &options, &prompter).await;
    assert!(
        matches!(
            result,
            Err(ConnectError::AgentSignTimedOut {
                security_key: false
            })
        ),
        "{result:?}"
    );
    assert!(started.elapsed() < PROMPTLY, "{:?}", started.elapsed());
    assert!(prompter.touches().is_empty(), "{:?}", prompter.touches());
}

#[tokio::test]
async fn a_security_key_beyond_the_third_agent_key_is_offered_as_a_fourth() {
    let software_keys = [software(3), software(4), software(5)];
    let entry = Entry::security_key(ed25519_device(9), APPLICATION, FLAGS_USER_PRESENT, COUNTER);
    let security_key = entry.public();
    let server = start(trusting(std::slice::from_ref(&security_key))).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut entries: Vec<Entry> = software_keys.iter().cloned().map(Entry::key).collect();
    entries.push(entry);
    let agent = fake_agent::start(dir.path(), entries);
    let prompter = Arc::new(ScriptedPrompter::default());

    let result = login(
        server.port,
        dir.path(),
        None,
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    let offered = offers(&server);
    assert_eq!(offered.len(), 4, "the three first, then the security key");
    assert_eq!(
        offered[3].key_data(),
        security_key.key_data(),
        "the fourth is the security key"
    );
    assert!(prompter.asked().is_empty());
}

#[tokio::test]
async fn a_third_software_key_that_works_is_still_used_when_a_security_key_follows() {
    let software_keys = [software(3), software(4), software(5)];
    let entry = Entry::security_key(ed25519_device(9), APPLICATION, FLAGS_USER_PRESENT, COUNTER);
    let server = start(trusting(&[software_keys[2].public_key().clone()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut entries: Vec<Entry> = software_keys.iter().cloned().map(Entry::key).collect();
    entries.push(entry);
    let agent = fake_agent::start(dir.path(), entries);
    let prompter = Arc::new(ScriptedPrompter::default());

    let result = login(
        server.port,
        dir.path(),
        None,
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        attempts(&server),
        vec![Attempt::Key(software_keys[2].public_key().clone())]
    );
    assert_eq!(offers(&server).len(), 3, "the security key was not reached");
    assert!(prompter.touches().is_empty(), "{:?}", prompter.touches());
}

#[tokio::test]
async fn an_agent_that_never_lists_its_keys_is_left_out_and_the_password_is_asked() {
    let server = start(trusting(&[])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start_with(
        dir.path(),
        vec![Entry::key(software(3))],
        Behaviour {
            silent_listing: true,
            ..Behaviour::default()
        },
    );
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));

    let result = login(
        server.port,
        dir.path(),
        None,
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(prompter.asked(), vec!["password"]);
    assert!(agent.sign_requests().is_empty());
}

#[tokio::test]
async fn a_key_file_naming_a_security_key_that_no_agent_holds_asks_for_no_passphrase() {
    let device = ed25519_device(9);
    let (public, file) = security_key_pair(&device, APPLICATION, FLAGS_USER_PRESENT);
    for held in [false, true] {
        let server = start(trusting(std::slice::from_ref(&public))).await;
        let dir = tempfile::tempdir().expect("dir");
        let key = write_key_file(dir.path(), &file, Some(FIXTURE_PASSPHRASE));
        // An explicit agent either way, empty or holding another key: never the machine's.
        let other = if held {
            vec![Entry::key(software(3))]
        } else {
            Vec::new()
        };
        let agent = fake_agent::start(dir.path(), other);
        let prompter = Arc::new(ScriptedPrompter::passphrases(&[FIXTURE_PASSPHRASE]));

        let result = login(
            server.port,
            dir.path(),
            Some(&key),
            agent.source.clone(),
            &prompter,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(ConnectError::KeyFile(
                    KeyFileError::SecurityKeyWithoutAgent { .. }
                ))
            ),
            "{result:?}"
        );
        assert!(prompter.asked().is_empty(), "asked {:?}", prompter.asked());
        assert!(offers(&server).is_empty(), "nothing was offered");
        assert!(agent.sign_requests().is_empty());
    }
}

#[tokio::test]
async fn a_security_key_file_without_an_agent_at_all_is_told_the_same() {
    let (public, file) = security_key_pair(&ed25519_device(9), APPLICATION, FLAGS_USER_PRESENT);
    let server = start(trusting(&[public])).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = write_key_file(dir.path(), &file, Some(FIXTURE_PASSPHRASE));
    let prompter = Arc::new(ScriptedPrompter::passphrases(&[FIXTURE_PASSPHRASE]));

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        AgentSource::Disabled,
        &prompter,
    )
    .await;
    assert!(
        matches!(
            result,
            Err(ConnectError::KeyFile(
                KeyFileError::SecurityKeyWithoutAgent { .. }
            ))
        ),
        "{result:?}"
    );
    assert!(prompter.asked().is_empty());
}

#[tokio::test]
async fn a_security_key_file_with_its_certificate_and_no_agent_offers_neither() {
    let (public, file) = security_key_pair(&ed25519_device(9), APPLICATION, FLAGS_USER_PRESENT);
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        trusted_user_ca: Some(host_private_key(CA).public_key().clone()),
        certified: vec![public.clone()],
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let key = write_key_file(dir.path(), &file, Some(FIXTURE_PASSPHRASE));
    let mut sibling = key.as_os_str().to_owned();
    sibling.push("-cert.pub");
    std::fs::write(
        PathBuf::from(sibling),
        certificate_for(&public)
            .to_openssh()
            .expect("certificate text"),
    )
    .expect("write certificate");
    let agent = fake_agent::start(dir.path(), Vec::new());
    let prompter = Arc::new(ScriptedPrompter::passphrases(&[FIXTURE_PASSPHRASE]));

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(
        matches!(
            result,
            Err(ConnectError::KeyFile(
                KeyFileError::SecurityKeyWithoutAgent { .. }
            ))
        ),
        "{result:?}"
    );
    assert!(prompter.asked().is_empty(), "asked {:?}", prompter.asked());
    assert!(offers(&server).is_empty(), "no offer");
    assert!(attempts(&server).is_empty(), "no certificate attempt");
}

#[tokio::test]
async fn a_security_key_file_the_agent_holds_signs_in_through_the_agent_without_a_passphrase() {
    for device in [ed25519_device(9), ecdsa_device()] {
        let (public, file) = security_key_pair(&device, APPLICATION, FLAGS_USER_PRESENT);
        let server = start(trusting(std::slice::from_ref(&public))).await;
        let dir = tempfile::tempdir().expect("dir");
        let key = write_key_file(dir.path(), &file, Some(FIXTURE_PASSPHRASE));
        let agent = fake_agent::start(
            dir.path(),
            vec![Entry::security_key(
                device,
                APPLICATION,
                FLAGS_USER_PRESENT,
                COUNTER,
            )],
        );
        let prompter = Arc::new(ScriptedPrompter::default());

        let result = login(
            server.port,
            dir.path(),
            Some(&key),
            agent.source.clone(),
            &prompter,
        )
        .await;
        assert!(result.is_ok(), "{:?}", result.err());
        assert!(prompter.asked().is_empty(), "asked {:?}", prompter.asked());
        assert_eq!(agent.sign_requests().len(), 1);
        assert_eq!(prompter.touches().len(), 2);
    }
}

#[tokio::test]
async fn a_security_key_file_the_agent_holds_but_does_not_sign_goes_on_to_the_password() {
    let device = ed25519_device(9);
    let (public, file) = security_key_pair(&device, APPLICATION, FLAGS_USER_PRESENT);
    let server = start(trusting(std::slice::from_ref(&public))).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = write_key_file(dir.path(), &file, Some(FIXTURE_PASSPHRASE));
    let agent = fake_agent::start_refusing(
        dir.path(),
        vec![Entry::security_key(
            device,
            APPLICATION,
            FLAGS_USER_PRESENT,
            COUNTER,
        )],
    );
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        prompter.asked(),
        vec!["password"],
        "no passphrase before it"
    );
    assert_eq!(agent.sign_requests().len(), 1, "asked once, not twice");
}

#[tokio::test]
async fn an_agent_that_refuses_a_security_key_with_its_certificate_is_asked_once() {
    let device = ed25519_device(9);
    let (public, file) = security_key_pair(&device, APPLICATION, FLAGS_USER_PRESENT);
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        trusted_user_ca: Some(host_private_key(CA).public_key().clone()),
        certified: vec![public.clone()],
        authorized: vec![public.clone()],
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let key = write_key_file(dir.path(), &file, Some(FIXTURE_PASSPHRASE));
    let mut sibling = key.as_os_str().to_owned();
    sibling.push("-cert.pub");
    std::fs::write(
        PathBuf::from(sibling),
        certificate_for(&public)
            .to_openssh()
            .expect("certificate text"),
    )
    .expect("write certificate");
    let agent = fake_agent::start_refusing(
        dir.path(),
        vec![Entry::security_key(
            device,
            APPLICATION,
            FLAGS_USER_PRESENT,
            COUNTER,
        )],
    );
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(agent.sign_requests().len(), 1, "one request, one touch");
    assert_eq!(prompter.asked(), vec!["password"]);
}

/// A server that logs in with a certificate from the authority it trusts.
fn trusting_authority(public: &PublicKey) -> Spec {
    Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        trusted_user_ca: Some(host_private_key(CA).public_key().clone()),
        certified: vec![public.clone()],
        authorized: vec![public.clone()],
        ..Spec::default()
    }
}

#[tokio::test]
async fn an_agent_that_lists_only_the_certificate_of_a_security_key_file_and_refuses_is_asked_once()
{
    let device = ed25519_device(9);
    let (public, file) = security_key_pair(&device, APPLICATION, FLAGS_USER_PRESENT);
    let server = start(trusting_authority(&public)).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = write_key_file(dir.path(), &file, Some(FIXTURE_PASSPHRASE));
    let agent = fake_agent::start_refusing(
        dir.path(),
        vec![Entry::certified_security_key(
            device,
            APPLICATION,
            FLAGS_USER_PRESENT,
            COUNTER,
            certificate_for(&public),
        )],
    );
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(agent.sign_requests().len(), 1);
    assert_eq!(prompter.asked(), vec!["password"], "no passphrase question");
}

#[tokio::test]
async fn an_agent_that_lists_only_the_certificate_of_a_security_key_file_signs_in_with_a_touch() {
    let device = ed25519_device(9);
    let (public, file) = security_key_pair(&device, APPLICATION, FLAGS_USER_PRESENT);
    let server = start(trusting_authority(&public)).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = write_key_file(dir.path(), &file, Some(FIXTURE_PASSPHRASE));
    let agent = fake_agent::start(
        dir.path(),
        vec![Entry::certified_security_key(
            device,
            APPLICATION,
            FLAGS_USER_PRESENT,
            COUNTER,
            certificate_for(&public),
        )],
    );
    let prompter = Arc::new(ScriptedPrompter::default());

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert!(prompter.asked().is_empty(), "asked {:?}", prompter.asked());
    let touches = prompter.touches();
    assert_eq!(touches.len(), 2, "{touches:?}");
    assert!(touches[0].is_some() && touches[1].is_none());
}

#[tokio::test]
async fn a_security_key_asked_for_in_vain_is_not_asked_again_through_its_certificate() {
    let device = ed25519_device(9);
    let (public, _file) = security_key_pair(&device, APPLICATION, FLAGS_USER_PRESENT);
    let server = start(trusting_authority(&public)).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start_refusing(
        dir.path(),
        vec![
            Entry::security_key(device.clone(), APPLICATION, FLAGS_USER_PRESENT, COUNTER),
            Entry::certified_security_key(
                device,
                APPLICATION,
                FLAGS_USER_PRESENT,
                COUNTER,
                certificate_for(&public),
            ),
        ],
    );
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));

    let result = login(
        server.port,
        dir.path(),
        None,
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(agent.sign_requests().len(), 1, "one request, one touch");
    assert_eq!(offers(&server).len(), 1, "the certificate was not offered");
    assert_eq!(prompter.asked(), vec!["password"]);
}

#[tokio::test]
async fn a_chosen_security_key_asked_for_in_vain_is_not_asked_again_through_its_certificate() {
    let device = ed25519_device(9);
    let (public, _file) = security_key_pair(&device, APPLICATION, FLAGS_USER_PRESENT);
    let server = start(trusting_authority(&public)).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start_refusing(
        dir.path(),
        vec![
            Entry::security_key(device.clone(), APPLICATION, FLAGS_USER_PRESENT, COUNTER),
            Entry::certified_security_key(
                device,
                APPLICATION,
                FLAGS_USER_PRESENT,
                COUNTER,
                certificate_for(&public),
            ),
        ],
    );
    let mut options = options(dir.path(), server.port, agent.source.clone());
    options.agent_keys.insert(
        heimdall_core::profile::ProfileId::new("test"),
        public.fingerprint(russh::keys::HashAlg::Sha256).to_string(),
    );
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));

    let result = login_with(server.port, None, &options, &prompter).await;

    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(agent.sign_requests().len(), 1, "one request, one touch");
    assert_eq!(prompter.asked(), vec!["password"]);
}

#[tokio::test]
async fn a_security_key_file_whose_certificate_differs_from_the_agents_signs_with_the_agents() {
    let device = ed25519_device(9);
    let (public, file) = security_key_pair(&device, APPLICATION, FLAGS_USER_PRESENT);
    let server = start(trusting_authority(&public)).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = write_key_file(dir.path(), &file, Some(FIXTURE_PASSPHRASE));
    // The certificate beside the file is not the one the agent lists.
    let mut sibling = key.as_os_str().to_owned();
    sibling.push("-cert.pub");
    std::fs::write(
        PathBuf::from(sibling),
        certificate_for(&public)
            .to_openssh()
            .expect("certificate text"),
    )
    .expect("write certificate");
    let listed = rekey(&public);
    let agent = fake_agent::start(
        dir.path(),
        vec![Entry::certified_security_key(
            device,
            APPLICATION,
            FLAGS_USER_PRESENT,
            COUNTER,
            listed,
        )],
    );
    let prompter = Arc::new(ScriptedPrompter::default());

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        agent.source.clone(),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert!(prompter.asked().is_empty(), "asked {:?}", prompter.asked());
    assert_eq!(
        attempts(&server),
        vec![Attempt::Cert {
            key_id: OTHER_KEY_ID.to_owned()
        }],
        "the agent's certificate, not the file's"
    );
}

/// Key identifier of the certificate an agent lists, told from the one beside a key file.
const OTHER_KEY_ID: &str = "listed@example";

/// A user certificate for `subject` under another key identifier.
fn rekey(subject: &PublicKey) -> Certificate {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    let mut builder = Builder::new(
        NONCE,
        subject.key_data().clone(),
        now - HOUR,
        now + 30 * DAY,
    )
    .expect("builder");
    builder.cert_type(CertType::User).expect("type");
    builder.key_id(OTHER_KEY_ID).expect("key id");
    builder.valid_principal(USER).expect("principal");
    builder
        .sign(&host_private_key(CA))
        .expect("signed by the authority")
}

#[tokio::test]
async fn cancelling_while_an_agent_lists_its_keys_ends_the_connection_at_once() {
    let server = start(trusting(&[])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start_with(
        dir.path(),
        vec![Entry::key(software(3))],
        Behaviour {
            silent_listing: true,
            ..Behaviour::default()
        },
    );
    let prompter = Arc::new(ScriptedPrompter::default());
    let options = options(dir.path(), server.port, agent.source.clone());
    let cancel = CancellationToken::new();
    let stopper = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(CANCEL_AFTER).await;
        stopper.cancel();
    });

    let started = Instant::now();
    let result = tokio::time::timeout(
        STEP_TIMEOUT,
        connect(&profile(server.port, None), &options, prompter, cancel),
    )
    .await
    .expect("connect finished in time");
    assert!(
        matches!(result, Err(ConnectError::Cancelled)),
        "{:?}",
        result.err()
    );
    assert!(started.elapsed() < LISTING_LIMIT, "{:?}", started.elapsed());
}

/// Under the time an agent is allowed to list its keys: a cancellation does not wait for it.
const LISTING_LIMIT: Duration = Duration::from_secs(3);

#[tokio::test]
async fn a_chosen_security_key_file_the_agent_does_not_sign_is_said_as_unsigned() {
    let device = ed25519_device(9);
    let (public, file) = security_key_pair(&device, APPLICATION, FLAGS_USER_PRESENT);
    let server = start(trusting(std::slice::from_ref(&public))).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = write_key_file(dir.path(), &file, Some(FIXTURE_PASSPHRASE));
    let agent = fake_agent::start_refusing(
        dir.path(),
        vec![Entry::security_key(
            device,
            APPLICATION,
            FLAGS_USER_PRESENT,
            COUNTER,
        )],
    );
    let mut options = options(dir.path(), server.port, agent.source.clone());
    options.agent_keys.insert(
        heimdall_core::profile::ProfileId::new("test"),
        public.fingerprint(russh::keys::HashAlg::Sha256).to_string(),
    );
    let mut profile = profile(server.port, None);
    profile.key_path = Some(key);

    let connection = tokio::time::timeout(
        STEP_TIMEOUT,
        heimdall_ssh::establish_via(
            &[],
            &profile,
            &options,
            Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connected in time")
    .expect("the password signs in");

    let said: Vec<_> = connection
        .unused_chosen_keys()
        .iter()
        .map(|unused| unused.failure)
        .collect();
    assert_eq!(said, [heimdall_ssh::ChosenKeyFailure::NotSigned]);
}
