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

//! Logging in with an OpenSSH user certificate: the one beside the profile's key file, or one
//! an agent holds. The server trusts a certification authority, not the keys it certifies, and
//! says which attempts reached its signature check.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use common::fake_agent::{self, Entry, FLAG_RSA_SHA2_256};
use common::{
    Attempt, CertificateMode, FIXTURE_PASSPHRASE, PASSWORD, STEP_TIMEOUT, ScriptedPrompter, Spec,
    client_key_path, client_public_key, host_private_key, host_public_key, options_trusting,
    profile, start,
};
use heimdall_ssh::{AgentSource, AuthMethod, ConnectError, KeyFile, Secret, connect};
use russh::MethodKind;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PublicKey};
use tokio_util::sync::CancellationToken;

/// Seconds in an hour.
const HOUR: u64 = 60 * 60;

/// Seconds in a day.
const DAY: u64 = 24 * HOUR;

/// The nonce of every certificate: the tests do not need it to be random.
const NONCE: [u8; 16] = [3; 16];

/// What a certificate is signed by, and what the server trusts.
const CA: &str = "host-ed25519-other";

/// A certification authority the server does not trust.
const OTHER_CA: &str = "host-ecdsa";

/// Key identifier of the certificates the tests mint.
const KEY_ID: &str = "tester@example";

/// A file a certificate is not.
const NOT_A_CERTIFICATE: &str = "this is not a certificate\n";

/// More than a certificate file may be.
const PADDING_BYTES: usize = 32 * 1024;

/// How many authentication requests a server lets through before it hangs up on the next:
/// `none` costs one, so the second refusal ends the connection.
const TWO_REFUSALS: usize = 2;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
}

fn ca_public() -> PublicKey {
    host_private_key(CA).public_key().clone()
}

/// A certificate for `subject` signed by `signer`, valid for `principals` between the two
/// times (seconds since the epoch).
fn mint(
    subject: &PublicKey,
    signer: &str,
    cert_type: CertType,
    principals: &[&str],
    valid_after: u64,
    valid_before: u64,
) -> Certificate {
    let mut builder = Builder::new(NONCE, subject.key_data().clone(), valid_after, valid_before)
        .expect("builder");
    builder.cert_type(cert_type).expect("type");
    builder.key_id(KEY_ID).expect("key id");
    for principal in principals {
        builder.valid_principal(*principal).expect("principal");
    }
    builder.sign(&host_private_key(signer)).expect("signed")
}

/// A user certificate for the tester, valid now.
fn valid(subject: &PublicKey) -> Certificate {
    mint(
        subject,
        CA,
        CertType::User,
        &[common::USER],
        now() - HOUR,
        now() + 30 * DAY,
    )
}

fn fixture_private_key(name: &str) -> PrivateKey {
    KeyFile::read(client_key_path(name))
        .expect("fixture")
        .decrypt(Some(&Secret::new(FIXTURE_PASSPHRASE.to_owned())))
        .expect("decrypts")
}

/// Copies a fixture key into `dir`, where a certificate can sit beside it.
fn install_key(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join("id");
    std::fs::copy(client_key_path(name), &path).expect("copy key");
    path
}

/// Writes `cert` beside `key`, where OpenSSH looks for it.
fn install_certificate(key: &Path, cert: &Certificate) {
    std::fs::write(
        sibling_path(key),
        cert.to_openssh().expect("certificate text"),
    )
    .expect("write certificate");
}

fn sibling_path(key: &Path) -> PathBuf {
    let mut name = key.as_os_str().to_owned();
    name.push("-cert.pub");
    PathBuf::from(name)
}

/// A server that logs in with a certificate from the trusted authority and lets `keys` reach
/// the signature check, plain or certified.
fn trusting_ca(keys: &[PublicKey]) -> Spec {
    Spec {
        methods: vec![MethodKind::PublicKey],
        trusted_user_ca: Some(ca_public()),
        certified: keys.to_vec(),
        ..Spec::default()
    }
}

async fn login(
    port: u16,
    dir: &Path,
    key: Option<&Path>,
    agent: Option<AgentSource>,
    prompter: &Arc<ScriptedPrompter>,
) -> Result<(), ConnectError> {
    let mut options = options_trusting(dir, port, "host-ed25519");
    if let Some(agent) = agent {
        options.agent = agent;
    }
    let mut profile = profile(port, None);
    profile.key_path = key.map(Path::to_path_buf);
    tokio::time::timeout(
        STEP_TIMEOUT,
        connect(
            &profile,
            &options,
            prompter.clone(),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connect finished in time")
    .map(drop)
}

fn attempts(server: &common::TestServer) -> Vec<Attempt> {
    server.observed.lock().expect("observed").attempts.clone()
}

fn cert_attempt() -> Attempt {
    Attempt::Cert {
        key_id: KEY_ID.to_owned(),
    }
}

fn key_attempt(key: &PublicKey) -> Attempt {
    Attempt::Key(key.clone())
}

fn offers(server: &common::TestServer) -> usize {
    server
        .observed
        .lock()
        .expect("observed")
        .publickey_offers
        .len()
}

#[tokio::test]
async fn a_certificate_beside_the_key_logs_in_on_a_server_that_trusts_only_its_authority() {
    let public = client_public_key("ed25519-openssh-encrypted");
    let server = start(trusting_ca(std::slice::from_ref(&public))).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "ed25519-openssh-encrypted");
    install_certificate(&key, &valid(&public));
    let prompter = Arc::new(ScriptedPrompter::passphrases(&[FIXTURE_PASSPHRASE]));

    let result = login(server.port, dir.path(), Some(&key), None, &prompter).await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(attempts(&server), vec![cert_attempt()]);
    assert_eq!(
        prompter.asked(),
        vec!["passphrase"],
        "the passphrase is asked once"
    );
}

#[tokio::test]
async fn an_rsa_certificate_is_offered_with_the_hash_the_server_announced() {
    let public = client_public_key("rsa-openssh");
    let server = start(Spec {
        key_algorithms: Some(vec![
            Algorithm::Ed25519,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
        ]),
        ..trusting_ca(std::slice::from_ref(&public))
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "rsa-openssh");
    install_certificate(&key, &valid(&public));

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        None,
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(attempts(&server), vec![cert_attempt()]);
    assert_eq!(
        server.observed.lock().expect("observed").offered_algorithms,
        vec![Algorithm::Rsa {
            hash: Some(HashAlg::Sha512)
        }],
        "rsa-sha2-512-cert-v01, never ssh-rsa-cert-v01"
    );
}

#[tokio::test]
async fn the_certificate_is_offered_first_and_the_plain_key_after_it() {
    let public = client_public_key("ed25519-openssh-encrypted");
    // The server knows the key and no authority: the certificate is refused.
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey],
        authorized: vec![public.clone()],
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "ed25519-openssh-encrypted");
    install_certificate(&key, &valid(&public));

    let prompter = Arc::new(ScriptedPrompter::passphrases(&[FIXTURE_PASSPHRASE]));

    let result = login(server.port, dir.path(), Some(&key), None, &prompter).await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        attempts(&server),
        vec![cert_attempt(), key_attempt(&public)],
        "one certificate, one key: the key costs no more than two attempts"
    );
    assert_eq!(
        prompter.asked(),
        vec!["passphrase"],
        "decrypted once for the certificate and the key"
    );
}

#[tokio::test]
async fn an_agent_holding_the_profile_key_is_not_asked_again_locally_once_the_server_refused_it() {
    let public = client_public_key("ed25519-openssh");
    let server = start(Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "ed25519-openssh");
    let agent = fake_agent::start(
        dir.path(),
        vec![Entry::key(fixture_private_key("ed25519-openssh"))],
    );
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        Some(agent.source.clone()),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        offers(&server),
        1,
        "{public:?} offered through the agent only"
    );
    assert_eq!(prompter.asked(), vec!["password"]);
}

#[tokio::test]
async fn a_certificate_outside_its_window_is_never_offered() {
    for (valid_after, valid_before) in [
        (now() - 2 * HOUR, now() - HOUR),
        (now() + HOUR, now() + 2 * HOUR),
    ] {
        let public = client_public_key("ed25519-openssh");
        // A second refusal ends the connection: offering the certificate would be the first.
        let server = start(Spec {
            methods: vec![MethodKind::PublicKey],
            authorized: vec![public.clone()],
            trusted_user_ca: Some(ca_public()),
            max_auth_attempts: TWO_REFUSALS,
            ..Spec::default()
        })
        .await;
        let dir = tempfile::tempdir().expect("dir");
        let key = install_key(dir.path(), "ed25519-openssh");
        let cert = mint(
            &public,
            CA,
            CertType::User,
            &[common::USER],
            valid_after,
            valid_before,
        );
        install_certificate(&key, &cert);

        let result = login(
            server.port,
            dir.path(),
            Some(&key),
            None,
            &Arc::new(ScriptedPrompter::default()),
        )
        .await;
        assert!(result.is_ok(), "{valid_after}: {:?}", result.err());
        assert_eq!(attempts(&server), vec![key_attempt(&public)]);
    }
}

#[tokio::test]
async fn a_certificate_for_another_key_or_for_a_host_is_never_offered() {
    let public = client_public_key("ed25519-openssh");
    let other = client_public_key("rsa-openssh");
    let for_another_key = valid(&other);
    let for_a_host = mint(
        &public,
        CA,
        CertType::Host,
        &["host.example"],
        now() - HOUR,
        now() + DAY,
    );
    for cert in [for_another_key, for_a_host] {
        let server = start(Spec {
            methods: vec![MethodKind::PublicKey],
            authorized: vec![public.clone()],
            trusted_user_ca: Some(ca_public()),
            max_auth_attempts: TWO_REFUSALS,
            ..Spec::default()
        })
        .await;
        let dir = tempfile::tempdir().expect("dir");
        let key = install_key(dir.path(), "ed25519-openssh");
        install_certificate(&key, &cert);

        let result = login(
            server.port,
            dir.path(),
            Some(&key),
            None,
            &Arc::new(ScriptedPrompter::default()),
        )
        .await;
        assert!(result.is_ok(), "{:?}", result.err());
        assert_eq!(attempts(&server), vec![key_attempt(&public)]);
    }
}

#[tokio::test]
async fn a_file_that_is_not_a_certificate_or_is_too_large_is_ignored() {
    let public = client_public_key("ed25519-openssh");
    let cert_text = valid(&public).to_openssh().expect("certificate text");
    let too_large = format!("{cert_text}{}", " ".repeat(PADDING_BYTES));
    for content in [NOT_A_CERTIFICATE.to_owned(), too_large] {
        let server = start(Spec {
            methods: vec![MethodKind::PublicKey],
            authorized: vec![public.clone()],
            trusted_user_ca: Some(ca_public()),
            ..Spec::default()
        })
        .await;
        let dir = tempfile::tempdir().expect("dir");
        let key = install_key(dir.path(), "ed25519-openssh");
        std::fs::write(sibling_path(&key), content).expect("write");

        let result = login(
            server.port,
            dir.path(),
            Some(&key),
            None,
            &Arc::new(ScriptedPrompter::default()),
        )
        .await;
        assert!(result.is_ok(), "{:?}", result.err());
        assert_eq!(attempts(&server), vec![key_attempt(&public)]);
    }
}

#[tokio::test]
async fn a_certificate_naming_another_principal_is_refused_and_authentication_goes_on() {
    let public = client_public_key("ed25519-openssh");
    let wrong_principal = mint(
        &public,
        CA,
        CertType::User,
        &["somebody-else"],
        now() - HOUR,
        now() + DAY,
    );

    // The password follows.
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        ..trusting_ca(std::slice::from_ref(&public))
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "ed25519-openssh");
    install_certificate(&key, &wrong_principal);
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));
    let result = login(server.port, dir.path(), Some(&key), None, &prompter).await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        attempts(&server),
        vec![cert_attempt(), key_attempt(&public)],
        "the principal is a hint: the certificate is offered, then the key"
    );
    assert_eq!(prompter.asked(), vec!["password"]);

    // Only keys are allowed: nothing is left.
    let server = start(trusting_ca(std::slice::from_ref(&public))).await;
    let error = login(
        server.port,
        dir.path(),
        Some(&key),
        None,
        &Arc::new(ScriptedPrompter::default()),
    )
    .await
    .expect_err("refused");
    let ConnectError::AuthenticationFailed { tried, .. } = error else {
        panic!("expected AuthenticationFailed, got {error:?}");
    };
    assert_eq!(tried, vec![AuthMethod::KeyFile]);
}

#[tokio::test]
async fn a_certificate_from_an_authority_the_server_does_not_trust_is_refused() {
    let public = client_public_key("ed25519-openssh");
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey],
        authorized: vec![public.clone()],
        trusted_user_ca: Some(ca_public()),
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "ed25519-openssh");
    let untrusted = mint(
        &public,
        OTHER_CA,
        CertType::User,
        &[common::USER],
        now() - HOUR,
        now() + DAY,
    );
    assert_ne!(host_public_key(OTHER_CA), ca_public());
    install_certificate(&key, &untrusted);

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        None,
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        attempts(&server),
        vec![cert_attempt(), key_attempt(&public)],
        "refused, then the key"
    );
}

#[tokio::test]
async fn without_a_profile_key_an_agent_certificate_signs_in_through_the_agent() {
    let private = fixture_private_key("ed25519-openssh");
    let public = private.public_key().clone();
    let cert = valid(&public);
    let server = start(trusting_ca(std::slice::from_ref(&public))).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::certified(cert.clone(), private)]);

    let result = login(
        server.port,
        dir.path(),
        None,
        Some(agent.source.clone()),
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(attempts(&server), vec![cert_attempt()]);
    let requests = agent.sign_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].blob,
        cert.to_bytes().expect("blob"),
        "the agent is asked to sign with the certificate, not the bare key"
    );
}

#[tokio::test]
async fn an_rsa_agent_certificate_is_signed_with_the_hash_the_server_announced() {
    let private = fixture_private_key("rsa-openssh");
    let cert = valid(private.public_key());
    let server = start(Spec {
        key_algorithms: Some(vec![
            Algorithm::Ed25519,
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
        ]),
        ..trusting_ca(std::slice::from_ref(private.public_key()))
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::certified(cert, private)]);

    let result = login(
        server.port,
        dir.path(),
        None,
        Some(agent.source.clone()),
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    let requests = agent.sign_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].flags, FLAG_RSA_SHA2_256);
}

#[tokio::test]
async fn agent_identities_are_offered_in_the_agents_order_three_at_most_certificates_included() {
    let a = fixture_private_key("ed25519-openssh");
    let b = host_private_key("host-ed25519");
    let c = host_private_key("host-ecdsa");
    let cert_of_a = valid(a.public_key());
    // All of them reach the signature check, so that every offer is seen in `attempts`.
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        certified: vec![
            a.public_key().clone(),
            b.public_key().clone(),
            c.public_key().clone(),
        ],
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(
        dir.path(),
        vec![
            Entry::key(a.clone()),
            Entry::certified(cert_of_a, a.clone()),
            Entry::key(b.clone()),
            Entry::key(c),
        ],
    );
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));

    let result = login(
        server.port,
        dir.path(),
        None,
        Some(agent.source.clone()),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        attempts(&server),
        vec![
            key_attempt(a.public_key()),
            cert_attempt(),
            key_attempt(b.public_key())
        ],
        "A, the certificate of A, B: the cap of three counts certificates"
    );
    assert_eq!(prompter.asked(), vec!["password"]);
}

#[tokio::test]
async fn an_agent_certificate_outside_its_window_does_not_use_one_of_the_three_places() {
    let a = fixture_private_key("ed25519-openssh");
    let b = host_private_key("host-ed25519");
    let c = host_private_key("host-ecdsa");
    let expired = mint(
        a.public_key(),
        CA,
        CertType::User,
        &[common::USER],
        now() - 2 * HOUR,
        now() - HOUR,
    );
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        certified: vec![
            a.public_key().clone(),
            b.public_key().clone(),
            c.public_key().clone(),
        ],
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(
        dir.path(),
        vec![
            Entry::certified(expired, a.clone()),
            Entry::key(a.clone()),
            Entry::key(b.clone()),
            Entry::key(c.clone()),
        ],
    );

    let result = login(
        server.port,
        dir.path(),
        None,
        Some(agent.source.clone()),
        &Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        attempts(&server),
        vec![
            key_attempt(a.public_key()),
            key_attempt(b.public_key()),
            key_attempt(c.public_key())
        ],
        "the expired certificate is left out"
    );
}

#[tokio::test]
async fn a_certificate_accepted_as_one_factor_is_not_followed_by_the_key() {
    let public = client_public_key("ed25519-openssh");
    // After the certificate the server still lists the key and the password.
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        certificates: CertificateMode::FirstFactor,
        ..trusting_ca(std::slice::from_ref(&public))
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "ed25519-openssh");
    install_certificate(&key, &valid(&public));
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));

    let result = login(server.port, dir.path(), Some(&key), None, &prompter).await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(attempts(&server), vec![cert_attempt()]);
    assert_eq!(prompter.asked(), vec!["password"]);
}

#[tokio::test]
async fn an_agent_holding_the_key_and_its_certificate_signs_the_certificate_without_a_passphrase() {
    let private = fixture_private_key("ed25519-openssh-encrypted");
    let public = private.public_key().clone();
    let cert = valid(&public);
    let server = start(trusting_ca(std::slice::from_ref(&public))).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "ed25519-openssh-encrypted");
    install_certificate(&key, &cert);
    let agent = fake_agent::start(
        dir.path(),
        vec![
            Entry::key(private.clone()),
            Entry::certified(cert.clone(), private),
        ],
    );
    let prompter = Arc::new(ScriptedPrompter::default());

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        Some(agent.source.clone()),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(attempts(&server), vec![cert_attempt()]);
    assert!(prompter.asked().is_empty(), "asked {:?}", prompter.asked());
    assert_eq!(
        agent.sign_requests()[0].blob,
        cert.to_bytes().expect("blob"),
        "the agent listed this certificate: it signs as the certificate"
    );
}

#[tokio::test]
async fn an_agent_holding_only_the_key_signs_the_sibling_certificate_as_that_key() {
    let private = fixture_private_key("ed25519-openssh-encrypted");
    let public = private.public_key().clone();
    let server = start(trusting_ca(std::slice::from_ref(&public))).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "ed25519-openssh-encrypted");
    install_certificate(&key, &valid(&public));
    // It holds the key and not the certificate: it would refuse to sign for the certificate.
    let agent = fake_agent::start(dir.path(), vec![Entry::key(private)]);
    let prompter = Arc::new(ScriptedPrompter::default());

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        Some(agent.source.clone()),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(attempts(&server), vec![cert_attempt()]);
    let requests = agent.sign_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].blob,
        public.to_bytes().expect("blob"),
        "the agent is asked to sign as the plain key"
    );
    assert!(prompter.asked().is_empty(), "asked {:?}", prompter.asked());
}

#[tokio::test]
async fn an_agent_that_refuses_to_sign_leaves_the_certificate_to_the_key_asked_once() {
    let private = fixture_private_key("ed25519-openssh-encrypted");
    let public = private.public_key().clone();
    let server = start(trusting_ca(std::slice::from_ref(&public))).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "ed25519-openssh-encrypted");
    install_certificate(&key, &valid(&public));
    let agent = fake_agent::start_refusing(dir.path(), vec![Entry::key(private)]);
    let prompter = Arc::new(ScriptedPrompter::passphrases(&[FIXTURE_PASSPHRASE]));

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        Some(agent.source.clone()),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(attempts(&server), vec![cert_attempt()]);
    assert_eq!(agent.sign_requests().len(), 1);
    assert_eq!(prompter.asked(), vec!["passphrase"]);
}

#[tokio::test]
async fn an_unencrypted_key_with_a_comment_held_by_the_agent_is_signed_by_it_without_a_prompt() {
    let private = fixture_private_key("ed25519-openssh");
    let public = client_public_key("ed25519-openssh");
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey],
        authorized: vec![public.clone()],
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let key = install_key(dir.path(), "ed25519-openssh");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(private)]);
    let prompter = Arc::new(ScriptedPrompter::default());

    let result = login(
        server.port,
        dir.path(),
        Some(&key),
        Some(agent.source.clone()),
        &prompter,
    )
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(agent.sign_requests().len(), 1);
    assert!(prompter.asked().is_empty(), "asked {:?}", prompter.asked());
}

/// Rounds of the key derivation of the PEM key the test writes: few, the test is not about
/// the cost.
const PEM_ROUNDS: u32 = 1000;

#[tokio::test]
async fn a_pem_key_without_a_public_half_still_uses_its_sibling_certificate() {
    let private = fixture_private_key("ed25519-openssh-encrypted");
    let public = private.public_key().clone();
    let server = start(trusting_ca(std::slice::from_ref(&public))).await;
    let dir = tempfile::tempdir().expect("dir");
    let key = dir.path().join("id");
    let file = std::fs::File::create(&key).expect("create");
    russh::keys::encode_pkcs8_pem_encrypted(
        &private,
        FIXTURE_PASSPHRASE.as_bytes(),
        PEM_ROUNDS,
        file,
    )
    .expect("pem");
    install_certificate(&key, &valid(&public));
    let prompter = Arc::new(ScriptedPrompter::passphrases(&[FIXTURE_PASSPHRASE]));

    let result = login(server.port, dir.path(), Some(&key), None, &prompter).await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(attempts(&server), vec![cert_attempt()]);
    assert_eq!(prompter.asked(), vec!["passphrase"]);
}

#[tokio::test]
async fn the_agent_survey_counts_keys_and_not_certificates() {
    let a = fixture_private_key("ed25519-openssh");
    let b = host_private_key("host-ed25519");
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(
        dir.path(),
        vec![
            Entry::key(a.clone()),
            Entry::certified(valid(a.public_key()), a),
            Entry::key(b),
        ],
    );
    let found = heimdall_ssh::survey_agents(&agent.source).await;
    let counts: Vec<usize> = found.iter().map(|agent| agent.keys).collect();
    assert_eq!(counts, [2]);
}
