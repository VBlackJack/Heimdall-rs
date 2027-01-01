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

//! The proof that a key signs in, asked before another is removed: one sign-in that offers no
//! other method, and that a server accepting anything cannot pass.

mod common;

use std::sync::Arc;

use common::fake_agent::{self, Entry};
use common::{
    Attempt, FIXTURE_PASSPHRASE, KbdRound, Lax, Spec, TestServer, client_key_path,
    client_public_key, options_trusting, profile, start,
};
use heimdall_core::profile::ProfileId;
use heimdall_ssh::{
    ConnectError, ConnectOptions, KeyFile, OldKeyAnswer, Proof, ProofError, Secret, StayingKey,
    prove_again, prove_key,
};
use russh::MethodKind;
use russh::keys::PublicKey;
use tokio_util::sync::CancellationToken;

use common::ScriptedPrompter;

/// The key that stays, its file not encrypted.
const STAYING: &str = "ed25519-openssh";

/// The key to be removed.
const OLD: &str = "ed25519-openssh-encrypted";

fn file(name: &str) -> StayingKey {
    StayingKey::File {
        path: client_key_path(name),
        passphrase: Some(Secret::new(FIXTURE_PASSPHRASE.to_owned())),
    }
}

fn both() -> Vec<PublicKey> {
    vec![client_public_key(STAYING), client_public_key(OLD)]
}

fn server_authorizing(authorized: Vec<PublicKey>) -> Spec {
    Spec {
        authorized,
        ..Spec::default()
    }
}

/// Proves `staying` against `server`, the profile naming no key and every other way in open.
async fn prove(server: &TestServer, staying: &StayingKey) -> Result<Proof, ProofError> {
    let dir = tempfile::tempdir().expect("tempdir");
    let options = options_trusting(dir.path(), server.port, "host-ed25519");
    prove_with(server, staying, &options).await
}

async fn prove_with(
    server: &TestServer,
    staying: &StayingKey,
    options: &ConnectOptions,
) -> Result<Proof, ProofError> {
    prove_key(
        &[],
        &profile(server.port, None),
        staying,
        &client_public_key(OLD),
        options,
        Arc::new(ScriptedPrompter::default()),
        CancellationToken::new(),
    )
    .await
}

fn offers(server: &TestServer) -> Vec<PublicKey> {
    server
        .observed
        .lock()
        .expect("observed")
        .publickey_offers
        .clone()
}

fn signed(server: &TestServer) -> Vec<Attempt> {
    server.observed.lock().expect("observed").attempts.clone()
}

/// The keys of `offers`, each once, in the order first offered.
fn first_offers(server: &TestServer) -> Vec<PublicKey> {
    let mut seen: Vec<PublicKey> = Vec::new();
    for key in offers(server) {
        if !seen.iter().any(|known| known.key_data() == key.key_data()) {
            seen.push(key);
        }
    }
    seen
}

#[tokio::test]
async fn a_key_nobody_has_is_offered_first_then_the_old_one_and_only_the_staying_one_signs() {
    let server = start(server_authorizing(both())).await;

    let proof = prove(&server, &file(STAYING)).await.expect("proven");

    assert_eq!(proof.old_key(), OldKeyAnswer::Accepted);
    assert_eq!(
        proof.fingerprint(),
        client_public_key(STAYING)
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string()
    );
    let offered = first_offers(&server);
    assert_eq!(offered.len(), 3, "{}", offered.len());
    assert!(
        both()
            .iter()
            .all(|key| key.key_data() != offered[0].key_data())
    );
    assert_eq!(offered[1].key_data(), client_public_key(OLD).key_data());
    assert_eq!(offered[2].key_data(), client_public_key(STAYING).key_data());
    let signatures = signed(&server);
    assert!(
        matches!(signatures.as_slice(), [Attempt::Key(key)] if key.key_data() == client_public_key(STAYING).key_data()),
        "{} signatures",
        signatures.len()
    );
}

#[tokio::test]
async fn the_key_offered_at_random_is_not_the_same_twice() {
    let server = start(server_authorizing(both())).await;

    prove(&server, &file(STAYING)).await.expect("proven");
    let first = first_offers(&server)[0].clone();
    server
        .observed
        .lock()
        .expect("observed")
        .publickey_offers
        .clear();
    prove(&server, &file(STAYING)).await.expect("proven");

    assert_ne!(first.key_data(), first_offers(&server)[0].key_data());
}

#[tokio::test]
async fn a_refused_old_key_is_said_so() {
    let server = start(server_authorizing(vec![client_public_key(STAYING)])).await;

    let proof = prove(&server, &file(STAYING)).await.expect("proven");

    assert_eq!(proof.old_key(), OldKeyAnswer::Refused);
}

#[tokio::test]
async fn a_server_that_accepts_any_key_proves_nothing() {
    let server = start(Spec {
        lax: Lax::AnyKey,
        ..server_authorizing(both())
    })
    .await;

    let refused = prove(&server, &file(STAYING)).await;

    assert!(matches!(refused, Err(ProofError::AnyKeyAccepted)));
    assert!(signed(&server).is_empty(), "nothing is signed");
}

#[tokio::test]
async fn a_server_that_asks_for_nothing_proves_nothing() {
    let server = start(Spec {
        lax: Lax::NoAuthentication,
        ..server_authorizing(both())
    })
    .await;

    let refused = prove(&server, &file(STAYING)).await;

    assert!(matches!(refused, Err(ProofError::NothingAsked)));
    assert!(offers(&server).is_empty());
}

#[tokio::test]
async fn a_staying_key_the_server_does_not_take_is_refused_and_no_password_is_tried() {
    let server = start(server_authorizing(vec![client_public_key(OLD)])).await;

    let refused = prove(&server, &file(STAYING)).await;

    assert!(matches!(refused, Err(ProofError::Refused)));
    let observed = server.observed.lock().expect("observed");
    assert_eq!(observed.password_attempts, 0);
}

#[tokio::test]
async fn a_server_that_takes_no_key_is_refused() {
    let server = start(Spec {
        methods: vec![MethodKind::Password],
        ..server_authorizing(both())
    })
    .await;

    let refused = prove(&server, &file(STAYING)).await;

    assert!(matches!(refused, Err(ProofError::Refused)));
    assert!(offers(&server).is_empty());
}

#[tokio::test]
async fn a_key_that_is_one_factor_of_two_is_not_proven() {
    let server = start(Spec {
        after_accepted_key: Some(vec![MethodKind::KeyboardInteractive]),
        kbd_rounds: vec![KbdRound {
            instructions: String::new(),
            prompts: vec![("Code: ".to_owned(), false)],
            expected: vec!["000000".to_owned()],
        }],
        ..server_authorizing(both())
    })
    .await;

    let refused = prove(&server, &file(STAYING)).await;

    assert!(matches!(refused, Err(ProofError::SecondFactor)));
}

#[tokio::test]
async fn the_old_key_cannot_prove_its_own_removal() {
    let server = start(server_authorizing(both())).await;

    let refused = prove(&server, &file(OLD)).await;

    assert!(matches!(refused, Err(ProofError::SameKey)));
    assert_eq!(
        server.observed.lock().expect("observed").connections_opened,
        0
    );
}

#[tokio::test]
async fn an_unreadable_staying_key_is_said_before_anything_is_dialled() {
    let server = start(server_authorizing(both())).await;
    let staying = StayingKey::File {
        path: client_key_path(OLD),
        passphrase: None,
    };

    let refused = prove(&server, &staying).await;

    assert!(matches!(
        refused,
        Err(ProofError::Connect(ConnectError::KeyFile(_)))
    ));
    assert_eq!(
        server.observed.lock().expect("observed").connections_opened,
        0
    );
}

#[tokio::test]
async fn an_unknown_host_key_ends_the_proof() {
    let server = start(server_authorizing(both())).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let options = common::options_empty(dir.path());

    let refused = prove_with(&server, &file(STAYING), &options).await;

    assert!(matches!(
        refused,
        Err(ProofError::Connect(ConnectError::UnknownHostKey { .. }))
    ));
    assert!(offers(&server).is_empty());
}

#[tokio::test]
async fn an_agent_key_stays_and_the_agent_signs_for_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = KeyFile::read(client_key_path(STAYING))
        .expect("fixture")
        .decrypt(None)
        .expect("loads");
    let fingerprint = key
        .public_key()
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    let agent = fake_agent::start(dir.path(), vec![Entry::key(key)]);
    let server = start(server_authorizing(both())).await;
    let mut options = options_trusting(dir.path(), server.port, "host-ed25519");
    options.agent = agent.source.clone();

    let proof = prove_with(&server, &StayingKey::Agent { fingerprint }, &options)
        .await
        .expect("proven");

    assert_eq!(proof.old_key(), OldKeyAnswer::Accepted);
    assert_eq!(agent.sign_requests().len(), 1, "the agent signs once");
}

#[tokio::test]
async fn an_agent_key_no_agent_holds_is_not_available() {
    let server = start(server_authorizing(both())).await;
    let staying = StayingKey::Agent {
        fingerprint: "SHA256:held-by-nobody".to_owned(),
    };

    let refused = prove(&server, &staying).await;

    assert!(matches!(refused, Err(ProofError::KeyNotAvailable)));
    assert_eq!(
        server.observed.lock().expect("observed").connections_opened,
        0
    );
}

#[tokio::test]
async fn the_proof_goes_through_the_gateway_and_its_connection_stays_usable() {
    let target = start(server_authorizing(both())).await;
    let gateway = start(Spec {
        forwarding: true,
        ..server_authorizing(vec![client_public_key(STAYING)])
    })
    .await;
    let dir = tempfile::tempdir().expect("tempdir");
    let options = options_trusting(dir.path(), target.port, "host-ed25519");
    heimdall_ssh::KnownHosts::new(&options.known_hosts)
        .learn(
            common::LOOPBACK,
            gateway.port,
            &common::host_public_key("host-ed25519"),
        )
        .expect("learn");
    let mut hop = profile(gateway.port, Some(STAYING));
    hop.id = ProfileId::new("gateway");

    let proof = prove_key(
        &[hop],
        &profile(target.port, None),
        &file(STAYING),
        &client_public_key(OLD),
        &options,
        Arc::new(ScriptedPrompter::default()),
        CancellationToken::new(),
    )
    .await
    .expect("proven");

    let ran = proof
        .connection()
        .run_command(
            common::COMMAND_SHELL,
            b"printf %s \"$HOME\"",
            common::STEP_TIMEOUT,
            CancellationToken::new(),
        )
        .await
        .expect("runs through the gateway");
    let home = String::from_utf8_lossy(&ran.stdout);
    assert!(!home.is_empty());
    assert_ne!(
        Some(home.as_ref()),
        std::env::var("HOME").ok().as_deref(),
        "a home of the server's own"
    );
}

#[tokio::test]
async fn a_second_proof_signs_first_and_offers_the_old_key_apart() {
    // This server counts two refusals: with the old key offered before the signature, on the
    // same connection, the signature would never be heard.
    let server = start(Spec {
        max_auth_attempts: 2,
        ..server_authorizing(vec![client_public_key(STAYING)])
    })
    .await;
    let dir = tempfile::tempdir().expect("tempdir");
    let options = options_trusting(dir.path(), server.port, "host-ed25519");

    let proof = prove_again(
        &[],
        &profile(server.port, None),
        &file(STAYING),
        &client_public_key(OLD),
        &options,
        Arc::new(ScriptedPrompter::default()),
        CancellationToken::new(),
    )
    .await
    .expect("proven");

    assert_eq!(proof.old_key(), OldKeyAnswer::Refused);
    assert_eq!(
        server.observed.lock().expect("observed").connections_opened,
        2
    );
}
