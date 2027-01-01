/*
 * Copyright 2027 Julien Bombled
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

//! The proof of a key under the crypto policy of each hop.

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use common::fake_agent::{self, Entry};
use common::{
    ScriptedPrompter, Spec, TestServer, client_key_path, client_public_key, options_trusting,
    profile, start,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::ssh_policy::CryptoPolicy;
use heimdall_ssh::{
    Algorithm, ConnectError, ConnectOptions, KeyFile, Proof, ProofError, StayingKey, prove_again,
    prove_key,
};
use russh::MethodKind;
use russh::keys::HashAlg;
use tokio_util::sync::CancellationToken;

const RSA: &str = "rsa-openssh";
const OLD: &str = "ed25519-openssh";

/// A server that takes the RSA key and lists `ssh-rsa` as its only RSA signature algorithm.
async fn sha1_only() -> TestServer {
    start(Spec {
        methods: vec![MethodKind::PublicKey],
        key_algorithms: Some(vec![Algorithm::Ed25519, Algorithm::Rsa { hash: None }]),
        authorized: vec![client_public_key(RSA)],
        ..Spec::default()
    })
    .await
}

fn strict(dir: &Path, server: &TestServer) -> ConnectOptions {
    let mut options = options_trusting(dir, server.port, "host-ed25519");
    options.crypto = Some(HashMap::from([(
        ProfileId::new("test"),
        CryptoPolicy::StrictModern,
    )]));
    options
}

async fn prove(
    again: bool,
    route: &[SshProfile],
    server: &TestServer,
    staying: &StayingKey,
    options: &ConnectOptions,
) -> Result<Proof, ProofError> {
    let (target, old) = (profile(server.port, None), client_public_key(OLD));
    let prompter = Arc::new(ScriptedPrompter::default());
    let cancel = CancellationToken::new();
    if again {
        prove_again(route, &target, staying, &old, options, prompter, cancel).await
    } else {
        prove_key(route, &target, staying, &old, options, prompter, cancel).await
    }
}

fn signed_with_sha256(server: &TestServer) {
    let observed = server.observed.lock().expect("observed");
    assert!(!observed.attempts.is_empty());
    assert!(
        !observed
            .offered_algorithms
            .contains(&Algorithm::Rsa { hash: None }),
        "{:?}",
        observed.offered_algorithms
    );
    assert!(observed.offered_algorithms.contains(&Algorithm::Rsa {
        hash: Some(HashAlg::Sha256)
    }));
}

#[tokio::test]
async fn strict_proves_an_rsa_key_file_without_sha1() {
    for again in [false, true] {
        let server = sha1_only().await;
        let dir = tempfile::tempdir().expect("dir");
        let staying = StayingKey::File {
            path: client_key_path(RSA),
            passphrase: None,
        };
        let options = strict(dir.path(), &server);
        let proven = prove(again, &[], &server, &staying, &options).await;
        assert!(proven.is_ok(), "{proven:?}");
        signed_with_sha256(&server);
    }
}

#[tokio::test]
async fn strict_proves_an_rsa_agent_key_without_sha1() {
    let server = sha1_only().await;
    let dir = tempfile::tempdir().expect("dir");
    let key = KeyFile::read(client_key_path(RSA))
        .expect("read")
        .decrypt(None)
        .expect("plain");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(key)]);
    let mut options = strict(dir.path(), &server);
    options.agent = agent.source.clone();
    let staying = StayingKey::Agent {
        fingerprint: client_public_key(RSA)
            .fingerprint(HashAlg::Sha256)
            .to_string(),
    };
    let proven = prove(false, &[], &server, &staying, &options).await;
    assert!(proven.is_ok(), "{proven:?}");
    // The agent protocol's flag for SHA-256.
    let flags: Vec<u32> = agent
        .sign_requests()
        .iter()
        .map(|request| request.flags)
        .collect();
    assert_eq!(flags, [2]);
}

#[tokio::test]
async fn a_server_without_a_policy_is_refused_before_its_gateway_is_dialled() {
    for again in [false, true] {
        let gateway = sha1_only().await;
        let server = sha1_only().await;
        let dir = tempfile::tempdir().expect("dir");
        let mut options = strict(dir.path(), &server);
        options.crypto = Some(HashMap::from([(
            ProfileId::new("gateway"),
            CryptoPolicy::Standard,
        )]));
        let mut hop = profile(gateway.port, None);
        hop.id = ProfileId::new("gateway");
        let staying = StayingKey::File {
            path: client_key_path(RSA),
            passphrase: None,
        };
        let refused = prove(again, &[hop], &server, &staying, &options).await;
        assert!(
            matches!(
                refused,
                Err(ProofError::Connect(
                    ConnectError::CryptoPolicyMissing { .. }
                ))
            ),
            "{refused:?}"
        );
        assert_eq!(
            gateway
                .observed
                .lock()
                .expect("observed")
                .connections_opened,
            0
        );
    }
}
