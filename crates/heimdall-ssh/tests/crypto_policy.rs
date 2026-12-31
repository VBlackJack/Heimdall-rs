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

//! The crypto policy of each hop, against the in-process server.

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use common::fake_agent::{self, Entry};
use common::{
    PASSWORD, STEP_TIMEOUT, ScriptedPrompter, Spec, TestServer, client_key_path, client_public_key,
    host_public_key, options_empty, profile, start,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::ssh_policy::CryptoPolicy;
use heimdall_ssh::{
    Algorithm, ConnectError, ConnectOptions, Connection, HopSecrets, KeyFile, KnownHosts, Outcome,
    PolicyAlgorithm, Secret, StepOf, diagnose_route, establish_via,
};
use russh::MethodKind;
use russh::keys::HashAlg;
use tokio_util::sync::CancellationToken;

const LOOPBACK: &str = "127.0.0.1";
const GATEWAY_ID: &str = "gateway";
const TARGET_ID: &str = "test";

/// A server whose only key exchange Standard offers and Strict does not.
async fn weak_kex() -> TestServer {
    start(Spec {
        kex: Some(vec![russh::kex::DH_G14_SHA256]),
        methods: vec![MethodKind::Password],
        forwarding: true,
        ..Spec::default()
    })
    .await
}

async fn modern() -> TestServer {
    start(Spec {
        methods: vec![MethodKind::Password],
        forwarding: true,
        ..Spec::default()
    })
    .await
}

fn trusting(dir: &Path, trusted: &[&TestServer]) -> ConnectOptions {
    let options = options_empty(dir);
    for server in trusted {
        KnownHosts::new(&options.known_hosts)
            .learn(LOOPBACK, server.port, &host_public_key("host-ed25519"))
            .expect("learn");
    }
    options
}

fn policies(entries: &[(&str, CryptoPolicy)]) -> HashMap<ProfileId, CryptoPolicy> {
    entries
        .iter()
        .map(|(id, policy)| (ProfileId::new(*id), *policy))
        .collect()
}

fn gateway_profile(port: u16) -> SshProfile {
    SshProfile {
        id: ProfileId::new(GATEWAY_ID),
        ..profile(port, None)
    }
}

async fn login(
    route: &[SshProfile],
    target: &SshProfile,
    options: &ConnectOptions,
) -> Result<Connection, ConnectError> {
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD, PASSWORD]));
    tokio::time::timeout(
        STEP_TIMEOUT,
        establish_via(route, target, options, prompter, CancellationToken::new()),
    )
    .await
    .expect("in time")
}

fn refused_kex(result: Result<Connection, ConnectError>, at: u16) {
    match result {
        Err(ConnectError::CryptoPolicyRefused {
            port,
            kind: PolicyAlgorithm::KeyExchange,
            offered,
            ..
        }) => {
            assert_eq!(port, at);
            assert!(
                offered
                    .iter()
                    .any(|name| name == "diffie-hellman-group14-sha256"),
                "{offered:?}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn strict_refuses_what_standard_takes_with_and_without_a_recorded_key() {
    let server = weak_kex().await;
    let target = profile(server.port, None);
    for recorded in [false, true] {
        let dir = tempfile::tempdir().expect("dir");
        let trusted: &[&TestServer] = if recorded { &[&server] } else { &[] };
        let mut options = trusting(dir.path(), trusted);
        options.crypto = Some(policies(&[(TARGET_ID, CryptoPolicy::StrictModern)]));
        refused_kex(login(&[], &target, &options).await, server.port);
        options.crypto = Some(policies(&[(TARGET_ID, CryptoPolicy::Standard)]));
        let standard = login(&[], &target, &options).await;
        match standard {
            Ok(_) if recorded => {}
            Err(ConnectError::UnknownHostKey { .. }) if !recorded => {}
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn strict_applies_to_the_hop_it_is_given_to() {
    for weak_gateway in [true, false] {
        let gateway = if weak_gateway {
            weak_kex().await
        } else {
            modern().await
        };
        let server = if weak_gateway {
            modern().await
        } else {
            weak_kex().await
        };
        let dir = tempfile::tempdir().expect("dir");
        let mut options = trusting(dir.path(), &[&gateway, &server]);
        let route = [gateway_profile(gateway.port)];
        let target = profile(server.port, None);
        let strict = CryptoPolicy::StrictModern;
        let standard = CryptoPolicy::Standard;
        let (weak, fine) = if weak_gateway {
            (GATEWAY_ID, TARGET_ID)
        } else {
            (TARGET_ID, GATEWAY_ID)
        };

        options.crypto = Some(policies(&[(weak, strict), (fine, standard)]));
        let at = if weak_gateway {
            gateway.port
        } else {
            server.port
        };
        refused_kex(login(&route, &target, &options).await, at);

        options.crypto = Some(policies(&[(weak, standard), (fine, strict)]));
        let through = login(&route, &target, &options).await;
        assert!(through.is_ok(), "{through:?}");
    }
}

#[tokio::test]
async fn a_hop_without_an_entry_is_refused_before_anything_is_dialled() {
    let gateway = modern().await;
    let server = modern().await;
    let dir = tempfile::tempdir().expect("dir");
    let mut options = trusting(dir.path(), &[&gateway, &server]);
    let route = [gateway_profile(gateway.port)];
    options.crypto = Some(policies(&[(GATEWAY_ID, CryptoPolicy::Standard)]));
    let result = login(&route, &profile(server.port, None), &options).await;
    assert!(
        matches!(result, Err(ConnectError::CryptoPolicyMissing { port, .. }) if port == server.port),
        "{result:?}"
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

/// A server that lists `ssh-rsa` as its only RSA signature algorithm.
async fn sha1_only() -> TestServer {
    start(Spec {
        methods: vec![MethodKind::PublicKey],
        key_algorithms: Some(vec![Algorithm::Ed25519, Algorithm::Rsa { hash: None }]),
        authorized: vec![client_public_key("rsa-openssh")],
        ..Spec::default()
    })
    .await
}

const SHA256_RSA: Algorithm = Algorithm::Rsa {
    hash: Some(HashAlg::Sha256),
};

#[tokio::test]
async fn strict_never_signs_with_sha1_from_a_key_file() {
    for (policy, expected) in [
        (CryptoPolicy::Standard, Algorithm::Rsa { hash: None }),
        (CryptoPolicy::StrictModern, SHA256_RSA),
    ] {
        let server = sha1_only().await;
        let dir = tempfile::tempdir().expect("dir");
        let mut options = trusting(dir.path(), &[&server]);
        options.crypto = Some(policies(&[(TARGET_ID, policy)]));
        let mut target = profile(server.port, None);
        target.key_path = Some(client_key_path("rsa-openssh"));
        let result = login(&[], &target, &options).await;
        assert!(result.is_ok(), "{result:?}");
        let observed = server.observed.lock().expect("observed");
        assert_eq!(observed.attempts.len(), 1);
        assert!(
            observed
                .offered_algorithms
                .iter()
                .all(|offered| *offered == expected),
            "{:?}",
            observed.offered_algorithms
        );
    }
}

#[tokio::test]
async fn strict_never_asks_an_agent_to_sign_with_sha1() {
    // The agent protocol's flag for SHA-256.
    for (policy, flags) in [(CryptoPolicy::Standard, 0), (CryptoPolicy::StrictModern, 2)] {
        let server = sha1_only().await;
        let dir = tempfile::tempdir().expect("dir");
        let key = KeyFile::read(client_key_path("rsa-openssh"))
            .expect("read")
            .decrypt(None)
            .expect("plain");
        let agent = fake_agent::start(dir.path(), vec![Entry::key(key)]);
        let mut options = trusting(dir.path(), &[&server]);
        options.agent = agent.source.clone();
        options.crypto = Some(policies(&[(TARGET_ID, policy)]));
        let result = login(&[], &profile(server.port, None), &options).await;
        assert!(result.is_ok(), "{result:?}");
        let asked: Vec<u32> = agent
            .sign_requests()
            .iter()
            .map(|request| request.flags)
            .collect();
        assert_eq!(asked, [flags]);
    }
}

/// A strict connection to `server`, for which the RSA key is the one recorded.
async fn strict_against_rsa_record(server: &TestServer) -> Result<Connection, ConnectError> {
    let dir = tempfile::tempdir().expect("dir");
    let mut options = options_empty(dir.path());
    KnownHosts::new(&options.known_hosts)
        .learn(LOOPBACK, server.port, &host_public_key("host-rsa-2048"))
        .expect("learn");
    options.crypto = Some(policies(&[(TARGET_ID, CryptoPolicy::StrictModern)]));
    login(&[], &profile(server.port, None), &options).await
}

#[tokio::test]
async fn strict_keeps_the_mismatch_of_a_changed_key_when_a_modern_one_is_offered() {
    let server = start(Spec {
        host_keys: vec!["host-ed25519", "host-rsa-2048"],
        key_algorithms: Some(vec![Algorithm::Ed25519, Algorithm::Rsa { hash: None }]),
        ..Spec::default()
    })
    .await;
    let result = strict_against_rsa_record(&server).await;
    assert!(
        matches!(result, Err(ConnectError::HostKeyAlgorithmMismatch { .. })),
        "{result:?}"
    );
}

#[tokio::test]
async fn strict_refuses_by_policy_a_server_offering_no_modern_host_key() {
    let server = start(Spec {
        host_keys: vec!["host-rsa-2048"],
        key_algorithms: Some(vec![Algorithm::Rsa { hash: None }]),
        ..Spec::default()
    })
    .await;
    let result = strict_against_rsa_record(&server).await;
    assert!(
        matches!(
            result,
            Err(ConnectError::CryptoPolicyRefused {
                kind: PolicyAlgorithm::HostKey,
                ..
            })
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_route_test_has_every_policy_before_it_dials_and_names_a_refusal() {
    let near = modern().await;
    let far = weak_kex().await;
    let dir = tempfile::tempdir().expect("dir");
    let mut options = trusting(dir.path(), &[&near, &far]);
    let hops = [gateway_profile(near.port), profile(far.port, None)];
    let secrets = [HopSecrets {
        password: Some(Secret::new(PASSWORD.to_owned())),
        ..HopSecrets::default()
    }];
    let run = async |options: &ConnectOptions| {
        let mut steps = Vec::new();
        diagnose_route(
            &hops,
            &[secrets[0].clone(), secrets[0].clone()],
            None,
            options,
            CancellationToken::new(),
            |step| steps.push((step.of, step.outcome)),
        )
        .await;
        steps
    };

    options.crypto = Some(policies(&[(GATEWAY_ID, CryptoPolicy::Standard)]));
    assert_eq!(
        run(&options).await,
        vec![(StepOf::Gateway(1), Outcome::CryptoPolicy)]
    );
    assert_eq!(
        near.observed.lock().expect("observed").connections_opened,
        0
    );

    options.crypto = Some(policies(&[
        (GATEWAY_ID, CryptoPolicy::Standard),
        (TARGET_ID, CryptoPolicy::StrictModern),
    ]));
    assert_eq!(
        run(&options).await,
        vec![
            (StepOf::Gateway(0), Outcome::Passed),
            (StepOf::Gateway(1), Outcome::CryptoPolicy),
        ]
    );
}
