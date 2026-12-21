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

//! A dial started while the startup merge of the user's revocations runs waits for it, then
//! reads the trust rules the merge wrote: the destination and each gateway hop, the key probe
//! of the external programs, and the route test.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{
    PASSWORD, STEP_TIMEOUT, ScriptedPrompter, Spec, TestServer, host_public_key, options_trusting,
    profile, start,
};
use heimdall_ssh::{
    ConnectError, ConnectOptions, GateRelease, HopSecrets, HostPolicy, Outcome, RuleKind, Secret,
    StartupGate, Step, StepOf, diagnose_route, establish_via, trusted_host_key,
};
use russh::MethodKind;
use tokio_util::sync::CancellationToken;

const KEY: &str = "host-ed25519";

/// Long enough for a dial that did not wait to have finished on a loopback server.
const WAIT: Duration = Duration::from_millis(500);

/// A server, and options that trust its key, with a closed gate and its release.
async fn closed(dir: &std::path::Path) -> (TestServer, ConnectOptions, GateRelease) {
    let server = start(Spec {
        methods: vec![MethodKind::Password],
        forwarding: true,
        ..Spec::default()
    })
    .await;
    let mut options = options_trusting(dir, server.port, KEY);
    let (gate, release) = StartupGate::closed();
    options.startup_gate = gate;
    (server, options, release)
}

/// What the startup merge writes: the server's key revoked for it.
fn revoke(options: &ConnectOptions, port: u16) {
    let key = host_public_key(KEY).to_openssh().expect("key text");
    HostPolicy::beside(&options.known_hosts)
        .add(RuleKind::Revoked, &format!("[127.0.0.1]:{port}"), &key)
        .expect("rule written");
}

fn revoked(error: &ConnectError) -> bool {
    matches!(error, ConnectError::HostKeyRevoked { .. })
}

#[tokio::test]
async fn the_key_probe_waits_for_the_merge_then_sees_what_it_wrote() {
    let dir = tempfile::tempdir().expect("dir");
    let (server, options, release) = closed(dir.path()).await;
    let port = server.port;
    let probing = tokio::spawn({
        let options = options.clone();
        async move { trusted_host_key(&profile(port, None), &options, &CancellationToken::new()).await }
    });
    tokio::time::sleep(WAIT).await;
    assert!(!probing.is_finished(), "the probe waits for the merge");
    revoke(&options, port);
    release.release();
    let done = tokio::time::timeout(STEP_TIMEOUT, probing)
        .await
        .expect("goes on once the merge ended")
        .expect("joined");
    assert!(
        done.as_ref().err().is_some_and(revoked),
        "reads the rules the merge wrote: {done:?}"
    );
}

#[tokio::test]
async fn a_merge_that_ends_without_writing_lets_the_dial_go_on() {
    let dir = tempfile::tempdir().expect("dir");
    let (server, options, release) = closed(dir.path()).await;
    let port = server.port;
    let probing = tokio::spawn(async move {
        trusted_host_key(&profile(port, None), &options, &CancellationToken::new()).await
    });
    tokio::time::sleep(WAIT).await;
    assert!(!probing.is_finished(), "waiting");
    // A failed or panicked merge only drops its release.
    drop(release);
    let done = tokio::time::timeout(STEP_TIMEOUT, probing)
        .await
        .expect("goes on")
        .expect("joined");
    assert!(done.is_ok(), "{done:?}");
}

#[tokio::test]
async fn a_cancelled_dial_stops_waiting() {
    let dir = tempfile::tempdir().expect("dir");
    let (server, options, _release) = closed(dir.path()).await;
    let cancel = CancellationToken::new();
    let probing = tokio::spawn({
        let cancel = cancel.clone();
        let port = server.port;
        async move { trusted_host_key(&profile(port, None), &options, &cancel).await }
    });
    tokio::time::sleep(WAIT).await;
    cancel.cancel();
    let done = tokio::time::timeout(STEP_TIMEOUT, probing)
        .await
        .expect("stops")
        .expect("joined");
    assert!(matches!(done, Err(ConnectError::Cancelled)), "{done:?}");
}

#[tokio::test]
async fn a_connection_waits_for_the_merge_then_sees_what_it_wrote() {
    let dir = tempfile::tempdir().expect("dir");
    let (server, options, release) = closed(dir.path()).await;
    let port = server.port;
    let connecting = tokio::spawn({
        let options = options.clone();
        async move {
            establish_via(
                &[],
                &profile(port, None),
                &options,
                Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
                CancellationToken::new(),
            )
            .await
            .map(|_| ())
        }
    });
    tokio::time::sleep(WAIT).await;
    assert!(!connecting.is_finished(), "the connection waits");
    revoke(&options, port);
    release.release();
    let done = tokio::time::timeout(STEP_TIMEOUT, connecting)
        .await
        .expect("goes on")
        .expect("joined");
    assert!(
        done.as_ref().err().is_some_and(revoked),
        "reads the rules the merge wrote: {done:?}"
    );
}

#[tokio::test]
async fn the_route_test_waits_for_the_merge_then_sees_what_it_wrote() {
    let dir = tempfile::tempdir().expect("dir");
    let (server, options, release) = closed(dir.path()).await;
    let port = server.port;
    let testing = tokio::spawn({
        let options = options.clone();
        async move {
            let steps: Arc<Mutex<Vec<Step>>> = Arc::default();
            let seen = Arc::clone(&steps);
            diagnose_route(
                &[profile(port, None)],
                &[HopSecrets {
                    password: Some(Secret::new(PASSWORD.to_owned())),
                    passphrase: None,
                }],
                None,
                &options,
                CancellationToken::new(),
                move |step| seen.lock().expect("steps").push(step),
            )
            .await;
            let steps = steps.lock().expect("steps");
            steps
                .iter()
                .map(|step| (step.of, step.outcome))
                .collect::<Vec<_>>()
        }
    });
    tokio::time::sleep(WAIT).await;
    assert!(!testing.is_finished(), "the test waits");
    revoke(&options, port);
    release.release();
    let seen = tokio::time::timeout(STEP_TIMEOUT, testing)
        .await
        .expect("goes on")
        .expect("joined");
    assert_eq!(seen, [(StepOf::Gateway(0), Outcome::TrustRevoked)]);
}

#[tokio::test]
async fn the_route_test_does_not_conclude_before_the_merge_ended() {
    let dir = tempfile::tempdir().expect("dir");
    let (server, mut options, release) = closed(dir.path()).await;
    // No key trusted: the test would answer "trust required" at once, were it not waiting.
    options.known_hosts = dir.path().join("elsewhere").join("known_hosts");
    let port = server.port;
    let testing = tokio::spawn(async move {
        let steps: Arc<Mutex<Vec<Step>>> = Arc::default();
        let seen = Arc::clone(&steps);
        diagnose_route(
            &[profile(port, None)],
            &[HopSecrets::default()],
            None,
            &options,
            CancellationToken::new(),
            move |step| seen.lock().expect("steps").push(step),
        )
        .await;
        let steps = steps.lock().expect("steps");
        steps
            .iter()
            .map(|step| (step.of, step.outcome))
            .collect::<Vec<_>>()
    });
    tokio::time::sleep(WAIT).await;
    assert!(!testing.is_finished(), "the test waits");
    release.release();
    let seen = tokio::time::timeout(STEP_TIMEOUT, testing)
        .await
        .expect("goes on")
        .expect("joined");
    assert_eq!(seen, [(StepOf::Gateway(0), Outcome::TrustRequired)]);
}

/// The merge of the user's revocations into a file of rules that cannot be written.
fn merge_without_writing(options: &ConnectOptions, port: u16) {
    let policy = HostPolicy::beside(&options.known_hosts);
    std::fs::write(policy.path(), "# mine\n").expect("policy");
    let before = std::fs::metadata(policy.path())
        .expect("metadata")
        .permissions();
    let mut only = before.clone();
    only.set_readonly(true);
    std::fs::set_permissions(policy.path(), only).expect("read-only");
    let key = host_public_key(KEY).to_openssh().expect("key text");
    let merged = policy.merge_revoked(&format!("@revoked [127.0.0.1]:{port} {key}\n"));
    std::fs::set_permissions(policy.path(), before).expect("restored");
    assert!(merged.is_err(), "{merged:?}");
}

#[tokio::test]
async fn a_revocation_that_could_not_be_saved_refuses_the_dial_and_the_route_test() {
    let dir = tempfile::tempdir().expect("dir");
    let (server, options, release) = closed(dir.path()).await;
    let port = server.port;
    // Cloned before the gate opens, as a click does.
    let probing = tokio::spawn({
        let options = options.clone();
        async move { trusted_host_key(&profile(port, None), &options, &CancellationToken::new()).await }
    });
    merge_without_writing(&options, port);
    release.release();
    let done = tokio::time::timeout(STEP_TIMEOUT, probing)
        .await
        .expect("goes on")
        .expect("joined");
    assert!(done.as_ref().err().is_some_and(revoked), "{done:?}");

    let steps: Arc<Mutex<Vec<Step>>> = Arc::default();
    let seen = Arc::clone(&steps);
    diagnose_route(
        &[profile(port, None)],
        &[HopSecrets {
            password: Some(Secret::new(PASSWORD.to_owned())),
            passphrase: None,
        }],
        None,
        &options,
        CancellationToken::new(),
        move |step| seen.lock().expect("steps").push(step),
    )
    .await;
    let outcomes: Vec<_> = steps
        .lock()
        .expect("steps")
        .iter()
        .map(|step| step.outcome)
        .collect();
    assert_eq!(outcomes, [Outcome::TrustRevoked]);
}
