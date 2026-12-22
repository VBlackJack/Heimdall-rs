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

//! A session limited to one SSH agent key: only that key (and its certificate) is offered, after
//! the profile's key file, with no cap and no other agent key ever. A key the agents do not
//! hold ends the connection before anything is dialled, and again when signing in. Each gateway
//! on the way has a key of its own.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::fake_agent::{self, Behaviour, Entry};
use common::{
    Attempt, CertificateMode, FIXTURE_PASSPHRASE, KbdRound, PASSWORD, STEP_TIMEOUT,
    ScriptedPrompter, Spec, TestServer, client_key_path, client_public_key, host_private_key,
    options_trusting, profile, start,
};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_ssh::{
    AgentSource, ChosenKeyFailure, ChosenKeyUnused, ConnectError, ConnectOptions, Connection,
    KeyFile, KnownHosts, Secret, connect, establish_via,
};
use russh::MethodKind;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Certificate, PrivateKey, PublicKey};
use tokio_util::sync::CancellationToken;

/// `ssh-keygen -lf` of the `ed25519-openssh` fixture.
const ED25519: &str = "SHA256:T4mtd9F82fHC/2siuv/eSzmN3c3Y6tiGOOxaMC2fHqo";

/// `ssh-keygen -lf` of the `ed25519-openssh-encrypted` fixture.
const ED25519_OTHER: &str = "SHA256:mU+uwYrzPHotSgs6groz2x8QRhVKw21A56NSjNOeP0U";

/// The keys an agent can hold that no test server authorises, unless a test says so.
const DECOYS: [&str; 3] = ["host-ed25519", "host-ed25519-other", "host-ecdsa"];

/// The id of the profile the tests connect to, as `common::profile` gives it.
const PROFILE_ID: &str = "test";

/// The id the tests give the gateway.
const GATEWAY_ID: &str = "gateway";

/// What a certificate is signed by, and what the server trusts.
const CA: &str = "host-ed25519-other";

/// Key identifier of the certificates the tests mint.
const KEY_ID: &str = "tester@example";

/// The nonce of every certificate: the tests do not need it to be random.
const NONCE: [u8; 16] = [3; 16];

/// Seconds in an hour, and in a day.
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
}

fn fixture_private_key(name: &str) -> PrivateKey {
    KeyFile::read(client_key_path(name))
        .expect("fixture")
        .decrypt(Some(&Secret::new(FIXTURE_PASSPHRASE.to_owned())))
        .expect("decrypts")
}

fn decoys() -> Vec<PrivateKey> {
    DECOYS.iter().map(|name| host_private_key(name)).collect()
}

/// A user certificate for the tester, valid now, signed by [`CA`].
fn certificate_of(subject: &PublicKey) -> Certificate {
    let mut builder = Builder::new(
        NONCE,
        subject.key_data().clone(),
        now() - HOUR,
        now() + 30 * DAY,
    )
    .expect("builder");
    builder.cert_type(CertType::User).expect("type");
    builder.key_id(KEY_ID).expect("key id");
    builder.valid_principal(common::USER).expect("principal");
    builder.sign(&host_private_key(CA)).expect("signed")
}

/// A server that takes public keys or a password, and authorises `authorized`.
fn server_for(authorized: Vec<PublicKey>) -> Spec {
    Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        authorized,
        ..Spec::default()
    }
}

/// Options limiting the profile `id` to the agent key `fingerprint`, with `agent` to ask.
fn limited(
    dir: &Path,
    port: u16,
    agent: AgentSource,
    id: &str,
    fingerprint: &str,
) -> ConnectOptions {
    let mut options = options_trusting(dir, port, "host-ed25519");
    options.agent = agent;
    options
        .agent_keys
        .insert(ProfileId::new(id), fingerprint.to_owned());
    options
}

async fn login(
    profile: &SshProfile,
    options: &ConnectOptions,
    prompter: &Arc<ScriptedPrompter>,
) -> Result<(), ConnectError> {
    tokio::time::timeout(
        STEP_TIMEOUT,
        connect(profile, options, prompter.clone(), CancellationToken::new()),
    )
    .await
    .expect("connect finished in time")
    .map(drop)
}

fn offers(server: &TestServer) -> Vec<PublicKey> {
    server
        .observed
        .lock()
        .expect("observed")
        .publickey_offers
        .clone()
}

fn attempts(server: &TestServer) -> Vec<Attempt> {
    server.observed.lock().expect("observed").attempts.clone()
}

fn connections(server: &TestServer) -> usize {
    server.observed.lock().expect("observed").connections_opened
}

/// The same keys, by their material: russh's `PublicKey` equality includes the comment.
fn same_keys(seen: &[PublicKey], expected: &[&PublicKey]) -> bool {
    seen.len() == expected.len()
        && seen
            .iter()
            .zip(expected)
            .all(|(seen, expected)| seen.key_data() == expected.key_data())
}

#[tokio::test]
async fn with_a_chosen_key_only_that_key_is_offered_to_the_server() {
    let chosen = fixture_private_key("ed25519-openssh");
    let server = start(server_for(vec![chosen.public_key().clone()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let mut held = decoys();
    held.insert(1, chosen.clone());
    let agent = fake_agent::start(dir.path(), held.into_iter().map(Entry::key).collect());
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;

    assert!(result.is_ok(), "{result:?}");
    assert!(
        same_keys(&offers(&server), &[chosen.public_key()]),
        "four keys held, the server saw one: {:?}",
        offers(&server)
    );
    assert_eq!(agent.sign_requests().len(), 1, "the agent signed once");
}

#[tokio::test]
async fn a_chosen_key_beyond_the_cap_of_three_is_still_offered() {
    let chosen = fixture_private_key("ed25519-openssh");
    let server = start(server_for(vec![chosen.public_key().clone()])).await;
    let dir = tempfile::tempdir().expect("dir");
    // Three keys come first: without a chosen key, the cap would stop there.
    let mut held: Vec<Entry> = decoys().into_iter().map(Entry::key).collect();
    held.push(Entry::key(chosen.clone()));
    let agent = fake_agent::start(dir.path(), held);
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;

    assert!(result.is_ok(), "{result:?}");
    assert!(same_keys(&offers(&server), &[chosen.public_key()]));
}

#[tokio::test]
async fn the_certificate_of_the_chosen_key_is_offered_before_the_key() {
    let chosen = fixture_private_key("ed25519-openssh");
    let cert = certificate_of(chosen.public_key());
    // The authority is trusted and the key is not authorised: only the certificate logs in.
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey],
        trusted_user_ca: Some(host_private_key(CA).public_key().clone()),
        certified: vec![chosen.public_key().clone()],
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    // The agent lists the key before its certificate.
    let agent = fake_agent::start(
        dir.path(),
        vec![
            Entry::key(chosen.clone()),
            Entry::certified(cert, chosen.clone()),
        ],
    );
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;

    assert!(result.is_ok(), "{result:?}");
    assert!(
        matches!(attempts(&server).as_slice(), [Attempt::Cert { .. }]),
        "the certificate logged in before the key was tried: {:?}",
        attempts(&server)
    );
}

#[tokio::test]
async fn the_key_follows_its_certificate_when_the_server_refuses_the_certificate() {
    let chosen = fixture_private_key("ed25519-openssh");
    let cert = certificate_of(chosen.public_key());
    // No authority is trusted: the certificate is refused, the key is authorised.
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey],
        authorized: vec![chosen.public_key().clone()],
        certified: vec![chosen.public_key().clone()],
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(
        dir.path(),
        vec![
            Entry::key(chosen.clone()),
            Entry::certified(cert, chosen.clone()),
        ],
    );
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;

    assert!(result.is_ok(), "{result:?}");
    assert!(
        matches!(
            attempts(&server).as_slice(),
            [Attempt::Cert { .. }, Attempt::Key(key)] if key.key_data() == chosen.public_key().key_data()
        ),
        "{:?}",
        attempts(&server)
    );
}

#[tokio::test]
async fn the_certificate_of_another_key_is_not_offered_for_the_chosen_one() {
    let chosen = fixture_private_key("ed25519-openssh");
    let other = fixture_private_key("ed25519-openssh-encrypted");
    // A certificate the server would take, for a key that is not the chosen one.
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        authorized: vec![chosen.public_key().clone()],
        trusted_user_ca: Some(host_private_key(CA).public_key().clone()),
        certified: vec![other.public_key().clone()],
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(
        dir.path(),
        vec![
            Entry::certified(certificate_of(other.public_key()), other.clone()),
            Entry::key(chosen.clone()),
        ],
    );
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;

    assert!(result.is_ok(), "{result:?}");
    assert!(
        matches!(
            attempts(&server).as_slice(),
            [Attempt::Key(key)] if key.key_data() == chosen.public_key().key_data()
        ),
        "{:?}",
        attempts(&server)
    );
}

#[tokio::test]
async fn the_profiles_key_file_is_offered_first_and_the_chosen_key_second() {
    let file_key = client_public_key("ed25519-openssh");
    let chosen = fixture_private_key("ed25519-openssh-encrypted");
    // Only the chosen key is authorised: the file's key is refused first.
    let server = start(server_for(vec![chosen.public_key().clone()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(
        dir.path(),
        decoys()
            .into_iter()
            .chain([chosen.clone()])
            .map(Entry::key)
            .collect(),
    );
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519_OTHER,
    );

    let result = login(
        &profile(server.port, Some("ed25519-openssh")),
        &options,
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;

    assert!(result.is_ok(), "{result:?}");
    assert!(
        same_keys(&offers(&server), &[&file_key, chosen.public_key()]),
        "{:?}",
        offers(&server)
    );
}

#[tokio::test]
async fn a_chosen_key_that_is_the_key_file_is_not_offered_twice() {
    let same = fixture_private_key("ed25519-openssh");
    // Nothing is authorised: the key is refused, and only the password logs in.
    let server = start(server_for(Vec::new())).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(
        dir.path(),
        decoys()
            .into_iter()
            .chain([same.clone()])
            .map(Entry::key)
            .collect(),
    );
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    let result = login(
        &profile(server.port, Some("ed25519-openssh")),
        &options,
        &Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
    )
    .await;

    assert!(result.is_ok(), "{result:?}");
    assert!(
        same_keys(&offers(&server), &[same.public_key()]),
        "offered once, as the key file's: {:?}",
        offers(&server)
    );
}

#[tokio::test]
async fn a_chosen_key_no_agent_holds_ends_the_connection_before_anything_is_dialled() {
    // The server would take the key the agent does hold: it is never tried in its place.
    let held = fixture_private_key("ed25519-openssh");
    let server = start(server_for(vec![held.public_key().clone()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(held)]);
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519_OTHER,
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
    )
    .await;

    assert!(
        matches!(
            &result,
            Err(ConnectError::AgentKeyNotLoaded { fingerprint, gateway: false })
                if fingerprint == ED25519_OTHER
        ),
        "{result:?}"
    );
    assert_eq!(connections(&server), 0, "no TCP connection was made");
    assert!(agent.sign_requests().is_empty(), "no other key was tried");
}

#[tokio::test]
async fn a_malformed_chosen_key_matches_nothing_rather_than_widening_to_every_key() {
    let held = fixture_private_key("ed25519-openssh");
    let server = start(server_for(vec![held.public_key().clone()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(held)]);
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        "not a fingerprint",
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::default()),
    )
    .await;

    assert!(
        matches!(
            &result,
            Err(ConnectError::AgentKeyNotLoaded { fingerprint, .. })
                if fingerprint == "not a fingerprint"
        ),
        "{result:?}"
    );
    assert!(agent.sign_requests().is_empty());
}

#[tokio::test]
async fn a_chosen_key_and_no_agent_at_all_is_a_missing_key_not_a_plain_login() {
    let server = start(server_for(Vec::new())).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = limited(
        dir.path(),
        server.port,
        AgentSource::Disabled,
        PROFILE_ID,
        ED25519,
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
    )
    .await;

    assert!(
        matches!(result, Err(ConnectError::AgentKeyNotLoaded { .. })),
        "{result:?}"
    );
    assert_eq!(connections(&server), 0);
}

#[tokio::test]
async fn a_key_removed_after_the_preflight_is_missed_when_signing_in() {
    let chosen = fixture_private_key("ed25519-openssh");
    let other = fixture_private_key("ed25519-openssh-encrypted");
    // The server takes both: the key left in the agent would log in, were it offered.
    let server = start(server_for(vec![
        chosen.public_key().clone(),
        other.public_key().clone(),
    ]))
    .await;
    let dir = tempfile::tempdir().expect("dir");
    // Listed in the preflight; its second listing, when signing in, no longer has the first.
    let agent = fake_agent::start_with(
        dir.path(),
        vec![Entry::key(chosen), Entry::key(other)],
        Behaviour {
            forget_first_after_listings: Some(1),
            ..Behaviour::default()
        },
    );
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
    )
    .await;

    assert!(
        matches!(
            &result,
            Err(ConnectError::AgentKeyNotLoaded { fingerprint, gateway: false })
                if fingerprint == ED25519
        ),
        "{result:?}"
    );
    assert_eq!(connections(&server), 1, "it was dialled: the agent changed");
    assert!(offers(&server).is_empty(), "no other key was offered");
    assert!(agent.sign_requests().is_empty());
}

/// A gateway server, a server behind it, and the keys each accepts.
struct Route {
    gateway: TestServer,
    server: TestServer,
    gateway_key: PrivateKey,
    server_key: PrivateKey,
}

async fn route() -> Route {
    let gateway_key = fixture_private_key("ed25519-openssh");
    let server_key = fixture_private_key("ed25519-openssh-encrypted");
    let gateway = start(Spec {
        forwarding: true,
        ..server_for(vec![gateway_key.public_key().clone()])
    })
    .await;
    let server = start(server_for(vec![server_key.public_key().clone()])).await;
    Route {
        gateway,
        server,
        gateway_key,
        server_key,
    }
}

/// The gateway's profile, with an id of its own.
fn gateway_profile(port: u16) -> SshProfile {
    SshProfile {
        id: ProfileId::new(GATEWAY_ID),
        ..profile(port, None)
    }
}

async fn through(route: &Route, options: &ConnectOptions) -> Result<Connection, ConnectError> {
    tokio::time::timeout(
        STEP_TIMEOUT,
        establish_via(
            &[gateway_profile(route.gateway.port)],
            &profile(route.server.port, None),
            options,
            Arc::new(ScriptedPrompter::default()),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connected in time")
}

fn trusting_both(dir: &Path, route: &Route, agent: AgentSource) -> ConnectOptions {
    let mut options = options_trusting(dir, route.gateway.port, "host-ed25519");
    KnownHosts::new(&options.known_hosts)
        .learn(
            common::LOOPBACK,
            route.server.port,
            &common::host_public_key("host-ed25519"),
        )
        .expect("learn");
    options.agent = agent;
    options
}

#[tokio::test]
async fn each_hop_offers_the_key_chosen_for_it_alone() {
    let route = route().await;
    let dir = tempfile::tempdir().expect("dir");
    // Both keys among decoys: a hop that offered what the agent holds would offer several.
    let mut held: Vec<Entry> = decoys().into_iter().map(Entry::key).collect();
    held.push(Entry::key(route.server_key.clone()));
    held.push(Entry::key(route.gateway_key.clone()));
    let agent = fake_agent::start(dir.path(), held);
    let mut options = trusting_both(dir.path(), &route, agent.source.clone());
    options
        .agent_keys
        .insert(ProfileId::new(GATEWAY_ID), ED25519.to_owned());
    options
        .agent_keys
        .insert(ProfileId::new(PROFILE_ID), ED25519_OTHER.to_owned());

    let result = through(&route, &options).await;

    assert!(result.is_ok(), "{:?}", result.err());
    assert!(
        same_keys(&offers(&route.gateway), &[route.gateway_key.public_key()]),
        "gateway: {:?}",
        offers(&route.gateway)
    );
    assert!(
        same_keys(&offers(&route.server), &[route.server_key.public_key()]),
        "server: {:?}",
        offers(&route.server)
    );
}

#[tokio::test]
async fn a_gateways_chosen_key_that_is_not_loaded_is_said_of_the_gateway_before_any_dialling() {
    let route = route().await;
    let dir = tempfile::tempdir().expect("dir");
    // The server's key is loaded; the gateway's is not.
    let agent = fake_agent::start(dir.path(), vec![Entry::key(route.server_key.clone())]);
    let mut options = trusting_both(dir.path(), &route, agent.source.clone());
    options
        .agent_keys
        .insert(ProfileId::new(GATEWAY_ID), ED25519.to_owned());
    options
        .agent_keys
        .insert(ProfileId::new(PROFILE_ID), ED25519_OTHER.to_owned());

    let result = through(&route, &options).await;

    assert!(
        matches!(
            &result,
            Err(ConnectError::AgentKeyNotLoaded { fingerprint, gateway: true })
                if fingerprint == ED25519
        ),
        "{:?}",
        result.err()
    );
    assert_eq!(connections(&route.gateway), 0);
    assert_eq!(connections(&route.server), 0);
}

#[tokio::test]
async fn the_servers_chosen_key_that_is_not_loaded_is_said_of_the_server_not_the_gateway() {
    let route = route().await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(route.gateway_key.clone())]);
    let mut options = trusting_both(dir.path(), &route, agent.source.clone());
    options
        .agent_keys
        .insert(ProfileId::new(GATEWAY_ID), ED25519.to_owned());
    options
        .agent_keys
        .insert(ProfileId::new(PROFILE_ID), ED25519_OTHER.to_owned());

    let result = through(&route, &options).await;

    assert!(
        matches!(
            &result,
            Err(ConnectError::AgentKeyNotLoaded { fingerprint, gateway: false })
                if fingerprint == ED25519_OTHER
        ),
        "{:?}",
        result.err()
    );
    assert_eq!(connections(&route.gateway), 0, "refused before dialling");
}

#[tokio::test]
async fn a_hop_with_no_chosen_key_still_offers_what_the_agent_holds() {
    let route = route().await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(
        dir.path(),
        vec![
            Entry::key(route.gateway_key.clone()),
            Entry::key(route.server_key.clone()),
        ],
    );
    let mut options = trusting_both(dir.path(), &route, agent.source.clone());
    // Only the server is limited: the gateway offers the agent's keys, in the agent's order.
    options
        .agent_keys
        .insert(ProfileId::new(PROFILE_ID), ED25519_OTHER.to_owned());

    let result = through(&route, &options).await;

    assert!(result.is_ok(), "{:?}", result.err());
    assert!(same_keys(
        &offers(&route.server),
        &[route.server_key.public_key()]
    ));
}

/// Long enough for a cancellation to end a wait, short of the limit on listing an agent's keys.
const CANCEL_AFTER: Duration = Duration::from_millis(100);

/// What a test that waits for a cancellation allows: well under the five seconds an agent that
/// never lists its keys is waited for.
const PROMPTLY: Duration = Duration::from_secs(3);

#[tokio::test]
async fn a_chosen_key_the_server_refuses_is_never_followed_by_the_agents_other_keys() {
    let chosen = fixture_private_key("ed25519-openssh");
    let others = decoys();
    // Every key but the chosen one is authorised: any other key offered would log in.
    let server = start(server_for(
        others.iter().map(|key| key.public_key().clone()).collect(),
    ))
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let mut held: Vec<Entry> = others.into_iter().map(Entry::key).collect();
    held.insert(1, Entry::key(chosen.clone()));
    let agent = fake_agent::start(dir.path(), held);
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
    )
    .await;

    // The chosen key is refused; the password, not another agent key, logs in.
    assert!(result.is_ok(), "{result:?}");
    assert!(
        same_keys(&offers(&server), &[chosen.public_key()]),
        "{:?}",
        offers(&server)
    );
    assert!(
        agent.sign_requests().is_empty(),
        "refused before any signature, and nothing else was signed"
    );
}

#[tokio::test]
async fn a_gateways_chosen_key_the_gateway_refuses_is_never_followed_by_the_agents_other_keys() {
    let gateway_key = fixture_private_key("ed25519-openssh");
    let server_key = fixture_private_key("ed25519-openssh-encrypted");
    let others = decoys();
    let authorised: Vec<PublicKey> = others.iter().map(|key| key.public_key().clone()).collect();
    let gateway = start(Spec {
        forwarding: true,
        ..server_for(authorised.clone())
    })
    .await;
    let server = start(server_for(authorised)).await;
    let route = Route {
        gateway,
        server,
        gateway_key: gateway_key.clone(),
        server_key: server_key.clone(),
    };
    let dir = tempfile::tempdir().expect("dir");
    let mut held: Vec<Entry> = others.into_iter().map(Entry::key).collect();
    held.insert(1, Entry::key(gateway_key.clone()));
    held.insert(2, Entry::key(server_key.clone()));
    let agent = fake_agent::start(dir.path(), held);
    let mut options = trusting_both(dir.path(), &route, agent.source.clone());
    options
        .agent_keys
        .insert(ProfileId::new(GATEWAY_ID), ED25519.to_owned());
    options
        .agent_keys
        .insert(ProfileId::new(PROFILE_ID), ED25519_OTHER.to_owned());

    let result = tokio::time::timeout(
        STEP_TIMEOUT,
        establish_via(
            &[gateway_profile(route.gateway.port)],
            &profile(route.server.port, None),
            &options,
            Arc::new(ScriptedPrompter::passwords(&[PASSWORD, PASSWORD])),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connected in time");

    assert!(result.is_ok(), "{:?}", result.err());
    assert!(same_keys(
        &offers(&route.gateway),
        &[gateway_key.public_key()]
    ));
    assert!(same_keys(
        &offers(&route.server),
        &[server_key.public_key()]
    ));
}

#[tokio::test]
async fn a_certificate_accepted_as_one_factor_ends_the_key_attempts_of_the_chosen_key() {
    let chosen = fixture_private_key("ed25519-openssh");
    let cert = certificate_of(chosen.public_key());
    // The certificate is the first factor only: the password comes next.
    let server = start(Spec {
        methods: vec![MethodKind::PublicKey, MethodKind::Password],
        trusted_user_ca: Some(host_private_key(CA).public_key().clone()),
        certified: vec![chosen.public_key().clone()],
        certificates: CertificateMode::FirstFactor,
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(
        dir.path(),
        vec![
            Entry::key(chosen.clone()),
            Entry::certified(cert, chosen.clone()),
        ],
    );
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    let result = login(
        &profile(server.port, None),
        &options,
        &Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
    )
    .await;

    assert!(result.is_ok(), "{result:?}");
    assert!(
        matches!(attempts(&server).as_slice(), [Attempt::Cert { .. }]),
        "the plain key was not offered after the certificate went through: {:?}",
        attempts(&server)
    );
}

#[tokio::test]
async fn cancelling_while_the_agents_are_asked_ends_the_connection_before_it_is_dialled() {
    let chosen = fixture_private_key("ed25519-openssh");
    let server = start(server_for(vec![chosen.public_key().clone()])).await;
    let dir = tempfile::tempdir().expect("dir");
    // An agent that never lists its keys.
    let agent = fake_agent::start_with(
        dir.path(),
        vec![Entry::key(chosen)],
        Behaviour {
            silent_listing: true,
            ..Behaviour::default()
        },
    );
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );
    let cancel = CancellationToken::new();
    let stopper = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(CANCEL_AFTER).await;
        stopper.cancel();
    });

    let result = tokio::time::timeout(
        PROMPTLY,
        connect(
            &profile(server.port, None),
            &options,
            Arc::new(ScriptedPrompter::default()),
            cancel,
        ),
    )
    .await
    .expect("the cancellation ended the wait");

    assert!(
        matches!(result, Err(ConnectError::Cancelled)),
        "{:?}",
        result.err()
    );
    assert_eq!(connections(&server), 0);
}

/// The hops of the server's connection that did not use their chosen key.
async fn unused_after_password(
    agent: &fake_agent::FakeAgent,
    server: &TestServer,
    dir: &Path,
) -> Vec<ChosenKeyUnused> {
    let options = limited(dir, server.port, agent.source.clone(), PROFILE_ID, ED25519);
    tokio::time::timeout(
        STEP_TIMEOUT,
        establish_via(
            &[],
            &profile(server.port, None),
            &options,
            Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connected in time")
    .expect("the password signs in")
    .unused_chosen_keys()
    .to_vec()
}

#[tokio::test]
async fn a_refused_chosen_key_is_said_when_another_method_signs_in() {
    let chosen = fixture_private_key("ed25519-openssh");
    let server = start(server_for(Vec::new())).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(chosen)]);
    assert_eq!(
        unused_after_password(&agent, &server, dir.path()).await,
        [ChosenKeyUnused {
            gateway: None,
            failure: ChosenKeyFailure::Refused,
        }]
    );
}

#[tokio::test]
async fn an_agent_that_does_not_sign_is_said_as_such() {
    let chosen = fixture_private_key("ed25519-openssh");
    let server = start(server_for(vec![chosen.public_key().clone()])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start_refusing(dir.path(), vec![Entry::key(chosen)]);
    assert_eq!(
        unused_after_password(&agent, &server, dir.path()).await,
        [ChosenKeyUnused {
            gateway: None,
            failure: ChosenKeyFailure::NotSigned,
        }]
    );
}

#[tokio::test]
async fn a_chosen_key_that_signs_in_says_nothing_and_a_gateway_s_refused_one_is_named() {
    let route = route().await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(
        dir.path(),
        vec![
            Entry::key(route.gateway_key.clone()),
            Entry::key(route.server_key.clone()),
        ],
    );
    let mut options = trusting_both(dir.path(), &route, agent.source.clone());
    options
        .agent_keys
        .insert(ProfileId::new(PROFILE_ID), ED25519_OTHER.to_owned());
    options
        .agent_keys
        .insert(ProfileId::new(GATEWAY_ID), ED25519.to_owned());
    let connection = through(&route, &options).await.expect("both keys sign in");
    assert!(connection.unused_chosen_keys().is_empty());

    // The gateway is now given the server's key, which it refuses: its password signs in.
    options
        .agent_keys
        .insert(ProfileId::new(GATEWAY_ID), ED25519_OTHER.to_owned());
    let connection = tokio::time::timeout(
        STEP_TIMEOUT,
        establish_via(
            &[gateway_profile(route.gateway.port)],
            &profile(route.server.port, None),
            &options,
            Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connected in time")
    .expect("the gateway takes its password");
    assert_eq!(
        connection.unused_chosen_keys(),
        [ChosenKeyUnused {
            gateway: Some(gateway_profile(route.gateway.port).name),
            failure: ChosenKeyFailure::Refused,
        }]
    );
}

#[tokio::test]
async fn a_server_that_accepts_no_key_is_said_when_another_method_signs_in() {
    let chosen = fixture_private_key("ed25519-openssh");
    let server = start(Spec {
        methods: vec![MethodKind::Password],
        ..server_for(Vec::new())
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(chosen)]);
    assert_eq!(
        unused_after_password(&agent, &server, dir.path()).await,
        [ChosenKeyUnused {
            gateway: None,
            failure: ChosenKeyFailure::NotAccepted,
        }]
    );
}

#[tokio::test]
async fn nothing_is_said_when_the_profiles_own_key_file_signs_in() {
    let file_key = client_public_key("ed25519-openssh");
    let chosen = fixture_private_key("ed25519-openssh-encrypted");
    let server = start(server_for(vec![file_key])).await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(chosen)]);
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519_OTHER,
    );

    let connection = tokio::time::timeout(
        STEP_TIMEOUT,
        establish_via(
            &[],
            &profile(server.port, Some("ed25519-openssh")),
            &options,
            Arc::new(ScriptedPrompter::default()),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connected in time")
    .expect("the key file signs in");

    assert!(connection.unused_chosen_keys().is_empty());
}

#[tokio::test]
async fn a_server_that_stops_listing_keys_before_the_chosen_one_is_said() {
    let file_key = client_public_key("ed25519-openssh");
    let chosen = fixture_private_key("ed25519-openssh-encrypted");
    // The key file reaches the signature check, is refused, and keys are listed no more.
    let server = start(Spec {
        certified: vec![file_key],
        after_refused_key: Some(vec![MethodKind::Password]),
        ..server_for(Vec::new())
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(chosen)]);
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519_OTHER,
    );

    let connection = tokio::time::timeout(
        STEP_TIMEOUT,
        establish_via(
            &[],
            &profile(server.port, Some("ed25519-openssh")),
            &options,
            Arc::new(ScriptedPrompter::passwords(&[PASSWORD])),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connected in time")
    .expect("the password signs in");

    assert_eq!(
        connection.unused_chosen_keys(),
        [ChosenKeyUnused {
            gateway: None,
            failure: ChosenKeyFailure::NotAccepted,
        }]
    );
}

#[tokio::test]
async fn a_limited_hop_offers_its_key_listed_after_a_first_factor_before_the_password() {
    let chosen = fixture_private_key("ed25519-openssh");
    let server = start(Spec {
        methods: vec![MethodKind::KeyboardInteractive, MethodKind::Password],
        kbd_rounds: vec![KbdRound {
            prompts: vec![("Password: ".to_owned(), false)],
            expected: vec![PASSWORD.to_owned()],
            ..KbdRound::default()
        }],
        after_keyboard: Some(vec![MethodKind::PublicKey, MethodKind::Password]),
        ..server_for(vec![chosen.public_key().clone()])
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(chosen.clone())]);

    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    // One answer for the first factor, and one left for the password, never to be used.
    let connection = tokio::time::timeout(
        STEP_TIMEOUT,
        establish_via(
            &[],
            &profile(server.port, None),
            &options,
            Arc::new(ScriptedPrompter::passwords(&[PASSWORD, PASSWORD])),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connected in time")
    .expect("the key signs in");

    assert!(connection.unused_chosen_keys().is_empty());
    assert!(
        same_keys(&offers(&server), &[chosen.public_key()]),
        "{:?}",
        offers(&server)
    );
}

#[tokio::test]
async fn a_key_listed_after_a_refusal_without_partial_success_does_not_hold_the_password_back() {
    let chosen = fixture_private_key("ed25519-openssh");
    // Keys are listed only once keyboard-interactive was refused: nothing was accepted, so
    // no further pass follows this one, and the password has to be tried in it.
    let server = start(Spec {
        methods: vec![MethodKind::KeyboardInteractive, MethodKind::Password],
        kbd_rounds: vec![KbdRound {
            prompts: vec![("Password: ".to_owned(), false)],
            expected: vec!["not the password".to_owned()],
            ..KbdRound::default()
        }],
        after_refused_keyboard: Some(vec![MethodKind::PublicKey, MethodKind::Password]),
        ..server_for(vec![chosen.public_key().clone()])
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let agent = fake_agent::start(dir.path(), vec![Entry::key(chosen)]);
    let options = limited(
        dir.path(),
        server.port,
        agent.source.clone(),
        PROFILE_ID,
        ED25519,
    );

    let connection = tokio::time::timeout(
        STEP_TIMEOUT,
        establish_via(
            &[],
            &profile(server.port, None),
            &options,
            Arc::new(ScriptedPrompter::passwords(&[PASSWORD, PASSWORD])),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connected in time")
    .expect("the password signs in");

    assert_eq!(
        connection.unused_chosen_keys(),
        [ChosenKeyUnused {
            gateway: None,
            failure: ChosenKeyFailure::NotAccepted,
        }]
    );
    assert!(offers(&server).is_empty(), "{:?}", offers(&server));
}
