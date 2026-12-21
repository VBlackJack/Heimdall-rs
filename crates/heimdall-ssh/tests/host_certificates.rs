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

//! Host certificates and the trust rules beside `known_hosts`, against in-process servers:
//! a certificate signed by an authority named for the server is trusted and nothing is
//! learnt; any other is judged as the key it carries, the reason said; a revoked key or
//! authority ends the connection, however it is otherwise trusted; a rules file that cannot
//! be read ends every connection, and names itself.

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{
    LOOPBACK, PASSWORD, STEP_TIMEOUT, ScriptedPrompter, Spec, TestServer, host_private_key,
    host_public_key, options_empty, options_trusting, profile, start,
};
use heimdall_ssh::{
    ConnectError, ConnectOptions, HopSecrets, HostCertificateProblem, HostPolicy, KnownHosts,
    KnownHostsError, Outcome, Pins, PublicKey, RuleKind, Secret, Step, StepOf, connect,
    diagnose_route, establish_via, fingerprint, has_trusted_key, trusted_host_key,
};
use russh::MethodKind;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Certificate, HashAlg};
use tokio_util::sync::CancellationToken;

const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
const NONCE: [u8; 16] = [3; 16];

/// The authority whose certificates the rules name.
const AUTHORITY: &str = "host-ed25519-other";

/// An authority the rules name for no server of the tests.
const OTHER_AUTHORITY: &str = "host-ecdsa";

/// The server's own key, which its certificates certify.
const SERVER_KEY: &str = "host-ed25519";

/// How long the background writer of a "seen" time is given before a test looks for what it
/// should not have written.
const WRITER_GRACE: Duration = Duration::from_millis(400);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
}

/// What a host certificate under test is like; the default is a good one for the loopback.
struct Template {
    cert_type: CertType,
    principals: Vec<&'static str>,
    valid_after: u64,
    valid_before: u64,
}

impl Default for Template {
    fn default() -> Self {
        Self {
            cert_type: CertType::Host,
            principals: vec![LOOPBACK],
            valid_after: now() - HOUR,
            valid_before: now() + DAY,
        }
    }
}

impl Template {
    fn sign(&self, subject: &str, signer: &str) -> Certificate {
        let subject = host_public_key(subject);
        let mut builder = Builder::new(
            NONCE,
            subject.key_data().clone(),
            self.valid_after,
            self.valid_before,
        )
        .expect("builder");
        builder.cert_type(self.cert_type).expect("type");
        builder.key_id("host-1").expect("key id");
        for principal in &self.principals {
            builder.valid_principal(*principal).expect("principal");
        }
        builder.sign(&host_private_key(signer)).expect("signed")
    }
}

/// A good certificate for `subject`, signed by the authority.
fn good(subject: &str) -> Certificate {
    Template::default().sign(subject, AUTHORITY)
}

/// The key as a rule writes it: its algorithm and its base64.
fn key_text(key: &PublicKey) -> String {
    key.to_openssh()
        .expect("openssh")
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

fn authority_line(port: u16, authority: &str) -> String {
    format!(
        "@cert-authority [{LOOPBACK}]:{port} {}",
        key_text(&host_public_key(authority))
    )
}

fn revoked_line(port: u16, key: &PublicKey) -> String {
    format!("@revoked [{LOOPBACK}]:{port} {}", key_text(key))
}

fn write_policy(options: &ConnectOptions, lines: &[String]) {
    let policy = HostPolicy::beside(&options.known_hosts);
    std::fs::write(policy.path(), lines.join("\n") + "\n").expect("rules written");
}

/// A server with a password to log in with, presenting `certificates`.
async fn serve(certificates: Vec<Certificate>) -> TestServer {
    start(Spec {
        methods: vec![MethodKind::Password],
        host_certificates: certificates,
        forwarding: true,
        ..Spec::default()
    })
    .await
}

async fn login(port: u16, options: &ConnectOptions) -> Result<(), ConnectError> {
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));
    tokio::time::timeout(
        STEP_TIMEOUT,
        connect(
            &profile(port, None),
            options,
            prompter,
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connect finished in time")
    .map(drop)
}

/// Names of the files in `dir`, sorted.
fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("listed")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

fn unknown(error: ConnectError) -> (PublicKey, Option<HostCertificateProblem>) {
    let ConnectError::UnknownHostKey {
        key, certificate, ..
    } = error
    else {
        panic!("expected UnknownHostKey, got {error:?}");
    };
    (*key, certificate)
}

fn revoked(error: ConnectError) -> (String, u16, String) {
    let ConnectError::HostKeyRevoked {
        host,
        port,
        fingerprint,
    } = error
    else {
        panic!("expected HostKeyRevoked, got {error:?}");
    };
    (host, port, fingerprint)
}

// ---- a certificate from an authority named for the server -----------------------------

#[tokio::test]
async fn a_certificate_from_the_authority_named_for_the_server_is_trusted_and_nothing_is_learnt() {
    let server = serve(vec![good(SERVER_KEY)]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    write_policy(&options, &[authority_line(server.port, AUTHORITY)]);

    let result = login(server.port, &options).await;
    assert!(result.is_ok(), "{:?}", result.err());
    tokio::time::sleep(WRITER_GRACE).await;
    assert_eq!(
        files(dir.path()),
        ["known_hosts.policy"],
        "the key it certifies is not learnt, nor recorded as seen"
    );
}

#[tokio::test]
async fn a_server_trusted_through_its_authority_is_not_recorded_as_seen_though_its_key_is_recorded()
{
    let server = serve(vec![good(SERVER_KEY)]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    write_policy(&options, &[authority_line(server.port, AUTHORITY)]);
    let before = files(dir.path());

    let result = login(server.port, &options).await;
    assert!(result.is_ok(), "{:?}", result.err());
    tokio::time::sleep(WRITER_GRACE).await;
    assert_eq!(
        files(dir.path()),
        before,
        "its last seen time is not written: it is the certificate that was trusted"
    );
}

#[tokio::test]
async fn a_server_trusted_by_its_recorded_key_is_recorded_as_seen() {
    // The counterpart of the test above: without a certificate, the time is written, so
    // that the absence there says something.
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    let before = files(dir.path());

    let result = login(server.port, &options).await;
    assert!(result.is_ok(), "{:?}", result.err());
    tokio::time::sleep(WRITER_GRACE).await;
    assert_ne!(files(dir.path()), before, "the details file appeared");
}

#[tokio::test]
async fn a_certificate_from_an_rsa_host_key_is_of_a_family_the_server_was_offered() {
    let server = start(Spec {
        host_keys: vec!["host-rsa-2048"],
        methods: vec![MethodKind::Password],
        host_certificates: vec![good("host-rsa-2048")],
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    write_policy(&options, &[authority_line(server.port, AUTHORITY)]);

    let result = login(server.port, &options).await;
    assert!(result.is_ok(), "{:?}", result.err());
}

#[tokio::test]
async fn a_server_no_authority_is_named_for_is_never_offered_certificates() {
    let server = serve(vec![good(SERVER_KEY)]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    // An authority for another port: nothing is named for this server.
    write_policy(&options, &[authority_line(server.port + 1, AUTHORITY)]);

    let error = login(server.port, &options).await.expect_err("unknown");
    let (key, certificate) = unknown(error);
    assert_eq!(key.key_data(), host_public_key(SERVER_KEY).key_data());
    assert_eq!(
        certificate, None,
        "had a certificate been offered for, the server would have presented it"
    );
}

#[tokio::test]
async fn a_server_that_presents_a_key_where_a_certificate_is_expected_says_so_in_the_question() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    write_policy(&options, &[authority_line(server.port, AUTHORITY)]);

    let (_, certificate) = unknown(login(server.port, &options).await.expect_err("unknown"));
    assert_eq!(certificate, Some(HostCertificateProblem::NotPresented));
}

#[tokio::test]
async fn a_valid_certificate_wins_over_a_different_recorded_key() {
    let server = serve(vec![good(SERVER_KEY)]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, "host-ed25519-other");
    write_policy(&options, &[authority_line(server.port, AUTHORITY)]);

    let result = login(server.port, &options).await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        KnownHosts::new(&options.known_hosts)
            .recorded(LOOPBACK, server.port)
            .expect("recorded")
            .len(),
        1,
        "the key it certifies is not added to the keys recorded"
    );
}

#[tokio::test]
async fn an_authority_of_other_servers_only_does_not_sign_for_this_one() {
    // `[127.0.0.1]:port` trusts the authority; `*.lab` trusts another. The certificate of the
    // other names this server as a principal, and is worth nothing for it.
    let server = serve(vec![Template::default().sign(SERVER_KEY, OTHER_AUTHORITY)]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    write_policy(
        &options,
        &[
            authority_line(server.port, AUTHORITY),
            format!(
                "@cert-authority *.lab {}",
                key_text(&host_public_key(OTHER_AUTHORITY))
            ),
        ],
    );

    let (key, certificate) = unknown(login(server.port, &options).await.expect_err("unknown"));
    assert_eq!(certificate, Some(HostCertificateProblem::UnknownAuthority));
    assert_eq!(key.key_data(), host_public_key(SERVER_KEY).key_data());
}

// ---- a certificate that is not trusted: judged as its key, the reason said ----------------

#[tokio::test]
async fn an_expired_certificate_is_judged_as_its_key_and_says_why() {
    let expired = Template {
        valid_after: now() - 2 * DAY,
        valid_before: now() - DAY,
        ..Template::default()
    }
    .sign(SERVER_KEY, AUTHORITY);
    let server = serve(vec![expired]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    write_policy(&options, &[authority_line(server.port, AUTHORITY)]);

    let (key, certificate) = unknown(login(server.port, &options).await.expect_err("unknown"));
    assert_eq!(certificate, Some(HostCertificateProblem::Expired));
    assert_eq!(key.key_data(), host_public_key(SERVER_KEY).key_data());
    assert!(!options.known_hosts.exists(), "nothing learnt unasked");
}

#[tokio::test]
async fn a_certificate_that_is_not_trusted_falls_back_to_the_key_recorded_for_the_server() {
    let wrong_principal = Template {
        principals: vec!["db.corp"],
        ..Template::default()
    }
    .sign(SERVER_KEY, AUTHORITY);
    let server = serve(vec![wrong_principal]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    write_policy(&options, &[authority_line(server.port, AUTHORITY)]);

    let result = login(server.port, &options).await;
    assert!(
        result.is_ok(),
        "as OpenSSH: the key it carries is the one recorded, {:?}",
        result.err()
    );
}

#[tokio::test]
async fn a_certificate_that_is_not_trusted_says_why_when_its_key_is_not_the_recorded_one_either() {
    let wrong_principal = Template {
        principals: vec!["db.corp"],
        ..Template::default()
    }
    .sign(SERVER_KEY, AUTHORITY);
    let server = serve(vec![wrong_principal]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, "host-ed25519-other");
    write_policy(&options, &[authority_line(server.port, AUTHORITY)]);

    let error = login(server.port, &options).await.expect_err("changed");
    let ConnectError::HostKeyChanged { certificate, .. } = error else {
        panic!("expected HostKeyChanged, got {error:?}");
    };
    assert_eq!(certificate, Some(HostCertificateProblem::PrincipalMismatch));
}

// ---- revocation ---------------------------------------------------------------------------

#[tokio::test]
async fn a_revoked_key_is_refused_though_it_is_recorded_for_the_server() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    let key = host_public_key(SERVER_KEY);
    write_policy(&options, &[revoked_line(server.port, &key)]);

    let (host, port, revoked_fingerprint) =
        revoked(login(server.port, &options).await.expect_err("revoked"));
    assert_eq!((host.as_str(), port), (LOOPBACK, server.port));
    assert_eq!(revoked_fingerprint, fingerprint(&key));
}

#[tokio::test]
async fn a_revoked_key_is_refused_though_it_is_trusted_for_this_run() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    let key = host_public_key(SERVER_KEY);
    options.run_trust.trust(LOOPBACK, server.port, key.clone());
    write_policy(&options, &[revoked_line(server.port, &key)]);

    revoked(login(server.port, &options).await.expect_err("revoked"));
}

#[tokio::test]
async fn a_revoked_key_is_refused_though_its_fingerprint_is_pinned_and_it_is_not_recorded() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    let key = host_public_key(SERVER_KEY);
    let pins = Pins::beside(&options.known_hosts);
    assert!(
        pins.pin(LOOPBACK, server.port, &fingerprint(&key))
            .expect("pinned")
    );
    write_policy(&options, &[revoked_line(server.port, &key)]);

    revoked(login(server.port, &options).await.expect_err("revoked"));
    assert!(
        !options.known_hosts.exists(),
        "a revoked key matching a pin is not recorded in full"
    );
    assert_eq!(
        pins.pinned(LOOPBACK, server.port).expect("pins").len(),
        1,
        "the pin stays as it was"
    );
}

#[tokio::test]
async fn a_plain_key_the_rules_do_not_revoke_for_this_server_is_still_trusted() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    let key = host_public_key(SERVER_KEY);
    // Revoked for another port and another host only.
    write_policy(
        &options,
        &[
            revoked_line(server.port + 1, &key),
            format!("@revoked other.lab {}", key_text(&key)),
        ],
    );

    let result = login(server.port, &options).await;
    assert!(result.is_ok(), "{:?}", result.err());
}

#[tokio::test]
async fn each_hop_of_a_route_is_checked_against_its_own_host_and_port() {
    let gateway = serve(Vec::new()).await;
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), gateway.port, SERVER_KEY);
    KnownHosts::new(&options.known_hosts)
        .learn(LOOPBACK, server.port, &host_public_key(SERVER_KEY))
        .expect("learn");
    let key = host_public_key(SERVER_KEY);
    let through = |options: &ConnectOptions, prompter: Arc<ScriptedPrompter>| {
        let route = [profile(gateway.port, None)];
        let target = profile(server.port, None);
        let options = options.clone();
        async move {
            tokio::time::timeout(
                STEP_TIMEOUT,
                establish_via(
                    &route,
                    &target,
                    &options,
                    prompter,
                    CancellationToken::new(),
                ),
            )
            .await
            .expect("finished in time")
        }
    };

    // Revoked for the server only: the gateway passes, the server is refused.
    write_policy(&options, &[revoked_line(server.port, &key)]);
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD, PASSWORD]));
    let error = through(&options, prompter.clone())
        .await
        .expect_err("revoked");
    assert_eq!(revoked(error).1, server.port);
    assert_eq!(
        prompter.asked(),
        ["password"],
        "only the gateway was logged into"
    );

    // Revoked for the gateway: nobody is logged into.
    write_policy(&options, &[revoked_line(gateway.port, &key)]);
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD, PASSWORD]));
    let error = through(&options, prompter.clone())
        .await
        .expect_err("revoked");
    assert_eq!(revoked(error).1, gateway.port);
    assert!(prompter.asked().is_empty());
}

#[tokio::test]
async fn a_certificate_of_a_revoked_key_or_by_a_revoked_authority_ends_the_connection() {
    let server = serve(vec![good(SERVER_KEY)]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());

    // The key it certifies is revoked.
    write_policy(
        &options,
        &[
            authority_line(server.port, AUTHORITY),
            revoked_line(server.port, &host_public_key(SERVER_KEY)),
        ],
    );
    revoked(login(server.port, &options).await.expect_err("revoked key"));

    // The authority that signed it is revoked, another one is trusted: the certificate is
    // refused outright, not judged as the key it carries.
    write_policy(
        &options,
        &[
            authority_line(server.port, OTHER_AUTHORITY),
            revoked_line(server.port, &host_public_key(AUTHORITY)),
        ],
    );
    revoked(
        login(server.port, &options)
            .await
            .expect_err("revoked authority"),
    );
}

// ---- the probe an external client is launched after -------------------------------------

async fn probe(port: u16, options: &ConnectOptions) -> Result<PublicKey, ConnectError> {
    tokio::time::timeout(
        STEP_TIMEOUT,
        trusted_host_key(&profile(port, None), options, &CancellationToken::new()),
    )
    .await
    .expect("the probe finished in time")
}

#[tokio::test]
async fn the_probe_returns_the_key_a_trusted_certificate_certifies() {
    let server = serve(vec![good(SERVER_KEY)]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    write_policy(&options, &[authority_line(server.port, AUTHORITY)]);

    let key = probe(server.port, &options).await.expect("trusted");
    assert_eq!(
        fingerprint(&key),
        fingerprint(&host_public_key(SERVER_KEY)),
        "the fingerprint an external client is told to accept"
    );
    tokio::time::sleep(WRITER_GRACE).await;
    assert_eq!(files(dir.path()), ["known_hosts.policy"]);
}

#[tokio::test]
async fn the_probe_refuses_a_revoked_key() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    write_policy(
        &options,
        &[revoked_line(server.port, &host_public_key(SERVER_KEY))],
    );
    revoked(probe(server.port, &options).await.expect_err("revoked"));
}

// ---- the route test -----------------------------------------------------------------------

async fn outcomes(
    hops: &[heimdall_core::profile::SshProfile],
    options: &ConnectOptions,
) -> Vec<(StepOf, Outcome)> {
    let steps: Arc<Mutex<Vec<Step>>> = Arc::default();
    let seen = Arc::clone(&steps);
    let secrets = vec![
        HopSecrets {
            password: Some(Secret::new(PASSWORD.to_owned())),
            passphrase: None,
        };
        hops.len()
    ];
    tokio::time::timeout(
        STEP_TIMEOUT * 3,
        diagnose_route(
            hops,
            &secrets,
            None,
            options,
            CancellationToken::new(),
            move |step| seen.lock().expect("steps").push(step),
        ),
    )
    .await
    .expect("ended in time");
    let steps = steps.lock().expect("steps");
    steps.iter().map(|step| (step.of, step.outcome)).collect()
}

#[tokio::test]
async fn a_gateway_an_authority_is_named_for_counts_as_trusted_in_the_route_test() {
    let server = serve(vec![good(SERVER_KEY)]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    write_policy(&options, &[authority_line(server.port, AUTHORITY)]);

    assert!(has_trusted_key(LOOPBACK, server.port, &options).expect("answered"));
    assert_eq!(
        outcomes(&[profile(server.port, None)], &options).await,
        [(StepOf::Gateway(0), Outcome::Passed)]
    );
    assert!(
        !has_trusted_key(LOOPBACK, server.port + 1, &options).expect("answered"),
        "not for another port"
    );
}

#[tokio::test]
async fn a_gateway_whose_trusted_key_is_revoked_is_not_dialled_in_the_route_test() {
    // Nothing listens there: had it been dialled, the step would say the network failed.
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket
        .bind("127.0.0.1:0".parse().expect("address"))
        .expect("bind");
    let port = socket.local_addr().expect("address").port();
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), port, SERVER_KEY);
    write_policy(
        &options,
        &[revoked_line(port, &host_public_key(SERVER_KEY))],
    );

    assert!(matches!(
        has_trusted_key(LOOPBACK, port, &options),
        Err(ConnectError::HostKeyRevoked { .. })
    ));
    assert_eq!(
        outcomes(&[profile(port, None)], &options).await,
        [(StepOf::Gateway(0), Outcome::TrustRevoked)]
    );
}

// ---- a rules file that cannot be read ------------------------------------------------------

#[tokio::test]
async fn a_rules_file_that_is_corrupt_ends_every_connection_and_names_itself() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    let policy = HostPolicy::beside(&options.known_hosts);
    std::fs::write(policy.path(), "@gibberish web.lab x\n").expect("written");

    let named = |error: ConnectError| match error {
        ConnectError::KnownHosts(KnownHostsError::PolicyCorrupt { path, line }) => {
            assert_eq!(path, policy.path(), "the error names the file");
            assert_eq!(line, 1);
        }
        other => panic!("expected PolicyCorrupt, got {other:?}"),
    };
    named(login(server.port, &options).await.expect_err("connect"));
    named(probe(server.port, &options).await.expect_err("probe"));
    named(has_trusted_key(LOOPBACK, server.port, &options).expect_err("route test"));
    assert_eq!(
        outcomes(&[profile(server.port, None)], &options).await,
        [(StepOf::Gateway(0), Outcome::TrustPolicy)],
        "the route test says the rules file is at fault, not that the gateway is unavailable"
    );
    assert!(
        server.observed.lock().expect("observed").password_attempts == 0,
        "nobody signed in"
    );
}

#[tokio::test]
async fn a_rules_file_that_cannot_be_opened_is_not_an_empty_one() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    // A folder where the file should be.
    std::fs::create_dir(HostPolicy::beside(&options.known_hosts).path()).expect("folder");

    let error = login(server.port, &options).await.expect_err("refused");
    assert!(
        matches!(
            error,
            ConnectError::KnownHosts(KnownHostsError::PolicyUnreadable { .. })
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_rule_for_a_key_type_never_negotiated_does_not_stop_a_connection() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    let mut blob = 7u32.to_be_bytes().to_vec();
    blob.extend(b"ssh-dss");
    blob.extend([0, 0, 0, 1, 9]);
    write_policy(
        &options,
        &[format!(
            "@revoked * ssh-dss {}",
            data_encoding::BASE64.encode(&blob)
        )],
    );

    let result = login(server.port, &options).await;
    assert!(result.is_ok(), "{:?}", result.err());
}

// ---- the export ---------------------------------------------------------------------------

#[test]
fn the_export_leaves_out_a_key_the_rules_revoke_and_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    let hosts = KnownHosts::new(&options.known_hosts);
    let (kept, dropped) = (
        host_public_key(SERVER_KEY),
        host_public_key("host-ed25519-other"),
    );
    hosts.learn("web.lab", 22, &kept).expect("learn");
    hosts.learn("db.lab", 22, &dropped).expect("learn");
    HostPolicy::beside(&options.known_hosts)
        .add(RuleKind::Revoked, "db.lab", &key_text(&dropped))
        .expect("revoked");
    let target = dir.path().join("exported");

    let report = hosts.export_to(&target).expect("exported");
    assert_eq!((report.written, report.revoked), (1, 1));
    let text = std::fs::read_to_string(&target).expect("read");
    assert!(text.contains("web.lab"));
    assert!(!text.contains("db.lab"), "{text}");
    assert!(!text.contains(&key_text(&dropped)));
}

#[test]
fn a_hashed_rule_pattern_made_by_ssh_keygen_revokes_its_server_only() {
    // `ssh-keygen -H` on OpenSSH: the line `web.corp ssh-ed25519 ...` hashed.
    let dir = tempfile::tempdir().expect("dir");
    let known_hosts = dir.path().join("known_hosts");
    let policy = HostPolicy::beside(&known_hosts);
    let key = host_public_key(SERVER_KEY);
    policy
        .add(
            RuleKind::Revoked,
            "|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY=",
            &key_text(&key),
        )
        .expect("added");
    let rules = policy.read().expect("read");
    assert!(rules.for_host("web.corp", 22).revoked_key(&key).is_some());
    assert!(rules.for_host("db.corp", 22).revoked_key(&key).is_none());
    assert!(rules.for_host("web.corp", 2222).revoked_key(&key).is_none());
    assert_eq!(
        key.fingerprint(HashAlg::Sha256).to_string(),
        rules.entries()[0].fingerprint
    );
}

// ---- a certificate in a rule: OpenSSH revokes the key it certifies ----------------------

/// A certificate as a rule writes it: its type name and its base64.
fn certificate_text(certificate: &Certificate) -> String {
    certificate
        .to_openssh()
        .expect("openssh")
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

#[tokio::test]
async fn a_revoked_line_holding_a_certificate_revokes_the_plain_key_it_certifies() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    let certificate = Template::default().sign(SERVER_KEY, AUTHORITY);
    write_policy(
        &options,
        &[format!(
            "@revoked [{LOOPBACK}]:{} {}",
            server.port,
            certificate_text(&certificate)
        )],
    );

    let (_, port, revoked_fingerprint) =
        revoked(login(server.port, &options).await.expect_err("revoked"));
    assert_eq!(port, server.port);
    assert_eq!(
        revoked_fingerprint,
        fingerprint(&host_public_key(SERVER_KEY)),
        "the subject key is the one revoked"
    );
}

#[tokio::test]
async fn a_revoked_certificate_line_refuses_another_certificate_of_the_same_subject() {
    let server = serve(vec![good(SERVER_KEY)]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    // The revoked certificate was signed by someone else, for the same subject key.
    let other = Template::default().sign(SERVER_KEY, OTHER_AUTHORITY);
    write_policy(
        &options,
        &[
            authority_line(server.port, AUTHORITY),
            format!(
                "@revoked [{LOOPBACK}]:{} {}",
                server.port,
                certificate_text(&other)
            ),
        ],
    );
    revoked(login(server.port, &options).await.expect_err("revoked"));
}

#[tokio::test]
async fn a_revoked_certificate_line_does_not_revoke_the_authority_that_signed_it() {
    let server = serve(vec![good(SERVER_KEY)]).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    // A certificate of another subject, signed by the very authority the server's
    // certificate is signed by: only its subject is revoked.
    let unrelated = Template::default().sign(OTHER_AUTHORITY, AUTHORITY);
    write_policy(
        &options,
        &[
            authority_line(server.port, AUTHORITY),
            format!(
                "@revoked [{LOOPBACK}]:{} {}",
                server.port,
                certificate_text(&unrelated)
            ),
        ],
    );
    let result = login(server.port, &options).await;
    assert!(result.is_ok(), "{:?}", result.err());
}

#[tokio::test]
async fn an_authority_line_holding_a_certificate_makes_the_file_corrupt() {
    let server = serve(Vec::new()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, SERVER_KEY);
    let certificate = Template::default().sign(AUTHORITY, OTHER_AUTHORITY);
    write_policy(
        &options,
        &[format!(
            "@cert-authority [{LOOPBACK}]:{} {}",
            server.port,
            certificate_text(&certificate)
        )],
    );

    match login(server.port, &options).await.expect_err("refused") {
        ConnectError::KnownHosts(KnownHostsError::PolicyCorrupt { line, .. }) => {
            assert_eq!(line, 1);
        }
        other => panic!("expected PolicyCorrupt, got {other:?}"),
    }
}

// ---- the export ---------------------------------------------------------------------------

#[test]
fn a_line_an_earlier_export_wrote_is_taken_out_once_its_key_is_revoked_for_every_server_it_names() {
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    let hosts = KnownHosts::new(&options.known_hosts);
    let (kept, revoked_key) = (
        host_public_key(SERVER_KEY),
        host_public_key("host-ed25519-other"),
    );
    hosts.learn("web.lab", 22, &kept).expect("learn");
    hosts.learn("db.lab", 22, &revoked_key).expect("learn");
    HostPolicy::beside(&options.known_hosts)
        .add(RuleKind::Revoked, "db.lab", &key_text(&revoked_key))
        .expect("revoked");
    let target = dir.path().join("exported");
    let theirs = key_text(&revoked_key);
    std::fs::write(
        &target,
        format!(
            "# mine\ndb.lab {theirs}\nmine.lab {theirs}\ndb.lab,mine.lab {theirs}\ndb.lab {}\nweb.lab {}\n",
            key_text(&kept),
            key_text(&kept)
        ),
    )
    .expect("written");

    let report = hosts.export_to(&target).expect("exported");
    assert_eq!(report.revoked, 1);
    let text = std::fs::read_to_string(&target).expect("read");
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        !lines.contains(&format!("db.lab {theirs}").as_str()),
        "the revoked line an earlier export wrote is gone: {text}"
    );
    assert!(lines.contains(&"# mine"));
    assert!(
        lines.contains(&format!("mine.lab {theirs}").as_str()),
        "a line of the user's own, for a server Heimdall does not know, stays"
    );
    assert!(
        lines.contains(&format!("db.lab,mine.lab {theirs}").as_str()),
        "a line that names a server the key is not revoked for stays"
    );
    assert!(text.contains(&format!("web.lab {}", key_text(&kept))));
    assert_eq!(
        text.matches(&format!("db.lab {}", key_text(&kept))).count(),
        1,
        "another key of the same server is not the revoked one: its line stays"
    );
}

#[test]
fn the_revoked_lines_are_taken_out_though_no_key_is_left_to_export() {
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    let hosts = KnownHosts::new(&options.known_hosts);
    let revoked_key = host_public_key("host-ed25519-other");
    hosts.learn("db.lab", 22, &revoked_key).expect("learn");
    HostPolicy::beside(&options.known_hosts)
        .add(RuleKind::Revoked, "db.lab", &key_text(&revoked_key))
        .expect("revoked");
    let target = dir.path().join("exported");
    std::fs::write(
        &target,
        format!("# mine\ndb.lab {}\n", key_text(&revoked_key)),
    )
    .expect("written");

    let report = hosts.export_to(&target).expect("exported");
    assert_eq!((report.written, report.revoked), (0, 1));
    let text = std::fs::read_to_string(&target).expect("read");
    assert!(!text.contains("db.lab"), "{text}");
    assert!(text.contains("# mine"));
}

#[test]
fn a_corrupt_rules_file_stops_the_export_and_leaves_the_target_as_it_was() {
    let dir = tempfile::tempdir().expect("dir");
    let options = options_empty(dir.path());
    let hosts = KnownHosts::new(&options.known_hosts);
    hosts
        .learn("web.lab", 22, &host_public_key(SERVER_KEY))
        .expect("learn");
    let policy = HostPolicy::beside(&options.known_hosts);
    std::fs::write(policy.path(), "@gibberish web.lab x\n").expect("written");
    let target = dir.path().join("exported");
    std::fs::write(&target, "# mine\n").expect("written");

    match hosts.export_to(&target).expect_err("refused") {
        KnownHostsError::PolicyCorrupt { path, line } => {
            assert_eq!(path, policy.path());
            assert_eq!(line, 1);
        }
        other => panic!("expected PolicyCorrupt, got {other:?}"),
    }
    assert_eq!(std::fs::read_to_string(&target).expect("read"), "# mine\n");
}
