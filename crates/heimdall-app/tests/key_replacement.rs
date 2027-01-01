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

//! A key replaced on one server: nothing is removed unless the new key is proven, and whatever
//! is not certain afterwards leaves the originals where they can be found. The server is the
//! local double, its account's home a temporary folder.

#[path = "../../heimdall-ssh/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use common::{
    FIXTURE_PASSPHRASE, KeysFrom, Lax, ScriptedPrompter, Spec, TestServer, client_key_path,
    client_public_key, options_trusting, profile, start,
};
use heimdall_app::key_replacement::{
    Access, Outcome, Prepared, ServerAccess, SignedIn, SigningIn, Stopped, commit, prepare,
};
use heimdall_core::profile::ProfileId;
use heimdall_core::tools::authorized_keys::replace::{Key, Refusal};
use heimdall_core::tools::authorized_keys::{RemoteOutput, RemoteShell, RunFailure, RunFuture};
use heimdall_ssh::{
    CertificateFileProblem, ConnectError, Connection, HopSecrets, KeyFileError, KnownHosts,
    OldKeyAnswer, ProofError, Secret, StayingKey, establish_via,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

const NEW: &str = "ed25519-openssh";
const OLD: &str = "ed25519-openssh-encrypted";

fn line(name: &str) -> String {
    client_public_key(name).to_openssh().expect("a line")
}

fn key(name: &str) -> Key {
    let line = line(name);
    let mut words = line.split(' ');
    Key {
        key_type: words.next().expect("type").to_owned(),
        key_base64: words.next().expect("blob").to_owned(),
    }
}

/// The session already open: a shell on its connection.
struct Session(Connection);

impl RemoteShell for Session {
    fn run<'a>(&'a self, script: &'a str) -> RunFuture<'a> {
        Box::pin(async move {
            let end = self
                .0
                .run_command(
                    common::COMMAND_SHELL,
                    script.as_bytes(),
                    common::STEP_TIMEOUT,
                    CancellationToken::new(),
                )
                .await
                .map_err(|_| RunFailure)?;
            Ok(RemoteOutput {
                status: end.status,
                stdout: String::from_utf8_lossy(&end.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&end.stderr).into_owned(),
            })
        })
    }
}

/// A server whose account reads `.ssh/authorized_keys` of `home`.
struct Server {
    listening: TestServer,
    home: TempDir,
    trust: TempDir,
}

impl Server {
    async fn with(lines: &[String], lax: Lax) -> Self {
        let home = tempfile::tempdir().expect("a home");
        std::fs::create_dir(home.path().join(".ssh")).expect("folder");
        let text = lines.join("\n") + "\n";
        std::fs::write(file_of(home.path()), text).expect("keys");
        Self::sharing(home, lax).await
    }

    async fn sharing(home: TempDir, lax: Lax) -> Self {
        let path = home.path().to_owned();
        Self {
            listening: serve(path, lax).await,
            home,
            trust: tempfile::tempdir().expect("trust"),
        }
    }

    fn keys(&self) -> String {
        std::fs::read_to_string(file_of(self.home.path())).expect("keys")
    }

    /// The originals kept beside the file.
    fn originals(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.home.path().join(".ssh"))
            .expect("folder")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.to_string_lossy().contains("heimdall-original"))
            .collect()
    }

    fn access(&self) -> ServerAccess {
        let options = options_trusting(self.trust.path(), self.listening.port, "host-ed25519");
        ServerAccess {
            route: Vec::new(),
            secrets: Vec::new(),
            profile: profile(self.listening.port, None),
            staying: StayingKey::File {
                path: client_key_path(NEW),
                passphrase: Some(Secret::new(FIXTURE_PASSPHRASE.to_owned())),
            },
            old: client_public_key(OLD),
            options,
        }
    }

    async fn session(&self) -> Session {
        let access = self.access();
        let connection = establish_via(
            &[],
            &profile(self.listening.port, Some(NEW)),
            &access.options,
            Arc::new(ScriptedPrompter::default()),
            CancellationToken::new(),
        )
        .await;
        // The session was opened with the old key, before the new one was added.
        let connection = match connection {
            Ok(connection) => connection,
            Err(_) => establish_via(
                &[],
                &profile(self.listening.port, Some(OLD)),
                &access.options,
                Arc::new(ScriptedPrompter {
                    passphrases: std::sync::Mutex::new(
                        [Some(FIXTURE_PASSPHRASE.to_owned())].into(),
                    ),
                    ..ScriptedPrompter::default()
                }),
                CancellationToken::new(),
            )
            .await
            .expect("the session"),
        };
        Session(connection)
    }
}

fn file_of(home: &Path) -> PathBuf {
    home.join(".ssh/authorized_keys")
}

async fn serve(home: PathBuf, lax: Lax) -> TestServer {
    start(Spec {
        home: Some(home),
        keys_from: KeysFrom::Home,
        lax,
        ..Spec::default()
    })
    .await
}

/// A shell that stops answering once `lost`, or that starts each script with `before`.
struct Altered {
    inner: Box<dyn RemoteShell + Send>,
    lost: Arc<AtomicBool>,
    before: &'static str,
}

impl RemoteShell for Altered {
    fn run<'a>(&'a self, script: &'a str) -> RunFuture<'a> {
        Box::pin(async move {
            if self.lost.load(Ordering::SeqCst) {
                return Err(RunFailure);
            }
            self.inner.run(&format!("{}{script}", self.before)).await
        })
    }
}

/// What the second sign-in of a replacement meets.
enum Second {
    /// The server says what it says.
    AsItIs,
    /// The new key is refused.
    Refused,
    /// The new key is refused, and the file was written to meanwhile.
    RefusedAfterAnEdit(PathBuf),
    /// The server does not answer.
    NoAnswer,
    /// Another server answers.
    Elsewhere(Box<ServerAccess>),
    /// The old key is still accepted.
    OldKeyStillAccepted,
    /// The sign-in fails as said.
    Fails(fn() -> ProofError),
    /// The new key is refused, and the shell of the first sign-in answers no more.
    RefusedAndTheFirstLost(Arc<AtomicBool>),
    /// Another server answers the first sign-in.
    FirstElsewhere(Box<ServerAccess>),
    /// The server cannot make a hard link.
    WithoutHardLinks,
}

struct Scripted {
    real: ServerAccess,
    second: Second,
    asked: AtomicUsize,
}

impl Access for Scripted {
    fn sign_in(&self) -> SigningIn<'_> {
        if self.asked.fetch_add(1, Ordering::SeqCst) == 0 {
            let (lost, before) = match &self.second {
                Second::RefusedAndTheFirstLost(lost) => (lost.clone(), ""),
                Second::WithoutHardLinks => (Arc::default(), "ln() { return 1; }; "),
                Second::FirstElsewhere(other) => return other.sign_in(),
                _ => return self.real.sign_in(),
            };
            return Box::pin(async move {
                let signed = self.real.sign_in().await?;
                Ok(SignedIn {
                    shell: Box::new(Altered {
                        inner: signed.shell,
                        lost,
                        before,
                    }),
                    ..signed
                })
            });
        }
        match &self.second {
            Second::AsItIs | Second::FirstElsewhere(_) | Second::WithoutHardLinks => {
                self.real.sign_in()
            }
            Second::Fails(error) => Box::pin(async move { Err(error()) }),
            Second::RefusedAndTheFirstLost(lost) => Box::pin(async move {
                lost.store(true, Ordering::SeqCst);
                Err(ProofError::Refused)
            }),
            Second::Elsewhere(other) => other.sign_in(),
            Second::Refused => Box::pin(async { Err(ProofError::Refused) }),
            Second::RefusedAfterAnEdit(file) => Box::pin(async move {
                let mut text = std::fs::read_to_string(file).expect("keys");
                text.push_str("# edited\n");
                std::fs::write(file, text).expect("keys");
                Err(ProofError::Refused)
            }),
            Second::NoAnswer => Box::pin(async { Err(ProofError::Connect(ConnectError::Timeout)) }),
            Second::OldKeyStillAccepted => Box::pin(async {
                let signed = self.real.sign_in().await?;
                Ok(SignedIn {
                    old_key: OldKeyAnswer::Accepted,
                    ..signed
                })
            }),
        }
    }
}

async fn prepared(server: &Server, second: Second) -> Result<Prepared, Stopped> {
    let access = Arc::new(Scripted {
        real: server.access(),
        second,
        asked: AtomicUsize::new(0),
    });
    let session = Arc::new(server.session().await);
    prepare(access, session, &line(NEW), key(OLD), key(NEW), &mut false).await
}

async fn old_only() -> Server {
    Server::with(&[line(OLD)], Lax::Nothing).await
}

/// [`old_only`], the server closing the connection after `attempts` refusals.
async fn old_only_allowing(attempts: usize) -> Server {
    let mut server = old_only().await;
    server.listening = start(Spec {
        home: Some(server.home.path().to_owned()),
        keys_from: KeysFrom::Home,
        max_auth_attempts: attempts,
        ..Spec::default()
    })
    .await;
    server
}

/// [`prepare`] with the session's shell lost once `lost`.
async fn prepare_through(
    access: Arc<dyn Access>,
    server: &Server,
    lost: Arc<AtomicBool>,
) -> Result<Prepared, Stopped> {
    let session = Altered {
        inner: Box::new(server.session().await),
        lost,
        before: "",
    };
    prepare(
        access,
        Arc::new(session),
        &line(NEW),
        key(OLD),
        key(NEW),
        &mut false,
    )
    .await
}

fn holds(text: &str, name: &str) -> bool {
    text.contains(&key(name).key_base64)
}

async fn replaced(second: Second) -> (Server, Outcome) {
    let server = old_only().await;
    let ready = prepared(&server, second).await.expect("proven");
    assert!(ready.old_key_accepted());
    assert_eq!(ready.files(), ["~/.ssh/authorized_keys"]);
    assert!(holds(&server.keys(), OLD), "nothing is removed yet");
    let outcome = commit(ready).await;
    (server, outcome)
}

#[tokio::test]
async fn the_old_key_leaves_once_the_new_one_is_proven_and_is_said_revoked() {
    let (server, outcome) = replaced(Second::AsItIs).await;

    assert_eq!(
        outcome,
        Outcome::Replaced {
            revoked: true,
            originals_left: Vec::new()
        }
    );
    assert!(holds(&server.keys(), NEW) && !holds(&server.keys(), OLD));
    assert!(server.originals().is_empty());
}

#[tokio::test]
async fn an_old_key_still_accepted_is_only_said_removed() {
    let (_server, outcome) = replaced(Second::OldKeyStillAccepted).await;

    assert!(matches!(outcome, Outcome::Replaced { revoked: false, .. }));
}

#[tokio::test]
async fn a_server_that_accepts_any_key_stops_before_any_removal() {
    let server = Server::with(&[line(OLD)], Lax::AnyKey).await;

    let stopped = prepared(&server, Second::AsItIs).await;

    assert!(matches!(
        stopped,
        Err(Stopped::Proof(ProofError::AnyKeyAccepted))
    ));
    assert!(holds(&server.keys(), OLD));
}

#[tokio::test]
async fn options_on_the_new_keys_line_refuse() {
    let server = Server::with(&[line(OLD), format!("no-pty {}", line(NEW))], Lax::Nothing).await;
    let before = server.keys();

    let stopped = prepared(&server, Second::AsItIs).await;

    assert!(matches!(
        stopped,
        Err(Stopped::Refused(Refusal::StayingHasOptions))
    ));
    assert_eq!(server.keys(), before);
}

#[tokio::test]
async fn a_file_changed_since_it_was_read_is_left_alone() {
    let server = old_only().await;
    let ready = prepared(&server, Second::AsItIs).await.expect("proven");
    let changed = format!("{}# edited\n", server.keys());
    std::fs::write(file_of(server.home.path()), &changed).expect("edit");

    let outcome = commit(ready).await;

    assert_eq!(outcome, Outcome::Refused(Refusal::Changed));
    assert_eq!(server.keys(), changed);
    assert!(server.originals().is_empty());
}

#[tokio::test]
async fn a_new_key_refused_afterwards_puts_the_file_back() {
    let server = old_only().await;
    let ready = prepared(&server, Second::Refused).await.expect("proven");
    let before = server.keys();

    let outcome = commit(ready).await;

    assert_eq!(outcome, Outcome::PutBack);
    assert_eq!(server.keys(), before);
    assert!(server.originals().is_empty());
}

#[tokio::test]
async fn a_put_back_that_cannot_be_made_names_the_original() {
    let home = tempfile::tempdir().expect("a home");
    std::fs::create_dir(home.path().join(".ssh")).expect("folder");
    std::fs::write(file_of(home.path()), format!("{}\n", line(OLD))).expect("keys");
    let file = file_of(home.path());
    let server = Server::sharing(home, Lax::Nothing).await;
    let ready = prepared(&server, Second::RefusedAfterAnEdit(file))
        .await
        .expect("proven");

    let outcome = commit(ready).await;

    let kept = server.originals();
    assert_eq!(kept.len(), 1);
    let name = kept[0].file_name().expect("name").to_string_lossy();
    assert_eq!(
        outcome,
        Outcome::NotPutBack {
            originals: vec![format!("~/.ssh/{name}")]
        }
    );
    assert!(holds(
        &std::fs::read_to_string(&kept[0]).expect("kept"),
        OLD
    ));
}

#[tokio::test]
async fn no_answer_to_the_second_sign_in_is_unknown_and_nothing_is_put_back() {
    let (server, outcome) = replaced(Second::NoAnswer).await;

    assert!(matches!(outcome, Outcome::Unknown { ref originals } if originals.len() == 1));
    assert!(!holds(&server.keys(), OLD));
    assert_eq!(server.originals().len(), 1);
}

#[tokio::test]
async fn another_server_answering_the_second_sign_in_is_unknown() {
    let other = Server::with(&[line(OLD), line(NEW)], Lax::Nothing).await;
    let (server, outcome) = replaced(Second::Elsewhere(Box::new(other.access()))).await;

    assert!(matches!(outcome, Outcome::Unknown { .. }));
    assert_eq!(server.originals().len(), 1);
    assert!(holds(&other.keys(), OLD), "the other server is not touched");
}

#[tokio::test]
async fn a_home_two_servers_share_loses_the_old_key_for_both() {
    let first = old_only().await;
    let second = serve(first.home.path().to_owned(), Lax::Nothing).await;
    KnownHosts::new(first.trust.path().join("known_hosts"))
        .learn(
            common::LOOPBACK,
            second.port,
            &common::host_public_key("host-ed25519"),
        )
        .expect("learn");
    let mut there = first.access();
    there.profile = profile(second.port, None);
    let ready = prepared(&first, Second::Elsewhere(Box::new(there)))
        .await
        .expect("proven");

    let outcome = commit(ready).await;

    // The same files answer: the change is one for both.
    assert!(matches!(outcome, Outcome::Replaced { .. }));
    assert!(!holds(&first.keys(), OLD));
}

/// A second sign-in the server clearly answers no to: the files go back.
async fn put_back_after(error: fn() -> ProofError) {
    let server = old_only().await;
    let ready = prepared(&server, Second::Fails(error))
        .await
        .expect("proven");
    let before = server.keys();

    let outcome = commit(ready).await;

    assert_eq!(outcome, Outcome::PutBack);
    assert_eq!(server.keys(), before);
}

/// A second sign-in nobody can tell the outcome of: nothing more is done.
async fn unknown_after(error: fn() -> ProofError) {
    let (server, outcome) = replaced(Second::Fails(error)).await;

    assert!(matches!(outcome, Outcome::Unknown { .. }), "{outcome:?}");
    assert_eq!(server.originals().len(), 1);
}

fn refused_authentication(gateway: bool) -> ProofError {
    ProofError::Connect(ConnectError::AuthenticationFailed {
        tried: Vec::new(),
        agent_keys: None,
        gateway,
    })
}

#[tokio::test]
async fn a_gateway_refusing_after_the_removal_puts_the_file_back() {
    put_back_after(|| refused_authentication(true)).await;
}

#[tokio::test]
async fn an_authentication_refused_after_the_removal_puts_the_file_back() {
    put_back_after(|| refused_authentication(false)).await;
}

#[tokio::test]
async fn too_many_failures_after_the_removal_puts_the_file_back() {
    put_back_after(|| {
        ProofError::Connect(ConnectError::TooManyAuthFailures {
            agent_keys: 2,
            gateway: false,
        })
    })
    .await;
}

#[tokio::test]
async fn a_disconnect_during_the_sign_in_puts_the_file_back() {
    put_back_after(|| {
        ProofError::Connect(ConnectError::AuthDisconnected {
            server_message: None,
        })
    })
    .await;
}

#[tokio::test]
async fn a_key_file_gone_after_the_removal_puts_the_file_back() {
    put_back_after(|| {
        ProofError::Connect(ConnectError::KeyFile(KeyFileError::NotAbsolute {
            path: PathBuf::from("gone"),
        }))
    })
    .await;
}

#[tokio::test]
async fn an_agent_key_gone_after_the_removal_puts_the_file_back() {
    put_back_after(|| {
        ProofError::Connect(ConnectError::AgentKeyNotLoaded {
            fingerprint: String::new(),
            gateway: false,
        })
    })
    .await;
}

#[tokio::test]
async fn a_network_failure_after_the_removal_is_unknown() {
    unknown_after(|| {
        ProofError::Connect(ConnectError::Network(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )))
    })
    .await;
}

#[tokio::test]
async fn a_changed_host_key_after_the_removal_is_unknown() {
    unknown_after(|| {
        ProofError::Connect(ConnectError::HostKeyChanged {
            host: String::new(),
            port: 22,
            recorded: String::new(),
            offered: String::new(),
            certificate: None,
        })
    })
    .await;
}

#[tokio::test]
async fn a_server_allowing_three_failures_is_still_proven_again() {
    let server = old_only_allowing(3).await;
    let ready = prepare_through(Arc::new(server.access()), &server, Arc::default())
        .await
        .expect("proven");

    let outcome = commit(ready).await;

    assert!(
        matches!(outcome, Outcome::Replaced { revoked: true, .. }),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_lost_first_sign_in_puts_the_file_back_through_the_session() {
    let server = old_only().await;
    let ready = prepared(&server, Second::RefusedAndTheFirstLost(Arc::default()))
        .await
        .expect("proven");
    let before = server.keys();

    let outcome = commit(ready).await;

    assert_eq!(outcome, Outcome::PutBack);
    assert_eq!(server.keys(), before);
    assert!(server.originals().is_empty());
}

#[tokio::test]
async fn a_put_back_nobody_answered_is_unknown() {
    let server = old_only().await;
    let lost = Arc::new(AtomicBool::new(false));
    let access = Arc::new(Scripted {
        real: server.access(),
        second: Second::RefusedAndTheFirstLost(lost.clone()),
        asked: AtomicUsize::new(0),
    });
    let ready = prepare_through(access, &server, lost)
        .await
        .expect("proven");

    let outcome = commit(ready).await;

    assert!(
        matches!(outcome, Outcome::Unknown { ref originals } if originals.len() == 1),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_session_seeing_other_files_than_the_proof_stops_before_any_removal() {
    let server = old_only().await;
    let other = Server::with(
        &[line(OLD), line(NEW), "# another machine".to_owned()],
        Lax::Nothing,
    )
    .await;

    let stopped = prepared(&server, Second::FirstElsewhere(Box::new(other.access()))).await;

    assert!(
        matches!(stopped, Err(Stopped::Refused(Refusal::OtherServer))),
        "{stopped:?}"
    );
    assert!(holds(&other.keys(), OLD) && holds(&server.keys(), OLD));
}

#[tokio::test]
async fn the_original_kept_is_the_file_itself() {
    use std::io::{Read as _, Seek as _};

    let server = old_only().await;
    let ready = prepared(&server, Second::NoAnswer).await.expect("proven");
    // Held open across the removal: it follows the file, whatever its names become. A
    // second name would have the file refused, as one this account cannot safely replace.
    let mut held = std::fs::File::open(file_of(server.home.path())).expect("open");

    let _ = commit(ready).await;

    let kept = server.originals();
    let mut text = std::fs::read_to_string(&kept[0]).expect("kept");
    text.push_str("# written to the original\n");
    std::fs::write(&kept[0], &text).expect("write");
    let mut seen = String::new();
    held.rewind().expect("rewind");
    held.read_to_string(&mut seen).expect("read");
    assert_eq!(seen, text);
}

#[tokio::test]
async fn an_original_that_cannot_be_linked_leaves_the_file_alone() {
    let server = old_only().await;
    let ready = prepared(&server, Second::WithoutHardLinks)
        .await
        .expect("proven");
    let before = server.keys();

    let outcome = commit(ready).await;

    assert_eq!(outcome, Outcome::Refused(Refusal::Failed));
    assert_eq!(server.keys(), before);
    assert!(server.originals().is_empty());
}

/// A gateway sharing the server's home refuses the removed key, then asks for the password it
/// also takes: nothing is saved for it, which ends the sign-in as a question nobody answered.
#[tokio::test]
async fn a_gateway_sharing_the_home_that_then_asks_a_password_puts_the_file_back() {
    let server = old_only().await;
    let gateway = start(Spec {
        home: Some(server.home.path().to_owned()),
        keys_from: KeysFrom::Home,
        forwarding: true,
        ..Spec::default()
    })
    .await;
    let mut access = server.access();
    KnownHosts::new(&access.options.known_hosts)
        .learn(
            common::LOOPBACK,
            gateway.port,
            &common::host_public_key("host-ed25519"),
        )
        .expect("learn");
    let mut hop = profile(gateway.port, Some(OLD));
    hop.id = ProfileId::new("gateway");
    access.route = vec![hop];
    access.secrets = vec![HopSecrets {
        password: None,
        passphrase: Some(Secret::new(FIXTURE_PASSPHRASE.to_owned())),
    }];
    let session = Arc::new(server.session().await);
    let before_removal = format!("{}{}\n", server.keys(), line(NEW));
    let ready = prepare(
        Arc::new(access),
        session,
        &line(NEW),
        key(OLD),
        key(NEW),
        &mut false,
    )
    .await
    .expect("proven through the gateway");

    let outcome = commit(ready).await;

    assert_eq!(outcome, Outcome::PutBack);
    assert_eq!(server.keys(), before_removal);
    assert!(server.originals().is_empty());
}

#[tokio::test]
async fn a_question_nobody_answered_in_time_puts_the_file_back() {
    put_back_after(|| ProofError::Connect(ConnectError::PromptTimedOut)).await;
}

#[tokio::test]
async fn a_certificate_file_gone_after_the_removal_puts_the_file_back() {
    put_back_after(|| {
        ProofError::Connect(ConnectError::CertificateFile {
            path: PathBuf::from("gone"),
            problem: CertificateFileProblem::NotFound,
        })
    })
    .await;
}

/// A gateway sharing the home that refuses the removed key may let in another one, which may
/// not forward: the removal caused the refusal to reach the server.
#[tokio::test]
async fn a_gateway_not_reaching_the_server_after_the_removal_puts_the_file_back() {
    put_back_after(|| {
        ProofError::Connect(ConnectError::JumpRefused {
            host: String::new(),
            port: 22,
        })
    })
    .await;
}

#[tokio::test]
async fn a_policy_refusal_after_the_removal_says_why_the_outcome_is_unknown() {
    let (_server, outcome) = replaced(Second::Fails(|| {
        ProofError::Connect(ConnectError::CryptoPolicyUnusable {
            host: "gw.lab".to_owned(),
            port: 22,
            reason: heimdall_core::ssh_policy::Refusal::Own,
        })
    }))
    .await;

    let said = format!("{outcome:?}");
    assert!(said.contains("CryptoPolicyHopUnusable"), "{said}");
}
