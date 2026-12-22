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

//! The revocations of the user's OpenSSH `known_hosts` copied into the trust rules at startup,
//! and the import of its plain keys leaving out the ones the same file revokes. Every path is
//! a scratch folder's: the real `~/.ssh` is never read.

use std::path::{Path, PathBuf};

use heimdall_app::known_hosts_sync::{
    MergeFailure, MergeReport, merge_revocations, merge_revocations_releasing, run,
};
use heimdall_app::{App, AppConfig, Effect, Message, Notice, SystemCredentials, TabProfile};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_ssh::{
    AgentSource, HostPolicy, KnownHosts, KnownHostsError, RevocationMerge, RuleKind,
    UnreadRevocations,
};
use heimdall_term::GridSize;

/// A host key fixture's `type base64` part.
fn key(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../heimdall-ssh/tests/fixtures/hostkeys")
        .join(format!("{name}.pub"));
    let text = std::fs::read_to_string(path).expect("fixture");
    let mut fields = text.split_whitespace();
    format!(
        "{} {}",
        fields.next().expect("type"),
        fields.next().expect("key")
    )
}

/// A user's file: plain keys, an authority and two revocations.
fn users_file() -> String {
    format!(
        "web.lab {a}\ndb.lab {b}\n@cert-authority *.corp {a}\n@revoked web.lab {a}\n@revoked *.lab {b}\n",
        a = key("host-ed25519"),
        b = key("host-ed25519-other"),
    )
}

fn scratch() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().expect("dir");
    let source = dir.path().join("ssh").join("known_hosts");
    std::fs::create_dir_all(source.parent().expect("parent")).expect("folder");
    let store = dir.path().join("config").join("known_hosts");
    (dir, source, store)
}

#[test]
fn only_the_revoked_lines_are_written_and_the_authorities_are_counted() {
    let (_dir, source, store) = scratch();
    std::fs::write(&source, users_file()).expect("written");
    let done = merge_revocations(&source, &store).expect("merged");
    assert_eq!(
        done,
        RevocationMerge {
            added: 2,
            authorities: 1,
            ..RevocationMerge::default()
        }
    );
    let policy = HostPolicy::beside(&store);
    let written = std::fs::read_to_string(policy.path()).expect("rules");
    assert!(!written.contains("@cert-authority"), "{written}");
    assert!(written.lines().all(|line| line.starts_with("@revoked ")));
    assert!(
        policy
            .read()
            .expect("read")
            .entries()
            .iter()
            .all(|entry| entry.kind == RuleKind::Revoked)
    );
    assert!(!store.exists(), "the keys themselves are not touched");
}

#[test]
fn a_second_start_writes_nothing_new() {
    let (_dir, source, store) = scratch();
    std::fs::write(&source, users_file()).expect("written");
    merge_revocations(&source, &store).expect("merged");
    let first = std::fs::read(HostPolicy::beside(&store).path()).expect("rules");
    let again = merge_revocations(&source, &store).expect("merged");
    assert_eq!((again.added, again.already), (0, 2));
    assert_eq!(
        std::fs::read(HostPolicy::beside(&store).path()).expect("rules"),
        first
    );
}

#[test]
fn a_line_that_is_not_sound_is_refused_and_not_written() {
    let (_dir, source, store) = scratch();
    std::fs::write(
        &source,
        format!(
            "@revoked web.lab ssh-ed25519 !!!notbase64\n@revoked web.lab {}\n",
            key("host-ed25519")
        ),
    )
    .expect("written");
    let done = merge_revocations(&source, &store).expect("merged");
    assert_eq!((done.refused, done.added), (1, 1));
    let written = std::fs::read_to_string(HostPolicy::beside(&store).path()).expect("rules");
    assert_eq!(written.lines().count(), 1, "{written}");
    assert!(!written.contains("notbase64"));
}

#[test]
fn a_missing_file_is_nothing_to_merge_and_not_an_error() {
    let (_dir, source, store) = scratch();
    let done = merge_revocations(&source, &store).expect("not fatal");
    assert_eq!(done, RevocationMerge::default());
    assert!(!HostPolicy::beside(&store).path().exists());
    // A folder in its place is no file: also nothing, also not fatal.
    let folder = source.parent().expect("parent");
    assert_eq!(
        merge_revocations(folder, &store).expect("not fatal"),
        RevocationMerge::default()
    );
}

#[test]
fn rules_that_cannot_be_written_are_an_error_naming_the_file() {
    let (_dir, source, store) = scratch();
    std::fs::write(&source, users_file()).expect("written");
    // A folder where the rules file goes: it cannot be read, so nothing is written over it.
    let policy = HostPolicy::beside(&store);
    std::fs::create_dir_all(policy.path()).expect("folder");
    let error = merge_revocations(&source, &store).expect_err("refused");
    assert!(
        matches!(&error, KnownHostsError::PolicyUnreadable { path, .. } if path == policy.path()),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("known_hosts.policy"),
        "names the file: {error}"
    );
}

#[test]
fn the_import_leaves_out_a_plain_key_the_same_file_revokes() {
    let (_dir, source, store) = scratch();
    std::fs::write(&source, users_file()).expect("written");
    let known = KnownHosts::new(&store);
    let done = run(&source, &known).expect("ran");
    // web.lab's key is revoked for it; db.lab's is revoked by `*.lab` too.
    assert_eq!(done.imported, 0, "{done:?}");
    assert!(known.recorded("web.lab", 22).expect("read").is_empty());
    assert!(known.recorded("db.lab", 22).expect("read").is_empty());

    // Only the key a revocation names is left out.
    std::fs::write(
        &source,
        format!(
            "web.lab {a}\ndb.lab {b}\n@revoked web.lab {a}\n",
            a = key("host-ed25519"),
            b = key("host-ed25519-other"),
        ),
    )
    .expect("written");
    let done = run(&source, &known).expect("ran");
    assert_eq!(done.imported, 1, "{done:?}");
    assert!(known.recorded("web.lab", 22).expect("read").is_empty());
    assert_eq!(known.recorded("db.lab", 22).expect("read").len(), 1);
}

fn app(dir: &Path) -> App {
    App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    })
}

#[test]
fn the_merge_is_asked_once_a_run_and_without_a_home_folder_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let source = dir.path().join("known_hosts_user");
    let mut app = app(dir.path());
    let effects = app.merge_revocations_from(Some(source.clone()));
    let [
        Effect::MergeRevocations {
            source: asked,
            store,
            ..
        },
    ] = effects.as_slice()
    else {
        panic!("one merge: {effects:?}");
    };
    assert_eq!(asked, &source);
    assert_eq!(store, &dir.path().join("known_hosts"));
    assert!(
        app.merge_revocations_from(Some(source)).is_empty(),
        "never twice"
    );
    let dir = tempfile::tempdir().expect("dir");
    assert!(
        self::app(dir.path())
            .merge_revocations_from(None)
            .is_empty(),
        "no home folder, no merge"
    );
}

#[test]
fn a_merge_that_could_not_be_applied_is_told_in_one_notice() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::RevocationsMerged(Box::default()));
    assert!(app.notice().is_none(), "a merge that worked says nothing");
    for report in [
        MergeReport {
            failure: Some(MergeFailure::NotWritten("disk full".to_owned())),
            ..MergeReport::default()
        },
        MergeReport {
            failure: Some(MergeFailure::Panicked("panic".to_owned())),
            ..MergeReport::default()
        },
        MergeReport {
            unread: UnreadRevocations::of("@revoked x\n"),
            ..MergeReport::default()
        },
        MergeReport {
            source_unreadable: true,
            ..MergeReport::default()
        },
    ] {
        app.update(Message::RevocationsMerged(Box::new(report.clone())));
        assert_eq!(app.notice(), Some(&Notice::Revocations(Box::new(report))));
    }
}

#[test]
fn the_report_carries_the_failure_the_lines_not_read_and_an_unreadable_file() {
    let (_dir, source, store) = scratch();
    std::fs::write(&source, format!("{}@revoked broken\n", users_file())).expect("source");
    std::fs::create_dir_all(HostPolicy::beside(&store).path()).expect("folder");
    let (_gate, release) = heimdall_ssh::StartupGate::closed();
    let report = merge_revocations_releasing(&source, &store, release);
    assert!(
        matches!(report.failure, Some(MergeFailure::Unusable(_))),
        "{report:?}"
    );
    assert_eq!(report.unread.count, 1, "{report:?}");
    assert_eq!(report.source, source);
    assert!(!report.source_unreadable);

    // A folder where the user's file should be: there, and not read.
    let folder = source.parent().expect("parent");
    let (_gate, release) = heimdall_ssh::StartupGate::closed();
    assert!(merge_revocations_releasing(folder, &store, release).source_unreadable);
}

#[test]
fn a_corrupt_rules_file_is_told_apart_from_one_that_cannot_be_written() {
    let dir = tempfile::tempdir().expect("dir");
    let source = dir.path().join("source");
    std::fs::write(&source, users_file()).expect("source");
    let store = dir.path().join("known_hosts");
    std::fs::write(dir.path().join("known_hosts.policy"), "@revoked broken\n").expect("policy");
    let (_gate, release) = heimdall_ssh::StartupGate::closed();
    let failure = merge_revocations_releasing(&source, &store, release).failure;
    assert!(
        matches!(&failure, Some(MergeFailure::Unusable(text)) if text.contains("known_hosts.policy")),
        "{failure:?}"
    );
}

fn profile(id: &str) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: format!("server {id}"),
        group: None,
        host: format!("{id}.lab"),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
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

#[test]
fn a_long_startup_merge_is_said_on_the_cards_that_wait_for_it_until_it_ends() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let waiting = TabProfile::Ssh(profile("web"));
    let local = TabProfile::Tool(heimdall_app::tools::ToolId::Ping);
    let effects = app.merge_revocations_from(Some(dir.path().join("known_hosts_user")));
    assert!(
        !app.says_startup_wait(&waiting),
        "not before it has run long"
    );
    app.update(Message::StartupMergeSlow);
    assert!(app.says_startup_wait(&waiting));
    assert!(!app.says_startup_wait(&local), "nothing of it waits");
    drop(effects);
    assert!(!app.says_startup_wait(&waiting), "it goes away by itself");
}

#[test]
fn an_unknown_home_folder_is_told_in_words_of_its_own() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert!(app.merge_revocations_from(None).is_empty());
    let Some(Notice::Revocations(report)) = app.notice() else {
        panic!("not told: {:?}", app.notice());
    };
    assert!(report.home_unknown);
    assert!(!report.source_unreadable, "no file is said to exist");
    assert!(app.startup_report().is_some());
}
