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

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use serde_json::{Value, json};

use super::git::{self, args};
use super::settings::{
    DEFAULT_BRANCH, PLACEHOLDER_AUTHOR_EMAIL, PLACEHOLDER_AUTHOR_NAME, mask_credentials,
};
use super::*;
use crate::tools::library_transfer;
use crate::tools::runbooks::{Runbook, RunbookStore, Step};
use crate::tools::user_commands::{
    Criticality, Draft, LIBRARY_FILE, LibraryError, Quoting, TemplatePlatform, UserLibrary,
    UserParameter, UserPlatform, UserTemplate,
};

/// The operations share one lock; the tests that run them take turns.
static TURN: Mutex<()> = Mutex::new(());

fn settings(url: &str) -> SyncSettings {
    SyncSettings {
        remote_url: url.to_owned(),
        branch: "main".to_owned(),
        author_name: "Tester".to_owned(),
        author_email: "tester@example.com".to_owned(),
    }
}

fn valid() -> SyncSettings {
    settings("https://example.com/team/library.git")
}

fn text(arguments: &[OsString]) -> Vec<String> {
    arguments
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect()
}

// ----- settings -----

#[test]
fn the_urls_of_the_two_allowed_transports_are_taken() {
    for url in [
        "https://example.com/team/library.git",
        "HTTPS://example.com/library.git",
        "ssh://git@example.com/team/library.git",
        "git@example.com:team/library.git",
        "example.com:team/library.git",
    ] {
        let mut set = valid();
        set.remote_url = url.to_owned();
        assert!(set.validate().is_ok(), "{url}");
    }
}

#[test]
fn a_url_that_could_run_a_command_or_be_an_option_is_refused() {
    let refused = |url: &str| {
        let mut set = valid();
        set.remote_url = url.to_owned();
        set.validate().unwrap_err()
    };
    // Options.
    assert_eq!(refused("-oProxyCommand=evil"), SettingsIssue::UrlOption);
    assert_eq!(refused("--upload-pack=evil"), SettingsIssue::UrlOption);
    // The user and the host of ssh are never an option.
    assert_eq!(
        refused("ssh://-oProxyCommand=evil/x"),
        SettingsIssue::UrlOption
    );
    assert_eq!(
        refused("ssh://-oProxyCommand=evil@host/x"),
        SettingsIssue::UrlOption
    );
    assert_eq!(refused("ssh://user@-host/x"), SettingsIssue::UrlOption);
    assert_eq!(
        refused("user@-oProxyCommand=evil:path"),
        SettingsIssue::UrlOption
    );
    assert_eq!(refused("-user@host:path"), SettingsIssue::UrlOption);
    assert_eq!(refused("user@-host:path"), SettingsIssue::UrlOption);
    // No credentials in an https URL: the credential manager has them.
    assert_eq!(
        refused("https://user:token@example.com/x.git"),
        SettingsIssue::UrlCredentials
    );
    assert_eq!(
        refused("https://token@example.com/x.git"),
        SettingsIssue::UrlCredentials
    );
    // file is not a scheme of the C# validator either.
    assert_eq!(refused("file:///srv/library.git"), SettingsIssue::UrlScheme);
    assert_eq!(refused("FILE:///srv/library.git"), SettingsIssue::UrlScheme);
    // The transport helpers run a command.
    assert_eq!(refused("ext::sh -c touch% x"), SettingsIssue::UrlHidden);
    assert_eq!(refused("ext::sh%20-c%20evil"), SettingsIssue::UrlScheme);
    assert_eq!(refused("fd::17/foo"), SettingsIssue::UrlScheme);
    assert_eq!(refused("ext://whatever"), SettingsIssue::UrlScheme);
    // Other schemes.
    assert_eq!(
        refused("http://example.com/x.git"),
        SettingsIssue::UrlScheme
    );
    assert_eq!(refused("git://example.com/x.git"), SettingsIssue::UrlScheme);
    assert_eq!(refused("ftp://example.com/x.git"), SettingsIssue::UrlScheme);
    // Not a URL.
    assert_eq!(refused(""), SettingsIssue::UrlMissing);
    assert_eq!(refused("   "), SettingsIssue::UrlMissing);
    assert_eq!(refused("/srv/library.git"), SettingsIssue::UrlFormat);
    assert_eq!(refused("C:\\repos\\library.git"), SettingsIssue::UrlFormat);
    assert_eq!(refused("https://"), SettingsIssue::UrlFormat);
    // Hidden and spaced.
    assert_eq!(
        refused("https://exa\u{0}mple.com/x"),
        SettingsIssue::UrlHidden
    );
    assert_eq!(
        refused("https://example.com/x\n--bad"),
        SettingsIssue::UrlHidden
    );
    assert_eq!(
        refused("https://example.com/\u{202e}x"),
        SettingsIssue::UrlHidden
    );
    assert_eq!(refused("https://example.com/a b"), SettingsIssue::UrlHidden);
    let long = format!(
        "https://example.com/{}",
        "a".repeat(super::settings::MAX_URL_LENGTH)
    );
    assert_eq!(refused(&long), SettingsIssue::UrlTooLong);
}

#[test]
fn a_branch_is_a_name_git_takes_and_never_an_option() {
    let branch = |name: &str| {
        let mut set = valid();
        set.branch = name.to_owned();
        set.validate()
    };
    for good in ["main", "release/2026.10", "feature_x-1", "v1.2"] {
        assert!(branch(good).is_ok(), "{good}");
    }
    for bad in [
        "--upload-pack=evil",
        "-b",
        "a b",
        "a..b",
        "a//b",
        "/a",
        "a/",
        ".a",
        "a.",
        "a.lock",
        "a/.b",
        "a~1",
        "a^",
        "a:b",
        "a?",
        "a*",
        "a[",
        "a\\b",
        "a@{1}",
        "a;touch x",
        "$(x)",
    ] {
        assert_eq!(
            branch(bad).unwrap_err(),
            SettingsIssue::BranchFormat,
            "{bad}"
        );
    }
    assert_eq!(branch("").unwrap_err(), SettingsIssue::BranchMissing);
}

#[test]
fn an_author_is_a_name_and_an_address_that_cannot_be_an_option() {
    let author = |name: &str, email: &str| {
        let mut set = valid();
        set.author_name = name.to_owned();
        set.author_email = email.to_owned();
        set.validate()
    };
    assert!(author("Julien Bombled", "julien@example.com").is_ok());
    assert_eq!(author("", "a@b.c").unwrap_err(), SettingsIssue::AuthorName);
    assert_eq!(
        author("-x", "a@b.c").unwrap_err(),
        SettingsIssue::AuthorName
    );
    assert_eq!(
        author("A\nB", "a@b.c").unwrap_err(),
        SettingsIssue::AuthorName
    );
    assert_eq!(
        author("A <b>", "a@b.c").unwrap_err(),
        SettingsIssue::AuthorName
    );
    assert_eq!(
        author("A", "nobody").unwrap_err(),
        SettingsIssue::AuthorEmail
    );
    assert_eq!(
        author("A", "-a@b.c").unwrap_err(),
        SettingsIssue::AuthorEmail
    );
    assert_eq!(
        author("A", "a b@c.d").unwrap_err(),
        SettingsIssue::AuthorEmail
    );
}

#[test]
fn the_git_identity_fills_the_placeholders_and_nothing_chosen() {
    let mut set = SyncSettings::default();
    assert_eq!(set.author_name, PLACEHOLDER_AUTHOR_NAME);
    assert_eq!(set.author_email, PLACEHOLDER_AUTHOR_EMAIL);
    assert_eq!(set.branch, DEFAULT_BRANCH);
    assert!(set.author_is_placeholder());
    assert!(set.take_identity(Some(" Julien "), Some("julien@example.com")));
    assert_eq!(set.author_name, "Julien");
    assert_eq!(set.author_email, "julien@example.com");
    assert!(!set.author_is_placeholder());
    // Chosen values stay.
    assert!(!set.take_identity(Some("Someone"), Some("else@example.com")));
    assert_eq!(set.author_name, "Julien");
    // Each field on its own.
    let mut half = SyncSettings {
        author_name: "Chosen".to_owned(),
        ..SyncSettings::default()
    };
    assert!(half.take_identity(Some("Git"), Some("git@example.com")));
    assert_eq!(half.author_name, "Chosen");
    assert_eq!(half.author_email, "git@example.com");
    // A value Git has that would be refused is not taken.
    let mut bad = SyncSettings::default();
    assert!(!bad.take_identity(Some("-x"), Some("nobody")));
    assert!(bad.author_is_placeholder());
    assert!(!bad.take_identity(None, None));
}

#[test]
fn the_credentials_of_a_url_never_reach_a_message() {
    assert_eq!(
        mask_credentials("fatal: unable to access 'https://user:tok3n@example.com/x.git/': 403"),
        "fatal: unable to access 'https://***@example.com/x.git/': 403"
    );
    assert_eq!(
        mask_credentials("https://tok3n@example.com and ssh://git:pw@host:22/x"),
        "https://***@example.com and ssh://***@host:22/x"
    );
    assert_eq!(
        mask_credentials("https://example.com/x.git"),
        "https://example.com/x.git"
    );
    assert_eq!(mask_credentials("no url here"), "no url here");
    // A failure of git quoting the URL is masked in what is shown.
    let failure =
        git::classify("fatal: Authentication failed for 'https://u:secret@example.com/x'");
    let SyncFailure::Authentication(detail) = failure else {
        panic!("not an authentication failure");
    };
    assert!(!detail.contains("secret"), "{detail}");
    assert!(detail.contains("***@example.com"));
}

// ----- the state file -----

#[test]
fn the_state_round_trips_and_a_foreign_file_is_not_written_over() {
    let folder = tempfile::tempdir().expect("folder");
    let path = folder.path().join(SETTINGS_FILE);
    assert_eq!(SyncState::load(&path).expect("none"), SyncState::default());
    let mut state = SyncState::default();
    state.settings = valid();
    state.runbook_bases.insert("abc".to_owned(), u64::MAX);
    state.save(&path).expect("saved");
    assert_eq!(SyncState::load(&path).expect("read"), state);
    std::fs::write(&path, "not json").expect("written");
    assert!(matches!(SyncState::load(&path), Err(StateError::Format)));
}

// ----- the arguments of git -----

#[test]
fn nothing_is_ever_checked_out() {
    // The mirror is only read through git's objects: no call checks files out or merges.
    let calls = [
        args::adopt_fetched(),
        args::fetched_content(),
        args::fetched_size(),
    ];
    for call in calls {
        let words = text(&call);
        for forbidden in [
            "checkout", "merge", "pull", "clone", "switch", "restore", "--hard",
        ] {
            assert!(!words.iter().any(|word| word == forbidden), "{words:?}");
        }
    }
    assert_eq!(
        text(&args::adopt_fetched()),
        ["reset", "--quiet", "--soft", "FETCH_HEAD"]
    );
}

#[test]
fn what_a_person_typed_is_always_after_a_double_dash() {
    // Whatever the value, a call that takes one puts it after `--`, or inside a longer
    // argument that cannot start with `-`.
    for hostile in [
        "--upload-pack=evil",
        "-oProxyCommand=evil",
        "a b; touch x",
        "$(x)",
    ] {
        let calls = [
            args::add_origin(hostile),
            args::remote_branch(hostile),
            args::fetch(hostile),
            args::push(hostile),
        ];
        for call in calls {
            let words = text(&call);
            let dashes = words.iter().position(|word| word == "--");
            let at = words
                .iter()
                .position(|word| word.contains(hostile))
                .expect("the value is passed");
            assert!(
                dashes.is_some_and(|dashes| dashes < at) || !words[at].starts_with('-'),
                "{words:?}"
            );
            // Before the `--` only fixed words.
            if let Some(dashes) = dashes {
                assert!(words[..dashes].iter().all(|word| !word.contains(hostile)));
            }
        }
    }
    // The URL is a word of its own, after the `--` and the remote's name.
    let add = text(&args::add_origin("https://example.com/x.git"));
    assert_eq!(
        add,
        ["remote", "add", "--", "origin", "https://example.com/x.git"]
    );
    let push = text(&args::push("main"));
    assert_eq!(
        push,
        [
            "push",
            "--quiet",
            "--no-verify",
            "--",
            "origin",
            "HEAD:refs/heads/main"
        ]
    );
    // The file is named after `--` too.
    assert_eq!(text(&args::stage()), ["add", "--", REPOSITORY_FILE]);
    assert!(text(&args::commit("m")).ends_with(&["--".to_owned(), REPOSITORY_FILE.to_owned()]));
}

#[test]
fn no_call_forces_a_push_or_runs_a_shell() {
    let calls = [
        args::init(),
        args::point_head("main"),
        args::add_origin("https://example.com/x.git"),
        args::origin_url(),
        args::current_branch(),
        args::remote_branch("main"),
        args::fetch("main"),
        args::head_exists(),
        args::behind_count(),
        args::fetched_count(),
        args::ahead_count(),
        args::contains_fetched(),
        args::fetched_size(),
        args::fetched_content(),
        args::adopt_fetched(),
        args::stage(),
        args::staged_changes(),
        args::commit("message"),
        args::push("main"),
        args::global_value("user.name"),
    ];
    for call in calls {
        let words = text(&call);
        for forbidden in [
            "--force",
            "-f",
            "--force-with-lease",
            "-c",
            "sh",
            "cmd",
            "/c",
            "-C",
        ] {
            assert!(!words.iter().any(|word| word == forbidden), "{words:?}");
        }
    }
}

#[test]
fn every_call_is_narrowed_to_three_transports_without_hooks_prompts_or_editor() {
    let hooks = Path::new("/empty-hooks");
    let global = text(&git::global_arguments(
        hooks,
        Some(("Tester", "t@example.com")),
    ));
    let settings: Vec<&String> = global
        .iter()
        .enumerate()
        .filter(|(index, _)| index % 2 == 1)
        .map(|(_, word)| word)
        .collect();
    assert!(
        global.iter().step_by(2).all(|flag| flag == "-c"),
        "{global:?}"
    );
    assert!(
        settings
            .iter()
            .any(|word| word.starts_with("core.hooksPath="))
    );
    for needed in [
        "protocol.ext.allow=never",
        "core.fsmonitor=false",
        "transfer.fsckObjects=true",
        "commit.gpgsign=false",
        "user.name=Tester",
        "user.email=t@example.com",
    ] {
        assert!(settings.iter().any(|word| *word == needed), "{needed}");
    }
    // The identity is optional.
    let anonymous = text(&git::global_arguments(hooks, None));
    assert!(!anonymous.iter().any(|word| word.starts_with("user.")));

    let (set, removed) = git::environment(false);
    let value = |name: &str| set.iter().find(|(key, _)| *key == name).map(|(_, v)| *v);
    assert_eq!(value("GIT_TERMINAL_PROMPT"), Some("0"));
    assert_eq!(value("GCM_INTERACTIVE"), Some("never"));
    assert_eq!(value("GIT_ALLOW_PROTOCOL"), Some("https:ssh"));
    assert_eq!(value("GIT_LFS_SKIP_SMUDGE"), Some("1"));
    assert_eq!(value("GIT_EDITOR"), Some("true"));
    assert_eq!(value("LC_ALL"), Some("C"));
    assert_eq!(value("GIT_SSH_COMMAND"), Some("ssh -o BatchMode=yes"));
    assert!(removed.contains(&"GIT_DIR") && removed.contains(&"GIT_WORK_TREE"));
    // The person's own ssh command is theirs.
    let (own, _) = git::environment(true);
    assert!(!own.iter().any(|(key, _)| *key == "GIT_SSH_COMMAND"));
    // The protocols allowed are exactly the schemes the settings take.
    let allowed: Vec<&str> = git::allowed_protocols().split(':').collect();
    assert_eq!(allowed, super::settings::ALLOWED_SCHEMES);
}

#[test]
fn git_is_looked_for_in_the_absolute_directories_of_the_path_only() {
    let first = tempfile::tempdir().expect("first");
    let second = tempfile::tempdir().expect("second");
    let name = if cfg!(windows) { "git.exe" } else { "git" };
    std::fs::write(second.path().join(name), "").expect("a git");
    // A relative directory, and the current directory by its empty name, are not searched.
    let joined = std::env::join_paths([
        Path::new("."),
        Path::new(""),
        Path::new("bin"),
        first.path(),
        second.path(),
    ])
    .expect("a path");
    let found = git::resolve_in(&joined, cfg!(windows)).expect("found");
    assert_eq!(found, second.path().join(name));
    let none = std::env::join_paths([first.path()]).expect("a path");
    assert_eq!(git::resolve_in(&none, cfg!(windows)), None);
}

#[test]
fn what_git_says_is_told_by_its_words() {
    assert!(matches!(
        git::classify("fatal: could not read Username for 'https://x': terminal prompts disabled"),
        SyncFailure::Authentication(_)
    ));
    assert!(matches!(
        git::classify("git@x: Permission denied (publickey)."),
        SyncFailure::Authentication(_)
    ));
    assert!(matches!(
        git::classify("fatal: repository 'https://x/y.git/' not found"),
        SyncFailure::RemoteNotFound(_)
    ));
    assert!(matches!(
        git::classify("fatal: unable to access 'https://x/': Could not resolve host: x"),
        SyncFailure::Network(_)
    ));
    assert_eq!(
        git::classify("! [rejected] HEAD -> main (fetch first)\nerror: failed to push some refs"),
        SyncFailure::PushRejected
    );
    let SyncFailure::Git(detail) = git::classify("fatal:\tsomething\n\u{1b}[31mnew") else {
        panic!("not a plain failure");
    };
    assert_eq!(detail, "fatal: something [31mnew");
    let long = "x".repeat(5000);
    let SyncFailure::Git(detail) = git::classify(&long) else {
        panic!("not a plain failure");
    };
    assert_eq!(detail.chars().count(), 400);
}

// ----- merging the actions -----

fn action(id: &str, title: &str, updated: &str, pattern: &str, level: &str) -> Value {
    json!({
        "id": id,
        "publicId": id,
        "title": title,
        "description": "",
        "category": "Sync",
        "platform": 1,
        "level": level,
        "tags": [],
        "linuxCommandTemplate": {
            "platform": 1,
            "name": "",
            "commandPattern": pattern,
            "parameters": []
        },
        "createdAt": "2026-01-01T00:00:00.0000000Z",
        "updatedAt": updated,
        "isUserCreated": true
    })
}

fn file(actions: &[Value]) -> String {
    json!({ "schemaVersion": "1.0", "actions": actions }).to_string()
}

const OLD: &str = "2026-03-01T00:00:00.0000000Z";
const NEW: &str = "2026-06-01T00:00:00.0000000Z";
const NEWER: &str = "2026-09-01T00:00:00.0000000Z";

#[test]
fn a_newer_remote_copy_replaces_the_local_one_and_keeps_its_own_timestamp() {
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[action("a1", "Ping", OLD, "ping {x}", "Info")]))
        .expect("first");
    let report = library
        .sync_merge(&file(&[action(
            "a1",
            "Ping 2",
            NEW,
            "ping -c1 {x}",
            "Info",
        )]))
        .expect("second");
    assert_eq!((report.imported, report.updated), (0, 1));
    assert!(report.kept_local.is_empty());
    let kept = library.get("a1").expect("kept");
    assert_eq!(kept.title, "Ping 2");
    // The file's timestamp, not the time of the merge: the next sync must not read the
    // copy as a local edit.
    assert_eq!(kept.updated_at.as_deref(), Some(NEW));
}

#[test]
fn a_local_copy_newer_than_the_remote_one_is_kept_and_named() {
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[
            action("a1", "Edited here", NEWER, "ping {x}", "Info"),
            action("a2", "Also here", NEWER, "ls", "Info"),
            action("a3", "Older here", OLD, "pwd", "Info"),
        ]))
        .expect("seed");
    let report = library
        .sync_merge(&file(&[
            action("a1", "Edited there", NEW, "ping -c1 {x}", "Info"),
            action("a2", "Also there", NEW, "ls -l", "Info"),
            action("a3", "Newer there", NEW, "pwd -P", "Info"),
        ]))
        .expect("merge");
    assert_eq!((report.imported, report.updated), (0, 1));
    assert_eq!(report.kept_local, ["Edited here", "Also here"]);
    assert_eq!(library.get("a1").expect("a1").title, "Edited here");
    assert_eq!(library.get("a3").expect("a3").title, "Newer there");
}

#[test]
fn a_library_read_back_keeps_the_dates_it_was_written_with() {
    // Re-dated at every start, every action would look newer here than in the repository.
    let folder = tempfile::tempdir().expect("folder");
    let path = folder.path().join(LIBRARY_FILE);
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[action("a1", "One", OLD, "ls", "Info")]))
        .expect("seed");
    library.save(&path).expect("saved");
    let loaded = UserLibrary::load(&path).expect("loaded");
    assert_eq!(
        loaded.get("a1").expect("a1").updated_at.as_deref(),
        Some(OLD)
    );
    // So a remote copy newer than that one still wins.
    let mut again = loaded;
    let report = again
        .sync_merge(&file(&[action("a1", "One v2", NEW, "ls -l", "Info")]))
        .expect("merge");
    assert_eq!((report.updated, report.kept_local.len()), (1, 0));
}

#[test]
fn a_file_merged_twice_changes_nothing_and_reports_no_conflict() {
    let pulled = file(&[
        action("a1", "One", OLD, "ls", "Info"),
        action("a2", "Two", NEW, "pwd", "Run"),
    ]);
    let mut library = UserLibrary::default();
    let first = library.sync_merge(&pulled).expect("first");
    assert_eq!(first.imported, 2);
    let before = library.clone();
    let again = library.sync_merge(&pulled).expect("again");
    assert_eq!(
        (again.imported, again.updated, again.skipped),
        (0, 0, 0),
        "an unchanged file is not an update"
    );
    assert!(again.kept_local.is_empty());
    assert_eq!(library, before);
}

#[test]
fn a_local_copy_with_the_same_content_is_not_a_conflict() {
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[action("a1", "Same", NEWER, "ls", "Info")]))
        .expect("seed");
    let report = library
        .sync_merge(&file(&[action("a1", "Same", OLD, "ls", "Info")]))
        .expect("merge");
    assert!(report.kept_local.is_empty());
    assert_eq!(report.updated, 0);
}

#[test]
fn a_pulled_action_is_held_to_the_rules_of_an_untrusted_file() {
    let mut library = UserLibrary::default();
    let report = library
        .sync_merge(&file(&[
            action("a1", "Breaks a line", NEW, "ls\nrm -rf /", "Info"),
            action("a2", "Hides", NEW, "ls \u{202e}x", "Info"),
            action("a3", "Fine", NEW, "ls", "Info"),
        ]))
        .expect("merge");
    assert_eq!((report.imported, report.skipped), (1, 2));
    assert_eq!(
        report
            .first_skipped
            .as_ref()
            .map(|(title, _)| title.as_str()),
        Some("Breaks a line")
    );
    assert!(library.get("a1").is_none() && library.get("a3").is_some());
    // A file that is not an envelope is refused whole.
    assert!(matches!(
        library.sync_merge("[1, 2]"),
        Err(LibraryError::Format)
    ));
}

#[test]
fn run_and_dangerous_actions_survive_the_trip() {
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[
            action("a1", "Reads", NEW, "ls", "Info"),
            action("a2", "Changes", NEW, "touch x", "Run"),
            action("a3", "Destroys", NEW, "rm -r x", "Dangerous"),
        ]))
        .expect("merge");
    let level = |id: &str| library.get(id).expect("kept").level;
    assert_eq!(level("a1"), Criticality::Info);
    assert_eq!(level("a2"), Criticality::Run);
    assert_eq!(level("a3"), Criticality::Dangerous);
    // And out and in again, through the export a push writes.
    let mut other = UserLibrary::default();
    let report = other.sync_merge(&library.export()).expect("round trip");
    assert_eq!((report.imported, report.skipped), (3, 0));
    assert_eq!(other.get("a2").expect("a2").level, Criticality::Run);
    assert_eq!(other.get("a3").expect("a3").level, Criticality::Dangerous);
}

#[test]
fn templates_with_a_choice_a_number_and_a_drive_letter_come_back_whole() {
    let typed = |name: &str, kind: &str| {
        let mut parameter = UserParameter::new(name);
        parameter.kind = kind.to_owned();
        parameter
    };
    let mut level = typed("level", "choice");
    level.allowed_values = Some(vec!["debug".to_owned(), "info".to_owned()]);
    level.quoting = Some(Quoting::ShellQuote);
    level.default_value = Some("info".to_owned());
    let template = UserTemplate {
        platform: UserPlatform::Windows,
        name: String::new(),
        command_pattern: "Get-X {level} {count} {drive}".to_owned(),
        parameters: vec![
            level,
            typed("count", "number"),
            typed("drive", "driveletter"),
        ],
    };
    let mut command = UserLibrary::default();
    let id = command
        .upsert(&Draft {
            title: "Typed".to_owned(),
            category: "Sync".to_owned(),
            platform: UserPlatform::Windows,
            windows_pattern: template.command_pattern.clone(),
            ..Draft::default()
        })
        .expect("made");
    // The parameters the editor leaves to be set, set as a file written by the C# sets them.
    let mut edited = command.get(&id).expect("made").clone();
    edited.windows_command_template = Some(template.clone());
    let sent = file(&[serde_json::to_value(&edited).expect("json")]);
    let mut received = UserLibrary::default();
    let report = received.sync_merge(&sent).expect("received");
    assert_eq!((report.imported, report.skipped), (1, 0), "{report:?}");
    // And once more through the export a push writes.
    let mut again = UserLibrary::default();
    again.sync_merge(&received.export()).expect("again");
    for library in [&received, &again] {
        let kept = library.get(&id).expect("kept");
        let parameters = &kept
            .windows_command_template
            .as_ref()
            .expect("template")
            .parameters;
        assert_eq!(parameters, &template.parameters);
    }
}

// ----- merging the runbooks -----

fn runbook(id: &str, name: &str, command: &str) -> Runbook {
    let mut runbook = Runbook::new(name);
    runbook.public_id = id.to_owned();
    runbook
        .steps
        .push(Step::literal(command, TemplatePlatform::Linux));
    runbook
}

fn no_actions(_: &str) -> Option<&'static crate::tools::user_commands::UserCommand> {
    None
}

const RUNBOOK_A: &str = "0b0e8f2c-5a1d-4c53-9a54-2d4f3f7c9e11";
const RUNBOOK_B: &str = "1c1f9a3d-6b2e-4d64-8b65-3e5a4a8d0f22";

fn key(identity: &str) -> String {
    identity.chars().filter(|c| *c != '-').collect()
}

fn values(runbooks: &[Runbook]) -> Vec<Value> {
    runbooks.iter().map(Runbook::to_value).collect()
}

fn store_of(runbooks: &[Runbook]) -> RunbookStore {
    let mut store = RunbookStore::default();
    for runbook in runbooks {
        store.keep(runbook.clone(), &no_actions).expect("kept");
    }
    store
}

#[test]
fn a_new_remote_runbook_is_added_and_agreed_with() {
    let mut store = RunbookStore::default();
    let mut bases = BTreeMap::new();
    let remote = runbook(RUNBOOK_A, "Restart", "systemctl restart x");
    let report = merge_runbooks(
        &mut store,
        &values(&[remote.clone()]),
        &no_actions,
        &mut bases,
    );
    assert_eq!((report.imported, report.updated), (1, 0));
    assert_eq!(store.runbooks().len(), 1);
    assert_eq!(bases.get(&key(RUNBOOK_A)), Some(&digest(&remote)));
}

#[test]
fn a_runbook_the_user_has_not_changed_takes_the_remote_edit() {
    let original = runbook(RUNBOOK_A, "Restart", "systemctl restart x");
    let mut store = store_of(&[original.clone()]);
    let mut bases = bases_of(&store);
    let edited = runbook(RUNBOOK_A, "Restart x", "systemctl restart x --now");
    let report = merge_runbooks(
        &mut store,
        &values(&[edited.clone()]),
        &no_actions,
        &mut bases,
    );
    assert_eq!((report.imported, report.updated), (0, 1));
    assert!(report.kept_local.is_empty());
    assert_eq!(store.get(RUNBOOK_A), Some(&edited));
    assert_eq!(bases.get(&key(RUNBOOK_A)), Some(&digest(&edited)));
}

#[test]
fn a_local_edit_is_kept_and_a_conflict_is_named() {
    let original = runbook(RUNBOOK_A, "Restart", "systemctl restart x");
    let mut bases = bases_of(&store_of(&[original.clone()]));
    // The user edited it here.
    let mine = runbook(RUNBOOK_A, "Restart (mine)", "systemctl restart x");
    let mut store = store_of(&[mine.clone()]);
    // The remote still has the original: a local edit, not a conflict, nothing to say.
    let report = merge_runbooks(
        &mut store,
        &values(&[original.clone()]),
        &no_actions,
        &mut bases,
    );
    assert_eq!(report, RunbookMerge::default());
    assert_eq!(store.get(RUNBOOK_A), Some(&mine));
    // The remote changed it too: kept, and named.
    let theirs = runbook(RUNBOOK_A, "Restart (theirs)", "systemctl restart x");
    let report = merge_runbooks(&mut store, &values(&[theirs]), &no_actions, &mut bases);
    assert_eq!((report.imported, report.updated), (0, 0));
    assert_eq!(report.kept_local, ["Restart (mine)"]);
    assert_eq!(store.get(RUNBOOK_A), Some(&mine));
}

#[test]
fn a_runbook_never_synchronized_that_differs_is_kept_and_named() {
    let mine = runbook(RUNBOOK_A, "Mine", "ls");
    let mut store = store_of(&[mine.clone()]);
    let mut bases = BTreeMap::new();
    let theirs = runbook(RUNBOOK_A, "Theirs", "ls -l");
    let report = merge_runbooks(&mut store, &values(&[theirs]), &no_actions, &mut bases);
    assert_eq!(report.kept_local, ["Mine"]);
    assert_eq!(store.get(RUNBOOK_A), Some(&mine));
}

#[test]
fn a_runbook_that_was_only_run_or_imported_is_not_a_local_edit() {
    // A run writes nothing into a runbook, and an import of the very file the repository
    // holds makes the same runbook: the base still matches, the remote edit is taken.
    let original = runbook(RUNBOOK_A, "Restart", "systemctl restart x");
    let mut store = store_of(&[original.clone()]);
    let mut bases = bases_of(&store);
    // "Imported": the same runbook merged again from a file.
    let again = merge_runbooks(
        &mut store,
        &values(&[original.clone()]),
        &no_actions,
        &mut bases,
    );
    assert_eq!(again, RunbookMerge::default());
    assert_eq!(bases.get(&key(RUNBOOK_A)), Some(&digest(&original)));
    // The remote edits it: the library takes the edit, no conflict.
    let edited = runbook(RUNBOOK_A, "Restart", "systemctl restart y");
    let report = merge_runbooks(
        &mut store,
        &values(&[edited.clone()]),
        &no_actions,
        &mut bases,
    );
    assert_eq!((report.updated, report.kept_local.len()), (1, 0));
    assert_eq!(store.get(RUNBOOK_A), Some(&edited));
}

#[test]
fn a_runbook_that_breaks_a_rule_is_left_out_and_the_others_are_kept() {
    let mut store = RunbookStore::default();
    let mut bases = BTreeMap::new();
    let mut bad = runbook(RUNBOOK_A, "Bad", "ls");
    bad.steps[0] = Step::literal("ls\nrm -rf /", TemplatePlatform::Linux);
    let good = runbook(RUNBOOK_B, "Good", "ls");
    let report = merge_runbooks(&mut store, &values(&[bad, good]), &no_actions, &mut bases);
    assert_eq!((report.imported, report.skipped), (1, 1));
    assert_eq!(
        report.first_skipped.as_ref().map(|(name, _)| name.as_str()),
        Some("Bad")
    );
    assert!(store.get(RUNBOOK_A).is_none() && store.get(RUNBOOK_B).is_some());
}

// ----- the file the repository holds -----

#[test]
fn the_pushed_file_is_the_export_of_the_library_with_its_runbooks() {
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[action("a1", "One", NEW, "ls", "Info")]))
        .expect("seed");
    let commands: Vec<_> = library
        .commands()
        .iter()
        .map(library_transfer::action_value)
        .collect();
    let runbooks = [runbook(RUNBOOK_A, "Restart", "systemctl restart x")];
    let sent = library_transfer::export_text(&commands, &runbooks);
    // What a pull reads is held to the checks of an import first.
    let carried = library_transfer::precheck(&sent).expect("an export");
    assert_eq!(carried.len(), 1);
    let mut received = UserLibrary::default();
    let report = received.sync_merge(&sent).expect("received");
    assert_eq!(report.imported, 1);
    assert_eq!(received.get("a1").expect("a1").title, "One");
}

// ----- the git program, against a real repository -----

fn git_program() -> Option<&'static Path> {
    let program = git::program();
    if program.is_none() {
        eprintln!("skipped: no git on the path");
    }
    program
}

/// A bare repository on disk is the remote of these tests; `file` is a scheme of the tests
/// only, on the thread that says so.
fn file_url(path: &Path) -> String {
    super::settings::allow_file_urls_in_this_test();
    let text = path.to_string_lossy().replace('\\', "/");
    if text.starts_with('/') {
        format!("file://{text}")
    } else {
        format!("file:///{text}")
    }
}

fn bare_remote(program: &Path, parent: &Path) -> String {
    bare_remote_named(program, parent, "remote.git")
}

fn bare_remote_named(program: &Path, parent: &Path, name: &str) -> String {
    let path = parent.join(name);
    let made = Command::new(program)
        .args(["init", "--bare", "--quiet"])
        .arg(&path)
        .status()
        .expect("git runs");
    assert!(made.success());
    file_url(&path)
}

/// A computer: the folder Heimdall keeps its settings and its mirror in.
struct Place {
    settings: SyncSettings,
    state: tempfile::TempDir,
}

impl Place {
    fn mirror(&self) -> std::path::PathBuf {
        self.state.path().join(REPOSITORY_FOLDER)
    }
}

fn place(url: &str) -> Place {
    Place {
        settings: settings(url),
        state: tempfile::tempdir().expect("state"),
    }
}

fn pull_from(place: &Place) -> Result<PullOutput, SyncFailure> {
    pull(place.state.path(), &place.settings)
}

fn push_from(place: &Place, text: &str) -> Result<PushOutput, SyncFailure> {
    push(place.state.path(), &place.settings, text)
}

/// Runs a plain git command in `folder`, for what a test sets up or looks at. No hook of the
/// machine's git configuration (a global `core.hooksPath`) judges these commands: they run
/// with an empty folder of hooks, as the library's own calls set.
fn plain_git(program: &Path, folder: &Path, arguments: &[&str]) -> String {
    let no_hooks = tempfile::tempdir().expect("hooks");
    let hooks_setting = format!("core.hooksPath={}", no_hooks.path().display());
    let output = Command::new(program)
        .args(["-c", &hooks_setting])
        .args(arguments)
        .current_dir(folder)
        .output()
        .expect("git runs");
    assert!(output.status.success(), "{arguments:?}");
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

#[test]
fn a_library_goes_through_a_bare_repository_and_back() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());
    let first = place(&url);
    let second = place(&url);

    // Nothing there yet: a pull brings nothing, and does not fail.
    let empty = pull_from(&first).expect("an empty remote");
    assert_eq!(empty, PullOutput::default());

    // The first push creates the branch.
    let one = file(&[action("a1", "One", NEW, "ls", "Info")]);
    assert_eq!(
        push_from(&first, &one).expect("pushed"),
        PushOutput {
            pushed: true,
            ..PushOutput::default()
        }
    );
    // The same library again sends nothing.
    assert_eq!(
        push_from(&first, &one).expect("again"),
        PushOutput {
            pushed: false,
            ..PushOutput::default()
        }
    );

    // The second computer pulls it, and edits it.
    let pulled = pull_from(&second).expect("pulled");
    assert_eq!(pulled.text.as_deref(), Some(one.as_str()));
    assert_eq!(pulled.commits, 1);
    let two = file(&[
        action("a1", "One", NEW, "ls", "Info"),
        action("a2", "Two", NEWER, "pwd", "Run"),
    ]);
    assert!(push_from(&second, &two).expect("pushed").pushed);

    // The first, behind, cannot push over it.
    let stale = file(&[action("a9", "Stale", NEWER, "id", "Info")]);
    assert_eq!(push_from(&first, &stale), Err(SyncFailure::PushRejected));
    // It pulls, then pushes.
    let pulled = pull_from(&first).expect("pulled");
    assert_eq!(pulled.text.as_deref(), Some(two.as_str()));
    assert_eq!(pulled.commits, 1);
    let three = file(&[action("a3", "Three", NEWER, "id", "Info")]);
    assert!(push_from(&first, &three).expect("pushed").pushed);
    assert_eq!(
        pull_from(&second).expect("pulled").text.as_deref(),
        Some(three.as_str())
    );
    // Nothing was checked out of what was pulled: the file in the mirror is the one this
    // computer wrote, not the one it pulled.
    let written = std::fs::read_to_string(second.mirror().join(REPOSITORY_FILE)).expect("file");
    assert!(written.contains("Two") && !written.contains("Three"));
    let tree = plain_git(program, &second.mirror(), &["ls-files"]);
    assert!(tree.is_empty() || tree.contains(REPOSITORY_FILE));
}

#[test]
fn a_commit_the_remote_never_got_does_not_block_the_next_pull() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());
    let first = place(&url);
    let second = place(&url);
    assert!(
        push_from(&first, &file(&[action("a1", "One", NEW, "ls", "Info")]))
            .expect("pushed")
            .pushed
    );
    pull_from(&second).expect("pulled");
    // The second commits locally but its push is lost (the remote moves on meanwhile).
    let moved = file(&[
        action("a1", "One", NEW, "ls", "Info"),
        action("a2", "Two", NEW, "id", "Info"),
    ]);
    assert!(push_from(&first, &moved).expect("pushed").pushed);
    let mirror = second.mirror();
    std::fs::write(
        mirror.join(REPOSITORY_FILE),
        file(&[action("a7", "Local", NEW, "id", "Info")]),
    )
    .expect("written");
    plain_git(program, &mirror, &["add", "--", REPOSITORY_FILE]);
    // No hook of the machine's git configuration judges the test's commit: an empty folder
    // of hooks, as the library's own calls set.
    let no_hooks = tempfile::tempdir().expect("hooks");
    let hooks_setting = format!("core.hooksPath={}", no_hooks.path().display());
    plain_git(
        program,
        &mirror,
        &[
            "-c",
            &hooks_setting,
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-q",
            "-m",
            "local",
        ],
    );
    // Diverged: the pull still brings the remote's file and leaves the folder usable.
    let pulled = pull_from(&second).expect("pulled");
    assert_eq!(pulled.text.as_deref(), Some(moved.as_str()));
    let back = file(&[
        action("a1", "One", NEW, "ls", "Info"),
        action("a2", "Two", NEW, "id", "Info"),
        action("a7", "Local", NEWER, "id", "Info"),
    ]);
    assert!(push_from(&second, &back).expect("pushed").pushed);
}

#[test]
fn a_folder_heimdall_did_not_make_is_never_adopted_or_run_in() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());

    // Other files, no marker.
    let busy = place(&url);
    std::fs::create_dir_all(busy.mirror()).expect("folder");
    std::fs::write(busy.mirror().join("notes.txt"), "mine").expect("file");
    assert_eq!(pull_from(&busy), Err(SyncFailure::FolderNotOurs));
    assert_eq!(push_from(&busy, "{}"), Err(SyncFailure::FolderNotOurs));
    assert_eq!(
        std::fs::read_to_string(busy.mirror().join("notes.txt")).expect("kept"),
        "mine"
    );

    // A repository that was there before, with a configuration that names a program: it is
    // not adopted and git is not run in it.
    let adopted = place(&url);
    plain_git(
        program,
        adopted.state.path(),
        &["init", "--quiet", REPOSITORY_FOLDER],
    );
    let proof = adopted.state.path().join("ran");
    let config = adopted.mirror().join(".git").join("config");
    let mut text = std::fs::read_to_string(&config).expect("config");
    text.push_str(&format!(
        "[core]\n\tfsmonitor = touch '{}'\n",
        proof.to_string_lossy().replace('\\', "/")
    ));
    std::fs::write(&config, text).expect("config written");
    assert_eq!(pull_from(&adopted), Err(SyncFailure::FolderNotOurs));
    assert!(!proof.exists());

    // Our marker with a `.git` that is a file: not ours.
    let pointed = place(&url);
    std::fs::create_dir_all(pointed.mirror()).expect("folder");
    std::fs::write(pointed.mirror().join(MARKER_FILE), MARKER_TEXT).expect("marker");
    std::fs::write(pointed.mirror().join(".git"), "gitdir: /elsewhere\n").expect("file");
    // The marker alone does not make it ours: with a `.git` file the folder is made again
    // only if it is empty, and it is not.
    assert!(!is_ours(&pointed.mirror()));

    // A folder that is a file.
    let plain = place(&url);
    std::fs::write(plain.mirror(), "x").expect("file");
    assert_eq!(pull_from(&plain), Err(SyncFailure::FolderNotOurs));
}

#[test]
fn a_mirror_of_another_remote_or_branch_is_made_again() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let first_url = bare_remote_named(program, remote_parent.path(), "first.git");
    let second_url = bare_remote_named(program, remote_parent.path(), "second.git");
    let mut local = place(&first_url);
    push_from(&local, &file(&[action("a1", "One", NEW, "ls", "Info")])).expect("pushed");
    assert!(is_ours(&local.mirror()));
    // Another remote: the mirror follows it, and is empty of the first one's history.
    local.settings.remote_url = second_url.clone();
    assert_eq!(pull_from(&local).expect("empty"), PullOutput::default());
    assert_eq!(
        plain_git(
            program,
            &local.mirror(),
            &["config", "--get", "remote.origin.url"]
        ),
        second_url
    );
    // Another branch.
    local.settings.branch = "release".to_owned();
    assert_eq!(pull_from(&local).expect("empty"), PullOutput::default());
    assert_eq!(
        plain_git(
            program,
            &local.mirror(),
            &["symbolic-ref", "--short", "HEAD"]
        ),
        "release"
    );
}

#[test]
fn a_hook_of_the_repository_never_runs() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());
    let local = place(&url);
    push_from(&local, &file(&[action("a1", "One", NEW, "ls", "Info")])).expect("pushed");
    let marker = remote_parent.path().join("hook-ran");
    let hooks = local.mirror().join(".git").join("hooks");
    std::fs::create_dir_all(&hooks).expect("hooks");
    let script = format!(
        "#!/bin/sh\ntouch '{}'\n",
        marker.to_string_lossy().replace('\\', "/")
    );
    for hook in [
        "pre-commit",
        "commit-msg",
        "pre-push",
        "post-commit",
        "post-merge",
    ] {
        std::fs::write(hooks.join(hook), &script).expect("hook");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(hooks.join(hook), std::fs::Permissions::from_mode(0o755))
                .expect("executable");
        }
    }
    let two = file(&[action("a2", "Two", NEW, "ls", "Info")]);
    assert!(push_from(&local, &two).expect("pushed").pushed);
    pull_from(&local).expect("pulled");
    assert!(!marker.exists(), "a hook ran");
}

#[test]
fn a_folder_named_with_shell_syntax_is_only_a_name() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());
    let parent = tempfile::tempdir().expect("parent");
    let name = "it's a $(touch pwned) & `x`; folder";
    let state = parent.path().join(name);
    let set = settings(&url);
    assert!(
        push(
            &state,
            &set,
            &file(&[action("a1", "One", NEW, "ls", "Info")])
        )
        .expect("pushed")
        .pushed
    );
    assert!(!parent.path().join("pwned").exists());
    assert!(state.join(REPOSITORY_FOLDER).join(".git").exists());
}

#[test]
fn a_remote_that_is_not_there_fails_without_hanging() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(_) = git_program() else {
        return;
    };
    let parent = tempfile::tempdir().expect("parent");
    let missing = file_url(&parent.path().join("nothing.git"));
    let local = place(&missing);
    let failure = pull_from(&local).expect_err("no remote");
    assert!(
        matches!(
            failure,
            SyncFailure::RemoteNotFound(_) | SyncFailure::Git(_)
        ),
        "{failure:?}"
    );
}

#[test]
fn a_second_operation_at_once_is_refused() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let local = place("https://example.com/x.git");
    let held = acquire(local.state.path()).expect("free");
    assert_eq!(pull_from(&local), Err(SyncFailure::Busy));
    assert_eq!(push_from(&local, "{}"), Err(SyncFailure::Busy));
    drop(held);
    // Settings are checked before anything is started.
    let mut refused = local.settings.clone();
    refused.remote_url = "ext::sh -c evil".to_owned();
    assert_eq!(
        pull(local.state.path(), &refused),
        Err(SyncFailure::Settings(SettingsIssue::UrlHidden))
    );
}

#[test]
fn another_heimdall_holding_the_lock_file_makes_an_operation_busy() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let local = place("https://example.com/x.git");
    let other = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(local.state.path().join(LOCK_FILE))
        .expect("lock file");
    other.lock().expect("locked");
    assert_eq!(pull_from(&local), Err(SyncFailure::Busy));
    assert_eq!(push_from(&local, "{}"), Err(SyncFailure::Busy));
    drop(other);
    // Free again: the operation gets as far as the settings.
    let mut refused = local.settings.clone();
    refused.remote_url = String::new();
    assert_eq!(
        pull(local.state.path(), &refused),
        Err(SyncFailure::Settings(SettingsIssue::UrlMissing))
    );
}

#[test]
fn the_global_identity_is_read_in_the_settings_folder_and_never_fails() {
    let state = tempfile::tempdir().expect("state");
    // Whatever git has, or nothing: no error, no hang, and no repository above is looked at.
    let _ = read_global_identity(state.path());
    assert!(state.path().join(NO_HOOKS_FOLDER).is_dir());
}

#[test]
fn a_file_larger_than_a_library_is_not_sent() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let local = place("https://example.com/x.git");
    let big = "x".repeat(usize::try_from(MAX_FILE_BYTES).expect("fits") + 1);
    assert_eq!(push_from(&local, &big), Err(SyncFailure::FileTooLarge));
}

#[test]
fn a_pulled_date_in_the_far_future_is_not_believed() {
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[action(
            "a1",
            "Ahead",
            "2099-01-01T00:00:00.0000000Z",
            "ls",
            "Info",
        )]))
        .expect("merge");
    let stamp = library
        .get("a1")
        .expect("a1")
        .updated_at
        .clone()
        .expect("dated");
    assert!(!stamp.starts_with("2099"), "{stamp}");
    // So a later remote edit, dated sanely but after now, is not shadowed by it, and an edit
    // made here is not shadowed by a clock set ahead.
    let report = library
        .sync_merge(&file(&[action(
            "a1",
            "Ahead",
            "2099-01-01T00:00:00.0000000Z",
            "ls -l",
            "Info",
        )]))
        .expect("again");
    assert!(report.kept_local.is_empty());
    assert_eq!(
        library
            .get("a1")
            .expect("a1")
            .linux_command_template
            .as_ref()
            .map(|t| t.command_pattern.as_str()),
        Some("ls -l")
    );
}

// ----- the deletes -----

const GONE_A: &str = "0b0e8f2c-5a1d-4c53-9a54-2d4f3f7c9e11";
const GONE_B: &str = "1c1f9a3d-6b2e-4d64-8b65-3e5a4a8d0f22";

fn instant(text: &str) -> crate::tools::date_time::Instant {
    crate::tools::date_time::parse_written(text, &|_| 0)
        .expect("a date")
        .0
}

/// A file as the C# `_deleted.json` is written: indented, camel case, ordered by identity.
fn csharp_tombstone_file() -> String {
    format!(
        "{{\n  \"tombstones\": [\n    {{\n      \"id\": \"{GONE_A}\",\n      \"deletedAt\": \"2026-10-28T00:01:38.1234567Z\"\n    }},\n    {{\n      \"id\": \"{GONE_B}\",\n      \"deletedAt\": \"2026-11-02T10:00:00.0000000Z\"\n    }}\n  ]\n}}"
    )
}

#[test]
fn the_file_of_the_csharp_is_read_and_written_back_as_it_is() {
    let fixture = csharp_tombstone_file();
    let read = Tombstones::parse(&fixture).expect("the C# file");
    assert_eq!(read.len(), 2);
    assert_eq!(
        read.deleted_at(GONE_A),
        Some(instant("2026-10-28T00:01:38.1234567Z"))
    );
    // Any writing of the identity names the same entry.
    assert_eq!(
        read.deleted_at(&GONE_A.to_uppercase().replace('-', "")),
        read.deleted_at(GONE_A)
    );
    assert_eq!(read.to_text(), fixture);
    // A byte order mark, a `null` file and the empty GUID are what the C# reads too.
    assert_eq!(
        Tombstones::parse(&format!("\u{feff}{fixture}")).expect("bom"),
        read
    );
    assert!(Tombstones::parse("null").expect("null").is_empty());
    let empty = r#"{"tombstones":[{"id":"00000000-0000-0000-0000-000000000000","deletedAt":"2026-01-01T00:00:00Z"}]}"#;
    assert!(Tombstones::parse(empty).expect("empty guid").is_empty());
}

#[test]
fn a_file_that_is_not_a_tombstone_file_is_refused() {
    for bad in [
        "",
        "not json",
        "[]",
        r#"{"tombstones":[{"id":"nope","deletedAt":"2026-01-01T00:00:00Z"}]}"#,
        &format!(r#"{{"tombstones":[{{"id":"{GONE_A}","deletedAt":"yesterday"}}]}}"#),
    ] {
        assert_eq!(Tombstones::parse(bad), Err(TombstoneError::Format), "{bad}");
    }
}

#[test]
fn a_file_over_the_cap_is_refused_before_it_is_parsed() {
    let cap = usize::try_from(MAX_TOMBSTONE_FILE_BYTES).expect("fits");
    let padding = " ".repeat(cap);
    assert_eq!(
        Tombstones::parse(&format!("{padding}{{}}")),
        Err(TombstoneError::TooLarge)
    );
    // Exactly the cap is read.
    let body = r#"{"tombstones":[]}"#;
    let spaces = " ".repeat(cap - body.len());
    assert!(Tombstones::parse(&format!("{body}{spaces}")).is_ok());
}

#[test]
fn deletes_merge_by_union_and_the_later_time_wins() {
    let mut mine = Tombstones::default();
    assert!(mine.record(GONE_A, instant("2026-10-01T00:00:00Z")));
    assert!(mine.record(GONE_B, instant("2026-12-01T00:00:00Z")));
    // Not a GUID: cannot be written in the file.
    assert!(!mine.record("user-1700000000", instant("2026-10-01T00:00:00Z")));
    let theirs = Tombstones::parse(&csharp_tombstone_file()).expect("theirs");
    let mut union = mine.clone();
    union.merge(&theirs);
    assert_eq!(union.len(), 2);
    // A: theirs is later. B: mine is later.
    assert_eq!(
        union.deleted_at(GONE_A),
        Some(instant("2026-10-28T00:01:38.1234567Z"))
    );
    assert_eq!(
        union.deleted_at(GONE_B),
        Some(instant("2026-12-01T00:00:00Z"))
    );
    // Merging is symmetric and repeating it changes nothing.
    let mut other = theirs.clone();
    other.merge(&mine);
    assert_eq!(other, union);
    other.merge(&mine);
    assert_eq!(other, union);
}

#[test]
fn a_delete_dated_in_the_future_is_brought_back_to_the_allowed_skew() {
    let limit = instant("2026-12-16T12:00:00Z");
    let mut tombstones = Tombstones::default();
    tombstones.record(GONE_A, instant("2099-01-01T00:00:00Z"));
    tombstones.record(GONE_B, instant("2026-01-01T00:00:00Z"));
    tombstones.clamp_to(limit);
    assert_eq!(tombstones.deleted_at(GONE_A), Some(limit));
    assert_eq!(
        tombstones.deleted_at(GONE_B),
        Some(instant("2026-01-01T00:00:00Z"))
    );
    // Against the real clock: now plus five minutes, never more.
    let mut ahead = Tombstones::default();
    ahead.record(GONE_A, instant("2099-01-01T00:00:00Z"));
    ahead.clamp();
    let believed = ahead.deleted_at(GONE_A).expect("kept").unix_seconds();
    let now = crate::tools::date_time::Instant::now().unix_seconds();
    assert!(believed <= now + CLOCK_SKEW_SECONDS + 1, "{believed} {now}");
    assert!(
        believed >= now + CLOCK_SKEW_SECONDS - 60,
        "{believed} {now}"
    );
    // So an edit made after that moment survives it: a clock far ahead cannot delete newer
    // edits for ever.
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[action(
            GONE_A,
            "Edited later",
            NEWER,
            "ls",
            "Info",
        )]))
        .expect("merge");
    let mut stale = Tombstones::default();
    stale.record(GONE_A, instant("2099-01-01T00:00:00Z"));
    stale.clamp_to(instant(NEW));
    assert!(library.apply_tombstones(&stale).is_empty());
    assert!(library.get(GONE_A).is_some());
}

#[test]
fn an_action_is_deleted_unless_it_was_edited_after_the_delete() {
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[
            action(GONE_A, "Older", OLD, "ls", "Info"),
            action(GONE_B, "Same moment", NEW, "pwd", "Info"),
            action(
                "2d2a0b4e-7c3f-4e75-9c76-4f6b5b9e1f33",
                "Newer",
                NEWER,
                "id",
                "Info",
            ),
            action(
                "3e3b1c5f-8d4a-4f86-8d87-5a7c6c0f2a44",
                "Untouched",
                NEWER,
                "id",
                "Info",
            ),
        ]))
        .expect("merge");
    let mut deleted = Tombstones::default();
    deleted.record(GONE_A, instant(NEW));
    deleted.record(GONE_B, instant(NEW));
    deleted.record("2d2a0b4e-7c3f-4e75-9c76-4f6b5b9e1f33", instant(NEW));
    let titles = library.apply_tombstones(&deleted);
    // At the same moment the delete wins; an edit after it wins over the delete.
    assert_eq!(titles, ["Older", "Same moment"]);
    let left: Vec<_> = library
        .commands()
        .iter()
        .map(|c| c.title.as_str())
        .collect();
    assert_eq!(left, ["Newer", "Untouched"]);
    // The same deletes again change nothing.
    assert!(library.apply_tombstones(&deleted).is_empty());
}

#[test]
fn a_runbook_is_deleted_only_when_it_is_as_the_repository_last_agreed_with_it() {
    let one = runbook(GONE_A, "Restart", "systemctl restart x");
    let two = runbook(GONE_B, "Other", "ls");
    let mut deleted = Tombstones::default();
    deleted.record(GONE_A, instant(NEW));
    deleted.record(GONE_B, instant(NEW));

    // Unchanged since the last agreement: deleted, and its base goes with it.
    let mut store = store_of(&[one.clone()]);
    let mut bases = bases_of(&store);
    let names = apply_runbook_tombstones(&mut store, &deleted, &mut bases);
    assert_eq!(names, ["Restart"]);
    assert!(store.runbooks().is_empty());
    assert!(bases.is_empty());

    // Edited here since: it survives the remote delete.
    let mut bases = bases_of(&store_of(&[one.clone()]));
    let mut store = store_of(&[runbook(GONE_A, "Restart (edited)", "systemctl restart x")]);
    assert!(apply_runbook_tombstones(&mut store, &deleted, &mut bases).is_empty());
    assert_eq!(store.runbooks().len(), 1);
    assert!(bases.contains_key(&key(GONE_A)));

    // Never synchronized (no base): nothing proves it is unedited, so it survives.
    let mut store = store_of(&[two]);
    let mut bases = BTreeMap::new();
    assert!(apply_runbook_tombstones(&mut store, &deleted, &mut bases).is_empty());
    assert_eq!(store.runbooks().len(), 1);

    // A runbook no tombstone names is left alone.
    let mut store = store_of(&[one]);
    let mut bases = bases_of(&store);
    assert!(apply_runbook_tombstones(&mut store, &Tombstones::default(), &mut bases).is_empty());
    assert_eq!(store.runbooks().len(), 1);
}

#[test]
fn the_state_keeps_the_deletes_in_the_shape_of_the_file() {
    let mut state = SyncState::default();
    state
        .tombstones
        .record(GONE_A, instant("2026-10-28T00:01:38.1234567Z"));
    let text = serde_json::to_string(&state).expect("serialized");
    let back: SyncState = serde_json::from_str(&text).expect("read back");
    assert_eq!(back.tombstones, state.tombstones);
    // A state written before the deletes existed reads as having none.
    let old: SyncState = serde_json::from_str(r#"{"settings":{}}"#).expect("old state");
    assert!(old.tombstones.is_empty());
}

/// Puts `files` in a commit on `main` of the bare repository at `remote_url` (a file URL),
/// through a plain clone: how a teammate's other application would write them.
fn commit_to_remote(program: &Path, parent: &Path, remote_url: &str, files: &[(&str, String)]) {
    let work = parent.join("teammate");
    if !work.exists() {
        plain_git(
            program,
            parent,
            &["clone", "-q", "-b", "main", remote_url, "teammate"],
        );
    }
    for (name, content) in files {
        let path = work.join(name);
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder).expect("folder");
        }
        std::fs::write(path, content).expect("file");
    }
    plain_git(program, &work, &["add", "-A"]);
    plain_git(
        program,
        &work,
        &[
            "-c",
            "user.name=Teammate",
            "-c",
            "user.email=team@example.com",
            "commit",
            "-q",
            "-m",
            "teammate",
        ],
    );
    plain_git(
        program,
        &work,
        &["push", "-q", "origin", "HEAD:refs/heads/main"],
    );
}

fn one_deleted(identity: &str, at: &str) -> Tombstones {
    let mut tombstones = Tombstones::default();
    tombstones.record(identity, instant(at));
    tombstones
}

#[test]
fn deletes_travel_through_the_repository_as_a_union_and_are_never_dropped() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());
    let first = place(&url);
    let second = place(&url);
    let one = file(&[action("a1", "One", NEW, "ls", "Info")]);

    // The first computer deleted A: the push writes it, in the shape of the C#.
    push_with_tombstones(
        first.state.path(),
        &first.settings,
        &one,
        &one_deleted(GONE_A, "2026-10-28T00:01:38.1234567Z"),
        &Revivals::default(),
    )
    .expect("pushed");
    let pulled = pull_from(&second).expect("pulled");
    assert!(!pulled.tombstones_unreadable);
    assert_eq!(
        pulled.tombstones.deleted_at(GONE_A),
        Some(instant("2026-10-28T00:01:38.1234567Z"))
    );

    // The second deleted B and, later, A again: the remote's file is the union, the later
    // time wins, and nothing the first wrote is lost.
    let mut mine = one_deleted(GONE_B, "2026-11-02T10:00:00.0000000Z");
    mine.record(GONE_A, instant("2026-11-03T00:00:00Z"));
    let two = file(&[action("a2", "Two", NEWER, "pwd", "Info")]);
    let sent = push_with_tombstones(
        second.state.path(),
        &second.settings,
        &two,
        &mine,
        &Revivals::default(),
    )
    .expect("pushed");
    assert!(sent.pushed && !sent.tombstones_unreadable);
    let pulled = pull_from(&first).expect("pulled");
    assert_eq!(pulled.tombstones.len(), 2);
    assert_eq!(
        pulled.tombstones.deleted_at(GONE_A),
        Some(instant("2026-11-03T00:00:00Z"))
    );

    // A push that adds no delete leaves the file as it is (a push of the same library again
    // sends nothing), and a push with fewer deletes never removes one.
    let again = push_with_tombstones(
        first.state.path(),
        &first.settings,
        &two,
        &Tombstones::default(),
        &Revivals::default(),
    )
    .expect("pushed");
    assert!(!again.pushed);
    assert_eq!(
        pull_from(&second).expect("pulled").tombstones.len(),
        2,
        "never pruned"
    );
}

#[test]
fn a_tombstone_file_the_remote_wrote_in_its_own_formatting_is_not_rewritten() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());
    let local = place(&url);
    let one = file(&[action("a1", "One", NEW, "ls", "Info")]);
    push_from(&local, &one).expect("pushed");
    // The C# wrote its file by hand, with a delete this computer also knows.
    let theirs = csharp_tombstone_file();
    commit_to_remote(
        program,
        remote_parent.path(),
        &url,
        &[(TOMBSTONE_FILE, theirs.clone())],
    );
    pull_from(&local).expect("pulled");
    let two = file(&[action("a2", "Two", NEWER, "pwd", "Info")]);
    push_with_tombstones(
        local.state.path(),
        &local.settings,
        &two,
        &one_deleted(GONE_A, "2026-10-01T00:00:00Z"),
        &Revivals::default(),
    )
    .expect("pushed");
    let written = plain_git(
        program,
        &remote_parent.path().join("remote.git"),
        &["show", &format!("main:{TOMBSTONE_FILE}")],
    );
    assert_eq!(written, theirs.trim());
}

#[test]
fn a_tombstone_file_that_cannot_be_read_is_reported_and_left_untouched() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let cap = usize::try_from(MAX_TOMBSTONE_FILE_BYTES).expect("fits");
    for broken in ["{ this is not json".to_owned(), " ".repeat(cap + 1)] {
        let remote_parent = tempfile::tempdir().expect("remote");
        let url = bare_remote(program, remote_parent.path());
        let local = place(&url);
        let one = file(&[action("a1", "One", NEW, "ls", "Info")]);
        push_from(&local, &one).expect("pushed");
        commit_to_remote(
            program,
            remote_parent.path(),
            &url,
            &[(TOMBSTONE_FILE, broken.clone())],
        );

        // The pull reports it and applies nothing.
        let pulled = pull_from(&local).expect("pulled");
        assert!(pulled.tombstones_unreadable);
        assert!(pulled.tombstones.is_empty());
        assert!(pulled.text.is_some(), "the library is still pulled");

        // The push sends the library and the delete made here, but does not write over it.
        let two = file(&[action("a2", "Two", NEWER, "pwd", "Info")]);
        let sent = push_with_tombstones(
            local.state.path(),
            &local.settings,
            &two,
            &one_deleted(GONE_A, "2026-10-01T00:00:00Z"),
            &Revivals::default(),
        )
        .expect("pushed");
        assert!(sent.pushed && sent.tombstones_unreadable);
        let bare = remote_parent.path().join("remote.git");
        let size = plain_git(
            program,
            &bare,
            &["cat-file", "-s", &format!("main:{TOMBSTONE_FILE}")],
        );
        assert_eq!(size, broken.len().to_string());
        let library = plain_git(
            program,
            &bare,
            &["show", &format!("main:{REPOSITORY_FILE}")],
        );
        assert!(library.contains("Two"));
    }
}

#[test]
fn a_repository_with_the_folders_of_the_csharp_is_told() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());
    let local = place(&url);
    push_from(&local, &file(&[action("a1", "One", NEW, "ls", "Info")])).expect("pushed");
    assert!(!pull_from(&local).expect("pulled").csharp_layout);
    commit_to_remote(
        program,
        remote_parent.path(),
        &url,
        &[("actions/ping.json", "{}".to_owned())],
    );
    let pulled = pull_from(&local).expect("pulled");
    assert!(pulled.csharp_layout);
    // The library file is still read: the folders are only reported.
    assert!(pulled.text.is_some());
}

/// What the repository last agreed with: the runbook as it was before the edit.
fn agreed_with_original() -> BTreeMap<String, u64> {
    bases_of_runbooks(&[runbook(GONE_B, "Original", "ls -a")])
}

fn deleted_file_of(remote_parent: &Path) -> String {
    plain_git(
        git::program().expect("git"),
        &remote_parent.join("remote.git"),
        &["show", &format!("main:{TOMBSTONE_FILE}")],
    )
}

#[test]
fn what_was_edited_after_its_delete_has_its_tombstone_withdrawn_by_the_push() {
    // The deleter, then the editor: the delete is in the file, the editor's copy is newer than
    // it, so its push takes the tombstone back and no other computer deletes the new copy.
    let a = canonical(GONE_A).expect("guid");
    let mut remote = Tombstones::default();
    remote.record(GONE_A, instant("2026-07-01T00:00:00Z"));
    remote.record(GONE_B, instant("2026-07-01T00:00:00Z"));
    let other = "2d2a0b4e-7c3f-4e75-9c76-4f6b5b9e1f33";
    remote.record(other, instant("2026-07-01T00:00:00Z"));
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[action(
            GONE_A,
            "Edited after",
            NEWER,
            "ls",
            "Info",
        )]))
        .expect("merge");
    let revivals = Revivals::of_actions(library.commands()).with_runbooks(
        &[runbook(GONE_B, "Edited runbook", "ls")],
        &agreed_with_original(),
    );
    let written = union_for_push(&remote, &Tombstones::default(), &revivals);
    assert_eq!(written.deleted_at(GONE_A), None, "{a}");
    assert_eq!(written.deleted_at(GONE_B), None);
    // What nothing exports as changed stays for ever, whatever its age.
    assert!(written.deleted_at(other).is_some());
    // An action that is not newer than its delete does not revive it.
    let mut old = UserLibrary::default();
    old.sync_merge(&file(&[action(GONE_A, "Older", OLD, "ls", "Info")]))
        .expect("merge");
    let kept = union_for_push(
        &remote,
        &Tombstones::default(),
        &Revivals::of_actions(old.commands()),
    );
    assert!(kept.deleted_at(GONE_A).is_some());
    // A runbook as the repository last agreed with it does not either.
    let agreed = runbook(GONE_B, "Same", "ls");
    let bases = bases_of_runbooks(std::slice::from_ref(&agreed));
    let same = Revivals::default().with_runbooks(&[agreed], &bases);
    assert!(
        union_for_push(&remote, &Tombstones::default(), &same)
            .deleted_at(GONE_B)
            .is_some()
    );
}

#[test]
fn a_push_withdraws_a_revived_tombstone_from_the_file() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());
    let deleter = place(&url);
    let editor = place(&url);
    let third = place(&url);
    let one = file(&[action(GONE_A, "Edited", NEW, "ls", "Info")]);
    push_from(&deleter, &one).expect("pushed");
    pull_from(&editor).expect("pulled");
    pull_from(&third).expect("pulled");
    // The deleter deletes A and B, and sends the deletes.
    let mut outbox = one_deleted(GONE_A, "2026-07-01T00:00:00Z");
    outbox.record(GONE_B, instant("2026-07-01T00:00:00Z"));
    let other = file(&[action("a9", "Other", NEW, "id", "Info")]);
    push_with_tombstones(
        deleter.state.path(),
        &deleter.settings,
        &other,
        &outbox,
        &Revivals::default(),
    )
    .expect("pushed");
    assert_eq!(pull_from(&editor).expect("pulled").tombstones.len(), 2);
    // The editor kept A and B (newer, and edited): its push exports them as changed.
    let mut library = UserLibrary::default();
    library
        .sync_merge(&file(&[action(GONE_A, "Edited", NEWER, "ls -l", "Info")]))
        .expect("merge");
    let revivals = Revivals::of_actions(library.commands()).with_runbooks(
        &[runbook(GONE_B, "Edited runbook", "ls")],
        &agreed_with_original(),
    );
    let exported = file(&[action(GONE_A, "Edited", NEWER, "ls -l", "Info")]);
    let sent = push_with_tombstones(
        editor.state.path(),
        &editor.settings,
        &exported,
        &Tombstones::default(),
        &revivals,
    )
    .expect("pushed");
    assert!(sent.pushed && !sent.tombstones_unreadable);
    assert!(!deleted_file_of(remote_parent.path()).contains(&canonical_hyphenated(GONE_A)));
    // The third and the deleter pull: no tombstone is left to delete the new copies.
    for each in [&third, &deleter] {
        let pulled = pull_from(each).expect("pulled");
        assert!(pulled.tombstones.is_empty());
        assert_eq!(pulled.text.as_deref(), Some(exported.as_str()));
    }
}

fn canonical_hyphenated(identity: &str) -> String {
    identity.to_lowercase()
}

#[test]
fn a_far_future_delete_is_clamped_in_the_file_so_it_does_not_delete_later_edits_at_each_pull() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());
    let local = place(&url);
    push_from(&local, &file(&[action("a1", "One", NEW, "ls", "Info")])).expect("pushed");
    let theirs = one_deleted(GONE_A, "2099-01-01T00:00:00Z").to_text();
    commit_to_remote(
        program,
        remote_parent.path(),
        &url,
        &[(TOMBSTONE_FILE, theirs)],
    );
    pull_from(&local).expect("pulled");
    // The push that adds nothing of its own rewrites the file with the believed time.
    let two = file(&[action("a2", "Two", NEWER, "pwd", "Info")]);
    assert!(push_from(&local, &two).expect("pushed").pushed);
    let written = deleted_file_of(remote_parent.path());
    assert!(!written.contains("2099"), "{written}");
    let stored = Tombstones::parse(&written).expect("readable");
    let believed = stored.deleted_at(GONE_A).expect("kept").unix_seconds();
    let now = crate::tools::date_time::Instant::now().unix_seconds();
    assert!(believed <= now + CLOCK_SKEW_SECONDS + 1, "{believed} {now}");
    // A later push with nothing to add leaves the file byte for byte as it is.
    let three = file(&[action("a3", "Three", NEWER, "id", "Info")]);
    assert!(push_from(&local, &three).expect("pushed").pushed);
    assert_eq!(deleted_file_of(remote_parent.path()), written);
}

#[test]
fn a_union_that_would_pass_the_cap_is_not_written_and_is_reported() {
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(program) = git_program() else {
        return;
    };
    // Compact, so it is under the cap; written back indented it is over.
    let entries: Vec<String> = (1..=42_000_u32)
        .map(|n| {
            format!(r#"{{"id":"{n:08x}-0000-4000-8000-000000000000","deletedAt":"2026-01-01T00:00:00Z"}}"#)
        })
        .collect();
    let big = format!(r#"{{"tombstones":[{}]}}"#, entries.join(","));
    assert!(u64::try_from(big.len()).expect("fits") < MAX_TOMBSTONE_FILE_BYTES);
    let remote_parent = tempfile::tempdir().expect("remote");
    let url = bare_remote(program, remote_parent.path());
    let local = place(&url);
    push_from(&local, &file(&[action("a1", "One", NEW, "ls", "Info")])).expect("pushed");
    commit_to_remote(
        program,
        remote_parent.path(),
        &url,
        &[(TOMBSTONE_FILE, big.clone())],
    );
    assert!(!pull_from(&local).expect("pulled").tombstones_unreadable);
    let sent = push_with_tombstones(
        local.state.path(),
        &local.settings,
        &file(&[action("a2", "Two", NEWER, "pwd", "Info")]),
        &one_deleted(GONE_A, "2026-10-01T00:00:00Z"),
        &Revivals::default(),
    )
    .expect("pushed");
    assert!(sent.pushed && sent.tombstones_full && !sent.tombstones_unreadable);
    assert_eq!(deleted_file_of(remote_parent.path()), big);
}

#[test]
fn sent_deletes_leave_the_outbox_and_later_ones_stay() {
    let mut outbox = one_deleted(GONE_A, "2026-10-01T00:00:00Z");
    outbox.record(GONE_B, instant("2026-10-02T00:00:00Z"));
    let snapshot = outbox.clone();
    // B is deleted again, later, while the push runs.
    outbox.record(GONE_B, instant("2026-10-03T00:00:00Z"));
    outbox.remove_sent(&snapshot);
    assert_eq!(outbox.deleted_at(GONE_A), None);
    assert_eq!(
        outbox.deleted_at(GONE_B),
        Some(instant("2026-10-03T00:00:00Z"))
    );
}

#[test]
fn a_runbook_with_no_base_never_withdraws_a_delete_and_is_not_deleted_by_the_pull() {
    // A computer that joins with an old copy, or lost its state file: no base.
    let old = runbook(GONE_B, "Old copy", "ls");
    let mut remote = Tombstones::default();
    remote.record(GONE_B, instant("2026-07-01T00:00:00Z"));
    let revivals = Revivals::default().with_runbooks(std::slice::from_ref(&old), &BTreeMap::new());
    assert!(
        union_for_push(&remote, &Tombstones::default(), &revivals)
            .deleted_at(GONE_B)
            .is_some()
    );
    // The pull does not delete it either: nothing proves it is unedited.
    let mut store = store_of(&[old]);
    assert!(apply_runbook_tombstones(&mut store, &remote, &mut BTreeMap::new()).is_empty());
    assert_eq!(store.runbooks().len(), 1);
    // A base that differs is an edit: the delete is withdrawn.
    let edited = runbook(GONE_B, "Edited", "ls -l");
    let revivals = Revivals::default().with_runbooks(&[edited], &agreed_with_original());
    assert!(
        union_for_push(&remote, &Tombstones::default(), &revivals)
            .deleted_at(GONE_B)
            .is_none()
    );
}

#[test]
fn an_undated_pulled_action_is_judged_by_its_own_date_not_by_now() {
    let mut undated = action(GONE_A, "Undated", NEW, "ls", "Info");
    undated.as_object_mut().expect("object").remove("updatedAt");
    let text = file(&[undated]);
    let deleted = one_deleted(GONE_A, "2026-07-01T00:00:00Z");
    // A delete covers it (no date reads as the oldest): it is not brought in, so it cannot
    // pass for an edit made after the delete.
    let mut library = UserLibrary::default();
    let report = library.sync_merge_with(&text, &deleted).expect("merge");
    assert_eq!((report.imported, report.updated), (0, 0));
    assert!(library.commands().is_empty());
    // With no delete it is taken, and dated now.
    let report = library.sync_merge(&text).expect("merge");
    assert_eq!(report.imported, 1);
    // One dated after its delete is taken.
    let mut library = UserLibrary::default();
    let after = file(&[action(GONE_A, "Dated", NEWER, "ls", "Info")]);
    assert_eq!(
        library
            .sync_merge_with(&after, &deleted)
            .expect("merge")
            .imported,
        1
    );
}
