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

use std::pin::pin;
use std::task::{Context, Poll, Waker};

use sha2::{Digest as _, Sha256};

use super::*;

/// Runs an already-ready future to its end.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
    }
}

/// A valid ed25519-looking key line, its blob made of `seed`.
fn key_line(seed: u8, comment: &str) -> String {
    let mut blob = vec![0, 0, 0, 11];
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&[0, 0, 0, 32]);
    blob.extend(std::iter::repeat_n(seed, 32));
    let line = format!("ssh-ed25519 {}", BASE64.encode(&blob));
    if comment.is_empty() {
        line
    } else {
        format!("{line} {comment}")
    }
}

fn blob_of(line: &str) -> String {
    line.split(' ').nth(1).expect("blob").to_owned()
}

// ----- Public key lines and options ----------------------------------------------------

#[test]
fn a_key_line_is_normalised() {
    let line = key_line(1, "alice@laptop");
    let spaced = format!("  {}   ", line.replacen(' ', "   ", 1));
    assert_eq!(
        validate_public_key_line(&spaced).as_deref(),
        Some(line.as_str())
    );
    let bare = key_line(1, "");
    assert_eq!(
        validate_public_key_line(&bare).as_deref(),
        Some(bare.as_str())
    );
}

#[test]
fn a_comment_with_spaces_is_kept_whole() {
    let line = key_line(1, "alice at the office");
    assert_eq!(
        validate_public_key_line(&line).as_deref(),
        Some(line.as_str())
    );
}

#[test]
fn a_bad_key_line_is_refused() {
    let good = key_line(1, "c");
    for bad in [
        String::new(),
        "   ".to_owned(),
        "ssh-ed25519".to_owned(),
        "ssh-unknown AAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        "ssh-ed25519 not-base64!".to_owned(),
        "ssh-ed25519 AAAA".to_owned(),
        format!("{good}\nssh-rsa AAAA"),
        format!("{good}\tx"),
    ] {
        assert_eq!(validate_public_key_line(&bad), None, "{bad:?}");
    }
}

#[test]
fn a_key_line_with_a_hidden_character_is_refused() {
    // A bidi override or a zero-width space would show something other than what is written.
    for hidden in ['\u{202E}', '\u{200B}', '\u{2066}', '\u{0}', '\u{1B}', '\r'] {
        let line = key_line(1, &format!("alice{hidden}bob"));
        assert_eq!(validate_public_key_line(&line), None, "{hidden:?}");
    }
}

#[test]
fn options_are_validated_as_the_csharp() {
    assert_eq!(validate_options("").as_deref(), Some(""));
    assert_eq!(validate_options("   ").as_deref(), Some(""));
    assert_eq!(
        validate_options(" no-pty,from=\"10.0.0.0/8\" ").as_deref(),
        Some("no-pty,from=\"10.0.0.0/8\"")
    );
    assert_eq!(
        validate_options("command=\"/usr/bin/rrsync /srv\",no-agent-forwarding").as_deref(),
        Some("command=\"/usr/bin/rrsync /srv\",no-agent-forwarding")
    );
    assert_eq!(
        validate_options("command=\"say \\\"hi\\\"\"").as_deref(),
        Some("command=\"say \\\"hi\\\"\"")
    );
}

#[test]
fn bad_options_are_refused() {
    for bad in [
        "no-pty from=x",
        "command=\"unterminated",
        "command=\"a\\",
        "no-pty,\u{0}",
        "no-pty,\nx",
        "from=\"a\"\u{1B}",
        "no-pty\u{202E}",
        "no-pty,\u{200B}x",
    ] {
        assert_eq!(validate_options(bad), None, "{bad:?}");
    }
    assert_eq!(validate_options(&"a".repeat(MAX_OPTIONS_LENGTH + 1)), None);
    assert!(validate_options(&"a".repeat(MAX_OPTIONS_LENGTH)).is_some());
}

// ----- Parsing a file ------------------------------------------------------------------

#[test]
fn lines_are_parsed_with_options_comments_and_fingerprints() {
    let plain = key_line(1, "alice@laptop");
    let restricted = format!(
        "from=\"10.0.0.0/8\",command=\"/usr/bin/rrsync /srv\" {}",
        key_line(2, "backup job")
    );
    let content =
        format!("# a comment\n\n{plain}\r\nnot a key line\n  {restricted}  \nssh-rsa AAAA\n");
    let entries = parse_lines(&content);
    assert_eq!(entries.len(), 2);

    assert_eq!(entries[0].line_number, 3);
    assert_eq!(entries[0].options, "");
    assert_eq!(entries[0].key_type, "ssh-ed25519");
    assert_eq!(entries[0].comment, "alice@laptop");
    assert_eq!(entries[0].raw_line, plain);

    assert_eq!(entries[1].line_number, 5);
    assert_eq!(
        entries[1].options,
        "from=\"10.0.0.0/8\",command=\"/usr/bin/rrsync /srv\""
    );
    assert_eq!(entries[1].comment, "backup job");
    assert_eq!(entries[1].raw_line, restricted);

    let blob = BASE64.decode(blob_of(&plain).as_bytes()).expect("blob");
    let expected = format!(
        "SHA256:{}",
        BASE64.encode(&Sha256::digest(&blob)).trim_end_matches('=')
    );
    assert_eq!(entries[0].fingerprint, expected);
}

#[test]
fn a_hostile_comment_is_kept_as_text_and_never_taken_for_structure() {
    let comment = "evil\u{202E}gnp.exe \u{1B}[2J HEIMDALL_AK_FILE_00 9";
    let entries = parse_lines(&format!("{}\n", key_line(3, comment)));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].comment, comment);
}

// ----- Which files sshd reads ----------------------------------------------------------

fn resolver_answer(setting: &str, ports: &[&str]) -> String {
    let mut text = String::from("HEIMDALL_AK_CTX\t/home/alice\talice\t1000\t22\n");
    for port in ports {
        text.push_str(&format!("port {port}\n"));
    }
    text.push_str(&format!("authorizedkeysfile {setting}\n"));
    text
}

#[test]
fn the_effective_setting_gives_the_files() {
    let files = parse_resolver_output(&resolver_answer(
        ".ssh/authorized_keys .ssh/authorized_keys2",
        &["22"],
    ));
    assert_eq!(files.source, FilesSource::Effective);
    assert_eq!(
        files.relative_paths,
        [".ssh/authorized_keys", ".ssh/authorized_keys2"]
    );

    let files = parse_resolver_output(&resolver_answer("keys/%u %h/.ssh/extra", &["22"]));
    assert_eq!(files.source, FilesSource::Effective);
    assert_eq!(files.relative_paths, ["keys/alice", ".ssh/extra"]);
    // The remote user name never shows.
    assert_eq!(files.display_paths, ["keys/%u", ".ssh/extra"]);
}

#[test]
fn a_setting_outside_the_home_or_none_is_said() {
    let files = parse_resolver_output(&resolver_answer("/etc/ssh/keys/%u", &["22"]));
    assert_eq!(files.source, FilesSource::EffectiveUnsupported);
    assert_eq!(
        files.relative_paths,
        FileSet::default_files().relative_paths
    );

    let files = parse_resolver_output(&resolver_answer("none", &["22"]));
    assert_eq!(files.source, FilesSource::Disabled);
    assert!(files.relative_paths.is_empty());
    assert_eq!(files.primary(), None);
}

#[test]
fn any_doubt_falls_back_to_the_defaults() {
    let default = FileSet::default_files();
    for answer in [
        String::new(),
        "   \n".to_owned(),
        // The port of the session is not one of the sshd instance's.
        resolver_answer(".ssh/authorized_keys", &["2222"]),
        resolver_answer(".ssh/authorized_keys", &[]),
        // An unknown escape, a quote, too many patterns, a path that climbs.
        resolver_answer("%x/keys", &["22"]),
        resolver_answer("'a b'", &["22"]),
        resolver_answer("a b c d e", &["22"]),
        resolver_answer("../outside", &["22"]),
        resolver_answer("a;rm", &["22"]),
        // No context line.
        "port 22\nauthorizedkeysfile .ssh/authorized_keys\n".to_owned(),
    ] {
        assert_eq!(parse_resolver_output(&answer), default, "{answer:?}");
    }
}

#[test]
fn safe_relative_paths() {
    for good in [".ssh/authorized_keys", "keys/alice", "a.b/c_d/e@f+g-h"] {
        assert!(is_safe_relative_path(good), "{good}");
    }
    for bad in [
        "", "/abs", "a//b", "a/./b", "a/../b", "..", "a b", "a;b", "a$b", "a\nb", "a'b", "a/",
    ] {
        assert!(!is_safe_relative_path(bad), "{bad:?}");
    }
}

// ----- The listing ---------------------------------------------------------------------

fn listing_files() -> FileSet {
    FileSet {
        relative_paths: vec![
            ".ssh/authorized_keys".to_owned(),
            ".ssh/authorized_keys2".to_owned(),
        ],
        display_paths: vec![
            ".ssh/authorized_keys".to_owned(),
            ".ssh/authorized_keys2".to_owned(),
        ],
        source: FilesSource::Effective,
    }
}

fn output(status: u32, stdout: &str) -> RemoteOutput {
    RemoteOutput {
        status: Some(status),
        stdout: stdout.to_owned(),
        stderr: String::new(),
    }
}

const NONCE: &str = "00112233445566778899AABBCCDDEEFF";

#[test]
fn a_listing_is_attributed_to_the_file_of_its_section() {
    let a = key_line(1, "a");
    let b = key_line(2, "b");
    let text = format!("HEIMDALL_AK_FILE_{NONCE} 0\n{a}\n\nHEIMDALL_AK_FILE_{NONCE} 1\n{b}\n\n");
    let list = parse_list_response(&output(0, &text), &listing_files(), NONCE).expect("list");
    assert_eq!(list.entries.len(), 2);
    assert_eq!(list.entries[0].source_file, ".ssh/authorized_keys");
    assert_eq!(list.entries[1].source_file, ".ssh/authorized_keys2");
    assert_eq!(list.inspected_files.len(), 2);
    assert!(list.not_inspected.is_empty());
}

#[test]
fn lines_that_are_no_readable_key_are_counted() {
    let a = key_line(1, "a");
    let text = format!(
        "HEIMDALL_AK_FILE_{NONCE} 0\n{a}\n# c\n\nssh-unknown AAAA x\n\nHEIMDALL_AK_FILE_{NONCE} 1\nnot a key\n"
    );
    let (list, unread) =
        parse_list_counting(&output(0, &text), &listing_files(), NONCE).expect("list");
    assert_eq!((list.entries.len(), unread), (1, 2));
}

#[test]
fn a_line_in_a_file_cannot_forge_a_section_marker() {
    // The comment holds the marker without the nonce: it is only text.
    let a = key_line(1, "HEIMDALL_AK_FILE_00 1");
    let forged = format!("HEIMDALL_AK_FILE_{} 1", "F".repeat(32));
    let text =
        format!("HEIMDALL_AK_FILE_{NONCE} 0\n{a}\n{forged}\n\nHEIMDALL_AK_FILE_{NONCE} 1\n\n");
    let list = parse_list_response(&output(0, &text), &listing_files(), NONCE).expect("list");
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].source_file, ".ssh/authorized_keys");
}

#[test]
fn a_marker_out_of_order_is_a_malformed_listing() {
    let text = format!(
        "HEIMDALL_AK_FILE_{NONCE} 0\n\nHEIMDALL_AK_FILE_{NONCE} 1\n\nHEIMDALL_AK_FILE_{NONCE} 1\n"
    );
    assert_eq!(
        parse_list_response(&output(0, &text), &listing_files(), NONCE),
        Err(KeysError::MalformedListing)
    );
    let text = format!("HEIMDALL_AK_FILE_{NONCE} 7\n");
    assert_eq!(
        parse_list_response(&output(0, &text), &listing_files(), NONCE),
        Err(KeysError::MalformedListing)
    );
}

#[test]
fn a_later_symlink_or_unreadable_file_is_reported_not_read() {
    let a = key_line(1, "a");
    let text = format!("HEIMDALL_AK_FILE_{NONCE} 0\n{a}\n\nHEIMDALL_AK_FILE_{NONCE} 1 SYMLINK\n");
    let list = parse_list_response(&output(0, &text), &listing_files(), NONCE).expect("list");
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.not_inspected, [".ssh/authorized_keys2"]);
    assert_eq!(list.inspected_files, [".ssh/authorized_keys"]);

    let text = format!(
        "HEIMDALL_AK_FILE_{NONCE} 0\n{a}\nHEIMDALL_AK_FILE_{NONCE} 0 TRUNCATED\n\nHEIMDALL_AK_FILE_{NONCE} 1\n\n"
    );
    let list = parse_list_response(&output(0, &text), &listing_files(), NONCE).expect("list");
    assert_eq!(list.not_inspected, [".ssh/authorized_keys"]);
}

#[test]
fn a_first_file_symlink_ends_the_listing() {
    let text = format!("HEIMDALL_AK_SYMLINK_{NONCE}\n");
    assert_eq!(
        parse_list_response(&output(1, &text), &listing_files(), NONCE),
        Err(KeysError::SymlinkRefused)
    );
    // The bare marker, as a key comment could carry it, is not enough.
    assert_eq!(
        parse_list_response(&output(1, "HEIMDALL_AK_SYMLINK\n"), &listing_files(), NONCE),
        Err(KeysError::RemoteCommandFailed {
            exit_status: Some(1)
        })
    );
    assert_eq!(
        parse_list_response(&output(2, ""), &listing_files(), NONCE),
        Err(KeysError::RemoteCommandFailed {
            exit_status: Some(2)
        })
    );
}

// ----- Planning an add, the last-key rule ------------------------------------------------

fn entry(seed: u8, options: &str, file: &str) -> AuthorizedKeyEntry {
    let line = key_line(seed, "c");
    let text = if options.is_empty() {
        line
    } else {
        format!("{options} {line}")
    };
    let mut parsed = parse_lines(&text).remove(0);
    parsed.source_file = file.to_owned();
    parsed.source_file_display = file.to_owned();
    parsed
}

#[test]
fn an_add_is_classified_against_every_line() {
    let key = key_line(1, "new");
    let entries = [entry(1, "", DEFAULT_PRIMARY_PATH)];
    assert_eq!(classify_add(&[], &key, ""), AddClassification::Absent);
    assert_eq!(
        classify_add(&entries, &key_line(2, ""), ""),
        AddClassification::Absent
    );
    assert_eq!(
        classify_add(&entries, &key, ""),
        AddClassification::AlreadyPresent
    );
    // A restricted request on an unrestricted line is a different thing; an unrestricted request
    // never offers to loosen a restricted one.
    assert_eq!(
        classify_add(&entries, &key, "no-pty"),
        AddClassification::PresentWithOtherOptions
    );
    let restricted = [entry(1, "no-pty", DEFAULT_PRIMARY_PATH)];
    assert_eq!(
        classify_add(&restricted, &key, ""),
        AddClassification::AlreadyPresent
    );
    assert_eq!(
        classify_add(&restricted, &key, "no-pty"),
        AddClassification::AlreadyPresent
    );
    assert_eq!(
        classify_add(&restricted, &key, "no-x11-forwarding"),
        AddClassification::PresentWithOtherOptions
    );
    // Every carrier must have the options.
    let mixed = [
        entry(1, "no-pty", DEFAULT_PRIMARY_PATH),
        entry(1, "", DEFAULT_SECONDARY_PATH),
    ];
    assert_eq!(
        classify_add(&mixed, &key, "no-pty"),
        AddClassification::PresentWithOtherOptions
    );
}

#[test]
fn the_last_key_rule_follows_the_files_the_server_reads() {
    let primary = DEFAULT_PRIMARY_PATH;
    let secondary = DEFAULT_SECONDARY_PATH;
    let entries = [entry(1, "", primary), entry(2, "", secondary)];
    // Effective: every file counts.
    assert!(!is_last_key(&entries, &entries[0], FilesSource::Effective));
    assert!(!is_last_key(&entries, &entries[1], FilesSource::Effective));
    // Default: the primary file counts for the secondary one, never the reverse.
    assert!(!is_last_key(&entries, &entries[1], FilesSource::Default));
    assert!(is_last_key(&entries, &entries[0], FilesSource::Default));
    assert!(is_last_key(
        &entries[..1],
        &entries[0],
        FilesSource::Effective
    ));
    assert_eq!(keys_in_scope(&entries, secondary, FilesSource::Default), 2);
    assert_eq!(
        keys_in_scope(&entries, primary, FilesSource::EffectiveUnsupported),
        1
    );
}

// ----- The removal script's inputs -----------------------------------------------------

#[test]
fn a_removal_target_must_be_a_single_usable_line() {
    let ok =
        |line: &str| removal_script("ssh-ed25519", "AAAA", Some(line), DEFAULT_PRIMARY_PATH, "");
    assert!(ok(&key_line(1, "c")).is_ok());
    assert_eq!(ok("   "), Err(KeysError::InvalidTarget));
    assert_eq!(ok(""), Err(KeysError::InvalidTarget));
    assert_eq!(ok("a\nb"), Err(KeysError::InvalidTarget));
    assert_eq!(ok("a\rb"), Err(KeysError::InvalidTargetControlCharacter));
    assert_eq!(ok("a\0b"), Err(KeysError::InvalidTargetControlCharacter));
    assert_eq!(
        removal_script("ssh-ed25519", "AAAA", Some("x"), "../etc/passwd", ""),
        Err(KeysError::InvalidTarget)
    );
    assert_eq!(
        removal_script("ssh-unknown", "AAAA", None, DEFAULT_PRIMARY_PATH, ""),
        Err(KeysError::InvalidPublicKey)
    );
    assert_eq!(
        removal_script("ssh-ed25519", "not base64!", None, DEFAULT_PRIMARY_PATH, ""),
        Err(KeysError::InvalidPublicKey)
    );
}

#[test]
fn nothing_typed_reaches_a_script_unencoded() {
    let hostile = key_line(1, "x'; touch /tmp/pwned; echo '\"$(id)`id`");
    let script = add_script(
        &hostile,
        "command=\"x'; rm -rf ~\"",
        &FileSet::default_files(),
    )
    .expect("script");
    assert!(!script.contains("touch /tmp/pwned"));
    assert!(!script.contains("rm -rf"));
    let removal = removal_script(
        "ssh-ed25519",
        "AAAA",
        Some(&hostile),
        DEFAULT_PRIMARY_PATH,
        "",
    )
    .expect("script");
    assert!(!removal.contains("touch /tmp/pwned"));
}

#[test]
fn the_response_markers_map_to_fixed_errors() {
    assert_eq!(
        parse_remove_response(&output(1, "HEIMDALL_AK_LAST_KEY\n")),
        Err(KeysError::LastKeyProtected)
    );
    assert_eq!(
        parse_remove_response(&output(1, "HEIMDALL_AK_NO_AWK\n")),
        Err(KeysError::NoAwk)
    );
    assert_eq!(
        parse_remove_response(&output(1, "HEIMDALL_AK_NOT_FOUND\n")),
        Err(KeysError::KeyNotFound)
    );
    assert_eq!(
        parse_remove_response(&output(1, "HEIMDALL_AK_SYMLINK\n")),
        Err(KeysError::SymlinkRefused)
    );
    assert_eq!(
        parse_remove_response(&output(0, "")),
        Err(KeysError::NoRemoteResult)
    );
    assert_eq!(
        parse_remove_response(&output(5, "")),
        Err(KeysError::RemoteCommandFailed {
            exit_status: Some(5)
        })
    );
    assert_eq!(
        parse_remove_response(&output(0, "HEIMDALL_AK_REMOVED\n")),
        Ok(MutationKind::Removed)
    );
    assert_eq!(
        parse_add_response(&output(0, "HEIMDALL_AK_ADDED\n")),
        Ok(MutationKind::Added)
    );
    assert_eq!(
        parse_add_response(&output(0, "HEIMDALL_AK_EXISTS\n")),
        Ok(MutationKind::AlreadyPresent)
    );
    assert_eq!(
        parse_add_response(&output(1, "HEIMDALL_AK_SYMLINK\n")),
        Err(KeysError::SymlinkRefused)
    );
    assert_eq!(
        parse_add_response(&output(1, "HEIMDALL_AK_UNSAFE_FILE\n")),
        Err(KeysError::UnsafeFile)
    );
    assert_eq!(
        parse_remove_response(&output(1, "HEIMDALL_AK_UNSAFE_FILE\n")),
        Err(KeysError::UnsafeFile)
    );
    assert_eq!(
        parse_add_response(&output(1, "HEIMDALL_AK_NO_AWK\n")),
        Err(KeysError::NoAwk)
    );
}

#[test]
fn text_before_the_first_section_marker_belongs_to_no_file() {
    // A banner or a forged line ahead of the first marker is dropped, never attributed.
    let forged = key_line(7, "forged");
    let a = key_line(1, "a");
    let text =
        format!("{forged}\nHEIMDALL_AK_FILE_{NONCE} 0\n{a}\n\nHEIMDALL_AK_FILE_{NONCE} 1\n\n");
    let list = parse_list_response(&output(0, &text), &listing_files(), NONCE).expect("list");
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].comment, "a");
}

#[test]
fn the_resolver_names_the_local_address_and_port_of_the_session() {
    assert!(RESOLVE_SCRIPT.contains("laddr=$3,lport=$4"));
    // Both are checked before they reach a command line.
    assert!(RESOLVE_SCRIPT.contains("*[!0-9]*) exit 0"));
    assert!(RESOLVE_SCRIPT.contains("$u$1$3"));
}

#[test]
fn every_mutating_script_guards_the_folders_and_the_file_before_it_writes() {
    let key = key_line(1, "k");
    let files = FileSet::default_files();
    let add = add_script(&key, "", &files).expect("add");
    let guard = add.find("HEIMDALL_AK_UNSAFE_FILE").expect("safety guard");
    assert!(guard < add.find("mkdir").expect("mkdir"));
    assert!(guard < add.find("touch").expect("touch"));
    assert!(
        add.find("[ -L \"$HOME/\"'.ssh' ]").expect("folder guard")
            < add.find("mkdir").expect("mkdir")
    );
    let removal = removal_script(
        "ssh-ed25519",
        &blob_of(&key),
        Some(&key),
        ".ssh/authorized_keys",
        "",
    )
    .expect("removal");
    let guard = removal
        .find("HEIMDALL_AK_UNSAFE_FILE")
        .expect("safety guard");
    assert!(guard < removal.find("mktemp").expect("mktemp"));
    assert!(
        removal
            .find("[ -L \"$HOME/\"'.ssh' ]")
            .expect("folder guard")
            < removal.find("mktemp").expect("mktemp")
    );
    assert!(removal.contains("-links 1") && removal.contains("-user"));
}

// ----- A shell that fails ------------------------------------------------------------

struct Failing;

impl RemoteShell for Failing {
    fn run<'a>(&'a self, _script: &'a str) -> RunFuture<'a> {
        Box::pin(async { Err(RunFailure) })
    }
}

#[test]
fn a_shell_that_cannot_run_is_a_connection_failure() {
    assert_eq!(
        block_on(list_keys(&Failing)),
        Err(KeysError::ConnectionFailed)
    );
    let added = block_on(add_key(&Failing, &key_line(1, ""), ""));
    assert_eq!(added.result, Err(KeysError::ConnectionFailed));
    let removed = block_on(remove_key(
        &Failing,
        &entry(1, "", DEFAULT_PRIMARY_PATH),
        false,
    ));
    assert_eq!(removed.result, Err(KeysError::ConnectionFailed));
}

#[test]
fn an_invalid_add_never_reaches_the_server() {
    // Failing would answer ConnectionFailed: the refusal comes first.
    assert_eq!(
        block_on(add_key(&Failing, "garbage", "")).result,
        Err(KeysError::InvalidPublicKey)
    );
    assert_eq!(
        block_on(add_key(&Failing, &key_line(1, ""), "a b")).result,
        Err(KeysError::InvalidOptions)
    );
}

// ----- The scripts, run for real on this computer, in a scratch home -----------------------

#[cfg(unix)]
mod on_this_computer {
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use super::*;

    struct LocalShell {
        home: PathBuf,
        /// A folder put first on `PATH` (a fake `sshd` or `find`).
        bin: Option<PathBuf>,
        /// The session's `SSH_CONNECTION`, as sshd sets it.
        connection: Option<String>,
    }

    impl RemoteShell for LocalShell {
        fn run<'a>(&'a self, script: &'a str) -> RunFuture<'a> {
            let mut command = Command::new("sh");
            command.arg("-s").env("HOME", &self.home);
            match &self.connection {
                Some(connection) => command.env("SSH_CONNECTION", connection),
                None => command.env_remove("SSH_CONNECTION"),
            };
            if let Some(bin) = &self.bin {
                let path = std::env::var_os("PATH").unwrap_or_default();
                let joined = std::env::join_paths(
                    std::iter::once(bin.clone()).chain(std::env::split_paths(&path)),
                )
                .expect("path");
                command.env("PATH", joined);
            }
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("sh");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(script.as_bytes())
                .expect("script");
            let ended = child.wait_with_output().expect("run");
            Box::pin(async move {
                Ok(RemoteOutput {
                    status: ended
                        .status
                        .code()
                        .and_then(|code| u32::try_from(code).ok()),
                    stdout: String::from_utf8_lossy(&ended.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&ended.stderr).into_owned(),
                })
            })
        }
    }

    struct Home {
        dir: tempfile::TempDir,
    }

    impl Home {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().expect("home"),
            }
        }

        fn shell(&self) -> LocalShell {
            LocalShell {
                home: self.dir.path().to_path_buf(),
                bin: None,
                connection: None,
            }
        }

        /// A shell with a folder of fake commands first on `PATH` and an sshd session.
        fn shell_with(&self, bin: &Path, connection: &str) -> LocalShell {
            LocalShell {
                bin: Some(bin.to_path_buf()),
                connection: Some(connection.to_owned()),
                ..self.shell()
            }
        }

        /// A folder holding one executable fake command.
        fn fake(&self, name: &str, body: &str) -> PathBuf {
            let bin = self.dir.path().join("bin");
            fs::create_dir_all(&bin).expect("bin");
            let file = bin.join(name);
            fs::write(&file, format!("#!/bin/sh\n{body}\n")).expect("fake");
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).expect("exec");
            bin
        }

        fn ssh(&self) -> PathBuf {
            self.dir.path().join(".ssh")
        }

        fn keys(&self) -> PathBuf {
            self.ssh().join("authorized_keys")
        }

        fn write(&self, name: &str, content: &str) {
            fs::create_dir_all(self.ssh()).expect("dir");
            fs::write(self.ssh().join(name), content).expect("file");
        }

        fn read(&self, name: &str) -> String {
            fs::read_to_string(self.ssh().join(name)).expect("read")
        }

        fn mode(path: &Path) -> u32 {
            fs::metadata(path).expect("meta").permissions().mode() & 0o777
        }

        fn leftovers(&self) -> Vec<String> {
            fs::read_dir(self.ssh())
                .expect("dir")
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.contains("heimdall"))
                .collect()
        }
    }

    fn list(home: &Home) -> KeyList {
        block_on(list_keys(&home.shell())).expect("list")
    }

    #[test]
    fn the_keys_of_the_default_files_are_listed() {
        let home = Home::new();
        home.write(
            "authorized_keys",
            &format!("{}\n# c\n{}\n", key_line(1, "a"), key_line(2, "b")),
        );
        home.write("authorized_keys2", &format!("{}\n", key_line(3, "c")));
        let list = list(&home);
        assert_eq!(list.files_source, FilesSource::Default);
        assert_eq!(list.entries.len(), 3);
        assert_eq!(list.entries[2].source_file, ".ssh/authorized_keys2");
        assert_eq!(list.inspected_files.len(), 2);
    }

    #[test]
    fn no_file_is_an_empty_list() {
        let home = Home::new();
        assert!(list(&home).entries.is_empty());
    }

    #[test]
    fn a_key_is_added_with_the_right_permissions_and_options() {
        let home = Home::new();
        let key = key_line(1, "alice@laptop");
        let added = block_on(add_key(&home.shell(), &key, "no-pty,from=\"10.0.0.0/8\""));
        assert_eq!(added.result, Ok(MutationKind::Added));
        assert_eq!(
            home.read("authorized_keys"),
            format!("no-pty,from=\"10.0.0.0/8\" {key}\n")
        );
        assert_eq!(Home::mode(&home.keys()), 0o600);
        assert_eq!(Home::mode(&home.ssh()), 0o700);
        let list = added.list.expect("fresh list");
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.entries[0].options, "no-pty,from=\"10.0.0.0/8\"");
    }

    #[test]
    fn an_add_after_a_file_without_a_final_newline_keeps_both_lines() {
        let home = Home::new();
        let first = key_line(1, "first");
        home.write("authorized_keys", &first);
        let added = block_on(add_key(&home.shell(), &key_line(2, "second"), ""));
        assert_eq!(added.result, Ok(MutationKind::Added));
        assert_eq!(
            home.read("authorized_keys"),
            format!("{first}\n{}\n", key_line(2, "second"))
        );
    }

    #[test]
    fn a_key_already_there_is_never_added_twice() {
        let home = Home::new();
        let key = key_line(1, "alice");
        home.write("authorized_keys", &format!("{key}\n"));
        let again = block_on(add_key(&home.shell(), &key_line(1, "other comment"), ""));
        assert_eq!(again.result, Ok(MutationKind::AlreadyPresent));
        assert_eq!(home.read("authorized_keys"), format!("{key}\n"));
        // Also when only the second default file holds it.
        let home = Home::new();
        home.write("authorized_keys2", &format!("{key}\n"));
        let again = block_on(add_key(&home.shell(), &key, ""));
        assert_eq!(again.result, Ok(MutationKind::AlreadyPresent));
        assert!(!home.keys().exists());
    }

    #[test]
    fn a_key_there_with_other_options_is_reported_and_nothing_is_written() {
        let home = Home::new();
        let key = key_line(1, "alice");
        home.write("authorized_keys", &format!("from=\"10.0.0.1\" {key}\n"));
        let before = home.read("authorized_keys");
        let added = block_on(add_key(&home.shell(), &key, "no-pty"));
        assert_eq!(added.result, Ok(MutationKind::PresentWithOtherOptions));
        assert_eq!(home.read("authorized_keys"), before);
    }

    #[test]
    fn a_symlinked_file_is_never_written_through() {
        let home = Home::new();
        fs::create_dir_all(home.ssh()).expect("dir");
        let target = home.dir.path().join("elsewhere");
        fs::write(&target, format!("{}\n", key_line(9, "other"))).expect("target");
        symlink(&target, home.keys()).expect("link");
        let before = fs::read_to_string(&target).expect("read");

        let added = block_on(add_key(&home.shell(), &key_line(1, "alice"), ""));
        assert_eq!(added.result, Err(KeysError::SymlinkRefused));
        assert_eq!(
            block_on(list_keys(&home.shell())),
            Err(KeysError::SymlinkRefused)
        );
        let victim = parse_lines(&before).remove(0);
        let removed = block_on(remove_key(
            &home.shell(),
            &AuthorizedKeyEntry {
                source_file: DEFAULT_PRIMARY_PATH.to_owned(),
                ..victim
            },
            true,
        ));
        assert_eq!(removed.result, Err(KeysError::SymlinkRefused));
        assert_eq!(fs::read_to_string(&target).expect("read"), before);
        assert!(home.leftovers().is_empty());
    }

    #[test]
    fn a_later_symlinked_file_is_reported_and_never_read() {
        let home = Home::new();
        home.write("authorized_keys", &format!("{}\n", key_line(1, "a")));
        let target = home.dir.path().join("elsewhere");
        fs::write(&target, format!("{}\n", key_line(9, "secret"))).expect("target");
        symlink(&target, home.ssh().join("authorized_keys2")).expect("link");
        let list = list(&home);
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.not_inspected, [".ssh/authorized_keys2"]);
    }

    #[test]
    fn one_key_is_removed_atomically_with_the_mode_kept() {
        let home = Home::new();
        let a = key_line(1, "a");
        let b = key_line(2, "b");
        home.write("authorized_keys", &format!("# keep me\n{a}\n{b}\n"));
        fs::set_permissions(home.keys(), fs::Permissions::from_mode(0o644)).expect("mode");
        let entries = list(&home).entries;
        let removed = block_on(remove_key(&home.shell(), &entries[0], false));
        assert_eq!(removed.result, Ok(MutationKind::Removed));
        assert_eq!(home.read("authorized_keys"), format!("# keep me\n{b}\n"));
        // The file is private whatever it was.
        assert_eq!(Home::mode(&home.keys()), 0o600);
        assert!(home.leftovers().is_empty());
        let fresh = removed.list.expect("fresh list");
        assert_eq!(fresh.entries.len(), 1);
    }

    #[test]
    fn only_the_exact_line_goes_when_a_key_is_there_twice() {
        let home = Home::new();
        let key = key_line(1, "alice");
        let restricted = format!("no-pty {key}");
        home.write(
            "authorized_keys",
            &format!("{key}\n{restricted}\n{}\n", key_line(2, "b")),
        );
        let entries = list(&home).entries;
        let removed = block_on(remove_key(&home.shell(), &entries[1], false));
        assert_eq!(removed.result, Ok(MutationKind::Removed));
        assert_eq!(
            home.read("authorized_keys"),
            format!("{key}\n{}\n", key_line(2, "b"))
        );
    }

    #[test]
    fn the_last_key_is_refused_unless_confirmed() {
        let home = Home::new();
        let key = key_line(1, "only");
        home.write("authorized_keys", &format!("{key}\n"));
        let entries = list(&home).entries;
        let refused = block_on(remove_key(&home.shell(), &entries[0], false));
        assert_eq!(refused.result, Err(KeysError::LastKeyProtected));
        assert_eq!(home.read("authorized_keys"), format!("{key}\n"));
        assert!(home.leftovers().is_empty());

        let confirmed = block_on(remove_key(&home.shell(), &entries[0], true));
        assert_eq!(confirmed.result, Ok(MutationKind::Removed));
        assert_eq!(home.read("authorized_keys"), "");
    }

    #[test]
    fn a_key_in_the_primary_file_keeps_the_secondary_files_last_key_removable() {
        let home = Home::new();
        home.write("authorized_keys", &format!("{}\n", key_line(1, "a")));
        home.write("authorized_keys2", &format!("{}\n", key_line(2, "b")));
        let entries = list(&home).entries;
        // Default configuration: sshd reads both, so the secondary's only key is not the last.
        let removed = block_on(remove_key(&home.shell(), &entries[1], false));
        assert_eq!(removed.result, Ok(MutationKind::Removed));
        assert_eq!(home.read("authorized_keys2"), "");
        // The reverse does not hold: the primary's only key is the last one in scope.
        home.write("authorized_keys2", &format!("{}\n", key_line(2, "b")));
        let entries = list(&home).entries;
        assert!(is_last_key(&entries, &entries[0], FilesSource::Default));
        let refused = block_on(remove_key(&home.shell(), &entries[0], false));
        // The guard on the server counts only the file itself for the primary: refused.
        assert_eq!(refused.result, Err(KeysError::LastKeyProtected));
    }

    #[test]
    fn a_key_that_is_not_there_is_reported_with_a_fresh_list() {
        let home = Home::new();
        let a = key_line(1, "a");
        home.write("authorized_keys", &format!("{a}\n{}\n", key_line(2, "b")));
        let entries = list(&home).entries;
        let gone = block_on(remove_key(&home.shell(), &entries[0], false));
        assert_eq!(gone.result, Ok(MutationKind::Removed));
        let again = block_on(remove_key(&home.shell(), &entries[0], false));
        assert_eq!(again.result, Err(KeysError::KeyNotFound));
        assert_eq!(again.list.expect("fresh list").entries.len(), 1);
    }

    #[test]
    fn a_missing_file_is_a_key_not_found() {
        let home = Home::new();
        let ghost = AuthorizedKeyEntry {
            source_file: DEFAULT_PRIMARY_PATH.to_owned(),
            ..entry(1, "", DEFAULT_PRIMARY_PATH)
        };
        let removed = block_on(remove_key(&home.shell(), &ghost, false));
        assert_eq!(removed.result, Err(KeysError::KeyNotFound));
    }

    #[test]
    fn a_hostile_comment_is_written_as_text_and_run_by_no_one() {
        let home = Home::new();
        let marker = home.dir.path().join("pwned");
        let comment = format!(
            "x'; touch {}; echo '\"$(touch {})`touch {}`\\",
            marker.display(),
            marker.display(),
            marker.display()
        );
        let key = key_line(1, &comment);
        let added = block_on(add_key(
            &home.shell(),
            &key,
            &format!("command=\"echo $(touch {})\"", marker.display()),
        ));
        assert_eq!(added.result, Ok(MutationKind::Added));
        assert!(!marker.exists());
        let entries = list(&home).entries;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].comment, comment);
        // And it comes out the same way.
        let removed = block_on(remove_key(&home.shell(), &entries[0], true));
        assert_eq!(removed.result, Ok(MutationKind::Removed));
        assert!(!marker.exists());
        assert_eq!(home.read("authorized_keys"), "");
    }

    #[test]
    fn a_comment_with_a_hidden_character_never_reaches_the_server() {
        let home = Home::new();
        let added = block_on(add_key(&home.shell(), &key_line(1, "alice\u{202E}gnp"), ""));
        assert_eq!(added.result, Err(KeysError::InvalidPublicKey));
        assert!(!home.keys().exists());
    }

    #[test]
    fn a_line_with_a_carriage_return_inside_cannot_be_removed_by_mistake() {
        let home = Home::new();
        let weird = format!("{} part\rtwo", key_line(1, "c"));
        home.write(
            "authorized_keys",
            &format!("{weird}\n{}\n", key_line(2, "b")),
        );
        let entries = list(&home).entries;
        let target = entries
            .iter()
            .find(|e| e.raw_line.contains('\r'))
            .expect("the odd line");
        let removed = block_on(remove_key(&home.shell(), target, true));
        assert_eq!(
            removed.result,
            Err(KeysError::InvalidTargetControlCharacter)
        );
        assert_eq!(
            home.read("authorized_keys"),
            format!("{weird}\n{}\n", key_line(2, "b"))
        );
    }

    /// Runs every script on this computer and keeps them, to say what was sent.
    struct Recording<'s> {
        inner: &'s LocalShell,
        scripts: std::sync::Mutex<Vec<String>>,
    }

    impl RemoteShell for Recording<'_> {
        fn run<'a>(&'a self, script: &'a str) -> RunFuture<'a> {
            self.scripts.lock().expect("lock").push(script.to_owned());
            self.inner.run(script)
        }
    }

    /// The real program `name`, found on the `PATH` of this process.
    fn real_tool(name: &str) -> PathBuf {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
            .unwrap_or_else(|| panic!("{name} is not on the PATH"))
    }

    fn is_root() -> bool {
        Command::new("id")
            .arg("-u")
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).trim() == "0")
            .unwrap_or(false)
    }

    const FAKE_SSHD: &str = "printf '%s\\n' \"$*\" > \"$HOME/sshd-args\"; \
        printf 'port 22\\nauthorizedkeysfile .ssh/authorized_keys %%h/.ssh/extra\\n'";
    const SESSION: &str = "192.0.2.1 50000 192.0.2.2 22";

    #[test]
    fn a_removal_is_sent_with_the_server_guard_unless_the_last_key_was_confirmed() {
        let home = Home::new();
        home.write(
            "authorized_keys",
            &format!("{}\n{}\n", key_line(1, "a"), key_line(2, "b")),
        );
        let local = home.shell();
        let entries = list(&home).entries;
        let recording = Recording {
            inner: &local,
            scripts: std::sync::Mutex::new(Vec::new()),
        };
        // A key that is not the last one: removed, and the script carried the guard.
        let removed = block_on(remove_key(&recording, &entries[0], false));
        assert_eq!(removed.result, Ok(MutationKind::Removed));
        assert_eq!(removed.file.as_deref(), Some(".ssh/authorized_keys"));
        let seen = recording.scripts.lock().expect("lock").clone();
        let removal = seen.iter().find(|s| s.contains("mktemp")).expect("removal");
        assert!(removal.contains("HEIMDALL_AK_LAST_KEY"));
        recording.scripts.lock().expect("lock").clear();

        // The last one: refused by the guard unless the caller says the user confirmed.
        let last = list(&home).entries.remove(0);
        let refused = block_on(remove_key(&recording, &last, false));
        assert_eq!(refused.result, Err(KeysError::LastKeyProtected));
        recording.scripts.lock().expect("lock").clear();
        let confirmed = block_on(remove_key(&recording, &last, true));
        assert_eq!(confirmed.result, Ok(MutationKind::Removed));
        let seen = recording.scripts.lock().expect("lock").clone();
        let removal = seen.iter().find(|s| s.contains("mktemp")).expect("removal");
        assert!(!removal.contains("HEIMDALL_AK_LAST_KEY"));
    }

    #[test]
    fn the_effective_files_come_from_a_fake_sshd_end_to_end() {
        let home = Home::new();
        let a = key_line(1, "a");
        let b = key_line(2, "b");
        home.write("authorized_keys", &format!("{a}\n"));
        home.write("extra", &format!("{b}\n"));
        let bin = home.fake("sshd", FAKE_SSHD);
        let shell = home.shell_with(&bin, SESSION);

        let found = block_on(list_keys(&shell)).expect("list");
        assert_eq!(found.files_source, FilesSource::Effective);
        assert_eq!(
            found.inspected_files,
            [".ssh/authorized_keys", ".ssh/extra"]
        );
        assert_eq!(found.entries.len(), 2);
        let args = fs::read_to_string(home.dir.path().join("sshd-args")).expect("args");
        assert!(
            args.contains("addr=192.0.2.1,laddr=192.0.2.2,lport=22"),
            "{args}"
        );

        // Both files are read by the server: the primary's only key is not the last one.
        let removed = block_on(remove_key(&shell, &found.entries[0], false));
        assert_eq!(removed.result, Ok(MutationKind::Removed));
        assert_eq!(removed.files_source, Some(FilesSource::Effective));
        // Now the other file's key is the last of all: refused until confirmed.
        let rest = block_on(list_keys(&shell)).expect("list");
        let refused = block_on(remove_key(&shell, &rest.entries[0], false));
        assert_eq!(refused.result, Err(KeysError::LastKeyProtected));
        assert_eq!(refused.file.as_deref(), Some(".ssh/extra"));

        // An add goes to the first file of the setting.
        let added = block_on(add_key(&shell, &key_line(3, "c"), ""));
        assert_eq!(added.result, Ok(MutationKind::Added));
        assert_eq!(added.file.as_deref(), Some(".ssh/authorized_keys"));
        assert!(home.read("authorized_keys").contains(" c"));
    }

    #[test]
    fn a_fake_sshd_for_another_port_is_not_believed() {
        let home = Home::new();
        let bin = home.fake(
            "sshd",
            "printf 'port 2222\\nauthorizedkeysfile .ssh/other\\n'",
        );
        let shell = home.shell_with(&bin, SESSION);
        let found = block_on(list_keys(&shell)).expect("list");
        assert_eq!(found.files_source, FilesSource::Default);
        assert_eq!(found.inspected_files.len(), 2);
    }

    #[test]
    fn a_symlinked_ssh_folder_is_never_written_through() {
        let home = Home::new();
        let real = home.dir.path().join("real-ssh");
        fs::create_dir_all(&real).expect("dir");
        let key = key_line(1, "a");
        fs::write(real.join("authorized_keys"), format!("{key}\n")).expect("file");
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).expect("mode");
        symlink(&real, home.ssh()).expect("link");

        let added = block_on(add_key(&home.shell(), &key_line(2, "b"), ""));
        assert_eq!(added.result, Err(KeysError::SymlinkRefused));
        let entry = parse_lines(&format!("{key}\n")).remove(0);
        let removed = block_on(remove_key(
            &home.shell(),
            &AuthorizedKeyEntry {
                source_file: DEFAULT_PRIMARY_PATH.to_owned(),
                ..entry
            },
            true,
        ));
        assert_eq!(removed.result, Err(KeysError::SymlinkRefused));
        // Neither the folder's mode nor the file changed, and nothing was left behind.
        assert_eq!(Home::mode(&real), 0o755);
        assert_eq!(
            fs::read_to_string(real.join("authorized_keys")).expect("read"),
            format!("{key}\n")
        );
        assert_eq!(fs::read_dir(&real).expect("dir").count(), 1);
    }

    #[test]
    fn a_read_only_file_is_refused() {
        if is_root() {
            // A superuser can write anything: the writable test cannot fail there.
            return;
        }
        let home = Home::new();
        let key = key_line(1, "a");
        home.write("authorized_keys", &format!("{key}\n{}\n", key_line(2, "b")));
        fs::set_permissions(home.keys(), fs::Permissions::from_mode(0o400)).expect("mode");
        let entries = list(&home).entries;
        let removed = block_on(remove_key(&home.shell(), &entries[0], false));
        assert_eq!(removed.result, Err(KeysError::UnsafeFile));
        let added = block_on(add_key(&home.shell(), &key_line(3, "c"), ""));
        assert_eq!(added.result, Err(KeysError::UnsafeFile));
        assert_eq!(Home::mode(&home.keys()), 0o400);
        assert!(home.leftovers().is_empty());
    }

    #[test]
    fn a_hard_linked_file_is_refused() {
        let home = Home::new();
        home.write("authorized_keys", &format!("{}\n", key_line(1, "a")));
        let twin = home.dir.path().join("twin");
        fs::hard_link(home.keys(), &twin).expect("link");
        let before = home.read("authorized_keys");
        let entries = list(&home).entries;
        let removed = block_on(remove_key(&home.shell(), &entries[0], true));
        assert_eq!(removed.result, Err(KeysError::UnsafeFile));
        let added = block_on(add_key(&home.shell(), &key_line(2, "b"), ""));
        assert_eq!(added.result, Err(KeysError::UnsafeFile));
        assert_eq!(home.read("authorized_keys"), before);
        assert_eq!(fs::read_to_string(&twin).expect("twin"), before);
        assert!(home.leftovers().is_empty());
    }

    #[test]
    fn a_file_owned_by_someone_else_is_refused() {
        let home = Home::new();
        home.write("authorized_keys", &format!("{}\n", key_line(1, "a")));
        let before = home.read("authorized_keys");
        // A `find` that finds no file of this user stands for a file of another owner, which a
        // test run without privileges cannot create.
        let bin = home.fake(
            "find",
            &format!(
                "case \"$*\" in *-user*) exit 0;; esac; exec '{}' \"$@\"",
                real_tool("find").display()
            ),
        );
        let shell = home.shell_with(&bin, SESSION);
        let entries = block_on(list_keys(&shell)).expect("list").entries;
        let removed = block_on(remove_key(&shell, &entries[0], true));
        assert_eq!(removed.result, Err(KeysError::UnsafeFile));
        let added = block_on(add_key(&shell, &key_line(2, "b"), ""));
        assert_eq!(added.result, Err(KeysError::UnsafeFile));
        assert_eq!(home.read("authorized_keys"), before);
    }

    #[test]
    fn a_find_that_fails_is_a_refusal_never_a_pass() {
        let home = Home::new();
        home.write("authorized_keys", &format!("{}\n", key_line(1, "a")));
        let before = home.read("authorized_keys");
        // A `find` without the `-links` test (or failing for any reason) prints nothing: the
        // positive check must read that as unsafe.
        let bin = home.fake(
            "find",
            &format!(
                "case \"$*\" in *-links*) exit 1;; esac; exec '{}' \"$@\"",
                real_tool("find").display()
            ),
        );
        let shell = home.shell_with(&bin, SESSION);
        let entries = block_on(list_keys(&shell)).expect("list").entries;
        let removed = block_on(remove_key(&shell, &entries[0], true));
        assert_eq!(removed.result, Err(KeysError::UnsafeFile));
        let added = block_on(add_key(&shell, &key_line(2, "b"), ""));
        assert_eq!(added.result, Err(KeysError::UnsafeFile));
        assert_eq!(home.read("authorized_keys"), before);
        assert!(home.leftovers().is_empty());
    }

    #[test]
    fn an_awk_that_fails_never_leads_to_an_append() {
        let home = Home::new();
        home.write("authorized_keys", &format!("{}\n", key_line(1, "a")));
        let before = home.read("authorized_keys");
        let bin = home.fake("awk", "cat > /dev/null; exit 2");
        let shell = home.shell_with(&bin, SESSION);
        let added = block_on(add_key(&shell, &key_line(2, "b"), ""));
        assert_eq!(
            added.result,
            Err(KeysError::RemoteCommandFailed {
                exit_status: Some(1)
            })
        );
        assert_eq!(home.read("authorized_keys"), before);
    }

    #[test]
    fn the_shell_check_reads_an_options_line_with_a_quoted_space() {
        let home = Home::new();
        let wanted = key_line(1, "");
        home.write("authorized_keys", &format!("command=\"a b\" {wanted}\n"));
        let script = add_script(&wanted, "", &FileSet::default_files()).expect("script");
        let ran = block_on(home.shell().run(&script)).expect("ran");
        assert!(ran.stdout.contains("HEIMDALL_AK_EXISTS"), "{}", ran.stdout);
        assert!(!ran.stdout.contains("HEIMDALL_AK_ADDED"));
        assert_eq!(home.read("authorized_keys").lines().count(), 1);
    }

    #[test]
    fn a_named_pipe_is_refused_and_never_blocks() {
        let home = Home::new();
        fs::create_dir_all(home.ssh()).expect("dir");
        let made = Command::new("mkfifo")
            .arg(home.keys())
            .status()
            .expect("mkfifo");
        assert!(made.success());
        let added = block_on(add_key(&home.shell(), &key_line(1, "a"), ""));
        assert_eq!(added.result, Err(KeysError::UnsafeFile));
        let victim = parse_lines(&format!("{}\n", key_line(1, "a"))).remove(0);
        let removed = block_on(remove_key(
            &home.shell(),
            &AuthorizedKeyEntry {
                source_file: DEFAULT_PRIMARY_PATH.to_owned(),
                ..victim
            },
            true,
        ));
        assert_eq!(removed.result, Err(KeysError::KeyNotFound));
        assert!(list(&home).entries.is_empty());
    }

    #[test]
    fn a_key_inside_another_keys_comment_is_not_taken_for_a_duplicate() {
        let home = Home::new();
        let wanted = key_line(1, "");
        // Another key whose comment mentions the wanted key's type and blob.
        home.write(
            "authorized_keys",
            &format!("{} note {wanted}\n", key_line(2, "other")),
        );
        let added = block_on(add_key(&home.shell(), &wanted, ""));
        assert_eq!(added.result, Ok(MutationKind::Added));
        assert_eq!(home.read("authorized_keys").lines().count(), 2);
        // The same key again is now really there.
        let again = block_on(add_key(&home.shell(), &wanted, ""));
        assert_eq!(again.result, Ok(MutationKind::AlreadyPresent));
        assert_eq!(again.file.as_deref(), Some(".ssh/authorized_keys"));
        assert_eq!(home.read("authorized_keys").lines().count(), 2);
    }

    #[test]
    fn the_shell_guard_alone_never_takes_a_comment_for_a_key() {
        // The pre-listing sees the comment as a comment; the script's own check, which runs
        // again at write time, must agree.
        let home = Home::new();
        let wanted = key_line(1, "");
        home.write(
            "authorized_keys",
            &format!("{} {wanted}\n", key_line(2, "other")),
        );
        let script = add_script(&wanted, "", &FileSet::default_files()).expect("script");
        let ran = block_on(home.shell().run(&script)).expect("ran");
        assert!(ran.stdout.contains("HEIMDALL_AK_ADDED"), "{}", ran.stdout);
    }
}
