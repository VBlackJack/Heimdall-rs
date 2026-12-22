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

//! `Include` in an OpenSSH configuration, followed from a file on disk, as the C#
//! `OpenSshConfigParser.ParseFile` follows it, with what the Rust import adds.

use std::fs;
use std::path::{Path, PathBuf};

use heimdall_core::import::openssh::{
    Code, ExpandError, Item, Level, MAX_INCLUDE_DEPTH, MAX_INCLUDE_TOTAL_BYTES, MAX_INCLUDED_FILES,
    Parsed, expand_file, parse_file, parse_lines,
};

/// A home folder with its `.ssh`, where the configuration lives.
struct Home {
    _dir: tempfile::TempDir,
    folder: PathBuf,
    ssh: PathBuf,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("dir");
        let folder = dir.path().to_path_buf();
        let ssh = folder.join(".ssh");
        fs::create_dir_all(&ssh).expect("ssh");
        Self {
            _dir: dir,
            folder,
            ssh,
        }
    }

    /// A file under `.ssh`, with the permissions OpenSSH asks for.
    fn file(&self, name: &str, text: &str) -> PathBuf {
        write(&self.ssh.join(name), text)
    }

    fn parse(&self) -> Parsed {
        parse_file(&self.ssh.join("config"), Some(&self.folder)).expect("parsed")
    }
}

fn write(path: &Path, text: &str) -> PathBuf {
    fs::create_dir_all(path.parent().expect("parent")).expect("folder");
    fs::write(path, text).expect("file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("mode");
    }
    path.to_path_buf()
}

fn aliases(parsed: &Parsed) -> Vec<&str> {
    parsed
        .candidates
        .iter()
        .map(|candidate| candidate.alias.as_str())
        .collect()
}

fn host(alias: &str) -> String {
    format!("Host {alias}\n    HostName {alias}.example\n")
}

fn with_code(parsed: &Parsed, code: Code) -> Vec<&heimdall_core::import::openssh::Diagnostic> {
    parsed
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == code)
        .collect()
}

#[test]
fn a_glob_in_a_folder_brings_its_files_in_order_at_the_place_of_the_include() {
    let home = Home::new();
    home.file(
        "config",
        &format!("Include config.d/*.conf\n{}", host("after")),
    );
    // Written out of order: the glob sorts them.
    home.file("config.d/20-b.conf", &host("b"));
    home.file("config.d/10-a.conf", &host("a"));
    home.file("config.d/notes.txt", &host("ignored"));
    let parsed = home.parse();
    assert_eq!(aliases(&parsed), ["a", "b", "after"]);
    assert!(parsed.diagnostics.iter().all(|d| d.level == Level::Info));
}

#[test]
fn a_glob_reads_question_marks_classes_and_leaves_dot_files_alone() {
    let home = Home::new();
    home.file("config", "Include d/[ab]?.conf d/c[!x].conf\n");
    home.file("d/a1.conf", &host("a1"));
    home.file("d/b2.conf", &host("b2"));
    home.file("d/c9.conf", &host("c9"));
    home.file("d/cx.conf", &host("cx"));
    home.file("d/.a3.conf", &host("hidden"));
    assert_eq!(aliases(&home.parse()), ["a1", "b2", "c9"]);
}

#[test]
fn a_path_is_relative_to_the_folder_of_the_file_read_first_and_tilde_is_the_home() {
    let home = Home::new();
    home.file("config", "Include one.conf\nInclude ~/.ssh/two.conf\n");
    home.file(
        "one.conf",
        &format!("Include sub/three.conf\n{}", host("one")),
    );
    home.file("two.conf", &host("two"));
    // Relative to `.ssh`, not to the folder of the file that includes it.
    home.file("sub/three.conf", &host("three"));
    assert_eq!(aliases(&home.parse()), ["three", "one", "two"]);
}

#[test]
fn a_file_that_includes_itself_or_its_parent_is_read_once() {
    let home = Home::new();
    home.file("config", "Include a.conf\n");
    home.file("a.conf", &format!("Include b.conf\n{}", host("a")));
    home.file(
        "b.conf",
        &format!("Include a.conf\nInclude config\n{}", host("b")),
    );
    let parsed = home.parse();
    assert_eq!(aliases(&parsed), ["b", "a"]);
}

#[test]
fn the_depth_stops_at_the_limit_and_says_where() {
    let home = Home::new();
    home.file("config", "Include f1.conf\n");
    for level in 1..=MAX_INCLUDE_DEPTH + 2 {
        home.file(
            &format!("f{level}.conf"),
            &format!(
                "Include f{}.conf\n{}",
                level + 1,
                host(&format!("h{level}"))
            ),
        );
    }
    let parsed = home.parse();
    assert_eq!(aliases(&parsed), ["h4", "h3", "h2", "h1"]);
    let refused = with_code(&parsed, Code::IncludeRefused);
    assert_eq!(refused.len(), 1, "{:?}", parsed.diagnostics);
    assert_eq!(refused[0].level, Level::Warning);
    assert_eq!(refused[0].line, 1);
    assert!(refused[0].file.as_deref().unwrap().ends_with("f4.conf"));
}

#[test]
fn the_number_of_files_is_limited() {
    let home = Home::new();
    home.file("config", "Include many/*.conf\n");
    for index in 0..=MAX_INCLUDED_FILES {
        home.file(
            &format!("many/{index:03}.conf"),
            &host(&format!("h{index:03}")),
        );
    }
    let parsed = home.parse();
    assert_eq!(parsed.candidates.len(), MAX_INCLUDED_FILES);
    assert_eq!(parsed.candidates[0].alias, "h000");
    let refused = with_code(&parsed, Code::IncludeRefused);
    assert_eq!(refused.len(), 1, "{:?}", parsed.diagnostics);
    assert_eq!((refused[0].file.as_deref(), refused[0].line), (None, 1));
}

#[test]
fn the_bytes_of_all_the_files_together_are_limited() {
    let home = Home::new();
    home.file("config", "Include a.conf b.conf\n");
    let filler = "#".repeat(1023) + "\n";
    let big = filler.repeat(1200);
    home.file("a.conf", &format!("{big}{}", host("a")));
    home.file("b.conf", &format!("{big}{}", host("b")));
    let parsed = home.parse();
    assert_eq!(aliases(&parsed), ["a"]);
    let refused = with_code(&parsed, Code::IncludeRefused);
    assert_eq!(refused.len(), 1);
    assert!(refused[0].context.as_deref().unwrap().ends_with("b.conf"));
}

#[test]
fn the_file_read_first_is_limited_too() {
    let home = Home::new();
    let path = home.file(
        "config",
        &"#".repeat(usize::try_from(MAX_INCLUDE_TOTAL_BYTES).unwrap() + 1),
    );
    let error = parse_file(&path, Some(&home.folder)).expect_err("too large");
    assert!(matches!(error, ExpandError::TooLarge { .. }), "{error:?}");
    let missing = parse_file(&home.ssh.join("absent"), Some(&home.folder)).expect_err("missing");
    assert!(
        matches!(missing, ExpandError::Unreadable { .. }),
        "{missing:?}"
    );
}

#[test]
fn a_file_that_is_not_there_is_ignored_silently() {
    let home = Home::new();
    home.file("config", &format!("Include nothing.conf\n{}", host("x")));
    let parsed = home.parse();
    assert_eq!(aliases(&parsed), ["x"]);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
}

#[test]
fn a_glob_that_matches_nothing_is_said_as_information() {
    let home = Home::new();
    fs::create_dir_all(home.ssh.join("empty.d")).expect("folder");
    home.file(
        "config",
        "\nInclude empty.d/*.conf\nInclude absent.d/*.conf\n",
    );
    let parsed = home.parse();
    let none = with_code(&parsed, Code::IncludeNoMatch);
    assert_eq!(none.len(), 2, "{:?}", parsed.diagnostics);
    assert!(
        none.iter()
            .all(|d| d.level == Level::Info && d.file.is_none())
    );
    assert_eq!((none[0].line, none[1].line), (2, 3));
    assert_eq!(none[0].context.as_deref(), Some("empty.d/*.conf"));
}

#[test]
fn a_network_path_is_refused_before_any_file_system_call() {
    let home = Home::new();
    home.file(
        "config",
        "Include \\\\attacker\\share\\x.conf\nInclude //attacker/share/x.conf\nInclude \\/attacker/share/*.conf\n",
    );
    let parsed = home.parse();
    let refused = with_code(&parsed, Code::IncludeRefused);
    assert_eq!(refused.len(), 3, "{:?}", parsed.diagnostics);
    assert!(refused.iter().all(|d| d.level == Level::Warning));
    assert!(parsed.candidates.is_empty());
}

#[test]
fn an_absolute_path_is_followed_only_in_the_config_folder_or_the_home() {
    let home = Home::new();
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    let outside = write(&elsewhere.path().join("out.conf"), &host("outside"));
    let in_home = write(&home.folder.join("other/in.conf"), &host("inhome"));
    let in_ssh = home.file("in-ssh.conf", &host("inssh"));
    home.file(
        "config",
        &format!(
            "Include {}\nInclude {}\nInclude {}\nInclude ../.ssh/../../escape.conf\nInclude ../up.conf\n",
            outside.display(),
            in_home.display(),
            in_ssh.display()
        ),
    );
    write(&home.folder.join("up.conf"), &host("up"));
    let parsed = home.parse();
    assert_eq!(aliases(&parsed), ["inhome", "inssh"]);
    let refused = with_code(&parsed, Code::IncludeRefused);
    assert_eq!(
        refused.iter().map(|d| d.line).collect::<Vec<_>>(),
        [1, 4, 5],
        "{:?}",
        parsed.diagnostics
    );
}

#[test]
fn a_glob_in_a_folder_part_is_refused() {
    let home = Home::new();
    home.file("config", "Include */x.conf\nInclude d?/x.conf\n");
    home.file("a/x.conf", &host("a"));
    let parsed = home.parse();
    assert!(parsed.candidates.is_empty());
    assert_eq!(with_code(&parsed, Code::IncludeRefused).len(), 2);
}

#[test]
fn diagnostics_of_an_included_file_name_it() {
    let home = Home::new();
    home.file("config", "Include inc.conf\nHost root\n    HostName r\n");
    let included = home.file(
        "inc.conf",
        "# one\n\nHost inc\n    HostName i\n    Port 99999\n    Bogus x\n",
    );
    let parsed = home.parse();
    let file = included.to_string_lossy().into_owned();
    let port = parsed
        .diagnostics
        .iter()
        .find(|d| d.code == Code::InvalidPort)
        .expect("port");
    assert_eq!((port.file.as_deref(), port.line), (Some(file.as_str()), 5));
    let unknown = parsed
        .diagnostics
        .iter()
        .find(|d| d.code == Code::UnknownDirectiveIgnored)
        .expect("unknown");
    assert_eq!(
        (unknown.file.as_deref(), unknown.line),
        (Some(file.as_str()), 6)
    );
    // In the order read.
    assert_eq!(
        parsed
            .diagnostics
            .iter()
            .map(|d| d.code)
            .collect::<Vec<_>>(),
        [Code::InvalidPort, Code::UnknownDirectiveIgnored]
    );
}

#[test]
fn the_lines_that_follow_an_include_apply_to_every_host() {
    let home = Home::new();
    home.file(
        "config",
        "Include inc.conf\nUser leaked\nHost root\n    HostName r\n    User kept\n",
    );
    home.file("inc.conf", "Host inc\n    HostName i\n");
    let parsed = home.parse();
    let by = |alias: &str| parsed.candidates.iter().find(|c| c.alias == alias).unwrap();
    // Ranked before the block of `root`, so read first, for it as for the included host.
    assert_eq!(by("inc").user.as_deref(), Some("leaked"));
    assert_eq!(by("root").user.as_deref(), Some("leaked"));
    assert!(with_code(&parsed, Code::UnknownDirectiveIgnored).is_empty());
}

#[test]
fn a_value_inside_an_included_block_reaches_no_other_host() {
    let home = Home::new();
    home.file(
        "config",
        "Include first.conf\nInclude inc.conf\nHost root\n    HostName r\n",
    );
    home.file("first.conf", "Host early\n    HostName e\n");
    home.file(
        "inc.conf",
        "Host inc\n    HostName i\n    User inside\n    Port 99\n",
    );
    let parsed = home.parse();
    let by = |alias: &str| parsed.candidates.iter().find(|c| c.alias == alias).unwrap();
    assert_eq!(
        (by("inc").user.as_deref(), by("inc").port),
        (Some("inside"), 99)
    );
    assert_eq!((by("early").user.as_deref(), by("early").port), (None, 22));
    assert_eq!((by("root").user.as_deref(), by("root").port), (None, 22));
}

#[test]
fn an_include_inside_a_host_block_is_still_not_followed() {
    let home = Home::new();
    home.file(
        "config",
        "Host a\n    HostName a\n    Include inc.conf\nMatch all\n    Include inc.conf\n",
    );
    home.file("inc.conf", &host("inc"));
    let parsed = home.parse();
    assert_eq!(aliases(&parsed), ["a"]);
    let ignored = with_code(&parsed, Code::IncludeIgnored);
    assert_eq!(ignored.len(), 1, "{:?}", parsed.diagnostics);
    assert_eq!(ignored[0].line, 3);
}

#[test]
fn an_include_after_the_first_host_of_an_included_file_is_not_followed_either() {
    let home = Home::new();
    home.file("config", "Include one.conf\n");
    home.file("one.conf", &format!("{}Include two.conf\n", host("one")));
    home.file("two.conf", &host("two"));
    let parsed = home.parse();
    assert_eq!(aliases(&parsed), ["one"]);
    let ignored = with_code(&parsed, Code::IncludeIgnored);
    assert_eq!(
        (ignored[0].file.as_deref().is_some(), ignored[0].line),
        (true, 3)
    );
}

#[test]
fn after_a_scope_end_the_lines_apply_to_every_host_not_to_the_block_it_ended() {
    let line = |number: usize, text: &str| Item::Line {
        file: None,
        line: number,
        text: text.to_owned(),
    };
    let parsed = parse_lines(
        [
            line(1, "Host a"),
            line(2, "HostName a.example"),
            Item::ScopeEnd,
            line(3, "User late"),
        ],
        None,
    );
    assert_eq!(parsed.candidates.len(), 1);
    assert_eq!(parsed.candidates[0].user.as_deref(), Some("late"));
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
}

#[test]
fn expand_file_gives_lines_that_remember_where_they_came_from() {
    let home = Home::new();
    home.file("config", "Include inc.conf\nHost root\n");
    home.file("inc.conf", "Host inc\n");
    let items = expand_file(&home.ssh.join("config"), Some(&home.folder)).expect("items");
    assert!(
        matches!(&items[0], Item::Line { file: Some(file), line: 1, .. } if file.ends_with("inc.conf"))
    );
    let end = items
        .iter()
        .position(|item| matches!(item, Item::ScopeEnd))
        .expect("scope end");
    assert!(matches!(
        &items[end + 1],
        Item::Line {
            file: None,
            line: 2,
            ..
        }
    ));
}

#[test]
fn device_style_and_network_paths_are_refused_on_every_platform() {
    let home = Home::new();
    home.file(
        "config",
        "Include \\\\.\\COM1\nInclude \\\\?\\C:\\x.conf\nInclude //?/C:/x.conf\n",
    );
    let parsed = home.parse();
    assert_eq!(with_code(&parsed, Code::IncludeRefused).len(), 3);
}

#[test]
fn a_glob_is_sorted_by_name_and_on_windows_by_name_ignoring_case() {
    let home = Home::new();
    home.file("config", "Include d/*.conf\n");
    home.file("d/B.conf", &host("upper"));
    home.file("d/a.conf", &host("lower"));
    let expected = if cfg!(windows) {
        ["lower", "upper"]
    } else {
        ["upper", "lower"]
    };
    assert_eq!(aliases(&home.parse()), expected);
}

#[test]
fn the_file_read_first_must_be_a_file() {
    let home = Home::new();
    let error = parse_file(&home.ssh, Some(&home.folder)).expect_err("a folder");
    assert!(matches!(error, ExpandError::NotAFile { .. }), "{error:?}");
}

#[cfg(windows)]
mod windows {
    use std::process::Command;

    use super::*;

    #[test]
    fn a_folder_junction_is_refused() {
        let home = Home::new();
        let elsewhere = tempfile::tempdir().expect("elsewhere");
        write(&elsewhere.path().join("x.conf"), &host("viajunction"));
        let link = home.ssh.join("junction.d");
        let made = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(elsewhere.path())
            .output()
            .expect("cmd");
        assert!(made.status.success(), "{made:?}");
        home.file(
            "config",
            "Include junction.d/x.conf\nInclude junction.d/*.conf\n",
        );
        let parsed = home.parse();
        assert!(parsed.candidates.is_empty());
        assert_eq!(with_code(&parsed, Code::IncludeRefused).len(), 2);
    }

    #[test]
    fn rooted_without_a_drive_and_drive_relative_paths_are_refused() {
        let home = Home::new();
        home.file(
            "config",
            "Include \\x.conf\nInclude C:x.conf\nInclude NUL\nInclude d/con.conf\n",
        );
        let parsed = home.parse();
        assert_eq!(
            with_code(&parsed, Code::IncludeRefused).len(),
            4,
            "{:?}",
            parsed.diagnostics
        );
    }
}

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    #[test]
    fn a_symbolic_link_is_refused_as_a_file_and_as_a_folder() {
        let home = Home::new();
        let elsewhere = tempfile::tempdir().expect("elsewhere");
        let target = write(&elsewhere.path().join("t.conf"), &host("target"));
        write(&elsewhere.path().join("d/x.conf"), &host("viafolder"));
        symlink(&target, home.ssh.join("link.conf")).expect("link");
        symlink(elsewhere.path().join("d"), home.ssh.join("linked.d")).expect("folder link");
        home.file("real.conf", &host("real"));
        home.file("pick/real.conf", &host("globbed"));
        symlink(&target, home.ssh.join("pick/link.conf")).expect("glob link");
        home.file(
            "config",
            "Include link.conf\nInclude linked.d/x.conf\nInclude linked.d/*.conf\nInclude real.conf\nInclude pick/*.conf\n",
        );
        let parsed = home.parse();
        assert_eq!(aliases(&parsed), ["real", "globbed"]);
        let lines: Vec<usize> = with_code(&parsed, Code::IncludeRefused)
            .iter()
            .map(|d| d.line)
            .collect();
        assert_eq!(lines, [1, 2, 3, 5], "{:?}", parsed.diagnostics);
    }

    #[test]
    fn a_file_that_group_or_others_can_write_is_refused() {
        let home = Home::new();
        let loose = home.file("loose.conf", &host("loose"));
        let group = home.file("group.conf", &host("group"));
        let fine = home.file("fine.conf", &host("fine"));
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o666)).expect("mode");
        fs::set_permissions(&group, fs::Permissions::from_mode(0o620)).expect("mode");
        fs::set_permissions(&fine, fs::Permissions::from_mode(0o644)).expect("mode");
        home.file("config", "Include loose.conf group.conf fine.conf\n");
        let parsed = home.parse();
        assert_eq!(aliases(&parsed), ["fine"]);
        assert_eq!(with_code(&parsed, Code::IncludeRefused).len(), 2);
    }

    #[test]
    #[ignore = "needs root to chown"]
    fn a_file_another_user_owns_is_refused() {
        let home = Home::new();
        let theirs = home.file("theirs.conf", &host("theirs"));
        home.file("config", "Include theirs.conf\n");
        std::os::unix::fs::chown(&theirs, Some(54_321), None).expect("chown needs root");
        let parsed = home.parse();
        assert!(parsed.candidates.is_empty());
        assert_eq!(with_code(&parsed, Code::IncludeRefused).len(), 1);
    }

    #[test]
    fn the_file_read_first_that_others_can_write_is_not_read() {
        let home = Home::new();
        let path = home.file("config", &host("x"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).expect("mode");
        let error = parse_file(&path, Some(&home.folder)).expect_err("insecure");
        assert!(matches!(error, ExpandError::Insecure { .. }), "{error:?}");
    }

    #[test]
    fn a_pattern_over_a_folder_of_refused_files_says_it_once_and_stops_at_the_cap() {
        let home = Home::new();
        home.file("config", "Include ~/*\n");
        for index in 0..200 {
            let file = write(&home.folder.join(format!("a{index:03}")), &host("loose"));
            fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).expect("mode");
        }
        // Sorted after all of them: past the cap, never reached.
        write(&home.folder.join("zgood"), &host("good"));
        let parsed = home.parse();
        assert!(parsed.candidates.is_empty(), "{:?}", aliases(&parsed));
        let refused = with_code(&parsed, Code::IncludeRefused);
        assert_eq!(refused.len(), 1, "{:?}", parsed.diagnostics);
        assert_eq!(refused[0].context.as_deref(), Some("~/*"));
    }

    #[test]
    fn a_backslash_is_a_letter_of_a_name_on_unix() {
        let home = Home::new();
        home.file("config", "Include ~/a\\b.conf c\\d.conf\n");
        write(&home.folder.join("a\\b.conf"), &host("tilde"));
        home.file("c\\d.conf", &host("relative"));
        assert_eq!(aliases(&home.parse()), ["tilde", "relative"]);
    }
}

#[test]
fn the_quoted_names_of_an_include_are_read_one_by_one_past_a_byte_order_mark() {
    let home = Home::new();
    home.file("config", "\u{feff}Include \"a.conf\" 'b.conf' # c.conf\n");
    home.file("a.conf", &format!("\u{feff}{}", host("a")));
    home.file("b.conf", &host("b"));
    assert_eq!(aliases(&home.parse()), ["a", "b"]);
}

#[test]
fn an_include_that_openssh_would_expand_is_refused_and_said() {
    let home = Home::new();
    home.file(
        "config",
        "Include %d/a.conf ${HOME}/b.conf\nInclude \"c.conf\n",
    );
    let parsed = home.parse();
    let refused: Vec<Option<&str>> = with_code(&parsed, Code::IncludeRefused)
        .iter()
        .map(|d| d.context.as_deref())
        .collect();
    assert_eq!(refused, [Some("%d/a.conf"), Some("${HOME}/b.conf")]);
    assert_eq!(with_code(&parsed, Code::QuoteNotClosed).len(), 1);
}

#[test]
fn a_refused_include_marks_every_host_and_a_missing_one_none() {
    let home = Home::new();
    home.file("config", &format!("Include %h.conf\n{}", host("app")));
    assert!(home.parse().candidates[0].route_hidden);
    home.file("config", &format!("Include absent.conf\n{}", host("app")));
    assert!(!home.parse().candidates[0].route_hidden);
}

#[test]
fn what_cannot_be_read_as_a_file_is_refused_not_ignored() {
    let home = Home::new();
    std::fs::create_dir_all(home.ssh.join("folder")).expect("folder");
    home.file(
        "config",
        &format!("Include folder\nInclude ~other/x.conf\n{}", host("app")),
    );
    let parsed = home.parse();
    assert_eq!(with_code(&parsed, Code::IncludeRefused).len(), 2);
    assert!(parsed.candidates[0].route_hidden);
}

#[test]
fn a_lone_carriage_return_does_not_end_a_line() {
    let home = Home::new();
    home.file("config", "Host app\n  User a\rHost other\n");
    let parsed = home.parse();
    assert_eq!(aliases(&parsed), ["app"]);
}

#[test]
fn patterns_that_match_nothing_are_counted_and_refused_once() {
    let home = Home::new();
    home.file(
        "config",
        &format!("{}{}", "Include nothing*\n".repeat(100), host("app")),
    );
    let parsed = home.parse();
    assert_eq!(with_code(&parsed, Code::IncludeRefused).len(), 1);
    assert!(with_code(&parsed, Code::IncludeNoMatch).len() <= MAX_INCLUDED_FILES);
}

#[test]
fn no_line_is_kept_past_the_most_read() {
    let home = Home::new();
    let path = home.file("config", &"\n".repeat(150_000));
    let items = expand_file(&path, Some(&home.folder)).expect("expand");
    assert_eq!(items.len(), 100_001);
    let parsed = parse_lines(items, Some(&home.folder));
    assert_eq!(parsed.diagnostics[0].code, Code::TooLarge);
}
