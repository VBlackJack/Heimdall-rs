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

//! No script is run here: listings are made up, and a run's answers are handed in.

use heimdall_app::tools::{ToolContext, ToolId};
use heimdall_app::{App, AppConfig, Message as AppMessage, ToolsMessage};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

use super::*;

/// Three real tab identifiers: only the application hands them out.
fn tabs() -> [TabId; 3] {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    for tool in [ToolId::AuthorizedKeys, ToolId::Uuid, ToolId::Hash] {
        let _ = app.update(AppMessage::Tools(ToolsMessage::Open {
            tool,
            title: String::new(),
            context: ToolContext::default(),
        }));
    }
    app.reachable_tabs().try_into().expect("three tabs")
}

fn line(fill: char) -> String {
    format!("ssh-ed25519 {}", fill.to_string().repeat(68))
}

fn choices(tabs: &[TabId]) -> Vec<Choice> {
    tabs.iter()
        .map(|tab| Choice {
            tab: *tab,
            label: format!("server {}", tab.value()),
        })
        .collect()
}

/// A search of one key, running on every session of `tabs`.
fn running(tabs: &[TabId]) -> (Search, u64) {
    let mut search = Search::default();
    search.set_sessions(choices(tabs));
    for tab in tabs {
        let _ = search.update(*tab, SearchMessage::Tick(*tab, true), &[]);
    }
    search.input = line('A');
    let (run, _) = search.begin().expect("started");
    (search, run)
}

fn answer(search: &mut Search, run: u64, tab: TabId, result: Result<Finding, KeysError>) {
    search.event(run, SearchEvent::Read(tab, result));
}

fn said(search: &Search, row: usize) -> String {
    outcome_text(search.rows[row].outcome.as_ref())
}

fn list(entries: &str, files_source: FilesSource) -> KeyList {
    KeyList {
        entries: keys::parse_lines(entries),
        inspected_files: Vec::new(),
        files_source,
        not_inspected: Vec::new(),
    }
}

#[test]
fn nothing_is_ticked_at_opening_and_nothing_runs_without_a_tick() {
    let [one, two, _] = tabs();
    let mut search = Search::default();
    search.set_sessions(choices(&[one, two]));
    let _ = search.update(one, SearchMessage::Toggle, &[]);
    assert!(search.ticked.is_empty());
    search.input = line('A');
    assert!(search.begin().is_none());
    assert!(search.rows.is_empty() && !search.run.running());
    assert!(search.problem.is_some());
}

#[test]
fn a_key_is_named_by_its_line_or_its_whole_fingerprint() {
    let fingerprint = wanted(&format!("{} me@here", line('A'))).expect("a line");
    assert!(fingerprint.starts_with(FINGERPRINT_PREFIX));
    assert_eq!(
        wanted(&format!(" {fingerprint} ")),
        Some(fingerprint.clone())
    );
    for refused in [
        "",
        "AAAA",
        "SHA256:",
        &fingerprint[..fingerprint.len() - 1],
        "-----BEGIN OPENSSH PRIVATE KEY-----",
    ] {
        assert_eq!(wanted(refused), None, "{refused}");
    }
}

#[test]
fn a_key_is_found_in_two_files_with_its_options() {
    let mut read = list(
        &format!(
            "{key} one\nfrom=\"10.0.0.0/8\",no-pty {key} two\n{other} three\n{key} four\n",
            key = line('A'),
            other = line('B')
        ),
        FilesSource::Default,
    );
    read.entries[3].source_file_display = ".ssh/authorized_keys2".to_owned();
    let fingerprint = wanted(&line('A')).expect("a line");
    let Finding::Found(places) = finding(&read, &fingerprint) else {
        panic!("found");
    };
    assert_eq!(places.len(), 2);
    assert_eq!(places[0].lines, 2);
    assert_eq!(places[0].options, ["from=\"10.0.0.0/8\",no-pty"]);
    assert_eq!(places[1].lines, 1);
    assert!(places[1].options.is_empty());
    let said = finding_text(&Finding::Found(places));
    assert!(
        said.contains("authorized_keys2") && said.contains("no-pty"),
        "{said}"
    );
}

#[test]
fn not_found_is_certain_only_with_the_server_s_whole_list() {
    let fingerprint = wanted(&line('A')).expect("a line");
    let other = format!("{} x\n", line('B'));
    let read = |source| finding(&list(&other, source), &fingerprint);
    assert!(read(FilesSource::Effective) == Finding::NotFound);
    for (source, doubt) in [
        (FilesSource::Default, Doubt::DefaultFiles),
        (FilesSource::EffectiveUnsupported, Doubt::OutsideHome),
        (FilesSource::Disabled, Doubt::NoKeyFile),
    ] {
        assert!(
            read(source) == Finding::NotCertain(vec![doubt]),
            "{source:?}"
        );
    }
    let mut skipped = list(&other, FilesSource::Effective);
    skipped.not_inspected = vec![".ssh/linked".to_owned()];
    let found = finding(&skipped, &fingerprint);
    assert!(matches!(&found, Finding::NotCertain(doubts) if doubts.len() == 1));
    assert!(finding_text(&found).contains(".ssh/linked"));
}

#[test]
fn a_server_that_fails_leaves_the_others() {
    let [one, two, _] = tabs();
    let (mut search, run) = running(&[one, two]);
    answer(&mut search, run, one, Err(KeysError::ConnectionFailed));
    assert!(search.rows[1].outcome.is_none() && search.run.running());
    answer(&mut search, run, two, Ok(Finding::NotFound));
    search.event(run, SearchEvent::Finished);
    assert!(!search.run.running());
    assert!(matches!(
        search.rows[0].outcome,
        Some(Outcome::Read(Err(KeysError::ConnectionFailed)))
    ));
    assert_eq!(said(&search, 1), fl!("ui-tool-authkeys-search-not-found"));
}

#[test]
fn a_cancel_or_a_lock_keeps_the_rows_read_and_lets_later_answers_go() {
    let [one, two, _] = tabs();
    for (lock, stopped) in [
        (false, fl!("ui-tool-authkeys-search-cancelled")),
        (true, fl!("ui-tool-authkeys-search-locked")),
    ] {
        let (mut search, run) = running(&[one, two]);
        answer(&mut search, run, one, Ok(Finding::NotFound));
        if lock {
            search.gate();
        } else {
            let _ = search.update(one, SearchMessage::Cancel, &[]);
        }
        assert!(!search.run.running());
        answer(&mut search, run, two, Ok(Finding::NotFound));
        search.event(run, SearchEvent::Finished);
        assert_eq!(said(&search, 0), fl!("ui-tool-authkeys-search-not-found"));
        assert_eq!(said(&search, 1), stopped);
    }
}

#[test]
fn a_session_closed_meanwhile_says_so_and_its_late_answer_is_let_go() {
    let [one, two, _] = tabs();
    let (mut search, run) = running(&[one, two]);
    search.set_sessions(choices(&[one]));
    assert_eq!(search.ticked, [one]);
    assert!(search.run.running(), "the other is still read");
    answer(&mut search, run, two, Ok(Finding::NotFound));
    assert_eq!(said(&search, 1), fl!("ui-tool-authkeys-search-closed"));
    search.set_sessions(Vec::new());
    assert!(!search.run.running(), "nothing left to wait for");
    assert_eq!(said(&search, 0), fl!("ui-tool-authkeys-search-closed"));
}

#[test]
fn an_answer_of_an_earlier_run_is_let_go() {
    let [one, _, _] = tabs();
    let (mut search, first) = running(&[one]);
    search.halt(|| Outcome::Cancelled);
    let (second, _) = search.begin().expect("started again");
    answer(&mut search, first, one, Ok(Finding::NotFound));
    assert!(search.rows[0].outcome.is_none());
    answer(&mut search, second, one, Ok(Finding::NotFound));
    assert!(search.rows[0].outcome.is_some());
}

#[test]
fn what_is_logged_of_the_search_names_nothing() {
    let [one, _, _] = tabs();
    let (mut search, _) = running(&[one]);
    let typed = SearchMessage::Typed(PickedKey("secret@host".to_owned()));
    assert!(!format!("{typed:?}").contains("secret"));
    search.input = "secret@host".to_owned();
    let shown = format!("{search:?}");
    assert!(
        !shown.contains("secret") && !shown.contains("server"),
        "{shown}"
    );
    let found = Finding::Found(vec![Place {
        file: "secret".to_owned(),
        lines: 1,
        options: vec!["secret".to_owned()],
    }]);
    assert_eq!(format!("{found:?}"), "Found");
}
