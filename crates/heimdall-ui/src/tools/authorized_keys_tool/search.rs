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

//! One key searched on several servers, in the sessions already open: only the listing of
//! the manager runs on each, so nothing is written and no new sign-in is made. "Not found"
//! is said as certain only when the server's own list of files was read, all of it.

use std::sync::Arc;

use heimdall_app::tools::SshShell;
use heimdall_app::{TabId, visible_text};
use heimdall_core::tools::authorized_keys::{self as keys, FilesSource, KeyList, KeysError};
use iced::futures::{SinkExt as _, Stream};
use iced::widget::{button, checkbox, column, row, text, text_input};
use iced::{Element, Length, Task};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::super::network_run::RunSlot;
use super::super::{LocalizedText, key_parts};
use super::{AuthorizedKeysMessage, AuthorizedKeysPane, PickedKey, error_text};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// The servers read at once.
const SERVERS_AT_ONCE: usize = 4;

/// Events a run's stream holds before its sender waits for the window.
const STREAM_BUFFER: usize = 64;

/// How a SHA-256 fingerprint starts.
const FINGERPRINT_PREFIX: &str = "SHA256:";

/// The unpadded Base64 characters of a SHA-256 digest.
const DIGEST_CHARS: usize = 43;

/// Messages of the search on several servers.
#[derive(Debug, Clone)]
pub enum SearchMessage {
    /// Show the card's choices, or hide them.
    Toggle,
    /// Tick or untick a session.
    Tick(TabId, bool),
    /// The box of the key to find changed.
    Typed(PickedKey),
    /// Choose a `.pub` file for the box.
    Browse,
    /// The key of the file chosen, or why there is none; `None` when none was chosen.
    Browsed(Option<Result<PickedKey, LocalizedText>>),
    /// Search the ticked servers.
    Start,
    /// Give up on the servers not read yet.
    Cancel,
    /// Something of run `.0` happened.
    Event(u64, SearchEvent),
    /// Show a server's keys in the manager above.
    Open(TabId),
}

/// What a run tells.
#[derive(Debug, Clone)]
pub enum SearchEvent {
    /// One server was read, or could not be.
    Read(TabId, Result<Finding, KeysError>),
    /// The run is over.
    Finished,
}

/// What one server's files hold of the key.
#[derive(Clone, PartialEq, Eq)]
pub enum Finding {
    /// The files that carry it.
    Found(Vec<Place>),
    /// In none of the files, and these are all the files the server reads.
    NotFound,
    /// In none of the files read, but other files could carry it.
    NotCertain(Vec<Doubt>),
}

// The files and options are the server's text: not written to a log.
impl std::fmt::Debug for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Found(_) => "Found",
            Self::NotFound => "NotFound",
            Self::NotCertain(_) => "NotCertain",
        })
    }
}

/// A file that carries the key.
#[derive(Clone, PartialEq, Eq)]
pub struct Place {
    /// The file, safe to show.
    file: String,
    /// How many of its lines carry the key.
    lines: usize,
    /// The different options of those lines, safe to show.
    options: Vec<String>,
}

/// Why a key not found may still be accepted by the server.
#[derive(Clone, PartialEq, Eq)]
pub enum Doubt {
    /// The server's setting could not be read: the default files were looked at.
    DefaultFiles,
    /// The server reads files outside the home folder.
    OutsideHome,
    /// The server reads no `authorized_keys` file.
    NoKeyFile,
    /// Files that exist but were not read, safe to show.
    NotInspected(String),
}

/// How a row ended.
enum Outcome {
    Read(Result<Finding, KeysError>),
    Cancelled,
    Locked,
    Closed,
}

/// A session offered.
#[derive(Clone)]
pub(super) struct Choice {
    pub(super) tab: TabId,
    /// Its name and account, safe to show.
    pub(super) label: String,
}

/// A server of the results.
struct Row {
    tab: TabId,
    label: String,
    /// `None` while it waits to be read.
    outcome: Option<Outcome>,
}

/// The state of the search on several servers. One run at a time.
#[derive(Default)]
pub(super) struct Search {
    open: bool,
    choices: Vec<Choice>,
    ticked: Vec<TabId>,
    input: String,
    problem: Option<LocalizedText>,
    /// The fingerprint the rows are about.
    searched: String,
    rows: Vec<Row>,
    run: RunSlot,
}

// The names and the key typed are not written to a log.
impl std::fmt::Debug for Search {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Search")
            .field("rows", &self.rows.len())
            .finish_non_exhaustive()
    }
}

/// The fingerprint of what `input` names: a full SHA-256 fingerprint or a public key line.
fn wanted(input: &str) -> Option<String> {
    let input = input.trim();
    if let Some(digest) = input.strip_prefix(FINGERPRINT_PREFIX) {
        let whole = digest.len() == DIGEST_CHARS
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/');
        return whole.then(|| input.to_owned());
    }
    let line = keys::validate_public_key_line(input)?;
    keys::parse_lines(&line)
        .into_iter()
        .next()
        .map(|entry| entry.fingerprint)
}

/// What `list` holds of the key `fingerprint`.
fn finding(list: &KeyList, fingerprint: &str) -> Finding {
    let mut places: Vec<Place> = Vec::new();
    for entry in list
        .entries
        .iter()
        .filter(|entry| entry.fingerprint == fingerprint)
    {
        let file = visible_text(&entry.display_file_path());
        let at = places
            .iter()
            .position(|place| place.file == file)
            .unwrap_or_else(|| {
                places.push(Place {
                    file,
                    lines: 0,
                    options: Vec::new(),
                });
                places.len() - 1
            });
        let place = &mut places[at];
        place.lines += 1;
        let options = visible_text(&entry.options);
        if !options.is_empty() && !place.options.contains(&options) {
            place.options.push(options);
        }
    }
    if !places.is_empty() {
        return Finding::Found(places);
    }
    let mut doubts = Vec::new();
    match list.files_source {
        FilesSource::Effective => {}
        FilesSource::Default => doubts.push(Doubt::DefaultFiles),
        FilesSource::EffectiveUnsupported => doubts.push(Doubt::OutsideHome),
        FilesSource::Disabled => doubts.push(Doubt::NoKeyFile),
    }
    if !list.not_inspected.is_empty() {
        let files: Vec<String> = list
            .not_inspected
            .iter()
            .map(|file| visible_text(&keys::format_display_path(file)))
            .collect();
        doubts.push(Doubt::NotInspected(files.join(", ")));
    }
    if doubts.is_empty() {
        Finding::NotFound
    } else {
        Finding::NotCertain(doubts)
    }
}

/// The events of the search of `fingerprint` in `shells`, each server as it answers.
/// Dropped, it stops every listing.
fn events(shells: Vec<SshShell>, fingerprint: String) -> impl Stream<Item = SearchEvent> {
    iced::stream::channel(STREAM_BUFFER, async move |mut out| {
        let slots = Arc::new(Semaphore::new(SERVERS_AT_ONCE));
        // Aborted with the stream.
        let mut tasks = JoinSet::new();
        for shell in shells {
            let slots = Arc::clone(&slots);
            let fingerprint = fingerprint.clone();
            tasks.spawn(async move {
                let _slot = slots.acquire_owned().await.ok()?;
                let listed = keys::list_keys(&shell).await;
                Some((shell.tab, listed.map(|list| finding(&list, &fingerprint))))
            });
        }
        while let Some(ended) = tasks.join_next().await {
            if let Ok(Some((tab, result))) = ended
                && out.send(SearchEvent::Read(tab, result)).await.is_err()
            {
                return;
            }
        }
        let _ = out.send(SearchEvent::Finished).await;
    })
}

impl Search {
    /// The sessions open now. One that went is unticked, and a row still waiting for it says
    /// its session closed.
    pub(super) fn set_sessions(&mut self, choices: Vec<Choice>) {
        let open = |tab: TabId| choices.iter().any(|choice| choice.tab == tab);
        self.ticked.retain(|tab| open(*tab));
        if self.run.running() {
            for row in &mut self.rows {
                if row.outcome.is_none() && !open(row.tab) {
                    row.outcome = Some(Outcome::Closed);
                }
            }
            if self.rows.iter().all(|row| row.outcome.is_some()) {
                self.run.stop();
            }
        }
        self.choices = choices;
    }

    /// The workspace locked: the run stops.
    pub(super) fn gate(&mut self) {
        self.halt(|| Outcome::Locked);
    }

    /// Stops the run going, if any: the rows read are kept, the others say `why`.
    fn halt(&mut self, why: impl Fn() -> Outcome) {
        if !self.run.running() {
            return;
        }
        self.run.stop();
        for row in &mut self.rows {
            row.outcome.get_or_insert_with(&why);
        }
    }

    /// Makes the rows of the ticked sessions: the run's number and the fingerprint to find,
    /// or nothing and why.
    fn begin(&mut self) -> Option<(u64, String)> {
        if self.run.running() {
            return None;
        }
        let Some(fingerprint) = wanted(&self.input) else {
            self.problem = Some(LocalizedText::new(|| {
                fl!("ui-tool-authkeys-search-error-key")
            }));
            return None;
        };
        if self.ticked.is_empty() {
            self.problem = Some(LocalizedText::new(|| {
                fl!("ui-tool-authkeys-search-error-none")
            }));
            return None;
        }
        self.problem = None;
        self.searched.clone_from(&fingerprint);
        self.rows = self
            .choices
            .iter()
            .filter(|choice| self.ticked.contains(&choice.tab))
            .map(|choice| Row {
                tab: choice.tab,
                label: choice.label.clone(),
                outcome: None,
            })
            .collect();
        let (run, _stop) = self.run.begin();
        Some((run, fingerprint))
    }

    fn start(&mut self, tab: TabId, shells: &[SshShell]) -> Task<Message> {
        let Some((run, fingerprint)) = self.begin() else {
            return Task::none();
        };
        let searched: Vec<SshShell> = shells
            .iter()
            .filter(|shell| self.ticked.contains(&shell.tab))
            .cloned()
            .collect();
        log::info!("authorized keys searched on {} servers", searched.len());
        let task = Task::run(events(searched, fingerprint), move |event| {
            send(tab, SearchMessage::Event(run, event))
        });
        self.run.attach(task)
    }

    fn event(&mut self, run: u64, event: SearchEvent) {
        match event {
            SearchEvent::Read(tab, result) => {
                if !self.run.is_current(run) {
                    return;
                }
                if let Some(row) = self
                    .rows
                    .iter_mut()
                    .find(|row| row.tab == tab && row.outcome.is_none())
                {
                    row.outcome = Some(Outcome::Read(result));
                }
            }
            SearchEvent::Finished => {
                if self.run.finish(run) {
                    // A row left waiting is one whose task failed.
                    for row in &mut self.rows {
                        row.outcome
                            .get_or_insert_with(|| Outcome::Read(Err(KeysError::ConnectionFailed)));
                    }
                }
            }
        }
    }

    /// Handles the search's messages but the two the manager answers itself
    /// ([`SearchMessage::Browse`] and [`SearchMessage::Open`]).
    pub(super) fn update(
        &mut self,
        tab: TabId,
        message: SearchMessage,
        shells: &[SshShell],
    ) -> Task<Message> {
        match message {
            SearchMessage::Toggle => self.open = !self.open,
            SearchMessage::Tick(session, ticked) => {
                self.ticked.retain(|other| *other != session);
                if ticked {
                    self.ticked.push(session);
                }
                self.problem = None;
            }
            SearchMessage::Typed(PickedKey(value))
            | SearchMessage::Browsed(Some(Ok(PickedKey(value)))) => {
                self.input = value;
                self.problem = None;
            }
            SearchMessage::Browsed(Some(Err(said))) => self.problem = Some(said),
            SearchMessage::Start => return self.start(tab, shells),
            SearchMessage::Cancel => self.halt(|| Outcome::Cancelled),
            SearchMessage::Event(run, event) => self.event(run, event),
            SearchMessage::Browsed(None) | SearchMessage::Browse | SearchMessage::Open(_) => {}
        }
        Task::none()
    }

    /// Renders the card; `busy` while the manager runs a command, when no row can be opened.
    pub(super) fn view(&self, tab: TabId, busy: bool) -> Element<'_, Message> {
        let toggle = if self.open {
            fl!("ui-tool-authkeys-search-hide")
        } else {
            fl!("ui-tool-authkeys-search-choose")
        };
        let mut card = column![
            row![
                column![key_parts::section_title(fl!(
                    "ui-tool-authkeys-search-title"
                ))]
                .width(Length::Fill),
                super::super::action_button(toggle, false, Some(send(tab, SearchMessage::Toggle))),
            ]
            .spacing(spacing::SM)
        ]
        .spacing(spacing::SM);
        if self.open {
            card = card.push(self.choice(tab));
        }
        if !self.rows.is_empty() {
            card = card.push(self.results(tab, busy));
        }
        key_parts::card(card)
    }

    fn choice(&self, tab: TabId) -> Element<'_, Message> {
        let note = |said: String| text(said).size(font_size::CAPTION).style(text::secondary);
        let mut choice = column![
            note(fl!("ui-tool-authkeys-search-limits")),
            super::super::field_label(fl!("ui-tool-authkeys-search-key-label")),
            text_input(
                fl!("ui-tool-authkeys-search-key-placeholder").as_str(),
                &self.input,
            )
            .on_input(move |value| send(tab, SearchMessage::Typed(PickedKey(value))))
            .on_submit(send(tab, SearchMessage::Start))
            .padding(super::super::INPUT_PADDING)
            .size(font_size::BODY)
            .font(super::super::BOX_FONT),
            super::super::action_button(
                fl!("ui-tool-authkeys-browse"),
                false,
                Some(send(tab, SearchMessage::Browse)),
            ),
            super::super::field_label(fl!("ui-tool-authkeys-search-sessions")),
        ]
        .spacing(spacing::XS);
        if self.choices.is_empty() {
            choice = choice.push(note(fl!("ui-tool-authkeys-no-session")));
        }
        for session in &self.choices {
            let id = session.tab;
            choice = choice.push(
                checkbox(self.ticked.contains(&id))
                    .style(styles::checkbox)
                    .label(session.label.clone())
                    .text_size(font_size::BODY)
                    .on_toggle(move |on| send(tab, SearchMessage::Tick(id, on))),
            );
        }
        choice = choice.push(super::super::action_button(
            fl!("ui-tool-authkeys-search-start"),
            true,
            (!self.run.running() && !self.ticked.is_empty() && !self.input.trim().is_empty())
                .then(|| send(tab, SearchMessage::Start)),
        ));
        if let Some(problem) = &self.problem {
            choice = choice.push(super::super::error_line(problem.text()));
        }
        choice.into()
    }

    fn results(&self, tab: TabId, busy: bool) -> Element<'_, Message> {
        let done = self.rows.iter().filter(|row| row.outcome.is_some()).count();
        let mut results = column![
            text(fl!(
                "ui-tool-authkeys-search-progress",
                done = done,
                total = self.rows.len()
            ))
            .size(font_size::BODY)
            .font(styles::SEMIBOLD),
            text(fl!(
                "ui-tool-authkeys-search-searched",
                fingerprint = self.searched.as_str()
            ))
            .size(font_size::CAPTION)
            .style(text::secondary),
        ]
        .spacing(spacing::XS);
        if self.run.running() {
            results = results.push(super::super::action_button(
                fl!("ui-tool-authkeys-cancel"),
                false,
                Some(send(tab, SearchMessage::Cancel)),
            ));
        }
        for found in &self.rows {
            let open = self.choices.iter().any(|choice| choice.tab == found.tab) && !busy;
            results = results.push(
                row![
                    column![
                        text(found.label.clone())
                            .size(font_size::BODY)
                            .font(styles::SEMIBOLD),
                        text(outcome_text(found.outcome.as_ref())).size(font_size::CAPTION),
                    ]
                    .width(Length::Fill),
                    button(text(fl!("ui-tool-authkeys-search-open")).size(font_size::CAPTION))
                        .style(styles::subtle)
                        .on_press_maybe(open.then(|| send(tab, SearchMessage::Open(found.tab)))),
                ]
                .spacing(spacing::SM),
            );
        }
        results.into()
    }
}

fn send(tab: TabId, message: SearchMessage) -> Message {
    AuthorizedKeysPane::send(tab, AuthorizedKeysMessage::Search(message))
}

/// What a row says.
fn outcome_text(outcome: Option<&Outcome>) -> String {
    let Some(outcome) = outcome else {
        return fl!("ui-tool-authkeys-search-waiting");
    };
    match outcome {
        Outcome::Read(Ok(found)) => finding_text(found),
        Outcome::Read(Err(error)) => {
            let reason = error_text(*error);
            fl!("ui-tool-authkeys-search-failed", reason = reason)
        }
        Outcome::Cancelled => fl!("ui-tool-authkeys-search-cancelled"),
        Outcome::Locked => fl!("ui-tool-authkeys-search-locked"),
        Outcome::Closed => fl!("ui-tool-authkeys-search-closed"),
    }
}

fn finding_text(found: &Finding) -> String {
    match found {
        Finding::Found(places) => {
            let mut said = fl!("ui-tool-authkeys-search-found");
            for place in places {
                said.push('\n');
                said.push_str(&fl!(
                    "ui-tool-authkeys-search-place",
                    file = place.file.as_str(),
                    count = place.lines
                ));
                for options in &place.options {
                    said.push('\n');
                    said.push_str(&fl!(
                        "ui-tool-authkeys-search-options",
                        options = options.as_str()
                    ));
                }
            }
            said
        }
        Finding::NotFound => fl!("ui-tool-authkeys-search-not-found"),
        Finding::NotCertain(doubts) => {
            let mut said = fl!("ui-tool-authkeys-search-not-certain");
            for doubt in doubts {
                said.push('\n');
                said.push_str(&match doubt {
                    Doubt::DefaultFiles => fl!("ui-tool-authkeys-search-doubt-default"),
                    Doubt::OutsideHome => fl!("ui-tool-authkeys-search-doubt-outside"),
                    Doubt::NoKeyFile => fl!("ui-tool-authkeys-search-doubt-none"),
                    Doubt::NotInspected(files) => fl!(
                        "ui-tool-authkeys-files-not-inspected",
                        files = files.as_str()
                    ),
                });
            }
            said
        }
    }
}

#[cfg(test)]
mod tests;
