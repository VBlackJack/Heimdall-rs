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

//! The agents' keys on the SSH Key Auditor's page, as the C# "Loaded SSH Agents" inspector:
//! listed on Refresh, each removed, or an agent emptied, after a question naming the agent.

use std::fmt;

use heimdall_app::{TabId, visible_text};
use heimdall_ssh::{AgentOpError, AgentSource, LoadedAgent, LoadedKey};
use iced::widget::{Column, column, container, row, text};
use iced::{Alignment, Element, Length, Task};

use super::{LocalizedText, ToolMessage, action_button, key_parts};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// What the card asks and hears.
#[derive(Clone)]
pub enum AgentCardMessage {
    /// List the agents' keys.
    Refresh,
    /// The listing of that request.
    Listed(u64, Vec<LoadedAgent>),
    /// Ask before removing the identity `blob` from the agent at `place`.
    AskRemove {
        /// The agent's place in the source listed.
        place: usize,
        /// The identity, as the agent lists it.
        blob: Vec<u8>,
    },
    /// Ask before emptying the agent at `place`.
    AskClear {
        /// The agent's place in the source listed.
        place: usize,
    },
    /// Drop the question.
    Cancel,
    /// Do what the question asks.
    Confirm,
    /// What was done, or why not.
    Done {
        /// What to say when it was done.
        said: Done,
        /// How it went.
        result: Result<(), AgentOpError>,
    },
}

// A key's blob says whose it is: not written to a log.
impl fmt::Debug for AgentCardMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Refresh => "Refresh",
            Self::Listed(..) => "Listed",
            Self::AskRemove { .. } => "AskRemove",
            Self::AskClear { .. } => "AskClear",
            Self::Cancel => "Cancel",
            Self::Confirm => "Confirm",
            Self::Done { .. } => "Done",
        })
    }
}

/// What was asked of an agent.
#[derive(Clone)]
pub enum Done {
    /// The key of that fingerprint removed.
    Removed(String),
    /// The agent of that name emptied.
    Cleared(String),
}

/// What the card asks of the agents after a message.
enum Next {
    Nothing,
    /// List their keys, for that request.
    List(AgentSource, u64),
    /// Do what was confirmed.
    Remove(Question),
}

/// A removal waiting for its answer: the source listed, the place and the identity, never a
/// row.
struct Question {
    source: AgentSource,
    place: usize,
    agent: String,
    /// The identity and its fingerprint; `None` empties the agent.
    key: Option<(Vec<u8>, String)>,
}

/// The card's state.
#[derive(Default)]
pub struct AgentCard {
    /// The agents the settings designate.
    source: Option<AgentSource>,
    /// Which listing is awaited.
    request: u64,
    /// The listing shown, and the source it is of.
    listing: Option<(AgentSource, Vec<LoadedAgent>)>,
    /// A listing or a removal is under way.
    busy: bool,
    question: Option<Question>,
    said: Option<LocalizedText>,
}

impl AgentCard {
    /// The agents to work on: a listing or a question of others is dropped.
    pub(super) fn set_source(&mut self, source: AgentSource) {
        if self.source.as_ref() != Some(&source) {
            self.source = Some(source);
            self.listing = None;
            self.question = None;
            self.busy = false;
            self.request += 1;
        }
    }

    /// The window went behind its lock: nothing stays waiting, and the listing goes, so
    /// that a key removed meanwhile is not shown any more.
    pub(super) fn gate(&mut self) {
        self.listing = None;
        self.question = None;
        self.busy = false;
        self.request += 1;
    }

    pub(super) fn update(&mut self, message: AgentCardMessage, tab: TabId) -> Task<Message> {
        match self.apply(message) {
            Next::Nothing => Task::none(),
            Next::List(source, request) => Task::perform(
                async move { heimdall_ssh::list_loaded(&source).await },
                move |agents| said(tab, AgentCardMessage::Listed(request, agents)),
            ),
            Next::Remove(question) => remove(tab, question),
        }
    }

    /// Takes `message` in, and says what is to be asked of the agents.
    fn apply(&mut self, message: AgentCardMessage) -> Next {
        match message {
            AgentCardMessage::Refresh => {
                self.said = None;
                return self.refresh();
            }
            AgentCardMessage::Listed(request, agents) => {
                if request == self.request
                    && let Some(source) = self.source.clone()
                {
                    self.listing = Some((source, agents));
                    self.busy = false;
                }
            }
            AgentCardMessage::AskRemove { place, blob } => {
                self.question = self.question_about(place, Some(&blob));
            }
            AgentCardMessage::AskClear { place } => {
                self.question = self.question_about(place, None);
            }
            AgentCardMessage::Cancel => self.question = None,
            AgentCardMessage::Confirm => {
                if let Some(question) = self.question.take() {
                    self.busy = true;
                    self.said = None;
                    return Next::Remove(question);
                }
            }
            AgentCardMessage::Done { said, result } => {
                self.said = Some(outcome(said, result));
                return self.refresh();
            }
        }
        Next::Nothing
    }

    /// Asks for the listing again; the one shown goes, and its question.
    fn refresh(&mut self) -> Next {
        let Some(source) = self.source.clone() else {
            return Next::Nothing;
        };
        self.request += 1;
        self.question = None;
        self.listing = None;
        self.busy = true;
        Next::List(source, self.request)
    }

    fn question_about(&self, place: usize, blob: Option<&[u8]>) -> Option<Question> {
        let (source, agents) = self.listing.as_ref()?;
        let agent = agents.iter().find(|agent| agent.place == place)?;
        let key = match blob {
            None => None,
            Some(blob) => {
                let held = agent.keys.as_ref().ok()?;
                let key = held.iter().find(|key| key.blob == blob)?;
                Some((key.blob.clone(), key.fingerprint.clone()))
            }
        };
        Some(Question {
            source: source.clone(),
            place,
            agent: agent.name.clone(),
            key,
        })
    }

    pub(super) fn view(&self, tab: TabId) -> Element<'_, Message> {
        let header = row![
            container(key_parts::section_title(fl!("ui-agent-manage-title"))).width(Length::Fill),
            action_button(
                fl!("ui-agent-manage-refresh"),
                false,
                (!self.busy).then(|| said(tab, AgentCardMessage::Refresh)),
            ),
        ]
        .align_y(Alignment::Center);
        let mut card = column![header].spacing(spacing::SM);
        if let Some((_, agents)) = &self.listing {
            if agents.is_empty() {
                card = card.push(line(fl!("ui-agent-manage-empty")));
            }
            for agent in agents {
                card = card.push(self.agent(tab, agent));
            }
        }
        if let Some(question) = &self.question {
            card = card.push(ask(tab, question));
        }
        if let Some(outcome) = &self.said {
            card = card.push(line(outcome.text()));
        }
        key_parts::card(card)
    }

    fn agent<'a>(&'a self, tab: TabId, agent: &'a LoadedAgent) -> Element<'a, Message> {
        let place = agent.place;
        let held = agent.keys.as_ref().ok().filter(|keys| !keys.is_empty());
        let header = row![
            text(visible_text(&agent.name))
                .size(font_size::BODY)
                .font(styles::SEMIBOLD)
                .width(Length::Fill),
            action_button(
                fl!("ui-agent-manage-clear"),
                false,
                (!self.busy && held.is_some())
                    .then(|| said(tab, AgentCardMessage::AskClear { place })),
            ),
        ]
        .align_y(Alignment::Center);
        let mut list = column![header].spacing(spacing::XS);
        match &agent.keys {
            Err(error) => {
                list = list.push(line(listing_failed(*error)).style(styles::error_text));
            }
            Ok(keys) if keys.is_empty() && agent.unreadable == 0 => {
                list = list.push(line(fl!("ui-agent-manage-empty")));
            }
            Ok(keys) => {
                for key in keys {
                    list = list.push(self.key(tab, place, key));
                }
            }
        }
        if agent.unreadable > 0 {
            list = list.push(line(fl!(
                "ui-agent-manage-unreadable",
                count = agent.unreadable
            )));
        }
        list.into()
    }

    fn key<'a>(&'a self, tab: TabId, place: usize, key: &'a LoadedKey) -> Element<'a, Message> {
        let mut about = Column::new()
            .push(line(format!("{}  {}", key.kind, key.fingerprint)))
            .width(Length::Fill);
        if !key.comment.is_empty() {
            about = about.push(line(visible_text(&key.comment)));
        }
        if key.certificate {
            about = about.push(line(fl!("ui-agent-manage-certificate")));
        }
        let blob = key.blob.clone();
        row![
            about,
            action_button(
                fl!("ui-agent-manage-remove"),
                false,
                (!self.busy).then(|| said(tab, AgentCardMessage::AskRemove { place, blob })),
            ),
        ]
        .spacing(spacing::SM)
        .align_y(Alignment::Center)
        .into()
    }
}

fn said(tab: TabId, message: AgentCardMessage) -> Message {
    Message::Tool(
        tab,
        ToolMessage::SshAudit(super::SshAuditMessage::Agent(message)),
    )
}

fn line<'a>(said: String) -> iced::widget::Text<'a> {
    text(said).size(font_size::BODY)
}

fn ask<'a>(tab: TabId, question: &Question) -> Element<'a, Message> {
    let agent = visible_text(&question.agent);
    let (asked, confirm) = match &question.key {
        Some((_, fingerprint)) => (
            fl!(
                "ui-agent-manage-confirm",
                fingerprint = fingerprint.clone(),
                agent = agent
            ),
            fl!("ui-agent-manage-remove"),
        ),
        None => (
            fl!("ui-agent-manage-clear-confirm", agent = agent),
            fl!("ui-agent-manage-clear"),
        ),
    };
    column![
        line(asked).style(styles::warning_text),
        row![
            action_button(
                fl!("ui-agent-manage-cancel"),
                false,
                Some(said(tab, AgentCardMessage::Cancel)),
            ),
            action_button(confirm, true, Some(said(tab, AgentCardMessage::Confirm))),
        ]
        .spacing(spacing::SM),
    ]
    .spacing(spacing::XS)
    .into()
}

fn remove(tab: TabId, question: Question) -> Task<Message> {
    let Question {
        source,
        place,
        agent,
        key,
    } = question;
    let done = key.as_ref().map_or_else(
        || Done::Cleared(agent),
        |(_, fingerprint)| Done::Removed(fingerprint.clone()),
    );
    Task::perform(
        async move {
            match key {
                Some((blob, _)) => heimdall_ssh::remove_key(&source, place, &blob).await,
                None => heimdall_ssh::clear_agent(&source, place).await,
            }
        },
        move |result| {
            said(
                tab,
                AgentCardMessage::Done {
                    said: done.clone(),
                    result,
                },
            )
        },
    )
}

pub(super) fn listing_failed(error: AgentOpError) -> String {
    match error {
        AgentOpError::Refused => fl!("ui-agent-manage-error-list"),
        AgentOpError::TimedOut => fl!("ui-agent-manage-unknown"),
        AgentOpError::Unreachable => fl!("ui-agent-manage-error-unreachable"),
        AgentOpError::Protocol => fl!("ui-agent-manage-error-protocol"),
        AgentOpError::Lost => fl!("ui-agent-manage-error-lost"),
    }
}

/// What a removal or an emptying came to.
fn outcome(done: Done, result: Result<(), AgentOpError>) -> LocalizedText {
    LocalizedText::new(move || match (&done, result) {
        (Done::Removed(fingerprint), Ok(())) => {
            fl!("ui-agent-manage-removed", fingerprint = fingerprint.clone())
        }
        (Done::Cleared(agent), Ok(())) => {
            fl!("ui-agent-manage-cleared", agent = visible_text(agent))
        }
        (Done::Removed(_), Err(AgentOpError::Refused)) => fl!("ui-agent-manage-error-remove"),
        (Done::Cleared(_), Err(AgentOpError::Refused)) => fl!("ui-agent-manage-error-clear"),
        (_, Err(error)) => listing_failed(error),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(place: usize) -> LoadedAgent {
        LoadedAgent {
            place,
            name: "Pageant".to_owned(),
            keys: Ok(vec![LoadedKey {
                kind: "ssh-ed25519".to_owned(),
                fingerprint: "SHA256:abc".to_owned(),
                comment: "secret comment".to_owned(),
                blob: vec![1, 2],
                public_line: "ssh-ed25519 AAAA".to_owned(),
                certificate: false,
            }]),
            unreadable: 0,
        }
    }

    fn listed() -> AgentCard {
        let mut card = AgentCard::default();
        card.set_source(AgentSource::Disabled);
        let _ = card.apply(AgentCardMessage::Refresh);
        let request = card.request;
        let _ = card.apply(AgentCardMessage::Listed(request, vec![agent(1)]));
        card
    }

    #[test]
    fn a_question_holds_the_identity_and_goes_with_the_lock() {
        let mut card = listed();
        let blob = vec![1, 2];
        let _ = card.apply(AgentCardMessage::AskRemove { place: 1, blob });
        let question = card.question.as_ref().expect("asked");
        assert_eq!(question.place, 1);
        assert_eq!(question.agent, "Pageant");
        assert_eq!(question.key, Some((vec![1, 2], "SHA256:abc".to_owned())));
        card.gate();
        assert!(card.question.is_none());
        let next = card.apply(AgentCardMessage::Confirm);
        assert!(matches!(next, Next::Nothing), "nothing to confirm");
    }

    #[test]
    fn a_stale_listing_and_an_unlisted_key_are_ignored() {
        let mut card = listed();
        let _ = card.apply(AgentCardMessage::Listed(0, Vec::new()));
        assert!(
            card.listing
                .as_ref()
                .is_some_and(|(_, agents)| agents.len() == 1)
        );
        let blob = vec![9];
        let _ = card.apply(AgentCardMessage::AskRemove { place: 1, blob });
        assert!(card.question.is_none());
        card.set_source(AgentSource::Paths(Vec::new()));
        assert!(card.listing.is_none());
    }

    #[test]
    fn one_agent_failing_leaves_the_other_to_work_on() {
        let mut card = listed();
        let request = card.request;
        let failed = LoadedAgent {
            keys: Err(AgentOpError::Refused),
            ..agent(0)
        };
        let _ = card.apply(AgentCardMessage::Listed(request, vec![failed, agent(1)]));
        let blob = vec![1, 2];
        let _ = card.apply(AgentCardMessage::AskRemove { place: 0, blob });
        assert!(card.question.is_none());
        let blob = vec![1, 2];
        let _ = card.apply(AgentCardMessage::AskRemove { place: 1, blob });
        assert_eq!(card.question.as_ref().map(|asked| asked.place), Some(1));
    }
}
