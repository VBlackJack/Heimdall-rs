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

//! The SSH agent chip of the profile form, as the C# dialog's: which agent answers and how
//! many keys it holds, asked when an SSH form opens and again when the chip is clicked. The
//! same question brings the keys themselves, which the "Agent key" list of the profile form
//! and of the gateway dialog offers, and which "Refresh" asks again.
//!
//! The list is what the agents hold, never what a form chose: an answer changes no draft.

use heimdall_ssh::{AgentKey, AgentSurvey};

use super::{App, Dialog, Effect, Message};
use crate::profile_draft::DraftProtocol;
use crate::text::server_prompt_text;

/// What the agent chip knows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AgentChip {
    /// Not asked since the form opened.
    #[default]
    Unknown,
    /// Being asked.
    Surveying,
    /// The agents that answered, in the order their keys would be offered.
    Found(Vec<AgentSurvey>),
}

impl App {
    /// The agents sign-ins reach, as the settings say now.
    #[must_use]
    pub fn agent_source(&self) -> heimdall_ssh::AgentSource {
        self.ssh_options().agent
    }

    /// Applies a message about the profile form, then asks the agents when an SSH form
    /// opened and nothing is known of them yet.
    pub(super) fn profile_form_message(&mut self, message: Message) -> Vec<Effect> {
        // A form opening asks again: an agent may have started, or a key been loaded. The
        // gateway dialog opened from a session's form shows what that form was told.
        let gateway_opening = matches!(message, Message::NewGateway | Message::EditGateway(_))
            && !matches!(self.dialog, Some(Dialog::EditProfile { .. }));
        if gateway_opening || matches!(message, Message::NewProfile | Message::EditProfile(_)) {
            self.forget_agents();
        }
        self.certificate_chip_form_opened(&message);
        self.profile_message(message);
        let mut effects = Vec::new();
        if self.agent_chip == AgentChip::Unknown && self.agent_key_list_shown() {
            effects.extend(self.survey_agents());
        }
        effects
    }

    /// Applies a message about the agent chip.
    pub(super) fn agent_chip_message(&mut self, message: Message) -> Vec<Effect> {
        match message {
            Message::RefreshAgents if self.agent_chip != AgentChip::Surveying => {
                self.survey_agents()
            }
            Message::AgentsSurveyed(generation, found) => {
                if generation == self.agent_survey_generation {
                    self.agent_chip = AgentChip::Found(found);
                }
                Vec::new()
            }
            Message::AgentKeysListed(generation, keys) => {
                self.agent_keys_listed(generation, keys);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// What the agent chip knows.
    #[must_use]
    pub fn agent_chip(&self) -> &AgentChip {
        &self.agent_chip
    }

    /// The keys the agents held when last asked.
    #[must_use]
    pub fn agent_keys(&self) -> &[AgentKey] {
        &self.agent_keys
    }

    /// The number of the survey now awaited.
    #[must_use]
    pub fn agent_generation(&self) -> u64 {
        self.agent_survey_generation
    }

    /// Asks the agents anew for a form opened by another message than the form's own.
    pub(super) fn agent_form_opened(&mut self) -> Vec<Effect> {
        self.forget_agents();
        if self.agent_key_list_shown() {
            self.survey_agents()
        } else {
            Vec::new()
        }
    }

    /// What the agents were asked is no longer so, nor what they have yet to answer.
    pub(super) fn forget_agents(&mut self) {
        self.agent_survey_generation += 1;
        self.agent_chip = AgentChip::Unknown;
        self.agent_keys.clear();
    }

    /// Takes the keys a survey brought, which comes before its [`Message::AgentsSurveyed`].
    /// Dropped when the form that asked is closed, or when another survey was started since,
    /// whose answer is the one to show, whichever comes first.
    fn agent_keys_listed(&mut self, generation: u64, keys: Vec<AgentKey>) {
        let form_open = matches!(
            self.dialog,
            Some(Dialog::EditProfile { .. } | Dialog::EditGateway { .. })
        );
        if !form_open || generation != self.agent_survey_generation {
            return;
        }
        self.agent_keys = keys
            .into_iter()
            .map(|key| AgentKey {
                comment: server_prompt_text(&key.comment),
                ..key
            })
            .collect();
    }

    fn survey_agents(&mut self) -> Vec<Effect> {
        self.agent_chip = AgentChip::Surveying;
        self.agent_survey_generation += 1;
        vec![Effect::SurveyAgents(
            self.ssh_options().agent,
            self.agent_survey_generation,
        )]
    }

    /// Whether the open form signs in with SSH, which an agent can serve: the gateway
    /// dialog, or the profile form on an SSH or SFTP profile.
    fn agent_key_list_shown(&self) -> bool {
        match &self.dialog {
            Some(Dialog::EditGateway { .. }) => true,
            Some(Dialog::EditProfile { draft, .. }) => {
                draft.protocol_chosen
                    && matches!(draft.protocol, DraftProtocol::Ssh | DraftProtocol::Sftp)
            }
            _ => false,
        }
    }
}
