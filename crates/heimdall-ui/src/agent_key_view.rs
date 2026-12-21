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

//! The "Agent key" list of the profile form and of the gateway dialog, as the C# dialogs':
//! any key of the agent, each key the agents hold, and the chosen key when none of them
//! holds it now, which stays chosen.

use heimdall_app::Message as AppMessage;
use heimdall_ssh::AgentKey;
use iced::widget::{Text, button, column, pick_list, row, text};
use iced::{Element, Length};

use crate::dialog_parts;
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// An entry of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentKeyChoice {
    /// The fingerprint the sign-in is limited to; `None` for any key.
    pub fingerprint: Option<String>,
    /// What the list says of it.
    pub label: String,
}

impl std::fmt::Display for AgentKeyChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// The entries of the list and the one selected, for the keys the agents hold and the key
/// `chosen`, which is listed even when none of them holds it.
#[must_use]
pub fn choices(keys: &[AgentKey], chosen: Option<&str>) -> (Vec<AgentKeyChoice>, AgentKeyChoice) {
    let any = AgentKeyChoice {
        fingerprint: None,
        label: fl!("ui-agent-key-any"),
    };
    let mut entries = vec![any.clone()];
    entries.extend(keys.iter().map(|key| {
        let comment = if key.comment.trim().is_empty() {
            fl!("ui-agent-key-no-comment")
        } else {
            key.comment.clone()
        };
        AgentKeyChoice {
            fingerprint: Some(key.fingerprint.clone()),
            label: fl!(
                "ui-agent-key-item",
                comment = comment,
                kind = key.key_type.clone(),
                fingerprint = key.fingerprint.clone()
            ),
        }
    }));
    let Some(chosen) = chosen else {
        return (entries, any);
    };
    let selected = entries
        .iter()
        .find(|entry| entry.fingerprint.as_deref() == Some(chosen))
        .cloned();
    let selected = selected.unwrap_or_else(|| {
        let missing = AgentKeyChoice {
            fingerprint: Some(chosen.to_owned()),
            label: fl!("ui-agent-key-not-loaded", fingerprint = chosen.to_owned()),
        };
        entries.push(missing.clone());
        missing
    });
    (entries, selected)
}

/// What the list is drawn from.
pub(crate) struct AgentKeyList<'a> {
    /// The label over it, in the dialog's own style.
    pub label: Text<'a>,
    /// The keys the agents held when last asked.
    pub keys: &'a [AgentKey],
    /// The key chosen.
    pub chosen: Option<&'a str>,
    /// The agents are being asked: "Refresh" waits.
    pub asking: bool,
    /// Agent forwarding is on, which hands the server every key of the agent.
    pub forwarding: bool,
}

/// The list with "Refresh", then, while a key is chosen, what that does and, with agent
/// forwarding, what it does not.
pub(crate) fn view(list: AgentKeyList<'_>) -> Element<'_, Message> {
    let (entries, selected) = choices(list.keys, list.chosen);
    let mut field = column![
        list.label,
        row![
            pick_list(entries, Some(selected), |choice: AgentKeyChoice| {
                Message::App(AppMessage::ChooseAgentKey(choice.fingerprint))
            })
            .style(styles::pick_list)
            .menu_style(styles::menu)
            .width(Length::Fill),
            button(text(fl!("ui-agent-key-refresh")).size(font_size::CAPTION))
                .style(styles::subtle)
                .on_press_maybe((!list.asking).then_some(Message::App(AppMessage::RefreshAgents))),
        ]
        .spacing(spacing::SM)
        .align_y(iced::Alignment::Center),
    ]
    .spacing(spacing::XS);
    if list.chosen.is_some() {
        field = field.push(dialog_parts::hint(fl!("ui-agent-key-hint")));
        if list.forwarding {
            field = field.push(
                text(fl!("ui-agent-key-forwarding-warning"))
                    .size(font_size::CAPTION)
                    .style(styles::error_text),
            );
        }
    }
    field.into()
}
