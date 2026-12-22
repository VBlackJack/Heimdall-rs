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
use crate::ellipsis::ELLIPSIS;
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};
use crate::trusted_keys_view::SSH_FINGERPRINT_SHOWN;

/// An entry of the list.
#[derive(Debug, Clone)]
pub struct AgentKeyChoice {
    /// The fingerprint the sign-in is limited to; `None` for any key.
    pub fingerprint: Option<String>,
    /// What the list says of it.
    pub label: String,
}

/// By the fingerprint alone: the closed list says less of a key than its entry, which must
/// still be the one chosen.
impl PartialEq for AgentKeyChoice {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}

impl Eq for AgentKeyChoice {}

impl std::fmt::Display for AgentKeyChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// `value` cut as the trusted keys page cuts an SSH fingerprint: the list, closed, is one
/// line high and draws a longer label on two clipped lines.
fn short(value: &str) -> String {
    if value.chars().count() > SSH_FINGERPRINT_SHOWN {
        value
            .chars()
            .take(SSH_FINGERPRINT_SHOWN)
            .chain(ELLIPSIS.chars())
            .collect()
    } else {
        value.to_owned()
    }
}

/// The type of a key as `ssh-keygen` names it, from its algorithm `key_type`, with the curve
/// of an ECDSA key.
fn short_kind(key_type: &str) -> String {
    let kind = match key_type {
        "ssh-ed25519" => "ED25519",
        "ssh-rsa" => "RSA",
        "ssh-dss" => "DSA",
        "ecdsa-sha2-nistp256" => "ECDSA-256",
        "ecdsa-sha2-nistp384" => "ECDSA-384",
        "ecdsa-sha2-nistp521" => "ECDSA-521",
        "sk-ssh-ed25519@openssh.com" => "ED25519-SK",
        "sk-ecdsa-sha2-nistp256@openssh.com" => "ECDSA-SK",
        other => return short(other),
    };
    kind.to_owned()
}

/// The comment of `key`, or that it has none.
fn comment_of(key: &AgentKey) -> String {
    if key.comment.trim().is_empty() {
        fl!("ui-agent-key-no-comment")
    } else {
        key.comment.clone()
    }
}

/// The entries of the list and the one selected, for the keys the agents hold and the key
/// `chosen`, which is listed even when none of them holds it. An entry starts with the
/// fingerprint and ends with the comment, so that a comment cannot pass for another key;
/// the selected one, drawn in the closed list, leaves the comment out.
#[must_use]
pub fn choices(keys: &[AgentKey], chosen: Option<&str>) -> (Vec<AgentKeyChoice>, AgentKeyChoice) {
    let any = AgentKeyChoice {
        fingerprint: None,
        label: fl!("ui-agent-key-any"),
    };
    let mut entries = vec![any.clone()];
    entries.extend(keys.iter().map(|key| AgentKeyChoice {
        fingerprint: Some(key.fingerprint.clone()),
        label: fl!(
            "ui-agent-key-item",
            fingerprint = short(&key.fingerprint),
            kind = short_kind(&key.key_type),
            comment = comment_of(key)
        ),
    }));
    let Some(chosen) = chosen else {
        return (entries, any);
    };
    let held = keys.iter().find(|key| key.fingerprint == chosen);
    let selected = AgentKeyChoice {
        fingerprint: Some(chosen.to_owned()),
        label: match held {
            Some(key) => fl!(
                "ui-agent-key-item-short",
                fingerprint = short(chosen),
                kind = short_kind(&key.key_type)
            ),
            None => short(chosen),
        },
    };
    if held.is_none() {
        entries.push(selected.clone());
    }
    (entries, selected)
}

/// A line under the list about the chosen key, wrapped even inside a word: a comment and a
/// fingerprint may hold no space.
fn detail<'a>(said: String) -> Text<'a> {
    dialog_parts::hint(said).wrapping(text::Wrapping::WordOrGlyph)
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

/// The list with "Refresh", then, while a key is chosen, its whole fingerprint and comment,
/// or that no agent holds it, what choosing it does and, with agent forwarding, what it does
/// not.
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
    if let Some(chosen) = list.chosen {
        let held = list.keys.iter().find(|key| key.fingerprint == chosen);
        // The fingerprint first: a comment written as one must not stand where it is read.
        field = field.push(detail(chosen.to_owned()));
        field = field.push(detail(match held {
            Some(key) => comment_of(key),
            None => fl!("ui-agent-key-not-loaded"),
        }));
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
