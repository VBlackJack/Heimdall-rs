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

//! The card that replaces one key by another on the server of the chosen session: it adds and
//! proves the new key, then asks before removing the old one. The application holds and runs
//! the replacement; this card only asks for it and shows where it is.

use std::path::PathBuf;

use heimdall_app::key_replacement::Outcome;
use heimdall_app::{
    Message as AppMessage, NotStarted, ReplacementFacts, ReplacementMessage, ReplacementView,
    TabId, visible_text,
};
use heimdall_core::tools::authorized_keys::replace::{Key, Refusal};
use heimdall_ssh::{Secret, StayingKey};
use iced::widget::{button, column, container, pick_list, row, text, text_input};
use iced::{Alignment, Element, Length, Task, window};

use super::{AgentChoice, AuthorizedKeysMessage, AuthorizedKeysPane};
use crate::file_dialog::FileDialog;
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// A listed key offered as the one to remove.
#[derive(Clone, PartialEq, Eq)]
pub struct OldChoice {
    label: String,
    key: Key,
}

impl std::fmt::Debug for OldChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OldChoice")
    }
}

impl std::fmt::Display for OldChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// What the card is told.
#[derive(Debug, Clone)]
pub enum ReplaceMessage {
    /// The key to remove was chosen.
    OldChosen(OldChoice),
    /// The path of the new private key changed.
    PathEdited(String),
    /// Its passphrase changed.
    PassphraseEdited(Secret),
    /// Choose the private key file.
    Browse,
    /// The file chosen, if any.
    Browsed(Option<PathBuf>),
    /// An agent's key was chosen as the new one.
    AgentChosen(AgentChoice),
    /// Ask whether to add and prove.
    Ask,
    /// Agreed: add and prove.
    Confirm,
    /// Not agreed.
    Cancel,
}

/// What the card holds. The passphrase goes when the replacement is asked for, or on lock.
#[derive(Default)]
pub(super) struct Replace {
    old: Option<OldChoice>,
    path: String,
    passphrase: String,
    agent: Option<AgentChoice>,
    asking: bool,
    view: ReplacementView,
    server: String,
    facts: ReplacementFacts,
}

// The path and the passphrase are not written to a log.
impl std::fmt::Debug for Replace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Replace")
    }
}

impl Replace {
    pub(super) fn gate(&mut self) {
        self.passphrase.clear();
        self.asking = false;
    }

    /// Forgets the key chosen to be removed: the session it was listed on is left.
    pub(super) fn session_left(&mut self) {
        self.old = None;
        self.asking = false;
    }

    fn staying(&self) -> Option<StayingKey> {
        if let Some(agent) = &self.agent {
            let key = heimdall_ssh::PublicKey::from_openssh(&agent.line.0).ok()?;
            return Some(StayingKey::Agent {
                fingerprint: heimdall_ssh::fingerprint(&key),
            });
        }
        let path = self.path.trim();
        (!path.is_empty()).then(|| StayingKey::File {
            path: PathBuf::from(path),
            passphrase: (!self.passphrase.is_empty()).then(|| Secret::new(self.passphrase.clone())),
        })
    }
}

fn app(message: ReplacementMessage) -> Message {
    Message::App(AppMessage::KeyReplacement(message))
}

impl AuthorizedKeysPane {
    /// What the application says of the replacement it holds.
    pub(crate) fn set_replacement(&mut self, view: &ReplacementView, server: &str) {
        self.replace.view = view.clone();
        server.clone_into(&mut self.replace.server);
    }

    /// What the application says beside it.
    pub(crate) fn set_replacement_facts(&mut self, facts: &ReplacementFacts) {
        self.replace.facts = facts.clone();
    }

    /// Asks for the new private key file, over the main window.
    pub(crate) fn browse_new_key(tab: TabId, main: Option<window::Id>) -> Task<Message> {
        let title = fl!("ui-tool-authkeys-replace-path");
        let done = move |path| {
            Self::send(
                tab,
                AuthorizedKeysMessage::Replace(ReplaceMessage::Browsed(path)),
            )
        };
        crate::shell::main_window_task(main).then(move |id| {
            let title = title.clone();
            let dialog = move || FileDialog::new().set_title(title.clone());
            let pick = match id {
                Some(id) => window::run(id, move |window| dialog().set_parent(window).pick_file()),
                None => Task::done(dialog().pick_file()),
            };
            pick.then(move |pick| Task::perform(async move { pick.await.ok().flatten() }, done))
        })
    }

    pub(super) fn replace_update(&mut self, tab: TabId, message: ReplaceMessage) -> Task<Message> {
        let replace = &mut self.replace;
        match message {
            ReplaceMessage::OldChosen(choice) => {
                replace.old = Some(choice);
                replace.asking = false;
            }
            ReplaceMessage::PathEdited(path) => {
                replace.path = path;
                replace.agent = None;
                replace.asking = false;
            }
            ReplaceMessage::PassphraseEdited(secret) => {
                secret.expose().clone_into(&mut replace.passphrase);
                replace.asking = false;
            }
            ReplaceMessage::Browsed(Some(path)) => {
                replace.path = path.display().to_string();
                replace.agent = None;
                replace.asking = false;
            }
            // The dialog is opened by the tools area, which knows the main window.
            ReplaceMessage::Browse | ReplaceMessage::Browsed(None) => {}
            ReplaceMessage::AgentChosen(choice) => {
                replace.agent = Some(choice);
                replace.path.clear();
                replace.passphrase.clear();
                replace.asking = false;
            }
            ReplaceMessage::Ask => {
                replace.asking = replace.old.is_some() && replace.staying().is_some();
            }
            ReplaceMessage::Cancel => replace.asking = false,
            ReplaceMessage::Confirm => {
                let request = std::mem::take(&mut replace.asking)
                    .then(|| Some((replace.old.clone()?, replace.staying()?)))
                    .flatten();
                let session = self.selected;
                if let (Some((old, staying)), Some(session)) = (request, session) {
                    replace.passphrase.clear();
                    return Task::done(app(ReplacementMessage::Start {
                        tab: session,
                        old: old.key,
                        staying,
                    }));
                }
            }
        }
        let _ = tab;
        Task::none()
    }

    /// The card, once a session's keys are listed or a replacement has something to say.
    pub(super) fn replace_card(&self, tab: TabId) -> Option<Element<'_, Message>> {
        let send = move |message| Self::send(tab, AuthorizedKeysMessage::Replace(message));
        let choices = self.old_choices();
        if choices.is_empty() && self.replace.view == ReplacementView::Idle {
            return None;
        }
        let mut card = column![super::super::field_label(fl!(
            "ui-tool-authkeys-replace-title"
        ))]
        .spacing(spacing::SM);
        let free = matches!(
            self.replace.view,
            ReplacementView::Idle | ReplacementView::Stopped(_) | ReplacementView::Ended(_)
        );
        if free && !choices.is_empty() {
            card = card.push(self.replace_form(tab, choices));
        }
        if self.replace.asking && free {
            card = card.push(question(
                add_question(self.selected_label(), &self.chosen_fingerprint()),
                fl!("ui-tool-authkeys-replace-add-confirm"),
                send(ReplaceMessage::Confirm),
                send(ReplaceMessage::Cancel),
            ));
        }
        if let Some(said) = self.replacement_words() {
            card = card.push(said);
        }
        Some(
            container(card)
                .padding(spacing::MD)
                .style(styles::card)
                .into(),
        )
    }

    fn old_choices(&self) -> Vec<OldChoice> {
        let Some(list) = &self.list else {
            return Vec::new();
        };
        let mut choices: Vec<OldChoice> = Vec::new();
        for entry in &list.entries {
            let key = Key {
                key_type: entry.key_type.clone(),
                key_base64: entry.key_base64.clone(),
            };
            if choices.iter().any(|known| known.key == key) {
                continue;
            }
            choices.push(OldChoice {
                label: format!("{} {}", entry.fingerprint, visible_text(&entry.comment)),
                key,
            });
        }
        choices
    }

    /// The fingerprint of the key chosen to be removed.
    fn chosen_fingerprint(&self) -> String {
        self.replace
            .old
            .as_ref()
            .and_then(|old| {
                let line = format!("{} {}", old.key.key_type, old.key.key_base64);
                heimdall_ssh::PublicKey::from_openssh(&line).ok()
            })
            .map(|key| heimdall_ssh::fingerprint(&key))
            .unwrap_or_default()
    }

    fn selected_label(&self) -> String {
        self.shells
            .iter()
            .find(|shell| Some(shell.tab) == self.selected)
            .map(|shell| {
                format!(
                    "{} ({})",
                    visible_text(&shell.name),
                    visible_text(shell.connection.account().unwrap_or_default())
                )
            })
            .unwrap_or_default()
    }

    fn replace_form(&self, tab: TabId, choices: Vec<OldChoice>) -> Element<'_, Message> {
        let send = move |message| Self::send(tab, AuthorizedKeysMessage::Replace(message));
        let old = pick_list(choices, self.replace.old.clone(), move |choice| {
            send(ReplaceMessage::OldChosen(choice))
        })
        .placeholder(fl!("ui-tool-authkeys-replace-old"))
        .style(styles::pick_list)
        .width(Length::Fill);
        let path = text_input(
            fl!("ui-tool-authkeys-replace-path").as_str(),
            &self.replace.path,
        )
        .on_input(move |value| send(ReplaceMessage::PathEdited(value)))
        .padding(super::super::INPUT_PADDING)
        .size(font_size::BODY);
        let passphrase = text_input(
            fl!("ui-tool-authkeys-replace-passphrase").as_str(),
            &self.replace.passphrase,
        )
        .secure(true)
        .on_input(move |value| send(ReplaceMessage::PassphraseEdited(Secret::new(value))))
        .padding(super::super::INPUT_PADDING)
        .size(font_size::BODY);
        let mut agent = row![
            super::super::action_button(
                fl!("ui-tool-authkeys-replace-browse"),
                false,
                Some(send(ReplaceMessage::Browse)),
            ),
            super::super::action_button(
                fl!("ui-tool-authkeys-agent"),
                false,
                Some(Self::send(tab, AuthorizedKeysMessage::ListAgentKeys)),
            ),
        ]
        .spacing(spacing::SM)
        .align_y(Alignment::Center);
        if let Some(keys) = &self.agent_keys
            && !keys.is_empty()
        {
            agent = agent.push(
                pick_list(keys.clone(), self.replace.agent.clone(), move |choice| {
                    send(ReplaceMessage::AgentChosen(choice))
                })
                .placeholder(fl!("ui-tool-authkeys-agent-choose"))
                .style(styles::pick_list)
                .width(Length::Fill),
            );
        }
        let ready = self.replace.old.is_some() && self.replace.staying().is_some();
        column![
            old,
            path,
            passphrase,
            agent,
            super::super::action_button(
                fl!("ui-tool-authkeys-replace-start"),
                true,
                ready.then(|| send(ReplaceMessage::Ask)),
            ),
        ]
        .spacing(spacing::SM)
        .into()
    }

    /// Where the application's replacement is, in words, with what can be done.
    fn replacement_words(&self) -> Option<Element<'_, Message>> {
        let server = self.replace.server.clone();
        let dismiss = app(ReplacementMessage::Dismiss);
        let (said, bad) = match &self.replace.view {
            ReplacementView::Idle => return None,
            ReplacementView::Preparing => {
                return Some(plain(fl!(
                    "ui-tool-authkeys-replace-preparing",
                    server = server
                )));
            }
            ReplacementView::Removing => {
                return Some(plain(fl!(
                    "ui-tool-authkeys-replace-removing",
                    server = server
                )));
            }
            ReplacementView::Asking {
                files,
                old_accepted,
            } => {
                let said = removal_question(server, files, *old_accepted, &self.replace.facts);
                return Some(question(
                    said,
                    fl!("ui-tool-authkeys-replace-remove-confirm"),
                    app(ReplacementMessage::Confirm),
                    dismiss,
                ));
            }
            ReplacementView::Stopped(why) => (
                after_stop(stopped_text(*why), self.replace.facts.key_added),
                true,
            ),
            ReplacementView::Ended(outcome) => {
                let (said, bad) = outcome_text(outcome);
                let stopped = !matches!(outcome, Outcome::Replaced { .. });
                (
                    after_stop(said, stopped && self.replace.facts.key_added),
                    bad,
                )
            }
        };
        let style = if bad { styles::error_text } else { text::base };
        Some(
            column![
                text(format!("{server}\n{said}"))
                    .size(font_size::BODY)
                    .style(style),
                button(text(fl!("ui-tool-authkeys-replace-close")).size(font_size::BODY))
                    .padding(super::super::PRIMARY_PADDING)
                    .style(styles::secondary)
                    .on_press(dismiss),
            ]
            .spacing(spacing::SM)
            .into(),
        )
    }
}

fn plain<'a>(said: String) -> Element<'a, Message> {
    text(said).size(font_size::BODY).into()
}

fn question<'a>(said: String, yes: String, agree: Message, no: Message) -> Element<'a, Message> {
    column![
        text(said).size(font_size::BODY),
        row![
            button(text(yes).size(font_size::BODY))
                .padding(super::super::PRIMARY_PADDING)
                .style(styles::danger)
                .on_press(agree),
            button(text(fl!("ui-tool-authkeys-cancel")).size(font_size::BODY))
                .padding(super::super::PRIMARY_PADDING)
                .style(styles::secondary)
                .on_press(no),
        ]
        .spacing(spacing::SM),
    ]
    .spacing(spacing::SM)
    .into()
}

/// Why the replacement did not reach the question; the old key is where it was.
pub(super) fn stopped_text(why: NotStarted) -> String {
    let why = match why {
        NotStarted::NoSession => fl!("ui-tool-authkeys-replace-no-session"),
        NotStarted::Add(error) => super::error_text(error),
        NotStarted::NoAnswer => fl!("ui-tool-authkeys-replace-no-answer"),
        NotStarted::KeyNotAvailable => fl!("ui-tool-authkeys-replace-key-unavailable"),
        NotStarted::AnyoneLetIn => fl!("ui-tool-authkeys-replace-anyone"),
        NotStarted::Refused => fl!("ui-tool-authkeys-replace-refused"),
        NotStarted::SecondFactor => fl!("ui-tool-authkeys-replace-second-factor"),
        NotStarted::Removal(refusal) => refusal_text(refusal),
        NotStarted::PolicyRefused => fl!("ui-tool-authkeys-replace-policy-refused"),
        NotStarted::PolicyUnusable(reason) => crate::texts::policy_refusal(reason),
        NotStarted::PolicyMissing => fl!("ui-tool-authkeys-replace-policy-missing"),
        NotStarted::PolicyChanged => fl!("ui-tool-authkeys-replace-policy-changed"),
    };
    fl!("ui-tool-authkeys-replace-not-removed", why = why)
}

fn refusal_text(refusal: Refusal) -> String {
    match refusal {
        Refusal::FilesNotRead => fl!("ui-tool-authkeys-replace-files-not-read"),
        Refusal::StayingAbsent => fl!("ui-tool-authkeys-replace-new-absent"),
        Refusal::StayingHasOptions => fl!("ui-tool-authkeys-replace-new-options"),
        Refusal::TargetAbsent => fl!("ui-tool-authkeys-replace-old-absent"),
        Refusal::SameKey => fl!("ui-tool-authkeys-replace-same-key"),
        Refusal::CertAuthority => fl!("ui-tool-authkeys-replace-authority"),
        Refusal::Changed => fl!("ui-tool-authkeys-replace-changed"),
        Refusal::Symlink => fl!("ui-tool-authkeys-replace-symlink"),
        Refusal::Unsafe => fl!("ui-tool-authkeys-replace-unsafe"),
        Refusal::NoTool => fl!("ui-tool-authkeys-replace-no-tool"),
        Refusal::Failed => fl!("ui-tool-authkeys-replace-failed"),
        Refusal::OtherServer => fl!("ui-tool-authkeys-replace-other-server"),
        Refusal::Unreadable => fl!("ui-tool-authkeys-replace-unreadable"),
    }
}

/// How the removal ended, and whether that is to be shown as a failure.
pub(super) fn outcome_text(outcome: &Outcome) -> (String, bool) {
    let names = |names: &[String]| visible_text(&names.join(", "));
    match outcome {
        Outcome::Replaced {
            revoked,
            originals_left,
        } => {
            let mut said = if *revoked {
                fl!("ui-tool-authkeys-replace-revoked")
            } else {
                fl!("ui-tool-authkeys-replace-removed")
            };
            if !originals_left.is_empty() {
                said.push('\n');
                said.push_str(&fl!(
                    "ui-tool-authkeys-replace-originals-left",
                    count = originals_left.len(),
                    files = names(originals_left)
                ));
            }
            (said, false)
        }
        Outcome::Refused(refusal) => (
            fl!(
                "ui-tool-authkeys-replace-not-removed",
                why = refusal_text(*refusal)
            ),
            true,
        ),
        Outcome::PutBack => (fl!("ui-tool-authkeys-replace-put-back"), true),
        Outcome::NotPutBack { originals } => (
            fl!(
                "ui-tool-authkeys-replace-not-put-back",
                count = originals.len(),
                files = names(originals)
            ),
            true,
        ),
        Outcome::Unknown { originals } => (
            fl!(
                "ui-tool-authkeys-replace-unknown",
                count = originals.len(),
                files = names(originals)
            ),
            true,
        ),
        Outcome::UnknownByPolicy { originals, reason } => {
            let mut said = fl!(
                "ui-tool-authkeys-replace-unknown",
                count = originals.len(),
                files = names(originals)
            );
            add_line(&mut said, &crate::texts::error(reason));
            (said, true)
        }
    }
}

/// Adds `line` under `said`.
fn add_line(said: &mut String, line: &str) {
    said.push('\n');
    said.push_str(line);
}

/// The question before the new key is added, naming the old one by its fingerprint.
fn add_question(server: String, old: &str) -> String {
    let mut said = fl!("ui-tool-authkeys-replace-add-question", server = server);
    add_line(
        &mut said,
        &fl!("ui-tool-authkeys-replace-old-key", key = old),
    );
    said
}

/// The question before the old key is removed, with what the removal does not cover.
fn removal_question(
    server: String,
    files: &[String],
    old_accepted: bool,
    facts: &ReplacementFacts,
) -> String {
    let mut said = fl!(
        "ui-tool-authkeys-replace-remove-question",
        server = server,
        count = files.len(),
        files = visible_text(&files.join(", "))
    );
    let old = facts.old_key.as_str();
    add_line(
        &mut said,
        &fl!("ui-tool-authkeys-replace-old-key", key = old),
    );
    if !old_accepted {
        add_line(&mut said, &fl!("ui-tool-authkeys-replace-old-not-accepted"));
    }
    if facts.files_assumed {
        add_line(&mut said, &fl!("ui-tool-authkeys-replace-files-assumed"));
    }
    add_line(&mut said, &fl!("ui-tool-authkeys-replace-profiles"));
    add_line(&mut said, &fl!("ui-tool-authkeys-replace-certificate"));
    said
}

/// `said` of a replacement that stopped, and whether the new key stays.
fn after_stop(mut said: String, key_added: bool) -> String {
    if key_added {
        add_line(&mut said, &fl!("ui-tool-authkeys-replace-key-stays"));
    }
    said
}

#[cfg(test)]
mod tests;
