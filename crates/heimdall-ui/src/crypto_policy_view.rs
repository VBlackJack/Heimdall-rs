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

//! The "Crypto policy" list of the profile form and of the gateway dialog, with what the
//! choice shown means beside the global level.

use std::fmt;

use heimdall_app::crypto_draft::{CryptoChoice, CryptoDraft, GlobalLevel};
use heimdall_app::profile_draft::{ProfileDraft, ProfileToggle};
use heimdall_app::{Message as AppMessage, SettingsMessage, server_text};
use heimdall_core::profile::SshMode;
use heimdall_core::ssh_policy::{CryptoPolicy, PolicyChoice, Refusal, SshPolicy, Unusable};
use iced::widget::{button, column, pick_list, text};
use iced::{Element, Length};

use crate::dialog_parts::{self, Severity};
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::texts;
use crate::tokens::{font_size, spacing};

/// An entry of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice(pub CryptoChoice);

/// The entries a user can choose.
const OFFERED: [Choice; 4] = [
    Choice(CryptoChoice::Inherit),
    Choice(CryptoChoice::Standard),
    Choice(CryptoChoice::Strict),
    Choice(CryptoChoice::Legacy),
];

impl fmt::Display for Choice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self.0 {
            CryptoChoice::Inherit => fl!("ui-ssh-policy-inherit"),
            CryptoChoice::Standard => fl!("ui-ssh-policy-standard"),
            CryptoChoice::Strict => fl!("ui-ssh-policy-strict"),
            CryptoChoice::Legacy => fl!("ui-ssh-policy-legacy"),
            // Never listed: a value nobody knows is said under the list.
            CryptoChoice::Unreadable => String::new(),
        })
    }
}

/// A caption in the colour of a warning.
fn warning<'a>(said: String) -> Element<'a, Message> {
    text(said)
        .size(font_size::CAPTION)
        .style(styles::error_text)
        .into()
}

fn unknown(value: &str) -> String {
    fl!("ui-ssh-policy-unknown", value = server_text(value))
}

/// The list, then what is to be known of the choice shown; `ticked` is the box for old
/// algorithms the list stands for.
fn list<'a>(
    label: iced::widget::Text<'a>,
    draft: &CryptoDraft,
    ticked: bool,
) -> iced::widget::Column<'a, Message> {
    let mut field = column![label].spacing(spacing::XS);
    // The other fields of the form are still saved.
    if let Some(reason) = draft.unusable {
        return field.push(warning(texts::policy_refusal(Refusal::File(reason))));
    }
    let selected = (draft.choice != CryptoChoice::Unreadable).then_some(Choice(draft.choice));
    field = field.push(
        pick_list(OFFERED.to_vec(), selected, |Choice(choice)| {
            Message::App(AppMessage::ChooseCryptoPolicy(choice))
        })
        .style(styles::pick_list)
        .menu_style(styles::menu)
        .width(Length::Fill),
    );
    match (draft.choice, draft.global) {
        (CryptoChoice::Unreadable, _) => field = field.push(warning(unknown(&draft.own_value))),
        (CryptoChoice::Inherit, GlobalLevel::Unreadable) => {
            field = field.push(warning(unknown(&draft.global_value)));
        }
        (CryptoChoice::Inherit, global) => {
            let level = Choice(match global {
                GlobalLevel::Strict => CryptoChoice::Strict,
                GlobalLevel::Legacy => CryptoChoice::Legacy,
                GlobalLevel::Standard | GlobalLevel::Unreadable => CryptoChoice::Standard,
            });
            field = field.push(dialog_parts::hint(fl!(
                "ui-ssh-policy-global-level",
                level = level.to_string()
            )));
        }
        _ => {}
    }
    if draft.weaker() {
        field = field.push(warning(fl!("ui-ssh-policy-weaker")));
    }
    if draft.box_ignored(ticked) {
        field = field.push(warning(fl!("ui-ssh-policy-box-ignored")));
    }
    field
}

/// The levels the global policy offers.
const GLOBAL: [Choice; 3] = [
    Choice(CryptoChoice::Standard),
    Choice(CryptoChoice::Strict),
    Choice(CryptoChoice::Legacy),
];

fn choice_of(level: CryptoPolicy) -> Choice {
    Choice(match level {
        CryptoPolicy::Standard => CryptoChoice::Standard,
        CryptoPolicy::StrictModern => CryptoChoice::Strict,
        CryptoPolicy::Legacy => CryptoChoice::Legacy,
    })
}

/// The settings row's entries, as it names them.
pub(crate) fn global_choices() -> Vec<String> {
    GLOBAL.iter().map(ToString::to_string).collect()
}

/// `level` as the lists name it.
pub(crate) fn global_label(level: CryptoPolicy) -> String {
    choice_of(level).to_string()
}

/// The settings row of the global policy: its list, or why the policy file cannot be used
/// and the way back to the default.
pub(crate) fn settings<'a>(
    label: String,
    policy: Result<&SshPolicy, Unusable>,
) -> iced::widget::Column<'a, Message> {
    let field =
        column![text(label).size(font_size::CAPTION).style(text::secondary)].spacing(spacing::XS);
    let policy = match policy {
        Ok(policy) => policy,
        Err(reason) => {
            return field
                .push(warning(texts::policy_refusal(Refusal::File(reason))))
                .push(
                    button(text(fl!("ui-ssh-policy-reset-button")))
                        .style(styles::secondary)
                        .on_press(Message::App(AppMessage::Settings(
                            SettingsMessage::ResetSshPolicy,
                        ))),
                );
        }
    };
    let (selected, unreadable) = match policy.global() {
        None => (Some(choice_of(CryptoPolicy::Standard)), None),
        Some(PolicyChoice::Known(level)) => (Some(choice_of(*level)), None),
        Some(PolicyChoice::Unreadable(value)) => (None, Some(value.to_string())),
    };
    let mut field = field.push(
        pick_list(GLOBAL.to_vec(), selected, |Choice(choice)| {
            let level = match choice {
                CryptoChoice::Strict => CryptoPolicy::StrictModern,
                CryptoChoice::Legacy => CryptoPolicy::Legacy,
                CryptoChoice::Inherit | CryptoChoice::Standard | CryptoChoice::Unreadable => {
                    CryptoPolicy::Standard
                }
            };
            Message::App(AppMessage::Settings(SettingsMessage::SshCryptoPolicy(
                level,
            )))
        })
        .style(styles::pick_list)
        .menu_style(styles::menu),
    );
    if let Some(value) = unreadable {
        field = field.push(warning(unknown(&value)));
    }
    field
}

/// What is lost and kept by a reset, then whether a copy of the file is kept.
fn reset_body(reason: Unusable) -> String {
    let copy = if reason == Unusable::Missing {
        fl!("ui-ssh-policy-reset-no-copy")
    } else {
        fl!("ui-ssh-policy-reset-copy")
    };
    format!("{}\n\n{copy}", fl!("ui-ssh-policy-reset-body"))
}

/// Said at start, with the way to the reset.
pub(crate) fn blocked<'a>(reason: Unusable) -> Element<'a, Message> {
    dialog_parts::choice_defaulting(
        Severity::Warning,
        fl!("ui-ssh-policy-blocked-title"),
        dialog_parts::body(texts::policy_refusal(Refusal::File(reason))),
        fl!("ui-ssh-policy-close"),
        fl!("ui-ssh-policy-reset-button"),
        false,
    )
}

/// The question before the reset.
pub(crate) fn reset_question<'a>(reason: Unusable, declines: bool) -> Element<'a, Message> {
    dialog_parts::question_defaulting(
        Severity::Danger,
        fl!("ui-ssh-policy-reset-question"),
        reset_body(reason),
        fl!("ui-ssh-policy-reset-button"),
        declines,
    )
}

/// The list of an SSH or SFTP profile's form.
pub(crate) fn profile(draft: &ProfileDraft) -> Element<'_, Message> {
    let ticked = draft.is_on(ProfileToggle::LegacyAlgorithms);
    let mut field = list(
        dialog_parts::label(fl!("ui-ssh-policy-label")),
        &draft.crypto,
        ticked,
    );
    if draft.ssh_mode == SshMode::External
        && draft.protocol == heimdall_app::profile_draft::DraftProtocol::Ssh
        && draft.crypto.effective(ticked) == Some(CryptoPolicy::StrictModern)
    {
        field = field.push(warning(fl!("ui-ssh-policy-putty-warning")));
    }
    field.into()
}

/// The list of the gateway dialog. A gateway has no box of its own, and its dialog no
/// warnings under the options: the old algorithms are said here.
pub(crate) fn gateway(draft: &CryptoDraft) -> Element<'_, Message> {
    let mut field = list(
        dialog_parts::dialog_label(fl!("ui-ssh-policy-label")),
        draft,
        false,
    );
    if draft.effective(false) == Some(CryptoPolicy::Legacy) {
        field = field.push(warning(fl!("ui-profile-legacy-algorithms-hint")));
    }
    field.into()
}
