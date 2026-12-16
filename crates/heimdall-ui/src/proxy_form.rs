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

//! The "Outbound proxy" card of an SSH session's form and of a gateway's dialog, as the C#
//! group of that name: the type, the host and port, an account and its password. Its
//! password is typed into the form and kept in the vault, never in the profile file.

use std::fmt;

use heimdall_app::Message as AppMessage;
use heimdall_app::profile_draft::{ProfileChoice, ProfileField, SavedSecret};
use heimdall_app::proxy_draft::ProxyDraft;
use heimdall_core::proxy::ProxyType;
use iced::Element;
use iced::widget::{button, column, container, pick_list, row, text};

use crate::dialog_parts;
use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::tokens::{font_size, spacing};

/// Width of the type list and of the port field.
const SHORT_FIELD_WIDTH: f32 = 180.0;

/// Where the card is drawn, which decides the messages its fields send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The session form.
    Profile,
    /// The gateway dialog.
    Gateway,
}

/// A type in the list, named as the C# list names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TypeChoice(ProxyType);

impl fmt::Display for TypeChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self.0 {
            ProxyType::None => fl!("ui-proxy-type-none"),
            ProxyType::Http => fl!("ui-proxy-type-http"),
            ProxyType::Socks4 => fl!("ui-proxy-type-socks4"),
            ProxyType::Socks4a => fl!("ui-proxy-type-socks4a"),
            ProxyType::Socks5 => fl!("ui-proxy-type-socks5"),
        })
    }
}

/// The label of one of the proxy's fields, and its placeholder.
#[must_use]
pub fn field_text(field: ProfileField) -> (String, String) {
    match field {
        ProfileField::ProxyHost => (fl!("ui-proxy-host"), String::new()),
        ProfileField::ProxyPort => (fl!("ui-proxy-port"), String::new()),
        ProfileField::ProxyUsername => (fl!("ui-proxy-username"), fl!("ui-profile-optional")),
        _ => (fl!("ui-proxy-password"), fl!("ui-profile-optional")),
    }
}

/// The card: the type; once one is chosen, the host and port, the account and its password,
/// and what the choice means.
///
/// `blocked` is why no password can be saved now, when none can: the field is then read
/// only, as the profile's own password field is.
#[must_use]
pub fn card(proxy: &ProxyDraft, place: Place, blocked: Option<String>) -> Element<'_, Message> {
    let submit = match place {
        Place::Profile => Message::SaveProfileForm,
        Place::Gateway => Message::SaveGatewayForm,
    };
    let input = move |field: ProfileField, secure: bool, enabled: bool| {
        let (label, placeholder) = field_text(field);
        let mut entry = styles::field(&placeholder, proxy.value(field))
            .style(styles::text_input)
            .id(iced::widget::Id::from(format!("proxy-{place:?}-{field:?}")))
            .secure(secure);
        if enabled {
            let submit = submit.clone();
            entry = entry
                .on_input(move |value| {
                    Message::App(match place {
                        Place::Profile => AppMessage::ProfileField { field, value },
                        Place::Gateway => AppMessage::GatewayField { field, value },
                    })
                })
                .on_submit(submit);
        }
        column![dialog_parts::label(label), entry].spacing(spacing::XS)
    };
    let mut card = column![
        dialog_parts::section(fl!("ui-proxy-title"), Some(fl!("ui-proxy-desc"))),
        column![
            dialog_parts::label(fl!("ui-proxy-type")),
            pick_list(
                ProxyType::ALL.map(TypeChoice).to_vec(),
                Some(TypeChoice(proxy.kind)),
                |TypeChoice(kind)| Message::App(AppMessage::ProfileChoice(
                    ProfileChoice::ProxyType(kind)
                )),
            )
            .style(styles::pick_list)
            .menu_style(styles::menu)
            .width(SHORT_FIELD_WIDTH),
        ]
        .spacing(spacing::XS),
    ]
    .spacing(spacing::MD);
    card = card.push(dialog_parts::hint(match place {
        Place::Profile => fl!("ui-proxy-hint-gateway"),
        Place::Gateway => fl!("ui-proxy-hint-nested"),
    }));
    if proxy.kind.is_none() {
        return card.into();
    }
    card = card
        .push(input(ProfileField::ProxyHost, false, true))
        .push(container(input(ProfileField::ProxyPort, false, true)).width(SHORT_FIELD_WIDTH))
        .push(input(ProfileField::ProxyUsername, false, true))
        .push(input(ProfileField::ProxyPassword, true, blocked.is_none()));
    match blocked {
        None if proxy.saved == SavedSecret::Saved => {
            card = card.push(
                row![
                    text(fl!("ui-proxy-password-saved")).size(font_size::CAPTION),
                    button(text(fl!("ui-proxy-password-clear")).size(font_size::CAPTION))
                        .style(styles::subtle)
                        .on_press(Message::App(AppMessage::ProfileChoice(
                            ProfileChoice::ProxyPasswordCleared
                        ))),
                ]
                .spacing(spacing::SM)
                .align_y(iced::Alignment::Center),
            );
        }
        Some(why) => {
            card = card.push(text(why).size(font_size::CAPTION));
        }
        None => {}
    }
    if matches!(proxy.kind, ProxyType::Socks4 | ProxyType::Socks4a) {
        card = card.push(dialog_parts::hint(fl!("ui-proxy-hint-socks4")));
    }
    card.into()
}

/// `network`, the Network tab of a session's form, with the proxy card after it when the
/// protocol has one.
#[must_use]
pub fn with_proxy<'a>(
    network: Element<'a, Message>,
    draft: &'a heimdall_app::profile_draft::ProfileDraft,
    blocked: Option<String>,
) -> Element<'a, Message> {
    if !draft.shows(ProfileField::ProxyHost) {
        return network;
    }
    column![network, card(&draft.proxy, Place::Profile, blocked)]
        .spacing(spacing::MD)
        .into()
}
