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

//! A shell tab's port forwards, beside its terminal: the C# "Add session port forward"
//! dialog and the rows of its forwards, each closed on its own.

use heimdall_app::session_forward::{
    ForwardFailure, ForwardField, ForwardMode, ForwardProblem, ForwardSpec, ForwardState, PORT_MAX,
    PORT_MIN, SessionForward, SessionForwards,
};
use heimdall_app::{ForwardMessage, Message as AppMessage, TabId};
use iced::widget::{Column, button, column, container, radio, row, space, text, tooltip};
use iced::{Alignment, Element, Length};

use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::texts;
use crate::tokens::{font_size, spacing};

/// Width of the panel.
const PANEL_WIDTH: f32 = 300.0;

/// The address every forward listens on, said beside its port: the loopback address, as the
/// C# restricts every hot forward to it.
const LOOPBACK: &str = "127.0.0.1";

fn forward(message: ForwardMessage) -> Message {
    Message::App(AppMessage::Forward(message))
}

/// The sentence for what refused or stopped a forward.
#[must_use]
pub fn failure_text(failure: &ForwardFailure) -> String {
    match failure {
        ForwardFailure::Form(ForwardProblem::Port) => {
            fl!("ui-forward-problem-port", min = PORT_MIN, max = PORT_MAX)
        }
        ForwardFailure::Form(ForwardProblem::Host) => fl!("ui-forward-problem-host"),
        ForwardFailure::Form(ForwardProblem::LocalPortInUse(port)) => {
            let port = *port;
            fl!("ui-forward-problem-port-in-use", port = port)
        }
        ForwardFailure::Form(ForwardProblem::NotConnected) => {
            fl!("ui-forward-problem-not-connected")
        }
        ForwardFailure::Opening(error) => {
            fl!("ui-forward-failed", reason = texts::error(error))
        }
    }
}

/// What a row says of its forward: "127.0.0.1:8080 → db:5432", or the SOCKS5 proxy's port.
fn summary(spec: &ForwardSpec) -> String {
    match spec {
        ForwardSpec::Local {
            local_port,
            remote_host,
            remote_port,
        } => {
            let (port, remote) = (*local_port, *remote_port);
            fl!(
                "ui-forward-row-local",
                bind = LOOPBACK,
                port = port,
                host = remote_host.as_str(),
                remote = remote
            )
        }
        ForwardSpec::Socks { local_port } => {
            let port = *local_port;
            fl!("ui-forward-row-socks", bind = LOOPBACK, port = port)
        }
        // A kind this panel does not know cannot be listed: none is made.
        _ => String::new(),
    }
}

fn row_of(tab: TabId, entry: &SessionForward) -> Element<'_, Message> {
    let mut said = column![text(summary(&entry.spec)).size(font_size::CAPTION)];
    if let Some(label) = &entry.label {
        said = said.push(
            text(label.as_str())
                .size(font_size::CAPTION)
                .style(text::secondary),
        );
    }
    if entry.state == ForwardState::Opening {
        said = said.push(
            text(fl!("ui-forward-opening"))
                .size(font_size::CAPTION)
                .style(text::secondary),
        );
    }
    row![
        said.width(Length::Fill),
        styles::tip(
            button(text(fl!("ui-tab-close-button")).size(font_size::CAPTION))
                .style(styles::subtle)
                .on_press(forward(ForwardMessage::Remove { tab, id: entry.id })),
            text(fl!("ui-forward-close-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Left,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip),
    ]
    .spacing(spacing::SM)
    .align_y(Alignment::Center)
    .into()
}

fn field(tab: TabId, label: String, value: &str, which: ForwardField) -> Element<'_, Message> {
    column![
        crate::dialog_parts::dialog_label(label),
        styles::field("", value)
            .on_input(move |value| forward(ForwardMessage::Field {
                tab,
                field: which,
                value
            }))
            .on_submit(forward(ForwardMessage::Add(tab))),
    ]
    .spacing(spacing::XS)
    .into()
}

/// The panel of `tab`'s forwards: what the session has open, then the form that adds one.
pub fn view(tab: TabId, forwards: &SessionForwards) -> Element<'_, Message> {
    let open = forwards.available();
    let mode = forwards.form.mode;
    let mut list = Column::new().spacing(spacing::XS);
    if forwards.entries.is_empty() {
        list = list.push(
            text(fl!("ui-forward-empty"))
                .size(font_size::CAPTION)
                .style(text::secondary),
        );
    }
    for entry in &forwards.entries {
        list = list.push(row_of(tab, entry));
    }
    let mut panel = column![
        text(fl!("ui-forward-title"))
            .size(font_size::BODY)
            .font(styles::SEMIBOLD),
        crate::dialog_parts::hint(fl!("ui-forward-description")),
        list,
    ]
    .spacing(spacing::SM);
    if !open {
        panel = panel.push(text(fl!("ui-forward-session-closed")).style(styles::warning_text));
    }
    let choose = |which: ForwardMode, label: String| {
        radio(label, which, Some(mode), move |mode| {
            forward(ForwardMessage::Mode { tab, mode })
        })
        .style(styles::radio)
        .size(font_size::BODY)
    };
    let local_label = if mode == ForwardMode::Socks {
        fl!("ui-forward-socks-port-label")
    } else {
        fl!("ui-forward-local-port-label")
    };
    panel = panel
        .push(
            column![
                choose(ForwardMode::Local, fl!("ui-forward-mode-local")),
                choose(ForwardMode::Socks, fl!("ui-forward-mode-socks")),
            ]
            .spacing(spacing::XS),
        )
        .push(field(
            tab,
            local_label,
            &forwards.form.local_port,
            ForwardField::LocalPort,
        ));
    if mode == ForwardMode::Local {
        panel = panel
            .push(field(
                tab,
                fl!("ui-forward-remote-host-label"),
                &forwards.form.remote_host,
                ForwardField::RemoteHost,
            ))
            .push(field(
                tab,
                fl!("ui-forward-remote-port-label"),
                &forwards.form.remote_port,
                ForwardField::RemotePort,
            ));
    }
    panel = panel
        .push(field(
            tab,
            fl!("ui-forward-label-label"),
            &forwards.form.label,
            ForwardField::Label,
        ))
        .push(crate::dialog_parts::hint(fl!("ui-forward-loopback-note")));
    if let Some(problem) = &forwards.problem {
        panel = panel.push(crate::dialog_parts::error(failure_text(problem)));
    }
    panel = panel
        .push(
            button(text(fl!("ui-forward-add-button")))
                .style(styles::primary)
                .on_press_maybe(open.then(|| forward(ForwardMessage::Add(tab)))),
        )
        .push(crate::dialog_parts::hint(fl!("ui-forward-lifetime")));
    container(styles::scroll(panel.padding(spacing::SM)))
        .width(PANEL_WIDTH)
        .height(Length::Fill)
        .style(styles::panel)
        .into()
}

/// The slim bar under a shell's terminal that shows or hides the panel, its count of
/// forwards on it.
pub fn bar<'a>(tab: TabId, forwards: &SessionForwards) -> Element<'a, Message> {
    row![
        space::horizontal(),
        styles::tip(
            button(
                text(fl!("ui-forward-toggle", count = forwards.entries.len()))
                    .size(font_size::CAPTION)
            )
            .style(styles::subtle)
            .on_press(forward(ForwardMessage::Toggle(tab))),
            text(fl!("ui-forward-toggle-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Top,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip),
    ]
    .align_y(Alignment::Center)
    .into()
}
