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

use heimdall_app::session_crypto::{CryptoTone, crypto_tone, is_aead, is_post_quantum};
use heimdall_app::session_forward::{
    ForwardFailure, ForwardField, ForwardMode, ForwardProblem, ForwardSpec, ForwardState, PORT_MAX,
    PORT_MIN, SessionForward, SessionForwards,
};
use heimdall_app::{ForwardMessage, Message as AppMessage, TabId, server_text};
use heimdall_ssh::{Negotiated, WeakConnection};
use iced::advanced::layout::{self, Layout};
use iced::advanced::widget::{Operation, Tree};
use iced::advanced::{Clipboard, Shell, Widget, mouse, overlay, renderer};
use iced::widget::{Column, button, column, container, radio, row, space, text, tooltip};
use iced::{Alignment, Element, Event, Length, Rectangle, Size, Theme, Vector, touch};

use crate::i18n::fl;
use crate::shell::Message;
use crate::styles;
use crate::texts;
use crate::tokens::{font_size, spacing};

/// Width of the panel.
const PANEL_WIDTH: f32 = 300.0;

/// The address every forward listens on, said beside its port: the loopback address, as the
/// C# restricts every hot forward to it.
pub(crate) const LOOPBACK: &str = "127.0.0.1";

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

/// What a row says of its forward: "127.0.0.1:8080 → db:5432", the SOCKS5 proxy's port, or
/// the server's port and where its connections come to.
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
        ForwardSpec::Remote {
            remote_port,
            local_port,
        } => {
            let (remote, port) = (*remote_port, *local_port);
            fl!(
                "ui-forward-row-remote",
                remote = remote,
                bind = LOOPBACK,
                port = port
            )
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

/// The form that adds a forward: its kind, the fields that kind asks for, and the note on
/// where it listens.
fn form_fields(tab: TabId, forwards: &SessionForwards) -> Column<'_, Message> {
    let mode = forwards.form.mode;
    let choose = |which: ForwardMode, label: String| {
        radio(label, which, Some(mode), move |mode| {
            forward(ForwardMessage::Mode { tab, mode })
        })
        .style(styles::radio)
        .size(font_size::BODY)
    };
    let local_label = match mode {
        ForwardMode::Socks => fl!("ui-forward-socks-port-label"),
        ForwardMode::Remote => fl!("ui-forward-remote-target-port-label"),
        _ => fl!("ui-forward-local-port-label"),
    };
    let mut form = column![
        column![
            choose(ForwardMode::Local, fl!("ui-forward-mode-local")),
            choose(ForwardMode::Socks, fl!("ui-forward-mode-socks")),
            choose(ForwardMode::Remote, fl!("ui-forward-mode-remote")),
        ]
        .spacing(spacing::XS),
        field(
            tab,
            local_label,
            &forwards.form.local_port,
            ForwardField::LocalPort,
        ),
    ]
    .spacing(spacing::SM);
    if mode == ForwardMode::Local {
        form = form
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
    if mode == ForwardMode::Remote {
        // The server's port is typed after the one here, as the C# dialog.
        form = form.push(field(
            tab,
            fl!("ui-forward-remote-bind-port-label"),
            &forwards.form.remote_port,
            ForwardField::RemotePort,
        ));
    }
    form.push(field(
        tab,
        fl!("ui-forward-label-label"),
        &forwards.form.label,
        ForwardField::Label,
    ))
    // A remote forward listens on the server: the loopback note of the local listeners does
    // not apply to it, the server's own setting does.
    .push(crate::dialog_parts::hint(if mode == ForwardMode::Remote {
        fl!("ui-forward-gateway-ports-hint")
    } else {
        fl!("ui-forward-loopback-note")
    }))
}

/// The panel of `tab`'s forwards: what the session has open, then the form that adds one.
pub fn view(tab: TabId, forwards: &SessionForwards) -> Element<'_, Message> {
    let open = forwards.available();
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
    panel = panel.push(form_fields(tab, forwards));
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
    let shown = container(styles::scroll(panel.padding(spacing::SM)))
        .width(PANEL_WIDTH)
        .height(Length::Fill)
        .style(styles::panel);
    // A text field takes the press that focuses it, so the panel watches it from outside:
    // the keyboard is its fields', not the terminal's beside it.
    press_noted(shown.into(), Some(Message::ForwardsFocus(tab)))
}

/// `content`, publishing `message`, if any, for a press over it, taken inside or not.
pub(crate) fn press_noted(
    content: Element<'_, Message>,
    message: Option<Message>,
) -> Element<'_, Message> {
    Element::new(PressNoted { content, message })
}

/// `content`, publishing `message` for a press over it without taking the press: what is
/// inside (a field gaining the focus, a button) still gets it.
struct PressNoted<'a> {
    content: Element<'a, Message>,
    message: Option<Message>,
}

impl Widget<Message, Theme, iced::Renderer> for PressNoted<'_> {
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        if cursor.is_over(layout.bounds())
            && matches!(
                event,
                Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
                    | Event::Touch(touch::Event::FingerPressed { .. })
            )
            && let Some(message) = &self.message
        {
            shell.publish(message.clone());
        }
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, iced::Renderer>> {
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

/// The slim bar under a shell's terminal: what the session negotiated, then the button
/// that shows or hides the panel, its count of forwards on it.
pub fn bar<'a>(tab: TabId, forwards: &SessionForwards) -> Element<'a, Message> {
    let toggle = styles::tip(
        button(
            text(fl!("ui-forward-toggle", count = forwards.entries.len())).size(font_size::CAPTION),
        )
        .style(styles::subtle)
        .on_press(forward(ForwardMessage::Toggle(tab))),
        text(fl!("ui-forward-toggle-tooltip")).size(font_size::CAPTION),
        tooltip::Position::Top,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip);
    let mut bar = row![space::horizontal()]
        .spacing(spacing::SM)
        .align_y(Alignment::Center);
    if let Some(agreed) = negotiated(forwards) {
        bar = bar.push(crypto_button(tab, &agreed, forwards));
    }
    bar.push(toggle).into()
}

/// What the session negotiated, while it is there.
fn negotiated(forwards: &SessionForwards) -> Option<Negotiated> {
    forwards
        .available()
        .then_some(forwards.connection.as_ref())
        .flatten()
        .and_then(WeakConnection::negotiated)
}

/// The "Encryption" button: amber for a weak algorithm, green for a post-quantum key
/// exchange, its tooltip saying what was negotiated; a click copies that.
fn crypto_button<'a>(
    tab: TabId,
    agreed: &Negotiated,
    forwards: &SessionForwards,
) -> Element<'a, Message> {
    let tone = crypto_tone(agreed);
    let label = text(fl!("ui-session-crypto-button")).size(font_size::CAPTION);
    let label = match tone {
        CryptoTone::Weak => label.style(styles::warning_text),
        CryptoTone::PostQuantum => label.style(styles::success_text),
        CryptoTone::Plain => label,
    };
    let said = format!(
        "{}\n{}",
        fl!("ui-session-crypto-tooltip"),
        crypto_text(agreed, forwards)
    );
    styles::tip(
        button(label)
            .style(styles::subtle)
            .on_press(Message::CopyCrypto(tab)),
        text(said).size(font_size::CAPTION),
        tooltip::Position::Top,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip)
    .into()
}

/// What the button of a session with `forwards` copies; `None` when nothing is negotiated.
#[must_use]
pub fn crypto_summary(forwards: &SessionForwards) -> Option<String> {
    negotiated(forwards).map(|agreed| crypto_text(&agreed, forwards))
}

/// What was negotiated, as the C# `SessionCryptoInfoSummary`, with what is to be said of it.
fn crypto_text(agreed: &Negotiated, forwards: &SessionForwards) -> String {
    let directions = |to_server: &str, to_client: &str| {
        if to_server == to_client {
            to_server.to_owned()
        } else {
            format!("{to_server} / {to_client}")
        }
    };
    let mac = if is_aead(&agreed.cipher) {
        fl!("ui-session-crypto-mac-included")
    } else {
        directions(&agreed.client_mac, &agreed.server_mac)
    };
    let active = forwards
        .entries
        .iter()
        .filter(|entry| !matches!(entry.state, ForwardState::Opening))
        .count();
    let mut said = fl!(
        "ui-session-crypto-summary",
        server = server_text(&agreed.server),
        kex = agreed.kex.clone(),
        hostkey = agreed.host_key.clone(),
        cipher = agreed.cipher.clone(),
        mac = mac,
        compression = directions(&agreed.client_compression, &agreed.server_compression),
        forwards = active
    );
    if is_post_quantum(&agreed.kex) {
        said.push('\n');
        said.push_str(&fl!("ui-session-crypto-pq"));
    }
    if crypto_tone(agreed) == CryptoTone::Weak {
        said.push('\n');
        said.push_str(&fl!("ui-session-crypto-weak"));
    }
    said
}
