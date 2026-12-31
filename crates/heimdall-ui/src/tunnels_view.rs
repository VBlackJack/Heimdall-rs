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

//! The tunnels the user opens by hand, in the window: the C# "New tunnel" dialog, the
//! question about a gateway's unknown key on the way, the panel listing them under the
//! sessions, and what the status bar says of them.

use heimdall_app::session_forward::{ForwardMode, ForwardSpec, SessionForwardRow};
use heimdall_app::tunnel::{
    LOCAL_PORT_MIN, PORT_MAX, REMOTE_PORT_MIN, SessionRoute, Tunnel, TunnelField, TunnelForm,
    TunnelId, TunnelProblem, TunnelStatus,
};
use heimdall_app::tunnel::{
    RECONNECT_BASE_DELAY, RECONNECT_MAX_ATTEMPTS, ReconnectStop, reconnect_delay,
};
use heimdall_app::{ForwardMessage, Message as AppMessage, Notice, TunnelMessage, server_text};
use heimdall_core::profile::{ProfileId, SshGateway, display_address};
use heimdall_core::tunnel_preset::{PresetMode, TunnelPreset};
use iced::widget::{
    Column, button, checkbox, column, container, mouse_area, pick_list, radio, row, rule, space,
    text, tooltip,
};
use iced::{Alignment, Border, Element, Font, Length, Theme};

use crate::ellipsis::{self, Ellipsis};
use crate::i18n::fl;
use crate::icons::Icon;
use crate::launchpad;
use crate::shell::Message;
use crate::styles;
use crate::texts;
use crate::tokens::{font_size, spacing};
use crate::tree_row::{Mark, RowChrome};
use crate::tree_view::TreeMenu;

/// Height of the tunnels panel, within the C# panel's 120 to 300.
const PANEL_HEIGHT: f32 = 160.0;

/// Room around the panel's content.
const PANEL_PADDING: [f32; 2] = [4.0, 8.0];

/// Width of the ring of an interrupted tunnel's health dot.
const RING_WIDTH: f32 = 2.0;
/// Side of a row's health dot, as the C# one.
const DOT_SIDE: f32 = 7.0;

/// Widths of the Label, Local and Port columns, as the C# grid's; Gateway and Remote share
/// what is left.
const LABEL_WIDTH: f32 = 90.0;
const LOCAL_WIDTH: f32 = 60.0;
const PORT_WIDTH: f32 = 50.0;
/// Widths of the Connections column, in the panel and on the page, and of the State column on
/// the page: wide enough for "Reconnecting 5/5 in 32 s".
const CONNECTIONS_WIDTH: f32 = 90.0;
const STATE_WIDTH: f32 = 170.0;

/// Width of the column holding a row's close button.
const CLOSE_WIDTH: f32 = 28.0;

/// A gateway in the dialog's list: "Name  user@host:port", as the C# combo shows one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GatewayChoice {
    id: ProfileId,
    pub(crate) label: String,
}

impl std::fmt::Display for GatewayChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

pub(crate) fn choice(gateway: &SshGateway) -> GatewayChoice {
    let address = display_address(&server_text(&gateway.host), gateway.port);
    let account = gateway.username.as_deref().map_or(address.clone(), |user| {
        format!("{}@{address}", server_text(user))
    });
    GatewayChoice {
        id: gateway.id.clone(),
        label: format!("{}  {account}", server_text(&gateway.name)),
    }
}

/// The sentence for `problem`, as the C# check says it.
#[must_use]
pub fn problem_text(problem: TunnelProblem) -> String {
    match problem {
        TunnelProblem::Gateway => fl!("ui-tunnel-problem-gateway"),
        TunnelProblem::RemoteHost => fl!("ui-tunnel-problem-remote-host"),
        TunnelProblem::RemoteHostInvalid => fl!("ui-tunnel-problem-remote-host-invalid"),
        TunnelProblem::RemotePort => fl!(
            "ui-tunnel-problem-remote-port",
            min = REMOTE_PORT_MIN,
            max = PORT_MAX
        ),
        TunnelProblem::LocalPort => fl!(
            "ui-tunnel-problem-local-port",
            min = LOCAL_PORT_MIN,
            max = PORT_MAX
        ),
        TunnelProblem::LocalPortInUse(port) => {
            fl!("ui-tunnel-problem-local-port-in-use", port = port)
        }
        TunnelProblem::TargetPort => fl!(
            "ui-tunnel-problem-local-port",
            min = REMOTE_PORT_MIN,
            max = PORT_MAX
        ),
        TunnelProblem::RemotePortInUse(port) => {
            fl!("ui-tunnel-problem-remote-port-in-use", port = port)
        }
    }
}

fn field(label: String, value: &str, which: TunnelField) -> Element<'_, Message> {
    column![
        crate::dialog_parts::dialog_label(label),
        styles::field("", value)
            .style(styles::text_input)
            .on_input(move |value| {
                Message::App(AppMessage::Tunnel(TunnelMessage::Field {
                    field: which,
                    value,
                }))
            })
            .on_submit(Message::App(AppMessage::ConfirmDialog)),
    ]
    .spacing(spacing::XS)
    .into()
}

/// The three kinds of tunnel, `mode` chosen, then the fields that kind asks for, as the
/// session's forwards name them.
fn mode_fields(form: &TunnelForm) -> Column<'_, Message> {
    let mode = form.mode;
    let choose = |which: ForwardMode, label: String| {
        radio(label, which, Some(mode), |mode| {
            tunnel(TunnelMessage::Mode(mode))
        })
        .style(styles::radio)
        .size(font_size::BODY)
    };
    let fields = column![
        column![
            choose(ForwardMode::Local, fl!("ui-forward-mode-local")),
            choose(ForwardMode::Socks, fl!("ui-forward-mode-socks")),
            choose(ForwardMode::Remote, fl!("ui-forward-mode-remote")),
        ]
        .spacing(spacing::XS)
    ]
    .spacing(spacing::SM);
    match mode {
        ForwardMode::Socks => fields.push(field(
            fl!("ui-forward-socks-port-label"),
            &form.local_port,
            TunnelField::LocalPort,
        )),
        // The server's port is typed after the one here, as the C# dialog.
        ForwardMode::Remote => fields
            .push(field(
                fl!("ui-forward-remote-target-port-label"),
                &form.local_port,
                TunnelField::LocalPort,
            ))
            .push(field(
                fl!("ui-forward-remote-bind-port-label"),
                &form.remote_port,
                TunnelField::RemotePort,
            ))
            .push(crate::dialog_parts::hint(fl!(
                "ui-forward-gateway-ports-hint"
            ))),
        _ => fields
            .push(field(
                fl!("ui-tunnel-remote-host-label"),
                &form.remote_host,
                TunnelField::RemoteHost,
            ))
            .push(field(
                fl!("ui-tunnel-remote-port-label"),
                &form.remote_port,
                TunnelField::RemotePort,
            ))
            .push(field(
                fl!("ui-tunnel-local-port-label"),
                &form.local_port,
                TunnelField::LocalPort,
            )),
    }
}

/// What the "New tunnel" dialog says of a tunnel that opens again by itself, given
/// `attempts` of them.
fn reconnect_hint(attempts: u32) -> String {
    fl!(
        "ui-tunnel-auto-reconnect-hint",
        first = RECONNECT_BASE_DELAY.as_secs(),
        last = reconnect_delay(attempts).as_secs(),
        attempts = attempts
    )
}

/// The "New tunnel" dialog, filled as `form`, its gateways chosen among `gateways`; what
/// stops the tunnel from opening, `problem`, said under the fields as the C# says it, one at
/// a time, and "Open tunnel" offered only once there is none.
#[must_use]
pub fn new_tunnel<'a>(
    form: &'a TunnelForm,
    gateways: &'a [SshGateway],
    problem: Option<TunnelProblem>,
    attempts: u32,
) -> Element<'a, Message> {
    let title = crate::dialog_parts::title(fl!("ui-tunnel-new-title"));
    let mut content =
        column![crate::dialog_parts::note(fl!("ui-tunnel-new-description"))].spacing(spacing::SM);
    if gateways.is_empty() {
        return crate::dialog_parts::form(
            title,
            content.push(text(fl!("ui-tunnel-no-gateways")).style(styles::warning_text)),
            crate::dialog_parts::buttons([crate::dialog_parts::cancel()]),
        );
    }
    let choices: Vec<GatewayChoice> = gateways.iter().map(choice).collect();
    let selected = choices
        .iter()
        .find(|choice| Some(&choice.id) == form.gateway.as_ref())
        .cloned();
    content = content
        .push(
            column![
                crate::dialog_parts::dialog_label(fl!("ui-tunnel-gateway-label")),
                pick_list(choices, selected, |chosen: GatewayChoice| {
                    Message::App(AppMessage::Tunnel(TunnelMessage::Gateway(chosen.id)))
                })
                .style(styles::pick_list)
                .menu_style(styles::menu),
            ]
            .spacing(spacing::XS),
        )
        .push(mode_fields(form))
        .push(field(
            fl!("ui-tunnel-label-label"),
            &form.label,
            TunnelField::Label,
        ))
        .push(
            checkbox(form.auto_reconnect)
                .style(styles::checkbox)
                .label(fl!("ui-tunnel-auto-reconnect-label"))
                .on_toggle(|on| tunnel(TunnelMessage::AutoReconnect(on))),
        )
        .push(crate::dialog_parts::note(reconnect_hint(attempts)))
        .push(
            checkbox(form.save_preset)
                .style(styles::checkbox)
                .label(fl!("ui-tunnel-save-preset"))
                .on_toggle(|on| tunnel(TunnelMessage::SavePreset(on))),
        );
    if let Some(problem) = problem {
        content = content.push(crate::dialog_parts::error(problem_text(problem)));
    }
    crate::dialog_parts::form(
        title,
        content,
        crate::dialog_parts::buttons([
            crate::dialog_parts::cancel(),
            crate::dialog_parts::confirm(
                fl!("ui-tunnel-open-button"),
                problem
                    .is_none()
                    .then_some(Message::App(AppMessage::ConfirmDialog)),
            ),
        ]),
    )
}

/// The question about a gateway's unknown key on a tunnel's way, in the words and with the
/// choices a tab asks it: its algorithm, its fingerprint to copy, and trusting it once.
#[must_use]
pub fn host_key<'a>(
    host: &'a str,
    port: u16,
    fingerprint: &'a str,
    algorithm: &'a str,
    certificate_note: Option<String>,
) -> Element<'a, Message> {
    let port = port.to_string();
    // As the C# `HostKeyPromptDialog`: the warning's icon beside its title.
    let body = column![
        crate::dialog_parts::body(fl!("ui-hostkey-body", host = host, port = port.as_str())),
        text(fl!("ui-hostkey-algorithm", algorithm = algorithm)).font(Font::MONOSPACE),
    ]
    // Why no host certificate was trusted, when an authority is named for the server.
    .push(certificate_note.map(text))
    .push(
        row![
            text(fl!("ui-hostkey-fingerprint", fingerprint = fingerprint))
                .font(Font::MONOSPACE)
                .width(Length::Fill),
            button(text(fl!("ui-hostkey-copy-fingerprint-button")).size(font_size::CAPTION))
                .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                .style(styles::secondary)
                .on_press(tunnel(TunnelMessage::CopyKeyFingerprint)),
        ]
        .spacing(spacing::SM)
        .align_y(Alignment::Center),
    )
    .spacing(spacing::SM);
    crate::dialog_parts::form(
        crate::dialog_parts::header(
            crate::dialog_parts::Severity::Warning,
            crate::dialog_parts::title(fl!("ui-hostkey-title")),
        ),
        body,
        crate::dialog_parts::buttons([
            crate::dialog_parts::action(fl!("ui-hostkey-reject-button"), styles::secondary)
                .on_press(Message::App(AppMessage::DismissDialog)),
            crate::dialog_parts::action(fl!("ui-hostkey-trust-once-button"), styles::secondary)
                .on_press(tunnel(TunnelMessage::TrustKeyOnce)),
            crate::dialog_parts::confirm(
                fl!("ui-hostkey-accept-button"),
                Some(Message::App(AppMessage::ConfirmDialog)),
            ),
        ]),
    )
}

fn tunnel(message: TunnelMessage) -> Message {
    Message::App(AppMessage::Tunnel(message))
}

/// A ghost button, its text the theme's danger colour, as the C# "Close All".
fn danger_text(theme: &Theme, status: button::Status) -> button::Style {
    button::Style {
        text_color: theme.extended_palette().danger.base.color,
        ..styles::subtle(theme, status)
    }
}

/// The tunnels panel under the sessions, as the C# one: its header with Close All, "+ New"
/// and the chevron that collapses it, then a row per open tunnel, or that there is none.
#[must_use]
pub fn panel<'a>(tunnels: &'a [Tunnel], routes: &[SessionRoute]) -> Element<'a, Message> {
    let header = row![
        text(fl!("ui-tunnels-header", count = tunnels.len())).size(font_size::CAPTION),
        space::horizontal(),
        close_all(
            button(text(fl!("ui-tunnels-close-all")).size(font_size::CAPTION))
                .style(danger_text)
                .on_press_maybe((!tunnels.is_empty()).then(|| tunnel(TunnelMessage::CloseAll)))
        ),
        button(text(fl!("ui-tunnels-new")).size(font_size::CAPTION))
            .style(styles::subtle)
            .on_press(tunnel(TunnelMessage::New)),
        styles::tip(
            button(text(fl!("ui-tunnels-collapse-button")).size(font_size::CAPTION))
                .style(styles::subtle)
                .on_press(tunnel(TunnelMessage::TogglePanel)),
            text(fl!("ui-tunnels-collapse-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Top,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip),
    ]
    .spacing(spacing::SM)
    .align_y(Alignment::Center);
    let body = rows(tunnels, routes, &[], Place::Panel);
    container(
        column![header, columns(false), rule::horizontal(1), body]
            .spacing(spacing::XS)
            .width(Length::Fill),
    )
    .padding(PANEL_PADDING)
    .height(PANEL_HEIGHT)
    .width(Length::Fill)
    .style(styles::panel)
    .into()
}

/// The Tunnels page of the window's navigation, as the C# one: its title, New, Close
/// Selected and Close All, then every tunnel, the whole height, a click selecting one as a
/// row of the C# grid.
#[must_use]
pub fn page<'a>(
    tunnels: &'a [Tunnel],
    routes: &[SessionRoute],
    forwards: &[SessionForwardRow],
    selected: Option<TunnelId>,
) -> Element<'a, Message> {
    page_with_presets(tunnels, routes, forwards, selected, Vec::new())
}

/// [`page`], with the saved presets listed under its title, also when nothing is open.
pub fn page_with_presets<'a>(
    tunnels: &'a [Tunnel],
    routes: &[SessionRoute],
    forwards: &[SessionForwardRow],
    selected: Option<TunnelId>,
    saved: Vec<PresetRow<'a>>,
) -> Element<'a, Message> {
    // As the C# page header (`MainWindow.xaml:2424-2450`): a 15 px semi-bold title, the buttons
    // small (caption size, `8,3`), New one of them and no louder than the others.
    let small = |label: String| text(label).size(font_size::CAPTION);
    let header = row![
        text(fl!("ui-tunnels-page-title"))
            .size(font_size::SUBTITLE)
            .font(styles::SEMIBOLD),
        space::horizontal(),
        button(small(fl!("ui-tunnels-new")))
            .padding(crate::tokens::PAGE_ACTION_PADDING)
            .style(styles::secondary)
            .on_press(tunnel(TunnelMessage::New)),
        styles::tip(
            button(small(fl!("ui-tunnels-close-selected")))
                .padding(crate::tokens::PAGE_ACTION_PADDING)
                .style(styles::secondary)
                .on_press_maybe(selected.map(|_| tunnel(TunnelMessage::CloseSelected))),
            text(fl!("ui-tunnels-close-selected-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Bottom,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip),
        close_all(
            button(small(fl!("ui-tunnels-close-all")))
                .padding(crate::tokens::PAGE_ACTION_PADDING)
                .style(styles::danger)
                .on_press_maybe((!tunnels.is_empty()).then(|| tunnel(TunnelMessage::CloseAll)))
        ),
    ]
    .spacing(spacing::XS)
    .align_y(Alignment::Center);
    let manage = || {
        button(text(fl!("ui-tunnels-manage-gateways")))
            .style(styles::subtle)
            .on_press(Message::ManageGateways)
    };
    // The column titles and their line are always there, as the C# grid's, over the rows or
    // over the empty state's card.
    let mut top = column![header].spacing(spacing::SM);
    if let Some(list) = presets(saved) {
        top = top.push(list);
    }
    let content: Element<'a, Message> = if page_is_empty(tunnels, routes, forwards) {
        // As the C# page (`5b97e7b7`): the shared card, the gateways link as its hint, New as
        // its action.
        column![
            top,
            columns(true),
            rule::horizontal(1),
            launchpad::tab_empty(
                Icon::Link,
                fl!("ui-tunnels-empty"),
                Some(manage().into()),
                button(text(fl!("ui-tunnels-new")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::primary)
                    .on_press(tunnel(TunnelMessage::New))
                    .into(),
            ),
        ]
        .spacing(spacing::SM)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    } else {
        let body = rows(tunnels, routes, forwards, Place::Page { selected });
        // As the C# page's link under the grid.
        column![top, columns(true), rule::horizontal(1), body, manage()]
            .spacing(spacing::SM)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    };
    container(content)
        .padding(PAGE_PADDING)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// A saved tunnel preset as the page lists it.
pub struct PresetRow<'a> {
    /// The preset.
    pub preset: &'a TunnelPreset,
    /// Its gateway, while there is one.
    pub gateway: Option<&'a SshGateway>,
}

/// What `preset` opens, in words.
#[must_use]
pub fn preset_summary(preset: &TunnelPreset) -> String {
    let local = preset.local_port.to_string();
    let port = preset.remote_port.to_string();
    match preset.mode {
        PresetMode::Local => fl!(
            "ui-tunnel-preset-local",
            local = local,
            host = server_text(&preset.remote_host),
            port = port
        ),
        PresetMode::Socks => fl!("ui-tunnel-preset-socks", local = local),
        PresetMode::Remote => fl!("ui-tunnel-preset-remote", local = local, port = port),
    }
}

/// The saved presets, each with what starts and deletes it; nothing when there is none.
#[must_use]
pub fn presets(rows: Vec<PresetRow<'_>>) -> Option<Element<'_, Message>> {
    if rows.is_empty() {
        return None;
    }
    let mut list = column![
        text(fl!("ui-tunnel-presets-title"))
            .size(font_size::BODY)
            .font(styles::SEMIBOLD)
    ]
    .spacing(spacing::XS);
    for PresetRow { preset, gateway } in rows {
        let through = gateway.map_or_else(
            || fl!("ui-tunnel-preset-gateway-missing"),
            |gateway| choice(gateway).label,
        );
        let mut about = column![].width(Length::Fill);
        if !preset.name.is_empty() {
            about = about.push(text(server_text(&preset.name)).size(font_size::BODY));
        }
        about = about
            .push(text(preset_summary(preset)).size(font_size::CAPTION))
            .push(
                text(through)
                    .size(font_size::CAPTION)
                    .style(if gateway.is_some() {
                        text::secondary
                    } else {
                        styles::warning_text
                    }),
            );
        let small = |label: String| text(label).size(font_size::CAPTION);
        list = list.push(
            row![
                about,
                button(small(fl!("ui-tunnel-preset-start")))
                    .padding(crate::tokens::PAGE_ACTION_PADDING)
                    .style(styles::secondary)
                    .on_press_maybe(
                        gateway.map(|_| tunnel(TunnelMessage::StartPreset(preset.id.clone())))
                    ),
                button(small(fl!("ui-tunnel-preset-delete")))
                    .padding(crate::tokens::PAGE_ACTION_PADDING)
                    .style(styles::secondary)
                    .on_press(tunnel(TunnelMessage::DeletePreset(preset.id.clone()))),
            ]
            .spacing(spacing::SM)
            .align_y(Alignment::Center),
        );
    }
    // Capped, so that the open tunnels below stay in sight however many are saved.
    Some(
        container(
            styles::scroll(container(list).padding(iced::Padding {
                right: styles::SCROLLBAR_WIDTH,
                ..iced::Padding::ZERO
            }))
            .height(Length::Shrink),
        )
        .max_height(crate::tokens::PRESET_LIST_MAX_HEIGHT)
        .into(),
    )
}

/// Whether the Tunnels page has nothing to list: no tunnel opened by hand, no session route
/// and no live port forward of a session, which the page lists under their own titles.
#[must_use]
pub fn page_is_empty(
    tunnels: &[Tunnel],
    routes: &[SessionRoute],
    forwards: &[SessionForwardRow],
) -> bool {
    tunnels.is_empty() && routes.is_empty() && forwards.is_empty()
}

/// Width of the "Started" column, as the C# grid's.
const STARTED_WIDTH: f32 = 80.0;

/// Room around the Tunnels page.
const PAGE_PADDING: f32 = 16.0;

/// Close All, saying what it leaves: unlike the C# one, it never ends a session, whose
/// route is carried inside Heimdall and goes with its tab.
fn close_all(button: iced::widget::Button<'_, Message>) -> Element<'_, Message> {
    styles::tip(
        button,
        text(fl!("ui-tunnels-close-all-tooltip")).size(font_size::CAPTION),
        tooltip::Position::Bottom,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip)
    .into()
}

/// Where tunnels' rows are drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The panel under the sessions: no "Started" column, nothing selected.
    Panel,
    /// The Tunnels page: the "Started" column, and the row `selected`.
    Page {
        /// The tunnel selected, if any.
        selected: Option<TunnelId>,
    },
}

impl Place {
    /// Whether the "Started" column is drawn: on the page, which has the room.
    fn started(self) -> bool {
        matches!(self, Self::Page { .. })
    }
}

/// A cell of a row: on one line, ended with an ellipsis where its column ends, as a C# grid
/// cell's, however long what it says.
fn cell<'a>(value: String) -> Ellipsis<'a> {
    ellipsis::text(value).size(font_size::CAPTION)
}

/// `cell`, the whole of `value` in its tooltip, as the C# cells cut short say it; nothing
/// to say for an empty one.
fn said_whole(cell: Ellipsis<'_>, value: String) -> Element<'_, Message> {
    if value.is_empty() {
        return cell.into();
    }
    styles::tip(
        cell,
        text(value).size(font_size::CAPTION),
        tooltip::Position::Top,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip)
    .into()
}

/// A text cell of `width`, its whole value in its tooltip: see [`said_whole`].
fn text_cell<'a>(value: String, width: impl Into<Length>) -> Element<'a, Message> {
    said_whole(cell(value.clone()).width(width), value)
}

/// The tunnels opened by hand, then the sessions' routes under their own title: what Close
/// All closes kept apart from what it leaves.
fn rows<'a>(
    tunnels: &'a [Tunnel],
    routes: &[SessionRoute],
    forwards: &[SessionForwardRow],
    place: Place,
) -> Element<'a, Message> {
    let started = place.started();
    let size = if started {
        None
    } else {
        Some(font_size::CAPTION)
    };
    let note = |label: String| {
        let line = text(label).style(text::secondary);
        match size {
            Some(size) => line.size(size),
            None => line,
        }
    };
    let mut list = Column::new().spacing(spacing::XS);
    if tunnels.is_empty() {
        list = list.push(note(fl!("ui-tunnels-empty")));
    }
    list = list.extend(tunnels.iter().map(|open| tunnel_row(open, place)));
    if !routes.is_empty() {
        list = list.push(note(fl!("ui-tunnels-session-routes", count = routes.len())));
        list = list.extend(routes.iter().map(|route| route_row(route, started)));
    }
    if !forwards.is_empty() {
        list = list.push(note(fl!(
            "ui-forward-tunnels-title",
            count = forwards.len()
        )));
        list = list.extend(forwards.iter().map(|entry| forward_row(entry, started)));
    }
    styles::scroll(list).height(Length::Fill).into()
}

/// A session's route: its health, its gateways, its tab, no local port, the server it
/// reaches; nothing to close but its tab, which a click shows.
fn route_row(route: &SessionRoute, started: bool) -> Element<'static, Message> {
    let gateways = route
        .route
        .iter()
        .map(|name| server_text(name))
        .collect::<Vec<_>>()
        .join(&fl!("ui-route-test-separator"));
    let line = row![
        status_dot(if route.interrupted {
            TunnelStatus::Interrupted
        } else {
            TunnelStatus::Active
        }),
        text_cell(gateways, Length::Fill),
        text_cell(server_text(&route.title), LABEL_WIDTH),
        styles::tip(
            cell(fl!("ui-tunnels-session-route-local")).width(LOCAL_WIDTH),
            text(fl!("ui-tunnels-session-route-local-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Top,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip),
        text_cell(server_text(&route.remote.0), Length::Fill),
        cell(route.remote.1.to_string()).width(PORT_WIDTH),
    ]
    .push(started.then(|| space().width(STATE_WIDTH)))
    .push(space().width(CONNECTIONS_WIDTH))
    .push(started.then(|| cell(route.started_clock()).width(STARTED_WIDTH)))
    .push(space().width(CLOSE_WIDTH))
    .spacing(spacing::SM)
    .align_y(Alignment::Center);
    mouse_area(line)
        .on_press(Message::App(AppMessage::SelectTab(route.tab)))
        .interaction(iced::mouse::Interaction::Pointer)
        .into()
}

/// A live port forward of a session, as the C# session-bound row: its health dot, the tab
/// that carries it, its kind, the port it listens on, its target, and the button that closes
/// it in its tab; nothing to start, stop or edit.
fn forward_row(entry: &SessionForwardRow, started: bool) -> Element<'static, Message> {
    let (kind, host, remote_port) = match &entry.spec {
        ForwardSpec::Local {
            remote_host,
            remote_port,
            ..
        } => (
            fl!("ui-forward-kind-local"),
            server_text(remote_host),
            remote_port.to_string(),
        ),
        ForwardSpec::Socks { .. } => (fl!("ui-forward-kind-socks"), String::new(), String::new()),
        // The server's port in the remote column, where the connections come to in the local
        // one, as the C# row of a session `-R`.
        ForwardSpec::Remote { remote_port, .. } => (
            fl!("ui-forward-kind-remote"),
            String::new(),
            remote_port.to_string(),
        ),
        // A kind this page does not know has nothing to say of its target.
        _ => (String::new(), String::new(), String::new()),
    };
    let port = entry.spec.local_port();
    let local = said_whole(
        cell(port.to_string()).width(LOCAL_WIDTH),
        format!("{}:{port}", crate::forwards_view::LOOPBACK),
    );
    let label = entry.label.as_deref().map(server_text).unwrap_or_default();
    let kind = if label.is_empty() {
        kind
    } else {
        format!("{kind} {label}")
    };
    row![
        status_dot(TunnelStatus::Active),
        text_cell(server_text(&entry.title), Length::Fill),
        text_cell(kind, LABEL_WIDTH),
        local,
        text_cell(host, Length::Fill),
        cell(remote_port).width(PORT_WIDTH),
    ]
    .push(started.then(|| save_cell(entry)))
    .push(space().width(CONNECTIONS_WIDTH))
    .push(started.then(|| space().width(STARTED_WIDTH)))
    .push(
        styles::tip(
            button(text(fl!("ui-tab-close-button")).size(font_size::CAPTION))
                .style(styles::subtle)
                .width(CLOSE_WIDTH)
                .on_press(Message::App(AppMessage::Forward(ForwardMessage::Remove {
                    tab: entry.tab,
                    id: entry.id,
                }))),
            text(fl!("ui-forward-close-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Left,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip),
    )
    .spacing(spacing::SM)
    .align_y(Alignment::Center)
    .into()
}

/// The action that keeps a session forward as its profile's own, as the C# "Save as preset /
/// profile", in the state column the row has no state for; empty for a forward a profile has
/// no field for.
fn save_cell(entry: &SessionForwardRow) -> Element<'static, Message> {
    if !entry.savable {
        return space().width(STATE_WIDTH).into();
    }
    row![
        button(text(fl!("ui-forward-save-to-profile")).size(font_size::CAPTION))
            .style(styles::subtle)
            .on_press(Message::App(AppMessage::Forward(
                ForwardMessage::SaveToProfile {
                    tab: entry.tab,
                    id: entry.id,
                }
            ))),
        space::horizontal(),
    ]
    .width(STATE_WIDTH)
    .into()
}

/// The column titles, as the C# grid's; `started` on the page, which has the room.
fn columns<'a>(started: bool) -> Element<'a, Message> {
    let title = |label: String| cell(label).style(text::secondary);
    row![
        space().width(DOT_SIDE),
        title(fl!("ui-tunnels-column-gateway")).width(Length::Fill),
        title(fl!("ui-tunnels-column-label")).width(LABEL_WIDTH),
        title(fl!("ui-tunnels-column-local")).width(LOCAL_WIDTH),
        title(fl!("ui-tunnels-column-remote")).width(Length::Fill),
        title(fl!("ui-tunnels-column-port")).width(PORT_WIDTH),
    ]
    .push(started.then(|| title(fl!("ui-tunnels-column-state")).width(STATE_WIDTH)))
    .push(title(fl!("ui-tunnels-column-connections")).width(CONNECTIONS_WIDTH))
    .push(started.then(|| title(fl!("ui-tunnels-column-started")).width(STARTED_WIDTH)))
    .push(space().width(CLOSE_WIDTH))
    .spacing(spacing::SM)
    .into()
}

/// A tunnel's label after its `kind`, the kind alone when it has none.
fn kind_label(kind: String, label: &str) -> String {
    if label.is_empty() {
        kind
    } else {
        format!("{kind} {label}")
    }
}

/// A tunnel's row: its health dot, gateway, label, local port, remote host and port, and the
/// button closing it; a right click opens its menu. On the page a click selects it, as a row
/// of the C# grid, the row selected marked as a session selected in the tree.
fn tunnel_row(open: &Tunnel, place: Place) -> Element<'_, Message> {
    let started = place.started();
    let status = open.status(std::time::Instant::now());
    let mode = open.spec.mode();
    let label = open
        .spec
        .label
        .as_deref()
        .map(server_text)
        .unwrap_or_default();
    let (label, remote_port, connections) = match mode {
        ForwardMode::Socks => (
            kind_label(fl!("ui-forward-kind-socks"), &label),
            String::new(),
            String::new(),
        ),
        // Nothing here counts what the server takes: a 0 would be false.
        ForwardMode::Remote => (
            kind_label(fl!("ui-forward-kind-remote"), &label),
            open.spec.remote_port.to_string(),
            String::new(),
        ),
        _ => (
            label,
            open.spec.remote_port.to_string(),
            open.connections.total().to_string(),
        ),
    };
    let line = row![
        status_dot(status),
        text_cell(server_text(&open.gateway_name), Length::Fill),
        text_cell(label, LABEL_WIDTH),
        cell(open.local.port().to_string()).width(LOCAL_WIDTH),
        text_cell(server_text(&open.spec.remote_host), Length::Fill),
        cell(remote_port).width(PORT_WIDTH),
    ]
    .push(started.then(|| text_cell(status_text(status), STATE_WIDTH)))
    .push(cell(connections).width(CONNECTIONS_WIDTH))
    .push(started.then(|| cell(open.started_clock()).width(STARTED_WIDTH)))
    .push(
        styles::tip(
            button(text(fl!("ui-tab-close-button")).size(font_size::CAPTION))
                .style(styles::subtle)
                .width(CLOSE_WIDTH)
                .on_press(tunnel(TunnelMessage::Close(open.id))),
            text(fl!("ui-tunnels-close-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Left,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip),
    )
    .spacing(spacing::SM)
    .align_y(Alignment::Center);
    let menu = Message::OpenTreeMenu(TreeMenu::Tunnel(open.id));
    match place {
        Place::Panel => mouse_area(line).on_right_press(menu).into(),
        Place::Page { selected } => {
            let mark = if selected == Some(open.id) {
                Mark::Selected
            } else {
                Mark::None
            };
            mouse_area(RowChrome::new(line, mark))
                .on_press(tunnel(TunnelMessage::Select(open.id)))
                .on_right_press(menu)
                .interaction(iced::mouse::Interaction::Pointer)
                .into()
        }
    }
}

/// What a row says of its state, as the C# state column: active, interrupted, or reconnecting
/// with its attempt and the wait before it.
#[must_use]
pub fn status_text(status: TunnelStatus) -> String {
    match status {
        TunnelStatus::Active => fl!("ui-tunnels-status-active"),
        TunnelStatus::Interrupted => fl!("ui-tunnels-status-interrupted"),
        TunnelStatus::Reconnecting {
            attempt,
            max,
            wait: Some(seconds),
        } => fl!(
            "ui-tunnels-status-reconnecting-wait",
            attempt = attempt,
            max = max,
            seconds = seconds
        ),
        TunnelStatus::Reconnecting {
            attempt,
            max,
            wait: None,
        } => fl!(
            "ui-tunnels-status-reconnecting",
            attempt = attempt,
            max = max
        ),
    }
}

/// A row's health: a full green dot while the tunnel listens; an empty red ring once its
/// gateway went, the C# "Interrupted"; an empty amber ring while it opens again by itself,
/// told apart by their shape as much as by their colour.
fn status_dot<'a>(status: TunnelStatus) -> Element<'a, Message> {
    let dot = container(space().width(DOT_SIDE).height(DOT_SIDE)).style(move |theme: &Theme| {
        let palette = theme.extended_palette();
        let border = Border {
            radius: (DOT_SIDE / 2.0).into(),
            ..Border::default()
        };
        let ring = |color| container::Style {
            border: Border {
                color,
                width: RING_WIDTH,
                ..border
            },
            ..container::Style::default()
        };
        match status {
            TunnelStatus::Interrupted => ring(palette.danger.base.color),
            TunnelStatus::Reconnecting { .. } => ring(palette.warning.base.color),
            TunnelStatus::Active => container::Style {
                background: Some(palette.success.base.color.into()),
                border,
                ..container::Style::default()
            },
        }
    });
    let label = status_text(status);
    styles::tip(
        dot,
        text(label).size(font_size::CAPTION),
        tooltip::Position::Right,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip)
    .into()
}

/// What the status bar says of a tunnel `notice`; `None` when it is not one.
#[must_use]
pub fn notice_text(notice: &Notice) -> Option<String> {
    Some(match notice {
        Notice::TunnelOpened {
            port,
            host,
            remote_port,
        } => fl!(
            "ui-tunnel-opened",
            port = (*port),
            host = server_text(host),
            remote = (*remote_port)
        ),
        Notice::TunnelProxyOpened(port) => fl!("ui-tunnel-proxy-opened", port = (*port)),
        Notice::TunnelRemoteOpened { remote, local } => fl!(
            "ui-tunnel-remote-opened",
            remote = (*remote),
            local = (*local)
        ),
        Notice::TunnelFailed(error) => fl!("ui-tunnel-failed", reason = texts::error(error)),
        Notice::TunnelPresetRefused(problem) => problem_text(*problem),
        Notice::TunnelClosed { port, error } => {
            let closed = fl!("ui-tunnel-closed", port = (*port));
            match error {
                None => closed,
                Some(error) => fl!(
                    "ui-tunnel-closed-reason",
                    closed = closed,
                    reason = texts::error(error)
                ),
            }
        }
        Notice::AllTunnelsClosed => fl!("ui-tunnels-all-closed"),
        Notice::TunnelReconnected(port) => fl!("ui-tunnel-reconnected", port = (*port)),
        Notice::TunnelReconnectStopped { port, reason } => match reason {
            ReconnectStop::Failed(error) => fl!(
                "ui-tunnel-reconnect-stopped",
                port = (*port),
                reason = texts::error(error)
            ),
            ReconnectStop::Exhausted => fl!(
                "ui-tunnel-reconnect-exhausted",
                port = (*port),
                attempts = RECONNECT_MAX_ATTEMPTS
            ),
            ReconnectStop::ExhaustedAfter(attempts) => fl!(
                "ui-tunnel-reconnect-exhausted",
                port = (*port),
                attempts = (*attempts)
            ),
            ReconnectStop::HostKey => fl!("ui-tunnel-reconnect-host-key", port = (*port)),
            ReconnectStop::NeedsSignIn => fl!("ui-tunnel-reconnect-needs-sign-in", port = (*port)),
        },
        Notice::PortCopied(port) => fl!("ui-tunnel-port-copied", port = (*port)),
        Notice::SessionForwardOpened(port) => fl!("ui-forward-status-opened", port = (*port)),
        Notice::SessionForwardClosed(port) => fl!("ui-forward-status-closed", port = (*port)),
        Notice::SessionForwardSaved(name) => {
            fl!("ui-forward-status-saved", name = server_text(name))
        }
        Notice::SessionForwardSaveUnavailable => fl!("ui-forward-status-save-unavailable"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hint_words_the_attempts_and_their_longest_wait() {
        let hint = |last: &str| {
            format!(
                "If the connection drops, the tunnel opens again by itself: 2 s before the first \
                 attempt, {last}. Not saved: it applies to this tunnel only."
            )
        };
        assert_eq!(reconnect_hint(1), hint("1 attempt at most"));
        assert_eq!(
            reconnect_hint(5),
            hint("up to 32 s between later ones, 5 attempts at most")
        );
        assert_eq!(
            reconnect_hint(20),
            hint("up to 32 s between later ones, 20 attempts at most")
        );
    }

    #[test]
    fn the_exhausted_notice_words_one_attempt_and_five() {
        let said = |reason| {
            notice_text(&Notice::TunnelReconnectStopped { port: 9443, reason }).expect("said")
        };
        assert_eq!(
            said(ReconnectStop::ExhaustedAfter(1)),
            "Tunnel on port 9443 could not be opened again after 1 attempt."
        );
        assert_eq!(
            said(ReconnectStop::Exhausted),
            "Tunnel on port 9443 could not be opened again after 5 attempts."
        );
    }

    fn gateway(username: Option<&str>) -> SshGateway {
        SshGateway {
            certificate_path: None,
            id: ProfileId::new("bastion"),
            name: "Bastion".to_owned(),
            host: "bastion.lab".to_owned(),
            port: 2222,
            username: username.map(str::to_owned),
            key_path: None,
            parent: None,
            proxy: heimdall_core::proxy::ProxySettings::default(),
        }
    }

    #[test]
    fn a_gateway_is_listed_as_the_csharp_combo_shows_it() {
        assert_eq!(
            choice(&gateway(Some("jump"))).to_string(),
            "Bastion  jump@bastion.lab:2222"
        );
        assert_eq!(
            choice(&gateway(None)).to_string(),
            "Bastion  bastion.lab:2222"
        );
    }
}
