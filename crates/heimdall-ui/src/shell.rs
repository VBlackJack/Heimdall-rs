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

//! The window: profiles, tabs, questions and dialogs, and the runtime that turns the
//! application core's effects into iced tasks.
//!
//! Every decision stays in [`heimdall_app::App`]; this layer only draws its state, holds
//! what the user is typing into a question, and runs effects.

use heimdall_core::credential_lookup::LookupTarget;
use heimdall_core::settings::{
    AgentPreference, CtrlKTerminal, CtrlVPaste, ExecutionPolicy, TerminalMinimumContrast,
};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;

use heimdall_app::CitrixConfirmation;
use heimdall_app::files::{
    EntryKind, FileOperation, FilesError, FilesKey, Side, list_local, list_remote,
};
use heimdall_app::ftp_driver::ftp_events;
use heimdall_app::gateway_draft::{GATEWAY_FIELDS, GatewayDraft};
use heimdall_app::key_replacement::{commit, prepare_on};
use heimdall_app::local_driver::local_events;
use heimdall_app::profile_draft::{
    DraftError, DraftProtocol, ProfileChoice, ProfileDraft, ProfileField, ProfileToggle,
    SavedSecret,
};
use heimdall_app::rdp_driver::rdp_events;
use heimdall_app::session_log::{
    OperationJournal, copy_remote_recorded, file_operation_recorded,
    file_operation_recorded_rooted, move_remote_recorded, transfer_events_recorded,
};
use heimdall_app::telnet_driver::telnet_events;
use heimdall_app::tools::{SidebarTab, ToolContext, ToolId};
use heimdall_app::tunnel_driver::tunnel_events;
use heimdall_app::type_ahead::TYPE_AHEAD_RESET;
use heimdall_app::update_check::{Failure as UpdateFailure, GitHubSource, Outcome};
use heimdall_app::vnc_driver::vnc_events;
use heimdall_app::winrm_driver::winrm_events;
use heimdall_app::{
    Answer, AnswerRegistry, App, AppConfig, AttemptId, BroadcastMessage, CertificateContext,
    ConnectionEvent, DesktopPane, Dialog, Effect, ElevatedPane, ElevatedState, FilesMessage,
    FilterMessage, FloatId, FloatMessage, FolderMessage, FolderNaming, LONG_MASTER_PASSWORD_CHARS,
    LocalConfirmation, MIN_MASTER_PASSWORD_CHARS, MIN_MASTER_PASSWORD_CLASSES, MaskedCopyMessage,
    Message as AppMessage, NameAction, PastePreview, Phase, PinDialog, PinFailure, PinMessage,
    PinMode, PostConnectConfirmation, PostConnectProgress, ProfileMenuMessage, Prompt,
    ProviderMessage, Purpose, QuestionId, QuestionKind, Retry, SaveState, ScriptConfirmation,
    SelectionMessage, SessionState, SettingsMessage, SpecialKeys, SystemCredentials, Tab, TabGroup,
    TabId, TabMenuMessage, TabProfile, TreeRow, TrustedKeysMessage, TunnelMessage, UiError,
    VaultDialog, VaultJob, VaultMode, VaultProblem, VaultStatus, VncQuality, connection_events,
    master_password_problem, open_vault, server_text,
};
use heimdall_app::{
    BroadcastConfirmation, LegacyMigrationMessage, QuickRow, RecoveryStart,
    RemoteForwardConfirmation, SendConfirmation, ToolsMessage, UnusableFile, VaultHelloMessage,
    VaultTicket, vault_hello, windows_hello,
};
use heimdall_app::{PrepareRequest, PreparedSlot, ReplacementMessage};
use heimdall_core::folder::FolderError;
use heimdall_core::folder_defaults::InheritedField;
use heimdall_core::import::csharp_settings::PreferenceOutcome;
use heimdall_core::paths::{self, KNOWN_HOSTS_FILE_NAME, PROFILES_FILE_NAME};
use heimdall_core::pin::{MAX_PIN_DIGITS, MIN_PIN_DIGITS, PinProblem};
use heimdall_core::profile::{ProfileId, RemoteOs, SshGateway, SshMode, display_address};
use heimdall_core::settings::Language;
use heimdall_core::settings::{AppTheme, BroadcastScope, ColorScheme};
use heimdall_core::ssh_policy::CryptoPolicy;
use heimdall_core::tools::net_host::checked_host;
use heimdall_ssh::{AgentSource, Secret};
use heimdall_term::{FindDirection, GridSize};
use iced::futures::{Stream, StreamExt as _, stream};
use iced::keyboard::key::Named;
use iced::task::Handle;
use iced::widget::scrollable::RelativeOffset;
use iced::widget::{
    Column, button, center, checkbox, column, container, mouse_area, opaque, operation, pick_list,
    pin, responsive, row, scrollable, stack, text, text_input, tooltip,
};
use iced::{
    Color, Element, Length, Point, Rectangle, Subscription, Task, Theme, event, keyboard, window,
};
use zeroize::Zeroizing;

mod drag_out;
#[cfg(test)]
mod drop_gate_tests;
mod files_input;
mod floating_files;
mod floating_find;
#[cfg(test)]
mod probe_policy_tests;
#[cfg(test)]
mod recovered_hand_over;
#[cfg(test)]
mod save_gate_tests;
mod settings_page;
#[cfg(test)]
mod sidebar_width_tests;
mod tab_strip;
#[cfg(test)]
mod tree_parity_tests;

pub use settings_page::applies_glyph_id as settings_applies_glyph_id;
pub use settings_page::search_field_id as settings_search_field_id;

use crate::desktop_view::DesktopView;
use crate::dialog_parts::{self, Severity};
use crate::dialog_place::anchored;
use crate::even_grid::EvenGrid;
use crate::even_width::EvenWidth;
use crate::files_view;
use crate::finder::{FindOption, Finder};
use crate::floating_view::{FloatEvent, FloatingWindow};
use crate::i18n::fl;
use crate::icons::{self, Icon, Tint};
use crate::menu_fit::menu_at;
use crate::palette::Palette;
pub use crate::profile_tabs::{ProfileTab, RdpSubTab};
use crate::report;
use crate::search_keys::SearchKeys;
pub use crate::session_settings::SessionField;
use crate::settings_rows::{SettingRow, SettingsSection, ToolPath};
use crate::split_view::{self, Shape, SplitView};
use crate::styles;
use crate::terminal_view::TerminalView;
use crate::terminal_view::font::TerminalFont;
use crate::terminal_view::keys::{
    LAST_TAB_ORDINAL, WindowShortcut, Zoom, ctrl_letter, is_lock_key, is_reopen_closed_key,
    is_search_key, tab_ordinal, window_shortcut,
};
use crate::texts;
use crate::tokens::{font_size, radius, spacing};
use crate::tree_view::{
    self, CastEntry, CursorSpot, CursorTracker, FolderEntries, SplitEntries, TabMenuState,
    TranscriptEntry, TreeMenu,
};
use crate::trusted_keys_view::{HostKeyColumn, HostKeySort, TrustedList};
use heimdall_app::split::{Axis, Layout as SplitLayout, MAX_PANES, Placement, SplitMessage};
use heimdall_app::tab_group_labels::{MAX_TAB_NAME_UNITS, TabNameError};

/// Grid of a tab before its first layout.
/// How soon after a tool opened a press on the same tool is taken for the second click of a
/// double click and ignored, so that a double click opens one tab.
const REPEAT_OPEN_WINDOW: std::time::Duration = std::time::Duration::from_millis(500);

/// Whether opening `tool` at `now` repeats the open of `last` within [`REPEAT_OPEN_WINDOW`];
/// when it does not, `last` becomes this open.
fn repeats_open(
    last: &mut Option<(heimdall_app::tools::ToolId, std::time::Instant)>,
    tool: heimdall_app::tools::ToolId,
    now: std::time::Instant,
) -> bool {
    let repeat = last.is_some_and(|(before, at)| {
        before == tool && now.saturating_duration_since(at) < REPEAT_OPEN_WINDOW
    });
    if !repeat {
        *last = Some((tool, now));
    }
    repeat
}

/// Whether a press on a session of `id` is a second click on it, within
/// [`REPEAT_OPEN_WINDOW`] of the last one; `last` becomes this press either way, so a third
/// quick click is still a repeat of the second.
fn repeats_press(
    last: &mut Option<(ProfileId, std::time::Instant)>,
    id: &ProfileId,
    now: std::time::Instant,
) -> bool {
    let repeat = last.as_ref().is_some_and(|(before, at)| {
        before == id && now.saturating_duration_since(*at) < REPEAT_OPEN_WINDOW
    });
    *last = Some((id.clone(), now));
    repeat
}

/// Whether a press on a session may, once released, show the tab it has open, as the C#
/// `TreeClickActivationDecision`: the setting is on, no modifier is held, the session was
/// not part of a selection of several, and it is the first click of a possible double click.
fn tree_press_arms(
    on: bool,
    modifiers: keyboard::Modifiers,
    in_selection: bool,
    repeat: bool,
) -> bool {
    on && modifiers.is_empty() && !in_selection && !repeat
}

/// The session a release ends a click on: the press `armed` it and no drag began from it,
/// pressed alone, released over its own row. A drag, however short, is no click.
fn released_click(
    drag: Option<&crate::tree_drag::TreeDrag>,
    armed: Option<ProfileId>,
) -> Option<ProfileId> {
    let armed = armed?;
    let drag = drag.filter(|drag| !drag.active)?;
    // Released over another row, it was no click on this one.
    if drag
        .over
        .as_ref()
        .is_some_and(|over| *over != heimdall_app::DropTarget::Profile(armed.clone()))
    {
        return None;
    }
    matches!(&drag.source, crate::tree_drag::DragSource::Profiles(ids) if ids == std::slice::from_ref(&armed))
        .then_some(armed)
}

const INITIAL_GRID: GridSize = GridSize { cols: 80, rows: 24 };

/// Width of the profile list at a first start, in logical pixels: the width the C# window
/// draws its session tree at; a width the user dragged to is kept from then on.
const SIDEBAR_WIDTH: f32 = 250.0;
/// The width a new installation's sidebar opens at; an earlier one keeps what it had.
const NEW_INSTALL_SIDEBAR_WIDTH: f32 = 320.0;
/// The width every earlier version saved without the sidebar ever being dragged: it is the
/// old default, so it is read as "never dragged" and the current default takes its place.
const LEGACY_SIDEBAR_WIDTH: f32 = 260.0;
/// Narrowest the sidebar is dragged to, as the C# column's minimum.
const SIDEBAR_MIN_WIDTH: f32 = 243.0;
/// Widest it is dragged to, as the C# column's maximum.
const SIDEBAR_MAX_WIDTH: f32 = 500.0;
/// Width of the handle between the sidebar and the sessions, dragged to resize it, as the
/// C# `GridSplitter`'s.
const SPLITTER_WIDTH: f32 = 6.0;

/// Space between the terminal and the panels around it, in logical pixels.
const TERMINAL_MARGIN: f32 = 6.0;

/// Width of a question or message card, as the C# `MessageDialog` window: 460.
const MESSAGE_CARD_WIDTH: f32 = 460.0;

/// Widest a dialog holding a table grows.
const WIDE_CARD_WIDTH: f32 = 1000.0;

/// Size of the profile form, as the C# server dialog's window: 650 by 750.
const FORM_SIZE: iced::Size = iced::Size::new(650.0, 750.0);

/// Height the gateway dialog's title, buttons and the spacing between them take.
const GATEWAY_DIALOG_CHROME_HEIGHT: f32 = 120.0;

/// Least height the gateway form keeps, however low the window is.
const GATEWAY_BODY_MIN_HEIGHT: f32 = 120.0;

/// Height of the sidebar's heading, as the C# `SidebarTabStyle`'s, its underline in.
const SIDEBAR_TAB_HEIGHT: f32 = 32.0;

/// Thickness of the underline of the sidebar's heading, as the C# `SidebarTabStyle`'s.
const SIDEBAR_TAB_UNDERLINE: f32 = 2.0;

/// Room around the sidebar's text field, as the C# search box's `10,6`, more at its right
/// where its clear button sits.
const SEARCH_PADDING: iced::Padding = iced::Padding {
    top: 6.0,
    right: 28.0,
    bottom: 6.0,
    left: 10.0,
};

/// Room around the search box's clear button, as the C#'s.
const SEARCH_CLEAR_PADDING: f32 = 4.0;

/// Side of the search box's clear button, as the C#'s glyph in its padding.
const SEARCH_CLEAR_SIDE: f32 = 20.0;

/// Space between the search box and the filter button, as the C#'s margin.
const SEARCH_GAP: f32 = 6.0;

/// Space between the sidebar's icon buttons, as the C#'s margins.
const TOOL_GAP: f32 = 2.0;

/// Side of the dot on the filter button while a filter is on, as the C#'s.
const FILTER_DOT_SIDE: f32 = 6.0;

/// Side of one of the three dots on the sidebar's splitter, as the C# splitter's glyph
/// (`MainWindow.xaml:1566`, `FontSizeSmallCaption`, turned 90 degrees).
const SPLITTER_DOT_SIDE: f32 = 2.0;

/// Space between two dots of the splitter's grip.
const SPLITTER_DOT_GAP: f32 = 3.0;

/// Space between two tabs, as the C# `ThemedTabItemStyle`'s right margin.
const TAB_GAP: f32 = 4.0;

/// Room inside a tab, around its heading and underline, as the C# `ThemedTabItemStyle`'s
/// `Padding="14,8"` (`CommonControls.xaml:1210`): 8 above and below, 14 at each side.
const TAB_PADDING: [f32; 2] = [8.0, 14.0];

/// Thickness of a selected tab's underline, as the C#'s.
const TAB_UNDERLINE: f32 = 3.0;

/// Height of a tab's error badge, and its least width, as the C# `MinWidth` and `Height`.
const ERROR_BADGE_SIDE: f32 = 18.0;

/// Space on each side of the count in a tab's error badge, as the C# badge's padding.
const ERROR_BADGE_PADDING_X: f32 = 5.0;

/// Space between a tab's name and its error badge, as the C# badge's left margin.
const ERROR_BADGE_GAP: f32 = 6.0;

/// Width of the port column beside the server field, as in the C# dialog.
const PORT_FIELD_WIDTH: f32 = 150.0;

/// Side of a protocol's icon on its card in the new session's picker, as the C#'s.
const PICKER_ICON_SIDE: f32 = 28.0;

/// Cards to a row in the new session's picker, as the C# `UniformGrid`.
const PICKER_COLUMNS: usize = 4;

/// Padding of the profile form's protocol, as the C# badge's 10 by 4.
const CHIP_PADDING: [f32; 2] = [4.0, 10.0];

/// Padding of a tab control's headers, as the C#'s 8 above and on the sides.
const TAB_HEADERS_PADDING: iced::Padding = iced::Padding {
    top: spacing::SM,
    right: spacing::SM,
    bottom: 0.0,
    left: spacing::SM,
};

/// Width of the "Operating system of the far end" list, as the C# `MinWidth` of 200 and the
/// longest name it shows.
const REMOTE_OS_LIST_WIDTH: f32 = 240.0;

/// Space between the cards of a form's tab, as the C# `DialogSectionCardStyle` bottom margin.
const CARD_GAP: f32 = spacing::MD;

/// Space inside a pill sub-tab, as the C# `SegmentedTabItemStyle` padding `12,6`.
const SEGMENT_PADDING: [f32; 2] = [6.0, 12.0];

/// Space between the pill sub-tabs and the bar's edge, as the C# `SpacingXxs`.
const SEGMENT_BAR_PADDING: f32 = 2.0;

/// The boxes of a `WinRM` profile drawn under its port, as the C# General tab draws them.
const WINRM_TRANSPORT: [ProfileToggle; 2] =
    [ProfileToggle::UseSsl, ProfileToggle::SkipCertificateCheck];

/// Where the SOCKS proxy listens: this computer's loopback address, as in the C# Heimdall.
const LOOPBACK: &str = "127.0.0.1";

/// The port that opens none, the placeholder of the forwarded ports' fields.
const PORT_OFF: u16 = 0;

/// Tallest the list of skipped profiles grows before it scrolls, in logical pixels.
const SKIPPED_LIST_HEIGHT: f32 = 200.0;

/// Height the command of a local profile scrolls within, however long it is.
const LOCAL_COMMAND_HEIGHT: f32 = 240.0;

/// Tallest the text of a paste asked about grows before it scrolls, as the C# preview box.
const PASTE_PREVIEW_HEIGHT: f32 = 280.0;

/// How often a waiting session's countdown is drawn anew.
const COUNTDOWN_TICK: std::time::Duration = std::time::Duration::from_secs(1);

/// Width of the border of the "Drop to split" overlay, as the C# `ContentDropZone`'s.
const SPLIT_DROP_EDGE: f32 = 2.0;

/// How much of the session under the "Drop to split" overlay it hides.
const SPLIT_DROP_SHADE: f32 = 0.8;

/// Smallest and largest terminal text a zoom reaches, as the C# terminal's.
const MIN_FONT_SIZE: f32 = 8.0;
const MAX_FONT_SIZE: f32 = 28.0;
/// Width of the font size field, as the C# one's.
const FONT_SIZE_FIELD_WIDTH: f32 = 80.0;

/// How strongly the window dims behind Quick Connect: lighter than behind a dialog, the
/// palette being a launcher the window stays readable under.
const PALETTE_SCRIM_ALPHA: f32 = 0.5;

/// How long the pointer rests on the tree's search before its tooltip shows: the system's
/// hover time, WPF's default for the C# box.
const SEARCH_TOOLTIP_DELAY: std::time::Duration = std::time::Duration::from_millis(400);

/// Widest the settings' cards grow, as the C# `SettingsContentMaxWidth`.
const SETTINGS_WIDTH: f32 = 900.0;

/// Window events and the window's shortcuts.
/// The tree shortcut `key` with `modifiers` is, as the C# Heimdall's: Ctrl+E, Ctrl+N,
/// Ctrl+Shift+B.
fn tree_shortcut(
    key: &keyboard::Key,
    physical: keyboard::key::Physical,
    modifiers: keyboard::Modifiers,
) -> Option<TreeShortcut> {
    // As the C# `RegisterPropertiesPanelShortcut`: left to a terminal that takes it.
    if modifiers.control()
        && modifiers.shift()
        && !modifiers.alt()
        && crate::terminal_view::keys::letter(key, physical) == Some('b')
    {
        return Some(TreeShortcut::PropertiesPanel);
    }
    // As the C# Ctrl+Shift+N: not gated to terminals, so a terminal that takes it keeps it.
    if modifiers.control()
        && modifiers.shift()
        && !modifiers.alt()
        && crate::terminal_view::keys::letter(key, physical) == Some('n')
    {
        return Some(TreeShortcut::NetworkScan);
    }
    match ctrl_letter(key, physical, modifiers)? {
        'e' => Some(TreeShortcut::Edit),
        'n' => Some(TreeShortcut::New),
        'z' => Some(TreeShortcut::Undo),
        'b' => Some(TreeShortcut::ToggleSidebar),
        _ => None,
    }
}

/// A character typed that no widget took, for the type-ahead of the tree or of a Files
/// list: printable, without Ctrl, Alt or the logo key.
fn type_ahead(text: Option<&str>, modifiers: keyboard::Modifiers) -> Option<Message> {
    crate::terminal_view::keys::typed_text(text, modifiers)
        .map(|text| Message::TypeAhead(text.to_owned()))
}

/// `event::listen_with` over the listener `$listener`, each message paired with the window
/// its event came from, for [`in_main_window`] to keep the main window's. `listen_with`
/// takes a function pointer, which carries no state: the pairing is a closure capturing
/// nothing, written out for each listener.
macro_rules! window_tagged {
    ($listener:path) => {
        event::listen_with(|event, status, window| {
            $listener(event, status, window).map(|message| (window, message))
        })
    };
}

/// Whether an event of `window` is the main window's: the window `main` names, or any
/// while none is named, as in tests, which open none.
fn from_main(main: Option<window::Id>, window: window::Id) -> bool {
    main.is_none_or(|main| main == window)
}

/// The message of an event from the main window, none from another; what
/// [`in_main_window`] keeps of a subscription given the main window's identifier.
fn main_only<T>((main, (window, message)): (Option<window::Id>, (window::Id, T))) -> Option<T> {
    from_main(main, window).then_some(message)
}

/// `events`, each paired with the window it came from, kept to the main window's: a
/// subscription's map takes no closure capturing `main`, so `main` rides with the events.
fn in_main_window(
    events: Subscription<(window::Id, Message)>,
    main: Option<window::Id>,
) -> Subscription<Message> {
    events.with(main).filter_map(main_only)
}

/// The main window, or, while none is named, as in tests, the window opened last: the
/// window the dialogs are held by, the screenshot taken of, and the place kept of.
pub(crate) fn main_window_task(main: Option<window::Id>) -> Task<Option<window::Id>> {
    match main {
        Some(id) => Task::done(Some(id)),
        None => window::latest(),
    }
}

/// Whether files dropped from Explorer on `tab` go to it: a Files tab with its session open,
/// as the C# tab takes them.
fn takes_drops(tab: &Tab) -> bool {
    tab.phase == Phase::Connected
        && tab
            .files
            .as_ref()
            .is_some_and(|files| files.client.is_some())
}

/// Over a Files tab while `count` files are dragged over its window, as the C#
/// `DescribeExternalDrop`: how many go to which folder of the server, or join the queue
/// behind the transfer running; that nothing goes while the server's pane names a folder
/// whose listing is on its way, as the application then refuses the drop.
fn drop_layer<'a>(files: &heimdall_app::files::FilesPane, count: usize) -> Element<'a, Message> {
    let items = fl!("ui-files-drop-items", count = count);
    let folder = files.remote.path.display();
    let busy = files
        .transfers
        .iter()
        .any(|transfer| !transfer.state.ended());
    let said = if files.remote.awaits_other_folder() {
        fl!("ui-files-listing-in-progress-tooltip")
    } else if busy {
        fl!(
            "ui-files-drop-overlay-queued",
            items = items,
            folder = folder
        )
    } else {
        fl!(
            "ui-files-drop-overlay-target",
            items = items,
            folder = folder
        )
    };
    opaque(
        container(
            container(text(said).size(font_size::TITLE))
                .padding(spacing::MD)
                .style(styles::panel),
        )
        .center(Length::Fill),
    )
}

/// Quick Connect over the window, centred and dimmed behind, as the C# popup
/// (`Placement="Center"`); a click beside it closes it, one on it does not.
fn palette_layer<'a>(
    palette: &crate::palette::Palette,
    rows: &[heimdall_app::QuickRow],
    theme: &Theme,
) -> Element<'a, Message> {
    opaque(
        mouse_area(
            container(opaque(crate::palette::view(palette, rows, theme)))
                .center(Length::Fill)
                .style(|theme: &Theme| container::Style {
                    background: Some(
                        Color {
                            a: PALETTE_SCRIM_ALPHA,
                            ..styles::scrim(theme)
                        }
                        .into(),
                    ),
                    ..container::Style::default()
                }),
        )
        .on_press(Message::PaletteClose),
    )
}

/// The welcome tour's card over the window, veiled as under a dialog: what is under it is
/// neither hovered nor clicked, as the C# overlay's scrim takes the pointer.
fn tour_layer<'a>(tour: &crate::onboarding::Tour, tools: usize) -> Element<'a, Message> {
    opaque(
        container(crate::onboarding::card(tour, tools))
            .center(Length::Fill)
            .padding(spacing::LG)
            .style(|theme: &Theme| container::Style {
                background: Some(styles::scrim(theme).into()),
                ..container::Style::default()
            }),
    )
}

/// Gives `window` the focus, restored first when it is minimized.
fn focus_window(window: window::Id) -> Task<Message> {
    window::is_minimized(window).then(move |minimized| {
        if minimized == Some(true) {
            window::minimize(window, false).chain(window::gain_focus(window))
        } else {
            window::gain_focus(window)
        }
    })
}

/// Where a tab dragged goes when let go, said over the part of the window `zone` it takes,
/// as the C# `ContentDropZone`: the window shaded under an outline, `label` in the middle.
fn drop_zone_overlay(label: String, zone: Rectangle) -> Element<'static, Message> {
    let label = text(label)
        .size(font_size::TITLE)
        .style(|theme: &Theme| text::Style {
            color: Some(theme.extended_palette().primary.strong.color),
        });
    let shaded = container(label)
        .width(Length::Fixed(zone.width))
        .height(Length::Fixed(zone.height))
        .align_x(iced::alignment::Horizontal::Center)
        .align_y(iced::alignment::Vertical::Center)
        .style(|theme: &Theme| {
            let palette = theme.extended_palette();
            container::Style {
                background: Some(
                    Color {
                        a: SPLIT_DROP_SHADE,
                        ..palette.background.base.color
                    }
                    .into(),
                ),
                border: iced::Border {
                    color: palette.primary.strong.color,
                    width: SPLIT_DROP_EDGE,
                    radius: radius::SM.into(),
                },
                ..container::Style::default()
            }
        });
    pin(shaded)
        .x(zone.x)
        .y(zone.y)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// While the sidebar's handle is dragged: where the pointer is, and its release.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the signature `event::listen_with` takes"
)]
fn sidebar_drag_event(
    event: iced::Event,
    _status: event::Status,
    _window: window::Id,
) -> Option<Message> {
    match event {
        iced::Event::Mouse(iced::mouse::Event::CursorMoved { position }) => {
            Some(Message::SidebarDragged(position.x))
        }
        iced::Event::Mouse(iced::mouse::Event::ButtonReleased(iced::mouse::Button::Left)) => {
            Some(Message::SidebarDragEnd)
        }
        _ => None,
    }
}

/// In full screen: where the pointer is, for the exit button's auto-hide.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the signature `event::listen_with` takes"
)]
fn fullscreen_pointer_event(
    event: iced::Event,
    _status: event::Status,
    _window: window::Id,
) -> Option<Message> {
    match event {
        iced::Event::Mouse(iced::mouse::Event::CursorMoved { position }) => {
            Some(Message::ChromePointer(position))
        }
        _ => None,
    }
}

/// While the splitter above the properties panel is held: where the pointer is, and its
/// release.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the signature `event::listen_with` takes"
)]
fn properties_drag_event(
    event: iced::Event,
    _status: event::Status,
    _window: window::Id,
) -> Option<Message> {
    match event {
        iced::Event::Mouse(iced::mouse::Event::CursorMoved { position }) => {
            Some(Message::PropertiesDragged(position.y))
        }
        iced::Event::Mouse(iced::mouse::Event::ButtonReleased(iced::mouse::Button::Left)) => {
            Some(Message::PropertiesDragEnd)
        }
        _ => None,
    }
}

/// A drag of the splitter above the properties panel: the height it started from, the room
/// the panel shares with the tree, and where the pointer was first seen, once it moved.
#[derive(Debug, Clone, Copy, PartialEq)]
struct PropertiesDrag {
    start: f32,
    available: f32,
    anchor: Option<f32>,
}

/// Whether `physical` with `modifiers` toggles the window's full screen, as the C#
/// `FullscreenShortcutRouter`: F11 alone, or Ctrl+Shift+F11, full screen over an embedded
/// session. Neither a terminal nor a desktop passes either on to its session.
fn toggles_fullscreen(physical: keyboard::key::Physical, modifiers: keyboard::Modifiers) -> bool {
    crate::terminal_view::keys::toggles_fullscreen(physical, modifiers)
}

#[expect(clippy::too_many_lines, reason = "one arm per window key")]
fn window_event(event: iced::Event, status: event::Status, _window: window::Id) -> Option<Message> {
    match event {
        iced::Event::Window(window::Event::CloseRequested) => {
            Some(Message::App(AppMessage::WindowCloseRequested))
        }
        iced::Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
            Some(Message::Modifiers(modifiers))
        }
        iced::Event::Window(window::Event::Rescaled(scale)) => Some(Message::Rescaled(scale)),
        // Whatever took it: a press on a Files tab's entry, which its button keeps.
        iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)) => {
            Some(Message::PointerPressed)
        }
        iced::Event::Window(window::Event::Resized(size)) => Some(Message::WindowResized(size)),
        iced::Event::Window(window::Event::Focused) => {
            Some(Message::App(AppMessage::WindowFocus(true)))
        }
        // Files dragged from Explorer over the window, and dropped on it.
        iced::Event::Window(window::Event::FileHovered(_)) => Some(Message::FilesHovered(true)),
        iced::Event::Window(window::Event::FilesHoveredLeft) => Some(Message::FilesHovered(false)),
        iced::Event::Window(window::Event::FileDropped(path)) => Some(Message::FileDropped(path)),
        iced::Event::Window(window::Event::Unfocused) => {
            Some(Message::App(AppMessage::WindowFocus(false)))
        }
        // Shift+Enter first: a command library tab types its command at the prompt, any other
        // window state reads it as the Enter it is (see `Message::CmdLibInsertKey`).
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key,
            modifiers,
            repeat: false,
            ..
        }) if status == event::Status::Ignored && is_insert_key(&key, modifiers) => {
            Some(Message::CmdLibInsertKey)
        }
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(Named::Enter),
            repeat: false,
            ..
        }) if status == event::Status::Ignored => Some(Message::DialogKey { confirm: true }),
        // Tab whether or not a field took it: under a dialog it moves between fields.
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(Named::Tab),
            modifiers,
            ..
        }) if !(modifiers.control() || modifiers.alt() || modifiers.logo()) => {
            Some(Message::TabKey {
                backward: modifiers.shift(),
            })
        }
        // Escape even when a widget took it: a field in a dialog takes the first Escape to
        // lose its focus, and the dialog would need a second one. Taken by none, it may
        // leave full screen; a terminal's or a desktop's is its session's.
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(Named::Escape),
            repeat: false,
            ..
        }) => Some(if status == event::Status::Ignored {
            Message::EscapeUntaken
        } else {
            Message::DialogKey { confirm: false }
        }),
        // F11 and Ctrl+Shift+F11 whatever took them: the window's full screen.
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            physical_key,
            modifiers,
            repeat: false,
            ..
        }) if toggles_fullscreen(physical_key, modifiers) => Some(Message::ToggleFullscreen),
        // Ctrl+L even when a terminal took it: the session gets it too, as a shell's clear.
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key,
            physical_key,
            modifiers,
            repeat: false,
            ..
        }) if is_lock_key(&key, physical_key, modifiers) => Some(Message::LockKey),
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key,
            physical_key,
            modifiers,
            repeat,
            text,
            ..
        }) if status == event::Status::Ignored => {
            if is_search_key(&key, physical_key, modifiers) {
                return Some(Message::FocusSearch);
            }
            if is_copy_key(&key, physical_key, modifiers) {
                return (!repeat).then_some(Message::PasswordCopyKey);
            }
            if is_duplicate_key(&key, physical_key, modifiers) {
                return (!repeat).then_some(Message::CmdLibDuplicateKey);
            }
            if let Some(shortcut) = tree_shortcut(&key, physical_key, modifiers) {
                // Held down, the panel's key would flip it, and save it, at each repeat.
                return (!repeat || shortcut.repeats()).then_some(Message::TreeShortcut(shortcut));
            }
            // F1 left by every widget: a terminal or a desktop keeps it for its programs.
            if physical_key == keyboard::key::Physical::Code(keyboard::key::Code::F1)
                && modifiers.is_empty()
                && !repeat
            {
                return Some(Message::Shortcut(WindowShortcut::Help));
            }
            // Shift+F10 or the menu key: the menu of what the tree has selected.
            let menu_key = matches!(key, keyboard::Key::Named(Named::ContextMenu))
                || (physical_key == keyboard::key::Physical::Code(keyboard::key::Code::F10)
                    && modifiers == keyboard::Modifiers::SHIFT);
            if menu_key {
                return Some(Message::MenuKey);
            }
            // Ctrl+W no terminal and no desktop took: the session shown closes, once no
            // field has the keyboard either, which is asked first.
            if crate::terminal_view::keys::is_ctrl_w(&key, physical_key, modifiers) {
                return (!repeat).then_some(Message::CloseKey);
            }
            // Before the zoom keys: the minus of an AZERTY 6 is Ctrl+6 here.
            if let Some(shortcut) = untaken_tab_key(&key, physical_key, modifiers) {
                return (!repeat).then_some(Message::Shortcut(shortcut));
            }
            match window_shortcut(&key, physical_key, modifiers) {
                Some(WindowShortcut::CloseTab) if repeat => None,
                Some(shortcut) => Some(Message::Shortcut(shortcut)),
                // A terminal or a field took its keys first.
                None => files_view::files_key(&key, physical_key, modifiers)
                    .map(Message::FilesKey)
                    .or_else(|| type_ahead(text.as_deref(), modifiers)),
            }
        }
        _ => None,
    }
}

/// The tab keys the window takes only when no terminal, no desktop and no field took them,
/// as the C# leaves them to a focused terminal: Ctrl and a digit of the main row, that tab,
/// read from the key's place for an AZERTY keyboard (Ctrl+2 is a terminal's NUL); and
/// Ctrl+Shift+R, the tabs of the last close (a shell's history search).
fn untaken_tab_key(
    key: &keyboard::Key,
    physical: keyboard::key::Physical,
    modifiers: keyboard::Modifiers,
) -> Option<WindowShortcut> {
    if let Some(place) = tab_ordinal(physical, modifiers) {
        return Some(WindowShortcut::GoToTab(place));
    }
    is_reopen_closed_key(key, physical, modifiers).then_some(WindowShortcut::ReopenClosedTab)
}

/// Whether `key` is Ctrl+C alone, whatever the keyboard's layout.
fn is_copy_key(
    key: &keyboard::Key,
    physical: keyboard::key::Physical,
    modifiers: keyboard::Modifiers,
) -> bool {
    modifiers.control()
        && !modifiers.shift()
        && !modifiers.alt()
        && !modifiers.logo()
        && crate::terminal_view::keys::letter(key, physical) == Some('c')
}

/// Whether the key is Ctrl+D, as the C# command library's Duplicate.
fn is_duplicate_key(
    key: &keyboard::Key,
    physical: keyboard::key::Physical,
    modifiers: keyboard::Modifiers,
) -> bool {
    modifiers.control()
        && !modifiers.shift()
        && !modifiers.alt()
        && !modifiers.logo()
        && crate::terminal_view::keys::letter(key, physical) == Some('d')
}

/// Whether the key is Shift+Enter, as the C# command library's Insert.
fn is_insert_key(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> bool {
    matches!(key, keyboard::Key::Named(Named::Enter))
        && modifiers.shift()
        && !modifiers.control()
        && !modifiers.alt()
        && !modifiers.logo()
}

/// What the window reacts to.
#[derive(Clone)]
pub enum Message {
    /// A message for the application core.
    App(AppMessage),
    /// A message of a Files tab's integrated editor, whose text the window holds.
    Editor(crate::integrated_editor::EditorMessage),
    /// The user edited field `index` of a question.
    Field {
        /// Question.
        question: QuestionId,
        /// Field.
        index: usize,
        /// New content.
        value: String,
    },
    /// Move to field `index` of a question.
    FocusField {
        /// Question.
        question: QuestionId,
        /// Field.
        index: usize,
    },
    /// Answer the question shown in `tab`.
    Submit(TabId),
    /// Decline the question shown in `tab`.
    Decline(TabId),
    /// A window shortcut.
    Shortcut(WindowShortcut),
    /// Enter (`confirm`) or Escape, uncaptured by any widget: answers the open dialog.
    DialogKey {
        /// Enter rather than Escape.
        confirm: bool,
    },
    /// Escape, uncaptured by any widget: leaves full screen when nothing else answers it,
    /// else as [`Message::DialogKey`].
    EscapeUntaken,
    /// A key for the Files tab shown, uncaptured by any widget.
    FilesKey(FilesKey),
    /// Ctrl+C, uncaptured by any widget: copies the password of a Password Generator tab
    /// shown, as the C# `PasswordGeneratorView.OnKeyDown`.
    PasswordCopyKey,
    /// Ctrl+D, uncaptured by any widget: duplicates the command last used in a command
    /// library tab shown, as the C# `CommandLibraryView` binds it.
    CmdLibDuplicateKey,
    /// Shift+Enter, uncaptured by any widget: types the command last used at the prompt of the
    /// terminal chosen, from a command library tab shown, as the C# `CommandLibraryView`
    /// binds Insert; else the Enter of a dialog, as before.
    CmdLibInsertKey,
    /// Tab: the next field of a dialog, or the other pane of a Files tab.
    TabKey {
        /// With Shift: the previous field.
        backward: bool,
    },
    /// Ctrl+L: lock the workspace, when a master password is set.
    LockKey,
    /// Show the settings.
    ShowSettings,
    /// A search typed over a list of trusted keys on the Settings page.
    TrustedSearch(TrustedList, String),
    /// The header of a column of the trusted SSH host keys clicked: sorted by it.
    HostKeySort(HostKeyColumn),
    /// A press on the welcome tour's card, or Enter or Escape while it is shown.
    Tour(crate::onboarding::TourMessage),
    /// The Settings page's "Show the tour again": the welcome tour from its first step.
    ReplayTour,
    /// A language chosen on the Settings page.
    LanguageChosen(Language),
    /// F11: the window full screen, showing the session only, or back.
    ToggleFullscreen,
    /// The window opened: its screen's density is asked for.
    WindowOpened(window::Id),
    /// A window of any kind opened: its title bar is set to the theme's colours.
    TitleBarWindowOpened(window::Id),
    /// A window of any kind closed: its title bar is no longer kept.
    TitleBarWindowClosed(window::Id),
    /// The main window closed: the application ends, as it did with its only window.
    MainWindowClosed,
    /// A later launch asked this instance to come forward, as the C# activation event: the
    /// main window restored and focused.
    BringForward,
    /// The window's screen draws this many physical pixels per logical one.
    Rescaled(f32),
    /// How a tab's remote desktop is shown: fitted to the tab, or matching it.
    DesktopFit {
        /// Tab.
        tab: TabId,
        /// Fit to window rather than match it.
        fit: bool,
    },
    /// How a VNC desktop is shown, from its overlay's "Scaling mode", as the C# noVNC page.
    VncScaling {
        /// Tab.
        tab: TabId,
        /// The mode chosen.
        scaling: VncScaling,
    },
    /// The tree's search changed.
    Search(String),
    /// The search emptied and every filter off, as the C# "Reset all filters".
    ResetTreeFilters,
    /// Ctrl+F: move to the tree's search.
    FocusSearch,
    /// Enter in the tree's search: the one profile it finds is opened.
    SearchSubmit,
    /// Down in the tree's search: the first profile it finds is selected.
    SearchDown,
    /// A field of the vault dialog changed.
    VaultField {
        /// Field, in the order the dialog shows them.
        index: usize,
        /// New content.
        value: String,
    },
    /// Move to field `index` of the vault dialog.
    FocusVaultField(usize),
    /// Try the master password typed.
    SubmitVault,
    /// Hand over what the PIN dialog holds: the PIN at start, or the new one.
    SubmitPin,
    /// Remove the PIN, the current one typed.
    RemovePin,
    /// The external credential provider's unlock secret typed.
    ProviderUnlock(String),
    /// Save the unlock secret typed.
    SaveProviderUnlock,
    /// The password field of the profile form changed.
    ProfilePassword(String),
    /// The sudo password typed in its question.
    SudoPasswordEdited(String),
    /// Give the sudo password typed to the question.
    SudoPasswordConfirm,
    /// The key passphrase field of the profile form changed.
    ProfilePassphrase(String),
    /// Save the profile form, with the password typed into it.
    SaveProfileForm,
    /// A field of the bulk password dialog changed.
    BulkPasswordField {
        /// Field: the password, then again.
        index: usize,
        /// New content.
        value: String,
    },
    /// Move to field `index` of the bulk password dialog.
    FocusBulkPasswordField(usize),
    /// Hand the password typed twice in the bulk password dialog to the core.
    SubmitBulkPassword,
    /// Open this section of the Settings rail.
    SettingsSection(SettingsSection),
    /// Show this tab of the profile form.
    ProfileTab(ProfileTab),
    /// Open or close the local shell form's list of common shells.
    ToggleShellList,
    /// Take this shell from the list into the form's executable, and close the list.
    ShellPreset(String),
    /// Show this pill sub-tab of the RDP options of the profile form.
    RdpSubTab(RdpSubTab),
    /// The RDP profile form's "Refresh" of its monitors, as the C# `RefreshMonitorsCommand`:
    /// the screens listed again.
    RefreshMonitors,
    /// The Settings page's search changed: its rows are filtered by what it holds.
    SettingsSearch(String),
    /// "Find modified settings": the search set to the "Modified" marker's word.
    FindModifiedSettings,
    /// A row's "Reset": its default put back.
    ResetSetting(SettingRow),
    /// A line of the security overview's "Go to setting": the row shown, outlined.
    GoToSetting(SettingRow),
    /// Pick the SSH key of the profile form in the system's open dialog.
    BrowseKeyFile,
    /// Pick the SSH user certificate of the profile form in the system's open dialog.
    BrowseCertificateFile,
    /// A "Browse..." button: the system's dialog for this path.
    Browse(crate::browse::BrowseTarget),
    /// The path picked in that dialog.
    Browsed(crate::browse::BrowseTarget, String),
    /// The password field of the gateway dialog changed.
    GatewayPassword(String),
    /// The key passphrase field of the gateway dialog changed.
    GatewayPassphrase(String),
    /// Save the gateway dialog, with the password typed into it.
    SaveGatewayForm,
    /// "Test route" in the gateway dialog: its typed secrets copied, not taken.
    TestRouteForm,
    /// "Copy diagnostic report" in the gateway dialog.
    CopyRouteReport,
    /// Open a menu of the profile tree at the pointer.
    OpenTreeMenu(TreeMenu),
    /// A menu opened under its toolbar button, of the bounds given, as the C# menus of the
    /// filter, Add and More buttons.
    OpenTreeMenuBelow(TreeMenu, Rectangle),
    /// Close the open menu.
    CloseTreeMenu,
    /// Left in a submenu: back to the menu it was opened from.
    MenuBack,
    /// An entry of the open menu was chosen: the menu closes, the core gets the message.
    MenuChoice(AppMessage),
    /// A tab menu's Fullscreen: the menu closes, the tab is shown, full screen.
    MenuFullscreen(TabId),
    /// A way of a tab menu's "Split...": the menu closes, Quick Connect opens to choose what
    /// is merged into `host`, as the C# palette's split mode.
    SplitPalette {
        /// The tab split.
        host: TabId,
        /// How the two are placed.
        axis: Axis,
    },
    /// Copy the report of a tab's failure, as the C# card's "Copy error".
    CopyError(TabId),
    /// Open or close the "Diagnostic details" of a tab's failure, as the C# card's expander.
    ToggleFailureDetails(TabId),
    /// Show the redirections a desktop does not share, as the C# "+N" badge does.
    ShowDisabledRedirections(TabId),
    /// Copy the anonymized report of tab's failure: no server, account nor message.
    CopyAnonymousError(TabId),
    /// Copy what tab's SSH session negotiated, as a click on the C# crypto button does.
    CopyCrypto(TabId),
    /// A second passed while a tab waits to open again: its countdown is drawn anew.
    Tick,
    /// Time to measure how long the computer has had no input, for the idle auto-lock.
    IdleTick,
    /// Whether Windows high contrast is on, looked at again: the window follows it.
    SystemHighContrast(bool),
    /// Whether Windows asks for reduced motion, looked at again: the cursors follow it.
    SystemReducedMotion(bool),
    /// A reading of the pointer, while full screen puts its exit button away.
    ChromeTick(std::time::Instant),
    /// The pointer moved in full screen, seen by the window whatever widget took the event.
    ChromePointer(Point),
    /// A key, a click or a wheel turn in one of the windows, where the computer's idle time
    /// cannot be read.
    UserInput,
    /// Shift, Ctrl, Alt or the logo key pressed or released.
    Modifiers(keyboard::Modifiers),
    /// A click on a profile of the tree: it alone selected, or, with Ctrl, added or taken,
    /// or, with Shift, all from the last one clicked.
    TreeClick(ProfileId),
    /// A click in the session shown: the keyboard goes back to it from the tree.
    ContentFocus,
    /// A press in a tab's port forwards panel: its fields have the keyboard, not the terminal.
    ForwardsFocus(TabId),
    /// A press in a terminal while a forwards field has the keyboard: the terminal has it back.
    TerminalFocus,
    /// Ctrl+E or Ctrl+N uncaptured by any widget, or the Quick Connect button.
    TreeShortcut(TreeShortcut),
    /// The gateway picked, in the Gateways tab, for the references to a missing one.
    GatewayReassignPicked {
        /// The missing gateway's identifier.
        missing: ProfileId,
        /// The gateway picked.
        to: ProfileId,
    },
    /// A click beside the folders of a Files pane's breadcrumb: its path, to type in.
    EditPath {
        /// Tab.
        tab: TabId,
        /// Pane.
        side: heimdall_app::files::Side,
    },
    /// A Files pane's columns resized by a separator of their header, dragged or double
    /// clicked: kept for the session, as the C# list keeps them.
    FileColumns {
        /// Tab.
        tab: TabId,
        /// Pane.
        side: heimdall_app::files::Side,
        /// The widths of its columns besides the name.
        widths: crate::files_view::ColumnWidths,
    },
    /// The pointer came over a place in a Files tab's panes.
    FilesHover(crate::files_drag::Spot),
    /// The pointer left it.
    FilesHoverLeft(crate::files_drag::Spot),
    /// The left button went down, wherever: a press on a Files tab's entry, or on a tab,
    /// starts a drag.
    PointerPressed,
    /// Ctrl+W left by every widget: the session shown closes unless a field has the
    /// keyboard.
    CloseKey,
    /// Whether a field had the keyboard when Ctrl+W was pressed.
    CloseKeyFocus(bool),
    /// The pointer came over a tab of the tab bar.
    TabHover(TabId),
    /// The pointer left it.
    TabHoverLeft(TabId),
    /// The tabs pass the strip's width, or no longer: the list of every tab shows, or hides.
    TabOverflow(bool),
    /// The pointer moved, a press on a tab held.
    TabDragMoved(Point),
    /// That press is let go.
    TabDragEnd,
    /// Where the content is drawn, read once a tab is dragged: let go over it, the tab
    /// splits the tab shown.
    TabDropArea(Option<Rectangle>),
    /// The pointer moved, a press on an entry held.
    FilesDragMoved(Point),
    /// That press is let go.
    FilesDragEnd,
    /// The pointer left the window, that press held.
    FilesDragLeft,
    /// The entries of a local pane dragged out of the window by the system, in the drag of
    /// this number: how it ended, or why there was none.
    FilesDraggedOut(
        u64,
        Result<heimdall_dragout::DragOutcome, heimdall_dragout::DragError>,
    ),
    /// The drag out of this number ended a while ago: the files dropped from now on are
    /// taken, its own included.
    FilesDragOutSettled(u64),
    /// The pointer is over a row of the tree, where a drag would drop.
    TreeHover(heimdall_app::DropTarget),
    /// The pointer left that row.
    TreeHoverLeft(heimdall_app::DropTarget),
    /// The pointer moved, a press in the tree held.
    TreeDragMoved(Point),
    /// The press in the tree is let go.
    TreeDragEnd,
    /// The window lost the focus while a press in the tree was held: its release will not
    /// come, so the press is given up, dropping nothing.
    TreeDragCancel,
    /// Shift+F10 or the menu key, uncaptured by any widget.
    MenuKey,
    /// A character typed that no widget took: the tree's type-ahead while it has the
    /// keyboard, else the focused list's of the Files tab shown.
    TypeAhead(String),
    /// The window was resized to this size.
    WindowResized(iced::Size),
    /// The handle between the sidebar and the sessions is pressed.
    SidebarDragStart,
    /// The pointer moved to this x while the handle is held.
    SidebarDragged(f32),
    /// The handle is let go.
    SidebarDragEnd,
    /// The splitter above the properties panel is pressed, the panel `height` high in a
    /// room of `available` height it shares with the tree.
    PropertiesDragStart {
        /// The panel's height as drawn.
        height: f32,
        /// The height of the room the tree and the panel share.
        available: f32,
    },
    /// The pointer moved to this y while that splitter is held.
    PropertiesDragged(f32),
    /// That splitter is let go.
    PropertiesDragEnd,
    /// A divider of a split tab is dragged to this share: drawn there, not kept yet.
    SplitDragged {
        /// The split tab.
        host: TabId,
        /// The divider, by its number in the split.
        divider: usize,
        /// The share its first side takes.
        ratio: f32,
    },
    /// That divider is let go at this share, or moved by an arrow key: kept.
    SplitReleased {
        /// The split tab.
        host: TabId,
        /// The divider, by its number in the split.
        divider: usize,
        /// The share its first side takes.
        ratio: f32,
    },
    /// Quick Connect's search changed.
    PaletteQuery(String),
    /// Open Quick Connect's result at this place.
    PaletteChoose(usize),
    /// Enter in Quick Connect: the result chosen opened, as a split of the tab shown when
    /// Ctrl is held, as the C# Ctrl+Enter.
    PaletteSubmit,
    /// Close Quick Connect.
    PaletteClose,
    /// The text of the search bar over `tab`'s terminal changed.
    FinderQuery {
        /// The tab searched.
        tab: TabId,
        /// What is typed.
        query: String,
    },
    /// Look for the text of the search bar over `tab`'s terminal, that way.
    FinderFind {
        /// The tab searched.
        tab: TabId,
        /// Down or up.
        direction: FindDirection,
    },
    /// Turn an option of the search bar over `tab`'s terminal on or off.
    FinderToggle {
        /// The tab searched.
        tab: TabId,
        /// The option.
        option: FindOption,
    },
    /// Close the search bar over this tab's terminal.
    FinderClose(TabId),
    /// Files are dragged over the window, or no longer.
    FilesHovered(bool),
    /// A file or folder dropped on the window: one of a drop, gathered with the others.
    FileDropped(std::path::PathBuf),
    /// The files dropped on a window together all came: sent on as one drop.
    DropGathered(crate::drop_batch::DropPlace),
    /// An action in the profile form's box of local forwards.
    LocalForwardsEdited(iced::widget::text_editor::Action),
    /// An action in the Settings page's box of resolution presets.
    PresetsEdited(iced::widget::text_editor::Action),
    /// A change in the Settings page's external tools.
    ExternalToolsEdit(crate::external_tools_view::ToolsEdit),
    /// A change in the Settings page's `MobaXterm` import variables.
    MobaxtermVariablesEdit(crate::mobaxterm_variables_view::VariablesEdit),
    /// A change in the Settings page's terminal highlight rules.
    TerminalHighlightsEdit(crate::terminal_highlight_view::HighlightsEdit),
    /// A change in the Settings page's shared session sources.
    SharedSourcesEdit(crate::shared_sources_view::SourcesEdit),
    /// Close the import report of a shared source.
    SharedReportClose,
    /// Copy the import report of the shared source open to the clipboard, as plain text.
    SharedReportCopy,
    /// Ask where to save the import report of the shared source open as a CSV file.
    SharedReportExport,
    /// The CSV of the report written at the path, or why it could not be.
    SharedReportExported(Result<String, String>),
    /// Open a folder, or a web address, with the system, as the About page's buttons do.
    OpenWithSystem(std::path::PathBuf),
    /// Write a note about the session `id` from `template`, then open it in the editor set.
    NewNote {
        /// The session.
        id: ProfileId,
        /// What it starts as.
        template: heimdall_app::notes::NoteTemplate,
    },
    /// Show a page of the window's navigation.
    Navigate(Destination),
    /// Ctrl+Alt+Home on a remote desktop: the keyboard back to the window.
    ContentRelease,
    /// Show the Settings page's Gateways tab, as the C# Tunnels page's link.
    ManageGateways,
    /// Opens the settings on the trusted host keys.
    ManageTrustedHostKeys,
    /// The external editor typed in the Settings page.
    EditorEdited(String),
    /// Apply the external editor typed.
    EditorApply,
    /// A program's path typed in the Settings page: `PuTTY` or the X server.
    ToolPathEdited(ToolPath, String),
    /// Apply the program's path typed.
    ToolPathApply(ToolPath),
    /// The transcripts' folder typed in the Settings page.
    LogDirectoryEdited(String),
    /// Apply the folder typed.
    LogDirectoryApply,
    /// The terminals' font size typed in the Settings page.
    FontSizeEdited(String),
    /// Apply the font size typed.
    FontSizeApply,
    /// A number of the session card typed in the Settings page.
    SessionFieldEdited(SessionField, String),
    /// Apply the number typed in a field of the session card.
    SessionFieldApply(SessionField),
    /// Something a tab's own window reported of itself.
    Float(window::Id, FloatEvent),
    /// A message of the session drawn in a tab's own window: it reaches the core as the
    /// main window's would, but resolves nothing through the main window's tab shown.
    InFloating(window::Id, Box<Message>),
    /// A message of a tool's tab, whose state the window holds.
    Tool(TabId, crate::tools::ToolMessage),
    /// What is typed in the filter of the sidebar's Tools tab.
    ToolsFilter(String),
    /// What is typed in the Tools page's search.
    ToolsSearch(String),
    /// Open a tool in a tab and show it, as the C# card and sidebar launch it from either
    /// page: the Sessions page shown, the tab named in the language shown.
    OpenTool(heimdall_app::tools::ToolId),
}

/// The tree's shortcuts that hold Ctrl, as the C# Heimdall's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeShortcut {
    /// Ctrl+E: edit the profile selected, when the tree has the keyboard.
    Edit,
    /// Ctrl+N: a new session.
    New,
    /// Quick Connect, from its button. Ctrl+K is a window shortcut, which a terminal and
    /// a desktop leave to the window.
    QuickConnect,
    /// Ctrl+Z: the last move made by a drop in the tree undone.
    Undo,
    /// Ctrl+B: the sidebar shown or hidden, as the C# one.
    ToggleSidebar,
    /// Ctrl+Shift+B: the properties panel under the tree shown or hidden, as the C# one;
    /// shown, never hidden, while it cannot be seen.
    PropertiesPanel,
    /// Ctrl+Shift+N: the network scanner, as the C# `MainWindow.xaml.cs:1958` registers it.
    NetworkScan,
}

impl TreeShortcut {
    /// Whether holding the key repeats it: the toggles and the dialog opened do not.
    const fn repeats(self) -> bool {
        !matches!(self, Self::PropertiesPanel | Self::NetworkScan)
    }
}

impl fmt::Debug for Message {
    #[expect(clippy::too_many_lines, reason = "one arm per message")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A field holds what the user types into a question: a password, a passphrase.
        match self {
            Self::App(message) => write!(f, "App({message:?})"),
            Self::Editor(message) => write!(f, "Editor({message:?})"),
            Self::Field {
                question, index, ..
            } => write!(f, "Field({}, {index}, ..)", question.value()),
            Self::FocusField { question, index } => {
                write!(f, "FocusField({}, {index})", question.value())
            }
            Self::Submit(tab) => write!(f, "Submit({})", tab.value()),
            Self::Decline(tab) => write!(f, "Decline({})", tab.value()),
            Self::Shortcut(shortcut) => write!(f, "Shortcut({shortcut:?})"),
            Self::DialogKey { confirm } => write!(f, "DialogKey({confirm})"),
            Self::EscapeUntaken => f.write_str("EscapeUntaken"),
            Self::FilesKey(key) => write!(f, "FilesKey({key:?})"),
            Self::PasswordCopyKey => f.write_str("PasswordCopyKey"),
            Self::CmdLibDuplicateKey => f.write_str("CmdLibDuplicateKey"),
            Self::CmdLibInsertKey => f.write_str("CmdLibInsertKey"),
            Self::TabKey { backward } => write!(f, "TabKey({backward})"),
            Self::LockKey => f.write_str("LockKey"),
            Self::ShowSettings => f.write_str("ShowSettings"),
            Self::Navigate(destination) => write!(f, "Navigate({destination:?})"),
            Self::ContentRelease => f.write_str("ContentRelease"),
            Self::ManageGateways => f.write_str("ManageGateways"),
            Self::ManageTrustedHostKeys => f.write_str("ManageTrustedHostKeys"),
            Self::TrustedSearch(list, _) => write!(f, "TrustedSearch({list:?}, ..)"),
            Self::HostKeySort(column) => write!(f, "HostKeySort({column:?})"),
            Self::Tour(message) => write!(f, "Tour({message:?})"),
            Self::ReplayTour => f.write_str("ReplayTour"),
            Self::LanguageChosen(language) => write!(f, "LanguageChosen({language:?})"),
            Self::ToggleFullscreen => f.write_str("ToggleFullscreen"),
            Self::WindowOpened(_) => f.write_str("WindowOpened"),
            Self::TitleBarWindowOpened(_) => f.write_str("TitleBarWindowOpened"),
            Self::TitleBarWindowClosed(_) => f.write_str("TitleBarWindowClosed"),
            Self::MainWindowClosed => f.write_str("MainWindowClosed"),
            Self::BringForward => f.write_str("BringForward"),
            Self::Rescaled(scale) => write!(f, "Rescaled({scale})"),
            Self::DesktopFit { tab, fit } => write!(f, "DesktopFit({}, {fit})", tab.value()),
            Self::VncScaling { tab, scaling } => {
                write!(f, "VncScaling({}, {scaling:?})", tab.value())
            }
            Self::Search(_) => f.write_str("Search(..)"),
            Self::ResetTreeFilters => f.write_str("ResetTreeFilters"),
            Self::FocusSearch => f.write_str("FocusSearch"),
            Self::SearchSubmit => f.write_str("SearchSubmit"),
            Self::SearchDown => f.write_str("SearchDown"),
            Self::VaultField { index, .. } => write!(f, "VaultField({index}, ..)"),
            Self::FocusVaultField(index) => write!(f, "FocusVaultField({index})"),
            Self::SubmitVault => f.write_str("SubmitVault"),
            Self::SubmitPin => f.write_str("SubmitPin"),
            Self::RemovePin => f.write_str("RemovePin"),
            Self::ProviderUnlock(_) => f.write_str("ProviderUnlock(..)"),
            Self::SaveProviderUnlock => f.write_str("SaveProviderUnlock"),
            Self::ProfilePassword(_) => f.write_str("ProfilePassword(..)"),
            Self::SudoPasswordEdited(_) => f.write_str("SudoPasswordEdited(..)"),
            Self::SudoPasswordConfirm => f.write_str("SudoPasswordConfirm"),
            Self::ProfilePassphrase(_) => f.write_str("ProfilePassphrase(..)"),
            Self::SaveProfileForm => f.write_str("SaveProfileForm"),
            Self::BulkPasswordField { index, .. } => write!(f, "BulkPasswordField({index}, ..)"),
            Self::FocusBulkPasswordField(index) => write!(f, "FocusBulkPasswordField({index})"),
            Self::SubmitBulkPassword => f.write_str("SubmitBulkPassword"),
            Self::SettingsSection(section) => write!(f, "SettingsSection({section:?})"),
            Self::ProfileTab(tab) => write!(f, "ProfileTab({tab:?})"),
            Self::RdpSubTab(tab) => write!(f, "RdpSubTab({tab:?})"),
            Self::ToggleShellList => f.write_str("ToggleShellList"),
            Self::ShellPreset(preset) => write!(f, "ShellPreset({preset:?})"),
            Self::RefreshMonitors => f.write_str("RefreshMonitors"),
            Self::SettingsSearch(typed) => write!(f, "SettingsSearch({typed:?})"),
            Self::FindModifiedSettings => f.write_str("FindModifiedSettings"),
            Self::ResetSetting(row) => write!(f, "ResetSetting({row:?})"),
            Self::GoToSetting(row) => write!(f, "GoToSetting({row:?})"),
            Self::BrowseKeyFile => f.write_str("BrowseKeyFile"),
            Self::BrowseCertificateFile => f.write_str("BrowseCertificateFile"),
            Self::Browse(target) => write!(f, "Browse({target:?})"),
            Self::Browsed(target, _) => write!(f, "Browsed({target:?}, ..)"),
            Self::GatewayPassword(_) => f.write_str("GatewayPassword(..)"),
            Self::GatewayPassphrase(_) => f.write_str("GatewayPassphrase(..)"),
            Self::SaveGatewayForm => f.write_str("SaveGatewayForm"),
            Self::TestRouteForm => f.write_str("TestRouteForm"),
            Self::CopyRouteReport => f.write_str("CopyRouteReport"),
            Self::OpenTreeMenu(menu) => write!(f, "OpenTreeMenu({menu:?})"),
            Self::OpenTreeMenuBelow(menu, button) => {
                write!(f, "OpenTreeMenuBelow({menu:?}, {button:?})")
            }
            Self::CloseTreeMenu => f.write_str("CloseTreeMenu"),
            Self::MenuBack => f.write_str("MenuBack"),
            Self::MenuChoice(message) => write!(f, "MenuChoice({message:?})"),
            Self::MenuFullscreen(tab) => write!(f, "MenuFullscreen({})", tab.value()),
            Self::SplitPalette { host, axis } => {
                write!(f, "SplitPalette({}, {axis:?})", host.value())
            }
            Self::CopyError(tab) => write!(f, "CopyError({})", tab.value()),
            Self::ToggleFailureDetails(tab) => {
                write!(f, "ToggleFailureDetails({})", tab.value())
            }
            Self::ShowDisabledRedirections(tab) => {
                write!(f, "ShowDisabledRedirections({})", tab.value())
            }
            Self::CopyAnonymousError(tab) => write!(f, "CopyAnonymousError({})", tab.value()),
            Self::Tick => f.write_str("Tick"),
            Self::IdleTick => f.write_str("IdleTick"),
            Self::SystemHighContrast(on) => write!(f, "SystemHighContrast({on})"),
            Self::SystemReducedMotion(on) => write!(f, "SystemReducedMotion({on})"),
            Self::ChromeTick(_) => f.write_str("ChromeTick"),
            Self::ChromePointer(_) => f.write_str("ChromePointer"),
            Self::UserInput => f.write_str("UserInput"),
            Self::Modifiers(modifiers) => write!(f, "Modifiers({modifiers:?})"),
            Self::TreeClick(id) => write!(f, "TreeClick({id})"),
            Self::ContentFocus => f.write_str("ContentFocus"),
            Self::ForwardsFocus(_) => f.write_str("ForwardsFocus"),
            Self::TerminalFocus => f.write_str("TerminalFocus"),
            Self::TreeShortcut(shortcut) => write!(f, "TreeShortcut({shortcut:?})"),
            Self::GatewayReassignPicked { missing, to } => {
                write!(f, "GatewayReassignPicked({missing}, {to})")
            }
            Self::EditPath { tab, side } => write!(f, "EditPath({}, {side:?})", tab.value()),
            Self::FileColumns { tab, side, widths } => {
                write!(f, "FileColumns({}, {side:?}, {widths:?})", tab.value())
            }
            Self::FilesHover(spot) => write!(f, "FilesHover({spot:?})"),
            Self::FilesHoverLeft(spot) => write!(f, "FilesHoverLeft({spot:?})"),
            Self::PointerPressed => f.write_str("PointerPressed"),
            Self::CloseKey => f.write_str("CloseKey"),
            Self::CloseKeyFocus(focused) => write!(f, "CloseKeyFocus({focused})"),
            Self::TabHover(tab) => write!(f, "TabHover({})", tab.value()),
            Self::TabHoverLeft(tab) => write!(f, "TabHoverLeft({})", tab.value()),
            Self::TabOverflow(on) => write!(f, "TabOverflow({on})"),
            Self::TabDragMoved(_) => f.write_str("TabDragMoved"),
            Self::TabDragEnd => f.write_str("TabDragEnd"),
            Self::TabDropArea(area) => write!(f, "TabDropArea({area:?})"),
            Self::FilesDragMoved(_) => f.write_str("FilesDragMoved"),
            Self::FilesDragEnd => f.write_str("FilesDragEnd"),
            Self::FilesDragLeft => f.write_str("FilesDragLeft"),
            Self::FilesDraggedOut(round, result) => {
                write!(f, "FilesDraggedOut({round}, {result:?})")
            }
            Self::FilesDragOutSettled(round) => write!(f, "FilesDragOutSettled({round})"),
            Self::TreeHover(target) => write!(f, "TreeHover({target:?})"),
            Self::TreeHoverLeft(target) => write!(f, "TreeHoverLeft({target:?})"),
            Self::TreeDragMoved(_) => f.write_str("TreeDragMoved"),
            Self::TreeDragEnd => f.write_str("TreeDragEnd"),
            Self::TreeDragCancel => f.write_str("TreeDragCancel"),
            Self::MenuKey => f.write_str("MenuKey"),
            Self::TypeAhead(_) => f.write_str("TypeAhead(..)"),
            Self::SidebarDragStart => f.write_str("SidebarDragStart"),
            Self::WindowResized(size) => write!(f, "WindowResized({size:?})"),
            Self::SidebarDragged(x) => write!(f, "SidebarDragged({x})"),
            Self::SidebarDragEnd => f.write_str("SidebarDragEnd"),
            Self::PropertiesDragStart { height, available } => {
                write!(f, "PropertiesDragStart({height}, {available})")
            }
            Self::PropertiesDragged(y) => write!(f, "PropertiesDragged({y})"),
            Self::PropertiesDragEnd => f.write_str("PropertiesDragEnd"),
            Self::SplitDragged {
                host,
                divider,
                ratio,
            } => write!(f, "SplitDragged({}, {divider}, {ratio})", host.value()),
            Self::SplitReleased {
                host,
                divider,
                ratio,
            } => write!(f, "SplitReleased({}, {divider}, {ratio})", host.value()),
            Self::PaletteQuery(_) => f.write_str("PaletteQuery(..)"),
            Self::PaletteChoose(index) => write!(f, "PaletteChoose({index})"),
            Self::PaletteSubmit => f.write_str("PaletteSubmit"),
            Self::PaletteClose => f.write_str("PaletteClose"),
            Self::FinderQuery { tab, .. } => write!(f, "FinderQuery({tab:?}, ..)"),
            Self::FinderFind { tab, direction } => write!(f, "FinderFind({tab:?}, {direction:?})"),
            Self::FinderToggle { tab, option } => write!(f, "FinderToggle({tab:?}, {option:?})"),
            Self::FinderClose(tab) => write!(f, "FinderClose({tab:?})"),
            Self::CopyCrypto(tab) => write!(f, "CopyCrypto({tab:?})"),
            Self::LogDirectoryEdited(_) => f.write_str("LogDirectoryEdited(..)"),
            Self::EditorEdited(_) => f.write_str("EditorEdited(..)"),
            Self::LocalForwardsEdited(_) => f.write_str("LocalForwardsEdited(..)"),
            Self::PresetsEdited(_) => f.write_str("PresetsEdited(..)"),
            Self::ExternalToolsEdit(_) => f.write_str("ExternalToolsEdit(..)"),
            Self::MobaxtermVariablesEdit(_) => f.write_str("MobaxtermVariablesEdit(..)"),
            Self::TerminalHighlightsEdit(_) => f.write_str("TerminalHighlightsEdit(..)"),
            Self::SharedSourcesEdit(_) => f.write_str("SharedSourcesEdit(..)"),
            Self::SharedReportClose => f.write_str("SharedReportClose"),
            Self::SharedReportCopy => f.write_str("SharedReportCopy"),
            Self::SharedReportExport => f.write_str("SharedReportExport"),
            Self::SharedReportExported(result) => {
                write!(f, "SharedReportExported(ok: {})", result.is_ok())
            }
            Self::OpenWithSystem(_) => f.write_str("OpenWithSystem(..)"),
            Self::NewNote { id, template } => write!(f, "NewNote({id}, {template:?})"),
            Self::EditorApply => f.write_str("EditorApply"),
            Self::ToolPathEdited(path, _) => write!(f, "ToolPathEdited({path:?}, ..)"),
            Self::ToolPathApply(path) => write!(f, "ToolPathApply({path:?})"),
            Self::FilesHovered(over) => write!(f, "FilesHovered({over})"),
            Self::FileDropped(_) => f.write_str("FileDropped(..)"),
            Self::DropGathered(place) => write!(f, "DropGathered({place:?})"),
            Self::LogDirectoryApply => f.write_str("LogDirectoryApply"),
            Self::FontSizeEdited(typed) => write!(f, "FontSizeEdited({typed:?})"),
            Self::FontSizeApply => f.write_str("FontSizeApply"),
            Self::SessionFieldEdited(field, typed) => {
                write!(f, "SessionFieldEdited({field:?}, {typed:?})")
            }
            Self::SessionFieldApply(field) => write!(f, "SessionFieldApply({field:?})"),
            Self::Float(window, event) => write!(f, "Float({window:?}, {event:?})"),
            Self::InFloating(window, message) => write!(f, "InFloating({window:?}, {message:?})"),
            // What is typed in a tool can be anything: only its kind is shown.
            Self::Tool(tab, _) => write!(f, "Tool({}, ..)", tab.value()),
            Self::ToolsFilter(typed) => write!(f, "ToolsFilter({typed:?})"),
            Self::ToolsSearch(typed) => write!(f, "ToolsSearch({typed:?})"),
            Self::OpenTool(tool) => write!(f, "OpenTool({tool:?})"),
        }
    }
}

/// Number of fields a question shows.
fn field_count(kind: &QuestionKind) -> usize {
    match kind {
        QuestionKind::KeyboardInteractive(question) => question.prompts.len(),
        QuestionKind::Username(_)
        | QuestionKind::Password(_)
        | QuestionKind::Passphrase(_)
        | QuestionKind::ServerPassword(_) => 1,
    }
}

/// The answer to `kind` made of what was typed; a missing field is empty.
fn answer(kind: &QuestionKind, mut typed: Vec<Zeroizing<String>>) -> Answer {
    typed.resize_with(field_count(kind), Zeroizing::default);
    let secret = |text: &mut Zeroizing<String>| Secret::new(std::mem::take(&mut **text));
    match kind {
        QuestionKind::Username(_) => Answer::Text(std::mem::take(&mut *typed[0])),
        QuestionKind::Password(_)
        | QuestionKind::Passphrase(_)
        | QuestionKind::ServerPassword(_) => Answer::Secret(secret(&mut typed[0])),
        QuestionKind::KeyboardInteractive(_) => {
            Answer::Secrets(typed.iter_mut().map(secret).collect())
        }
    }
}

/// Widget identifier of the name field of a dialog.
pub(crate) fn name_field_id() -> iced::widget::Id {
    iced::widget::Id::new("dialog-name")
}

/// Widget identifier of a field of the profile form.
#[must_use]
pub fn profile_field_id(field: ProfileField) -> iced::widget::Id {
    iced::widget::Id::from(format!("profile-{field:?}"))
}

/// Widget identifier of a question field.
fn field_id(question: QuestionId, index: usize) -> iced::widget::Id {
    iced::widget::Id::from(format!("question-{}-{index}", question.value()))
}

/// `user@host:port`, or `host:port` without a user.
fn target(host: &str, port: u16, user: Option<&str>) -> String {
    let address = display_address(host, port);
    match user {
        Some(user) if !user.is_empty() => format!("{user}@{address}"),
        _ => address,
    }
}

/// Widget identifier of a tab of the sidebar's "Sessions | Tools".
#[must_use]
pub fn sidebar_tab_id(tab: SidebarTab) -> iced::widget::Id {
    iced::widget::Id::new(match tab {
        SidebarTab::Sessions => "sidebar-tab-sessions",
        SidebarTab::Tools => "sidebar-tab-tools",
    })
}

/// The sidebar's "Sessions | Tools", as the C# segmented switch (`MainWindow.xaml:355-384`):
/// two tabs sharing its width, the one `shown` underlined in the accent.
fn sidebar_tabs<'a>(shown: SidebarTab) -> Element<'a, Message> {
    let tab = |label: String, which: SidebarTab| -> Element<'a, Message> {
        let selected = shown == which;
        let mut label = text(label).size(font_size::BODY);
        if selected {
            label = label.font(styles::SEMIBOLD);
        }
        container(
            button(
                column![
                    container(label)
                        .center_x(Length::Fill)
                        .center_y(SIDEBAR_TAB_HEIGHT - SIDEBAR_TAB_UNDERLINE),
                    container(iced::widget::space())
                        .width(Length::Fill)
                        .height(SIDEBAR_TAB_UNDERLINE)
                        .style(styles::underline(selected)),
                ]
                .width(Length::Fill),
            )
            .padding(0.0)
            .width(Length::Fill)
            .style(styles::sidebar_tab(selected))
            .on_press(Message::App(AppMessage::Tools(
                ToolsMessage::ShowSidebarTab(which),
            ))),
        )
        .id(sidebar_tab_id(which))
        .width(Length::FillPortion(1))
        .into()
    };
    row![
        tab(fl!("ui-sidebar-title"), SidebarTab::Sessions),
        tab(fl!("ui-sidebar-tools-tab"), SidebarTab::Tools),
    ]
    .width(Length::Fill)
    .into()
}

/// The marks a tab carries after its title, on the strip or in its pane's header: a macro
/// recorded from it or typed into it, a bell rung in it while it is not `active`.
fn tab_badges<'a>(tab: &Tab, active: bool) -> Vec<Element<'a, Message>> {
    let mut badges = Vec::new();
    if tab.macro_recording.is_some() {
        badges.push(
            text(fl!("ui-tab-recording-badge"))
                .size(font_size::CAPTION)
                .style(styles::error_text)
                .into(),
        );
    } else if tab.macro_playing.is_some() {
        badges.push(
            text(fl!("ui-tab-macro-badge"))
                .size(font_size::CAPTION)
                .into(),
        );
    }
    if tab.bell && !active {
        badges.push(
            text(fl!("ui-tab-bell-badge"))
                .size(font_size::CAPTION)
                .into(),
        );
    }
    badges
}

/// The mark of a tab whose output is recorded, as the C#'s; `None` when it is not.
fn transcript_mark<'a>(tab: &Tab) -> Option<Element<'a, Message>> {
    tab.transcript.is_some().then(|| {
        styles::tip(
            text(fl!("ui-tab-recording")).size(font_size::CAPTION),
            text(fl!("ui-tab-recording-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Bottom,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip)
        .into()
    })
}

/// What `tab` connects to, as the C# session header says it after the name: a server's
/// address, or a local shell's program; `None` for the default shell.
fn tab_endpoint(tab: &Tab) -> Option<String> {
    if let TabProfile::Local(shell) = &tab.profile {
        return shell
            .program
            .as_deref()
            .and_then(|program| std::path::Path::new(program).file_name())
            .map(|name| name.to_string_lossy().into_owned());
    }
    tab.profile
        .endpoint()
        .map(|(host, port)| server_text(&target(host, port, tab.profile.username())))
}

/// Where the application keeps its files; the working directory when the platform has
/// no home.
/// Heimdall-rs's name in the system's credential store, apart from the C# Heimdall's.
const CREDENTIAL_SERVICE: &str = "Heimdall-rs";

fn config() -> AppConfig {
    AppConfig {
        profiles_file: paths::profiles_file().unwrap_or_else(|| PathBuf::from(PROFILES_FILE_NAME)),
        known_hosts: paths::known_hosts_file()
            .unwrap_or_else(|| PathBuf::from(KNOWN_HOSTS_FILE_NAME)),
        legacy_dir: paths::legacy_data_dir(),
        agent: AgentSource::Auto(AgentPreference::default()),
        initial_grid: INITIAL_GRID,
        files_start: paths::home_dir().unwrap_or_else(|| PathBuf::from(".")),
        system_credentials: SystemCredentials::keyring(&paths::credential_service(
            CREDENTIAL_SERVICE,
        )),
    }
}

/// A group of the Settings rail, as the C# Settings tabs group them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SettingsTab {
    /// The language.
    #[default]
    General,
    /// The terminals' text and colours, and session logging.
    Terminal,
    /// SSH auto-reconnect, the file transfers, the trusted host keys and the trusted FTPS
    /// certificates.
    Ssh,
    /// The trusted RDP certificates.
    Rdp,
    /// The PIN, the master password and the external credential provider.
    Security,
}

impl SettingsTab {
    /// Every tab, in the C# order.
    pub const ALL: [Self; 5] = [
        Self::General,
        Self::Terminal,
        Self::Ssh,
        Self::Rdp,
        Self::Security,
    ];

    pub(crate) fn label(self) -> String {
        match self {
            Self::General => fl!("ui-settings-tab-general"),
            Self::Terminal => fl!("ui-settings-tab-terminal"),
            Self::Ssh => fl!("ui-settings-tab-ssh"),
            Self::Rdp => fl!("ui-settings-tab-rdp"),
            Self::Security => fl!("ui-settings-tab-security"),
        }
    }
}

/// The window's state.
#[expect(
    clippy::struct_excessive_bools,
    reason = "the window's independent states: focus, panels, drags"
)]
pub struct Shell {
    app: App,
    /// The texts of the Files tabs' integrated editors.
    editors: crate::integrated_editor::Editors,
    registry: AnswerRegistry,
    /// Running connection attempts; dropping a handle aborts its task.
    connections: HashMap<TabId, Handle>,
    /// Running questions to the external credential provider, by tab and question: closing
    /// the tab drops them, which leaves the vault's queue and stops its command.
    provider_questions: HashMap<(TabId, QuestionId), (AttemptId, Handle)>,
    /// What is typed into each open question, zeroed when dropped. iced keeps its own
    /// transient copies of a field's text, which this cannot reach.
    drafts: HashMap<QuestionId, Vec<Zeroizing<String>>>,
    /// The terminals' text sizes changed by a zoom, by tab; for this run only, as the C#.
    font_sizes: HashMap<TabId, f32>,
    /// The question whose first field was last given focus.
    focused: Option<QuestionId>,
    /// Which field of the open dialog was last given focus, so it is given once.
    dialog_focus: Option<DialogFocus>,
    /// What is typed into the vault dialog or the PIN dialog, in the order it shows its
    /// fields.
    vault_fields: [Zeroizing<String>; 3],
    /// What is typed into the password field of the profile form.
    profile_password: Zeroizing<String>,
    /// What is typed into the bulk password dialog: the password, then again.
    bulk_password: [Zeroizing<String>; 2],
    /// The password typed in sudo's question, until given.
    sudo_password: Zeroizing<String>,
    /// What is typed into the key passphrase field of the profile form.
    profile_passphrase: Zeroizing<String>,
    /// The credential provider's unlock secret typed, not saved yet.
    provider_unlock: Zeroizing<String>,
    /// What is typed into the password field of the gateway dialog.
    gateway_password: Zeroizing<String>,
    /// What is typed into the key passphrase field of the gateway dialog.
    gateway_passphrase: Zeroizing<String>,
    /// Where the pointer is, for a menu to open there.
    cursor: CursorSpot,
    /// The menu open in the profile tree, and where.
    menu: Option<(TreeMenu, Point)>,
    /// The tab's own window that menu was opened in, at its cursor; `None` for the main
    /// window.
    menu_window: Option<window::Id>,
    /// The menu the open one is a submenu of, which Left goes back to.
    menu_parent: Option<TreeMenu>,
    /// What the content area shows.
    page: Page,
    /// Full screen: the window shows the session only.
    fullscreen: bool,
    /// The exit button's visibility in full screen; none outside it.
    fullscreen_chrome: Option<crate::fullscreen_chrome::FullscreenChrome>,
    /// The overlay flags at the last reading of the pointer, to log a change only.
    chrome_overlay_flags: (bool, bool, bool, bool),
    /// The pointer as the window's events say, the one feed the full-screen exit button
    /// reads: two feeds disagreeing kept its timer resetting.
    chrome_pointer: Point,
    /// The window's pointer events of the last second, for the log.
    chrome_trace: crate::fullscreen_chrome::PointerTrace,
    /// Physical pixels per logical one on the window's screen: remote desktops are drawn
    /// one of their pixels per physical one.
    density: f32,
    /// The keyboard's modifiers, for a click in the tree.
    modifiers: keyboard::Modifiers,
    /// The tree has the keyboard: a click in it took it from the session shown.
    tree_focused: bool,
    /// The tab whose port forwards panel has the keyboard: a press in the panel took it from
    /// the terminal beside it, which a press in the terminal gives back.
    forwards_focused: Option<TabId>,
    /// The moving end of a Shift+arrow range in the tree; where it started is the profile
    /// selected.
    tree_focus: Option<ProfileId>,
    /// The language the texts are in, as last chosen in the settings.
    language_shown: Option<heimdall_core::settings::Language>,
    /// The gateway picked for the references to each missing gateway, by its identifier.
    gateway_reassign: std::collections::BTreeMap<ProfileId, ProfileId>,
    /// The Files pane whose path bar is typed in, rather than showing its breadcrumb.
    path_editing: Option<(TabId, heimdall_app::files::Side)>,
    /// The Files tabs' column widths, as resized; for this run only, as the C#.
    file_columns: HashMap<TabId, crate::files_view::TabColumns>,
    /// Where the pointer is in a Files tab's panes.
    files_hover: Option<crate::files_drag::Spot>,
    /// The tab's own window the pointer was last over a Files tab's place in; `None` for
    /// the main window.
    files_hover_window: Option<window::Id>,
    /// A press on a Files tab's entry, held: a drag once the pointer moves.
    files_drag: Option<crate::files_drag::FilesDrag>,
    /// The tab's own window that press was in; `None` for the main window.
    files_drag_window: Option<window::Id>,
    /// The entries of the drag out of the window, while it lasts and a moment after:
    /// dropped back on one of its windows, they are not taken.
    dragged_out: crate::files_drag::DragOutGuard,
    /// The tab under the pointer.
    tab_hover: Option<TabId>,
    /// The tabs pass the strip's width: the button listing every tab shows.
    tab_overflow: bool,
    /// A press on a tab, a drag once the pointer moves.
    tab_drag: Option<crate::tab_drag::TabDrag>,
    /// Where the content was drawn when that drag started.
    tab_drop_area: Option<Rectangle>,
    /// The tab detached by a drag let go out of the window, and where the pointer was on
    /// the screens, in physical pixels: where its window opens.
    detach_place: Option<(FloatId, (f64, f64))>,
    /// The computer kept from sleeping while a session is open.
    sleep_guard: crate::sleep_guard::SleepGuard,
    /// A press in the tree, held: a drag once the pointer moves.
    tree_drag: Option<crate::tree_drag::TreeDrag>,
    /// The sidebar is hidden, Ctrl+B having hidden it.
    sidebar_hidden: bool,
    /// The theme Windows imposes over the one chosen: high contrast, while it is on.
    forced_theme: Option<AppTheme>,
    /// Windows asks for reduced motion: the terminals' cursors do not blink.
    reduced_motion: bool,
    /// Where the window's state is kept, and how it was left; none in tests.
    window_memory: Option<(PathBuf, heimdall_core::window_state::WindowState)>,
    /// The main window, named once it is asked to open; none in tests, which open none.
    main_window: Option<window::Id>,
    /// Every window that has opened, main or tab's own, whose title bar follows the theme.
    open_windows: std::collections::BTreeSet<window::Id>,
    /// The title bar style last given to the open windows; none before the first.
    title_bar: Option<heimdall_titlebar::Style>,
    /// The configuration folder this instance owns, where a later launch asks it to come
    /// forward; none in tests, and when started unguarded.
    instance_dir: Option<PathBuf>,
    /// The tabs' own windows, by the window's identifier.
    floating: std::collections::BTreeMap<window::Id, FloatingWindow>,
    /// The window's size, as last resized out of full screen.
    window_size: Option<iced::Size>,
    /// The window's drawn area, as last reported, in full screen too: what a tab dragged
    /// out of it is let go beyond to detach.
    window_extent: Option<iced::Size>,
    /// This computer's screens while an RDP profile form is open, as its multi-monitor
    /// picker offers them: listed when the form opens and again when the main window is
    /// rescaled or resized, never while it is drawn; none while no such form is open.
    monitors: Option<Vec<crate::rdp_options::Monitor>>,
    /// The sidebar's width, as dragged.
    sidebar_width: f32,
    /// The splitter was dragged: only then is the width saved, so a default that changes
    /// is not frozen by the last version's save.
    sidebar_dragged: bool,
    /// The height of the toolbar button the open menu hangs under, so that flipped up it
    /// clears the button; none for a menu at the pointer.
    menu_lift: f32,
    /// The handle between the sidebar and the sessions is held.
    sidebar_drag: bool,
    /// The height of the properties panel under the tree, as dragged.
    properties_height: f32,
    /// The splitter above the properties panel, while it is held.
    properties_drag: Option<PropertiesDrag>,
    /// A divider of a split tab being dragged: the tab, the divider's number, the share it
    /// is drawn at until let go.
    split_drag: Option<(TabId, usize, f32)>,
    /// The letters typed in the tree so far, and when the last one was.
    type_ahead: (String, Option<std::time::Instant>),
    /// The tool last opened from the sidebar or a card, and when: a second press on it within
    /// [`REPEAT_OPEN_WINDOW`] is the second click of a double click, not a second tab.
    last_tool_open: Option<(heimdall_app::tools::ToolId, std::time::Instant)>,
    /// The session of the tree last pressed, and when: a second press on it within
    /// [`REPEAT_OPEN_WINDOW`] is a double click, which opens a tab, never shows one.
    last_tree_press: Option<(ProfileId, std::time::Instant)>,
    /// The session whose press may show its open tab once released, as a click: set by a
    /// plain press while the setting is on, spent by the release.
    tree_press: Option<ProfileId>,
    /// Quick Connect, while open.
    palette: Option<Palette>,
    /// The terminal's search bar, while open.
    finder: Option<Finder>,
    /// The transcripts' folder as typed in the Settings page, until applied.
    log_directory: Option<String>,
    /// The external editor typed in the Settings page, until applied.
    editor_typed: Option<String>,
    /// The programs' paths typed in the Settings page, until applied, by
    /// [`ToolPath::index`].
    tool_paths_typed: [Option<String>; ToolPath::COUNT],
    /// Whether the value last applied for each was refused, by [`ToolPath::index`]: the page
    /// says so under the field.
    tool_paths_refused: [bool; ToolPath::COUNT],
    /// The Settings page's box of resolution presets.
    presets: crate::presets_editor::PresetsEditor,
    /// The profile form's box of local forwards, over the draft's text.
    local_forwards: crate::local_forwards_editor::LocalForwardsEditor,
    /// The Settings page's external tools, as edited.
    external_tools: crate::external_tools_view::ExternalToolsEditor,
    /// The Settings page's `MobaXterm` import variables, as edited.
    mobaxterm_variables: crate::mobaxterm_variables_view::MobaxtermVariablesEditor,
    /// The Settings page's terminal highlight rules, as edited, and compiled.
    terminal_highlights: crate::terminal_highlight_view::HighlightsEditor,
    /// The Settings page's shared session sources, as edited.
    shared_sources: crate::shared_sources_view::SharedSourcesEditor,
    /// The shared source whose import report is open.
    shared_report: Option<String>,
    /// What the last copy or export of that report said, shown under it.
    shared_report_status: Option<String>,
    /// The terminals' font size as typed in the Settings page, until applied.
    font_size_typed: Option<String>,
    /// The numbers of the session card as typed in the Settings page, until applied, by
    /// [`SessionField::index`].
    session_typed: [Option<String>; SessionField::COUNT],
    /// The search typed over the trusted SSH host keys.
    host_key_search: String,
    /// How the trusted SSH host keys are sorted, while the application runs.
    host_key_sort: HostKeySort,
    /// The section open on the Settings rail, kept while the application runs.
    settings_section: SettingsSection,
    /// Whether the Settings rail has the keyboard, as the C# rail's single Tab stop: from a
    /// click on a section until the next press elsewhere or Tab, so Up and Down never move
    /// it while a field or a list has them.
    settings_rail_focused: bool,
    /// The profile form's tab shown, General each time the form opens.
    profile_tab: ProfileTab,
    /// The pill sub-tab of the RDP options shown, Display & Audio each time the form opens.
    rdp_sub_tab: RdpSubTab,
    /// Whether the local shell form's list of common shells is open.
    presets_open: bool,
    /// Whether a save of the open profile form was refused: from then on, as the C# server
    /// dialog, each tab's header counts the fields left to fix on it.
    profile_refused: bool,
    /// What the Settings page's search holds: while it holds a word, the rows it finds are
    /// shown in place of the tab.
    settings_search: String,
    /// The row a "Go to setting" of the security overview showed, outlined until another
    /// tab or a search is chosen.
    settings_highlight: Option<SettingRow>,
    /// The search typed over the trusted RDP certificates.
    certificate_search: String,
    /// The search typed over the trusted FTPS certificates.
    ftps_certificate_search: String,
    /// The search typed over the trusted VNC certificates.
    vnc_certificate_search: String,
    /// The window's own last key, click or wheel turn: the idle time where the computer's
    /// cannot be read.
    last_input: std::time::Instant,
    /// How many files dragged from Explorer are over the window: none once they leave or
    /// drop.
    files_hovered: usize,
    /// The files of the drops still gathered, by the window they were dropped on.
    drops: crate::drop_batch::DropBatches,
    /// A field that gets the keyboard once this update is drawn: Quick Connect's or the
    /// search bar's, just opened.
    focus_next: Option<iced::widget::Id>,
    /// Desktops shown otherwise than their protocol's default: fitted or matched.
    desktop_fit: HashMap<TabId, (bool, Option<(u16, u16)>)>,
    /// The failures whose "Diagnostic details" are open.
    failure_details_open: HashSet<TabId>,
    /// The desktops whose bar shows the redirections they do not share too.
    redirections_shown: HashSet<TabId>,
    /// The letterbox hint of each desktop.
    letterbox_hints: HashMap<TabId, crate::rdp_status::LetterboxHint>,
    /// What the tree's search holds: the profiles it finds are shown.
    search: String,
    /// What the tool tabs hold, by tab.
    tools: crate::tools::ToolPanes,
    /// Told of the lock, so that a save dialog answered behind it writes nothing.
    save_gate: std::sync::Arc<crate::file_dialog::SaveGate>,
    /// What the filter of the sidebar's Tools tab holds.
    tools_filter: String,
    /// What the Tools page's search holds.
    tools_search: String,
    /// The welcome tour shown over the window.
    tour: Option<crate::onboarding::Tour>,
    /// The welcome tour waits to be shown at the first start: until the PIN and the master
    /// password are given, and no dialog is open.
    tour_pending: bool,
}

/// What the content area shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    /// The tab shown.
    Tab,
    /// Every tunnel, as the C# Tunnels page.
    Tunnels,
    /// The scheduled connections, as the C# Scheduled page.
    Scheduled,
    /// About Heimdall, as the C# About page.
    About,
    /// The built-in tools, as the C# Tools page.
    Tools,
    /// The settings, over the tab shown when they were opened: showing another tab leaves
    /// them.
    Settings {
        /// That tab.
        over: Option<TabId>,
    },
}

/// A page of the window's navigation, as the C# toolbar's tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    /// The sessions: the tree beside them.
    Sessions,
    /// Every tunnel.
    Tunnels,
    /// The scheduled connections.
    Scheduled,
    /// The built-in tools.
    Tools,
    /// The settings.
    Settings,
    /// About Heimdall.
    About,
}

impl Destination {
    /// Every page, in the C# order.
    pub const ALL: [Self; 6] = [
        Self::Sessions,
        Self::Tunnels,
        Self::Scheduled,
        Self::Tools,
        Self::Settings,
        Self::About,
    ];

    fn label(self) -> String {
        match self {
            Self::Sessions => fl!("ui-nav-sessions"),
            Self::Tunnels => fl!("ui-nav-tunnels"),
            Self::Scheduled => fl!("ui-nav-scheduled"),
            Self::Tools => fl!("ui-nav-tools"),
            Self::Settings => fl!("ui-nav-settings"),
            Self::About => fl!("ui-nav-about"),
        }
    }
}

/// The sidebar width to keep from a saved one: a finite width the user dragged to, clamped;
/// none for no width, and for the old default, which no drag chose.
#[must_use]
pub fn kept_sidebar_width(saved: Option<f32>) -> Option<f32> {
    saved
        .filter(|width| width.is_finite() && (*width - LEGACY_SIDEBAR_WIDTH).abs() > f32::EPSILON)
        .map(|width| width.clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH))
}

/// How the window was left, as kept beside `profiles_file`. A new installation, where
/// neither the profiles, the settings nor the window's state were ever written, gets its
/// wider sidebar written at once: at the next start the folder is no longer empty. To be
/// called before anything is written there.
fn window_left(
    profiles_file: &std::path::Path,
) -> (PathBuf, heimdall_core::window_state::WindowState) {
    let memory = heimdall_core::window_state::state_path(profiles_file);
    let settings = profiles_file.with_file_name(heimdall_core::settings::SETTINGS_FILE_NAME);
    // A file that cannot be looked at counts as there: the width then stays as it was.
    let new_install = [profiles_file, &settings, &memory]
        .iter()
        .all(|file| matches!(file.try_exists(), Ok(false)));
    let mut left = heimdall_core::window_state::load(&memory);
    if new_install {
        left.sidebar_width = Some(NEW_INSTALL_SIDEBAR_WIDTH);
        if let Err(error) = heimdall_core::window_state::save(&memory, &left) {
            log::warn!("the window's state could not be written: {error}");
        }
    }
    (memory, left)
}

/// The application's name, at the head of the navigation: a name, not translated.
const APP_NAME: &str = "Heimdall-rs";
/// Between the folders listed in a question.
const FOLDER_LIST_SEPARATOR: &str = ", ";

/// Room after the application's name, as the C# title's `Margin="0,0,24,0"`: its 24 px, less
/// the gap the row puts after it. Nothing before it.
const NAV_TITLE_PADDING: iced::Padding = iced::Padding {
    top: 0.0,
    right: spacing::XL - spacing::XS,
    bottom: 0.0,
    left: 0.0,
};

/// Room at the toolbar's sides, as the C# `Mw_ToolbarLayout`'s `Margin="8,0"`: none above or
/// below, so the bar is as high as its tabs (about 34 px in the C#).
const NAV_BAR_PADDING: [f32; 2] = [0.0, spacing::SM];

/// Height of the Quick Connect button, as the C#'s `Height="30"`.
const QUICK_CONNECT_HEIGHT: f32 = 30.0;

/// Space between Quick Connect's magnifier and its words, as the C# glyph's `Margin="0,0,6,0"`.
const QUICK_CONNECT_GAP: f32 = 6.0;

/// Room after Quick Connect, as the C# button's `Margin="4,0,8,0"`.
const QUICK_CONNECT_END: f32 = spacing::SM;

/// Height of the line under the page shown.
const NAV_UNDERLINE: f32 = 2.0;

/// A row of the tree the keyboard is on.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TreeCursor {
    /// A profile.
    Profile(ProfileId),
    /// A folder, by its path.
    Folder(String),
}

/// A field given focus in a dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialogFocus {
    /// The name of a new folder or renamed entry.
    Name,
    /// A form, opened or being typed into.
    Form(DialogForm),
    /// A form refused for this reason: the field to fix.
    FormError(DialogForm, DraftError),
    /// The vault's master password.
    Vault,
    /// The PIN's first field.
    Pin,
    /// The bulk password dialog's first field.
    BulkPassword,
}

/// A dialog made of fields, focused on its name when it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialogForm {
    /// A session's.
    Profile,
    /// An SSH gateway's.
    Gateway,
}

impl Shell {
    /// The window, with the profiles on disk.
    #[must_use]
    pub fn new() -> Self {
        let config = config();
        // Read first: what is on disk tells a new installation apart.
        let (memory, left) = window_left(&config.profiles_file);
        let mut shell = Self::with_config(config);
        // Read here and nowhere else, so that no test of the application reads the
        // registry; before the first check of the servers.
        shell
            .app
            .set_probe_policy(heimdall_app::probe_policy::machine_policy());
        // The sidebar as the window was left.
        if let Some(width) = kept_sidebar_width(left.sidebar_width) {
            shell.sidebar_width = width;
            shell.sidebar_dragged = true;
        }
        shell.sidebar_hidden = left.sidebar_hidden;
        shell.properties_height =
            crate::properties_panel::kept_height(left.properties_panel_height);
        // Windows high contrast, as it is at start; looked at again while the window runs.
        shell.forced_theme =
            heimdall_app::high_contrast::system_on().then_some(AppTheme::HighContrast);
        // Windows' reduced motion, likewise.
        shell.reduced_motion = heimdall_app::reduced_motion::system_on();
        // The tree as it was left.
        shell
            .app
            .restore_tree(&left.folded, left.selected.as_deref().map(ProfileId::new));
        shell.window_memory = Some((memory, left));
        // The language chosen, once the settings are read; else the desktop's, set at start.
        if let Some(language) = shell.app.settings().language {
            crate::i18n::apply(Some(language));
        }
        // Transcripts past their retention, removed beside the start, as the C# does.
        shell.app.prune_transcripts();
        // The connection history, in the log folder as the C# `ConnectionHistory`.
        shell
            .app
            .set_connection_history(heimdall_core::paths::log_dir());
        // What Ctrl+V in a Files tab tells a newer Explorer copy by.
        shell.app.set_system_clipboard(system_clipboard);
        shell.offer_tour_on_first_run();
        shell
    }

    /// The window over `config`.
    #[must_use]
    pub fn with_config(config: AppConfig) -> Self {
        Self::with_app(App::new(config))
    }

    /// The window over an application core already in some state.
    #[must_use]
    #[expect(clippy::too_many_lines, reason = "one line per field of the window")]
    pub fn with_app(mut app: App) -> Self {
        app.set_transcript_lines(crate::transcript_lines::lines());
        crate::logging::set_enabled(app.settings().diagnostics_log);
        let presets =
            crate::presets_editor::PresetsEditor::new(&app.settings().rdp_resolution_presets);
        let external_tools =
            crate::external_tools_view::ExternalToolsEditor::new(&app.settings().external_tools);
        let mobaxterm_variables = crate::mobaxterm_variables_view::MobaxtermVariablesEditor::new(
            &app.settings().mobaxterm_variables,
        );
        let terminal_highlights = crate::terminal_highlight_view::HighlightsEditor::new(
            &app.settings().terminal_highlight_rules,
        );
        let shared_sources =
            crate::shared_sources_view::SharedSourcesEditor::new(&app.settings().shared_sources);
        let language_shown = app.settings().language;
        Self {
            app,
            editors: crate::integrated_editor::Editors::default(),
            registry: AnswerRegistry::default(),
            connections: HashMap::new(),
            provider_questions: HashMap::new(),
            drafts: HashMap::new(),
            font_sizes: HashMap::new(),
            focused: None,
            dialog_focus: None,
            vault_fields: Default::default(),
            profile_password: Zeroizing::default(),
            bulk_password: Default::default(),
            sudo_password: Zeroizing::default(),
            profile_passphrase: Zeroizing::default(),
            provider_unlock: Zeroizing::default(),
            gateway_password: Zeroizing::default(),
            gateway_passphrase: Zeroizing::default(),
            cursor: CursorSpot::default(),
            menu: None,
            menu_window: None,
            menu_parent: None,
            page: Page::Tab,
            fullscreen: false,
            fullscreen_chrome: None,
            chrome_overlay_flags: (false, false, false, false),
            chrome_pointer: Point::ORIGIN,
            chrome_trace: crate::fullscreen_chrome::PointerTrace::new(),
            density: 1.0,
            modifiers: keyboard::Modifiers::empty(),
            tree_focused: false,
            forwards_focused: None,
            tree_focus: None,
            language_shown,
            gateway_reassign: std::collections::BTreeMap::new(),
            path_editing: None,
            file_columns: HashMap::new(),
            files_hover: None,
            files_hover_window: None,
            files_drag: None,
            files_drag_window: None,
            dragged_out: crate::files_drag::DragOutGuard::default(),
            tab_hover: None,
            tab_overflow: false,
            tab_drag: None,
            tab_drop_area: None,
            detach_place: None,
            sleep_guard: crate::sleep_guard::SleepGuard::new(),
            tree_drag: None,
            sidebar_hidden: false,
            forced_theme: None,
            reduced_motion: false,
            window_memory: None,
            main_window: None,
            open_windows: std::collections::BTreeSet::new(),
            title_bar: None,
            instance_dir: None,
            floating: std::collections::BTreeMap::new(),
            window_size: None,
            window_extent: None,
            monitors: None,
            sidebar_width: SIDEBAR_WIDTH,
            sidebar_dragged: false,
            menu_lift: 0.0,
            sidebar_drag: false,
            properties_height: crate::properties_panel::DEFAULT_HEIGHT,
            properties_drag: None,
            split_drag: None,
            type_ahead: (String::new(), None),
            palette: None,
            finder: None,
            focus_next: None,
            log_directory: None,
            editor_typed: None,
            tool_paths_typed: Default::default(),
            tool_paths_refused: Default::default(),
            presets,
            local_forwards: crate::local_forwards_editor::LocalForwardsEditor::new(),
            external_tools,
            mobaxterm_variables,
            terminal_highlights,
            shared_sources,
            shared_report: None,
            shared_report_status: None,
            font_size_typed: None,
            session_typed: Default::default(),
            host_key_search: String::new(),
            host_key_sort: HostKeySort::default(),
            settings_section: SettingsSection::first_of(SettingsTab::default()),
            settings_rail_focused: false,
            profile_tab: ProfileTab::default(),
            rdp_sub_tab: RdpSubTab::default(),
            presets_open: false,
            profile_refused: false,
            settings_search: String::new(),
            settings_highlight: None,
            certificate_search: String::new(),
            ftps_certificate_search: String::new(),
            vnc_certificate_search: String::new(),
            last_input: std::time::Instant::now(),
            last_tool_open: None,
            last_tree_press: None,
            tree_press: None,
            files_hovered: 0,
            drops: crate::drop_batch::DropBatches::default(),
            desktop_fit: HashMap::new(),
            failure_details_open: HashSet::new(),
            redirections_shown: HashSet::new(),
            letterbox_hints: HashMap::new(),
            search: String::new(),
            tools: crate::tools::ToolPanes::default(),
            save_gate: crate::file_dialog::save_gate(),
            tools_filter: String::new(),
            tools_search: String::new(),
            tour: None,
            tour_pending: false,
        }
        .with_tool_panes()
    }

    /// The tool tabs' states made for the tabs the core already holds.
    fn with_tool_panes(mut self) -> Self {
        self.tools.sync(&self.app);
        self
    }

    /// The field Ctrl+F gives the keyboard to: the Settings page's search on that page, as
    /// the C# Settings tab's; a Files tab's filter in its lists, as the C# file browser's;
    /// else the tree's search.
    #[must_use]
    pub fn search_field(&self) -> iced::widget::Id {
        if self.settings_shown() {
            return settings_search_field_id();
        }
        match self.shown_files_side() {
            Some((tab, side)) => files_view::field_id(tab, side, files_view::PaneField::Filter),
            None => search_field_id(),
        }
    }

    /// Whether the settings are shown.
    #[must_use]
    pub fn settings_shown(&self) -> bool {
        self.page
            == Page::Settings {
                over: self.shown_tab_id(),
            }
    }

    /// The tab of the strip shown, whichever pane of its split has the keyboard.
    fn shown_tab_id(&self) -> Option<TabId> {
        self.app.shown_tab().map(|tab| tab.id)
    }

    /// The application core.
    #[must_use]
    pub fn app(&self) -> &App {
        &self.app
    }

    /// The application core, the window dropped.
    #[must_use]
    pub fn into_app(self) -> App {
        self.app
    }

    /// Takes `monitors` as this computer's screens for the RDP profile form open, in place
    /// of those listed, until the window is next rescaled or resized or the form closes:
    /// what a test gives the multi-monitor picker.
    pub fn set_monitors(&mut self, monitors: Vec<crate::rdp_options::Monitor>) {
        self.monitors = Some(monitors);
    }

    /// Whether something typed into `question` is held.
    #[must_use]
    pub fn holds_draft(&self, question: QuestionId) -> bool {
        self.drafts.contains_key(&question)
    }

    /// Window title: the application's name, fixed whatever tab is active, as the C#
    /// window's static title.
    #[must_use]
    pub fn title(&self) -> String {
        fl!("ui-window-title")
    }

    /// The title of the window `window`: a tab's own window's as the C# names it, the main
    /// window's as [`Self::title`], the application's name for any other; followed by the
    /// data folder of an alternate instance (`--data-dir`), or a test build's test data
    /// folder.
    #[must_use]
    pub fn window_title(&self, window: window::Id) -> String {
        #[cfg(feature = "test-data-dir")]
        return crate::test_data::titled(self.own_window_title(window));
        #[cfg(not(feature = "test-data-dir"))]
        return crate::data_root::titled(self.own_window_title(window));
    }

    /// The title of the window `window`, as [`Self::window_title`] says it before a test
    /// data folder.
    fn own_window_title(&self, window: window::Id) -> String {
        // Behind the lock screen, no session is named.
        if !self.gated()
            && let Some(tab) = self.floating_tab_of(window)
        {
            return fl!("ui-window-title-detached", tab = tab.display_title());
        }
        if from_main(self.main_window, window) {
            self.title()
        } else {
            fl!("ui-window-title")
        }
    }

    /// What starts with the application: Credential Guard checked in the background when the
    /// settings require it, so that the first embedded RDP session does not wait for it; the
    /// user's OpenSSH `known_hosts` imported in the background when chosen, as the C#
    /// does at startup, the folders' permissions already set; and the legacy PowerShell
    /// Heimdall looked for from the program's folder, as the C# does, while no profile is
    /// saved.
    pub fn start_tasks(&mut self) -> Task<Message> {
        let mut effects = self.app.warm_credential_guard();
        effects.extend(self.app.merge_revocations_at_startup());
        effects.extend(self.app.sync_known_hosts_at_startup());
        effects.extend(self.app.look_for_legacy_installation(paths::program_dir()));
        let tasks: Vec<Task<Message>> =
            effects.into_iter().map(|effect| self.run(effect)).collect();
        Task::batch(tasks)
    }

    /// Names the main window, asked to open: its events are the only ones taken, and the
    /// dialogs, the screenshot and the place kept at exit are its own.
    pub fn set_main_window(&mut self, window: window::Id) {
        self.main_window = Some(window);
    }

    /// Answers the later launches' requests to come forward, left in `dir`, the
    /// configuration folder this instance owns.
    pub fn watch_instance(&mut self, dir: PathBuf) {
        self.instance_dir = Some(dir);
    }

    /// Draws the window `window`: a tab's own window with its session, the main window as
    /// [`Self::view`], nothing in any other.
    #[must_use]
    pub fn window_view(&self, window: window::Id) -> Element<'_, Message> {
        if let Some(floating) = self.floating.get(&window) {
            self.floating_view(window, floating.key)
        } else if from_main(self.main_window, window) {
            self.view()
        } else {
            iced::widget::space().into()
        }
    }

    /// The window `tab` is detached to, once it is asked to open.
    #[must_use]
    pub fn floating_window(&self, tab: TabId) -> Option<window::Id> {
        self.app
            .floating_of(tab)
            .and_then(|key| self.window_of(key))
    }

    /// The window the application calls `key`.
    fn window_of(&self, key: FloatId) -> Option<window::Id> {
        self.floating
            .iter()
            .find(|(_, floating)| floating.key == key)
            .map(|(window, _)| *window)
    }

    /// The tab shown in `window`, a tab's own window.
    fn floating_tab_of(&self, window: window::Id) -> Option<&Tab> {
        self.floating
            .get(&window)
            .and_then(|floating| self.app.floating_tab(floating.key))
    }

    /// The window a question about `tab` is held by: its own window when it is detached,
    /// else the main one.
    fn owner_of(&self, tab: TabId) -> Option<window::Id> {
        self.floating_window(tab).or(self.main_window)
    }

    /// Physical pixels per logical one on the screen `tab` is drawn on.
    fn density_of(&self, tab: TabId) -> f32 {
        self.floating_window(tab)
            .and_then(|window| self.floating.get(&window))
            .map_or(self.density, |floating| floating.scale)
    }

    /// A tab's own window: its header above its session, drawn as its tab draws it, every
    /// message of the session marked as the window's; over a Files tab, the files dragged
    /// from Explorer said and its menu open; behind the lock, a veil.
    fn floating_view(&self, window: window::Id, key: FloatId) -> Element<'_, Message> {
        let Some(tab) = self.app.floating_tab(key).filter(|_| !self.gated()) else {
            return crate::floating_view::veil();
        };
        let Some(floating) = self.floating.get(&window) else {
            return crate::floating_view::veil();
        };
        let route = self.app.tab_route(tab);
        let heading = crate::floating_view::Header {
            key,
            state: SessionState::of(tab),
            kind: self.app.tab_kind(tab).label().to_owned(),
            title: tab.display_title().to_owned(),
            route: (!route.is_empty()).then(|| {
                let names = route
                    .iter()
                    .map(|name| server_text(name))
                    .collect::<Vec<_>>()
                    .join(&fl!("ui-route-test-separator"));
                fl!("ui-connect-via", route = names)
            }),
        };
        let body = self
            .tab_page(tab, true)
            .map(move |message| Message::InFloating(window, Box::new(message)));
        let mut layers = stack![crate::floating_view::view(heading, body)];
        if let Some(files) = tab
            .files
            .as_deref()
            .filter(|_| floating.hovered > 0 && takes_drops(tab))
        {
            layers = layers.push(drop_layer(files, floating.hovered));
        }
        if let Some(menu) = self.floating_menu(tab.id) {
            layers = layers
                .push(menu.map(move |message| Message::InFloating(window, Box::new(message))));
        }
        CursorTracker::new(layers, floating.cursor.clone()).into()
    }

    /// Theme: the one the Settings page chose, tinted with its accent; high contrast while
    /// Windows has it on. The terminals keep their own colour scheme, apart from it as in
    /// the C#.
    #[must_use]
    pub fn theme(&self) -> Theme {
        crate::themes::theme(self.theme_shown(), self.app.settings().accent)
    }

    /// Whether Windows asks for reduced motion, as last looked at.
    #[must_use]
    pub fn reduced_motion(&self) -> bool {
        self.reduced_motion
    }

    /// The theme drawn: Windows high contrast's while it is on, else the one chosen.
    #[must_use]
    pub fn theme_shown(&self) -> AppTheme {
        self.forced_theme.unwrap_or(self.app.settings().theme)
    }

    /// The colours the integrated editor highlights code with, light on a light theme.
    fn editor_syntax(&self) -> iced::highlighter::Theme {
        crate::themes::syntax(self.theme_shown())
    }

    /// The application's own timers: the sessions kept alive, the servers checked, the
    /// look for a newer release.
    fn background_ticks(&self) -> Vec<Subscription<Message>> {
        let mut ticks = Vec::new();
        if let Some(interval) = self.app.tmout_reset_interval() {
            ticks.push(
                iced::time::every(interval).map(|_| Message::App(AppMessage::TmoutResetTick)),
            );
        }
        // The time left of a share running, drawn every second.
        if self.app.share_status().is_some() {
            ticks.push(
                iced::time::every(crate::share_view::TICK)
                    .map(|_| Message::App(AppMessage::Share(heimdall_app::ShareMessage::Tick))),
            );
        }
        // The scheduled connections looked at every minute, as the C# task scheduler.
        if self.app.schedules_connections() {
            ticks.push(
                iced::time::every(heimdall_app::SCHEDULED_TICK)
                    .map(|_| Message::App(AppMessage::ScheduledTick)),
            );
        }
        // The shared session files looked at for a change, as the C# source watcher.
        if self.app.watches_shared_sources() {
            ticks.push(
                iced::time::every(heimdall_app::shared_sessions::POLL_INTERVAL)
                    .map(|_| Message::App(AppMessage::SharedTick)),
            );
        }
        // Every server checked in the background, as the C# session health monitor.
        if let Some(interval) = self.app.reachability_interval() {
            ticks.push(
                iced::time::every(interval).map(|_| Message::App(AppMessage::ReachabilityTick)),
            );
        }
        // The look for a newer release, a while after start then hourly, as the C# banner's.
        if let Some(interval) = self.app.update_tick_interval() {
            ticks.push(
                iced::time::every(interval)
                    .map(|_| Message::App(AppMessage::Update(heimdall_app::UpdateMessage::Tick))),
            );
        }
        // The servers whose health panel is shown, asked as the C# asks them.
        if let Some(interval) = self.app.health_interval() {
            ticks.push(iced::time::every(interval).map(|_| Message::App(AppMessage::HealthTick)));
        }
        // The Citrix tabs' clients, looked at as the C# health check looks at its session.
        if self.app.polls_citrix() {
            ticks.push(
                iced::time::every(heimdall_app::citrix_session::HEALTH_INTERVAL)
                    .map(|_| Message::App(AppMessage::CitrixTick)),
            );
        }
        if let Some(interval) = self.app.anti_idle_interval() {
            ticks.push(iced::time::every(interval).map(|_| Message::App(AppMessage::AntiIdleTick)));
        }
        // The RDP desktops settling after connecting, while one does: the end of the wait
        // and the session bar's countdown.
        if let Some(interval) = self.app.stabilization_interval() {
            ticks.push(
                iced::time::every(interval)
                    .map(|at| Message::App(AppMessage::StabilizationTick(at))),
            );
        }
        // Windows high contrast turned on or off while the window is open.
        if heimdall_app::high_contrast::WATCHED {
            ticks.push(
                iced::time::every(heimdall_app::high_contrast::POLL)
                    .map(|_| Message::SystemHighContrast(heimdall_app::high_contrast::system_on())),
            );
        }
        // Windows' animation effects turned on or off while the window is open.
        if heimdall_app::reduced_motion::WATCHED {
            ticks.push(
                iced::time::every(heimdall_app::reduced_motion::POLL).map(|_| {
                    Message::SystemReducedMotion(heimdall_app::reduced_motion::system_on())
                }),
            );
        }
        // Full screen: the pointer read as the C# polls it, and the fade drawn while it runs.
        if let Some(chrome) = self.fullscreen_chrome.as_ref().filter(|_| self.fullscreen) {
            let interval = if chrome.is_fading(std::time::Instant::now()) {
                crate::fullscreen_chrome::FADE_FRAME
            } else {
                crate::fullscreen_chrome::POLL_INTERVAL
            };
            ticks.push(iced::time::every(interval).map(Message::ChromeTick));
            // The pointer as the window sees it, whatever widget took the event: a tree of
            // widgets may not hand every move to the tracker that records it.
            ticks.push(in_main_window(
                window_tagged!(fullscreen_pointer_event),
                self.main_window,
            ));
        }
        ticks
    }

    /// Window events and shortcuts.
    pub fn subscription(&self) -> Subscription<Message> {
        // The main window's events only: another window's keys, moves and closing are not
        // the main window's.
        let main = self.main_window;
        let events = Subscription::batch([
            in_main_window(window_tagged!(window_event), main),
            // The screen's density is known once the window is open.
            in_main_window(
                window::open_events().map(|id| (id, Message::WindowOpened(id))),
                main,
            ),
            // Every window, the tabs' own included: its title bar takes the theme's colours.
            window::open_events().map(Message::TitleBarWindowOpened),
            window::close_events().map(Message::TitleBarWindowClosed),
            // A daemon outlives its windows: the main window closed, the application ends.
            in_main_window(
                window::close_events().map(|id| (id, Message::MainWindowClosed)),
                main,
            ),
            // The tabs' own windows: their close, focus and screen, each marked as its own.
            window_tagged!(crate::floating_view::window_event)
                .with(main)
                .filter_map(crate::floating_view::from_floating),
        ]);
        // A countdown shown: a tab's next attempt, or the minutes before a master password
        // or a PIN is taken again.
        let locked_out = matches!(
            &self.app.dialog,
            Some(
                Dialog::Vault(VaultDialog {
                    problem: Some(VaultProblem::LockedOut { .. }),
                    ..
                }) | Dialog::Pin(PinDialog {
                    problem: Some(PinFailure::LockedOut { .. }),
                    ..
                })
            )
        );
        let mut subscriptions = vec![events];
        // A later launch handing over to this instance, as the C# activation event.
        if let Some(dir) = &self.instance_dir {
            subscriptions.push(crate::single_instance::requests(dir.clone()));
        }
        // A drag of a Files tab's entries, followed in the window it started in.
        if self.files_drag.is_some() {
            subscriptions.push(in_main_window(
                window_tagged!(crate::files_drag::drag_event),
                self.files_drag_window.or(main),
            ));
        }
        if self.tab_drag.is_some() {
            subscriptions.push(in_main_window(
                window_tagged!(crate::tab_drag::drag_event),
                main,
            ));
        }
        if self.tree_drag.is_some() {
            subscriptions.push(in_main_window(
                window_tagged!(crate::tree_drag::drag_event),
                main,
            ));
        }
        if self.sidebar_drag {
            subscriptions.push(in_main_window(window_tagged!(sidebar_drag_event), main));
        }
        if self.properties_drag.is_some() {
            subscriptions.push(in_main_window(window_tagged!(properties_drag_event), main));
        }
        if locked_out
            || self.app.tabs.iter().any(|tab| tab.retry.is_some())
            || self.tunnels_need_tick()
            || self.app.undo_offer().is_some()
            || self.letterbox_shown(std::time::Instant::now())
        {
            subscriptions.push(iced::time::every(COUNTDOWN_TICK).map(|_| Message::Tick));
        }
        subscriptions.extend(self.background_ticks());
        // The tool tabs following a file.
        subscriptions.push(self.tools.subscription());
        // The idle time measured while the workspace can lock by itself, as the C# idle
        // timer. Where it is not the computer's, the window's own input is always counted:
        // counted only once a threshold is set, the time before would count as idle, and
        // the workspace would lock as soon as one is.
        if self.app.watches_idle() {
            subscriptions
                .push(iced::time::every(heimdall_app::IDLE_POLL).map(|_| Message::IdleTick));
        }
        if !crate::idle::SYSTEM_WIDE {
            subscriptions.push(event::listen_with(crate::idle::input_event));
        }
        // Saves of files edited in an external editor, looked at while there are some.
        if self.app.has_edits() {
            subscriptions.push(
                iced::time::every(heimdall_app::external_edit::EDIT_LOOK)
                    .map(|_| Message::App(AppMessage::Files(FilesMessage::EditTick))),
            );
        }
        Subscription::batch(subscriptions)
    }

    /// Applies a message, then keeps the computer awake while a session is connected, as
    /// the C# `SleepPrevention` does when the setting is on.
    pub fn step(&mut self, message: Message) -> Task<Message> {
        let task = self.update(message);
        let task = Task::batch([task, self.sync_floating(), self.sync_title_bars()]);
        let awake = self.app.settings().prevent_sleep
            && self
                .app
                .tabs
                .iter()
                .any(|tab| tab.phase == Phase::Connected);
        self.sleep_guard.hold(awake);
        task
    }

    /// Whether the computer is kept from sleeping now.
    #[must_use]
    pub fn keeps_awake(&self) -> bool {
        self.sleep_guard.held()
    }

    /// The title bars of the open windows, set again when the theme drawn changed, as the C#
    /// `WindowThemeHelper` gives each window the colours of the theme it is shown in. A window
    /// opening takes the current style on its own.
    fn sync_title_bars(&mut self) -> Task<Message> {
        let style = crate::title_bar::style_of(self.theme_shown());
        if self.title_bar == Some(style) {
            return Task::none();
        }
        self.title_bar = Some(style);
        Task::batch(
            self.open_windows
                .iter()
                .map(|id| crate::title_bar::apply(*id, style)),
        )
    }

    /// The tabs' own windows as the core has them: a window whose tab went back or is gone
    /// closes, a tab detached with no window gets one; the search bar of a tab detached
    /// closes, the main window's keys no longer reaching it, and so does a window's bar
    /// over a tab it no longer shows, its session opened again as another.
    fn sync_floating(&mut self) -> Task<Message> {
        if self
            .finder
            .as_ref()
            .is_some_and(|finder| self.app.is_floating(finder.tab))
        {
            self.finder = None;
        }
        for floating in self.floating.values_mut() {
            let shown = self.app.floating_tab(floating.key).map(|tab| tab.id);
            if floating
                .finder
                .as_ref()
                .is_some_and(|finder| Some(finder.tab) != shown)
            {
                floating.finder = None;
            }
        }
        let gone: Vec<FloatId> = self
            .floating
            .values()
            .map(|floating| floating.key)
            .filter(|key| self.app.floating_tab(*key).is_none())
            .collect();
        let missing: Vec<FloatId> = self
            .app
            .floating()
            .iter()
            .map(|floating| floating.key)
            .filter(|key| self.window_of(*key).is_none())
            .collect();
        let mut tasks: Vec<Task<Message>> = gone
            .into_iter()
            .map(|key| self.close_floating(key))
            .collect();
        tasks.extend(missing.into_iter().map(|key| self.open_floating(key)));
        Task::batch(tasks)
    }

    /// Opens the window of the tab detached as `key`, at the C# size, and gives it the
    /// focus; one already open is focused. Centred, as the C#'s, unless the tab was dragged
    /// out of the main window: then opened hidden, moved for the pointer to be on its title
    /// bar, then shown.
    fn open_floating(&mut self, key: FloatId) -> Task<Message> {
        if let Some(window) = self.window_of(key) {
            return focus_window(window);
        }
        let place = self
            .detach_place
            .take()
            .filter(|(placed, _)| *placed == key)
            .map(|(_, pointer)| pointer);
        let settings = window::Settings {
            visible: place.is_none(),
            ..crate::floating_view::settings()
        };
        let (window, opened) = window::open(settings);
        self.floating
            .insert(window, FloatingWindow::new(key, self.density));
        opened.then(move |window| {
            let shown = place.map_or_else(Task::none, |pointer| {
                crate::screens::show_near_pointer(
                    window,
                    pointer,
                    crate::floating_view::WINDOW_SIZE,
                    crate::tab_drag::DETACH_GRAB,
                )
            });
            Task::batch([
                shown.chain(window::gain_focus(window)),
                window::scale_factor(window)
                    .map(move |scale| Message::Float(window, FloatEvent::Rescaled(scale))),
            ])
        })
    }

    /// Closes the window of the tab detached as `key`: its tab went back to the strip, or is
    /// gone. What was opened or pointed at in it goes with it, its menu, the place under its
    /// pointer and a drag started there, so nothing of it shows in the main window at its
    /// cursor's place.
    fn close_floating(&mut self, key: FloatId) -> Task<Message> {
        let Some(window) = self.window_of(key) else {
            return Task::none();
        };
        self.floating.remove(&window);
        if self.menu_window == Some(window) {
            self.menu = None;
            self.menu_window = None;
        }
        if self.files_hover_window == Some(window) {
            self.files_hover = None;
            self.files_hover_window = None;
        }
        if self.files_drag_window == Some(window) {
            self.files_drag = None;
            self.files_drag_window = None;
        }
        window::close(window)
    }

    /// What a tab's own window reported of itself: its close button asks the core, its
    /// focus is its session's, its screen its desktop's; the keys, drops and presses of a
    /// Files tab are that tab's.
    fn float_event(&mut self, window: window::Id, event: FloatEvent) -> Task<Message> {
        let Some(key) = self.floating.get(&window).map(|floating| floating.key) else {
            return Task::none();
        };
        let message = match event {
            // Behind the lock, the tab goes back to the strip without a question, which
            // would take the lock screen's place.
            FloatEvent::CloseRequested if self.gated() => FloatMessage::Reattach(key),
            FloatEvent::CloseRequested => FloatMessage::CloseRequested(key),
            FloatEvent::Focused(focused) => FloatMessage::Focused { key, focused },
            FloatEvent::Rescaled(scale) => {
                if let Some(floating) = self.floating.get_mut(&window) {
                    floating.scale = scale;
                }
                return Task::none();
            }
            FloatEvent::Modifiers(modifiers) => {
                self.modifiers = modifiers;
                return Task::none();
            }
            FloatEvent::TerminalFind => return self.toggle_floating_finder(window),
            // The status bar is the main window's: copied from there.
            FloatEvent::CopyStatus => {
                return self.update(Message::Shortcut(WindowShortcut::CopyStatus));
            }
            // Quick Connect is the main window's, brought forward for it.
            FloatEvent::QuickConnect => {
                let task = self.update(Message::Shortcut(WindowShortcut::QuickConnect));
                if self.palette.is_none() {
                    return task;
                }
                let main = main_window_task(self.main_window)
                    .then(|main| main.map_or_else(Task::none, focus_window));
                return Task::batch([task, main]);
            }
            FloatEvent::Escape if self.close_floating_finder(window) => return Task::none(),
            event @ (FloatEvent::FilesKey(_)
            | FloatEvent::FindKey
            | FloatEvent::Escape
            | FloatEvent::PointerPressed
            | FloatEvent::FilesHovered(_)
            | FloatEvent::FileDropped(_)
            | FloatEvent::TypeAhead(_)) => return self.floating_files_event(window, event),
        };
        let effects = self.app.update(AppMessage::Float(message));
        Task::batch(effects.into_iter().map(|effect| self.run(effect)))
    }

    /// A message of the session drawn in a tab's own window. Behind the lock it is dropped;
    /// a zoom, which names no tab, is made that tab's, and so is the close of a menu drawn
    /// there; anything else passes only when
    /// [`crate::floating_view::floating_message_allowed`] lets it, naming that tab. A menu
    /// of its Files pane opens where the pointer is in that window.
    fn in_floating(&mut self, window: window::Id, message: Message) -> Task<Message> {
        let Some(tab) = self.floating_tab_of(window) else {
            return Task::none();
        };
        if self.gated() {
            return Task::none();
        }
        if let Message::Shortcut(WindowShortcut::Zoom(zoom)) = message {
            let tab = tab.id;
            self.zoom(tab, zoom);
            return Task::none();
        }
        if matches!(message, Message::CloseTreeMenu) {
            let tab = tab.id;
            self.close_floating_menu(tab);
            return Task::none();
        }
        if !crate::floating_view::floating_message_allowed(&message, tab) {
            log::debug!("dropped from a detached window: {message:?}");
            return Task::none();
        }
        if let Message::OpenTreeMenu(menu) = message {
            let at = self
                .floating
                .get(&window)
                .map_or_else(|| self.cursor.get(), |floating| floating.cursor.get());
            self.open_tree_menu_at(menu, at, Some(window));
            return Task::none();
        }
        let hover = matches!(message, Message::FilesHover(_));
        let task = self.apply_floating(message);
        if hover {
            self.files_hover_window = Some(window);
        }
        task
    }

    /// Applies `message`, sent from a tab's own window. A dialog it opens is the main
    /// window's, as the C# dialogs are: that window is brought forward for it.
    fn apply_floating(&mut self, message: Message) -> Task<Message> {
        let asked = self.app.dialog.is_some();
        let task = self.update(message);
        if !asked && self.app.dialog.is_some() {
            let main = main_window_task(self.main_window)
                .then(|main| main.map_or_else(Task::none, focus_window));
            return Task::batch([task, main]);
        }
        task
    }

    /// Ctrl+W, as the C#: the session shown closes when nothing that takes text has the
    /// keyboard, which is asked first; with a dialog, a menu, Quick Connect, the search bar
    /// or a path bar open, the key is theirs.
    fn close_key(&mut self, message: &Message) -> Task<Message> {
        match *message {
            Message::CloseKey => {
                let open = self.app.dialog.is_some()
                    || self.palette.is_some()
                    || self.finder.is_some()
                    || self.menu.is_some()
                    || self.main_path_editing().is_some()
                    || self.app.active.is_none();
                if open {
                    Task::none()
                } else {
                    iced::advanced::widget::operate(crate::search_keys::AnyFocused::default())
                        .map(Message::CloseKeyFocus)
                }
            }
            Message::CloseKeyFocus(false) => {
                self.update(Message::Shortcut(WindowShortcut::CloseTab))
            }
            _ => Task::none(),
        }
    }

    /// Applies a message, then shows the Sessions page when it showed another tab.
    pub fn update(&mut self, message: Message) -> Task<Message> {
        let shown = self.shown_tab_id();
        let dialog_before = self.cmdlib_dialog_tab();
        let task = self.apply(message);
        self.follow_save_gate();
        self.follow_shown_tab(shown);
        // The command library's dialog takes the keyboard when it opens (the C#
        // `TxtTitle.Focus()`), and gives it back to the library's search box when it closes.
        match (dialog_before, self.cmdlib_dialog_tab()) {
            (None, Some(tab)) => {
                if let Some(field) = self.tools.cmdlib_dialog_focus(tab) {
                    return Task::batch([task, iced::widget::operation::focus(field)]);
                }
            }
            (Some(tab), None) if self.shown_tab_id() == Some(tab) => {
                return Task::batch([
                    task,
                    iced::widget::operation::focus(crate::tools::ToolPanes::cmdlib_search_field(
                        tab,
                    )),
                ]);
            }
            _ => {}
        }
        task
    }

    /// The page after the tab shown went from `before` to another one. A tab opened or
    /// chosen, from Quick Connect, the tree or a reconnection, is shown on the Sessions
    /// page, as the C# shows it before a tool's tab opens (`MainWindow.xaml.cs:2527`,
    /// `:2577`). Left on Settings, the tab showed the window's whole width under the
    /// settings' name, without its strip or the tree; left on another page, it opened
    /// unseen. No choice leaves the page: the tab shown closing, or a scheduled connection,
    /// which opens behind the tab shown and is shown only when there was none; the settings
    /// then stay, over the tab shown now.
    fn follow_shown_tab(&mut self, before: Option<TabId>) {
        let after = self.shown_tab_id();
        if after == before || self.page == Page::Tab {
            return;
        }
        let chosen = after.is_some_and(|shown| match before {
            Some(tab) => self.app.tab(tab).is_some(),
            None => !self.app.is_scheduled_tab(shown),
        });
        if chosen {
            self.page = Page::Tab;
        } else if matches!(self.page, Page::Settings { .. }) {
            self.page = Page::Settings { over: after };
        }
    }

    /// Applies a message.
    #[expect(clippy::too_many_lines, reason = "one arm per family of messages")]
    fn apply(&mut self, message: Message) -> Task<Message> {
        // A tab's own window's: answered apart, never through the main window's tab shown.
        let message = match message {
            Message::Float(window, event) => return self.float_event(window, event),
            Message::InFloating(window, message) => return self.in_floating(window, *message),
            message => message,
        };
        self.observe_letterboxes(std::time::Instant::now());
        // A click on another row of the tree ends a rename made in place, kept, as the C#
        // editor losing the focus.
        if self.inline_rename().is_some()
            && matches!(
                message,
                Message::TreeClick(_) | Message::App(AppMessage::ToggleFolder(_))
            )
        {
            let _ = self.app.update(AppMessage::ConfirmDialog);
        }
        // Behind the lock screen, the window's keys do nothing; its sessions go on. Nothing
        // else of the window is drawn to be clicked.
        if self.gated() && matches!(message, Message::Shortcut(_) | Message::FilesKey(_)) {
            return Task::none();
        }
        // Escape, a tab or a row of the tree dragged, gives the drag up first, taken by a
        // widget or not.
        if matches!(
            message,
            Message::EscapeUntaken | Message::DialogKey { confirm: false }
        ) && (self.cancel_tab_drag() || self.cancel_tree_drag())
        {
            return Task::none();
        }
        // Escape closes the list of common shells of the local shell form before the dialog.
        if self.presets_open
            && matches!(
                message,
                Message::EscapeUntaken | Message::DialogKey { confirm: false }
            )
        {
            self.presets_open = false;
            return Task::none();
        }
        // Ctrl+Tab and Ctrl+Shift+Tab go through the session form's tabs while it is open.
        if let Message::Shortcut(step @ (WindowShortcut::NextTab | WindowShortcut::PreviousTab)) =
            &message
            && let Some(task) = self.cycle_profile_tabs(*step == WindowShortcut::NextTab)
        {
            return task;
        }
        // Enter and Escape are the welcome tour's while it is shown and nothing over it.
        if let Some(tour) = self.tour_key(&message) {
            return self.update(Message::Tour(tour));
        }
        // Enter saves and Escape cancels the command library's editor while it is open as a
        // dialog over the window, as the C# `IsDefault` and `IsCancel` buttons; a menu, Quick
        // Connect or the search bar over it takes the Escape first.
        if let Some(tab) = self.cmdlib_dialog_tab()
            && self.palette.is_none()
            && self.finder.is_none()
            && self.menu.is_none()
            && let Some(confirm) = match &message {
                Message::DialogKey { confirm } => Some(*confirm),
                Message::EscapeUntaken => Some(false),
                _ => None,
            }
        {
            return self.update(Message::Tool(
                tab,
                crate::tools::ToolMessage::CmdLib(crate::tools::CommandLibraryMessage::DialogKey {
                    confirm,
                }),
            ));
        }
        // Enter, Escape and Ctrl+C no field took are the Password Generator's while it is
        // shown, as the C# `PasswordGeneratorView.OnKeyDown`.
        if let Some((tab, key)) = self.password_key(&message) {
            return self.update(Message::Tool(tab, crate::tools::ToolMessage::Password(key)));
        }
        // Ctrl+D no field took duplicates the command last used while a command library is
        // shown, as the C# `CommandLibraryView` binds it.
        if let Some(tab) = self.cmdlib_duplicate_key(&message) {
            return self.update(Message::Tool(
                tab,
                crate::tools::ToolMessage::CmdLib(
                    crate::tools::CommandLibraryMessage::DuplicateSelected,
                ),
            ));
        }
        // Up and Down no field took move the selection of the command library shown, as the
        // arrow keys of the C# list box; a Files tab, the tree and Quick Connect keep theirs
        // (the library tab is only found with none of them having the keyboard).
        if let Message::FilesKey(key @ (FilesKey::Previous | FilesKey::Next)) = &message
            && let Some(tab) = self.cmdlib_key_tab()
        {
            return self.update(Message::Tool(
                tab,
                crate::tools::ToolMessage::CmdLib(
                    crate::tools::CommandLibraryMessage::MoveSelection {
                        forward: *key == FilesKey::Next,
                    },
                ),
            ));
        }
        // Shift+Enter no field took types the command last used at the prompt, from the same
        // library tab, with the same conditions: nothing is written for a command that cannot
        // be made, and nothing is run.
        if let Some(tab) = self.cmdlib_insert_key(&message) {
            return self.update(Message::Tool(
                tab,
                crate::tools::ToolMessage::CmdLib(
                    crate::tools::CommandLibraryMessage::InsertSelected,
                ),
            ));
        }
        // Escape no widget took leaves full screen when there is nothing else to close, as
        // the C# Heimdall's.
        if matches!(message, Message::EscapeUntaken) {
            return self.update(if self.escape_leaves_fullscreen() {
                Message::ToggleFullscreen
            } else {
                Message::DialogKey { confirm: false }
            });
        }
        let message = self.files_click(message);
        self.note_focus(&message);
        // A gesture in a Files pane, the path gone to among them, gives the breadcrumb back.
        if let Message::App(AppMessage::Files(files)) = &message
            && files.gesture().is_some()
        {
            self.path_editing = None;
        }
        // A press on a folder: the folder selected, as the C# tree's click, and the start of
        // a drag of it.
        if let Message::App(AppMessage::ToggleFolder(path)) = &message {
            self.tree_focus = None;
            let _ = self.app.update(AppMessage::SelectFolder(path.clone()));
        }
        if let Message::App(AppMessage::ToggleFolder(path)) = &message
            && path != heimdall_app::NO_FOLDER
        {
            // A press the window saw released already (or a key's toggle) starts no drag.
            self.tree_drag = (!self.cursor.released()).then(|| {
                crate::tree_drag::TreeDrag::pressed(
                    crate::tree_drag::DragSource::Folder(path.clone()),
                    self.cursor.pressed_at(),
                )
            });
        }
        let reveal = matches!(
            message,
            Message::FilesKey(_) | Message::DialogKey { .. } | Message::TabKey { .. }
        ) || (matches!(message, Message::TypeAhead(_)) && !self.tree_focused);
        if let Message::FilesKey(key) = &message
            && let Some(task) = self.settings_rail_key(*key)
        {
            return task;
        }
        let asked = self.app.folder_reveals();
        let effects = match message {
            Message::App(message) => self.update_app(message),
            Message::Editor(message) => self.editors.update(message, &mut self.app),
            message @ (Message::Field { .. }
            | Message::FocusField { .. }
            | Message::VaultField { .. }
            | Message::FocusVaultField(_)
            | Message::ProviderUnlock(_)
            | Message::Search(_)
            | Message::SettingsSection(_)
            | Message::ProfileTab(_)
            | Message::RdpSubTab(_)
            | Message::ToggleShellList
            | Message::ShellPreset(_)
            | Message::ProfilePassword(_)
            | Message::BulkPasswordField { .. }
            | Message::FocusBulkPasswordField(_)
            | Message::SudoPasswordEdited(_)
            | Message::SudoPasswordConfirm
            | Message::ProfilePassphrase(_)
            | Message::GatewayPassword(_)
            | Message::GatewayPassphrase(_)
            | Message::CopyRouteReport) => return self.input_message(message),
            Message::Submit(tab) => self.reply(tab, true),
            Message::Decline(tab) => self.reply(tab, false),
            Message::Shortcut(WindowShortcut::Screenshot) => return self.screenshot(),
            Message::Shortcut(shortcut) => self.shortcut(shortcut),
            Message::DialogKey { confirm } => self.dialog_key(confirm),
            // No command library took it: it is the Enter of a dialog, as it was.
            Message::CmdLibInsertKey => self.dialog_key(true),
            // Answered above, before the rest; Ctrl+C is taken by no Password Generator
            // shown, and nothing else copies on it.
            Message::EscapeUntaken
            | Message::PasswordCopyKey
            | Message::CmdLibDuplicateKey
            | Message::Float(..)
            | Message::InFloating(..) => Vec::new(),
            Message::FilesKey(key) => self.files_key(key),
            Message::TabKey { backward } => {
                // Tab leaves the rail, as from the C# rail's single stop.
                self.settings_rail_focused = false;
                if self.tab_moves_focus() {
                    // Through the dialog's fields alone, never those under its veil; else
                    // the main window's: an operation reaches every window, and a tab's own
                    // window has fields of its own.
                    use iced::advanced::widget::operation::{focusable, scope};
                    let area = if (self.app.dialog.is_some() && self.inline_rename().is_none())
                        || self.cmdlib_dialog_tab().is_some()
                    {
                        dialog_area_id()
                    } else {
                        main_area_id()
                    };
                    return if backward {
                        iced::advanced::widget::operate(scope(area, focusable::focus_previous()))
                    } else {
                        iced::advanced::widget::operate(scope(area, focusable::focus_next()))
                    };
                }
                self.files_key(FilesKey::SwitchPane)
            }
            Message::LockKey => self.closing_menu(AppMessage::LockVault),
            Message::IdleTick => {
                // The lock this tick may bring seals the text of the editors first: handed
                // over only when this tick locks.
                let idle = crate::idle::idle_time(self.last_input);
                if self.app.idle_would_lock(idle) {
                    self.write_notes_before_lock();
                    self.hand_over_editor_texts();
                }
                self.app.update(AppMessage::Idle(idle))
            }
            Message::SystemHighContrast(on) => {
                self.forced_theme = on.then_some(AppTheme::HighContrast);
                Vec::new()
            }
            Message::SystemReducedMotion(on) => {
                self.reduced_motion = on;
                Vec::new()
            }
            Message::ChromeTick(now) => {
                self.read_fullscreen_chrome(now);
                Vec::new()
            }
            Message::ChromePointer(position) => {
                let (dx, dy) = (
                    position.x - self.chrome_pointer.x,
                    position.y - self.chrome_pointer.y,
                );
                self.chrome_trace.note(dx.hypot(dy));
                self.chrome_pointer = position;
                Vec::new()
            }
            Message::UserInput => {
                self.last_input = std::time::Instant::now();
                Vec::new()
            }
            Message::RefreshMonitors => {
                self.relist_monitors();
                Vec::new()
            }
            Message::TitleBarWindowOpened(id) => {
                self.open_windows.insert(id);
                return crate::title_bar::apply(id, crate::title_bar::style_of(self.theme_shown()));
            }
            Message::TitleBarWindowClosed(id) => {
                self.open_windows.remove(&id);
                return Task::none();
            }
            Message::MainWindowClosed => {
                // Said, so that a log ending without it or another end of its own tells of a
                // process ended from outside: killed, or a native crash.
                log::info!("the main window closed: Heimdall stops");
                // A password still counting down to its clear is cleared first.
                return self.tools.exiting().chain(iced::exit());
            }
            Message::BringForward => return self.main_window.map_or_else(Task::none, focus_window),
            message @ (Message::DesktopFit { .. }
            | Message::ToggleFullscreen
            | Message::WindowOpened(_)
            | Message::Rescaled(_)
            | Message::ShowSettings
            | Message::Navigate(_)
            | Message::ManageGateways
            | Message::ManageTrustedHostKeys
            | Message::TrustedSearch(..)
            | Message::HostKeySort(_)
            | Message::LanguageChosen(_)
            | Message::Modifiers(_)
            | Message::Tick) => return self.view_message(&message),
            message @ (Message::CloseKey | Message::CloseKeyFocus(_)) => {
                return self.close_key(&message);
            }
            // Under a dialog, the tree is not there to search.
            Message::FocusSearch if self.app.dialog.is_some() => return Task::none(),
            Message::FocusSearch => {
                let field = self.search_field();
                return operation::focus(field.clone()).chain(operation::select_all(field));
            }
            message @ (Message::SearchSubmit | Message::SearchDown) => {
                return self.search_key(&message);
            }
            message @ (Message::SettingsSearch(_)
            | Message::FindModifiedSettings
            | Message::GoToSetting(_)) => return self.settings_search_message(message),
            Message::ResetSetting(row) => self.reset_setting(row),
            Message::SubmitVault => self.submit_vault(),
            Message::SubmitPin => self.submit_pin(),
            Message::RemovePin => self.remove_pin(),
            Message::SaveProviderUnlock => self.save_provider_unlock(),
            Message::SaveProfileForm => self.save_profile_form(),
            Message::SubmitBulkPassword => self.submit_bulk_password(),
            Message::SaveGatewayForm => self.save_gateway_form(),
            Message::TestRouteForm => self.test_route_form(),
            message @ (Message::OpenTreeMenu(_)
            | Message::OpenTreeMenuBelow(..)
            | Message::CloseTreeMenu
            | Message::MenuBack
            | Message::ResetTreeFilters) => return self.tree_menu_message(message),
            Message::MenuChoice(message) => self.closing_menu(message),
            Message::VncScaling { tab, scaling } => self.vnc_scaling(tab, scaling),
            Message::MenuFullscreen(tab) => return self.menu_fullscreen(tab),
            Message::Tour(message) => self.tour_message(message),
            Message::ReplayTour => {
                self.start_tour();
                Vec::new()
            }
            Message::SplitPalette { host, axis } => {
                self.open_palette(Some((host, axis)));
                Vec::new()
            }
            Message::BrowseKeyFile => return pick_key_file(self.main_window),
            Message::BrowseCertificateFile => return pick_certificate_file(self.main_window),
            Message::Browse(target) => return self.browse(target),
            Message::ExternalToolsEdit(edit) => self.external_tools_edit(edit),
            Message::MobaxtermVariablesEdit(edit) => self.mobaxterm_variables_edit(edit),
            Message::TerminalHighlightsEdit(edit) => self.terminal_highlights_edit(edit),
            Message::SharedSourcesEdit(edit) => self.shared_sources_edit(edit),
            Message::SharedReportClose => {
                self.shared_report = None;
                self.shared_report_status = None;
                Vec::new()
            }
            Message::SharedReportCopy => return self.shared_report_copy(),
            Message::SharedReportExport => return self.shared_report_export(),
            Message::SharedReportExported(result) => {
                self.shared_report_status = Some(match result {
                    Ok(path) => fl!("ui-shared-report-exported", path = path),
                    Err(detail) => fl!("ui-shared-report-export-failed", detail = detail),
                });
                Vec::new()
            }
            Message::Browsed(target, path) => self.browsed(target, path),
            Message::CopyError(tab) => return self.copy_error(tab),
            Message::ToggleFailureDetails(tab) => {
                if !self.failure_details_open.remove(&tab) {
                    self.failure_details_open.insert(tab);
                }
                Vec::new()
            }
            Message::ShowDisabledRedirections(tab) => {
                self.redirections_shown.insert(tab);
                Vec::new()
            }
            Message::CopyCrypto(tab) => {
                return self
                    .app
                    .tab(tab)
                    .and_then(|tab| crate::forwards_view::crypto_summary(&tab.forwards))
                    .map_or_else(Task::none, iced::clipboard::write);
            }
            Message::CopyAnonymousError(tab) => {
                return self
                    .anonymous_report(tab, std::time::SystemTime::now())
                    .map_or_else(Task::none, iced::clipboard::write);
            }
            Message::EditPath { tab, side } => {
                self.edit_path(tab, side);
                Vec::new()
            }
            Message::FileColumns { tab, side, widths } => {
                // Tabs closed since leave their widths behind no longer.
                self.file_columns
                    .retain(|id, _| self.app.tab(*id).is_some());
                let columns = self.file_columns.entry(tab).or_default();
                *columns = columns.with(side, widths);
                Vec::new()
            }
            message @ (Message::TreeClick(_)
            | Message::ContentFocus
            | Message::ForwardsFocus(_)
            | Message::TerminalFocus
            | Message::ContentRelease
            | Message::TreeShortcut(_)
            | Message::TreeHover(_)
            | Message::TreeHoverLeft(_)
            | Message::TreeDragMoved(_)
            | Message::TreeDragEnd
            | Message::TreeDragCancel
            | Message::MenuKey
            | Message::TypeAhead(_)
            | Message::SidebarDragStart
            | Message::WindowResized(_)
            | Message::SidebarDragged(_)
            | Message::SidebarDragEnd) => self.tree_input(message),
            message @ (Message::PropertiesDragStart { .. }
            | Message::PropertiesDragged(_)
            | Message::PropertiesDragEnd) => self.properties_drag_message(&message),
            Message::GatewayReassignPicked { missing, to } => {
                self.gateway_reassign.insert(missing, to);
                Vec::new()
            }
            Message::TabDragMoved(at) => return self.tab_drag_moved(at),
            message @ (Message::TabHover(_)
            | Message::TabHoverLeft(_)
            | Message::TabOverflow(_)
            | Message::TabDropArea(_)
            | Message::TabDragEnd) => self.tab_drag_message(&message),
            message @ (Message::SplitDragged { .. } | Message::SplitReleased { .. }) => {
                self.split_drag_message(&message)
            }
            Message::FilesDragLeft => return self.drag_out(),
            Message::FilesDragMoved(at) if self.drag_leaves(at) => return self.drag_out(),
            Message::FilesDraggedOut(round, result) => return self.drag_out_ended(round, &result),
            Message::FilesDragOutSettled(round) => {
                self.dragged_out.settled(round);
                Vec::new()
            }
            message @ (Message::FilesHover(_)
            | Message::FilesHoverLeft(_)
            | Message::PointerPressed
            | Message::FilesDragMoved(_)
            | Message::FilesDragEnd) => self.files_drag_message(&message),
            message @ (Message::PaletteQuery(_)
            | Message::PaletteChoose(_)
            | Message::PaletteSubmit
            | Message::PaletteClose) => self.palette_message(message),
            message @ (Message::FinderQuery { .. }
            | Message::FinderFind { .. }
            | Message::FinderToggle { .. }
            | Message::FinderClose(_)) => self.finder_message(message),
            message @ (Message::LogDirectoryEdited(_)
            | Message::LogDirectoryApply
            | Message::EditorEdited(_)
            | Message::LocalForwardsEdited(_)
            | Message::PresetsEdited(_)
            | Message::EditorApply
            | Message::FontSizeEdited(_)
            | Message::FontSizeApply
            | Message::SessionFieldEdited(..)
            | Message::SessionFieldApply(_)) => self.settings_field_message(message),
            message @ (Message::ToolPathEdited(..) | Message::ToolPathApply(_)) => {
                self.tool_path_message(message)
            }
            Message::FileDropped(path) => {
                return self.file_dropped(crate::drop_batch::DropPlace::Main, path);
            }
            Message::DropGathered(crate::drop_batch::DropPlace::Floating(window)) => {
                return self.floating_drop_gathered(window);
            }
            // Behind a gate the drop goes nowhere. Its batch is still taken: one left open
            // would keep every later drop from being gathered.
            Message::DropGathered(place) if self.gated() => {
                let _ = self.drops.take(place);
                Vec::new()
            }
            Message::DropGathered(place) if self.hash_drop_target().is_some() => {
                return self.hash_drop_gathered(place);
            }
            message @ (Message::FilesHovered(_) | Message::DropGathered(_)) => {
                self.drop_message(&message)
            }
            Message::OpenWithSystem(target) => return open_with_system(target),
            Message::Tool(tab, message) => {
                let task = self.tools.update(tab, message, self.main_window, &self.app);
                self.tools.report_unsaved(&mut self.app);
                return task;
            }
            Message::ToolsFilter(typed) => {
                self.tools_filter = typed;
                Vec::new()
            }
            Message::ToolsSearch(typed) => {
                self.tools_search = typed;
                Vec::new()
            }
            Message::OpenTool(tool) => {
                if repeats_open(&mut self.last_tool_open, tool, std::time::Instant::now()) {
                    return Task::none();
                }
                // As the C# launch from a card or the sidebar: the Sessions page shown first,
                // a network tool on the selected session's host, named after it.
                self.menu = None;
                // A tool whose pack is off or forbidden is refused in the status bar, from
                // where the user is.
                if self.app.tool_available(tool) {
                    self.page = Page::Tab;
                }
                let context = crate::tools::inherited_context(&self.app, tool);
                let tabs_before = self.app.tabs.len();
                let session = (tool == heimdall_app::tools::ToolId::CmdLib
                    && context.has_session())
                .then(|| crate::tools::session_message(&context));
                let effects = self.app.update(AppMessage::Tools(ToolsMessage::Open {
                    tool,
                    title: crate::tools::tab_title(tool, &context),
                    context,
                }));
                // A library tab that was already open is shown again, not opened anew: it is
                // told the session it is now opened from (a new tab is told as it is made).
                if let Some(session) = session
                    && self.app.tabs.len() == tabs_before
                    && let Some(tab) = self.app.active_tab().map(|tab| tab.id)
                {
                    let _ = self.update(Message::Tool(
                        tab,
                        crate::tools::ToolMessage::CmdLib(session),
                    ));
                }
                effects
            }
            Message::NewNote { id, template } => {
                self.menu = None;
                return self.new_note(&id, template);
            }
        };
        let mut tasks: Vec<Task<Message>> =
            effects.into_iter().map(|effect| self.run(effect)).collect();
        // The text of an editor left alone for a few seconds is kept sealed.
        tasks.extend(
            self.editors
                .take_due()
                .into_iter()
                .map(|(tab, id, version)| {
                    Task::perform(
                        tokio::time::sleep(heimdall_app::recovered_edit::SEAL_DEBOUNCE),
                        move |()| {
                            Message::Editor(crate::integrated_editor::EditorMessage::SealDue {
                                tab,
                                id,
                                version,
                            })
                        },
                    )
                }),
        );
        // sudo's question gone, answered or not: what was typed for it goes too.
        if !matches!(self.app.dialog, Some(Dialog::SudoPassword { .. }))
            && !self.sudo_password.is_empty()
        {
            self.sudo_password = Zeroizing::default();
        }
        self.forget_finished();
        self.keep_monitors();
        // The list of common shells is the local shell form's: gone with it or its protocol.
        if !matches!(
            &self.app.dialog,
            Some(Dialog::EditProfile { draft, .. })
                if draft.protocol == DraftProtocol::Local && draft.protocol_chosen
        ) {
            self.presets_open = false;
        }
        // The form closed, or back to its protocols: it opens again on General. A gateway
        // edited from it keeps its tab for its return.
        if !self.profile_form_open() {
            self.profile_tab = ProfileTab::General;
            self.rdp_sub_tab = RdpSubTab::default();
            self.presets_open = false;
            self.profile_refused = false;
        }
        // The previous run's sessions, offered once nothing else is asked and the window is
        // open to the user.
        if !self.gated() {
            // SSH blocked by its policy file, said before anything else is offered.
            self.app.offer_ssh_policy_report();
            // The legacy migration found at start, before the sessions to restore: the PIN
            // and the master password already given.
            self.app.offer_legacy_migration();
            self.app.offer_restore();
            // The unsaved text a lock or an abnormal end left sealed.
            self.app.offer_recovered_edits();
            // The welcome tour of a first start, once nothing else is asked.
            if self.tour_pending && self.app.dialog.is_none() {
                self.tour_pending = false;
                self.start_tour();
            }
            // The servers' first background check, once their tree can be seen.
            for effect in self.app.start_reachability() {
                tasks.push(self.run(effect));
            }
        }
        // The texts of editors closed, with their tab or not, go.
        self.editors.prune(&self.app);
        // A command captured from a terminal opens the command library on a new action.
        if let Some(context) = self.app.take_capture() {
            tasks.extend(self.open_capture(context));
        }
        // The tool tabs' states follow their tabs, and those just opened start their work.
        self.tools.sync(&self.app);
        // A capture is delivered once: the tabs just made have been told, none keeps it.
        self.app.clear_tool_captures();
        // The commands written into terminals since, for the history of the library that
        // asked.
        let sent = self.app.take_sent_commands();
        self.tools.record_sent(&sent);
        tasks.push(self.tools.opening());
        // What the detail panel says of the session selected, read again once it changed.
        self.app.refresh_detail();
        // The diagnostics log as the settings say now.
        crate::logging::set_enabled(self.app.settings().diagnostics_log);
        // The language the settings name now: an import may have changed it.
        let language = self.app.settings().language;
        if language != self.language_shown {
            if language.is_some() {
                crate::i18n::apply(language);
            }
            self.language_shown = language;
        }
        // The profile form's box of local forwards follows the form shown.
        self.local_forwards.sync(match &self.app.dialog {
            Some(Dialog::EditProfile { draft, .. }) => Some(draft.local_forwards.as_str()),
            _ => None,
        });
        // A reset, or presets that could not be saved, shown again in their box.
        self.presets
            .sync(&self.app.settings().rdp_resolution_presets);
        // As the external tools: an import, or a list that could not be saved.
        self.external_tools
            .sync(&self.app.settings().external_tools);
        // And the `MobaXterm` variables.
        self.mobaxterm_variables
            .sync(&self.app.settings().mobaxterm_variables);
        // And the terminal highlight rules.
        self.terminal_highlights
            .sync(&self.app.settings().terminal_highlight_rules);
        // And the shared session sources.
        self.shared_sources
            .sync(&self.app.settings().shared_sources);
        tasks.push(self.focus_question());
        tasks.push(self.focus_dialog());
        if let Some(field) = self.focus_next.take() {
            tasks.push(operation::focus(field));
        }
        if reveal {
            tasks.push(self.reveal_selection());
        }
        // A folder took the tree's cursor: a range's moving end starts again from there.
        if self.app.folder_reveals() != asked {
            self.tree_focus = None;
        }
        Task::batch(tasks)
    }

    /// Something typed into a field: a question's, the vault's, a password, the search; or
    /// the keyboard moved to one.
    fn input_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Field {
                question,
                index,
                value,
            } => {
                // Wrapped before anything can return: a typed password is wiped on every path.
                self.edit(question, index, Zeroizing::new(value));
            }
            Message::FocusField { question, index } => {
                return operation::focus(field_id(question, index));
            }
            Message::VaultField { index, value } => {
                if let Some(field) = self.vault_fields.get_mut(index) {
                    *field = Zeroizing::new(value);
                }
            }
            Message::FocusVaultField(index) => return operation::focus(vault_field_id(index)),
            Message::Search(term) => self.search = term,
            Message::SettingsSection(section) => {
                self.settings_section = section;
                // A click on the rail gives it the keyboard; the press before it took it
                // from wherever it was.
                self.settings_rail_focused = true;
                self.settings_search.clear();
                self.settings_highlight = None;
                // A section opens at its top.
                return operation::snap_to(settings_page::scroll_id(), RelativeOffset::START);
            }
            Message::ProfileTab(tab) => {
                self.profile_tab = tab;
                // A tab opens at its top.
                return operation::snap_to(profile_page_id(), RelativeOffset::START);
            }
            // A pill sub-tab shows within the tab, which keeps its place.
            Message::RdpSubTab(tab) => self.rdp_sub_tab = tab,
            Message::ToggleShellList => self.presets_open = !self.presets_open,
            Message::ShellPreset(preset) => {
                self.presets_open = false;
                return self.update(Message::App(AppMessage::ProfileField {
                    field: ProfileField::LocalProgram,
                    value: preset,
                }));
            }
            Message::ProfilePassword(value) => self.profile_password = Zeroizing::new(value),
            Message::BulkPasswordField { index, value } => {
                if let Some(field) = self.bulk_password.get_mut(index) {
                    *field = Zeroizing::new(value);
                }
                let _ = self
                    .app
                    .update(AppMessage::Selection(SelectionMessage::BulkPasswordEdited));
            }
            Message::FocusBulkPasswordField(index) => {
                return operation::focus(bulk_password_field_id(index));
            }
            Message::SudoPasswordEdited(value) => self.sudo_password = Zeroizing::new(value),
            Message::SudoPasswordConfirm => {
                let typed = std::mem::take(&mut self.sudo_password);
                let Some(Dialog::SudoPassword { tab, .. }) = self.app.dialog else {
                    return Task::none();
                };
                let password = heimdall_app::sudo_edit::SudoPassword::new(&typed);
                let effects = self
                    .app
                    .update(AppMessage::Files(FilesMessage::SudoPasswordGiven {
                        tab,
                        password,
                    }));
                return Task::batch(effects.into_iter().map(|effect| self.run(effect)));
            }
            Message::ProviderUnlock(value) => self.provider_unlock = Zeroizing::new(value),
            Message::GatewayPassword(value) => {
                self.gateway_password = Zeroizing::new(value);
                // What the route test found was signed in with another password.
                let _ = self.app.update(AppMessage::ForgetRouteTest);
            }
            Message::ProfilePassphrase(value) => self.profile_passphrase = Zeroizing::new(value),
            Message::GatewayPassphrase(value) => {
                self.gateway_passphrase = Zeroizing::new(value);
                let _ = self.app.update(AppMessage::ForgetRouteTest);
            }
            Message::CopyRouteReport => {
                if let Some(Dialog::EditGateway { draft, .. }) = &self.app.dialog
                    && let Some(report) = crate::route_test_view::finished_report(draft)
                {
                    return iced::clipboard::write(report);
                }
            }
            _ => {}
        }
        Task::none()
    }

    /// The Settings page shown over the tab in view, its trusted keys and the vault's Windows
    /// Hello status read again, the rail at the open section's group, as it was left.
    fn show_settings(&mut self) -> Task<Message> {
        self.menu = None;
        self.page = Page::Settings {
            over: self.shown_tab_id(),
        };
        // The policy file as it is now: its row shows what connections read.
        self.app.refresh_ssh_policy();
        // The trusted keys as they are now: another program may have changed them.
        let _ = self
            .app
            .update(AppMessage::Settings(SettingsMessage::TrustedKeys(
                TrustedKeysMessage::Refresh,
            )));
        // Whether Windows Hello can unlock the vault, asked again as the C# settings ask it
        // when they load.
        let effects = self
            .app
            .update(AppMessage::VaultHello(VaultHelloMessage::Refresh));
        let rail = self.rail_in_sight();
        Task::batch(
            effects
                .into_iter()
                .map(|effect| self.run(effect))
                .chain([rail]),
        )
    }

    /// Applies a message about what the window shows: the settings, full screen, how a
    /// desktop is drawn.
    fn view_message(&mut self, message: &Message) -> Task<Message> {
        match message {
            Message::DesktopFit { tab, fit } => {
                // Chosen from the tab's menu, which closes.
                self.menu = None;
                // Kept for the size the desktop has now: another chosen later makes it stale.
                let fixed = self
                    .app
                    .tab(*tab)
                    .and_then(|found| found.desktop.as_deref())
                    .and_then(DesktopPane::fixed_size);
                self.desktop_fit.insert(*tab, (*fit, fixed));
                Task::none()
            }
            Message::WindowOpened(id) => window::scale_factor(*id).map(Message::Rescaled),
            Message::Rescaled(scale) => {
                self.density = *scale;
                self.relist_monitors();
                // RDP desktops opened from now on ask for this scale.
                let _ = self.app.update(AppMessage::DisplayScale(*scale));
                Task::none()
            }
            Message::ToggleFullscreen => {
                self.fullscreen = !self.fullscreen;
                log::debug!(
                    target: crate::fullscreen_chrome::LOG_TARGET,
                    "full screen {}",
                    if self.fullscreen { "entered" } else { "left" }
                );
                // Where it was last seen, until the first move says better.
                self.chrome_pointer = self.cursor.get();
                self.fullscreen_chrome = self.fullscreen.then(|| {
                    crate::fullscreen_chrome::FullscreenChrome::entered(std::time::Instant::now())
                });
                let mode = if self.fullscreen {
                    window::Mode::Fullscreen
                } else {
                    window::Mode::Windowed
                };
                main_window_task(self.main_window).and_then(move |id| window::set_mode(id, mode))
            }
            Message::Modifiers(modifiers) => {
                self.modifiers = *modifiers;
                Task::none()
            }
            Message::ManageTrustedHostKeys => {
                self.settings_section = SettingsSection::SshHostKeys;
                self.view_message(&Message::ShowSettings)
            }
            Message::ManageGateways => {
                self.settings_section = SettingsSection::Gateways;
                // ShowSettings brings the rail to the group of the section set.
                self.view_message(&Message::ShowSettings)
            }
            Message::Navigate(destination) => {
                self.menu = None;
                match destination {
                    Destination::Sessions => self.page = Page::Tab,
                    Destination::Tunnels => self.page = Page::Tunnels,
                    Destination::Scheduled => self.page = Page::Scheduled,
                    Destination::Tools => self.page = Page::Tools,
                    Destination::About => self.page = Page::About,
                    Destination::Settings => return self.view_message(&Message::ShowSettings),
                }
                Task::none()
            }
            Message::ShowSettings => self.show_settings(),
            Message::LanguageChosen(language) => {
                crate::i18n::apply(Some(*language));
                let _ = self
                    .app
                    .update(AppMessage::Settings(SettingsMessage::Language(*language)));
                Task::none()
            }
            Message::TrustedSearch(list, typed) => {
                match list {
                    TrustedList::HostKeys => typed.clone_into(&mut self.host_key_search),
                    TrustedList::Certificates => typed.clone_into(&mut self.certificate_search),
                    TrustedList::FtpsCertificates => {
                        typed.clone_into(&mut self.ftps_certificate_search);
                    }
                    TrustedList::VncCertificates => {
                        typed.clone_into(&mut self.vnc_certificate_search);
                    }
                }
                Task::none()
            }
            Message::HostKeySort(column) => {
                self.host_key_sort = self.host_key_sort.clicked(*column);
                Task::none()
            }
            _ => Task::none(),
        }
    }

    fn prompt(&self, question: QuestionId) -> Option<&Prompt> {
        self.app
            .tabs
            .iter()
            .flat_map(|tab| tab.prompts.iter())
            .find(|prompt| prompt.question == question)
    }

    fn edit(&mut self, question: QuestionId, index: usize, value: Zeroizing<String>) {
        let Some(count) = self
            .prompt(question)
            .map(|prompt| field_count(&prompt.kind))
        else {
            return;
        };
        if index >= count {
            return;
        }
        let fields = self.drafts.entry(question).or_default();
        fields.resize_with(count, Zeroizing::default);
        fields[index] = value;
    }

    fn reply(&mut self, tab: TabId, accept: bool) -> Vec<Effect> {
        let Some(prompt) = self.app.tab(tab).and_then(|found| found.prompts.front()) else {
            return Vec::new();
        };
        let question = prompt.question;
        let typed = self.drafts.remove(&question).unwrap_or_default();
        let answer = accept.then(|| answer(&prompt.kind, typed));
        self.app.update(AppMessage::Answer {
            tab,
            question,
            answer,
        })
    }

    /// Hands `message` to the core; one asking to close tabs or the window has the tool
    /// tabs' notes written first, as the C# Notes `CanClose`, so the core's close guard asks
    /// only about changes that could not be written.
    fn update_app(&mut self, message: AppMessage) -> Vec<Effect> {
        // The vault answered: its task is over, its handle is not needed.
        if let AppMessage::CredentialProvided(answer) = &message {
            self.provider_questions
                .remove(&(answer.tab, answer.question));
        }
        if asks_to_close(&message) {
            self.tools.save_before_closing();
            self.tools.report_unsaved(&mut self.app);
        }
        if matches!(message, AppMessage::LockVault) {
            self.write_notes_before_lock();
            self.hand_over_editor_texts();
        }
        self.app.update(message)
    }

    /// The save dialogs told of the lock; once unlocked, what one of them answered behind
    /// it is said to have saved nothing.
    fn follow_save_gate(&mut self) {
        let locked = self.app.is_locked() || self.app.pin_asked();
        self.save_gate.set_locked(locked);
        if !locked && self.save_gate.take_dropped() {
            self.app.report_dropped_save();
        }
    }

    /// Before a lock that closes the tabs: the tool tabs' notes written, and the core told
    /// what is still unsaved, which it keeps open.
    fn write_notes_before_lock(&mut self) {
        if self.app.settings().disconnect_on_lock {
            self.tools.save_before_closing();
            self.tools.report_unsaved(&mut self.app);
        }
    }

    /// Hands the core the text of every integrated editor not saved: a lock seals it before
    /// the vault that holds the key closes, and the core has no text of its own.
    fn hand_over_editor_texts(&mut self) {
        let texts = self.editors.dirty_texts(&self.app);
        if !texts.is_empty() {
            let _ = self
                .app
                .update(AppMessage::Files(FilesMessage::EditorTexts { texts }));
        }
    }

    /// Closes the open menu, then hands `message` to the core.
    fn closing_menu(&mut self, message: AppMessage) -> Vec<Effect> {
        self.menu = None;
        // Revealed in the tree: the tree takes the keyboard, its search cleared so the
        // profile shows.
        if matches!(
            message,
            AppMessage::TabMenu(heimdall_app::TabMenuMessage::RevealInTree(_))
        ) {
            self.search.clear();
            self.tree_focused = true;
            self.forwards_focused = None;
        }
        self.update_app(message)
    }

    /// Hands the gateway dialog to the core with the password and passphrase typed, which
    /// leave the window.
    /// Hands "Test route" to the core with copies of the secrets typed in the gateway
    /// dialog: they stay in its fields, to be saved or tested again.
    fn test_route_form(&mut self) -> Vec<Effect> {
        let copy = |field: &str| (!field.is_empty()).then(|| Secret::new(field.to_owned()));
        let password = copy(&self.gateway_password);
        let passphrase = copy(&self.gateway_passphrase);
        self.app.update(AppMessage::TestRoute {
            password,
            passphrase,
        })
    }

    fn save_gateway_form(&mut self) -> Vec<Effect> {
        let password = typed_secret(&mut self.gateway_password);
        let passphrase = typed_secret(&mut self.gateway_passphrase);
        self.app.update(AppMessage::SaveGateway {
            password,
            passphrase,
        })
    }

    /// Hands the password typed twice in the bulk password dialog to the core; the fields
    /// are emptied either way.
    fn submit_bulk_password(&mut self) -> Vec<Effect> {
        if !matches!(self.app.dialog, Some(Dialog::BulkPassword { .. })) {
            return Vec::new();
        }
        let [password, confirm] = std::mem::take(&mut self.bulk_password);
        let secret = |mut text: Zeroizing<String>| Secret::new(std::mem::take(&mut *text));
        self.app.update(AppMessage::SetBulkPassword {
            password: secret(password),
            confirm: secret(confirm),
        })
    }

    /// Hands the profile form to the core with the password and passphrase typed, which
    /// leave the window.
    fn save_profile_form(&mut self) -> Vec<Effect> {
        let password = typed_secret(&mut self.profile_password);
        let passphrase = typed_secret(&mut self.profile_passphrase);
        self.app.update(AppMessage::SaveProfile {
            password,
            passphrase,
        })
    }

    /// What the dialogs show that the window holds: typed secrets, and where passwords go.
    /// The dialogs' inputs, for a window `height` high.
    fn forms(&self) -> Forms<'_> {
        Forms {
            rdp_resize_delay: self.app.settings().rdp_resize_enable_delay_ms,
            monitors: self.monitors.as_deref().unwrap_or_default(),
            vault: &self.vault_fields,
            profile_password: &self.profile_password,
            sudo_password: &self.sudo_password,
            profile_passphrase: &self.profile_passphrase,
            gateway_password: &self.gateway_password,
            gateway_passphrase: &self.gateway_passphrase,
            gateways: self.app.gateways(),
            lookup: match &self.app.dialog {
                Some(Dialog::EditProfile { draft, .. }) => draft
                    .editing
                    .as_ref()
                    .and_then(|id| Some((id.clone(), self.app.waiting_lookup(id)?))),
                _ => None,
            },
            gateway_presets: match &self.app.dialog {
                Some(Dialog::ConfirmDeleteGateway { id, .. }) => self.app.presets_using_gateway(id),
                _ => 0,
            },
            tunnel_problem: self.app.tunnel_problem(),
            tunnel_attempts: self.app.settings().tunnel_reconnect_attempts,
            keeps_ssh_policy: settings_page::global_policy_differs(&self.app),
            share: self.app.share_info(),
            agent_chip: self.app.agent_chip(),
            agent_keys: self.app.agent_keys(),
            certificate_chip: self.app.certificate_chip(),
            bulk_password: &self.bulk_password,
            passwords: self.password_store(),
            profile_tab: self.profile_tab,
            rdp_sub_tab: self.rdp_sub_tab,
            presets_open: self.presets_open,
            profile_refused: self.profile_refused,
            scheduled: self.scheduled_dialog(),
            local_forwards: &self.local_forwards,
        }
    }

    /// The sessions the scheduled connection's dialog offers, and when its task would run
    /// next: worked out only while it is open.
    fn scheduled_dialog(&self) -> Option<ScheduledDialogInputs> {
        let Some(Dialog::ScheduledTask(form)) = &self.app.dialog else {
            return None;
        };
        Some(ScheduledDialogInputs {
            choices: self.app.scheduled_choices(),
            preview: form.preview(
                heimdall_app::time_zone::unix_now(),
                &heimdall_app::time_zone::SystemClock,
            ),
        })
    }

    /// Whether the profile form is open with a protocol chosen, or left for a gateway it
    /// opened.
    fn profile_form_open(&self) -> bool {
        match &self.app.dialog {
            Some(Dialog::EditProfile { draft, .. }) => draft.protocol_chosen,
            Some(Dialog::EditGateway { back, .. }) => back.is_some(),
            _ => false,
        }
    }

    /// Whether a password typed now can be saved.
    fn password_store(&self) -> PasswordStore {
        if self.app.can_save_passwords() {
            PasswordStore::Ready
        } else if self.app.vault_status() == VaultStatus::Locked {
            PasswordStore::VaultLocked
        } else {
            PasswordStore::None
        }
    }

    /// Hands the master password typed to the core; the fields are emptied either way.
    fn submit_vault(&mut self) -> Vec<Effect> {
        let Some(Dialog::Vault(dialog)) = &self.app.dialog else {
            return Vec::new();
        };
        let mode = dialog.mode;
        let [first, second, third] = std::mem::take(&mut self.vault_fields);
        let secret = |mut text: Zeroizing<String>| Secret::new(std::mem::take(&mut *text));
        let (new, confirm) = match mode {
            VaultMode::Create => (None, Some(secret(second))),
            VaultMode::Change => (Some(secret(second)), Some(secret(third))),
            VaultMode::Unlock | VaultMode::Locked | VaultMode::Disable => (None, None),
        };
        self.app.update(AppMessage::SubmitVault {
            password: secret(first),
            new,
            confirm,
        })
    }

    /// Hands what the PIN dialog holds to the core; the fields are emptied either way, as
    /// the C# dialog empties them after each try.
    fn submit_pin(&mut self) -> Vec<Effect> {
        let Some(Dialog::Pin(dialog)) = &self.app.dialog else {
            return Vec::new();
        };
        let mode = dialog.mode.clone();
        let [first, second, third] = std::mem::take(&mut self.vault_fields);
        let secret = |mut text: Zeroizing<String>| Secret::new(std::mem::take(&mut *text));
        let message = match mode {
            PinMode::Start { .. } => PinMessage::Submit(secret(first)),
            PinMode::Setup { current: true } => PinMessage::Save {
                current: secret(first),
                new: secret(second),
                confirm: secret(third),
            },
            PinMode::Setup { current: false } => PinMessage::Save {
                current: Secret::new(String::new()),
                new: secret(first),
                confirm: secret(second),
            },
        };
        self.app.update(AppMessage::Pin(message))
    }

    /// Hands the current PIN typed to remove it; only its field is emptied, as in C#.
    fn remove_pin(&mut self) -> Vec<Effect> {
        let mut current = std::mem::take(&mut self.vault_fields[0]);
        let current = Secret::new(std::mem::take(&mut *current));
        self.app
            .update(AppMessage::Pin(PinMessage::Remove(current)))
    }

    /// Hands the credential provider's unlock secret typed to the core; the field empties.
    fn save_provider_unlock(&mut self) -> Vec<Effect> {
        let mut typed = std::mem::take(&mut self.provider_unlock);
        let secret = Secret::new(std::mem::take(&mut *typed));
        self.app.update(AppMessage::CredentialProvider(
            ProviderMessage::SaveUnlockSecret(secret),
        ))
    }

    /// Whether Tab and Shift+Tab move the keyboard between the main window's fields: under
    /// a dialog, and on a page of the navigation that is not a tab's (the settings, the
    /// tunnels, About) or in a tool's tab, Quick Connect closed. Any other tab shown keeps
    /// Tab: a terminal's, or a Files tab's other pane.
    #[must_use]
    pub fn tab_moves_focus(&self) -> bool {
        self.app.dialog.is_some()
            || (self.palette.is_none() && (self.page_over_tab() || self.tool_has_keys()))
    }

    /// Whether the pane with the keyboard is a tool's, on the tabs' page: a form whose fields
    /// Tab goes through, as WPF moves through a tool's controls.
    fn tool_has_keys(&self) -> bool {
        self.page == Page::Tab
            && self
                .app
                .active_tab()
                .is_some_and(|tab| matches!(tab.profile, TabProfile::Tool(_)))
    }

    /// Whether a page of the navigation is shown in place of the tab: the settings, the
    /// tunnels, the scheduled connections or About. The tab's keys are not its then.
    fn page_over_tab(&self) -> bool {
        self.settings_shown() || matches!(self.page, Page::Tunnels | Page::Scheduled | Page::About)
    }

    /// Whether the tab is not drawn: a page over it, or the Tools page, whose cards have
    /// the keys but which hides the tab all the same. A drop then reaches no tab.
    fn tab_covered(&self) -> bool {
        self.page_over_tab() || self.page == Page::Tools
    }

    /// Whether a dialog, a menu, Quick Connect or the tour is drawn over the window now.
    /// What is drawn, not what is held: a menu whose entries are gone (its tab closed, its
    /// desktop no longer shown) stays in `self.menu` until something closes it, and holding
    /// the full-screen exit button for it kept the button on screen for good (#502).
    fn overlay_shown(&self) -> bool {
        self.app.dialog.is_some()
            || self.palette.is_some()
            || self.tour.is_some()
            || self.menu.as_ref().is_some_and(|(menu, _)| {
                !self.menu_in_floating(menu) && self.open_menu_entries(menu).is_some()
            })
    }

    /// One reading of the pointer for the full-screen exit button, at `now`.
    fn read_fullscreen_chrome(&mut self, now: std::time::Instant) {
        let flags = (
            self.app.dialog.is_some(),
            self.menu.is_some(),
            self.palette.is_some(),
            self.tour.is_some(),
        );
        if flags != self.chrome_overlay_flags {
            log::debug!(
                target: crate::fullscreen_chrome::LOG_TARGET,
                "overlay flags (dialog, menu held, palette, tour): {flags:?}, drawn: {}",
                self.overlay_shown()
            );
            self.chrome_overlay_flags = flags;
        }
        let reading = crate::fullscreen_chrome::Reading {
            pointer: self.chrome_pointer,
            overlay_open: self.overlay_shown(),
            reduced_motion: self.reduced_motion,
            #[allow(
                clippy::cast_precision_loss,
                reason = "a tolerance of a few pixels, far below f32's exact integers"
            )]
            tolerance: self.app.settings().fullscreen_pointer_tolerance as f32,
        };
        let tracker = self.cursor.get();
        self.chrome_trace.flush(
            now,
            (tracker.x - self.chrome_pointer.x).hypot(tracker.y - self.chrome_pointer.y),
        );
        if let Some(chrome) = self.fullscreen_chrome.as_mut() {
            chrome.read(now, reading);
        }
    }

    /// Whether the window is behind a gate: the lock screen, or the PIN asked at start.
    /// Nothing of it is drawn, and its keys do nothing.
    fn gated(&self) -> bool {
        self.app.is_locked() || self.app.pin_asked()
    }

    /// Ctrl+Shift+S: the session shown copied to the clipboard as an image, as the C#
    /// Heimdall does, and said; nothing without a session shown or over a dialog.
    fn screenshot(&self) -> Task<Message> {
        if self.app.active.is_none() || self.app.dialog.is_some() || self.settings_shown() {
            return Task::none();
        }
        crate::screenshot::copy_session(self.main_window)
            .map(|copied| Message::App(AppMessage::ScreenshotTaken { copied }))
    }

    /// Ctrl+Shift+M: the review of the masked output of the session that has the keyboard,
    /// as the C# shortcut, only for a session of text (SSH, Telnet, `WinRM`, a local shell);
    /// nothing for a remote desktop, a Files tab, a web console or a tool, nor over a
    /// dialog, the settings or the lock screen, which have the keyboard.
    fn masked_copy_key(&mut self) -> Vec<Effect> {
        let Some(active) = self.app.active else {
            return Vec::new();
        };
        if self.gated()
            || self.settings_shown()
            || self.app.dialog.is_some()
            || !self
                .app
                .tab(active)
                .is_some_and(|tab| self.app.can_copy_masked(tab))
        {
            return Vec::new();
        }
        self.menu = None;
        self.update_app(AppMessage::MaskedCopy(MaskedCopyMessage::Open(active)))
    }

    /// The shortcuts that read the text of a session: the status copied, the masked copy and
    /// the capture into the command library; `None` for any other.
    fn session_text_key(&mut self, shortcut: WindowShortcut) -> Option<Vec<Effect>> {
        match shortcut {
            WindowShortcut::CopyStatus => Some(self.copy_status()),
            WindowShortcut::MaskedCopy => Some(self.masked_copy_key()),
            WindowShortcut::CaptureCommand => Some(self.capture_key()),
            _ => None,
        }
    }

    /// Ctrl+Shift+L: the selection of the session that has the keyboard kept for the command
    /// library, as the C# shortcut, only for a session of text (SSH, Telnet, `WinRM`, a local
    /// shell); nothing for a remote desktop, a Files tab, a web console or a tool, nor over a
    /// dialog, the settings or the lock screen, which have the keyboard. Nothing is sent to
    /// the session.
    fn capture_key(&mut self) -> Vec<Effect> {
        let Some(active) = self.app.active else {
            return Vec::new();
        };
        if self.gated()
            || self.settings_shown()
            || self.app.dialog.is_some()
            || !self
                .app
                .tab(active)
                .is_some_and(|tab| self.app.can_capture_command(tab))
        {
            return Vec::new();
        }
        self.menu = None;
        self.update_app(AppMessage::CaptureCommand(active))
    }

    /// The command library shown on a command captured from a terminal: the tab already open
    /// if there is one, else a new one, told the session it is opened from and the capture,
    /// whose editor then opens on a new action.
    fn open_capture(&mut self, context: ToolContext) -> Vec<Task<Message>> {
        let Some(capture) = context.capture.clone() else {
            return Vec::new();
        };
        self.menu = None;
        self.page = Page::Tab;
        let context = ToolContext {
            host: context.host.as_deref().and_then(checked_host),
            ..context
        };
        let open = self
            .app
            .tabs
            .iter()
            .find(|tab| tab.tool() == Some(ToolId::CmdLib))
            .map(|tab| tab.id);
        let Some(library) = open else {
            let effects = self.app.update(AppMessage::Tools(ToolsMessage::Open {
                tool: ToolId::CmdLib,
                title: crate::tools::tab_title(ToolId::CmdLib, &context),
                context,
            }));
            return effects.into_iter().map(|effect| self.run(effect)).collect();
        };
        let mut tasks: Vec<Task<Message>> = self
            .app
            .update(AppMessage::SelectTab(library))
            .into_iter()
            .map(|effect| self.run(effect))
            .collect();
        if context.has_session() {
            tasks.push(self.update(Message::Tool(
                library,
                crate::tools::ToolMessage::CmdLib(crate::tools::session_message(&context)),
            )));
        }
        tasks.push(self.update(Message::Tool(
            library,
            crate::tools::ToolMessage::CmdLib(crate::tools::CommandLibraryMessage::Capture(
                capture,
            )),
        )));
        tasks
    }

    /// Ctrl+Shift+A: [`Self::status_report`] put on the clipboard, for a screen reader to
    /// read what the C# live region would have announced. Over a dialog too: it reads
    /// nothing the window does not show.
    #[must_use]
    pub fn copy_status(&self) -> Vec<Effect> {
        vec![Effect::WriteClipboard(self.status_report())]
    }

    /// What the status bar says now, then what it said lately, newest first, each with its
    /// time: one plain line each.
    #[must_use]
    pub fn status_report(&self) -> String {
        let targets = self.app.broadcast_target_count();
        let now = self.status_line(targets);
        crate::status_bar::status_report(&now, self.app.announcements(), targets)
    }

    /// What the left of the status bar says: [`crate::status_bar::status_text`], led by the
    /// name of the tool whose tab is shown, as the C# bar's "Hash Generator: Ready...".
    fn status_line(&self, targets: usize) -> String {
        let tool = self
            .app
            .active_tab()
            .and_then(heimdall_app::Tab::tool)
            .map(crate::tools::label);
        crate::status_bar::status_text_in(
            tool.as_deref(),
            &self.app.session_status(),
            self.app.notice(),
            targets,
        )
    }

    fn shortcut(&mut self, shortcut: WindowShortcut) -> Vec<Effect> {
        if shortcut == WindowShortcut::Help {
            self.menu = None;
            return self.app.update(AppMessage::ShowShortcuts);
        }
        if shortcut == WindowShortcut::QuickConnect {
            self.quick_connect_key();
            return Vec::new();
        }
        if let Some(effects) = self.session_text_key(shortcut) {
            return effects;
        }
        // The sidebar's other tab, as the C# Ctrl+Shift+T, tab or no tab.
        if shortcut == WindowShortcut::ToggleToolsPanel {
            return self
                .app
                .update(AppMessage::Tools(ToolsMessage::ToggleSidebarTab));
        }
        // With no tab left too, once the last one is closed; never over a dialog or the lock
        // screen, which have the keyboard.
        if shortcut == WindowShortcut::ReopenClosedTab {
            if self.app.dialog.is_some() || self.gated() {
                return Vec::new();
            }
            self.menu = None;
            return self.update_app(AppMessage::ReopenClosedTab);
        }
        if shortcut == WindowShortcut::Settings {
            // Ctrl+, as the C#, with or without a tab; not over a dialog, which has the keyboard.
            if self.app.dialog.is_none() {
                let _ = self.view_message(&Message::ShowSettings);
            }
            return Vec::new();
        }
        let Some(active) = self.app.active else {
            return Vec::new();
        };
        // The strip's tabs: a pane docked in a split is shown with its tab.
        let shown = self.shown_tab_id().unwrap_or(active);
        // The tabs a key can reach: those of a folded folder are skipped whole, as the C#
        // `NextVisibleTab`, landing on one would unfold it and undo the fold.
        let strip: Vec<TabId> = self.app.reachable_tabs();
        let count = strip.len();
        let index = strip.iter().position(|id| *id == shown);
        let message = match (shortcut, index) {
            (WindowShortcut::Zoom(zoom), _) => {
                self.zoom(active, zoom);
                return Vec::new();
            }
            (WindowShortcut::Broadcast, _) => AppMessage::Broadcast(BroadcastMessage::Toggle),
            (WindowShortcut::Find, _) => {
                // Not behind the command library's dialog, which has the keyboard.
                if self.cmdlib_dialog_tab().is_none() {
                    self.toggle_finder(active);
                }
                return Vec::new();
            }
            // The whole tab, every pane of its split, as the C# Ctrl+W.
            (WindowShortcut::CloseTab, _) => AppMessage::RequestCloseTab(shown),
            (WindowShortcut::NextTab, Some(index)) => {
                AppMessage::SelectTab(strip[(index + 1) % count])
            }
            (WindowShortcut::PreviousTab, Some(index)) => {
                AppMessage::SelectTab(strip[(index + count - 1) % count])
            }
            // As the C# `SelectTabAtOrdinal`: the ninth is the last, a place past the last
            // tab shows none.
            (WindowShortcut::GoToTab(place), _) => {
                let at = if place == LAST_TAB_ORDINAL {
                    strip.last()
                } else {
                    strip.get(usize::from(place).saturating_sub(1))
                };
                match at {
                    Some(tab) => AppMessage::SelectTab(*tab),
                    None => return Vec::new(),
                }
            }
            // One place, within its pinned block, as the C# `MoveActiveTab`; the tab stays
            // shown.
            (WindowShortcut::MoveTabLeft | WindowShortcut::MoveTabRight, _) => {
                let right = shortcut == WindowShortcut::MoveTabRight;
                match self.app.tab_step_target(shown, right) {
                    Some(onto) => AppMessage::MoveTab { tab: shown, onto },
                    None => return Vec::new(),
                }
            }
            (WindowShortcut::ToggleSplit, _) => {
                if self.app.shown_tab().is_none_or(|tab| tab.layout.is_none()) {
                    return Vec::new();
                }
                AppMessage::Split(SplitMessage::ToggleAxis(shown))
            }
            // The keyboard to another pane of the split shown; a tab not split keeps it.
            (WindowShortcut::NextPane, _) => AppMessage::Split(SplitMessage::FocusNext(shown)),
            (WindowShortcut::PreviousPane, _) => {
                AppMessage::Split(SplitMessage::FocusPrevious(shown))
            }
            // Settings and the help: shown above, tab or no tab; a screenshot is taken by
            // the window.
            (
                WindowShortcut::Settings
                | WindowShortcut::Help
                | WindowShortcut::Screenshot
                | WindowShortcut::QuickConnect
                | WindowShortcut::CopyStatus
                | WindowShortcut::MaskedCopy
                | WindowShortcut::CaptureCommand
                | WindowShortcut::ToggleToolsPanel
                | WindowShortcut::ReopenClosedTab,
                _,
            )
            | (_, None) => {
                return Vec::new();
            }
        };
        self.update_app(message)
    }

    /// Opens the search bar over `tab`'s terminal, or closes it when open; only a tab
    /// showing a terminal has one.
    fn toggle_finder(&mut self, tab: TabId) {
        if self.finder.take().is_some() {
            return;
        }
        if self.app.tab(tab).is_some_and(shows_terminal) {
            self.finder = Some(Finder::new(tab));
            self.focus_next = Some(crate::finder::field_id(tab));
        }
    }

    /// A change in the search bar over a tab's terminal: its text, a search, closed. The bar
    /// is the one of the window the tab is drawn in: its own window's when it is detached,
    /// the main window's else; a message naming a tab whose bar is not open is dropped.
    fn finder_message(&mut self, message: Message) -> Vec<Effect> {
        let tab = match &message {
            Message::FinderQuery { tab, .. }
            | Message::FinderFind { tab, .. }
            | Message::FinderToggle { tab, .. }
            | Message::FinderClose(tab) => *tab,
            _ => return Vec::new(),
        };
        let slot = if self.app.is_floating(tab) {
            let Some(floating) = self
                .floating_window(tab)
                .and_then(|window| self.floating.get_mut(&window))
            else {
                return Vec::new();
            };
            &mut floating.finder
        } else {
            &mut self.finder
        };
        let Some(finder) = slot.as_mut().filter(|finder| finder.tab == tab) else {
            return Vec::new();
        };
        match message {
            Message::FinderQuery { query, .. } => finder.query = query,
            Message::FinderFind { direction, .. } => {
                finder.searched = Some(finder.query.clone());
                let find = find_message(finder, direction);
                return self.app.update(find);
            }
            // The last search no longer holds: what is typed is looked for again.
            Message::FinderToggle { option, .. } => {
                match option {
                    FindOption::MatchCase => finder.match_case = !finder.match_case,
                    FindOption::Regex => finder.regex = !finder.regex,
                }
                let typed = !finder.query.is_empty();
                finder.searched = typed.then(|| finder.query.clone());
                let find = typed.then(|| find_message(finder, FindDirection::Down));
                let mut effects = self.app.update(AppMessage::ResetFind(tab));
                if let Some(find) = find {
                    effects.extend(self.app.update(find));
                }
                return effects;
            }
            _ => *slot = None,
        }
        Vec::new()
    }

    /// Whether `tab`'s session takes the keyboard: its pane has it, no dialog and no Quick
    /// Connect is open, and, in the main window, the tree does not have it.
    fn takes_keys(&self, tab: &Tab, focused: bool) -> bool {
        focused
            && self.app.dialog.is_none()
            && self.palette.is_none()
            && (!self.tree_focused || self.app.is_floating(tab.id))
            // A field of the port forwards panel beside the terminal has what is typed.
            && !(tab.forwards.shown && self.forwards_focused == Some(tab.id))
    }

    /// The search bar over the terminal of `tab`, when open there: its own window's when the
    /// tab is detached, the main window's else.
    fn finder_of(&self, tab: &Tab) -> Option<&Finder> {
        let finder = if self.app.is_floating(tab.id) {
            self.floating_window(tab.id)
                .and_then(|window| self.floating.get(&window))
                .and_then(|floating| floating.finder.as_ref())
        } else {
            self.finder.as_ref()
        };
        finder.filter(|finder| finder.tab == tab.id)
    }

    /// `tab`'s terminal, with its search bar over it when open. Under the bar the terminal
    /// takes no keys: Escape and what is typed are the bar's.
    /// A shell tab's page: its terminal, and its server health panel and its port forwards
    /// panel beside it when shown, a slim bar under them offering the forwards while the
    /// session is open.
    fn shell_page<'a>(&'a self, tab: &'a Tab, focused: bool) -> Element<'a, Message> {
        let mut terminal = self.searchable_terminal(tab, self.takes_keys(tab, focused));
        if tab.forwards.shown && self.forwards_focused == Some(tab.id) {
            // The terminal takes no keys now: a press in it takes the keyboard back.
            terminal = mouse_area(terminal).on_press(Message::TerminalFocus).into();
        }
        let body: Element<'a, Message> = if tab.health.shown || tab.forwards.shown {
            let mut panels = row![container(terminal).width(Length::Fill)];
            if tab.health.shown {
                panels = panels.push(crate::health_view::view(&tab.health));
            }
            if tab.forwards.shown {
                panels = panels.push(crate::forwards_view::view(tab.id, &tab.forwards));
            }
            panels.into()
        } else {
            terminal
        };
        if tab.forwards.shown || tab.forwards.available() {
            column![
                container(body).height(Length::Fill),
                crate::forwards_view::bar(tab.id, &tab.forwards)
            ]
            .into()
        } else {
            body
        }
    }

    fn searchable_terminal<'a>(&'a self, tab: &'a Tab, interactive: bool) -> Element<'a, Message> {
        let finder = self.finder_of(tab);
        let shown: Element<'a, Message> =
            container(self.terminal_view(tab, interactive && finder.is_none()))
                .padding(TERMINAL_MARGIN)
                .into();
        match finder {
            Some(finder) => stack![
                shown,
                crate::finder::view(
                    finder,
                    tab.find_found,
                    tab.find_problem,
                    self.modifiers.shift()
                )
            ]
            .into(),
            None => shown,
        }
    }

    /// The terminal of `tab`, taking input when `interactive`: at its text size, in the font
    /// every terminal is drawn in, its Ctrl+V as chosen.
    #[must_use]
    pub fn terminal_view<'a>(&self, tab: &'a Tab, interactive: bool) -> TerminalView<'a, Message> {
        let view = TerminalView::new(&tab.terminal, tab.id, Message::App)
            .highlighting(self.terminal_highlighting())
            .ctrl_v(self.app.settings().ctrl_v_paste)
            .ctrl_k(self.app.settings().ctrl_k_terminal)
            .copy_on_select(self.app.settings().terminal_copy_on_select)
            .interactive(interactive)
            .reduced_motion(self.reduced_motion)
            .font(self.terminal_font())
            .font_size(self.font_size(tab.id))
            .on_zoom(|zoom| Message::Shortcut(WindowShortcut::Zoom(zoom)));
        // Shift+right-click offers to save the selection to the command library, in a
        // session of text drawn in the main window; a plain right-click keeps its own act.
        if self.app.can_capture_command(tab) && !self.app.is_floating(tab.id) {
            view.on_capture_menu(|tab| Message::OpenTreeMenu(TreeMenu::Capture(tab)))
        } else {
            view
        }
    }

    /// The highlight rules the terminals draw with, in the colours of the scheme; none while
    /// the setting is off or no rule applies.
    fn terminal_highlighting(&self) -> Option<crate::terminal_view::highlight::Highlighting> {
        if !self.app.settings().terminal_highlights
            || self.terminal_highlights.compiled().is_empty()
        {
            return None;
        }
        Some(crate::terminal_view::highlight::Highlighting::new(
            std::sync::Arc::clone(self.terminal_highlights.compiled()),
            &self.app.terminal_palette(),
        ))
    }

    /// The font every terminal is drawn in, those open included: the family the settings
    /// choose when this computer has it, else the embedded one.
    #[must_use]
    pub fn terminal_font(&self) -> TerminalFont {
        TerminalFont::chosen(&self.app.settings().terminal_font_family)
    }

    /// The text size of `tab`'s terminal: zoomed, or the one the settings give, drawn within
    /// the bounds the C# terminal draws at.
    #[must_use]
    pub fn font_size(&self, tab: TabId) -> f32 {
        self.font_sizes
            .get(&tab)
            .copied()
            .unwrap_or_else(|| f32::from(self.app.settings().terminal_font_size))
            .clamp(MIN_FONT_SIZE, MAX_FONT_SIZE)
    }

    /// Makes `tab`'s terminal text a point larger or smaller, within the C# bounds, or
    /// back to its size.
    fn zoom(&mut self, tab: TabId, zoom: Zoom) {
        // Tabs closed since leave their sizes behind no longer.
        self.font_sizes.retain(|id, _| self.app.tab(*id).is_some());
        let size = match zoom {
            Zoom::Reset => {
                self.font_sizes.remove(&tab);
                return;
            }
            Zoom::In => self.font_size(tab) + 1.0,
            Zoom::Out => self.font_size(tab) - 1.0,
        };
        self.font_sizes
            .insert(tab, size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE));
    }

    /// Opens `menu` at the pointer, or, for a sub-menu, where its menu was.
    fn open_tree_menu(&mut self, menu: TreeMenu) {
        self.open_tree_menu_at(menu, self.cursor.get(), None);
    }

    /// Opens `menu` at `cursor` in `window`, a tab's own window or, `None`, the main one;
    /// for a sub-menu, where its menu was.
    fn open_tree_menu_at(&mut self, menu: TreeMenu, cursor: Point, window: Option<window::Id>) {
        let at = match (menu.is_submenu(), &self.menu) {
            (true, Some((_, at))) => *at,
            _ => cursor,
        };
        if !menu.is_submenu() {
            self.menu_lift = 0.0;
        }
        // What Left goes back to: the menu a submenu came out of.
        self.menu_parent = match &self.menu {
            Some((parent, _)) if menu.is_submenu() => Some(parent.clone()),
            _ => None,
        };
        // A right click on one of the profiles selected together is theirs, as in C#.
        let menu = match menu {
            TreeMenu::Profile(id) if self.app.selected_profiles().contains(&id) => {
                TreeMenu::Selection
            }
            menu => menu,
        };
        // As in the C# tree: a right click selects the row it is on.
        if let TreeMenu::Profile(id) = &menu {
            let _ = self.app.update(AppMessage::SelectProfile(id.clone()));
        }
        // And in the C# Files tab; a folder already selected stays closed.
        if let TreeMenu::FilesEntry {
            tab,
            side,
            index: Some(index),
        } = menu
        {
            let selected = self
                .app
                .tab(tab)
                .and_then(|found| found.files.as_deref())
                .and_then(|files| match side {
                    Side::Remote => files.remote.selected,
                    Side::Local => files.local.selected,
                });
            if selected != Some(index) {
                let _ =
                    self.app
                        .update(AppMessage::Files(FilesMessage::Select { tab, side, index }));
            }
        }
        self.menu = Some((menu, at));
        self.menu_window = window;
    }

    /// The welcome tour at a first start, as the C# `MainWindow` shows it once loaded while
    /// `OnboardingCompleted` is off: at once when the window is free, else once the PIN and
    /// the master password are given and no dialog is open.
    pub fn offer_tour_on_first_run(&mut self) {
        if self.app.onboarding_completed() {
            return;
        }
        if self.gated() || self.app.dialog.is_some() {
            self.tour_pending = true;
        } else {
            self.start_tour();
        }
    }

    /// The welcome tour shown, if it is.
    #[must_use]
    pub fn tour(&self) -> Option<&crate::onboarding::Tour> {
        self.tour.as_ref()
    }

    /// The welcome tour from its first step, as the C# `Start`, its page shown.
    fn start_tour(&mut self) {
        self.tour = Some(crate::onboarding::Tour::new());
        self.show_tour_step();
    }

    /// The page the tour's step speaks of shown first, as the C# `ApplyOnboardingStep`
    /// navigates before it measures.
    fn show_tour_step(&mut self) {
        if self
            .tour
            .as_ref()
            .is_some_and(|tour| tour.step().shows_sessions())
        {
            self.menu = None;
            self.page = Page::Tab;
        }
    }

    /// Next and Skip on the tour's card: the next step, or the tour's end recorded.
    fn tour_message(&mut self, message: crate::onboarding::TourMessage) -> Vec<Effect> {
        let Some(tour) = self.tour.as_mut() else {
            return Vec::new();
        };
        if message == crate::onboarding::TourMessage::Next && tour.advance() {
            self.show_tour_step();
            return Vec::new();
        }
        self.finish_tour()
    }

    /// The tour's end, after its last step, Skip or Escape, as the C# `CompleteAsync`:
    /// recorded as seen, then the Sessions page and the sidebar's sessions shown, where a new
    /// user has something to do (`MainWindow.xaml.cs:2643-2667`). An end that cannot be saved
    /// leaves the tour open with what went wrong.
    fn finish_tour(&mut self) -> Vec<Effect> {
        if !self.app.complete_onboarding() {
            if let Some(tour) = self.tour.as_mut() {
                tour.set_save_failed(true);
            }
            return Vec::new();
        }
        self.tour = None;
        self.menu = None;
        self.page = Page::Tab;
        self.app
            .update(AppMessage::Tools(ToolsMessage::ShowSidebarTab(
                SidebarTab::Sessions,
            )))
    }

    /// What `message` is to the welcome tour: Enter its Next and Escape its Skip, while it is
    /// shown and no dialog, menu or Quick Connect is over it, as the C# overlay's key binding.
    fn tour_key(&self, message: &Message) -> Option<crate::onboarding::TourMessage> {
        let free = self.tour.is_some()
            && !self.gated()
            && self.app.dialog.is_none()
            && self.palette.is_none()
            && self.menu.is_none();
        match message {
            Message::DialogKey { confirm: true } if free => {
                Some(crate::onboarding::TourMessage::Next)
            }
            Message::DialogKey { confirm: false } | Message::EscapeUntaken if free => {
                Some(crate::onboarding::TourMessage::Skip)
            }
            _ => None,
        }
    }

    /// What a key no field took asks of the Password Generator tab shown, as the C#
    /// `OnKeyDown`: Enter generates another password, Escape clears the output, Ctrl+C
    /// copies the password. None while another page, a dialog, a menu, Quick Connect or
    /// the tree has the keyboard, or when another tab is shown.
    fn password_key(&self, message: &Message) -> Option<(TabId, crate::tools::PasswordMessage)> {
        let key = match message {
            Message::DialogKey { confirm: true } => crate::tools::PasswordMessage::Generate,
            Message::EscapeUntaken if !self.escape_leaves_fullscreen() => {
                crate::tools::PasswordMessage::ClearOutput
            }
            Message::PasswordCopyKey => {
                crate::tools::PasswordMessage::Copy(crate::tools::PasswordCopy::Main)
            }
            _ => return None,
        };
        let free = !self.gated()
            && !self.settings_shown()
            && !self.tree_focused
            && self.tour.is_none()
            && self.app.dialog.is_none()
            && self.palette.is_none()
            && self.finder.is_none()
            && self.menu.is_none();
        let tab = self.shown_tab_id()?;
        (free && self.tools.is_password(tab)).then_some((tab, key))
    }

    /// The command library tab Ctrl+D is for: shown, with nothing over it.
    fn cmdlib_duplicate_key(&self, message: &Message) -> Option<TabId> {
        if !matches!(message, Message::CmdLibDuplicateKey) {
            return None;
        }
        self.cmdlib_key_tab()
    }

    /// The command library tab Shift+Enter is for, under the same conditions.
    fn cmdlib_insert_key(&self, message: &Message) -> Option<TabId> {
        if !matches!(message, Message::CmdLibInsertKey) {
            return None;
        }
        self.cmdlib_key_tab()
    }

    /// The command library tab shown, with nothing over it and no field of the tree with the
    /// keyboard: the one a key of the library is for.
    fn cmdlib_key_tab(&self) -> Option<TabId> {
        let free = !self.gated()
            && !self.settings_shown()
            && !self.tree_focused
            && self.tour.is_none()
            && self.app.dialog.is_none()
            && self.palette.is_none()
            && self.finder.is_none()
            && self.menu.is_none();
        let tab = self.shown_tab_id()?;
        (free && self.tools.is_cmdlib(tab)).then_some(tab)
    }

    /// Whether Escape leaves full screen: in it, with no dialog, menu, Quick Connect, search
    /// bar or path bar for Escape to close first.
    fn escape_leaves_fullscreen(&self) -> bool {
        self.fullscreen
            && self.app.dialog.is_none()
            && self.palette.is_none()
            && self.finder.is_none()
            && self.menu.is_none()
            && self.main_path_editing().is_none()
    }

    /// Enter confirms the open dialog, Escape dismisses it. Without a dialog, Enter opens
    /// the selection of a Files tab, and the core ignores the rest.
    fn dialog_key(&mut self, confirm: bool) -> Vec<Effect> {
        if !confirm && self.palette.take().is_some() {
            // Escape closes Quick Connect first.
            return Vec::new();
        }
        if !confirm && self.finder.take().is_some() {
            // Then the terminal's search bar.
            return Vec::new();
        }
        if !confirm && self.menu.take().is_some() {
            // Escape closes the open menu first.
            return Vec::new();
        }
        if !confirm
            && self.app.dialog.is_none()
            && let Some((tab, side)) = self.main_path_editing()
        {
            self.path_editing = None;
            // Then a path bar typed in, back to the folder shown, as the C# one.
            return self
                .app
                .update(AppMessage::Files(FilesMessage::PathCancelled { tab, side }));
        }
        if self.app.dialog.is_none() {
            // Escape reaches here even when a terminal sent it to its session; in a Files tab
            // it gives up the listing on its way, as the C# one.
            return self.files_key(if confirm {
                FilesKey::Open
            } else {
                FilesKey::CancelLoad
            });
        }
        // A dialog just put back by an unlock: Enter neither agrees to it nor declines it.
        if confirm && self.app.enter_waits() {
            return Vec::new();
        }
        let enter_confirms = self
            .app
            .dialog
            .as_ref()
            .is_some_and(Dialog::confirms_on_enter);
        match (confirm, enter_confirms) {
            // The form's password is here, not in the core.
            (true, true) if matches!(self.app.dialog, Some(Dialog::EditProfile { .. })) => {
                self.save_profile_form()
            }
            (true, _) if matches!(self.app.dialog, Some(Dialog::EditGateway { .. })) => {
                self.save_gateway_form()
            }
            // The password typed twice is here too.
            (true, true) if matches!(self.app.dialog, Some(Dialog::BulkPassword { .. })) => {
                self.submit_bulk_password()
            }
            (true, true) => self.app.update(AppMessage::ConfirmDialog),
            // A destructive question: Enter is its safe answer, as its default button, so it
            // closes and nothing is changed.
            (true, false)
                if self
                    .app
                    .dialog
                    .as_ref()
                    .is_some_and(Dialog::declines_on_enter) =>
            {
                self.app.update(AppMessage::DismissDialog)
            }
            // Only a click agrees to this one.
            (true, false) => Vec::new(),
            (false, _) => self.app.update(AppMessage::DismissDialog),
        }
    }

    /// The Files tab shown and the pane that has the keyboard in it, its lists in sight:
    /// none for another tab, the settings, a dialog or the integrated editor.
    fn shown_files_side(&self) -> Option<(TabId, heimdall_app::files::Side)> {
        if self.settings_shown() || self.app.dialog.is_some() || self.tree_focused {
            return None;
        }
        let tab = self.app.active_tab()?;
        let files = tab.files.as_deref()?;
        files.editor.is_none().then_some((tab.id, files.focus))
    }

    /// The Files pane of the main window whose path bar is typed in: none while it is a
    /// pane of a tab's own window.
    fn main_path_editing(&self) -> Option<(TabId, heimdall_app::files::Side)> {
        self.path_editing
            .filter(|(tab, _)| !self.app.is_floating(*tab))
    }

    /// The path bar of `side` in `tab` given the keyboard, its path shown to type in.
    fn edit_path(&mut self, tab: TabId, side: heimdall_app::files::Side) {
        self.path_editing = Some((tab, side));
        self.focus_next = Some(files_view::field_id(tab, side, files_view::PaneField::Path));
    }

    /// Sends `key` to the tab shown; the core ignores it unless that is a Files tab.
    fn files_key(&mut self, key: FilesKey) -> Vec<Effect> {
        if key == FilesKey::FocusPath {
            if let Some((tab, side)) = self.shown_files_side() {
                self.edit_path(tab, side);
            }
            return Vec::new();
        }
        // Quick Connect's first, while open.
        if let Some(effects) = self.palette_key(key) {
            return effects;
        }
        // The tree's first, while it has the keyboard.
        if let Some(effects) = self.tree_key(key) {
            return effects;
        }
        // A Files tab hidden behind a page: Enter, Delete and the rest are not its.
        if self.page_over_tab() {
            return Vec::new();
        }
        let Some(tab) = self.app.active else {
            return Vec::new();
        };
        self.app
            .update(AppMessage::Files(FilesMessage::Key { tab, key }))
    }

    /// Scrolls the focused list of the Files tab shown so its selection is in view.
    fn reveal_selection(&self) -> Task<Message> {
        self.app
            .active
            .map_or_else(Task::none, |tab| self.reveal_selection_of(tab))
    }

    /// Scrolls the focused list of Files tab `tab` so its selection is in view. The list is
    /// snapped to the selection's share of its length, which keeps a row of equal height
    /// inside the viewport wherever it is.
    fn reveal_selection_of(&self, tab: TabId) -> Task<Message> {
        let Some(files) = self.app.tab(tab).and_then(|found| found.files.as_deref()) else {
            return Task::none();
        };
        let (Some(index), count) = files.focused() else {
            return Task::none();
        };
        let Some(last) = count.checked_sub(1).filter(|last| *last > 0) else {
            return Task::none();
        };
        #[allow(
            clippy::cast_precision_loss,
            reason = "a share of a listing, far below the 2^24 entries where f32 loses units"
        )]
        let share = index as f32 / last as f32;
        operation::snap_to(
            files_view::list_id(tab, files.focus),
            RelativeOffset {
                x: None,
                y: Some(share),
            },
        )
    }

    /// Ctrl+Tab (`forward`) or Ctrl+Shift+Tab with the session form open: the next or
    /// previous place among its tabs, the RDP pill sub-tabs included while they are
    /// enabled; `None` when no form is open, the key being the window's.
    fn cycle_profile_tabs(&mut self, forward: bool) -> Option<Task<Message>> {
        let Some(Dialog::EditProfile { draft, .. }) = &self.app.dialog else {
            return None;
        };
        if !draft.protocol_chosen {
            return None;
        }
        let tabs = ProfileTab::of(draft.protocol);
        let shown = if tabs.contains(&self.profile_tab) {
            self.profile_tab
        } else {
            ProfileTab::General
        };
        let pills =
            draft.protocol == DraftProtocol::Rdp && !draft.is_on(ProfileToggle::FollowDefaults);
        let (tab, sub) =
            crate::profile_tabs::step(&tabs, (shown, self.rdp_sub_tab), pills, forward);
        self.rdp_sub_tab = sub;
        Some(if tab == shown {
            Task::none()
        } else {
            self.update(Message::ProfileTab(tab))
        })
    }

    /// Drops the tasks of closed tabs and the drafts of questions no longer asked.
    fn forget_finished(&mut self) {
        let app = &self.app;
        if !matches!(app.dialog, Some(Dialog::Vault(_) | Dialog::Pin(_))) {
            self.vault_fields = Default::default();
        }
        // A session's form waiting under the gateway dialog keeps what was typed into it.
        let form_open = match &app.dialog {
            Some(Dialog::EditProfile { .. }) => true,
            Some(Dialog::EditGateway { back, .. }) => {
                matches!(back.as_deref(), Some(Dialog::EditProfile { .. }))
            }
            _ => false,
        };
        if !form_open {
            self.profile_password = Zeroizing::default();
            self.profile_passphrase = Zeroizing::default();
        }
        if !matches!(app.dialog, Some(Dialog::BulkPassword { .. })) {
            self.bulk_password = Default::default();
        }
        if !matches!(app.dialog, Some(Dialog::EditGateway { .. })) {
            self.gateway_password = Zeroizing::default();
            self.gateway_passphrase = Zeroizing::default();
        }
        self.connections.retain(|tab, _| app.tab(*tab).is_some());
        // Also when the attempt is given up while the tab stays open.
        self.provider_questions
            .retain(|(tab, _), (attempt, _)| app.tab_attempt(*tab) == Some(*attempt));
        self.desktop_fit.retain(|tab, _| app.tab(*tab).is_some());
        self.drafts.retain(|question, _| {
            app.tabs.iter().any(|tab| {
                tab.prompts
                    .iter()
                    .any(|prompt| prompt.question == *question)
            })
        });
    }

    /// Lists the screens when an RDP profile form opens, and forgets them once it is
    /// closed: the form reads them as they were listed, not at each redraw.
    fn keep_monitors(&mut self) {
        let rdp_form = matches!(
            &self.app.dialog,
            Some(Dialog::EditProfile { draft, .. }) if draft.protocol == DraftProtocol::Rdp
        );
        if !rdp_form {
            self.monitors = None;
        } else if self.monitors.is_none() {
            self.monitors = Some(crate::screens::monitors());
        }
    }

    /// Lists the screens again for an RDP profile form open: the window rescaled or resized,
    /// a screen may have been plugged or removed.
    fn relist_monitors(&mut self) {
        if self.monitors.is_some() {
            self.monitors = Some(crate::screens::monitors());
        }
    }

    /// Gives focus to the first field of the question shown, once per question: the main
    /// window's, and each tab's own window's.
    fn focus_question(&mut self) -> Task<Message> {
        let mut tasks = Vec::new();
        for floating in self.floating.values_mut() {
            let asked = self
                .app
                .floating_tab(floating.key)
                .and_then(|tab| tab.prompts.front())
                .map(|prompt| prompt.question);
            if asked != floating.question {
                floating.question = asked;
                tasks.extend(asked.map(|question| operation::focus(field_id(question, 0))));
            }
        }
        let shown = self
            .app
            .active_tab()
            .and_then(|tab| tab.prompts.front())
            .map(|prompt| prompt.question);
        if shown != self.focused {
            self.focused = shown;
            tasks.extend(shown.map(|question| operation::focus(field_id(question, 0))));
        }
        Task::batch(tasks)
    }

    /// Gives focus to a dialog's field when the dialog opens, and to the field to fix when
    /// a form is refused; never again while the user types.
    fn focus_dialog(&mut self) -> Task<Message> {
        let (next, field) = match &self.app.dialog {
            Some(
                Dialog::AskName { .. }
                | Dialog::SaveMacro { .. }
                | Dialog::RenameTab { .. }
                | Dialog::CustomResolution { .. }
                | Dialog::AddTool(_)
                | Dialog::FolderName { .. }
                | Dialog::FolderTabName { .. }
                | Dialog::RenameProfile { .. }
                | Dialog::BulkEdit { .. },
            ) => (Some(DialogFocus::Name), name_field_id()),
            Some(Dialog::Vault(_)) => (Some(DialogFocus::Vault), vault_field_id(0)),
            Some(Dialog::Pin(_)) => (Some(DialogFocus::Pin), vault_field_id(0)),
            Some(Dialog::BulkPassword { .. }) => {
                (Some(DialogFocus::BulkPassword), bulk_password_field_id(0))
            }
            // The protocol is chosen first, on cards: no field yet, and the name takes the
            // focus once the form shows, after a Back and a second choice too.
            Some(Dialog::EditProfile { draft, .. }) if !draft.protocol_chosen => {
                self.dialog_focus = None;
                return Task::none();
            }
            Some(Dialog::EditProfile { error, .. }) => {
                match self.form_focus(DialogForm::Profile, *error, profile_field_id) {
                    Some(focus) => focus,
                    None => return Task::none(),
                }
            }
            Some(Dialog::EditGateway { error, .. }) => {
                match self.form_focus(DialogForm::Gateway, *error, gateway_field_id) {
                    Some(focus) => focus,
                    None => return Task::none(),
                }
            }
            _ => (None, name_field_id()),
        };
        if next == self.dialog_focus {
            return Task::none();
        }
        // A form refused shows the tab holding the field to fix.
        if let Some(DialogFocus::FormError(DialogForm::Profile, error)) = next {
            self.profile_tab = ProfileTab::holding(error.field());
            // The options a form can refuse (the fixed size, the wait) are Display & Audio's.
            self.rdp_sub_tab = RdpSubTab::DisplayAudio;
            self.profile_refused = true;
        }
        self.dialog_focus = next;
        if next.is_none() {
            return Task::none();
        }
        // The session form opens with its caret after the name, as the C# dialog does, so a
        // click or a key edits it where it ends.
        if matches!(next, Some(DialogFocus::Form(DialogForm::Profile))) {
            return operation::focus(field.clone()).chain(operation::move_cursor_to_end(field));
        }
        // Selected, so typing replaces what is there: a renamed entry's name, a wrong value.
        operation::focus(field.clone()).chain(operation::select_all(field))
    }

    /// Where a form's focus goes: its name when it opens, the field to fix when refused,
    /// and nowhere once the user types, which clears the error.
    fn form_focus(
        &mut self,
        form: DialogForm,
        error: Option<DraftError>,
        field_id: fn(ProfileField) -> iced::widget::Id,
    ) -> Option<(Option<DialogFocus>, iced::widget::Id)> {
        if let Some(error) = error {
            return Some((
                Some(DialogFocus::FormError(form, error)),
                field_id(error.field()),
            ));
        }
        if matches!(
            self.dialog_focus,
            Some(DialogFocus::Form(shown) | DialogFocus::FormError(shown, _)) if shown == form
        ) {
            // Typing cleared the error: the focus stays where the user put it.
            self.dialog_focus = Some(DialogFocus::Form(form));
            return None;
        }
        Some((Some(DialogFocus::Form(form)), field_id(ProfileField::Name)))
    }

    /// Feeds the events of a connection attempt back as messages, until the tab closes: the
    /// task is aborted with its tab.
    fn connection_task(
        &mut self,
        tab: TabId,
        attempt: AttemptId,
        events: impl Stream<Item = ConnectionEvent> + Send + 'static,
    ) -> Task<Message> {
        let (task, handle) = Task::stream(events)
            .map(move |event| {
                Message::App(AppMessage::Connection {
                    tab,
                    attempt,
                    event,
                })
            })
            .abortable();
        self.connections.insert(tab, handle.abort_on_drop());
        task
    }

    /// Starts the attempt a connection effect asks for; its events come back as messages.
    fn start_attempt(&mut self, effect: Effect) -> Task<Message> {
        match effect {
            Effect::Connect {
                tab,
                attempt,
                request,
            } => {
                let registry = self.registry.clone();
                // Started inside the task: spawning needs the runtime, which `update` is not in.
                let events =
                    stream::once(async move { connection_events(*request, registry) }).flatten();
                self.connection_task(tab, attempt, events)
            }
            Effect::ConnectRdp {
                tab,
                attempt,
                request,
            } => {
                let registry = self.registry.clone();
                let events = stream::once(async move { rdp_events(*request, registry) }).flatten();
                self.connection_task(tab, attempt, events)
            }
            Effect::ConnectTelnet {
                tab,
                attempt,
                request,
            } => {
                let events = stream::once(async move { telnet_events(*request) }).flatten();
                self.connection_task(tab, attempt, events)
            }
            Effect::ConnectVnc {
                tab,
                attempt,
                request,
            } => {
                let registry = self.registry.clone();
                let events = stream::once(async move { vnc_events(*request, registry) }).flatten();
                self.connection_task(tab, attempt, events)
            }
            Effect::ConnectFtp {
                tab,
                attempt,
                request,
            } => {
                let registry = self.registry.clone();
                let events = stream::once(async move { ftp_events(*request, registry) }).flatten();
                self.connection_task(tab, attempt, events)
            }
            Effect::ConnectLocal {
                tab,
                attempt,
                request,
            } => {
                let events = stream::once(async move { local_events(*request) }).flatten();
                self.connection_task(tab, attempt, events)
            }
            Effect::ConnectWinRm {
                tab,
                attempt,
                request,
            } => {
                let registry = self.registry.clone();
                let events =
                    stream::once(async move { winrm_events(*request, registry) }).flatten();
                self.connection_task(tab, attempt, events)
            }
            _ => Task::none(),
        }
    }

    /// Turns an effect into a task.
    #[expect(clippy::too_many_lines, reason = "one arm per effect")]
    fn run(&mut self, effect: Effect) -> Task<Message> {
        // The window the system's dialogs are held by.
        let main = self.main_window;
        match effect {
            effect @ (Effect::Connect { .. }
            | Effect::ConnectRdp { .. }
            | Effect::ConnectTelnet { .. }
            | Effect::ConnectVnc { .. }
            | Effect::ConnectFtp { .. }
            | Effect::ConnectLocal { .. }
            | Effect::ConnectWinRm { .. }) => self.start_attempt(effect),
            Effect::TestRoute { run, request } => route_test_task(run, *request),
            Effect::PrepareKeyReplacement { run, request } => {
                let PrepareRequest {
                    access,
                    session,
                    old,
                } = *request;
                Task::perform(
                    prepare_on(access, session, old),
                    move |(prepared, added)| {
                        Message::App(AppMessage::KeyReplacement(ReplacementMessage::Prepared(
                            run,
                            PreparedSlot::new(prepared, added),
                        )))
                    },
                )
            }
            Effect::ShowKeyReplacement => Task::done(Message::App(AppMessage::Tools(
                heimdall_app::ToolsMessage::Open {
                    tool: heimdall_app::tools::ToolId::AuthorizedKeys,
                    title: fl!("ui-tool-authkeys-name"),
                    context: heimdall_app::tools::ToolContext::default(),
                },
            ))),
            Effect::CommitKeyReplacement { run, prepared } => {
                Task::perform(commit(*prepared), move |outcome| {
                    Message::App(AppMessage::KeyReplacement(ReplacementMessage::Ended(
                        run, outcome,
                    )))
                })
            }
            Effect::PlayMacro { tab, run } => Task::perform(run, move |outcome| {
                Message::App(AppMessage::Macro(heimdall_app::MacroMessage::Finished {
                    tab,
                    outcome,
                }))
            }),
            Effect::CheckReachability {
                probes,
                timeout,
                at_once,
            } => {
                let checks = stream::iter(probes)
                    .map(move |probe| async move {
                        let verdict =
                            heimdall_app::reachability::check(probe.host, probe.port, timeout)
                                .await;
                        Message::App(AppMessage::ReachabilityChecked {
                            id: probe.id,
                            verdict,
                        })
                    })
                    .buffer_unordered(at_once);
                Task::stream(checks)
            }
            Effect::ScanNetwork { scan, ips, stop } => {
                crate::network_scan_view::run(scan, ips, stop)
            }
            effect @ (Effect::TestReachability { .. }
            | Effect::WakeOnLan(_)
            | Effect::TestAddress { .. }
            | Effect::SurveyAgents(..)
            | Effect::InspectCertificate { .. }) => probe_task(effect),
            Effect::ListShareAddresses => Task::perform(
                async {
                    tokio::task::spawn_blocking(heimdall_app::share::local_addresses)
                        .await
                        .unwrap_or_default()
                },
                |addresses| {
                    Message::App(AppMessage::Share(heimdall_app::ShareMessage::Addresses(
                        addresses,
                    )))
                },
            ),
            Effect::PickShareFolder { start } => pick_share_folder(start, main),
            Effect::StartShare { run, request } => {
                let labels = crate::share_view::listing_labels();
                // Started once the task runs, on the runtime; the stream ends with the share.
                let updates =
                    stream::once(
                        async move { heimdall_app::share::share_events(*request, labels) },
                    )
                    .flatten()
                    .map(Some)
                    .chain(stream::iter([None]));
                Task::stream(updates).map(move |update| {
                    Message::App(AppMessage::Share(heimdall_app::ShareMessage::Update {
                        run,
                        update,
                    }))
                })
            }
            Effect::OpenTunnel { id, request } => {
                // Its end is the tunnel's own: closing it cancels the attempt, which ends
                // the stream.
                let registry = self.registry.clone();
                // Started once the task runs, on the runtime, as a connection's.
                let events =
                    stream::once(async move { tunnel_events(*request, registry) }).flatten();
                Task::stream(events).map(move |event| {
                    Message::App(AppMessage::Tunnel(TunnelMessage::Event { id, event }))
                })
            }
            Effect::OpenSessionForward { tab, id, start } => {
                // Started once the task runs, on the runtime; its end is the forward's own:
                // closing it drops the stream.
                let events =
                    stream::once(
                        async move { heimdall_app::session_forward::forward_events(*start) },
                    )
                    .flatten();
                Task::stream(events).map(move |event| {
                    Message::App(AppMessage::Forward(heimdall_app::ForwardMessage::Event {
                        tab,
                        id,
                        event,
                    }))
                })
            }
            Effect::Answer { question, answer } => {
                if !self.registry.answer(question, answer) {
                    log::debug!("question {} was no longer waiting", question.value());
                }
                Task::none()
            }
            effect @ (Effect::ListRemote { .. }
            | Effect::ListLocal { .. }
            | Effect::PlanTransfer { .. }
            | Effect::Transfer { .. }
            | Effect::FileOperation { .. }
            | Effect::FileBatchStep { .. }
            | Effect::MoveRemote { .. }
            | Effect::CopyRemote { .. }
            | Effect::CopyAcross { .. }
            | Effect::ProbeLoss { .. }
            | Effect::StartEdit { .. }
            | Effect::LaunchEditor { .. }
            | Effect::CheckEdits { .. }
            | Effect::SudoOpen { .. }
            | Effect::SudoSave { .. }
            | Effect::SudoListRemote { .. }
            | Effect::SendEditAnyway { .. }
            | Effect::OpenFolder { .. }
            | Effect::OpenLocalFile { .. }
            | Effect::OpenWithChooser { .. }) => {
                let journal = self.app.operation_journal(&effect);
                files_task(effect, journal)
            }
            effect @ (Effect::OpenEditor { .. } | Effect::SaveEditor { .. }) => {
                crate::integrated_editor::task(effect)
            }
            Effect::ReadHealth { tab, connection } => Task::perform(
                heimdall_app::server_health::collect(connection),
                move |health| {
                    Message::App(AppMessage::HealthRead {
                        tab,
                        health: Box::new(health),
                    })
                },
            ),
            Effect::Cast(effect) => crate::cast_export::run(effect, self.main_window),
            Effect::WriteClipboard(content) => crate::clipboard_text::write(content, |written| {
                Message::App(AppMessage::ClipboardWritten(written))
            }),
            Effect::WriteRemoteClipboard(content) => crate::clipboard_text::write_remote(content),
            Effect::WriteSensitiveClipboard { content, copied } => {
                crate::tools::sensitive_clipboard_write(content, move |written| {
                    Message::App(AppMessage::SensitiveCopied {
                        written,
                        copied: copied.clone(),
                    })
                })
            }
            // Off the UI thread: a 4 MiB text takes a moment. The text is neither logged nor
            // kept past the call; a thread that fails leaves the dialog unable to copy.
            Effect::Redact { run, text, options } => Task::future(async move {
                let masked = tokio::task::spawn_blocking(move || {
                    heimdall_core::redaction::redact(&text, options)
                })
                .await;
                Message::App(AppMessage::MaskedCopy(match masked {
                    Ok(outcome) => MaskedCopyMessage::Done { run, outcome },
                    Err(_) => MaskedCopyMessage::Failed { run },
                }))
            }),
            Effect::OpenUrl(url) => Task::future(async move {
                let opened =
                    tokio::task::spawn_blocking(move || heimdall_app::external_url::open_url(&url))
                        .await;
                if let Ok(Err(error)) = opened {
                    log::warn!("the browser did not start: {error}");
                }
            })
            .discard(),
            Effect::OpenWebConsole { name, url, through } => Task::future(async move {
                // Starting the browser waits on the system: off the UI thread, as a link.
                let opened =
                    tokio::task::spawn_blocking(move || heimdall_app::external_url::open_url(&url))
                        .await;
                let result = match opened {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(error)) => Err(error.to_string()),
                    Err(error) => Err(error.to_string()),
                };
                if let Err(error) = &result {
                    log::warn!("the browser did not start for a web console: {error}");
                }
                Message::App(AppMessage::WebOpened {
                    name,
                    through,
                    result: result.map_err(heimdall_app::web_console::WebRefusal::NotStarted),
                })
            }),
            Effect::CheckForUpdate => Task::future(async {
                // The system's certificates and proxy, then the request: each waits on the
                // system or the network, off the UI thread.
                let outcome = tokio::task::spawn_blocking(|| {
                    heimdall_app::update_check::check(
                        &GitHubSource::new(),
                        std::time::SystemTime::now(),
                    )
                })
                .await
                .unwrap_or_else(|error| {
                    log::warn!("the update check stopped: {error}");
                    Outcome::Failed(UpdateFailure::NetworkUnreachable)
                });
                Message::App(AppMessage::Update(heimdall_app::UpdateMessage::Checked(
                    outcome,
                )))
            }),
            Effect::VerifyWindowsHello => {
                let reason = fl!("ui-windows-hello-verify-reason");
                Task::future(async move {
                    // The prompt holds the call until answered: off the UI thread.
                    let answer = tokio::task::spawn_blocking(move || {
                        windows_hello::ask(&windows_hello::SystemVerifier, &reason)
                    })
                    .await
                    .unwrap_or_else(|error| {
                        log::warn!("the Windows Hello verification stopped: {error}");
                        Err(windows_hello::HelloRefusal::NotVerified)
                    });
                    Message::App(AppMessage::WindowsHello(answer))
                })
            }
            Effect::CheckCredentialGuard(detector) => Task::future(async move {
                // The check runs on a blocking thread of the runtime, bounded in time.
                Message::App(AppMessage::CredentialGuard(detector.status().await))
            }),
            Effect::SyncKnownHosts { source, store } => Task::future(
                // Files read and written: off the UI thread, the window never waiting.
                heimdall_app::known_hosts_sync::run_detached(source, store),
            )
            .discard(),
            Effect::MergeRevocations {
                source,
                store,
                release,
            } => Task::batch([
                // Files read and written: off the UI thread, the window never waiting.
                // The connections go on once it ended, however it ended.
                Task::future(async move {
                    let report = heimdall_app::known_hosts_sync::merge_revocations_detached(
                        source, store, release,
                    )
                    .await;
                    Message::App(AppMessage::RevocationsMerged(Box::new(report)))
                }),
                // A merge that takes long is said on the cards waiting for it.
                Task::future(async {
                    tokio::time::sleep(heimdall_app::STARTUP_SLOW_AFTER).await;
                    Message::App(AppMessage::StartupMergeSlow)
                }),
            ]),
            Effect::FindLegacyInstallation(start) => Task::future(async move {
                // Folders walked and files read: off the UI thread.
                let found =
                    tokio::task::spawn_blocking(move || heimdall_app::rdpmanager::detect(&start))
                        .await
                        .ok()
                        .flatten()
                        .map(Box::new);
                Message::App(AppMessage::LegacyMigration(LegacyMigrationMessage::Found(
                    found,
                )))
            }),
            Effect::LaunchCitrix { tab, name, launch } => {
                // The user's own SelfService.exe, when set: the setting, never the cache.
                let self_service = Some(self.app.settings().citrix_self_service_path.as_str())
                    .filter(|path| !path.is_empty())
                    .map(std::path::PathBuf::from);
                crate::citrix_view::launch(tab, name, launch, self_service)
            }
            Effect::ProbeCitrix {
                tab,
                launcher,
                lists,
            } => crate::citrix_view::probe(tab, launcher, lists),
            Effect::TerminateCitrix { tab, pid, force } => {
                crate::citrix_view::terminate(tab, pid, force)
            }
            Effect::LaunchRdpExternal {
                name,
                gateway,
                content,
            } => Task::future(async move {
                // Writing the file and starting a process wait on the system: off the UI
                // thread, as a Citrix launch.
                let result = tokio::task::spawn_blocking(move || {
                    heimdall_app::rdp_external::launch(&content)
                })
                .await
                .unwrap_or_else(|error| {
                    Err(heimdall_app::rdp_external::ExternalRefusal::NotStarted(
                        error.to_string(),
                    ))
                });
                Message::App(AppMessage::RdpExternalLaunched {
                    name,
                    gateway,
                    result,
                })
            }),
            Effect::OpenMstscRoute { id, request } => {
                // Its end is Remote Desktop Connection's: the stream ends once the forward
                // is released.
                let registry = self.registry.clone();
                let events = stream::once(async move {
                    heimdall_app::mstsc_driver::mstsc_route_events(
                        *request,
                        registry,
                        heimdall_app::rdp_external::start,
                    )
                })
                .flatten();
                Task::stream(events)
                    .map(move |event| Message::App(AppMessage::MstscRoute { id, event }))
            }
            Effect::LaunchElevated { tab, request } => Task::future(async move {
                // The elevation prompt holds the call until answered: off the UI thread, on
                // a worker thread of its own, where COM is set up for it.
                let outcome = tokio::task::spawn_blocking(move || {
                    heimdall_app::elevated_shell::launch(&request)
                })
                .await
                .unwrap_or_else(|error| {
                    heimdall_app::elevated_shell::ElevatedOutcome::Failed(error.to_string())
                });
                Message::App(AppMessage::ElevatedLaunched { tab, outcome })
            }),
            Effect::ProbePuttyHostKey {
                id,
                cancel,
                profile,
                options,
            } => Task::future(async move {
                let profile = *profile;
                let probe =
                    heimdall_app::putty::probe_host_key(profile.clone(), *options, cancel).await;
                Message::App(AppMessage::PuttyHostKey {
                    id,
                    profile: Box::new(profile),
                    probe,
                })
            }),
            Effect::LaunchExternalTool { name, launch } => Task::future(async move {
                // The elevation prompt holds the call until answered, and a start waits on
                // the system: off the UI thread, as `PuTTY`.
                let started = name.clone();
                let result = tokio::task::spawn_blocking(move || {
                    heimdall_app::external_tool::launch(&started, &launch)
                })
                .await
                .unwrap_or_else(|error| {
                    Err(heimdall_app::external_tool::ToolFailure::NotStarted(
                        error.to_string(),
                    ))
                });
                Message::App(AppMessage::ExternalTool(
                    heimdall_app::ExternalToolMessage::Launched { name, result },
                ))
            }),
            Effect::LaunchPutty {
                name,
                launch,
                state,
            } => Task::future(async move {
                // Finding PuTTY, the X server and starting them wait on the system: off the
                // UI thread, as Remote Desktop Connection.
                tokio::task::spawn_blocking(move || heimdall_app::putty::launch(&launch, &state))
                    .await
                    .unwrap_or_else(|error| {
                        Some(Err(heimdall_app::putty::PuttyRefusal::NotStarted(
                            error.to_string(),
                        )))
                    })
            })
            // A launch given up before its program started says nothing.
            .and_then(move |result| {
                Task::done(Message::App(AppMessage::PuttyLaunched {
                    name: name.clone(),
                    result,
                }))
            }),
            Effect::OpenPuttyRoute { id, request } => {
                // Its end is PuTTY's: the stream ends once the forward is released.
                let registry = self.registry.clone();
                let events = stream::once(async move {
                    heimdall_app::putty_driver::putty_route_events(
                        *request,
                        registry,
                        heimdall_app::putty::start,
                    )
                })
                .flatten();
                Task::stream(events)
                    .map(move |event| Message::App(AppMessage::PuttyRoute { id, event }))
            }
            Effect::WriteClipboardImage(image) => Task::future(async move {
                let _ = tokio::task::spawn_blocking(move || write_clipboard_image(&image)).await;
            })
            .discard(),
            Effect::WriteFileList(paths) => Task::future(async move {
                let _ = tokio::task::spawn_blocking(move || write_file_list(&paths)).await;
            })
            .discard(),
            Effect::SaveExport { document, count } => save_export(document, count, main),
            Effect::PickOpenSshConfig => pick_openssh(main),
            Effect::PickRdpFiles => pick_rdp(main),
            // Held by the window the Files tab is in, as its C# browser's.
            Effect::PickUploads { tab } => pick_uploads(tab, self.owner_of(tab)),
            Effect::PickDownloadFolder { tab, start } => {
                pick_download_folder(tab, start, self.owner_of(tab))
            }
            Effect::ReadExplorerFiles { tab } => read_explorer_files(tab),
            Effect::ReadDesktopClipboard { tab } => read_desktop_clipboard(tab),
            // Held by the window the desktop is in, as the C# prompts are.
            Effect::PickSaveFolder { tab } => pick_save_folder(tab, self.owner_of(tab)),
            Effect::PickSessionsFile => pick_sessions_file(main),
            Effect::SaveSettingsFile { document } => crate::settings_file::save(document, main),
            Effect::PickSettingsFile => crate::settings_file::pick(main),
            Effect::SettingsReset => {
                self.forget_typed_settings();
                Task::none()
            }
            Effect::PickKnownHosts => pick_known_hosts(main),
            // The registry or the files, read off the window's thread.
            Effect::ReadPuttySessions => Task::perform(
                async {
                    tokio::task::spawn_blocking(heimdall_app::putty_store::read)
                        .await
                        .unwrap_or_else(|error| Err(error.to_string()))
                },
                |read| {
                    Message::App(AppMessage::Sessions(
                        heimdall_app::SessionsMessage::PuttyRead(read),
                    ))
                },
            ),
            // The cache files, read off the window's thread.
            Effect::ScanCitrixCache => {
                let settings = self.app.settings();
                let directory = settings.citrix_cache_directory.clone();
                let prefix = settings.citrix_cache_store_prefix.clone();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            heimdall_core::import::citrix_cache::scan(&directory, &prefix)
                        })
                        .await
                        .unwrap_or_else(|error| {
                            heimdall_core::import::citrix_cache::CacheScan {
                                apps: Vec::new(),
                                warnings: vec![
                                    heimdall_core::import::citrix_cache::CacheWarning::Unreadable {
                                        file: String::new(),
                                        detail: error.to_string(),
                                    },
                                ],
                            }
                        })
                    },
                    |scan| Message::App(AppMessage::CitrixScanned(scan)),
                )
            }
            Effect::ReadRdpFiles(paths) => {
                Task::perform(crate::rdp_view::read_all(paths), rdp_read)
            }
            Effect::ReadClipboard { tab } => iced::clipboard::read()
                .map(move |text| Message::App(AppMessage::ClipboardText { tab, text })),
            Effect::RetryAt {
                tab,
                attempt,
                deadline,
            } => Task::perform(
                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)),
                move |()| Message::App(AppMessage::AutoReconnect { tab, attempt }),
            ),
            Effect::TunnelRetryAt {
                id,
                attempt,
                deadline,
            } => Task::perform(
                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)),
                move |()| Message::App(AppMessage::Tunnel(TunnelMessage::RetryDue { id, attempt })),
            ),
            Effect::WakeAt {
                tab,
                generation,
                deadline,
            } => Task::perform(
                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)),
                move |()| Message::App(AppMessage::SyncDeadline { tab, generation }),
            ),
            Effect::OpenVault {
                path,
                password,
                job,
                ticket,
            } => open_vault_task(path, password, job, ticket),
            Effect::CheckVaultHello => Task::perform(
                vault_hello::check(vault_hello::SystemKeyCredentials),
                |available| vault_hello_message(VaultHelloMessage::Checked(available)),
            ),
            Effect::EnrolVaultHello { data_key, previous } => Task::perform(
                vault_hello::enrol_away(vault_hello::SystemKeyCredentials, data_key, previous),
                |result| vault_hello_message(VaultHelloMessage::Enrolled(result)),
            ),
            Effect::UnlockVaultHello { path, envelope } => Task::perform(
                vault_hello::unlock_away(vault_hello::SystemKeyCredentials, path, envelope),
                |result| vault_hello_message(VaultHelloMessage::Unlocked(result)),
            ),
            Effect::DeleteVaultHelloCredential(name) => Task::future(vault_hello::delete_away(
                vault_hello::SystemKeyCredentials,
                name,
            ))
            .discard(),
            Effect::AskCredentialProvider(request) => {
                let key = (request.tab, request.question);
                let attempt = request.attempt;
                let (task, handle) = Task::perform(request.run(), |answer| {
                    Message::App(AppMessage::CredentialProvided(Box::new(answer)))
                })
                .abortable();
                // Aborted with its tab, as a connection is.
                self.provider_questions
                    .insert(key, (attempt, handle.abort_on_drop()));
                task
            }
            Effect::TestCredentialProvider {
                settings,
                entry,
                unlock,
            } => Task::perform(
                heimdall_app::credential_provider::test(settings, entry, unlock),
                |outcome| {
                    Message::App(AppMessage::CredentialProvider(ProviderMessage::Tested(
                        outcome,
                    )))
                },
            ),
            Effect::OpenWindow(key) => self.open_floating(key),
            Effect::CloseWindow(key) => self.close_floating(key),
            Effect::FocusWindow(key) => self.window_of(key).map_or_else(Task::none, focus_window),
            Effect::FocusMainWindow => {
                main_window_task(main).then(|main| main.map_or_else(Task::none, focus_window))
            }
            Effect::SaveTool(tab) => {
                let task = self.tools.save_before_close(tab, main);
                self.tools.report_unsaved(&mut self.app);
                task
            }
            Effect::Exit => {
                // A password still counting down to its clear is cleared before the window
                // goes, as closing its tab would.
                let clear = self.tools.exiting();
                clear.chain(self.exit())
            }
        }
    }

    /// Keeps how the window is left, then closes it. Maximized, minimized or full screen,
    /// its place and size are the ones it had before: the ones kept when it was last shown
    /// as a window.
    fn exit(&self) -> Task<Message> {
        log::info!("Heimdall quits as asked");
        let Some((path, left)) = self.window_memory.clone() else {
            return iced::exit();
        };
        let leaving = heimdall_core::window_state::WindowState {
            sidebar_width: self.sidebar_dragged.then_some(self.sidebar_width),
            sidebar_hidden: self.sidebar_hidden,
            properties_panel_height: Some(self.properties_height),
            folded: self.app.folded_folders(),
            selected: self
                .app
                .selected_profile
                .as_ref()
                .map(|id| id.as_str().to_owned()),
            ..left
        };
        let (size, fullscreen) = (self.window_size, self.fullscreen);
        let keep = move |maximized: bool, place: Option<((i32, i32), f32)>| {
            let mut state = leaving.clone();
            state.maximized = maximized;
            if let (false, Some(size)) = (maximized, size) {
                state.width = Some(size.width);
                state.height = Some(size.height);
            }
            if let Some(((x, y), scale)) = place {
                (state.x, state.y, state.scale) = (Some(x), Some(y), Some(scale));
            }
            if let Err(error) = heimdall_core::window_state::save(&path, &state) {
                log::warn!("the window's state could not be kept: {error}");
            }
            iced::exit()
        };
        main_window_task(self.main_window).then(move |id| {
            let Some(id) = id else {
                return keep(false, None);
            };
            let keep = keep.clone();
            window::is_maximized(id).then(move |maximized| {
                let keep = keep.clone();
                if maximized || fullscreen {
                    return keep(maximized, None);
                }
                // Minimized, the system reports a place off every screen.
                window::is_minimized(id).then(move |minimized| {
                    let keep = keep.clone();
                    if minimized == Some(true) {
                        return keep(false, None);
                    }
                    window::position(id).then(move |position| {
                        let keep = keep.clone();
                        window::scale_factor(id).then(move |scale| {
                            keep(
                                false,
                                position.map(|position| {
                                    (crate::screens::physical(position, scale), scale)
                                }),
                            )
                        })
                    })
                })
            })
        })
    }

    /// The open dialog over the window, veiled; none while a name is typed in the tree's
    /// row, or with no dialog.
    fn dialog_layer(&self, locked: bool) -> Option<Element<'_, Message>> {
        let dialog = self
            .app
            .dialog
            .as_ref()
            .filter(|_| self.inline_rename().is_none())?;
        // Built for the window's height: the profile form scrolls above its buttons.
        Some(opaque(
            container(responsive(move |size| {
                let content = dialog_view(dialog, &self.forms(), size.height);
                // The OpenSSH preview is a table: wider than a form, as the C# one.
                let card = if matches!(
                    dialog,
                    Dialog::SessionsPreview(_)
                        | Dialog::RdpPreview(_)
                        | Dialog::ProfileImportPreview(_)
                        | Dialog::NetworkScan(_)
                        | Dialog::HostKeysPreview(_)
                        | Dialog::FileConflicts { .. }
                        | Dialog::MaskedCopy(_)
                ) {
                    wide_card(content)
                } else if matches!(dialog, Dialog::EditProfile { .. }) {
                    // A margin of a spacing above and below it.
                    form_card(content, size.height - 2.0 * spacing::LG)
                } else {
                    card(content)
                };
                // Centred when it opens, then kept at its place while it grows, as a WPF
                // window with SizeToContent: a line appearing does not move it.
                anchored(card, std::mem::discriminant(dialog)).into()
            }))
            .id(dialog_area_id())
            .style(move |theme: &Theme| container::Style {
                background: Some(if locked {
                    theme.palette().background.into()
                } else {
                    styles::scrim(theme).into()
                }),
                ..container::Style::default()
            }),
        ))
    }

    /// The command library tab shown whose editor is open as a dialog over the window, with
    /// no other dialog, the tour or a page of the navigation over it.
    fn cmdlib_dialog_tab(&self) -> Option<TabId> {
        let free = !self.gated()
            && !self.settings_shown()
            && self.page == Page::Tab
            && self.tour.is_none()
            && self.app.dialog.is_none();
        let tab = self.shown_tab_id()?;
        (free && self.tools.cmdlib_has_dialog(tab)).then_some(tab)
    }

    /// The editor of the command library over the window, veiled and centred as the C#
    /// dialogs (`CommandActionDialog`, `RunbookDialog`); none while no editor is open.
    fn cmdlib_dialog_layer(&self, locked: bool) -> Option<Element<'_, Message>> {
        if locked {
            return None;
        }
        let tab = self.cmdlib_dialog_tab()?;
        Some(opaque(
            container(responsive(move |size| {
                match self.tools.cmdlib_dialog(tab, size) {
                    Some(card) => anchored(card, tab).into(),
                    None => iced::widget::space().into(),
                }
            }))
            .id(dialog_area_id())
            .style(|theme: &Theme| container::Style {
                background: Some(styles::scrim(theme).into()),
                ..container::Style::default()
            }),
        ))
    }

    /// Draws the window.
    #[must_use]
    pub fn view(&self) -> Element<'_, Message> {
        let locked = self.gated();
        // Locked, the window is not drawn: nothing of it shows, and no hidden field takes
        // what is typed. Its sessions go on.
        let body: Element<'_, Message> = if locked {
            // The whole window: the stack takes its size from it, and the dialog its own.
            iced::widget::space()
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        } else if self.fullscreen {
            // Full screen is the session's: no tree, no tabs.
            self.content()
        } else {
            // The banner's place is kept while it is hidden: the page under it keeps its
            // place in the tree, and with it the state of its widgets.
            let banner = self
                .update_banner()
                .unwrap_or_else(|| iced::widget::space().height(0.0).into());
            let session_load = self
                .session_load_banner()
                .unwrap_or_else(|| iced::widget::space().height(0.0).into());
            column![
                self.navigation(),
                banner,
                session_load,
                self.shown_page(),
                self.status_bar()
            ]
            .into()
        };
        // Always a stack with the window first: a tree of one shape keeps the state of the
        // widgets under a dialog, such as how far a list is scrolled.
        let mut layers = stack![body];
        // Full screen, a way out the mouse finds, as the C# floating button: a desktop's
        // header is put away in full screen, as the C# one.
        // It puts itself away after a few seconds of stillness and comes back at the top
        // edge, as the C# one; hidden, it takes no click.
        let chrome_opacity = self
            .fullscreen_chrome
            .filter(|chrome| chrome.is_visible(std::time::Instant::now()))
            .map(|chrome| chrome.opacity(std::time::Instant::now()));
        if let (true, false, Some(opacity)) = (self.fullscreen, locked, chrome_opacity) {
            layers = layers.push(
                container(
                    styles::tip(
                        button(text(fl!("ui-fullscreen-exit")).size(font_size::CAPTION))
                            .style(move |theme, status| {
                                styles::faded_to(&styles::secondary(theme, status), opacity)
                            })
                            .on_press(Message::ToggleFullscreen),
                        text(fl!("ui-fullscreen-exit-tooltip")).size(font_size::CAPTION),
                        tooltip::Position::Left,
                    )
                    .padding(styles::TOOLTIP_PADDING)
                    .style(styles::tooltip),
                )
                .padding(spacing::MD)
                .width(Length::Fill)
                .align_x(iced::alignment::Horizontal::Right),
            );
        }
        // Under a dialog, which stays answerable, as the C# dialogs open over its overlay.
        if let Some(tour) = self.tour.as_ref().filter(|_| !locked) {
            layers = layers.push(tour_layer(tour, self.app.available_tools().len()));
        }
        if let Some(layer) = self.dialog_layer(locked) {
            layers = layers.push(layer);
        }
        if let Some(layer) = self.cmdlib_dialog_layer(locked) {
            layers = layers.push(layer);
        }
        if let Some(layer) = self.shared_report_layer().filter(|_| !locked) {
            layers = layers.push(layer);
        }
        let open_menu = self
            .menu
            .as_ref()
            .filter(|(menu, _)| !locked && !self.menu_in_floating(menu))
            .and_then(|(menu, at)| Some((self.open_menu_entries(menu)?, *at)));
        if let Some(palette) = self.palette.as_ref().filter(|_| !locked) {
            let rows = self.palette_rows(palette);
            layers = layers.push(palette_layer(palette, &rows, &self.theme()));
        }
        if let Some(overlay) = self.drop_overlay() {
            layers = layers.push(overlay);
        }
        if let Some(overlay) = self.tab_drop_overlay().filter(|_| !locked) {
            layers = layers.push(overlay);
        }
        if let Some(overlay) = self.detach_overlay().filter(|_| !locked) {
            layers = layers.push(overlay);
        }
        if let Some((entries, at)) = open_menu {
            // Kept whole and inside the window, as a WPF ContextMenu: near the right edge it
            // opens left of the pointer, near the foot (a tunnel row) above it.
            // Opaque: what is under the menu is neither hovered nor clicked.
            let token = crate::menu_nav::menu_token(&self.menu.as_ref().map(|(menu, _)| menu));
            let back = self.menu_parent.is_some().then_some(Message::MenuBack);
            layers = layers.push(opaque(
                mouse_area(
                    menu_at(crate::menu_nav::menu_nav(entries, token, back), at)
                        .lifted(self.menu_lift),
                )
                .on_press(Message::CloseTreeMenu)
                .on_right_press(Message::CloseTreeMenu),
            ));
        }
        container(CursorTracker::new(layers, self.cursor.clone()))
            .id(main_area_id())
            .into()
    }

    /// The import report of the shared source open, over the window; none when no report is
    /// open or its source is no longer held.
    fn shared_report_layer(&self) -> Option<Element<'_, Message>> {
        let id = self.shared_report.as_deref()?;
        let shared = self.app.shared_sessions();
        let state = shared.sources().into_iter().find(|state| state.id == id)?;
        let report = shared.report_of(id)?;
        Some(crate::shared_report_view::layer(
            state,
            report,
            self.shared_report_status.as_deref(),
        ))
    }

    /// The plain text of the report open and the identifier of its source, when one is open.
    fn shared_report_text(
        &self,
    ) -> Option<(String, String, heimdall_app::shared_report::ImportReport)> {
        let id = self.shared_report.as_deref()?;
        let shared = self.app.shared_sessions();
        let state = shared.sources().into_iter().find(|state| state.id == id)?;
        let report = shared.report_of(id)?.clone();
        Some((
            id.to_owned(),
            crate::shared_view::source_label(state),
            report,
        ))
    }

    /// Puts the report open on the clipboard as plain text, as the C# dialog's "Copy".
    fn shared_report_copy(&mut self) -> Task<Message> {
        let Some((_, name, report)) = self.shared_report_text() else {
            return Task::none();
        };
        self.shared_report_status = Some(fl!("ui-shared-report-copied"));
        iced::clipboard::write(crate::shared_report_export::plain_text(&name, &report))
    }

    /// Asks where to write the report open as a CSV file, as the C# dialog's "Export CSV...".
    fn shared_report_export(&mut self) -> Task<Message> {
        let Some((id, _, report)) = self.shared_report_text() else {
            return Task::none();
        };
        self.shared_report_status = None;
        crate::shared_report_export::save(
            &id,
            crate::shared_report_export::csv(&report),
            self.main_window,
        )
    }

    /// The banner of a newer release, as the C# one under its navigation: the version, then
    /// "View release", "Later" and "Skip this version". Never in full screen.
    fn update_banner(&self) -> Option<Element<'_, Message>> {
        let release = self.app.update_offer(self.fullscreen)?;
        let send = |message| Message::App(AppMessage::Update(message));
        Some(
            container(
                row![
                    text(fl!("ui-update-banner-text", version = release.to_string())),
                    iced::widget::space::horizontal(),
                    button(text(fl!("ui-update-banner-view-release")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::primary)
                        .on_press(send(heimdall_app::UpdateMessage::ViewRelease)),
                    button(text(fl!("ui-update-banner-later")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press(send(heimdall_app::UpdateMessage::Later)),
                    button(text(fl!("ui-update-banner-skip")))
                        .style(styles::subtle)
                        .on_press(send(heimdall_app::UpdateMessage::Skip)),
                ]
                .spacing(spacing::SM)
                .align_y(iced::Alignment::Center),
            )
            .padding([spacing::MD, spacing::LG])
            .width(Length::Fill)
            .style(styles::strip)
            .into(),
        )
    }

    /// The open sessions banner, as the C# one under the update banner: in a row of its own,
    /// pushing the sessions down rather than lying over them, and "Hide".
    fn session_load_banner(&self) -> Option<Element<'_, Message>> {
        let notice = self.app.session_load_notice()?;
        Some(
            container(
                row![
                    text(fl!(
                        "ui-session-load-notice-text",
                        open = notice.open,
                        threshold = notice.threshold
                    ))
                    .width(Length::Fill),
                    button(text(fl!("ui-session-load-notice-hide")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press(Message::App(AppMessage::HideSessionLoadNotice)),
                ]
                .spacing(spacing::SM)
                .align_y(iced::Alignment::Center),
            )
            .padding([spacing::MD, spacing::LG])
            .width(Length::Fill)
            .style(styles::strip)
            .into(),
        )
    }

    /// A terminal tab's Macros menu; `None` once the tab takes none.
    fn macros_menu(&self, tab: TabId) -> Option<Element<'_, Message>> {
        let tab = self.app.tab(tab)?;
        Some(tree_view::macro_entries(tab.id, &self.app.macro_menu(tab)?))
    }

    /// A note about the session `id`, written from `template` now, then opened in the editor
    /// set; the day's note, written already, opened again.
    fn new_note(
        &self,
        id: &ProfileId,
        template: heimdall_app::notes::NoteTemplate,
    ) -> Task<Message> {
        let Some(context) = self.app.profile_summary_note(id) else {
            return Task::none();
        };
        // The Notes tool's folder, so the note is listed there: the C# writes it through the
        // Notes tool's own storage (`NotesStorageService.CreateNoteAsync`).
        let Some(dir) = heimdall_core::tools::notes_storage::notes_dir() else {
            return Task::done(Message::App(AppMessage::NoteOpened(Err(fl!(
                "ui-tool-notes-error-no-folder"
            )))));
        };
        let draft = heimdall_app::notes::draft(
            template,
            &context,
            heimdall_app::notes::LocalTime::now(),
            &note_labels(),
        );
        Task::perform(
            heimdall_app::notes::open(dir, draft, self.app.settings().external_editor.clone()),
            |opened| Message::App(AppMessage::NoteOpened(opened)),
        )
    }

    /// The entries of `menu`, the open one; `None` once what it is for is gone.
    #[expect(clippy::too_many_lines, reason = "one arm per menu")]
    fn open_menu_entries(&self, menu: &TreeMenu) -> Option<Element<'_, Message>> {
        let entries = if let TreeMenu::Tab(tab) | TreeMenu::Pane(tab) = *menu {
            let mut state = self.tab_menu_state(tab)?;
            state.pane = matches!(menu, TreeMenu::Pane(_));
            tree_view::tab_menu_entries(&state)
        } else if let TreeMenu::FilesBookmarks(tab) | TreeMenu::FilesBookmarksRemove(tab) = *menu {
            let files = self.app.tab(tab)?.files.as_deref()?;
            let shown: Vec<String> = files
                .bookmarks
                .iter()
                .map(|path| heimdall_app::server_text(&path.display()))
                .collect();
            if matches!(menu, TreeMenu::FilesBookmarksRemove(_)) {
                tree_view::files_bookmarks_remove_menu(tab, &shown)
            } else {
                tree_view::files_bookmarks_menu(tab, &shown)
            }
        } else if matches!(menu, TreeMenu::TabList) {
            self.tab_list_menu()?
        } else if matches!(menu, TreeMenu::TreeArea) {
            tree_view::tree_area_entries(self.app.can_sort_top_level_folders())
        } else if let TreeMenu::Tool(tool) = *menu {
            tree_view::tool_menu_entries(tool, self.app.is_favorite_tool(tool))
        } else if let TreeMenu::Tunnel(id) = *menu {
            // Only while the tunnel is listed.
            tree_view::tunnel_menu_entries(
                id,
                self.app.tunnel(id)?.status(std::time::Instant::now())
                    == heimdall_app::tunnel::TunnelStatus::Interrupted,
            )
        } else if let TreeMenu::Macros(tab) = *menu {
            self.macros_menu(tab)?
        } else if let TreeMenu::Capture(tab) = *menu {
            // Only while its terminal can be captured.
            let found = self
                .app
                .tab(tab)
                .filter(|found| self.app.can_capture_command(found))?;
            tree_view::capture_entries(tab, found.terminal.has_selection())
        } else if let TreeMenu::Notes(id) = menu {
            // Only while the session is saved.
            self.app.profile_summary(id)?;
            tree_view::notes_entries(id)
        } else if let TreeMenu::ExternalTools(id) = menu {
            // Only while the session is saved and a tool is listed.
            self.app.profile_summary(id)?;
            let names: Vec<String> = self
                .app
                .external_tools()
                .iter()
                .map(|tool| tool.name.trim().to_owned())
                .collect();
            if names.is_empty() {
                return None;
            }
            tree_view::external_tools_entries(id, &names)
        } else if let TreeMenu::SendKeys(tab) = *menu {
            // Only while its desktop is shown.
            shown_desktop(self.app.tab(tab)?)?;
            tree_view::send_keys_entries(tab)
        } else if let TreeMenu::Resolution(tab) = *menu {
            // Only while its desktop is shown.
            tree_view::resolution_entries(
                &self.resolution_state(self.app.tab(tab)?)?,
                self.app.settings().resolution_presets(),
            )
        } else if let TreeMenu::FilesEntry { tab, side, index } = *menu {
            let files = self.app.tab(tab)?.files.as_deref()?;
            let (kinds, chosen): (Vec<EntryKind>, usize) = match side {
                Side::Remote => (
                    files
                        .remote
                        .entries
                        .iter()
                        .map(|entry| entry.kind)
                        .collect(),
                    files.remote.chosen().len(),
                ),
                Side::Local => (
                    files.local.entries.iter().map(|entry| entry.kind).collect(),
                    files.local.chosen().len(),
                ),
            };
            let facts = match index {
                // Only while the entry is still listed.
                Some(index) => {
                    let kind = *kinds.get(index)?;
                    Some(tree_view::FilesEntryFacts {
                        index,
                        single: chosen <= 1,
                        one_file: chosen <= 1 && kind == EntryKind::File,
                        link: kind == EntryKind::Link,
                        runs_in_shell: side == Side::Local
                            && self.app.offers_run_in_shell(tab, index),
                    })
                }
                None => None,
            };
            tree_view::files_entry_menu(
                (tab, side),
                facts,
                tree_view::FilesTabFacts {
                    can_paste: self.app.can_paste(tab),
                    can_copy: self.app.can_hold_copy(tab),
                    connected: self.app.files_connected(tab),
                    sftp: self.app.files_over_sftp(tab),
                    over_ssh: self.app.can_copy(tab),
                    local_only: files.local_only,
                    folder_pending: match side {
                        Side::Remote => files.remote.awaits_other_folder(),
                        Side::Local => files.local.awaits_other_folder(),
                    },
                },
            )
        } else if let TreeMenu::Folder(path) = menu {
            tree_view::folder_menu_entries(
                path,
                self.app.folder_connectable(path),
                (
                    self.app.can_sort_folder(path),
                    self.app.groups_tabs_by_folder(),
                ),
                tree_view::MoveSteps {
                    up: self.app.can_nudge_folder(path, false),
                    down: self.app.can_nudge_folder(path, true),
                },
            )
        } else if let TreeMenu::MoveFolder(path) = menu {
            tree_view::move_folder_entries(path, &self.app.folder_targets(path))
        } else if let TreeMenu::FolderColor(path) = menu {
            tree_view::folder_color_entries(path, self.app.own_folder_color(path))
        } else if let TreeMenu::TabGroupNaming = menu {
            tree_view::tab_group_naming_entries(self.app.tab_group_naming())
        } else if let TreeMenu::MoveProfile(id) = menu {
            tree_view::move_profile_entries(id, &self.app.profile_move_targets(id))
        } else if let TreeMenu::Filter = menu {
            tree_view::filter_entries(
                self.app.tree_filter(),
                self.app.shows_gateway_badge(),
                self.app.shows_properties_panel(),
            )
        } else if let TreeMenu::FilterProtocols = menu {
            tree_view::filter_protocol_entries(self.app.tree_filter())
        } else if let TreeMenu::Selection = menu {
            let selected = self.app.selected_profiles();
            let connectable = selected
                .iter()
                .filter(|id| self.app.connects_in_bulk(id))
                .count();
            tree_view::selection_menu_entries(
                selected.len(),
                connectable,
                self.app.all_favorites(&selected),
            )
        } else if let TreeMenu::MoveSelection = menu {
            tree_view::move_selection_entries(&self.app.folder_paths())
        } else if let TreeMenu::EditSelection = menu {
            let selected = self.app.selected_profiles();
            tree_view::edit_selection_entries(
                self.app
                    .bulk_targets(&selected, heimdall_app::BulkField::Username),
                self.app.bulk_password_targets(&selected),
                self.password_store().blocked(),
                self.app.gateway_targets(&selected),
            )
        } else if let TreeMenu::GatewaySelection = menu {
            tree_view::gateway_selection_entries(self.app.gateways())
        } else if let TreeMenu::ConnectWith(id) = menu {
            // Only while the session is saved, and an RDP one.
            if self.app.profile_summary(id)?.kind != heimdall_app::ProfileKind::Rdp {
                return None;
            }
            tree_view::connect_with_entries(id)
        } else if let TreeMenu::OpenInSplit(id) = menu {
            // Only while the session is saved and a tab is shown to split.
            self.app.profile_summary(id)?;
            self.app.shown_tab()?;
            tree_view::open_in_split_entries(id)
        } else if let TreeMenu::SplitAxis(tab) = *menu {
            // Only while the tab is there, not split.
            if self.app.tab(tab).is_none() || self.app.in_split(tab) {
                return None;
            }
            tree_view::split_axis_entries(tab)
        } else if let TreeMenu::MergeWith(host) = *menu {
            let tabs: Vec<(TabId, String)> = self
                .app
                .merge_candidates(host)
                .iter()
                .map(|tab| (tab.id, tab.display_title().to_owned()))
                .collect();
            // Only while one can be merged.
            if tabs.is_empty() {
                return None;
            }
            tree_view::merge_with_entries(host, &tabs)
        } else if let TreeMenu::MergeAxis { host, tab } = *menu {
            // Only while it can still be merged.
            if !self
                .app
                .merge_candidates(host)
                .iter()
                .any(|found| found.id == tab)
            {
                return None;
            }
            tree_view::merge_axis_entries(host, tab)
        } else {
            let profile = match menu {
                TreeMenu::Profile(id) | TreeMenu::ConnectAs(id) => self.app.profile_summary(id),
                TreeMenu::Add
                | TreeMenu::TreeArea
                | TreeMenu::More
                | TreeMenu::Filter
                | TreeMenu::FilterProtocols
                | TreeMenu::Tab(_)
                | TreeMenu::Pane(_)
                | TreeMenu::ConnectWith(_)
                | TreeMenu::OpenInSplit(_)
                | TreeMenu::SplitAxis(_)
                | TreeMenu::MergeWith(_)
                | TreeMenu::MergeAxis { .. }
                | TreeMenu::Folder(_)
                | TreeMenu::MoveFolder(_)
                | TreeMenu::FolderColor(_)
                | TreeMenu::TabGroupNaming
                | TreeMenu::MoveProfile(_)
                | TreeMenu::Selection
                | TreeMenu::MoveSelection
                | TreeMenu::EditSelection
                | TreeMenu::GatewaySelection
                | TreeMenu::FilesEntry { .. }
                | TreeMenu::FilesBookmarks(_)
                | TreeMenu::FilesBookmarksRemove(_)
                | TreeMenu::Resolution(_)
                | TreeMenu::SendKeys(_)
                | TreeMenu::Macros(_)
                | TreeMenu::Capture(_)
                | TreeMenu::Notes(_)
                | TreeMenu::ExternalTools(_)
                | TreeMenu::Tool(_)
                | TreeMenu::TabList
                | TreeMenu::Tunnel(_) => None,
            };
            let editable = profile.as_ref().is_some_and(|p| self.app.can_edit(&p.id));
            let connect_as = profile
                .as_ref()
                .map(|p| self.app.connect_as_choices(&p.id))
                .unwrap_or_default();
            let splittable = self.app.shown_tab().is_some();
            let tools = !self.app.external_tools().is_empty();
            let deploy = profile
                .as_ref()
                .and_then(|p| self.app.deploy_key_from_profile(&p.id));
            tree_view::menu_entries_deploying(
                menu,
                profile.as_ref(),
                &connect_as,
                (editable, splittable, tools),
                tree_view::MoveSteps {
                    up: profile
                        .as_ref()
                        .is_some_and(|p| self.app.can_nudge_profile(&p.id, false)),
                    down: profile
                        .as_ref()
                        .is_some_and(|p| self.app.can_nudge_profile(&p.id, true)),
                },
                deploy.as_ref(),
                profile
                    .as_ref()
                    .is_some_and(|p| self.app.waiting_lookup(&p.id).is_some()),
            )
        };
        Some(entries)
    }

    /// No session shown, as the C# window: with no session saved, a welcome and the ways
    /// to add one; otherwise, how to open one.
    fn home(&self) -> Element<'_, Message> {
        if !self.app.profile_summaries().is_empty() {
            // The session selected, as the C# detail panel shows it: at the top left.
            let selected = self
                .app
                .selected_profile
                .as_ref()
                .and_then(|id| self.app.profile_summary(id));
            return match selected {
                Some(profile) => crate::detail_view::view(
                    crate::properties_panel::Facts {
                        profile: &profile,
                        saved: self.app.selected_credentials(),
                        provider: self.app.provider_consulted(&profile.id),
                        reachability: self.app.reachability(&profile.id),
                        gateway_badge: self.app.shows_gateway_badge(),
                    },
                    self.app.profile_state(&profile.id),
                    self.app.can_edit(&profile.id),
                ),
                // As the C# card (`MainWindow.xaml:2194-2250`): a hint line, then the quick
                // connect button, a magnifier before its label.
                None => crate::launchpad::select(
                    fl!("ui-home-select"),
                    fl!("ui-home-select-hint"),
                    button(
                        row![
                            icons::icon(Icon::Zoom, Tint::Accent, font_size::BODY),
                            text(fl!("ui-nav-quick-connect")).size(font_size::BODY),
                        ]
                        .spacing(QUICK_CONNECT_GAP)
                        .align_y(iced::Alignment::Center),
                    )
                    .padding(crate::launchpad::SELECT_BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press(Message::TreeShortcut(TreeShortcut::QuickConnect))
                    .into(),
                ),
            };
        }
        // The buttons keep the order and the state of the C# Launchpad's
        // (`MainWindow.xaml:2155-2174`): the import is always on. The C# button always opens
        // the file picker; offering the C# Heimdall's own data first when there is some is a
        // deliberate Rust choice.
        let action = |label: String| {
            button(text(label).size(font_size::BODY_LARGE)).padding(crate::tokens::BUTTON_PADDING)
        };
        crate::launchpad::welcome(
            fl!("ui-home-welcome"),
            fl!("ui-home-subtitle"),
            fl!("ui-home-shortcuts"),
            vec![
                action(fl!("ui-home-add-button"))
                    .style(styles::primary)
                    .on_press(Message::App(AppMessage::NewProfile))
                    .into(),
                action(fl!("ui-home-import-button"))
                    .style(styles::secondary)
                    .on_press(Message::App(if self.app.can_import() {
                        AppMessage::ImportLegacy
                    } else {
                        AppMessage::Sessions(heimdall_app::SessionsMessage::File)
                    }))
                    .into(),
                // As the C# empty state's "Explore Tools", which opens the Tools page
                // as the navigation does (`MainWindow.xaml.cs:2331`).
                action(fl!("ui-home-explore-tools-button"))
                    .style(styles::secondary)
                    .on_press(Message::Navigate(Destination::Tools))
                    .into(),
            ],
        )
    }

    /// Whether the tunnels' figures change while drawn: a reconnection counts down, or live
    /// tunnels' client counts show on the Tunnels page or in the panel under the sessions.
    /// Nothing ticks for tunnels nobody can see, or none.
    fn tunnels_need_tick(&self) -> bool {
        if self
            .app
            .tunnels
            .iter()
            .any(|tunnel| tunnel.reconnect.is_some())
        {
            return true;
        }
        let shown = match self.page {
            Page::Tunnels => true,
            Page::Tab => self.app.tunnels_panel(),
            _ => false,
        };
        shown && self.app.live_tunnels() > 0
    }

    /// The page of the window's navigation shown.
    fn shown_page(&self) -> Element<'_, Message> {
        // The Sessions page, the C#'s: the tree beside the sessions; the others the
        // window's whole width, as the C# pages.
        match self.page {
            Page::Tab => row![
                (!self.sidebar_hidden).then(|| self.sidebar()),
                (!self.sidebar_hidden).then(splitter),
                column![self.tab_bar(), self.focusable_content()]
                    .push(self.app.tunnels_panel().then(|| {
                        crate::tunnels_view::panel(&self.app.tunnels, &self.app.session_routes())
                    }),)
                    .width(Length::Fill)
                    .height(Length::Fill)
            ]
            .height(Length::Fill)
            .into(),
            Page::Tunnels => crate::tunnels_view::page_with_presets(
                &self.app.tunnels,
                &self.app.session_routes(),
                &self.app.session_forward_rows(),
                self.app.selected_tunnel(),
                self.app
                    .tunnel_presets()
                    .iter()
                    .map(|preset| crate::tunnels_view::PresetRow {
                        preset,
                        gateway: self.app.preset_gateway(preset),
                    })
                    .collect(),
            ),
            Page::Tools => crate::tools::catalog::page(&self.app, &self.tools_search),
            Page::Scheduled => crate::scheduled_view::page(&self.app),
            Page::About => crate::about_view::view(&self.app),
            Page::Settings { .. } => container(self.content())
                .width(Length::Fill)
                .height(Length::Fill)
                .into(),
        }
    }

    /// The page of the navigation the window shows.
    #[must_use]
    pub fn destination(&self) -> Destination {
        match self.page {
            Page::Tab => Destination::Sessions,
            Page::Tunnels => Destination::Tunnels,
            Page::Scheduled => Destination::Scheduled,
            Page::Tools => Destination::Tools,
            Page::About => Destination::About,
            Page::Settings { .. } => Destination::Settings,
        }
    }

    /// The session tree has the keyboard, as after a click in it.
    #[must_use]
    pub fn tree_has_keyboard(&self) -> bool {
        self.tree_focused
    }

    /// The window's navigation, as the C# toolbar's: the application's name, then its pages.
    fn navigation(&self) -> Element<'_, Message> {
        let shown = self.destination();
        let mut bar = row![
            container(
                text(APP_NAME)
                    .size(font_size::LARGE)
                    .font(styles::BOLD)
                    .style(|theme: &Theme| text::Style {
                        color: Some(styles::accent_text_color(theme)),
                    })
            )
            .padding(NAV_TITLE_PADDING),
        ]
        .spacing(spacing::XS)
        .align_y(iced::Alignment::Center);
        for destination in Destination::ALL {
            let active = destination == shown;
            // As the C# `ToolbarTabStyle`: the secondary text, the page shown in the text
            // colour and semi-bold with an accent line under it, lit under the pointer.
            let entry = button(text(destination.label()).font(if active {
                styles::SEMIBOLD
            } else {
                crate::UI_FONT
            }))
            .padding([spacing::SM, spacing::MD])
            .style(styles::sidebar_tab(active))
            .on_press(Message::Navigate(destination));
            let underline = container(iced::widget::space())
                .height(NAV_UNDERLINE)
                .width(Length::Fill)
                .style(move |theme: &Theme| container::Style {
                    background: active.then(|| theme.extended_palette().primary.base.color.into()),
                    ..container::Style::default()
                });
            bar = bar.push(column![entry, underline].width(Length::Shrink));
        }
        let bar = bar
            .push(iced::widget::space::horizontal())
            .push(self.toolbar_shortcuts());
        // The C# toolbar: the window's background, its edge below it.
        column![
            container(bar)
                .padding(NAV_BAR_PADDING)
                .width(Length::Fill)
                .style(styles::bar),
            styles::edge_line(),
        ]
        .into()
    }

    /// The toolbar's shortcuts, at its end as the C#'s: the lock (only while a master
    /// password is set) and the share toggle as 32 px icons, then Quick Connect.
    fn toolbar_shortcuts(&self) -> Element<'_, Message> {
        // At the end, as the C# toolbar's shortcuts: the lock (only while a master password
        // is set) and the share toggle as 32 px icons, then Quick Connect.
        let tip = |button: Element<'static, Message>, label: String| {
            styles::tip(
                button,
                text(label).size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip)
        };
        let mut bar = row![].spacing(spacing::XS).align_y(iced::Alignment::Center);
        if self.app.vault_status() == VaultStatus::Open {
            bar = bar.push(tip(
                container(
                    icons::button(Icon::Lock)
                        .style(styles::subtle)
                        .on_press(Message::App(AppMessage::LockVault)),
                )
                .id(toolbar_lock_id())
                .into(),
                fl!("ui-sidebar-lock-tooltip"),
            ));
        }
        let sharing = self.app.share_status().is_some();
        let bar: Element<'_, Message> = bar
            .push(tip(
                container(
                    icons::button(Icon::FolderGlyph)
                        .style(styles::subtle)
                        .on_press(Message::App(AppMessage::Share(
                            heimdall_app::ShareMessage::Toggle,
                        ))),
                )
                .id(toolbar_share_id())
                .into(),
                if sharing {
                    fl!("ui-share-stop-tooltip")
                } else {
                    fl!("ui-share-toggle-tooltip")
                },
            ))
            .push(
                styles::tip(
                    button(
                        row![
                            icons::icon(Icon::Zoom, Tint::Accent, font_size::BODY),
                            // Dim, as the C# label (`TextSecondaryBrush`, `MainWindow.xaml:253`).
                            // On one line, ended with "..." where the tabs leave it little
                            // room: the whole of it is in the tooltip.
                            crate::ellipsis::text(fl!("ui-nav-quick-connect"))
                                .size(font_size::CAPTION)
                                .style(text::secondary),
                        ]
                        .spacing(QUICK_CONNECT_GAP)
                        .align_y(iced::Alignment::Center),
                    )
                    .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                    .height(QUICK_CONNECT_HEIGHT)
                    .style(styles::secondary)
                    .on_press(Message::TreeShortcut(TreeShortcut::QuickConnect)),
                    text(fl!("ui-nav-quick-connect-tooltip")).size(font_size::CAPTION),
                    tooltip::Position::Bottom,
                )
                .padding(styles::TOOLTIP_PADDING)
                .style(styles::tooltip),
            )
            .into();
        // Padding and not a last item: kept whole when Quick Connect takes all the room.
        container(bar)
            .padding(iced::Padding::ZERO.right(QUICK_CONNECT_END + spacing::XS))
            .into()
    }

    /// A tab still connecting: to what, through which gateways, and a way to stop.
    fn connecting_card<'a>(&self, tab: &'a Tab) -> Element<'a, Message> {
        tab_card(
            tab.id,
            TabCard::Connecting,
            card(
                column![
                    text(match (tab.retry, tab.profile.endpoint()) {
                        (Some(retry), _) => reconnecting(retry),
                        (None, Some((host, port))) => fl!(
                            "ui-connect-progress",
                            target = target(host, port, tab.profile.username())
                        ),
                        (None, None) => fl!("ui-local-starting", name = tab.profile.name()),
                    }),
                    // Through which gateways, as the C# loading overlay says it.
                    Some(self.app.tab_route(tab))
                        .filter(|route| !route.is_empty())
                        .map(|route| text(fl!(
                            "ui-connect-via",
                            route = route
                                .iter()
                                .map(|name| server_text(name))
                                .collect::<Vec<_>>()
                                .join(&fl!("ui-route-test-separator"))
                        ))
                        .size(font_size::CAPTION)
                        .style(text::secondary)),
                    // The startup merge takes long: why nothing happens yet.
                    self.app.says_startup_wait(&tab.profile).then(|| text(fl!(
                        "ui-startup-reading-known-hosts"
                    ))
                    .size(font_size::CAPTION)
                    .style(text::secondary)),
                    // A security key waits for its user: which hop, never a path or a key.
                    tab.security_key_touch
                        .as_ref()
                        .map(|touch| text(texts::security_key_touch(&touch.host, touch.port))),
                ]
                // The C# header's health, phase and time elapsed, for an RDP session.
                .push(rdp_status(tab))
                .push(
                    button(text(fl!("ui-connect-cancel-button")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press(Message::App(AppMessage::RequestCloseTab(tab.id))),
                )
                .spacing(spacing::SM),
            ),
        )
        .into()
    }

    /// The status bar: the session shown, or what was just done; the sessions counted.
    fn status_bar(&self) -> Element<'_, Message> {
        let summaries = self.app.profile_summaries();
        let shown = summaries
            .iter()
            .filter(|profile| profile.matches(&self.search))
            .count();
        let targets = self.app.broadcast_target_count();
        let tunnels = self.app.live_tunnels();
        crate::status_bar::view(
            self.status_line(targets),
            self.app.notice().is_some(),
            row(self.share_controls())
                .push(self.tunnels_toggle())
                .push(self.broadcast_controls(targets))
                .spacing(crate::tokens::STATUS_PILL_GAP)
                .align_y(iced::Alignment::Center)
                .into(),
            crate::status_bar::count_text(shown, summaries.len(), !self.search.trim().is_empty()),
            fl!("ui-tunnels-count", count = tunnels),
        )
    }

    /// The share running, in the bar, as the C# sharing status: the time left (a click stops
    /// it) and the buttons copying its URL and its `curl` command. None while nothing is
    /// shared; the toggle that starts it is the toolbar's, as the C# `ShareFolderButton`.
    fn share_controls(&self) -> Option<Element<'_, Message>> {
        let share = |message| Message::App(AppMessage::Share(message));
        let tip = |button: Element<'static, Message>, label: String| {
            styles::tip(
                button,
                text(label).size(font_size::CAPTION),
                tooltip::Position::Top,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip)
        };
        let status = self.app.share_status()?;
        let time = match status {
            heimdall_app::ShareStatus::Starting => fl!("ui-share-starting"),
            heimdall_app::ShareStatus::Running { remaining } => {
                crate::share_view::remaining_text(remaining)
            }
        };
        // Links are never served: say so, with the last path refused, so that a missing
        // file is not a mystery.
        let refused: Element<'static, Message> = match self.app.share_link_refusals() {
            Some((count, path)) => tip(
                text(fl!("ui-share-refused-count", count = count))
                    .size(font_size::CAPTION)
                    .into(),
                fl!("ui-share-refused-tooltip", path = path.to_owned()),
            )
            .into(),
            None => iced::widget::space().into(),
        };
        Some(
            row![
                refused,
                tip(
                    crate::status_bar::glyph_button(
                        Icon::FolderGlyph,
                        Tint::Danger,
                        text(time)
                            .size(font_size::CAPTION)
                            .font(styles::SEMIBOLD)
                            .into(),
                    )
                    .style(styles::status_pill_active)
                    .on_press(share(heimdall_app::ShareMessage::Toggle))
                    .into(),
                    fl!("ui-share-stop-tooltip"),
                ),
                tip(
                    crate::status_bar::glyph_button(
                        Icon::Link,
                        Tint::Text,
                        iced::widget::space().into()
                    )
                    .on_press(share(heimdall_app::ShareMessage::CopyUrl))
                    .into(),
                    fl!("ui-share-copy-url-tooltip"),
                ),
                tip(
                    crate::status_bar::glyph_button(
                        Icon::CommandPrompt,
                        Tint::Text,
                        iced::widget::space().into()
                    )
                    .on_press(share(heimdall_app::ShareMessage::CopyCommand))
                    .into(),
                    fl!("ui-share-copy-command-tooltip"),
                ),
            ]
            .spacing(crate::tokens::STATUS_PILL_GAP)
            .align_y(iced::Alignment::Center)
            .into(),
        )
    }

    /// The tunnels panel's button, as the C# bar's: a lightning bolt and how many tunnels
    /// are open.
    fn tunnels_toggle(&self) -> Element<'_, Message> {
        styles::tip(
            container(
                crate::status_bar::glyph_button(
                    Icon::Lightning,
                    Tint::Text,
                    text(self.app.live_tunnels().to_string())
                        .size(font_size::CAPTION)
                        .font(styles::SEMIBOLD)
                        .into(),
                )
                .on_press(Message::App(AppMessage::Tunnel(TunnelMessage::TogglePanel))),
            )
            .id(tunnels_toggle_id()),
            text(fl!("ui-tunnels-toggle-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Top,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip)
        .into()
    }

    /// Broadcast input's toggle and scope, as the C# bar's: each its glyph before its words,
    /// the toggle red while on.
    fn broadcast_controls(&self, targets: usize) -> Element<'_, Message> {
        let on = self.app.broadcasting();
        let scope = crate::status_bar::scope_label(self.app.settings().broadcast_scope, targets);
        let broadcast = |message| Message::App(AppMessage::Broadcast(message));
        row![
            styles::tip(
                crate::status_bar::glyph_button(
                    Icon::Broadcast,
                    if on { Tint::Danger } else { Tint::Text },
                    text(fl!("ui-broadcast-button"))
                        .size(font_size::CAPTION)
                        .font(styles::SEMIBOLD)
                        .into(),
                )
                .style(if on {
                    styles::status_pill_active
                } else {
                    styles::status_pill
                })
                .on_press(broadcast(BroadcastMessage::Toggle)),
                text(if on {
                    fl!("ui-broadcast-on", scope = scope.as_str())
                } else {
                    fl!("ui-broadcast-toggle-tooltip")
                })
                .size(font_size::CAPTION),
                tooltip::Position::Top,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip),
            styles::tip(
                crate::status_bar::glyph_button(
                    Icon::List,
                    Tint::Text,
                    text(scope.clone()).size(font_size::CAPTION).into(),
                )
                .on_press(broadcast(BroadcastMessage::Scope)),
                text(fl!("ui-broadcast-scope-tooltip")).size(font_size::CAPTION),
                tooltip::Position::Top,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip),
        ]
        .spacing(crate::tokens::STATUS_PILL_GAP)
        .align_y(iced::Alignment::Center)
        .into()
    }

    fn sidebar(&self) -> Element<'_, Message> {
        // As the C# sidebar's top: its "Sessions | Tools" tabs, then the button hiding it.
        // A local shell is a Local profile, opened as any session.
        let shown = self.app.sidebar_tab();
        let header = row![
            sidebar_tabs(shown),
            styles::tip(
                container(
                    icons::button(Icon::ClosePane)
                        .style(styles::secondary)
                        .on_press(Message::TreeShortcut(TreeShortcut::ToggleSidebar)),
                )
                .id(sidebar_toggle_id()),
                text(fl!("ui-sidebar-hide-tooltip")).size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip),
        ]
        .spacing(spacing::XS)
        .align_y(iced::Alignment::Center);
        // The Tools tab: its filter, its context and its tools, as the C#
        // `SidebarToolsContent`, in place of the tree.
        let body = if shown == SidebarTab::Tools {
            column![
                header,
                crate::tools::catalog::sidebar_panel(&self.app, &self.tools_filter)
            ]
        } else {
            // The tree over the properties panel, as the C# `SidebarContentGrid`: laid out
            // in the height the two share, so a height kept from a taller window leaves the
            // tree its room. Laid out so whether or not the panel is shown, so showing it
            // keeps the tree as it was, scrolled where it was.
            let docked =
                crate::properties_panel::is_shown(self.app.shows_properties_panel(), false);
            let saved = self.properties_height;
            let content = responsive(move |size| {
                let mut content = column![self.tree_area()];
                if docked {
                    let height = crate::properties_panel::fit_height(saved, size.height);
                    content = content
                        .push(crate::properties_panel::splitter(height, size.height))
                        .push(crate::properties_panel::view(
                            self.properties_shown(),
                            height,
                        ));
                }
                content.into()
            });
            column![header, self.search_box()]
                .push(self.filter_feedback())
                .push(content)
        };
        // As the C# `TreeViewPanel` (`MainWindow.xaml:381-386`): the window's background, not
        // a card, a one-pixel border on its right alone, and margins of eight.
        let panel = container(body.spacing(spacing::SM).padding(spacing::SM))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(styles::bar);
        row![panel, styles::vertical_edge_line()]
            .width(self.sidebar_width)
            .height(Length::Fill)
            .into()
    }

    /// The tree and what is drawn under it: the bar a drop takes a session out of its folder
    /// on, the selection's bar and the undo bar.
    fn tree_area(&self) -> Element<'_, Message> {
        // A right click beside the rows is the tree's own menu.
        let tree = mouse_area(
            container(responsive(|size| self.tree_scroll(size.width)))
                .width(Length::Fill)
                .height(Length::Fill),
        )
        .on_right_press(Message::OpenTreeMenu(TreeMenu::TreeArea));
        column![tree]
            .push(self.no_folder_zone())
            .push(self.selection_bar())
            .push(self.undo_bar())
            .spacing(spacing::SM)
            .height(Length::Fill)
            .into()
    }

    /// What the properties panel shows, as the C# panel follows the tree: the sessions
    /// selected together, the session selected, the folder pressed, or nothing.
    fn properties_shown(&self) -> crate::properties_panel::Shown {
        use crate::properties_panel::{Shown, Subject, folder_title, subject, summary};
        let app = &self.app;
        let with_state = |profile: heimdall_app::ProfileSummary| {
            let state = app.profile_state(&profile.id);
            (profile, state)
        };
        match subject(
            app.selected_profiles(),
            app.selected_profile.as_ref(),
            app.selected_folder.as_deref(),
        ) {
            Subject::Selection(ids) => Shown::Summary(summary(
                fl!("ui-tree-selection-count", count = ids.len()),
                None,
                ids.iter()
                    .filter_map(|id| app.profile_summary(id))
                    .map(with_state),
            )),
            // As the C# `FindFolderOnScreen`: a folder renamed, deleted or hidden by the
            // search is not summed up under its old name.
            Subject::Folder(path)
                if !app.tree_rows(&self.search).iter().any(
                    |row| matches!(row, TreeRow::Folder { path: shown, .. } if *shown == path),
                ) =>
            {
                Shown::Nothing
            }
            Subject::Folder(path) => {
                let (title, shown_path) = folder_title(&path);
                Shown::Summary(summary(
                    title,
                    shown_path,
                    app.folder_profiles(&path, &self.search)
                        .into_iter()
                        .map(with_state),
                ))
            }
            Subject::Session(id) => match app.profile_summary(&id) {
                Some(profile) => Shown::Session {
                    profile,
                    saved: app.selected_credentials().cloned(),
                    provider: app.provider_consulted(&id),
                    reachability: app.reachability(&id).cloned(),
                    gateway_badge: app.shows_gateway_badge(),
                    state: app.profile_state(&id),
                    editable: app.can_edit(&id),
                    edit: app
                        .properties_edit()
                        .filter(|edit| edit.id == id)
                        .cloned()
                        .map(Box::new),
                },
                None => Shown::Nothing,
            },
            Subject::Nothing => Shown::Nothing,
        }
    }

    /// Under the tree while something is dragged, as the C# one: dropped there, a session
    /// leaves its folder and a folder goes to the top. At the bottom, as the C#, so that
    /// nothing moves under the pointer when it appears.
    fn no_folder_zone(&self) -> Option<Element<'_, Message>> {
        let drag = self.tree_drag.as_ref().filter(|drag| drag.active)?;
        let zone = container(text(fl!("ui-tree-no-folder-zone")).size(font_size::CAPTION))
            .width(Length::Fill)
            .padding([4.0, 6.0])
            .style(styles::panel);
        Some(
            styles::tip(
                crate::tree_drag::drop_zone(
                    zone.into(),
                    heimdall_app::DropTarget::Folder(heimdall_app::NO_FOLDER.to_owned()),
                    Some(drag),
                ),
                text(fl!("ui-tree-no-folder-zone-tooltip")).size(font_size::CAPTION),
                tooltip::Position::Top,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip)
            .into(),
        )
    }

    /// Under the tree for 30 seconds after the tree's organization changed, as the C# bar:
    /// what changed, and Undo.
    fn undo_bar(&self) -> Option<Element<'_, Message>> {
        let said = match self.app.undo_offer()? {
            heimdall_app::OrganizationChange::Move => fl!("ui-tree-changed-move"),
            heimdall_app::OrganizationChange::Reorder => fl!("ui-tree-changed-reorder"),
            heimdall_app::OrganizationChange::Rename => fl!("ui-tree-changed-rename"),
            heimdall_app::OrganizationChange::FolderMove => fl!("ui-tree-changed-folder-move"),
            heimdall_app::OrganizationChange::FolderRename => {
                fl!("ui-tree-changed-folder-rename")
            }
            heimdall_app::OrganizationChange::FolderSort => fl!("ui-tree-changed-folder-sort"),
        };
        Some(
            row![
                text(said).size(font_size::CAPTION).style(text::secondary),
                button(text(fl!("ui-tree-undo")).size(font_size::CAPTION))
                    .style(styles::subtle)
                    .on_press(Message::App(AppMessage::UndoMove)),
            ]
            .spacing(spacing::XS)
            .align_y(iced::Alignment::Center)
            .wrap()
            .into(),
        )
    }

    /// The row renamed in place, as the C# tree's F2: a session's or a folder's name asked
    /// while its row is shown; elsewhere the name is asked in a dialog.
    fn inline_rename(&self) -> Option<TreeCursor> {
        let row = match self.app.dialog.as_ref()? {
            Dialog::RenameProfile { id, .. } => TreeCursor::Profile(id.clone()),
            Dialog::FolderName {
                naming: FolderNaming::Rename(path),
                ..
            } => TreeCursor::Folder(path.clone()),
            _ => return None,
        };
        (self.page == Page::Tab && !self.sidebar_hidden && self.tree_cursors().contains(&row))
            .then_some(row)
    }

    /// The name of `row` typed in its place, when it is the one renamed: Enter keeps it,
    /// Escape leaves it as it was; a folder's name refused says why under it.
    fn inline_editor(&self, row: &TreeCursor, depth: usize) -> Option<Element<'_, Message>> {
        if self.inline_rename().as_ref() != Some(row) {
            return None;
        }
        let (value, on_input, error): (&str, fn(String) -> Message, _) =
            match self.app.dialog.as_ref()? {
                Dialog::RenameProfile { value, .. } => (
                    value.as_str(),
                    |value| {
                        Message::App(AppMessage::ProfileMenu(ProfileMenuMessage::NameEdited(
                            value,
                        )))
                    },
                    None,
                ),
                Dialog::FolderName { value, error, .. } => (
                    value.as_str(),
                    |value| Message::App(AppMessage::Folder(FolderMessage::NameEdited(value))),
                    error.map(|error| match error {
                        FolderError::Collision => fl!("ui-folder-error-collision"),
                        _ => fl!("ui-folder-error-invalid"),
                    }),
                ),
                _ => return None,
            };
        let editor = column![
            text_input(&fl!("ui-dialog-name-placeholder"), value)
                .style(styles::text_input)
                .id(name_field_id())
                .size(font_size::CAPTION + 1.0)
                .padding([2.0, 4.0])
                .on_input(on_input)
                .on_submit(Message::App(AppMessage::ConfirmDialog)),
        ]
        .push(error.map(|error| {
            text(error)
                .size(font_size::CAPTION)
                .style(styles::error_text)
        }))
        .spacing(2.0);
        Some(tree_view::indented(editor.into(), depth))
    }

    /// Under the search box, as the C# tree's: a chip per search or filter applied, a click
    /// taking it off; "Reset all filters"; how many sessions pass of how many.
    fn filter_feedback(&self) -> Option<Element<'_, Message>> {
        let filter = self.app.tree_filter();
        let search = self.search.trim();
        let mut chips: Vec<(String, Message)> = Vec::new();
        if !search.is_empty() {
            chips.push((search.to_owned(), Message::Search(String::new())));
        }
        let toggle = |message| Message::App(AppMessage::Filter(message));
        for kind in heimdall_app::ProfileKind::ALL {
            if filter.has_protocol(kind) {
                chips.push((
                    kind.label().to_owned(),
                    toggle(FilterMessage::Protocol(kind)),
                ));
            }
        }
        for (on, label, message) in [
            (
                filter.favorites(),
                fl!("ui-tree-filter-favorites"),
                FilterMessage::Favorites,
            ),
            (
                filter.connected(),
                fl!("ui-tree-filter-connected"),
                FilterMessage::Connected,
            ),
            (
                filter.gateway(),
                fl!("ui-tree-filter-gateway"),
                FilterMessage::Gateway,
            ),
        ] {
            if on {
                chips.push((label, toggle(message)));
            }
        }
        if chips.is_empty() {
            return None;
        }
        let chips = row(chips.into_iter().map(|(label, message)| {
            let remove = fl!("ui-tree-filter-chip-tooltip", filter = label.as_str());
            styles::tip(
                button(
                    row![
                        text(label)
                            .size(font_size::CAPTION)
                            .wrapping(text::Wrapping::None),
                        text(fl!("ui-tree-filter-chip-remove")).size(font_size::CAPTION),
                    ]
                    .spacing(spacing::XS),
                )
                .style(styles::secondary)
                .padding([2.0, 6.0])
                .on_press(message),
                text(remove).size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip)
            .into()
        }))
        .spacing(spacing::XS)
        .wrap();
        let shown = self
            .app
            .tree_rows(&self.search)
            .iter()
            .filter(|row| matches!(row, TreeRow::Profile { .. }))
            .count();
        let total = self.app.profile_summaries().len();
        Some(
            column![
                chips,
                button(text(fl!("ui-tree-filter-reset")).size(font_size::CAPTION))
                    .style(styles::subtle)
                    .padding(0.0)
                    .on_press(Message::ResetTreeFilters),
                text(fl!(
                    "ui-tree-filter-result-count",
                    shown = shown,
                    total = total
                ))
                .size(font_size::CAPTION)
                .style(text::secondary),
            ]
            .spacing(spacing::XS)
            .into(),
        )
    }

    /// Under the tree while several sessions are selected, as the C# bulk bar: how many,
    /// then Connect selected, Move and the rest of the selection's menu.
    fn selection_bar(&self) -> Option<Element<'_, Message>> {
        let selected = self.app.selected_profiles();
        if selected.len() < 2 {
            return None;
        }
        let connectable = selected
            .iter()
            .filter(|id| self.app.connects_in_bulk(id))
            .count();
        let action = |label: String, message: Option<Message>| {
            button(text(label).size(font_size::CAPTION))
                .style(styles::subtle)
                .on_press_maybe(message)
        };
        Some(
            column![
                text(fl!("ui-tree-selection-count", count = selected.len()))
                    .size(font_size::CAPTION)
                    .style(text::secondary),
                row![
                    action(
                        fl!("ui-selection-connect", count = connectable),
                        (connectable > 0).then_some(Message::App(AppMessage::Selection(
                            heimdall_app::SelectionMessage::Connect
                        ))),
                    ),
                    action(
                        fl!("ui-tree-selection-move"),
                        Some(Message::OpenTreeMenu(TreeMenu::MoveSelection)),
                    ),
                    action(
                        fl!("ui-tree-selection-more"),
                        Some(Message::OpenTreeMenu(TreeMenu::Selection)),
                    ),
                ]
                .wrap(),
            ]
            .spacing(spacing::XS)
            .into(),
        )
    }

    /// The tree's rows scrolled down, and sideways when a name is wider than the sidebar:
    /// an intentional divergence from the C# tree, which turned its horizontal bar off in
    /// 0f5cd2f1. Every row is as wide as the widest or `viewport`, so the selection spans it.
    fn tree_scroll(&self, viewport: f32) -> Element<'_, Message> {
        let (capped, rows): (Vec<bool>, Vec<_>) = self.tree_list().into_iter().unzip();
        let list = styles::scroll(
            EvenWidth::new(tree_view::ROW_GAP, viewport, styles::SCROLLBAR_WIDTH, rows)
                .capped(capped),
        )
        .id(tree_scroll_id())
        .width(Length::Fill)
        // The whole area, so the sideways bar sits at its foot, not under the last row.
        .height(Length::Fill)
        .direction(scrollable::Direction::Both {
            vertical: styles::scrollbar(),
            horizontal: styles::scrollbar(),
        });
        let reveal = self.app.folder_reveal();
        crate::tab_scroller::revealing_down(list, reveal.map(|(_, count)| tree_reveal_id(count)))
            .into()
    }

    /// The tree's rows, searched and filtered, and what it says when none passes; each with
    /// whether it keeps to the sidebar's width (a folder's header, its count in view at rest)
    /// instead of sharing the widest row's.
    fn tree_list(&self) -> Vec<(bool, Element<'_, Message>)> {
        let mut list: Vec<(bool, Element<'_, Message>)> = Vec::new();
        // Nothing is said of an empty inventory: the window's welcome says it, as the C# tree.
        let rows = self.app.tree_rows(&self.search);
        let filter = self.app.tree_filter();
        let searching = !self.search.trim().is_empty() || filter.is_active();
        if rows.is_empty() && searching {
            // As the C# tree: the way back is emptying the search, or every filter with it.
            let (said, way_back, message) = if filter.is_active() {
                (
                    fl!("ui-tree-filter-no-results"),
                    fl!("ui-tree-filter-reset"),
                    Message::ResetTreeFilters,
                )
            } else {
                (
                    fl!("ui-tree-search-no-results"),
                    fl!("ui-tree-search-clear"),
                    Message::Search(String::new()),
                )
            };
            list.push((false, text(said).size(font_size::CAPTION).into()));
            list.push((
                false,
                button(text(way_back).size(font_size::CAPTION))
                    .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                    .style(styles::secondary)
                    .on_press(message)
                    .into(),
            ));
        }
        let badge = self.app.shows_gateway_badge();
        let density = tree_view::TreeDensity::of(self.app.settings().compact_session_tree);
        // As the C# tree: folders nested and folded, sub-folders first, "(No Folder)" last.
        list.extend(rows.into_iter().map(|row| match row {
            TreeRow::Folder {
                path,
                name,
                depth,
                open,
                count,
                total,
            } => {
                if let Some(editor) = self.inline_editor(&TreeCursor::Folder(path.clone()), depth) {
                    return (false, editor);
                }
                let color = self.app.folder_color(&path);
                let target = heimdall_app::DropTarget::Folder(path.clone());
                let selected = self.app.selected_folder.as_deref() == Some(path.as_str());
                let shown = path.clone();
                let row = crate::tree_drag::drop_zone(
                    tree_view::folder_row(
                        path,
                        name,
                        (depth, open),
                        (count, total),
                        color,
                        (selected, density),
                    ),
                    target,
                    self.tree_drag.as_ref(),
                );
                (true, self.marked_for_reveal(&shown, row))
            }
            TreeRow::Profile { mut profile, depth } => {
                if let Some(editor) =
                    self.inline_editor(&TreeCursor::Profile(profile.id.clone()), depth)
                {
                    return (false, editor);
                }
                if !badge {
                    profile.gateway = None;
                }
                let selected = self.app.is_selected(&profile.id);
                let state = self.app.profile_state(&profile.id);
                let context = searching
                    .then(|| tree_view::search_context(&profile))
                    .flatten();
                let target = heimdall_app::DropTarget::Profile(profile.id.clone());
                let reach = self.app.reachability(&profile.id).cloned();
                let row = tree_view::indented(
                    tree_view::owned_row(&profile, selected, (state, reach), (context, density)),
                    depth,
                );
                // Sessions dragged go before or after a session; a folder, into its folder.
                let row = match self.tree_drag.as_ref().filter(|drag| {
                    drag.active && matches!(drag.source, crate::tree_drag::DragSource::Profiles(_))
                }) {
                    Some(drag) => crate::tree_drag::positioned_zone(row, &profile.id, drag),
                    None => crate::tree_drag::drop_zone(row, target, self.tree_drag.as_ref()),
                };
                (false, row)
            }
        }));
        // The shared files' sessions, read-only, under the saved ones.
        if let Some(shared) = crate::shared_view::section(&self.app) {
            list.push((false, shared));
        }
        list
    }

    /// `row`, the row of folder `path`, bearing the identifier the tree brings into view when
    /// that folder is the one asked for.
    fn marked_for_reveal<'a>(&self, path: &str, row: Element<'a, Message>) -> Element<'a, Message> {
        match self.app.folder_reveal() {
            Some((asked, count)) if asked == path => {
                container(row).id(tree_reveal_id(count)).into()
            }
            _ => row,
        }
    }

    /// Opens or closes the tree's menus; "Reset all filters" empties the search too, as the
    /// C# one does.
    fn tree_menu_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::OpenTreeMenu(menu) => self.open_tree_menu(menu),
            Message::OpenTreeMenuBelow(menu, button) => {
                self.open_tree_menu_at(menu, crate::menu_anchor::under(button), None);
                self.menu_lift = button.height;
            }
            Message::CloseTreeMenu => self.menu = None,
            // The submenu goes, the menu it came from comes back where it was.
            Message::MenuBack => {
                if let (Some(parent), Some((_, at))) = (self.menu_parent.take(), &self.menu) {
                    self.menu = Some((parent, *at));
                }
            }
            Message::ResetTreeFilters => {
                self.search.clear();
                let effects = self.app.update(AppMessage::Filter(FilterMessage::Reset));
                return Task::batch(effects.into_iter().map(|effect| self.run(effect)));
            }
            _ => {}
        }
        Task::none()
    }

    /// The tree's search, as the C# sidebar's: typing filters the profiles, Ctrl+F comes
    /// here, and the clear button empties it; Escape, Down and Enter as the C# filter box
    /// ([`SearchKeys`], [`Shell::search_key`]). As the C#'s row: the clear button inside the
    /// box once something is typed, then the filters, Add and More as quiet icon buttons.
    fn search_box(&self) -> Element<'_, Message> {
        let field = styles::tip(
            SearchKeys::new(
                text_input(&fl!("ui-tree-search-placeholder"), &self.search)
                    .style(styles::text_input)
                    .id(search_field_id())
                    .size(font_size::BODY)
                    .padding(SEARCH_PADDING)
                    .on_input(Message::Search)
                    .on_submit(Message::SearchSubmit),
                (!self.search.is_empty()).then(|| Message::Search(String::new())),
                Message::SearchDown,
            ),
            text(fl!("ui-tree-search-tooltip")).size(font_size::CAPTION),
            // Above the box: under it, it hid the filters and their reset.
            tooltip::Position::Top,
        )
        .delay(SEARCH_TOOLTIP_DELAY)
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip);
        // Put away by the click that starts typing, as a WPF tooltip by its control's click.
        let field = crate::press_tooltip::hide_on_press(field);
        let clear = (!self.search.is_empty()).then(|| {
            container(
                styles::tip(
                    button(center(icons::icon(
                        Icon::Close,
                        Tint::Text,
                        font_size::SMALL_CAPTION,
                    )))
                    .width(SEARCH_CLEAR_SIDE)
                    .height(SEARCH_CLEAR_SIDE)
                    .padding(0.0)
                    .style(styles::subtle)
                    .on_press(Message::Search(String::new())),
                    text(fl!("ui-tree-search-clear")).size(font_size::CAPTION),
                    tooltip::Position::Bottom,
                )
                .padding(styles::TOOLTIP_PADDING)
                .style(styles::tooltip),
            )
            .align_right(Length::Fill)
            .center_y(Length::Fill)
            .padding(SEARCH_CLEAR_PADDING)
        });
        let tool = |glyph: Element<'static, Message>, tip: String, menu: TreeMenu| {
            styles::tip(
                // The menu opens under the button, as the C# toolbar menus do.
                crate::menu_anchor::below(
                    button(glyph)
                        .width(icons::BUTTON_SIDE)
                        .height(icons::BUTTON_SIDE)
                        .padding(0.0)
                        .style(styles::subtle)
                        .on_press(Message::OpenTreeMenu(menu.clone())),
                    menu,
                ),
                text(tip).size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip)
        };
        let glyph = |icon| center(icons::icon(icon, Tint::Text, icons::GLYPH_SIDE)).into();
        // The filters: a dot in the accent while one leaves sessions out, as the C#'s.
        let filter = if self.app.tree_filter().is_active() {
            center(stack![
                container(icons::icon(Icon::Filter, Tint::Text, icons::GLYPH_SIDE))
                    .padding(FILTER_DOT_SIDE / 2.0),
                container(
                    container(iced::widget::space())
                        .width(FILTER_DOT_SIDE)
                        .height(FILTER_DOT_SIDE)
                        .style(styles::accent_dot),
                )
                .align_right(Length::Fill)
                .align_top(Length::Fill),
            ])
            .into()
        } else {
            glyph(Icon::Filter)
        };
        row![
            stack![field].push(clear).width(Length::Fill),
            row![
                tool(filter, fl!("ui-tree-filter-tooltip"), TreeMenu::Filter),
                container(tool(
                    glyph(Icon::Add),
                    fl!("ui-tree-add-tooltip"),
                    TreeMenu::Add
                ))
                .id(tree_add_id()),
                tool(
                    glyph(Icon::More),
                    fl!("ui-tree-more-tooltip"),
                    TreeMenu::More
                ),
            ]
            .spacing(TOOL_GAP),
        ]
        .spacing(SEARCH_GAP)
        .align_y(iced::Alignment::Center)
        .into()
    }

    /// The Files tab shown with its session open, the one files dropped on the window go to.
    fn drop_target(&self) -> Option<TabId> {
        self.app
            .active_tab()
            .filter(|tab| !self.tab_covered() && takes_drops(tab))
            .map(|tab| tab.id)
    }

    /// The connected SSH shell shown that `paths` dropped on the window are uploaded to;
    /// none when one of them is a `.rdp` file, which is imported instead.
    fn terminal_drop_target(&self, paths: &[std::path::PathBuf]) -> Option<TabId> {
        let rdp = paths
            .iter()
            .any(|path| crate::file_import_view::is_rdp(path));
        self.app
            .active_tab()
            .filter(|tab| {
                !rdp && !self.tab_covered()
                    && tab.phase == Phase::Connected
                    && tab.purpose == Purpose::Shell
                    && matches!(tab.profile, TabProfile::Ssh(_))
            })
            .map(|tab| tab.id)
    }

    /// The hash generator's tab shown, which takes a file dropped on the window as the C#
    /// view takes one dropped on it.
    fn hash_drop_target(&self) -> Option<TabId> {
        self.app
            .active_tab()
            .filter(|tab| {
                !self.tab_covered() && tab.tool() == Some(heimdall_app::tools::ToolId::Hash)
            })
            .map(|tab| tab.id)
    }

    /// A drop's files all come on the hash generator: the first hashed, as the C#
    /// `OnDrop` takes `files[0]`.
    fn hash_drop_gathered(&mut self, place: crate::drop_batch::DropPlace) -> Task<Message> {
        let first = self.drops.take(place).into_iter().next();
        match (self.hash_drop_target(), first) {
            (Some(tab), Some(path)) => self.tools.update(
                tab,
                crate::tools::ToolMessage::Hash(crate::tools::HashMessage::Picked(Some(path))),
                self.main_window,
                &self.app,
            ),
            _ => Task::none(),
        }
    }

    /// Files dragged over the window, or a drop's files all come: sent together to the
    /// server's folder of the Files tab shown, as the C# tab takes what Explorer drops on it.
    fn drop_message(&mut self, message: &Message) -> Vec<Effect> {
        match *message {
            // winit says each file of the drag in turn: they are counted.
            Message::FilesHovered(over) => {
                self.files_hovered = if over { self.files_hovered + 1 } else { 0 };
                Vec::new()
            }
            Message::DropGathered(place) => {
                let paths = self.drops.take(place);
                if paths.is_empty() {
                    return Vec::new();
                }
                match self.drop_target() {
                    Some(tab) => self
                        .app
                        .update(AppMessage::Files(FilesMessage::Dropped { tab, paths })),
                    None => match self.terminal_drop_target(&paths) {
                        Some(tab) => {
                            self.app
                                .update(AppMessage::Files(FilesMessage::TerminalDropped {
                                    tab,
                                    paths,
                                }))
                        }
                        // Where no tab takes them, .rdp files are imported, as the C# window
                        // takes them dropped anywhere.
                        None => self
                            .app
                            .update(AppMessage::Rdp(heimdall_app::RdpMessage::Dropped(paths))),
                    },
                }
            }
            _ => Vec::new(),
        }
    }

    /// Where the files dragged over the Files tab shown go, while they are.
    fn drop_overlay(&self) -> Option<Element<'_, Message>> {
        let tab = self.drop_target().filter(|_| self.files_hovered > 0)?;
        let files = self.app.tab(tab)?.files.as_deref()?;
        Some(drop_layer(files, self.files_hovered))
    }

    /// The transcripts' folder typed, or applied.
    fn settings_field_message(&mut self, message: Message) -> Vec<Effect> {
        match message {
            Message::LogDirectoryEdited(typed) => {
                self.log_directory = Some(typed);
                Vec::new()
            }
            Message::EditorEdited(typed) => {
                self.editor_typed = Some(typed);
                Vec::new()
            }
            Message::LocalForwardsEdited(action) => match self.local_forwards.perform(action) {
                Some(typed) => self.app.update(AppMessage::ProfileField {
                    field: ProfileField::LocalForwards,
                    value: typed,
                }),
                None => Vec::new(),
            },
            Message::PresetsEdited(action) => {
                match self.presets.perform(action) {
                    Some(presets) => self.app.update(AppMessage::Settings(
                        SettingsMessage::RdpResolutionPresets(presets),
                    )),
                    None => Vec::new(),
                }
            }
            Message::EditorApply => match self.editor_typed.take() {
                Some(typed) => self
                    .app
                    .update(AppMessage::Settings(SettingsMessage::ExternalEditor(typed))),
                None => Vec::new(),
            },
            // Applied as soon as what is typed is in the range, as the C# fields bound on
            // `PropertyChanged` take it (`MainWindow.xaml:3059`): leaving the field with Tab
            // or a click keeps what it shows. Enter applies it as well.
            Message::FontSizeEdited(typed) => {
                self.font_size_typed = Some(typed);
                self.apply_font_size()
            }
            Message::FontSizeApply => self.apply_font_size(),
            // As the font size, each as its C# field (`MainWindow.xaml:3246`, the RDP
            // keep-alive's at 3856, the `CommitNumericText` of `SettingsViewModel.cs:4260`):
            // typed toward 5000 ms, "5", "50" and "500" are under its range and stay typed.
            Message::SessionFieldEdited(field, typed) => {
                self.session_typed[field.index()] = Some(typed);
                self.apply_session_field(field)
            }
            Message::SessionFieldApply(field) => self.apply_session_field(field),
            _ => match self.log_directory.take() {
                Some(typed) => {
                    self.app
                        .update(AppMessage::Settings(SettingsMessage::SessionLogDirectory(
                            typed,
                        )))
                }
                None => Vec::new(),
            },
        }
    }

    /// Applies the font size typed when it is in the range, what is typed then dropped, so
    /// that the field shows the size set; one out of the range stays typed, the C# message
    /// under it. The size it already is changes nothing.
    fn apply_font_size(&mut self) -> Vec<Effect> {
        let Some(size) = self
            .typed_font_size()
            .filter(|size| heimdall_core::settings::terminal_font_size_accepted(*size))
        else {
            return Vec::new();
        };
        self.font_size_typed = None;
        if size == self.app.settings().terminal_font_size {
            return Vec::new();
        }
        self.app
            .update(AppMessage::Settings(SettingsMessage::TerminalFontSize(
                size,
            )))
    }

    /// Applies `field`'s value typed when it is in its range, what is typed then dropped, so
    /// that the field shows the value set; one out of its range stays typed, the C# message
    /// under it. The value it already is changes nothing.
    fn apply_session_field(&mut self, field: SessionField) -> Vec<Effect> {
        let Some(value) = self
            .typed_session(field)
            .filter(|value| field.accepted(*value))
        else {
            return Vec::new();
        };
        self.session_typed[field.index()] = None;
        if value == field.value(self.app.settings()) {
            return Vec::new();
        }
        self.app.update(AppMessage::Settings(field.applied(value)))
    }

    /// The font size typed, as a number; `None` when nothing is typed or it is not one.
    fn typed_font_size(&self) -> Option<u16> {
        self.font_size_typed.as_deref()?.trim().parse().ok()
    }

    /// `field`'s value typed, as a number; `None` when nothing is typed or it is not one.
    fn typed_session(&self, field: SessionField) -> Option<u32> {
        self.session_typed[field.index()]
            .as_deref()?
            .trim()
            .parse()
            .ok()
    }

    /// Where the keyboard goes after `message`: to the tree after a click in it, back to the
    /// session after a tab is chosen; and the page a chosen tab shows.
    fn note_focus(&mut self, message: &Message) {
        match message {
            // A tab detached is shown in its own window: the main window stays as it is.
            // Reconnect is chosen as the tab is: the session reopened in the tab's place is
            // shown on the Sessions page, though the tab it replaces is gone.
            Message::App(AppMessage::SelectTab(tab) | AppMessage::ReconnectTab(tab))
                if !self.app.is_floating(*tab) =>
            {
                self.page = Page::Tab;
                self.tree_focused = false;
                self.forwards_focused = None;
            }
            // A tab's menu is the tab bar's, an entry's the Files tab's: the keyboard stays
            // where it was.
            Message::OpenTreeMenu(
                TreeMenu::Tab(_)
                | TreeMenu::Pane(_)
                | TreeMenu::Capture(_)
                | TreeMenu::FilesEntry { .. }
                | TreeMenu::FilesBookmarks(_)
                | TreeMenu::FilesBookmarksRemove(_),
            ) => {}
            Message::App(AppMessage::ToggleFolder(_))
            | Message::OpenTreeMenu(_)
            | Message::OpenTreeMenuBelow(..)
            | Message::TreeClick(_)
            // The desktop takes no more keys: the tree has them, as after a click in it.
            | Message::ContentRelease => {
                self.tree_focused = true;
                self.forwards_focused = None;
            }
            // A press in a pane of the split shown gives the keyboard back from the tree too.
            // The forwards panel keeps what it has: a press in it reaches the window as this
            // too when the tree had the keyboard, and the panel's own message came first.
            Message::ContentFocus | Message::App(AppMessage::Split(SplitMessage::Focus(_))) => {
                self.tree_focused = false;
            }
            // The panel's fields have the keyboard, from the tree as from the terminal.
            Message::ForwardsFocus(tab) => {
                self.tree_focused = false;
                self.forwards_focused = Some(*tab);
            }
            Message::TerminalFocus => {
                self.tree_focused = false;
                self.forwards_focused = None;
            }
            _ => {}
        }
    }

    /// A change in Quick Connect: its search, a result chosen, closed.
    fn palette_message(&mut self, message: Message) -> Vec<Effect> {
        match message {
            Message::PaletteQuery(query) => {
                if let Some(palette) = self.palette.as_mut() {
                    palette.query = query;
                    palette.chosen = 0;
                }
                Vec::new()
            }
            Message::PaletteChoose(index) => self.palette_open(index, false),
            Message::PaletteSubmit => {
                let chosen = self.palette.as_ref().map_or(0, |palette| palette.chosen);
                self.palette_open(chosen, self.modifiers == keyboard::Modifiers::CTRL)
            }
            _ => {
                self.palette = None;
                Vec::new()
            }
        }
    }

    /// Quick Connect's lines, as the core finds them for what `palette` has typed.
    fn palette_rows(&self, palette: &Palette) -> Vec<QuickRow> {
        self.app.quick_results_in(
            &palette.query,
            palette.split.map(|(host, _)| host),
            &crate::palette::tool_words,
        )
    }

    /// Opens Quick Connect's result at `index`, closing it, as the C# routes it: with
    /// Ctrl+Enter when `beside`, as a split of the tab shown; nothing there, the palette
    /// stays for another search.
    fn palette_open(&mut self, index: usize, beside: bool) -> Vec<Effect> {
        let Some(palette) = self.palette.take() else {
            return Vec::new();
        };
        let Some(row) = self.palette_rows(&palette).into_iter().nth(index) else {
            self.palette = Some(palette);
            return Vec::new();
        };
        let message = self.app.quick_open(row.result, palette.split, beside);
        self.app.update(message)
    }

    /// Ctrl+K or Ctrl+Shift+K, as the C# palette's: Quick Connect opened over whatever has
    /// the keyboard, a session included; not over a dialog. Open already, it keeps what was
    /// typed and takes the keyboard back.
    fn quick_connect_key(&mut self) {
        if self.palette.is_some() {
            self.focus_next = Some(crate::palette::field_id());
        } else {
            let _ = self.tree_shortcut(TreeShortcut::QuickConnect);
        }
    }

    /// Opens Quick Connect, closing the menu: for a session of its own, or, with `split`,
    /// merged into a tab, as the C# palette's split mode.
    fn open_palette(&mut self, split: Option<(TabId, Axis)>) {
        self.menu = None;
        self.palette = Some(Palette {
            split,
            ..Palette::default()
        });
        self.focus_next = Some(crate::palette::field_id());
    }

    /// A key while Quick Connect is open: the arrows move its choice within its results,
    /// Enter opens the one chosen, the others are nobody's; `None` while it is closed.
    fn palette_key(&mut self, key: FilesKey) -> Option<Vec<Effect>> {
        let count = self.palette_rows(self.palette.as_ref()?).len();
        let palette = self.palette.as_mut()?;
        match key {
            FilesKey::Previous => palette.chosen = palette.chosen.saturating_sub(1),
            FilesKey::Next if palette.chosen + 1 < count => palette.chosen += 1,
            FilesKey::Open => return Some(self.palette_message(Message::PaletteSubmit)),
            _ => {}
        }
        Some(Vec::new())
    }

    /// The pointer over a Files tab's panes, a press on an entry, its drag and its drop.
    /// A tab pressed, dragged along the bar and let go over another, as the C# tab.
    fn tab_drag_message(&mut self, message: &Message) -> Vec<Effect> {
        match *message {
            Message::TabHover(tab) => self.tab_hover = Some(tab),
            Message::TabHoverLeft(tab) => {
                if self.tab_hover == Some(tab) {
                    self.tab_hover = None;
                }
            }
            Message::TabOverflow(on) => self.tab_overflow = on,
            Message::TabDropArea(area) => {
                // Only for the drag that asked.
                if self.tab_drag.is_some_and(|drag| drag.active) {
                    self.tab_drop_area = area;
                }
            }
            Message::TabDragEnd => {
                let area = self.tab_drop_area.take();
                let outside = self.tab_drag_outside();
                let Some(drag) = self.tab_drag.take() else {
                    return Vec::new();
                };
                // Out of the window: to a window of its own, as the C# drop no target
                // takes; a split tab refused, and said.
                if outside.is_some() {
                    return self.detach_dropped(drag.tab);
                }
                if let Some(onto) = drag.onto(self.tab_hover) {
                    return self.app.update(AppMessage::MoveTab {
                        tab: drag.tab,
                        onto,
                    });
                }
                // Over the content: the tab shown split, or, full already, said.
                if let Some((host, (axis, placement))) = self.tab_drop(drag, area) {
                    return self.app.update(AppMessage::Split(SplitMessage::Merge {
                        host,
                        tab: drag.tab,
                        axis,
                        placement,
                    }));
                }
            }
            _ => {}
        }
        Vec::new()
    }

    /// Detaches `tab`, let go out of the window, as the menu's "Detach to Window" does; its
    /// window opens where the pointer is, when the screens are known.
    fn detach_dropped(&mut self, tab: TabId) -> Vec<Effect> {
        let effects = self
            .app
            .update(AppMessage::Float(FloatMessage::Detach(tab)));
        let opened = effects.iter().find_map(|effect| match effect {
            Effect::OpenWindow(key) => Some(*key),
            _ => None,
        });
        self.detach_place = opened.zip(crate::screens::pointer());
        effects
    }

    /// The tab dragged, when the pointer is out of the main window by more than
    /// [`crate::tab_drag::DETACH_MARGIN`]: let go there, it goes to a window of its own.
    fn tab_drag_outside(&self) -> Option<crate::tab_drag::TabDrag> {
        let drag = self.tab_drag.filter(|drag| drag.active)?;
        let window = self.window_extent?;
        crate::tab_drag::beyond_window(window, drag.at()).then_some(drag)
    }

    /// Escape, a tab dragged: the drag given up, as the C# `QueryContinueDrag`; let go, the
    /// tab stays where it was. Whether there was one to give up.
    fn cancel_tab_drag(&mut self) -> bool {
        if !self.tab_drag.is_some_and(|drag| drag.active) {
            return false;
        }
        self.tab_drag = None;
        self.tab_drop_area = None;
        true
    }

    /// Gives up the drag of a row of the tree, dropping nothing; `false` without one.
    fn cancel_tree_drag(&mut self) -> bool {
        if !self.tree_drag.as_ref().is_some_and(|drag| drag.active) {
            return false;
        }
        self.tree_drag = None;
        self.tree_press = None;
        true
    }

    /// The pointer moved, a press on a tab held: once it is a drag, where the content is
    /// drawn is asked, for a drop there to split the tab shown, and how large the window
    /// is, for a drop out of it to detach the tab. The content is not watched for the
    /// pointer: a terminal or a desktop takes its moves.
    fn tab_drag_moved(&mut self, at: Point) -> Task<Message> {
        let Some(drag) = self.tab_drag.as_mut() else {
            return Task::none();
        };
        let started = !drag.active;
        drag.moved(at);
        if started && drag.active {
            return Task::batch([
                crate::screenshot::area_bounds().map(Message::TabDropArea),
                main_window_task(self.main_window)
                    .and_then(window::size)
                    .map(Message::WindowResized),
            ]);
        }
        Task::none()
    }

    /// The tab shown, and how `drag` let go over the content drawn in `area` would split it:
    /// none over the tab bar, off the content, onto itself, for a tab split already, or
    /// over another page than the sessions'.
    fn tab_drop(
        &self,
        drag: crate::tab_drag::TabDrag,
        area: Option<Rectangle>,
    ) -> Option<(TabId, (Axis, Placement))> {
        if !drag.active || self.tab_hover.is_some() || self.page != Page::Tab {
            return None;
        }
        let shown = self.app.shown_tab()?;
        let dragged = self.app.tab(drag.tab)?;
        if shown.id == drag.tab || dragged.layout.is_some() {
            return None;
        }
        Some((shown.id, crate::tab_drag::drop_zone(area?, drag.at())?))
    }

    /// "Drop to split" over the half of the content a tab dragged there would take, as the
    /// C# `ContentDropZone`; none where a drop would not split, nor over a tab split in
    /// [`MAX_PANES`] already, where a drop says so.
    fn tab_drop_overlay(&self) -> Option<Element<'_, Message>> {
        let drag = self.tab_drag?;
        let area = self.tab_drop_area?;
        let (host, zone) = self.tab_drop(drag, Some(area))?;
        if self.app.panes_of(host).len() >= MAX_PANES {
            return None;
        }
        let half = crate::tab_drag::drop_half(area, zone);
        Some(drop_zone_overlay(fl!("ui-split-drop-to-split"), half))
    }

    /// "Release to detach to a window" over the whole content while a tab dragged is out of
    /// the window beyond [`crate::tab_drag::DETACH_MARGIN`], the "Drop to split" overlay
    /// gone; none for a tab that cannot go, a split one, whose drop says why. The C# shows
    /// only the system's drag pointer there.
    fn detach_overlay(&self) -> Option<Element<'_, Message>> {
        let drag = self.tab_drag_outside()?;
        let area = self.tab_drop_area?;
        let tab = self.app.tab(drag.tab)?;
        if !self.app.can_detach(tab) {
            return None;
        }
        Some(drop_zone_overlay(fl!("ui-tab-drag-detach-hint"), area))
    }

    fn files_drag_message(&mut self, message: &Message) -> Vec<Effect> {
        match *message {
            Message::FilesHover(spot) => {
                self.files_hover = Some(spot);
                // The main window's, unless a tab's own window says it is its own.
                self.files_hover_window = None;
                if let Some(drag) = self.files_drag.as_mut() {
                    drag.over = Some(spot);
                }
            }
            Message::FilesHoverLeft(spot) => {
                // Off an entry is still in its pane; off a pane, nowhere.
                let back = spot.index.map(|_| crate::files_drag::Spot {
                    index: None,
                    ..spot
                });
                if self.files_hover == Some(spot) {
                    self.files_hover = back;
                }
                if let Some(drag) = self
                    .files_drag
                    .as_mut()
                    .filter(|drag| drag.over == Some(spot))
                {
                    drag.over = back;
                }
            }
            Message::PointerPressed => {
                // Whatever the press is on, the rail no longer has the keyboard; a click on
                // a section gives it back once released.
                self.settings_rail_focused = false;
                self.dragged_out.clear();
                self.tab_drop_area = None;
                self.tab_drag = self
                    .tab_hover
                    .map(|tab| crate::tab_drag::TabDrag::pressed(tab, self.cursor.get()));
                self.files_drag = self
                    .files_hover
                    .filter(|spot| spot.index.is_some() && !self.app.is_floating(spot.tab))
                    .map(|spot| crate::files_drag::FilesDrag::pressed(spot, self.cursor.get()));
                self.files_drag_window = None;
            }
            Message::FilesDragMoved(at) => {
                let started = self.files_drag.as_mut().is_some_and(|drag| drag.moved(at));
                // The entry pressed, not among those chosen: it alone is dragged, as the C#
                // selects it first.
                if started && let Some(from) = self.files_drag.as_ref().map(|drag| drag.from) {
                    let chosen = self
                        .app
                        .tab(from.tab)
                        .and_then(|tab| tab.files.as_deref())
                        .map(|files| match from.side {
                            heimdall_app::files::Side::Remote => files.remote.chosen(),
                            heimdall_app::files::Side::Local => files.local.chosen(),
                        })
                        .unwrap_or_default();
                    if let Some(index) = from.index.filter(|index| !chosen.contains(index)) {
                        return self.app.update(AppMessage::Files(FilesMessage::Select {
                            tab: from.tab,
                            side: from.side,
                            index,
                        }));
                    }
                }
            }
            Message::FilesDragEnd => {
                if let Some(message) = self
                    .files_drag
                    .take()
                    .and_then(crate::files_drag::FilesDrag::drop_message)
                {
                    return self.app.update(message);
                }
            }
            _ => {}
        }
        Vec::new()
    }

    /// A click on a profile of the tree, or one of the tree's shortcuts holding Ctrl.
    fn tree_input(&mut self, message: Message) -> Vec<Effect> {
        match message {
            Message::TreeClick(id) => {
                let selected = self.app.selected_profiles();
                let in_selection = selected.len() > 1 && selected.contains(&id);
                let repeat =
                    repeats_press(&mut self.last_tree_press, &id, std::time::Instant::now());
                let armed = tree_press_arms(
                    self.app.settings().activate_open_session_on_tree_click,
                    self.modifiers,
                    in_selection,
                    repeat,
                );
                let mut effects = self.tree_click(id.clone());
                self.press_profile(id.clone());
                self.tree_press = armed.then_some(id);
                // A press the window saw released already gets no release of its own: it was
                // a click, answered now.
                if self.cursor.released()
                    && let Some(id) = self.tree_press.take()
                {
                    effects.extend(self.show_open_tab(&id));
                }
                effects
            }
            Message::TreeShortcut(shortcut) => self.tree_shortcut(shortcut),
            Message::TreeHover(target) => {
                if let Some(drag) = self.tree_drag.as_mut() {
                    drag.over = Some(target);
                }
                Vec::new()
            }
            Message::TreeHoverLeft(target) => {
                if let Some(drag) = self
                    .tree_drag
                    .as_mut()
                    .filter(|drag| drag.over.as_ref() == Some(&target))
                {
                    drag.over = None;
                }
                Vec::new()
            }
            Message::TreeDragMoved(at) => {
                // The window saw the button let go before this drag began: the press was a
                // click whose release the subscription missed, never a drag.
                if self.cursor.released() && self.tree_drag.as_ref().is_some_and(|d| !d.active) {
                    self.tree_drag = None;
                    self.tree_press = None;
                    return Vec::new();
                }
                let started = self.tree_drag.as_mut().is_some_and(|drag| drag.moved(at));
                // A folder pressed opened or closed: dragged, it is put back as it was.
                match self.tree_drag.as_ref().map(|drag| &drag.source) {
                    Some(crate::tree_drag::DragSource::Folder(path)) if started => {
                        self.app.update(AppMessage::ToggleFolder(path.clone()))
                    }
                    _ => Vec::new(),
                }
            }
            Message::TreeDragCancel => {
                self.tree_drag = None;
                self.tree_press = None;
                Vec::new()
            }
            Message::TreeDragEnd => {
                let drag = self.tree_drag.take();
                // The release of a click, not of a drag: the tab the session has open shows.
                if let Some(id) = released_click(drag.as_ref(), self.tree_press.take()) {
                    return self.show_open_tab(&id);
                }
                match drag.and_then(crate::tree_drag::TreeDrag::drop_message) {
                    Some(message) => self.app.update(message),
                    None => Vec::new(),
                }
            }
            Message::MenuKey => {
                if let Some(menu) = self.menu_key_target() {
                    self.open_tree_menu(menu);
                }
                Vec::new()
            }
            Message::TypeAhead(typed) => self.type_ahead(&typed),
            Message::SidebarDragStart => {
                self.sidebar_drag = true;
                Vec::new()
            }
            // Full screen is not the window's own size.
            Message::WindowResized(size) => {
                self.relist_monitors();
                if !self.fullscreen {
                    self.window_size = Some(size);
                }
                self.window_extent = Some(size);
                Vec::new()
            }
            Message::SidebarDragged(x) if self.sidebar_drag => {
                self.sidebar_width = x.clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH);
                self.sidebar_dragged = true;
                Vec::new()
            }
            Message::SidebarDragEnd => {
                self.sidebar_drag = false;
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// The splitter above the properties panel pressed, dragged and let go.
    fn properties_drag_message(&mut self, message: &Message) -> Vec<Effect> {
        match *message {
            Message::PropertiesDragStart { height, available } => {
                self.properties_drag = Some(PropertiesDrag {
                    start: height,
                    available,
                    anchor: None,
                });
            }
            // The panel hidden while held: the drag ends with it.
            Message::PropertiesDragged(_) if !self.app.shows_properties_panel() => {
                self.properties_drag = None;
            }
            // The press gives no place: the first move is where the drag starts from.
            Message::PropertiesDragged(y) => {
                if let Some(drag) = self.properties_drag.as_mut() {
                    match drag.anchor {
                        None => drag.anchor = Some(y),
                        Some(anchor) => {
                            self.properties_height = crate::properties_panel::dragged_height(
                                drag.start,
                                anchor,
                                y,
                                drag.available,
                            );
                        }
                    }
                }
            }
            // Kept in whole pixels, as the C# `CommitPropertiesPanelHeight` rounds it.
            Message::PropertiesDragEnd if self.properties_drag.is_some() => {
                self.properties_drag = None;
                self.properties_height =
                    crate::properties_panel::clamp_height(self.properties_height.round());
            }
            _ => {}
        }
        Vec::new()
    }

    /// The tab session `id` has open shown, as the C# click on a session of the tree does
    /// while the setting is on: its page too, the keyboard left in the tree. Nothing when
    /// the tab shown holds it already, or none does.
    fn show_open_tab(&mut self, id: &ProfileId) -> Vec<Effect> {
        if !self.app.settings().activate_open_session_on_tree_click
            || self.app.dialog.is_some()
            || self.gated()
        {
            return Vec::new();
        }
        let Some(tab) = self.app.tree_click_tab(id) else {
            // The tab shown holds it already: only another page over it gives way.
            if self.page != Page::Tab && self.app.shown_tab_holds(id) {
                self.page = Page::Tab;
            }
            return Vec::new();
        };
        // A tab detached has its own window raised: the main window stays as it is.
        if !self.app.is_floating(tab) {
            self.page = Page::Tab;
        }
        self.app.update(AppMessage::SelectTab(tab))
    }

    /// A press on session `id`: the start of a drag of it, or of the sessions selected with
    /// it.
    fn press_profile(&mut self, id: ProfileId) {
        let selected = self.app.selected_profiles();
        let source = if selected.contains(&id) {
            selected
        } else {
            vec![id]
        };
        // A press the window saw released already starts no drag.
        self.tree_drag = (!self.cursor.released()).then(|| {
            crate::tree_drag::TreeDrag::pressed(
                crate::tree_drag::DragSource::Profiles(source),
                self.cursor.pressed_at(),
            )
        });
    }

    /// A character typed while the tree has the keyboard: the next profile whose name starts
    /// with what was typed within [`TYPE_AHEAD_RESET`] is selected, as a Windows tree's
    /// type-ahead; the same letter again goes on to the next one. Else the focused list of
    /// the Files tab shown searches it.
    fn type_ahead(&mut self, typed: &str) -> Vec<Effect> {
        if self.app.dialog.is_some() || self.gated() {
            return Vec::new();
        }
        if !self.tree_focused {
            return self.files_type_ahead(typed);
        }
        let now = std::time::Instant::now();
        let (buffer, last) = &mut self.type_ahead;
        if last.is_none_or(|at| now.duration_since(at) > TYPE_AHEAD_RESET) {
            buffer.clear();
        }
        *last = Some(now);
        buffer.push_str(&typed.to_lowercase());
        let wanted = buffer.clone();
        let order: Vec<(ProfileId, String)> = self
            .app
            .tree_rows(&self.search)
            .into_iter()
            .filter_map(|row| match row {
                TreeRow::Profile { profile, .. } => Some((profile.id, profile.name.to_lowercase())),
                TreeRow::Folder { .. } => None,
            })
            .collect();
        // A letter repeated looks for the next one starting with it.
        let mut letters = wanted.chars();
        let repeated = letters
            .next()
            .is_some_and(|first| letters.all(|c| c == first));
        let prefix = if repeated {
            wanted.chars().take(1).collect::<String>()
        } else {
            wanted
        };
        let at = self
            .app
            .selected_profile
            .as_ref()
            .and_then(|id| order.iter().position(|(found, _)| found == id));
        let start = match at {
            Some(at) if repeated => at + 1,
            Some(at) => at,
            None => 0,
        };
        let found = (0..order.len())
            .map(|step| &order[(start + step) % order.len()])
            .find(|(_, name)| name.starts_with(&prefix));
        match found {
            Some((id, _)) => self.app.update(AppMessage::SelectProfile(id.clone())),
            None => Vec::new(),
        }
    }

    /// The session shown; while the tree has the keyboard, a click in it takes it back.
    fn focusable_content(&self) -> Element<'_, Message> {
        // A field takes the press that focuses it, so the content is watched from outside.
        // Always wrapped: the widgets inside keep their state when the tree lets go.
        crate::forwards_view::press_noted(
            self.content(),
            self.tree_focused.then_some(Message::ContentFocus),
        )
    }

    /// A tree shortcut holding Ctrl: Ctrl+E edits the profile selected when the tree has
    /// the keyboard; Ctrl+N opens a new session's form.
    fn tree_shortcut(&mut self, shortcut: TreeShortcut) -> Vec<Effect> {
        if self.app.dialog.is_some() || self.gated() {
            return Vec::new();
        }
        match shortcut {
            TreeShortcut::New => self.app.update(AppMessage::NewProfile),
            TreeShortcut::Undo => self.app.update(AppMessage::UndoMove),
            TreeShortcut::ToggleSidebar => {
                self.sidebar_hidden = !self.sidebar_hidden;
                if self.sidebar_hidden {
                    self.tree_focused = false;
                }
                Vec::new()
            }
            TreeShortcut::QuickConnect => {
                self.open_palette(None);
                Vec::new()
            }
            TreeShortcut::PropertiesPanel => self.properties_shortcut(),
            TreeShortcut::NetworkScan => self.app.update(AppMessage::NetworkScan(
                heimdall_app::NetworkScanMessage::Open,
            )),
            TreeShortcut::Edit => match self.app.selected_profile.clone() {
                Some(id) if self.tree_focused && self.app.can_edit(&id) => {
                    self.app.update(AppMessage::EditProfile(id))
                }
                _ => Vec::new(),
            },
        }
    }

    /// Ctrl+Shift+B, as the C# one: the properties panel shown or hidden; while it cannot be
    /// seen, behind the Tools tab or the sidebar hidden, shown with the sessions' tab and the
    /// sidebar, since a toggle there turned it off unseen.
    fn properties_shortcut(&mut self) -> Vec<Effect> {
        let tools = self.app.sidebar_tab() == SidebarTab::Tools;
        if !crate::properties_panel::shortcut_reveals(tools, self.sidebar_hidden) {
            return self.app.update(AppMessage::Filter(
                heimdall_app::FilterMessage::PropertiesPanel,
            ));
        }
        self.app.show_properties_panel(true);
        self.sidebar_hidden = false;
        if tools {
            return self
                .app
                .update(AppMessage::Tools(ToolsMessage::ShowSidebarTab(
                    SidebarTab::Sessions,
                )));
        }
        Vec::new()
    }

    /// A key of the Files tab's set pressed while the tree has the keyboard, as the C# tree
    /// takes them: the arrows move through folders and profiles, Shift extending the
    /// selection; Left and Right fold and unfold a folder, or go to its parent and its first
    /// row; Enter connects or folds; F2 renames, Delete deletes once asked; Ctrl+Space adds a
    /// profile to the selection or takes it out. `None` when the tree does not have it.
    fn tree_key(&mut self, key: FilesKey) -> Option<Vec<Effect>> {
        if !self.tree_focused || self.app.dialog.is_some() {
            return None;
        }
        let several = !self.app.selected_profiles().is_empty();
        let cursor = self.tree_cursor();
        Some(match key {
            FilesKey::ExtendPrevious | FilesKey::ExtendNext => {
                self.extend_tree_selection(key == FilesKey::ExtendPrevious)
            }
            FilesKey::Previous | FilesKey::Next => {
                let rows = self.tree_cursors();
                let at = cursor.as_ref().and_then(|cursor| {
                    rows.iter()
                        .position(|row| row == cursor)
                        .or_else(|| self.closed_folder_holding(cursor))
                });
                let next = match (key, at) {
                    (FilesKey::Previous, Some(at)) => at.checked_sub(1),
                    (_, Some(at)) => Some(at + 1),
                    (_, None) => Some(0),
                };
                match next.and_then(|index| rows.get(index)) {
                    Some(row) => self.select_tree_row(row.clone()),
                    None => Vec::new(),
                }
            }
            FilesKey::First | FilesKey::Last => {
                let rows = self.tree_cursors();
                let row = if key == FilesKey::First {
                    rows.first()
                } else {
                    rows.last()
                };
                match row {
                    Some(row) => self.select_tree_row(row.clone()),
                    None => Vec::new(),
                }
            }
            FilesKey::SelectAll => {
                let order = self.tree_order();
                let (Some(first), Some(last)) = (order.first().cloned(), order.last().cloned())
                else {
                    return Some(Vec::new());
                };
                // Every profile shown, as the C# tree's Ctrl+A.
                let mut effects = self.app.update(AppMessage::SelectProfile(first));
                effects.extend(
                    self.app
                        .update(AppMessage::Selection(SelectionMessage::Range {
                            to: last,
                            order,
                        })),
                );
                effects
            }
            FilesKey::Focus(side) => self.tree_fold(cursor, side == Side::Remote),
            // Escape, as the C# tree's: several sessions selected come down to the one the
            // keyboard is on, else the search is cleared.
            // Only with the tree in sight: another page keeps what is selected.
            FilesKey::CancelLoad if self.page == Page::Tab => self.tree_escape(several),
            FilesKey::Open => match cursor {
                Some(TreeCursor::Folder(path)) => {
                    let effects = self.app.update(AppMessage::ToggleFolder(path.clone()));
                    let _ = self.app.update(AppMessage::SelectFolder(path));
                    effects
                }
                _ if several => self
                    .app
                    .update(AppMessage::Selection(SelectionMessage::Connect)),
                Some(TreeCursor::Profile(id)) => self.app.update(AppMessage::ConnectProfile(id)),
                None => Vec::new(),
            },
            FilesKey::Delete => match cursor {
                Some(TreeCursor::Folder(path)) if path != heimdall_app::NO_FOLDER => self
                    .app
                    .update(AppMessage::Folder(FolderMessage::RequestDelete(path))),
                _ if several => self
                    .app
                    .update(AppMessage::Selection(SelectionMessage::RequestDelete)),
                Some(TreeCursor::Profile(id)) => {
                    self.app.update(AppMessage::RequestDeleteProfile(id))
                }
                _ => Vec::new(),
            },
            FilesKey::Rename => match cursor {
                Some(TreeCursor::Folder(path)) if path != heimdall_app::NO_FOLDER => self
                    .app
                    .update(AppMessage::Folder(FolderMessage::Rename(path))),
                Some(TreeCursor::Profile(id)) if self.app.can_edit(&id) => self
                    .app
                    .update(AppMessage::ProfileMenu(ProfileMenuMessage::Rename(id))),
                _ => Vec::new(),
            },
            FilesKey::Parent | FilesKey::Lower => self.nudge(cursor, key == FilesKey::Lower),
            // The row the keyboard is on: where a Shift range ended, else the one selected.
            FilesKey::ToggleMark => match (self.tree_focus.take(), cursor) {
                (Some(id), _) | (None, Some(TreeCursor::Profile(id))) => self
                    .app
                    .update(AppMessage::Selection(SelectionMessage::Toggle(id))),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        })
    }

    /// Escape in the tree: the selection of several reduced to the focused session, else
    /// the search cleared.
    fn tree_escape(&mut self, several: bool) -> Vec<Effect> {
        if several
            && let Some(id) = self
                .tree_focus
                .take()
                .or_else(|| self.app.selected_profile.clone())
        {
            return self.app.update(AppMessage::SelectProfile(id));
        }
        self.search.clear();
        Vec::new()
    }

    /// The place among [`Self::tree_cursors`] of the outermost closed folder hiding the
    /// row `cursor` names: where the keyboard goes on from when its row is not shown.
    fn closed_folder_holding(&self, cursor: &TreeCursor) -> Option<usize> {
        // The folder the row is in; a folder hidden is inside the closed one by its path.
        let group = match cursor {
            TreeCursor::Folder(path) => Some(path.clone()),
            TreeCursor::Profile(id) => self
                .app
                .profile_summaries()
                .into_iter()
                .find(|profile| profile.id == *id)?
                .group
                .filter(|group| !group.is_empty()),
        };
        self.app
            .tree_rows(&self.search)
            .iter()
            .position(|row| match row {
                TreeRow::Folder {
                    path, open: false, ..
                } => match &group {
                    Some(group) => heimdall_core::folder::is_within(group, path),
                    None => path == heimdall_app::NO_FOLDER,
                },
                _ => false,
            })
    }

    /// The session or the folder the keyboard is on, one place up or `down`, as the C#
    /// Alt+Up and Alt+Down; "(No Folder)" does not move.
    fn nudge(&mut self, cursor: Option<TreeCursor>, down: bool) -> Vec<Effect> {
        match cursor {
            Some(TreeCursor::Profile(id)) => self.app.update(AppMessage::NudgeProfile { id, down }),
            Some(TreeCursor::Folder(path)) if path != heimdall_app::NO_FOLDER => {
                self.app.update(AppMessage::NudgeFolder { path, down })
            }
            _ => Vec::new(),
        }
    }

    /// Left (`unfold` false): a folder open closes; else up to the folder holding the row.
    /// Right: a folder closed opens; open, down to its first row.
    fn tree_fold(&mut self, cursor: Option<TreeCursor>, unfold: bool) -> Vec<Effect> {
        match (cursor, unfold) {
            (Some(TreeCursor::Folder(path)), false) if self.folder_open(&path) => {
                self.app.update(AppMessage::ToggleFolder(path))
            }
            (Some(row), false) => match self.parent_row(&row) {
                Some(parent) => self.select_tree_row(parent),
                None => Vec::new(),
            },
            (Some(TreeCursor::Folder(path)), true) if !self.folder_open(&path) => {
                let effects = self.app.update(AppMessage::ToggleFolder(path.clone()));
                // Opening it keeps it the one selected.
                let _ = self.app.update(AppMessage::SelectFolder(path));
                effects
            }
            (Some(folder @ TreeCursor::Folder(_)), true) => {
                let rows = self.tree_cursors();
                let below = rows
                    .iter()
                    .position(|row| *row == folder)
                    .and_then(|at| rows.get(at + 1))
                    .cloned();
                match below {
                    Some(row) if self.parent_row(&row).as_ref() == Some(&folder) => {
                        self.select_tree_row(row)
                    }
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }

    /// The menu Shift+F10 or the menu key opens, as the C# `OnWindowPreviewKeyDown`: with the
    /// tree's keyboard, the menu of the row it is on, a folder winning as the C#
    /// `ResolveKeyboardContextTarget` lets it, the bulk menu of the profiles selected
    /// together, else the profile's; elsewhere, the menu of the tab shown, as the C# opens
    /// it from the strip (#554). Never over a dialog. A terminal keeps Shift+F10 for its
    /// programs; the menu key, which it sends nothing for, reaches here from it too.
    fn menu_key_target(&self) -> Option<TreeMenu> {
        if self.app.dialog.is_some() || self.gated() {
            return None;
        }
        if self.tree_focused {
            if let Some(path) = self.app.selected_folder.clone() {
                return Some(TreeMenu::Folder(path));
            }
            if !self.app.selected_profiles().is_empty() {
                return Some(TreeMenu::Selection);
            }
            return self.app.selected_profile.clone().map(TreeMenu::Profile);
        }
        if self.page != Page::Tab {
            return None;
        }
        self.shown_tab_id().map(TreeMenu::Tab)
    }

    /// The row the tree's keyboard is on: the folder selected, or the profile.
    fn tree_cursor(&self) -> Option<TreeCursor> {
        self.app
            .selected_folder
            .clone()
            .map(TreeCursor::Folder)
            .or_else(|| self.app.selected_profile.clone().map(TreeCursor::Profile))
    }

    /// Every row of the tree, folders and profiles, as it shows them.
    fn tree_cursors(&self) -> Vec<TreeCursor> {
        self.app
            .tree_rows(&self.search)
            .into_iter()
            .map(|row| match row {
                TreeRow::Profile { profile, .. } => TreeCursor::Profile(profile.id),
                TreeRow::Folder { path, .. } => TreeCursor::Folder(path),
            })
            .collect()
    }

    /// Whether the folder at `path` shows its content.
    fn folder_open(&self, path: &str) -> bool {
        self.app.tree_rows(&self.search).into_iter().any(
            |row| matches!(row, TreeRow::Folder { path: found, open: true, .. } if found == path),
        )
    }

    /// The folder row holding `row`, when the tree shows one: the closest row above it, less
    /// deep.
    fn parent_row(&self, row: &TreeCursor) -> Option<TreeCursor> {
        let rows = self.app.tree_rows(&self.search);
        let depth_of = |row: &TreeRow| match row {
            TreeRow::Profile { depth, .. } | TreeRow::Folder { depth, .. } => *depth,
        };
        let at = rows.iter().position(|found| match (found, row) {
            (TreeRow::Profile { profile, .. }, TreeCursor::Profile(id)) => profile.id == *id,
            (TreeRow::Folder { path, .. }, TreeCursor::Folder(wanted)) => path == wanted,
            _ => false,
        })?;
        let depth = depth_of(&rows[at]);
        rows[..at].iter().rev().find_map(|above| match above {
            TreeRow::Folder { path, depth: d, .. } if *d < depth => {
                Some(TreeCursor::Folder(path.clone()))
            }
            _ => None,
        })
    }

    /// Selects `row`, a folder or a profile.
    fn select_tree_row(&mut self, row: TreeCursor) -> Vec<Effect> {
        // A range's moving end starts again from here.
        self.tree_focus = None;
        match row {
            TreeCursor::Profile(id) => self.app.update(AppMessage::SelectProfile(id)),
            TreeCursor::Folder(path) => self.app.update(AppMessage::SelectFolder(path)),
        }
    }

    /// Shift+Up or Shift+Down: the selection grows to the profile above or below, from the
    /// one it started at, as a Windows tree's.
    fn extend_tree_selection(&mut self, up: bool) -> Vec<Effect> {
        let order = self.tree_order();
        let at = self
            .tree_focus
            .clone()
            .or_else(|| self.app.selected_profile.clone())
            .and_then(|id| order.iter().position(|found| *found == id));
        let next = match (up, at) {
            (true, Some(at)) => at.checked_sub(1),
            (false, Some(at)) => Some(at + 1),
            (_, None) => Some(0),
        };
        let Some(to) = next.and_then(|index| order.get(index)).cloned() else {
            return Vec::new();
        };
        let mut effects = Vec::new();
        if self.app.selected_profile.is_none() {
            effects.extend(self.app.update(AppMessage::SelectProfile(to.clone())));
        }
        self.tree_focus = Some(to.clone());
        effects.extend(
            self.app
                .update(AppMessage::Selection(SelectionMessage::Range { to, order })),
        );
        effects
    }

    /// The profiles as the tree shows them, folders left out.
    fn tree_order(&self) -> Vec<ProfileId> {
        self.app
            .tree_rows(&self.search)
            .into_iter()
            .filter_map(|row| match row {
                TreeRow::Profile { profile, .. } => Some(profile.id),
                TreeRow::Folder { .. } => None,
            })
            .collect()
    }

    /// Enter or Down in the tree's search, as the C# filter box: Enter opens the profile
    /// found when it is the only one and does nothing rather than guess among several; Down
    /// gives the tree the keyboard on the first profile found.
    fn search_key(&mut self, message: &Message) -> Task<Message> {
        let found = self.search_found();
        let effects = match (message, found.as_slice()) {
            (Message::SearchSubmit, [only]) if !self.search.trim().is_empty() => {
                self.app.update(AppMessage::ConnectProfile(only.clone()))
            }
            (Message::SearchDown, [first, ..]) => {
                self.tree_focused = true;
                self.forwards_focused = None;
                let effects = self.app.update(AppMessage::SelectProfile(first.clone()));
                let tasks: Vec<Task<Message>> =
                    effects.into_iter().map(|effect| self.run(effect)).collect();
                return Task::batch(tasks).chain(iced::advanced::widget::operate(
                    iced::advanced::widget::operation::focusable::unfocus(),
                ));
            }
            _ => Vec::new(),
        };
        Task::batch(effects.into_iter().map(|effect| self.run(effect)))
    }

    /// The profiles the tree's search finds, in the order shown: while a search is typed
    /// every folder is open, so these are all of them.
    fn search_found(&self) -> Vec<ProfileId> {
        self.app
            .tree_rows(&self.search)
            .into_iter()
            .filter_map(|row| match row {
                TreeRow::Profile { profile, .. } => Some(profile.id),
                TreeRow::Folder { .. } => None,
            })
            .collect()
    }

    /// A click on profile `id` in the tree, as the C# tree takes it: alone, with Ctrl added or
    /// taken, with Shift all from the last one clicked in the order shown.
    /// A click on an entry of a Files tab holding Ctrl selects it with the others, holding
    /// Shift every entry up to it, as in the C# tab.
    fn files_click(&self, message: Message) -> Message {
        let Message::App(AppMessage::Files(FilesMessage::Select { tab, side, index })) = message
        else {
            return message;
        };
        let files = if self.modifiers.command() {
            FilesMessage::Toggle { tab, side, index }
        } else if self.modifiers.shift() {
            FilesMessage::Range { tab, side, index }
        } else {
            FilesMessage::Select { tab, side, index }
        };
        Message::App(AppMessage::Files(files))
    }

    fn tree_click(&mut self, id: ProfileId) -> Vec<Effect> {
        let message = if self.modifiers.command() {
            SelectionMessage::Toggle(id)
        } else if self.modifiers.shift() {
            let order = self
                .app
                .tree_rows(&self.search)
                .into_iter()
                .filter_map(|row| match row {
                    TreeRow::Profile { profile, .. } => Some(profile.id),
                    TreeRow::Folder { .. } => None,
                })
                .collect();
            SelectionMessage::Range { to: id, order }
        } else {
            return self.app.update(AppMessage::SelectProfile(id));
        };
        self.app.update(AppMessage::Selection(message))
    }

    /// A tab menu's Fullscreen: the menu closes, the tab is shown, and the window goes full
    /// screen as F11 takes it.
    fn menu_fullscreen(&mut self, tab: TabId) -> Task<Message> {
        self.menu = None;
        self.page = Page::Tab;
        let effects = self.app.update(AppMessage::SelectTab(tab));
        let mut tasks: Vec<Task<Message>> =
            effects.into_iter().map(|effect| self.run(effect)).collect();
        tasks.push(self.view_message(&Message::ToggleFullscreen));
        Task::batch(tasks)
    }

    /// Copies the report of the failure of tab `id`.
    fn copy_error(&self, id: TabId) -> Task<Message> {
        self.failure_report(id, std::time::SystemTime::now())
            .map_or_else(Task::none, iced::clipboard::write)
    }

    /// The report "Copy error" copies for tab `id` at `now`: when, which server, which
    /// version, and the error as its card says it; `None` unless its session failed.
    #[must_use]
    pub fn failure_report(&self, id: TabId, now: std::time::SystemTime) -> Option<String> {
        let tab = self.app.tab(id)?;
        let Phase::Failed(error) = &tab.phase else {
            return None;
        };
        let server = tab
            .profile
            .endpoint()
            .map(|(host, port)| format!("{} ({host}:{port})", tab.profile.name()));
        let route = self.app.tab_route(tab);
        // The error as its card says it, then its diagnostic details, as the C# copies them.
        let mut said = vec![failure_text(tab, error)];
        if let Some(details) = failure_details(tab, error) {
            said.extend(details.report_lines());
        }
        Some(report::error_report(
            self.app.tab_kind(tab).label(),
            server.as_deref(),
            report::Session {
                route: &route,
                lasted: tab.session_lasted(),
            },
            &said.join(
                "
",
            ),
            now,
        ))
    }

    /// What each RDP desktop's letterbox hint sees at `now`, as the C# looks again at each
    /// layout of its desktop.
    fn observe_letterboxes(&mut self, now: std::time::Instant) {
        let seen: Vec<LetterboxSeen> = self
            .app
            .tabs
            .iter()
            .filter(|tab| tab.purpose == Purpose::Rdp)
            .filter_map(|tab| {
                let pane = tab.desktop.as_deref()?;
                let fixed = pane.fixed_size();
                let fit = self.fits(tab);
                let boxed = crate::rdp_status::letterboxed(fixed, pane.tab_size(), fit);
                Some((tab.id, fixed, fit, boxed))
            })
            .collect();
        self.letterbox_hints
            .retain(|id, _| seen.iter().any(|(tab, ..)| tab == id));
        for (tab, fixed, fit, boxed) in seen {
            self.letterbox_hints
                .entry(tab)
                .or_default()
                .observe(fixed, fit, boxed, now);
        }
    }

    /// Whether a letterbox hint shows at `now`: the window is drawn again until it goes.
    fn letterbox_shown(&self, now: std::time::Instant) -> bool {
        self.letterbox_hints.values().any(|hint| hint.visible(now))
    }

    /// The anonymized report of tab `id`'s failure at `now`: when, how many gateways, how
    /// long it was connected, which version, the kind of failure; `None` unless its session
    /// failed.
    #[must_use]
    pub fn anonymous_report(&self, id: TabId, now: std::time::SystemTime) -> Option<String> {
        let tab = self.app.tab(id)?;
        let Phase::Failed(error) = &tab.phase else {
            return None;
        };
        // The variant's name alone: its fields can name the server or the account.
        let shown = format!("{error:?}");
        let kind = shown
            .split(|c: char| !c.is_ascii_alphanumeric())
            .next()
            .unwrap_or_default();
        let route = self.app.tab_route(tab);
        Some(report::anonymous_report(
            self.app.tab_kind(tab).label(),
            report::Session {
                route: &route,
                lasted: tab.session_lasted(),
            },
            kind,
            now,
        ))
    }

    /// What the menu of tab `id` offers; `None` once the tab is gone.
    fn tab_menu_state(&self, id: TabId) -> Option<TabMenuState> {
        let tab = self.app.tab(id)?;
        let profile = self.app.tab_profile(tab);
        Some(TabMenuState {
            tab: id,
            renamed: tab.custom_title.is_some(),
            can_restart: self.app.can_restart(tab),
            can_reopen: self.app.can_reopen(tab),
            editable: profile.as_ref().is_some_and(|p| self.app.can_edit(&p.id)),
            profile,
            folder: self.app.tab_group_of(tab).map(|group| FolderEntries {
                folded: self.app.folder_folded(tab),
                other_folders: self.app.has_other_folder(id),
                tools: matches!(group, heimdall_app::TabGroupKey::Tools),
            }),
            others: !self.app.tab_group(id, TabGroup::Others).is_empty(),
            right: !self.app.tab_group(id, TabGroup::Right).is_empty(),
            all: !self.app.tab_group(id, TabGroup::All).is_empty(),
            resolution: matches!(tab.profile, TabProfile::Rdp(_)) && tab.desktop.is_some(),
            health: (tab.health.shown || tab.health.available()).then_some(tab.health.shown),
            pinned: tab.pinned,
            grouped: self.app.groups_tabs_by_folder(),
            own_row: self.app.groups_on_own_row_chosen(),
            reopen_closed: self.app.reopen_closed_count(),
            saveable: self.app.can_save_as_profile(tab),
            macros: self.app.macro_menu(tab).is_some(),
            masked_copy: self.app.can_copy_masked(tab),
            deploy_key: self.app.deploy_key_from_tab(id),
            external_tools: !self.app.external_tools().is_empty(),
            pane: false,
            docked: self.app.is_docked(id),
            detach: self.app.can_detach(tab),
            detach_secondary: self
                .app
                .host_of(id)
                .and_then(|host| self.app.detachable_secondary(host))
                .is_some(),
            split: match self.app.host_of(id).filter(|_| self.app.in_split(id)) {
                Some(host) => SplitEntries::Split(host),
                None => SplitEntries::Merge(!self.app.merge_candidates(id).is_empty()),
            },
            cast: if tab.cast.is_some() {
                CastEntry::Stop(heimdall_app::App::cast_capped(tab))
            } else if shows_terminal(tab) {
                CastEntry::Start(self.app.can_record_cast(tab))
            } else {
                CastEntry::Absent
            },
            cast_kept: self.app.has_kept_cast(),
            transcript: if tab.transcript.is_some() {
                TranscriptEntry::Stop
            } else if shows_terminal(tab) {
                TranscriptEntry::Start(self.app.can_start_transcript(tab))
            } else {
                TranscriptEntry::Absent
            },
        })
    }

    /// A Files tab's page: its integrated editor when a file is open in it, else its lists,
    /// the server's beside the notice its transport discloses: plain FTP sends everything
    /// in clear, as the C# badge says (`EmbeddedSftpView.xaml:161-186`).
    fn files_page<'a>(
        &'a self,
        tab: &Tab,
        pane: &'a heimdall_app::files::FilesPane,
        live: bool,
    ) -> Element<'a, Message> {
        let notice = tab
            .sent_in_clear()
            .then(|| fl!("ui-files-ftp-cleartext-badge"));
        let tab = tab.id;
        match &pane.editor {
            Some(edit) => crate::integrated_editor::view(
                tab,
                edit,
                self.editors.get(edit.id),
                pane.client.is_some(),
                self.editor_syntax(),
                pane.losses.get(&edit.remote).copied(),
            ),
            None => crate::files_view::view(
                tab,
                pane,
                live,
                self.path_editing
                    .filter(|(editing, _)| *editing == tab)
                    .map(|(_, side)| side),
                self.files_drag
                    .as_ref()
                    .and_then(|drag| drag.target(&self.app)),
                self.file_columns.get(&tab).copied().unwrap_or_default(),
                notice,
            ),
        }
    }

    /// What the window shows beside the tree, in the area a screenshot takes.
    fn content(&self) -> Element<'_, Message> {
        container(self.page())
            .id(crate::screenshot::area_id())
            .into()
    }

    fn page(&self) -> Element<'_, Message> {
        if self.settings_shown() {
            return self.settings_page();
        }
        let Some(tab) = self.app.shown_tab() else {
            return self.home();
        };
        if let Some(layout) = &tab.layout
            && let Some(split) = self.split_page(tab.id, layout)
        {
            return split;
        }
        self.tab_page(tab, true)
    }

    /// The panes of split tab `host`, each with its header; `None` when one of them is gone.
    fn split_page<'a>(
        &'a self,
        host: TabId,
        layout: &'a SplitLayout,
    ) -> Option<Element<'a, Message>> {
        let leaves = layout.leaves();
        let tabs = leaves
            .iter()
            .map(|id| self.app.tab(*id))
            .collect::<Option<Vec<&Tab>>>()?;
        let active = self.app.active;
        let panes = tabs
            .into_iter()
            .map(|tab| {
                let focused = active == Some(tab.id);
                // The local file browser docked beside a local shell has no header of its
                // own, as the C# one is part of the shell's pane.
                if tab.files.as_ref().is_some_and(|files| files.local_only) {
                    return split_view::headerless_pane(self.tab_page(tab, focused), focused);
                }
                let mut badges = tab_badges(tab, focused);
                badges.extend(transcript_mark(tab));
                // A desktop's indicators and buttons, on its pane's header as on the C#
                // session header.
                let (mut before_split, mut after_split) = (Vec::new(), Vec::new());
                if let Some(pane) = shown_desktop(tab) {
                    badges.extend(self.desktop_indicators(tab, pane));
                    (before_split, after_split) = self.desktop_buttons(tab);
                }
                split_view::pane(
                    split_view::Heading {
                        tab: tab.id,
                        host,
                        marks: self.tab_marks(tab),
                        name: Self::tab_name(tab),
                        detail: tab_endpoint(tab),
                        route: self.route_text(tab),
                        state: crate::floating_view::state_text(SessionState::of(tab)),
                        badges,
                        before_split,
                        after_split,
                    },
                    self.tab_page(tab, focused),
                    focused,
                )
            })
            .collect();
        let live = self
            .split_drag
            .filter(|(dragged, ..)| *dragged == host)
            .map(|(_, divider, ratio)| (divider, ratio));
        let focused = leaves.iter().position(|id| active == Some(*id));
        Some(
            SplitView::new(Shape::of(&layout.root, live), panes)
                .id(split_view::area_id())
                .focused(focused)
                .on_focus(move |pane| {
                    Message::App(AppMessage::Split(SplitMessage::Focus(leaves[pane])))
                })
                .on_drag(move |divider, ratio| Message::SplitDragged {
                    host,
                    divider,
                    ratio,
                })
                .on_release(move |divider, ratio| Message::SplitReleased {
                    host,
                    divider,
                    ratio,
                })
                .on_reset(move |divider| {
                    Message::App(AppMessage::Split(SplitMessage::ResetRatio {
                        host,
                        divider,
                    }))
                })
                .into(),
        )
    }

    /// A divider dragged: drawn where it is held, then kept once let go, whichever divider
    /// of the tab's tree it is.
    fn split_drag_message(&mut self, message: &Message) -> Vec<Effect> {
        match *message {
            Message::SplitDragged {
                host,
                divider,
                ratio,
            } => {
                self.split_drag = Some((host, divider, ratio));
                Vec::new()
            }
            Message::SplitReleased {
                host,
                divider,
                ratio,
            } => {
                self.split_drag = None;
                self.app.update(AppMessage::Split(SplitMessage::Resize {
                    host,
                    divider,
                    ratio,
                }))
            }
            _ => Vec::new(),
        }
    }

    /// What `tab` shows: its question, its session, or what became of it; a tool's tab, the
    /// tool, as the C# tool view in its tab. Only the pane with the keyboard, `focused`,
    /// takes typing.
    #[expect(clippy::too_many_lines, reason = "one arm per state of a tab")]
    fn tab_page<'a>(&'a self, tab: &'a Tab, focused: bool) -> Element<'a, Message> {
        if let TabProfile::Tool(tool) = tab.profile {
            let theme = self.theme();
            return crate::tools::view(tab.id, tool, self.tools.get(tab.id), &theme);
        }
        // A Citrix application's window is Citrix's own: its tab shows its status alone.
        if let (TabProfile::Citrix(profile), Some(pane)) = (&tab.profile, tab.citrix.as_deref()) {
            let offer = self
                .app
                .citrix_terminate_offer(tab.id, std::time::Instant::now());
            return crate::citrix_view::view(profile, pane, SessionState::of(tab), tab.id, &offer);
        }
        if let Some(prompt) = tab.prompts.front() {
            return tab_card(
                tab.id,
                TabCard::Question(prompt.question),
                card(self.question(tab, prompt)),
            )
            .into();
        }
        if let Some(pane) = &tab.elevated {
            return self.elevated_card(tab, pane);
        }
        match &tab.phase {
            Phase::Connecting => self.connecting_card(tab),
            Phase::HostKey {
                host,
                port,
                fingerprint,
                certificate,
            } => host_key_card(
                tab.id,
                (host, *port),
                (fingerprint, tab.host_key_algorithm()),
                certificate.map(crate::texts::host_certificate_note),
                tab.asks_about_certificate().then(|| CertificateAsked {
                    name: tab.profile.name(),
                    context: tab.certificate_context.as_ref(),
                    key: tab.certificate_key(),
                }),
                self.certificate_owner(tab),
            ),
            Phase::Connected => match (tab.files.as_deref(), tab.desktop.as_deref()) {
                (Some(pane), _) => self.files_page(tab, pane, tab.is_live()),
                (_, Some(pane)) => self.desktop(tab, pane, focused),
                _ => self.shell_page(tab, focused),
            },
            // An editor's text outlives its session: kept in sight, saved once connected
            // again.
            Phase::Closed { .. }
                if let Some(edit) = tab.files.as_deref().and_then(|pane| pane.editor.as_ref()) =>
            {
                column![
                    crate::integrated_editor::view(
                        tab.id,
                        edit,
                        self.editors.get(edit.id),
                        false,
                        self.editor_syntax(),
                        tab.files
                            .as_deref()
                            .and_then(|pane| pane.losses.get(&edit.remote))
                            .copied(),
                    ),
                    self.session_actions(tab),
                ]
                .spacing(spacing::SM)
                .into()
            }
            // A remote desktop that ended leaves nothing to look at.
            Phase::Closed { .. } if matches!(tab.purpose, Purpose::Rdp | Purpose::Vnc) => {
                // As the C# says each: the Remote Desktop session by its name.
                let said = if tab.purpose == Purpose::Rdp {
                    fl!("ui-rdp-session-closed")
                } else {
                    fl!("ui-session-closed")
                };
                let mut ended = column![
                    row![]
                        .push(rdp_status(tab))
                        .push(text(said))
                        .spacing(spacing::SM)
                        .align_y(iced::Alignment::Center)
                ]
                .spacing(spacing::SM);
                if let Some(reason) = tab.end_reason.as_ref().and_then(texts::rdp_ending) {
                    ended = ended.push(text(reason));
                }
                tab_card(
                    tab.id,
                    TabCard::Ended,
                    card(ended.push(self.session_actions(tab).wrap())),
                )
                .into()
            }
            Phase::Closed { exit_status } => {
                let status = exit_status.map_or_else(
                    || fl!("ui-session-closed"),
                    |status| fl!("ui-session-closed-status", status = status.to_string()),
                );
                let mut ended = column![
                    self.searchable_terminal(tab, self.app.dialog.is_none() && focused),
                    row![text(status), self.session_actions(tab)]
                        .spacing(spacing::SM)
                        .padding(spacing::MD)
                        .align_y(iced::Alignment::Center),
                ];
                // What PowerShell's error meant, as the C# says it under the session.
                if let Some(found) = tab.winrm_diagnostic {
                    ended = ended.push(
                        container(text(texts::winrm_diagnostic(found)).style(styles::error_text))
                            .padding(spacing::MD),
                    );
                }
                ended.into()
            }
            // Stopped by the user: said, without an error to report.
            Phase::Failed(error @ (UiError::Cancelled | UiError::CertificateRefused)) => {
                let said = if *error == UiError::Cancelled {
                    fl!("ui-session-cancelled")
                } else {
                    texts::error(error)
                };
                tab_card(
                    tab.id,
                    TabCard::Stopped,
                    card(
                        column![text(said), self.session_actions(tab).wrap()].spacing(spacing::SM),
                    ),
                )
                .into()
            }
            // Dropped once open: what it showed stays in sight, the failure under it.
            Phase::Failed(error)
                if tab.dropped() && matches!(tab.purpose, Purpose::Shell | Purpose::Files) =>
            {
                self.dropped_page(tab, error, focused)
            }
            Phase::Failed(_) if let Some(retry) = tab.retry => {
                countdown_card(tab.id, retry, rdp_status(tab))
            }
            Phase::Failed(error) => self.failure_card(tab, error),
        }
    }

    /// A local shell run as administrator: no terminal, as Windows runs it in a window of its
    /// own, but what became of its start under an ADMIN badge, as the C# says it; then the way
    /// to open it again, once it can be, and Close.
    fn elevated_card<'a>(&'a self, tab: &'a Tab, pane: &'a ElevatedPane) -> Element<'a, Message> {
        let name = server_text(tab.profile.name());
        let (said, failed) = match &pane.state {
            ElevatedState::Starting => (
                fl!("ui-local-elevated-starting", name = name.as_str()),
                false,
            ),
            ElevatedState::Started => (
                fl!("ui-local-elevated-started", name = name.as_str()),
                false,
            ),
            ElevatedState::Cancelled => (fl!("ui-local-elevated-cancelled"), false),
            ElevatedState::Failed(detail) => (
                fl!("ui-local-elevated-failed", detail = detail.as_str()),
                true,
            ),
            ElevatedState::Unsupported => (fl!("ui-local-elevated-unsupported"), true),
        };
        let badge = container(
            text(fl!("ui-local-admin-badge"))
                .size(font_size::BADGE)
                .style(styles::error_text)
                .wrapping(text::Wrapping::None),
        )
        .padding([0.0, spacing::XS])
        .style(styles::panel);
        let mut body = column![
            row![badge, text(name).size(font_size::TITLE)]
                .spacing(spacing::SM)
                .align_y(iced::Alignment::Center),
            if failed {
                text(said).style(styles::error_text)
            } else {
                text(said)
            },
        ]
        .spacing(spacing::SM);
        if let Some(program) = &pane.program {
            body = body.push(
                text(fl!("ui-local-elevated-program", program = program.as_str()))
                    .size(font_size::CAPTION)
                    .style(text::secondary),
            );
        }
        let mut actions = row![].spacing(spacing::SM).align_y(iced::Alignment::Center);
        if pane.state != ElevatedState::Unsupported && self.app.can_reconnect(tab) {
            actions = actions.push(
                button(action_label(fl!("ui-local-elevated-open-again-button")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::primary)
                    .on_press(Message::App(AppMessage::ReconnectTab(tab.id))),
            );
        }
        actions = actions.push(
            button(action_label(fl!("ui-session-close-button")))
                .padding(crate::tokens::BUTTON_PADDING)
                .style(styles::secondary)
                .on_press(Message::App(AppMessage::RequestCloseTab(tab.id))),
        );
        tab_card(tab.id, TabCard::Elevated, card(body.push(actions.wrap()))).into()
    }

    /// A session that dropped once open, as the C# "View output" leaves its output readable
    /// after a drop: its terminal, scrolled, selected and copied as ever, or its listing, kept
    /// in sight and read only, nothing typed reaching the session gone; under it a bar with
    /// the failure and the failure card's ways out, or the countdown to the next attempt and
    /// its Cancel.
    fn dropped_page<'a>(
        &'a self,
        tab: &'a Tab,
        error: &'a UiError,
        focused: bool,
    ) -> Element<'a, Message> {
        let kept = match tab.files.as_deref() {
            Some(pane) => self.files_page(tab, pane, false),
            None => self.searchable_terminal(tab, self.app.dialog.is_none() && focused),
        };
        let bar = match tab.retry {
            Some(retry) => countdown_bar(tab.id, retry),
            None => column![
                text(texts::error(error)).style(styles::error_text),
                self.failure_actions(tab, error)
                    .wrap()
                    .vertical_spacing(spacing::SM),
            ]
            .spacing(spacing::SM)
            .padding(spacing::MD)
            .into(),
        };
        column![container(kept).height(Length::Fill), bar].into()
    }

    /// The line naming the tab an RDP certificate question belongs to, in a tab's own
    /// window, as the C# `RdpTrustPromptOwner` says it: the window's title is built out of
    /// the tab's name, so the tab alone is named.
    fn certificate_owner(&self, tab: &Tab) -> Option<String> {
        (tab.purpose == Purpose::Rdp
            && tab.asks_about_certificate()
            && self.app.is_floating(tab.id))
        .then(|| fl!("ui-certificate-owner-tab", tab = tab.display_title()))
    }

    /// A failed session's card: the error, an RDP one's health and "Diagnostic details" as
    /// the C# card shows them, and its ways out.
    fn failure_card<'a>(&'a self, tab: &'a Tab, error: &'a UiError) -> Element<'a, Message> {
        let title = text(fl!("ui-session-failed-title")).size(font_size::TITLE);
        let mut body = column![if tab.purpose == Purpose::Rdp {
            Element::from(
                row![
                    crate::rdp_status::health_dot(crate::rdp_status::Health::of(tab)),
                    title
                ]
                .spacing(spacing::SM)
                .align_y(iced::Alignment::Center),
            )
        } else {
            title.into()
        }]
        .spacing(spacing::SM)
        .push(text(failure_text(tab, error)));
        if let Some(details) = failure_details(tab, error) {
            body = body.push(self.failure_details(tab.id, &details));
        }
        // Buttons go to the next line whole when a translation is long, never cut.
        tab_card(
            tab.id,
            TabCard::Failed,
            card(
                body.push(
                    self.failure_actions(tab, error)
                        .wrap()
                        .vertical_spacing(spacing::SM),
                ),
            ),
        )
        .into()
    }

    /// The C# card's "Diagnostic details" expander of tab `id`'s failure: its header, then
    /// once open the stage, the code and the detail, label beside value.
    fn failure_details<'a>(
        &self,
        id: TabId,
        details: &crate::rdp_diagnostic::Details,
    ) -> Element<'a, Message> {
        let open = self.failure_details_open.contains(&id);
        let header = button(
            row![
                icons::icon(
                    if open {
                        Icon::ChevronDown
                    } else {
                        Icon::ChevronRight
                    },
                    Tint::Secondary,
                    FAILURE_DETAILS_CHEVRON,
                ),
                text(fl!("ui-failure-details-header")).size(font_size::CAPTION),
            ]
            .spacing(spacing::XS)
            .align_y(iced::Alignment::Center),
        )
        .style(styles::subtle)
        .on_press(Message::ToggleFailureDetails(id));
        let mut section = column![header].spacing(spacing::XS);
        if open {
            let mut labels = column![].spacing(spacing::XS);
            let mut values = column![].spacing(spacing::XS);
            for (label, value) in details.rows() {
                labels = labels.push(text(label).size(font_size::CAPTION).style(text::secondary));
                values = values.push(text(value).size(font_size::CAPTION));
            }
            section = section.push(
                row![labels, values]
                    .spacing(spacing::MD)
                    .padding([0.0, spacing::SM]),
            );
        }
        section.into()
    }

    /// The ways out of a failed session: those of [`Self::session_actions`], and the way
    /// past a changed key.
    fn failure_actions<'a>(
        &'a self,
        tab: &'a Tab,
        error: &'a UiError,
    ) -> iced::widget::Row<'a, Message> {
        let mut actions = self.session_actions(tab);
        // A changed key's way out is deliberate, never part of the connection: the old key
        // is forgotten, and the new one asked about as on a first contact. An RDP
        // certificate is routine to change (Windows renews its own every six months); an SSH
        // key, as the C# Heimdall warns, may be an interception.
        let forget = match error {
            UiError::HostKeyChanged { target: None, .. }
                if tab.purpose == Purpose::Rdp || matches!(tab.profile, TabProfile::Ftp(_)) =>
            {
                Some(fl!("ui-session-forget-server-button"))
            }
            UiError::HostKeyChanged {
                target: Some(_), ..
            } => Some(fl!("ui-session-accept-new-key-button")),
            // A certificate the user trusted, no longer valid: forgotten, its replacement is
            // asked about.
            UiError::PinnedCertificateInvalid { .. } => {
                Some(fl!("ui-session-forget-server-button"))
            }
            _ => None,
        };
        // A key type gone has no way past: its old keys are removed by hand, once the change
        // is confirmed. A detached window has no settings to open.
        if matches!(error, UiError::HostKeyAlgorithmMismatch { .. })
            && !self.app.is_floating(tab.id)
        {
            actions = actions.push(
                button(text(fl!("ui-session-trusted-host-keys-button")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press(Message::ManageTrustedHostKeys),
            );
        }
        if let Some(label) = forget {
            actions = actions.push(
                button(text(label))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::danger)
                    .on_press(Message::App(AppMessage::ForgetServer(tab.id))),
            );
        }
        actions
    }

    /// What an ended or failed session offers, as the C# Heimdall's card: Reconnect when it
    /// can open again, Copy error for a failure, Edit profile, the way out of a failure
    /// that would only repeat, then Close.
    fn session_actions(&self, tab: &Tab) -> iced::widget::Row<'_, Message> {
        let mut actions = row![].spacing(spacing::SM).align_y(iced::Alignment::Center);
        if self.app.can_reconnect(tab) {
            actions = actions.push(
                button(action_label(fl!("ui-session-reconnect-button")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::primary)
                    .on_press(Message::App(AppMessage::ReconnectTab(tab.id))),
            );
        }
        if matches!(
            &tab.phase,
            Phase::Failed(error) if !matches!(error, UiError::Cancelled | UiError::CertificateRefused)
        ) {
            actions = actions
                .push(
                    button(action_label(fl!("ui-session-copy-error-button")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press(Message::CopyError(tab.id)),
                )
                .push(
                    styles::tip(
                        button(action_label(fl!("ui-session-copy-anonymous-button")))
                            .padding(crate::tokens::BUTTON_PADDING)
                            .style(styles::secondary)
                            .on_press(Message::CopyAnonymousError(tab.id)),
                        text(fl!("ui-error-report-anonymous-hint")).size(font_size::CAPTION),
                        tooltip::Position::Bottom,
                    )
                    .padding(styles::TOOLTIP_PADDING)
                    .style(styles::tooltip),
                );
        }
        if let Some(profile) = self
            .app
            .tab_profile(tab)
            .filter(|profile| self.app.can_edit(&profile.id))
        {
            actions = actions.push(
                button(action_label(fl!("ui-session-edit-profile-button")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press(Message::App(AppMessage::EditProfile(profile.id))),
            );
        }
        actions.push(
            button(action_label(fl!("ui-session-close-button")))
                .padding(crate::tokens::BUTTON_PADDING)
                .style(styles::secondary)
                .on_press(Message::App(AppMessage::RequestCloseTab(tab.id))),
        )
    }

    fn field(
        &self,
        tab: TabId,
        question: QuestionId,
        index: usize,
        last: bool,
        secure: bool,
    ) -> Element<'_, Message> {
        let value = self
            .drafts
            .get(&question)
            .and_then(|fields| fields.get(index))
            .map_or("", |typed| typed.as_str());
        styles::field("", value)
            .style(styles::text_input)
            .id(field_id(question, index))
            .secure(secure)
            .on_input(move |value| Message::Field {
                question,
                index,
                value,
            })
            .on_submit(if last {
                Message::Submit(tab)
            } else {
                Message::FocusField {
                    question,
                    index: index + 1,
                }
            })
            .into()
    }

    /// What `tab`'s "Resolution" menu and its button on the session bar show, while its
    /// RDP desktop is.
    fn resolution_state(&self, tab: &Tab) -> Option<tree_view::ResolutionMenuState> {
        let pane = tab.desktop.as_deref()?;
        Some(tree_view::ResolutionMenuState {
            tab: tab.id,
            fixed: pane.fixed_size(),
            saved: self.app.tab_profile(tab).is_some(),
            mode: tab.resolution_mode()?,
            shown: pane.tab_size(),
            aspect: pane.aspect,
            stabilizing: pane.stabilizing_until().is_some(),
            fit: self.fits(tab),
        })
    }

    /// The remote desktop of a connected tab.
    /// Whether `tab`'s desktop is fitted to the tab: as chosen, else as its profile asks.
    fn fits(&self, tab: &Tab) -> bool {
        let pane = tab.desktop.as_deref();
        let fixed = pane.and_then(DesktopPane::fixed_size);
        match self.desktop_fit.get(&tab.id) {
            Some((fit, made_for)) if *made_for == fixed => *fit,
            // A size chosen larger than the tab is scaled to fit, as the C# turns smart
            // sizing on then only.
            _ => match (fixed, pane.and_then(DesktopPane::tab_size)) {
                (Some((width, height)), Some((shown_width, shown_height))) => {
                    width > shown_width || height > shown_height
                }
                _ => fits_by_default(&tab.profile),
            },
        }
    }

    /// A remote desktop under its header, as the C# session's: its name, address, state and
    /// indicators at the left; at the right an RDP session's Resolution, Split, Send keys,
    /// Fullscreen and health dot, then Disconnect. In a split, its pane's header carries them;
    /// in full screen, none, as the C# puts its header away. In a tab's own window, its bar.
    /// A VNC desktop has its clipboard, scaling and quality over its top right corner, as the
    /// C# noVNC page.
    fn desktop<'a>(
        &'a self,
        tab: &'a Tab,
        pane: &'a DesktopPane,
        focused: bool,
    ) -> Element<'a, Message> {
        let fit = self.fits(tab);
        let view = DesktopView::new(pane, tab.id, Message::App)
            .on_release(Message::ContentRelease)
            .interactive(self.takes_keys(tab, focused))
            .fit(fit)
            .fullscreen(self.fullscreen)
            .density(self.density_of(tab.id));
        let tab_id = tab.id;
        // A fixed size that does not fill the tab says so for a while, at the bottom right of
        // the desktop, as the C# letterbox hint.
        let hint = pane
            .fixed_size()
            .filter(|_| {
                self.letterbox_hints
                    .get(&tab_id)
                    .is_some_and(|hint| hint.visible(std::time::Instant::now()))
            })
            .map(|(width, height)| {
                container(crate::rdp_status::letterbox_badge(width, height))
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .align_x(iced::alignment::Horizontal::Right)
                    .align_y(iced::alignment::Vertical::Bottom)
                    .padding(iced::Padding {
                        right: spacing::MD,
                        bottom: spacing::MD,
                        ..iced::Padding::ZERO
                    })
            });
        let view: Element<'a, Message> = stack![view]
            .push(hint)
            .push(vnc_overlay(tab, pane, fit))
            .into();
        let top: Option<Element<'a, Message>> = if self.app.is_floating(tab_id) {
            // Whole on a narrow window: what does not fit goes to a line of its own.
            Some(
                self.floating_desktop_bar(tab, pane, fit)
                    .wrap()
                    .vertical_spacing(spacing::XS)
                    .into(),
            )
        } else if self.fullscreen || self.app.in_split(tab_id) {
            None
        } else {
            Some(self.desktop_header(tab, pane))
        };
        column![].push(top).push(view).spacing(spacing::XS).into()
    }

    /// A desktop's header in its tab, as the C# session header: the pane header's, its right
    /// click the tab's menu, its split button "Split...", its Disconnect the desktop's.
    fn desktop_header<'a>(&'a self, tab: &'a Tab, pane: &'a DesktopPane) -> Element<'a, Message> {
        let mut badges = tab_badges(tab, true);
        badges.extend(transcript_mark(tab));
        badges.extend(self.desktop_indicators(tab, pane));
        let (before_split, after_split) = self.desktop_buttons(tab);
        split_view::session_header(
            split_view::Heading {
                tab: tab.id,
                host: tab.id,
                marks: self.tab_marks(tab),
                name: Self::tab_name(tab),
                detail: tab_endpoint(tab),
                route: self.route_text(tab),
                state: crate::floating_view::state_text(SessionState::of(tab)),
                badges,
                before_split,
                after_split,
            },
            split_view::HeaderActions {
                split: Message::OpenTreeMenu(TreeMenu::SplitAxis(tab.id)),
                disconnect: Message::App(AppMessage::DisconnectDesktop(tab.id)),
                menu: TreeMenu::Tab(tab.id),
            },
        )
    }

    /// An RDP session header's buttons, as the C# `SessionHeaderBar` docks them: Resolution
    /// before the split button; Send keys, Fullscreen and the health dot after it. None for
    /// VNC, whose C# header has none of them.
    fn desktop_buttons<'a>(
        &self,
        tab: &Tab,
    ) -> (Vec<Element<'a, Message>>, Vec<Element<'a, Message>>) {
        if tab.purpose != Purpose::Rdp {
            return (Vec::new(), Vec::new());
        }
        let tab_id = tab.id;
        let tip = |content: Element<'a, Message>, said: String| -> Element<'a, Message> {
            styles::tip(
                content,
                text(said).size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip)
            .into()
        };
        let icon = |icon, button: SessionButton, message| -> Element<'a, Message> {
            container(
                crate::icons::button(icon)
                    .style(styles::subtle)
                    .on_press(message),
            )
            .id(session_button_id(tab_id, button))
            .into()
        };
        // Its tip names the mode, as the C# button's.
        let before = self
            .resolution_state(tab)
            .map(|state| {
                tip(
                    icon(
                        crate::icons::Icon::Resolution,
                        SessionButton::Resolution,
                        Message::OpenTreeMenu(TreeMenu::Resolution(tab_id)),
                    ),
                    state.tooltip(),
                )
            })
            .into_iter()
            .collect();
        let after = vec![
            tip(
                icon(
                    crate::icons::Icon::Keyboard,
                    SessionButton::SendKeys,
                    Message::OpenTreeMenu(TreeMenu::SendKeys(tab_id)),
                ),
                fl!("ui-desktop-send-keys-tooltip"),
            ),
            tip(
                icon(
                    crate::icons::Icon::FullScreen,
                    SessionButton::Fullscreen,
                    Message::ToggleFullscreen,
                ),
                fl!("ui-desktop-fullscreen-tooltip"),
            ),
            crate::rdp_status::health_dot(crate::rdp_status::Health::of(tab)),
        ];
        (before, after)
    }

    /// A desktop's bar in a tab's own window, which has no tab menu nor the main window's
    /// menus: the keys sent, how an RDP desktop is shown, Disconnect, then its indicators.
    fn floating_desktop_bar<'a>(
        &'a self,
        tab: &'a Tab,
        pane: &'a DesktopPane,
        fit: bool,
    ) -> iced::widget::Row<'a, Message> {
        let tab_id = tab.id;
        let send_keys = pick_list(
            SpecialKeys::ALL.map(KeysChoice).to_vec(),
            None::<KeysChoice>,
            move |KeysChoice(keys)| Message::App(AppMessage::SendKeys { tab: tab_id, keys }),
        )
        .style(styles::pick_list)
        .menu_style(styles::menu)
        .placeholder(fl!("ui-desktop-send-keys"))
        .text_size(font_size::CAPTION);
        let mut bar = row![
            // Beside it: below, it would cover the menu's first entry.
            styles::tip(
                send_keys,
                text(fl!("ui-desktop-send-keys-tooltip")).size(font_size::CAPTION),
                tooltip::Position::Right,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip),
            // The C# Send keys menu's "Keyboard shortcuts...".
            button(text(fl!("ui-desktop-shortcuts")).size(font_size::CAPTION))
                .style(styles::subtle)
                .on_press(Message::App(AppMessage::ShowShortcuts)),
        ]
        .spacing(spacing::SM)
        .align_y(iced::Alignment::Center);
        // A VNC desktop's scaling is its overlay's.
        if tab.purpose == Purpose::Rdp {
            bar = bar.push(
                pick_list(
                    [DesktopMode::Match, DesktopMode::Fit],
                    Some(if fit {
                        DesktopMode::Fit
                    } else {
                        DesktopMode::Match
                    }),
                    move |mode| Message::DesktopFit {
                        tab: tab_id,
                        fit: mode == DesktopMode::Fit,
                    },
                )
                .style(styles::pick_list)
                .menu_style(styles::menu)
                .text_size(font_size::CAPTION),
            );
        }
        bar.push(
            styles::tip(
                button(text(fl!("ui-desktop-disconnect")).size(font_size::CAPTION))
                    .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                    .style(styles::secondary)
                    .on_press(Message::App(AppMessage::DisconnectDesktop(tab_id))),
                text(fl!("ui-desktop-disconnect-tooltip")).size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip),
        )
        .push(rdp_status(tab))
        .extend(self.desktop_indicators(tab, pane))
    }

    /// What a desktop's header shows of its session after its state, in the C# header's
    /// order: the countdown while it settles, the phase stepper while it connects, the
    /// anti-idle badge, the redirections; then the server's copied files, the desktop's name
    /// and VNC's encryption.
    fn desktop_indicators<'a>(
        &self,
        tab: &'a Tab,
        pane: &'a DesktopPane,
    ) -> Vec<Element<'a, Message>> {
        let tab_id = tab.id;
        let mut shown: Vec<Element<'a, Message>> = Vec::new();
        // The C# status line's countdown while the session settles after connecting, its
        // tip saying how to stop waiting.
        if let Some(seconds) = pane.stabilization_seconds_left(std::time::Instant::now()) {
            shown.push(
                styles::tip(
                    text(fl!("ui-desktop-stabilizing", seconds = seconds))
                        .size(font_size::CAPTION)
                        .font(iced::Font {
                            style: iced::font::Style::Italic,
                            ..crate::UI_FONT
                        })
                        .style(text::secondary),
                    text(fl!("ui-desktop-stabilizing-tooltip")).size(font_size::CAPTION),
                    tooltip::Position::Bottom,
                )
                .padding(styles::TOOLTIP_PADDING)
                .style(styles::tooltip)
                .into(),
            );
        }
        if tab.purpose == Purpose::Rdp {
            shown.extend(crate::rdp_status::stepper(
                crate::rdp_status::ConnectPhase::of(tab),
            ));
        }
        // Shown while the session gets anti-idle keys; a click stops them, as the C# badge.
        if self.app.anti_idle_on(tab_id) {
            shown.push(
                styles::tip(
                    button(text(fl!("ui-desktop-anti-idle")).size(font_size::CAPTION))
                        .style(styles::subtle)
                        .on_press(Message::App(AppMessage::StopAntiIdle(tab_id))),
                    text(fl!("ui-desktop-anti-idle-tooltip")).size(font_size::CAPTION),
                    tooltip::Position::Bottom,
                )
                .padding(styles::TOOLTIP_PADDING)
                .style(styles::tooltip)
                .into(),
            );
        }
        if let TabProfile::Rdp(profile) = &tab.profile {
            shown.extend(crate::rdp_status::redirection_controls(
                tab_id,
                profile,
                self.redirections_shown.contains(&tab_id)
                    || self.app.settings().rdp_redirection_indicators_expanded,
            ));
        }
        shown.extend(save_files_control(pane, tab_id));
        if let Some(name) = &pane.desktop_name {
            shown.push(
                text(name.as_str())
                    .size(font_size::CAPTION)
                    .style(text::secondary)
                    .into(),
            );
        }
        if tab.purpose == Purpose::Vnc {
            // Always in sight: whether the connection is encrypted, its server's certificate
            // trusted, or crosses the network in clear.
            shown.push(
                match pane.tls {
                    Some(version) => text(fl!("ui-session-vnc-encrypted", version = version))
                        .size(font_size::CAPTION)
                        .style(styles::success_text),
                    None => text(fl!("ui-session-vnc-unencrypted"))
                        .size(font_size::CAPTION)
                        .style(styles::error_text),
                }
                .into(),
            );
        }
        shown
    }

    /// A VNC desktop shown as `scaling` asks: resized by its server to the tab, or not, then
    /// scaled into the tab or drawn pixel for pixel.
    fn vnc_scaling(&mut self, tab: TabId, scaling: VncScaling) -> Vec<Effect> {
        let remote = scaling == VncScaling::RemoteResize;
        let resized = self
            .app
            .tab(tab)
            .and_then(|found| found.desktop.as_deref())
            .and_then(DesktopPane::vnc_remote_resize);
        let effects = if resized.is_some_and(|on| on != remote) {
            self.app
                .update(AppMessage::TabMenu(TabMenuMessage::VncRemoteResize(tab)))
        } else {
            Vec::new()
        };
        let _ = self.view_message(&Message::DesktopFit {
            tab,
            fit: scaling == VncScaling::Scale,
        });
        effects
    }

    fn question<'a>(&'a self, tab: &'a Tab, prompt: &'a Prompt) -> Element<'a, Message> {
        let id = prompt.question;
        let mut form = Column::new().spacing(spacing::SM);
        match &prompt.kind {
            QuestionKind::Username(asked) => {
                form = form
                    .push(text(fl!(
                        "ui-prompt-username-title",
                        target = target(&asked.host, asked.port, None)
                    )))
                    .push(self.field(tab.id, id, 0, true, false));
            }
            QuestionKind::Password(asked) => {
                form = form.push(text(fl!(
                    "ui-prompt-password-title",
                    user = asked.username.as_str(),
                    target = target(&asked.host, asked.port, None)
                )));
                if asked.attempt > 1 {
                    form = form.push(text(fl!("ui-prompt-password-retry")));
                }
                form = form.push(self.field(tab.id, id, 0, true, true));
            }
            QuestionKind::ServerPassword(asked) => {
                form = form
                    .push(text(fl!(
                        "ui-prompt-server-password-title",
                        target = target(&asked.host, asked.port, None)
                    )))
                    .push(self.field(tab.id, id, 0, true, true));
            }
            QuestionKind::Passphrase(asked) => {
                form = form.push(text(fl!(
                    "ui-prompt-passphrase-title",
                    path = asked.key_path.display().to_string()
                )));
                if asked.attempt > 1 {
                    form = form.push(text(fl!("ui-prompt-passphrase-retry")));
                }
                form = form.push(self.field(tab.id, id, 0, true, true));
            }
            QuestionKind::KeyboardInteractive(asked) => {
                // The server asking, which is a gateway's while the route is walked, not the
                // profile's own host.
                form = form.push(text(fl!(
                    "ui-prompt-interactive-title",
                    user = asked.username.as_str(),
                    host = asked.host.as_str()
                )));
                // Server words are labelled as such, so they cannot pass for Heimdall's.
                for said in [&asked.name, &asked.instructions] {
                    if !said.is_empty() {
                        form = form.push(
                            text(fl!("ui-prompt-server-text", text = said.as_str()))
                                .size(font_size::CAPTION),
                        );
                    }
                }
                let count = asked.prompts.len();
                for (index, line) in asked.prompts.iter().enumerate() {
                    form = form.push(text(line.text.as_str())).push(self.field(
                        tab.id,
                        id,
                        index,
                        index + 1 == count,
                        !line.echo,
                    ));
                }
            }
        }
        // Offered for the password of a shared session only, and never ticked by default: the
        // C# "Remember this password on this computer".
        if let Some(remember) = prompt.remember {
            form = form.push(
                checkbox(remember)
                    .style(styles::checkbox)
                    .label(fl!("ui-prompt-remember-password"))
                    .on_toggle(move |remember| {
                        Message::App(AppMessage::RememberPassword {
                            tab: tab.id,
                            question: id,
                            remember,
                        })
                    }),
            );
        }
        form.push(
            row![
                button(text(fl!("ui-prompt-cancel-button")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press(Message::Decline(tab.id)),
                button(text(fl!("ui-prompt-submit-button")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::primary)
                    .on_press(Message::Submit(tab.id)),
            ]
            .spacing(spacing::SM),
        )
        .into()
    }
}

impl Default for Shell {
    fn default() -> Self {
        Self::new()
    }
}

/// The remote desktop `tab` shows: connected, with no question asked over it.
fn shown_desktop(tab: &Tab) -> Option<&DesktopPane> {
    (tab.prompts.is_empty()
        && tab.elevated.is_none()
        && tab.files.is_none()
        && matches!(tab.phase, Phase::Connected))
    .then_some(tab.desktop.as_deref())
    .flatten()
}

/// Whether `tab` shows a terminal: a session of text, connected or ended.
fn shows_terminal(tab: &Tab) -> bool {
    tab.files.is_none()
        && tab.desktop.is_none()
        && tab.elevated.is_none()
        && !matches!(tab.purpose, Purpose::Files | Purpose::Rdp | Purpose::Vnc)
        && matches!(tab.phase, Phase::Connected | Phase::Closed { .. })
}

/// The question about an unknown key, as the C# Heimdall asks it: an SSH host's, or, when
/// `certificate` names the profile, an RDP or FTPS server's own certificate, with the other
/// certificates already trusted for the name and the gateways on the way. Either can be
/// trusted for this run only, never recorded, and its fingerprint copied.
/// What a certificate question shows beside the fingerprint of the certificate.
struct CertificateAsked<'a> {
    /// The profile's name.
    name: &'a str,
    /// The subject, the details, the certificates already trusted and the route.
    context: Option<&'a CertificateContext>,
    /// The certificate's key, said apart from the certificate's own fingerprint.
    key: Option<heimdall_rdp::Fingerprint>,
}

fn host_key_card<'a>(
    tab: TabId,
    (host, port): (&'a str, u16),
    (fingerprint, algorithm): (&'a str, Option<String>),
    certificate_note: Option<String>,
    certificate: Option<CertificateAsked<'a>>,
    owner: Option<String>,
) -> Element<'a, Message> {
    let port = port.to_string();
    // The certificate's key, under its own name: not what an answer trusts.
    let key_line = certificate.as_ref().and_then(|asked| asked.key).map(|key| {
        text(fl!(
            "ui-certificate-key-fingerprint",
            fingerprint = key.to_string()
        ))
        .size(font_size::CAPTION)
        .style(text::secondary)
        .font(iced::Font::MONOSPACE)
        .wrapping(text::Wrapping::WordOrGlyph)
    });
    let (heading, body, label, [reject, once, accept]) = match certificate {
        Some(asked) => (
            fl!("ui-certificate-title"),
            certificate_body(asked.name, host, &port, asked.context).push(owner.map(text)),
            // The whole certificate's, as the C# thumbprint: what an answer trusts.
            fl!("ui-certificate-fingerprint", fingerprint = fingerprint),
            [
                fl!("ui-certificate-refuse-button"),
                fl!("ui-certificate-trust-once-button"),
                fl!("ui-certificate-trust-button"),
            ],
        ),
        None => (
            fl!("ui-hostkey-title"),
            column![text(fl!(
                "ui-hostkey-body",
                host = host,
                port = port.as_str()
            ))]
            // The key's algorithm, as the C# prompt's row.
            .push(algorithm.map(|algorithm| {
                text(fl!("ui-hostkey-algorithm", algorithm = algorithm)).font(iced::Font::MONOSPACE)
            }))
            // Why no host certificate was trusted, when an authority is named for the server.
            .push(certificate_note.map(text)),
            fl!("ui-hostkey-fingerprint", fingerprint = fingerprint),
            [
                fl!("ui-hostkey-reject-button"),
                fl!("ui-hostkey-trust-once-button"),
                fl!("ui-hostkey-accept-button"),
            ],
        ),
    };
    tab_card(
        tab,
        TabCard::HostKey,
        card(
            column![
                // As the C# `HostKeyPromptDialog`: the warning's icon beside its title.
                dialog_parts::header(Severity::Warning, dialog_parts::title(heading)),
                body,
                row![
                    // A fingerprint is one word too long for the card: broken where it must be.
                    text(label)
                        .font(iced::Font::MONOSPACE)
                        .wrapping(text::Wrapping::WordOrGlyph)
                        .width(Length::Fill),
                    button(
                        text(fl!("ui-hostkey-copy-fingerprint-button")).size(font_size::CAPTION)
                    )
                    .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                    .style(styles::secondary)
                    .on_press(Message::App(AppMessage::CopyHostKeyFingerprint(tab))),
                ]
                .spacing(spacing::SM)
                .align_y(iced::alignment::Vertical::Center),
            ]
            .push(key_line)
            .push(
                row![
                    dialog_parts::action(reject, styles::secondary).on_press(Message::App(
                        AppMessage::HostKeyDecision { tab, accept: false }
                    )),
                    dialog_parts::action(once, styles::secondary)
                        .on_press(Message::App(AppMessage::HostKeyTrustOnce(tab))),
                    dialog_parts::action(accept, styles::primary).on_press(Message::App(
                        AppMessage::HostKeyDecision { tab, accept: true }
                    )),
                ]
                .spacing(spacing::SM)
                .wrap(),
            )
            .spacing(spacing::SM),
        ),
    )
    .into()
}

/// What the certificate question says above the fingerprint: who answered, the caution, the
/// certificates already trusted for the name, and the route.
fn certificate_body<'a>(
    name: &str,
    host: &str,
    port: &str,
    context: Option<&CertificateContext>,
) -> iced::widget::Column<'a, Message> {
    let mut body = column![
        text(fl!(
            "ui-certificate-body",
            name = name,
            host = host,
            port = port
        )),
        text(fl!("ui-certificate-caution")),
    ]
    .spacing(spacing::SM);
    let Some(context) = context else {
        return body;
    };
    if let Some(subject) = &context.subject {
        body = body.push(
            text(fl!(
                "ui-certificate-subject",
                subject = server_text(subject)
            ))
            .font(iced::Font::MONOSPACE),
        );
    }
    if let Some(details) = &context.details {
        body = body.push(certificate_details(details, std::time::SystemTime::now()));
    }
    if context.others > 0 {
        body = body.push(text(fl!(
            "ui-certificate-already-trusted",
            count = context.others
        )));
    }
    if !context.route.is_empty() {
        let route = context.route.join(&fl!("ui-route-test-separator"));
        body = body.push(text(fl!("ui-certificate-route", route = route)));
    }
    body
}

/// What the FTPS and VNC certificate question says under the subject, as the C# prompt: the
/// issuer, when the certificate holds, marked when `now` is outside it, and why the system
/// did not vouch for it, when it was asked. A certificate renewed on a key trusted, an RDP
/// one's included, says so first, with when the certificate on record held, when recorded.
fn certificate_details<'a>(
    details: &heimdall_app::CertificateDetails,
    now: std::time::SystemTime,
) -> iced::widget::Column<'a, Message> {
    let period = match details.validity.period(now) {
        heimdall_rdp::ValidityPeriod::Current => "current",
        heimdall_rdp::ValidityPeriod::Expired => "expired",
        heimdall_rdp::ValidityPeriod::NotYetValid => "future",
    };
    let mut body = Column::new().spacing(spacing::SM);
    // Another certificate than the one carried over from the C# Heimdall without its key:
    // both thumbprints, the presented one being the question's own, as a changed key shows
    // both of its keys.
    if let Some(previous) = details.replaces {
        body = body.push(text(fl!("ui-certificate-replaced")));
        body = body.push(
            text(fl!(
                "ui-certificate-replaced-previous",
                thumbprint = previous.thumbprint()
            ))
            .font(iced::Font::MONOSPACE)
            .wrapping(text::Wrapping::WordOrGlyph),
        );
    }
    if let Some(renewed) = &details.renewal {
        body = body.push(text(fl!("ui-certificate-renewed")));
        if let Some(recorded) = renewed.recorded {
            body = body.push(text(fl!(
                "ui-certificate-renewed-previous",
                from = crate::files_view::modified_text(recorded.not_before),
                until = crate::files_view::modified_text(recorded.not_after)
            )));
        }
    }
    body.push(
        text(fl!(
            "ui-certificate-issuer",
            issuer = server_text(&details.issuer)
        ))
        .font(iced::Font::MONOSPACE),
    )
    .push(text(fl!(
        "ui-certificate-validity",
        from = crate::files_view::modified_text(details.validity.not_before),
        until = crate::files_view::modified_text(details.validity.not_after),
        period = period
    )))
    .push(details.issue.map(|issue| {
        text(fl!(
            "ui-certificate-validation-issue",
            issue = texts::validation_issue(issue)
        ))
    }))
}

fn card<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding(spacing::LG)
        .max_width(MESSAGE_CARD_WIDTH)
        .style(styles::dialog)
        .into()
}

/// Which card a tab shows in place of its session: another one, or another question, is
/// centred anew; the same one keeps its top while it grows, as a dialog does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TabCard {
    /// A question, by its identifier.
    Question(QuestionId),
    /// The question about an unknown key.
    HostKey,
    /// Still connecting.
    Connecting,
    /// Waiting to open again by itself.
    Countdown,
    /// A remote desktop that ended.
    Ended,
    /// Stopped by the user.
    Stopped,
    /// An elevated local shell's state.
    Elevated,
    /// A session that failed.
    Failed,
}

/// `card`, the card `kind` of tab `tab`, centred in the tab, then kept at its place while it
/// grows: a line appearing in it does not move it.
fn tab_card(
    tab: TabId,
    kind: TabCard,
    card: Element<'_, Message>,
) -> crate::dialog_place::Anchored<'_, Message, (TabId, TabCard)> {
    anchored(card, (tab, kind))
}

/// A session action's label, kept on one line: a card moves the whole button instead.
fn action_label<'a>(label: String) -> iced::widget::Text<'a> {
    text(label).wrapping(text::Wrapping::None)
}

/// A card for a table, wider than a form's.
fn wide_card<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding(spacing::LG)
        .max_width(WIDE_CARD_WIDTH)
        .style(styles::dialog)
        .into()
}

/// The profile form's card, as the C# server dialog's window: as wide as it, and as high
/// as it or as `height`, the room the window leaves.
fn form_card<'a>(content: impl Into<Element<'a, Message>>, height: f32) -> Element<'a, Message> {
    container(content)
        .padding(spacing::LG)
        .max_width(FORM_SIZE.width)
        .height(FORM_SIZE.height.min(height).max(0.0))
        .style(styles::dialog)
        .into()
}

/// The files read for the `.rdp` import, with the words it writes into names.
fn rdp_read(files: Vec<(std::path::PathBuf, Result<String, String>)>) -> Message {
    Message::App(AppMessage::Rdp(heimdall_app::RdpMessage::Read {
        files,
        names: crate::rdp_view::names(),
    }))
}

/// The handle between the sidebar and the sessions, dragged to resize the sidebar, as the
/// C# `GridSplitter`.
fn splitter<'a>() -> Element<'a, Message> {
    // The card colour at rest, the accent under the pointer, as the C# splitter's brushes.
    let dot = || {
        container(iced::widget::space())
            .width(SPLITTER_DOT_SIDE)
            .height(SPLITTER_DOT_SIDE)
            .style(styles::splitter_dot)
    };
    let handle = |lit: bool| {
        // The C# grip: three dots in the middle of the bar, in the secondary text.
        container(
            column![dot(), dot(), dot()]
                .spacing(SPLITTER_DOT_GAP)
                .align_x(iced::Alignment::Center),
        )
        .center_x(SPLITTER_WIDTH)
        .center_y(Length::Fill)
        .style(move |theme: &Theme| container::Style {
            background: Some(if lit {
                theme.extended_palette().primary.base.color.into()
            } else {
                styles::card_color(theme).into()
            }),
            ..container::Style::default()
        })
    };
    mouse_area(iced::widget::hover(handle(false), handle(true)))
        .on_press(Message::SidebarDragStart)
        .interaction(iced::mouse::Interaction::ResizingHorizontally)
        .into()
}

/// Opens `target`, a folder or a web address, with the system; one it cannot open is
/// logged, nothing else depends on it.
fn open_with_system(target: std::path::PathBuf) -> Task<Message> {
    Task::perform(
        async move {
            tokio::task::spawn_blocking(move || heimdall_app::external_edit::open_folder(&target))
                .await
                .map_err(std::io::Error::other)
                .and_then(|opened| opened)
        },
        |result| {
            if let Err(error) = result {
                log::warn!("could not open with the system: {error}");
            }
            Message::Tick
        },
    )
}

/// The `headers` of a tab control on the window's background, rounded at the top, over the
/// line that parts them from the page, as the C# header `Border` (`CommonControls.xaml:1136`).
fn tab_headers(headers: iced::widget::Row<'_, Message>) -> Element<'_, Message> {
    column![
        container(headers)
            .padding(TAB_HEADERS_PADDING)
            .width(Length::Fill)
            .style(styles::tab_headers),
        container(iced::widget::space())
            .width(Length::Fill)
            .height(crate::tokens::BORDER_WIDTH)
            .style(styles::divider),
    ]
    .into()
}

/// Headers of tabs, as the C# `TabControl` of `ThemedTabItemStyle`: each its `label` over a
/// line, the one `shown` a card, its name semi-bold over the accent's line, and how many
/// fields its `errors` are on it in a badge beside its name; a click sends `show`.
fn tab_strip<'a, T: Copy + PartialEq>(
    tabs: impl IntoIterator<Item = T>,
    shown: T,
    label: fn(T) -> String,
    show: fn(T) -> Message,
    errors: impl Fn(T) -> usize,
) -> iced::widget::Row<'a, Message> {
    tabs.into_iter().fold(row![].spacing(TAB_GAP), |tabs, tab| {
        let selected = tab == shown;
        let name = text(label(tab));
        let name = if selected {
            name.font(styles::SEMIBOLD)
        } else {
            name
        };
        let count = errors(tab);
        let header = row![name]
            .push((count > 0).then(|| error_badge(count)))
            .spacing(ERROR_BADGE_GAP)
            .align_y(iced::Alignment::Center);
        tabs.push(
            button(
                column![
                    header,
                    container(iced::widget::space())
                        .width(Length::Fill)
                        .height(TAB_UNDERLINE)
                        .style(styles::underline(selected)),
                ]
                .spacing(spacing::XS)
                .width(Length::Shrink),
            )
            .padding(TAB_PADDING)
            .style(styles::tab(selected))
            .on_press(show(tab)),
        )
    })
}

/// How many fields of a tab are to fix, as the C# server dialog's badge on its header: the
/// count, small, on the error colour, in a pill at least as wide as it is high.
fn error_badge<'a>(count: usize) -> Element<'a, Message> {
    container(
        column![
            text(count.to_string())
                .size(font_size::BADGE)
                .wrapping(text::Wrapping::None),
            // Never narrower than it is high, wider when its count is.
            iced::widget::space().width(ERROR_BADGE_SIDE - 2.0 * ERROR_BADGE_PADDING_X),
        ]
        .align_x(iced::Alignment::Center),
    )
    .center_y(ERROR_BADGE_SIDE)
    .padding([0.0, ERROR_BADGE_PADDING_X])
    .style(styles::error_badge)
    .into()
}

/// The open dialog of "Import Sessions", held by the window, then the file read; a `.rdp`
/// file goes to the `.rdp` import, as the C# sends it. Nothing when no file is picked.
fn pick_sessions_file(main: Option<window::Id>) -> Task<Message> {
    main_window_task(main).then(|id| {
        let pick = match id {
            Some(id) => window::run(id, |window| crate::file_import_view::pick(Some(window))),
            None => Task::done(crate::file_import_view::pick(None)),
        };
        pick.then(|pick| {
            Task::future(pick).then(|picked| {
                let path = match picked {
                    Ok(Some(path)) => path,
                    Ok(None) => return Task::none(),
                    Err(unavailable) => {
                        return Task::done(crate::file_dialog::failed(&unavailable));
                    }
                };
                if crate::file_import_view::is_rdp(&path) {
                    Task::perform(crate::rdp_view::read_all(vec![path]), rdp_read)
                } else {
                    Task::perform(crate::file_import_view::read(path), |read| {
                        Message::App(AppMessage::Sessions(
                            heimdall_app::SessionsMessage::FileRead(read),
                        ))
                    })
                }
            })
        })
    })
}

/// The open dialog of the `.rdp` import, held by the window, then the files read; nothing
/// when none is picked.
fn pick_rdp(main: Option<window::Id>) -> Task<Message> {
    let (title, filter) = (fl!("ui-rdp-title"), fl!("ui-rdp-filter"));
    main_window_task(main).then(move |id| {
        let (title, filter) = (title.clone(), filter.clone());
        let pick = match id {
            Some(id) => window::run(id, move |window| {
                crate::rdp_view::pick(title, filter, Some(window))
            }),
            None => Task::done(crate::rdp_view::pick(title, filter, None)),
        };
        pick.then(|pick| {
            Task::future(crate::rdp_view::read_picked(pick)).then(|read| match read {
                Ok(Some(files)) => Task::done(rdp_read(files)),
                Ok(None) => Task::none(),
                Err(unavailable) => Task::done(crate::file_dialog::failed(&unavailable)),
            })
        })
    })
}

/// The files copied in Explorer read off the window's thread, for `tab`.
fn read_explorer_files(tab: TabId) -> Task<Message> {
    Task::perform(
        async {
            tokio::task::spawn_blocking(explorer_files)
                .await
                .unwrap_or_default()
        },
        move |paths| {
            Message::App(AppMessage::Files(FilesMessage::ExplorerFilesRead {
                tab,
                paths,
            }))
        },
    )
}

/// The desktop bar's control for the server's copied files: a button to save them while
/// the server's clipboard holds some, then how far saving them is, with a way to stop.
fn save_files_control(pane: &DesktopPane, tab_id: TabId) -> Option<Element<'_, Message>> {
    if pane.can_save_files() {
        return Some(
            styles::tip(
                button(text(fl!("ui-desktop-save-files")).size(font_size::CAPTION))
                    .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                    .style(styles::secondary)
                    .on_press(Message::App(AppMessage::SaveRemoteFiles(tab_id))),
                text(fl!("ui-desktop-save-files-tooltip")).size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip)
            .into(),
        );
    }
    let Some(SaveState::Running { saved, total }) = pane.save_state() else {
        return None;
    };
    Some(
        row![
            text(fl!("ui-desktop-saving-files", saved = saved, total = total))
                .size(font_size::CAPTION),
            button(text(fl!("ui-desktop-save-files-cancel")).size(font_size::CAPTION))
                .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                .style(styles::secondary)
                .on_press(Message::App(AppMessage::CancelSave(tab_id))),
        ]
        .spacing(spacing::XS)
        .align_y(iced::Alignment::Center)
        .into(),
    )
}

/// A VNC desktop's "Quality" menu, beside its clipboard as in the C# toolbar: how its
/// server trades the picture for bandwidth, for this tab only.
fn vnc_quality_control(pane: &DesktopPane, tab_id: TabId) -> Option<Element<'_, Message>> {
    let quality = pane.vnc_quality()?;
    let choices = pick_list(
        VncQuality::ALL.map(QualityChoice).to_vec(),
        Some(QualityChoice(quality)),
        move |QualityChoice(quality)| {
            Message::App(AppMessage::VncQuality {
                tab: tab_id,
                quality,
            })
        },
    )
    .style(styles::pick_list)
    .menu_style(styles::menu)
    .text_size(font_size::CAPTION);
    Some(
        styles::tip(
            choices,
            text(fl!("ui-session-vnc-quality")).size(font_size::CAPTION),
            tooltip::Position::Bottom,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip)
        .into(),
    )
}

/// A VNC desktop's controls over its top right corner, as the C# noVNC page's toolbar:
/// Clipboard, the scaling mode and the quality; `None` for RDP.
fn vnc_overlay<'a>(tab: &Tab, pane: &'a DesktopPane, fit: bool) -> Option<Element<'a, Message>> {
    if tab.purpose != Purpose::Vnc {
        return None;
    }
    let tab_id = tab.id;
    let tip = |content: Element<'a, Message>, said: String| -> Element<'a, Message> {
        styles::tip(
            content,
            text(said).size(font_size::CAPTION),
            tooltip::Position::Bottom,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip)
        .into()
    };
    let mut controls = row![].spacing(spacing::XS).align_y(iced::Alignment::Center);
    // The clipboard crosses in clear: sent on a click only, as the C# "Clipboard" does.
    if pane.accepts_clipboard() {
        controls = controls.push(tip(
            button(text(fl!("ui-vnc-clipboard")).size(font_size::CAPTION))
                .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                .style(styles::secondary)
                .on_press(Message::App(AppMessage::SendClipboard(tab_id)))
                .into(),
            fl!("ui-vnc-clipboard-tooltip"),
        ));
    }
    let resized = pane.vnc_remote_resize();
    let current = match (resized, fit) {
        (Some(true), _) => VncScaling::RemoteResize,
        (_, true) => VncScaling::Scale,
        (_, false) => VncScaling::NoScaling,
    };
    // Remote resizing only for a server that can.
    let modes: Vec<VncScaling> = resized
        .map(|_| VncScaling::RemoteResize)
        .into_iter()
        .chain([VncScaling::Scale, VncScaling::NoScaling])
        .collect();
    controls = controls.push(tip(
        container(
            pick_list(modes, Some(current), move |scaling| Message::VncScaling {
                tab: tab_id,
                scaling,
            })
            .style(styles::pick_list)
            .menu_style(styles::menu)
            .text_size(font_size::CAPTION),
        )
        .id(session_button_id(tab_id, SessionButton::Scaling))
        .into(),
        fl!("ui-vnc-scaling-tooltip"),
    ));
    if let Some(quality) = vnc_quality_control(pane, tab_id) {
        controls =
            controls.push(container(quality).id(session_button_id(tab_id, SessionButton::Quality)));
    }
    Some(
        container(
            container(controls)
                .padding([spacing::XS, spacing::SM])
                .style(container::rounded_box),
        )
        .width(Length::Fill)
        .align_x(iced::alignment::Horizontal::Right)
        .padding(iced::Padding {
            top: spacing::XS,
            right: spacing::MD,
            ..iced::Padding::ZERO
        })
        .into(),
    )
}

/// The folder dialog of "Save copied files...", held by the window: the folder picked
/// goes to the session of `tab`.
fn pick_save_folder(tab: TabId, main: Option<window::Id>) -> Task<Message> {
    let title = fl!("ui-desktop-save-files");
    main_window_task(main).then(move |id| {
        let title = title.clone();
        let pick = match id {
            Some(id) => window::run(id, move |window| {
                crate::file_dialog::FileDialog::new()
                    .set_title(title)
                    .set_parent(window)
                    .pick_folder()
            }),
            None => Task::done(
                crate::file_dialog::FileDialog::new()
                    .set_title(title)
                    .pick_folder(),
            ),
        };
        pick.then(move |pick| {
            Task::future(pick).map(move |picked| match picked {
                Ok(folder) => Message::App(AppMessage::SaveFolderPicked { tab, folder }),
                Err(unavailable) => crate::file_dialog::failed(&unavailable),
            })
        })
    })
}

/// The search `finder` asks for, going `direction`.
fn find_message(finder: &Finder, direction: FindDirection) -> AppMessage {
    AppMessage::FindInTerminal {
        tab: finder.tab,
        query: finder.query.clone(),
        match_case: finder.match_case,
        regex: finder.regex,
        direction,
    }
}

/// This side's clipboard for the desktop of `tab`, read off the window's thread: the files
/// copied in Explorer, or else its text.
fn read_desktop_clipboard(tab: TabId) -> Task<Message> {
    Task::perform(
        async {
            tokio::task::spawn_blocking(explorer_files)
                .await
                .unwrap_or_default()
        },
        std::convert::identity,
    )
    .then(move |paths| {
        if paths.is_empty() {
            iced::clipboard::read().then(move |text| match text.filter(|text| !text.is_empty()) {
                // No text: an image, when the clipboard holds one.
                None => Task::perform(
                    async {
                        tokio::task::spawn_blocking(clipboard_image)
                            .await
                            .ok()
                            .flatten()
                    },
                    move |image| match image {
                        Some(image) => Message::App(AppMessage::ClipboardImage { tab, image }),
                        None => Message::App(AppMessage::ClipboardText { tab, text: None }),
                    },
                ),
                text => Task::done(Message::App(AppMessage::ClipboardText { tab, text })),
            })
        } else {
            Task::done(Message::App(AppMessage::ClipboardFiles { tab, paths }))
        }
    })
}

/// The clipboard's image as a device-independent bitmap, when it holds one no larger than
/// an RDP server is offered; none elsewhere than on Windows.
///
/// The image is read through the system's own drawing calls, sized from the picture, and
/// never copied as the memory block the clipboard names: for a bitmap the system made from
/// another program's format (a picture copied from a browser), that block's stated size can
/// run past what can be read, which ended the application.
fn clipboard_image() -> Option<Vec<u8>> {
    #[cfg(windows)]
    {
        use clipboard_win::{Clipboard, formats, raw};
        let _open = Clipboard::new_attempts(CLIPBOARD_ATTEMPTS).ok()?;
        // The block's size only, nothing read from it: an image too large is not offered.
        let size = raw::size(formats::CF_DIB)?.get();
        if size > heimdall_rdp::MAX_IMAGE_BYTES {
            return None;
        }
        let mut file = Vec::new();
        raw::get_bitmap(&mut file).ok()?;
        dib_of_bitmap_file(&file)
            .filter(|image| image.len() <= heimdall_rdp::MAX_IMAGE_BYTES)
            .map(<[u8]>::to_vec)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Bytes of a bitmap file's header, before its device-independent bitmap.
#[cfg(any(windows, test))]
const BITMAP_FILE_HEADER_BYTES: usize = 14;

/// The two bytes a bitmap file starts with, "BM".
#[cfg(any(windows, test))]
const BITMAP_FILE_MAGIC: [u8; 2] = *b"BM";

/// The device-independent bitmap a bitmap file holds: the file without its header. `None`
/// for anything that is not a bitmap file, or holds nothing after its header.
#[cfg(any(windows, test))]
fn dib_of_bitmap_file(file: &[u8]) -> Option<&[u8]> {
    let image = file
        .strip_prefix(&BITMAP_FILE_MAGIC)
        .filter(|_| file.len() > BITMAP_FILE_HEADER_BYTES)?;
    Some(&image[BITMAP_FILE_HEADER_BYTES - BITMAP_FILE_MAGIC.len()..])
}

/// Puts `image`, a device-independent bitmap an RDP server copied, on the clipboard in
/// place of what it held. Windows only: elsewhere it goes nowhere.
fn write_clipboard_image(image: &[u8]) {
    #[cfg(windows)]
    {
        use clipboard_win::{Clipboard, formats, raw};
        // Another program may hold the clipboard a moment: asked again a little later.
        for _ in 0..CLIPBOARD_ATTEMPTS {
            if let Ok(_open) = Clipboard::new() {
                if let Err(error) = raw::set(formats::CF_DIB, image) {
                    log::warn!("the server's image did not reach the clipboard: {error}");
                }
                return;
            }
            std::thread::sleep(CLIPBOARD_RETRY);
        }
        log::warn!("the server's image did not reach the clipboard: it stayed held");
    }
    #[cfg(not(windows))]
    {
        let _ = image;
    }
}

/// Puts `paths`, files of this computer, on the clipboard as copied files in place of what
/// it held, as Explorer's Copy puts them: the local file browser's "Copy". Windows only:
/// elsewhere Heimdall holds them itself.
fn write_file_list(paths: &[std::path::PathBuf]) {
    #[cfg(windows)]
    {
        use clipboard_win::{Clipboard, options, raw};
        // A path the list cannot carry, not Unicode, is left out.
        let listed: Vec<&str> = paths.iter().filter_map(|path| path.to_str()).collect();
        if listed.is_empty() {
            return;
        }
        // Another program may hold the clipboard a moment: asked again a little later.
        for _ in 0..CLIPBOARD_ATTEMPTS {
            if let Ok(_open) = Clipboard::new() {
                if let Err(error) = raw::set_file_list_with(&listed, options::DoClear) {
                    log::warn!("the copied files did not reach the clipboard: {error}");
                }
                return;
            }
            std::thread::sleep(CLIPBOARD_RETRY);
        }
        log::warn!("the copied files did not reach the clipboard: it stayed held");
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
    }
}

/// How many times the clipboard is asked for, another program holding it.
#[cfg(windows)]
const CLIPBOARD_ATTEMPTS: usize = 10;

/// How long before the clipboard is asked for again.
#[cfg(windows)]
const CLIPBOARD_RETRY: std::time::Duration = std::time::Duration::from_millis(20);

/// The clipboard's sequence number and whether it holds copied files, neither of which
/// opens it; nothing known elsewhere than on Windows.
fn system_clipboard() -> heimdall_app::SystemClipboard {
    #[cfg(windows)]
    {
        use clipboard_win::{formats, raw};
        heimdall_app::SystemClipboard {
            sequence: raw::seq_num(),
            holds_files: raw::is_format_avail(formats::CF_HDROP),
        }
    }
    #[cfg(not(windows))]
    {
        heimdall_app::SystemClipboard::default()
    }
}

/// The files copied in Explorer, as the clipboard lists them; none elsewhere than on
/// Windows, or when it holds none.
fn explorer_files() -> Vec<std::path::PathBuf> {
    #[cfg(windows)]
    {
        clipboard_win::get_clipboard::<Vec<String>, _>(clipboard_win::formats::FileList)
            .unwrap_or_default()
            .into_iter()
            .map(std::path::PathBuf::from)
            .collect()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// The open dialog of "Upload here...", held by the window: the files picked go to the
/// tab; nothing when none is.
fn pick_uploads(tab: TabId, main: Option<window::Id>) -> Task<Message> {
    let title = fl!("ui-files-menu-upload-here");
    main_window_task(main).then(move |id| {
        let title = title.clone();
        let pick = match id {
            Some(id) => window::run(id, move |window| {
                crate::file_dialog::FileDialog::new()
                    .set_title(title)
                    .set_parent(window)
                    .pick_files()
            }),
            None => Task::done(
                crate::file_dialog::FileDialog::new()
                    .set_title(title)
                    .pick_files(),
            ),
        };
        pick.then(move |pick| {
            Task::future(pick).then(move |picked| match picked {
                Ok(Some(paths)) => Task::done(Message::App(AppMessage::Files(
                    FilesMessage::UploadPicked { tab, paths },
                ))),
                Ok(None) => Task::none(),
                Err(unavailable) => Task::done(crate::file_dialog::failed(&unavailable)),
            })
        })
    })
}

/// The folder picker of "Share folder", held by the window and opened on `start`.
fn pick_share_folder(start: Option<std::path::PathBuf>, main: Option<window::Id>) -> Task<Message> {
    let title = fl!("ui-share-folder-choose-title");
    main_window_task(main).then(move |id| {
        let mut dialog = crate::file_dialog::FileDialog::new().set_title(title.clone());
        if let Some(start) = &start {
            dialog = dialog.set_directory(start);
        }
        let pick = match id {
            Some(id) => window::run(id, move |window| dialog.set_parent(window).pick_folder()),
            None => Task::done(dialog.pick_folder()),
        };
        pick.then(move |pick| {
            Task::future(pick).then(move |picked| match picked {
                Ok(Some(folder)) => Task::done(Message::App(AppMessage::Share(
                    heimdall_app::ShareMessage::FolderChosen(folder),
                ))),
                Ok(None) => Task::none(),
                Err(unavailable) => Task::done(crate::file_dialog::failed(&unavailable)),
            })
        })
    })
}

/// The folder picker of a download from a Files tab without its local pane, held by the
/// window and opened on `start`, as the C# `PickDownloadFolder`; nothing when it is closed.
fn pick_download_folder(
    tab: TabId,
    start: Option<std::path::PathBuf>,
    main: Option<window::Id>,
) -> Task<Message> {
    let title = fl!("ui-files-download-button");
    main_window_task(main).then(move |id| {
        let mut dialog = crate::file_dialog::FileDialog::new().set_title(title.clone());
        if let Some(start) = &start {
            dialog = dialog.set_directory(start);
        }
        let pick = match id {
            Some(id) => window::run(id, move |window| dialog.set_parent(window).pick_folder()),
            None => Task::done(dialog.pick_folder()),
        };
        pick.then(move |pick| {
            Task::future(pick).then(move |picked| match picked {
                Ok(Some(folder)) => Task::done(Message::App(AppMessage::Files(
                    FilesMessage::DownloadFolderPicked { tab, folder },
                ))),
                Ok(None) => Task::none(),
                Err(unavailable) => Task::done(crate::file_dialog::failed(&unavailable)),
            })
        })
    })
}

/// The open dialog of the `known_hosts` import, held by the window, then the file read;
/// nothing when no file is picked.
fn pick_known_hosts(main: Option<window::Id>) -> Task<Message> {
    main_window_task(main).then(|id| {
        let pick = match id {
            Some(id) => window::run(id, |window| crate::hostkeys_view::pick(Some(window))),
            None => Task::done(crate::hostkeys_view::pick(None)),
        };
        pick.then(|pick| {
            Task::future(crate::hostkeys_view::read(pick)).then(|read| match read {
                Some(read) => Task::done(crate::hostkeys_view::app(
                    heimdall_app::HostKeysMessage::Read(read),
                )),
                None => Task::none(),
            })
        })
    })
}

/// The open dialog of the OpenSSH import, held by the window, then the file read; nothing
/// when no file is picked.
fn pick_openssh(main: Option<window::Id>) -> Task<Message> {
    let title = fl!("ui-openssh-title");
    main_window_task(main).then(move |id| {
        let title = title.clone();
        let pick = match id {
            Some(id) => window::run(id, move |window| {
                crate::sessions_view::pick(title, Some(window))
            }),
            None => Task::done(crate::sessions_view::pick(title, None)),
        };
        pick.then(|pick| {
            Task::future(crate::sessions_view::read_parsed(pick)).then(|read| match read {
                Some(read) => Task::done(Message::App(AppMessage::Sessions(
                    heimdall_app::SessionsMessage::Parsed(read),
                ))),
                None => Task::none(),
            })
        })
    })
}

/// The save dialog of an export, held by the window, then the file written.
fn save_export(document: String, count: usize, main: Option<window::Id>) -> Task<Message> {
    let (title, filter) = (fl!("ui-dialog-export-title"), fl!("ui-export-filter-json"));
    main_window_task(main).then(move |id| {
        let (title, filter) = (title.clone(), filter.clone());
        let pick = match id {
            Some(id) => window::run(id, move |window| {
                crate::export_file::dialog(title, filter, Some(window))
            }),
            None => Task::done(crate::export_file::dialog(title, filter, None)),
        };
        let document = document.clone();
        pick.then(move |pick| {
            Task::perform(
                crate::export_file::save(pick, document.clone(), count),
                |outcome| Message::App(AppMessage::ExportFinished(outcome)),
            )
        })
    })
}

/// How loud the report of `dialog` is.
fn report_severity(dialog: &Dialog) -> Severity {
    match dialog {
        Dialog::ExportFailed { .. }
        | Dialog::ImportFailed { .. }
        | Dialog::PasswordSaveFailed { .. }
        | Dialog::PasswordForgetFailed { .. }
        | Dialog::PasswordPurgeUnrecorded
        | Dialog::StoreUnreadable { .. }
        | Dialog::StoreError { .. }
        | Dialog::HostKeysRulesFailed { .. }
        | Dialog::HostKeysNotRecorded { .. } => Severity::Error,
        Dialog::StoreChanged { .. }
        | Dialog::ConfigRecovered { .. }
        | Dialog::MacrosCopied { .. }
        | Dialog::MacrosForTheRun => Severity::Warning,
        _ => Severity::Info,
    }
}

/// The line naming the `documents` read from their last good copy.
fn config_recovered_line(documents: &[String]) -> String {
    fl!(
        "ui-dialog-config-recovered-body",
        documents = documents.join(&fl!("ui-dialog-config-recovered-separator"))
    )
}

/// What the report of the files that could not be used says: that no vault was created when
/// that was asked, then for each of `files` where the changes go, that it comes back alone
/// and the technical detail, then the `restored` files.
fn store_unreadable_lines<'a>(
    files: &[UnusableFile],
    restored: &[String],
    vault_refused: bool,
) -> Vec<iced::widget::Text<'a>> {
    let mut lines = Vec::new();
    // The profiles come first.
    if vault_refused && let Some(profiles) = files.first() {
        lines.push(text(fl!(
            "ui-dialog-store-vault",
            file = profiles.file.as_str()
        )));
    }
    for unusable in files {
        let file = unusable.file.as_str();
        let saved = unusable.saved_in.as_str();
        match &unusable.start {
            RecoveryStart::Nowhere => lines.push(text(fl!(
                "ui-dialog-store-body-nowhere",
                file = file,
                saved = saved
            ))),
            RecoveryStart::Empty => lines.push(text(fl!(
                "ui-dialog-store-body",
                file = file,
                saved = saved
            ))),
            RecoveryStart::Reopened { from_copy } => {
                lines.push(text(fl!(
                    "ui-dialog-store-body-reopened",
                    file = file,
                    saved = saved
                )));
                if *from_copy {
                    lines.push(text(fl!("ui-dialog-store-body-copy", saved = saved)));
                }
            }
            RecoveryStart::After { previous } => lines.push(text(fl!(
                "ui-dialog-store-body-next",
                file = file,
                previous = previous.as_str(),
                saved = saved
            ))),
        }
        if unusable.start != RecoveryStart::Nowhere {
            lines.push(text(fl!(
                "ui-dialog-store-return",
                file = file,
                saved = saved
            )));
        }
        lines.push(
            text(fl!("ui-dialog-detail", detail = unusable.detail.as_str()))
                .size(font_size::CAPTION),
        );
    }
    if !restored.is_empty() {
        lines.push(text(config_recovered_line(restored)));
    }
    lines
}

/// What the report of a change of the macros that needed care says: the copy made of their
/// file first, or that the change is in no file.
fn macros_report<'a>(dialog: &Dialog) -> (String, Vec<iced::widget::Text<'a>>) {
    let lines = match dialog {
        Dialog::MacrosCopied { copy } => {
            let file = copy
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let path = copy.display().to_string();
            vec![
                text(fl!("ui-dialog-macros-copied", copy = file)),
                text(fl!("ui-dialog-macros-copied-passwords")),
                // A path has no space to break at: never cut, however long.
                text(fl!("ui-dialog-detail", detail = path))
                    .size(font_size::CAPTION)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
        }
        _ => vec![text(fl!("ui-dialog-macros-run"))],
    };
    (fl!("ui-dialog-macros-title"), lines)
}

/// A report under its title, closed by OK: how the export went, as the C# message box
/// says it, or why the import or a password save failed, with the technical detail.
fn report<'a>(dialog: &Dialog, ok: iced::widget::Button<'a, Message>) -> Element<'a, Message> {
    let detail =
        |detail: &str| text(fl!("ui-dialog-detail", detail = detail)).size(font_size::CAPTION);
    let (title, lines) = match dialog {
        Dialog::ExportDone { count } => (
            fl!("ui-dialog-export-title"),
            vec![
                text(fl!("ui-dialog-export-done", count = count.to_owned())),
                text(fl!("ui-dialog-export-credentials")),
                text(fl!("ui-dialog-export-proxy")),
            ],
        ),
        Dialog::ExportFailed { detail } => (
            fl!("ui-dialog-export-title"),
            vec![text(fl!(
                "ui-dialog-export-failed",
                detail = detail.as_str()
            ))],
        ),
        Dialog::ImportFailed { detail: technical } => (
            fl!("ui-dialog-import-failed-title"),
            vec![detail(technical)],
        ),
        Dialog::PasswordSaveFailed { detail: technical } => {
            (fl!("ui-vault-save-failed-title"), vec![detail(technical)])
        }
        Dialog::PasswordForgetFailed { remaining } => {
            let count: usize = *remaining;
            (
                fl!("ui-shared-sources-forget-failed-title"),
                vec![text(fl!(
                    "ui-shared-sources-forget-failed-body",
                    count = count
                ))],
            )
        }
        Dialog::PasswordPurgeUnrecorded => (
            fl!("ui-shared-sources-purge-unrecorded-title"),
            vec![text(fl!("ui-shared-sources-purge-unrecorded-body"))],
        ),
        Dialog::ImportNothing { skipped, warnings } => (
            fl!("ui-import-file-title"),
            std::iter::once(fl!("ui-import-file-nothing"))
                .chain(crate::file_import_view::warning_lines(warnings))
                .chain(skipped.iter().map(|(name, reason)| {
                    fl!(
                        "ui-dialog-import-skipped-item",
                        name = server_text(name),
                        reason = texts::skip_reason(reason)
                    )
                }))
                .map(text)
                .collect(),
        ),
        Dialog::StoreUnreadable {
            files,
            restored,
            vault_refused,
        } => (
            fl!("ui-dialog-store-title"),
            store_unreadable_lines(files, restored, *vault_refused),
        ),
        Dialog::StoreError { detail: technical } => (
            fl!("ui-dialog-save-failed-title"),
            vec![text(fl!("ui-dialog-save-failed-body", detail = technical))],
        ),
        Dialog::StoreChanged { detail: technical } => (
            fl!("ui-dialog-store-changed-title"),
            vec![text(fl!("ui-dialog-store-changed-body")), detail(technical)],
        ),
        Dialog::ConfigRecovered { documents } => (
            fl!("ui-dialog-config-recovered-title"),
            vec![text(config_recovered_line(documents))],
        ),
        Dialog::MacrosCopied { .. } | Dialog::MacrosForTheRun => macros_report(dialog),
        other => {
            let (title, lines) = crate::rdp_view::report_lines(other)
                .map(|lines| (fl!("ui-rdp-title"), lines))
                .or_else(|| crate::sessions_view::report_lines(other))
                .map(|report| crate::file_import_view::with_sessions_reset(report, other))
                .or_else(|| crate::hostkeys_view::report_lines(other))
                .or_else(|| crate::citrix_import_view::report_lines(other))
                .unwrap_or_default();
            (title, lines.into_iter().map(text).collect())
        }
    };
    let lines = Column::with_children(lines.into_iter().map(Element::from)).spacing(spacing::SM);
    // Two files that cannot be used are said in more lines than a small window holds.
    let body: Element<'a, Message> = if matches!(dialog, Dialog::StoreUnreadable { .. }) {
        scrolled_report(lines)
    } else {
        lines.into()
    };
    dialog_parts::message(
        report_severity(dialog),
        title,
        body,
        dialog_parts::buttons([ok]),
    )
}

/// `lines` scrolled past [`LONG_REPORT_HEIGHT`].
fn scrolled_report(lines: Column<'_, Message>) -> Element<'_, Message> {
    scrolled(lines, LONG_REPORT_HEIGHT)
}

/// `lines` scrolled past `max_height`, the bar at the right edge of the width given.
fn scrolled(lines: Column<'_, Message>, max_height: f32) -> Element<'_, Message> {
    // The bar is drawn over its content: its width stays free beside the text.
    let lines = container(lines).padding(iced::Padding {
        right: styles::SCROLLBAR_WIDTH,
        ..iced::Padding::ZERO
    });
    container(styles::scroll(lines).width(Length::Fill))
        .max_height(max_height)
        .into()
}

/// Height a long report scrolls past, the result of the legacy migration or the files that
/// could not be used, as the C# message box grows no taller than the screen allows.
const LONG_REPORT_HEIGHT: f32 = 360.0;

/// What the migration from the legacy PowerShell Heimdall did: a warning when something was
/// left out, as the C# `MigrationPresentationPolicy`.
fn legacy_migration_done<'a>(
    done: &heimdall_app::LegacyMigrationDone,
    ok: iced::widget::Button<'a, Message>,
) -> Element<'a, Message> {
    let (title, lines, warns) = crate::legacy_migration_view::done(done);
    let severity = if warns {
        Severity::Warning
    } else {
        Severity::Info
    };
    let lines =
        Column::with_children(lines.into_iter().map(|line| text(line).into())).spacing(spacing::SM);
    // The settings left off are turned on only once reviewed, as the C# preferences.
    let review = done.review.is_some().then(|| {
        dialog_parts::action(fl!("ui-legacy-migration-review"), styles::secondary)
            .on_press(Message::App(AppMessage::ReviewCsharpPreferences))
    });
    dialog_parts::message(
        severity,
        title,
        scrolled_report(lines),
        dialog_parts::buttons(review.into_iter().chain([ok])),
    )
}

/// The preview of an import, a table of what the file gives to choose from.
fn import_preview(dialog: &Dialog, room: f32) -> Element<'_, Message> {
    match dialog {
        Dialog::SessionsPreview(preview) => crate::sessions_view::preview(preview, room),
        Dialog::RdpPreview(preview) => crate::rdp_view::preview(preview),
        Dialog::ProfileImportPreview(preview) => crate::profile_import_view::preview(preview),
        Dialog::HostKeysPreview(preview) => crate::hostkeys_view::preview(preview, room),
        Dialog::ConfirmImportFile(_) | Dialog::ConfirmCitrixImport(_) => {
            let (title, body, action) = match dialog {
                Dialog::ConfirmImportFile(pending) => crate::file_import_view::question(pending),
                Dialog::ConfirmCitrixImport(scan) => crate::citrix_import_view::question(scan),
                _ => return column![].into(),
            };
            // As the C# `ShowConfirm` before an import reads the file.
            dialog_parts::question(Severity::Info, title, body, action)
        }
        _ => column![].into(),
    }
}

/// The report of an import, as the C# message after it: what was added, updated and left as
/// it was, the profiles left out and why, the settings dropped, the host keys carried.
/// What each choice of a previewed import did, first, as the C# summary says it; then what
/// the merge did.
fn import_counts(summary: &heimdall_app::ImportSummary) -> Column<'_, Message> {
    let mut content = column![].spacing(spacing::SM);
    if let Some(actions) = summary.actions {
        content = content.push(dialog_parts::body(
            crate::profile_import_view::actions_line(actions),
        ));
    }
    content.push(dialog_parts::body(fl!(
        "ui-dialog-import-counts",
        added = summary.merged.added,
        updated = summary.merged.updated,
        unchanged = summary.merged.unchanged
    )))
}

/// As the C# `ShowInfo` after an import; a previewed one that wrote nothing, or left a
/// gateway reference unresolved, is a warning (`ProfileImportService.cs:196-203`).
fn import_severity(summary: &heimdall_app::ImportSummary) -> Severity {
    match summary.actions {
        Some(actions)
            if actions.imported + actions.replaced == 0 || summary.gateways.orphans > 0 =>
        {
            Severity::Warning
        }
        _ => Severity::Info,
    }
}

/// What the migration of this computer's C# store carried over besides the profiles: its
/// trusted SSH servers and its scheduled connections, or why they could not be.
fn migration_lines<'a>(summary: &heimdall_app::ImportSummary) -> Vec<Element<'a, Message>> {
    let mut lines = Vec::new();
    match &summary.host_keys {
        Some(Ok(carried)) if carried.keys + carried.pins > 0 => lines.push(
            text(fl!(
                "ui-dialog-import-host-keys",
                keys = carried.keys,
                pins = carried.pins
            ))
            .size(font_size::CAPTION)
            .into(),
        ),
        Some(Err(detail)) => lines.push(
            text(fl!(
                "ui-dialog-import-host-keys-failed",
                detail = detail.as_str()
            ))
            .size(font_size::CAPTION)
            .style(styles::error_text)
            .into(),
        ),
        _ => {}
    }
    match &summary.scheduled {
        Some(Ok(count)) => {
            let count = *count;
            lines.push(
                text(fl!("ui-dialog-import-scheduled", count = count))
                    .size(font_size::CAPTION)
                    .into(),
            );
        }
        Some(Err(detail)) => lines.push(
            text(fl!(
                "ui-dialog-import-scheduled-failed",
                detail = detail.as_str()
            ))
            .size(font_size::CAPTION)
            .style(styles::error_text)
            .into(),
        ),
        None => {}
    }
    lines.extend(settings_lines(summary));
    lines
}

/// A line of the report in the caption size, styled as `style`.
fn caption_line<'a>(line: String, style: fn(&iced::Theme) -> text::Style) -> Element<'a, Message> {
    text(line).size(font_size::CAPTION).style(style).into()
}

/// The C# preferences left out for `outcome`, named, with why; `None` when there is none.
fn left_out_line<'a>(
    preferences: &heimdall_app::ImportedPreferences,
    outcome: PreferenceOutcome,
) -> Option<Element<'a, Message>> {
    let names: Vec<&str> = preferences.left_out(outcome).collect();
    if names.is_empty() {
        return None;
    }
    let names = names.join(&fl!("ui-dialog-import-dropped-separator"));
    let names = names.as_str();
    let line = match outcome {
        PreferenceOutcome::KeptHere => fl!("ui-dialog-import-preferences-kept", names = names),
        PreferenceOutcome::Secret => fl!("ui-dialog-import-preferences-secret", names = names),
        PreferenceOutcome::Invalid => fl!("ui-dialog-import-preferences-invalid", names = names),
        PreferenceOutcome::RelativePath => {
            fl!("ui-dialog-import-preferences-relative", names = names)
        }
        PreferenceOutcome::Taken | PreferenceOutcome::NoEquivalent => return None,
    };
    Some(caption_line(line, text::secondary))
}

/// What the migration of this computer's C# store carried over from its `settings.json`
/// besides the profiles: its preferences, to be reviewed, and those left out by name; its
/// trusted certificates; or why they could not be.
fn settings_lines<'a>(summary: &heimdall_app::ImportSummary) -> Vec<Element<'a, Message>> {
    let mut lines = Vec::new();
    if let Some(detail) = &summary.settings_unreadable {
        lines.push(caption_line(
            fl!(
                "ui-dialog-import-settings-unreadable",
                detail = detail.as_str()
            ),
            styles::error_text,
        ));
    }
    match &summary.preferences {
        Some(Ok(preferences)) => {
            if preferences.taken > 0 {
                lines.push(caption_line(
                    fl!("ui-dialog-import-preferences", count = preferences.taken),
                    text::default,
                ));
            }
            lines.extend(
                [
                    PreferenceOutcome::KeptHere,
                    PreferenceOutcome::Secret,
                    PreferenceOutcome::Invalid,
                    PreferenceOutcome::RelativePath,
                ]
                .into_iter()
                .filter_map(|outcome| left_out_line(preferences, outcome)),
            );
        }
        Some(Err(detail)) => lines.push(caption_line(
            fl!(
                "ui-dialog-import-preferences-failed",
                detail = detail.as_str()
            ),
            styles::error_text,
        )),
        None => {}
    }
    match &summary.certificates {
        Some(Ok(carried)) if carried.rdp + carried.ftps + carried.skipped + carried.invalid > 0 => {
            lines.push(caption_line(
                fl!(
                    "ui-dialog-import-certificates",
                    rdp = carried.rdp,
                    ftps = carried.ftps,
                    skipped = carried.skipped,
                    invalid = carried.invalid
                ),
                if carried.invalid > 0 {
                    styles::warning_text
                } else {
                    text::default
                },
            ));
        }
        Some(Err(detail)) => lines.push(caption_line(
            fl!(
                "ui-dialog-import-certificates-failed",
                detail = detail.as_str()
            ),
            styles::error_text,
        )),
        _ => {}
    }
    lines
}

fn import_report<'a>(
    summary: &'a heimdall_app::ImportSummary,
    ok: iced::widget::Button<'a, Message>,
) -> Element<'a, Message> {
    import_report_titled(summary, fl!("ui-dialog-import-title"), ok)
}

/// A list of an import report, scrolled past [`SKIPPED_LIST_HEIGHT`].
fn scrolled_list(lines: Column<'_, Message>) -> Element<'_, Message> {
    scrolled(lines, SKIPPED_LIST_HEIGHT)
}

/// As [`import_report`], under `title`.
fn import_report_titled<'a>(
    summary: &'a heimdall_app::ImportSummary,
    title: String,
    ok: iced::widget::Button<'a, Message>,
) -> Element<'a, Message> {
    let mut content = import_counts(summary);
    if let Some(line) = crate::file_import_view::unlimited_line(summary.unlimited) {
        content = content.push(text(line).style(styles::warning_text));
    }
    // The file's gateways on a line of their own, as the C# summary says them, then what to
    // do about the references none resolves (`ProfileImportService.cs:446-476`).
    let gateways = summary.gateways;
    if gateways.created + gateways.merged + gateways.orphans > 0 {
        content = content.push(text(fl!(
            "ui-dialog-import-gateways",
            created = gateways.created,
            merged = gateways.merged,
            orphans = gateways.orphans
        )));
    }
    if gateways.orphans > 0 {
        content = content.push(
            text(fl!("ui-dialog-import-gateways-orphans-action"))
                .size(font_size::CAPTION)
                .style(styles::warning_text),
        );
    }
    if !summary.skipped.is_empty() {
        let skipped = summary.skipped.iter().fold(
            Column::new().spacing(spacing::XS),
            |list, (name, reason)| {
                list.push(
                    text(fl!(
                        "ui-dialog-import-skipped-item",
                        name = server_text(name),
                        reason = texts::skip_reason(reason)
                    ))
                    .size(font_size::CAPTION),
                )
            },
        );
        content = content
            .push(text(fl!("ui-dialog-import-skipped")))
            .push(scrolled_list(skipped));
    }
    if !summary.dropped.is_empty() {
        let dropped = summary.dropped.iter().fold(
            Column::new().spacing(spacing::XS),
            |list, (name, settings)| {
                let settings: Vec<String> = settings
                    .iter()
                    .map(|setting| texts::dropped_setting(*setting))
                    .collect();
                list.push(
                    text(fl!(
                        "ui-dialog-import-dropped-item",
                        name = name.as_str(),
                        settings = settings.join(&fl!("ui-dialog-import-dropped-separator"))
                    ))
                    .size(font_size::CAPTION),
                )
            },
        );
        content = content
            .push(text(fl!("ui-dialog-import-dropped")))
            .push(scrolled_list(dropped));
    }
    for line in migration_lines(summary) {
        content = content.push(line);
    }
    if let Some(line) = crate::legacy_migration_view::recording_line(&summary.recording) {
        content = content.push(text(line).size(font_size::CAPTION));
    }
    // What the file said, and for `MobaXterm` that its passwords must be entered again.
    // A file can say something of each of its sessions: the lines scroll, OK stays in view.
    if !summary.warnings.is_empty() {
        let warnings = crate::file_import_view::warning_lines(&summary.warnings)
            .into_iter()
            .fold(Column::new().spacing(spacing::XS), |list, line| {
                list.push(text(line).size(font_size::CAPTION))
            });
        content = content.push(scrolled_list(warnings));
    }
    if let Some(line) = crate::file_import_view::password_notice(summary.stored_credentials) {
        content = content.push(text(line).size(font_size::CAPTION));
    }
    // The C# preferences carried over are taken only once reviewed, as a settings file's.
    let review = matches!(
        &summary.preferences,
        Some(Ok(preferences)) if preferences.review.is_some()
    )
    .then(|| {
        dialog_parts::action(
            fl!("ui-dialog-import-preferences-review"),
            styles::secondary,
        )
        .on_press(Message::App(AppMessage::ReviewCsharpPreferences))
    });
    dialog_parts::message(
        import_severity(summary),
        title,
        content,
        dialog_parts::buttons(review.into_iter().chain([ok])),
    )
}

/// What the dialogs show that the window holds.
struct Forms<'a> {
    /// The vault dialog's fields.
    vault: &'a [Zeroizing<String>; 3],
    /// The profile form's password.
    profile_password: &'a str,
    /// The bulk password dialog's fields.
    bulk_password: &'a [Zeroizing<String>; 2],
    /// The password typed in sudo's question.
    sudo_password: &'a str,
    /// The profile form's key passphrase.
    profile_passphrase: &'a str,
    /// The gateway dialog's password.
    gateway_password: &'a str,
    /// The gateway dialog's key passphrase.
    gateway_passphrase: &'a str,
    /// Saved SSH gateways, for the lists to choose from.
    gateways: &'a [SshGateway],
    /// The lookup the edited profile waits to be allowed for, with its gateway's name.
    lookup: Option<(ProfileId, LookupTarget)>,
    /// Tunnel presets going through the gateway the delete question is about.
    gateway_presets: usize,
    /// What stops the "New tunnel" dialog's tunnel from opening, if anything.
    tunnel_problem: Option<heimdall_app::tunnel::TunnelProblem>,
    /// Attempts the "New tunnel" dialog says a dropped tunnel is given.
    tunnel_attempts: u32,
    /// Whether "Reset defaults" is to say that the SSH policy stays.
    keeps_ssh_policy: bool,
    /// The share running, for the dialog shown once it started.
    share: Option<&'a heimdall_app::share::ShareInfo>,
    /// What the SSH agent chip knows.
    agent_chip: &'a heimdall_app::AgentChip,
    /// The keys the agents held when last asked.
    agent_keys: &'a [heimdall_ssh::AgentKey],
    /// What the certificate chip knows, and whether it is about the gateway dialog.
    certificate_chip: (&'a heimdall_app::certificate_notice::CertificateChip, bool),
    /// Whether a password typed now can be saved.
    passwords: PasswordStore,
    /// This computer's screens, as last listed for the RDP profile form.
    monitors: &'a [crate::rdp_options::Monitor],
    /// The profile form's tab shown.
    profile_tab: ProfileTab,
    /// The RDP options' pill sub-tab shown.
    rdp_sub_tab: RdpSubTab,
    /// Whether the local shell form's list of common shells is open.
    presets_open: bool,
    /// Whether a save of the profile form was refused, its tabs counting what to fix.
    profile_refused: bool,
    /// The settings' wait after connecting, in milliseconds: what an RDP profile leaving
    /// its own empty takes, said in the field.
    rdp_resize_delay: u32,
    /// What the scheduled connection's dialog shows, while it is open.
    scheduled: Option<ScheduledDialogInputs>,
    /// The box of the profile form's local forwards.
    local_forwards: &'a crate::local_forwards_editor::LocalForwardsEditor,
}

/// What the scheduled connection's dialog shows beside its fields.
struct ScheduledDialogInputs {
    /// The sessions it offers.
    choices: Vec<heimdall_app::ScheduledChoice>,
    /// When its task would run next.
    preview: Option<heimdall_app::scheduled_form::NextRunPreview>,
}

/// Whether a password typed now can be saved.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PasswordStore {
    /// It can.
    Ready,
    /// A master password is set and the vault is locked.
    VaultLocked,
    /// No master password, and no store on this system.
    None,
}

impl PasswordStore {
    /// Why no password can be saved now, as the profile form says it; `None` when one can.
    fn blocked(self) -> Option<String> {
        match self {
            Self::Ready => None,
            Self::VaultLocked => Some(fl!("ui-profile-password-locked")),
            Self::None => Some(fl!("ui-profile-password-no-store")),
        }
    }
}

/// The password of a profile, as the C# editor shows it: an empty field whatever is saved,
/// "Password saved" and a button to clear it when one is.
fn password_field<'a>(draft: &ProfileDraft, forms: &Forms<'a>) -> Element<'a, Message> {
    let mut input = styles::field("", forms.profile_password)
        .style(styles::text_input)
        .id(password_field_id())
        .secure(true);
    if forms.passwords == PasswordStore::Ready {
        input = input
            .on_input(Message::ProfilePassword)
            .on_submit(Message::SaveProfileForm);
    }
    let mut field =
        column![dialog_parts::label(fl!("ui-profile-field-password")), input].spacing(spacing::XS);
    match forms.passwords {
        PasswordStore::Ready if draft.password_saved => {
            field = field.push(
                row![
                    dialog_parts::hint(fl!("ui-profile-password-saved")),
                    styles::tip(
                        button(text(fl!("ui-profile-password-clear")).size(font_size::CAPTION))
                            .style(styles::subtle)
                            .on_press(Message::App(AppMessage::ClearPassword)),
                        text(fl!("ui-profile-password-clear-tooltip")).size(font_size::CAPTION),
                        tooltip::Position::Top,
                    )
                    .padding(styles::TOOLTIP_PADDING)
                    .style(styles::tooltip),
                ]
                .spacing(spacing::SM)
                .align_y(iced::Alignment::Center),
            );
        }
        PasswordStore::Ready => {}
        PasswordStore::VaultLocked => {
            field = field.push(dialog_parts::hint(fl!("ui-profile-password-locked")));
        }
        PasswordStore::None => {
            field = field.push(dialog_parts::hint(fl!("ui-profile-password-no-store")));
        }
    }
    field.into()
}

/// The profile form's page, scrolled under its tabs.
#[must_use]
pub fn profile_page_id() -> iced::widget::Id {
    iced::widget::Id::from("profile-page")
}

fn password_field_id() -> iced::widget::Id {
    iced::widget::Id::from("profile-password")
}

/// A protocol as the picker and the chip name it: the C# Heimdall's names.
fn protocol_name(protocol: DraftProtocol) -> String {
    match protocol {
        DraftProtocol::Rdp => fl!("ui-profile-protocol-rdp-name"),
        DraftProtocol::Ssh => fl!("ui-profile-protocol-ssh-name"),
        DraftProtocol::Sftp => fl!("ui-profile-protocol-sftp-name"),
        DraftProtocol::WinRm => fl!("ui-profile-protocol-winrm-name"),
        DraftProtocol::Vnc => fl!("ui-profile-protocol-vnc-name"),
        DraftProtocol::Telnet => fl!("ui-profile-protocol-telnet-name"),
        DraftProtocol::Web => fl!("ui-profile-protocol-web-name"),
        DraftProtocol::Ftp => fl!("ui-profile-protocol-ftp-name"),
        DraftProtocol::Citrix => fl!("ui-profile-protocol-citrix-name"),
        DraftProtocol::Local => fl!("ui-profile-protocol-local-name"),
    }
}

/// The protocol's name in the badge above the tabs, as the C# connection type's: "RDP" and
/// "Local", where the picker's cards say "Remote Desktop" and "Local Shell".
fn protocol_badge_name(protocol: DraftProtocol) -> String {
    match protocol {
        DraftProtocol::Rdp => fl!("ui-profile-protocol-rdp-badge"),
        DraftProtocol::Local => fl!("ui-profile-protocol-local-badge"),
        _ => protocol_name(protocol),
    }
}

fn protocol_description(protocol: DraftProtocol) -> String {
    match protocol {
        DraftProtocol::Rdp => fl!("ui-profile-protocol-rdp-desc"),
        DraftProtocol::Ssh => fl!("ui-profile-protocol-ssh-desc"),
        DraftProtocol::Sftp => fl!("ui-profile-protocol-sftp-desc"),
        DraftProtocol::WinRm => fl!("ui-profile-protocol-winrm-desc"),
        DraftProtocol::Vnc => fl!("ui-profile-protocol-vnc-desc"),
        DraftProtocol::Telnet => fl!("ui-profile-protocol-telnet-desc"),
        DraftProtocol::Web => fl!("ui-profile-protocol-web-desc"),
        DraftProtocol::Ftp => fl!("ui-profile-protocol-ftp-desc"),
        DraftProtocol::Citrix => fl!("ui-profile-protocol-citrix-desc"),
        DraftProtocol::Local => fl!("ui-profile-protocol-local-desc"),
    }
}

/// The content of `protocol`'s card in the picker, which fills the card's inside: the tests
/// read the card's height from it.
#[must_use]
pub fn protocol_card_id(protocol: DraftProtocol) -> iced::widget::Id {
    iced::widget::Id::from(format!("protocol-card-{protocol:?}"))
}

/// The first step of a new session, as in the C# dialog: a card per protocol, four to a
/// row, each its icon in the protocol's colour, its name and what it is.
#[must_use]
pub fn protocol_picker<'a>() -> Element<'a, Message> {
    let card = |protocol: DraftProtocol| {
        let kind = protocol_kind(protocol);
        button(
            container(
                column![
                    icons::icon(Icon::of(kind), Tint::Protocol(kind), PICKER_ICON_SIDE),
                    text(protocol_name(protocol)).font(styles::SEMIBOLD),
                    text(protocol_description(protocol))
                        .size(font_size::CAPTION)
                        .style(text::secondary)
                        .align_x(iced::alignment::Horizontal::Center),
                ]
                .spacing(spacing::XS)
                .align_x(iced::Alignment::Center)
                .width(Length::Fill),
            )
            .id(protocol_card_id(protocol))
            .center_y(Length::Fill),
        )
        .padding(spacing::MD)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(styles::protocol_card)
        .on_press(Message::App(AppMessage::ChooseProtocol(protocol)))
    };
    // The cards of a row share the height of the tallest, as the C# UniformGrid gives every
    // cell one height (ServerDialog.xaml:295-300, cells of MinHeight 100).
    let cards = EvenGrid::new(
        PICKER_COLUMNS,
        spacing::SM,
        DraftProtocol::ALL
            .iter()
            .map(|protocol| Element::from(card(*protocol)))
            .collect(),
    );
    column![
        text(fl!("ui-profile-new-title"))
            .size(font_size::TITLE)
            .font(styles::SEMIBOLD),
        section(
            fl!("ui-profile-protocol-picker-title"),
            Some(fl!("ui-profile-protocol-picker-desc"))
        ),
        styles::scroll(cards).height(Length::Fill),
        // As the C# dialog: Save is there, and waits for a protocol to be chosen.
        dialog_parts::buttons([
            dialog_parts::cancel(),
            dialog_parts::action(fl!("ui-profile-save-button"), styles::primary),
        ]),
    ]
    .spacing(spacing::MD)
    .height(Length::Fill)
    .into()
}

/// The kind of profile `protocol` makes, whose icon and colour it takes.
fn protocol_kind(protocol: DraftProtocol) -> heimdall_app::ProfileKind {
    use heimdall_app::ProfileKind;
    match protocol {
        DraftProtocol::Rdp => ProfileKind::Rdp,
        DraftProtocol::Ssh => ProfileKind::Ssh,
        DraftProtocol::Sftp => ProfileKind::Sftp,
        DraftProtocol::WinRm => ProfileKind::WinRm,
        DraftProtocol::Vnc => ProfileKind::Vnc,
        DraftProtocol::Telnet => ProfileKind::Telnet,
        DraftProtocol::Web => ProfileKind::Web,
        DraftProtocol::Ftp => ProfileKind::Ftp,
        DraftProtocol::Citrix => ProfileKind::Citrix,
        DraftProtocol::Local => ProfileKind::Local,
    }
}

/// A section of the form: its title, and its description when it has one.
fn section<'a>(title: String, description: Option<String>) -> Element<'a, Message> {
    dialog_parts::section(title, description)
}

/// A text field of the form: its label, then the box. Enter saves.
fn form_field(draft: &ProfileDraft, field: ProfileField) -> Element<'_, Message> {
    labelled_field(draft, field, None)
}

/// The label of a forward port of the profile form.
fn forward_port_label(field: ProfileField) -> String {
    match field {
        ProfileField::RemoteBindPort => fl!("ui-profile-remote-bind-port"),
        ProfileField::RemoteLocalPort => fl!("ui-profile-remote-local-port"),
        _ => fl!("ui-profile-socks-port"),
    }
}

/// A text field of the form, with `shown` in its empty box in place of its own placeholder
/// when given.
fn labelled_field(
    draft: &ProfileDraft,
    field: ProfileField,
    shown: Option<String>,
) -> Element<'_, Message> {
    let (label, placeholder) = match field {
        ProfileField::Name => (fl!("ui-profile-field-name"), String::new()),
        ProfileField::Group => (
            fl!("ui-profile-field-group"),
            fl!("ui-profile-folder-placeholder"),
        ),
        ProfileField::Host => (
            fl!("ui-profile-field-host"),
            fl!("ui-profile-host-placeholder"),
        ),
        ProfileField::Port => (
            match draft.protocol {
                DraftProtocol::Rdp => fl!("ui-profile-port-rdp"),
                DraftProtocol::Ssh | DraftProtocol::Sftp => fl!("ui-profile-port-ssh"),
                DraftProtocol::WinRm => fl!("ui-profile-port-winrm"),
                DraftProtocol::Vnc => fl!("ui-profile-port-vnc"),
                DraftProtocol::Ftp => fl!("ui-profile-port-ftp"),
                DraftProtocol::Web => fl!("ui-profile-port-web"),
                // Not shown: a local shell and a Citrix application have no port.
                DraftProtocol::Telnet | DraftProtocol::Local | DraftProtocol::Citrix => {
                    fl!("ui-profile-port-telnet")
                }
            },
            draft.default_port().to_string(),
        ),
        ProfileField::StoreFrontUrl => (fl!("ui-profile-field-storefront-url"), String::new()),
        ProfileField::AppName => (fl!("ui-profile-field-app-name"), String::new()),
        ProfileField::IcaFile => (fl!("ui-profile-field-ica-file"), String::new()),
        ProfileField::WebPath => (
            fl!("ui-profile-field-web-path"),
            fl!("ui-profile-web-path-placeholder"),
        ),
        ProfileField::Username => (
            fl!("ui-profile-field-username"),
            match draft.protocol {
                DraftProtocol::Rdp => fl!("ui-profile-username-rdp-placeholder"),
                // Few VNC servers ask for one: said what it is for.
                DraftProtocol::Vnc => fl!("ui-profile-username-vnc-placeholder"),
                _ => fl!("ui-profile-optional"),
            },
        ),
        ProfileField::Domain => (
            fl!("ui-profile-field-domain"),
            fl!("ui-profile-domain-placeholder"),
        ),
        ProfileField::KeyPath | ProfileField::CertificatePath => ssh_file_texts(field),
        ProfileField::FixedWidth => (fl!("ui-profile-resolution-width"), String::new()),
        ProfileField::FixedHeight => (fl!("ui-profile-resolution-height"), String::new()),
        ProfileField::ResizeDelay => (fl!("ui-profile-resize-delay"), String::new()),
        ProfileField::VaultEntry => (
            fl!("ui-profile-field-vault-entry"),
            fl!("ui-profile-vault-entry-placeholder"),
        ),
        ProfileField::SocksPort | ProfileField::RemoteBindPort | ProfileField::RemoteLocalPort => {
            (forward_port_label(field), PORT_OFF.to_string())
        }
        ProfileField::LocalForwards => (fl!("ui-profile-local-forwards-title"), String::new()),
        ProfileField::LocalTunnelPort => (fl!("ui-profile-tunnel-port-manual"), String::new()),
        ProfileField::RdGateway => (
            fl!("ui-profile-field-rd-gateway"),
            fl!("ui-profile-rd-gateway-placeholder"),
        ),
        ProfileField::LocalProgram => (
            fl!("ui-profile-local-executable"),
            fl!("ui-profile-local-default-shell"),
        ),
        ProfileField::LocalArguments => (fl!("ui-profile-local-arguments"), String::new()),
        ProfileField::WorkingDirectory => (
            fl!("ui-profile-local-working-directory"),
            fl!("ui-profile-optional"),
        ),
        ProfileField::Tags => (
            fl!("ui-profile-field-tags"),
            fl!("ui-profile-tags-placeholder"),
        ),
        ProfileField::MacAddress => (
            fl!("ui-profile-field-mac-address"),
            fl!("ui-profile-mac-address-placeholder"),
        ),
        ProfileField::ProxyHost
        | ProfileField::ProxyPort
        | ProfileField::ProxyUsername
        | ProfileField::ProxyPassword => crate::proxy_form::field_text(field),
    };
    let placeholder = shown.unwrap_or(placeholder);
    let inherited = match field {
        ProfileField::Username => Some(InheritedField::Username),
        ProfileField::Port => Some(InheritedField::Port),
        _ => None,
    };
    column![
        dialog_parts::label(label),
        styles::field(&placeholder, draft.value(field))
            .style(styles::text_input)
            .id(profile_field_id(field))
            .on_input(move |value| Message::App(AppMessage::ProfileField { field, value }))
            .on_submit(Message::SaveProfileForm),
    ]
    .extend(inherited.and_then(|field| from_folder_hint(draft, field)))
    .spacing(spacing::XS)
    .into()
}

/// Says that the value of `field` was taken from its folder's defaults, while the user has
/// not changed it.
fn from_folder_hint<'a>(
    draft: &ProfileDraft,
    field: InheritedField,
) -> Option<Element<'a, Message>> {
    draft.inherited_from(field).map(|folder| {
        dialog_parts::hint(fl!("ui-profile-from-folder", folder = server_text(folder))).into()
    })
}

/// The label and the placeholder of the key file or the certificate file field.
fn ssh_file_texts(field: ProfileField) -> (String, String) {
    let label = if field == ProfileField::CertificatePath {
        fl!("ui-profile-field-certificate")
    } else {
        fl!("ui-profile-field-key")
    };
    (label, fl!("ui-profile-optional"))
}

/// The SSH key field, with the C# "Browse..." button beside it.
fn key_field(draft: &ProfileDraft) -> Element<'_, Message> {
    let field = ProfileField::KeyPath;
    column![
        dialog_parts::label(fl!("ui-profile-field-key")),
        row![
            styles::field(&fl!("ui-profile-optional"), draft.value(field))
                .style(styles::text_input)
                .id(profile_field_id(field))
                .on_input(move |value| Message::App(AppMessage::ProfileField { field, value }))
                .on_submit(Message::SaveProfileForm),
            button(text(fl!("ui-profile-browse-button")))
                .padding(crate::tokens::BUTTON_PADDING)
                .style(styles::secondary)
                .on_press(Message::BrowseKeyFile),
        ]
        .spacing(spacing::SM)
        .align_y(iced::Alignment::Center),
    ]
    .extend(from_folder_hint(draft, InheritedField::KeyPath))
    .spacing(spacing::XS)
    .into()
}

/// The SSH user certificate field, with "Browse..." beside it, what the field is for, what
/// the certificate the form would offer is worth, and, with no key file named, that a
/// certificate is used only together with one.
fn certificate_field<'a>(draft: &'a ProfileDraft, forms: &Forms<'a>) -> Element<'a, Message> {
    let field = ProfileField::CertificatePath;
    let mut shown = column![
        dialog_parts::label(fl!("ui-profile-field-certificate")),
        row![
            styles::field(&fl!("ui-profile-optional"), draft.value(field))
                .style(styles::text_input)
                .id(profile_field_id(field))
                .on_input(move |value| Message::App(AppMessage::ProfileField { field, value }))
                .on_submit(Message::SaveProfileForm),
            button(text(fl!("ui-profile-browse-button")))
                .padding(crate::tokens::BUTTON_PADDING)
                .style(styles::secondary)
                .on_press(Message::BrowseCertificateFile),
        ]
        .spacing(spacing::SM)
        .align_y(iced::Alignment::Center),
        dialog_parts::hint(fl!("ui-profile-certificate-hint")),
    ]
    .spacing(spacing::XS);
    shown = shown.extend(certificate_notes(
        draft.value(ProfileField::KeyPath),
        draft.value(field),
        forms,
        false,
    ));
    shown.into()
}

/// What is said under a certificate field: that a certificate needs a key file, and what the
/// certificate found is worth, when the chip asked is about this form (`gateway` or not).
fn certificate_notes<'a>(
    key: &str,
    certificate: &str,
    forms: &Forms<'a>,
    gateway: bool,
) -> Vec<Element<'a, Message>> {
    let mut notes: Vec<Element<'a, Message>> = Vec::new();
    if key.trim().is_empty() && !certificate.trim().is_empty() {
        notes.push(dialog_parts::hint(fl!("ui-profile-certificate-needs-key")).into());
    }
    let (chip, for_gateway) = forms.certificate_chip;
    if for_gateway == gateway
        && let Some(chip) = crate::certificate_view::view(chip)
    {
        notes.push(chip);
    }
    notes
}

/// The open dialog of the profile form's SSH user certificate, held by the window, in
/// `~/.ssh`: the `.pub` files first, then every file. The path picked fills the field;
/// nothing when none is picked.
fn pick_certificate_file(main: Option<window::Id>) -> Task<Message> {
    let dialog = || {
        let mut dialog = crate::file_dialog::FileDialog::new()
            .set_title(fl!("ui-profile-browse-certificate-title"))
            .add_filter(fl!("ui-profile-browse-certificate-pub"), &["pub"])
            .add_filter(fl!("ui-profile-browse-certificate-all"), &["*"]);
        if let Some(folder) = paths::home_dir()
            .map(|home| home.join(paths::OPENSSH_FOLDER))
            .filter(|folder| folder.is_dir())
        {
            dialog = dialog.set_directory(folder);
        }
        dialog
    };
    main_window_task(main).then(move |id| {
        let pick = match id {
            Some(id) => window::run(id, move |window| dialog().set_parent(window).pick_file()),
            None => Task::done(dialog().pick_file()),
        };
        pick.then(|pick| {
            Task::future(pick).then(|picked| match picked {
                Ok(Some(path)) => Task::done(Message::App(AppMessage::ProfileField {
                    field: ProfileField::CertificatePath,
                    value: path.display().to_string(),
                })),
                Ok(None) => Task::none(),
                Err(unavailable) => Task::done(crate::file_dialog::failed(&unavailable)),
            })
        })
    })
}

/// The open dialog of the profile form's SSH key, held by the window, in `~/.ssh`: every
/// file first, since an OpenSSH key has no extension, then the C# `.ppk` and `.pem`. The
/// path picked fills the field; nothing when none is picked.
fn pick_key_file(main: Option<window::Id>) -> Task<Message> {
    let dialog = || {
        let mut dialog = crate::file_dialog::FileDialog::new()
            .set_title(fl!("ui-profile-browse-key-title"))
            .add_filter(fl!("ui-profile-browse-key-all"), &["*"])
            .add_filter(fl!("ui-profile-browse-key-ppk"), &["ppk"])
            .add_filter(fl!("ui-profile-browse-key-pem"), &["pem"]);
        if let Some(folder) = paths::home_dir()
            .map(|home| home.join(paths::OPENSSH_FOLDER))
            .filter(|folder| folder.is_dir())
        {
            dialog = dialog.set_directory(folder);
        }
        dialog
    };
    main_window_task(main).then(move |id| {
        let pick = match id {
            Some(id) => window::run(id, move |window| dialog().set_parent(window).pick_file()),
            None => Task::done(dialog().pick_file()),
        };
        pick.then(|pick| {
            Task::future(pick).then(|picked| match picked {
                Ok(Some(path)) => Task::done(Message::App(AppMessage::ProfileField {
                    field: ProfileField::KeyPath,
                    value: path.display().to_string(),
                })),
                Ok(None) => Task::none(),
                Err(unavailable) => Task::done(crate::file_dialog::failed(&unavailable)),
            })
        })
    })
}

/// A box to tick, sending `toggle`.
fn toggle_box<'a>(
    draft: &ProfileDraft,
    toggle: ProfileToggle,
    label: String,
) -> Element<'a, Message> {
    checkbox(draft.is_on(toggle))
        .style(styles::checkbox)
        .label(label)
        .on_toggle(move |on| Message::App(AppMessage::ProfileToggle { toggle, on }))
        .into()
}

/// The C# hint under `toggle`, for the boxes the C# dialog explains.
fn toggle_hint(toggle: ProfileToggle) -> Option<String> {
    match toggle {
        ProfileToggle::UseSsl => Some(fl!("ui-profile-use-ssl-hint")),
        ProfileToggle::SkipCertificateCheck => Some(fl!("ui-profile-skip-cert-hint")),
        ProfileToggle::Sso => Some(fl!("ui-profile-toggle-sso-hint")),
        ProfileToggle::X11Forwarding => Some(fl!("ui-profile-toggle-x11-hint")),
        _ => None,
    }
}

fn toggle_label(toggle: ProfileToggle) -> String {
    match toggle {
        ProfileToggle::RedirectClipboard => fl!("ui-profile-toggle-clipboard"),
        ProfileToggle::FollowDefaults => fl!("ui-profile-rdp-follow-defaults"),
        ProfileToggle::SeveralServers => fl!("ui-profile-toggle-several-servers"),
        ProfileToggle::StrictServerAuthentication => fl!("ui-profile-toggle-strict-server-auth"),
        ProfileToggle::AntiIdle => fl!("ui-profile-toggle-anti-idle"),
        ProfileToggle::AutoReconnect => fl!("ui-profile-toggle-auto-reconnect"),
        ProfileToggle::RedirectDrives => fl!("ui-profile-toggle-drives"),
        ProfileToggle::Nla => fl!("ui-profile-toggle-nla"),
        ProfileToggle::StoredCredential => fl!("ui-profile-winrm-identity-stored"),
        ProfileToggle::UseSsl => fl!("ui-profile-toggle-use-ssl"),
        ProfileToggle::SkipCertificateCheck => fl!("ui-profile-toggle-skip-cert"),
        ProfileToggle::ViewOnly => fl!("ui-profile-toggle-view-only"),
        ProfileToggle::AllowNoPassword => fl!("ui-profile-toggle-no-password"),
        ProfileToggle::RequireTls => fl!("ui-profile-toggle-require-tls"),
        ProfileToggle::DirectConnection => fl!("ui-profile-direct-connect"),
        ProfileToggle::AdminSession => fl!("ui-profile-toggle-admin"),
        ProfileToggle::ForwardAgent => fl!("ui-profile-toggle-forward-agent"),
        ProfileToggle::Compression => fl!("ui-profile-toggle-compression"),
        ProfileToggle::X11Forwarding => fl!("ui-profile-toggle-x11"),
        ProfileToggle::LegacyAlgorithms => fl!("ui-profile-toggle-legacy-algorithms"),
        ProfileToggle::Passive => fl!("ui-profile-toggle-passive"),
        ProfileToggle::Tls => fl!("ui-profile-toggle-ftps"),
        ProfileToggle::Seamless => fl!("ui-profile-toggle-seamless"),
        ProfileToggle::Sso => fl!("ui-profile-toggle-sso"),
        ProfileToggle::PlainHttp => fl!("ui-profile-web-use-http"),
        ProfileToggle::Favorite => fl!("ui-profile-toggle-favorite"),
        ProfileToggle::RunAsAdministrator => fl!("ui-profile-local-run-as-admin"),
        ProfileToggle::AutoTunnelPort => fl!("ui-profile-tunnel-port-auto-toggle"),
    }
}

/// The task running a gateway route test: each step, then its end.
fn route_test_task(run: u64, request: heimdall_app::route_test::RouteTestRequest) -> Task<Message> {
    // Started once the task runs, on the runtime.
    let events =
        stream::once(async move { heimdall_app::route_test::route_test_events(request) }).flatten();
    Task::stream(events).map(move |step| {
        Message::App(match step {
            Some(step) => AppMessage::RouteStep { run, step },
            None => AppMessage::RouteTestDone { run },
        })
    })
}

/// The words of the note templates, in the language shown.
fn note_labels() -> heimdall_app::notes::NoteLabels {
    heimdall_app::notes::NoteLabels {
        working_note: fl!("ui-notes-tpl-working-note"),
        notes: fl!("ui-notes-tpl-notes"),
        commands: fl!("ui-notes-tpl-commands"),
        next: fl!("ui-notes-tpl-next"),
        daily_note: fl!("ui-notes-tpl-daily-note"),
        focus: fl!("ui-notes-tpl-focus"),
        journal: fl!("ui-notes-tpl-journal"),
        follow_up: fl!("ui-notes-tpl-follow-up"),
        incident: fl!("ui-notes-tpl-incident"),
        incident_report: fl!("ui-notes-tpl-incident-report"),
        summary: fl!("ui-notes-tpl-summary"),
        impact: fl!("ui-notes-tpl-impact"),
        timeline: fl!("ui-notes-tpl-timeline"),
        incident_started: fl!("ui-notes-tpl-incident-started"),
        investigation: fl!("ui-notes-tpl-investigation"),
        actions: fl!("ui-notes-tpl-actions"),
        resolution: fl!("ui-notes-tpl-resolution"),
        procedure: fl!("ui-notes-tpl-procedure"),
        purpose: fl!("ui-notes-tpl-purpose"),
        scope: fl!("ui-notes-tpl-scope"),
        preconditions: fl!("ui-notes-tpl-preconditions"),
        steps: fl!("ui-notes-tpl-steps"),
        validation: fl!("ui-notes-tpl-validation"),
        rollback: fl!("ui-notes-tpl-rollback"),
        references: fl!("ui-notes-tpl-references"),
    }
}

/// The task asking what answers: an address, from the tree or the profile form, or the SSH
/// agents, for the form's chip.
fn probe_task(effect: Effect) -> Task<Message> {
    match effect {
        // Asked once: the keys first, then the agents, which ends the question.
        Effect::SurveyAgents(source, generation) => {
            Task::future(async move { heimdall_ssh::probe_agents(&source).await }).then(
                move |(found, keys)| {
                    Task::done(Message::App(AppMessage::AgentKeysListed(generation, keys))).chain(
                        Task::done(Message::App(AppMessage::AgentsSurveyed(generation, found))),
                    )
                },
            )
        }
        Effect::InspectCertificate {
            generation,
            key,
            certificate,
            user,
        } => Task::perform(
            heimdall_app::certificate_notice::inspect_off_thread(key, certificate, user),
            move |inspection| {
                Message::App(AppMessage::CertificateInspected {
                    generation,
                    inspection,
                })
            },
        ),
        Effect::WakeOnLan(mac) => Task::perform(heimdall_app::wake_on_lan::send(mac), |sent| {
            Message::App(AppMessage::ProfileMenu(ProfileMenuMessage::WakeOnLanSent(
                sent.map_err(|error| error.to_string()),
            )))
        }),
        Effect::TestReachability { host, port } => Task::perform(
            heimdall_app::reachability::test_from_tree(host.clone(), port),
            move |result| {
                Message::App(AppMessage::ProfileMenu(ProfileMenuMessage::Tested {
                    host: host.clone(),
                    port,
                    result,
                }))
            },
        ),
        Effect::TestAddress {
            test,
            host,
            port,
            ssh,
            cancel,
        } => Task::perform(
            heimdall_app::reachability::test(host, port, ssh, cancel),
            move |result| Message::App(AppMessage::AddressTested { test, result }),
        ),
        _ => Task::none(),
    }
}

/// A gateway in a list: "Name (host:port)", as the C# combo shows one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GatewayChoice {
    id: ProfileId,
    label: String,
}

impl std::fmt::Display for GatewayChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

fn gateway_choice(gateway: &SshGateway) -> GatewayChoice {
    GatewayChoice {
        id: gateway.id.clone(),
        label: format!(
            "{} ({})",
            server_text(&gateway.name),
            display_address(&server_text(&gateway.host), gateway.port)
        ),
    }
}

/// A session's gateway routing, as the C# Network tab: connect directly, or through a
/// gateway chosen, added or edited here, and the connection path that makes; for RDP, then
/// the RD Gateway.
fn network_section<'a>(
    draft: &'a ProfileDraft,
    gateways: &'a [SshGateway],
) -> Element<'a, Message> {
    let direct = draft.is_on(ProfileToggle::DirectConnection);
    let mut section_column = column![
        section(
            fl!("ui-profile-gateway-routing"),
            Some(fl!("ui-profile-gateway-routing-desc"))
        ),
        toggle_box(
            draft,
            ProfileToggle::DirectConnection,
            fl!("ui-profile-direct-connect")
        ),
    ]
    .spacing(spacing::MD);
    if gateways.is_empty() {
        section_column = section_column
            .push(dialog_parts::hint(fl!("ui-gateway-list-empty")))
            .push(dialog_parts::hint(fl!("ui-gateway-empty-hint")));
    }
    let routed = draft.routed_gateway();
    if direct {
        section_column =
            section_column.push(dialog_parts::hint(fl!("ui-profile-gateway-direct-hint")));
    } else {
        let choices: Vec<GatewayChoice> = gateways.iter().map(gateway_choice).collect();
        let selected = draft
            .gateway
            .as_ref()
            .and_then(|id| choices.iter().find(|choice| choice.id == *id).cloned());
        section_column = section_column.push(
            row![
                pick_list(choices, selected, |choice: GatewayChoice| {
                    Message::App(AppMessage::ChooseGateway(choice.id))
                })
                .style(styles::pick_list)
                .menu_style(styles::menu)
                .width(Length::Fill),
                button(text(fl!("ui-gateway-add")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press(Message::App(AppMessage::NewGateway)),
            ]
            .spacing(spacing::SM),
        );
        section_column = section_column.extend(from_folder_hint(draft, InheritedField::Gateway));
        section_column = section_column.push(dialog_parts::hint(if routed.is_some() {
            fl!("ui-profile-gateway-explain-tunnel")
        } else {
            fl!("ui-profile-gateway-explain-direct")
        }));
    }
    if let Some(id) = routed.filter(|id| gateways.iter().any(|known| known.id == *id)) {
        section_column = section_column.push(
            button(text(fl!("ui-profile-edit-gateway")).size(font_size::CAPTION))
                .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                .style(styles::secondary)
                .on_press(Message::App(AppMessage::EditGateway(id))),
        );
    }
    section_column = section_column.push(dialog_parts::card(crate::connection_path::card(
        draft, gateways,
    )));
    // Said where the SSL box was, as the C# dialog says it; HTTPS asked for, then a gateway
    // chosen, is said to be off.
    if draft.protocol == DraftProtocol::WinRm && draft.routed_gateway().is_some() {
        section_column =
            section_column.push(dialog_parts::hint(fl!("ui-profile-winrm-gateway-http")));
        if draft.is_on(ProfileToggle::UseSsl) {
            section_column = section_column.push(
                text(fl!("ui-profile-winrm-https-off-by-gateway"))
                    .size(font_size::CAPTION)
                    .style(styles::warning_text),
            );
        }
    }
    // Said where the tunnel port card is for the others: a web console's tunnel takes a
    // port the system picks, and the browser names it rather than the console.
    if draft.protocol == DraftProtocol::Web && draft.routed_gateway().is_some() {
        section_column = section_column.push(crate::web_form::gateway_hint());
    }
    if draft.shows(ProfileField::LocalTunnelPort) {
        section_column = tunnel_port_card(draft, section_column);
    }
    if draft.shows(ProfileField::SocksPort) {
        section_column = forward_cards(draft, section_column);
    }
    // After the SSH gateway, as the C# Network tab asks it.
    if draft.shows(ProfileField::RdGateway) {
        section_column = section_column.push(crate::rdp_options::rd_gateway(
            draft,
            form_field(draft, ProfileField::RdGateway),
        ));
    }
    section_column.into()
}

/// The C# "Local tunnel port" card, shown only through a gateway: "Choose the tunnel port
/// automatically", then the port, which can be typed only once that box is cleared. Said
/// under it: which sessions use it, a session in a tab opening none, and that a port taken
/// gives way to one the system chooses.
fn tunnel_port_card<'a>(
    draft: &'a ProfileDraft,
    column: Column<'a, Message>,
) -> Column<'a, Message> {
    let field = ProfileField::LocalTunnelPort;
    let automatic = draft.is_on(ProfileToggle::AutoTunnelPort);
    let mut input = styles::field("", draft.value(field))
        .style(styles::text_input)
        .id(profile_field_id(field));
    if !automatic {
        input = input
            .on_input(move |value| Message::App(AppMessage::ProfileField { field, value }))
            .on_submit(Message::SaveProfileForm);
    }
    let mut column = column
        .push(section(
            fl!("ui-profile-tunnel-port-title"),
            Some(fl!("ui-profile-tunnel-port-desc")),
        ))
        .push(toggle_box(
            draft,
            ProfileToggle::AutoTunnelPort,
            toggle_label(ProfileToggle::AutoTunnelPort),
        ));
    if automatic {
        column = column.push(
            text(fl!(
                "ui-profile-tunnel-port-auto",
                port = draft.value(field).to_owned()
            ))
            .size(font_size::CAPTION),
        );
    }
    column = column.push(
        container(
            column![
                dialog_parts::label(fl!("ui-profile-tunnel-port-manual")),
                input
            ]
            .spacing(spacing::XS),
        )
        .width(PORT_FIELD_WIDTH),
    );
    // A session in a tab carries its channel inside the application: only the program
    // started on this computer listens on the port.
    match draft.protocol {
        DraftProtocol::Ssh | DraftProtocol::Sftp => {
            column = column.push(dialog_parts::hint(fl!("ui-profile-tunnel-port-ssh-hint")));
        }
        DraftProtocol::Rdp => {
            column = column.push(dialog_parts::hint(fl!("ui-profile-tunnel-port-rdp-hint")));
        }
        _ => {}
    }
    if !automatic {
        column = column.push(dialog_parts::hint(fl!("ui-profile-tunnel-port-busy-hint")));
    }
    column
}

/// A port typed in a forward's field, when it opens one.
fn typed_port(typed: &str) -> Option<u16> {
    typed.trim().parse::<u16>().ok().filter(|port| *port != 0)
}

/// The C# SOCKS5 and remote forwarding cards, shown only through a gateway: each port's
/// field and, under it, what it opens.
fn forward_cards<'a>(draft: &'a ProfileDraft, column: Column<'a, Message>) -> Column<'a, Message> {
    let port_field =
        |field: ProfileField| container(form_field(draft, field)).width(PORT_FIELD_WIDTH);
    let listening = typed_port(&draft.socks_port).map_or_else(
        || fl!("ui-profile-socks-off"),
        |port| display_address(LOOPBACK, port),
    );
    let route = typed_port(&draft.remote_bind_port).map_or_else(
        || fl!("ui-profile-socks-off"),
        |remote| {
            let local = typed_port(&draft.remote_local_port).unwrap_or(remote);
            fl!(
                "ui-profile-remote-route",
                remote = remote.to_string(),
                local = local.to_string()
            )
        },
    );
    column
        .push(section(
            fl!("ui-profile-socks-title"),
            Some(fl!("ui-profile-socks-desc")),
        ))
        .push(port_field(ProfileField::SocksPort))
        .push(text(listening).size(font_size::CAPTION))
        .push(section(
            fl!("ui-profile-remote-title"),
            Some(fl!("ui-profile-remote-desc")),
        ))
        .push(
            row![
                port_field(ProfileField::RemoteBindPort),
                port_field(ProfileField::RemoteLocalPort),
            ]
            .spacing(spacing::SM),
        )
        .push(dialog_parts::hint(fl!("ui-profile-remote-local-hint")))
        .push(text(route).size(font_size::CAPTION))
}

/// The C# gateway dialog: name, host, port, username, key, password, parent gateway.
fn gateway_dialog<'a>(
    draft: &'a GatewayDraft,
    error: Option<DraftError>,
    forms: &Forms<'a>,
    room: f32,
) -> Element<'a, Message> {
    let title = if draft.editing.is_some() {
        fl!("ui-gateway-edit-title")
    } else {
        fl!("ui-gateway-add-title")
    };
    let mut form = Column::new().spacing(spacing::SM);
    for field in GATEWAY_FIELDS {
        let label = match field {
            ProfileField::Name => fl!("ui-gateway-field-name"),
            ProfileField::Host => fl!("ui-gateway-field-host"),
            ProfileField::Port => fl!("ui-gateway-field-port"),
            ProfileField::Username => fl!("ui-gateway-field-username"),
            ProfileField::CertificatePath => fl!("ui-gateway-field-certificate"),
            _ => fl!("ui-gateway-field-key"),
        };
        let input = styles::field("", draft.value(field))
            .style(styles::text_input)
            .id(gateway_field_id(field))
            .on_input(move |value| Message::App(AppMessage::GatewayField { field, value }))
            .on_submit(Message::SaveGatewayForm);
        // The key file, "Browse..." beside it, as the C# gateway dialog
        // (`GatewayDialog.xaml:81-89`).
        let input: Element<'a, Message> = if field == ProfileField::KeyPath {
            row![
                input,
                crate::browse::browse_button(crate::browse::BrowseTarget::GatewayKey)
            ]
            .spacing(spacing::SM)
            .align_y(iced::Alignment::Center)
            .into()
        } else if field == ProfileField::CertificatePath {
            row![
                input,
                crate::browse::browse_button(crate::browse::BrowseTarget::GatewayCertificate)
            ]
            .spacing(spacing::SM)
            .align_y(iced::Alignment::Center)
            .into()
        } else {
            input.into()
        };
        let mut entry = column![dialog_parts::dialog_label(label), input].spacing(spacing::XS);
        if field == ProfileField::CertificatePath {
            entry = entry.push(dialog_parts::hint(fl!("ui-profile-certificate-hint")));
            entry = entry.extend(certificate_notes(
                draft.value(ProfileField::KeyPath),
                draft.value(field),
                forms,
                true,
            ));
        }
        form = form.push(entry);
    }
    form = form
        .push(gateway_password(draft, forms))
        .push(passphrase_field(
            &Passphrase {
                saved: draft.passphrase == SavedSecret::Saved,
                typed: forms.gateway_passphrase,
                on_input: Message::GatewayPassphrase,
                submit: Message::SaveGatewayForm,
                clear: AppMessage::ClearGatewayPassphrase,
                id: "gateway-passphrase",
            },
            forms,
        ))
        .push(gateway_agent_key(draft, forms))
        .push(crate::crypto_policy_view::gateway(&draft.crypto))
        .push(parent_gateway(draft, forms))
        .push(crate::proxy_form::card(
            &draft.proxy,
            crate::proxy_form::Place::Gateway,
            forms.passwords.blocked(),
        ))
        .push(host_key_fingerprint(draft))
        .push(crate::route_test_view::card(draft, forms.gateways));
    if let Some(error) = error {
        form = form.push(dialog_parts::error(texts::draft_error(error)));
    }
    // What is tested is what is saved: not while the test runs.
    let testing = matches!(
        draft.route_test,
        heimdall_app::gateway_draft::RouteTest::Running(_)
    );
    // Scrolled when the window is lower than the form, its title and buttons kept in view.
    let form = container(styles::scroll(container(form).padding(iced::Padding {
        right: styles::SCROLLBAR_WIDTH,
        ..iced::Padding::ZERO
    })))
    .max_height(gateway_body_height(room));
    dialog_parts::form(
        dialog_parts::title(title),
        form,
        dialog_parts::buttons([
            dialog_parts::cancel(),
            dialog_parts::confirm(
                fl!("ui-profile-save-button"),
                (!testing).then_some(Message::SaveGatewayForm),
            ),
        ]),
    )
}

/// The "Agent key" list of a form signing in with SSH, under `label`.
fn agent_key_list<'a>(
    label: iced::widget::Text<'a>,
    chosen: Option<&'a str>,
    forwarding: bool,
    forms: &Forms<'a>,
) -> Element<'a, Message> {
    crate::agent_key_view::view(crate::agent_key_view::AgentKeyList {
        label,
        keys: forms.agent_keys,
        chosen,
        asking: *forms.agent_chip == heimdall_app::AgentChip::Surveying,
        forwarding,
    })
}

/// The gateway dialog's "Agent key" list. A gateway forwards no agent.
fn gateway_agent_key<'a>(draft: &'a GatewayDraft, forms: &Forms<'a>) -> Element<'a, Message> {
    agent_key_list(
        dialog_parts::dialog_label(fl!("ui-gateway-field-agent-key")),
        draft.agent_key.as_deref(),
        false,
        forms,
    )
}

/// What an SSH profile form says of the SSH agents: the chip, then the "Agent key" list.
fn agent_fields<'a>(draft: &'a ProfileDraft, forms: &Forms<'a>) -> Column<'a, Message> {
    let mut fields = Column::new().spacing(spacing::MD);
    if let Some(chip) = crate::agent_chip_view::view(forms.agent_chip) {
        fields = fields.push(chip);
    }
    fields.push(agent_key_list(
        dialog_parts::label(fl!("ui-agent-key-label")),
        draft.agent_key.as_deref(),
        draft.is_on(ProfileToggle::ForwardAgent),
        forms,
    ))
}

/// The height the gateway form may take in a window `room` high: what the window leaves once
/// the card's margins and padding, the title and the buttons are kept.
fn gateway_body_height(room: f32) -> f32 {
    (room - 4.0 * spacing::LG - GATEWAY_DIALOG_CHROME_HEIGHT).max(GATEWAY_BODY_MIN_HEIGHT)
}

/// The gateway's password, as the session form's: an empty field, "Password saved" and
/// Clear, then the C# hint.
fn gateway_password<'a>(draft: &GatewayDraft, forms: &Forms<'a>) -> Column<'a, Message> {
    let mut form = Column::new().spacing(spacing::SM);
    let mut password = styles::field("", forms.gateway_password)
        .style(styles::text_input)
        .id(gateway_field_id(ProfileField::Domain))
        .secure(true);
    if forms.passwords == PasswordStore::Ready {
        password = password
            .on_input(Message::GatewayPassword)
            .on_submit(Message::SaveGatewayForm);
    }
    form = form.push(
        column![
            dialog_parts::dialog_label(fl!("ui-gateway-field-password")),
            password
        ]
        .spacing(spacing::XS),
    );
    match forms.passwords {
        PasswordStore::Ready if draft.password_saved => {
            form = form.push(
                row![
                    text(fl!("ui-profile-password-saved")).size(font_size::CAPTION),
                    button(text(fl!("ui-profile-password-clear")).size(font_size::CAPTION))
                        .style(styles::subtle)
                        .on_press(Message::App(AppMessage::ClearGatewayPassword)),
                ]
                .spacing(spacing::SM)
                .align_y(iced::Alignment::Center),
            );
        }
        PasswordStore::Ready => {}
        PasswordStore::VaultLocked => {
            form = form.push(text(fl!("ui-profile-password-locked")).size(font_size::CAPTION));
        }
        PasswordStore::None => {
            form = form.push(text(fl!("ui-profile-password-no-store")).size(font_size::CAPTION));
        }
    }
    form = form.push(dialog_parts::hint(fl!("ui-gateway-password-hint")));
    form
}

/// A key passphrase field, of the profile form or of the gateway dialog.
struct Passphrase<'a> {
    /// A passphrase is saved.
    saved: bool,
    /// What is typed.
    typed: &'a str,
    /// What typing sends.
    on_input: fn(String) -> Message,
    /// What Enter sends.
    submit: Message,
    /// What clearing the saved one sends.
    clear: AppMessage,
    /// The field's widget identifier.
    id: &'static str,
}

/// The passphrase of the key file, as the C# dialog shows it: an empty field whatever is
/// saved, "Passphrase saved" and a button to remove it when one is, then the C# hint.
fn passphrase_field<'a>(passphrase: &Passphrase<'a>, forms: &Forms<'a>) -> Column<'a, Message> {
    let mut input = styles::field("", passphrase.typed)
        .style(styles::text_input)
        .id(iced::widget::Id::new(passphrase.id))
        .secure(true);
    if forms.passwords == PasswordStore::Ready {
        input = input
            .on_input(passphrase.on_input)
            .on_submit(passphrase.submit.clone());
    }
    let mut field = column![
        dialog_parts::label(fl!("ui-profile-field-passphrase")),
        input
    ]
    .spacing(spacing::XS);
    match forms.passwords {
        PasswordStore::Ready if passphrase.saved => {
            field = field.push(
                row![
                    text(fl!("ui-profile-passphrase-saved")).size(font_size::CAPTION),
                    styles::tip(
                        button(text(fl!("ui-profile-password-clear")).size(font_size::CAPTION))
                            .style(styles::subtle)
                            .on_press(Message::App(passphrase.clear.clone())),
                        text(fl!("ui-profile-passphrase-clear-tooltip")).size(font_size::CAPTION),
                        tooltip::Position::Top,
                    )
                    .padding(styles::TOOLTIP_PADDING)
                    .style(styles::tooltip),
                ]
                .spacing(spacing::SM)
                .align_y(iced::Alignment::Center),
            );
        }
        PasswordStore::Ready => {}
        PasswordStore::VaultLocked => {
            field = field.push(text(fl!("ui-profile-password-locked")).size(font_size::CAPTION));
        }
        PasswordStore::None => {
            field = field.push(text(fl!("ui-profile-password-no-store")).size(font_size::CAPTION));
        }
    }
    field.push(dialog_parts::hint(fl!("ui-profile-passphrase-hint")))
}

/// What is typed into a secret field, taken out of the window; `None` when nothing is.
fn typed_secret(field: &mut Zeroizing<String>) -> Option<Secret> {
    let typed = std::mem::take(&mut **field);
    (!typed.is_empty()).then(|| Secret::new(typed))
}

/// The gateway this one is reached through: none, or a saved gateway the C#
/// `GatewayParentEligibility` offers, neither itself nor one reached through it, nor one
/// making a chain too deep to connect; the parent it has stays offered.
fn parent_gateway<'a>(draft: &GatewayDraft, forms: &Forms<'a>) -> Element<'a, Message> {
    let mut form = Column::new();
    let mut parents = vec![ParentChoice::None];
    parents.extend(
        heimdall_core::gateway_parents::parent_options(forms.gateways, draft.editing.as_ref())
            .into_iter()
            .map(|gateway| ParentChoice::Gateway(gateway_choice(gateway))),
    );
    let selected = parents
        .iter()
        .find(|choice| match (choice, &draft.parent) {
            (ParentChoice::None, None) => true,
            (ParentChoice::Gateway(gateway), Some(parent)) => gateway.id == *parent,
            _ => false,
        })
        .cloned();
    form = form.push(
        column![
            text(fl!("ui-gateway-field-parent")).size(font_size::CAPTION),
            pick_list(parents, selected, |choice| {
                Message::App(AppMessage::ChooseParentGateway(match choice {
                    ParentChoice::None => None,
                    ParentChoice::Gateway(gateway) => Some(gateway.id),
                }))
            })
            .style(styles::pick_list)
            .menu_style(styles::menu)
            .width(Length::Fill),
        ]
        .spacing(spacing::XS),
    );
    form.into()
}

/// The fingerprint the gateway's host key is trusted by, under the parent and read only as
/// in the C# dialog (`GatewayDialog.xaml:176-186`, `IsReadOnly`, `OneWay`), then its hint:
/// the pin of the gateway's host and port, or the key recorded for them. A field without an
/// input message, which iced still lets the user select and copy from.
fn host_key_fingerprint(draft: &GatewayDraft) -> Element<'_, Message> {
    column![
        dialog_parts::dialog_label(fl!("ui-gateway-field-host-key-fingerprint")),
        styles::field("", &draft.trusted_fingerprint)
            .style(styles::text_input)
            .id(iced::widget::Id::new("gateway-host-key-fingerprint")),
        dialog_parts::hint(fl!("ui-gateway-host-key-fingerprint-hint")),
    ]
    .spacing(spacing::XS)
    .into()
}

fn gateway_field_id(field: ProfileField) -> iced::widget::Id {
    iced::widget::Id::from(format!("gateway-{field:?}"))
}

/// A choice of parent gateway: none, which the C# list lacks, or a gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParentChoice {
    None,
    Gateway(GatewayChoice),
}

impl std::fmt::Display for ParentChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str(&fl!("ui-gateway-parent-none")),
            Self::Gateway(gateway) => gateway.fmt(f),
        }
    }
}

/// The `WinRM` identity, as the C# Identity list names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WinRmIdentity {
    /// The Windows account running Heimdall.
    Current,
    /// An account named in the profile.
    Stored,
}

impl std::fmt::Display for WinRmIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self {
            Self::Current => fl!("ui-profile-winrm-identity-current"),
            Self::Stored => fl!("ui-profile-winrm-identity-stored"),
        })
    }
}

/// The protocol's credentials, as its C# card: title, account fields, password.
fn credentials_section<'a>(draft: &'a ProfileDraft, forms: &Forms<'a>) -> Column<'a, Message> {
    let mut form = Column::new().spacing(spacing::MD);
    let credentials = match draft.protocol {
        DraftProtocol::Rdp => Some((
            fl!("ui-profile-credentials-rdp"),
            Some(fl!("ui-profile-credentials-rdp-desc")),
        )),
        DraftProtocol::Ssh | DraftProtocol::Sftp => Some((
            fl!("ui-profile-credentials-ssh"),
            Some(fl!("ui-profile-credentials-ssh-desc")),
        )),
        DraftProtocol::WinRm => Some((
            fl!("ui-profile-credentials-winrm"),
            Some(fl!("ui-profile-credentials-winrm-desc")),
        )),
        DraftProtocol::Vnc => Some((
            fl!("ui-profile-credentials-vnc"),
            Some(fl!("ui-profile-credentials-vnc-desc")),
        )),
        DraftProtocol::Ftp => Some((
            fl!("ui-profile-credentials-ftp"),
            Some(fl!("ui-profile-credentials-ftp-desc")),
        )),
        DraftProtocol::Web => Some((
            fl!("ui-profile-credentials-web"),
            Some(fl!("ui-profile-credentials-web-desc")),
        )),
        DraftProtocol::Telnet | DraftProtocol::Local | DraftProtocol::Citrix => None,
    };
    if let Some((title, description)) = credentials {
        form = form.push(section(title, description));
    }
    if draft.protocol == DraftProtocol::WinRm {
        // As in C#: an Identity list, the current Windows identity by default.
        let selected = if draft.is_on(ProfileToggle::StoredCredential) {
            WinRmIdentity::Stored
        } else {
            WinRmIdentity::Current
        };
        form = form.push(
            column![
                dialog_parts::label(fl!("ui-profile-winrm-identity")),
                pick_list(
                    [WinRmIdentity::Current, WinRmIdentity::Stored],
                    Some(selected),
                    |identity| Message::App(AppMessage::ProfileToggle {
                        toggle: ProfileToggle::StoredCredential,
                        on: identity == WinRmIdentity::Stored,
                    }),
                )
                .style(styles::pick_list)
                .menu_style(styles::menu)
                .width(Length::Fill),
                // How the identity is proven, and what HTTP outside a domain needs, as the
                // C# dialog's hints.
                dialog_parts::hint(fl!("ui-profile-winrm-identity-hint")),
                dialog_parts::hint(fl!("ui-profile-winrm-trusted-hosts-hint")),
            ]
            .spacing(spacing::XS),
        );
    }
    for field in [ProfileField::Username, ProfileField::Domain] {
        if draft.shows(field) {
            form = form.push(form_field(draft, field));
        }
    }
    if draft.shows(ProfileField::KeyPath) {
        form = form.push(key_field(draft));
        if draft.shows(ProfileField::CertificatePath)
            && (!draft.value(ProfileField::KeyPath).trim().is_empty()
                || !draft.value(ProfileField::CertificatePath).trim().is_empty())
        {
            form = form.push(certificate_field(draft, forms));
        }
        if matches!(draft.protocol, DraftProtocol::Ssh | DraftProtocol::Sftp) {
            form = form.push(agent_fields(draft, forms));
        }
        if draft.protocol.has_key_file() {
            form = form.push(passphrase_field(
                &Passphrase {
                    saved: draft.passphrase == SavedSecret::Saved,
                    typed: forms.profile_passphrase,
                    on_input: Message::ProfilePassphrase,
                    submit: Message::SaveProfileForm,
                    clear: AppMessage::ClearPassphrase,
                    id: "profile-passphrase",
                },
                forms,
            ));
        }
    }
    if draft.protocol == DraftProtocol::Rdp {
        form = form.push(dialog_parts::hint(fl!("ui-profile-domain-hint")));
    }
    if draft.shows_password() {
        form = form.push(password_field(draft, forms));
        if draft.protocol == DraftProtocol::WinRm {
            // Optional here, unlike the C# dialog: without one, PowerShell asks.
            form = form.push(dialog_parts::hint(fl!("ui-profile-winrm-password-hint")));
        }
    }

    form
}

/// The C# Options tab: session logging, then the protocol's options, as its C# card; an
/// RDP form's monitors among `monitors`.
fn options_section<'a>(
    draft: &'a ProfileDraft,
    monitors: &[crate::rdp_options::Monitor],
    resize_delay: u32,
    sub_tab: RdpSubTab,
    local_forwards: &'a crate::local_forwards_editor::LocalForwardsEditor,
) -> Column<'a, Message> {
    let mut tab = Column::new().spacing(CARD_GAP);
    if draft.shows_session_logging() {
        tab = tab.push(dialog_parts::card(session_logging_choice(draft)));
    }
    for options in protocol_options(draft, monitors, resize_delay, sub_tab) {
        tab = tab.push(dialog_parts::card(options));
    }
    // A card of its own after the options, as the C# one.
    if draft.protocol == DraftProtocol::Ssh {
        tab = tab.push(dialog_parts::card(crate::post_connect_form::view(
            &draft.post_connect,
        )));
    }
    // The C# "Direct SSH local port forwards" box, a shell's own.
    if draft.shows(ProfileField::LocalForwards) {
        tab = tab.push(dialog_parts::card(
            local_forwards.view(draft.first_invalid_local_forward()),
        ));
    }
    tab
}

/// A line of caption size in the error colour: what a form says is wrong with an option.
fn error_caption<'a>(said: String) -> iced::widget::Text<'a> {
    text(said)
        .size(font_size::CAPTION)
        .style(styles::error_text)
}

/// The protocol's options, one element for each C# card of the tab, to be set on a card; an
/// RDP form's monitors among `monitors`, its wait after connecting left empty taking the
/// settings' `resize_delay`, its options under the pill sub-tab `sub_tab`.
fn protocol_options<'a>(
    draft: &'a ProfileDraft,
    monitors: &[crate::rdp_options::Monitor],
    resize_delay: u32,
    sub_tab: RdpSubTab,
) -> Vec<Element<'a, Message>> {
    let mut form: Vec<Element<'a, Message>> = Vec::new();
    let options = match draft.protocol {
        DraftProtocol::Rdp => Some((
            fl!("ui-profile-options-rdp"),
            fl!("ui-profile-options-rdp-desc"),
        )),
        DraftProtocol::Vnc => Some((
            fl!("ui-profile-options-vnc"),
            fl!("ui-profile-options-vnc-desc"),
        )),
        DraftProtocol::Telnet => Some((
            fl!("ui-profile-options-telnet"),
            fl!("ui-profile-options-telnet-desc"),
        )),
        DraftProtocol::Ftp => Some((
            fl!("ui-profile-options-ftp"),
            fl!("ui-profile-options-ftp-desc"),
        )),
        DraftProtocol::Ssh | DraftProtocol::Sftp => Some((
            fl!("ui-profile-options-ssh"),
            fl!("ui-profile-options-ssh-desc"),
        )),
        // Their own cards' titles.
        DraftProtocol::WinRm
        | DraftProtocol::Local
        | DraftProtocol::Citrix
        | DraftProtocol::Web => None,
    };
    if let Some((options, description)) = options {
        form.push(section(options, Some(description)));
    }
    if draft.protocol == DraftProtocol::Rdp {
        // As the C# card: the choice first; the profile's own options stay shown, those the
        // defaults decide greyed and said not to be the ones in effect; then the C# pill
        // sub-tabs.
        form.push(toggle_box(
            draft,
            ProfileToggle::FollowDefaults,
            toggle_label(ProfileToggle::FollowDefaults),
        ));
        if draft.is_on(ProfileToggle::FollowDefaults) {
            form.push(dialog_parts::hint(fl!("ui-profile-rdp-defaults-banner")).into());
            form.push(dialog_parts::hint(fl!("ui-profile-rdp-defaults-not-in-effect")).into());
        }
        form.push(rdp_sub_tabs(draft, monitors, resize_delay, sub_tab));
    }
    if draft.protocol == DraftProtocol::Ssh {
        form.push(ssh_mode_choice(draft));
    }
    if matches!(draft.protocol, DraftProtocol::Ssh | DraftProtocol::Sftp) {
        form.push(crate::crypto_policy_view::profile(draft));
    }
    for toggle in ProfileToggle::of(draft.protocol) {
        // The RDP groups draw their own boxes, in the C# tabs; the favourite mark is the
        // Info tab's, the WinRM transport the General tab's.
        // The "Crypto policy" list stands for the box of the old algorithms.
        let drawn_elsewhere = *toggle == ProfileToggle::StoredCredential
            || *toggle == ProfileToggle::LegacyAlgorithms
            || *toggle == ProfileToggle::Favorite
            || *toggle == ProfileToggle::PlainHttp
            || (draft.protocol == DraftProtocol::WinRm && WINRM_TRANSPORT.contains(toggle))
            || (draft.protocol == DraftProtocol::Rdp && crate::rdp_options::draws(*toggle));
        if !drawn_elsewhere && draft.shows_toggle(*toggle) {
            form.push(toggle_box(draft, *toggle, toggle_label(*toggle)));
            // What the box does, under it, as the C# dialog's hint.
            if let Some(hint) = toggle_hint(*toggle) {
                form.push(dialog_parts::hint(hint).into());
            }
        }
    }
    for warning in option_warnings(draft) {
        form.push(error_caption(warning).into());
    }
    if draft.protocol == DraftProtocol::Telnet {
        form.push(error_caption(fl!("ui-profile-telnet-warning")).into());
    }
    let mut cards: Vec<Element<'a, Message>> = Vec::new();
    if !form.is_empty() {
        cards.push(Column::with_children(form).spacing(spacing::MD).into());
    }
    // The cards of their own, after the options.
    match draft.protocol {
        DraftProtocol::Citrix => cards.push(crate::citrix_form::advanced(|field| {
            form_field(draft, field)
        })),
        DraftProtocol::Web => cards.push(crate::web_form::opening(draft)),
        DraftProtocol::Local => cards.push(crate::local_form::advanced(draft, |field| {
            form_field(draft, field)
        })),
        _ => {}
    }
    cards
}

/// The RDP options under the C# pill sub-tabs: their bar, then the sub-tab shown on a card.
fn rdp_sub_tabs<'a>(
    draft: &'a ProfileDraft,
    monitors: &[crate::rdp_options::Monitor],
    resize_delay: u32,
    shown: RdpSubTab,
) -> Element<'a, Message> {
    let bar = RdpSubTab::ALL.into_iter().fold(row![], |bar, tab| {
        let label = text(tab.label()).size(font_size::CAPTION);
        bar.push(
            button(if tab == shown {
                label.font(styles::SEMIBOLD)
            } else {
                label
            })
            .padding(SEGMENT_PADDING)
            .style(styles::segment(tab == shown))
            // As the C#: the whole tab control is disabled while the defaults decide.
            .on_press_maybe(
                (!draft.is_on(ProfileToggle::FollowDefaults)).then_some(Message::RdpSubTab(tab)),
            ),
        )
    });
    let page = match shown {
        RdpSubTab::DisplayAudio => {
            crate::rdp_options::display_audio(draft, monitors, move |field| {
                if field == ProfileField::ResizeDelay {
                    // The C# watermark: the settings' value, which empty takes.
                    let global = fl!("ui-profile-resize-delay-global", ms = resize_delay);
                    labelled_field(draft, field, Some(global))
                } else {
                    form_field(draft, field)
                }
            })
        }
        RdpSubTab::Devices => crate::rdp_options::devices(draft),
        RdpSubTab::Performance => crate::rdp_options::performance(draft),
        RdpSubTab::Behavior => crate::rdp_options::behavior(draft),
    };
    column![
        container(bar)
            .padding(SEGMENT_BAR_PADDING)
            .style(styles::segment_bar),
        container(page)
            .padding(spacing::MD)
            .width(Length::Fill)
            .style(styles::card),
    ]
    .spacing(spacing::MD)
    .into()
}

/// What the options chosen in `draft` weaken, each said under them: the legacy algorithms,
/// X11 forwarding, which lets the server's X clients reach this computer's display, agent
/// forwarding beside a chosen agent key, and NLA turned off.
fn option_warnings(draft: &ProfileDraft) -> Vec<String> {
    let mut warnings = Vec::new();
    // The level the connection will have, not the box: a strict one offers no old algorithm.
    if matches!(draft.protocol, DraftProtocol::Ssh | DraftProtocol::Sftp)
        && draft
            .crypto
            .effective(draft.is_on(ProfileToggle::LegacyAlgorithms))
            == Some(CryptoPolicy::Legacy)
    {
        warnings.push(fl!("ui-profile-legacy-algorithms-hint"));
    }
    if draft.warns_x11() {
        warnings.push(fl!("ui-profile-x11-warning"));
    }
    if draft.protocol == DraftProtocol::Ssh
        && draft.is_on(ProfileToggle::ForwardAgent)
        && draft.agent_key.is_some()
    {
        warnings.push(fl!("ui-agent-key-forwarding-warning"));
    }
    if draft.protocol == DraftProtocol::Rdp && !draft.is_on(ProfileToggle::Nla) {
        warnings.push(fl!("ui-profile-nla-off-hint"));
    }
    warnings
}

/// The profile form, as the C# server dialog: its title, the protocol, the tabs of
/// [`ProfileTab`] with the one shown, then where an imported profile came from, why the last
/// save was refused, Cancel and Save. Enter in a field saves.
fn profile_form<'a>(
    draft: &'a ProfileDraft,
    error: Option<DraftError>,
    forms: &Forms<'a>,
) -> Element<'a, Message> {
    if !draft.protocol_chosen {
        return protocol_picker();
    }
    let adding = draft.editing.is_none();
    let title = if adding {
        fl!("ui-profile-new-title")
    } else {
        fl!("ui-profile-edit-title")
    };
    let tabs = ProfileTab::of(draft.protocol);
    // A tab the protocol has not is shown as General.
    let shown = if tabs.contains(&forms.profile_tab) {
        forms.profile_tab
    } else {
        ProfileTab::General
    };
    let page: Element<'a, Message> = match shown {
        ProfileTab::General => general_tab(draft, forms).into(),
        ProfileTab::Options => options_section(
            draft,
            forms.monitors,
            forms.rdp_resize_delay,
            forms.rdp_sub_tab,
            forms.local_forwards,
        )
        .into(),
        ProfileTab::Network => crate::proxy_form::with_proxy(
            network_section(draft, forms.gateways),
            draft,
            forms.passwords.blocked(),
        ),
        ProfileTab::Info => info_tab(draft).into(),
    };
    // Once a save was refused, what is left to fix, as the C# counts it on each tab; a
    // refusal the form alone cannot see, a password with no account, until a field changes.
    let mut errors = if forms.profile_refused {
        draft.errors()
    } else {
        Vec::new()
    };
    if let Some(error) =
        error.filter(|error| !errors.iter().any(|known| known.field() == error.field()))
    {
        errors.push(error);
    }
    column![
        text(title).size(font_size::TITLE).font(styles::SEMIBOLD),
        protocol_line(draft.protocol, adding),
    ]
    .push(
        forms
            .lookup
            .as_ref()
            .map(|(id, target)| lookup_notice(id, target, forms.gateways)),
    )
    .extend([
        tab_control(&tabs, shown, page, &errors),
        form_footer(draft, error),
    ])
    .spacing(spacing::MD)
    .height(Length::Fill)
    .into()
}

/// The values a password lookup of an imported session sends, `gateway` named.
fn lookup_values(target: &LookupTarget, gateway: Option<&str>) -> String {
    let none = || fl!("ui-lookup-none");
    let user = target
        .user
        .as_deref()
        .map_or_else(none, heimdall_app::visible_text);
    let gateway = gateway.map_or_else(none, heimdall_app::visible_text);
    let port = target.port.to_string();
    fl!(
        "ui-lookup-values",
        title = heimdall_app::visible_text(&target.title),
        host = heimdall_app::visible_text(&target.host),
        port = port,
        user = user,
        gateway = gateway
    ) + &no_user_note(target).map_or_else(String::new, |note| format!("\n{note}"))
}

/// What a lookup says more of a session with no user name: the one the password manager
/// gives may go to the host too. A blank name is none, as the RDP connection takes it.
fn no_user_note(target: &LookupTarget) -> Option<String> {
    let named = target
        .user
        .as_deref()
        .is_some_and(|user| !user.trim().is_empty());
    (!named).then(|| fl!("ui-lookup-confirm-body-user"))
}

/// Under the editor's title, for a saved profile the password manager waits to be allowed
/// for: what it would send, and Allow.
/// The gateway on the way of `target`, named with its account and address as the tunnel
/// presets name it; its identifier when it is not saved.
fn lookup_gateway(target: &LookupTarget, gateways: &[SshGateway]) -> Option<String> {
    target.gateway.as_ref().map(|gateway| {
        gateways
            .iter()
            .find(|known| known.id == *gateway)
            .map_or_else(
                || server_text(gateway.as_str()),
                |known| crate::tunnels_view::choice(known).label,
            )
    })
}

fn lookup_notice<'a>(
    id: &ProfileId,
    target: &LookupTarget,
    gateways: &[SshGateway],
) -> Element<'a, Message> {
    let gateway = lookup_gateway(target, gateways);
    column![
        text(fl!("ui-lookup-notice")).style(styles::warning_text),
        text(lookup_values(target, gateway.as_deref())).size(font_size::CAPTION),
        button(text(fl!("ui-lookup-allow")).size(font_size::CAPTION))
            .style(styles::secondary)
            .on_press(Message::App(AppMessage::AllowCredentialLookup {
                id: id.clone(),
                shown: target.clone(),
            })),
    ]
    .spacing(spacing::XS)
    .into()
}

/// The protocol above the tabs, as the C# badge: its label, then the protocol's icon in the
/// accent and its name. In a new session it is a button back to the protocols.
fn protocol_line<'a>(protocol: DraftProtocol, adding: bool) -> Element<'a, Message> {
    let chip = row![
        icons::icon(
            Icon::of(protocol_kind(protocol)),
            Tint::Accent,
            icons::GLYPH_SIDE
        ),
        text(protocol_badge_name(protocol)).font(styles::SEMIBOLD),
    ]
    .spacing(spacing::XS)
    .align_y(iced::Alignment::Center);
    let chip: Element<'a, Message> = if adding {
        styles::tip(
            button(chip)
                .padding(CHIP_PADDING)
                .style(styles::subtle)
                .on_press(Message::App(AppMessage::NewProfile)),
            text(fl!("ui-profile-protocol-change-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Bottom,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip)
        .into()
    } else {
        container(chip).padding(CHIP_PADDING).into()
    };
    row![
        text(fl!("ui-profile-protocol-badge"))
            .size(font_size::CAPTION)
            .style(text::secondary),
        chip,
    ]
    .spacing(spacing::SM)
    .align_y(iced::Alignment::Center)
    .into()
}

/// The C# `ThemedTabControlStyle`: the tabs' headers on the window's background over a
/// line, then the tab shown on a card, scrolled when it is longer than the dialog.
fn tab_control<'a>(
    tabs: &[ProfileTab],
    shown: ProfileTab,
    page: Element<'a, Message>,
    errors: &[DraftError],
) -> Element<'a, Message> {
    let headers = tab_strip(
        tabs.iter().copied(),
        shown,
        ProfileTab::label,
        Message::ProfileTab,
        |tab| tab.error_count(errors),
    );
    container(column![
        tab_headers(headers),
        styles::scroll(container(page).padding(spacing::LG).width(Length::Fill))
            .id(profile_page_id())
            .height(Length::Fill),
    ])
    .height(Length::Fill)
    .style(styles::tab_frame)
    .into()
}

/// Under the tabs, as the C# dialog's footer: where an imported profile came from, why the
/// last save was refused, then Cancel and Save at the bottom right.
fn form_footer<'a>(draft: &ProfileDraft, error: Option<DraftError>) -> Element<'a, Message> {
    let mut footer = Column::new().spacing(spacing::SM);
    if let Some(origin) = draft.metadata_kept.origin {
        footer = footer.push(
            text(texts::origin_name(origin))
                .size(font_size::SMALL_CAPTION)
                .style(text::secondary)
                .font(iced::Font {
                    style: iced::font::Style::Italic,
                    ..crate::UI_FONT
                }),
        );
    }
    if let Some(error) = error {
        footer = footer.push(text(texts::draft_error(error)).style(styles::error_text));
    }
    // As in C#: Cancel, then Save; a profile is deleted from its menu.
    footer
        .push(dialog_parts::buttons([
            dialog_parts::cancel(),
            dialog_parts::action(fl!("ui-profile-save-button"), styles::primary)
                .on_press(Message::SaveProfileForm),
        ]))
        .into()
}

/// The C# General tab: the connection basics, a Citrix application's or a local shell's
/// own card, then the protocol's credentials.
fn general_tab<'a>(draft: &'a ProfileDraft, forms: &Forms<'a>) -> Column<'a, Message> {
    let mut basics = column![
        section(
            fl!("ui-profile-section-basics"),
            Some(if draft.protocol.is_serverless() {
                fl!("ui-profile-section-basics-local-desc")
            } else {
                fl!("ui-profile-section-basics-desc")
            })
        ),
        form_field(draft, ProfileField::Name),
    ]
    .spacing(spacing::MD);
    // A local shell has no server.
    if draft.shows(ProfileField::Host) {
        basics = basics.push(
            row![
                container(form_field(draft, ProfileField::Host)).width(Length::Fill),
                container(form_field(draft, ProfileField::Port)).width(PORT_FIELD_WIDTH),
            ]
            .spacing(spacing::MD),
        );
        if draft.protocol == DraftProtocol::WinRm {
            basics = basics.push(winrm_transport(draft));
        }
    }
    // What the far end runs, under the address and above its test, as the C# General tab's
    // list.
    basics = basics.push(remote_os_choice(draft));
    if draft.shows(ProfileField::Host) {
        basics = basics.push(crate::address_test_view::view(draft, forms.gateways));
    }
    // Each section on a card of its own, as the C# `DialogSectionCardStyle`.
    let mut tab = column![dialog_parts::card(basics)].spacing(CARD_GAP);
    if draft.protocol == DraftProtocol::Citrix {
        tab = tab.push(dialog_parts::card(crate::citrix_form::basics(|field| {
            form_field(draft, field)
        })));
    }
    if draft.protocol == DraftProtocol::Web {
        tab = tab.push(dialog_parts::card(crate::web_form::address(
            draft,
            |field| form_field(draft, field),
        )));
    }
    if draft.protocol == DraftProtocol::Local {
        tab = tab.push(dialog_parts::card(crate::local_form::basics(
            draft,
            forms.presets_open,
            |field| form_field(draft, field),
        )));
    }
    if has_credentials(draft) {
        tab = tab.push(dialog_parts::card(credentials_section(draft, forms)));
    }
    tab
}

/// Whether the General tab has a credentials card: the protocols that sign in, and any
/// other that shows an account field or a password.
fn has_credentials(draft: &ProfileDraft) -> bool {
    !matches!(
        draft.protocol,
        DraftProtocol::Telnet | DraftProtocol::Local | DraftProtocol::Citrix
    ) || draft.shows(ProfileField::Username)
        || draft.shows(ProfileField::Domain)
        || draft.shows(ProfileField::KeyPath)
        || draft.shows_password()
}

/// A `WinRM` profile's transport under its port, as the C# General tab: HTTPS and the
/// certificate check, each with its hint, and TLS asked of the plaintext port said.
fn winrm_transport<'a>(draft: &ProfileDraft) -> Column<'a, Message> {
    let mut transport = Column::new().spacing(spacing::SM);
    for toggle in WINRM_TRANSPORT {
        if draft.shows_toggle(toggle) {
            transport = transport.push(toggle_box(draft, toggle, toggle_label(toggle)));
            if let Some(hint) = toggle_hint(toggle) {
                transport = transport.push(dialog_parts::hint(hint));
            }
        }
    }
    // TLS to the plaintext port: said, not corrected, as the C# schema check reports it.
    if draft.uses_ssl()
        && draft.port.trim() == heimdall_core::profile::DEFAULT_WINRM_HTTP_PORT.to_string()
    {
        transport = transport.push(
            text(fl!(
                "ui-profile-winrm-tls-on-http-port",
                http = heimdall_core::profile::DEFAULT_WINRM_HTTP_PORT,
                https = heimdall_core::profile::DEFAULT_WINRM_HTTPS_PORT
            ))
            .size(font_size::CAPTION)
            .style(styles::error_text),
        );
    }
    transport
}

/// The C# Info tab: the organization, its folder, environment and favourite mark, then the
/// metadata, its tags, MAC address and password manager's entry.
fn info_tab(draft: &ProfileDraft) -> Column<'_, Message> {
    // The environment and the favourite mark on one row, as the C# does.
    let mut environment = row![container(environment_choice(draft)).width(Length::Fill)]
        .spacing(spacing::MD)
        .align_y(iced::Alignment::End);
    if draft.shows_toggle(ProfileToggle::Favorite) {
        environment = environment.push(
            container(toggle_box(
                draft,
                ProfileToggle::Favorite,
                toggle_label(ProfileToggle::Favorite),
            ))
            .width(Length::Fill),
        );
    }
    let organization = column![
        section(
            fl!("ui-profile-section-organization"),
            Some(fl!("ui-profile-section-organization-desc"))
        ),
        form_field(draft, ProfileField::Group),
        // As the C#: the separator is taught by the example and by a sentence that stays.
        dialog_parts::hint(fl!("ui-profile-folder-hint")),
        environment,
    ]
    .spacing(spacing::MD);
    let mut metadata = column![
        section(
            fl!("ui-profile-section-metadata"),
            Some(fl!("ui-profile-section-metadata-desc"))
        ),
        form_field(draft, ProfileField::Tags),
        form_field(draft, ProfileField::MacAddress),
    ]
    .spacing(spacing::MD);
    // With the C# metadata: the password manager's entry, for the protocols it serves.
    if draft.shows(ProfileField::VaultEntry) {
        metadata = metadata
            .push(form_field(draft, ProfileField::VaultEntry))
            .push(dialog_parts::hint(fl!("ui-profile-vault-entry-help")));
    }
    column![
        dialog_parts::card(organization),
        dialog_parts::card(metadata)
    ]
    .spacing(CARD_GAP)
}

/// Asks for a name, or for permission bits in octal: Enter in the field confirms, like the
/// button.
fn name_dialog(action: NameAction, value: &str) -> Element<'_, Message> {
    let (title, confirm) = match action {
        NameAction::Permissions => (
            fl!("ui-dialog-permissions-title"),
            fl!("ui-dialog-permissions-confirm"),
        ),
        NameAction::NewFolder => (
            fl!("ui-dialog-new-folder-title"),
            fl!("ui-dialog-new-folder-confirm"),
        ),
        NameAction::Rename => (
            fl!("ui-dialog-rename-title"),
            fl!("ui-dialog-rename-confirm"),
        ),
    };
    let (label, placeholder) = if action == NameAction::Permissions {
        (
            Some(dialog_parts::prompt(fl!("ui-dialog-permissions-label"))),
            fl!("ui-dialog-permissions-placeholder"),
        )
    } else {
        (None, fl!("ui-dialog-name-placeholder"))
    };
    dialog_parts::form(
        dialog_parts::title(title),
        column![]
            .push(label)
            .push(
                styles::field(&placeholder, value)
                    .style(styles::text_input)
                    .id(name_field_id())
                    .on_input(|value| {
                        Message::App(AppMessage::Files(FilesMessage::NameEdited(value)))
                    })
                    .on_submit(Message::App(AppMessage::ConfirmDialog)),
            )
            .spacing(spacing::MD),
        confirm_buttons(confirm),
    )
}

/// Cancel, then `confirm` in the accent sending `ConfirmDialog`, at a dialog's bottom right.
pub(crate) fn confirm_buttons<'a>(confirm: String) -> iced::widget::Row<'a, Message> {
    dialog_parts::buttons([
        dialog_parts::cancel(),
        dialog_parts::confirm(confirm, Some(Message::App(AppMessage::ConfirmDialog))),
    ])
}

/// A new name for a profile, its present one written in.
/// One value for `count` profiles, as the C# bulk edit dialog asks it: what and for how
/// many, the field, empty and saying so when they differed, and why a value was refused.
fn bulk_edit_dialog(
    field: heimdall_app::BulkField,
    count: usize,
    value: &str,
    mixed: bool,
    refused: Option<heimdall_app::BulkRefusal>,
) -> Element<'_, Message> {
    use heimdall_app::{BulkField, BulkRefusal};

    let (header, label, mixed_hint) = match field {
        BulkField::Port => (
            fl!("ui-bulk-port-header", count = count),
            fl!("ui-bulk-port-label"),
            fl!("ui-bulk-port-mixed"),
        ),
        BulkField::Username => (
            fl!("ui-bulk-username-header", count = count),
            fl!("ui-bulk-username-label"),
            fl!("ui-bulk-username-mixed"),
        ),
    };
    let placeholder = if mixed { mixed_hint } else { String::new() };
    let mut body = column![
        dialog_parts::section(header, None),
        dialog_parts::dialog_label(label),
        styles::field(&placeholder, value)
            .style(styles::text_input)
            .id(name_field_id())
            .on_input(|value| {
                Message::App(AppMessage::Selection(SelectionMessage::BulkEdited(value)))
            })
            .on_submit(Message::App(AppMessage::ConfirmDialog)),
    ]
    .spacing(spacing::SM);
    if let Some(refused) = refused {
        body = body.push(dialog_parts::error(match refused {
            BulkRefusal::Port => fl!("ui-bulk-port-invalid"),
            BulkRefusal::Username => fl!("ui-bulk-username-invalid"),
        }));
    }
    body.push(confirm_buttons(fl!("ui-dialog-ok-button")))
        .into()
}

/// One password for `count` profiles, as the C# bulk password dialog asks it: for how
/// many, the profiles `skipped` and why, the password and again, and why it was refused.
/// OK waits for a password, as the C# Apply does.
fn bulk_password_dialog(
    count: usize,
    skipped: heimdall_app::BulkPasswordSkips,
    refused: Option<heimdall_app::BulkPasswordRefusal>,
    fields: &[Zeroizing<String>; 2],
) -> Element<'_, Message> {
    use heimdall_app::BulkPasswordRefusal;

    let mut body = column![dialog_parts::section(
        fl!("ui-bulk-password-header", count = count),
        None
    )]
    .spacing(spacing::SM);
    let lines = [
        (
            skipped.winrm,
            fl!("ui-bulk-password-skipped-winrm", count = skipped.winrm),
        ),
        (
            skipped.no_account,
            fl!(
                "ui-bulk-password-skipped-no-account",
                count = skipped.no_account
            ),
        ),
        (
            skipped.other,
            fl!("ui-bulk-password-skipped-other", count = skipped.other),
        ),
    ];
    for (skipped, line) in lines {
        if skipped > 0 {
            body = body.push(dialog_parts::hint(line));
        }
    }
    let labels = [
        fl!("ui-bulk-password-label"),
        fl!("ui-bulk-password-confirm-label"),
    ];
    let last = labels.len() - 1;
    for (index, label) in labels.into_iter().enumerate() {
        let input = styles::field("", fields[index].as_str())
            .style(styles::text_input)
            .id(bulk_password_field_id(index))
            .secure(true)
            .on_input(move |value| Message::BulkPasswordField { index, value })
            .on_submit(if index < last {
                Message::FocusBulkPasswordField(index + 1)
            } else {
                Message::SubmitBulkPassword
            });
        body = body.push(column![dialog_parts::dialog_label(label), input].spacing(spacing::XS));
    }
    if let Some(refused) = refused {
        body = body.push(dialog_parts::error(match refused {
            BulkPasswordRefusal::Control => fl!("ui-bulk-password-control"),
            BulkPasswordRefusal::Mismatch => fl!("ui-bulk-password-mismatch"),
        }));
    }
    body.push(dialog_parts::buttons([
        dialog_parts::cancel(),
        dialog_parts::confirm(
            fl!("ui-dialog-ok-button"),
            (!fields[0].is_empty()).then_some(Message::SubmitBulkPassword),
        ),
    ]))
    .into()
}

fn bulk_password_field_id(index: usize) -> iced::widget::Id {
    iced::widget::Id::from(format!("bulk-password-field-{index}"))
}

fn rename_profile_dialog(value: &str) -> Element<'_, Message> {
    dialog_parts::form(
        dialog_parts::title(fl!("ui-tree-rename-title")),
        styles::field(&fl!("ui-dialog-name-placeholder"), value)
            .style(styles::text_input)
            .id(name_field_id())
            .on_input(|value| {
                Message::App(AppMessage::ProfileMenu(ProfileMenuMessage::NameEdited(
                    value,
                )))
            })
            .on_submit(Message::App(AppMessage::ConfirmDialog)),
        confirm_buttons(fl!("ui-dialog-rename-confirm")),
    )
}

/// The dialog asking the name a folder carries on the session tab strip.
fn folder_tab_name_dialog(value: &str, error: Option<TabNameError>) -> Element<'_, Message> {
    let mut content = column![
        dialog_parts::prompt(fl!("ui-folder-tab-name-prompt")),
        styles::field(&fl!("ui-folder-tab-name-placeholder"), value)
            .style(styles::text_input)
            .id(name_field_id())
            .on_input(|value| Message::App(AppMessage::Folder(FolderMessage::TabNameEdited(value))))
            .on_submit(Message::App(AppMessage::ConfirmDialog)),
    ]
    .spacing(spacing::SM);
    if let Some(error) = error {
        content = content.push(dialog_parts::error(match error {
            TabNameError::Invalid => fl!("ui-folder-tab-name-invalid"),
            TabNameError::TooLong => fl!("ui-folder-tab-name-too-long", max = MAX_TAB_NAME_UNITS),
        }));
    }
    dialog_parts::form(
        dialog_parts::title(fl!("ui-folder-tab-name-title")),
        content,
        confirm_buttons(fl!("ui-dialog-rename-confirm")),
    )
}

/// The dialogs about the tree: a folder's name, its deletion, connecting all it holds, a
/// profile's name.
fn folder_dialog(dialog: &Dialog) -> Element<'_, Message> {
    let (severity, title, body, action) = match dialog {
        Dialog::FolderName {
            naming,
            value,
            error,
        } => {
            let (title, action) = match naming {
                FolderNaming::New(_) => (
                    fl!("ui-folder-new-title"),
                    fl!("ui-dialog-new-folder-confirm"),
                ),
                FolderNaming::Rename(_) => (
                    fl!("ui-folder-rename-title"),
                    fl!("ui-dialog-rename-confirm"),
                ),
            };
            let mut content = column![
                dialog_parts::prompt(fl!("ui-folder-name-field")),
                styles::field(&fl!("ui-dialog-name-placeholder"), value)
                    .style(styles::text_input)
                    .id(name_field_id())
                    .on_input(
                        |value| Message::App(AppMessage::Folder(FolderMessage::NameEdited(value)))
                    )
                    .on_submit(Message::App(AppMessage::ConfirmDialog)),
            ]
            .spacing(spacing::SM);
            if let Some(error) = error {
                content = content.push(dialog_parts::error(match error {
                    FolderError::Collision => fl!("ui-folder-error-collision"),
                    _ => fl!("ui-folder-error-invalid"),
                }));
            }
            return dialog_parts::form(
                dialog_parts::title(title),
                content,
                confirm_buttons(action),
            );
        }
        Dialog::FolderTabName { value, error, .. } => return folder_tab_name_dialog(value, *error),
        Dialog::ConfirmDeleteFolder { name, count, .. } => (
            Severity::Danger,
            fl!("ui-folder-delete"),
            fl!(
                "ui-folder-delete-body",
                name = name.as_str(),
                count = (*count)
            ),
            fl!("ui-folder-delete"),
        ),
        Dialog::RenameProfile { value, .. } => return rename_profile_dialog(value),
        Dialog::BulkEdit {
            field,
            ids,
            value,
            mixed,
            refused,
        } => return bulk_edit_dialog(*field, ids.len(), value, *mixed, *refused),
        Dialog::ConfirmDeleteProfiles { ids, names } => (
            Severity::Danger,
            fl!("ui-dialog-delete-selection-title"),
            std::iter::once(fl!("ui-dialog-delete-selection-body", count = ids.len()))
                .chain(
                    names
                        .iter()
                        .map(|name| format!("- {}", heimdall_app::visible_text(name))),
                )
                .collect::<Vec<_>>()
                .join("\n"),
            fl!("ui-dialog-delete-profile-confirm"),
        ),
        Dialog::ConfirmConnectFolder { count, .. } => (
            Severity::Info,
            fl!("ui-folder-connect-all-title"),
            fl!("ui-folder-connect-all-body", count = (*count)),
            fl!("ui-folder-connect-all-confirm"),
        ),
        _ => return column![].into(),
    };
    dialog_parts::question_defaulting(severity, title, body, action, dialog.declines_on_enter())
}

/// Whether `message` asks to close tabs or the window, each way the window has: a tab's
/// close button or Ctrl+W, a pane's, a tab menu's group, a window of its own, the window.
fn asks_to_close(message: &AppMessage) -> bool {
    matches!(
        message,
        AppMessage::RequestCloseTab(_)
            | AppMessage::WindowCloseRequested
            | AppMessage::Split(SplitMessage::ClosePane(_))
            | AppMessage::Float(heimdall_app::FloatMessage::CloseRequested(_))
            | AppMessage::TabMenu(heimdall_app::TabMenuMessage::Close { .. })
    )
}

/// Whether to save a tool's document before its tab closes, as the C# tool's three-way
/// question (`DiagramEditorView.xaml.cs:668-702`): Cancel, Discard, which closes the tab and
/// loses the changes, and Save, which closes it once they are written.
fn close_tool_dialog(name: &str) -> Element<'_, Message> {
    dialog_parts::message(
        Severity::Warning,
        fl!("ui-dialog-discard-editor-title"),
        dialog_parts::body(fl!("ui-dialog-close-tool-body", name = name)),
        dialog_parts::buttons([
            dialog_parts::cancel(),
            dialog_parts::action(fl!("ui-dialog-close-tool-discard"), styles::danger)
                .on_press(Message::App(AppMessage::ConfirmDialog)),
            dialog_parts::action(fl!("ui-editor-save"), styles::primary).on_press(Message::App(
                AppMessage::Tools(ToolsMessage::SaveBeforeClose),
            )),
        ]),
    )
}

/// "Save changes to X?" when the selection leaves the properties panel's typed changes, as the
/// C# `PropertiesEditUnsavedMessage`: Discard, then Save. Enter and Escape answer Save, the
/// answer that loses nothing, so Save is the main button and there is no Cancel.
fn properties_unsaved_dialog(name: &str) -> Element<'_, Message> {
    dialog_parts::message(
        Severity::Warning,
        fl!("ui-properties-edit-unsaved-title"),
        dialog_parts::body(fl!(
            "ui-properties-edit-unsaved-message",
            name = server_text(name)
        )),
        dialog_parts::buttons([
            dialog_parts::action(fl!("ui-dialog-close-tool-discard"), styles::danger).on_press(
                Message::App(AppMessage::PropertiesEdit(
                    heimdall_app::PropertiesEditMessage::DiscardDetached,
                )),
            ),
            dialog_parts::action(fl!("ui-editor-save"), styles::primary)
                .on_press(Message::App(AppMessage::ConfirmDialog)),
        ]),
    )
}

/// The dialogs about a tab: closing it or others, naming it, pasting several lines in it.
fn tab_dialog(dialog: &Dialog) -> Element<'_, Message> {
    let (severity, title, body, action) = match dialog {
        Dialog::RenameTab { value, .. } => return rename_tab_dialog(value),
        Dialog::SaveMacro {
            name,
            entries,
            problem,
        } => return save_macro_dialog(name, entries.len(), problem.as_deref()),
        Dialog::CustomResolution { value, .. } => return custom_resolution_dialog(value),
        Dialog::ConfirmPaste {
            lines,
            command,
            preview,
            ..
        } => return paste_dialog(*lines, *command, preview),
        Dialog::ConfirmCloseTool { name, .. } => return close_tool_dialog(name),
        Dialog::ConfirmDisconnectDesktop { name, .. } => (
            Severity::Warning,
            fl!("ui-desktop-disconnect-title"),
            fl!("ui-desktop-disconnect-body", name = name.as_str()),
            fl!("ui-desktop-disconnect"),
        ),
        Dialog::ConfirmCloseTransfers { name, .. } => (
            Severity::Warning,
            fl!("ui-dialog-close-transfers-title"),
            fl!("ui-dialog-close-transfers-body", name = name.as_str()),
            fl!("ui-dialog-close-tab-confirm"),
        ),
        Dialog::ConfirmCloseEdits { name, unsent, .. } => (
            Severity::Warning,
            fl!("ui-dialog-close-tab-title"),
            if *unsent {
                fl!("ui-dialog-close-edits-unsent-body", name = name.as_str())
            } else {
                fl!("ui-dialog-close-edits-body", name = name.as_str())
            },
            fl!("ui-dialog-close-tab-confirm"),
        ),
        Dialog::ConfirmCloseTabs {
            tabs,
            live,
            unsaved,
        } => (
            Severity::Warning,
            fl!("ui-dialog-close-tabs-title"),
            with_unsaved(
                (*live > 0).then(|| {
                    fl!(
                        "ui-dialog-close-tabs-body",
                        count = tabs.len(),
                        live = (*live)
                    )
                }),
                *unsaved,
            ),
            fl!("ui-dialog-close-tab-confirm"),
        ),
        Dialog::ConfirmCloseEditor { name, .. } => (
            Severity::Warning,
            fl!("ui-dialog-close-tab-title"),
            fl!("ui-dialog-close-editor-body", name = name.as_str()),
            fl!("ui-dialog-close-tab-confirm"),
        ),
        Dialog::ConfirmDiscardEditor { .. } => (
            Severity::Danger,
            fl!("ui-dialog-discard-editor-title"),
            fl!("ui-dialog-discard-editor-body"),
            fl!("ui-editor-close"),
        ),
        Dialog::ConfirmOpenLink { url } => (
            Severity::Info,
            fl!("ui-dialog-open-link-title"),
            fl!("ui-dialog-open-link-body", url = server_text(url)),
            fl!("ui-dialog-open-link-confirm"),
        ),
        Dialog::ConfirmOpenRunnable { shown, .. } => (
            Severity::Warning,
            fl!("ui-dialog-open-runnable-title"),
            fl!("ui-dialog-open-runnable-body", path = shown.as_str()),
            fl!("ui-dialog-open-runnable-confirm"),
        ),
        Dialog::ConfirmDownloadBinary { name, .. } => (
            Severity::Info,
            fl!("ui-dialog-binary-title"),
            fl!("ui-dialog-binary-body", name = name.as_str()),
            fl!("ui-dialog-binary-confirm"),
        ),
        _ => (
            Severity::Warning,
            fl!("ui-dialog-close-tab-title"),
            fl!("ui-dialog-close-tab-body"),
            fl!("ui-dialog-close-tab-confirm"),
        ),
    };
    dialog_parts::question_defaulting(severity, title, body, action, dialog.declines_on_enter())
}

/// Pasting several lines into a shell that would run them, or a command that can destroy
/// data or stop the machine, as the C# `PasteConfirmDialog` asks it: what is at stake, the
/// destructive command named in a title of its own colour, the text itself in a box that
/// scrolls both ways, its lines never wrapped, and a word when some of it is out of sight.
fn paste_dialog<'a>(
    lines: usize,
    command: Option<&'static str>,
    preview: &'a PastePreview,
) -> Element<'a, Message> {
    // As the C# dialog: the warning's icon, or the error's with the title in its colour and
    // Paste red when the command can destroy.
    let (severity, title, body, action, style) = match command {
        Some(command) => (
            Severity::Error,
            dialog_parts::title(fl!("ui-dialog-paste-dangerous-title")).style(styles::error_text),
            fl!(
                "ui-dialog-paste-dangerous-body",
                command = command.to_string()
            ),
            fl!("ui-dialog-paste-dangerous-confirm"),
            styles::danger as fn(&Theme, button::Status) -> button::Style,
        ),
        None => (
            Severity::Warning,
            dialog_parts::title(fl!("ui-dialog-paste-title")),
            fl!("ui-dialog-paste-body", count = lines),
            fl!("ui-dialog-paste-confirm"),
            styles::primary as fn(&Theme, button::Status) -> button::Style,
        ),
    };
    let shown = styles::scroll(
        text(preview.lines.join("\n"))
            .font(iced::Font::MONOSPACE)
            .wrapping(text::Wrapping::None),
    )
    .direction(scrollable::Direction::Both {
        vertical: styles::scrollbar(),
        horizontal: styles::scrollbar(),
    })
    .width(Length::Fill)
    .height(Length::Shrink);
    let mut content = column![
        text(body),
        container(shown)
            .max_height(PASTE_PREVIEW_HEIGHT)
            .padding(spacing::MD)
            .style(container::rounded_box),
    ]
    .spacing(spacing::SM);
    if preview.truncated {
        content = content.push(dialog_parts::hint(fl!("ui-dialog-paste-truncated")).font(
            iced::Font {
                style: iced::font::Style::Italic,
                ..crate::UI_FONT
            },
        ));
    }
    dialog_parts::form(
        dialog_parts::header(severity, title),
        content,
        dialog_parts::buttons([
            dialog_parts::cancel(),
            dialog_parts::action(action, style).on_press(Message::App(AppMessage::ConfirmDialog)),
        ]),
    )
}

/// "Reconnecting (attempt 2/20)...", as the C# countdown says it.
/// What a desktop's letterbox hint sees: its tab, its fixed size, whether fitted, whether
/// letterboxed.
type LetterboxSeen = (TabId, Option<(u16, u16)>, bool, bool);

/// Side of the "Diagnostic details" expander's arrow.
const FAILURE_DETAILS_CHEVRON: f32 = 10.0;

/// The sentence of `tab`'s failure `error`: for an RDP connection, the C# text of its cause
/// when the C# has one; else as any session's.
fn failure_text(tab: &Tab, error: &UiError) -> String {
    (tab.purpose == Purpose::Rdp)
        .then(|| texts::rdp_error(error))
        .flatten()
        .unwrap_or_else(|| texts::error(error))
}

/// The diagnostic details of `tab`'s failure `error`, for an RDP connection.
fn failure_details(tab: &Tab, error: &UiError) -> Option<crate::rdp_diagnostic::Details> {
    (tab.purpose == Purpose::Rdp)
        .then(|| crate::rdp_diagnostic::of(error, tab.dropped()))
        .flatten()
}

/// The health, the phase and the time elapsed of `tab`'s RDP session, as the C# session
/// header shows them; nothing for another protocol.
fn rdp_status<'a>(tab: &Tab) -> Option<Element<'a, Message>> {
    (tab.purpose == Purpose::Rdp)
        .then(|| crate::rdp_status::status(tab, std::time::Instant::now()).into())
}

fn reconnecting(retry: Retry) -> String {
    fl!(
        "ui-session-reconnecting",
        attempt = retry.attempt,
        max = retry.max
    )
}

/// The seconds before `retry` starts, rounded up: "in 0s" would show while the wait still
/// runs.
fn seconds_left(retry: Retry) -> u64 {
    let left = retry
        .due
        .saturating_duration_since(std::time::Instant::now());
    left.as_secs() + u64::from(left.subsec_nanos() > 0)
}

/// The button that stops the attempts of `tab`.
fn cancel_retry_button<'a>(tab: TabId) -> iced::widget::Button<'a, Message> {
    button(text(fl!("ui-session-reconnecting-cancel")))
        .padding(crate::tokens::BUTTON_PADDING)
        .style(styles::secondary)
        .on_press(Message::App(AppMessage::CancelAutoReconnect(tab)))
}

/// A session waiting to open again by itself: which attempt, in how long, an RDP session's
/// health and time elapsed, and Cancel.
fn countdown_card(
    tab: TabId,
    retry: Retry,
    status: Option<Element<'_, Message>>,
) -> Element<'_, Message> {
    tab_card(
        tab,
        TabCard::Countdown,
        card(
            column![
                text(reconnecting(retry)).size(font_size::TITLE),
                text(fl!(
                    "ui-session-reconnecting-in",
                    seconds = seconds_left(retry)
                )),
            ]
            .push(status)
            .push(cancel_retry_button(tab))
            .spacing(spacing::SM),
        ),
    )
    .into()
}

/// The countdown of [`countdown_card`] in a bar, under a dropped session kept in sight.
fn countdown_bar<'a>(tab: TabId, retry: Retry) -> Element<'a, Message> {
    row![
        text(reconnecting(retry)),
        text(fl!(
            "ui-session-reconnecting-in",
            seconds = seconds_left(retry)
        )),
        cancel_retry_button(tab),
    ]
    .spacing(spacing::SM)
    .padding(spacing::MD)
    .align_y(iced::Alignment::Center)
    .into()
}

/// sudo's question, as the C# `PasswordInputDialog`: its password, typed hidden, kept for the
/// tab once sudo takes it.
fn sudo_password_dialog<'a>(name: &str, typed: &'a str) -> Element<'a, Message> {
    dialog_parts::form(
        dialog_parts::title(fl!("ui-dialog-sudo-title")),
        column![
            dialog_parts::prompt(fl!("ui-dialog-sudo-body", name = name)),
            styles::field("", typed)
                .style(styles::text_input)
                .id(name_field_id())
                .secure(true)
                .on_input(Message::SudoPasswordEdited)
                .on_submit(Message::SudoPasswordConfirm),
        ]
        .spacing(spacing::MD),
        dialog_parts::buttons([
            dialog_parts::cancel(),
            dialog_parts::confirm(
                fl!("ui-dialog-ok-button"),
                Some(Message::SudoPasswordConfirm),
            ),
        ]),
    )
}

/// One line typed under its `prompt` and `title`, as the C# `InputDialog`: `field`, then
/// Cancel and `confirm`.
fn input_dialog<'a>(
    title: String,
    prompt: impl Into<Element<'a, Message>>,
    field: iced::widget::TextInput<'a, Message>,
    confirm: String,
) -> Element<'a, Message> {
    dialog_parts::form(
        dialog_parts::title(title),
        column![
            prompt.into(),
            field
                .style(styles::text_input)
                .id(name_field_id())
                .on_submit(Message::App(AppMessage::ConfirmDialog)),
        ]
        .spacing(spacing::MD),
        confirm_buttons(confirm),
    )
}

/// The C# "Custom resolution" of an RDP tab: the size typed as `WIDTHxHEIGHT`.
fn custom_resolution_dialog(value: &str) -> Element<'_, Message> {
    input_dialog(
        fl!("ui-resolution-custom-title"),
        dialog_parts::prompt(fl!("ui-resolution-custom-prompt")),
        styles::field("", value).on_input(|value| {
            Message::App(AppMessage::TabMenu(TabMenuMessage::ResolutionEdited(value)))
        }),
        fl!("ui-dialog-ok-button"),
    )
}

/// The name of the macro just recorded, of `count` inputs, asked before it is kept.
fn save_macro_dialog<'a>(
    value: &'a str,
    count: usize,
    problem: Option<&str>,
) -> Element<'a, Message> {
    let mut prompt = column![
        dialog_parts::prompt(fl!("ui-dialog-save-macro-prompt", count = count)),
        dialog_parts::hint(fl!("ui-dialog-save-macro-warning")),
    ]
    .spacing(spacing::XS);
    if let Some(detail) = problem {
        prompt = prompt.push(
            dialog_parts::error(fl!("ui-macro-editor-not-saved", detail = detail))
                .wrapping(text::Wrapping::WordOrGlyph),
        );
    }
    input_dialog(
        fl!("ui-dialog-save-macro-title"),
        prompt,
        styles::field(&fl!("ui-dialog-name-placeholder"), value).on_input(|value| {
            Message::App(AppMessage::Macro(heimdall_app::MacroMessage::NameEdited(
                value,
            )))
        }),
        fl!("ui-dialog-save-macro-confirm"),
    )
}

/// A name for a tab, as the C# "Rename Tab" asks it: the present one written in, an empty
/// one giving the tab its own title back.
fn rename_tab_dialog(value: &str) -> Element<'_, Message> {
    input_dialog(
        fl!("ui-dialog-rename-tab-title"),
        dialog_parts::prompt(fl!("ui-dialog-rename-tab-prompt")),
        styles::field(&fl!("ui-dialog-name-placeholder"), value)
            .on_input(|value| Message::App(AppMessage::TabMenu(TabMenuMessage::NameEdited(value)))),
        fl!("ui-dialog-rename-confirm"),
    )
}

/// The command a local profile would run, shown whole before it does: nothing cut, every
/// invisible character written out, and a warning when the program reads its line again.
fn local_command_dialog(confirmation: &LocalConfirmation) -> Element<'_, Message> {
    let intro = fl!("ui-dialog-local-body", name = confirmation.name.as_str());
    command_question(
        fl!("ui-dialog-local-title"),
        if confirmation.elevated {
            format!("{intro}\n{}", fl!("ui-dialog-local-elevated"))
        } else {
            intro
        },
        &confirmation.command,
        confirmation.folder.as_deref(),
        confirmation.rereads,
    )
}

/// The ICA file a Citrix profile would hand to Citrix Workspace, shown whole before it does.
fn citrix_ica_dialog(confirmation: &CitrixConfirmation) -> Element<'_, Message> {
    let body = column![
        dialog_parts::body(fl!(
            "ui-dialog-citrix-ica-body",
            name = confirmation.name.as_str()
        )),
        container(
            styles::scroll(
                text(confirmation.ica_file.as_str())
                    .font(iced::Font::MONOSPACE)
                    .wrapping(text::Wrapping::Glyph)
            )
            .height(Length::Shrink)
        )
        .max_height(LOCAL_COMMAND_HEIGHT)
        .padding(spacing::MD)
        .style(container::rounded_box),
    ]
    .spacing(spacing::SM);
    dialog_parts::message(
        Severity::Warning,
        fl!("ui-dialog-citrix-ica-title"),
        body,
        dialog_parts::buttons([
            dialog_parts::action(fl!("ui-dialog-citrix-ica-decline"), styles::secondary)
                .on_press(Message::App(AppMessage::DismissDialog)),
            dialog_parts::action(fl!("ui-dialog-citrix-ica-confirm"), styles::danger)
                .on_press(Message::App(AppMessage::ConfirmDialog)),
        ]),
    )
}

/// The question before files dropped on an SSH shell are uploaded, as the C# one: how many,
/// the first names and the folder, and here the account and server they go to.
fn terminal_drop_dialog(upload: &heimdall_app::TerminalDrop) -> Element<'_, Message> {
    let items = fl!("ui-files-drop-items", count = upload.paths.len());
    let body = column![
        dialog_parts::body(fl!(
            "ui-terminal-drop-body",
            items = items,
            names = upload.names.as_str(),
            folder = upload.folder_shown.as_str()
        )),
        text(upload.account.as_str()).font(iced::Font::MONOSPACE),
    ]
    .spacing(spacing::SM);
    dialog_parts::message(
        Severity::Info,
        fl!("ui-terminal-drop-title"),
        body,
        dialog_parts::buttons([
            dialog_parts::cancel(),
            dialog_parts::confirm(
                fl!("ui-files-menu-upload"),
                Some(Message::App(AppMessage::ConfirmDialog)),
            ),
        ]),
    )
}

/// The command a script of the local file browser would run, its interpreter's, shown whole
/// as a local profile's is before it runs; asked each time.
fn run_script_dialog(confirmation: &ScriptConfirmation) -> Element<'_, Message> {
    command_question(
        fl!("ui-dialog-run-script-title"),
        fl!(
            "ui-dialog-run-script-body",
            name = confirmation.name.as_str()
        ),
        &confirmation.command,
        confirmation.folder.as_deref(),
        confirmation.rereads,
    )
}

/// The question before a command of the command library is typed into a terminal: the
/// command whole, the terminal that receives it, and a warning when it is marked dangerous.
fn send_command_dialog(confirmation: &SendConfirmation) -> Element<'_, Message> {
    let mut body = column![
        dialog_parts::body(fl!(
            "ui-dialog-send-command-body",
            name = confirmation.target.as_str()
        )),
        container(
            styles::scroll(
                text(confirmation.shown.as_str())
                    .font(iced::Font::MONOSPACE)
                    .wrapping(text::Wrapping::Glyph)
            )
            .height(Length::Shrink)
        )
        .max_height(LOCAL_COMMAND_HEIGHT)
        .padding(spacing::MD)
        .style(container::rounded_box),
    ]
    .spacing(spacing::SM);
    if confirmation.dangerous {
        body = body.push(dialog_parts::error(fl!("ui-dialog-send-command-dangerous")));
    } else if confirmation.typed_as_is {
        body = body.push(dialog_parts::body(fl!(
            "ui-dialog-send-command-typed-as-is"
        )));
    }
    dialog_parts::message(
        Severity::Warning,
        fl!("ui-dialog-send-command-title"),
        body,
        dialog_parts::buttons([
            dialog_parts::safe_cancel(),
            dialog_parts::action(
                fl!("ui-dialog-send-command-confirm"),
                if confirmation.dangerous {
                    styles::danger
                } else {
                    // Enter declines it: the accent is on Cancel.
                    styles::secondary
                },
            )
            .on_press(Message::App(AppMessage::ConfirmDialog)),
        ]),
    )
}

/// The question before a command is typed into several terminals: the command whole and
/// the name of every terminal that receives it, one question for all.
fn broadcast_command_dialog(confirmation: &BroadcastConfirmation) -> Element<'_, Message> {
    let names = confirmation
        .targets
        .iter()
        .fold(column![].spacing(spacing::XS), |list, target| {
            list.push(text(target.name.as_str()).size(font_size::BODY))
        });
    let mut body = column![
        dialog_parts::body(fl!(
            "ui-dialog-broadcast-command-body",
            count = confirmation.targets.len()
        )),
        container(styles::scroll(names).height(Length::Shrink))
            .max_height(LOCAL_COMMAND_HEIGHT)
            .padding(spacing::MD)
            .style(container::rounded_box),
        container(
            styles::scroll(
                text(confirmation.shown.as_str())
                    .font(iced::Font::MONOSPACE)
                    .wrapping(text::Wrapping::Glyph)
            )
            .height(Length::Shrink)
        )
        .max_height(LOCAL_COMMAND_HEIGHT)
        .padding(spacing::MD)
        .style(container::rounded_box),
    ]
    .spacing(spacing::SM);
    if confirmation.dangerous {
        body = body.push(dialog_parts::error(fl!("ui-dialog-send-command-dangerous")));
    }
    dialog_parts::message(
        Severity::Warning,
        fl!("ui-dialog-broadcast-command-title"),
        body,
        dialog_parts::buttons([
            dialog_parts::safe_cancel(),
            dialog_parts::action(
                fl!("ui-dialog-broadcast-command-confirm"),
                if confirmation.dangerous {
                    styles::danger
                } else {
                    // Enter declines it: the accent is on Cancel.
                    styles::secondary
                },
            )
            .on_press(Message::App(AppMessage::ConfirmDialog)),
        ]),
    )
}

/// A question about running `command` on this computer, under `title` and `intro`: the
/// command whole in its own box, the `folder` it starts in, and a warning when the program
/// `rereads` its line.
fn command_question<'a>(
    title: String,
    intro: String,
    command: &'a str,
    folder: Option<&str>,
    rereads: bool,
) -> Element<'a, Message> {
    let mut body = column![
        dialog_parts::body(intro),
        container(
            styles::scroll(
                text(command)
                    .font(iced::Font::MONOSPACE)
                    .wrapping(text::Wrapping::Glyph)
            )
            .height(Length::Shrink)
        )
        .max_height(LOCAL_COMMAND_HEIGHT)
        .padding(spacing::MD)
        .style(container::rounded_box),
    ]
    .spacing(spacing::SM);
    if let Some(folder) = folder {
        body = body.push(dialog_parts::body(fl!(
            "ui-dialog-local-folder",
            folder = folder
        )));
    }
    if rereads {
        body = body.push(dialog_parts::error(fl!("ui-dialog-local-rereads")));
    }
    dialog_parts::message(
        Severity::Warning,
        title,
        body,
        dialog_parts::buttons([
            dialog_parts::cancel(),
            dialog_parts::action(fl!("ui-dialog-local-confirm"), styles::danger)
                .on_press(Message::App(AppMessage::ConfirmDialog)),
        ]),
    )
}

/// The C# question about an imported profile's post-connect commands, with the commands
/// shown: Yes types them and remembers the choice, No opens the shell without them.
fn post_connect_dialog(confirmation: &PostConnectConfirmation) -> Element<'_, Message> {
    let count = confirmation.commands.len();
    // Commands of a shared file are asked about with the file's authors in mind: other people
    // edit it, and the question comes back when they change the commands.
    let question = if confirmation.shared {
        fl!(
            "ui-dialog-post-connect-shared-body",
            name = confirmation.name.as_str(),
            count = count
        )
    } else {
        fl!(
            "ui-dialog-post-connect-body",
            name = confirmation.name.as_str(),
            count = count
        )
    };
    let mut body = column![
        dialog_parts::body(question),
        container(
            styles::scroll(
                text(confirmation.commands.join("\n"))
                    .font(iced::Font::MONOSPACE)
                    .wrapping(text::Wrapping::Glyph)
            )
            .height(Length::Shrink)
        )
        .max_height(LOCAL_COMMAND_HEIGHT)
        .padding(spacing::MD)
        .style(container::rounded_box),
    ]
    .spacing(spacing::SM);
    // A remote forward the profile also asks for is one more row of the same question: the
    // one answer allows everything shown, as the C# lists it among the gated values.
    if let Some((bind, local)) = confirmation.remote_forward {
        body = body
            .push(
                container(text(fl!(
                    "ui-dialog-post-connect-remote-forward",
                    bind = bind,
                    local = local
                )))
                .padding(spacing::MD)
                .style(container::rounded_box),
            )
            .push(dialog_parts::body(fl!(
                "ui-dialog-post-connect-remote-forward-note"
            )));
    }
    // As the C# `ShowConfirm` of the warning's severity.
    dialog_parts::message(
        Severity::Warning,
        fl!("ui-dialog-post-connect-title"),
        body,
        dialog_parts::buttons([
            dialog_parts::action(fl!("ui-dialog-post-connect-skip"), styles::secondary)
                .on_press(Message::App(AppMessage::SkipPostConnect)),
            dialog_parts::action(fl!("ui-dialog-post-connect-run"), styles::danger)
                .on_press(Message::App(AppMessage::ConfirmDialog)),
        ]),
    )
}

/// The C# question about a profile's remote forward, with the ports shown: Yes allows it and
/// remembers the choice, No opens the shell without it.
fn remote_forward_dialog(confirmation: &RemoteForwardConfirmation) -> Element<'_, Message> {
    let body = column![
        dialog_parts::body(fl!(
            "ui-dialog-remote-forward-body",
            name = confirmation.name.as_str(),
            bind = confirmation.bind,
            local = confirmation.local
        )),
        dialog_parts::body(fl!("ui-dialog-remote-forward-caution")),
    ]
    .spacing(spacing::SM);
    dialog_parts::message(
        Severity::Warning,
        fl!("ui-dialog-remote-forward-title"),
        body,
        dialog_parts::buttons([
            dialog_parts::action(fl!("ui-dialog-remote-forward-decline"), styles::secondary)
                .on_press(Message::App(AppMessage::SkipRemoteForward)),
            dialog_parts::action(fl!("ui-dialog-remote-forward-allow"), styles::danger)
                .on_press(Message::App(AppMessage::ConfirmDialog)),
        ]),
    )
}

/// The work of sudo in a Files tab: a file edited with it opened and saved, a folder
/// listed as root.
fn sudo_task(effect: Effect) -> Task<Message> {
    match effect {
        Effect::SudoListRemote {
            tab,
            shell,
            path,
            password,
            request,
        } => Task::perform(
            {
                let path = path.clone();
                async move {
                    heimdall_app::sudo_mode::sudo_list(
                        &shell,
                        &path,
                        password
                            .as_ref()
                            .map(heimdall_app::sudo_edit::SudoPassword::bytes),
                        heimdall_files::privileged::Sudo::System,
                    )
                    .await
                }
            },
            move |result| {
                Message::App(AppMessage::Files(FilesMessage::SudoListed {
                    tab,
                    request,
                    path: path.clone(),
                    result,
                }))
            },
        ),
        Effect::SudoOpen {
            tab,
            shell,
            remote,
            editor,
            folders,
            password,
        } => Task::perform(
            {
                let remote = remote.clone();
                async move {
                    heimdall_app::sudo_edit::start_sudo_edit(
                        shell, remote, editor, folders, password,
                    )
                    .await
                }
            },
            move |result| {
                Message::App(AppMessage::Files(FilesMessage::SudoOpened {
                    tab,
                    remote: remote.clone(),
                    result: result.map(Box::new),
                }))
            },
        ),
        Effect::SudoSave {
            tab,
            shell,
            edit,
            password,
        } => Task::perform(
            async move {
                let check =
                    heimdall_app::sudo_edit::save_with_sudo(&shell, &edit, password.as_ref()).await;
                (edit.local, check)
            },
            move |(local, check)| {
                Message::App(AppMessage::Files(FilesMessage::SudoSaved {
                    tab,
                    local,
                    check,
                }))
            },
        ),
        _ => Task::none(),
    }
}

/// Starts a program of this computer's for `tab` with `start`, away from the interface's
/// thread, then sends [`FilesMessage::EditorLaunched`]: a failure as `failed` says it.
fn started(
    tab: TabId,
    start: impl FnOnce() -> std::io::Result<()> + Send + 'static,
    failed: fn(String) -> FilesError,
) -> Task<Message> {
    Task::perform(
        async move {
            tokio::task::spawn_blocking(start)
                .await
                .map_err(std::io::Error::other)
                .and_then(|started| started)
                .map_err(|error| failed(error.to_string()))
        },
        move |result| {
            Message::App(AppMessage::Files(FilesMessage::EditorLaunched {
                tab,
                result,
            }))
        },
    )
}

/// The work of a file edited with the external editor: opening it, starting the editor
/// again, looking at its saves; and a local file or folder opened with a program.
fn edit_task(effect: Effect) -> Task<Message> {
    match effect {
        effect @ (Effect::SudoOpen { .. }
        | Effect::SudoSave { .. }
        | Effect::SudoListRemote { .. }) => sudo_task(effect),
        Effect::ProbeLoss { tab, shell, file } => Task::perform(
            async move {
                let losses = heimdall_app::loss::probe_one(&shell, &file).await;
                (file.path, losses)
            },
            move |(remote, losses)| {
                Message::App(AppMessage::Files(FilesMessage::LossProbed {
                    tab,
                    remote,
                    losses,
                }))
            },
        ),
        Effect::SendEditAnyway { tab, client, edit } => Task::perform(
            async move {
                let check = heimdall_app::external_edit::send_anyway(&client, &edit).await;
                (edit.local, check)
            },
            move |(local, check)| {
                Message::App(AppMessage::Files(FilesMessage::EditSentAnyway {
                    tab,
                    local,
                    check,
                }))
            },
        ),
        Effect::OpenFolder { tab, folder } => started(
            tab,
            move || heimdall_app::external_edit::open_folder(&folder),
            |detail| FilesError::OpenFailed { detail },
        ),
        Effect::OpenLocalFile { tab, file } => started(
            tab,
            move || heimdall_app::external_edit::open_with_default(&file),
            |detail| FilesError::OpenFailed { detail },
        ),
        Effect::OpenWithChooser { tab, file } => started(
            tab,
            move || heimdall_app::external_edit::open_with_chooser(&file),
            |detail| FilesError::OpenFailed { detail },
        ),
        Effect::StartEdit {
            tab,
            client,
            remote,
            editor,
            base,
            keep,
            cancel,
        } => Task::perform(
            heimdall_app::external_edit::start_edit(client, remote, editor, (base, keep), cancel),
            move |result| {
                Message::App(AppMessage::Files(FilesMessage::EditStarted {
                    tab,
                    result: result.map(Box::new),
                }))
            },
        ),
        Effect::LaunchEditor { tab, editor, file } => started(
            tab,
            move || heimdall_app::external_edit::launch(&editor, &file),
            |detail| FilesError::EditorFailed { detail },
        ),
        Effect::CheckEdits {
            tab,
            client,
            shell,
            password,
            edits,
        } => Task::perform(
            async move {
                let mut results = Vec::with_capacity(edits.len());
                for edit in &edits {
                    let sudo = shell.as_ref().map(|shell| (shell, password.as_ref()));
                    let check = heimdall_app::external_edit::check_edit(&client, edit, sudo).await;
                    results.push((edit.local.clone(), check));
                }
                results
            },
            move |results| {
                Message::App(AppMessage::Files(FilesMessage::EditsChecked {
                    tab,
                    results,
                }))
            },
        ),
        _ => Task::none(),
    }
}

/// One entry of a run carried out: what ran as root said first, then the step done.
fn batch_step_task(
    tab: TabId,
    operation: FileOperation,
    journal: Option<OperationJournal>,
) -> Task<Message> {
    let target = operation
        .root_target()
        .map(|(action, path)| (action, path.clone()));
    Task::perform(
        file_operation_recorded_rooted(operation, journal),
        std::convert::identity,
    )
    .then(move |(result, rooted)| {
        let ran = target.clone().filter(|_| rooted).map(|(action, path)| {
            Task::done(Message::App(AppMessage::Files(FilesMessage::RanAsRoot {
                tab,
                action,
                path,
                result: result.clone(),
            })))
        });
        let done = Task::done(Message::App(AppMessage::Files(
            FilesMessage::BatchStepDone { tab, result },
        )));
        match ran {
            Some(ran) => ran.chain(done),
            None => done,
        }
    })
}

/// The work of a Files tab: listing, transferring, changing entries; each change on the
/// server recorded in `journal` when given.
#[expect(clippy::too_many_lines, reason = "one arm per effect")]
fn files_task(effect: Effect, journal: Option<OperationJournal>) -> Task<Message> {
    match effect {
        Effect::ListRemote {
            tab,
            client,
            path,
            request,
        } => Task::perform(list_remote(client, path), move |result| {
            Message::App(AppMessage::Files(FilesMessage::RemoteListed {
                tab,
                request,
                result,
            }))
        }),
        Effect::ListLocal { tab, path, request } => {
            Task::perform(list_local(path), move |result| {
                Message::App(AppMessage::Files(FilesMessage::LocalListed {
                    tab,
                    request,
                    result,
                }))
            })
        }
        Effect::PlanTransfer { tab, request } => {
            let planned = (*request).clone();
            // Started inside the task, like a transfer: spawning needs the runtime.
            let events =
                stream::once(async move { heimdall_app::files::plan_events(planned) }).flatten();
            Task::stream(events).map(move |event| {
                Message::App(AppMessage::Files(match event {
                    heimdall_app::files::PlanEvent::Scanned(entries) => FilesMessage::Scanning {
                        tab,
                        rows: request.rows.clone(),
                        entries,
                    },
                    heimdall_app::files::PlanEvent::Planned(result) => FilesMessage::Planned {
                        tab,
                        request: request.clone(),
                        result: result.map(Box::new),
                    },
                }))
            })
        }
        Effect::Transfer { tab, id, request } => {
            // Started inside the task, like a connection: spawning needs the runtime.
            let events =
                stream::once(async move { transfer_events_recorded(*request, journal) }).flatten();
            Task::stream(events).map(move |event| {
                Message::App(AppMessage::Files(FilesMessage::TransferEvent {
                    tab,
                    id,
                    event,
                }))
            })
        }
        Effect::FileBatchStep { tab, operation, .. } => batch_step_task(tab, *operation, journal),
        Effect::FileOperation {
            tab,
            side,
            operation,
        } => Task::perform(
            file_operation_recorded(*operation, journal),
            move |result| {
                Message::App(AppMessage::Files(FilesMessage::OperationDone {
                    tab,
                    side,
                    result,
                }))
            },
        ),
        Effect::MoveRemote { tab, client, moves } => Task::perform(
            move_remote_recorded(client, moves, journal),
            move |results| Message::App(AppMessage::Files(FilesMessage::Moved { tab, results })),
        ),
        effect @ (Effect::StartEdit { .. }
        | Effect::LaunchEditor { .. }
        | Effect::CheckEdits { .. }
        | Effect::SudoOpen { .. }
        | Effect::SudoSave { .. }
        | Effect::SudoListRemote { .. }
        | Effect::SendEditAnyway { .. }
        | Effect::ProbeLoss { .. }
        | Effect::OpenFolder { .. }
        | Effect::OpenLocalFile { .. }
        | Effect::OpenWithChooser { .. }) => edit_task(effect),
        Effect::CopyAcross {
            tab,
            from,
            to,
            sources,
            folder,
            staging,
            cancel,
        } => Task::perform(
            heimdall_app::files::copy_across_counted(from, to, sources, folder, staging, cancel),
            move |across| {
                Message::App(AppMessage::Files(FilesMessage::CopiedAcross {
                    tab,
                    across,
                }))
            },
        ),
        Effect::CopyRemote {
            tab,
            client,
            shell,
            sources,
            folder,
            cancel,
            duplicate,
        } => Task::perform(
            copy_remote_recorded(client, Some(shell), sources, folder, cancel, journal),
            move |results| {
                Message::App(AppMessage::Files(FilesMessage::Copied {
                    tab,
                    results,
                    duplicate,
                }))
            },
        ),
        _ => Task::none(),
    }
}

/// A step of Windows Hello for the vault, as the window hands it to the core.
fn vault_hello_message(message: VaultHelloMessage) -> Message {
    Message::App(AppMessage::VaultHello(message))
}

/// Opens the vault away from the window's thread: the key derivation takes a moment.
fn open_vault_task(
    path: PathBuf,
    password: Secret,
    job: VaultJob,
    ticket: VaultTicket,
) -> Task<Message> {
    Task::perform(open_vault(path, password, job), move |result| {
        Message::App(AppMessage::VaultOpened(ticket, result))
    })
}

/// Whether a desktop is fitted to its tab unless the user chose otherwise: a VNC server
/// keeps its own size; an RDP server is asked for the tab's, unless its profile keeps a
/// size of its own and scales it, or asks the tab's size only once.
fn fits_by_default(profile: &TabProfile) -> bool {
    match profile {
        TabProfile::Vnc(_) => true,
        TabProfile::Rdp(rdp) => rdp.options.scaled(),
        TabProfile::Ssh(_)
        | TabProfile::Telnet(_)
        | TabProfile::Local(_)
        | TabProfile::Ftp(_)
        | TabProfile::WinRm(_)
        | TabProfile::Citrix(_)
        | TabProfile::Tool(_) => false,
    }
}

/// A language as the list names it: in its own name, as the C# list does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LanguageChoice(Language);

impl std::fmt::Display for LanguageChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self.0 {
            Language::English => fl!("ui-settings-language-en"),
            Language::French => fl!("ui-settings-language-fr"),
            Language::Spanish => fl!("ui-settings-language-es"),
        })
    }
}

/// How a remote desktop is shown, as the C# Heimdall's resolution menu names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DesktopMode {
    /// The server asked for the tab's size, drawn pixel for pixel.
    Match,
    /// The whole desktop scaled into the tab.
    Fit,
}

impl fmt::Display for DesktopMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self {
            Self::Match => fl!("ui-desktop-match-window"),
            Self::Fit => fl!("ui-desktop-fit-window"),
        })
    }
}

/// How a VNC desktop is shown, as the C# noVNC page's "Scaling mode" names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VncScaling {
    /// The server's desktop resized to the tab.
    RemoteResize,
    /// The desktop scaled into the tab.
    Scale,
    /// The desktop drawn pixel for pixel.
    NoScaling,
}

impl fmt::Display for VncScaling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self {
            Self::RemoteResize => fl!("ui-vnc-scaling-remote-resize"),
            Self::Scale => fl!("ui-vnc-scaling-scale"),
            Self::NoScaling => fl!("ui-vnc-scaling-none"),
        })
    }
}

/// A control of a remote desktop's session: a button of the C# RDP header, or a list of
/// the C# noVNC toolbar over a VNC desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionButton {
    /// The resolution menu.
    Resolution,
    /// The "Send keys" menu.
    SendKeys,
    /// Full screen.
    Fullscreen,
    /// VNC's scaling mode.
    Scaling,
    /// VNC's quality.
    Quality,
}

/// Widget identifier of the session header's button `button` of tab `tab`: an icon, found
/// by it alone.
#[must_use]
pub fn session_button_id(tab: TabId, button: SessionButton) -> iced::widget::Id {
    let name = match button {
        SessionButton::Resolution => "resolution",
        SessionButton::SendKeys => "send-keys",
        SessionButton::Fullscreen => "fullscreen",
        SessionButton::Scaling => "scaling",
        SessionButton::Quality => "quality",
    };
    iced::widget::Id::from(format!("session-{name}-{}", tab.value()))
}

/// A key combination in the desktop's menu, by the C# Heimdall's name for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeysChoice(SpecialKeys);

/// A quality in a VNC desktop's menu, by the C# toolbar's name for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QualityChoice(VncQuality);

impl fmt::Display for QualityChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&texts::vnc_quality(self.0))
    }
}

/// An environment in the form's list, as the C# names it; "(None)" for none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EnvironmentChoice(Option<heimdall_core::metadata::Environment>);

impl fmt::Display for EnvironmentChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&texts::environment_name(self.0))
    }
}

/// The C# Organization section's environment: its label, then the list.
fn environment_choice(draft: &ProfileDraft) -> Element<'_, Message> {
    let choices: Vec<EnvironmentChoice> = std::iter::once(None)
        .chain(heimdall_core::metadata::Environment::ALL.map(Some))
        .map(EnvironmentChoice)
        .collect();
    column![
        dialog_parts::label(fl!("ui-profile-field-environment")),
        pick_list(
            choices,
            Some(EnvironmentChoice(draft.environment)),
            |EnvironmentChoice(environment)| Message::App(AppMessage::ProfileChoice(
                ProfileChoice::Environment(environment)
            )),
        )
        .style(styles::pick_list)
        .menu_style(styles::menu)
        .width(Length::Fill),
    ]
    .extend(from_folder_hint(draft, InheritedField::Environment))
    .spacing(spacing::XS)
    .into()
}

/// A profile's session logging in its form's list, as the C# "Inherit", "On" and "Off".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LoggingChoice(Option<bool>);

impl LoggingChoice {
    /// The choices, in the C# order.
    const ALL: [Self; 3] = [Self(None), Self(Some(true)), Self(Some(false))];
}

impl fmt::Display for LoggingChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self.0 {
            None => fl!("ui-profile-session-logging-inherit"),
            Some(true) => fl!("ui-profile-session-logging-on"),
            Some(false) => fl!("ui-profile-session-logging-off"),
        })
    }
}

/// Where an SSH profile's shell opens, as the C# "SSH mode" list names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SshModeChoice(SshMode);

impl SshModeChoice {
    /// The choices, in the C# order.
    const ALL: [Self; 2] = [Self(SshMode::Embedded), Self(SshMode::External)];
}

impl fmt::Display for SshModeChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self.0 {
            SshMode::Embedded => fl!("ui-profile-ssh-mode-embedded"),
            SshMode::External => fl!("ui-profile-ssh-mode-external"),
        })
    }
}

/// The C# "SSH mode" list of an SSH profile's form: in a tab, or in `PuTTY`, which is then
/// explained.
fn ssh_mode_choice(draft: &ProfileDraft) -> Element<'_, Message> {
    let mut mode = column![
        dialog_parts::label(fl!("ui-profile-ssh-mode")),
        pick_list(
            SshModeChoice::ALL.to_vec(),
            Some(SshModeChoice(draft.ssh_mode)),
            |SshModeChoice(mode)| Message::App(AppMessage::ProfileChoice(ProfileChoice::SshMode(
                mode
            ))),
        )
        .style(styles::pick_list)
        .menu_style(styles::menu)
        .width(Length::Fill),
    ]
    .spacing(spacing::XS);
    if draft.ssh_mode == SshMode::External {
        mode = mode.push(dialog_parts::hint(fl!("ui-profile-ssh-mode-external-desc")));
    }
    mode.into()
}

/// A profile's operating system of the far end in its form's list, as the C# names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RemoteOsChoice(RemoteOs);

impl fmt::Display for RemoteOsChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self.0 {
            RemoteOs::Auto => fl!("ui-profile-remote-os-auto"),
            RemoteOs::Windows => fl!("ui-profile-remote-os-windows"),
            RemoteOs::Linux => fl!("ui-profile-remote-os-linux"),
        })
    }
}

/// The C# "Operating system of the far end" list of the General tab: Automatic keeps the
/// guess from the protocol, which is wrong for SSH into a Windows server.
fn remote_os_choice(draft: &ProfileDraft) -> Element<'_, Message> {
    column![
        dialog_parts::label(fl!("ui-profile-remote-os")),
        pick_list(
            RemoteOs::ALL.map(RemoteOsChoice).to_vec(),
            Some(RemoteOsChoice(draft.remote_os)),
            |RemoteOsChoice(remote_os)| Message::App(AppMessage::ProfileChoice(
                ProfileChoice::RemoteOs(remote_os)
            )),
        )
        .style(styles::pick_list)
        .menu_style(styles::menu)
        .width(REMOTE_OS_LIST_WIDTH),
        dialog_parts::hint(fl!("ui-profile-remote-os-hint")),
    ]
    .spacing(spacing::XS)
    .into()
}

/// Whether the profile's sessions keep a transcript, as the C# server dialog's choice.
fn session_logging_choice(draft: &ProfileDraft) -> Element<'_, Message> {
    column![
        dialog_parts::label(fl!("ui-profile-session-logging")),
        pick_list(
            LoggingChoice::ALL.to_vec(),
            Some(LoggingChoice(draft.session_logging)),
            |LoggingChoice(logging)| Message::App(AppMessage::ProfileChoice(
                ProfileChoice::SessionLogging(logging)
            )),
        )
        .style(styles::pick_list)
        .menu_style(styles::menu)
        .width(Length::Fill),
        dialog_parts::hint(fl!("ui-profile-session-logging-hint")),
    ]
    .spacing(spacing::XS)
    .into()
}

/// An SSH agent preference in the Settings page's list, named as the C# Heimdall names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AgentChoice(AgentPreference);

/// The RDP connection timeouts offered, in seconds, 0 for none: within the C# range.
const CONNECT_TIMEOUTS: [u32; 9] = [0, 15, 30, 45, 60, 90, 120, 300, 600];

/// An RDP connection timeout as the list names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TimeoutChoice(u32);

impl std::fmt::Display for TimeoutChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&if self.0 == 0 {
            fl!("ui-settings-rdp-connect-timeout-off")
        } else {
            fl!("ui-settings-rdp-connect-timeout-seconds", seconds = self.0)
        })
    }
}

/// An open sessions threshold as the list names it: its number, as the C# field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionsChoice(u32);

impl std::fmt::Display for SessionsChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A family of the terminals' text, as the list names it: by its own name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FontChoice(String);

impl std::fmt::Display for FontChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What Ctrl+V does, as the list names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CtrlVChoice(CtrlVPaste);

impl std::fmt::Display for CtrlVChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self.0 {
            CtrlVPaste::Always => fl!("ui-settings-ctrl-v-always"),
            CtrlVPaste::OutsideFullScreenPrograms => fl!("ui-settings-ctrl-v-outside"),
            CtrlVPaste::Never => fl!("ui-settings-ctrl-v-never"),
        })
    }
}

/// A minimum contrast in the Settings page's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ContrastChoice(TerminalMinimumContrast);

impl std::fmt::Display for ContrastChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self.0 {
            TerminalMinimumContrast::Off => fl!("ui-settings-minimum-contrast-off"),
            TerminalMinimumContrast::Low => fl!("ui-settings-minimum-contrast-low"),
            TerminalMinimumContrast::Standard => fl!("ui-settings-minimum-contrast-standard"),
            TerminalMinimumContrast::High => fl!("ui-settings-minimum-contrast-high"),
        })
    }
}

/// What Ctrl+K does in a terminal, as the list names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CtrlKChoice(CtrlKTerminal);

impl std::fmt::Display for CtrlKChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self.0 {
            CtrlKTerminal::QuickConnect => fl!("ui-settings-ctrl-k-quick-connect"),
            CtrlKTerminal::SendToSession => fl!("ui-settings-ctrl-k-send"),
        })
    }
}

/// An execution policy as the list names it, as the C# does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PolicyChoice(ExecutionPolicy);

impl std::fmt::Display for PolicyChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self.0 {
            ExecutionPolicy::Default => fl!("ui-settings-powershell-policy-default"),
            // `PowerShell`'s own words: not translated, as in the C#.
            other => other.name().to_owned(),
        })
    }
}

impl fmt::Display for AgentChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self.0 {
            AgentPreference::OpenSshFirst => fl!("ui-settings-ssh-agent-openssh-first"),
            AgentPreference::PageantFirst => fl!("ui-settings-ssh-agent-pageant-first"),
            AgentPreference::OpenSshOnly => fl!("ui-settings-ssh-agent-openssh-only"),
            AgentPreference::PageantOnly => fl!("ui-settings-ssh-agent-pageant-only"),
        })
    }
}

/// A colour scheme in the Settings page's list, named as the C# Heimdall names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SchemeChoice(ColorScheme);

impl fmt::Display for SchemeChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&match self.0 {
            ColorScheme::Standard => fl!("ui-scheme-default"),
            ColorScheme::Dracula => fl!("ui-scheme-dracula"),
            ColorScheme::SolarizedDark => fl!("ui-scheme-solarized-dark"),
            ColorScheme::Monokai => fl!("ui-scheme-monokai"),
            ColorScheme::Nord => fl!("ui-scheme-nord"),
        })
    }
}

impl fmt::Display for KeysChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&texts::special_keys(self.0))
    }
}

fn search_field_id() -> iced::widget::Id {
    iced::widget::Id::new("tree-search")
}

/// Widget identifier of the status bar's tunnels button, which shows a glyph and a number.
#[must_use]
pub fn tunnels_toggle_id() -> iced::widget::Id {
    iced::widget::Id::new("status-tunnels")
}

/// Widget identifier of the toolbar's Lock button, which shows a glyph alone.
#[must_use]
pub fn toolbar_lock_id() -> iced::widget::Id {
    iced::widget::Id::new("toolbar-lock")
}

/// Widget identifier of the toolbar's Share button, which shows a glyph alone.
#[must_use]
pub fn toolbar_share_id() -> iced::widget::Id {
    iced::widget::Id::new("toolbar-share")
}

/// Widget identifier of the button hiding the sidebar, or showing it again: a glyph alone.
#[must_use]
pub fn sidebar_toggle_id() -> iced::widget::Id {
    iced::widget::Id::new("sidebar-toggle")
}

/// Widget identifier of the sidebar's Add button, which shows a glyph alone.
#[must_use]
pub fn tree_add_id() -> iced::widget::Id {
    iced::widget::Id::new("tree-add")
}

/// Widget identifier of the button listing every tab, which shows a glyph alone.
#[must_use]
pub fn tab_list_id() -> iced::widget::Id {
    iced::widget::Id::new("tab-list")
}

/// Widget identifier of the folder row the tree brings into view for its request `count`.
#[must_use]
pub fn tree_reveal_id(count: u64) -> iced::widget::Id {
    iced::widget::Id::from(format!("tree-reveal-{count}"))
}

/// Widget identifier of tab `tab` on the strip.
#[must_use]
pub fn tab_id(tab: TabId) -> iced::widget::Id {
    iced::widget::Id::from(format!("tab-{}", tab.value()))
}

/// Widget identifier of the session tree's scroll area.
#[must_use]
pub fn tree_scroll_id() -> iced::widget::Id {
    iced::widget::Id::new("tree-scroll")
}

/// Widget identifier of the row of tabs, which scrolls sideways.
#[must_use]
pub fn tab_strip_id() -> iced::widget::Id {
    iced::widget::Id::new("tab-strip")
}

/// Widget identifier of the close button of tab `tab` on the strip, which shows a glyph
/// alone.
#[must_use]
pub fn tab_close_id(tab: TabId) -> iced::widget::Id {
    iced::widget::Id::from(format!("tab-close-{}", tab.value()))
}

/// Widget identifier of the main window's whole content: the fields Tab goes through under
/// a dialog, those of the tabs' own windows left out.
fn main_area_id() -> iced::widget::Id {
    iced::widget::Id::new("main-window")
}

/// The open dialog, whose fields alone Tab goes through.
fn dialog_area_id() -> iced::widget::Id {
    iced::widget::Id::new("dialog")
}

fn vault_field_id(index: usize) -> iced::widget::Id {
    iced::widget::Id::from(format!("vault-field-{index}"))
}

/// What a vault dialog says: its title, what it explains, its fields' labels, its action
/// and what it says while the action runs.
struct VaultTexts {
    /// Its title.
    title: String,
    /// What it explains under its title, if anything.
    body: Option<String>,
    /// Its fields' labels, in order.
    labels: Vec<String>,
    /// Its main button's label.
    action: String,
    /// What it says while the action runs.
    busy: String,
}

/// What the vault dialog of `mode` says, as the C# dialog of each.
fn vault_texts(mode: VaultMode) -> VaultTexts {
    let master = || fl!("ui-vault-field-master");
    let new = || fl!("ui-vault-field-new");
    let confirm = || fl!("ui-vault-field-confirm");
    let (title, body, labels, action, busy) = match mode {
        VaultMode::Unlock => (
            fl!("ui-vault-unlock-title"),
            None,
            vec![master()],
            fl!("ui-vault-unlock-button"),
            fl!("ui-vault-unlock-busy"),
        ),
        VaultMode::Locked => (
            fl!("ui-vault-locked-title"),
            Some(fl!("ui-vault-locked-body")),
            vec![master()],
            fl!("ui-vault-unlock-button"),
            fl!("ui-vault-unlock-busy"),
        ),
        VaultMode::Create => (
            fl!("ui-vault-enable-title"),
            Some(fl!("ui-vault-enable-body")),
            vec![new(), confirm()],
            fl!("ui-vault-enable-button"),
            fl!("ui-vault-enable-busy"),
        ),
        VaultMode::Change => (
            fl!("ui-vault-change-title"),
            None,
            vec![fl!("ui-vault-field-current"), new(), confirm()],
            fl!("ui-vault-change-button"),
            fl!("ui-vault-change-busy"),
        ),
        VaultMode::Disable => (
            fl!("ui-vault-disable-title"),
            Some(fl!("ui-vault-disable-warning")),
            vec![master()],
            fl!("ui-vault-disable-button"),
            fl!("ui-vault-disable-busy"),
        ),
    };
    VaultTexts {
        title,
        body,
        labels,
        action,
        busy,
    }
}

/// The vault's dialogs, as the C# Heimdall's: the master password asked at start, the lock
/// screen, and the master password enabled, changed or disabled.
fn vault_dialog<'a>(
    dialog: &'a VaultDialog,
    fields: &'a [Zeroizing<String>; 3],
) -> Element<'a, Message> {
    let VaultTexts {
        title,
        body,
        labels,
        action,
        busy,
    } = vault_texts(dialog.mode);
    // The new master password's field: its strength is said as it is typed, and the
    // confirmation follows it.
    let new_field = match dialog.mode {
        VaultMode::Create => Some(0),
        VaultMode::Change => Some(1),
        VaultMode::Unlock | VaultMode::Locked | VaultMode::Disable => None,
    };
    let count = labels.len();
    // As the C#: the unlock prompt centred, the rest at the left.
    let title = if matches!(dialog.mode, VaultMode::Unlock | VaultMode::Locked) {
        dialog_parts::centred_title(title)
    } else {
        dialog_parts::title(title)
    };
    let mut form = Column::new().spacing(spacing::SM);
    if let Some(body) = body {
        // Disabling says what it costs on a warning's card, the others explain in a caption.
        let said: Element<'a, Message> = if dialog.mode == VaultMode::Disable {
            dialog_parts::warning_card(body)
        } else {
            dialog_parts::hint(body).into()
        };
        form = form.push(said);
    }
    for (index, label) in labels.into_iter().enumerate() {
        let mut input = styles::field("", fields[index].as_str())
            .style(styles::text_input)
            .id(vault_field_id(index))
            .secure(true);
        if !dialog.busy {
            input = input
                .on_input(move |value| Message::VaultField { index, value })
                .on_submit(if index + 1 < count {
                    Message::FocusVaultField(index + 1)
                } else {
                    Message::SubmitVault
                });
        }
        form = form.push(dialog_parts::field(label, input));
        if new_field == Some(index) {
            form = form.push(dialog_parts::hint(policy_line(fields[index].as_str())));
        }
    }
    if let Some(problem) = &dialog.problem {
        // A lockout on a warning's card, as the C# dialog; a refusal in the error colour.
        let said: Element<'a, Message> = match problem {
            VaultProblem::LockedOut { .. } => dialog_parts::warning_card(vault_problem(problem)),
            _ => dialog_parts::error(vault_problem(problem)).into(),
        };
        form = form.push(said);
    }
    if dialog.busy {
        let busy = if dialog.hello_waiting {
            fl!("ui-vault-hello-unlock-busy")
        } else {
            busy
        };
        form = form.push(dialog_parts::note(busy));
    }
    // As in C#: a new password is taken once it follows the rules and is typed twice alike.
    let ready = new_field.is_none_or(|index| {
        master_password_problem(fields[index].as_str()).is_none()
            && fields[index].as_str() == fields[index + 1].as_str()
    });
    dialog_parts::form(title, form, vault_buttons(dialog, action, ready))
}

/// The vault dialog's buttons: Windows Hello first when offered, at the left, as the C#
/// dialog offers it beside the master password; then, at the bottom right, Cancel, except
/// on the lock screen, and `action`, taken once `ready`. Locked out, no try is taken until
/// the minutes said are over, Windows Hello's included; nothing is while a try is under way.
fn vault_buttons(
    dialog: &VaultDialog,
    action: String,
    ready: bool,
) -> iced::widget::Row<'_, Message> {
    let locked_out = matches!(
        dialog.problem,
        Some(VaultProblem::LockedOut { until }) if until > std::time::SystemTime::now()
    );
    let mut buttons = Vec::new();
    // The lock screen has no Cancel; the one asked at start quits.
    if dialog.mode != VaultMode::Locked {
        buttons.push(dialog_parts::cancel());
    }
    buttons.push(dialog_parts::confirm(
        action,
        (!dialog.busy && ready && !locked_out).then_some(Message::SubmitVault),
    ));
    let buttons = dialog_parts::buttons(buttons);
    if !dialog.hello {
        return buttons;
    }
    let hello = dialog_parts::action(fl!("ui-vault-hello-unlock-button"), styles::secondary)
        .on_press_maybe((!dialog.busy && !locked_out).then_some(Message::App(
            AppMessage::VaultHello(VaultHelloMessage::Unlock),
        )));
    row![hello, buttons]
        .spacing(spacing::SM)
        .align_y(iced::Alignment::Center)
}

/// The PIN's dialogs, as the C# Heimdall's: the PIN asked at start, and the one setting,
/// changing or removing it.
fn pin_dialog<'a>(
    dialog: &'a PinDialog,
    fields: &'a [Zeroizing<String>; 3],
) -> Element<'a, Message> {
    let (title, labels, action) = match dialog.mode {
        PinMode::Start { .. } => (
            fl!("ui-pin-enter-title"),
            vec![fl!("ui-pin-field-pin")],
            fl!("ui-pin-unlock-button"),
        ),
        PinMode::Setup { current } => {
            let mut labels = Vec::new();
            if current {
                labels.push(fl!("ui-pin-field-current"));
            }
            labels.push(fl!("ui-pin-field-new"));
            labels.push(fl!("ui-pin-field-confirm"));
            (fl!("ui-pin-setup-title"), labels, fl!("ui-pin-save-button"))
        }
    };
    let count = labels.len();
    let mut form = Column::new().spacing(spacing::MD);
    for (index, label) in labels.into_iter().enumerate() {
        let input = styles::field("", fields[index].as_str())
            .style(styles::text_input)
            .id(vault_field_id(index))
            .secure(true)
            .on_input(move |value| Message::VaultField { index, value })
            .on_submit(if index + 1 < count {
                Message::FocusVaultField(index + 1)
            } else {
                Message::SubmitPin
            });
        // As the C# PIN dialogs: the label in the secondary text above its box.
        form = form.push(column![dialog_parts::dialog_label(label), input].spacing(PIN_LABEL_GAP));
    }
    if let Some(problem) = &dialog.problem {
        // A lockout on a warning's card, as the C# dialog; a refusal in the error colour.
        let said: Element<'a, Message> = match problem {
            PinFailure::LockedOut { .. } => dialog_parts::warning_card(pin_problem_text(problem)),
            _ => dialog_parts::error(pin_problem_text(problem)).into(),
        };
        form = form.push(said);
    }
    // Locked out, no try is taken until the minutes said are over.
    let open = !matches!(
        dialog.problem,
        Some(PinFailure::LockedOut { until }) if until > std::time::SystemTime::now()
    );
    let mut buttons = Vec::new();
    if dialog.mode == (PinMode::Setup { current: true }) {
        buttons.push(
            dialog_parts::action(fl!("ui-pin-remove-button"), styles::secondary)
                .on_press_maybe(open.then_some(Message::RemovePin)),
        );
    }
    buttons.push(dialog_parts::cancel());
    buttons.push(dialog_parts::confirm(
        action,
        open.then_some(Message::SubmitPin),
    ));
    // As the C# PIN dialogs, the title centred.
    dialog_parts::form(
        dialog_parts::centred_title(title),
        form,
        dialog_parts::buttons(buttons),
    )
}

/// Space between a PIN's label and its box, as the C# label's bottom margin.
const PIN_LABEL_GAP: f32 = 6.0;

fn pin_problem_text(problem: &PinFailure) -> String {
    match problem {
        PinFailure::Wrong { remaining } => fl!("ui-pin-problem-wrong", remaining = remaining),
        PinFailure::LockedOut { until } => fl!(
            "ui-pin-problem-locked-out",
            minutes = heimdall_core::lockout::minutes_left(*until, std::time::SystemTime::now())
        ),
        PinFailure::WrongCurrent => fl!("ui-pin-problem-wrong-current"),
        PinFailure::Refused(PinProblem::TooShort) => {
            fl!("ui-pin-problem-too-short", min = MIN_PIN_DIGITS)
        }
        PinFailure::Refused(PinProblem::TooLong) => {
            fl!("ui-pin-problem-too-long", max = MAX_PIN_DIGITS)
        }
        PinFailure::Refused(PinProblem::NotDigits) => fl!("ui-pin-problem-not-digits"),
        PinFailure::Mismatch => fl!("ui-pin-problem-mismatch"),
        PinFailure::System { detail } => fl!("ui-pin-problem-system", detail = detail.as_str()),
    }
}

/// What the dialog says of a new master password as it is typed, by the core's own rule.
fn policy_line(password: &str) -> String {
    if password.is_empty() {
        return fl!("ui-vault-policy-hint", min = MIN_MASTER_PASSWORD_CHARS);
    }
    match master_password_problem(password) {
        Some(VaultProblem::TooShort) => {
            fl!("ui-vault-policy-too-short", min = MIN_MASTER_PASSWORD_CHARS)
        }
        Some(_) => fl!(
            "ui-vault-policy-complexity",
            classes = MIN_MASTER_PASSWORD_CLASSES,
            long = LONG_MASTER_PASSWORD_CHARS
        ),
        None => fl!("ui-vault-policy-ok"),
    }
}

fn vault_problem(problem: &VaultProblem) -> String {
    match problem {
        VaultProblem::Unreadable => fl!("ui-vault-problem-unreadable"),
        VaultProblem::LockedOut { until } => fl!(
            "ui-vault-problem-locked-out",
            minutes = heimdall_core::lockout::minutes_left(*until, std::time::SystemTime::now())
        ),
        VaultProblem::Mismatch => fl!("ui-vault-problem-mismatch"),
        VaultProblem::TooShort => {
            fl!("ui-vault-policy-too-short", min = MIN_MASTER_PASSWORD_CHARS)
        }
        VaultProblem::TooSimple => fl!(
            "ui-vault-policy-complexity",
            classes = MIN_MASTER_PASSWORD_CLASSES,
            long = LONG_MASTER_PASSWORD_CHARS
        ),
        VaultProblem::NoSystemStore => fl!("ui-vault-problem-no-system-store"),
        VaultProblem::AlreadyExists => fl!("ui-vault-problem-exists"),
        VaultProblem::SecretDamaged => fl!("ui-vault-problem-secret-damaged"),
        VaultProblem::HelloLocked => fl!("ui-vault-problem-hello-locked"),
        VaultProblem::HelloNotFound => fl!("ui-vault-problem-hello-not-found"),
        VaultProblem::HelloFailed => fl!("ui-vault-problem-hello-failed"),
        VaultProblem::System { detail } => {
            fl!("ui-vault-problem-system", detail = detail.as_str())
        }
    }
}

/// What deleting `count` entries of a Files tab asks, the first named `name`; `folder`
/// when a folder is among them.
fn delete_question(name: &str, folder: bool, count: usize) -> String {
    if count > 1 {
        fl!("ui-dialog-delete-many-body", count = count)
    } else if folder {
        fl!("ui-dialog-delete-folder-body", name = name)
    } else {
        fl!("ui-dialog-delete-file-body", name = name)
    }
}

/// A question's text, then what it would lose of integrated editors' text not saved.
fn with_unsaved(body: Option<String>, unsaved: usize) -> String {
    let lost = (unsaved > 0).then(|| fl!("ui-dialog-unsaved-editors", count = unsaved));
    match (body, lost) {
        (Some(body), Some(lost)) => format!("{body}\n\n{lost}"),
        (Some(text), None) | (None, Some(text)) => text,
        (None, None) => String::new(),
    }
}

/// The title, text and action of a question the Settings page asks: resetting the RDP
/// defaults or every setting, writing the default SSH or RDP mode into every profile of its
/// protocol. `None` for any other dialog.
fn settings_question(dialog: &Dialog) -> Option<(String, String, String)> {
    let question = match dialog {
        Dialog::ConfirmResetRdpDefaults => (
            fl!("ui-dialog-reset-rdp-title"),
            fl!("ui-dialog-reset-rdp-body"),
            fl!("ui-settings-rdp-reset-defaults"),
        ),
        Dialog::ConfirmResetAllSettings => (
            fl!("ui-dialog-reset-all-title"),
            fl!("ui-dialog-reset-all-body"),
            fl!("ui-settings-reset-all"),
        ),
        Dialog::ConfirmProviderPreset(_) => (
            fl!("ui-dialog-provider-preset-title"),
            fl!("ui-dialog-provider-preset-body"),
            fl!("ui-dialog-provider-preset-replace"),
        ),
        Dialog::ConfirmApplySshMode {
            mode,
            changes,
            total,
        } => (
            fl!("ui-dialog-apply-ssh-mode-title"),
            fl!(
                "ui-dialog-apply-ssh-mode-body",
                mode = settings_page::ssh_mode_name(*mode),
                changes = (*changes),
                total = (*total)
            ),
            fl!("ui-settings-apply-mode-to-all"),
        ),
        Dialog::ConfirmApplyRdpMode {
            mode,
            changes,
            total,
        } => (
            fl!("ui-dialog-apply-rdp-mode-title"),
            fl!(
                "ui-dialog-apply-rdp-mode-body",
                mode = settings_page::rdp_mode_name(*mode),
                changes = (*changes),
                total = (*total)
            ),
            fl!("ui-settings-apply-mode-to-all"),
        ),
        _ => return None,
    };
    Some(question)
}

/// The title, text and action of a plain question: leaving the window with sessions live,
/// broadcasting input to every tab, recording every session, resetting the RDP settings,
/// writing the default SSH or RDP mode into every profile of its protocol, deleting
/// profiles or folders, terminating a Citrix session.
fn plain_question(dialog: &Dialog) -> (String, String, String) {
    if let Some(question) = settings_question(dialog) {
        return question;
    }
    match dialog {
        Dialog::ConfirmCitrixTerminate { force, .. } => {
            crate::citrix_view::terminate_question(*force)
        }
        Dialog::ConfirmDeleteProfile { name, .. } => (
            fl!("ui-dialog-delete-profile-title"),
            fl!("ui-dialog-delete-profile-body", name = name.as_str()),
            fl!("ui-dialog-delete-profile-confirm"),
        ),
        Dialog::ConfirmDelete {
            name,
            folder,
            count,
            ..
        } => (
            fl!("ui-dialog-delete-title"),
            delete_question(name, *folder, *count),
            fl!("ui-dialog-delete-confirm"),
        ),
        Dialog::ConfirmExit { live, unsaved } => (
            fl!("ui-dialog-exit-title"),
            with_unsaved(
                (*live > 0).then(|| fl!("ui-dialog-exit-body", count = (*live))),
                *unsaved,
            ),
            fl!("ui-dialog-exit-confirm"),
        ),
        Dialog::ConfirmSessionLogging => (
            fl!("ui-dialog-session-logging-title"),
            fl!("ui-dialog-session-logging-body"),
            fl!("ui-dialog-session-logging-confirm"),
        ),
        Dialog::ConfirmVaultHelloEnrolAgain => (
            fl!("ui-vault-hello-enrol-again-title"),
            fl!("ui-vault-hello-enrol-again-body"),
            fl!("ui-vault-hello-enrol-again-button"),
        ),
        Dialog::ConfirmDeleteMacro(name) => (
            fl!("ui-macro-editor-delete-macro"),
            fl!("ui-dialog-delete-macro-body", name = server_text(name)),
            fl!("ui-macros-delete"),
        ),
        // The values it sends are added by `lookup_question_view`.
        Dialog::ConfirmCredentialLookup { .. } => (
            fl!("ui-lookup-confirm-title"),
            fl!("ui-lookup-confirm-body"),
            fl!("ui-lookup-allow"),
        ),
        Dialog::ConfirmDeleteGateway {
            name,
            servers,
            gateways,
            folders,
            ..
        } => (
            fl!("ui-dialog-delete-gateway-title"),
            fl!(
                "ui-dialog-delete-gateway-body",
                name = server_text(name),
                servers = (*servers),
                gateways = (*gateways),
                folder_count = folders.len(),
                folders = folders
                    .iter()
                    .map(|path| server_text(path))
                    .collect::<Vec<_>>()
                    .join(FOLDER_LIST_SEPARATOR)
            ),
            fl!("ui-gateways-delete"),
        ),
        _ => (
            fl!("ui-dialog-broadcast-title"),
            fl!("ui-dialog-broadcast-body"),
            fl!("ui-dialog-broadcast-confirm"),
        ),
    }
}

/// A plain question drawn as the C# `MessageDialog`: the icon of its severity, its title,
/// its text, Cancel and its action.
fn plain_question_view<'a>(dialog: &Dialog) -> Element<'a, Message> {
    let (title, body, action) = plain_question(dialog);
    dialog_parts::question_defaulting(
        plain_severity(dialog),
        title,
        body,
        action,
        dialog.declines_on_enter(),
    )
}

/// The delete-gateway question, saying how many tunnel presets go through it: they stay,
/// and cannot start any more.
fn delete_gateway_view<'a>(dialog: &Dialog, presets: usize) -> Element<'a, Message> {
    let (title, mut body, action) = plain_question(dialog);
    if presets > 0 {
        body.push('\n');
        body.push_str(&fl!("ui-dialog-delete-gateway-presets", count = presets));
    }
    dialog_parts::question_defaulting(
        plain_severity(dialog),
        title,
        body,
        action,
        dialog.declines_on_enter(),
    )
}

/// The "Reset defaults" question where the SSH policy is not the default one: it is kept.
fn reset_all_view<'a>(dialog: &Dialog) -> Element<'a, Message> {
    let (title, mut body, action) = plain_question(dialog);
    body.push_str("\n\n");
    body.push_str(&fl!("ui-ssh-policy-kept"));
    dialog_parts::question_defaulting(
        plain_severity(dialog),
        title,
        body,
        action,
        dialog.declines_on_enter(),
    )
}

/// The question allowing the password manager, with what it sends and the gateway on the
/// way, one of `gateways`.
fn lookup_question_view<'a>(dialog: &Dialog, gateways: &[SshGateway]) -> Element<'a, Message> {
    let (title, mut body, action) = plain_question(dialog);
    if let Dialog::ConfirmCredentialLookup { target, .. } = dialog {
        let gateway = lookup_gateway(target, gateways);
        body.push_str("\n\n");
        body.push_str(&lookup_values(target, gateway.as_deref()));
    }
    dialog_parts::question_defaulting(
        plain_severity(dialog),
        title,
        body,
        action,
        dialog.declines_on_enter(),
    )
}

/// How serious a plain question is: a deletion destroys; leaving with sessions live,
/// broadcasting, resetting or rewriting settings warn; recording sessions informs.
fn plain_severity(dialog: &Dialog) -> Severity {
    match dialog {
        Dialog::ConfirmDeleteProfile { .. }
        | Dialog::ConfirmDelete { .. }
        | Dialog::ConfirmDeleteMacro(_)
        | Dialog::ConfirmDeleteGateway { .. } => Severity::Danger,
        Dialog::ConfirmSessionLogging => Severity::Info,
        _ => Severity::Warning,
    }
}

/// The OK that closes a dialog which only informs.
fn ok_button<'a>() -> iced::widget::Button<'a, Message> {
    dialog_parts::ok()
}

#[expect(clippy::too_many_lines, reason = "one arm per dialog")]
fn dialog_view<'a>(dialog: &'a Dialog, forms: &Forms<'a>, room: f32) -> Element<'a, Message> {
    match dialog {
        Dialog::AddTool(form) => crate::tool_picker::dialog(form),
        Dialog::SshPolicyUnusable(reason) => crate::crypto_policy_view::blocked(*reason),
        Dialog::ConfirmSshPolicyReset(reason) => {
            crate::crypto_policy_view::reset_question(*reason, dialog.declines_on_enter())
        }
        // The policy file is no setting: said when it holds something else than the default.
        Dialog::ConfirmResetAllSettings if forms.keeps_ssh_policy => reset_all_view(dialog),
        Dialog::ConfirmSavePropertiesEdit { name, .. } => properties_unsaved_dialog(name),
        Dialog::SudoPassword { name, .. } => sudo_password_dialog(name, forms.sudo_password),
        Dialog::ConfirmSudoDelete { names, more, .. } => {
            files_view::sudo_delete_question(names, *more)
        }
        Dialog::ConfirmCloseTab(_)
        | Dialog::ConfirmDisconnectDesktop { .. }
        | Dialog::ConfirmCloseTransfers { .. }
        | Dialog::ConfirmCloseEdits { .. }
        | Dialog::ConfirmCloseEditor { .. }
        | Dialog::ConfirmCloseTool { .. }
        | Dialog::ConfirmDiscardEditor { .. }
        | Dialog::ConfirmDownloadBinary { .. }
        | Dialog::ConfirmOpenLink { .. }
        | Dialog::ConfirmOpenRunnable { .. }
        | Dialog::ConfirmCloseTabs { .. }
        | Dialog::RenameTab { .. }
        | Dialog::SaveMacro { .. }
        | Dialog::CustomResolution { .. }
        | Dialog::ConfirmPaste { .. } => tab_dialog(dialog),
        Dialog::FolderName { .. }
        | Dialog::FolderTabName { .. }
        | Dialog::ConfirmDeleteFolder { .. }
        | Dialog::ConfirmConnectFolder { .. }
        | Dialog::RenameProfile { .. }
        | Dialog::BulkEdit { .. }
        | Dialog::ConfirmDeleteProfiles { .. } => folder_dialog(dialog),
        Dialog::ConfirmBroadcast
        | Dialog::ConfirmExit { .. }
        | Dialog::ConfirmSessionLogging
        | Dialog::ConfirmResetRdpDefaults
        | Dialog::ConfirmResetAllSettings
        | Dialog::ConfirmProviderPreset(_)
        | Dialog::ConfirmVaultHelloEnrolAgain
        | Dialog::ConfirmApplySshMode { .. }
        | Dialog::ConfirmApplyRdpMode { .. }
        | Dialog::ConfirmDeleteMacro(_)
        | Dialog::ConfirmDeleteProfile { .. }
        | Dialog::ConfirmCitrixTerminate { .. }
        | Dialog::ConfirmDelete { .. } => plain_question_view(dialog),
        Dialog::ConfirmCredentialLookup { .. } => lookup_question_view(dialog, forms.gateways),
        Dialog::ConfirmDeleteGateway { .. } => delete_gateway_view(dialog, forms.gateway_presets),
        Dialog::ConfirmSettingsExportPaths { count } => {
            crate::settings_file::export_question(*count)
        }
        Dialog::ConfirmSettingsImport(read) => crate::settings_file::import_question(read),
        Dialog::FileConflicts { rows, .. } => crate::conflicts_view::view(rows),
        Dialog::EditMacro(edited) => crate::macros_view::editor(edited, room),
        Dialog::ScheduledTask(form) => {
            let (choices, preview) = forms.scheduled.as_ref().map_or((&[][..], None), |inputs| {
                (inputs.choices.as_slice(), inputs.preview)
            });
            crate::scheduled_view::dialog(form, choices, preview)
        }
        Dialog::ConfirmDeleteScheduled { name, .. } => crate::scheduled_view::delete_question(name),
        Dialog::ConfirmDiscardScheduled(_) => crate::scheduled_view::discard_question(),
        Dialog::NewTunnel(form) => crate::tunnels_view::new_tunnel(
            form,
            forms.gateways,
            forms.tunnel_problem,
            forms.tunnel_attempts,
        ),
        Dialog::TunnelHostKey {
            host,
            port,
            fingerprint,
            algorithm,
            certificate,
        } => crate::tunnels_view::host_key(
            host,
            *port,
            fingerprint,
            algorithm,
            certificate.map(crate::texts::host_certificate_note),
        ),
        Dialog::ShareFolder(form) => crate::share_view::dialog(form),
        Dialog::MaskedCopy(state) => crate::masked_copy_view::dialog(state),
        Dialog::CastExport(state) => crate::cast_export::dialog(state),
        Dialog::ShareStarted => forms
            .share
            .map_or_else(|| iced::widget::space().into(), crate::share_view::started),
        Dialog::AskName { action, value, .. } => name_dialog(*action, value),
        Dialog::EditProfile { draft, error } => profile_form(draft, *error, forms),
        Dialog::ConfirmLocalCommand(confirmation) => local_command_dialog(confirmation),
        Dialog::ConfirmCitrixIca(confirmation) => citrix_ica_dialog(confirmation),
        Dialog::ConfirmRunScript(confirmation) => run_script_dialog(confirmation),
        Dialog::ConfirmTerminalDrop(upload) => terminal_drop_dialog(upload),
        Dialog::ConfirmSendCommand(confirmation) => send_command_dialog(confirmation),
        Dialog::ConfirmBroadcastCommand(confirmation) => broadcast_command_dialog(confirmation),
        Dialog::ConfirmPostConnect(confirmation) => post_connect_dialog(confirmation),
        Dialog::ConfirmRemoteForward(confirmation) => remote_forward_dialog(confirmation),
        Dialog::ForgetTrustedKey(key) => crate::trusted_keys_view::forget_question(key),
        Dialog::TrustedHostKeyDetails(entry) => crate::trusted_keys_view::details(entry),
        Dialog::RemoveTrustRule {
            rule,
            authority_returns,
            still_trusted,
        } => {
            crate::trusted_keys_view::remove_rule_question(rule, *authority_returns, still_trusted)
        }
        Dialog::ForgetTrustedServer { key, count } => {
            crate::trusted_keys_view::forget_server_question(key, *count)
        }
        Dialog::ImportDone(summary) => import_report(summary, ok_button()),
        Dialog::ScanAdded(summary) => {
            import_report_titled(summary, fl!("ui-dialog-scan-added-title"), ok_button())
        }
        Dialog::LegacyMigrationOffer(offer) => {
            let (title, body, decline, confirm) = crate::legacy_migration_view::offer(offer);
            // As the C# `ShowConfirm` at start, its question naming what was found.
            dialog_parts::choice(
                Severity::Info,
                title,
                dialog_parts::body(body),
                decline,
                confirm,
            )
        }
        Dialog::LegacyMigrationDone(done) => legacy_migration_done(done, ok_button()),
        Dialog::RestoreSessions(dialog) => crate::restore_view::view(dialog),
        Dialog::RecoveredEdits(dialog) => crate::recovered_view::view(dialog),
        Dialog::Shortcuts => crate::shortcuts_view::view(ok_button()),
        Dialog::FileProperties(properties) => {
            crate::files_view::properties(properties, ok_button())
        }
        Dialog::LocalFileProperties(properties) => {
            crate::files_view::local_properties(properties, ok_button())
        }
        Dialog::ExportDone { .. }
        | Dialog::ExportFailed { .. }
        | Dialog::ImportFailed { .. }
        | Dialog::SessionsUnreadable { .. }
        | Dialog::SessionsEmpty { .. }
        | Dialog::SessionsDone { .. }
        | Dialog::RdpNothing { .. }
        | Dialog::RdpDone(_)
        | Dialog::HostKeysUnreadable { .. }
        | Dialog::HostKeysEmpty
        | Dialog::HostKeysRulesFailed { .. }
        | Dialog::HostKeysNotRecorded { .. }
        | Dialog::HostKeysDone { .. }
        | Dialog::ImportNothing { .. }
        | Dialog::CitrixImportNothing { .. }
        | Dialog::CitrixImportDone(_)
        | Dialog::PasswordSaveFailed { .. }
        | Dialog::PasswordForgetFailed { .. }
        | Dialog::PasswordPurgeUnrecorded
        | Dialog::StoreUnreadable { .. }
        | Dialog::StoreError { .. }
        | Dialog::StoreChanged { .. }
        | Dialog::ConfigRecovered { .. }
        | Dialog::MacrosCopied { .. }
        | Dialog::MacrosForTheRun => report(dialog, ok_button()),
        Dialog::SessionsPreview(_)
        | Dialog::RdpPreview(_)
        | Dialog::HostKeysPreview(_)
        | Dialog::ConfirmImportFile(_)
        | Dialog::ProfileImportPreview(_)
        | Dialog::ConfirmCitrixImport(_) => import_preview(dialog, room),
        Dialog::NetworkScan(scan) => crate::network_scan_view::dialog(scan),
        Dialog::Vault(vault) => vault_dialog(vault, forms.vault),
        Dialog::BulkPassword {
            ids,
            skipped,
            refused,
        } => bulk_password_dialog(ids.len(), *skipped, *refused, forms.bulk_password),
        Dialog::Pin(pin) => pin_dialog(pin, forms.vault),
        Dialog::EditGateway { draft, error, .. } => gateway_dialog(draft, *error, forms, room),
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::{NativeCode, Physical};
    use iced::keyboard::{Key, Location, Modifiers};

    use super::*;

    #[test]
    fn the_second_press_of_a_double_click_on_a_tool_does_not_open_a_second_tab() {
        use heimdall_app::tools::ToolId;
        let start = std::time::Instant::now();
        let mut last = None;
        assert!(!repeats_open(&mut last, ToolId::Uuid, start));
        let soon = start + REPEAT_OPEN_WINDOW / 2;
        assert!(repeats_open(&mut last, ToolId::Uuid, soon));
        // Another tool, or the same one later on, opens.
        assert!(!repeats_open(&mut last, ToolId::Ping, soon));
        let later = soon + REPEAT_OPEN_WINDOW;
        assert!(!repeats_open(&mut last, ToolId::Ping, later));
    }

    #[test]
    fn the_window_of_a_double_click_slides_with_each_press() {
        let start = std::time::Instant::now();
        let id = ProfileId::new("a");
        let mut last = None;
        assert!(!repeats_press(&mut last, &id, start));
        let step = REPEAT_OPEN_WINDOW * 3 / 4;
        assert!(repeats_press(&mut last, &id, start + step));
        // Past the window of the first press, within that of the second: still a repeat.
        assert!(repeats_press(&mut last, &id, start + step * 2));
        assert!(!repeats_press(
            &mut last,
            &id,
            start + step * 2 + REPEAT_OPEN_WINDOW * 2
        ));
        // Another session is a press of its own.
        assert!(!repeats_press(
            &mut last,
            &ProfileId::new("b"),
            start + step * 2 + REPEAT_OPEN_WINDOW * 2
        ));
    }

    #[test]
    fn a_saved_sidebar_width_is_kept_only_when_a_drag_chose_it() {
        assert_eq!(kept_sidebar_width(None), None, "never dragged");
        assert_eq!(
            kept_sidebar_width(Some(260.0)),
            None,
            "the old default, saved by every earlier version, gives way to the new one"
        );
        assert_eq!(kept_sidebar_width(Some(300.0)), Some(300.0), "dragged");
        assert_eq!(kept_sidebar_width(Some(9000.0)), Some(SIDEBAR_MAX_WIDTH));
        assert_eq!(kept_sidebar_width(Some(f32::NAN)), None);
    }

    fn pressed(key: Named, modifiers: Modifiers) -> iced::Event {
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: Key::Named(key),
            modified_key: Key::Named(key),
            physical_key: Physical::Unidentified(NativeCode::Unidentified),
            location: Location::Standard,
            modifiers,
            text: None,
            repeat: false,
        })
    }

    fn message(key: Named, modifiers: Modifiers, status: event::Status) -> Option<Message> {
        window_event(pressed(key, modifiers), status, window::Id::unique())
    }

    #[test]
    fn a_bitmap_file_gives_its_image_without_its_header_and_nothing_else_does() {
        let mut file = b"BM".to_vec();
        file.extend_from_slice(&[0; 12]);
        file.extend_from_slice(b"dib");
        assert_eq!(dib_of_bitmap_file(&file), Some(&b"dib"[..]));
        // A header with nothing after it, a short file, another format: no image.
        assert_eq!(dib_of_bitmap_file(&file[..BITMAP_FILE_HEADER_BYTES]), None);
        assert_eq!(dib_of_bitmap_file(b"BM"), None);
        assert_eq!(dib_of_bitmap_file(b""), None);
        let mut png = b"PNG image".to_vec();
        png.extend_from_slice(&[0; 20]);
        assert_eq!(dib_of_bitmap_file(&png), None);
    }

    #[test]
    fn ctrl_and_a_digit_left_by_every_widget_shows_that_tab_on_qwerty_and_azerty() {
        use keyboard::key::Code;
        let digit = |typed: &str, code: Code, modifiers, status, repeat| {
            window_event(
                iced::Event::Keyboard(keyboard::Event::KeyPressed {
                    key: Key::Character(typed.into()),
                    modified_key: Key::Character(typed.into()),
                    physical_key: Physical::Code(code),
                    location: Location::Standard,
                    modifiers,
                    text: None,
                    repeat,
                }),
                status,
                window::Id::unique(),
            )
        };
        let rows = [
            (Code::Digit1, "1", "&"),
            (Code::Digit2, "2", "\u{e9}"),
            (Code::Digit3, "3", "\""),
            (Code::Digit4, "4", "'"),
            (Code::Digit5, "5", "("),
            (Code::Digit6, "6", "-"),
            (Code::Digit7, "7", "\u{e8}"),
            (Code::Digit8, "8", "_"),
            (Code::Digit9, "9", "\u{e7}"),
        ];
        for (place, (code, qwerty, azerty)) in (1..).zip(rows) {
            for typed in [qwerty, azerty] {
                assert!(
                    matches!(
                        digit(typed, code, Modifiers::CTRL, event::Status::Ignored, false),
                        Some(Message::Shortcut(WindowShortcut::GoToTab(got))) if got == place
                    ),
                    "Ctrl+{typed} on {code:?}"
                );
                assert!(
                    digit(typed, code, Modifiers::CTRL, event::Status::Captured, false).is_none(),
                    "a terminal keeps Ctrl+{typed}, as the C# leaves it to one"
                );
                assert!(
                    digit(typed, code, Modifiers::CTRL, event::Status::Ignored, true).is_none(),
                    "held, it does not repeat"
                );
            }
        }
        assert!(!matches!(
            digit(
                "1",
                Code::Digit1,
                Modifiers::CTRL | Modifiers::SHIFT,
                event::Status::Ignored,
                false
            ),
            Some(Message::Shortcut(WindowShortcut::GoToTab(_)))
        ));
        assert!(matches!(
            digit(
                "0",
                Code::Digit0,
                Modifiers::CTRL,
                event::Status::Ignored,
                false
            ),
            Some(Message::Shortcut(WindowShortcut::Zoom(Zoom::Reset)))
        ));
    }

    #[test]
    fn ctrl_f4_closes_and_ctrl_shift_page_keys_move_the_tab_whatever_no_widget_took() {
        let named = |key: Named, modifiers, repeat| {
            window_event(
                iced::Event::Keyboard(keyboard::Event::KeyPressed {
                    key: Key::Named(key),
                    modified_key: Key::Named(key),
                    physical_key: Physical::Unidentified(keyboard::key::NativeCode::Unidentified),
                    location: Location::Standard,
                    modifiers,
                    text: None,
                    repeat,
                }),
                event::Status::Ignored,
                window::Id::unique(),
            )
        };
        assert!(matches!(
            named(Named::F4, Modifiers::CTRL, false),
            Some(Message::Shortcut(WindowShortcut::CloseTab))
        ));
        assert!(
            named(Named::F4, Modifiers::CTRL, true).is_none(),
            "held, it closes one tab"
        );
        let both = Modifiers::CTRL | Modifiers::SHIFT;
        assert!(matches!(
            named(Named::PageUp, both, false),
            Some(Message::Shortcut(WindowShortcut::MoveTabLeft))
        ));
        assert!(matches!(
            named(Named::PageDown, both, true),
            Some(Message::Shortcut(WindowShortcut::MoveTabRight))
        ));
    }

    #[test]
    fn ctrl_shift_r_left_by_every_widget_reopens_and_a_session_keeps_its_own() {
        use keyboard::key::Code;
        let r = |modifiers, status, repeat| {
            window_event(
                iced::Event::Keyboard(keyboard::Event::KeyPressed {
                    key: Key::Character("R".into()),
                    modified_key: Key::Character("R".into()),
                    physical_key: Physical::Code(Code::KeyR),
                    location: Location::Standard,
                    modifiers,
                    text: None,
                    repeat,
                }),
                status,
                window::Id::unique(),
            )
        };
        let both = Modifiers::CTRL | Modifiers::SHIFT;
        assert!(matches!(
            r(both, event::Status::Ignored, false),
            Some(Message::Shortcut(WindowShortcut::ReopenClosedTab))
        ));
        assert!(
            r(both, event::Status::Captured, false).is_none(),
            "a terminal or a desktop keeps it, as the C# leaves it to one"
        );
        assert!(
            r(both, event::Status::Ignored, true).is_none(),
            "held, it reopens one close"
        );
        assert!(!matches!(
            r(Modifiers::CTRL, event::Status::Ignored, false),
            Some(Message::Shortcut(WindowShortcut::ReopenClosedTab))
        ));
    }

    #[test]
    fn f1_left_by_every_widget_shows_the_shortcuts_and_a_session_keeps_its_own() {
        let f1 = |modifiers, status| {
            window_event(
                iced::Event::Keyboard(keyboard::Event::KeyPressed {
                    key: Key::Named(Named::F1),
                    modified_key: Key::Named(Named::F1),
                    physical_key: Physical::Code(keyboard::key::Code::F1),
                    location: Location::Standard,
                    modifiers,
                    text: None,
                    repeat: false,
                }),
                status,
                window::Id::unique(),
            )
        };
        assert!(matches!(
            f1(Modifiers::empty(), event::Status::Ignored),
            Some(Message::Shortcut(WindowShortcut::Help))
        ));
        assert!(
            f1(Modifiers::empty(), event::Status::Captured).is_none(),
            "a terminal's program gets it"
        );
        assert!(!matches!(
            f1(Modifiers::SHIFT, event::Status::Ignored),
            Some(Message::Shortcut(WindowShortcut::Help))
        ));
    }

    #[test]
    fn ctrl_comma_left_by_every_widget_is_the_settings_shortcut() {
        let comma = |status| {
            window_event(
                iced::Event::Keyboard(keyboard::Event::KeyPressed {
                    key: Key::Character(",".into()),
                    modified_key: Key::Character(",".into()),
                    physical_key: Physical::Unidentified(NativeCode::Unidentified),
                    location: Location::Standard,
                    modifiers: Modifiers::CTRL,
                    text: None,
                    repeat: false,
                }),
                status,
                window::Id::unique(),
            )
        };
        assert!(matches!(
            comma(event::Status::Ignored),
            Some(Message::Shortcut(WindowShortcut::Settings))
        ));
        assert!(
            comma(event::Status::Captured).is_none(),
            "a field that took it keeps it"
        );
    }

    #[test]
    fn the_schemes_are_listed_by_their_csharp_names() {
        assert_eq!(
            ColorScheme::ALL.map(|scheme| SchemeChoice(scheme).to_string()),
            ["Default", "Dracula", "Solarized Dark", "Monokai", "Nord"]
        );
    }

    #[test]
    fn the_vnc_qualities_are_listed_by_the_csharp_toolbar_names_in_its_order() {
        assert_eq!(
            VncQuality::ALL.map(|quality| QualityChoice(quality).to_string()),
            ["Best Quality", "Balanced", "Performance", "Low Bandwidth"]
        );
    }

    #[test]
    fn a_vnc_desktop_is_fitted_and_an_rdp_one_as_its_profile_asks_unless_chosen() {
        use heimdall_core::profile::{ProfileId, RdpOptions, RdpProfile, Resolution, VncProfile};

        let vnc = VncProfile {
            remote_os: heimdall_core::profile::RemoteOs::default(),
            id: ProfileId::new("v"),
            name: "v".to_owned(),
            group: None,
            host: "h".to_owned(),
            port: 5900,
            view_only: false,
            allow_no_password: false,
            require_tls: false,
            username: None,
            vault_entry: None,
        };
        assert!(fits_by_default(&TabProfile::Vnc(vnc)));
        let rdp = |options| {
            TabProfile::Rdp(RdpProfile {
                remote_os: heimdall_core::profile::RemoteOs::default(),
                extras: heimdall_core::profile::RdpExtras::default(),
                id: ProfileId::new("r"),
                name: "r".to_owned(),
                group: None,
                host: "h".to_owned(),
                port: 3389,
                username: None,
                domain: None,
                allow_tls_only: false,
                gateway: None,
                local_tunnel_port: None,
                redirect_clipboard: true,
                redirect_drives: false,
                options,
                vault_entry: None,
                forwards: heimdall_core::profile::Forwards::default(),
                follow_defaults: false,
                several_servers: false,
                anti_idle: false,
                auto_reconnect: true,
            })
        };
        let fixed = RdpOptions {
            resolution: Resolution::Fixed,
            ..RdpOptions::default()
        };
        for (options, fitted) in [
            (RdpOptions::default(), false),
            (
                RdpOptions {
                    dynamic_resolution: false,
                    ..RdpOptions::default()
                },
                true,
            ),
            (fixed, true),
            (
                RdpOptions {
                    scale_fixed: false,
                    ..fixed
                },
                false,
            ),
        ] {
            assert_eq!(fits_by_default(&rdp(options)), fitted, "{options:?}");
        }
    }

    #[test]
    fn f11_is_the_windows_full_screen_whatever_took_it() {
        let f11 = |modifiers: Modifiers, repeat: bool| {
            iced::Event::Keyboard(keyboard::Event::KeyPressed {
                key: Key::Named(Named::F11),
                modified_key: Key::Named(Named::F11),
                physical_key: Physical::Code(iced::keyboard::key::Code::F11),
                location: Location::Standard,
                modifiers,
                text: None,
                repeat,
            })
        };
        for status in [event::Status::Captured, event::Status::Ignored] {
            assert!(matches!(
                window_event(f11(Modifiers::empty(), false), status, window::Id::unique()),
                Some(Message::ToggleFullscreen)
            ));
        }
        assert!(
            !matches!(
                window_event(
                    f11(Modifiers::empty(), true),
                    event::Status::Ignored,
                    window::Id::unique()
                ),
                Some(Message::ToggleFullscreen)
            ),
            "held down, it switches once"
        );
        assert!(
            !matches!(
                window_event(
                    f11(Modifiers::CTRL, false),
                    event::Status::Ignored,
                    window::Id::unique()
                ),
                Some(Message::ToggleFullscreen)
            ),
            "Ctrl+F11 is the session's"
        );
        // Ctrl+Shift+F11 toggles it too, whoever took it, as the C# `FullscreenShortcutRouter`.
        let both = Modifiers::CTRL | Modifiers::SHIFT;
        for status in [event::Status::Captured, event::Status::Ignored] {
            assert!(matches!(
                window_event(f11(both, false), status, window::Id::unique()),
                Some(Message::ToggleFullscreen)
            ));
        }
        assert!(
            !matches!(
                window_event(
                    f11(both, true),
                    event::Status::Ignored,
                    window::Id::unique()
                ),
                Some(Message::ToggleFullscreen)
            ),
            "held down, it switches once"
        );
        assert!(
            !matches!(
                window_event(
                    f11(both | Modifiers::ALT, false),
                    event::Status::Ignored,
                    window::Id::unique()
                ),
                Some(Message::ToggleFullscreen)
            ),
            "Ctrl+Alt+Shift+F11 is the session's"
        );
    }

    #[test]
    fn ctrl_f_goes_to_the_search_only_when_no_widget_took_it() {
        let ctrl_f = || {
            let key = Key::Character("f".into());
            iced::Event::Keyboard(keyboard::Event::KeyPressed {
                key: key.clone(),
                modified_key: key,
                physical_key: Physical::Unidentified(NativeCode::Unidentified),
                location: Location::Standard,
                modifiers: Modifiers::CTRL,
                text: None,
                repeat: false,
            })
        };
        assert!(matches!(
            window_event(ctrl_f(), event::Status::Ignored, window::Id::unique()),
            Some(Message::FocusSearch)
        ));
        assert!(
            window_event(ctrl_f(), event::Status::Captured, window::Id::unique()).is_none(),
            "a terminal's Ctrl+F stays its own"
        );
    }

    #[test]
    fn ctrl_e_n_and_k_reach_the_window_only_when_no_widget_took_them() {
        let ctrl = |letter: &str, modifiers: Modifiers| {
            let key = Key::Character(letter.into());
            iced::Event::Keyboard(keyboard::Event::KeyPressed {
                key: key.clone(),
                modified_key: key,
                physical_key: Physical::Unidentified(NativeCode::Unidentified),
                location: Location::Standard,
                modifiers,
                text: None,
                repeat: false,
            })
        };
        let routed = |letter: &str, modifiers: Modifiers, status: event::Status| {
            window_event(ctrl(letter, modifiers), status, window::Id::unique())
        };
        assert!(matches!(
            routed("e", Modifiers::CTRL, event::Status::Ignored),
            Some(Message::TreeShortcut(TreeShortcut::Edit))
        ));
        assert!(matches!(
            routed("n", Modifiers::CTRL, event::Status::Ignored),
            Some(Message::TreeShortcut(TreeShortcut::New))
        ));
        // Ctrl+K, and Ctrl+Shift+K, open Quick Connect: a window shortcut a terminal and a
        // desktop leave uncaptured, unless the settings keep Ctrl+K for the terminal.
        for (letter, modifiers) in [
            ("k", Modifiers::CTRL),
            ("K", Modifiers::CTRL | Modifiers::SHIFT),
        ] {
            assert!(
                matches!(
                    routed(letter, modifiers, event::Status::Ignored),
                    Some(Message::Shortcut(WindowShortcut::QuickConnect))
                ),
                "{modifiers:?}"
            );
            assert!(
                routed(letter, modifiers, event::Status::Captured).is_none(),
                "a shell's ^K, when the settings send it there, stays its own"
            );
        }
        assert!(
            routed("e", Modifiers::CTRL, event::Status::Captured).is_none(),
            "a shell's Ctrl+E, end of line, stays its own"
        );
        assert!(
            !matches!(
                routed(
                    "e",
                    Modifiers::CTRL | Modifiers::SHIFT,
                    event::Status::Ignored
                ),
                Some(Message::TreeShortcut(_))
            ),
            "Ctrl alone"
        );
        assert!(!matches!(
            routed("x", Modifiers::CTRL, event::Status::Ignored),
            Some(Message::TreeShortcut(_))
        ));
    }

    #[test]
    fn ctrl_b_the_menu_key_and_letters_reach_the_tree_only_when_no_widget_took_them() {
        let pressed = |key: Key, physical: Physical, modifiers: Modifiers, text: Option<&str>| {
            iced::Event::Keyboard(keyboard::Event::KeyPressed {
                key: key.clone(),
                modified_key: key,
                physical_key: physical,
                location: Location::Standard,
                modifiers,
                text: text.map(Into::into),
                repeat: false,
            })
        };
        let routed = |event, status| window_event(event, status, window::Id::unique());
        let unknown = Physical::Unidentified(NativeCode::Unidentified);
        let ctrl_b = || pressed(Key::Character("b".into()), unknown, Modifiers::CTRL, None);
        assert!(matches!(
            routed(ctrl_b(), event::Status::Ignored),
            Some(Message::TreeShortcut(TreeShortcut::ToggleSidebar))
        ));
        assert!(
            routed(ctrl_b(), event::Status::Captured).is_none(),
            "tmux's prefix in a terminal stays its own"
        );
        // Ctrl+Shift+B, the properties panel: the C# leaves it to a terminal too.
        let ctrl_shift_b = || {
            pressed(
                Key::Character("B".into()),
                unknown,
                Modifiers::CTRL | Modifiers::SHIFT,
                None,
            )
        };
        assert!(matches!(
            routed(ctrl_shift_b(), event::Status::Ignored),
            Some(Message::TreeShortcut(TreeShortcut::PropertiesPanel))
        ));
        assert!(routed(ctrl_shift_b(), event::Status::Captured).is_none());
        let held = iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: Key::Character("B".into()),
            modified_key: Key::Character("B".into()),
            physical_key: unknown,
            location: Location::Standard,
            modifiers: Modifiers::CTRL | Modifiers::SHIFT,
            text: None,
            repeat: true,
        });
        assert!(
            routed(held, event::Status::Ignored).is_none(),
            "held down, it does not flip the panel at each repeat"
        );
        // On a Cyrillic layout the letter is not Latin: the key's place stands for it.
        let cyrillic_b = |modifiers| {
            pressed(
                Key::Character("\u{438}".into()),
                Physical::Code(keyboard::key::Code::KeyB),
                modifiers,
                None,
            )
        };
        assert!(matches!(
            routed(cyrillic_b(Modifiers::CTRL), event::Status::Ignored),
            Some(Message::TreeShortcut(TreeShortcut::ToggleSidebar))
        ));
        assert!(matches!(
            routed(
                cyrillic_b(Modifiers::CTRL | Modifiers::SHIFT),
                event::Status::Ignored
            ),
            Some(Message::TreeShortcut(TreeShortcut::PropertiesPanel))
        ));
        let shift_f10 = pressed(
            Key::Named(Named::F10),
            Physical::Code(keyboard::key::Code::F10),
            Modifiers::SHIFT,
            None,
        );
        assert!(matches!(
            routed(shift_f10, event::Status::Ignored),
            Some(Message::MenuKey)
        ));
        let menu = pressed(
            Key::Named(Named::ContextMenu),
            unknown,
            Modifiers::empty(),
            None,
        );
        assert!(matches!(
            routed(menu, event::Status::Ignored),
            Some(Message::MenuKey)
        ));
        let letter = |modifiers| pressed(Key::Character("w".into()), unknown, modifiers, Some("w"));
        assert!(matches!(
            routed(letter(Modifiers::empty()), event::Status::Ignored),
            Some(Message::TypeAhead(typed)) if typed == "w"
        ));
        assert!(routed(letter(Modifiers::empty()), event::Status::Captured).is_none());
        assert!(!matches!(
            routed(letter(Modifiers::ALT), event::Status::Ignored),
            Some(Message::TypeAhead(_))
        ));
    }

    #[test]
    fn files_dragged_from_explorer_reach_the_window() {
        let path = std::path::PathBuf::from("report.pdf");
        let routed = |event| {
            window_event(
                iced::Event::Window(event),
                event::Status::Ignored,
                window::Id::unique(),
            )
        };
        assert!(matches!(
            routed(window::Event::FileHovered(path.clone())),
            Some(Message::FilesHovered(true))
        ));
        assert!(matches!(
            routed(window::Event::FilesHoveredLeft),
            Some(Message::FilesHovered(false))
        ));
        assert!(matches!(
            routed(window::Event::FileDropped(path.clone())),
            Some(Message::FileDropped(dropped)) if dropped == path
        ));
    }

    #[test]
    fn ctrl_l_reaches_the_window_even_when_a_terminal_took_it() {
        let letter = |modifiers: Modifiers, repeat: bool| {
            let key = Key::Character("l".into());
            iced::Event::Keyboard(keyboard::Event::KeyPressed {
                key: key.clone(),
                modified_key: key,
                physical_key: Physical::Unidentified(NativeCode::Unidentified),
                location: Location::Standard,
                modifiers,
                text: None,
                repeat,
            })
        };
        for status in [event::Status::Captured, event::Status::Ignored] {
            assert!(matches!(
                window_event(letter(Modifiers::CTRL, false), status, window::Id::unique()),
                Some(Message::LockKey)
            ));
        }
        assert!(
            window_event(
                letter(Modifiers::CTRL, true),
                event::Status::Captured,
                window::Id::unique()
            )
            .is_none(),
            "held down, it locks once"
        );
        assert!(
            window_event(
                letter(Modifiers::empty(), false),
                event::Status::Ignored,
                window::Id::unique()
            )
            .is_none()
        );
    }

    #[test]
    fn a_free_key_goes_to_the_files_tab_and_a_shortcut_stays_a_shortcut() {
        assert!(matches!(
            message(Named::ArrowDown, Modifiers::empty(), event::Status::Ignored),
            Some(Message::FilesKey(FilesKey::Next))
        ));
        assert!(matches!(
            message(Named::Tab, Modifiers::CTRL, event::Status::Ignored),
            Some(Message::Shortcut(WindowShortcut::NextTab))
        ));
        assert!(matches!(
            message(Named::Tab, Modifiers::empty(), event::Status::Captured),
            Some(Message::TabKey { backward: false })
        ));
        assert!(matches!(
            message(Named::Tab, Modifiers::SHIFT, event::Status::Ignored),
            Some(Message::TabKey { backward: true })
        ));
        assert!(
            message(
                Named::ArrowDown,
                Modifiers::empty(),
                event::Status::Captured
            )
            .is_none(),
            "a key a widget took is not taken twice"
        );
        assert!(matches!(
            message(Named::Enter, Modifiers::empty(), event::Status::Ignored),
            Some(Message::DialogKey { confirm: true })
        ));
        assert!(
            message(Named::Enter, Modifiers::empty(), event::Status::Captured).is_none(),
            "a field's Enter submits the field"
        );
        assert!(
            matches!(
                message(Named::Escape, Modifiers::empty(), event::Status::Captured),
                Some(Message::DialogKey { confirm: false })
            ),
            "a field taking Escape does not keep its dialog open"
        );
        assert!(
            matches!(
                message(Named::Escape, Modifiers::empty(), event::Status::Ignored),
                Some(Message::EscapeUntaken)
            ),
            "taken by none, Escape may leave full screen"
        );
    }

    #[test]
    fn ctrl_c_left_by_every_widget_is_the_password_copy_key_and_a_held_one_is_not() {
        use keyboard::key::Code;
        let ctrl_c = |typed: &str, code, modifiers, status, repeat| {
            window_event(
                iced::Event::Keyboard(keyboard::Event::KeyPressed {
                    key: Key::Character(typed.into()),
                    modified_key: Key::Character(typed.into()),
                    physical_key: Physical::Code(code),
                    location: Location::Standard,
                    modifiers,
                    text: None,
                    repeat,
                }),
                status,
                window::Id::unique(),
            )
        };
        let ignored = event::Status::Ignored;
        assert!(matches!(
            ctrl_c("c", Code::KeyC, Modifiers::CTRL, ignored, false),
            Some(Message::PasswordCopyKey)
        ));
        assert!(
            ctrl_c(
                "c",
                Code::KeyC,
                Modifiers::CTRL,
                event::Status::Captured,
                false
            )
            .is_none(),
            "a field or a terminal that took it keeps it, as the C# TextBox check"
        );
        assert!(ctrl_c("c", Code::KeyC, Modifiers::CTRL, ignored, true).is_none());
        assert!(
            !matches!(
                ctrl_c(
                    "c",
                    Code::KeyC,
                    Modifiers::CTRL | Modifiers::SHIFT,
                    ignored,
                    false
                ),
                Some(Message::PasswordCopyKey)
            ),
            "Ctrl+Shift+C is the terminal's copy"
        );
    }

    #[test]
    fn enter_escape_and_ctrl_c_drive_the_password_generator_shown_and_no_other_tab() {
        use crate::tools::{PasswordCopy, PasswordMessage};
        let dir = tempfile::tempdir().expect("dir");
        let mut shell = Shell::with_app(App::new(AppConfig {
            profiles_file: dir.path().join("profiles.toml"),
            known_hosts: dir.path().join("known_hosts"),
            legacy_dir: None,
            agent: AgentSource::Disabled,
            initial_grid: INITIAL_GRID,
            files_start: dir.path().to_owned(),
            system_credentials: heimdall_app::SystemCredentials::memory(),
        }));
        let enter = Message::DialogKey { confirm: true };
        assert!(
            shell.password_key(&enter).is_none(),
            "no tab, no Password Generator"
        );
        let _ = shell.update(Message::OpenTool(heimdall_app::tools::ToolId::Uuid));
        assert!(shell.password_key(&enter).is_none(), "another tool's tab");
        let _ = shell.update(Message::OpenTool(heimdall_app::tools::ToolId::Password));
        let tab = shell.shown_tab_id().expect("the tool's tab");
        assert!(matches!(
            shell.password_key(&enter),
            Some((id, PasswordMessage::Generate)) if id == tab
        ));
        assert!(matches!(
            shell.password_key(&Message::EscapeUntaken),
            Some((_, PasswordMessage::ClearOutput))
        ));
        assert!(matches!(
            shell.password_key(&Message::PasswordCopyKey),
            Some((_, PasswordMessage::Copy(PasswordCopy::Main)))
        ));
        assert!(
            shell
                .password_key(&Message::DialogKey { confirm: false })
                .is_none(),
            "an Escape a widget took is the widget's"
        );
        // A menu over it keeps the keys.
        shell.menu = Some((TreeMenu::Tab(tab), iced::Point::ORIGIN));
        assert!(shell.password_key(&enter).is_none());
    }

    #[test]
    fn a_secret_copy_that_failed_shows_no_check_mark_and_says_so() {
        use crate::tools::{CopySlot, ToolMessage};
        let dir = tempfile::tempdir().expect("dir");
        let mut shell = Shell::with_app(App::new(AppConfig {
            profiles_file: dir.path().join("profiles.toml"),
            known_hosts: dir.path().join("known_hosts"),
            legacy_dir: None,
            agent: AgentSource::Disabled,
            initial_grid: INITIAL_GRID,
            files_start: dir.path().to_owned(),
            system_credentials: heimdall_app::SystemCredentials::memory(),
        }));
        let _ = shell.update(Message::OpenTool(heimdall_app::tools::ToolId::Totp));
        let tab = shell.shown_tab_id().expect("the tool's tab");
        let slot = CopySlot::TotpCode;
        let answer =
            |seq, written| Message::Tool(tab, ToolMessage::SecretCopied(slot, seq, written));
        let ask = |shell: &mut Shell, slot| {
            let pane = shell.tools.get_mut(tab).expect("the tool's pane");
            let _ = pane.copy_secret(tab, slot, "123456".to_owned(), false);
        };

        // The write failed: no check mark, and the user is told.
        ask(&mut shell, slot);
        let _ = shell.update(answer(1, false));
        let pane = shell.tools.get(tab).expect("the tool's pane");
        assert!(!pane.copied(slot), "a failed copy shows no check mark");
        assert!(pane.copy_failure());

        // The next copy worked: the check mark shows and the failure is gone.
        ask(&mut shell, slot);
        let _ = shell.update(answer(2, true));
        let pane = shell.tools.get(tab).expect("the tool's pane");
        assert!(pane.copied(slot));
        assert!(!pane.copy_failure());

        // A newer copy asked for, then the answer of an older one: it changes nothing.
        ask(&mut shell, slot);
        let _ = shell.update(answer(2, false));
        let pane = shell.tools.get(tab).expect("the tool's pane");
        assert!(!pane.copy_failure(), "an old failure is not said");
        assert!(pane.copied(slot), "and does not take the check mark away");
        let _ = shell.update(answer(3, false));
        let pane = shell.tools.get(tab).expect("the tool's pane");
        assert!(pane.copy_failure(), "the latest answer counts");

        // The check mark of another button is not taken away by a failure of this one.
        ask(&mut shell, CopySlot::PasswordMain);
        let _ = shell.update(Message::Tool(
            tab,
            ToolMessage::SecretCopied(CopySlot::PasswordMain, 4, true),
        ));
        ask(&mut shell, slot);
        let _ = shell.update(answer(5, false));
        assert!(
            shell
                .tools
                .get(tab)
                .expect("the tool's pane")
                .copied(CopySlot::PasswordMain)
        );
    }

    #[test]
    fn the_gateway_dialog_opens_on_its_name_and_a_refused_one_on_the_field_to_fix() {
        let dir = tempfile::tempdir().expect("dir");
        let mut shell = Shell::with_app(App::new(AppConfig {
            profiles_file: dir.path().join("profiles.toml"),
            known_hosts: dir.path().join("known_hosts"),
            legacy_dir: None,
            agent: AgentSource::Disabled,
            initial_grid: INITIAL_GRID,
            files_start: dir.path().to_owned(),
            system_credentials: heimdall_app::SystemCredentials::memory(),
        }));
        let _ = shell.update(Message::App(AppMessage::NewProfile));
        let _ = shell.update(Message::App(AppMessage::ChooseProtocol(DraftProtocol::Ssh)));
        assert_eq!(
            shell.dialog_focus,
            Some(DialogFocus::Form(DialogForm::Profile))
        );
        // Added from the session's form: the gateway's name, not the form's field.
        let _ = shell.update(Message::App(AppMessage::NewGateway));
        assert_eq!(
            shell.dialog_focus,
            Some(DialogFocus::Form(DialogForm::Gateway))
        );
        let _ = shell.update(Message::SaveGatewayForm);
        let Some(Dialog::EditGateway {
            error: Some(error), ..
        }) = &shell.app.dialog
        else {
            panic!("an empty gateway is refused: {:?}", shell.app.dialog);
        };
        let error = *error;
        assert_eq!(
            shell.dialog_focus,
            Some(DialogFocus::FormError(DialogForm::Gateway, error))
        );
        // Typing clears the error; the focus stays where the user put it.
        let _ = shell.update(Message::App(AppMessage::GatewayField {
            field: ProfileField::Name,
            value: "b".to_owned(),
        }));
        assert_eq!(
            shell.dialog_focus,
            Some(DialogFocus::Form(DialogForm::Gateway))
        );
    }

    #[test]
    fn an_event_of_another_window_than_the_main_one_is_dropped() {
        let (main, other) = (window::Id::unique(), window::Id::unique());
        assert!(matches!(
            main_only((Some(main), (main, Message::ToggleFullscreen))),
            Some(Message::ToggleFullscreen)
        ));
        assert!(
            main_only((Some(main), (other, Message::ToggleFullscreen))).is_none(),
            "another window's key is not the main window's"
        );
        assert!(
            main_only((Some(main), (other, Message::MainWindowClosed))).is_none(),
            "another window closing ends nothing"
        );
        assert!(
            main_only((Some(main), (other, Message::WindowOpened(other)))).is_none(),
            "another window's density is not the main window's"
        );
        // No main window named, as in tests: every event is taken, as before.
        assert!(matches!(
            main_only((None, (other, Message::ToggleFullscreen))),
            Some(Message::ToggleFullscreen)
        ));
    }

    #[test]
    fn a_window_closed_is_no_longer_kept_for_title_bars() {
        let dir = tempfile::tempdir().expect("a folder");
        let mut shell = fullscreen_shell(dir.path());
        let (first, second) = (window::Id::unique(), window::Id::unique());
        let _ = shell.update(Message::TitleBarWindowOpened(first));
        let _ = shell.update(Message::TitleBarWindowOpened(second));
        assert_eq!(shell.open_windows.len(), 2);
        let _ = shell.update(Message::TitleBarWindowClosed(first));
        assert!(!shell.open_windows.contains(&first));
        assert!(shell.open_windows.contains(&second));
    }

    fn fullscreen_shell(dir: &std::path::Path) -> Shell {
        Shell::with_app(App::new(AppConfig {
            profiles_file: dir.join("profiles.toml"),
            known_hosts: dir.join("known_hosts"),
            legacy_dir: None,
            agent: AgentSource::Disabled,
            initial_grid: INITIAL_GRID,
            files_start: dir.to_owned(),
            system_credentials: heimdall_app::SystemCredentials::memory(),
        }))
    }

    /// Reads the pointer as the chrome tick does, `millis` after `start`.
    fn chrome_tick(shell: &mut Shell, start: std::time::Instant, millis: u64) {
        let now = start + std::time::Duration::from_millis(millis);
        let _ = shell.update(Message::ChromeTick(now));
    }

    fn exit_button_shown(shell: &Shell, start: std::time::Instant, millis: u64) -> bool {
        let at = start + std::time::Duration::from_millis(millis);
        shell
            .fullscreen_chrome
            .is_some_and(|chrome| chrome.is_visible(at))
    }

    #[test]
    fn a_menu_with_nothing_to_draw_does_not_hold_the_exit_button() {
        let dir = tempfile::tempdir().expect("dir");
        let mut shell = fullscreen_shell(dir.path());
        let _ = shell.update(Message::OpenTool(heimdall_app::tools::ToolId::Uuid));
        let tab = shell.shown_tab_id().expect("the tool's tab");
        let _ = shell.update(Message::ToggleFullscreen);
        // A Resolution menu is drawn only while its tab shows a desktop: this one is a tool.
        shell.menu = Some((TreeMenu::Resolution(tab), iced::Point::ORIGIN));
        assert!(!shell.overlay_shown(), "nothing of it is drawn");
        let start = std::time::Instant::now();
        shell.chrome_pointer = iced::Point::new(1700.0, 1000.0);
        for millis in (0..=5_000).step_by(100) {
            chrome_tick(&mut shell, start, millis);
        }
        assert!(!exit_button_shown(&shell, start, 5_000));
    }

    #[test]
    fn a_dialog_the_tour_or_a_drawn_menu_holds_the_exit_button() {
        let dir = tempfile::tempdir().expect("dir");
        let mut shell = fullscreen_shell(dir.path());
        let _ = shell.update(Message::ToggleFullscreen);
        assert!(!shell.overlay_shown());
        shell.menu = Some((TreeMenu::Add, iced::Point::ORIGIN));
        assert!(shell.overlay_shown(), "the Add menu is drawn");
        shell.menu = None;
        let _ = shell.update(Message::App(AppMessage::NewProfile));
        assert!(shell.overlay_shown(), "a dialog is open");
        let start = std::time::Instant::now();
        shell.chrome_pointer = iced::Point::new(1700.0, 1000.0);
        for millis in (0..=6_000).step_by(100) {
            chrome_tick(&mut shell, start, millis);
        }
        assert!(exit_button_shown(&shell, start, 6_000));
    }

    #[test]
    fn the_window_pointer_events_feed_the_exit_button_and_repeats_do_not_rearm_it() {
        let dir = tempfile::tempdir().expect("dir");
        let mut shell = fullscreen_shell(dir.path());
        let _ = shell.update(Message::ToggleFullscreen);
        let moved = iced::Event::Mouse(iced::mouse::Event::CursorMoved {
            position: iced::Point::new(1700.0, 1000.0),
        });
        let message =
            fullscreen_pointer_event(moved, event::Status::Captured, window::Id::unique())
                .expect("a move is the window's whatever took it");
        let _ = shell.update(message);
        assert_eq!(shell.chrome_pointer, iced::Point::new(1700.0, 1000.0));
        let start = std::time::Instant::now();
        // The same position over and over, as events that do not move it: the wait runs on.
        for millis in (0..=5_000).step_by(100) {
            let _ = shell.update(Message::ChromePointer(iced::Point::new(1700.0, 1000.0)));
            chrome_tick(&mut shell, start, millis);
        }
        assert!(!exit_button_shown(&shell, start, 5_000));
    }

    #[test]
    fn the_exit_button_hides_after_the_delay_with_the_pointer_still_in_the_middle() {
        let dir = tempfile::tempdir().expect("dir");
        let mut shell = fullscreen_shell(dir.path());
        let _ = shell.update(Message::ToggleFullscreen);
        let start = std::time::Instant::now();
        shell.chrome_pointer = iced::Point::new(1700.0, 1000.0);
        for millis in (0..=5_000).step_by(100) {
            chrome_tick(&mut shell, start, millis);
        }
        assert!(
            !exit_button_shown(&shell, start, 5_000),
            "a still pointer far from the top edge hides the button"
        );
    }

    #[test]
    fn the_gateway_form_scrolls_in_the_room_a_low_window_leaves() {
        assert!(gateway_body_height(900.0) > gateway_body_height(500.0));
        assert!(gateway_body_height(500.0) < 500.0);
        assert!((gateway_body_height(0.0) - GATEWAY_BODY_MIN_HEIGHT).abs() < f32::EPSILON);
    }

    #[test]
    fn a_lookup_with_no_user_name_says_one_may_be_sent() {
        let mut target = LookupTarget {
            title: "Web".to_owned(),
            host: "a.lab".to_owned(),
            port: 22,
            user: None,
            gateway: None,
        };
        let said = "if the password manager gives one, it may be sent to this host too";
        for user in [None, Some(" ")] {
            target.user = user.map(str::to_owned);
            assert!(lookup_values(&target, None).contains(said), "{user:?}");
        }
        target.user = Some("admin".to_owned());
        assert!(!lookup_values(&target, None).contains(said));
    }
}
