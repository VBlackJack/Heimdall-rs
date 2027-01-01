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

//! The profile tree as the C# Heimdall draws it: a row per profile with its protocol and
//! name, a click to select, a double click to connect, a right click for its menu at the
//! pointer.

use std::sync::{Arc, Mutex, PoisonError};

use heimdall_app::BulkField;
use heimdall_app::ToolsMessage;
use heimdall_app::files::{Direction, Side};
use heimdall_app::reachability::{DownReason, Unchecked, Verdict};
use heimdall_app::split::{Axis, Placement, SplitMessage};
use heimdall_app::tools::{ToolContext, ToolId};
use heimdall_app::{
    CastMessage, ConnectAs, FilesMessage, FilterMessage, FloatMessage, FolderMessage, GatewayBadge,
    HostKeysMessage, MaskedCopyMessage, Message as AppMessage, NO_FOLDER, ProfileCopy, ProfileKind,
    ProfileMenuMessage, ProfileSummary, RdpMessage, ResolutionChoice, SelectionMessage,
    SessionState, SessionsMessage, SpecialKeys, TabGroup, TabId, TabMenuMessage, TreeFilter,
};
use heimdall_core::folder::FolderColor;
use heimdall_core::profile::{ProfileId, RdpMode, Resolution, fixed_desktop};
use heimdall_core::settings::TabGroupNaming;
use iced::advanced::layout::{self, Layout};
use iced::advanced::widget::{Operation, Tree, Widget};
use iced::advanced::{Clipboard, Shell, mouse, overlay, renderer};
use iced::widget::{
    Container, button, checkbox, column, container, mouse_area, row, text, tooltip,
};
use iced::{Element, Event, Length, Point, Rectangle, Size, Theme, Vector};

use crate::ellipsis;
use crate::i18n::fl;
use crate::icons::{self, Icon, Tint};
use crate::menu_column::{MenuColumn, menu_column};
use crate::name_first::NameFirst;
use crate::press_tooltip::hide_on_press;
use crate::shell::Message;
use crate::styles;
use crate::texts::{tab_group_close_entry, tab_group_fold_entry, tree_move_entry};
use crate::tokens::{BORDER_WIDTH, font_size, radius, spacing};
use crate::tree_row::{EDGE_WIDTH, Guided, Mark, RowChrome};

/// Tallest a "Move to folder" list grows before it scrolls.
const MOVE_MENU_HEIGHT: f32 = 360.0;

/// The narrowest a menu is, as the C# one (`CommonControls.xaml`, `ThemedMenuItemStyle` and
/// `ThemedContextMenuStyle`): an item's grid of `MinWidth` 180 inside its padding of 6 and
/// border of 1 on each side, 194, inside the menu's padding of 6 and border of 1, 208.
const MENU_MIN_WIDTH: f32 = 208.0;

/// [`MENU_MIN_WIDTH`] less the card's padding: what the entries take of it.
const MENU_MIN_ENTRIES_WIDTH: f32 = MENU_MIN_WIDTH - 2.0 * spacing::XS;

/// Room between an entry's label and the key said at its right, as the C# menu item's
/// gesture column keeps.
const GESTURE_GAP: f32 = spacing::LG;

/// A menu open in the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeMenu {
    /// A profile's menu.
    Profile(ProfileId),
    /// The "Connect as..." entries of a profile.
    ConnectAs(ProfileId),
    /// The one-time RDP modes of an RDP profile, as the C# "Connect with...".
    ConnectWith(ProfileId),
    /// How a profile opens in a split of the tab shown, as the C# "Open in split".
    OpenInSplit(ProfileId),
    /// The menu of the "+" button.
    Add,
    /// The menu of the tree's empty area: the "+" button's, then "Sort top-level folders A
    /// to Z".
    TreeArea,
    /// The "..." button's menu.
    More,
    /// Every open tab, from the button at the end of an overflowing strip, as the C#
    /// `TabListMenuFactory`.
    TabList,
    /// A tab's menu, drawn as the tree's are.
    Tab(TabId),
    /// The same menu opened from a pane's header in a split: its Disconnect closes that pane
    /// alone, never the whole tab.
    Pane(TabId),
    /// How a tab is split, as the C# "Split...": each way opens Quick Connect to choose
    /// what goes beside it.
    SplitAxis(TabId),
    /// The tabs a tab can be merged with, as the C# "Merge with...".
    MergeWith(TabId),
    /// How a tab is merged into another, as the C# entries under each tab of "Merge
    /// with...".
    MergeAxis {
        /// The tab split.
        host: TabId,
        /// The tab merged into it.
        tab: TabId,
    },
    /// A folder's menu, [`NO_FOLDER`] included.
    Folder(String),
    /// Where a folder can move to.
    MoveFolder(String),
    /// Which colour a folder takes.
    FolderColor(String),
    /// What a folder without a name of its own shows on the tab strip, as the C# "Name shown
    /// for a folder" submenu of a tab's menu.
    TabGroupNaming,
    /// Which folder a profile can move to.
    MoveProfile(ProfileId),
    /// The tree's filters, as the C# filter button's menu.
    Filter,
    /// The menu of the profiles selected together.
    Selection,
    /// Which folder the profiles selected together can move to.
    MoveSelection,
    /// What can be set on the profiles selected together at once.
    EditSelection,
    /// The protocols the tree can be narrowed to, in the filter menu.
    FilterProtocols,
    /// The route the profiles selected together can be given: direct, or a gateway.
    GatewaySelection,
    /// The server's folders bookmarked in a Files tab.
    FilesBookmarks(TabId),
    /// Which of a Files tab's bookmarks to take off.
    FilesBookmarksRemove(TabId),
    /// The menu of a row of the tunnels panel, as the C# one.
    Tunnel(heimdall_app::tunnel::TunnelId),
    /// The menu of a tool of the sidebar's Tools tab, as the C# one: pin or unpin it.
    Tool(heimdall_app::tools::ToolId),
    /// An RDP tab's "Resolution" menu, as the C# one.
    Resolution(TabId),
    /// A remote desktop tab's "Send keys" menu, as the C# session header's.
    SendKeys(TabId),
    /// A terminal tab's macros: record, play, stop.
    Macros(TabId),
    /// What Shift+right-click offers in a terminal: save its selection to the command
    /// library, as the C# one-item menu.
    Capture(TabId),
    /// The notes a session's menu writes about it, as the C# Notes submenu.
    Notes(ProfileId),
    /// The user's external tools a session's menu, or its tab's, starts for it, as the C#
    /// "External Tools" submenu.
    ExternalTools(ProfileId),
    /// The menu of an entry of a Files tab's pane, as the C# Files tab's; `None` beside the
    /// entries, the menu of the folder shown.
    FilesEntry {
        /// The tab.
        tab: TabId,
        /// The pane.
        side: Side,
        /// The entry, or none.
        index: Option<usize>,
    },
}

impl TreeMenu {
    /// It opens beside the menu whose entry led to it, which Left goes back to.
    #[must_use]
    pub fn is_submenu(&self) -> bool {
        matches!(
            self,
            Self::ConnectAs(_)
                | Self::ConnectWith(_)
                | Self::OpenInSplit(_)
                | Self::ExternalTools(_)
                | Self::MoveFolder(_)
                | Self::FolderColor(_)
                | Self::TabGroupNaming
                | Self::MoveProfile(_)
                | Self::MoveSelection
                | Self::EditSelection
                | Self::FilterProtocols
                | Self::GatewaySelection
        )
    }
}

/// Side of a session's protocol icon, as the C# `GeoIconSmall`.
const PROTOCOL_ICON_SIDE: f32 = 14.0;

/// Room around the entries of a menu card, as the C# `ThemedContextMenuStyle` padding.
const MENU_CARD_PADDING: f32 = 6.0;

/// Room around a menu's separator line: above and below, then at each side, as the C#
/// separator's margin of 4 and 6.
const MENU_SEPARATOR_PADDING: [f32; 2] = [4.0, 6.0];

/// Side of the arrow that ends a submenu's entry, as the C# `SubmenuGlyph` (5 by 10).
const SUBMENU_ARROW_SIDE: f32 = 10.0;

/// Side of a folder's icon, as the C# `SessionTreeFolderIconSize`.
const FOLDER_ICON_SIDE: f32 = 13.0;

/// Side of the expander's arrow box, as the C# `TreeExpanderGlyphBoxSize`.
const EXPANDER_SIDE: f32 = 12.0;

/// Space between the expander and its row, as the C# expander's right margin.
const EXPANDER_GAP: f32 = 2.0;

/// Space after a folder's icon, as the C# margin.
const FOLDER_ICON_GAP: f32 = 7.0;

/// Height of a row's content, the icon and the text line.
const ROW_CONTENT_HEIGHT: f32 = 20.0;

/// Room above and below a session row's content: with [`ROW_GAP`], the 30 pixels the C#
/// tree gives a session row (its `SessionTreeServerRowMinHeight` of 24 and the item's own
/// padding), measured on the C# window.
const SESSION_ROW_PADDING_Y: f32 = 4.0;

/// Room above and below a folder row's content: the C# folder chrome is its
/// `SessionTreeFolderRowMinHeight` of 26 and 3 above and below, 32 in all.
const FOLDER_ROW_PADDING_Y: f32 = 6.0;

/// Room above and below a row's content in the compact tree, as the C#
/// `SessionTreeDensity` shrinks both kinds of row to a pitch of 24 pixels: with the row's
/// content and [`ROW_GAP`] that is one pixel on each side.
const COMPACT_ROW_PADDING_Y: f32 = 1.0;

/// Room above and below a folder row, outside its chrome, in the regular tree.
const FOLDER_OUTER_PADDING: (f32, f32) = (3.0, 1.0);

/// Room right of a row, as the C# row's right margin.
const ROW_MARGIN_RIGHT: f32 = 4.0;

/// How tightly the tree's rows are packed, as the C# `CompactSessionTree` swaps the spacing
/// of its rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TreeDensity {
    /// The C# default rows: 30 pixels for a session, 38 for a folder.
    #[default]
    Regular,
    /// Both kinds of row 24 pixels apart.
    Compact,
}

impl TreeDensity {
    /// The density the compact tree setting chooses.
    #[must_use]
    pub fn of(compact: bool) -> Self {
        if compact {
            Self::Compact
        } else {
            Self::Regular
        }
    }

    /// Room above and below a session row's content.
    #[must_use]
    pub fn session_padding_y(self) -> f32 {
        match self {
            Self::Regular => SESSION_ROW_PADDING_Y,
            Self::Compact => COMPACT_ROW_PADDING_Y,
        }
    }

    /// Room above and below a folder row's content, inside its chrome.
    #[must_use]
    pub fn folder_padding_y(self) -> f32 {
        match self {
            Self::Regular => FOLDER_ROW_PADDING_Y,
            Self::Compact => COMPACT_ROW_PADDING_Y,
        }
    }

    /// Room above and below a folder row's chrome.
    #[must_use]
    pub fn folder_outer(self) -> (f32, f32) {
        match self {
            Self::Regular => FOLDER_OUTER_PADDING,
            Self::Compact => (0.0, 0.0),
        }
    }
}

/// The space around a state dot the pointer reaches it in, as the C#
/// `SessionTreeStatusHitPadding`.
const DOT_HIT_PADDING: f32 = 3.0;

/// The window's font, semi-bold, as a C# folder's name.
const SEMIBOLD: iced::Font = iced::Font {
    weight: iced::font::Weight::Semibold,
    ..crate::UI_FONT
};

/// Widest a gateway badge's text grows beside a name, as the C# `SessionTreeGatewayBadgeMaxWidth`.
const BADGE_MAX_WIDTH: f32 = 140.0;

/// Least room a row's trailing marks are shown in, as the C# `SessionTreeGatewayBadgeMinWidth`;
/// with less left after the name they are not shown at all.
const BADGE_MIN_WIDTH: f32 = 56.0;

/// Corner radius of a badge, as the C# `SessionTreeBadgeCornerRadius`.
const BADGE_RADIUS: f32 = 3.0;

/// Room at the sides of a badge's text, as the C# badge's padding.
const BADGE_PADDING: f32 = 4.0;

/// How long the pointer rests on a row before its tooltip shows, as the C#
/// `SessionTreeRowToolTipDelay`.
const ROW_TOOLTIP_DELAY: std::time::Duration = std::time::Duration::from_millis(150);

/// Size of a session's state dot, as the C# tree's and tabs'.
const DOT_SIZE: f32 = 7.0;

/// A session's state as the C# Heimdall's dot shows it: green connected, amber on its way,
/// red failed, grey when none is open.
#[must_use]
pub fn state_dot<'a>(state: Option<SessionState>) -> Element<'a, Message> {
    sized_state_dot(state, DOT_SIZE)
}

/// [`state_dot`] of diameter `side`, as the C# detail panel's larger one.
#[must_use]
pub fn sized_state_dot<'a>(state: Option<SessionState>, side: f32) -> Element<'a, Message> {
    container(iced::widget::space())
        .width(side)
        .height(side)
        .style(move |theme: &Theme| container::Style {
            background: Some(state_color(theme, state).into()),
            border: iced::Border {
                radius: (side / 2.0).into(),
                ..iced::Border::default()
            },
            ..container::Style::default()
        })
        .into()
}

/// The colour of the dot of a session in `state`.
pub(crate) fn state_color(theme: &Theme, state: Option<SessionState>) -> iced::Color {
    let palette = theme.extended_palette();
    crate::themes::row_mark(
        theme,
        match state {
            Some(SessionState::Connected) => palette.success.base.color,
            Some(SessionState::Connecting | SessionState::Reconnecting) => {
                palette.warning.base.color
            }
            Some(SessionState::Failed) => palette.danger.base.color,
            Some(SessionState::Ended) | None => crate::themes::comment_of(theme),
        },
    )
}

/// Width of the ring that says what the background check found, in logical pixels, as the
/// C# `SessionTreeStatusRingThickness`.
const RING_WIDTH: f32 = 1.5;

/// A server's dot in the tree, as the C# one: its session's state while one is open or
/// failed; else what the background check found, as a ring, so that it is never taken for
/// a session; a grey ring when nothing was found, as the C# unknown verdict.
fn profile_dot<'a>(state: Option<SessionState>, reach: Option<&Verdict>) -> Element<'a, Message> {
    if state.is_some_and(|state| state != SessionState::Ended) {
        return state_dot(state);
    }
    let tone = match reach {
        Some(Verdict::Up(_)) => Tone::Success,
        Some(Verdict::Down(_)) => Tone::Danger,
        Some(Verdict::Checking) => Tone::Warning,
        Some(Verdict::Unchecked(_)) | None => Tone::Unknown,
    };
    container(iced::widget::space())
        .width(DOT_SIZE)
        .height(DOT_SIZE)
        .style(move |theme: &Theme| {
            let palette = theme.extended_palette();
            let colour = crate::themes::row_mark(
                theme,
                match tone {
                    Tone::Success => palette.success.base.color,
                    Tone::Danger => palette.danger.base.color,
                    Tone::Warning => palette.warning.base.color,
                    Tone::Unknown => crate::themes::comment_of(theme),
                },
            );
            container::Style {
                border: iced::Border {
                    color: colour,
                    width: RING_WIDTH,
                    radius: (DOT_SIZE / 2.0).into(),
                },
                ..container::Style::default()
            }
        })
        .into()
}

/// The colour of a ring.
#[derive(Debug, Clone, Copy)]
enum Tone {
    Success,
    Danger,
    Warning,
    Unknown,
}

/// What the background check found of a server, as the C# dot's tooltip says it.
fn reach_text(reach: &Verdict) -> String {
    match reach {
        Verdict::Checking => fl!("ui-tree-reachability-checking"),
        Verdict::Up(millis) => fl!("ui-tree-reachability-up", millis = (*millis)),
        Verdict::Down(reason) => fl!(
            "ui-tree-reachability-down",
            reason = match reason {
                DownReason::Timeout => fl!("ui-reachability-reason-timeout"),
                DownReason::Refused => fl!("ui-reachability-reason-refused"),
                DownReason::Unreachable => fl!("ui-reachability-reason-unreachable"),
                DownReason::Dns => fl!("ui-reachability-reason-dns"),
                DownReason::Other(detail) => detail.clone(),
            }
        ),
        Verdict::Unchecked(why) => fl!(
            "ui-tree-reachability-unchecked",
            reason = match why {
                Unchecked::BehindGateway => fl!("ui-reachability-reason-behind-gateway"),
                Unchecked::BehindRdGateway => fl!("ui-reachability-reason-behind-rd-gateway"),
                Unchecked::ThroughProxy => fl!("ui-reachability-reason-through-proxy"),
                Unchecked::NoPort => fl!("ui-reachability-reason-no-port"),
                Unchecked::NoHost => fl!("ui-reachability-reason-no-host"),
            }
        ),
    }
}

/// How far a row moves right for each folder it is in, as the C# tree's expander column
/// and the margin of the items under it.
const INDENT: f32 = 16.0;

/// Space between two rows of the tree.
pub const ROW_GAP: f32 = 2.0;

/// Space between the expander's column and an open folder's indent guide, as the C# guide's
/// left margin.
const GUIDE_MARGIN: f32 = 1.0;

/// Where an open folder's indent guide is from its own row's left edge, as the C# draws it:
/// in the column of its items, past the expander and its margin.
const GUIDE_OFFSET: f32 = EXPANDER_SIDE + EXPANDER_GAP + GUIDE_MARGIN;

/// Where the guides beside a row `depth` folders deep are, from the tree's left edge: one
/// for each open folder it is in, the outermost first.
#[must_use]
pub fn guide_offsets(depth: usize) -> Vec<f32> {
    std::iter::successors(Some(GUIDE_OFFSET), |offset| Some(offset + INDENT))
        .take(depth)
        .collect()
}

/// `row` moved right for `depth` folders, the indent guide of each beside it.
#[must_use]
pub fn indented(row: Element<'_, Message>, depth: usize) -> Element<'_, Message> {
    #[allow(
        clippy::cast_precision_loss,
        reason = "a folder depth, far below the 2^24 where f32 loses units"
    )]
    let left = depth as f32 * INDENT;
    Guided::new(
        container(row).padding(iced::Padding {
            left,
            ..iced::Padding::ZERO
        }),
        guide_offsets(depth),
        ROW_GAP,
    )
    .into()
}

/// A folder: open or closed at a click, as the C# tree's; "(No Folder)" for [`NO_FOLDER`].
/// The expander's arrow before it, its icon in its colour, its own or inherited, else the
/// theme's, and the profiles it holds counted at its right, as the C# tree's, while
/// searching those found then how many it holds in all, `total`; the edge of the focus
/// colour while the keyboard is on it, and packed as `density` says. `depth` and whether it
/// is `open`.
pub fn folder_row<'a>(
    path: String,
    name: String,
    (depth, open): (usize, bool),
    (count, total): (usize, Option<usize>),
    color: Option<FolderColor>,
    (selected, density): (bool, TreeDensity),
) -> Element<'a, Message> {
    let count = match total {
        Some(total) => fl!(
            "ui-tree-folder-count-filtered",
            shown = count,
            total = total
        ),
        None => count.to_string(),
    };
    let label = if path == NO_FOLDER {
        fl!("ui-sidebar-group-none")
    } else {
        name
    };
    let (arrow, arrow_tint) = if open {
        (Icon::ChevronDown, Tint::Text)
    } else {
        (Icon::ChevronRight, Tint::Secondary)
    };
    let tint = color.map_or(Tint::Info, |color| {
        let (red, green, blue) = color.rgb();
        Tint::Own(iced::Color::from_rgb8(red, green, blue))
    });
    let chrome = RowChrome::new(
        container(
            row![
                container(icons::icon(Icon::Folder, tint, FOLDER_ICON_SIDE))
                    .center_y(ROW_CONTENT_HEIGHT),
                ellipsis::text(label)
                    .width(Length::Fill)
                    .size(font_size::BODY)
                    .font(SEMIBOLD),
                // The C# badge: a small outlined card, its count semi-bold.
                container(
                    text(count)
                        .size(font_size::SMALL_CAPTION)
                        .font(SEMIBOLD)
                        .style(text::base)
                )
                .padding(crate::tokens::COUNT_BADGE_PADDING)
                .style(styles::count_badge),
            ]
            .spacing(FOLDER_ICON_GAP)
            .align_y(iced::Alignment::Center),
        )
        .width(Length::Fill)
        .padding(iced::Padding {
            top: density.folder_padding_y(),
            right: 8.0,
            bottom: density.folder_padding_y(),
            left: EDGE_WIDTH + 1.0,
        }),
        if selected { Mark::Cursor } else { Mark::None },
    );
    let body = container(
        row![icons::icon(arrow, arrow_tint, EXPANDER_SIDE), chrome]
            .spacing(EXPANDER_GAP)
            .align_y(iced::Alignment::Center),
    )
    .padding(iced::Padding {
        top: density.folder_outer().0,
        right: ROW_MARGIN_RIGHT,
        bottom: density.folder_outer().1,
        ..iced::Padding::ZERO
    });
    indented(
        mouse_area(body)
            .on_press(Message::App(AppMessage::ToggleFolder(path.clone())))
            .on_right_press(Message::OpenTreeMenu(TreeMenu::Folder(path)))
            .interaction(mouse::Interaction::Pointer)
            .into(),
        depth,
    )
}

/// Side of a folder colour's swatch, as the C# menu's.
const SWATCH_SIDE: f32 = 10.0;

/// A square of `color`, in a folder's colour menu.
fn swatch<'a>(color: FolderColor) -> Element<'a, Message> {
    let (red, green, blue) = color.rgb();
    container(iced::widget::space().width(SWATCH_SIDE).height(SWATCH_SIDE))
        .style(move |_: &iced::Theme| container::Style {
            background: Some(iced::Color::from_rgb8(red, green, blue).into()),
            border: iced::Border {
                radius: radius::XS.into(),
                ..iced::Border::default()
            },
            ..container::Style::default()
        })
        .into()
}

/// The name of `color`, in the window's language.
fn color_name(color: FolderColor) -> String {
    match color {
        FolderColor::Blue => fl!("ui-folder-color-blue"),
        FolderColor::Green => fl!("ui-folder-color-green"),
        FolderColor::Red => fl!("ui-folder-color-red"),
        FolderColor::Amber => fl!("ui-folder-color-amber"),
        FolderColor::Purple => fl!("ui-folder-color-purple"),
        FolderColor::Pink => fl!("ui-folder-color-pink"),
        FolderColor::Cyan => fl!("ui-folder-color-cyan"),
        FolderColor::Orange => fl!("ui-folder-color-orange"),
    }
}

/// The colours folder `path` can take, its own `current` ticked, then "No colour", ticked
/// when it has none of its own, as the C# "Colour" menu.
#[must_use]
pub fn folder_color_entries<'a>(path: &str, current: Option<FolderColor>) -> Element<'a, Message> {
    let choose = |color| {
        Message::MenuChoice(AppMessage::Folder(FolderMessage::Color {
            path: path.to_owned(),
            color,
        }))
    };
    let item = |label: String, checked: bool, color: Option<FolderColor>| -> Element<'a, Message> {
        button(
            row![
                text(if checked { CHECKED } else { "" })
                    .size(font_size::BODY_LARGE)
                    .width(CHECK_WIDTH),
                color.map(swatch),
                text(label).size(font_size::BODY_LARGE),
            ]
            .spacing(6.0)
            .align_y(iced::Alignment::Center),
        )
        .width(Length::Fill)
        .style(menu_style)
        .on_press(choose(color))
        .menu_item()
    };
    let entries = MenuColumn::new()
        .extend(
            FolderColor::ALL
                .into_iter()
                .map(|color| item(color_name(color), current == Some(color), Some(color))),
        )
        .push(separator())
        .push(item(fl!("ui-folder-color-none"), current.is_none(), None));
    menu_card(entries).into()
}

/// The choices of a tab's "Name shown for a folder" menu, the one in force ticked, as the C#
/// `CreateTabGroupNamingMenu`.
#[must_use]
pub fn tab_group_naming_entries<'a>(current: TabGroupNaming) -> Element<'a, Message> {
    let entries = MenuColumn::new().extend(TabGroupNaming::ALL.into_iter().map(|naming| {
        checked_entry(
            match naming {
                TabGroupNaming::FolderName => fl!("ui-tab-group-naming-folder-name"),
                TabGroupNaming::ParentsWhenAmbiguous => {
                    fl!("ui-tab-group-naming-parents-when-ambiguous")
                }
                TabGroupNaming::FullPath => fl!("ui-tab-group-naming-full-path"),
            },
            current == naming,
            AppMessage::TabMenu(TabMenuMessage::GroupNaming(naming)),
        )
    }));
    menu_card(entries).into()
}

/// Where a found profile is: its folder and host, as the C# tree says under the name while
/// searching; `None` when it has neither.
#[must_use]
pub fn search_context(profile: &ProfileSummary) -> Option<String> {
    let parts: Vec<&str> = [
        profile.group.as_deref(),
        profile.endpoint.as_ref().map(|(host, _)| host.as_str()),
    ]
    .into_iter()
    .flatten()
    .filter(|part| !part.trim().is_empty())
    .collect();
    (!parts.is_empty()).then(|| parts.join("  "))
}

/// The icon of a tree row and its colour: a protocol's in its brush, and a tool entry's own
/// tool in its category's brush, as the C# `ConnectionTypeToGeometryConverter` and
/// `ConnectionTypeToBrushConverter` pick them; a tool this version lacks keeps the C#'s
/// fallback, the rack of `Geo.Tree.Server`.
fn profile_icon(profile: &ProfileSummary) -> (Icon, Tint) {
    match profile.tool {
        Some(tool) => (crate::tools::icon(tool), Tint::Tool(tool.category())),
        None => (Icon::of(profile.kind), Tint::Protocol(profile.kind)),
    }
}

/// One profile: its protocol's icon in its colour, the state of its sessions and name, as
/// the C# tree's row, with where it is under the name while searching; the host, account and
/// protocol in its tooltip. It starts after the expander's column, as a C# leaf does.
pub fn owned_row(
    profile: &ProfileSummary,
    selected: bool,
    (state, reach): (Option<SessionState>, Option<Verdict>),
    (context, density): (Option<String>, TreeDensity),
) -> Element<'static, Message> {
    let id = profile.id.clone();
    let (glyph, tint) = profile_icon(profile);
    // The C# `NameFirstPanel`s: the name is laid out against the whole row and keeps what it
    // needs; the marks (favorite, origin) get what is left, then the gateway badge gets what
    // those leave, ellipsized; below the minimum a part is not shown at all.
    let name = column![ellipsis::text(profile.name.clone())]
        .push(context.map(|context| {
            ellipsis::text(context)
                .size(font_size::SMALL_CAPTION)
                .style(text::secondary)
        }))
        .width(Length::Shrink);
    let mut marks = row![].spacing(spacing::XS).align_y(iced::Alignment::Center);
    if profile.favorite {
        marks = marks.push(
            text(FAVORITE_MARK)
                .size(font_size::SMALL_CAPTION)
                .style(styles::warning_text),
        );
    }
    if let Some(origin) = profile.metadata.origin {
        marks = marks.push(origin_badge(origin));
    }
    let has_marks = profile.favorite || profile.metadata.origin.is_some();
    let trailing: Option<Element<'static, Message>> = match (&profile.gateway, has_marks) {
        (Some(badge), _) => Some(
            NameFirst::new(
                marks,
                Some(after_gap(gateway_badge(badge))),
                BADGE_MIN_WIDTH,
            )
            .into(),
        ),
        (None, true) => Some(marks.into()),
        (None, false) => None,
    };
    let label = row![
        container(icons::icon(glyph, tint, PROTOCOL_ICON_SIDE)).center_y(ROW_CONTENT_HEIGHT),
        container(profile_dot(state, reach.as_ref())).padding(DOT_HIT_PADDING),
        NameFirst::new(name, trailing.map(after_gap), BADGE_MIN_WIDTH,).width(Length::Fill),
    ]
    .spacing(spacing::XS)
    .align_y(iced::Alignment::Center);
    let body = RowChrome::new(
        container(label).width(Length::Fill).padding(iced::Padding {
            top: density.session_padding_y(),
            right: 4.0,
            bottom: density.session_padding_y(),
            left: EDGE_WIDTH + 3.0,
        }),
        if selected { Mark::Selected } else { Mark::None },
    );
    let area = mouse_area(body)
        .on_press(Message::TreeClick(id.clone()))
        .on_double_click(Message::App(AppMessage::ConnectProfile(id.clone())))
        .on_right_press(Message::OpenTreeMenu(TreeMenu::Profile(id)))
        .interaction(mouse::Interaction::Pointer);
    row![
        iced::widget::space().width(EXPANDER_SIDE + EXPANDER_GAP),
        // Put away by a click, as the C# tooltip closes when its row is clicked.
        hide_on_press(
            styles::tip(
                area,
                text(row_tooltip(profile, reach.as_ref())).size(font_size::CAPTION),
                tooltip::Position::Right,
            )
            .delay(ROW_TOOLTIP_DELAY)
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip),
        ),
        iced::widget::space().width(ROW_MARGIN_RIGHT),
    ]
    .into()
}

/// `content` with the gap that sets it off from what comes before it.
fn after_gap(content: Element<'static, Message>) -> Element<'static, Message> {
    container(content)
        .padding(iced::Padding {
            left: spacing::XS,
            ..iced::Padding::ZERO
        })
        .into()
}

/// The badge's whole text, also its row tooltip's line.
fn gateway_badge_text(badge: &GatewayBadge) -> String {
    match badge {
        GatewayBadge::Via(name) => fl!("ui-tree-gateway-via", name = name.as_str()),
        GatewayBadge::Missing => fl!("ui-tree-gateway-missing"),
    }
}

/// The border and the text of the gateway badge: the info colour's border and the secondary
/// text, as the C# badge; the warning colour for both when the gateway is missing.
pub(crate) fn gateway_badge_colors(theme: &Theme, missing: bool) -> (iced::Color, iced::Color) {
    let palette = theme.extended_palette();
    if missing {
        (
            palette.warning.base.color,
            crate::styles::warning_text_color(theme),
        )
    } else {
        (
            crate::themes::colors_of(theme).cyan,
            palette.secondary.base.color,
        )
    }
}

/// "via name" when a gateway is on the way, "gateway missing" in the warning colour when it
/// is not saved: the C# tree's badge.
fn gateway_badge(badge: &GatewayBadge) -> Element<'static, Message> {
    let missing = matches!(badge, GatewayBadge::Missing);
    let label = gateway_badge_text(badge);
    // On one line, ended with an ellipsis: a long gateway name must not fold the row.
    container(
        ellipsis::text(label)
            .size(font_size::SMALL_CAPTION)
            .max_width(BADGE_MAX_WIDTH),
    )
    .padding([0.0, BADGE_PADDING])
    .style(move |theme: &Theme| {
        // As the C# badge: the card's background, the info colour's border and the
        // secondary text; the warning colour when the gateway is missing.
        let palette = theme.extended_palette();
        let (border, text_colour) = gateway_badge_colors(theme, missing);
        container::Style {
            text_color: Some(text_colour),
            background: Some(palette.background.weak.color.into()),
            border: iced::Border {
                color: border,
                width: BORDER_WIDTH,
                radius: BADGE_RADIUS.into(),
            },
            ..container::Style::default()
        }
    })
    .into()
}

/// The code of the program an imported profile came from, as the C# tree's origin badge;
/// the row's tooltip names it in full.
fn origin_badge(origin: heimdall_core::metadata::ProfileOrigin) -> Element<'static, Message> {
    container(
        text(origin.badge())
            .size(font_size::SMALL_CAPTION)
            .style(text::secondary)
            .wrapping(text::Wrapping::None),
    )
    .padding([0.0, BADGE_PADDING])
    .style(|theme: &Theme| container::Style {
        background: Some(theme.extended_palette().background.weak.color.into()),
        border: iced::Border {
            color: theme.extended_palette().background.strong.color,
            width: BORDER_WIDTH,
            radius: BADGE_RADIUS.into(),
        },
        ..container::Style::default()
    })
    .into()
}

/// What a row's tooltip says: its whole name first, the row ending a long one with an
/// ellipsis, then what the row does not print, as the C# `RowTooltipText`.
fn row_tooltip(profile: &ProfileSummary, reach: Option<&Verdict>) -> String {
    let mut lines = Vec::new();
    if !profile.name.trim().is_empty() {
        lines.push(profile.name.clone());
    }
    if let Some((host, _)) = &profile.endpoint {
        lines.push(fl!("ui-tree-tooltip-host", host = host.as_str()));
    }
    if let Some(user) = profile.username.as_deref().filter(|user| !user.is_empty()) {
        lines.push(fl!("ui-tree-tooltip-user", user = user));
    }
    lines.push(fl!(
        "ui-tree-tooltip-protocol",
        protocol = profile.kind.label()
    ));
    // What it says of its server, as the C# detail panel.
    if let Some(environment) = profile.metadata.environment {
        lines.push(fl!(
            "ui-tree-tooltip-environment",
            environment = crate::texts::environment_name(Some(environment))
        ));
    }
    if !profile.metadata.tags.is_empty() {
        lines.push(fl!(
            "ui-tree-tooltip-tags",
            tags = heimdall_app::server_text(&profile.metadata.tags)
        ));
    }
    if profile.favorite {
        lines.push(fl!("ui-tree-favorite"));
    }
    if let Some(origin) = profile.metadata.origin {
        lines.push(crate::texts::origin_name(origin));
    }
    // The gateway badge in full: the row ends a long one with an ellipsis or hides it.
    if let Some(badge) = &profile.gateway {
        lines.push(gateway_badge_text(badge));
    }
    // What the background check found, as the C# dot's tooltip.
    if let Some(reach) = reach {
        lines.push(reach_text(reach));
    }
    lines.join("\n")
}

/// A menu entry as the C# menu draws one: plain text, the whole row lit under the pointer,
/// faded when it cannot be chosen.
pub(crate) fn menu_style(theme: &Theme, status: button::Status) -> button::Style {
    let palette = theme.extended_palette();
    let plain = button::Style {
        text_color: palette.background.base.text,
        border: iced::Border {
            radius: radius::XS.into(),
            ..iced::Border::default()
        },
        ..button::Style::default()
    };
    match status {
        button::Status::Active => plain,
        button::Status::Hovered | button::Status::Pressed => {
            // As the drop-down's entry under the pointer.
            let (lit, on_lit) = crate::styles::menu_entry_lit(theme);
            button::Style {
                background: Some(lit.into()),
                text_color: on_lit,
                ..plain
            }
        }
        button::Status::Disabled => button::Style {
            // The C# `TextDisabledBrush`, the secondary text, at `OpacityDisabled`.
            text_color: palette
                .secondary
                .base
                .color
                .scale_alpha(crate::tokens::OPACITY_DISABLED),
            ..plain
        },
    }
}

/// The Delete entry: in the error colour, as in the C# menu.
pub(crate) fn danger_style(theme: &Theme, status: button::Status) -> button::Style {
    let palette = theme.extended_palette();
    match status {
        button::Status::Hovered | button::Status::Pressed => button::Style {
            background: Some(palette.danger.base.color.into()),
            text_color: palette.danger.base.text,
            ..menu_style(theme, status)
        },
        _ => button::Style {
            text_color: crate::styles::error_text_color(theme),
            ..menu_style(theme, status)
        },
    }
}

/// An entry putting something into the folder a Files pane shows: greyed while the pane
/// names another folder whose listing is on its way (`pending`), saying why on hover, as
/// the pane's own buttons.
fn into_shown_entry<'a>(
    label: String,
    message: FilesMessage,
    pending: bool,
) -> Element<'a, Message> {
    if !pending {
        return entry(label, Some(AppMessage::Files(message)));
    }
    styles::tip(
        entry(label, None),
        text(fl!("ui-files-listing-in-progress-tooltip")).size(font_size::CAPTION),
        tooltip::Position::Right,
    )
    .style(container::rounded_box)
    .into()
}

/// What a button of a menu is to the keyboard (see `menu_nav`).
trait MenuButton<'a> {
    /// An entry that acts.
    fn menu_item(self) -> Element<'a, Message>;
    /// An entry that opens another menu.
    fn opens_menu(self) -> Element<'a, Message>;
}

impl<'a> MenuButton<'a> for button::Button<'a, Message> {
    fn menu_item(self) -> Element<'a, Message> {
        crate::menu_nav::item(self).into()
    }

    fn opens_menu(self) -> Element<'a, Message> {
        crate::menu_nav::submenu_item(self).into()
    }
}

impl<'a> MenuButton<'a> for Container<'a, Message> {
    fn menu_item(self) -> Element<'a, Message> {
        crate::menu_nav::item(self).into()
    }

    fn opens_menu(self) -> Element<'a, Message> {
        crate::menu_nav::submenu_item(self).into()
    }
}

/// One entry: a label, active when it has a message.
fn entry<'a>(label: String, message: Option<AppMessage>) -> Element<'a, Message> {
    keyed_entry(label, None, message)
}

/// What an entry shows: its label, and at its right the `keys` that do the same, faded, as
/// the C# `InputGestureText` (`ContextMenuFactory.cs:95,103,183`).
fn entry_label<'a>(label: String, keys: Option<String>) -> Element<'a, Message> {
    let label = text(label).size(font_size::BODY_LARGE);
    match keys {
        None => label.into(),
        Some(keys) => row![
            label.width(Length::Fill),
            text(keys)
                .size(font_size::BODY_LARGE)
                .style(text::secondary),
        ]
        .spacing(GESTURE_GAP)
        .into(),
    }
}

/// An entry's button, its `keys` said at its right; the caller styles it and says what a
/// press does.
fn keyed_button<'a>(label: String, keys: Option<String>) -> button::Button<'a, Message> {
    button(entry_label(label, keys)).width(Length::Fill)
}

/// [`entry`], with the `keys` that do the same said at its right.
fn keyed_entry<'a>(
    label: String,
    keys: Option<String>,
    message: Option<AppMessage>,
) -> Element<'a, Message> {
    keyed_button(label, keys)
        .style(menu_style)
        .on_press_maybe(message.map(Message::MenuChoice))
        .menu_item()
}

/// `entry`, greyed, saying `why` on hover, as the C# `ExplainDisabled`
/// (`ContextMenuFactory.cs:1100-1109`), instead of leaving it to be puzzled over.
fn explained(entry: Element<'_, Message>, why: String) -> Element<'_, Message> {
    styles::tip(
        entry,
        text(why).size(font_size::BODY_LARGE),
        tooltip::Position::Right,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip)
    .into()
}

/// "Copy username", greyed and saying why when the session saves none, as the C#.
fn copy_username_entry<'a>(message: Option<AppMessage>) -> Element<'a, Message> {
    match message {
        Some(message) => entry(fl!("ui-tree-copy-username"), Some(message)),
        None => explained(
            entry(fl!("ui-tree-copy-username"), None),
            fl!("ui-tree-copy-username-disabled"),
        ),
    }
}

/// `sections` one under the other, one separator between two that offer something and
/// none at either end, as the C# `JoinSections`.
fn join_sections<'a>(
    sections: impl IntoIterator<Item = Vec<Element<'a, Message>>>,
) -> MenuColumn<'a, Message> {
    let mut entries = MenuColumn::new();
    for (index, section) in sections
        .into_iter()
        .filter(|section| !section.is_empty())
        .enumerate()
    {
        if index > 0 {
            entries = entries.push(separator());
        }
        entries = entries.extend(section);
    }
    entries
}

/// The card every menu is drawn on, so what is under it never shows through; `entries` as
/// wide as the longest of them, as a WPF menu.
fn menu_card(entries: MenuColumn<'_, Message>) -> Container<'_, Message> {
    card_of(entries.min_width(MENU_MIN_ENTRIES_WIDTH))
}

/// [`menu_card`] for a list that can be long: it scrolls past [`MOVE_MENU_HEIGHT`].
fn scrolled_menu_card(entries: MenuColumn<'_, Message>) -> Element<'_, Message> {
    card_of(
        styles::scroll(entries.min_width(MENU_MIN_ENTRIES_WIDTH))
            .width(Length::Shrink)
            .height(Length::Shrink),
    )
    .max_height(MOVE_MENU_HEIGHT)
    .into()
}

/// The card itself, around `content`.
fn card_of<'a>(content: impl Into<Element<'a, Message>>) -> Container<'a, Message> {
    container(content)
        .padding(MENU_CARD_PADDING)
        .style(styles::menu_card)
}

/// A line across the menu between two groups of entries, as the C# `Separator`: one pixel
/// of the border colour, with room above and below and a little at each side.
fn separator<'a>() -> Element<'a, Message> {
    container(
        container(iced::widget::space())
            .width(Length::Fill)
            .height(1)
            .style(styles::rule),
    )
    .padding(MENU_SEPARATOR_PADDING)
    .into()
}

/// The entries of `menu`, as the C# Heimdall orders them, limited to what this version does;
/// `splittable` while a tab is shown that a profile can open in a split of, `tools` while the
/// user lists external tools.
#[must_use]
pub fn menu_entries<'a>(
    menu: &TreeMenu,
    profile: Option<&ProfileSummary>,
    connect_as: &[ConnectAs],
    (editable, splittable, tools): (bool, bool, bool),
    can_move: MoveSteps,
) -> Element<'a, Message> {
    menu_entries_deploying(
        menu,
        profile,
        connect_as,
        (editable, splittable, tools),
        can_move,
        None,
        false,
    )
}

/// [`menu_entries`], with "Deploy SSH public key..." on a server's menu, opening `deploy`.
pub fn menu_entries_deploying<'a>(
    menu: &TreeMenu,
    profile: Option<&ProfileSummary>,
    connect_as: &[ConnectAs],
    (editable, splittable, tools): (bool, bool, bool),
    can_move: MoveSteps,
    deploy: Option<&ToolContext>,
    confirm_lookup: bool,
) -> Element<'a, Message> {
    let mut entries = MenuColumn::new();
    match (menu, profile) {
        (TreeMenu::Profile(_), Some(profile)) => {
            entries = profile_entries(
                entries,
                profile,
                connect_as,
                (editable, splittable, tools),
                can_move,
            );
            if confirm_lookup {
                entries = entries.push(entry(
                    fl!("ui-tree-confirm-lookup"),
                    Some(AppMessage::AskCredentialLookup(profile.id.clone())),
                ));
            }
            if let Some(context) = deploy {
                entries = entries.push(deploy_key_entry(context));
            }
        }
        (TreeMenu::ConnectAs(_), Some(profile)) => {
            // The protocols but the profile's own, as the C# menu lists them.
            for protocol in connect_as {
                entries = entries.push(entry(
                    protocol.label().to_owned(),
                    Some(AppMessage::ConnectAs {
                        id: profile.id.clone(),
                        protocol: *protocol,
                    }),
                ));
            }
        }
        (TreeMenu::Add, _) => entries = add_entries(entries),
        (TreeMenu::More, _) => {
            entries = entries
                .push(entry(
                    fl!("ui-tree-import-sessions"),
                    Some(AppMessage::Sessions(SessionsMessage::File)),
                ))
                .push(entry(
                    fl!("ui-tree-import-openssh"),
                    Some(AppMessage::Sessions(SessionsMessage::Start)),
                ))
                .push(entry(
                    fl!("ui-tree-import-rdp"),
                    Some(AppMessage::Rdp(RdpMessage::Start)),
                ))
                .push(entry(
                    fl!("ui-tree-import-putty"),
                    Some(AppMessage::Sessions(SessionsMessage::Putty)),
                ))
                .push(entry(
                    fl!("ui-tree-import-citrix"),
                    Some(AppMessage::ImportCitrix),
                ))
                .push(entry(
                    fl!("ui-tree-import-known-hosts"),
                    Some(crate::hostkeys_view::app_message(HostKeysMessage::Start)),
                ))
                .push(entry(
                    fl!("ui-tree-export-sessions"),
                    Some(AppMessage::ExportSessions),
                ))
                .push(separator())
                .push(entry(
                    fl!("ui-tree-expand-all"),
                    Some(AppMessage::FoldAll(false)),
                ))
                .push(entry(
                    fl!("ui-tree-collapse-all"),
                    Some(AppMessage::FoldAll(true)),
                ));
        }
        _ => {}
    }
    menu_card(entries).into()
}

/// The tree's filters, as the C# filter button's menu: "Protocols" opening the list of
/// protocols, then favorites, connected and through a gateway, then the view choices: the
/// gateway badge and the properties panel. A box ticked leaves the menu open, as the C#
/// entries stay open, so several can be chosen.
/// `badge`: rows show their gateway; `properties`: the properties panel is shown.
pub fn filter_entries<'a>(
    filter: &TreeFilter,
    badge: bool,
    properties: bool,
) -> Element<'a, Message> {
    let entries = menu_column![
        submenu(fl!("ui-tree-filter-protocols"), TreeMenu::FilterProtocols),
        separator(),
        filter_box(
            fl!("ui-tree-filter-favorites"),
            filter.favorites(),
            FilterMessage::Favorites,
        ),
        filter_box(
            fl!("ui-tree-filter-connected"),
            filter.connected(),
            FilterMessage::Connected,
        ),
        filter_box(
            fl!("ui-tree-filter-gateway"),
            filter.gateway(),
            FilterMessage::Gateway,
        ),
        separator(),
        filter_box(
            fl!("ui-tree-filter-gateway-badge"),
            badge,
            FilterMessage::GatewayBadge,
        ),
        // Its key at its right, as the C# `InputGestureText`.
        row![
            container(filter_box(
                fl!("ui-tree-filter-properties-panel"),
                properties,
                FilterMessage::PropertiesPanel,
            ))
            .width(Length::Fill),
            text(fl!("ui-menu-keys-properties-panel"))
                .size(font_size::BODY_LARGE)
                .style(text::secondary),
        ]
        .spacing(GESTURE_GAP)
        .align_y(iced::Alignment::Center),
    ];
    menu_card(entries).into()
}

/// The protocols the tree can be narrowed to, as the C# filter menu's "Protocols" submenu:
/// one box each, ticked for those chosen.
#[must_use]
pub fn filter_protocol_entries<'a>(filter: &TreeFilter) -> Element<'a, Message> {
    let entries = MenuColumn::new().extend(ProfileKind::ALL.into_iter().map(|kind| {
        filter_box(
            kind.label().to_owned(),
            filter.has_protocol(kind),
            FilterMessage::Protocol(kind),
        )
    }));
    menu_card(entries).into()
}

/// A box of the filter menu: ticking it narrows the tree and leaves the menu open.
fn filter_box<'a>(label: String, on: bool, message: FilterMessage) -> Element<'a, Message> {
    container(
        checkbox(on)
            .style(styles::checkbox)
            .label(label)
            .text_size(font_size::BODY_LARGE)
            .on_toggle(move |_| Message::App(AppMessage::Filter(message))),
    )
    .padding(spacing::XS)
    .menu_item()
}

/// The entries of a session's menu about its server: its address copied, whether it
/// answers, and, when its MAC address is known, Wake-on-LAN.
fn server_entries<'a>(
    mut entries: MenuColumn<'a, Message>,
    profile: &ProfileSummary,
) -> MenuColumn<'a, Message> {
    let id = profile.id.clone();
    let copy = |what| {
        Some(AppMessage::CopyProfile {
            id: id.clone(),
            what,
        })
    };
    if profile.endpoint.is_some() {
        let has_user = profile
            .username
            .as_deref()
            .is_some_and(|user| !user.is_empty());
        entries = entries
            .push(separator())
            .push(entry(
                fl!("ui-tree-copy-hostname"),
                copy(ProfileCopy::Hostname),
            ))
            .push(copy_username_entry(
                copy(ProfileCopy::Username).filter(|_| has_user),
            ))
            .push(entry(
                fl!("ui-tree-copy-address"),
                copy(ProfileCopy::Address),
            ));
        if profile.kind == ProfileKind::Ssh {
            entries = entries.push(entry(
                fl!("ui-tree-copy-ssh-command"),
                copy(ProfileCopy::SshCommand),
            ));
        }
        entries = entries.push(entry(
            fl!("ui-tree-test-reachability"),
            Some(AppMessage::ProfileMenu(
                ProfileMenuMessage::TestReachability(id.clone()),
            )),
        ));
    }
    // Only for a server whose MAC address is known, as the C# menu.
    if profile.metadata.mac_address.is_some() {
        entries = entries.push(entry(
            fl!("ui-tree-wake-on-lan"),
            Some(AppMessage::ProfileMenu(ProfileMenuMessage::WakeOnLan(
                id.clone(),
            ))),
        ));
    }
    entries
}

/// "Open in split", as the C#: how the profile opens beside the tab shown; disabled, saying
/// why, while no tab is shown to split.
fn open_in_split_entry<'a>(id: &ProfileId, splittable: bool) -> Element<'a, Message> {
    let label = fl!("ui-split-open-in-split");
    if splittable {
        return submenu(label, TreeMenu::OpenInSplit(id.clone()));
    }
    explained(entry(label, None), fl!("ui-split-open-in-split-disabled"))
}

/// How profile `id` opens in a split of the tab shown, in the C# order: Horizontal,
/// stacked, then Vertical, side by side.
#[must_use]
pub fn open_in_split_entries<'a>(id: &ProfileId) -> Element<'a, Message> {
    let open = |axis| {
        Some(AppMessage::Split(SplitMessage::OpenInSplit {
            profile: id.clone(),
            axis,
        }))
    };
    let entries = MenuColumn::new()
        .push(entry(fl!("ui-split-horizontal"), open(Axis::Stacked)))
        .push(entry(fl!("ui-split-vertical"), open(Axis::SideBySide)));
    menu_card(entries).into()
}

/// "Connect with...", as the C# `CreateConnectWithMenu` (`ContextMenuFactory.cs:266-283`):
/// the RDP modes an RDP profile opens in this once, what it does said beside it.
fn connect_with_entry<'a>(id: &ProfileId) -> Element<'a, Message> {
    styles::tip(
        submenu(
            fl!("ui-tree-connect-with"),
            TreeMenu::ConnectWith(id.clone()),
        ),
        text(fl!("ui-tree-connect-with-tooltip")).size(font_size::BODY_LARGE),
        tooltip::Position::Right,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip)
    .into()
}

/// The modes "Connect with..." opens RDP profile `id` in this once, in the C# order:
/// embedded, then Remote Desktop Connection. The profile is not changed.
#[must_use]
pub fn connect_with_entries<'a>(id: &ProfileId) -> Element<'a, Message> {
    let mut entries = MenuColumn::new();
    for mode in RdpMode::ALL {
        let label = match mode {
            RdpMode::Embedded => fl!("ui-tree-connect-embedded"),
            RdpMode::External => fl!("ui-tree-connect-external-mstsc"),
        };
        entries = entries.push(entry(
            label,
            Some(AppMessage::OpenRdpWith {
                id: id.clone(),
                mode,
            }),
        ));
    }
    menu_card(entries).into()
}

/// A profile's menu, in the C# order this version has: Connect, Connect with (an RDP
/// profile's), Connect as, Open in split, Rename, Edit, Duplicate, Move to folder, the
/// copies, Notes, the external tools while the user lists some, Delete.
fn profile_entries<'a>(
    mut entries: MenuColumn<'a, Message>,
    profile: &ProfileSummary,
    connect_as: &[ConnectAs],
    (editable, splittable, tools): (bool, bool, bool),
    can_move: MoveSteps,
) -> MenuColumn<'a, Message> {
    let id = profile.id.clone();
    if profile.kind == ProfileKind::Tool {
        return tool_entries(entries, &id, editable);
    }
    entries = entries.push(entry(
        fl!("ui-tree-connect"),
        Some(AppMessage::ConnectProfile(id.clone())),
    ));
    // Only for an RDP profile, as the C# `IsRdpServer` (`ContextMenuFactory.cs:86-89`).
    if profile.kind == ProfileKind::Rdp {
        entries = entries.push(connect_with_entry(&id));
    }
    if !connect_as.is_empty() {
        entries = entries.push(submenu(
            fl!("ui-tree-connect-as"),
            TreeMenu::ConnectAs(id.clone()),
        ));
    }
    entries = entries
        .push(open_in_split_entry(&id, splittable))
        .push(keyed_entry(
            fl!("ui-tree-rename"),
            Some(fl!("ui-menu-keys-rename")),
            editable.then(|| AppMessage::ProfileMenu(ProfileMenuMessage::Rename(id.clone()))),
        ))
        .push(keyed_entry(
            fl!("ui-tree-edit"),
            Some(fl!("ui-menu-keys-edit")),
            editable.then(|| AppMessage::EditProfile(id.clone())),
        ))
        .push(entry(
            fl!("ui-tree-duplicate"),
            Some(AppMessage::DuplicateProfile {
                id: id.clone(),
                suffix: fl!("ui-tree-duplicate-suffix"),
            }),
        ))
        .push(favorite_entry(
            profile.favorite,
            AppMessage::ProfileMenu(ProfileMenuMessage::Favorite {
                id: id.clone(),
                favorite: !profile.favorite,
            }),
        ))
        .push(separator())
        .push(
            button(submenu_label(fl!("ui-tree-move-to-folder")))
                .width(Length::Fill)
                .style(menu_style)
                .on_press_maybe(
                    editable.then(|| Message::OpenTreeMenu(TreeMenu::MoveProfile(id.clone()))),
                )
                .opens_menu(),
        );
    entries = move_step_entries(entries, can_move, |down| AppMessage::NudgeProfile {
        id: id.clone(),
        down,
    });
    entries = server_entries(entries, profile);
    entries = entries
        .push(separator())
        .push(submenu(fl!("ui-tree-notes"), TreeMenu::Notes(id.clone())));
    // After the notes, as the C# (`ContextMenuFactory.cs:174-180`), only with a tool listed.
    if tools {
        entries = entries.push(separator()).push(submenu(
            fl!("ui-external-tools-menu"),
            TreeMenu::ExternalTools(id.clone()),
        ));
    }
    entries = entries.push(separator()).push(
        keyed_button(fl!("ui-tree-delete"), Some(fl!("ui-menu-keys-delete")))
            .style(danger_style)
            .on_press(Message::MenuChoice(AppMessage::RequestDeleteProfile(id)))
            .menu_item(),
    );
    entries
}

/// A tool entry's menu, as the C# `CreateToolContextMenu` (`ContextMenuFactory.cs:442-483`):
/// Open in tab, Move to folder, Rename, Remove; none of a server's connecting, copying or
/// waking entries.
fn tool_entries<'a>(
    entries: MenuColumn<'a, Message>,
    id: &ProfileId,
    editable: bool,
) -> MenuColumn<'a, Message> {
    entries
        .push(entry(
            fl!("ui-tree-tool-open"),
            Some(AppMessage::Tools(ToolsMessage::OpenEntry(id.clone()))),
        ))
        .push(separator())
        .push(
            button(submenu_label(fl!("ui-tree-move-to-folder")))
                .width(Length::Fill)
                .style(menu_style)
                .on_press_maybe(
                    editable.then(|| Message::OpenTreeMenu(TreeMenu::MoveProfile(id.clone()))),
                )
                .opens_menu(),
        )
        .push(separator())
        .push(keyed_entry(
            fl!("ui-tree-rename"),
            Some(fl!("ui-menu-keys-rename")),
            editable.then(|| AppMessage::ProfileMenu(ProfileMenuMessage::Rename(id.clone()))),
        ))
        .push(
            keyed_button(fl!("ui-tree-tool-remove"), Some(fl!("ui-menu-keys-delete")))
                .style(danger_style)
                .on_press(Message::MenuChoice(AppMessage::RequestDeleteProfile(
                    id.clone(),
                )))
                .menu_item(),
        )
}

/// Which way a session or a folder can still move among its siblings: not at the edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MoveSteps {
    /// One place up.
    pub up: bool,
    /// One place down.
    pub down: bool,
}

/// "Move up" and "Move down", as the C# `AddMoveStepItems`: the keys that do the same at
/// their right, an entry greyed at its edge; `message` says what moving `down`, or up, sends.
fn move_step_entries(
    entries: MenuColumn<'_, Message>,
    can_move: MoveSteps,
    message: impl Fn(bool) -> AppMessage,
) -> MenuColumn<'_, Message> {
    [(false, can_move.up), (true, can_move.down)]
        .into_iter()
        .fold(entries, |entries, (down, allowed)| {
            let (label, keys) = tree_move_entry(down);
            entries.push(keyed_entry(
                label,
                Some(keys),
                allowed.then(|| message(down)),
            ))
        })
}

/// A session's Notes menu, as the C# one: a note about it, written from a template.
#[must_use]
pub fn notes_entries<'a>(id: &ProfileId) -> Element<'a, Message> {
    use heimdall_app::notes::NoteTemplate;
    let mut entries = MenuColumn::new();
    for template in NoteTemplate::ALL {
        let label = match template {
            NoteTemplate::Blank => fl!("ui-notes-new"),
            NoteTemplate::Daily => fl!("ui-notes-daily"),
            NoteTemplate::Incident => fl!("ui-notes-incident"),
            NoteTemplate::Procedure => fl!("ui-notes-procedure"),
        };
        entries = entries.push(
            button(text(label).size(font_size::BODY_LARGE))
                .width(Length::Fill)
                .style(menu_style)
                .on_press(Message::NewNote {
                    id: id.clone(),
                    template,
                })
                .menu_item(),
        );
    }
    menu_card(entries).into()
}

/// A session's "External Tools" menu, as the C# one: each tool of the user's list by its
/// name, in its order, started for the session `id`.
#[must_use]
pub fn external_tools_entries<'a>(id: &ProfileId, names: &[String]) -> Element<'a, Message> {
    let mut entries = MenuColumn::new();
    for name in names {
        entries = entries.push(entry(
            heimdall_app::server_text(name),
            Some(crate::external_tools_view::launch(name, id.clone())),
        ));
    }
    menu_card(entries).into()
}

/// What the "+" button's menu and the tree's own add, as the C# ones: Add Session, Add
/// gateway, New folder.
fn add_entries(entries: MenuColumn<'_, Message>) -> MenuColumn<'_, Message> {
    entries
        // No key said beside it: the C# Add menu names none.
        .push(entry(
            fl!("ui-tree-add-session"),
            Some(AppMessage::NewProfile),
        ))
        .push(entry(
            fl!("ui-tree-add-tool"),
            Some(AppMessage::Tools(ToolsMessage::NewEntry { folder: None })),
        ))
        .push(separator())
        .push(entry(fl!("ui-gateway-add"), Some(AppMessage::NewGateway)))
        .push(entry(
            fl!("ui-folder-new"),
            Some(AppMessage::Folder(FolderMessage::New {
                parent: String::new(),
            })),
        ))
}

/// The menu of the tree's empty area, as the C# `CreateEmptyAreaContextMenu`: what "+" adds,
/// then "Sort top-level folders A to Z" after New folder, only when `sortable`: a folder at
/// the top was placed by hand.
#[must_use]
pub fn tree_area_entries<'a>(sortable: bool) -> Element<'a, Message> {
    let mut entries = add_entries(MenuColumn::new());
    if sortable {
        entries = entries.push(entry(
            fl!("ui-folder-sort-top-level"),
            Some(AppMessage::Folder(FolderMessage::SortTopLevel)),
        ));
    }
    menu_card(entries).into()
}

/// What the menu of a Files entry needs to know of the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per entry offered or not, each decided on its own"
)]
pub struct FilesEntryFacts {
    /// Where it is listed.
    pub index: usize,
    /// It is chosen alone.
    pub single: bool,
    /// It is a regular file, chosen alone.
    pub one_file: bool,
    /// It is a symbolic link.
    pub link: bool,
    /// It is a script of the local file browser, chosen alone, that this platform runs:
    /// "Run in Shell" is offered.
    pub runs_in_shell: bool,
}

/// The transcript entry of a tab's menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranscriptEntry {
    /// None: the tab shows no session of text.
    Absent,
    /// Start Transcript, offered when it can start now.
    Start(bool),
    /// Stop Transcript.
    Stop,
}

/// The `.cast` recording entry of a tab's menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CastEntry {
    /// None: the tab shows no session of text.
    Absent,
    /// Record session, offered when it can start now.
    Start(bool),
    /// Stop the recording and export it; true when it already stopped taking events at its
    /// size limit.
    Stop(bool),
}

/// What the menu of a Files entry needs to know of its tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per entry offered or not, each decided on its own"
)]
pub struct FilesTabFacts {
    /// What was cut or copied can be pasted in this tab.
    pub can_paste: bool,
    /// Copy holds its entries: to paste on its server, or on another.
    pub can_copy: bool,
    /// It is connected: its files can be edited.
    pub connected: bool,
    /// It is over SFTP: permissions are changed, and a link never renamed.
    pub sftp: bool,
    /// Its SSH connection: sudo, Duplicate and Open in terminal.
    pub over_ssh: bool,
    /// It is the local file browser docked beside a local shell: no server to send to,
    /// and "Open in Explorer" and "Open in terminal", as the C# browser.
    pub local_only: bool,
    /// The pane names a folder whose listing is on its way over the entries of another:
    /// nothing is put into it until it is shown.
    pub folder_pending: bool,
}

/// The menu of an entry of a Files tab's pane, in the C# order, limited to what this
/// version does: open it, edit it, send it to the other pane, rename, delete, cut, copy,
/// copy its path; then what applies to the folder shown. As the C#: Edit and Edit with
/// external editor for one regular file whatever the protocol, Change permissions over
/// SFTP only, and what runs on the server (sudo, Duplicate, Open in terminal) over its SSH
/// connection; Paste while what was cut or copied can be pasted in this tab. The local file
/// browser's own entries, as the C# `LocalFileBrowserView`: "Open With" (on Windows, which
/// alone has the chooser) and "Open in Editor" for one regular file, "Copy" and "Paste" of
/// its files, and "Properties" for an entry chosen alone. What puts something into the
/// folder shown, New Folder, Paste and the uploads, is greyed while the pane names a folder
/// whose listing is on its way, saying so on hover.
pub fn files_entry_menu<'a>(
    (tab, side): (TabId, Side),
    entry_facts: Option<FilesEntryFacts>,
    tab_facts: FilesTabFacts,
) -> Element<'a, Message> {
    // An entry's own actions only on an entry, as the C# list hides them beside it.
    let on_entry = entry_facts.is_some();
    let index = entry_facts.map(|facts| facts.index);
    // Editing is of one regular file: a link, a pipe, a device or a folder is not written
    // back, as in the C#.
    let edits = side == Side::Remote
        && tab_facts.connected
        && entry_facts.is_some_and(|facts| facts.one_file);
    // SFTP renames follow a link to its target: no rename of a link there, as the C#; an
    // FTP rename is by name, a link renamed itself.
    let renames = entry_facts.is_some_and(|facts| facts.single && !(tab_facts.sftp && facts.link));
    // A regular file of the local file browser, chosen alone.
    let local_file = entry_facts
        .filter(|facts| tab_facts.local_only && facts.one_file)
        .map(|facts| facts.index);
    let files = |message| Some(AppMessage::Files(message));
    let server = |entry: Element<'a, Message>| (side == Side::Remote).then_some(entry);
    let (send, direction) = match side {
        Side::Remote => (fl!("ui-files-menu-download"), Direction::Download),
        Side::Local => (fl!("ui-files-menu-upload"), Direction::Upload),
    };
    let entries = menu_column![
        index.map(|index| entry(
            fl!("ui-files-menu-open"),
            files(FilesMessage::Open { tab, side, index })
        )),
        // The system's "Open with" chooser is Windows' alone.
        local_file.filter(|_| cfg!(windows)).map(|index| entry(
            fl!("ui-files-menu-open-with"),
            files(FilesMessage::OpenWith { tab, index })
        )),
        local_file.map(|index| entry(
            fl!("ui-files-menu-open-in-editor"),
            files(FilesMessage::OpenInEditor { tab, index })
        )),
        edits.then(|| entry(
            fl!("ui-files-menu-edit-integrated"),
            files(FilesMessage::EditIntegrated { tab })
        )),
        edits.then(|| entry(
            fl!("ui-files-menu-edit-external"),
            files(FilesMessage::EditExternal { tab })
        )),
        (edits && tab_facts.over_ssh).then(|| entry(
            fl!("ui-files-menu-edit-sudo"),
            files(FilesMessage::EditWithSudo { tab })
        )),
        (on_entry && !tab_facts.local_only)
            .then(|| entry(send, files(FilesMessage::Transfer { tab, direction }))),
        on_entry.then(separator),
        renames.then(|| entry(
            fl!("ui-files-menu-rename"),
            files(FilesMessage::AskRename { tab, side })
        )),
        on_entry.then(|| entry(
            fl!("ui-files-menu-delete"),
            files(FilesMessage::AskDelete { tab, side })
        )),
        // The server's entries only, over SFTP only, as in the C# Files tab.
        (on_entry && tab_facts.sftp)
            .then(|| server(entry(
                fl!("ui-files-menu-permissions"),
                files(FilesMessage::AskPermissions { tab, side })
            )))
            .flatten(),
        on_entry.then(separator),
        clipboard_entries((tab, side), entry_facts, tab_facts),
        on_entry.then(separator),
        into_shown_entry(
            fl!("ui-files-menu-new-folder"),
            FilesMessage::AskNewFolder { tab, side },
            tab_facts.folder_pending,
        ),
        entry(
            fl!("ui-files-menu-refresh"),
            files(FilesMessage::Refresh { tab, side })
        ),
        outside_entries(
            tab,
            side == Side::Remote && tab_facts.over_ssh,
            tab_facts.local_only,
            entry_facts
        ),
    ];
    menu_card(entries).into()
}

/// The middle entries of a Files entry's menu, about the clipboard and the entry itself:
/// "Upload here..." and "Paste from Explorer" in the server's pane; Cut, Copy, Paste and
/// Duplicate as the C# Files tab offers them, and Copy and Paste of the local file
/// browser's files (`local_only`); "Copy path"; "Properties" of the server's entries, and
/// of the local file browser's entry chosen alone.
fn clipboard_entries<'a>(
    (tab, side): (TabId, Side),
    entry_facts: Option<FilesEntryFacts>,
    tab_facts: FilesTabFacts,
) -> MenuColumn<'a, Message> {
    let on_entry = entry_facts.is_some();
    let remote = side == Side::Remote;
    let local_only = tab_facts.local_only;
    let files = |message| Some(AppMessage::Files(message));
    let pending = tab_facts.folder_pending;
    menu_column![
        remote.then(|| into_shown_entry(
            fl!("ui-files-menu-upload-here"),
            FilesMessage::UploadHere { tab },
            pending,
        )),
        // Explorer's copied files are read on Windows only.
        (remote && cfg!(windows)).then(|| into_shown_entry(
            fl!("ui-files-menu-paste-explorer"),
            FilesMessage::PasteFromExplorer { tab },
            pending,
        )),
        (remote && on_entry)
            .then(|| entry(fl!("ui-files-menu-cut"), files(FilesMessage::Cut { tab }))),
        (on_entry && ((remote && tab_facts.can_copy) || local_only))
            .then(|| entry(fl!("ui-files-menu-copy"), files(FilesMessage::Copy { tab }))),
        ((remote || local_only) && tab_facts.can_paste).then(|| into_shown_entry(
            fl!("ui-files-menu-paste"),
            FilesMessage::Paste { tab },
            pending,
        )),
        (remote && tab_facts.over_ssh && on_entry).then(|| entry(
            fl!("ui-files-menu-duplicate"),
            files(FilesMessage::Duplicate { tab })
        )),
        on_entry.then(|| entry(
            fl!("ui-files-menu-copy-path"),
            files(FilesMessage::CopyPath { tab, side })
        )),
        ((remote && on_entry) || (local_only && entry_facts.is_some_and(|facts| facts.single)))
            .then(|| entry(
                fl!("ui-files-menu-properties"),
                files(FilesMessage::ShowProperties { tab, side })
            )),
    ]
}

/// The last entries of a Files entry's menu, opening the folder outside the tab: "Open in
/// terminal" in the server's pane over its SSH connection (`over_ssh`); "Open in Explorer"
/// then "Open in terminal", a new local shell there, in the local file browser
/// (`local_only`), as the C# menus; then "Run in Shell", in a new tab too, when the entry
/// (`entry_facts`) is a script this platform runs.
fn outside_entries<'a>(
    tab: TabId,
    over_ssh: bool,
    local_only: bool,
    entry_facts: Option<FilesEntryFacts>,
) -> MenuColumn<'a, Message> {
    let files = |message| Some(AppMessage::Files(message));
    let script = entry_facts
        .filter(|facts| local_only && facts.runs_in_shell)
        .map(|facts| facts.index);
    menu_column![
        over_ssh.then(|| entry(
            fl!("ui-files-menu-open-in-terminal"),
            files(FilesMessage::OpenInTerminal { tab })
        )),
        local_only.then(|| entry(
            fl!("ui-files-menu-open-in-explorer"),
            files(FilesMessage::OpenInExplorer { tab })
        )),
        local_only.then(|| entry(
            fl!("ui-files-menu-open-in-terminal"),
            files(FilesMessage::OpenInTerminal { tab })
        )),
        script.map(|index| entry(
            fl!("ui-files-menu-run-in-shell"),
            files(FilesMessage::RunInShell { tab, index })
        )),
    ]
}

/// The menu of a Files tab's star, as the C#'s: "Bookmark this path" first, then the
/// server's folders bookmarked, `bookmarks` as shown, each going there; a line saying there
/// are none, as the C# menu.
pub fn files_bookmarks_menu<'a>(tab: TabId, bookmarks: &[String]) -> Element<'a, Message> {
    let mut entries = menu_column![
        entry(
            fl!("ui-files-bookmark-button"),
            Some(AppMessage::Files(FilesMessage::Bookmark { tab })),
        ),
        separator(),
    ];
    if bookmarks.is_empty() {
        entries = entries.push(entry(fl!("ui-files-bookmarks-empty"), None));
    }
    for (index, path) in bookmarks.iter().enumerate() {
        entries = entries.push(entry(
            path.clone(),
            Some(AppMessage::Files(FilesMessage::OpenBookmark { tab, index })),
        ));
    }
    if !bookmarks.is_empty() {
        entries = entries.push(separator()).push(submenu(
            fl!("ui-files-bookmark-remove-menu"),
            TreeMenu::FilesBookmarksRemove(tab),
        ));
    }
    menu_card(entries).into()
}

/// Which of a Files tab's bookmarks to take off, as the C# "Remove a bookmark".
#[must_use]
pub fn files_bookmarks_remove_menu<'a>(tab: TabId, bookmarks: &[String]) -> Element<'a, Message> {
    let mut entries = MenuColumn::new();
    for (index, path) in bookmarks.iter().enumerate() {
        entries = entries.push(entry(
            path.clone(),
            Some(AppMessage::Files(FilesMessage::RemoveBookmark {
                tab,
                index,
            })),
        ));
    }
    menu_card(entries).into()
}

/// What a tab's menu offers, worked out by the window from the core.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per entry that can be greyed out, each decided on its own"
)]
pub struct TabMenuState {
    /// The tab.
    pub tab: TabId,
    /// It has a name the user gave it.
    pub renamed: bool,
    /// Its session can open again in its place.
    pub can_restart: bool,
    /// Its session can open again in a new tab.
    pub can_reopen: bool,
    /// The saved profile it was opened from, while saved.
    pub profile: Option<ProfileSummary>,
    /// That profile can be edited.
    pub editable: bool,
    /// There are other tabs.
    pub others: bool,
    /// There are tabs after it.
    pub right: bool,
    /// The strip has tabs "Close all tabs" closes: none from a pane docked in a split.
    pub all: bool,
    /// Its transcript entry.
    pub transcript: TranscriptEntry,
    /// Its `.cast` recording entry.
    pub cast: CastEntry,
    /// A recording is kept for "Export the last recording".
    pub cast_kept: bool,
    /// It shows a remote desktop whose size can be chosen: an RDP one.
    pub resolution: bool,
    /// Its server health panel, for an SSH shell: shown or not.
    pub health: Option<bool>,
    /// It is pinned.
    pub pinned: bool,
    /// The tabs are gathered by the folder of their profile.
    pub grouped: bool,
    /// The folders are chosen to be on a row of their own above the strip: it takes effect
    /// while the tabs are `grouped`.
    pub own_row: bool,
    /// What it offers of its folder group; `None` for a tab in no group, which the arrangement
    /// by folder never gathers.
    pub folder: Option<FolderEntries>,
    /// How many tabs "Reopen closed tab" opens again; 0 hides it, as the C# shows it only
    /// with a tab to reopen.
    pub reopen_closed: usize,
    /// Its session is saved nowhere, and can be saved as a profile.
    pub saveable: bool,
    /// It takes terminal macros.
    pub macros: bool,
    /// Its output can be copied with the secrets masked: a session of text.
    pub masked_copy: bool,
    /// What "Deploy SSH public key..." opens on; none while it cannot be done.
    pub deploy_key: Option<ToolContext>,
    /// The user lists external tools, which its profile's entries start for it.
    pub external_tools: bool,
    /// Opened from a pane's header: Disconnect closes that pane alone.
    pub pane: bool,
    /// It is a pane docked in another tab's split: off the strip, it is never pinned.
    pub docked: bool,
    /// It can be detached to a window of its own: a tab of the strip, not split.
    pub detach: bool,
    /// Its split has a secondary pane "Detach Secondary Pane" can move to a window of its
    /// own, offered in place of "Detach to Window" as the C# offers it on a split tab.
    pub detach_secondary: bool,
    /// What it offers of a split.
    pub split: SplitEntries,
}

/// What a tab's menu offers of its folder group, as the C# `AppendTabGroupItems`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderEntries {
    /// The group is folded behind its chip: the entry unfolds it.
    pub folded: bool,
    /// The strip holds another folder group: "Collapse the other folders" is offered.
    pub other_folders: bool,
    /// The group is the tool tabs, which the entries name as such.
    pub tools: bool,
}

/// What a tab's menu offers of a split, as the C# one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitEntries {
    /// Not split: "Split...", and "Merge with..." while another tab can be merged into it.
    Merge(bool),
    /// A pane of the split of this tab of the strip: Unsplit, Swap Panes, Toggle Split
    /// Orientation, Close Secondary Pane.
    Split(TabId),
}

/// A terminal tab's Macros menu: recording started or stopped, the macro typed stopped,
/// one of those kept typed, or edited.
#[must_use]
pub fn macro_entries<'a>(tab: TabId, menu: &heimdall_app::MacroMenu) -> Element<'a, Message> {
    let macro_message = |message| Some(AppMessage::Macro(message));
    let mut entries = menu_column![
        container(
            text(fl!("ui-macros-menu"))
                .size(font_size::BODY_LARGE)
                .style(text::secondary)
        )
        .padding(spacing::XS),
        separator(),
    ];
    entries = entries.push(match (menu.recording, &menu.playing) {
        (Some(count), _) => entry(
            fl!("ui-macros-stop-recording", count = count),
            macro_message(heimdall_app::MacroMessage::StopRecording(tab)),
        ),
        (None, Some(_)) => entry(fl!("ui-macros-record"), None),
        (None, None) => entry(
            fl!("ui-macros-record"),
            macro_message(heimdall_app::MacroMessage::Record(tab)),
        ),
    });
    if let Some(name) = &menu.playing {
        entries = entries.push(entry(
            fl!("ui-macros-stop", name = heimdall_app::server_text(name)),
            macro_message(heimdall_app::MacroMessage::Stop(tab)),
        ));
    }
    entries = entries.push(separator());
    if menu.unusable {
        entries = entries.push(entry(fl!("ui-macros-unusable-menu"), None));
    } else if menu.macros.is_empty() {
        entries = entries.push(entry(fl!("ui-macros-none"), None));
    }
    // One at a time, and not into what is being recorded.
    let idle = menu.recording.is_none() && menu.playing.is_none();
    for name in &menu.macros {
        entries = entries.push(entry(
            fl!("ui-macros-play", name = heimdall_app::server_text(name)),
            idle.then(|| {
                AppMessage::Macro(heimdall_app::MacroMessage::Play {
                    tab,
                    name: name.clone(),
                })
            }),
        ));
    }
    // The C# "Edit Macro" submenu: each opens the macro editor, whose "Delete macro" deletes
    // it, as `SessionTabContextMenuFactory.AppendMacroItems` does.
    if !menu.macros.is_empty() {
        entries = entries.push(separator());
    }
    for name in &menu.macros {
        entries = entries.push(entry(
            fl!(
                "ui-macros-edit-named",
                name = heimdall_app::server_text(name)
            ),
            macro_message(heimdall_app::MacroMessage::Edit(name.clone())),
        ));
    }
    menu_card(entries).into()
}

/// What Shift+right-click offers in a terminal: one entry, enabled only while there is a
/// selection to save, as the C# `TerminalLibraryCapture.CreateMenu`.
pub fn capture_entries<'a>(tab: TabId, has_selection: bool) -> Element<'a, Message> {
    let entries = MenuColumn::new().push(keyed_entry(
        fl!("ui-capture-menu"),
        Some(fl!("ui-menu-keys-capture")),
        has_selection.then_some(AppMessage::CaptureCommand(tab)),
    ));
    menu_card(entries).into()
}

/// The tab menu's entry showing or hiding an SSH shell's server health panel.
fn health_entry<'a>(tab: TabId, shown: bool) -> Element<'a, Message> {
    let label = if shown {
        fl!("ui-tab-menu-hide-health")
    } else {
        fl!("ui-tab-menu-show-health")
    };
    entry(
        label,
        Some(AppMessage::TabMenu(TabMenuMessage::ToggleHealth(tab))),
    )
}

/// What an RDP tab's "Resolution" menu shows.
#[derive(Debug, Clone, Copy)]
pub struct ResolutionMenuState {
    /// The tab.
    pub tab: TabId,
    /// The size its desktop keeps; `None` while it follows the tab.
    pub fixed: Option<(u16, u16)>,
    /// It was opened from a saved profile, which can keep the size.
    pub saved: bool,
    /// The mode its desktop is in: chosen for the session, else its profile's.
    pub mode: Resolution,
    /// The tab's size, when known: a size larger than it is shown scaled.
    pub shown: Option<(u16, u16)>,
    /// The proportions kept under "Match window".
    pub aspect: heimdall_app::Aspect,
    /// The desktop settles after connecting: "Skip stabilization" is offered.
    pub stabilizing: bool,
    /// The desktop is scaled into the tab, as the C# header menu's "Fit to Window".
    pub fit: bool,
}

impl ResolutionMenuState {
    /// "Active mode: Fixed (1920x1080)", as the C# menu's header.
    fn header(&self) -> String {
        match self.fixed {
            Some((width, height)) => fl!(
                "ui-resolution-header-size",
                label = fl!("ui-resolution-active-mode"),
                mode = mode_name(self.mode),
                width = width,
                height = height
            ),
            None => fl!(
                "ui-resolution-header",
                label = fl!("ui-resolution-active-mode"),
                mode = mode_name(self.mode)
            ),
        }
    }

    /// The session header's button tip: "Change resolution - Fixed (1920x1080)", as the C#.
    #[must_use]
    pub fn tooltip(&self) -> String {
        match self.fixed {
            Some((width, height)) => fl!(
                "ui-resolution-tooltip-size",
                mode = mode_name(self.mode),
                width = width,
                height = height
            ),
            None => fl!("ui-resolution-tooltip", mode = mode_name(self.mode)),
        }
    }

    /// Whether `size` is larger than the tab, and so shown scaled.
    fn larger_than_tab(&self, (width, height): (u16, u16)) -> bool {
        self.shown
            .is_some_and(|(shown_width, shown_height)| width > shown_width || height > shown_height)
    }
}

/// A resolution mode's name, as the C# lists it.
fn mode_name(mode: Resolution) -> String {
    match mode {
        Resolution::FitWindow => fl!("ui-resolution-mode-fit-window"),
        Resolution::Fixed => fl!("ui-resolution-mode-fixed"),
        Resolution::SmartSizing => fl!("ui-resolution-mode-smart-sizing"),
        Resolution::MultiMonitor => fl!("ui-resolution-mode-multi-monitor"),
        Resolution::Auto => fl!("ui-resolution-mode-auto"),
    }
}

/// What a checked entry shows before its label, and an unchecked one.
const CHECKED: &str = "\u{2713}";

/// The star a favorite's row carries, as the C# tree's.
const FAVORITE_MARK: &str = "\u{2605}";

/// Width of the column a checked entry's mark is in, so labels line up.
const CHECK_WIDTH: f32 = 18.0;

/// An entry that is the current choice or not, as the C# checked menu items.
fn checked_entry<'a>(label: String, checked: bool, message: AppMessage) -> Element<'a, Message> {
    checked_message(label, checked, Message::MenuChoice(message))
}

/// A checked entry or not, sending `message` as it is.
fn checked_message<'a>(label: String, checked: bool, message: Message) -> Element<'a, Message> {
    checked_message_maybe(label, checked, Some(message))
}

/// A checked entry or not, greyed and pressing nothing when there is no `message`.
fn checked_message_maybe<'a>(
    label: String,
    checked: bool,
    message: Option<Message>,
) -> Element<'a, Message> {
    button(
        row![
            text(if checked { CHECKED } else { "" })
                .size(font_size::BODY_LARGE)
                .width(CHECK_WIDTH),
            text(label).size(font_size::BODY_LARGE),
        ]
        .align_y(iced::Alignment::Center),
    )
    .width(Length::Fill)
    .style(menu_style)
    .on_press_maybe(message)
    .menu_item()
}

/// What choosing "Show folders on their own row" sends: nothing while the tabs are not
/// gathered by folder, where the choice has no effect.
fn own_row_choice(grouped: bool) -> Option<AppMessage> {
    grouped.then_some(AppMessage::TabMenu(TabMenuMessage::ToggleGroupsOnOwnRow))
}

/// The folders are on a row of their own: chosen, and the tabs gathered by folder.
fn own_row_active(grouped: bool, own_row: bool) -> bool {
    grouped && own_row
}

/// An RDP tab's "Resolution" menu, as the C# one: the active mode, "Match window", the
/// `presets` the settings offer, "Custom...", then "Save as default for this server".
pub fn resolution_entries<'a>(
    state: &ResolutionMenuState,
    presets: &[(u16, u16)],
) -> Element<'a, Message> {
    let tab = state.tab;
    let choose = |choice| AppMessage::TabMenu(TabMenuMessage::Resolution { tab, choice });
    let header = state.header();
    let mut entries = menu_column![
        container(
            text(header)
                .size(font_size::BODY_LARGE)
                .style(text::secondary)
        )
        .padding(spacing::XS),
        separator(),
    ];
    // Under the header while the session settles, as the C# menu's.
    if state.stabilizing {
        entries = entries
            .push(entry(
                fl!("ui-resolution-skip-stabilization"),
                Some(AppMessage::SkipStabilization(tab)),
            ))
            .push(separator());
    }
    // The C# session header menu's "Fit to Window": the desktop scaled into the tab.
    entries = entries
        .push(checked_message(
            fl!("ui-desktop-fit-window"),
            state.fit,
            Message::DesktopFit {
                tab,
                fit: !state.fit,
            },
        ))
        .push(separator());
    entries = entries.push(checked_entry(
        fl!("ui-resolution-match-window"),
        state.fixed.is_none() && state.aspect == heimdall_app::Aspect::Stretch,
        choose(ResolutionChoice::MatchWindow),
    ));
    // Under it, as the C# sub-menu: the window followed, fitted to a ratio.
    for aspect in heimdall_app::Aspect::RATIOS {
        let Some((wide, high)) = aspect.ratio() else {
            continue;
        };
        entries = entries.push(checked_entry(
            fl!("ui-resolution-match-aspect", wide = wide, high = high),
            state.fixed.is_none() && state.aspect == aspect,
            choose(ResolutionChoice::MatchAspect(aspect)),
        ));
    }
    for &(width, height) in presets {
        let size = fixed_desktop(width, height);
        let preset = checked_entry(
            format!("{width} x {height}"),
            state.fixed == Some(size),
            choose(ResolutionChoice::Fixed { width, height }),
        );
        // A size the tab cannot show whole says so, as the C# preset tooltip.
        entries = entries.push(if state.larger_than_tab(size) {
            styles::tip(
                preset,
                text(fl!("ui-resolution-larger-than-window")).size(font_size::BODY_LARGE),
                tooltip::Position::Left,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip)
            .into()
        } else {
            preset
        });
    }
    entries = entries
        .push(separator())
        .push(entry(
            fl!("ui-resolution-custom"),
            Some(choose(ResolutionChoice::Custom)),
        ))
        .push(separator())
        .push(entry(
            fl!("ui-resolution-save-default"),
            state.saved.then(|| choose(ResolutionChoice::SaveDefault)),
        ));
    menu_card(entries).into()
}

/// A tab's entries for the saved profile it was opened from: Edit, the copies, Reveal in
/// tree, and its external tools while the user lists some.
fn profile_tab_entries<'a>(
    tab: TabId,
    profile: &ProfileSummary,
    editable: bool,
    tools: bool,
) -> Vec<Element<'a, Message>> {
    let id = profile.id.clone();
    let has_user = profile
        .username
        .as_deref()
        .is_some_and(|user| !user.is_empty());
    let tools = tools.then(|| {
        submenu(
            fl!("ui-external-tools-menu"),
            TreeMenu::ExternalTools(id.clone()),
        )
    });
    let mut entries = vec![
        keyed_entry(
            fl!("ui-tree-edit"),
            Some(fl!("ui-menu-keys-edit")),
            editable.then(|| AppMessage::EditProfile(id.clone())),
        ),
        entry(
            fl!("ui-tree-copy-hostname"),
            profile.endpoint.is_some().then(|| AppMessage::CopyProfile {
                id: id.clone(),
                what: ProfileCopy::Hostname,
            }),
        ),
        copy_username_entry(has_user.then(|| AppMessage::CopyProfile {
            id,
            what: ProfileCopy::Username,
        })),
        entry(
            fl!("ui-tab-menu-reveal-in-tree"),
            Some(AppMessage::TabMenu(TabMenuMessage::RevealInTree(tab))),
        ),
    ];
    // Beyond the C# tab menu, which has none: the tools of the session shown, at hand.
    entries.extend(tools);
    entries
}

/// The label of an entry that opens another menu: its text, and at its right the arrow that
/// says so, as the C# `MenuItem` template's submenu glyph.
fn submenu_label<'a>(label: String) -> Element<'a, Message> {
    row![
        text(label).size(font_size::BODY_LARGE).width(Length::Fill),
        icons::icon(Icon::ChevronRight, Tint::Secondary, SUBMENU_ARROW_SIDE),
    ]
    .spacing(GESTURE_GAP)
    .align_y(iced::Alignment::Center)
    .into()
}

/// An entry that opens the menu `menu` beside the one shown.
fn submenu<'a>(label: String, menu: TreeMenu) -> Element<'a, Message> {
    button(submenu_label(label))
        .width(Length::Fill)
        .style(menu_style)
        .on_press(Message::OpenTreeMenu(menu))
        .opens_menu()
}

/// A tab's entries for the tab itself, as the C# `AppendTitleAndPinItems` and
/// `AppendDetachItem`: its name, its pin, the tabs of the last close, and its own window.
fn own_tab_entries<'a>(state: &TabMenuState) -> Vec<Element<'a, Message>> {
    let tab = state.tab;
    let menu = |message| Some(AppMessage::TabMenu(message));
    let mut own = vec![entry(
        fl!("ui-tab-menu-rename"),
        menu(TabMenuMessage::Rename(tab)),
    )];
    if state.renamed {
        own.push(entry(
            fl!("ui-tab-menu-reset-title"),
            menu(TabMenuMessage::ResetTitle(tab)),
        ));
    }
    if !state.docked {
        own.push(entry(
            if state.pinned {
                fl!("ui-tab-menu-unpin")
            } else {
                fl!("ui-tab-menu-pin")
            },
            menu(TabMenuMessage::Pin(tab)),
        ));
    }
    // After the pin, as the C# `AppendTabGroupItems`: the arrangement by folder, ticked while
    // on, then the tabs of the last close, named
    // with their count when it closed several.
    own.push(checked_entry(
        fl!("ui-tab-menu-group-by-folder"),
        state.grouped,
        AppMessage::TabMenu(TabMenuMessage::ToggleGroupByFolder),
    ));
    // Then the folders on their own row, greyed likewise, and the naming, as the C# menu
    // (`SessionTabContextMenuFactory.cs:314-336`): both have no effect while the tabs are not
    // gathered by folder.
    own.push(checked_message_maybe(
        fl!("ui-tab-menu-groups-own-row"),
        state.own_row,
        own_row_choice(state.grouped).map(Message::MenuChoice),
    ));
    own.push(if state.grouped {
        submenu(fl!("ui-tab-menu-group-naming"), TreeMenu::TabGroupNaming)
    } else {
        entry(fl!("ui-tab-menu-group-naming"), None)
    });
    // On a row of their own the folders fold by what is shown, never by hand, as the C#
    // menu drops its fold entries then.
    if let Some(folder) = state.folder
        && !own_row_active(state.grouped, state.own_row)
    {
        own.push(entry(
            tab_group_fold_entry(folder.tools, folder.folded),
            Some(AppMessage::TabMenu(TabMenuMessage::ToggleFolderFold(tab))),
        ));
        if folder.other_folders {
            own.push(entry(
                fl!("ui-tab-menu-collapse-other-folders"),
                Some(AppMessage::TabMenu(TabMenuMessage::FoldOtherFolders(tab))),
            ));
        }
    }
    if state.reopen_closed > 0 {
        own.push(keyed_entry(
            if state.reopen_closed > 1 {
                fl!(
                    "ui-tab-menu-reopen-closed-many",
                    count = state.reopen_closed
                )
            } else {
                fl!("ui-tab-menu-reopen-closed")
            },
            Some(fl!("ui-menu-keys-reopen-closed")),
            Some(AppMessage::ReopenClosedTab),
        ));
    }
    // "Detach to Window", or on a split tab "Detach Secondary Pane", with the title and the
    // pin as the C# `AppendDetachItem` places them.
    if state.detach {
        own.push(entry(
            fl!("ui-tab-menu-detach"),
            Some(AppMessage::Float(FloatMessage::Detach(tab))),
        ));
    } else if let SplitEntries::Split(host) = state.split
        && state.detach_secondary
    {
        own.push(entry(
            fl!("ui-split-detach-secondary"),
            Some(AppMessage::Float(FloatMessage::DetachSecondary(host))),
        ));
    }
    own
}

/// The entries of a tab's menu, by sections in the C# order
/// (`SessionTabContextMenuFactory.cs:76-117`), from the most frequent to the most
/// destructive: what the session does, its resolution, the tab itself, its profile, its
/// terminal, its split, and the closing entries last, "Close tab" at the very end, away from
/// where the pointer lands. Limited to what this version does.
pub fn tab_menu_entries<'a>(state: &TabMenuState) -> Element<'a, Message> {
    let tab = state.tab;
    let menu = |message| Some(AppMessage::TabMenu(message));
    let mut session = vec![
        entry(
            fl!("ui-tab-menu-reconnect"),
            state.can_restart.then_some(AppMessage::ReconnectTab(tab)),
        ),
        entry(
            fl!("ui-tab-menu-duplicate"),
            state
                .can_reopen
                .then(|| AppMessage::TabMenu(TabMenuMessage::Duplicate(tab))),
        ),
        keyed_button(
            fl!("ui-tab-menu-fullscreen"),
            Some(fl!("ui-menu-keys-fullscreen")),
        )
        .style(menu_style)
        .on_press(Message::MenuFullscreen(tab))
        .menu_item(),
    ];
    if state.saveable {
        session.push(entry(
            fl!("ui-tab-menu-save-as-profile"),
            menu(TabMenuMessage::SaveAsProfile(tab)),
        ));
    }
    let mut resolution = Vec::new();
    if state.resolution {
        resolution.push(submenu(
            fl!("ui-resolution-menu"),
            TreeMenu::Resolution(tab),
        ));
    }
    let own = own_tab_entries(state);
    let profile = state
        .profile
        .as_ref()
        .map(|profile| profile_tab_entries(tab, profile, state.editable, state.external_tools))
        .unwrap_or_default();
    let close = |group| menu(TabMenuMessage::Close { tab, group });
    let mut closing = vec![
        entry(
            fl!("ui-tab-menu-close-others"),
            close(TabGroup::Others).filter(|_| state.others),
        ),
        entry(
            fl!("ui-tab-menu-close-right"),
            close(TabGroup::Right).filter(|_| state.right),
        ),
    ];
    // Between "Close to the right" and "Close all tabs", as the C# lists it, for a tab in a
    // folder group only.
    if state.folder.is_some() {
        closing.push(entry(
            tab_group_close_entry(state.folder.is_some_and(|folder| folder.tools)),
            close(TabGroup::Folder),
        ));
    }
    closing.extend([
        // Reachable from the menu, as the C# "Close all tabs", asking once with the counts.
        entry(
            fl!("ui-tab-menu-close-all"),
            close(TabGroup::All).filter(|_| state.all),
        ),
        close_entry(state),
    ]);
    menu_card(join_sections([
        session,
        resolution,
        own,
        profile,
        terminal_entries(state),
        split_entries(tab, state.split),
        closing,
    ]))
    .into()
}

/// A tab in the list of every open tab.
pub struct TabListItem {
    /// The tab.
    pub tab: TabId,
    /// Its title, and its state when it needs a look.
    pub label: String,
    /// Its folder, said at the right while the tabs are gathered by folder.
    pub folder: Option<String>,
    /// It is the tab shown.
    pub active: bool,
}

/// The list of every open tab, as the C# `TabListMenuFactory`: one entry per tab in the
/// strip's order, the tab shown ticked, a choice showing that tab.
#[must_use]
pub fn tab_list_entries<'a>(items: Vec<TabListItem>) -> Element<'a, Message> {
    let entries = MenuColumn::new().extend(items.into_iter().map(|item| {
        button(
            row![
                text(if item.active { CHECKED } else { "" })
                    .size(font_size::BODY_LARGE)
                    .width(CHECK_WIDTH),
                entry_label(item.label, item.folder),
            ]
            .align_y(iced::Alignment::Center),
        )
        .width(Length::Fill)
        .style(menu_style)
        .on_press(Message::MenuChoice(AppMessage::SelectTab(item.tab)))
        .menu_item()
    }));
    menu_card(entries).into()
}

/// The keys of the "Send keys" menu, in the C# session header's groups and order.
const SEND_KEYS_GROUPS: [&[SpecialKeys]; 4] = [
    &[SpecialKeys::CtrlAltDel],
    &[
        SpecialKeys::Windows,
        SpecialKeys::AltTab,
        SpecialKeys::CtrlEsc,
    ],
    &[
        SpecialKeys::PrintScreen,
        SpecialKeys::Escape,
        SpecialKeys::F11,
    ],
    &[SpecialKeys::WinL, SpecialKeys::WinD, SpecialKeys::WinE],
];

/// A remote desktop's "Send keys" menu, as the C# session header's: the combinations in
/// their groups, then "Keyboard shortcuts...".
#[must_use]
pub fn send_keys_entries<'a>(tab: TabId) -> Element<'a, Message> {
    let mut entries = MenuColumn::new();
    for group in SEND_KEYS_GROUPS {
        for &keys in group {
            entries = entries.push(entry(
                crate::texts::special_keys(keys),
                Some(AppMessage::SendKeys { tab, keys }),
            ));
        }
        entries = entries.push(separator());
    }
    entries = entries.push(entry(
        fl!("ui-desktop-shortcuts"),
        Some(AppMessage::ShowShortcuts),
    ));
    menu_card(entries).into()
}

/// The terminal's entries of a tab's menu, as the C# section of an SSH view: the transcript,
/// the macros, then the server health panel.
fn terminal_entries<'a>(state: &TabMenuState) -> Vec<Element<'a, Message>> {
    let tab = state.tab;
    let mut entries = Vec::new();
    match state.transcript {
        TranscriptEntry::Absent => {}
        TranscriptEntry::Start(can) => entries.push(entry(
            fl!("ui-tab-menu-start-transcript"),
            can.then(|| AppMessage::TabMenu(TabMenuMessage::StartTranscript(tab))),
        )),
        TranscriptEntry::Stop => entries.push(entry(
            fl!("ui-tab-menu-stop-transcript"),
            Some(AppMessage::TabMenu(TabMenuMessage::StopTranscript(tab))),
        )),
    }
    match state.cast {
        CastEntry::Absent => {}
        CastEntry::Start(can) => entries.push(entry(
            fl!("ui-tab-menu-start-cast"),
            can.then(|| AppMessage::Cast(CastMessage::Start(tab))),
        )),
        CastEntry::Stop(capped) => entries.push(entry(
            if capped {
                fl!("ui-tab-menu-stop-cast-capped")
            } else {
                fl!("ui-tab-menu-stop-cast")
            },
            Some(AppMessage::Cast(CastMessage::Stop(tab))),
        )),
    }
    if state.cast_kept {
        entries.push(entry(
            fl!("ui-tab-menu-export-cast"),
            Some(AppMessage::Cast(CastMessage::ExportLast)),
        ));
    }
    if state.macros {
        entries.push(submenu(fl!("ui-macros-menu"), TreeMenu::Macros(tab)));
    }
    if state.masked_copy {
        entries.push(keyed_entry(
            fl!("ui-masked-copy-menu"),
            Some(fl!("ui-menu-keys-masked-copy")),
            Some(AppMessage::MaskedCopy(MaskedCopyMessage::Open(tab))),
        ));
    }
    if let Some(shown) = state.health {
        entries.push(health_entry(tab, shown));
    }
    if let Some(context) = &state.deploy_key {
        entries.push(deploy_key_entry(context));
    }
    entries
}

/// "Deploy SSH public key...": the authorized keys tool opened on `context`.
fn deploy_key_entry<'a>(context: &ToolContext) -> Element<'a, Message> {
    let open = ToolsMessage::Open {
        tool: ToolId::AuthorizedKeys,
        title: crate::tools::tab_title(ToolId::AuthorizedKeys, context),
        context: context.clone(),
    };
    entry(fl!("ui-tree-deploy-key"), Some(AppMessage::Tools(open)))
}

/// What a tab menu's last entry closes: from a pane's header the pane alone, asked as its
/// close button asks, and called Disconnect there; from the strip the whole tab, as the C#
/// `CloseAllPanes`, called "Close tab" as the C# names it for what it does
/// (`SessionTabContextMenuFactory.cs:348-358`), with Ctrl+F4, the key that closes it from a
/// terminal too.
fn close_entry<'a>(state: &TabMenuState) -> Element<'a, Message> {
    if state.pane {
        entry(
            fl!("ui-tab-menu-disconnect"),
            Some(AppMessage::Split(SplitMessage::ClosePane(state.tab))),
        )
    } else {
        keyed_entry(
            fl!("ui-tab-menu-close-tab"),
            Some(fl!("ui-menu-keys-close-tab")),
            Some(AppMessage::RequestCloseTab(state.tab)),
        )
    }
}

/// A tab's split entries, as the C#'s: "Split..." and "Merge with..." for a tab not split,
/// else what its split offers.
fn split_entries<'a>(tab: TabId, split: SplitEntries) -> Vec<Element<'a, Message>> {
    let split_message = |message| Some(AppMessage::Split(message));
    match split {
        SplitEntries::Merge(mergeable) => {
            let mut entries = vec![submenu(fl!("ui-split-menu"), TreeMenu::SplitAxis(tab))];
            if mergeable {
                entries.push(submenu(
                    fl!("ui-split-merge-with"),
                    TreeMenu::MergeWith(tab),
                ));
            }
            entries
        }
        SplitEntries::Split(host) => vec![
            entry(
                fl!("ui-split-unsplit"),
                split_message(SplitMessage::Unsplit(host)),
            ),
            entry(
                fl!("ui-split-swap-panes"),
                split_message(SplitMessage::Swap(host)),
            ),
            keyed_entry(
                fl!("ui-split-toggle-orientation"),
                Some(fl!("ui-menu-keys-toggle-orientation")),
                split_message(SplitMessage::ToggleAxis(host)),
            ),
            entry(
                fl!("ui-split-close-secondary"),
                split_message(SplitMessage::CloseSecondary(host)),
            ),
        ],
    }
}

/// "Split...": how `host` is split, in the C# order, Horizontal, stacked, then Vertical,
/// side by side; each opens Quick Connect to choose what goes beside it.
#[must_use]
pub fn split_axis_entries<'a>(host: TabId) -> Element<'a, Message> {
    let split = |label: String, axis| -> Element<'a, Message> {
        button(text(label).size(font_size::BODY_LARGE))
            .width(Length::Fill)
            .style(menu_style)
            .on_press(Message::SplitPalette { host, axis })
            .menu_item()
    };
    let entries = MenuColumn::new()
        .push(split(fl!("ui-split-horizontal"), Axis::Stacked))
        .push(split(fl!("ui-split-vertical"), Axis::SideBySide));
    menu_card(entries).into()
}

/// "Merge with...": the tabs `host` can be merged with, each by its title, opening how.
#[must_use]
pub fn merge_with_entries<'a>(host: TabId, tabs: &[(TabId, String)]) -> Element<'a, Message> {
    let entries = MenuColumn::new().extend(
        tabs.iter()
            .map(|(tab, title)| submenu(title.clone(), TreeMenu::MergeAxis { host, tab: *tab })),
    );
    menu_card(entries).into()
}

/// How `tab` is merged into `host`, in the C# order: Horizontal, stacked, then Vertical,
/// side by side.
#[must_use]
pub fn merge_axis_entries<'a>(host: TabId, tab: TabId) -> Element<'a, Message> {
    let merge = |axis| {
        Some(AppMessage::Split(SplitMessage::Merge {
            host,
            tab,
            axis,
            placement: Placement::Second,
        }))
    };
    let entries = MenuColumn::new()
        .push(entry(fl!("ui-split-horizontal"), merge(Axis::Stacked)))
        .push(entry(fl!("ui-split-vertical"), merge(Axis::SideBySide)));
    menu_card(entries).into()
}

/// A tunnel row's menu, as the C# one: Close Tunnel, Copy Local Port, then Close All Tunnels.
pub fn tunnel_menu_entries<'a>(
    id: heimdall_app::tunnel::TunnelId,
    interrupted: bool,
) -> Element<'a, Message> {
    let tunnel = |message| Some(AppMessage::Tunnel(message));
    let mut entries = MenuColumn::new();
    // An interrupted tunnel is opened again from its row, as it was asked for.
    if interrupted {
        entries = entries.push(entry(
            fl!("ui-tunnels-menu-reopen"),
            tunnel(heimdall_app::TunnelMessage::Reopen(id)),
        ));
    }
    let entries = entries
        .push(entry(
            fl!("ui-tunnels-menu-close"),
            tunnel(heimdall_app::TunnelMessage::Close(id)),
        ))
        .push(entry(
            fl!("ui-tunnels-menu-copy-port"),
            tunnel(heimdall_app::TunnelMessage::CopyPort(id)),
        ))
        .push(separator())
        .push(entry(
            fl!("ui-tunnels-menu-close-all"),
            tunnel(heimdall_app::TunnelMessage::CloseAll),
        ));
    menu_card(entries).into()
}

/// A tool's menu in the sidebar, as the C# `OnSidebarToolsRightButtonDown`: one entry, which
/// pins the tool, or unpins it when it is a `favorite`.
pub fn tool_menu_entries<'a>(
    tool: heimdall_app::tools::ToolId,
    favorite: bool,
) -> Element<'a, Message> {
    let label = if favorite {
        fl!("ui-tree-favorite-remove")
    } else {
        fl!("ui-tree-favorite-add")
    };
    let entries = MenuColumn::new().push(entry(
        label,
        Some(AppMessage::Tools(
            heimdall_app::ToolsMessage::ToggleFavorite(tool),
        )),
    ));
    menu_card(entries).into()
}

/// A folder's menu, in the C# order: Connect all, Add Session and New folder in it, then,
/// for a folder of its own, Rename, Move to, Move up and down, and Delete folder. "Sort A to
/// Z" follows New folder, only when `sortable`: a session or a folder of that level was
/// placed by hand.
pub fn folder_menu_entries<'a>(
    path: &str,
    connectable: usize,
    (sortable, tab_name): (bool, bool),
    can_move: MoveSteps,
) -> Element<'a, Message> {
    let folder = |message| Some(AppMessage::Folder(message));
    let mut entries = MenuColumn::new()
        .push(entry(
            fl!("ui-folder-connect-all", count = connectable),
            (connectable > 0)
                .then(|| AppMessage::Folder(FolderMessage::RequestConnectAll(path.to_owned()))),
        ))
        .push(separator())
        .push(entry(
            fl!("ui-tree-add-session"),
            folder(FolderMessage::NewProfileIn(path.to_owned())),
        ))
        .push(entry(
            fl!("ui-tree-add-tool"),
            Some(AppMessage::Tools(ToolsMessage::NewEntry {
                folder: (path != NO_FOLDER).then(|| path.to_owned()),
            })),
        ));
    let sort = || {
        entry(
            fl!("ui-folder-sort"),
            folder(FolderMessage::SortAlphabetically(path.to_owned())),
        )
    };
    if path == NO_FOLDER {
        entries = entries.push(entry(
            fl!("ui-folder-new"),
            folder(FolderMessage::New {
                parent: String::new(),
            }),
        ));
        if sortable {
            entries = entries.push(sort());
        }
    } else {
        entries = entries.push(entry(
            fl!("ui-folder-new"),
            folder(FolderMessage::New {
                parent: path.to_owned(),
            }),
        ));
        if sortable {
            entries = entries.push(sort());
        }
        entries = entries
            .push(separator())
            .push(keyed_entry(
                fl!("ui-folder-rename"),
                Some(fl!("ui-menu-keys-rename")),
                folder(FolderMessage::Rename(path.to_owned())),
            ))
            .push(submenu(
                fl!("ui-folder-move-to"),
                TreeMenu::MoveFolder(path.to_owned()),
            ));
        entries = move_step_entries(entries, can_move, |down| AppMessage::NudgeFolder {
            path: path.to_owned(),
            down,
        });
        entries = entries.push(
            button(submenu_label(fl!("ui-folder-color")))
                .width(Length::Fill)
                .style(menu_style)
                .on_press(Message::OpenTreeMenu(TreeMenu::FolderColor(
                    path.to_owned(),
                )))
                .opens_menu(),
        );
        // The name only matters on the tab strip, and only while the tabs are gathered by
        // folder, as the C# offers it.
        if tab_name {
            entries = entries.push(entry(
                fl!("ui-folder-tab-name"),
                folder(FolderMessage::TabName(path.to_owned())),
            ));
        }
        entries = entries.push(
            button(text(fl!("ui-folder-delete")).size(font_size::BODY_LARGE))
                .width(Length::Fill)
                .style(danger_style)
                .on_press(Message::MenuChoice(AppMessage::Folder(
                    FolderMessage::RequestDelete(path.to_owned()),
                )))
                .menu_item(),
        );
    }
    menu_card(entries).into()
}

/// Which folder profile `id` can move to: "(No Folder)" first, then every folder, its own
/// greyed, as the C# "Move to folder".
#[must_use]
pub fn move_profile_entries<'a>(
    id: &ProfileId,
    targets: &[(Option<String>, bool)],
) -> Element<'a, Message> {
    let entries = MenuColumn::new().extend(targets.iter().map(|(to, other)| {
        let label = to.clone().unwrap_or_else(|| fl!("ui-sidebar-group-none"));
        entry(
            label,
            other.then(|| {
                AppMessage::ProfileMenu(ProfileMenuMessage::Move {
                    id: id.clone(),
                    to: to.clone(),
                })
            }),
        )
    }));
    scrolled_menu_card(entries)
}

/// "Add to favorites", or "Remove from favorites" once `favorite`, as the C# entry offers
/// it: `message` does it.
fn favorite_entry<'a>(favorite: bool, message: AppMessage) -> Element<'a, Message> {
    let label = if favorite {
        fl!("ui-tree-favorite-remove")
    } else {
        fl!("ui-tree-favorite-add")
    };
    entry(label, Some(message))
}

/// The menu of `count` profiles selected together, as the C# bulk menu: how many, Connect
/// selected, Duplicate selected, the favorites, Move to folder, Delete selected; removing
/// from the favorites once `all_favorites`.
pub fn selection_menu_entries<'a>(
    count: usize,
    connectable: usize,
    all_favorites: bool,
) -> Element<'a, Message> {
    let selection = |message| Some(AppMessage::Selection(message));
    let entries = MenuColumn::new()
        .push(entry(fl!("ui-selection-count", count = count), None))
        .push(separator())
        .push(entry(
            fl!("ui-selection-connect", count = connectable),
            (connectable > 0).then_some(AppMessage::Selection(SelectionMessage::Connect)),
        ))
        .push(entry(
            fl!("ui-selection-duplicate"),
            selection(SelectionMessage::Duplicate {
                suffix: fl!("ui-tree-duplicate-suffix"),
            }),
        ))
        .push(favorite_entry(
            all_favorites,
            AppMessage::Selection(SelectionMessage::Favorite(!all_favorites)),
        ))
        .push(separator())
        .push(submenu(fl!("ui-selection-edit"), TreeMenu::EditSelection))
        .push(submenu(
            fl!("ui-tree-move-to-folder"),
            TreeMenu::MoveSelection,
        ))
        .push(separator())
        .push(
            keyed_button(
                fl!("ui-selection-delete", count = count),
                Some(fl!("ui-menu-keys-delete")),
            )
            .style(danger_style)
            .on_press(Message::MenuChoice(AppMessage::Selection(
                SelectionMessage::RequestDelete,
            )))
            .menu_item(),
        );
    menu_card(entries).into()
}

/// What the profiles selected together can be set at once, as the C# "Edit" menu: their
/// port, the account of the `usernames` among them that take one, and the password of the
/// `passwords` whose password is saved, unless `blocked` says why none can be saved now.
pub fn edit_selection_entries<'a>(
    usernames: usize,
    passwords: usize,
    blocked: Option<String>,
    routed: usize,
) -> Element<'a, Message> {
    let edit = |field| Some(AppMessage::Selection(SelectionMessage::Edit(field)));
    let mut entries = MenuColumn::new()
        .push(entry(fl!("ui-selection-edit-port"), edit(BulkField::Port)))
        .push(entry(
            fl!("ui-selection-edit-username", count = usernames),
            edit(BulkField::Username).filter(|_| usernames > 0),
        ))
        .push(entry(
            fl!("ui-selection-edit-password", count = passwords),
            (passwords > 0 && blocked.is_none())
                .then_some(AppMessage::Selection(SelectionMessage::EditPassword)),
        ));
    if let Some(blocked) = blocked {
        entries = entries.push(
            container(text(blocked).size(font_size::CAPTION))
                .padding(spacing::XS)
                .width(Length::Fill),
        );
    }
    let entries = entries.push(
        button(submenu_label(fl!(
            "ui-selection-set-gateway",
            count = routed
        )))
        .width(Length::Fill)
        .style(menu_style)
        .on_press_maybe((routed > 0).then_some(Message::OpenTreeMenu(TreeMenu::GatewaySelection)))
        .opens_menu(),
    );
    menu_card(entries).into()
}

/// The routes the profiles selected together can be given, as the C# "Set gateway":
/// directly, then through each gateway saved.
#[must_use]
pub fn gateway_selection_entries<'a>(
    gateways: &[heimdall_core::profile::SshGateway],
) -> Element<'a, Message> {
    let set = |gateway| Some(AppMessage::Selection(SelectionMessage::SetGateway(gateway)));
    let entries = MenuColumn::new()
        .push(entry(fl!("ui-selection-gateway-direct"), set(None)))
        .push(separator())
        .extend(gateways.iter().map(|gateway| {
            entry(
                heimdall_app::server_text(&gateway.name),
                set(Some(gateway.id.clone())),
            )
        }));
    scrolled_menu_card(entries)
}

/// Which folder the profiles selected together can move to: "(No Folder)", then every
/// folder.
pub fn move_selection_entries<'a>(folders: &[String]) -> Element<'a, Message> {
    let entries = MenuColumn::new()
        .push(entry(
            fl!("ui-sidebar-group-none"),
            Some(AppMessage::Selection(SelectionMessage::Move(None))),
        ))
        .extend(folders.iter().map(|path| {
            entry(
                path.clone(),
                Some(AppMessage::Selection(SelectionMessage::Move(Some(
                    path.clone(),
                )))),
            )
        }));
    scrolled_menu_card(entries)
}

/// Where folder `path` can move: the top level first, then every folder but itself, those
/// it holds and the one it is in, as the C# "Move to".
#[must_use]
pub fn move_folder_entries<'a>(path: &str, targets: &[String]) -> Element<'a, Message> {
    let entries = MenuColumn::new().extend(targets.iter().map(|to| {
        let label = if to.is_empty() {
            fl!("ui-folder-move-top")
        } else {
            to.clone()
        };
        entry(
            label,
            Some(AppMessage::Folder(FolderMessage::Move {
                path: path.to_owned(),
                to: to.clone(),
            })),
        )
    }));
    menu_card(entries).into()
}

/// Where the pointer last was in the window, recorded without a message per move.
///
/// It also keeps the left button's last press and release, seen by the window itself: the
/// tree's drag subscription only exists from the turn after a press, so a release in the
/// same turn (a fast click while a connection starts) never reaches it.
#[derive(Debug, Clone, Default)]
pub struct CursorSpot(Arc<Mutex<Spot>>);

#[derive(Debug)]
struct Spot {
    /// The last position seen.
    at: Point,
    /// Where the left button was last pressed.
    pressed_at: Point,
    /// The left button was released, or the window lost the focus, since its last press.
    released: bool,
}

impl Default for Spot {
    /// No press seen yet: nothing is held.
    fn default() -> Self {
        Self {
            at: Point::ORIGIN,
            pressed_at: Point::ORIGIN,
            released: true,
        }
    }
}

impl CursorSpot {
    fn lock(&self) -> std::sync::MutexGuard<'_, Spot> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The last position seen.
    #[must_use]
    pub fn get(&self) -> Point {
        self.lock().at
    }

    /// Where the left button was last pressed: a drag starts there, not where the pointer
    /// has moved on to by the time the press is answered.
    #[must_use]
    pub fn pressed_at(&self) -> Point {
        self.lock().pressed_at
    }

    /// The left button is no longer held, as far as the window saw: a press answered now
    /// is no drag.
    #[must_use]
    pub fn released(&self) -> bool {
        self.lock().released
    }

    pub(crate) fn set(&self, point: Point) {
        self.lock().at = point;
    }

    /// Records the left button's state from `event`: a finger counts as the button, as a
    /// `mouse_area` press answers both.
    ///
    /// Only what reaches the tracker is seen: an overlay capturing the release would hide
    /// it, and none opens on a press in the tree today.
    pub(crate) fn note(&self, event: &Event) {
        let mut spot = self.lock();
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                spot.pressed_at = spot.at;
                spot.released = false;
            }
            Event::Touch(iced::touch::Event::FingerPressed { position, .. }) => {
                spot.at = *position;
                spot.pressed_at = *position;
                spot.released = false;
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
            | Event::Touch(
                iced::touch::Event::FingerLifted { .. } | iced::touch::Event::FingerLost { .. },
            )
            | Event::Window(iced::window::Event::Unfocused) => spot.released = true,
            _ => {}
        }
    }
}

/// Wraps the whole window: records the pointer's position in window coordinates, which a
/// widget deep in a scrolled list does not see.
pub struct CursorTracker<'a> {
    content: Element<'a, Message>,
    spot: CursorSpot,
}

impl<'a> CursorTracker<'a> {
    /// `content`, the pointer recorded in `spot`.
    pub fn new(content: impl Into<Element<'a, Message>>, spot: CursorSpot) -> Self {
        Self {
            content: content.into(),
            spot,
        }
    }
}

impl Widget<Message, Theme, iced::Renderer> for CursorTracker<'_> {
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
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
        // Before the children: a right click opens a menu where the pointer is now.
        if let Some(position) = cursor.position() {
            self.spot.set(position);
        }
        self.spot.note(event);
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

impl<'a> From<CursorTracker<'a>> for Element<'a, Message> {
    fn from(tracker: CursorTracker<'a>) -> Self {
        Element::new(tracker)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: ProfileKind, tool: Option<heimdall_app::tools::ToolId>) -> ProfileSummary {
        ProfileSummary {
            id: ProfileId::new("p"),
            name: "p".to_owned(),
            group: None,
            kind,
            endpoint: None,
            username: None,
            gateway: None,
            favorite: false,
            metadata: heimdall_core::metadata::ProfileMetadata::default(),
            tool,
        }
    }

    #[test]
    fn the_own_row_choice_is_offered_only_while_the_tabs_are_gathered_by_folder() {
        assert!(
            matches!(
                own_row_choice(true),
                Some(AppMessage::TabMenu(TabMenuMessage::ToggleGroupsOnOwnRow))
            ),
            "enabled with the grouping on"
        );
        assert!(own_row_choice(false).is_none(), "greyed with it off");
    }

    #[test]
    fn the_folders_are_on_their_own_row_only_when_chosen_and_the_tabs_are_gathered() {
        assert!(own_row_active(true, true));
        assert!(!own_row_active(true, false));
        assert!(
            !own_row_active(false, true),
            "no effect while grouping is off"
        );
        assert!(!own_row_active(false, false));
    }

    #[test]
    fn a_tool_entry_wears_its_tools_icon_and_category_brush_as_the_csharp_row() {
        use heimdall_app::tools::ToolId;
        let ping = entry(ProfileKind::Tool, Some(ToolId::Ping));
        assert_eq!(
            profile_icon(&ping),
            (Icon::ToolSubnet, Tint::Tool(ToolId::Ping.category())),
            "PING draws Geo.Tool.NetworkScanner"
        );
        let unknown = entry(ProfileKind::Tool, None);
        assert_eq!(
            profile_icon(&unknown),
            (Icon::Server, Tint::Protocol(ProfileKind::Tool)),
            "a tool this version lacks keeps Geo.Tree.Server"
        );
        let ssh = entry(ProfileKind::Ssh, None);
        assert_eq!(
            profile_icon(&ssh),
            (Icon::Ssh, Tint::Protocol(ProfileKind::Ssh))
        );
    }

    #[test]
    fn the_row_tooltip_carries_the_gateway_badge_in_full() {
        let mut via = entry(ProfileKind::Ssh, None);
        via.gateway = Some(GatewayBadge::Via("Heimdall TestEnv Gateway".to_owned()));
        assert!(row_tooltip(&via, None).contains("via Heimdall TestEnv Gateway"));
        let mut gone = entry(ProfileKind::Ssh, None);
        gone.gateway = Some(GatewayBadge::Missing);
        assert!(row_tooltip(&gone, None).contains("gateway missing"));
        assert!(!row_tooltip(&entry(ProfileKind::Ssh, None), None).contains("gateway"));
    }

    #[test]
    fn each_open_folder_a_row_is_in_draws_its_guide_past_the_folders_expander() {
        assert!(
            guide_offsets(0).is_empty(),
            "a folder at the root is in none"
        );
        assert_eq!(
            guide_offsets(1),
            vec![15.0],
            "12 + 2 + 1, as the C# template"
        );
        assert_eq!(guide_offsets(3), vec![15.0, 31.0, 47.0], "one indent apart");
        // Between the expander of the folder and the items it holds, one indent further in.
        for (offset, items) in guide_offsets(3).into_iter().zip([16.0, 32.0, 48.0]) {
            assert!(
                offset > items - INDENT + EXPANDER_SIDE && offset < items,
                "{offset}"
            );
        }
    }
}
