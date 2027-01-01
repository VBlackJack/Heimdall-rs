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

//! The Settings page, drawn from the rows of [`crate::settings_rows`]: a tab's cards, or,
//! while the search holds a word, the rows it finds under their tab and card; each setting
//! that differs from its default marked "Modified" with its "Reset"; and the security
//! overview at the top of the Security tab, as the C# Settings tab has them.
//!
//! The C# search walks the panel, Enter going from one match to the next; here the rows
//! found are shown together instead, which a list of rows allows, so Enter has nothing to
//! walk. Every choice applies at once, so the C# Ctrl+S, which saves the panel's pending
//! edits, has nothing to save.

use std::path::PathBuf;

use heimdall_app::credential_guard::{self, CHECK_TIME_LIMIT};
use heimdall_app::files::FilesKey;
use heimdall_app::probe_policy::ProbePolicy;
use heimdall_app::profile_draft::ProfileField;
use heimdall_app::update_check::{Failure, ReleaseTag, minutes_to_wait};
use heimdall_app::windows_hello;
use heimdall_app::{
    App, Dialog, Effect, ExternalToolMessage, LegacyMigrationMessage, Message as AppMessage,
    PinMessage, ProviderMessage, UpdateMessage, UpdateStatus, VaultHelloMessage, VaultHelloStatus,
    VaultStatus, search_folded,
};
use heimdall_core::import::citrix_cache::CitrixSetting;
use heimdall_core::profile::{RdpDefaults, RdpMode, SshMode};
use heimdall_core::settings::{
    Accent, AgentPreference, AppTheme, ColorScheme, CtrlKTerminal, CtrlVPaste, ExecutionPolicy,
    Language, MAX_SESSIONS_MAX, MAX_SESSIONS_MIN, RDP_AUTO_RECONNECT_ATTEMPTS_MAX,
    RDP_AUTO_RECONNECT_ATTEMPTS_MIN, SSH_AUTO_RECONNECT_ATTEMPTS_MAX,
    SSH_AUTO_RECONNECT_ATTEMPTS_MIN, Settings, TerminalMinimumContrast, settings_path,
};
use heimdall_core::ssh_policy::CryptoPolicy;
use heimdall_core::tool_packs::ToolPack;
use iced::widget::scrollable::{AbsoluteOffset, RelativeOffset};
use iced::widget::{
    Column, button, checkbox, column, container, operation, pick_list, row, text, tooltip,
};
use iced::{Element, Length, Task, Theme};

use super::{
    AgentChoice, CONNECT_TIMEOUTS, ContrastChoice, CtrlKChoice, CtrlVChoice, FONT_SIZE_FIELD_WIDTH,
    FontChoice, LanguageChoice, Message, PolicyChoice, SETTINGS_WIDTH, SchemeChoice, SessionField,
    SessionsChoice, SettingsMessage, SettingsTab, Shell, TimeoutChoice,
};
use crate::browse::{BrowseTarget, browse_button};
use crate::external_tools_view::ToolsEdit;
use crate::i18n::fl;
use crate::icons::{self, Icon, Tint};
use crate::mobaxterm_variables_view::VariablesEdit;
use crate::search_keys::SearchKeys;
use crate::settings_rows::{
    Applies, PostureKey, PostureLine, PostureState, SettingRow, SettingsCard, SettingsSection,
    posture,
};
use crate::styles;
use crate::terminal_highlight_view::HighlightsEdit;
use crate::themes::{AccentChoice, ThemeChoice};
use crate::tokens::{BORDER_WIDTH, font_size, radius, spacing};
use heimdall_core::terminal_highlight::MAX_RULE_COUNT;

/// Width of the search box, as the C# one.
const SEARCH_WIDTH: f32 = 220.0;

/// Side of the dot beside "Modified": decoration, the word beside it being the signal, as
/// the C# marker's ellipse.
const MODIFIED_DOT_SIDE: f32 = 6.0;

/// Side of the glyph before "Reset", as the C#'s at `FontSizeSmallCaption`.
const RESET_GLYPH_SIDE: f32 = 11.0;

/// Room around "Reset", above and below then beside, as the C# marker's button.
const RESET_PADDING: [f32; 2] = [1.0, 6.0];

/// Space inside the "Modified" badge, above and below then beside, as the C# badge's.
const BADGE_PADDING: [f32; 2] = [0.0, 6.0];

/// Width of the section rail, as the C# `SettingsRailWidth`: the longest French name on one
/// line.
const RAIL_WIDTH: f32 = 210.0;

/// Thickness of the accent's bar at the left of the open section, as the C#
/// `SettingsRailSelectedBar`.
const RAIL_BAR_WIDTH: f32 = 3.0;

/// Height of a section's line, as the C# rail item's `MinHeight`.
const RAIL_ITEM_HEIGHT: f32 = 34.0;

/// Room around a section's name, above and below then beside, as the C# rail item's.
const RAIL_ITEM_PADDING: [f32; 2] = [7.0, 12.0];

/// Between two lines of the rail, as the C# rail item's bottom margin.
const RAIL_ITEM_GAP: f32 = 2.0;

/// Height of a group's name on the rail: the room above it that sets the groups apart, as
/// the C# `SettingsRailGroupHeaderMargin`, and its line.
const RAIL_GROUP_HEIGHT: f32 = 44.0;

/// Room around a group's name: well more above than the gap between two sections, so the
/// groups stand apart, and little beside, the sections being indented under it.
const RAIL_GROUP_PADDING: iced::Padding = iced::Padding {
    top: 24.0,
    right: 0.0,
    bottom: 6.0,
    left: 4.0,
};

/// How far the sections are indented under their group's name; added to the rail's width, so
/// the names keep the whole of [`RAIL_WIDTH`].
const RAIL_ITEM_INDENT: f32 = 10.0;

/// Width of the rail with its names, its indent and its padding: what the section's page
/// leaves of the window once the rail is taken.
const RAIL_TOTAL_WIDTH: f32 =
    RAIL_WIDTH + RAIL_ITEM_INDENT + RAIL_PADDING.left + RAIL_PADDING.right;

/// Narrowest inner width of the Appearance card that lays its three lists in columns: a
/// list, its "Modified" marker and its "Reset" in the longest language each need about 180,
/// and the two gaps between the columns.
const APPEARANCE_COLUMNS_MIN_WIDTH: f32 = 3.0 * 180.0 + 2.0 * spacing::LG;

/// Room around the rail: the page's own above and below, the page's edge at its left, and the
/// C# rail border's 8 at its right.
const RAIL_PADDING: iced::Padding = iced::Padding {
    top: spacing::LG,
    right: spacing::SM,
    bottom: spacing::SM,
    left: spacing::MD,
};

/// Room around the legend of the apply glyphs at the foot of the rail, the C#
/// `SettingsRailLegendMargin`.
const RAIL_LEGEND_PADDING: iced::Padding = iced::Padding {
    top: 8.0,
    right: spacing::SM,
    bottom: spacing::MD,
    left: spacing::MD,
};

/// Side of the glyph beside a setting read when a session opens, as the C#
/// `SettingsApplyGlyphStyle`.
const APPLY_GLYPH_SIDE: f32 = 14.0;

/// Width of the outline of the row a "Go to setting" showed.
const HIGHLIGHT_EDGE: f32 = 2.0;

/// The mark of a line of the security overview that is as it should be, as the C# check.
const POSTURE_SAFE_MARK: &str = "\u{2713}";

/// The mark of a line that needs attention, as the C# warning sign.
const POSTURE_RISKY_MARK: &str = "!";

/// Between the items of a default made of several, as the C# words a list.
const DEFAULT_LIST_SEPARATOR: &str = ", ";

/// The version of this build's package, shown when it is no release.
const PACKAGE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// A default SSH mode in the Settings page's list, named as the C# Settings tab names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DefaultSshModeChoice(SshMode);

impl std::fmt::Display for DefaultSshModeChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&ssh_mode_name(self.0))
    }
}

/// The name of `mode`, as the C# Settings tab and its "Apply to all" question say it.
pub(super) fn ssh_mode_name(mode: SshMode) -> String {
    match mode {
        SshMode::Embedded => fl!("ui-settings-ssh-default-mode-embedded"),
        SshMode::External => fl!("ui-settings-ssh-default-mode-external"),
    }
}

/// A default RDP mode in the Settings page's list, named as the C# RDP tab names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DefaultRdpModeChoice(RdpMode);

impl std::fmt::Display for DefaultRdpModeChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&rdp_mode_name(self.0))
    }
}

/// The name of `mode`, as the C# RDP tab and its "Apply to all" question say it
/// (`SettingsViewModel.cs:1647-1650`).
pub(super) fn rdp_mode_name(mode: RdpMode) -> String {
    match mode {
        RdpMode::Embedded => fl!("ui-settings-rdp-default-mode-embedded"),
        RdpMode::External => fl!("ui-settings-rdp-default-mode-external"),
    }
}

/// Widget identifier of the Settings page's search box.
#[must_use]
pub fn search_field_id() -> iced::widget::Id {
    iced::widget::Id::new("settings-search")
}

/// Widget identifier of the Settings page's scrolled content.
pub(super) fn scroll_id() -> iced::widget::Id {
    iced::widget::Id::new("settings-page")
}

/// Widget identifier of the rail's scrolled list.
fn rail_scroll_id() -> iced::widget::Id {
    iced::widget::Id::new("settings-rail")
}

/// A list of `options` with `selected` chosen, in the application's list style.
fn choices<'a, T>(
    options: Vec<T>,
    selected: Option<T>,
    on_select: impl Fn(T) -> Message + 'a,
) -> Element<'a, Message>
where
    T: ToString + PartialEq + Clone + 'a,
{
    pick_list(options, selected, on_select)
        .style(styles::pick_list)
        .menu_style(styles::menu)
        .into()
}

/// [`choices`] as wide as its column: the C# Appearance card's three lists each fill a third
/// of the card.
fn wide_choices<'a, T>(
    options: Vec<T>,
    selected: Option<T>,
    on_select: impl Fn(T) -> Message + 'a,
) -> Element<'a, Message>
where
    T: ToString + PartialEq + Clone + 'a,
{
    pick_list(options, selected, on_select)
        .style(styles::pick_list)
        .menu_style(styles::menu)
        .width(Length::Fill)
        .into()
}

/// `label` above `control`, as the C# Settings tab lays out its lists and fields: a
/// caption in the secondary text.
fn labelled<'a>(label: String, control: impl Into<Element<'a, Message>>) -> Column<'a, Message> {
    column![
        text(label).size(font_size::CAPTION).style(text::secondary),
        control.into()
    ]
    .spacing(spacing::XS)
}

/// `control` with `unit` after it, as the C# writes a number's unit beside its box.
fn with_unit<'a>(
    control: impl Into<Element<'a, Message>>,
    unit: String,
) -> iced::widget::Row<'a, Message> {
    row![control.into(), text(unit)]
        .spacing(spacing::SM)
        .align_y(iced::Alignment::Center)
}

/// Whether the global crypto policy is one other than the default.
pub(super) fn global_policy_differs(app: &App) -> bool {
    app.ssh_policy()
        .policy()
        .is_ok_and(|policy| policy.global().is_some())
}

/// `body` no wider than the C# `SettingsContentMaxWidth`, against the rail, scrolled as the
/// C# `ScrollViewer` of a section. The scroll area takes all the width left, so its bar sits
/// at the window's edge, and the cards fill the cap.
fn scrolled(body: Column<'_, Message>) -> Element<'_, Message> {
    styles::scroll(
        container(
            container(body.spacing(spacing::LG).width(Length::Fill)).max_width(SETTINGS_WIDTH),
        )
        .width(Length::Fill)
        .padding(spacing::LG),
    )
    .id(scroll_id())
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

/// What a setting that `applies` says of when it takes effect: the glyph's tooltip.
fn applies_text(applies: Applies) -> String {
    match applies {
        Applies::NewConnections => fl!("ui-settings-applies-new-connections"),
        Applies::NewSessions => fl!("ui-settings-applies-new-sessions"),
    }
}

/// The glyph beside a setting read when a session or connection opens, in the accent, its text
/// in a tooltip. iced exposes no text for a screen reader, so the tooltip is all there is.
fn applies_glyph<'a>(applies: Applies) -> Element<'a, Message> {
    styles::tip(
        icons::icon(Icon::NewWindow, Tint::Accent, APPLY_GLYPH_SIDE),
        text(applies_text(applies)).size(font_size::CAPTION),
        tooltip::Position::Bottom,
    )
    .padding(styles::TOOLTIP_PADDING)
    .style(styles::tooltip)
    .into()
}

/// Widget identifier of the glyph beside `row`, when it has one.
#[must_use]
pub fn applies_glyph_id(row: SettingRow) -> iced::widget::Id {
    iced::widget::Id::from(format!("settings-applies-{row:?}"))
}

/// What the glyph means, once, at the foot of the rail, under a line that says every setting
/// applies as it is changed. The sessions' wording is in each row's tooltip.
fn apply_legend<'a>() -> Element<'a, Message> {
    container(
        column![
            text(fl!("ui-settings-applies-as-changed"))
                .size(font_size::CAPTION)
                .style(text::secondary),
            row![
                icons::icon(Icon::NewWindow, Tint::Accent, APPLY_GLYPH_SIDE),
                text(applies_text(Applies::NewConnections))
                    .size(font_size::CAPTION)
                    .style(text::secondary),
            ]
            .spacing(spacing::SM),
        ]
        .spacing(spacing::XS)
        .width(RAIL_WIDTH),
    )
    .padding(RAIL_LEGEND_PADDING)
    .into()
}

/// The rail down the left, as the C# `SettingsRailTabControlStyle` of the single rail: every
/// section under the name of its group, each a line of its name, the one `open` marked by the
/// accent's bar at its left and its name semi-bold. A group's name is a heading, not a stop.
/// Once a section is clicked, Up and Down move along it, as the C# rail's arrow keys. The list
/// scrolls when the window is too short for it, as the C# rail's `ScrollViewer`, the legend of
/// the apply glyphs staying in sight under it.
fn section_rail<'a>(open: SettingsSection) -> Element<'a, Message> {
    let mut rail = Column::new()
        .spacing(RAIL_ITEM_GAP)
        .width(RAIL_WIDTH + RAIL_ITEM_INDENT);
    for tab in SettingsTab::ALL {
        rail = rail.push(
            // A heading, not a stop: small, upper case, semi-bold and muted, as the C#
            // `SettingsRailGroupHeaderStyle`, which is disabled and not focusable.
            container(
                text(tab.label().to_uppercase())
                    .size(font_size::SMALL_CAPTION)
                    .font(styles::SEMIBOLD)
                    .style(|theme: &Theme| text::Style {
                        color: Some(crate::themes::derived(theme, crate::themes::Derived::Muted)),
                    }),
            )
            .padding(RAIL_GROUP_PADDING)
            .height(RAIL_GROUP_HEIGHT)
            .align_y(iced::alignment::Vertical::Bottom),
        );
        for section in SettingsSection::of_tab(tab) {
            let selected = section == open;
            let name = text(section_label(section)).size(font_size::BODY);
            let name = if selected {
                name.font(styles::SEMIBOLD)
            } else {
                name
            };
            rail = rail.push(
                container(
                    button(
                        row![
                            container(iced::widget::space())
                                .width(RAIL_BAR_WIDTH)
                                .height(Length::Fill)
                                .style(styles::underline(selected)),
                            container(name)
                                .padding(RAIL_ITEM_PADDING)
                                .center_y(Length::Fill),
                        ]
                        .height(RAIL_ITEM_HEIGHT),
                    )
                    .padding(0)
                    .width(Length::Fill)
                    .style(styles::rail_item(selected))
                    .on_press(Message::SettingsSection(section)),
                )
                .padding(iced::Padding {
                    left: RAIL_ITEM_INDENT,
                    ..iced::Padding::ZERO
                }),
            );
        }
    }
    column![
        // The padding is a wrapper's: the names keep the whole of RAIL_WIDTH.
        styles::scroll(container(rail).padding(RAIL_PADDING))
            .id(rail_scroll_id())
            .height(Length::Fill),
        apply_legend(),
    ]
    .width(RAIL_WIDTH + RAIL_ITEM_INDENT + RAIL_PADDING.left + RAIL_PADDING.right)
    .into()
}

/// How far down the rail the name of `section`'s group is: the lines above it, so scrolling
/// there keeps the group's name in sight with the section.
fn rail_group_offset(section: SettingsSection) -> f32 {
    let mut offset = 0.0;
    for tab in SettingsTab::ALL {
        if tab == section.tab() {
            break;
        }
        offset += RAIL_GROUP_HEIGHT + RAIL_ITEM_GAP;
        for _ in SettingsSection::of_tab(tab) {
            offset += RAIL_ITEM_HEIGHT + RAIL_ITEM_GAP;
        }
    }
    offset
}

/// The upright line between the rail and the section open, as the C# rail's right edge.
fn vertical_divider<'a>() -> Element<'a, Message> {
    container(iced::widget::space())
        .width(BORDER_WIDTH)
        .height(Length::Fill)
        .style(styles::divider)
        .into()
}

/// The name of `section` on its rail.
fn section_label(section: SettingsSection) -> String {
    match section {
        SettingsSection::Appearance => fl!("ui-settings-section-appearance"),
        SettingsSection::Behavior => fl!("ui-settings-section-behavior"),
        SettingsSection::Updates => fl!("ui-settings-section-updates"),
        SettingsSection::Import => fl!("ui-settings-section-import"),
        SettingsSection::SharedSources => fl!("ui-settings-section-shared-sources"),
        SettingsSection::Tools => fl!("ui-settings-section-tools"),
        SettingsSection::Onboarding => fl!("ui-settings-section-onboarding"),
        SettingsSection::Terminal => fl!("ui-settings-section-terminal"),
        SettingsSection::SshConnection => fl!("ui-settings-section-ssh-connection"),
        SettingsSection::SshSession => fl!("ui-settings-section-ssh-session"),
        SettingsSection::SftpX11 => fl!("ui-settings-section-sftp-x11"),
        SettingsSection::SshHostKeys => fl!("ui-settings-section-ssh-host-keys"),
        SettingsSection::RdpDisplay => fl!("ui-settings-section-rdp-display"),
        SettingsSection::RdpBehavior => fl!("ui-settings-section-rdp-behavior"),
        SettingsSection::RdpCertificates => fl!("ui-settings-section-rdp-certificates"),
        SettingsSection::Gateways => fl!("ui-settings-section-gateways"),
        SettingsSection::Overview => fl!("ui-settings-section-overview"),
        SettingsSection::Vault => fl!("ui-settings-section-vault"),
        SettingsSection::Provider => fl!("ui-settings-section-provider"),
        SettingsSection::ConnectionChecks => fl!("ui-settings-section-connection-checks"),
    }
}

/// A line under the page's bar, as the C# bar's lower edge.
fn divider<'a>() -> Element<'a, Message> {
    container(iced::widget::space())
        .width(Length::Fill)
        .height(BORDER_WIDTH)
        .style(styles::divider)
        .into()
}

/// Whether the program `written` is there, as the C# `ExeExistsOnDiskOrPath` checks it: a
/// full path that is a file, or a bare name in an absolute folder of `PATH`.
fn program_found(written: &str) -> bool {
    heimdall_term::local::program_path(Some(written)).is_ok_and(|program| program.is_file())
}

/// `message` as the window sends it to the application.
fn send(message: SettingsMessage) -> Message {
    Message::App(AppMessage::Settings(message))
}

/// The C# "Welcome tour" card (`MainWindow.xaml:2715-2745`): what it does, then "Show the tour
/// again", the only way back into the tour once it was finished or skipped.
fn onboarding_row<'a>() -> Element<'a, Message> {
    column![
        text(fl!("ui-settings-onboarding-hint"))
            .size(font_size::CAPTION)
            .style(text::secondary),
        button(text(row_label(SettingRow::Onboarding)))
            .padding(crate::tokens::BUTTON_PADDING)
            .style(styles::secondary)
            .on_press(Message::ReplayTour),
    ]
    .spacing(spacing::MD)
    .into()
}

/// The heading over `card`, when it has one of its own.
fn card_heading(card: SettingsCard) -> Option<String> {
    Some(match card {
        SettingsCard::Appearance => fl!("ui-settings-appearance"),
        SettingsCard::Behavior => fl!("ui-settings-behavior"),
        SettingsCard::SessionTree => fl!("ui-settings-session-tree"),
        SettingsCard::Updates => fl!("ui-settings-updates"),
        SettingsCard::Reachability => fl!("ui-settings-reachability"),
        SettingsCard::Onboarding => fl!("ui-settings-onboarding"),
        SettingsCard::Terminal => fl!("ui-settings-terminal"),
        SettingsCard::SessionLogging => fl!("ui-settings-session-logging"),
        SettingsCard::Macros => fl!("ui-macros-menu"),
        SettingsCard::TerminalHighlights => fl!("ui-terminal-highlight-title"),
        SettingsCard::SshReconnect => fl!("ui-settings-ssh-auto-reconnect"),
        SettingsCard::SshSession => fl!("ui-settings-ssh-session"),
        SettingsCard::Sftp => fl!("ui-settings-sftp"),
        SettingsCard::X11 => fl!("ui-settings-x11"),
        SettingsCard::Citrix => fl!("ui-settings-citrix"),
        SettingsCard::ExternalEditor => fl!("ui-settings-external-editor"),
        SettingsCard::ExternalTools => fl!("ui-external-tools-title"),
        SettingsCard::ToolPacks => fl!("ui-settings-tool-packs"),
        SettingsCard::MobaxtermVariables => fl!("ui-mobaxterm-variables-title"),
        SettingsCard::SharedSources => fl!("ui-shared-sources-title"),
        SettingsCard::RdpDefaults => fl!("ui-settings-rdp-defaults"),
        SettingsCard::ConnectionChecks => fl!("ui-settings-connection-checks"),
        _ => return None,
    })
}

/// What `card` says of itself at its top, when it says something.
fn card_description(card: SettingsCard) -> Option<String> {
    (card == SettingsCard::SshReconnect).then(|| fl!("ui-settings-ssh-auto-reconnect-description"))
}

/// Whether `card` is drawn in a frame of its own; a list or card drawn elsewhere has its own.
fn card_framed(card: SettingsCard) -> bool {
    !matches!(
        card,
        SettingsCard::Macros
            | SettingsCard::ExternalTools
            | SettingsCard::MobaxtermVariables
            | SettingsCard::SharedSources
            | SettingsCard::SshTrusted
            | SettingsCard::RdpReset
            | SettingsCard::RdpTrusted
            | SettingsCard::Gateways
            | SettingsCard::Provider
    )
}

/// Why the background probes are off whatever the box says; none without a policy.
fn probe_policy_text(policy: ProbePolicy) -> Option<String> {
    match policy {
        ProbePolicy::Unrestricted => None,
        ProbePolicy::Forbidden => Some(fl!("ui-settings-reachability-policy")),
        ProbePolicy::Unreadable => Some(fl!("ui-settings-reachability-policy-unreadable")),
    }
}

/// The name of `row`, as the page shows it.
fn row_label(row: SettingRow) -> String {
    if let Some(field) = row.session_field() {
        return field.label();
    }
    match row {
        SettingRow::Language => fl!("ui-settings-language"),
        SettingRow::Theme => fl!("ui-settings-theme"),
        SettingRow::Accent => fl!("ui-settings-accent"),
        SettingRow::CollapseTunnelsPanel => fl!("ui-settings-collapse-tunnels-panel"),
        SettingRow::ShowPropertiesPanel => fl!("ui-settings-show-properties-panel"),
        SettingRow::ShowGatewayBadge => fl!("ui-settings-show-gateway-badge"),
        SettingRow::CompactSessionTree => fl!("ui-settings-compact-session-tree"),
        SettingRow::ActivateOpenSessionOnTreeClick => fl!("ui-settings-click-shows-open-tab"),
        SettingRow::PreventSleep => fl!("ui-settings-prevent-sleep"),
        SettingRow::MaxSessions => fl!("ui-settings-max-sessions"),
        SettingRow::UpdateChecks => fl!("ui-settings-updates-enabled"),
        SettingRow::UpdateVersion => fl!("ui-settings-updates-current-version"),
        SettingRow::LegacyMigration => fl!("ui-settings-legacy-migration"),
        SettingRow::Reachability => fl!("ui-settings-reachability-enabled"),
        SettingRow::Onboarding => fl!("ui-settings-onboarding-replay"),
        SettingRow::FontSize => fl!("ui-settings-font-size"),
        SettingRow::FontFamily => fl!("ui-settings-font-family"),
        SettingRow::ColorScheme => fl!("ui-settings-color-scheme"),
        SettingRow::TerminalMinimumContrast => fl!("ui-settings-minimum-contrast"),
        SettingRow::TerminalHighlights => fl!("ui-settings-terminal-highlights"),
        SettingRow::TerminalHighlightRules => fl!("ui-terminal-highlight-title"),
        SettingRow::CtrlVPaste => fl!("ui-settings-ctrl-v"),
        SettingRow::CtrlKTerminal => fl!("ui-settings-ctrl-k"),
        SettingRow::PowerShellPolicy => fl!("ui-settings-powershell-policy"),
        SettingRow::TerminalOsc52Write => fl!("ui-settings-terminal-osc52-write"),
        SettingRow::TerminalCopyOnSelect => fl!("ui-settings-terminal-copy-on-select"),
        SettingRow::SessionLogging => fl!("ui-settings-session-logging-record"),
        SettingRow::SessionLogDirectory => fl!("ui-settings-session-log-directory"),
        SettingRow::Macros => fl!("ui-macros-menu"),
        SettingRow::SshAutoReconnect => fl!("ui-settings-ssh-auto-reconnect-enable"),
        SettingRow::SshAutoReconnectAttempts => fl!("ui-settings-ssh-auto-reconnect-attempts"),
        SettingRow::SshAgentPreference => fl!("ui-settings-ssh-agent-preference"),
        SettingRow::SshCryptoPolicy => fl!("ui-settings-ssh-crypto-policy"),
        SettingRow::SftpBrowser => fl!("ui-settings-sftp-browser-enabled"),
        SettingRow::SftpAutoOpen => fl!("ui-settings-sftp-auto-open"),
        SettingRow::SftpFollow => fl!("ui-settings-sftp-follow"),
        SettingRow::DockLocalBrowser => fl!("ui-settings-dock-local-browser"),
        SettingRow::LocalFollow => fl!("ui-settings-local-follow"),
        SettingRow::ExternalEditor => fl!("ui-settings-external-editor-path"),
        SettingRow::ExternalTools => fl!("ui-external-tools-title"),
        SettingRow::ToolPackEssentials => fl!("ui-settings-tool-pack-essentials"),
        SettingRow::ToolPackNetworkDiagnostics => fl!("ui-settings-tool-pack-network-diagnostics"),
        SettingRow::ToolPackAdministration => fl!("ui-settings-tool-pack-administration"),
        SettingRow::ToolPackAudit => fl!("ui-settings-tool-pack-audit"),
        SettingRow::MobaxtermVariables => fl!("ui-mobaxterm-variables-title"),
        SettingRow::SharedSources => fl!("ui-shared-sources-title"),
        SettingRow::CitrixSelfServicePath => fl!("ui-settings-citrix-self-service-path"),
        SettingRow::CitrixCacheDirectory => fl!("ui-settings-citrix-cache-directory"),
        SettingRow::CitrixCacheStorePrefix => fl!("ui-settings-citrix-cache-store-prefix"),
        SettingRow::PuttyPath => fl!("ui-settings-putty-path"),
        SettingRow::SshDefaultMode => fl!("ui-settings-ssh-default-mode"),
        SettingRow::X11ServerPath => fl!("ui-settings-x11-server-path"),
        SettingRow::X11AutoStart => fl!("ui-settings-x11-auto-start"),
        SettingRow::HostKeys => fl!("ui-trusted-host-keys-title"),
        SettingRow::SyncKnownHostsAtStartup => fl!("ui-settings-sync-known-hosts"),
        SettingRow::FtpsCertificates => fl!("ui-trusted-ftps-certificates-title"),
        SettingRow::VncCertificates => fl!("ui-trusted-vnc-certificates-title"),
        SettingRow::RdpDefaultMode => fl!("ui-settings-rdp-default-mode"),
        SettingRow::RdpDefaults => fl!("ui-settings-rdp-defaults"),
        SettingRow::RdpAutoReconnectAttempts => fl!("ui-settings-rdp-auto-reconnect-attempts"),
        SettingRow::RdpConnectTimeout => fl!("ui-settings-rdp-connect-timeout"),
        SettingRow::RdpBuiltinCompression => fl!("ui-settings-rdp-builtin-compression"),
        SettingRow::RdpConfirmDisconnect => fl!("ui-settings-rdp-confirm-disconnect"),
        SettingRow::RdpRedirectionIndicators => fl!("ui-settings-rdp-redirection-indicators"),
        SettingRow::RdpResolutionPresets => fl!("ui-settings-rdp-resolution-presets"),
        SettingRow::RdpResetAll => fl!("ui-settings-rdp-reset-defaults"),
        SettingRow::Certificates => fl!("ui-trusted-certificates-title"),
        SettingRow::Gateways => fl!("ui-gateways-title"),
        SettingRow::Pin => fl!("ui-settings-pin-title"),
        SettingRow::Vault => fl!("ui-settings-vault-title"),
        SettingRow::DisconnectOnLock => fl!("ui-settings-disconnect-on-lock"),
        SettingRow::Provider => fl!("ui-settings-provider-title"),
        SettingRow::RequireCredentialGuard => fl!("ui-settings-require-credential-guard"),
        SettingRow::RequireWindowsHello => fl!("ui-settings-require-windows-hello"),
        // Numbers, named above.
        _ => String::new(),
    }
}

/// What the page says of `row` under it, or beside it as a tooltip, when it says something.
fn row_hint(row: SettingRow) -> Option<String> {
    if let Some(field) = row.session_field() {
        return field.hint();
    }
    Some(match row {
        SettingRow::CollapseTunnelsPanel => fl!("ui-settings-collapse-tunnels-panel-hint"),
        SettingRow::ShowPropertiesPanel => fl!("ui-settings-show-properties-panel-hint"),
        SettingRow::ShowGatewayBadge => fl!("ui-settings-show-gateway-badge-hint"),
        SettingRow::CompactSessionTree => fl!("ui-settings-compact-session-tree-hint"),
        SettingRow::ActivateOpenSessionOnTreeClick => fl!("ui-settings-click-shows-open-tab-hint"),
        SettingRow::PreventSleep => fl!("ui-settings-prevent-sleep-hint"),
        SettingRow::TerminalHighlights => fl!("ui-settings-terminal-highlights-hint"),
        SettingRow::TerminalHighlightRules => {
            fl!("ui-terminal-highlight-description", max = MAX_RULE_COUNT)
        }
        SettingRow::Reachability => fl!("ui-settings-reachability-hint"),
        SettingRow::Onboarding => fl!("ui-settings-onboarding-hint"),
        SettingRow::PowerShellPolicy => fl!("ui-settings-powershell-policy-hint"),
        SettingRow::TerminalOsc52Write => fl!("ui-settings-terminal-osc52-write-hint"),
        SettingRow::TerminalCopyOnSelect => fl!("ui-settings-terminal-copy-on-select-hint"),
        SettingRow::SessionLogging => fl!("ui-settings-session-logging-warning"),
        SettingRow::SessionLogDirectory => fl!("ui-settings-session-log-directory-hint"),
        SettingRow::SshAgentPreference => fl!("ui-settings-ssh-agent-preference-hint"),
        SettingRow::SshCryptoPolicy => fl!("ui-settings-ssh-crypto-policy-hint"),
        SettingRow::ExternalEditor => fl!("ui-settings-external-editor-hint"),
        SettingRow::ExternalTools => fl!("ui-external-tools-description"),
        SettingRow::ToolPackEssentials => fl!("ui-settings-tool-pack-essentials-hint"),
        SettingRow::ToolPackNetworkDiagnostics => {
            fl!("ui-settings-tool-pack-network-diagnostics-hint")
        }
        SettingRow::ToolPackAdministration => fl!("ui-settings-tool-pack-administration-hint"),
        SettingRow::ToolPackAudit => fl!("ui-settings-tool-pack-audit-hint"),
        SettingRow::MobaxtermVariables => fl!("ui-mobaxterm-variables-description"),
        SettingRow::SharedSources => fl!("ui-shared-sources-description"),
        SettingRow::CitrixSelfServicePath => fl!("ui-settings-citrix-self-service-path-hint"),
        SettingRow::CitrixCacheDirectory => fl!("ui-settings-citrix-cache-directory-hint"),
        SettingRow::CitrixCacheStorePrefix => fl!("ui-settings-citrix-cache-store-prefix-hint"),
        SettingRow::PuttyPath => fl!("ui-settings-putty-path-hint"),
        SettingRow::SshDefaultMode => fl!("ui-settings-ssh-default-mode-hint"),
        SettingRow::X11ServerPath => fl!("ui-settings-x11-server-path-hint"),
        SettingRow::HostKeys => fl!("ui-trusted-host-keys-hint"),
        SettingRow::SyncKnownHostsAtStartup => fl!("ui-settings-sync-known-hosts-hint"),
        SettingRow::FtpsCertificates => fl!("ui-trusted-ftps-certificates-hint"),
        SettingRow::VncCertificates => fl!("ui-trusted-vnc-certificates-hint"),
        SettingRow::RdpDefaultMode => fl!("ui-settings-rdp-default-mode-hint"),
        SettingRow::RdpDefaults => fl!("ui-settings-rdp-defaults-hint"),
        SettingRow::RdpBuiltinCompression => fl!("ui-settings-rdp-builtin-compression-hint"),
        SettingRow::RdpConfirmDisconnect => fl!("ui-settings-rdp-confirm-disconnect-hint"),
        SettingRow::RdpRedirectionIndicators => {
            fl!("ui-settings-rdp-redirection-indicators-hint")
        }
        SettingRow::RdpResolutionPresets => fl!("ui-settings-rdp-resolution-presets-hint"),
        SettingRow::RdpResetAll => fl!("ui-settings-rdp-reset-defaults-tooltip"),
        SettingRow::Certificates => fl!("ui-trusted-certificates-hint"),
        SettingRow::Gateways => fl!("ui-gateways-description"),
        SettingRow::Vault => fl!("ui-settings-vault-explanation"),
        SettingRow::DisconnectOnLock => fl!("ui-settings-disconnect-on-lock-hint"),
        SettingRow::RequireCredentialGuard => fl!("ui-settings-require-credential-guard-hint"),
        SettingRow::RequireWindowsHello => fl!("ui-settings-require-windows-hello-hint"),
        _ => return None,
    })
}

/// The choices `row`'s list offers, as it names them: the C# search finds a list by the
/// items it holds as well.
fn row_choices(row: SettingRow) -> Vec<String> {
    match row {
        SettingRow::Language => Language::ALL
            .map(|l| LanguageChoice(l).to_string())
            .to_vec(),
        SettingRow::Theme => AppTheme::ALL.map(|t| ThemeChoice(t).to_string()).to_vec(),
        SettingRow::Accent => Accent::ALL.map(|a| AccentChoice(a).to_string()).to_vec(),
        SettingRow::ColorScheme => ColorScheme::ALL
            .map(|s| SchemeChoice(s).to_string())
            .to_vec(),
        SettingRow::TerminalMinimumContrast => TerminalMinimumContrast::ALL
            .map(|c| ContrastChoice(c).to_string())
            .to_vec(),
        SettingRow::CtrlVPaste => CtrlVPaste::ALL.map(|c| CtrlVChoice(c).to_string()).to_vec(),
        SettingRow::CtrlKTerminal => CtrlKTerminal::ALL
            .map(|c| CtrlKChoice(c).to_string())
            .to_vec(),
        SettingRow::PowerShellPolicy => ExecutionPolicy::ALL
            .map(|p| PolicyChoice(p).to_string())
            .to_vec(),
        SettingRow::SshCryptoPolicy => crate::crypto_policy_view::global_choices(),
        SettingRow::SshAgentPreference => AgentPreference::ALL
            .map(|a| AgentChoice(a).to_string())
            .to_vec(),
        SettingRow::UpdateVersion => vec![fl!("ui-settings-updates-check-now")],
        // The button and what it says, which the C# search finds.
        SettingRow::LegacyMigration => vec![
            fl!("ui-settings-legacy-migration-reoffer"),
            fl!("ui-settings-legacy-migration-description"),
        ],
        // The modes, and the button beside them, which the C# search finds as well.
        SettingRow::SshDefaultMode => SshMode::ALL
            .map(|mode| DefaultSshModeChoice(mode).to_string())
            .into_iter()
            .chain([fl!("ui-settings-apply-mode-to-all")])
            .collect(),
        SettingRow::RdpDefaultMode => RdpMode::ALL
            .map(|mode| DefaultRdpModeChoice(mode).to_string())
            .into_iter()
            .chain([fl!("ui-settings-apply-mode-to-all")])
            .collect(),
        SettingRow::RdpDefaults => rdp_switches()
            .into_iter()
            .map(|(label, _)| label)
            .chain([fl!("ui-profile-audio"), fl!("ui-profile-color-depth")])
            .collect(),
        SettingRow::Provider => vec![
            fl!("ui-settings-provider-enabled"),
            fl!("ui-settings-provider-timeout"),
            fl!("ui-settings-provider-preset"),
            fl!("ui-settings-provider-command"),
            fl!("ui-settings-provider-username"),
            fl!("ui-settings-provider-database"),
            fl!("ui-settings-provider-key-file"),
            fl!("ui-settings-provider-first-line"),
        ],
        _ => Vec::new(),
    }
}

/// Every text the search reads for `row`: its name, what is said of it, its choices.
fn row_texts(row: SettingRow) -> Vec<String> {
    let mut texts = vec![row_label(row)];
    texts.extend(row_hint(row));
    texts.extend(row_choices(row));
    texts
}

/// How a box of the RDP options is read.
type RdpSwitch = fn(&RdpDefaults) -> bool;

/// The boxes of the RDP options, as the RDP tab names them, with how each is read.
fn rdp_switches() -> [(String, RdpSwitch); 16] {
    [
        (fl!("ui-profile-resolution-dynamic"), |d| {
            d.dynamic_resolution
        }),
        (fl!("ui-settings-rdp-multi-monitor"), |d| d.multi_monitor),
        (fl!("ui-settings-rdp-audio-capture"), |d| d.microphone),
        (fl!("ui-profile-toggle-clipboard"), |d| d.redirect_clipboard),
        (fl!("ui-profile-toggle-drives"), |d| d.redirect_drives),
        (fl!("ui-settings-rdp-redirect-printers"), |d| {
            d.redirect_printers
        }),
        (fl!("ui-settings-rdp-redirect-com-ports"), |d| {
            d.redirect_com_ports
        }),
        (fl!("ui-settings-rdp-redirect-smart-cards"), |d| {
            d.redirect_smart_cards
        }),
        (fl!("ui-settings-rdp-redirect-webcam"), |d| {
            d.redirect_webcam
        }),
        (fl!("ui-settings-rdp-redirect-usb"), |d| d.redirect_usb),
        (fl!("ui-settings-rdp-bitmap-cache"), |d| d.bitmap_caching),
        (fl!("ui-settings-rdp-compression"), |d| d.compression),
        (fl!("ui-settings-rdp-hardware-acceleration"), |d| {
            d.hardware_acceleration
        }),
        (fl!("ui-settings-rdp-auto-reconnect"), |d| d.auto_reconnect),
        (fl!("ui-profile-toggle-nla"), |d| d.nla),
        (fl!("ui-settings-rdp-strict-server-auth"), |d| {
            d.strict_server_authentication
        }),
    ]
}

/// `on` as the C# words a box's value.
fn on_off(on: bool) -> String {
    if on {
        fl!("ui-settings-value-on")
    } else {
        fl!("ui-settings-value-off")
    }
}

/// `value`, or the word for nothing when it is blank.
fn or_empty(value: &str) -> String {
    if value.trim().is_empty() {
        fl!("ui-settings-value-empty")
    } else {
        value.to_owned()
    }
}

/// The RDP options `current` holds otherwise than `defaults`, each with its default: the
/// card has one marker for every option, where the C# has one each.
fn rdp_changes(current: &RdpDefaults, defaults: &RdpDefaults) -> String {
    let mut changes: Vec<String> = rdp_switches()
        .into_iter()
        .filter(|(_, read)| read(current) != read(defaults))
        .map(|(label, read)| {
            let value = on_off(read(defaults));
            fl!(
                "ui-settings-posture-line",
                label = label.as_str(),
                state = value.as_str()
            )
        })
        .collect();
    if current.audio != defaults.audio {
        changes.push(fl!("ui-profile-audio"));
    }
    if current.color_depth != defaults.color_depth {
        changes.push(fl!("ui-profile-color-depth"));
    }
    changes.join(DEFAULT_LIST_SEPARATOR)
}

/// What the settings say of Windows Hello for the vault, in the C# words.
fn vault_hello_status(status: VaultHelloStatus) -> String {
    match status {
        VaultHelloStatus::Enabled => fl!("ui-settings-vault-hello-status-enabled"),
        VaultHelloStatus::Available => fl!("ui-settings-vault-hello-status-available"),
        VaultHelloStatus::Unavailable => fl!("ui-settings-vault-hello-status-unavailable"),
        VaultHelloStatus::Enrolling => fl!("ui-settings-vault-hello-status-enrolling"),
        VaultHelloStatus::UnlockRequired => {
            fl!("ui-settings-vault-hello-status-unlock-required")
        }
    }
}

/// What the settings say of Credential Guard while it is required, in the C# words: why
/// it is not available when that is known, so that a computer where `PowerShell` is kept
/// from starting can be told apart.
fn credential_guard_text(status: &credential_guard::Status) -> String {
    match status {
        credential_guard::Status::Active => fl!("ui-settings-credential-guard-enabled"),
        credential_guard::Status::Inactive => fl!("ui-settings-credential-guard-disabled"),
        credential_guard::Status::Indeterminate(failure) => {
            let reason = credential_guard_failure(failure);
            fl!(
                "ui-settings-credential-guard-disabled-reason",
                reason = reason.as_str()
            )
        }
    }
}

/// Why Credential Guard's state could not be found, worded.
fn credential_guard_failure(failure: &credential_guard::Failure) -> String {
    use credential_guard::Failure;
    match failure {
        Failure::NotWindows => fl!("ui-settings-credential-guard-reason-not-windows"),
        Failure::NoSystemFolder => fl!("ui-settings-credential-guard-reason-no-system-folder"),
        Failure::NotStarted(detail) => fl!(
            "ui-settings-credential-guard-reason-not-started",
            detail = detail.trim()
        ),
        Failure::TimedOut => fl!(
            "ui-settings-credential-guard-reason-timed-out",
            seconds = CHECK_TIME_LIMIT.as_secs()
        ),
        Failure::Exited(Some(code)) => {
            let code = *code;
            fl!("ui-settings-credential-guard-reason-exited", code = code)
        }
        Failure::Exited(None) => fl!("ui-settings-credential-guard-reason-stopped"),
        Failure::NoInstance => fl!("ui-settings-credential-guard-reason-no-instance"),
        Failure::Unread(detail) => fl!(
            "ui-settings-credential-guard-reason-unread",
            detail = detail.trim()
        ),
        Failure::NoValue => fl!("ui-settings-credential-guard-reason-no-value"),
        Failure::InvalidValue => fl!("ui-settings-credential-guard-reason-invalid-value"),
    }
}

/// The name of a line of the security overview.
fn posture_label(key: PostureKey) -> String {
    match key {
        PostureKey::RdpNla => fl!("ui-settings-posture-label-rdp-nla"),
        PostureKey::RdpStrictServerAuthentication => {
            fl!("ui-settings-posture-label-rdp-strict-server-auth")
        }
        PostureKey::SessionTranscripts => fl!("ui-settings-posture-label-transcripts"),
        PostureKey::PowerShellExecutionPolicy => fl!("ui-settings-posture-label-ps-policy"),
        PostureKey::Vault => fl!("ui-settings-posture-label-vault"),
        PostureKey::AutoLock => fl!("ui-settings-posture-label-auto-lock"),
        PostureKey::DisconnectOnLock => fl!("ui-settings-posture-label-disconnect-on-lock"),
        PostureKey::CredentialGuard => fl!("ui-settings-posture-label-credential-guard"),
        PostureKey::WindowsHelloOnConnect => fl!("ui-settings-posture-label-windows-hello"),
        PostureKey::UpdateChecks => fl!("ui-settings-posture-label-update-checks"),
        PostureKey::KnownHostsSync => fl!("ui-settings-posture-label-known-hosts-sync"),
    }
}

/// The state of a line, worded.
fn posture_state(state: PostureState) -> String {
    match state {
        PostureState::On => fl!("ui-settings-value-on"),
        PostureState::Off => fl!("ui-settings-value-off"),
        PostureState::Enabled => fl!("ui-settings-posture-state-enabled"),
        PostureState::Disabled => fl!("ui-settings-posture-state-disabled"),
        PostureState::Policy(policy) => PolicyChoice(policy).to_string(),
        PostureState::AfterMinutes(minutes) => {
            fl!("ui-settings-posture-state-after-minutes", minutes = minutes)
        }
        PostureState::Never => fl!("ui-settings-posture-state-never"),
        PostureState::RequiresVault => fl!("ui-settings-posture-state-requires-vault"),
        PostureState::Required => fl!("ui-settings-posture-state-required"),
        PostureState::NotRequired => fl!("ui-settings-posture-state-not-required"),
    }
}

/// Why a line needs attention; only a choice that can be risky has a reason.
fn posture_warning(key: PostureKey) -> Option<String> {
    match key {
        PostureKey::RdpNla => Some(fl!("ui-settings-posture-warning-rdp-nla")),
        PostureKey::SessionTranscripts => Some(fl!("ui-settings-posture-warning-transcripts")),
        PostureKey::PowerShellExecutionPolicy => Some(fl!("ui-settings-posture-warning-ps-policy")),
        PostureKey::AutoLock => Some(fl!("ui-settings-posture-warning-auto-lock")),
        PostureKey::UpdateChecks => Some(fl!("ui-settings-posture-warning-update-checks")),
        PostureKey::KnownHostsSync => Some(fl!("ui-settings-posture-warning-known-hosts-sync")),
        PostureKey::RdpStrictServerAuthentication
        | PostureKey::Vault
        | PostureKey::DisconnectOnLock
        | PostureKey::CredentialGuard
        | PostureKey::WindowsHelloOnConnect => None,
    }
}

/// What the last "Check now" found, worded as the C# Settings page words it.
fn update_status_text(status: UpdateStatus) -> String {
    match status {
        UpdateStatus::Checking => fl!("ui-settings-updates-checking"),
        UpdateStatus::UpToDate => fl!("ui-settings-updates-up-to-date"),
        UpdateStatus::Available(release) => {
            fl!(
                "ui-settings-updates-available",
                version = release.to_string()
            )
        }
        UpdateStatus::NeedsRelease => fl!("ui-settings-updates-unknown-version"),
        UpdateStatus::Failed(failure) => update_failure_text(failure),
    }
}

/// Why a look got no answer, by what the user would do about it, as the C# says it.
fn update_failure_text(failure: Failure) -> String {
    match failure {
        Failure::NetworkUnreachable => fl!("ui-settings-updates-failed-network"),
        Failure::SecureChannel => fl!("ui-settings-updates-failed-secure-channel"),
        Failure::ProxyRefused => fl!("ui-settings-updates-failed-proxy"),
        // A wait is said only when the server said it, never guessed.
        Failure::RateLimited { retry_after } => match retry_after.map(minutes_to_wait) {
            None => fl!("ui-settings-updates-failed-rate-limited"),
            Some(1) => fl!("ui-settings-updates-failed-rate-limited-minute"),
            Some(minutes) => fl!(
                "ui-settings-updates-failed-rate-limited-minutes",
                minutes = minutes
            ),
        },
        Failure::AccessDenied => fl!("ui-settings-updates-failed-access-denied"),
        Failure::SourceUnavailable => fl!("ui-settings-updates-failed-unavailable"),
        Failure::MalformedResponse => fl!("ui-settings-updates-failed-malformed"),
        Failure::TimedOut => fl!("ui-settings-updates-failed-timed-out"),
    }
}

/// The check mark of what is as it should be, or the warning sign of what needs attention:
/// the colour is never the only signal.
fn posture_mark<'a>(risky: bool) -> Element<'a, Message> {
    let style: fn(&Theme) -> text::Style = if risky {
        styles::warning_text
    } else {
        styles::success_text
    };
    text(if risky {
        POSTURE_RISKY_MARK
    } else {
        POSTURE_SAFE_MARK
    })
    .style(style)
    .into()
}

/// A line of the security overview: its choice and state, why it needs attention when it
/// does, and then the way to the setting, as the C# line.
fn posture_line<'a>(line: PostureLine) -> Element<'a, Message> {
    let label = posture_label(line.key);
    let state = posture_state(line.state);
    let mut said = column![text(fl!(
        "ui-settings-posture-line",
        label = label.as_str(),
        state = state.as_str()
    ))];
    let warning = posture_warning(line.key).filter(|_| line.risky);
    let risky = warning.is_some();
    if let Some(warning) = warning {
        said = said.push(
            text(warning)
                .size(font_size::CAPTION)
                .style(styles::warning_text),
        );
    }
    let mut shown = row![posture_mark(risky), said]
        .spacing(spacing::SM)
        .align_y(iced::Alignment::Center);
    if risky {
        shown = shown.push(iced::widget::space::horizontal()).push(
            button(text(fl!("ui-settings-posture-go-to")).size(font_size::CAPTION))
                .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                .style(styles::secondary)
                .on_press(Message::GoToSetting(line.target)),
        );
    }
    shown.into()
}

impl Shell {
    /// The Settings page: its heading with the search, then the one rail and the section it
    /// has open, or what the search finds. The rail and the section sit straight on the
    /// window's background, only the cards keeping a surface, and the section's scroll bar is
    /// the window's right edge, as the C# single rail.
    pub(super) fn settings_page(&self) -> Element<'_, Message> {
        let query = self.settings_search.trim();
        let body = if query.is_empty() {
            self.settings_section_page(self.settings_section)
        } else {
            self.search_results(query)
        };
        let bar = container(column![self.settings_header(), divider()].spacing(spacing::SM))
            .padding(iced::Padding {
                top: spacing::MD,
                right: spacing::MD,
                bottom: 0.0,
                left: spacing::MD,
            });
        column![
            bar,
            row![
                section_rail(self.settings_section),
                vertical_divider(),
                scrolled(body)
            ]
            .height(Length::Fill),
        ]
        .spacing(spacing::SM)
        .height(Length::Fill)
        .into()
    }

    /// What the Settings page holds typed and not applied yet, forgotten: every setting was
    /// put back to its default, and what was typed over the old values goes with them.
    pub(super) fn forget_typed_settings(&mut self) {
        self.log_directory = None;
        self.editor_typed = None;
        self.tool_paths_typed = Default::default();
        self.tool_paths_refused = Default::default();
        self.font_size_typed = None;
        self.session_typed = Default::default();
    }

    /// "Reset defaults" at the left, as the C# bar at the top of its Settings tab
    /// (`MainWindow.xaml:2406-2408`), asked first; "Find modified settings" and the search
    /// at its right. Its Save and Undo are left out, every choice applying at once.
    fn settings_header(&self) -> Element<'_, Message> {
        let field = SearchKeys::escape_only(
            styles::field(
                &fl!("ui-settings-search-placeholder"),
                &self.settings_search,
            )
            .style(styles::text_input)
            .id(search_field_id())
            .on_input(Message::SettingsSearch)
            .width(SEARCH_WIDTH),
            // A first Escape empties it; empty, Escape takes the keyboard from it.
            (!self.settings_search.is_empty()).then(|| Message::SettingsSearch(String::new())),
        );
        let mut header = row![
            button(text(fl!("ui-settings-reset-all")))
                .padding(crate::tokens::BUTTON_PADDING)
                .style(styles::secondary)
                .on_press(send(SettingsMessage::ResetAllSettings)),
            iced::widget::space::horizontal(),
            styles::tip(
                button(text(fl!("ui-settings-find-modified")))
                    .style(styles::subtle)
                    .on_press(Message::FindModifiedSettings),
                text(fl!("ui-settings-find-modified-hint")).size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip),
            styles::tip(
                field,
                text(fl!("ui-settings-search-tooltip")).size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip),
        ]
        .spacing(spacing::SM)
        .align_y(iced::Alignment::Center);
        if !self.settings_search.is_empty() {
            header = header.push(
                styles::tip(
                    button(text(fl!("ui-tree-search-clear-button")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press(Message::SettingsSearch(String::new())),
                    text(fl!("ui-settings-search-clear")).size(font_size::CAPTION),
                    tooltip::Position::Bottom,
                )
                .padding(styles::TOOLTIP_PADDING)
                .style(styles::tooltip),
            );
        }
        header.into()
    }

    /// The cards of `section`; the overview's posture first, and, under an RDP section, the
    /// card that stays under every section of its group, as the C# "Reset RDP defaults".
    fn settings_section_page(&self, section: SettingsSection) -> Column<'_, Message> {
        let mut page = Column::new();
        if section == SettingsSection::Overview {
            page = page.push(self.posture_card());
        }
        for card in section.cards() {
            page = page.push(self.card_view(card, &card.rows()));
        }
        for card in SettingsCard::ALL
            .into_iter()
            .filter(|card| card.tab() == section.tab() && card.section().is_none())
        {
            page = page.push(self.card_view(card, &card.rows()));
        }
        page
    }

    /// The rows `query` finds, under the name of their tab and the heading of their card,
    /// with how many there are, or the C# words for none.
    fn search_results(&self, query: &str) -> Column<'_, Message> {
        let found = self.settings_found(query);
        let count = if found.is_empty() {
            fl!("ui-settings-search-no-results")
        } else {
            fl!("ui-settings-search-results", count = found.len())
        };
        let mut results = column![text(count).size(font_size::CAPTION).style(text::secondary)];
        for tab in SettingsTab::ALL {
            let mut cards = Column::new().spacing(spacing::SM);
            let mut any = false;
            for card in SettingsCard::ALL
                .into_iter()
                .filter(|card| card.tab() == tab)
            {
                let rows: Vec<SettingRow> = card
                    .rows()
                    .into_iter()
                    .filter(|row| found.contains(row))
                    .collect();
                if !rows.is_empty() {
                    any = true;
                    cards = cards.push(self.card_view(card, &rows));
                }
            }
            if any {
                results = results
                    .push(text(tab.label()).size(font_size::TITLE))
                    .push(cards);
            }
        }
        results
    }

    /// The rows `query` finds, in the page's order: those whose name, what is said of it or
    /// its choices hold it, or whose card's heading does, whatever the case and the accents,
    /// as the C# search; and, as the C# finds a marker shown, those marked "Modified" when
    /// that word holds it.
    #[must_use]
    pub fn settings_found(&self, query: &str) -> Vec<SettingRow> {
        let wanted = search_folded(query);
        if wanted.is_empty() {
            return Vec::new();
        }
        let holds = |said: &String| search_folded(said).contains(&wanted);
        let modified = search_folded(&fl!("ui-settings-modified-badge")).contains(&wanted);
        SettingRow::ALL
            .into_iter()
            .filter(|row| {
                let card = row.card();
                card_heading(card).iter().any(holds)
                    || card_description(card).iter().any(holds)
                    || row_texts(*row).iter().any(holds)
                    || (modified && self.row_modified(*row))
            })
            .collect()
    }

    /// `rows` of `card` under its heading, in its card as the C#'s.
    fn card_view(&self, card: SettingsCard, rows: &[SettingRow]) -> Element<'_, Message> {
        let mut body = Column::new().spacing(spacing::SM);
        if let Some(description) = card_description(card) {
            body = body.push(text(description).size(font_size::CAPTION));
        }
        if card == SettingsCard::Appearance {
            body = body.push(self.appearance_body(rows));
        } else {
            for &row in rows {
                body = body.push(self.setting_row(row));
            }
        }
        if matches!(card, SettingsCard::SshTrusted | SettingsCard::RdpTrusted)
            && let Some(unreadable) = crate::trusted_keys_view::unreadable(self.app.trusted_keys())
        {
            // What could not be read, said once under the lists.
            body = body.push(unreadable);
        }
        // Its heading semi-bold at its top, as the C# card's section title.
        let mut shown = Column::new().spacing(spacing::MD);
        if let Some(heading) = card_heading(card) {
            shown = shown.push(
                text(heading)
                    .size(font_size::SUBTITLE)
                    .font(styles::SEMIBOLD),
            );
        }
        let shown = shown.push(body);
        if card_framed(card) {
            container(shown)
                .padding(spacing::LG)
                .width(Length::Fill)
                .style(styles::card)
                .into()
        } else {
            shown.into()
        }
    }

    /// The rows of the Appearance card: its language, theme and accent side by side in
    /// columns of equal width, as the C# card's grid, when the card is wide enough for the
    /// longest "Modified" marker and its "Reset" in each; stacked otherwise, and when a search
    /// leaves a single row of the card.
    fn appearance_body(&self, rows: &[SettingRow]) -> Element<'_, Message> {
        if rows.len() > 1 && self.appearance_columns_fit() {
            iced::widget::Row::with_children(rows.iter().map(|&row| {
                container(self.setting_row(row))
                    .width(Length::FillPortion(1))
                    .into()
            }))
            .spacing(spacing::LG)
            .into()
        } else {
            Column::with_children(rows.iter().map(|&row| self.setting_row(row)))
                .spacing(spacing::SM)
                .into()
        }
    }

    /// Whether the card's inner width, from the window's width less the sidebar, the rail and
    /// the paddings, reaches [`APPEARANCE_COLUMNS_MIN_WIDTH`]; true while the window's size
    /// is not known yet.
    fn appearance_columns_fit(&self) -> bool {
        let Some(window) = self.window_size else {
            return true;
        };
        let sidebar = if self.sidebar_hidden {
            0.0
        } else {
            self.sidebar_width + BORDER_WIDTH
        };
        let page = (window.width - sidebar - RAIL_TOTAL_WIDTH - BORDER_WIDTH - 2.0 * spacing::LG)
            .min(SETTINGS_WIDTH);
        page - 2.0 * spacing::LG >= APPEARANCE_COLUMNS_MIN_WIDTH
    }

    /// `row`, with its "Modified" marker when its value is not the default, outlined when a
    /// "Go to setting" showed it.
    fn setting_row(&self, row: SettingRow) -> Element<'_, Message> {
        // The glyph beside a setting read when a session opens, as the C# one beside a title.
        // The body takes what the glyph leaves: measured first, a long text would squeeze the
        // glyph to a dot instead of wrapping beside it.
        let body: Element<'_, Message> = match row.applies() {
            Some(applies) => iced::widget::row![
                container(self.row_body(row)).width(Length::Fill),
                container(applies_glyph(applies)).id(applies_glyph_id(row))
            ]
            .spacing(spacing::SM)
            .align_y(iced::Alignment::Start)
            .into(),
            None => self.row_body(row),
        };
        let mut shown = column![body].spacing(spacing::SM);
        // No "Reset" where it could change nothing.
        if self.row_modified(row) && !self.probes_forbidden(row) {
            shown = shown.push(self.marker(row));
        }
        if self.settings_highlight != Some(row) {
            return shown.into();
        }
        container(shown)
            .padding(spacing::SM)
            .style(|theme: &Theme| container::Style {
                border: iced::Border {
                    color: theme.extended_palette().primary.strong.color,
                    width: HIGHLIGHT_EDGE,
                    radius: radius::SM.into(),
                },
                ..container::Style::default()
            })
            .into()
    }

    /// The C# marker of a setting modified, as `SettingDefaultMarker`: "Modified" beside a
    /// dot in a badge outlined in the accent, its default said on hover, and "Reset" after
    /// its glyph, which puts it back.
    fn marker(&self, row: SettingRow) -> Element<'_, Message> {
        let value = self.default_text(row);
        let badge = container(
            row![
                container(iced::widget::space())
                    .width(MODIFIED_DOT_SIDE)
                    .height(MODIFIED_DOT_SIDE)
                    .style(styles::accent_dot),
                text(fl!("ui-settings-modified-badge"))
                    .size(font_size::SMALL_CAPTION)
                    .style(text::secondary),
            ]
            .spacing(spacing::XS)
            .align_y(iced::Alignment::Center),
        )
        .padding(BADGE_PADDING)
        .style(styles::badge);
        row![
            styles::tip(
                badge,
                text(fl!(
                    "ui-settings-modified-from-default",
                    value = value.as_str()
                ))
                .size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip),
            styles::tip(
                button(
                    row![
                        icons::icon(Icon::Restore, Tint::Text, RESET_GLYPH_SIDE),
                        text(fl!("ui-settings-reset-to-default")).size(font_size::SMALL_CAPTION),
                    ]
                    .spacing(spacing::XS)
                    .align_y(iced::Alignment::Center),
                )
                .padding(RESET_PADDING)
                .style(styles::subtle)
                .on_press(Message::ResetSetting(row)),
                text(fl!(
                    "ui-settings-reset-to-default-tooltip",
                    value = value.as_str()
                ))
                .size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip),
        ]
        .spacing(spacing::SM)
        .align_y(iced::Alignment::Center)
        .into()
    }

    /// The default of `row`, worded as its list or box words its values.
    fn default_text(&self, row: SettingRow) -> String {
        if row == SettingRow::SshCryptoPolicy {
            return crate::crypto_policy_view::global_label(CryptoPolicy::Standard);
        }
        let defaults = Settings::default();
        if let Some(field) = row.session_field() {
            return field.value(&defaults).to_string();
        }
        if let Some(on) = row.flag(&defaults) {
            return on_off(on);
        }
        match row {
            SettingRow::Theme => ThemeChoice(defaults.theme).to_string(),
            SettingRow::Accent => AccentChoice(defaults.accent).to_string(),
            SettingRow::MaxSessions => SessionsChoice(defaults.max_sessions).to_string(),
            SettingRow::FontSize => defaults.terminal_font_size.to_string(),
            SettingRow::FontFamily => defaults.terminal_font_family,
            SettingRow::ColorScheme => SchemeChoice(defaults.color_scheme).to_string(),
            SettingRow::TerminalMinimumContrast => {
                ContrastChoice(defaults.terminal_minimum_contrast).to_string()
            }
            SettingRow::CtrlVPaste => CtrlVChoice(defaults.ctrl_v_paste).to_string(),
            SettingRow::CtrlKTerminal => CtrlKChoice(defaults.ctrl_k_terminal).to_string(),
            SettingRow::PowerShellPolicy => {
                PolicyChoice(defaults.powershell_execution_policy).to_string()
            }
            SettingRow::SessionLogDirectory => or_empty(&defaults.session_log_directory),
            SettingRow::SshAutoReconnectAttempts => {
                defaults.ssh_auto_reconnect_attempts.to_string()
            }
            SettingRow::SshAgentPreference => {
                AgentChoice(defaults.ssh_agent_preference).to_string()
            }
            SettingRow::ExternalEditor => or_empty(&defaults.external_editor),
            SettingRow::PuttyPath => or_empty(&defaults.putty_path),
            SettingRow::SshDefaultMode => {
                DefaultSshModeChoice(defaults.ssh_default_mode).to_string()
            }
            SettingRow::X11ServerPath => or_empty(&defaults.x11_server_path),
            SettingRow::CitrixSelfServicePath => or_empty(&defaults.citrix_self_service_path),
            SettingRow::CitrixCacheDirectory => or_empty(&defaults.citrix_cache_directory),
            SettingRow::CitrixCacheStorePrefix => or_empty(&defaults.citrix_cache_store_prefix),
            SettingRow::RdpDefaultMode => {
                DefaultRdpModeChoice(defaults.rdp_default_mode).to_string()
            }
            SettingRow::RdpDefaults => {
                rdp_changes(&self.app.settings().rdp_defaults, &defaults.rdp_defaults)
            }
            SettingRow::RdpAutoReconnectAttempts => {
                defaults.rdp_auto_reconnect_attempts.to_string()
            }
            SettingRow::RdpConnectTimeout => {
                TimeoutChoice(defaults.rdp_connect_timeout).to_string()
            }
            SettingRow::RdpResolutionPresets => defaults
                .resolution_presets()
                .iter()
                .map(|(width, height)| format!("{width}x{height}"))
                .collect::<Vec<_>>()
                .join(DEFAULT_LIST_SEPARATOR),
            _ => String::new(),
        }
    }

    /// Whether a master password is set.
    fn vault_set(&self) -> bool {
        self.app.vault_status() != VaultStatus::Missing
    }

    /// Whether `row` can be changed now: a workspace lock setting only with a master
    /// password set, the Windows Hello grace only with Windows Hello required, as the C#
    /// panel enables them.
    pub(super) fn row_available(&self, row: SettingRow) -> bool {
        (!row.needs_vault() || self.vault_set())
            && row.number_enabled(self.app.settings())
            // Nor the background probes a policy keeps off.
            && !self.probes_forbidden(row)
            // A pack the organisation forbids cannot be switched on from here.
            && !row
                .tool_pack()
                .is_some_and(|pack| self.app.pack_policy().forbids(pack))
    }

    /// Whether `row` is the background check's box, and a policy keeps the probes off.
    fn probes_forbidden(&self, row: SettingRow) -> bool {
        row == SettingRow::Reachability && !self.app.probe_policy().allows()
    }

    /// What `row` shows: its box, list or field, with what is said of it.
    fn row_body(&self, row: SettingRow) -> Element<'_, Message> {
        if let Some(field) = row.session_field() {
            let number = self.number_row(field, self.row_available(row));
            // Shown disabled with the reason rather than hidden, as the C#: hidden, nothing
            // says the lock exists nor what turns it on.
            if row == SettingRow::AutoLock && !self.vault_set() {
                return column![
                    text(fl!("ui-settings-auto-lock-requires-vault")).size(font_size::CAPTION),
                    number
                ]
                .spacing(spacing::SM)
                .into();
            }
            return number;
        }
        if row.flag(self.app.settings()).is_some() {
            return self.toggle_row(row);
        }
        match row {
            SettingRow::FontSize => self.font_size_row(),
            SettingRow::FontFamily => self.font_family_row(),
            SettingRow::SessionLogDirectory | SettingRow::ExternalEditor => self.path_row(row),
            SettingRow::PuttyPath
            | SettingRow::X11ServerPath
            | SettingRow::CitrixSelfServicePath
            | SettingRow::CitrixCacheDirectory
            | SettingRow::CitrixCacheStorePrefix => self.tool_path_row(row),
            SettingRow::SshDefaultMode => self.ssh_default_mode_row(),
            SettingRow::RdpDefaultMode => self.rdp_default_mode_row(),
            SettingRow::HostKeys
            | SettingRow::FtpsCertificates
            | SettingRow::VncCertificates
            | SettingRow::Certificates
            | SettingRow::Macros
            | SettingRow::Gateways
            | SettingRow::RdpDefaults
            | SettingRow::RdpResolutionPresets
            | SettingRow::ExternalTools
            | SettingRow::MobaxtermVariables
            | SettingRow::TerminalHighlightRules
            | SettingRow::SharedSources
            | SettingRow::RdpResetAll => self.list_card_row(row),
            SettingRow::Pin | SettingRow::Vault | SettingRow::Provider => self.security_row(row),
            SettingRow::UpdateVersion => self.update_version_row(),
            SettingRow::LegacyMigration => self.legacy_migration_row(),
            SettingRow::Onboarding => onboarding_row(),
            _ => self.choice_row(row),
        }
    }

    /// The version running, as the C# Updates card shows it, then "Check now" and what it
    /// found; the button waits while a look runs. The release skipped from the banner is
    /// said under them with "Offer it again", as the C# `SkippedVersionPanel`
    /// (`MainWindow.xaml:2618-2626`).
    fn update_version_row(&self) -> Element<'_, Message> {
        let version = self.app.running_release().map_or_else(
            || {
                fl!(
                    "ui-settings-updates-development-build",
                    version = PACKAGE_VERSION
                )
            },
            |release| release.to_string(),
        );
        let status = self.app.update_status();
        let mut check = button(text(fl!("ui-settings-updates-check-now")))
            .padding(crate::tokens::BUTTON_PADDING)
            .style(styles::secondary);
        if status != Some(UpdateStatus::Checking) {
            check = check.on_press(Message::App(AppMessage::Update(UpdateMessage::CheckNow)));
        }
        let mut body = column![
            text(row_label(SettingRow::UpdateVersion))
                .size(font_size::CAPTION)
                .style(text::secondary),
            text(version),
            check,
        ]
        .spacing(spacing::SM);
        if let Some(status) = status {
            let style: fn(&Theme) -> text::Style = if matches!(status, UpdateStatus::Failed(_)) {
                styles::warning_text
            } else {
                text::secondary
            };
            body = body.push(
                text(update_status_text(status))
                    .size(font_size::CAPTION)
                    .style(style),
            );
        }
        if let Some(skipped) = self
            .app
            .settings()
            .update_check
            .skipped
            .as_deref()
            .filter(|skipped| !skipped.trim().is_empty())
        {
            // Shown as the banner shows a release: `2026.100901`, without its tag's "v".
            let skipped = skipped.trim();
            let version = ReleaseTag::parse(skipped)
                .map_or_else(|| skipped.to_owned(), |release| release.to_string());
            body = body.push(
                row![
                    text(fl!(
                        "ui-settings-updates-skipped-version",
                        version = version.as_str()
                    ))
                    .style(text::secondary),
                    button(text(fl!("ui-settings-updates-clear-skipped")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press(Message::App(AppMessage::Update(
                            UpdateMessage::ClearSkipped
                        ))),
                ]
                .spacing(spacing::MD)
                .align_y(iced::Alignment::Center),
            );
        }
        body.into()
    }

    /// The C# "Legacy migration" section of the Updates card (`MainWindow.xaml:2653-2677`):
    /// what it does, then "Offer legacy migration at next startup", which can be pressed only
    /// once an offer was declined, said under it until then.
    fn legacy_migration_row(&self) -> Element<'_, Message> {
        let declined = self.app.settings().legacy_migration.has_decline();
        let mut offer = button(text(fl!("ui-settings-legacy-migration-reoffer")))
            .padding(crate::tokens::BUTTON_PADDING)
            .style(styles::secondary);
        if declined {
            offer = offer.on_press(Message::App(AppMessage::LegacyMigration(
                LegacyMigrationMessage::OfferAgain,
            )));
        }
        let mut body = column![
            text(row_label(SettingRow::LegacyMigration))
                .size(font_size::CAPTION)
                .style(text::secondary),
            text(fl!("ui-settings-legacy-migration-description")).style(text::secondary),
            offer,
        ]
        .spacing(spacing::SM);
        if !declined {
            body = body.push(
                text(fl!("ui-settings-legacy-migration-unavailable"))
                    .size(font_size::CAPTION)
                    .style(text::secondary),
            );
        }
        body.into()
    }

    /// A box ticked on or off, what is said of it under it; one hanging from another box is
    /// greyed while that box is off, a workspace lock one while no master password is set.
    fn toggle_row(&self, row: SettingRow) -> Element<'_, Message> {
        let settings = self.app.settings();
        // A forbidden pack reads off whatever the user chose, which stays in their settings.
        let forbidden = row
            .tool_pack()
            .is_some_and(|pack| self.app.pack_policy().forbids(pack));
        let ticked = row.flag(settings).unwrap_or_default();
        let mut tick = checkbox(ticked && !forbidden && !self.probes_forbidden(row))
            .style(styles::checkbox)
            .label(row_label(row));
        if row.toggle_enabled(settings)
            && self.row_available(row)
            && let (Some(ticked), Some(unticked)) =
                (row.toggled(settings, true), row.toggled(settings, false))
        {
            tick =
                tick.on_toggle(move |on| send(if on { ticked.clone() } else { unticked.clone() }));
        }
        let mut body = column![tick].spacing(spacing::SM);
        if let Some(hint) = row_hint(row) {
            body = body.push(text(hint).size(font_size::CAPTION));
        }
        // Required, whether Credential Guard runs, as the C# status beside the box; nothing
        // until the check answers.
        if row == SettingRow::RequireCredentialGuard
            && settings.require_credential_guard
            && let Some(status) = self.app.credential_guard_status()
        {
            let style: fn(&Theme) -> text::Style = if status.is_active() {
                text::secondary
            } else {
                styles::warning_text
            };
            body = body.push(
                text(credential_guard_text(&status))
                    .size(font_size::CAPTION)
                    .style(style),
            );
        }
        if let Some(pack) = row.tool_pack() {
            body = body.push(
                text(fl!(
                    "ui-settings-tool-pack-count",
                    count = crate::tools::packs::pack_tool_count(pack)
                ))
                .size(font_size::CAPTION)
                .style(text::secondary),
            );
            if pack == ToolPack::Audit {
                body = body.push(
                    text(fl!("ui-settings-tool-pack-audit-warning"))
                        .size(font_size::CAPTION)
                        .style(styles::warning_text),
                );
            }
            if forbidden {
                body = body.push(
                    text(fl!("ui-settings-tool-pack-policy"))
                        .size(font_size::CAPTION)
                        .style(styles::error_text),
                );
            }
        }
        if let Some(why) = probe_policy_text(self.app.probe_policy())
            && row == SettingRow::Reachability
        {
            body = body.push(text(why).size(font_size::CAPTION).style(styles::error_text));
        }
        // Where Windows Hello does not exist, why the box is greyed, or what it does on.
        if row == SettingRow::RequireWindowsHello && !windows_hello::SUPPORTED {
            body = body.push(
                text(fl!("ui-settings-require-windows-hello-windows-only"))
                    .size(font_size::CAPTION)
                    .style(styles::error_text),
            );
        }
        body.into()
    }

    /// A list of `row`'s choices, what is said of it under it.
    fn choice_row(&self, row: SettingRow) -> Element<'_, Message> {
        let settings = self.app.settings();
        let label = row_label(row);
        let line = match row {
            SettingRow::Language => labelled(
                label,
                wide_choices(
                    Language::ALL.map(LanguageChoice).to_vec(),
                    Some(LanguageChoice(
                        settings.language.unwrap_or_else(crate::i18n::current),
                    )),
                    |LanguageChoice(language)| Message::LanguageChosen(language),
                ),
            ),
            SettingRow::Theme => labelled(
                label,
                wide_choices(
                    AppTheme::ALL.map(ThemeChoice).to_vec(),
                    Some(ThemeChoice(settings.theme)),
                    |ThemeChoice(theme)| send(SettingsMessage::Theme(theme)),
                ),
            ),
            SettingRow::Accent => labelled(
                label,
                wide_choices(
                    Accent::ALL.map(AccentChoice).to_vec(),
                    Some(AccentChoice(settings.accent)),
                    |AccentChoice(accent)| send(SettingsMessage::Accent(accent)),
                ),
            ),
            SettingRow::MaxSessions => labelled(
                label,
                choices(
                    (MAX_SESSIONS_MIN..=MAX_SESSIONS_MAX)
                        .map(SessionsChoice)
                        .collect::<Vec<_>>(),
                    Some(SessionsChoice(settings.max_sessions)),
                    |SessionsChoice(max)| send(SettingsMessage::MaxSessions(max)),
                ),
            ),
            SettingRow::ColorScheme => labelled(
                label,
                choices(
                    ColorScheme::ALL.map(SchemeChoice).to_vec(),
                    Some(SchemeChoice(settings.color_scheme)),
                    |SchemeChoice(scheme)| send(SettingsMessage::ColorScheme(scheme)),
                ),
            ),
            SettingRow::TerminalMinimumContrast => labelled(
                label,
                choices(
                    TerminalMinimumContrast::ALL.map(ContrastChoice).to_vec(),
                    Some(ContrastChoice(settings.terminal_minimum_contrast)),
                    |ContrastChoice(choice)| send(SettingsMessage::TerminalMinimumContrast(choice)),
                ),
            ),
            SettingRow::CtrlVPaste => labelled(
                label,
                choices(
                    CtrlVPaste::ALL.map(CtrlVChoice).to_vec(),
                    Some(CtrlVChoice(settings.ctrl_v_paste)),
                    |CtrlVChoice(choice)| send(SettingsMessage::CtrlVPaste(choice)),
                ),
            ),
            SettingRow::CtrlKTerminal => labelled(
                label,
                choices(
                    CtrlKTerminal::ALL.map(CtrlKChoice).to_vec(),
                    Some(CtrlKChoice(settings.ctrl_k_terminal)),
                    |CtrlKChoice(choice)| send(SettingsMessage::CtrlKTerminal(choice)),
                ),
            ),
            SettingRow::PowerShellPolicy => labelled(
                label,
                choices(
                    ExecutionPolicy::ALL.map(PolicyChoice).to_vec(),
                    Some(PolicyChoice(settings.powershell_execution_policy)),
                    |PolicyChoice(policy)| send(SettingsMessage::PowerShellExecutionPolicy(policy)),
                ),
            ),
            SettingRow::SshCryptoPolicy => {
                crate::crypto_policy_view::settings(label, self.app.ssh_policy().policy())
            }
            SettingRow::SshAgentPreference => labelled(
                label,
                choices(
                    AgentPreference::ALL.map(AgentChoice).to_vec(),
                    Some(AgentChoice(settings.ssh_agent_preference)),
                    |AgentChoice(preference)| send(SettingsMessage::SshAgentPreference(preference)),
                ),
            ),
            _ => return self.attempts_row(row),
        };
        let mut body = column![line].spacing(spacing::SM);
        if let Some(hint) = row_hint(row) {
            body = body.push(text(hint).size(font_size::CAPTION));
        }
        body.into()
    }

    /// The auto-reconnect attempts and the RDP logon watchdog: a list of the numbers their
    /// C# range allows.
    fn attempts_row(&self, row: SettingRow) -> Element<'_, Message> {
        let settings = self.app.settings();
        let label = row_label(row);
        let line = match row {
            SettingRow::SshAutoReconnectAttempts => labelled(
                label,
                pick_list(
                    (SSH_AUTO_RECONNECT_ATTEMPTS_MIN..=SSH_AUTO_RECONNECT_ATTEMPTS_MAX)
                        .collect::<Vec<u32>>(),
                    Some(settings.ssh_auto_reconnect_attempts),
                    |attempts| send(SettingsMessage::SshAutoReconnectAttempts(attempts)),
                )
                .style(styles::pick_list)
                .menu_style(styles::menu),
            ),
            SettingRow::RdpAutoReconnectAttempts => labelled(
                label,
                pick_list(
                    (RDP_AUTO_RECONNECT_ATTEMPTS_MIN..=RDP_AUTO_RECONNECT_ATTEMPTS_MAX)
                        .collect::<Vec<u32>>(),
                    Some(settings.rdp_auto_reconnect_attempts),
                    |attempts| send(SettingsMessage::RdpAutoReconnectAttempts(attempts)),
                )
                .style(styles::pick_list)
                .menu_style(styles::menu),
            ),
            // As the C# watchdog: off, or a choice of the seconds its range allows.
            _ => labelled(
                label,
                pick_list(
                    CONNECT_TIMEOUTS
                        .into_iter()
                        .map(TimeoutChoice)
                        .collect::<Vec<_>>(),
                    Some(TimeoutChoice(settings.rdp_connect_timeout)),
                    |TimeoutChoice(seconds)| send(SettingsMessage::RdpConnectTimeout(seconds)),
                )
                .style(styles::pick_list)
                .menu_style(styles::menu),
            ),
        };
        line.into()
    }

    /// A number applied as soon as what is typed is in its range, its unit after it, what is
    /// said of it under it, and its rule while what is typed is out of its range; greyed
    /// when not `enabled`.
    fn number_row(&self, field: SessionField, enabled: bool) -> Element<'_, Message> {
        let shown = field.value(self.app.settings()).to_string();
        let typed = self.session_typed[field.index()].clone().unwrap_or(shown);
        let refused = self.session_typed[field.index()].is_some()
            && !self
                .typed_session(field)
                .is_some_and(|value| field.accepted(value));
        let mut input = styles::field("", &typed)
            .style(styles::text_input)
            .width(FONT_SIZE_FIELD_WIDTH);
        if enabled {
            input = input
                .on_input(move |typed| Message::SessionFieldEdited(field, typed))
                .on_submit(Message::SessionFieldApply(field));
        }
        let line = match field.unit() {
            Some(unit) => labelled(field.label(), with_unit(input, unit)),
            None => labelled(field.label(), input),
        };
        let mut body = column![line].spacing(spacing::SM);
        if let Some(hint) = field.hint() {
            body = body.push(text(hint).size(font_size::CAPTION));
        }
        if refused {
            body = body.push(
                text(field.refusal())
                    .size(font_size::CAPTION)
                    .style(styles::error_text),
            );
        }
        body.into()
    }

    /// The terminals' font size, applied as soon as what is typed is in the range; one out
    /// of the range stays typed, the C# message under it.
    fn font_size_row(&self) -> Element<'_, Message> {
        let shown = self.app.settings().terminal_font_size.to_string();
        let typed = self.font_size_typed.clone().unwrap_or(shown);
        let refused = self.font_size_typed.is_some()
            && !self
                .typed_font_size()
                .is_some_and(heimdall_core::settings::terminal_font_size_accepted);
        let mut body = column![labelled(
            row_label(SettingRow::FontSize),
            with_unit(
                styles::field("", &typed)
                    .style(styles::text_input)
                    .width(FONT_SIZE_FIELD_WIDTH)
                    .on_input(Message::FontSizeEdited)
                    .on_submit(Message::FontSizeApply),
                fl!("ui-settings-font-size-unit"),
            ),
        ),]
        .spacing(spacing::SM);
        if refused {
            body = body.push(
                text(fl!(
                    "ui-settings-font-size-refused",
                    min = heimdall_core::settings::TERMINAL_FONT_SIZE_MIN,
                    max = heimdall_core::settings::TERMINAL_FONT_SIZE_MAX
                ))
                .size(font_size::CAPTION)
                .style(styles::error_text),
            );
        }
        body.into()
    }

    /// The family of the terminals' text, as the C# box beside the size: the families this
    /// computer can draw, and the one chosen when it cannot, then said drawn in the embedded
    /// one.
    fn font_family_row(&self) -> Element<'_, Message> {
        let chosen = &self.app.settings().terminal_font_family;
        let mut offered: Vec<FontChoice> =
            crate::terminal_view::font::available(crate::terminal_view::font::installed())
                .into_iter()
                .map(|family| FontChoice(family.to_owned()))
                .collect();
        let selected = offered
            .iter()
            .find(|offer| offer.0.eq_ignore_ascii_case(chosen))
            .cloned()
            .unwrap_or_else(|| FontChoice(chosen.clone()));
        if !offered.contains(&selected) {
            offered.push(selected.clone());
        }
        let mut body = column![labelled(
            row_label(SettingRow::FontFamily),
            pick_list(offered, Some(selected), |FontChoice(family)| {
                send(SettingsMessage::TerminalFontFamily(family))
            })
            .style(styles::pick_list)
            .menu_style(styles::menu),
        )]
        .spacing(spacing::SM);
        if !self.terminal_font().is(chosen) {
            body = body.push(
                text(fl!(
                    "ui-settings-font-family-missing",
                    family = chosen.as_str(),
                    fallback = crate::terminal_view::FONT_FAMILY
                ))
                .size(font_size::CAPTION)
                .style(styles::error_text),
            );
        }
        body.into()
    }

    /// The transcripts' folder or the external editor, typed and applied with Enter,
    /// "Browse..." beside it, what is said of it under it.
    fn path_row(&self, row: SettingRow) -> Element<'_, Message> {
        let settings = self.app.settings();
        let target = if row == SettingRow::SessionLogDirectory {
            BrowseTarget::SessionLogDirectory
        } else {
            BrowseTarget::ExternalEditor
        };
        let field = if row == SettingRow::SessionLogDirectory {
            let typed = self
                .log_directory
                .as_deref()
                .unwrap_or(&settings.session_log_directory);
            styles::field(
                heimdall_core::settings::DEFAULT_SESSION_LOG_DIRECTORY,
                typed,
            )
            .style(styles::text_input)
            .on_input(Message::LogDirectoryEdited)
            .on_submit(Message::LogDirectoryApply)
        } else {
            let typed = self
                .editor_typed
                .as_deref()
                .unwrap_or(&settings.external_editor);
            styles::field("", typed)
                .style(styles::text_input)
                .on_input(Message::EditorEdited)
                .on_submit(Message::EditorApply)
        };
        let field = row![field, browse_button(target)]
            .spacing(spacing::SM)
            .align_y(iced::Alignment::Center);
        let mut body = column![labelled(row_label(row), field)].spacing(spacing::SM);
        if let Some(hint) = row_hint(row) {
            body = body.push(text(hint).size(font_size::CAPTION));
        }
        body.into()
    }

    /// Whether the value last applied for `path` was refused and is still in its field.
    #[must_use]
    pub fn tool_path_refused(&self, path: crate::settings_rows::ToolPath) -> bool {
        self.tool_paths_refused[path.index()]
    }

    /// The dialog of a "Browse..." button, opening where the path set now is.
    pub(super) fn browse(&self, target: BrowseTarget) -> Task<Message> {
        let settings = self.app.settings();
        let current = match target {
            BrowseTarget::Tool(path) => PathBuf::from(
                self.tool_paths_typed[path.index()]
                    .as_deref()
                    .unwrap_or_else(|| path.value(settings))
                    .trim(),
            ),
            BrowseTarget::ExternalEditor => PathBuf::from(
                self.editor_typed
                    .as_deref()
                    .unwrap_or(&settings.external_editor)
                    .trim(),
            ),
            // Where the transcripts go, a relative folder read beside the settings.
            BrowseTarget::SessionLogDirectory => {
                settings.session_log_folder(&settings_path(self.app.profiles_file()))
            }
            BrowseTarget::ProviderDatabase => {
                PathBuf::from(settings.credential_provider.database.trim())
            }
            BrowseTarget::ProviderKeyFile => {
                PathBuf::from(settings.credential_provider.key_file.trim())
            }
            BrowseTarget::GatewayKey => match &self.app.dialog {
                Some(Dialog::EditGateway { draft, .. }) => {
                    PathBuf::from(draft.value(ProfileField::KeyPath).trim())
                }
                _ => PathBuf::new(),
            },
            BrowseTarget::GatewayCertificate => match &self.app.dialog {
                Some(Dialog::EditGateway { draft, .. }) => {
                    PathBuf::from(draft.value(ProfileField::CertificatePath).trim())
                }
                _ => PathBuf::new(),
            },
            BrowseTarget::ExternalToolProgram => PathBuf::from(
                self.external_tools
                    .selected()
                    .map_or("", |tool| tool.executable_path.trim()),
            ),
            BrowseTarget::ExternalToolFolder => PathBuf::from(
                self.external_tools
                    .selected()
                    .map_or("", |tool| tool.working_directory.trim()),
            ),
            // The file set now, its variables expanded, so the dialog opens beside it.
            BrowseTarget::SharedSourcePath(at) => PathBuf::from(
                self.shared_sources
                    .rows()
                    .get(at)
                    .map_or_else(String::new, |source| {
                        heimdall_app::shared_sessions::expand(&source.path)
                    }),
            ),
        };
        crate::browse::pick(target, target.start(&current), self.main_window)
    }

    /// The path picked in a "Browse..." dialog, put in its field and applied as Enter
    /// applies what is typed there; what was typed and not applied goes.
    pub(super) fn browsed(&mut self, target: BrowseTarget, path: String) -> Vec<Effect> {
        let message = match target {
            BrowseTarget::Tool(tool) => {
                if !tool.accepts(&path) {
                    // Kept in the field to be corrected, the saved value untouched.
                    self.tool_paths_typed[tool.index()] = Some(path);
                    self.tool_paths_refused[tool.index()] = true;
                    return Vec::new();
                }
                self.tool_paths_typed[tool.index()] = None;
                self.tool_paths_refused[tool.index()] = false;
                AppMessage::Settings(tool.applied(path))
            }
            BrowseTarget::ExternalEditor => {
                self.editor_typed = None;
                AppMessage::Settings(SettingsMessage::ExternalEditor(path))
            }
            BrowseTarget::SessionLogDirectory => {
                self.log_directory = None;
                AppMessage::Settings(SettingsMessage::SessionLogDirectory(path))
            }
            BrowseTarget::ProviderDatabase => {
                AppMessage::CredentialProvider(ProviderMessage::Database(path))
            }
            BrowseTarget::ProviderKeyFile => {
                AppMessage::CredentialProvider(ProviderMessage::KeyFile(path))
            }
            BrowseTarget::GatewayKey => AppMessage::GatewayField {
                field: ProfileField::KeyPath,
                value: path,
            },
            BrowseTarget::GatewayCertificate => AppMessage::GatewayField {
                field: ProfileField::CertificatePath,
                value: path,
            },
            BrowseTarget::SharedSourcePath(at) => {
                return self
                    .shared_sources_edit(crate::shared_sources_view::SourcesEdit::Path(at, path));
            }
            target @ (BrowseTarget::ExternalToolProgram | BrowseTarget::ExternalToolFolder) => {
                let folder = target == BrowseTarget::ExternalToolFolder;
                return match self.external_tools.picked(folder, path, program_found) {
                    Some(tools) => self
                        .app
                        .update(AppMessage::Settings(SettingsMessage::ExternalTools(tools))),
                    None => Vec::new(),
                };
            }
        };
        self.app.update(message)
    }

    /// A change in the external tools card: applied once the list passes the C# Save's
    /// checks; "Test" starts the tool chosen as it is edited, for no session.
    pub(super) fn external_tools_edit(&mut self, edit: ToolsEdit) -> Vec<Effect> {
        if edit == ToolsEdit::Test {
            return match self.external_tools.selected() {
                Some(tool) if !tool.executable_path.trim().is_empty() => {
                    let tool = tool.clone();
                    self.app
                        .update(AppMessage::ExternalTool(ExternalToolMessage::Test(tool)))
                }
                // As the C#, which does nothing for a tool without a program.
                _ => Vec::new(),
            };
        }
        match self
            .external_tools
            .edit(edit, &fl!("ui-external-tools-new-name"), program_found)
        {
            Some(tools) => self
                .app
                .update(AppMessage::Settings(SettingsMessage::ExternalTools(tools))),
            None => Vec::new(),
        }
    }

    /// A change in the shared session sources card: applied once every row passes the checks of
    /// the C# rows and import; "Report" opens the import report of the source instead.
    pub(super) fn shared_sources_edit(
        &mut self,
        edit: crate::shared_sources_view::SourcesEdit,
    ) -> Vec<Effect> {
        if let crate::shared_sources_view::SourcesEdit::Report(at) = edit {
            self.shared_report = self.shared_sources.id_at(at).map(str::to_owned);
            self.shared_report_status = None;
            return Vec::new();
        }
        if let crate::shared_sources_view::SourcesEdit::ForgetPasswords(at) = edit {
            return match self.shared_sources.id_at(at).map(str::to_owned) {
                Some(source) => self.app.update(AppMessage::ForgetSharedPasswords(source)),
                None => Vec::new(),
            };
        }
        // A source taken out has no report to show any more.
        let removed = match &edit {
            crate::shared_sources_view::SourcesEdit::Remove(at) => {
                self.shared_sources.id_at(*at).map(str::to_owned)
            }
            _ => None,
        };
        if removed.is_some() && removed == self.shared_report {
            self.shared_report = None;
        }
        match self.shared_sources.edit(edit) {
            Some(sources) => self
                .app
                .update(AppMessage::Settings(SettingsMessage::SharedSources(
                    sources,
                ))),
            None => Vec::new(),
        }
    }

    /// A change in the `MobaXterm` variables card: applied once every row passes the C# row
    /// checks.
    pub(super) fn mobaxterm_variables_edit(&mut self, edit: VariablesEdit) -> Vec<Effect> {
        match self.mobaxterm_variables.edit(edit) {
            Some(variables) => {
                self.app
                    .update(AppMessage::Settings(SettingsMessage::MobaxtermVariables(
                        variables,
                    )))
            }
            None => Vec::new(),
        }
    }

    /// A change in the terminal highlight rules: applied once every rule passes the checks.
    pub(super) fn terminal_highlights_edit(&mut self, edit: HighlightsEdit) -> Vec<Effect> {
        match self.terminal_highlights.edit(edit) {
            Some(rules) => self.app.update(AppMessage::Settings(
                SettingsMessage::TerminalHighlightRules(rules),
            )),
            None => Vec::new(),
        }
    }

    /// A program's path, `PuTTY` or the X server, typed and applied with Enter, "Browse..."
    /// beside it, what is said of it under it.
    fn tool_path_row(&self, row: SettingRow) -> Element<'_, Message> {
        let Some(path) = row.tool_path() else {
            return column![].into();
        };
        let typed = self.tool_paths_typed[path.index()]
            .as_deref()
            .unwrap_or_else(|| path.value(self.app.settings()));
        let field = styles::field("", typed)
            .style(styles::text_input)
            .on_input(move |typed| Message::ToolPathEdited(path, typed))
            .on_submit(Message::ToolPathApply(path));
        let mut field = row![field]
            .spacing(spacing::SM)
            .align_y(iced::Alignment::Center);
        if path.browsable() {
            field = field.push(browse_button(BrowseTarget::Tool(path)));
        }
        let mut body = column![labelled(row_label(row), field)].spacing(spacing::SM);
        if let Some(hint) = row_hint(row) {
            body = body.push(text(hint).size(font_size::CAPTION));
        }
        let ignored = match row {
            SettingRow::CitrixSelfServicePath => Some(CitrixSetting::SelfServicePath),
            SettingRow::CitrixCacheDirectory => Some(CitrixSetting::CacheDirectory),
            SettingRow::CitrixCacheStorePrefix => Some(CitrixSetting::StorePrefix),
            _ => None,
        };
        if self.tool_paths_refused[path.index()] {
            body = body.push(text(fl!("ui-settings-citrix-refused")).size(font_size::CAPTION));
        }
        if ignored.is_some_and(|setting| self.app.settings().citrix_ignored.contains(&setting)) {
            body = body.push(text(fl!("ui-settings-citrix-ignored")).size(font_size::CAPTION));
        }
        body.into()
    }

    /// The default SSH mode's list, and "Apply to all saved sessions" beside it, as the C#
    /// row; what is said of it under them.
    fn ssh_default_mode_row(&self) -> Element<'_, Message> {
        let modes = pick_list(
            SshMode::ALL.map(DefaultSshModeChoice).to_vec(),
            Some(DefaultSshModeChoice(self.app.settings().ssh_default_mode)),
            |DefaultSshModeChoice(mode)| send(SettingsMessage::SshDefaultMode(mode)),
        )
        .style(styles::pick_list)
        .menu_style(styles::menu);
        let apply = styles::tip(
            button(text(fl!("ui-settings-apply-mode-to-all")).size(font_size::CAPTION))
                .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                .style(styles::secondary)
                .on_press(send(SettingsMessage::ApplySshModeToAll)),
            text(fl!("ui-settings-apply-mode-to-all-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Bottom,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip);
        column![
            labelled(
                row_label(SettingRow::SshDefaultMode),
                row![modes, apply]
                    .spacing(spacing::SM)
                    .align_y(iced::Alignment::Center),
            ),
            text(fl!("ui-settings-ssh-default-mode-hint")).size(font_size::CAPTION),
        ]
        .spacing(spacing::SM)
        .into()
    }

    /// The default RDP mode's list, and "Apply to all saved sessions" beside it, as the C#
    /// row (`MainWindow.xaml:3356-3375`); what is said of it under them.
    fn rdp_default_mode_row(&self) -> Element<'_, Message> {
        let modes = pick_list(
            RdpMode::ALL.map(DefaultRdpModeChoice).to_vec(),
            Some(DefaultRdpModeChoice(self.app.settings().rdp_default_mode)),
            |DefaultRdpModeChoice(mode)| send(SettingsMessage::RdpDefaultMode(mode)),
        )
        .style(styles::pick_list)
        .menu_style(styles::menu);
        let apply = styles::tip(
            button(text(fl!("ui-settings-apply-mode-to-all")).size(font_size::CAPTION))
                .padding(crate::tokens::BUTTON_COMPACT_PADDING)
                .style(styles::secondary)
                .on_press(send(SettingsMessage::ApplyRdpModeToAll)),
            text(fl!("ui-settings-apply-mode-to-all-tooltip")).size(font_size::CAPTION),
            tooltip::Position::Bottom,
        )
        .padding(styles::TOOLTIP_PADDING)
        .style(styles::tooltip);
        column![
            labelled(
                row_label(SettingRow::RdpDefaultMode),
                row![modes, apply]
                    .spacing(spacing::SM)
                    .align_y(iced::Alignment::Center),
            ),
            text(fl!("ui-settings-rdp-default-mode-hint")).size(font_size::CAPTION),
        ]
        .spacing(spacing::SM)
        .into()
    }

    /// The program's path typed, or applied.
    pub(super) fn tool_path_message(&mut self, message: Message) -> Vec<Effect> {
        match message {
            Message::ToolPathEdited(path, typed) => {
                self.tool_paths_typed[path.index()] = Some(typed);
                self.tool_paths_refused[path.index()] = false;
                Vec::new()
            }
            Message::ToolPathApply(path) => match self.tool_paths_typed[path.index()].take() {
                Some(typed) if !path.accepts(&typed) => {
                    // Kept in the field to be corrected, the saved value untouched.
                    self.tool_paths_typed[path.index()] = Some(typed);
                    self.tool_paths_refused[path.index()] = true;
                    Vec::new()
                }
                Some(typed) => {
                    self.tool_paths_refused[path.index()] = false;
                    self.app.update(AppMessage::Settings(path.applied(typed)))
                }
                None => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    /// A list or a card drawn by its own view: the trusted keys, the macros, the gateways,
    /// the RDP options and presets, and "Reset RDP defaults".
    fn list_card_row(&self, row: SettingRow) -> Element<'_, Message> {
        let keys = self.app.trusted_keys();
        match row {
            SettingRow::HostKeys => {
                let notes = crate::trusted_keys_view::trust_rule_notes(
                    keys,
                    self.app.startup_report(),
                    self.app.unimported_authorities(),
                );
                container(
                    column![
                        crate::trusted_keys_view::host_keys(
                            keys,
                            &self.host_key_search,
                            self.host_key_sort,
                        ),
                        crate::trusted_keys_view::trust_rules(keys, &self.host_key_search, notes),
                    ]
                    .spacing(spacing::MD),
                )
                .max_width(SETTINGS_WIDTH)
                .into()
            }
            SettingRow::FtpsCertificates => container(crate::trusted_keys_view::ftps_certificates(
                keys,
                &self.ftps_certificate_search,
            ))
            .max_width(SETTINGS_WIDTH)
            .into(),
            SettingRow::VncCertificates => container(crate::trusted_keys_view::vnc_certificates(
                keys,
                &self.vnc_certificate_search,
            ))
            .max_width(SETTINGS_WIDTH)
            .into(),
            SettingRow::Certificates => container(crate::trusted_keys_view::certificates(
                keys,
                &self.certificate_search,
            ))
            .max_width(SETTINGS_WIDTH)
            .into(),
            SettingRow::Macros => {
                crate::macros_view::card(self.app.macros(), self.app.macros_unusable())
            }
            SettingRow::Gateways => crate::gateways_view::view(
                self.app.gateway_overview(),
                self.app.gateways(),
                &self.gateway_reassign,
            )
            .into(),
            SettingRow::RdpDefaults => {
                crate::rdp_options::defaults(self.app.settings().rdp_defaults)
            }
            SettingRow::RdpResolutionPresets => self.presets.view(),
            SettingRow::MobaxtermVariables => {
                self.mobaxterm_variables
                    .view(&crate::mobaxterm_variables_view::used_variables(
                        self.app.shared_sessions(),
                    ))
            }
            SettingRow::TerminalHighlightRules => self.terminal_highlights.view(),
            SettingRow::SharedSources => self.shared_sources.view(&self.app),
            SettingRow::ExternalTools => self.external_tools.view(
                self.external_tools
                    .selected()
                    .map(|tool| self.app.external_tool_preview(tool)),
                heimdall_app::elevated_shell::SUPPORTED,
            ),
            _ => styles::tip(
                button(text(fl!("ui-settings-rdp-reset-defaults")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press(send(SettingsMessage::ResetRdpDefaults)),
                text(fl!("ui-settings-rdp-reset-defaults-tooltip")).size(font_size::CAPTION),
                tooltip::Position::Bottom,
            )
            .padding(styles::TOOLTIP_PADDING)
            .style(styles::tooltip)
            .into(),
        }
    }

    /// The application PIN, the master password and the external credential provider, as
    /// the C# Security tab's cards.
    fn security_row(&self, row: SettingRow) -> Element<'_, Message> {
        match row {
            SettingRow::Pin => column![
                text(row_label(row)).size(font_size::SUBTITLE),
                labelled(
                    if self.app.settings().pin.is_some() {
                        fl!("ui-settings-pin-enabled")
                    } else {
                        fl!("ui-settings-pin-disabled")
                    },
                    button(text(fl!("ui-settings-pin-configure")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press(Message::App(AppMessage::Pin(PinMessage::Configure))),
                ),
            ]
            .spacing(spacing::SM)
            .into(),
            SettingRow::Vault => self.vault_row(),
            _ => container(crate::provider_view::card(&self.app, &self.provider_unlock))
                .max_width(SETTINGS_WIDTH)
                .into(),
        }
    }

    /// The master password: on or off, and what can be done with it.
    fn vault_row(&self) -> Element<'_, Message> {
        let enabled = self.app.vault_status() != VaultStatus::Missing;
        let mut actions = row![
            text(if enabled {
                fl!("ui-settings-vault-enabled")
            } else {
                fl!("ui-settings-vault-disabled")
            }),
            iced::widget::space::horizontal(),
        ]
        .spacing(spacing::SM)
        .align_y(iced::Alignment::Center);
        if enabled {
            actions = actions
                .push(
                    button(text(fl!("ui-settings-vault-change")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press(Message::App(AppMessage::ChangeMasterPassword)),
                )
                .push(
                    button(text(fl!("ui-settings-vault-disable")))
                        .padding(crate::tokens::BUTTON_PADDING)
                        .style(styles::secondary)
                        .on_press(Message::App(AppMessage::DisableMasterPassword)),
                );
        } else {
            actions = actions.push(
                button(text(fl!("ui-settings-vault-enable")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::primary)
                    .on_press(Message::App(AppMessage::ShowVault)),
            );
        }
        let mut body = column![
            text(row_label(SettingRow::Vault)).size(font_size::SUBTITLE),
            text(fl!("ui-settings-vault-explanation")).size(font_size::CAPTION),
            actions,
        ]
        .spacing(spacing::SM);
        // Windows Hello unlocking the vault, only with one, as the C#
        // `VaultHelloSectionVisible`.
        if enabled {
            body = body.push(self.vault_hello_row());
        }
        body.into()
    }

    /// Windows Hello unlocking the vault: what stands, and enabling or disabling it, as the
    /// C# settings card's buttons and status line.
    fn vault_hello_row(&self) -> Element<'_, Message> {
        let card = self.app.vault_hello_card();
        let mut line = row![].spacing(spacing::SM).align_y(iced::Alignment::Center);
        if let Some(status) = card.status {
            line = line.push(text(vault_hello_status(status)).size(font_size::CAPTION));
        }
        line = line.push(iced::widget::space::horizontal());
        let hello = |message| Message::App(AppMessage::VaultHello(message));
        if card.can_enable {
            line = line.push(
                button(text(fl!("ui-settings-vault-hello-enable")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press(hello(VaultHelloMessage::Enable)),
            );
        }
        if card.can_disable {
            line = line.push(
                button(text(fl!("ui-settings-vault-hello-disable")))
                    .padding(crate::tokens::BUTTON_PADDING)
                    .style(styles::secondary)
                    .on_press(hello(VaultHelloMessage::Disable)),
            );
        }
        line.into()
    }

    /// The C# security overview: the security-relevant choices as they stand, how many need
    /// attention, and for each that does, why and the way to it.
    fn posture_card(&self) -> Element<'_, Message> {
        let lines = posture(
            self.app.settings(),
            self.app.vault_status() != VaultStatus::Missing,
        );
        let risky = lines.iter().filter(|line| line.risky).count();
        let summary = if risky == 0 {
            fl!("ui-settings-posture-summary-none")
        } else {
            fl!("ui-settings-posture-summary", count = risky)
        };
        let mut card = column![
            text(fl!("ui-settings-posture-title"))
                .size(font_size::SUBTITLE)
                .font(styles::SEMIBOLD),
            text(fl!("ui-settings-posture-description")).size(font_size::CAPTION),
            row![posture_mark(risky > 0), text(summary)]
                .spacing(spacing::SM)
                .align_y(iced::Alignment::Center),
        ]
        .spacing(spacing::SM);
        for line in lines {
            card = card.push(posture_line(line));
        }
        container(card)
            .padding(spacing::LG)
            .width(Length::Fill)
            .style(styles::card)
            .into()
    }

    /// The rail scrolled to the name of the open section's group, so the section is in sight
    /// after a jump on a window too short to show the whole rail.
    pub(super) fn rail_in_sight(&self) -> Task<Message> {
        operation::scroll_to(
            rail_scroll_id(),
            AbsoluteOffset {
                x: 0.0,
                y: rail_group_offset(self.settings_section),
            },
        )
    }

    /// `key`, when it is Up or Down while the rail has the keyboard, over the Settings page
    /// with no search, dialog, menu, tour or gate: the section above or below opened, across
    /// the groups' names and cycling round as the C# rail's `DirectionalNavigation="Cycle"`;
    /// Home and End open the first and the last.
    /// The task that shows it, when the key was the rail's.
    pub(super) fn settings_rail_key(&mut self, key: FilesKey) -> Option<Task<Message>> {
        let target = match key {
            FilesKey::Previous => self.settings_section.moved(-1),
            FilesKey::Next => self.settings_section.moved(1),
            FilesKey::First => SettingsSection::ALL[0],
            FilesKey::Last => SettingsSection::ALL[SettingsSection::ALL.len() - 1],
            _ => return None,
        };
        if !self.settings_rail_focused
            || !self.settings_shown()
            || self.app.dialog.is_some()
            || self.menu.is_some()
            || self.tour.is_some()
            || self.gated()
            || !self.settings_search.is_empty()
        {
            return None;
        }
        self.settings_section = target;
        self.settings_highlight = None;
        // A section opens at its top.
        Some(Task::batch([
            operation::snap_to(scroll_id(), RelativeOffset::START),
            self.rail_in_sight(),
        ]))
    }

    /// The search typed, "Find modified settings", or a "Go to setting" followed.
    pub(super) fn settings_search_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::SettingsSearch(typed) => {
                self.settings_search = typed;
                self.settings_highlight = None;
                Task::none()
            }
            Message::FindModifiedSettings => {
                // As the C#: the marker's word searched, which finds the rows marked.
                self.settings_search = fl!("ui-settings-modified-badge");
                self.settings_highlight = None;
                let field = search_field_id();
                operation::focus(field.clone()).chain(operation::move_cursor_to_end(field))
            }
            Message::GoToSetting(row) => {
                // Into the section that shows it, as the C# selects it on the rail.
                self.settings_section = row
                    .card()
                    .section()
                    .unwrap_or_else(|| SettingsSection::first_of(row.tab()));
                self.settings_search.clear();
                self.settings_highlight = Some(row);
                Task::batch([
                    operation::snap_to(scroll_id(), RelativeOffset::START),
                    self.rail_in_sight(),
                ])
            }
            _ => Task::none(),
        }
    }

    /// Whether `row` differs from its default; the policy file holds one row's value.
    fn row_modified(&self, row: SettingRow) -> bool {
        if row == SettingRow::SshCryptoPolicy {
            return global_policy_differs(&self.app);
        }
        row.is_modified(self.app.settings())
    }

    /// `row`'s "Reset": what is typed in its field dropped, then its default put back
    /// through the message its own choice sends.
    pub(super) fn reset_setting(&mut self, row: SettingRow) -> Vec<Effect> {
        if let Some(field) = row.session_field() {
            self.session_typed[field.index()] = None;
        }
        if let Some(path) = row.tool_path() {
            self.tool_paths_typed[path.index()] = None;
            self.tool_paths_refused[path.index()] = false;
        }
        match row {
            SettingRow::FontSize => self.font_size_typed = None,
            SettingRow::SessionLogDirectory => self.log_directory = None,
            SettingRow::ExternalEditor => self.editor_typed = None,
            _ => {}
        }
        match row.reset(self.app.settings()) {
            Some(message) => self.app.update(AppMessage::Settings(message)),
            None => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_way_of_applying_has_its_own_text() {
        let texts = [Applies::NewConnections, Applies::NewSessions].map(applies_text);
        for (index, said) in texts.iter().enumerate() {
            assert!(!said.is_empty());
            assert!(!texts[..index].contains(said), "{said} twice");
        }
        assert!(!fl!("ui-settings-applies-as-changed").is_empty());
    }

    #[test]
    fn every_section_has_a_name_and_the_rail_offset_grows_by_group() {
        for section in SettingsSection::ALL {
            assert!(!section_label(section).is_empty(), "{section:?}");
        }
        let mut last = -1.0;
        for tab in SettingsTab::ALL {
            let offset = rail_group_offset(SettingsSection::first_of(tab));
            assert!(offset > last, "{tab:?}");
            last = offset;
            // Every section of a group is reached at its group's name.
            for section in SettingsSection::of_tab(tab) {
                assert!((rail_group_offset(section) - offset).abs() < f32::EPSILON);
            }
        }
        assert!(rail_group_offset(SettingsSection::Appearance).abs() < f32::EPSILON);
    }
}
