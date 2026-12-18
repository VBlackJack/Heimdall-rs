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

//! Tool packs drawn headless: the switches of the Settings page, a pack the organisation
//! forbids shown off and locked with its reason, the Tools page and the picker leaving out
//! the tools of a pack that is off, and what the status bar says when one is asked for.
//!
//! The texts are one loader for the whole process: every test here holds the same lock and
//! starts in English.

mod common;

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use heimdall_app::tools::ToolId;
use heimdall_app::{
    App, AppConfig, Message as AppMessage, SettingsMessage, SystemCredentials, ToolsMessage,
};
use heimdall_core::settings::Language;
use heimdall_core::tool_packs::{PackPolicy, ToolPack};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::settings_rows::{SettingRow, SettingsCard};
use heimdall_ui::shell::{Destination, Message, Shell};
use heimdall_ui::terminal_view::FONTS;
use heimdall_ui::tools::{self, catalog, packs};
use iced::{Settings as IcedSettings, Size};

/// A window tall enough for a whole section of the Settings page.
const WINDOW: Size = Size::new(1100.0, 2400.0);

static LANGUAGE: Mutex<()> = Mutex::new(());

struct English {
    _held: MutexGuard<'static, ()>,
}

impl Drop for English {
    fn drop(&mut self) {
        heimdall_ui::i18n::apply(Some(Language::English));
    }
}

fn english() -> English {
    let guard = LANGUAGE.lock().unwrap_or_else(PoisonError::into_inner);
    heimdall_ui::i18n::apply(Some(Language::English));
    English { _held: guard }
}

fn app(dir: &Path) -> App {
    let mut app = App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    });
    // A machine that sets a policy must not change what a test sees.
    app.set_pack_policy(PackPolicy::none());
    app
}

fn simulator(shell: &Shell) -> common::Drawn<'_> {
    let settings = IcedSettings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..IcedSettings::default()
    };
    common::simulator(settings, WINDOW, shell.view())
}

fn settings_page(app: App) -> Shell {
    let mut shell = Shell::with_app(app);
    let _ = shell.update(Message::ShowSettings);
    shell
}

#[test]
fn the_pack_switches_are_one_card_found_by_name_or_hint() {
    let _english = english();
    let dir = tempfile::tempdir().expect("dir");
    let shell = settings_page(app(dir.path()));
    assert_eq!(
        SettingsCard::ToolPacks.rows(),
        [
            SettingRow::ToolPackEssentials,
            SettingRow::ToolPackNetworkDiagnostics,
            SettingRow::ToolPackAdministration,
            SettingRow::ToolPackAudit
        ]
    );
    assert_eq!(
        shell.settings_found("tool packs"),
        SettingsCard::ToolPacks.rows(),
        "the card's heading finds its rows"
    );
    assert_eq!(
        shell.settings_found("audit and reconnaissance"),
        [SettingRow::ToolPackAudit]
    );
    assert_eq!(
        shell.settings_found("banner grabber"),
        [SettingRow::ToolPackAudit],
        "what is said of the audit pack is found"
    );
}

#[test]
fn the_switches_show_the_default_state_and_send_the_pack_toggled() {
    let _english = english();
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = settings_page(app(dir.path()));
    let _ = shell.update(Message::SettingsSearch("tool packs".to_owned()));
    {
        let mut ui = simulator(&shell);
        for said in [
            "Tool packs",
            "Essentials",
            "Network diagnostics",
            "Administration",
            "Audit and reconnaissance",
            "These tools probe or enumerate targets. Use them only where you are authorized.",
            "26 tools",
            "10 tools",
        ] {
            ui.find(said).expect(said);
        }
        ui.click("Audit and reconnaissance")
            .expect("the audit switch");
        let sent: Vec<Message> = ui.into_messages().collect();
        assert!(
            sent.iter().any(|message| matches!(
                message,
                Message::App(AppMessage::Settings(SettingsMessage::ToolPack(
                    ToolPack::Audit,
                    true
                )))
            )),
            "off by default, so a click turns it on: {sent:?}"
        );
    }
    // The audit switch is the one default marked: the default is off.
    assert!(SettingRow::ToolPackAudit.is_marked());
    assert!(!SettingRow::ToolPackAudit.is_modified(shell.app().settings()));
    let _ = shell.update(Message::App(AppMessage::Settings(
        SettingsMessage::ToolPack(ToolPack::Audit, true),
    )));
    assert!(SettingRow::ToolPackAudit.is_modified(shell.app().settings()));
    let _ = shell.update(Message::ResetSetting(SettingRow::ToolPackAudit));
    assert!(!SettingRow::ToolPackAudit.is_modified(shell.app().settings()));
    assert!(!shell.app().tool_available(ToolId::PortScan));
}

#[test]
fn a_pack_the_organisation_forbids_reads_off_and_locked_with_its_reason() {
    let _english = english();
    let dir = tempfile::tempdir().expect("dir");
    let mut core = app(dir.path());
    core.set_pack_policy(PackPolicy::forbidding([ToolPack::Essentials]));
    let mut shell = settings_page(core);
    let _ = shell.update(Message::SettingsSearch("tool packs".to_owned()));
    let mut ui = simulator(&shell);
    ui.find("Set by your organization's policy: this pack cannot be turned on here. Ask whoever manages this computer.")
        .expect("the reason");
    ui.click("Essentials").expect("the label");
    assert!(
        !ui.into_messages().any(|message| matches!(
            message,
            Message::App(AppMessage::Settings(SettingsMessage::ToolPack(..)))
        )),
        "locked: a click sends nothing"
    );
}

#[test]
fn the_tools_page_leaves_out_a_pack_that_is_off_and_counts_without_naming() {
    let _english = english();
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = Shell::with_app(app(dir.path()));
    let _ = shell.update(Message::Navigate(Destination::Tools));
    let available = shell.app().available_tools().len();
    assert!(available < ToolId::ALL.len(), "the audit tools are off");
    let sections = catalog::page_sections(shell.app(), "");
    assert_eq!(sections.count, available);
    assert_eq!(sections.hidden, 0, "no search, nothing to say");
    let listed: Vec<ToolId> = sections
        .categories
        .iter()
        .flat_map(|(_, tools)| tools.iter().copied())
        .collect();
    assert!(!listed.contains(&ToolId::PortScan));
    assert!(!listed.contains(&ToolId::Smb));
    assert!(listed.contains(&ToolId::Ping));
    {
        let mut ui = simulator(&shell);
        ui.find(format!("{available} tools")).expect("count");
        assert!(ui.find(tools::label(ToolId::PortScan)).is_err());
    }
    let found = catalog::page_sections(shell.app(), "portscan");
    assert!(found.categories.is_empty());
    assert_eq!(found.hidden, 1);
    let _ = shell.update(Message::ToolsSearch("portscan".to_owned()));
    let mut ui = simulator(&shell);
    ui.find(
        "1 matching tool is hidden because its pack is turned off. See Settings, under Tool packs.",
    )
    .expect("said, not named");
    assert!(ui.find(tools::label(ToolId::PortScan)).is_err());
}

#[test]
fn a_tool_the_organisation_forbids_is_neither_listed_nor_counted_as_hidden() {
    let _english = english();
    let dir = tempfile::tempdir().expect("dir");
    let mut core = app(dir.path());
    core.set_pack_policy(PackPolicy::forbidding([ToolPack::Administration]));
    // Forbidden: invisible, even to the count of what a search hides.
    assert_eq!(packs::hidden_matches(&core, "hosts"), 0);
    // Turned off by the user: counted, never named.
    assert_eq!(packs::hidden_matches(&core, "portscan"), 1);
    assert_eq!(catalog::page_sections(&core, "hosts").hidden, 0);
}

#[test]
fn the_recent_section_leaves_out_a_tool_whose_pack_went_off() {
    let dir = tempfile::tempdir().expect("dir");
    let mut core = app(dir.path());
    let _ = core.update(AppMessage::Settings(SettingsMessage::ToolPack(
        ToolPack::Audit,
        true,
    )));
    let _ = core.update(AppMessage::Tools(ToolsMessage::Open {
        tool: ToolId::PortScan,
        title: String::new(),
        context: heimdall_app::tools::ToolContext::default(),
    }));
    assert_eq!(
        catalog::page_sections(&core, "").recent,
        Some(vec![ToolId::PortScan])
    );
    let _ = core.update(AppMessage::Settings(SettingsMessage::ToolPack(
        ToolPack::Audit,
        false,
    )));
    assert_eq!(catalog::page_sections(&core, "").recent, None);
}

#[test]
fn opening_a_refused_tool_leaves_the_tools_page_where_it_is() {
    let _english = english();
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = Shell::with_app(app(dir.path()));
    let _ = shell.update(Message::Navigate(Destination::Tools));
    let _ = shell.update(Message::OpenTool(ToolId::PortScan));
    assert!(shell.app().tabs.is_empty(), "refused");
    let mut ui = simulator(&shell);
    ui.find("All Tools").expect("still on the Tools page");
}

#[test]
fn the_sidebar_and_the_picker_leave_out_a_pack_that_is_off() {
    let _english = english();
    let dir = tempfile::tempdir().expect("dir");
    let mut core = app(dir.path());
    core.set_pack_policy(PackPolicy::forbidding([ToolPack::Administration]));
    let groups = catalog::sidebar_groups(&core, "");
    let listed: Vec<ToolId> = groups
        .iter()
        .flat_map(|(_, tools)| tools.iter().copied())
        .collect();
    assert!(!listed.contains(&ToolId::PortScan), "off by the user");
    assert!(!listed.contains(&ToolId::Hosts), "forbidden");
    assert!(listed.contains(&ToolId::Uuid));

    let mut shell = Shell::with_app(core);
    let _ = shell.update(Message::App(AppMessage::Tools(ToolsMessage::NewEntry {
        folder: None,
    })));
    let mut ui = simulator(&shell);
    ui.find(tools::label(ToolId::Ping)).expect("offered");
    assert!(ui.find(tools::label(ToolId::PortScan)).is_err());
    assert!(ui.find(tools::label(ToolId::Hosts)).is_err());
}

#[test]
fn the_status_bar_says_who_turned_the_pack_off() {
    let _english = english();
    assert_eq!(
        packs::refusal_text(ToolPack::Audit, false),
        "Audit and reconnaissance tools are turned off. Turn the pack on in Settings, under Tool packs."
    );
    assert_eq!(
        packs::refusal_text(ToolPack::Essentials, true),
        "Essentials tools are forbidden on this computer by your organization's policy."
    );
    assert_eq!(packs::pack_tool_count(ToolPack::Core), 2);
}
