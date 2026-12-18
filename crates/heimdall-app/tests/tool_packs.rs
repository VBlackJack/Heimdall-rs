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

//! Tool packs in the application: the pack of each tool as the C# registry gives it, a tool
//! of a pack that is off or forbidden refused by every way of opening or listing it, the
//! switches saved, and the machine policy read from the registry (Windows only, read-only).

use std::path::Path;

use heimdall_app::tools::{ToolContext, ToolId};
use heimdall_app::{
    App, AppConfig, Message, Notice, QuickResult, SettingsMessage, ToolWords, ToolsMessage,
};
use heimdall_core::tool_packs::{PackPolicy, PackState, ToolPack};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

fn app(dir: &Path) -> App {
    let mut app = App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    // A machine that sets a policy must not change what a test sees.
    app.set_pack_policy(heimdall_core::tool_packs::PackPolicy::none());
    app
}

fn open(app: &mut App, tool: ToolId) {
    let _ = app.update(Message::Tools(ToolsMessage::Open {
        tool,
        title: tool.code().to_owned(),
        context: ToolContext::default(),
    }));
}

fn switch(app: &mut App, pack: ToolPack, on: bool) {
    let _ = app.update(Message::Settings(SettingsMessage::ToolPack(pack, on)));
}

/// The names of the tools: here their identifiers.
fn words(tool: ToolId, argument: Option<&str>) -> ToolWords {
    ToolWords {
        name: argument.map_or_else(
            || tool.code().to_owned(),
            |argument| format!("{}: {argument}", tool.code()),
        ),
        category: format!("{:?}", tool.category()),
    }
}

fn count(pack: ToolPack) -> usize {
    ToolId::ALL
        .iter()
        .filter(|tool| tool.pack() == pack)
        .count()
}

#[test]
fn every_ported_tool_has_the_pack_the_csharp_registry_gives_it() {
    // The C# `TOOL-PACKS.md` counts, less the tool not ported (the privilege launcher of
    // the audit pack).
    assert_eq!(count(ToolPack::Core), 2);
    assert_eq!(count(ToolPack::Essentials), 26);
    assert_eq!(count(ToolPack::NetworkDiagnostics), 15);
    assert_eq!(count(ToolPack::Administration), 6);
    assert_eq!(count(ToolPack::Audit), 10);
    assert_eq!(
        ToolId::ALL.len(),
        2 + 26 + 15 + 6 + 10,
        "each tool is in exactly one pack"
    );
    assert_eq!(ToolId::Notes.pack(), ToolPack::Core);
    assert_eq!(ToolId::CmdLib.pack(), ToolPack::Core);
    assert_eq!(ToolId::PortScan.pack(), ToolPack::Audit);
    assert_eq!(ToolId::TlsAudit.pack(), ToolPack::Audit);
    assert_eq!(ToolId::SshServerAudit.pack(), ToolPack::Audit);
    assert_eq!(ToolId::DnsSec.pack(), ToolPack::NetworkDiagnostics);
    assert_eq!(ToolId::SshAudit.pack(), ToolPack::Essentials);
    assert_eq!(ToolId::Diagram.pack(), ToolPack::Administration);
    // The authorized_keys manager is a server-list dialog in C# (no registry entry): it is
    // grouped with the administration tools.
    assert_eq!(ToolId::AuthorizedKeys.pack(), ToolPack::Administration);
    assert_eq!(ToolId::WakeOnLan.pack(), ToolPack::NetworkDiagnostics);
}

#[test]
fn a_fresh_install_has_the_audit_tools_off_and_the_others_on() {
    let dir = tempfile::tempdir().expect("dir");
    let app = app(dir.path());
    assert!(!app.tool_available(ToolId::PortScan));
    assert_eq!(app.tool_state(ToolId::PortScan), PackState::DisabledByUser);
    assert!(app.tool_available(ToolId::Ping));
    assert!(app.tool_available(ToolId::Uuid));
    assert!(app.tool_available(ToolId::Notes));
    assert_eq!(
        app.available_tools().len(),
        ToolId::ALL.len() - count(ToolPack::Audit)
    );
}

#[test]
fn a_tool_of_a_pack_that_is_off_opens_in_no_tab_and_the_status_bar_says_why() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    open(&mut app, ToolId::PortScan);
    assert!(app.tabs.is_empty(), "refused");
    assert_eq!(
        app.notice(),
        Some(&Notice::ToolPackRefused {
            pack: ToolPack::Audit,
            by_policy: false
        })
    );
    open(&mut app, ToolId::Uuid);
    assert_eq!(app.tabs.len(), 1);
}

#[test]
fn a_reset_keeps_what_the_user_chose_for_a_pack_the_policy_forbids() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    // The user turned Essentials off, and Audit is off by default.
    let _ = app.update(Message::Settings(SettingsMessage::ToolPack(
        ToolPack::Essentials,
        false,
    )));
    let _ = app.update(Message::Settings(SettingsMessage::ToolPack(
        ToolPack::Audit,
        true,
    )));
    app.set_pack_policy(PackPolicy::forbidding([ToolPack::Essentials]));
    let _ = app.update(Message::Settings(SettingsMessage::ResetAllSettings));
    let _ = app.update(Message::ConfirmDialog);
    let kept = &app.settings().disabled_tool_packs;
    // Essentials keeps the user's "off"; Audit, not forbidden, is back to its default.
    assert!(heimdall_core::tool_packs::lists_pack(
        kept,
        ToolPack::Essentials
    ));
    assert!(heimdall_core::tool_packs::lists_pack(kept, ToolPack::Audit));
}

#[test]
fn switching_a_pack_on_gives_its_tools_back_and_is_kept_across_runs() {
    let dir = tempfile::tempdir().expect("dir");
    let mut first = app(dir.path());
    switch(&mut first, ToolPack::Audit, true);
    assert!(first.tool_available(ToolId::PortScan));
    open(&mut first, ToolId::PortScan);
    assert_eq!(first.tabs.len(), 1);
    switch(&mut first, ToolPack::Essentials, false);
    assert!(!first.tool_available(ToolId::Hash));
    drop(first);

    let second = app(dir.path());
    assert!(second.tool_available(ToolId::PortScan), "kept on");
    assert!(!second.tool_available(ToolId::Hash), "kept off");
}

#[test]
fn the_core_pack_has_no_switch() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    switch(&mut app, ToolPack::Core, false);
    assert!(app.tool_available(ToolId::Notes));
    assert!(app.tool_available(ToolId::CmdLib));
    assert_eq!(app.settings().disabled_tool_packs, ["Audit"]);
}

#[test]
fn a_pack_the_policy_forbids_cannot_be_switched_on_and_the_users_list_is_not_rewritten() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.set_pack_policy(PackPolicy::forbidding([
        ToolPack::Audit,
        ToolPack::Essentials,
    ]));
    switch(&mut app, ToolPack::Audit, true);
    assert_eq!(
        app.settings().disabled_tool_packs,
        ["Audit"],
        "refused: nothing changed"
    );
    assert_eq!(
        app.tool_state(ToolId::PortScan),
        PackState::ForbiddenByPolicy
    );
    // Essentials was on by the user's choice; the policy beats it without rewriting it.
    assert_eq!(app.tool_state(ToolId::Hash), PackState::ForbiddenByPolicy);
    assert!(
        !app.settings()
            .disabled_tool_packs
            .iter()
            .any(|name| name == "Essentials")
    );
    open(&mut app, ToolId::Hash);
    assert!(app.tabs.is_empty());
    assert_eq!(
        app.notice(),
        Some(&Notice::ToolPackRefused {
            pack: ToolPack::Essentials,
            by_policy: true
        })
    );
    // The policy lifted, the user's choice is back.
    app.set_pack_policy(PackPolicy::none());
    assert!(app.tool_available(ToolId::Hash));
    assert!(!app.tool_available(ToolId::PortScan));
}

#[test]
fn the_policy_never_removes_the_core_tools() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.set_pack_policy(PackPolicy::forbidding(ToolPack::ALL));
    assert!(app.tool_available(ToolId::Notes));
    assert!(app.tool_available(ToolId::CmdLib));
    assert_eq!(app.available_tools().len(), 2);
}

#[test]
fn a_tool_of_a_pack_that_is_off_is_not_offered_by_the_palette() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let found = |app: &App, query: &str| -> Vec<ToolId> {
        app.quick_results_in(query, None, &words)
            .into_iter()
            .filter_map(|row| match row.result {
                QuickResult::Tool { tool, .. } => Some(tool),
                _ => None,
            })
            .collect()
    };
    assert!(!found(&app, "portscan").contains(&ToolId::PortScan));
    assert!(!found(&app, "tools").contains(&ToolId::PortScan));
    assert!(found(&app, "tools").contains(&ToolId::Ping));
    switch(&mut app, ToolPack::Audit, true);
    assert!(found(&app, "portscan").contains(&ToolId::PortScan));
}

#[test]
fn a_favorite_of_a_pack_that_is_off_is_kept_and_listed_again_once_it_is_on() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let _ = app.update(Message::Tools(ToolsMessage::ToggleFavorite(ToolId::Hash)));
    switch(&mut app, ToolPack::Essentials, false);
    assert!(app.favorite_tools().is_empty());
    switch(&mut app, ToolPack::Essentials, true);
    assert_eq!(app.favorite_tools(), [ToolId::Hash]);
}

#[cfg(windows)]
mod machine {
    use heimdall_app::tool_packs::read_policy_dword;
    use heimdall_core::tool_packs::{POLICY_KEY_PATH, PackPolicy};

    /// A key no one ever created: the reader finds nothing and writes nothing.
    const MISSING_KEY: &str = r"Software\Policies\HeimdallTestKeyThatDoesNotExist";

    #[test]
    fn the_real_reader_finds_nothing_under_a_key_that_does_not_exist() {
        assert_eq!(read_policy_dword(MISSING_KEY, "ToolPackAudit"), None);
        assert_eq!(
            PackPolicy::from_reader(|name| read_policy_dword(MISSING_KEY, name)),
            PackPolicy::none()
        );
    }

    #[test]
    fn the_real_reader_finds_nothing_for_a_value_that_does_not_exist_or_is_not_a_name() {
        // The shared policy key may exist on this machine; a value no policy sets is absent.
        assert_eq!(
            read_policy_dword(POLICY_KEY_PATH, "ToolPackNoSuchPackForTests"),
            None
        );
        assert_eq!(read_policy_dword(POLICY_KEY_PATH, ""), None);
        assert_eq!(read_policy_dword("", "ToolPackAudit"), None);
        assert_eq!(
            read_policy_dword(&"x".repeat(10_000), "ToolPackAudit"),
            None
        );
    }
}
