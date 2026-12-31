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

//! A lock that disconnects leaves open the tool tabs holding something typed; a save
//! answered behind a lock writes nothing.

use std::path::Path;
use std::sync::Arc;

use heimdall_app::tools::{ToolContext, ToolId};
use heimdall_app::{
    App, AppConfig, Dialog, Effect, Message as AppMessage, SettingsMessage, ToolsMessage,
    open_vault,
};
use heimdall_core::tool_packs::{PackPolicy, ToolPack};
use heimdall_core::tools::hosts_editor::{HostsDocument, LoadedHosts};
use heimdall_ssh::{AgentSource, Secret};
use heimdall_term::GridSize;
use iced::widget::text_editor::{Action, Edit};

use super::*;
use crate::file_dialog::{FileDialog, Pick, SaveGate};

const MASTER: &str = "correct horse battery staple";

/// An application whose vault is open and whose lock disconnects.
async fn app(dir: &Path) -> App {
    let mut app = App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    // A policy of the machine must not change what is opened; Audit is off by default.
    app.set_pack_policy(PackPolicy::none());
    app.update(AppMessage::Settings(SettingsMessage::ToolPack(
        ToolPack::Audit,
        true,
    )));
    app.update(AppMessage::ShowVault);
    let effects = app.update(AppMessage::SubmitVault {
        password: Secret::new(MASTER.to_owned()),
        new: None,
        confirm: Some(Secret::new(MASTER.to_owned())),
    });
    let Ok(
        [
            Effect::OpenVault {
                path,
                password,
                job,
                ticket,
            },
        ],
    ) = <[Effect; 1]>::try_from(effects)
    else {
        panic!("expected OpenVault");
    };
    let result = open_vault(path, password, job).await;
    app.update(AppMessage::VaultOpened(ticket, result));
    app.update(AppMessage::Settings(SettingsMessage::DisconnectOnLock(
        true,
    )));
    app
}

/// A tab of `tool` given `messages`, then the workspace locked: the panes, and the tab
/// when the lock left it open.
async fn locked_after(tool: ToolId, messages: Vec<ToolMessage>) -> (ToolPanes, Option<TabId>) {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path()).await;
    app.update(AppMessage::Tools(ToolsMessage::Open {
        tool,
        title: "a tool".to_owned(),
        context: ToolContext::default(),
    }));
    let tab = app.active.expect("the tool's tab");
    let mut panes = ToolPanes::default();
    panes.sync(&app);
    for message in messages {
        let _ = panes.update(tab, message, None, &app);
        panes.report_unsaved(&mut app);
    }
    app.update(AppMessage::LockVault);
    assert!(app.is_locked());
    panes.sync(&app);
    let kept = app.tab(tab).map(|_| tab);
    (panes, kept)
}

fn paste(text: &str) -> Action {
    Action::Edit(Edit::Paste(Arc::new(text.to_owned())))
}

/// An untouched tab of `tool` closes; one given `messages` stays.
async fn kept_only_once_typed(tool: ToolId, messages: Vec<ToolMessage>) -> ToolPanes {
    assert!(
        locked_after(tool, Vec::new()).await.1.is_none(),
        "{tool:?}: nothing typed"
    );
    let (panes, kept) = locked_after(tool, messages).await;
    assert!(kept.is_some(), "{tool:?}: what was typed would be lost");
    panes
}

#[tokio::test]
async fn the_hosts_editor_keeps_an_entry_being_added() {
    let typed = ToolMessage::Hosts(hosts_editor_tool::HostsMessage::NewHostChanged(
        "db".to_owned(),
    ));
    kept_only_once_typed(ToolId::Hosts, vec![typed]).await;
}

#[tokio::test]
async fn the_hosts_editor_keeps_changes_not_written_to_the_file() {
    use hosts_editor_tool::HostsMessage;
    let bytes = b"10.0.0.1 db\n";
    let loaded = || {
        ToolMessage::Hosts(HostsMessage::Loaded(
            0,
            Ok(LoadedHosts {
                original: bytes.to_vec(),
                document: HostsDocument::parse(bytes),
                modified: None,
            }),
        ))
    };
    assert!(
        locked_after(ToolId::Hosts, vec![loaded()])
            .await
            .1
            .is_none(),
        "read and not changed"
    );
    let toggled = ToolMessage::Hosts(HostsMessage::ToggleEntry(0));
    let (_, kept) = locked_after(ToolId::Hosts, vec![loaded(), toggled]).await;
    assert!(kept.is_some());
}

#[tokio::test]
async fn the_command_library_keeps_a_command_being_written() {
    use command_library_tool::{CommandLibraryMessage, Field};
    let messages = vec![
        ToolMessage::CmdLib(CommandLibraryMessage::New),
        ToolMessage::CmdLib(CommandLibraryMessage::Field(
            Field::Title,
            "Ping".to_owned(),
        )),
    ];
    kept_only_once_typed(ToolId::CmdLib, messages).await;
    // The editor opened and left as it is holds nothing.
    let opened = vec![ToolMessage::CmdLib(CommandLibraryMessage::New)];
    assert!(locked_after(ToolId::CmdLib, opened).await.1.is_none());
}

#[tokio::test]
async fn the_command_library_keeps_a_runbook_being_written() {
    use command_library_runbooks::RunbookMessage;
    use command_library_tool::CommandLibraryMessage;
    let runbook = |message| ToolMessage::CmdLib(CommandLibraryMessage::Runbooks(message));
    let messages = vec![
        runbook(RunbookMessage::New),
        runbook(RunbookMessage::Name("Restart".to_owned())),
    ];
    kept_only_once_typed(ToolId::CmdLib, messages).await;
    let opened = vec![runbook(RunbookMessage::New)];
    assert!(locked_after(ToolId::CmdLib, opened).await.1.is_none());
}

#[tokio::test]
async fn the_dns_batch_keeps_a_list_typed() {
    let typed = ToolMessage::DnsBatch(dns_batch_tool::DnsBatchMessage::EditorAction(paste("db\n")));
    kept_only_once_typed(ToolId::DnsBatch, vec![typed]).await;
}

#[tokio::test]
async fn the_firewall_tester_keeps_hosts_typed() {
    let typed = ToolMessage::FwTest(firewall_tester_tool::FirewallTesterMessage::HostsAction(
        paste("db"),
    ));
    kept_only_once_typed(ToolId::FwTest, vec![typed]).await;
}

#[tokio::test]
async fn the_ssh_server_audit_keeps_a_list_of_servers_typed() {
    use sshserveraudit_tool::BatchMessage;
    let typed = ToolMessage::SshServerAudit(sshserveraudit_tool::SshServerAuditMessage::Batch(
        BatchMessage::Typed(paste("db:22")),
    ));
    kept_only_once_typed(ToolId::SshServerAudit, vec![typed]).await;
}

#[tokio::test]
async fn the_network_calculator_keeps_networks_typed() {
    let typed = ToolMessage::NetCalc(network_calculator_tool::NetCalcMessage::Networks(paste(
        "10.0.0.0/24",
    )));
    kept_only_once_typed(ToolId::NetworkCalculator, vec![typed]).await;
}

#[tokio::test]
async fn the_diff_keeps_either_text() {
    use diff_tool::DiffMessage;
    for typed in [
        DiffMessage::Original(paste("a")),
        DiffMessage::Modified(paste("b")),
    ] {
        kept_only_once_typed(ToolId::TextDiff, vec![ToolMessage::Diff(typed)]).await;
    }
}

#[tokio::test]
async fn the_json_formatter_keeps_its_text() {
    let typed = ToolMessage::Json(json_tool::JsonMessage::Input(paste("{}")));
    kept_only_once_typed(ToolId::JsonFormatter, vec![typed]).await;
}

#[tokio::test]
async fn the_regex_tester_keeps_its_test_text() {
    let typed = ToolMessage::Regex(regex_tool::RegexMessage::Test(paste("abc")));
    kept_only_once_typed(ToolId::RegexTester, vec![typed]).await;
}

#[tokio::test]
async fn the_text_case_converter_keeps_its_text() {
    let typed = ToolMessage::TextCase(text_case_tool::TextCaseMessage::Input(paste("abc")));
    kept_only_once_typed(ToolId::TextCase, vec![typed]).await;
}

#[tokio::test]
async fn the_base64_tool_keeps_its_text() {
    let typed = ToolMessage::Base64(base64_tool::Base64Message::Input(paste("abc")));
    kept_only_once_typed(ToolId::Base64, vec![typed]).await;
}

#[tokio::test]
async fn the_hash_tool_keeps_its_text() {
    let typed = ToolMessage::Hash(hash_tool::HashMessage::Input(paste("abc")));
    kept_only_once_typed(ToolId::Hash, vec![typed]).await;
}

#[tokio::test]
async fn the_url_tool_keeps_either_text() {
    use url_tool::UrlMessage;
    for typed in [
        UrlMessage::Decoded(paste("a b")),
        UrlMessage::Encoded(paste("a%20b")),
    ] {
        kept_only_once_typed(ToolId::UrlEncoder, vec![ToolMessage::Url(typed)]).await;
    }
}

#[tokio::test]
async fn the_cron_job_tool_keeps_a_crontab_typed() {
    let typed = ToolMessage::CronJob(cron_job_tool::CronJobMessage::Input(paste("* * * * * a")));
    kept_only_once_typed(ToolId::CronJob, vec![typed]).await;
}

#[tokio::test]
async fn the_hmac_key_keeps_nothing_open_and_is_wiped() {
    use hmac_tool::HmacMessage;
    let key = || ToolMessage::Hmac(HmacMessage::Key("top secret".to_owned()));
    assert!(
        locked_after(ToolId::Hmac, vec![key()]).await.1.is_none(),
        "a key alone"
    );
    let message = ToolMessage::Hmac(HmacMessage::Input(paste("abc")));
    let (panes, kept) = locked_after(ToolId::Hmac, vec![key(), message]).await;
    let Some(Pane::Hmac(pane)) = kept.and_then(|tab| panes.panes.get(&tab)).map(|s| &s.pane) else {
        panic!("the message keeps the tab");
    };
    assert!(!pane.holds_key());
    assert!(!pane.shows_code(), "computed with the key");
}

#[tokio::test]
async fn the_command_library_wipes_the_values_typed_behind_the_lock() {
    use command_library_tool::{CommandLibraryMessage, Field};
    let messages = vec![
        ToolMessage::CmdLib(CommandLibraryMessage::Param(
            "any".to_owned(),
            "password".to_owned(),
            "secret".to_owned(),
        )),
        ToolMessage::CmdLib(CommandLibraryMessage::New),
        ToolMessage::CmdLib(CommandLibraryMessage::Field(
            Field::Title,
            "Ping".to_owned(),
        )),
    ];
    let (panes, kept) = locked_after(ToolId::CmdLib, messages).await;
    let Some(Pane::CmdLib(pane)) = kept.and_then(|tab| panes.panes.get(&tab)).map(|s| &s.pane)
    else {
        panic!("the command being written keeps the tab");
    };
    assert!(!pane.holds_values());
}

#[tokio::test]
async fn the_regex_tester_keeps_a_pattern_alone() {
    let typed = ToolMessage::Regex(regex_tool::RegexMessage::Pattern("a+".to_owned()));
    kept_only_once_typed(ToolId::RegexTester, vec![typed]).await;
}

#[tokio::test]
async fn the_ssh_config_generator_keeps_its_fields() {
    let typed =
        ToolMessage::SshConfig(SshConfigMessage::Edited(SshField::User, "admin".to_owned()));
    kept_only_once_typed(ToolId::SshConfig, vec![typed]).await;
}

#[tokio::test]
async fn the_crontab_builder_keeps_an_expression_typed_by_hand() {
    let typed = ToolMessage::Crontab(crontab_tool::CrontabMessage::ManualEdited("99".to_owned()));
    kept_only_once_typed(ToolId::Crontab, vec![typed]).await;
}

#[tokio::test]
async fn the_authorized_keys_manager_keeps_options_typed() {
    use authorized_keys_tool::AuthorizedKeysMessage;
    let typed =
        ToolMessage::AuthorizedKeys(AuthorizedKeysMessage::OptionsEdited("no-pty".to_owned()));
    kept_only_once_typed(ToolId::AuthorizedKeys, vec![typed]).await;
}

#[tokio::test]
async fn a_session_s_host_a_tool_opens_on_is_not_typed() {
    for tool in [ToolId::FwTest, ToolId::DnsBatch, ToolId::SshConfig] {
        let dir = tempfile::tempdir().expect("dir");
        let mut app = app(dir.path()).await;
        app.update(AppMessage::Tools(ToolsMessage::Open {
            tool,
            title: "a tool".to_owned(),
            context: ToolContext::on_host("db.lab"),
        }));
        let tab = app.active.expect("the tool's tab");
        let mut panes = ToolPanes::default();
        panes.sync(&app);
        panes.report_unsaved(&mut app);
        app.update(AppMessage::LockVault);
        assert!(app.tab(tab).is_none(), "{tool:?}");
    }
}

#[tokio::test]
async fn quitting_behind_the_lock_counts_what_was_typed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path()).await;
    app.update(AppMessage::Tools(ToolsMessage::Open {
        tool: ToolId::Hash,
        title: "a tool".to_owned(),
        context: ToolContext::default(),
    }));
    let tab = app.active.expect("the tool's tab");
    app.set_tool_typed(tab, true);
    app.update(AppMessage::LockVault);
    let effects = app.update(AppMessage::WindowCloseRequested);
    assert!(effects.is_empty(), "{effects:?}");
    assert!(
        matches!(app.dialog, Some(Dialog::ConfirmExit { unsaved: 1, .. })),
        "{:?}",
        app.dialog
    );
}

#[tokio::test]
async fn the_save_dialog_answers_through_the_gate() {
    // No dialog of the system opens in a test: `save_file` is given a place.
    let gate = crate::file_dialog::save_gate();
    gate.set_locked(true);
    assert_eq!(FileDialog::new().save_file().await, Ok(None));
    assert!(gate.take_dropped());
    gate.set_locked(false);
    assert!(matches!(FileDialog::new().save_file().await, Ok(Some(_))));
    assert!(!gate.take_dropped());
}

#[test]
fn a_secret_of_another_tool_keeps_nothing_open() {
    // The JWT, SSH key and password tools never say they hold something typed.
    for tool in [ToolId::Jwt, ToolId::SshAudit, ToolId::Password] {
        assert!(!ToolPane::new(tool, None).typed(), "{tool:?}");
    }
}

fn answered(gate: &Arc<SaveGate>, path: &Path) -> Pick<std::path::PathBuf> {
    let path = path.to_owned();
    Arc::clone(gate).pass(Box::pin(async move { Ok(Some(path)) }))
}

#[tokio::test]
async fn a_tool_export_answered_behind_the_lock_writes_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("results.csv");
    let gate = Arc::new(SaveGate::default());
    gate.set_locked(true);
    let saved = file_export::save(answered(&gate, &path), "a,b".to_owned()).await;
    assert_eq!(saved, file_export::Saved::Cancelled);
    assert!(!path.exists() && gate.take_dropped());
    gate.set_locked(false);
    let saved = file_export::save(answered(&gate, &path), "a,b".to_owned()).await;
    assert_eq!(saved, file_export::Saved::Written);
    assert!(path.exists() && !gate.take_dropped());
}

#[tokio::test]
async fn a_sessions_export_answered_behind_the_lock_writes_nothing() {
    use crate::export_file;
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("sessions.json");
    let gate = Arc::new(SaveGate::default());
    gate.set_locked(true);
    let _ = export_file::save(answered(&gate, &path), "{}".to_owned(), 0).await;
    assert!(!path.exists() && gate.take_dropped());
    gate.set_locked(false);
    let _ = export_file::save(answered(&gate, &path), "{}".to_owned(), 0).await;
    assert!(path.exists());
}

#[tokio::test]
async fn a_dialog_cancelled_behind_the_lock_is_not_said_dropped() {
    let gate = Arc::new(SaveGate::default());
    gate.set_locked(true);
    let cancelled = Arc::clone(&gate).pass(Box::pin(async { Ok(None) }));
    assert_eq!(cancelled.await, Ok(None));
    assert!(!gate.take_dropped());
}
