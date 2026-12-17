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

//! The SSH Server Audit tool drawn headless: its empty state, a graded report with the
//! banner of a hostile server written out, its buttons, and its failure sentence.
//!
//! Strings are the fallback language's (English): the tests never select a language.

mod common;

use std::path::Path;

use heimdall_app::tools::ToolId;
use heimdall_app::{App, AppConfig, Message as AppMessage};
use heimdall_core::tools::ssh_server_audit::{KexInitSnapshot, evaluate};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::shell::{Message, Shell};
use heimdall_ui::terminal_view::FONTS;
use heimdall_ui::tools::{SshServerAuditFailure, SshServerAuditMessage, ToolMessage};
use iced::{Settings, Size};

/// Size of the simulated window, in logical pixels.
const WINDOW: Size = Size::new(1200.0, 900.0);

/// The run the first audit of a tool has.
const FIRST_RUN: u64 = 1;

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
    // The SSH server audit is in the Audit pack, off on a fresh install.
    let _ = app.update(AppMessage::Settings(
        heimdall_app::SettingsMessage::ToolPack(heimdall_core::tool_packs::ToolPack::Audit, true),
    ));
    app
}

fn simulator(shell: &Shell) -> common::Drawn<'_> {
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    common::simulator(settings, WINDOW, shell.view())
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|n| (*n).to_owned()).collect()
}

fn snapshot(banner: &str) -> KexInitSnapshot {
    KexInitSnapshot {
        host: "srv.corp".to_owned(),
        port: 22,
        server_banner: banner.to_owned(),
        key_exchange: names(&[
            "mlkem768x25519-sha256",
            "curve25519-sha256",
            "kex-strict-s-v00@openssh.com",
        ]),
        host_keys: names(&["ssh-ed25519"]),
        encryption_c2s: names(&["aes256-gcm@openssh.com", "aes128-cbc"]),
        encryption_s2c: names(&["aes256-gcm@openssh.com", "aes128-cbc"]),
        mac_c2s: names(&["hmac-sha2-512-etm@openssh.com"]),
        mac_s2c: names(&["hmac-sha2-512-etm@openssh.com"]),
        compression_c2s: names(&["none"]),
        compression_s2c: names(&["none"]),
    }
}

fn send(shell: &mut Shell, tab: heimdall_app::TabId, message: SshServerAuditMessage) {
    let _ = shell.update(Message::Tool(tab, ToolMessage::SshServerAudit(message)));
}

#[test]
fn the_tool_is_listed_and_opens_on_its_empty_state() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = Shell::with_app(app(dir.path()));
    let _ = shell.update(Message::OpenTool(ToolId::SshServerAudit));
    assert_eq!(ToolId::SshServerAudit.code(), "SSHSERVERAUDIT");
    assert!(ToolId::SshServerAudit.is_network());
    let mut ui = simulator(&shell);
    ui.find("Enter a host and port to audit the algorithms its SSH server offers")
        .expect("empty state");
    ui.find("Audit").expect("the button");
}

#[test]
fn a_report_shows_its_grade_findings_algorithms_and_buttons() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = Shell::with_app(app(dir.path()));
    let _ = shell.update(Message::OpenTool(ToolId::SshServerAudit));
    let tab = shell.app().tabs[0].id;
    send(
        &mut shell,
        tab,
        SshServerAuditMessage::HostChanged("srv.corp".to_owned()),
    );
    send(&mut shell, tab, SshServerAuditMessage::Audit);
    // A banner with an escape sequence and a line break, as a hostile server may send.
    let report = evaluate(&snapshot("SSH-2.0-x\\u{001B}[2J"));
    send(
        &mut shell,
        tab,
        SshServerAuditMessage::Finished(FIRST_RUN, Ok(Box::new(report))),
    );
    {
        let mut ui = simulator(&shell);
        ui.find("Grade: B").expect("CBC is weak: a B");
        ui.find("ANSSI / SecNumCloud: FAIL").expect("badge");
        ui.find("Post-quantum KEX: yes").expect("badge");
        ui.find("Strict KEX: yes").expect("badge");
        ui.find("srv.corp:22 - SSH-2.0-x\\u{001B}[2J")
            .expect("the banner as the server said it, written out");
        ui.find("Hybrid post-quantum key exchange is advertised.")
            .expect("finding");
        ui.find("1 weak or deprecated algorithm advertised (CBC ciphers, non-EtM/short MACs, or pre-auth zlib).")
            .expect("a count worded by its number");
        ui.find("aes128-cbc").expect("algorithm");
        ui.find("CBC mode deprecated; prefer AEAD or CTR")
            .expect("note");
        ui.find("Copy report").expect("button");
        ui.find("Export HTML").expect("button");
        ui.find("Export CSV").expect("button");
        ui.find("Copy sshd_config drop-in").expect("button");
    }
}

#[test]
fn a_failed_probe_says_its_kind_and_nothing_else() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = Shell::with_app(app(dir.path()));
    let _ = shell.update(Message::OpenTool(ToolId::SshServerAudit));
    let tab = shell.app().tabs[0].id;
    send(
        &mut shell,
        tab,
        SshServerAuditMessage::HostChanged("srv.corp".to_owned()),
    );
    send(&mut shell, tab, SshServerAuditMessage::Audit);
    send(
        &mut shell,
        tab,
        SshServerAuditMessage::Finished(FIRST_RUN, Err(SshServerAuditFailure::Connect)),
    );
    let mut ui = simulator(&shell);
    ui.find("The connection could not be opened")
        .expect("the sentence of the kind");
    assert!(
        ui.find("Enter a host and port to audit the algorithms its SSH server offers")
            .is_err(),
        "an error is not an empty state"
    );
}
