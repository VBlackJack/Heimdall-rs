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

//! The "Agent key" list drawn headless: its entries, and what the form says of a chosen key.

mod common;

use std::path::Path;

use heimdall_app::profile_draft::{DraftProtocol, ProfileToggle};
use heimdall_app::{App, AppConfig, Message as AppMessage, SystemCredentials};
use heimdall_ssh::{AgentKey, AgentSource};
use heimdall_term::GridSize;
use heimdall_ui::agent_key_view::choices;
use heimdall_ui::shell::{Message, Shell};
use heimdall_ui::terminal_view::FONTS;
use iced::{Settings, Size};

/// A window tall enough for the whole form.
const WINDOW: Size = Size::new(1200.0, 3000.0);

const CHOSEN: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";
const HINT: &str = "This is the only agent key offered to the server. If it is not loaded in the \
                    agent, the connection is refused.";
const WARNING: &str = "Agent forwarding is on: the remote host can still use every key of the \
                       agent, not only the chosen one.";

fn shell(dir: &Path) -> Shell {
    Shell::with_app(App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    }))
}

fn send(shell: &mut Shell, message: AppMessage) {
    let _ = shell.update(Message::App(message));
}

fn drawn(shell: &Shell, said: &str) -> bool {
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    common::simulator(settings, WINDOW, shell.view())
        .find(said)
        .is_ok()
}

fn key(comment: &str) -> AgentKey {
    AgentKey {
        comment: comment.to_owned(),
        key_type: "ssh-ed25519".to_owned(),
        fingerprint: CHOSEN.to_owned(),
    }
}

#[test]
fn the_list_offers_any_key_then_each_key_held_as_the_csharp_names_them() {
    let (entries, selected) = choices(&[key("work laptop"), key(" ")], None);
    let said: Vec<&str> = entries.iter().map(|entry| entry.label.as_str()).collect();
    assert_eq!(
        said,
        [
            "Any key (default)".to_owned(),
            format!("work laptop - ssh-ed25519 - {CHOSEN}"),
            format!("(no comment) - ssh-ed25519 - {CHOSEN}"),
        ]
    );
    assert_eq!(selected.fingerprint, None);
}

#[test]
fn a_chosen_key_no_agent_holds_stays_listed_selected_and_said_missing() {
    let (entries, selected) = choices(&[], Some(CHOSEN));
    assert_eq!(entries.len(), 2);
    assert_eq!(selected, entries[1]);
    assert_eq!(selected.fingerprint.as_deref(), Some(CHOSEN));
    assert_eq!(selected.label, format!("Not loaded now: {CHOSEN}"));

    let (entries, selected) = choices(&[key("work")], Some(CHOSEN));
    assert_eq!(entries.len(), 2, "not listed twice once held");
    assert_eq!(selected, entries[1]);
}

#[test]
fn the_ssh_form_warns_of_forwarding_only_while_a_key_is_chosen() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    send(&mut shell, AppMessage::NewProfile);
    send(&mut shell, AppMessage::ChooseProtocol(DraftProtocol::Ssh));
    assert!(drawn(&shell, "Agent key"));
    assert!(drawn(&shell, "Refresh"));
    send(
        &mut shell,
        AppMessage::ProfileToggle {
            toggle: ProfileToggle::ForwardAgent,
            on: true,
        },
    );
    assert!(!drawn(&shell, HINT), "any key: nothing to say");
    assert!(!drawn(&shell, WARNING));

    send(
        &mut shell,
        AppMessage::ChooseAgentKey(Some(CHOSEN.to_owned())),
    );
    assert!(drawn(&shell, HINT));
    assert!(drawn(&shell, WARNING));

    send(
        &mut shell,
        AppMessage::ProfileToggle {
            toggle: ProfileToggle::ForwardAgent,
            on: false,
        },
    );
    assert!(drawn(&shell, HINT));
    assert!(!drawn(&shell, WARNING));
}

#[test]
fn the_gateway_dialog_has_the_list_and_an_rdp_form_has_not() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    send(&mut shell, AppMessage::NewGateway);
    assert!(drawn(&shell, "SSH Agent Key"));
    send(
        &mut shell,
        AppMessage::ChooseAgentKey(Some(CHOSEN.to_owned())),
    );
    assert!(drawn(&shell, HINT));

    send(&mut shell, AppMessage::DismissDialog);
    send(&mut shell, AppMessage::NewProfile);
    send(&mut shell, AppMessage::ChooseProtocol(DraftProtocol::Rdp));
    assert!(!drawn(&shell, "Agent key"));
}
