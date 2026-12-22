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
use heimdall_ui::shell::{Message, ProfileTab, Shell};
use heimdall_ui::terminal_view::FONTS;
use iced::{Settings, Size, keyboard, mouse};

/// A window tall enough for the whole form.
const WINDOW: Size = Size::new(1200.0, 3000.0);

const CHOSEN: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";
/// Where the list is, left of "Refresh".
const LEFT_OF_REFRESH: f32 = 60.0;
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
            "SHA256:uNiVztksC... - ED25519 - work laptop".to_owned(),
            "SHA256:uNiVztksC... - ED25519 - (no comment)".to_owned(),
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
    assert_eq!(selected.label, "SHA256:uNiVztksC...");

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

const OTHER: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

#[test]
fn a_comment_cannot_make_one_key_pass_for_another() {
    let written_as_another = format!("x - ED25519 - {CHOSEN}");
    let second = |comment: &str| AgentKey {
        fingerprint: OTHER.to_owned(),
        ..key(comment)
    };
    let (entries, _) = choices(&[key("work"), second("work")], None);
    assert_ne!(entries[1].label, entries[2].label);
    assert_ne!(entries[1], entries[2]);

    let (entries, selected) = choices(&[key("x"), second(&written_as_another)], Some(OTHER));
    assert_eq!(
        entries[2].label,
        format!("SHA256:47DEQpj8H... - ED25519 - {written_as_another}")
    );
    assert_eq!(selected.label, "SHA256:47DEQpj8H... - ED25519");
    assert_eq!(
        selected, entries[2],
        "the chosen entry, though drawn shorter"
    );
    assert_ne!(selected, entries[1]);
}

#[test]
fn under_the_list_a_chosen_key_is_said_whole_and_said_missing_when_it_is() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    send(&mut shell, AppMessage::NewGateway);
    let generation = shell.app().agent_generation();
    send(
        &mut shell,
        AppMessage::AgentKeysListed(generation, vec![key("work\u{200b} laptop\nof mine")]),
    );
    assert_eq!(
        shell.app().agent_keys()[0].comment,
        "work laptop of mine",
        "nothing invisible, nothing on a line of its own"
    );
    send(
        &mut shell,
        AppMessage::ChooseAgentKey(Some(CHOSEN.to_owned())),
    );
    assert!(drawn(&shell, "work laptop of mine"));
    assert!(drawn(&shell, CHOSEN));
    assert!(!drawn(&shell, "Not loaded now"));

    send(
        &mut shell,
        AppMessage::ChooseAgentKey(Some(OTHER.to_owned())),
    );
    assert!(drawn(&shell, OTHER));
    assert!(drawn(&shell, "Not loaded now"));
    assert!(!drawn(&shell, "work laptop of mine"));
}

#[test]
fn ctrl_and_the_wheel_go_on_from_the_chosen_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    send(&mut shell, AppMessage::NewGateway);
    let generation = shell.app().agent_generation();
    let held = vec![
        key("first"),
        AgentKey {
            fingerprint: OTHER.to_owned(),
            ..key("second")
        },
    ];
    send(&mut shell, AppMessage::AgentKeysListed(generation, held));
    send(
        &mut shell,
        AppMessage::ChooseAgentKey(Some(CHOSEN.to_owned())),
    );
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    let mut ui = common::simulator(settings, WINDOW, shell.view());
    let refresh = ui.find("Refresh").expect("Refresh").bounds();
    ui.point_at(iced::Point::new(
        refresh.x - LEFT_OF_REFRESH,
        refresh.center_y(),
    ));
    let _ = ui.simulate([
        iced::Event::Keyboard(keyboard::Event::ModifiersChanged(
            keyboard::Modifiers::COMMAND,
        )),
        iced::Event::Mouse(mouse::Event::WheelScrolled {
            delta: mouse::ScrollDelta::Lines { x: 0.0, y: -1.0 },
        }),
    ]);
    let chosen: Vec<Option<String>> = ui
        .into_messages()
        .filter_map(|message| match message {
            Message::App(AppMessage::ChooseAgentKey(fingerprint)) => Some(fingerprint),
            _ => None,
        })
        .collect();
    assert_eq!(chosen, [Some(OTHER.to_owned())]);
}

#[test]
fn the_options_tab_warns_of_forwarding_beside_a_chosen_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    send(&mut shell, AppMessage::NewProfile);
    send(&mut shell, AppMessage::ChooseProtocol(DraftProtocol::Ssh));
    let _ = shell.update(Message::ProfileTab(ProfileTab::Options));
    let forward = |shell: &mut Shell, on| {
        send(
            shell,
            AppMessage::ProfileToggle {
                toggle: ProfileToggle::ForwardAgent,
                on,
            },
        );
    };
    assert!(!drawn(&shell, WARNING), "neither");
    forward(&mut shell, true);
    assert!(!drawn(&shell, WARNING), "any key");
    send(
        &mut shell,
        AppMessage::ChooseAgentKey(Some(CHOSEN.to_owned())),
    );
    assert!(drawn(&shell, WARNING), "both");
    forward(&mut shell, false);
    assert!(!drawn(&shell, WARNING), "no forwarding");

    // SFTP forwards no agent. Another protocol is a new draft, so both are set again: the
    // form draws no box for forwarding, but the draft takes it.
    send(&mut shell, AppMessage::ChooseProtocol(DraftProtocol::Sftp));
    forward(&mut shell, true);
    send(
        &mut shell,
        AppMessage::ChooseAgentKey(Some(CHOSEN.to_owned())),
    );
    let _ = shell.update(Message::ProfileTab(ProfileTab::Options));
    assert!(!drawn(&shell, WARNING), "SFTP");
}

#[test]
fn under_the_list_a_comment_written_as_a_fingerprint_comes_after_the_true_one() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    send(&mut shell, AppMessage::NewGateway);
    let generation = shell.app().agent_generation();
    send(
        &mut shell,
        AppMessage::AgentKeysListed(generation, vec![key(OTHER)]),
    );
    send(
        &mut shell,
        AppMessage::ChooseAgentKey(Some(CHOSEN.to_owned())),
    );
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    let mut ui = common::simulator(settings, WINDOW, shell.view());
    let fingerprint = ui.find(CHOSEN).expect("the fingerprint").bounds();
    let comment = ui.find(OTHER).expect("the comment").bounds();
    assert!(
        fingerprint.y < comment.y,
        "{fingerprint:?} over {comment:?}"
    );
}

#[test]
fn an_ecdsa_key_is_said_with_its_curve() {
    for curve in ["256", "384", "521"] {
        let held = AgentKey {
            key_type: format!("ecdsa-sha2-nistp{curve}"),
            ..key("work")
        };
        let (_, selected) = choices(&[held], Some(CHOSEN));
        assert_eq!(
            selected.label,
            format!("SHA256:uNiVztksC... - ECDSA-{curve}")
        );
    }
}
