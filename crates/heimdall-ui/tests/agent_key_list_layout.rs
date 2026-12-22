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

//! The "Agent key" list in the gateway dialog, the narrowest place it is drawn, at the
//! smallest window and with the application's font: closed, one line; under it, the chosen
//! key wrapped.
//!
//! The texts are one loader for the whole process: this file, its own process, holds the
//! only test that switches language here.

mod common;

use std::path::Path;

use heimdall_app::{App, AppConfig, Message as AppMessage, SystemCredentials};
use heimdall_core::settings::Language;
use heimdall_ssh::{AgentKey, AgentSource};
use heimdall_term::GridSize;
use heimdall_ui::agent_key_view::choices;
use heimdall_ui::shell::{Message, Shell};
use heimdall_ui::terminal_view::FONTS;
use iced::advanced::text::{self, Paragraph as _};
use iced::{Font, Pixels, Settings, Size};

/// The application's smallest window.
const WINDOW: Size = Size::new(800.0, 600.0);

/// The application's font and body size.
#[cfg(windows)]
const UI_FONT: Font = Font::with_name("Segoe UI");
#[cfg(not(windows))]
const UI_FONT: Font = Font::with_name("Fira Sans");
const BODY: f32 = 13.0;

/// Across a button or a closed list, on each side of its text.
const SIDE_PADDING: f32 = 10.0;
/// Between the list and "Refresh".
const ROW_SPACING: f32 = 8.0;
/// What the text of the closed list has in the gateway dialog, about.
const ROOM: std::ops::Range<f32> = 250.0..320.0;
/// Higher than one line of the small text under the list.
const MORE_THAN_ONE_LINE: f32 = 20.0;

/// Wide characters after the prefix: the widest a short fingerprint gets.
const FINGERPRINT: &str = "SHA256:WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW";
const ABSENT: &str = "SHA256:MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM";

/// Each type an agent gives, and one it may come to give.
const KEY_TYPES: [&str; 9] = [
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-a-type-to-come@example.com",
];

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

fn simulator(shell: &Shell) -> common::Drawn<'_> {
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        default_font: UI_FONT,
        default_text_size: Pixels(BODY),
        ..Settings::default()
    };
    common::simulator(settings, WINDOW, shell.view())
}

/// Lines `said` takes in `room`, wrapped as the closed list wraps its text.
fn lines(said: &str, room: f32) -> f32 {
    let line_height = text::LineHeight::default();
    let paragraph = <iced::Renderer as text::Renderer>::Paragraph::with_text(text::Text {
        content: said,
        bounds: Size::new(room, f32::INFINITY),
        size: Pixels(BODY),
        line_height,
        font: UI_FONT,
        align_x: text::Alignment::Default,
        align_y: iced::alignment::Vertical::Top,
        shaping: text::Shaping::default(),
        wrapping: text::Wrapping::default(),
    });
    paragraph.min_bounds().height / f32::from(line_height.to_absolute(Pixels(BODY)))
}

#[test]
fn closed_the_list_says_its_key_on_one_line_and_under_it_the_whole_is_wrapped() {
    let comment = "c".repeat(200);
    let keys: Vec<AgentKey> = KEY_TYPES
        .iter()
        .enumerate()
        .map(|(index, kind)| AgentKey {
            comment: comment.clone(),
            key_type: (*kind).to_owned(),
            fingerprint: format!("{FINGERPRINT}{index}"),
        })
        .collect();
    for (language, label, refresh) in [
        (Language::English, "SSH Agent Key", "Refresh"),
        (Language::French, "Clé d'agent SSH", "Actualiser"),
        (Language::Spanish, "Clave del agente SSH", "Actualizar"),
    ] {
        heimdall_ui::i18n::apply(Some(language));
        let dir = tempfile::tempdir().expect("dir");
        let mut shell = shell(dir.path());
        let _ = shell.update(Message::App(AppMessage::NewGateway));
        let generation = shell.app().agent_generation();
        let _ = shell.update(Message::App(AppMessage::AgentKeysListed(
            generation,
            keys.clone(),
        )));
        let _ = shell.update(Message::App(AppMessage::ChooseAgentKey(Some(
            keys[0].fingerprint.clone(),
        ))));

        let mut ui = simulator(&shell);
        let left = ui.find(label).expect(label).bounds().x;
        let button = ui.find(refresh).expect(refresh).bounds();
        let list = button.x - SIDE_PADDING - ROW_SPACING - left;
        // The arrow, as large as the text, is drawn over the end of the room.
        let room = list - 2.0 * SIDE_PADDING - BODY;
        assert!(ROOM.contains(&room), "{language:?}: {room}");

        let held = keys.iter().map(|key| key.fingerprint.as_str());
        for chosen in held.chain([ABSENT]).map(Some).chain([None]) {
            let said = choices(&keys, chosen).1.label;
            let taken = lines(&said, room);
            assert!(
                taken < 1.5,
                "{language:?}: {said:?} takes {taken} lines of {room}"
            );
        }

        let under = ui
            .find(comment.as_str())
            .expect("the whole comment")
            .bounds();
        assert!(under.height > MORE_THAN_ONE_LINE, "{language:?}: {under:?}");
        assert!(
            under.x + under.width <= button.x + button.width + SIDE_PADDING + 0.5,
            "{language:?}: {under:?} beside {button:?}"
        );
    }
}
