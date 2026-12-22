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

//! The status bar in the application's smallest usual window, in each language, with the
//! application's font: its right keeps its width, its left takes what remains. The language
//! is the process's, hence one test in a file of its own.

mod common;

use std::collections::HashMap;
use std::path::Path;

use heimdall_app::{
    App, AppConfig, BroadcastMessage, Message as AppMessage, Notice, SessionStatus,
    SystemCredentials,
};
use heimdall_core::settings::Language;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::shell::{Message, Shell, tunnels_toggle_id};
use heimdall_ui::status_bar::{count_text, scope_label, status_text};
use heimdall_ui::terminal_view::FONTS;
use heimdall_ui::tokens::font_size;
use iced::{Font, Pixels, Rectangle, Settings, Size, mouse};

/// The window the bar must fit in.
const WINDOW: Size = Size::new(800.0, 600.0);
/// A window wide enough for every text to take its natural width.
const WIDE_WINDOW: Size = Size::new(2400.0, 600.0);
/// The application's font, as its window sets it.
#[cfg(windows)]
const UI_FONT: Font = Font::with_name("Segoe UI");
#[cfg(not(windows))]
const UI_FONT: Font = Font::with_name("Fira Sans");
/// Height of one line of caption text.
const LINE: f32 = font_size::CAPTION * 1.3;
/// Widest the hint's text stays once it gave its room away: less than a letter and "...".
const NO_HINT: f32 = 16.0;
/// Most lines a notice takes.
const NOTICE_LINES: f32 = 10.0;
/// Lines a notice of about 500 characters is past, and under the most.
const LONG_NOTICE_LINES: f32 = 3.0;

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

fn simulator(shell: &Shell, size: Size) -> common::Drawn<'_> {
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        default_font: UI_FONT,
        default_text_size: Pixels(font_size::BODY),
        ..Settings::default()
    };
    common::simulator(settings, size, shell.view())
}

/// Whether the window looks otherwise once the pointer rests on `at`: a tooltip shown.
fn hovering_shows_something(shell: &Shell, at: iced::Point, dir: &Path, name: &str) -> bool {
    let theme = iced::Theme::Dark;
    let picture = dir.join(name);
    let mut ui = simulator(shell, WINDOW);
    let written = ui
        .snapshot(&theme)
        .expect("drawn")
        .matches_image(&picture)
        .expect("written");
    assert!(written);
    ui.point_at(at);
    ui.simulate([iced::Event::Mouse(mouse::Event::CursorMoved {
        position: at,
    })]);
    !ui.snapshot(&theme)
        .expect("drawn")
        .matches_image(&picture)
        .expect("compared")
}

/// The right of the bar keeps its words whole, on one line, inside the window, and
/// `message` stops before it.
fn check_right(shell: &Shell, language: Language, message: Rectangle) {
    let tunnels =
        heimdall_ui::i18n::LOADER.get_args("ui-tunnels-count", HashMap::from([("count", 0)]));
    let targets = shell.app().broadcast_target_count();
    let labels = [
        scope_label(shell.app().settings().broadcast_scope, targets),
        count_text(0, 0, false),
        tunnels,
    ];
    let natural: Vec<f32> = {
        let mut ui = simulator(shell, WIDE_WINDOW);
        labels
            .iter()
            .map(|label| common::last_bounds(&mut ui, label).width)
            .collect()
    };
    let mut ui = simulator(shell, WINDOW);
    for (label, natural) in labels.iter().zip(natural) {
        let text = common::last_bounds(&mut ui, label);
        assert!(
            text.width >= natural - 0.5 && text.height <= LINE + 0.5,
            "{language:?} {label}: whole on one line, {text:?} for {natural}"
        );
        assert!(
            text.x + text.width <= WINDOW.width,
            "{language:?} {label}: {text:?} inside the window"
        );
    }
    let first = ui.find(tunnels_toggle_id()).expect("the tunnels").bounds();
    assert!(
        message.x + message.width <= first.x,
        "{language:?}: {message:?} does not reach {first:?}"
    );
}

#[test]
fn the_right_of_the_bar_never_wraps_and_the_message_takes_the_rest() {
    let dir = tempfile::tempdir().expect("dir");
    // Words to wrap, then one word longer than any line: past the most lines in every
    // language.
    let long = format!("{}{}", "a long value ".repeat(120), "x".repeat(300));
    // About 500 characters once said.
    let whole = "a long value ".repeat(36);

    for language in [Language::French, Language::English, Language::Spanish] {
        heimdall_ui::i18n::apply(Some(language));
        let folder = tempfile::tempdir_in(dir.path()).expect("dir");
        let mut shell = shell(folder.path());

        let rest = status_text(&SessionStatus::Ready, None, 0);
        let message = common::last_bounds(&mut simulator(&shell, WINDOW), &rest);
        assert!(
            message.height <= LINE + 0.5,
            "{language:?}: one line at rest, {message:?}"
        );
        check_right(&shell, language, message);

        let said = status_text(
            &SessionStatus::Ready,
            Some(&Notice::Copied(long.clone())),
            0,
        );
        // Each broadcast scope in turn, each with its own words.
        for turn in 0..3 {
            // Told anew each time: the change of scope takes the notice's place.
            let _ = shell.update(Message::App(AppMessage::CopyValue(long.clone())));
            let message = common::last_bounds(&mut simulator(&shell, WINDOW), &said);
            assert!(
                message.height > (NOTICE_LINES - 0.5) * LINE
                    && message.height <= NOTICE_LINES * LINE + 0.5,
                "{language:?}: a notice wraps on ten lines at most, {message:?}"
            );
            check_right(&shell, language, message);
            let hint = heimdall_ui::i18n::LOADER.get("ui-shortcuts-hint");
            let hint = common::last_bounds(&mut simulator(&shell, WINDOW), &hint);
            assert!(
                hint.width < NO_HINT && hint.height <= LINE + 0.5,
                "{language:?}: the hint gives way before the notice, {hint:?}"
            );
            assert!(
                hovering_shows_something(
                    &shell,
                    message.center(),
                    folder.path(),
                    &format!("hover-{turn}.png")
                ),
                "{language:?}: the whole notice in a tooltip"
            );
            let _ = shell.update(Message::App(AppMessage::Broadcast(BroadcastMessage::Scope)));
        }

        // A notice of about 500 characters is drawn whole: more than a few lines, fewer
        // than the most, so none of it is cut.
        let _ = shell.update(Message::App(AppMessage::CopyValue(whole.clone())));
        let said = status_text(
            &SessionStatus::Ready,
            Some(&Notice::Copied(whole.clone())),
            0,
        );
        let message = common::last_bounds(&mut simulator(&shell, WINDOW), &said);
        assert!(
            message.height > LONG_NOTICE_LINES * LINE + 0.5
                && message.height < (NOTICE_LINES - 0.5) * LINE,
            "{language:?}: {} characters drawn whole, {message:?}",
            said.chars().count()
        );
        check_right(&shell, language, message);
    }
}
