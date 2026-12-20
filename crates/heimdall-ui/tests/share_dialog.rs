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

//! The dialog shown once a share runs, in French, in the width of a message card: its
//! buttons stay inside it.
//!
//! The texts are one loader for the whole process: this file, its own process, switches it
//! to French and holds the only test that does.

mod common;

use std::path::Path;
use std::time::Duration;

use heimdall_core::settings::Language;
use heimdall_ui::shell::Message;
use heimdall_ui::terminal_view::FONTS;
use iced::widget::container;
use iced::{Element, Settings, Size};

/// The width of a message card in the window.
const CARD_WIDTH: f32 = 460.0;

/// The padding of a message card on each side.
const CARD_PADDING: f32 = 20.0;

/// The height of the window the card is drawn in: room for the dialog wrapped.
const WINDOW_HEIGHT: f32 = 600.0;

/// How far from the card's right edge the main button may start, at most: it is at the
/// right, not lost to the left.
const MAIN_BUTTON_REACH: f32 = 20.0;

/// How long a share lasts, in this test.
const LIFETIME: Duration = Duration::from_mins(30);

fn settings() -> Settings {
    Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    }
}

/// The dialog in a card as wide as the window gives it.
fn card<'a>() -> Element<'a, Message> {
    container(heimdall_ui::share_view::started_for(
        Path::new(r"C:\Users\Someone\Documents"),
        "127.0.0.1:8080",
        LIFETIME,
    ))
    .padding(CARD_PADDING)
    .width(CARD_WIDTH)
    .into()
}

#[test]
fn the_buttons_of_the_started_dialog_stay_inside_its_card_in_french() {
    heimdall_ui::i18n::apply(Some(Language::French));
    let mut ui = common::simulator(settings(), Size::new(CARD_WIDTH, WINDOW_HEIGHT), card());
    for label in [
        "Copier l'URL",
        "Copier la commande curl",
        "Arrêter le partage",
        "Fermer",
    ] {
        let bounds = ui.find(label).expect(label).bounds();
        assert!(bounds.width > 0.0, "{label} has room: {bounds:?}");
        assert!(
            bounds.x >= CARD_PADDING - 0.5
                && bounds.x + bounds.width <= CARD_WIDTH - CARD_PADDING + 0.5,
            "{label} inside the card: {bounds:?}"
        );
    }
    let close = ui.find("Fermer").expect("Fermer").bounds();
    for label in [
        "Copier l'URL",
        "Copier la commande curl",
        "Arrêter le partage",
    ] {
        let bounds = ui.find(label).expect(label).bounds();
        assert!(
            (bounds.height - close.height).abs() < 1.0,
            "{label} on one line like Fermer: {bounds:?} against {close:?}"
        );
    }
    let copy = ui.find("Copier l'URL").expect("copy").bounds();
    assert!(
        close.x + close.width > CARD_WIDTH - 2.0 * CARD_PADDING - MAIN_BUTTON_REACH,
        "the main button stays at the right: {close:?}"
    );
    assert!(
        copy.y <= close.y,
        "the buttons wrap downwards, never upwards"
    );
}
