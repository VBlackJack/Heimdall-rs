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

//! What the screens that widen trust show: nothing under the scroll bar, and the sentence of
//! an authority. In its own file, its own process: these tests switch the language, and each
//! holds the turn to render while it does.

mod common;

use heimdall_app::{
    App, AppConfig, Dialog, HostKeysMessage, HostKeysPreview, Message, SettingsMessage,
    SystemCredentials, TrustedKeysMessage,
};
use heimdall_core::settings::Language;
use heimdall_ssh::{AgentSource, PolicyEntry, RuleKind};
use heimdall_term::GridSize;
use heimdall_ui::hostkeys_view::preview;
use heimdall_ui::i18n::apply;
use heimdall_ui::terminal_view::FONTS;
use heimdall_ui::trusted_keys_view::remove_rule_question;
use iced::{Font, Pixels, Rectangle, Settings, Size};
use iced_test::selector::Candidate;

const WINDOW: Size = Size::new(800.0, 600.0);
/// The scroll bar's width, `styles::SCROLLBAR_WIDTH`.
const BAR: f32 = 12.0;
/// The C# body size, the application's default text size.
const BODY: f32 = 13.0;
/// The application's font family.
const FAMILY: &str = if cfg!(windows) {
    "Segoe UI"
} else {
    "Fira Sans"
};

/// The application's fonts and default size.
fn settings() -> Settings {
    Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        default_font: Font::with_name(FAMILY),
        default_text_size: Pixels(BODY),
        ..Settings::default()
    }
}

/// A key fixture's `type base64` part.
fn key() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../heimdall-ssh/tests/fixtures/hostkeys/host-ed25519.pub");
    std::fs::read_to_string(path)
        .expect("fixture")
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The preview of a `known_hosts` file holding `text`.
fn read(text: String) -> HostKeysPreview {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: SystemCredentials::memory(),
    });
    app.update(Message::Settings(SettingsMessage::TrustedKeys(
        TrustedKeysMessage::Import(HostKeysMessage::Read(Ok(text))),
    )));
    let Some(Dialog::HostKeysPreview(shown)) = app.dialog else {
        panic!("not the preview: {:?}", app.dialog);
    };
    *shown
}

/// The bounds of the first text starting with `start`.
fn text_of(ui: &mut common::Drawn<'_>, start: &str) -> Rectangle {
    let mut found = None;
    // Never selected: every candidate is seen, and the search fails at the end.
    let _ = ui.find(|candidate: Candidate<'_>| -> Option<()> {
        if let Candidate::Text {
            bounds, content, ..
        } = candidate
            && found.is_none()
            && content.starts_with(start)
        {
            found = Some(bounds);
        }
        None
    });
    found.unwrap_or_else(|| panic!("{start} is drawn"))
}

/// The right edge of the scrolled view.
fn scrolled_right(ui: &mut common::Drawn<'_>) -> f32 {
    let mut found = Vec::new();
    let _ = ui.find(|candidate: Candidate<'_>| -> Option<()> {
        if let Candidate::Scrollable { bounds, .. } = candidate {
            found.push(bounds.x + bounds.width);
        }
        None
    });
    assert_eq!(found.len(), 1, "one scrolled view: {found:?}");
    found[0]
}

/// That the text starting with `start` ends left of the scroll bar.
fn clear_of_the_bar(ui: &mut common::Drawn<'_>, start: &str) -> Rectangle {
    let edge = scrolled_right(ui);
    let text = text_of(ui, start);
    let right = text.x + text.width;
    assert!(
        right <= edge - BAR,
        "{start}: ends at {right}, under the bar of a view ending at {edge}"
    );
    text
}

#[test]
fn no_line_of_the_import_preview_runs_under_its_scroll_bar() {
    let _turn = common::render_turn();
    let key = key();
    // One word wider than the window several times over.
    let long = "a".repeat(400);
    let shown = read(format!(
        "@cert-authority {long}.lab {key}\nweb.lab {key}\n{long}* {key}\n"
    ));
    for (language, rule, header, diagnostic) in [
        (
            Language::English,
            "Certificate authority for",
            "Notes",
            "Unsupported host pattern on line 3",
        ),
        (
            Language::French,
            "Autorité de certification",
            "Notes",
            "Motif d'hôte non pris en charge ligne 3",
        ),
    ] {
        apply(Some(language));
        let mut ui = common::simulator(settings(), WINDOW, preview(&shown, WINDOW.height));
        clear_of_the_bar(&mut ui, rule);
        clear_of_the_bar(&mut ui, header);
        let left_out = clear_of_the_bar(&mut ui, diagnostic);
        // Split inside the word: wrapped between words only, it takes two lines and runs on.
        assert!(left_out.height > 3.0 * BODY * 1.3, "{left_out:?}");
    }
    apply(Some(Language::English));
}

#[test]
fn the_removal_question_keeps_its_list_clear_of_the_scroll_bar() {
    let _turn = common::render_turn();
    let rule = PolicyEntry {
        kind: RuleKind::CertAuthority,
        patterns: "a".repeat(400),
        algorithm: Some("ssh-ed25519".to_owned()),
        fingerprint: "SHA256:abc".to_owned(),
    };
    for (language, intro) in [
        (Language::English, "It vouches for these servers"),
        (Language::French, ""),
    ] {
        apply(Some(language));
        let mut ui = common::simulator(settings(), WINDOW, remove_rule_question(&rule, false, &[]));
        if !intro.is_empty() {
            clear_of_the_bar(&mut ui, intro);
        }
        clear_of_the_bar(&mut ui, "aaaa");
    }
    apply(Some(Language::English));
}

#[test]
fn the_warning_of_an_authority_says_what_ticking_it_accepts_and_names_the_servers_last() {
    let _turn = common::render_turn();
    let key = key();
    let hashed = "|1|BCGj42NTgv14xqQHmJXYVzCuooc=|TpFdR3Oe3vKiEzA7t0XPQT3r1sY=";
    for (language, start, end, every, hidden) in [
        (
            Language::English,
            "If you tick this, Heimdall accepts any server named here that this key signed, even if the server's own key changed. Compare the fingerprint with the one your administrator gave you. Servers named: ",
            ".",
            "every server (*)",
            "one server, its name is hidden in the file",
        ),
        (
            Language::French,
            "Si vous cochez ceci, Heimdall acceptera tout serveur nommé ici que cette clé a signé, même si la clé propre du serveur a changé. Comparez l'empreinte avec celle que votre administrateur vous a donnée. Serveurs nommés : ",
            ".",
            "",
            "",
        ),
        (
            Language::Spanish,
            "Si marca esto, Heimdall aceptará cualquier servidor indicado aquí que esta clave haya firmado, aunque la clave propia del servidor haya cambiado. Compare la huella con la que le dio su administrador. Servidores indicados: ",
            ".",
            "",
            "",
        ),
    ] {
        apply(Some(language));
        for patterns in ["*", "*,!bad.example", "*.lab,*", hashed] {
            let named = match patterns {
                "*" => every.to_owned(),
                _ if patterns == hashed => hidden.to_owned(),
                _ => patterns.to_owned(),
            };
            // Another language's words for these two are read from the application.
            let named = if named.is_empty() {
                heimdall_ui::trusted_keys_view::servers_text(patterns)
            } else {
                named
            };
            let shown = read(format!("@cert-authority {patterns} {key}\n"));
            let mut ui = common::simulator(settings(), WINDOW, preview(&shown, WINDOW.height));
            let said = format!("{start}{named}{end}");
            ui.find(said.as_str()).unwrap_or_else(|_| panic!("{said}"));
        }
    }
    apply(Some(Language::English));
}
