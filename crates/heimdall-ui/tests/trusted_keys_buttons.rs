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

//! The buttons of the trusted keys tables in the application's smallest usual window, in
//! each language, with the application's font: the language is the process's, hence one
//! test in a file of its own.

mod common;

use std::path::Path;

use heimdall_app::{App, AppConfig, SystemCredentials};
use heimdall_core::settings::Language;
use heimdall_ssh::{AgentSource, KnownHosts, PublicKey};
use heimdall_term::GridSize;
use heimdall_ui::floating_view::MIN_WINDOW_SIZE;
use heimdall_ui::settings_rows::SettingsSection;
use heimdall_ui::shell::{Message, Shell};
use heimdall_ui::terminal_view::FONTS;
use heimdall_ui::tokens::font_size;
use heimdall_ui::trusted_keys_view::{TrustedList, table_id};
use iced::{Font, Pixels, Rectangle, Settings, Size};
use iced_test::selector::Candidate;

/// The window the buttons must fit in.
const WINDOW: Size = Size::new(800.0, 600.0);
/// A window wide enough for every text to take its natural width.
const WIDE_WINDOW: Size = Size::new(2400.0, 3200.0);
/// The application's font, as its window sets it.
#[cfg(windows)]
const UI_FONT: Font = Font::with_name("Segoe UI");
#[cfg(not(windows))]
const UI_FONT: Font = Font::with_name("Fira Sans");
/// Height of one line of caption text.
const LINE: f32 = font_size::CAPTION * 1.3;
const ED25519: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEdv/0kqpfKUkuXCpQIlyU34zlRbf2MM2wBP+uTTnDTR";
const PIN: &str = "SHA256:rgJ0Y04RcqyBpgUaWIbkDqk3bEPjR9jNUxyEc7cvFq0";
const OTHER_PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// The RDP key of [`PIN`] as the list cuts it.
const PIN_SHOWN: &str = "SHA256:rgJ0Y04RcqyBp...";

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

/// Every container of the window, the buttons among them.
fn containers(ui: &mut common::Drawn<'_>) -> Vec<Rectangle> {
    let mut found = Vec::new();
    let _ = ui.find(|candidate: Candidate<'_>| {
        if let Candidate::Container { bounds, .. } = candidate {
            found.push(bounds);
        }
        None::<()>
    });
    found
}

fn holds(outer: Rectangle, inner: Rectangle) -> bool {
    const SLACK: f32 = 0.5;
    outer.x <= inner.x + SLACK
        && outer.y <= inner.y + SLACK
        && inner.x + inner.width <= outer.x + outer.width + SLACK
        && inner.y + inner.height <= outer.y + outer.height + SLACK
}

/// The words of the buttons: details, copy, remove, forget, forget the server.
fn button_words(language: Language) -> [&'static str; 5] {
    match language {
        Language::French => [
            "Détails",
            "Copier l'empreinte",
            "Supprimer",
            "Oublier",
            "Oublier le serveur",
        ],
        Language::Spanish => [
            "Detalles",
            "Copiar huella",
            "Quitar",
            "Olvidar",
            "Olvidar el servidor",
        ],
        Language::English => [
            "Details",
            "Copy fingerprint",
            "Remove",
            "Forget",
            "Forget server",
        ],
    }
}

/// The fingerprint of a certificate is one long word: broken inside its cell, also in a window
/// far narrower than the main window's smallest, where its cell no longer holds it.
fn check_fingerprint(shell: &mut Shell, language: Language) {
    let _ = shell.update(Message::SettingsSection(SettingsSection::RdpCertificates));
    let natural = common::all_bounds(&mut simulator(shell, WIDE_WINDOW), PIN_SHOWN)[0].width;
    let subject = match language {
        Language::French => "Sujet",
        Language::Spanish => "Sujeto",
        Language::English => "Subject",
    };
    for size in [WINDOW, MIN_WINDOW_SIZE] {
        let mut ui = simulator(shell, size);
        let next = ui.find(subject).expect("the next column").bounds();
        let fingerprint = common::all_bounds(&mut ui, PIN_SHOWN)[0];
        let lines = (fingerprint.height / LINE).round();
        assert!(
            fingerprint.x + fingerprint.width <= next.x
                && fingerprint.width * lines >= natural - 1.0,
            "{language:?} {size:?}: {fingerprint:?} on {lines} lines for {natural}, \
             next column {next:?}"
        );
    }
}

#[test]
fn every_button_of_the_trusted_tables_holds_its_text_and_stays_inside_its_table() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let key = PublicKey::from_openssh(ED25519).expect("key");
    KnownHosts::new(dir.path().join("known_hosts"))
        .learn("web.lab", 22, &key)
        .expect("learn");
    // Two certificates for one server: the list offers to forget the server too.
    let certificates = format!("dc.lab:3389 {PIN}\ndc.lab:3389 {OTHER_PIN}\n");
    for file in ["known_rdp_hosts", "known_ftps_hosts", "known_vnc_hosts"] {
        std::fs::write(dir.path().join(file), &certificates).expect("write");
    }
    let _ = shell.update(Message::ShowSettings);

    for language in [Language::French, Language::English, Language::Spanish] {
        heimdall_ui::i18n::apply(Some(language));
        let [details, copy, remove, forget, forget_server] = button_words(language);
        let ssh_tables = [
            TrustedList::HostKeys,
            TrustedList::FtpsCertificates,
            TrustedList::VncCertificates,
        ];
        for (section, tables, labels) in [
            (
                SettingsSection::SshHostKeys,
                &ssh_tables[..],
                &[details, copy, remove, forget, forget_server][..],
            ),
            (
                SettingsSection::RdpCertificates,
                &[TrustedList::Certificates][..],
                &[forget, forget_server][..],
            ),
        ] {
            let _ = shell.update(Message::SettingsSection(section));
            let natural: Vec<f32> = {
                let mut ui = simulator(&shell, WIDE_WINDOW);
                labels
                    .iter()
                    .map(|label| common::all_bounds(&mut ui, label)[0].width)
                    .collect()
            };
            let mut ui = simulator(&shell, WINDOW);
            let tables: Vec<Rectangle> = tables
                .iter()
                .map(|list| ui.find(table_id(*list)).expect("the table").bounds())
                .collect();
            let boxes = containers(&mut ui);
            for (label, natural) in labels.iter().zip(natural) {
                let texts = common::all_bounds(&mut ui, label);
                assert!(!texts.is_empty(), "{language:?} {label}");
                for text in texts {
                    assert!(
                        text.width >= natural - 0.5 && text.height <= LINE + 0.5,
                        "{language:?} {label}: whole on one line, {text:?} for {natural}"
                    );
                    let button = boxes
                        .iter()
                        .copied()
                        .filter(|each| each.contains(text.center()))
                        .min_by(|a, b| (a.width * a.height).total_cmp(&(b.width * b.height)))
                        .expect("the button");
                    assert!(
                        holds(button, text),
                        "{language:?} {label}: {text:?} inside {button:?}"
                    );
                    assert!(
                        tables.iter().any(|table| holds(*table, button)),
                        "{language:?} {label}: {button:?} inside {tables:?}"
                    );
                }
            }
        }
        check_fingerprint(&mut shell, language);
    }
}
