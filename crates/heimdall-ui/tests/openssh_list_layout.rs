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

//! The list of the OpenSSH import preview, in a small window and a wide one, in the three
//! languages: its columns share the dialog, long values end with "..." and keep a tooltip,
//! the reason a row is not ticked is read whole, and the scrollbars cover nothing.
//!
//! The texts are one loader for the whole process: each test holds the turn to render for
//! as long as it runs, so that no other changes the language under it.

mod common;

use std::path::Path;

use heimdall_app::{App, AppConfig, Message as AppMessage, SessionsMessage, SystemCredentials};
use heimdall_core::import::putty::{RawSession, Value};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::settings::Language;
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::sessions_view::{diagnostics_id, rows_id};
use heimdall_ui::shell::{Message, Shell};
use heimdall_ui::terminal_view::FONTS;
use iced::{Font, Pixels, Rectangle, Settings, Size, mouse};

/// The most the two lists take.
const ROWS_MOST: f32 = 300.0;
const DIAGNOSTICS_MOST: f32 = 130.0;

/// Two lines of a list.
const TWO_LINES: f32 = 2.0 * 16.9;

/// Room below and above a dialog button's label.
const BUTTON_TOP: f32 = 6.0;

/// A button's label drawn whole: the window squeezes what it has no room for, down to
/// nothing, and leaves it inside its bounds.
const LABEL_HEIGHT: f32 = 16.5;

/// Servers and diagnostics enough to fill both lists.
const MANY: usize = 20;

/// A window in which the lists take all they ask for.
const TALL: Size = Size::new(1400.0, 950.0);

/// The smallest window laid out for.
const SMALL: Size = Size::new(800.0, 600.0);

/// A window wider than the dialog grows.
const WIDE: Size = Size::new(1400.0, 900.0);

/// The application's UI text size and font (`lib.rs`): the simulator's defaults are iced's,
/// wider or narrower than what is drawn.
const UI_TEXT_SIZE: f32 = 13.0;
#[cfg(windows)]
const UI_FAMILY: &str = "Segoe UI";
#[cfg(not(windows))]
const UI_FAMILY: &str = "Fira Sans";

/// Room between a column's text and the next column.
const COLUMN_GAP: f32 = 4.0;

/// Width kept for a list's scrollbar (`styles::SCROLLBAR_WIDTH`).
const SCROLLBAR: f32 = 12.0;

/// Room at each side of a dialog button's label (`dialog_parts::BUTTON_PADDING`).
const BUTTON_SIDE: f32 = 16.0;

/// Taller than one line of the list's text.
const ONE_LINE: f32 = 20.0;

const LONG_ALIAS: &str = "production-database-primary-of-the-west-region";
const LONG_HOST: &str = "database-primary.west-region.datacentre.example.lab";
const LONG_USER: &str = "svc-database-administrator";
const LONG_KEY: &str = "/home/admin/.ssh/keys/production-database-primary-ed25519";
const LONG_HOP: &str = "bastion-of-the-west-region.example.lab";

/// The alias a saved profile already has.
const KNOWN_ALIAS: &str = "known";

/// A directive no file has, longer than a line of the dialog and with nowhere to break.
const LONG_WORD_LENGTH: usize = 300;

fn profile(name: &str) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(name),
        name: name.to_owned(),
        group: None,
        host: format!("{name}.lab"),
        port: 22,
        username: None,
        key_path: None,
        gateway: None,
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: Vec::new(),
        forwards: heimdall_core::profile::Forwards::default(),
        post_connect: heimdall_core::post_connect::PostConnect::default(),
        forward_agent: false,
        compression: false,
        sftp: false,
        legacy_algorithms: false,
        session_logging: None,
        ssh_mode: heimdall_core::profile::SshMode::Embedded,
        x11_forwarding: false,
        remote_os: heimdall_core::profile::RemoteOs::Auto,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

/// The window showing the preview of `config`, a profile named [`KNOWN_ALIAS`] saved.
fn shell(dir: &Path, config: &str) -> Shell {
    preview_of(dir, SessionsMessage::Read(Ok(config.to_owned())))
}

/// The window showing the preview `read` gives.
fn preview_of(dir: &Path, read: SessionsMessage) -> Shell {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([profile(KNOWN_ALIAS)]);
    store.save().expect("save");
    let mut shell = Shell::with_app(App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    }));
    let _ = shell.update(Message::App(AppMessage::Sessions(read)));
    shell
}

/// A server with every value too long for its column, then one already saved.
fn long_config() -> String {
    format!(
        "Host {LONG_ALIAS}\n    HostName {LONG_HOST}\n    User {LONG_USER}\n    \
         IdentityFile {LONG_KEY}\n    ProxyJump {LONG_HOP}\n\
         Host {KNOWN_ALIAS}\n    HostName known.lab\n"
    )
}

fn simulator(shell: &Shell, size: Size) -> common::Drawn<'_> {
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        default_font: Font::with_name(UI_FAMILY),
        default_text_size: Pixels(UI_TEXT_SIZE),
        ..Settings::default()
    };
    common::simulator(settings, size, shell.view())
}

fn bounds(ui: &mut common::Drawn<'_>, text: &str) -> Rectangle {
    ui.find(text)
        .unwrap_or_else(|_| panic!("{text} is in the window"))
        .bounds()
}

fn right(bounds: Rectangle) -> f32 {
    bounds.x + bounds.width
}

/// Every language, with its headers in the order of the columns and its status words.
const LANGUAGES: [(Language, [&str; 7], [&str; 2]); 3] = [
    (
        Language::English,
        [
            "Alias",
            "HostName",
            "Port",
            "User",
            "IdentityFile",
            "Gateway chain",
            "Status",
        ],
        ["New", "Duplicate"],
    ),
    (
        Language::French,
        [
            "Alias",
            "HostName",
            "Port",
            "Utilisateur",
            "IdentityFile",
            "Chaîne de passerelles",
            "Statut",
        ],
        ["Nouveau", "Doublon"],
    ),
    (
        Language::Spanish,
        [
            "Alias",
            "HostName",
            "Puerto",
            "Usuario",
            "IdentityFile",
            "Cadena de pasarelas",
            "Estado",
        ],
        ["Nuevo", "Duplicado"],
    ),
];

fn choose(shell: &mut Shell, language: Language) {
    let _ = shell.update(Message::LanguageChosen(language));
}

#[test]
fn the_columns_share_the_dialog_and_no_cell_reaches_into_the_next() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), &long_config());
    let hop = format!("{LONG_HOP}:22");
    for (language, headers, statuses) in LANGUAGES {
        choose(&mut shell, language);
        // The headers and the status words as drawn with all the room they need.
        let (natural_headers, natural): (Vec<f32>, Vec<f32>) = {
            let mut ui = simulator(&shell, WIDE);
            let mut width = |said: &&str| bounds(&mut ui, said).width;
            (
                headers.iter().map(&mut width).collect(),
                statuses.iter().map(&mut width).collect(),
            )
        };
        for size in [SMALL, WIDE] {
            let mut ui = simulator(&shell, size);
            let header: Vec<Rectangle> = headers
                .iter()
                .map(|header| bounds(&mut ui, header))
                .collect();
            for ((said, drawn), natural) in headers.iter().zip(&header).zip(&natural_headers) {
                assert!(
                    (drawn.width - natural).abs() < 0.5,
                    "{said} whole at {size:?}: {drawn:?} of {natural}"
                );
            }
            let values = [LONG_ALIAS, LONG_HOST, "22", LONG_USER, LONG_KEY, &hop];
            for (column, value) in values.iter().enumerate() {
                let value = bounds(&mut ui, value);
                let said = format!("{language:?} {size:?} column {column}: {value:?}");
                assert!(
                    (value.x - header[column].x).abs() < 0.5,
                    "under its header: {said} {:?}",
                    header[column]
                );
                assert!(
                    right(value) <= header[column + 1].x - COLUMN_GAP + 0.5,
                    "clear of the next column: {said} {:?}",
                    header[column + 1]
                );
                assert!(value.height < ONE_LINE, "on one line: {said}");
            }
            let close = bounds(&mut ui, "22");
            let digits = simulator(&shell, WIDE).find("22").expect("port").bounds();
            assert!((close.width - digits.width).abs() < 0.5, "the port whole");
            for (status, natural) in statuses.iter().zip(&natural) {
                let status_bounds = bounds(&mut ui, status);
                assert!(
                    (status_bounds.width - natural).abs() < 0.5,
                    "{status} whole at {size:?}: {status_bounds:?} of {natural}"
                );
                assert!(
                    (status_bounds.x - header[6].x).abs() < 0.5,
                    "{status} under its header at {size:?}: {status_bounds:?} {:?}",
                    header[6]
                );
                assert!(
                    right(status_bounds) <= size.width,
                    "{status} inside the window at {size:?}: {status_bounds:?}"
                );
            }
        }
    }
}

#[test]
fn a_value_cut_short_is_whole_in_its_tooltip() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path(), &long_config());
    choose(&mut shell, Language::English);
    let hop = format!("{LONG_HOP}:22");
    let theme = iced::Theme::Dark;
    let mut ui = simulator(&shell, SMALL);
    let port = bounds(&mut ui, "22").center();
    let values: Vec<iced::Point> = [LONG_ALIAS, LONG_HOST, LONG_USER, LONG_KEY, &hop]
        .into_iter()
        .map(|value| bounds(&mut ui, value).center())
        .collect();
    // The list's rows light nothing under the pointer: only a tooltip changes the frame.
    let moved = |ui: &mut common::Drawn<'_>, at: iced::Point| {
        ui.point_at(at);
        let _ = ui.simulate([iced::Event::Mouse(mouse::Event::CursorMoved {
            position: at,
        })]);
    };
    let plain = |ui: &mut common::Drawn<'_>| {
        ui.snapshot(&theme)
            .expect("drawn")
            .matches_image(dir.path().join("plain.png"))
            .expect("compared")
    };
    moved(&mut ui, iced::Point::ORIGIN);
    assert!(plain(&mut ui), "the window at rest, written");
    moved(&mut ui, port);
    assert!(plain(&mut ui), "a port says nothing more");
    for (column, at) in values.into_iter().enumerate() {
        moved(&mut ui, iced::Point::ORIGIN);
        moved(&mut ui, at);
        assert!(!plain(&mut ui), "the tooltip of value {column}");
    }
}

#[test]
fn why_a_row_is_not_ticked_is_read_whole_in_its_column() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    // A route left out, then one a skipped block may change.
    let lost = "Host lost\n    HostName lost.lab\n    ProxyCommand nc %h %p\n";
    let hidden = "Host hidden\n    HostName hidden.lab\nMatch all\n    ProxyJump gw.lab\n";
    for (config, warnings) in [
        (
            lost,
            [
                "Route not imported: would connect directly",
                "Route non importée : connexion directe",
                "Ruta no importada: conexión directa",
            ],
        ),
        (
            hidden,
            [
                "Route may be incomplete: check your file",
                "Route peut-être incomplète : vérifiez votre fichier",
                "La ruta puede estar incompleta: compruebe su archivo",
            ],
        ),
    ] {
        let mut shell = shell(dir.path(), config);
        for ((language, headers, _), warning) in LANGUAGES.into_iter().zip(warnings) {
            choose(&mut shell, language);
            let mut ui = simulator(&shell, SMALL);
            let chain = bounds(&mut ui, headers[5]);
            let status = bounds(&mut ui, headers[6]);
            let said = bounds(&mut ui, warning);
            assert!((said.x - chain.x).abs() < 0.5, "{warning}: {said:?}");
            assert!(right(said) < status.x, "{warning}: {said:?} {status:?}");
            // None of them fits one line of the column: whole, it takes more.
            assert!(said.height > ONE_LINE, "{warning} wrapped: {said:?}");
        }
    }
}

#[test]
fn a_long_word_of_the_diagnostics_wraps_clear_of_the_scrollbar() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    let word = "x".repeat(LONG_WORD_LENGTH);
    let mut shell = shell(dir.path(), &format!("Host web\n    {word} yes\n"));
    choose(&mut shell, Language::English);
    for size in [SMALL, WIDE] {
        let mut ui = simulator(&shell, size);
        let line = bounds(
            &mut ui,
            &format!("Line 2: Unknown directive ignored: {word}"),
        );
        // The dialog's buttons end where its content does.
        let edge = right(bounds(&mut ui, "Import")) + BUTTON_SIDE;
        assert!(
            right(line) <= edge - SCROLLBAR + 0.5,
            "clear of the scrollbar at {size:?}: {line:?} {edge}"
        );
        assert!(
            line.height > 2.0 * ONE_LINE,
            "the word on several lines at {size:?}: {line:?}"
        );
    }
}

/// The buttons' labels, in the order of [`LANGUAGES`].
const BUTTONS: [[&str; 2]; 3] = [
    ["Cancel", "Import"],
    ["Annuler", "Importer"],
    ["Cancelar", "Importar"],
];

/// Every window size laid out for: the smallest, one between, and one where nothing gives.
const SIZES: [Size; 3] = [SMALL, Size::new(1100.0, 700.0), TALL];

fn height_of(ui: &mut common::Drawn<'_>, id: iced::widget::Id) -> Option<f32> {
    ui.find(id).ok().map(|found| found.bounds().height)
}

/// The buttons are in the window, and each list keeps at least two lines, all it asks for
/// where the window is tall enough.
fn assert_fits(shell: &mut Shell, diagnostics: bool) {
    for ((language, headers, _), buttons) in LANGUAGES.into_iter().zip(BUTTONS) {
        choose(shell, language);
        for size in SIZES {
            let mut ui = simulator(shell, size);
            let said = format!("{language:?} {size:?} diagnostics {diagnostics}");
            for button in buttons {
                let label = bounds(&mut ui, button);
                assert!(
                    label.y + label.height + BUTTON_TOP <= size.height,
                    "{button} in the window: {said} {label:?}"
                );
                assert!(
                    label.height >= LABEL_HEIGHT,
                    "{button} whole: {said} {label:?}"
                );
            }
            let header = bounds(&mut ui, headers[0]);
            assert!(header.y >= 0.0, "the header in the window: {said}");
            let rows = height_of(&mut ui, rows_id()).expect("the servers");
            let list = height_of(&mut ui, diagnostics_id());
            assert_eq!(list.is_some(), diagnostics, "{said}");
            assert!(rows >= TWO_LINES, "{said}: {rows}");
            assert!(
                list.is_none_or(|list| list >= TWO_LINES),
                "{said}: {list:?}"
            );
            if size == TALL {
                assert!((rows - ROWS_MOST).abs() < 0.5, "{said}: {rows}");
                assert!(
                    list.is_none_or(|list| (list - DIAGNOSTICS_MOST).abs() < 0.5),
                    "{said}: {list:?}"
                );
            }
        }
    }
}

#[test]
fn the_buttons_stay_in_the_window_and_the_lists_give_up_their_height() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    let servers = (0..MANY)
        .map(|index| format!("Host s{index}\n    HostName s{index}.lab\n"))
        .collect::<Vec<_>>()
        .concat();
    let notes = (0..MANY)
        .map(|index| format!("    Unknown{index} yes\n"))
        .collect::<Vec<_>>()
        .concat();
    assert_fits(&mut shell(dir.path(), &servers), false);
    assert_fits(&mut shell(dir.path(), &format!("{servers}{notes}")), true);
}

#[test]
fn the_putty_preview_fits_the_window_too() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    // Without a host, a session is invalid and said so: both lists fill.
    let sessions = (0..MANY)
        .map(|index| {
            RawSession::new(
                format!("s{index}"),
                [("protocol".to_owned(), Value::Text("ssh".to_owned()))],
            )
        })
        .collect();
    let mut shell = preview_of(dir.path(), SessionsMessage::PuttyRead(Ok(sessions)));
    assert_fits(&mut shell, true);
}
