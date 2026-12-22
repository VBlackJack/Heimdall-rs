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

//! Labels the main window's smallest size cut: the buttons of a gateway's card and the top
//! bar's Quick Connect, in each language, with the application's font. The language is the
//! process's, hence one test in a file of its own.

mod common;

use std::collections::HashMap;
use std::path::Path;

use heimdall_app::{App, AppConfig, SystemCredentials};
use heimdall_core::profile::{ProfileId, SshGateway, SshProfile};
use heimdall_core::settings::Language;
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;
use heimdall_ui::i18n::LOADER;
use heimdall_ui::settings_rows::SettingsSection;
use heimdall_ui::shell::{Message, Shell};
use heimdall_ui::terminal_view::FONTS;
use heimdall_ui::tokens::font_size;
use iced::{Font, Pixels, Rectangle, Settings, Size};
use iced_test::selector::Candidate;

/// The main window's smallest size.
const SMALLEST: Size = Size::new(800.0, 600.0);
/// A window with room for everything.
const ROOMY: Size = Size::new(1400.0, 950.0);
/// The application's font, as its window sets it.
#[cfg(windows)]
const UI_FONT: Font = Font::with_name("Segoe UI");
#[cfg(not(windows))]
const UI_FONT: Font = Font::with_name("Fira Sans");
/// Height of one line of caption text, and of one of body text.
const LINE: f32 = font_size::CAPTION * 1.3;
const BODY_LINE: f32 = font_size::BODY * 1.3;
/// Height of the Quick Connect button.
const QUICK_CONNECT_HEIGHT: f32 = 30.0;
/// What the sum of a position and a width may be over by its rounding.
const SLACK: f32 = 0.5;
const NAME: &str = "jump@bastion.lab.example";
const ADDRESS: &str = "bastion.lab.example:22";
const SESSION: &str = "SSH  web";
/// The gateway a child refers to, which is not configured.
const GONE: &str = "gone";

/// An application with one gateway and one session going through it.
fn shell(dir: &Path) -> Shell {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge_gateways([SshGateway {
        certificate_path: None,
        id: ProfileId::new("bastion"),
        name: NAME.to_owned(),
        host: "bastion.lab.example".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    store.merge([SshProfile {
        certificate_path: None,
        id: ProfileId::new("web"),
        name: "web".to_owned(),
        group: None,
        host: "web.lab".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        gateway: Some(ProfileId::new("bastion")),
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
    }]);
    store.save().expect("save");
    Shell::with_app(App::new(AppConfig {
        profiles_file,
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

/// Every container of the window.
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

/// The smallest container of the window holding every one of `inside`.
fn around(ui: &mut common::Drawn<'_>, inside: &[Rectangle]) -> Rectangle {
    containers(ui)
        .into_iter()
        .filter(|outer| inside.iter().all(|each| outer.contains(each.center())))
        .min_by(|a, b| (a.width * a.height).total_cmp(&(b.width * b.height)))
        .expect("a container around")
}

fn right(bounds: Rectangle) -> f32 {
    bounds.x + bounds.width
}

/// The two buttons of the gateway's card keep their words whole, inside the card.
fn check_gateway_card(shell: &Shell, language: Language, size: Size) {
    for key in ["ui-gateways-edit", "ui-gateways-delete"] {
        let label = LOADER.get(key);
        let natural = common::last_bounds(&mut simulator(shell, ROOMY), &label).width;
        let mut ui = simulator(shell, size);
        let text = common::last_bounds(&mut ui, &label);
        assert!(
            text.width >= natural - 0.5 && text.height <= BODY_LINE + 0.5,
            "{language:?} {size:?} {label}: whole on one line, {text:?} for {natural}"
        );
        let name = common::last_bounds(&mut ui, NAME);
        let session = common::last_bounds(&mut ui, SESSION);
        let card = around(&mut ui, &[name, session]);
        let button = around(&mut ui, &[text]);
        assert!(
            right(text) <= right(button) + SLACK && right(button) <= right(card) + SLACK,
            "{language:?} {size:?} {label}: {text:?} in {button:?} in {card:?}"
        );
        assert!(
            right(card) <= size.width,
            "{language:?} {size:?}: the card {card:?} inside the window"
        );
        // The name and the address are still there to read.
        let address = common::last_bounds(&mut ui, ADDRESS);
        assert!(
            name.width > 0.0 && address.width > 0.0 && right(address) <= right(card) + SLACK,
            "{language:?} {size:?}: {name:?} and {address:?} in {card:?}"
        );
    }
}

/// An application with one gateway, named `name`, reached through one that is not configured.
fn orphan_shell(dir: &Path, name: &str) -> Shell {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge_gateways([SshGateway {
        certificate_path: None,
        id: ProfileId::new("child"),
        name: name.to_owned(),
        host: "child.lab.example".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        parent: Some(ProfileId::new(GONE)),
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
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
    let _ = shell.update(Message::ShowSettings);
    let _ = shell.update(Message::SettingsSection(SettingsSection::Gateways));
    shell
}

/// The button of a child gateway, in the card of the gateway it misses, keeps its word whole
/// beside a long name, inside the card.
fn check_missing_card(shell: &Shell, name: &str, language: Language) {
    let label = LOADER.get("ui-gateways-edit");
    let header = LOADER.get_args("ui-gateways-missing-header", HashMap::from([("id", GONE)]));
    let child = LOADER.get_args("ui-gateways-child", HashMap::from([("name", name)]));
    // The last button of that word: the missing gateway's card is under every other.
    let natural = common::last_bounds(&mut simulator(shell, ROOMY), &label).width;
    let mut ui = simulator(shell, SMALLEST);
    let text = common::last_bounds(&mut ui, &label);
    assert!(
        text.width >= natural - 0.5 && text.height <= LINE + 0.5,
        "{language:?} {label}: whole on one line, {text:?} for {natural}"
    );
    let header = common::last_bounds(&mut ui, &header);
    let child = common::last_bounds(&mut ui, &child);
    let card = around(&mut ui, &[header, child]);
    let button = around(&mut ui, &[text]);
    assert!(
        right(button) <= right(card) + SLACK && right(card) <= SMALLEST.width,
        "{language:?}: {button:?} in {card:?}, inside the window"
    );
}

/// Quick Connect's words keep to one line in a button of its height, inside the window.
fn check_quick_connect(shell: &Shell, language: Language, size: Size) {
    let label = LOADER.get("ui-nav-quick-connect");
    let natural = common::all_bounds(&mut simulator(shell, ROOMY), &label)[0].width;
    let mut ui = simulator(shell, size);
    let text = common::all_bounds(&mut ui, &label)[0];
    assert!(
        text.width > 0.0 && text.height <= LINE + 0.5,
        "{language:?} {size:?}: one line, {text:?}"
    );
    // The button is the box of its height around the words: smaller boxes are its content.
    let button = containers(&mut ui)
        .into_iter()
        .filter(|each| {
            (each.height - QUICK_CONNECT_HEIGHT).abs() < 0.5 && each.contains(text.center())
        })
        .min_by(|a, b| a.width.total_cmp(&b.width))
        .expect("the button keeps its height");
    assert!(
        right(button) < size.width,
        "{language:?} {size:?}: {button:?} and the room after it inside the window"
    );
    if size == ROOMY {
        assert!(
            text.width >= natural - 0.5,
            "{language:?}: whole where there is room, {text:?}"
        );
    }
}

#[test]
fn the_gateway_buttons_and_quick_connect_are_not_cut_in_the_smallest_window() {
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    let _ = shell.update(Message::ShowSettings);
    let _ = shell.update(Message::SettingsSection(SettingsSection::Gateways));
    // One word, broken nowhere unless by glyph, whatever the words before it.
    let long = "relay".repeat(30);
    let folder = tempfile::tempdir().expect("dir");
    let orphan = orphan_shell(folder.path(), &long);
    for language in [Language::French, Language::English, Language::Spanish] {
        heimdall_ui::i18n::apply(Some(language));
        check_missing_card(&orphan, &long, language);
        for size in [SMALLEST, ROOMY] {
            check_gateway_card(&shell, language, size);
            check_quick_connect(&shell, language, size);
        }
    }
}
