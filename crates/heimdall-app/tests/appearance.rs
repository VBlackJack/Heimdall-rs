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

//! The terminals' colour scheme, from the Settings page: saved beside the profiles, and
//! applied to the terminals open and to come.

use std::path::Path;

use heimdall_app::{App, AppConfig, Dialog, Message, SettingsMessage};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::settings::{ColorScheme, SETTINGS_FILE_NAME};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::{GridSize, Palette, Rgb};

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([SshProfile {
        certificate_path: None,
        id: ProfileId::new("web"),
        name: "web".to_owned(),
        group: None,
        host: "web.lab".to_owned(),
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
    }]);
    store.save().expect("save");
    App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    })
}

fn backgrounds(app: &App) -> Vec<Rgb> {
    app.tabs
        .iter()
        .map(|tab| tab.terminal.snapshot().background)
        .collect()
}

fn open(app: &mut App) {
    app.update(Message::OpenProfile(ProfileId::new("web")));
}

#[test]
fn a_scheme_chosen_colours_every_terminal_and_is_kept_for_the_next_run() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert_eq!(app.settings().color_scheme, ColorScheme::Dracula);
    open(&mut app);
    assert_eq!(backgrounds(&app), [Palette::dracula().background]);

    app.update(Message::Settings(SettingsMessage::ColorScheme(
        ColorScheme::Nord,
    )));
    assert_eq!(app.settings().color_scheme, ColorScheme::Nord);
    assert_eq!(
        backgrounds(&app),
        [Palette::nord().background],
        "the terminal open"
    );
    open(&mut app);
    assert_eq!(
        backgrounds(&app),
        [Palette::nord().background, Palette::nord().background],
        "and one opened after"
    );

    let again = self::app(dir.path());
    assert_eq!(again.settings().color_scheme, ColorScheme::Nord);
    for (scheme, palette) in [
        (ColorScheme::Standard, Palette::standard()),
        (ColorScheme::SolarizedDark, Palette::solarized_dark()),
        (ColorScheme::Monokai, Palette::monokai()),
        (ColorScheme::Dracula, Palette::dracula()),
    ] {
        app.update(Message::Settings(SettingsMessage::ColorScheme(scheme)));
        assert_eq!(backgrounds(&app)[0], palette.background, "{scheme:?}");
    }
    assert_eq!(Palette::standard().background, Rgb { r: 0, g: 0, b: 0 });
}

#[test]
fn an_unreadable_settings_file_is_said_and_never_written_over() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(SETTINGS_FILE_NAME);
    std::fs::write(&path, "version = 1\nterminal = [").expect("written");
    let mut app = app(dir.path());
    assert!(matches!(app.dialog, Some(Dialog::StoreUnreadable { .. })));
    assert_eq!(app.settings().color_scheme, ColorScheme::Dracula);
    app.update(Message::DismissDialog);

    app.update(Message::Settings(SettingsMessage::ColorScheme(
        ColorScheme::Monokai,
    )));
    assert_eq!(app.settings().color_scheme, ColorScheme::Monokai);
    assert_eq!(
        std::fs::read_to_string(&path).expect("kept"),
        "version = 1\nterminal = [",
        "the unreadable file is left as it was"
    );
    assert!(dir.path().join("settings.recovered.toml").is_file());
}

#[test]
fn a_scheme_that_cannot_be_saved_is_said_and_not_applied() {
    let dir = tempfile::tempdir().expect("dir");
    // Directories where the file and its recovery would go: neither can be written.
    std::fs::create_dir(dir.path().join(SETTINGS_FILE_NAME)).expect("dir");
    std::fs::create_dir(dir.path().join("settings.recovered.toml")).expect("dir");
    let mut app = app(dir.path());
    app.update(Message::DismissDialog);
    open(&mut app);
    app.update(Message::Settings(SettingsMessage::ColorScheme(
        ColorScheme::Nord,
    )));
    assert!(matches!(app.dialog, Some(Dialog::StoreError { .. })));
    assert_eq!(app.settings().color_scheme, ColorScheme::Dracula);
    assert_eq!(backgrounds(&app), [Palette::dracula().background]);
}

#[test]
fn a_terminal_font_size_in_the_range_is_kept_for_the_next_run_and_another_ignored() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::Settings(SettingsMessage::TerminalFontSize(20)));
    assert_eq!(app.settings().terminal_font_size, 20);
    for refused in [7, 73] {
        app.update(Message::Settings(SettingsMessage::TerminalFontSize(
            refused,
        )));
        assert_eq!(app.settings().terminal_font_size, 20, "{refused} ignored");
    }
    assert_eq!(self::app(dir.path()).settings().terminal_font_size, 20);
}

#[test]
fn a_language_chosen_is_kept_for_the_next_run() {
    use heimdall_core::settings::Language;

    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert_eq!(app.settings().language, None, "the desktop's until chosen");
    app.update(Message::Settings(SettingsMessage::Language(
        Language::Spanish,
    )));
    assert_eq!(
        self::app(dir.path()).settings().language,
        Some(Language::Spanish)
    );
}

#[test]
fn the_selection_takes_the_colour_of_the_scheme_chosen() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    open(&mut app);
    let selection = |app: &App| app.tabs[0].terminal.snapshot().selection;
    assert_eq!(selection(&app), Palette::dracula().selection);
    for (scheme, palette) in [
        (ColorScheme::Standard, Palette::standard()),
        (ColorScheme::SolarizedDark, Palette::solarized_dark()),
        (ColorScheme::Monokai, Palette::monokai()),
        (ColorScheme::Nord, Palette::nord()),
    ] {
        app.update(Message::Settings(SettingsMessage::ColorScheme(scheme)));
        assert_eq!(selection(&app), palette.selection, "{scheme:?}");
        assert_ne!(palette.selection, palette.background, "{scheme:?}");
    }
}

#[test]
fn a_theme_and_accent_chosen_are_kept_and_leave_the_terminals_scheme_alone() {
    use heimdall_core::settings::{Accent, AppTheme};

    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert_eq!(app.settings().theme, AppTheme::Magellan);
    assert_eq!(app.settings().accent, Accent::Default);
    open(&mut app);
    app.update(Message::Settings(SettingsMessage::Theme(
        AppTheme::Parchment,
    )));
    app.update(Message::Settings(SettingsMessage::Accent(Accent::Green)));
    assert_eq!(app.settings().color_scheme, ColorScheme::Dracula);
    assert_eq!(
        backgrounds(&app),
        [Palette::dracula().background],
        "the terminal keeps its own scheme, as the C#"
    );
    let again = self::app(dir.path());
    assert_eq!(again.settings().theme, AppTheme::Parchment);
    assert_eq!(again.settings().accent, Accent::Green);
}

#[test]
fn reset_all_asks_first_then_puts_every_setting_back_but_the_language_theme_and_gateways() {
    use heimdall_app::Effect;
    use heimdall_core::profile::SshGateway;
    use heimdall_core::settings::{Accent, AppTheme, Language, Settings};

    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    store.merge_gateways([SshGateway {
        certificate_path: None,
        id: ProfileId::new("bastion"),
        name: "Bastion".to_owned(),
        host: "bastion.lab".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    store.save().expect("save");
    let mut app = app(dir.path());
    for message in [
        SettingsMessage::Language(Language::Spanish),
        SettingsMessage::Theme(AppTheme::Tarn),
        SettingsMessage::Accent(Accent::Orange),
        SettingsMessage::ColorScheme(ColorScheme::Nord),
        SettingsMessage::SshKeepAliveInterval(45),
        SettingsMessage::PuttyPath("C:/Tools/putty.exe".to_owned()),
    ] {
        app.update(Message::Settings(message));
    }
    open(&mut app);
    assert_eq!(backgrounds(&app), [Palette::nord().background]);

    // Asked first, as the C#; declined, nothing changes.
    app.update(Message::Settings(SettingsMessage::ResetAllSettings));
    assert!(matches!(app.dialog, Some(Dialog::ConfirmResetAllSettings)));
    app.update(Message::DismissDialog);
    assert_eq!(app.settings().color_scheme, ColorScheme::Nord);

    app.update(Message::Settings(SettingsMessage::ResetAllSettings));
    let effects = app.update(Message::ConfirmDialog);
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::SettingsReset)),
        "the page forgets what it holds typed: {effects:?}"
    );
    let defaults = Settings::default();
    let settings = app.settings();
    assert_eq!(settings.color_scheme, defaults.color_scheme);
    assert_eq!(
        settings.ssh_keep_alive_interval,
        defaults.ssh_keep_alive_interval
    );
    assert_eq!(settings.putty_path, defaults.putty_path);
    // Kept, as the C#: a reader of another language finds the way back.
    assert_eq!(settings.language, Some(Language::Spanish));
    assert_eq!(settings.theme, AppTheme::Tarn);
    assert_eq!(settings.accent, Accent::Orange);
    // The gateways are inventory, kept with the profiles.
    assert_eq!(app.gateways().len(), 1);
    // Saved at once: every choice of the page applies so.
    let saved = Settings::load(&dir.path().join(SETTINGS_FILE_NAME)).expect("saved");
    assert_eq!(&saved, app.settings());
    // Terminals open take the default colours too.
    assert_eq!(backgrounds(&app), [Palette::dracula().background]);
}

#[test]
fn files_left_unreadable_are_read_from_their_last_good_copy_and_said_at_start() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::Settings(SettingsMessage::ColorScheme(
        ColorScheme::Nord,
    )));
    app.update(Message::Settings(SettingsMessage::ColorScheme(
        ColorScheme::Monokai,
    )));
    drop(app);
    // Saved once more by the next start: the profiles' last good copy is there.
    drop(self::app(dir.path()));
    // As a power cut mid-save leaves them.
    std::fs::write(dir.path().join("profiles.toml"), "").expect("emptied");
    std::fs::write(dir.path().join(SETTINGS_FILE_NAME), vec![0_u8; 32]).expect("zeroed");
    let restarted = App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    match &restarted.dialog {
        Some(Dialog::ConfigRecovered { documents }) => assert_eq!(
            documents,
            &["profiles.toml".to_owned(), SETTINGS_FILE_NAME.to_owned()]
        ),
        other => panic!("the C# notice, not {other:?}"),
    }
    assert_eq!(restarted.profiles().len(), 1, "the profiles of the copy");
    assert_eq!(
        restarted.settings().color_scheme,
        ColorScheme::Nord,
        "the settings of the copy: the last change came after it"
    );
}

#[test]
fn readable_files_say_nothing_at_start() {
    let dir = tempfile::tempdir().expect("dir");
    drop(app(dir.path()));
    let again = app(dir.path());
    assert!(again.dialog.is_none(), "{:?}", again.dialog);
}

#[test]
fn the_citrix_workspace_settings_are_checked_before_they_are_kept() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let mut send = |message: SettingsMessage| {
        app.update(Message::Settings(message));
    };
    send(SettingsMessage::CitrixSelfServicePath(
        "  C:/Citrix/SelfService.exe ".to_owned(),
    ));
    send(SettingsMessage::CitrixCacheDirectory(
        "  D:/Cache/Citrix ".to_owned(),
    ));
    send(SettingsMessage::CitrixCacheStorePrefix(" Corp ".to_owned()));
    let kept = (
        app.settings().citrix_self_service_path.clone(),
        app.settings().citrix_cache_directory.clone(),
        app.settings().citrix_cache_store_prefix.clone(),
    );
    assert_eq!(
        kept,
        (
            "C:/Citrix/SelfService.exe".to_owned(),
            "D:/Cache/Citrix".to_owned(),
            "Corp".to_owned()
        ),
        "trimmed"
    );

    // Refused values change nothing.
    let mut send = |message: SettingsMessage| {
        app.update(Message::Settings(message));
    };
    send(SettingsMessage::CitrixSelfServicePath(
        "C:/Tools/other.exe".to_owned(),
    ));
    send(SettingsMessage::CitrixSelfServicePath(
        "SelfService.exe".to_owned(),
    ));
    send(SettingsMessage::CitrixSelfServicePath(
        "C:/Citrix/\u{200B}SelfService.exe".to_owned(),
    ));
    send(SettingsMessage::CitrixCacheDirectory(
        "relative/folder".to_owned(),
    ));
    send(SettingsMessage::CitrixCacheDirectory(
        r"\\server\share".to_owned(),
    ));
    send(SettingsMessage::CitrixCacheStorePrefix("a/b".to_owned()));
    send(SettingsMessage::CitrixCacheStorePrefix("a*".to_owned()));
    assert_eq!(
        app.settings().citrix_self_service_path,
        "C:/Citrix/SelfService.exe"
    );
    assert_eq!(app.settings().citrix_cache_directory, "D:/Cache/Citrix");
    assert_eq!(app.settings().citrix_cache_store_prefix, "Corp");

    // Saved, and read back by the next start.
    let reloaded = heimdall_core::settings::Settings::load(&dir.path().join(SETTINGS_FILE_NAME))
        .expect("reads");
    assert_eq!(reloaded.citrix_cache_store_prefix, "Corp");

    // Blank clears each.
    let mut send = |message: SettingsMessage| {
        app.update(Message::Settings(message));
    };
    send(SettingsMessage::CitrixSelfServicePath("  ".to_owned()));
    send(SettingsMessage::CitrixCacheDirectory(String::new()));
    send(SettingsMessage::CitrixCacheStorePrefix(String::new()));
    assert!(app.settings().citrix_self_service_path.is_empty());
    assert!(app.settings().citrix_cache_directory.is_empty());
    assert!(app.settings().citrix_cache_store_prefix.is_empty());
}
