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

//! The terminal macros on the Settings page, and their editor.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use heimdall_app::{
    App, AppConfig, ConnectionEvent, Dialog, Effect, InputSink, MacroMessage, MacroProblem,
    Message as AppMessage, SystemCredentials,
};
use heimdall_core::macros::{Expect, MacroEntry, Macros, OnTimeout, TerminalMacro, macros_path};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::settings::Language;
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, SessionClosed, TerminalSize};
use heimdall_term::GridSize;
use heimdall_ui::i18n::apply;
use heimdall_ui::shell::{Message, SettingsTab, Shell};
use heimdall_ui::terminal_view::FONTS;
use heimdall_ui::tree_view::TreeMenu;
use iced::mouse::{Event as MouseEvent, ScrollDelta};
use iced::{Point, Rectangle, Settings, Size};

/// A window tall enough for the Terminal tab.
const WINDOW: Size = Size::new(1200.0, 1400.0);

/// The smallest the main window gets.
const NARROW: Size = Size::new(800.0, 600.0);

/// What a dialog's button takes around its text: on each side, then above and below.
const BUTTON_PADDING: (f32, f32) = (16.0, 6.0);

/// The least a line of a button's text is high: less and it was squeezed away.
const BUTTON_TEXT_HEIGHT: f32 = 13.0;

/// How far apart two measures of one length may be by their arithmetic alone.
const ROUNDING: f32 = 0.01;

/// The folder of a long path, as a user's own configuration folder.
const LONG_FOLDER: &str = r"C:\Users\Some.Long.Name\AppData\Roaming\Heimdall-rs\config";

/// The languages, each with the name its pictures take.
const LANGUAGES: [(Language, &str); 3] = [
    (Language::English, "en"),
    (Language::French, "fr"),
    (Language::Spanish, "es"),
];

/// The folder a picture of the editor is written to, when set.
const SNAPSHOT_VARIABLE: &str = "HEIMDALL_SNAPSHOT_DIR";

fn shell(dir: &Path) -> Shell {
    let profiles_file = dir.join("profiles.toml");
    let mut macros = Macros::default();
    macros.put(TerminalMacro {
        name: "deploy".to_owned(),
        entries: vec![
            MacroEntry {
                input: "sudo -i\r".to_owned(),
                delay_ms: 0,
                expect: None,
            },
            MacroEntry {
                input: "systemctl restart web\r".to_owned(),
                delay_ms: 500,
                expect: Some(Expect {
                    pattern: "# $".to_owned(),
                    regex: false,
                    timeout_ms: 5000,
                    on_timeout: OnTimeout::Abort,
                }),
            },
        ],
    });
    macros.save(&macros_path(&profiles_file)).expect("saved");
    on_macros_page(started(dir))
}

/// The application started on what `dir` holds.
fn started(dir: &Path) -> App {
    App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    })
}

/// The window of `app`, on the Settings section that lists the macros.
fn on_macros_page(app: App) -> Shell {
    let mut shell = Shell::with_app(app);
    let _ = shell.update(Message::ShowSettings);
    let _ = shell.update(Message::SettingsSection(
        heimdall_ui::settings_rows::SettingsSection::first_of(SettingsTab::Terminal),
    ));
    shell
}

fn simulator(shell: &Shell) -> common::Drawn<'_> {
    simulator_at(shell, WINDOW)
}

fn simulator_at(shell: &Shell, size: Size) -> common::Drawn<'_> {
    let settings = Settings {
        fonts: FONTS.iter().map(|face| (*face).into()).collect(),
        ..Settings::default()
    };
    common::simulator(settings, size, shell.view())
}

/// A picture of the window at `size`, written as `name` to the folder
/// [`SNAPSHOT_VARIABLE`] names; first scrolled, as the wheel does, until the text `shown`
/// is in its middle.
fn snapshot(shell: &Shell, name: &str, size: Size, shown: Option<&str>) {
    let Some(dir) = std::env::var_os(SNAPSHOT_VARIABLE) else {
        return;
    };
    let path = Path::new(&dir).join(name);
    let stem = name.trim_end_matches(".png");
    if let Ok(entries) = std::fs::read_dir(Path::new(&dir)) {
        for entry in entries.flatten() {
            let file = entry.file_name();
            let file = file.to_string_lossy();
            if file == name || file.starts_with(&format!("{stem}-")) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let mut ui = simulator_at(shell, size);
    if let Some(shown) = shown {
        let target = ui.find(shown).expect(shown).bounds();
        let middle = Point::new(size.width / 2.0, size.height / 2.0);
        ui.point_at(middle);
        let _ = ui.simulate([iced::Event::Mouse(MouseEvent::WheelScrolled {
            delta: ScrollDelta::Pixels {
                x: 0.0,
                y: middle.y - target.center_y(),
            },
        })]);
    }
    ui.snapshot(&shell.theme())
        .expect("drawn")
        .matches_image(path)
        .expect("written");
}

/// The pictures of one view: at the usual size in French, and at the smallest in each
/// language, which is put back to English.
fn pictures(shell: &Shell, what: &str, shown: [Option<&str>; 3]) {
    for ((language, code), shown) in LANGUAGES.into_iter().zip(shown) {
        apply(Some(language));
        if language == Language::French {
            let name = format!("macros-{what}-{code}-wide.png");
            snapshot(shell, &name, WINDOW, shown);
        }
        let name = format!("macros-{what}-{code}-narrow.png");
        snapshot(shell, &name, NARROW, shown);
    }
    apply(Some(Language::English));
}

/// Checks that the button reading `label` is wholly inside the smallest window.
fn assert_button_inside(ui: &mut common::Drawn<'_>, label: &str) {
    let found = ui.find(label).expect(label);
    let written: Rectangle = found.bounds();
    // What is shown of it, but for what the clipping's arithmetic rounds off.
    let shown = found.visible_bounds().expect(label);
    assert!(
        (shown.width - written.width).abs() < ROUNDING
            && (shown.height - written.height).abs() < ROUNDING,
        "{label} is cut: {shown:?} of {written:?}"
    );
    let (side, height) = BUTTON_PADDING;
    assert!(
        written.height >= BUTTON_TEXT_HEIGHT
            && written.x - side >= 0.0
            && written.y - height >= 0.0
            && written.x + written.width + side <= NARROW.width
            && written.y + written.height + height <= NARROW.height,
        "{label} at {written:?} is not inside the window"
    );
}

fn macro_messages(ui: common::Drawn<'_>) -> Vec<MacroMessage> {
    ui.into_messages()
        .filter_map(|message| match message {
            Message::App(AppMessage::Macro(message)) => Some(message),
            _ => None,
        })
        .collect()
}

#[test]
fn the_macros_kept_are_listed_and_one_is_edited_with_what_it_waits_for() {
    // Held throughout: the other test changes the language shown.
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    let mut shell = shell(dir.path());
    {
        let mut ui = simulator(&shell);
        ui.find("deploy").expect("the macro");
        ui.find("2 inputs").expect("its inputs");
        ui.click("Edit").expect("Edit");
        assert_eq!(
            macro_messages(ui),
            [MacroMessage::Edit("deploy".to_owned())]
        );
    }
    let _ = shell.update(Message::App(AppMessage::Macro(MacroMessage::Edit(
        "deploy".to_owned(),
    ))));
    snapshot(&shell, "macro-editor.png", WINDOW, None);
    let mut ui = simulator(&shell);
    for label in [
        "Edit macro",
        r"sudo -i\r",
        r"systemctl restart web\r",
        "# $",
        "5000",
        "Add expect step",
        "Delete macro",
    ] {
        ui.find(label).expect(label);
    }
}

/// A macros' file not in use: its name in the pictures, what puts it at the path, and what
/// the page says of it in each of [`LANGUAGES`].
type UnusableCase<'a> = (&'a str, &'a dyn Fn(&Path), [&'a str; 3]);

#[test]
fn the_page_says_why_the_macros_file_is_not_in_use() {
    let _turn = common::render_turn();
    let damaged = |path: &Path| {
        std::fs::write(path, "version = 1\n\n[[macro]]\nname = \n").expect("written");
    };
    let newer = |path: &Path| std::fs::write(path, "version = 99\n").expect("written");
    let unreadable = |path: &Path| std::fs::create_dir(path).expect("folder");
    let cases: [UnusableCase; 3] = [
        (
            "damaged",
            &damaged,
            [
                "macros.toml is damaged at line 4: its macros are not shown. It is copied before the next change replaces it.",
                "macros.toml est endommagé à la ligne 4 : ses macros ne sont pas affichées. Il est copié avant que la prochaine modification ne le remplace.",
                "macros.toml está dañado en la línea 4: sus macros no se muestran. Se copia antes de que el próximo cambio lo sustituya.",
            ],
        ),
        (
            "newer",
            &newer,
            [
                "macros.toml was written by a newer version of Heimdall and is left as it is. The macros recorded meanwhile last until Heimdall closes.",
                "macros.toml a été écrit par une version plus récente de Heimdall et est laissé tel quel. Les macros enregistrées entre-temps durent jusqu'à la fermeture de Heimdall.",
                "macros.toml lo escribió una versión más reciente de Heimdall y se deja como está. Las macros grabadas mientras tanto duran hasta que Heimdall se cierre.",
            ],
        ),
        (
            "unreadable",
            &unreadable,
            [
                "macros.toml could not be read: its macros are not shown, and nothing is written over it while it cannot be read.",
                "macros.toml n'a pas pu être lu : ses macros ne sont pas affichées, et rien n'est écrit par-dessus tant qu'il ne peut pas être lu.",
                "No se pudo leer macros.toml: sus macros no se muestran, y no se escribe nada encima mientras no se pueda leer.",
            ],
        ),
    ];
    for (what, make, said) in cases {
        let dir = tempfile::tempdir().expect("dir");
        make(&macros_path(&dir.path().join("profiles.toml")));
        let shell = on_macros_page(started(dir.path()));
        for ((language, _), said) in LANGUAGES.into_iter().zip(said) {
            apply(Some(language));
            simulator(&shell).find(said).expect(said);
        }
        apply(Some(Language::English));
        pictures(&shell, what, said.map(Some));
    }
}

#[test]
fn the_macros_of_the_run_are_listed_under_the_reason() {
    let _turn = common::render_turn();
    apply(Some(Language::English));
    let dir = tempfile::tempdir().expect("dir");
    drop(shell(dir.path()));
    let mut app = started(dir.path());
    std::fs::write(
        macros_path(&dir.path().join("profiles.toml")),
        "version = 99\n",
    )
    .expect("written");
    // A change is what reads the file again.
    app.update(AppMessage::Macro(MacroMessage::Edit("deploy".to_owned())));
    app.update(AppMessage::ConfirmDialog);
    assert_eq!(app.dialog, Some(Dialog::MacrosForTheRun));
    app.update(AppMessage::DismissDialog);
    let shell = on_macros_page(app);
    let mut ui = simulator(&shell);
    ui.find("macros.toml was written by a newer version of Heimdall and is left as it is. The macros recorded meanwhile last until Heimdall closes.")
        .expect("the reason");
    ui.find("deploy").expect("the macro of the run");
}

#[test]
fn the_page_says_that_a_macros_file_that_is_not_text_is_damaged() {
    let _turn = common::render_turn();
    apply(Some(Language::English));
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        macros_path(&dir.path().join("profiles.toml")),
        [0xff, 0xfe, 0x00],
    )
    .expect("written");
    let shell = on_macros_page(started(dir.path()));
    let said = "macros.toml is damaged: its macros are not shown. It is copied before the next change replaces it.";
    simulator(&shell).find(said).expect(said);
}

/// Checks the dialog of `app` in each language at the smallest window: its sentences, and
/// the button that closes or saves it wholly inside; then takes its pictures.
fn a_dialog_says(app: App, what: &str, said: [(&[&str], &str); 3]) {
    let shell = Shell::with_app(app);
    for ((language, _), (sentences, button)) in LANGUAGES.into_iter().zip(said) {
        apply(Some(language));
        let mut ui = simulator_at(&shell, NARROW);
        for sentence in sentences {
            ui.find(*sentence).expect(sentence);
        }
        assert_button_inside(&mut ui, button);
    }
    apply(Some(Language::English));
    pictures(&shell, what, [None; 3]);
}

/// The copy of a macros' file in a folder of a long path.
fn long_copy() -> PathBuf {
    Path::new(LONG_FOLDER).join("macros.unreadable.toml")
}

#[test]
fn a_dialog_names_the_copy_made_of_the_macros_file() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    let mut app = started(dir.path());
    let copy = long_copy();
    let path = copy.display().to_string();
    app.dialog = Some(Dialog::MacrosCopied { copy });
    a_dialog_says(
        app,
        "copied",
        [
            (
                &[
                    "Macros",
                    "What macros.toml held was first copied to macros.unreadable.toml, in the same folder. A macro missing from the list, or replaced by one of the same name, may be found in that copy.",
                    "That copy can hold passwords typed in macros: delete it once you no longer need it.",
                    &format!("Detail: {path}"),
                ],
                "OK",
            ),
            (
                &[
                    "Macros",
                    "Ce que contenait macros.toml a d'abord été copié dans macros.unreadable.toml, dans le même dossier. Une macro absente de la liste, ou remplacée par une autre du même nom, peut se trouver dans cette copie.",
                    "Cette copie peut contenir des mots de passe tapés dans les macros : supprimez-la quand vous n'en avez plus besoin.",
                    &format!("Détail : {path}"),
                ],
                "OK",
            ),
            (
                &[
                    "Macros",
                    "Lo que contenía macros.toml se copió primero en macros.unreadable.toml, en la misma carpeta. Una macro que falta en la lista, o sustituida por otra del mismo nombre, puede estar en esa copia.",
                    "Esa copia puede contener contraseñas escritas en las macros: elimínala cuando ya no la necesites.",
                    &format!("Detalle: {path}"),
                ],
                "Aceptar",
            ),
        ],
    );
}

#[test]
fn a_dialog_says_that_a_change_of_the_macros_lasts_for_the_run() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    let mut app = started(dir.path());
    app.dialog = Some(Dialog::MacrosForTheRun);
    a_dialog_says(
        app,
        "run",
        [
            (
                &[
                    "Macros",
                    "macros.toml was written by a newer version of Heimdall and is left as it is. This change lasts until Heimdall closes.",
                ],
                "OK",
            ),
            (
                &[
                    "Macros",
                    "macros.toml a été écrit par une version plus récente de Heimdall et est laissé tel quel. Cette modification dure jusqu'à la fermeture de Heimdall.",
                ],
                "OK",
            ),
            (
                &[
                    "Macros",
                    "macros.toml lo escribió una versión más reciente de Heimdall y se deja como está. Este cambio dura hasta que Heimdall se cierre.",
                ],
                "Aceptar",
            ),
        ],
    );
}

/// Why a file of a long path could not be written, as the error says it.
fn long_reason() -> String {
    let path = Path::new(LONG_FOLDER).join("macros.toml");
    format!(
        "cannot access {}: Access is denied. (os error 5)",
        path.display()
    )
}

#[test]
fn the_name_dialog_says_why_the_recording_was_not_saved() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    let mut app = started(dir.path());
    let reason = long_reason();
    app.dialog = Some(Dialog::SaveMacro {
        name: "deploy".to_owned(),
        entries: vec![MacroEntry {
            input: "uptime\r".to_owned(),
            delay_ms: 0,
            expect: None,
        }],
        problem: Some(reason.clone()),
    });
    a_dialog_says(
        app,
        "name-dialog",
        [
            (&[&format!("Not saved: {reason}")], "Save"),
            (&[&format!("Non enregistrée : {reason}")], "Enregistrer"),
            (&[&format!("No guardada: {reason}")], "Guardar"),
        ],
    );
}

#[test]
fn the_editor_says_why_the_macro_was_not_saved_with_its_buttons_in_the_window() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    drop(shell(dir.path()));
    let mut app = started(dir.path());
    app.update(AppMessage::Macro(MacroMessage::Edit("deploy".to_owned())));
    let reason = long_reason();
    match &mut app.dialog {
        Some(Dialog::EditMacro(draft)) => {
            draft.problem = Some(MacroProblem::NotSaved(reason.clone()));
        }
        other => panic!("{other:?}"),
    }
    a_dialog_says(
        app,
        "editor-not-saved",
        [
            (&[&format!("Not saved: {reason}")], "Save"),
            (&[&format!("Non enregistrée : {reason}")], "Enregistrer"),
            (&[&format!("No guardada: {reason}")], "Guardar"),
        ],
    );
}

/// A session that takes what it is sent and does nothing with it.
#[derive(Debug)]
struct NullSink;

impl InputSink for NullSink {
    fn write(&self, _bytes: Vec<u8>) -> Result<(), SessionClosed> {
        Ok(())
    }
    fn resize(&self, _size: TerminalSize) -> Result<(), SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

#[test]
fn a_tabs_macros_menu_says_that_the_file_could_not_be_used_in_each_language() {
    let _turn = common::render_turn();
    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([SshProfile {
        certificate_path: None,
        id: ProfileId::new("web"),
        name: "Web".to_owned(),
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
    std::fs::write(macros_path(&profiles_file), "version = 99\n").expect("written");
    let mut app = started(dir.path());
    let (tab, attempt) = match app
        .update(AppMessage::OpenProfile(ProfileId::new("web")))
        .as_slice()
    {
        [Effect::Connect { tab, attempt, .. }] => (*tab, *attempt),
        other => panic!("{other:?}"),
    };
    app.update(AppMessage::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Connected {
            input: Arc::new(NullSink),
        },
    });
    let mut shell = Shell::with_app(app);
    let _ = shell.update(Message::OpenTreeMenu(TreeMenu::Macros(tab)));
    for ((language, _), said) in LANGUAGES.into_iter().zip([
        "macros.toml could not be used",
        "macros.toml n'a pas pu être utilisé",
        "No se pudo usar macros.toml",
    ]) {
        apply(Some(language));
        simulator_at(&shell, NARROW).find(said).expect(said);
    }
    apply(Some(Language::English));
    pictures(&shell, "menu", [None; 3]);
}
