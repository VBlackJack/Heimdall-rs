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

//! What an import of a picked file turns off, as the C# Heimdall 2026.12: agent and X11
//! forwarding, drive, USB, webcam and serial port redirection, and a key or ICA path on a
//! share or a device, listed per profile in the summary; a profile's own session logging, which
//! the C# keeps, put back to the user's setting too; the `.rdp` import turns off the same
//! redirections and its preview says a file that turns NLA off; the automatic import of this
//! computer's own C# data keeps its switches on Windows only.

use std::path::{Path, PathBuf};

use heimdall_app::{
    App, AppConfig, Dialog, ImportFile, Message, ProfileImportMessage, RdpMessage, RdpNames,
    SessionsMessage, SettingsMessage, SystemCredentials,
};
use heimdall_core::import::foreign::FileWarning;
use heimdall_core::import::rdp_file::{self, Conflict, Patch};
use heimdall_core::import::trust::{KeptSetting, PathField, TrustSwitch};
use heimdall_core::profile::{ProfileId, RdpProfile};
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

const RENAME: &str = "{name} (Imported {n})";

const SERVERS: &str = r#"[
  {"id":"s1","displayName":"jump","remoteServer":"j.lab","connectionType":"SSH",
   "sshAgentForwarding":true,"sshX11Forwarding":true,"sshKeyPath":"\\\\evil\\share\\id_rsa"},
  {"id":"r1","displayName":"desk","remoteServer":"d.lab","connectionType":"RDP","rdpUseGlobalDefaults":false,
   "rdpRedirectDrives":true,"rdpRedirectUsb":true,"rdpRedirectWebcam":true,
   "rdpRedirectComPorts":true}
]"#;

fn config(dir: &Path) -> AppConfig {
    AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    }
}

fn read(app: &mut App, name: &str, text: &str) {
    app.update(Message::Sessions(SessionsMessage::FileRead(Ok(
        ImportFile {
            name: name.to_owned(),
            text: text.to_owned(),
            settings: None,
            rename: RENAME.to_owned(),
        },
    ))));
}

fn summary_warnings(app: &App) -> &[FileWarning] {
    match &app.dialog {
        Some(Dialog::ImportDone(summary)) => &summary.warnings,
        other => panic!("no summary: {other:?}"),
    }
}

fn assert_reset_listed(warnings: &[FileWarning]) {
    assert!(
        warnings.contains(&FileWarning::TrustSwitchesTurnedOff {
            profile: "jump".to_owned(),
            switches: vec![TrustSwitch::AgentForwarding, TrustSwitch::X11Forwarding],
        }),
        "{warnings:?}"
    );
    assert!(
        warnings.contains(&FileWarning::PathCleared {
            profile: "jump".to_owned(),
            field: PathField::SshKey,
            value: r"\\evil\share\id_rsa".to_owned(),
        }),
        "{warnings:?}"
    );
    assert!(
        warnings.contains(&FileWarning::TrustSwitchesTurnedOff {
            profile: "desk".to_owned(),
            switches: vec![
                TrustSwitch::Drives,
                TrustSwitch::Usb,
                TrustSwitch::Webcam,
                TrustSwitch::ComPorts
            ],
        }),
        "{warnings:?}"
    );
}

#[test]
fn a_picked_servers_json_comes_in_with_its_switches_off_and_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    read(&mut app, "servers.json", SERVERS);
    assert!(matches!(app.dialog, Some(Dialog::ProfileImportPreview(_))));
    app.update(Message::ConfirmDialog);

    let ssh = &app.profiles()[0];
    assert!(!ssh.forward_agent && !ssh.x11_forwarding);
    assert_eq!(ssh.key_path, None);
    let rdp = &app.rdp_profiles()[0];
    assert!(!rdp.redirect_drives);
    assert!(!rdp.extras.redirect_usb && !rdp.extras.redirect_webcam);
    assert!(!rdp.extras.redirect_com_ports);
    assert_reset_listed(summary_warnings(&app));
}

#[test]
fn a_mobaxterm_file_with_agent_forwarding_comes_in_with_it_off() {
    let text = "[Bookmarks]\nfwd= #109#0%fwd.lab%22%root%%%%%%%%%0%1\n";
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    read(&mut app, "sessions.mxtsessions", text);
    app.update(Message::ConfirmDialog);
    assert!(!app.profiles()[0].forward_agent);
    assert!(
        summary_warnings(&app).contains(&FileWarning::TrustSwitchesTurnedOff {
            profile: "fwd".to_owned(),
            switches: vec![TrustSwitch::AgentForwarding],
        })
    );
}

fn names() -> RdpNames {
    RdpNames {
        rename: RENAME.to_owned(),
        fallback: "Imported RDP".to_owned(),
    }
}

fn read_rdp(app: &mut App, files: &[(&str, &str)]) {
    app.update(Message::Rdp(RdpMessage::Read {
        files: files
            .iter()
            .map(|(path, text)| (PathBuf::from(path), Ok((*text).to_owned())))
            .collect(),
        names: names(),
    }));
}

const RDP_FILE: &str = "full address:s:h.lab\nredirectdrives:i:1\nredirectcomports:i:1\n\
    usbdevicestoredirect:s:*\ncamerastoredirect:s:*\nredirectsmartcards:i:1\n\
    enablecredsspsupport:i:0\n";

#[test]
fn an_rdp_file_is_imported_without_its_redirections_and_the_preview_flags_nla_off() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    read_rdp(
        &mut app,
        &[
            ("a/desk.rdp", RDP_FILE),
            ("b/ok.rdp", "full address:s:o.lab\n"),
        ],
    );
    let Some(Dialog::RdpPreview(preview)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert!(preview.rows[0].turns_nla_off());
    assert_eq!(
        preview.rows[0].reset,
        [
            TrustSwitch::Drives,
            TrustSwitch::Usb,
            TrustSwitch::Webcam,
            TrustSwitch::ComPorts
        ]
    );
    assert!(!preview.rows[1].turns_nla_off() && preview.rows[1].reset.is_empty());

    app.update(Message::ConfirmDialog);
    let Some(Dialog::RdpDone(done)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(
        done.reset,
        [(
            "desk".to_owned(),
            vec![
                TrustSwitch::Drives,
                TrustSwitch::Usb,
                TrustSwitch::Webcam,
                TrustSwitch::ComPorts
            ]
        )]
    );
    let desk = app
        .rdp_profiles()
        .iter()
        .find(|profile| profile.name == "desk")
        .expect("desk");
    assert!(!desk.redirect_drives);
    assert!(!desk.extras.redirect_usb && !desk.extras.redirect_webcam);
    assert!(!desk.extras.redirect_com_ports);
    assert!(desk.extras.redirect_smart_cards, "smart cards are kept");
    assert!(desk.allow_tls_only, "the file's NLA choice is kept");
}

#[test]
fn replacing_a_profile_with_an_rdp_file_keeps_the_switch_the_user_had_on() {
    let dir = tempfile::tempdir().expect("dir");
    let mut saved =
        heimdall_core::store::ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let mut desk = Patch::of(&rdp_file::parse("full address:s:h.lab\n"))
        .expect("patch")
        .new_profile(ProfileId::new("desk-id"), "desk".to_owned());
    desk.redirect_drives = true;
    desk.follow_defaults = false;
    saved.merge_rdp([desk]);
    saved.save().expect("save");

    let mut app = App::new(config(dir.path()));
    read_rdp(
        &mut app,
        &[(
            "a/desk.rdp",
            "full address:s:h.lab\nredirectdrives:i:1\nusbdevicestoredirect:s:*\n",
        )],
    );
    app.update(Message::Rdp(RdpMessage::Conflict(0, Conflict::Replace)));
    app.update(Message::ConfirmDialog);
    let Some(Dialog::RdpDone(done)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(done.replaced, 1);
    assert_eq!(done.reset, [("desk".to_owned(), vec![TrustSwitch::Usb])]);
    let desk = &app.rdp_profiles()[0];
    assert!(desk.redirect_drives, "the user's own switch stays");
    assert!(!desk.extras.redirect_usb, "what the file turns on goes");
}

/// A file that turns both checks off.
const LOOSE_FILE: &str =
    "full address:s:new.lab\nenablecredsspsupport:i:0\nauthentication level:i:0\n";

/// Both checks, in the order they are listed.
const BOTH_CHECKS: [KeptSetting; 2] = [KeptSetting::Nla, KeptSetting::StrictServerAuthentication];

/// The app on a store holding one RDP profile named "desk", as `change` makes it.
fn app_with_desk(dir: &Path, change: impl FnOnce(&mut RdpProfile)) -> App {
    let mut saved =
        heimdall_core::store::ProfileStore::open(dir.join("profiles.toml")).expect("store");
    let mut desk = Patch::of(&rdp_file::parse("full address:s:h.lab\n"))
        .expect("patch")
        .new_profile(ProfileId::new("desk-id"), "desk".to_owned());
    desk.follow_defaults = false;
    change(&mut desk);
    saved.merge_rdp([desk]);
    saved.save().expect("save");
    App::new(config(dir))
}

/// The profile a file would write onto with what it leaves as saved here, and whether the file
/// turns NLA off.
type Previewed = (Option<(String, Vec<KeptSetting>)>, bool);

/// What the preview says of each file.
fn previewed(app: &App) -> Vec<Previewed> {
    let Some(Dialog::RdpPreview(preview)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    preview
        .rows
        .iter()
        .map(|row| (row.kept.clone(), row.turns_nla_off()))
        .collect()
}

/// Replaces with every file of the preview, returning what the summary says was kept.
fn replace_all(app: &mut App) -> Vec<(String, Vec<KeptSetting>)> {
    app.update(Message::Rdp(RdpMessage::ConflictAll(Conflict::Replace)));
    app.update(Message::ConfirmDialog);
    match &app.dialog {
        Some(Dialog::RdpDone(done)) => done.kept.clone(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn replacing_with_a_looser_rdp_file_keeps_the_checks_saved_here_and_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), |desk| {
        desk.extras.strict_server_authentication = true;
    });
    read_rdp(&mut app, &[("a/desk.rdp", LOOSE_FILE)]);
    let kept = replace_all(&mut app);

    let desk = &app.rdp_profiles()[0];
    assert_eq!(desk.host, "new.lab", "the file is written");
    assert!(!desk.allow_tls_only, "NLA stays required");
    assert!(desk.extras.strict_server_authentication);
    assert_eq!(kept, [("desk".to_owned(), BOTH_CHECKS.to_vec())]);
}

#[test]
fn a_replaced_profile_that_followed_strict_defaults_keeps_them_under_a_file_silent_on_both() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), |desk| {
        desk.follow_defaults = true;
        // Its own values, unused until the file stops it following the defaults.
        desk.allow_tls_only = true;
        desk.extras.strict_server_authentication = false;
    });
    let mut defaults = app.settings().rdp_defaults;
    defaults.strict_server_authentication = true;
    app.update(Message::Settings(SettingsMessage::RdpDefaults(defaults)));
    read_rdp(
        &mut app,
        &[(
            "a/desk.rdp",
            "full address:s:new.lab\nredirectclipboard:i:0\n",
        )],
    );
    app.update(Message::Rdp(RdpMessage::Conflict(0, Conflict::Replace)));
    assert_eq!(
        previewed(&app),
        [(None, false)],
        "the file threatens neither check"
    );
    let kept = replace_all(&mut app);

    let desk = &app.rdp_profiles()[0];
    assert!(!desk.follow_defaults, "the file gives settings of its own");
    assert!(!desk.redirect_clipboard);
    assert!(!desk.allow_tls_only && desk.extras.strict_server_authentication);
    assert_eq!(kept, []);
}

#[test]
fn a_replaced_profile_that_followed_strict_defaults_keeps_them_under_a_looser_file_and_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), |desk| {
        desk.follow_defaults = true;
        // Its own values, not in use while it follows the defaults.
        desk.allow_tls_only = true;
        desk.extras.strict_server_authentication = false;
    });
    let mut defaults = app.settings().rdp_defaults;
    defaults.strict_server_authentication = true;
    app.update(Message::Settings(SettingsMessage::RdpDefaults(defaults)));
    read_rdp(&mut app, &[("a/desk.rdp", LOOSE_FILE)]);
    app.update(Message::Rdp(RdpMessage::Conflict(0, Conflict::Replace)));
    let expected = ("desk".to_owned(), BOTH_CHECKS.to_vec());
    assert_eq!(previewed(&app), [(Some(expected.clone()), false)]);
    assert_eq!(replace_all(&mut app), [expected]);

    let desk = &app.rdp_profiles()[0];
    assert!(!desk.follow_defaults, "the file gives settings of its own");
    assert!(!desk.allow_tls_only && desk.extras.strict_server_authentication);
}

#[test]
fn a_replaced_profile_takes_from_an_rdp_file_the_checks_it_did_not_have() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), |desk| desk.allow_tls_only = true);
    read_rdp(
        &mut app,
        &[(
            "a/desk.rdp",
            "full address:s:new.lab\nenablecredsspsupport:i:1\nauthentication level:i:1\n",
        )],
    );
    assert!(replace_all(&mut app).is_empty());
    let desk = &app.rdp_profiles()[0];
    assert!(!desk.allow_tls_only && desk.extras.strict_server_authentication);

    // As loose as the file: nothing to keep.
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), |desk| desk.allow_tls_only = true);
    read_rdp(&mut app, &[("a/desk.rdp", LOOSE_FILE)]);
    assert!(replace_all(&mut app).is_empty());
    let desk = &app.rdp_profiles()[0];
    assert!(desk.allow_tls_only && !desk.extras.strict_server_authentication);
}

#[test]
fn two_rdp_files_replacing_one_profile_keep_its_checks_and_list_it_once() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), |desk| {
        desk.extras.strict_server_authentication = true;
    });
    read_rdp(
        &mut app,
        &[("a/desk.rdp", LOOSE_FILE), ("b/desk.rdp", LOOSE_FILE)],
    );
    let kept = replace_all(&mut app);
    assert_eq!(app.rdp_profiles().len(), 1);
    let desk = &app.rdp_profiles()[0];
    assert!(!desk.allow_tls_only && desk.extras.strict_server_authentication);
    assert_eq!(kept, [("desk".to_owned(), BOTH_CHECKS.to_vec())]);
}

#[test]
fn the_rdp_preview_names_the_rdp_profile_and_not_one_of_another_protocol() {
    let dir = tempfile::tempdir().expect("dir");
    let mut saved =
        heimdall_core::store::ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let report = heimdall_core::import::csharp::import(
        r#"[{"id":"t","displayName":"DESK","remoteServer":"t.lab","connectionType":"TELNET"}]"#,
        None,
    )
    .expect("telnet");
    assert_eq!(report.telnet.len(), 1);
    saved.merge_telnet(report.telnet);
    saved.save().expect("save");
    let mut app = app_with_desk(dir.path(), |desk| {
        desk.extras.strict_server_authentication = true;
    });
    read_rdp(&mut app, &[("a/Desk.rdp", LOOSE_FILE)]);
    app.update(Message::Rdp(RdpMessage::Conflict(0, Conflict::Replace)));
    let expected = ("desk".to_owned(), BOTH_CHECKS.to_vec());
    assert_eq!(previewed(&app), [(Some(expected.clone()), false)]);
    assert_eq!(replace_all(&mut app), [expected]);
}

#[test]
fn the_rdp_preview_says_what_a_replace_would_keep_and_only_then() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with_desk(dir.path(), |desk| {
        desk.extras.strict_server_authentication = true;
    });
    read_rdp(&mut app, &[("a/desk.rdp", LOOSE_FILE)]);
    assert_eq!(previewed(&app), [(None, true)], "renamed at first");

    app.update(Message::Rdp(RdpMessage::Conflict(0, Conflict::Replace)));
    assert_eq!(
        previewed(&app),
        [(Some(("desk".to_owned(), BOTH_CHECKS.to_vec())), false)],
        "NLA kept is not said to be turned off"
    );

    app.update(Message::Rdp(RdpMessage::Conflict(0, Conflict::AutoRename)));
    assert_eq!(previewed(&app), [(None, true)]);
    app.update(Message::ConfirmDialog);
    let renamed = app
        .rdp_profiles()
        .iter()
        .find(|profile| profile.name != "desk")
        .expect("renamed");
    assert!(renamed.allow_tls_only, "a new profile takes the file's");
}

#[test]
fn the_automatic_import_of_the_c_sharp_data_keeps_its_switches_on_windows_only() {
    let dir = tempfile::tempdir().expect("dir");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir(&legacy).expect("legacy");
    std::fs::write(legacy.join("servers.json"), SERVERS).expect("servers");
    let mut config = config(dir.path());
    config.legacy_dir = Some(legacy);
    let mut app = App::new(config);
    app.update(Message::ImportLegacy);
    let kept = app.profiles()[0].forward_agent;
    assert_eq!(kept, cfg!(windows), "kept on Windows, reset elsewhere");
    assert_eq!(app.rdp_profiles()[0].redirect_drives, cfg!(windows));
    if cfg!(windows) {
        assert!(
            summary_warnings(&app).is_empty(),
            "this computer's own data lists nothing: {:?}",
            summary_warnings(&app)
        );
    } else {
        assert_reset_listed(summary_warnings(&app));
    }
}

#[test]
fn only_the_chosen_profiles_are_listed_in_the_summary() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    read(&mut app, "servers.json", SERVERS);
    // Rows are in the file's order: "jump" first, "desk" second. Only "desk" is kept.
    app.update(Message::ProfileImport(ProfileImportMessage::Choose(0)));
    app.update(Message::ConfirmDialog);
    assert_eq!(app.profiles().len(), 0);
    let warnings = summary_warnings(&app);
    assert!(
        warnings.iter().all(|warning| !matches!(
            warning,
            FileWarning::TrustSwitchesTurnedOff { profile, .. }
                | FileWarning::PathCleared { profile, .. } if profile == "jump"
        )),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().any(|warning| matches!(
            warning,
            FileWarning::TrustSwitchesTurnedOff { profile, .. } if profile == "desk"
        )),
        "{warnings:?}"
    );
}

#[test]
fn a_replace_row_of_the_preview_lists_only_what_it_turns_on() {
    let dir = tempfile::tempdir().expect("dir");
    let mut saved =
        heimdall_core::store::ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let mut desk = Patch::of(&rdp_file::parse("full address:s:h.lab\n"))
        .expect("patch")
        .new_profile(ProfileId::new("desk-id"), "desk".to_owned());
    desk.redirect_drives = true;
    desk.follow_defaults = false;
    saved.merge_rdp([desk]);
    saved.save().expect("save");
    let mut app = App::new(config(dir.path()));
    read_rdp(
        &mut app,
        &[(
            "a/desk.rdp",
            "full address:s:h.lab\nredirectdrives:i:1\nusbdevicestoredirect:s:*\n",
        )],
    );
    let switches = |app: &App| match &app.dialog {
        Some(Dialog::RdpPreview(preview)) => preview.rows[0].reset.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        switches(&app),
        [TrustSwitch::Drives, TrustSwitch::Usb],
        "renamed by default: everything the file turns on goes"
    );
    app.update(Message::Rdp(RdpMessage::Conflict(0, Conflict::Replace)));
    assert_eq!(
        switches(&app),
        [TrustSwitch::Usb],
        "the drive was the user's"
    );
}

/// Sessions of text whose file asks for a transcript of each, in clear, by the profile itself.
const RECORDED: &str = r#"[
  {"id":"s1","displayName":"shell","remoteServer":"s.lab","connectionType":"SSH",
   "sessionLoggingOverride":true},
  {"id":"t1","displayName":"switch","remoteServer":"t.lab","connectionType":"Telnet",
   "sessionLoggingOverride":true},
  {"id":"l1","displayName":"prompt","connectionType":"LOCAL","localShellExecutable":"pwsh",
   "sessionLoggingOverride":true}
]"#;

/// The session logging choices of the SSH, Telnet and local profiles of `app`.
fn session_logging(app: &App) -> [Option<bool>; 3] {
    [
        app.profiles()[0].session_logging,
        app.telnet_profiles()[0].session_logging,
        app.local_profiles()[0].session_logging,
    ]
}

fn assert_session_logging_listed(warnings: &[FileWarning]) {
    for name in ["shell", "switch", "prompt"] {
        assert!(
            warnings.contains(&FileWarning::TrustSwitchesTurnedOff {
                profile: name.to_owned(),
                switches: vec![TrustSwitch::SessionLogging],
            }),
            "{name}: {warnings:?}"
        );
    }
}

#[test]
fn a_picked_file_never_turns_session_transcripts_on_and_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = App::new(config(dir.path()));
    read(&mut app, "servers.json", RECORDED);
    app.update(Message::ConfirmDialog);
    assert_eq!(session_logging(&app), [None; 3]);
    assert_session_logging_listed(summary_warnings(&app));
}

#[test]
fn the_automatic_import_keeps_session_transcripts_on_windows_only() {
    let dir = tempfile::tempdir().expect("dir");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir(&legacy).expect("legacy");
    std::fs::write(legacy.join("servers.json"), RECORDED).expect("servers");
    let mut config = config(dir.path());
    config.legacy_dir = Some(legacy);
    let mut app = App::new(config);
    app.update(Message::ImportLegacy);
    if cfg!(windows) {
        assert_eq!(session_logging(&app), [Some(true); 3]);
        assert!(
            summary_warnings(&app).is_empty(),
            "this computer's own data lists nothing: {:?}",
            summary_warnings(&app)
        );
    } else {
        assert_eq!(session_logging(&app), [None; 3]);
        assert_session_logging_listed(summary_warnings(&app));
    }
}

#[test]
fn the_automatic_import_names_the_profiles_recorded_by_their_own_setting() {
    let dir = tempfile::tempdir().expect("dir");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir(&legacy).expect("legacy");
    std::fs::write(legacy.join("servers.json"), RECORDED).expect("servers");
    let mut config = config(dir.path());
    config.legacy_dir = Some(legacy);
    let mut app = App::new(config);
    app.update(Message::ImportLegacy);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    let recording: &[&str] = if cfg!(windows) {
        &["shell", "switch", "prompt"]
    } else {
        &[]
    };
    assert_eq!(&*summary.recording, recording);
    if cfg!(windows) {
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
    }
}

#[test]
fn a_shell_outside_a_tab_is_not_named_as_recorded() {
    let dir = tempfile::tempdir().expect("dir");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir(&legacy).expect("legacy");
    std::fs::write(
        legacy.join("servers.json"),
        r#"[
          {"id":"p1","displayName":"putty","remoteServer":"p.lab","connectionType":"SSH",
           "sshMode":"External","sessionLoggingOverride":true},
          {"id":"f1","displayName":"files","remoteServer":"f.lab","connectionType":"SFTP",
           "sessionLoggingOverride":true},
          {"id":"a1","displayName":"admin","connectionType":"LOCAL","localShellExecutable":"pwsh",
           "localShellElevated":true,"sessionLoggingOverride":true},
          {"id":"s1","displayName":"tab","remoteServer":"s.lab","connectionType":"SSH",
           "sessionLoggingOverride":true}
        ]"#,
    )
    .expect("servers");
    let mut config = config(dir.path());
    config.legacy_dir = Some(legacy);
    let mut app = App::new(config);
    app.update(Message::ImportLegacy);
    assert!(app.local_profiles()[0].command.run_as_administrator);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    let recording: &[&str] = if cfg!(windows) { &["tab"] } else { &[] };
    assert_eq!(&*summary.recording, recording);
}
