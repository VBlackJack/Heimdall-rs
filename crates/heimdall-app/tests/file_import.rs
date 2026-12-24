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

//! "Import Sessions": a picked file told by its kind, the number of its sessions asked
//! about, then merged, as the C# Heimdall's.

use std::path::Path;

use heimdall_app::{
    App, AppConfig, Dialog, Effect, FileKind, ImportFile, ImportSummary, Message, SessionsMessage,
    SystemCredentials,
};
use heimdall_core::import::foreign::FileWarning;
use heimdall_core::profile::ProfileId;
use heimdall_core::store::MergeReport;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

fn app(dir: &Path) -> App {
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

fn read(app: &mut App, name: &str, text: &str, settings: Option<&str>) -> Vec<Effect> {
    app.update(Message::Sessions(SessionsMessage::FileRead(Ok(
        ImportFile {
            name: name.to_owned(),
            text: text.to_owned(),
            settings: settings.map(str::to_owned),
            rename: "{name} (Imported {n})".to_owned(),
        },
    ))))
}

const MOBA: &str = "[Bookmarks]\nSubRep=Lab\nweb= #109#0%web.lab%22%root\ndc= #91#4%dc.lab%3389%admin\n[Passwords]\nroot@web.lab=x\n";

#[test]
fn the_kind_is_told_by_the_extension_and_an_xml_file_by_its_root() {
    assert_eq!(FileKind::of("s.MXTSESSIONS", ""), FileKind::MobaXterm);
    assert_eq!(FileKind::of("MobaXterm.ini", ""), FileKind::MobaXterm);
    assert_eq!(FileKind::of("a.mobaconf", ""), FileKind::MobaXterm);
    assert_eq!(FileKind::of("estate.rdg", ""), FileKind::RdcMan);
    assert_eq!(
        FileKind::of("confCons.xml", "<Connections/>"),
        FileKind::MRemoteNg
    );
    assert_eq!(
        FileKind::of("old.xml", "<RDCMan><file/></RDCMan>"),
        FileKind::RdcMan
    );
    assert_eq!(FileKind::of("servers.json", "[]"), FileKind::Heimdall);
    assert_eq!(FileKind::of("no-extension", "[]"), FileKind::Heimdall);
}

#[test]
fn the_import_starts_by_asking_for_the_file() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let effects = app.update(Message::Sessions(SessionsMessage::File));
    assert!(matches!(effects.as_slice(), [Effect::PickSessionsFile]));
}

#[test]
fn a_mobaxterm_file_is_asked_about_then_merged_under_ids_built_from_its_folders_and_names() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(&mut app, "sessions.mxtsessions", MOBA, None);
    let Some(Dialog::ConfirmImportFile(pending)) = &app.dialog else {
        panic!("not asked: {:?}", app.dialog);
    };
    assert_eq!(pending.kind, FileKind::MobaXterm);
    assert_eq!(pending.count(), 2);
    assert!(
        app.profiles().is_empty(),
        "nothing merged before the answer"
    );

    app.update(Message::ConfirmDialog);
    assert_eq!(
        app.dialog,
        Some(Dialog::ImportDone(ImportSummary {
            merged: MergeReport {
                added: 2,
                updated: 0,
                unchanged: 0
            },
            skipped: Vec::new(),
            warnings: Vec::new(),
            stored_credentials: Some(1),
            dropped: Vec::new(),
            host_keys: None,
            scheduled: None,
            settings_unreadable: None,
            preferences: None,
            certificates: None,
            gateways: heimdall_core::import::gateways::Reconciliation::default(),
            actions: None,
            unlimited: 0,
            recording: Box::default(),
        }))
    );
    let web = &app.profiles()[0];
    assert_eq!(
        (web.host.as_str(), web.group.as_deref()),
        ("web.lab", Some("Lab"))
    );
    assert!(
        !web.id.as_str().starts_with("foreign-"),
        "{}",
        web.id.as_str()
    );
    assert_ne!(web.id, app.rdp_profiles()[0].id);

    // As the C# `BuildId`: a session is named by its folder and name, so the same file again
    // is the same sessions, found and left as they are.
    assert_eq!(
        web.id.as_str(),
        "mobaxterm-6e9f83b07c517d055fc1ed2f2ab926e6"
    );
    assert_eq!(
        app.rdp_profiles()[0].id.as_str(),
        "mobaxterm-fb59de6dec56fbee98061133eef2c925"
    );
    read(&mut app, "sessions.mxtsessions", MOBA, None);
    app.update(Message::ConfirmDialog);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(
        summary.merged,
        MergeReport {
            added: 0,
            updated: 0,
            unchanged: 2
        }
    );
    assert_eq!((app.profiles().len(), app.rdp_profiles().len()), (1, 1));
}

/// The id of the `web` session of [`MOBA`], as the C# `BuildId` writes it for `Lab` and `web`.
const WEB_ID: &str = "mobaxterm-6e9f83b07c517d055fc1ed2f2ab926e6";

/// The id of the `dc` session of [`MOBA`].
const DC_ID: &str = "mobaxterm-fb59de6dec56fbee98061133eef2c925";

/// An app over `dir` whose saved passwords go to `system`.
fn app_with(dir: &Path, system: &SystemCredentials) -> App {
    App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: system.clone(),
    })
}

/// A file read and confirmed: what its import said.
fn import(app: &mut App, name: &str, text: &str) -> ImportSummary {
    read(app, name, text, None);
    app.update(Message::ConfirmDialog);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    summary.clone()
}

/// Gives profile `id` a saved password in the system's store.
fn save_password(system: &SystemCredentials, id: &str) {
    let SystemCredentials::Memory(entries) = system else {
        unreachable!()
    };
    entries.lock().expect("entries").insert(
        heimdall_core::credentials::password_entry(&ProfileId::new(id)),
        zeroize::Zeroizing::new(b"saved".to_vec()),
    );
}

fn has_password(system: &SystemCredentials, id: &str) -> bool {
    let SystemCredentials::Memory(entries) = system else {
        unreachable!()
    };
    entries
        .lock()
        .expect("entries")
        .contains_key(&heimdall_core::credentials::password_entry(
            &ProfileId::new(id),
        ))
}

#[test]
fn a_mobaxterm_re_import_keeps_the_favorite_tags_order_and_folder_the_user_gave() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    // As the C# Heimdall's own `servers.json` holds it under the same identifier: moved to
    // another folder, a favorite, described and placed by the user.
    let servers = format!(
        r#"[{{"id":"{WEB_ID}","displayName":"web","remoteServer":"old.lab","connectionType":"SSH",
        "group":"Moved","isFavorite":true,"tags":"keep","sortOrder":7,"sshKeyPath":"/keys/mine",
        "sshCompression":true}}]"#
    );
    read(&mut app, "servers.json", &servers, None);
    app.update(Message::ConfirmDialog);
    assert_eq!(app.profiles()[0].host, "old.lab");

    let summary = import(&mut app, "sessions.mxtsessions", MOBA);
    assert_eq!(
        summary.merged,
        MergeReport {
            added: 1,
            updated: 1,
            unchanged: 0
        },
        "web is found by its id and updated, dc is new"
    );
    assert_eq!(app.profiles().len(), 1, "no duplicate");
    let web = &app.profiles()[0];
    assert_eq!(
        (web.host.as_str(), web.username.as_deref()),
        ("web.lab", Some("root"))
    );
    assert_eq!(web.group.as_deref(), Some("Moved"));
    assert_eq!(web.key_path.as_deref(), Some(Path::new("/keys/mine")));
    assert!(web.compression);
    assert!(app.is_favorite(&web.id));
    let saved =
        heimdall_core::store::ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let metadata = saved.metadata(&web.id).expect("metadata");
    assert_eq!(metadata.tags, "keep");
    assert_eq!(metadata.sort_order, Some(7));
    assert_ne!(
        metadata.origin,
        Some(heimdall_core::metadata::ProfileOrigin::MobaXterm),
        "what the file says of a session found again is not written over what it had"
    );
}

#[test]
fn a_first_mobaxterm_import_takes_the_agent_forwarding_the_file_says_and_a_re_import_the_users() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    // Field 11 is the compression, field 12 the agent forwarding.
    let off = "[Bookmarks]\nweb= #109#0%web.lab%22%root%%%%%%%%%0%0\n";
    let on = "[Bookmarks]\nweb= #109#0%web.lab%22%root%%%%%%%%%1%1\n";
    import(&mut app, "s.mxtsessions", on);
    assert!(
        !app.profiles()[0].forward_agent,
        "on in the file: turned off by the import, as every picked file"
    );
    assert!(app.profiles()[0].compression, "compression is the file's");
    // The file says off, the user turns it on.
    import(&mut app, "s.mxtsessions", off);
    // The user turns it on; the file still says off.
    let mut mine = app.profiles()[0].clone();
    mine.forward_agent = true;
    mine.compression = true;
    let mut store =
        heimdall_core::store::ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    store.merge([mine]);
    store.save().expect("save");
    let mut app = self::app(dir.path());
    import(&mut app, "s.mxtsessions", off);
    assert!(
        app.profiles()[0].forward_agent && app.profiles()[0].compression,
        "kept on re-import"
    );
}

#[test]
fn a_saved_password_is_kept_while_the_session_points_to_the_same_place_and_forgotten_when_it_moves()
{
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app_with(dir.path(), &system);
    import(&mut app, "s.mxtsessions", MOBA);
    save_password(&system, WEB_ID);
    save_password(&system, DC_ID);

    let same = import(&mut app, "s.mxtsessions", MOBA);
    assert_eq!(same.merged.unchanged, 2);
    assert!(has_password(&system, WEB_ID) && has_password(&system, DC_ID));
    assert!(same.warnings.is_empty());

    // The host of web changes: its password was typed for the old one.
    let moved = "[Bookmarks]\nSubRep=Lab\nweb= #109#0%other.lab%22%root\n\
                 dc= #91#4%dc.lab%3389%admin\n";
    let summary = import(&mut app, "s.mxtsessions", moved);
    assert_eq!(summary.merged.updated, 1);
    assert!(!has_password(&system, WEB_ID), "forgotten on a host change");
    assert!(
        has_password(&system, DC_ID),
        "kept for the one that did not move"
    );
    assert!(summary.warnings.is_empty());

    // A gateway appearing on dc is a route change too.
    save_password(&system, WEB_ID);
    let routed = "[Bookmarks]\nSubRep=Lab\nweb= #109#0%other.lab%22%root\n\
                  dc= #91#4%dc.lab%3389%admin%%%%%%%%%%jump.lab%22%ops\n";
    import(&mut app, "s.mxtsessions", routed);
    assert!(
        !has_password(&system, DC_ID),
        "forgotten on a gateway change"
    );
    assert!(has_password(&system, WEB_ID), "web did not move this time");
}

#[tokio::test]
async fn a_password_that_a_locked_vault_keeps_is_said_in_the_summary() {
    const MASTER: &str = "correct horse battery staple";
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    import(&mut app, "s.mxtsessions", MOBA);
    app.update(Message::ShowVault);
    let effects = app.update(Message::SubmitVault {
        password: heimdall_ssh::Secret::new(MASTER.to_owned()),
        new: None,
        confirm: Some(heimdall_ssh::Secret::new(MASTER.to_owned())),
    });
    let Ok(
        [
            Effect::OpenVault {
                path,
                password,
                job,
                ticket,
            },
        ],
    ) = <[Effect; 1]>::try_from(effects)
    else {
        panic!("expected OpenVault");
    };
    let result = heimdall_app::open_vault(path, password, job).await;
    app.update(Message::VaultOpened(ticket, result));
    // The vault closed without the lock screen, which takes every dialog: started again, the
    // start's unlock left aside.
    drop(app);
    let mut app = self::app(dir.path());
    app.dialog = None;

    let moved = "[Bookmarks]\nSubRep=Lab\nweb= #109#0%other.lab%22%root\n\
                 dc= #91#4%dc.lab%3389%admin\n";
    let summary = import(&mut app, "s.mxtsessions", moved);
    assert_eq!(
        summary.warnings,
        [FileWarning::PasswordNotCleared {
            profile: "web".to_owned()
        }],
        "the vault is locked: the password cannot be looked at, so the user is told"
    );
}

#[test]
fn a_session_through_a_jump_host_is_found_again_without_a_new_gateway_nor_a_lost_password() {
    let dir = tempfile::tempdir().expect("dir");
    let system = SystemCredentials::memory();
    let mut app = app_with(dir.path(), &system);
    let text = "[Bookmarks]\nSubRep=Lab\nweb= #109#0%web.lab%22%root%%%%%jump.lab%22%ops\n";
    let first = import(&mut app, "s.mxtsessions", text);
    assert_eq!(first.gateways.created, 1);
    let gateway = app.profiles()[0].gateway.clone();
    assert!(gateway.is_some());
    save_password(&system, WEB_ID);

    let second = import(&mut app, "s.mxtsessions", text);
    assert_eq!(
        second.merged,
        MergeReport {
            added: 0,
            updated: 0,
            unchanged: 1
        }
    );
    assert_eq!(second.gateways.created, 0, "the saved gateway is reused");
    assert_eq!(app.gateways().len(), 1);
    assert_eq!(app.profiles()[0].gateway, gateway);
    assert!(has_password(&system, WEB_ID), "the route did not change");
}

#[test]
fn a_duplicate_in_one_mobaxterm_file_is_said_and_the_first_is_kept() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let text = "[Bookmarks]\nSubRep=Lab\nweb= #109#0%a.lab%22%root\n\
                [Bookmarks_1]\nSubRep=Lab\nweb= #109#0%b.lab%22%root\n";
    read(&mut app, "s.mxtsessions", text, None);
    let Some(Dialog::ConfirmImportFile(pending)) = &app.dialog else {
        panic!("not asked: {:?}", app.dialog);
    };
    assert_eq!(pending.count(), 1);
    assert_eq!(
        pending.warnings,
        [FileWarning::DuplicateSession {
            session: "web".to_owned(),
            folder: "Lab".to_owned()
        }]
    );
    app.update(Message::ConfirmDialog);
    assert_eq!(app.profiles().len(), 1);
    assert_eq!(app.profiles()[0].host, "a.lab");
}

#[test]
fn an_mremoteng_or_rdcman_file_imported_twice_still_adds_its_sessions_again() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let mremoteng = r#"<Connections><Node Name="Lab" Type="Container"><Node Name="web" Hostname="w.lab" Protocol="SSH2"/></Node></Connections>"#;
    import(&mut app, "confCons.xml", mremoteng);
    let again = import(&mut app, "confCons.xml", mremoteng);
    assert_eq!(again.merged.added, 1, "new identifiers, as the C#");
    assert_eq!(app.profiles().len(), 2);

    let rdcman = "<RDCMan><file><properties><name>E</name></properties><group>\
                  <properties><name>Paris</name></properties><server><properties>\
                  <name>dc.lab</name></properties></server></group></file></RDCMan>";
    import(&mut app, "estate.rdg", rdcman);
    let again = import(&mut app, "estate.rdg", rdcman);
    assert_eq!(again.merged.added, 1);
    assert_eq!(app.rdp_profiles().len(), 2);
}

#[test]
fn a_heimdall_document_keeps_its_ids_and_reads_its_settings_beside_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let servers = r#"[{"id":"a1","displayName":"web","remoteServer":"web.lab","connectionType":"SSH","group":"Lab"}]"#;
    let settings = r#"{"groupDefaults":{"Lab":{"sshUsername":"deploy"}}}"#;
    read(&mut app, "servers.json", servers, Some(settings));
    assert!(
        matches!(app.dialog, Some(Dialog::ProfileImportPreview(_))),
        "previewed: {:?}",
        app.dialog
    );
    app.update(Message::ConfirmDialog);
    let web = &app.profiles()[0];
    assert_eq!(
        (web.id.as_str(), web.username.as_deref()),
        ("a1", Some("deploy")),
        "the id kept, the group default applied"
    );
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("no report");
    };
    assert_eq!(summary.stored_credentials, None, "no password notice");

    // As the C#: the same id again is a clash, auto-renamed at first.
    read(&mut app, "servers.json", servers, Some(settings));
    app.update(Message::ConfirmDialog);
    let names: Vec<&str> = app.profiles().iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["web", "web (Imported 2)"]);
    assert_ne!(app.profiles()[1].id.as_str(), "a1", "a fresh id");
}

#[test]
fn an_mremoteng_file_of_empty_folders_asks_then_creates_them_in_file_order() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(
        &mut app,
        "confCons.xml",
        r#"<Connections><Node Name="Zed" Type="Container"><Node Name="In" Type="Container"/></Node><Node Name="Alpha" Type="Container"/></Connections>"#,
        None,
    );
    let Some(Dialog::ConfirmImportFile(pending)) = &app.dialog else {
        panic!("not asked: {:?}", app.dialog);
    };
    assert_eq!(pending.count(), 0);
    assert!(pending.folders_only());
    assert_eq!(pending.folders, ["Zed", "Zed/In", "Alpha"]);

    app.update(Message::ConfirmDialog);
    assert!(app.profiles().is_empty());
    assert_eq!(app.folder_paths(), ["Alpha", "Zed", "Zed/In"]);
    // C# ImportEmptyFoldersCreated: the folders made are counted.
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("not done: {:?}", app.dialog);
    };
    assert_eq!(
        summary.warnings,
        [FileWarning::EmptyFoldersCreated { count: 3 }]
    );

    // Again: every folder is there, nothing is left to ask about.
    read(
        &mut app,
        "confCons.xml",
        r#"<Connections><Node Name="Alpha" Type="Container"/></Connections>"#,
        None,
    );
    assert!(matches!(app.dialog, Some(Dialog::ImportNothing { .. })));
}

#[test]
fn an_mremoteng_empty_folder_is_kept_beside_the_sessions_of_the_file() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(
        &mut app,
        "confCons.xml",
        r#"<Connections><Node Name="Lab" Type="Container"><Node Name="web" Hostname="w.lab" Protocol="SSH2"/><Node Name="Spare" Type="Container"/></Node></Connections>"#,
        None,
    );
    let Some(Dialog::ConfirmImportFile(pending)) = &app.dialog else {
        panic!("not asked: {:?}", app.dialog);
    };
    assert_eq!(pending.count(), 1);
    assert!(!pending.folders_only());
    app.update(Message::ConfirmDialog);
    assert_eq!(app.profiles().len(), 1);
    assert_eq!(app.folder_paths(), ["Lab", "Lab/Spare"]);
    // Lab came with its session: only Spare is counted.
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("not done: {:?}", app.dialog);
    };
    assert_eq!(
        summary.warnings,
        [FileWarning::EmptyFoldersCreated { count: 1 }]
    );
}

#[test]
fn a_file_giving_nothing_says_so_with_why() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(
        &mut app,
        "confCons.xml",
        r#"<Connections FullFileEncryption="true"/>"#,
        None,
    );
    assert_eq!(
        app.dialog,
        Some(Dialog::ImportNothing {
            skipped: Vec::new(),
            warnings: vec![FileWarning::FullyEncrypted],
        })
    );

    read(
        &mut app,
        "confCons.xml",
        r#"<Connections><Node Name="site" Protocol="HTTP" Hostname="s.lab"/></Connections>"#,
        None,
    );
    let Some(Dialog::ImportNothing { skipped, warnings }) = &app.dialog else {
        panic!("not nothing: {:?}", app.dialog);
    };
    assert_eq!(skipped.len(), 1, "the session left out is said");
    assert!(warnings.is_empty());
}

#[test]
fn an_unreadable_file_or_document_is_a_failed_import() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::Sessions(SessionsMessage::FileRead(Err(
        "gone".to_owned()
    ))));
    assert_eq!(
        app.dialog,
        Some(Dialog::ImportFailed {
            detail: "gone".to_owned()
        })
    );
    read(&mut app, "servers.json", "{not json", None);
    assert!(matches!(app.dialog, Some(Dialog::ImportFailed { .. })));
}

#[test]
fn the_file_read_never_appears_in_a_log() {
    let message = Message::Sessions(SessionsMessage::FileRead(Ok(ImportFile {
        name: "sessions.mxtsessions".to_owned(),
        text: "secret.lab".to_owned(),
        settings: Some("hidden".to_owned()),
        rename: "{name} (Imported {n})".to_owned(),
    })));
    let logged = format!("{message:?}");
    assert!(
        !logged.contains("secret.lab") && !logged.contains("hidden"),
        "{logged}"
    );
    assert!(logged.contains("sessions.mxtsessions"));
}

/// A `WinRM` profile over HTTPS that skips the certificate check, as the C# writes it.
const WINRM_SKIPPING_CHECKS: &str = r#"[{"id":"w1","displayName":"dc","remoteServer":"dc.lab","connectionType":"WINRM","winRmUseSsl":true,"winRmSkipCertificateCheck":true}]"#;

#[test]
fn an_imported_winrm_profile_checks_its_host_certificate_whatever_the_file_says() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(&mut app, "servers.json", WINRM_SKIPPING_CHECKS, None);
    app.update(Message::ConfirmDialog);
    let [dc] = app.winrm_profiles() else {
        panic!("one profile: {:?}", app.winrm_profiles());
    };
    assert!(dc.use_ssl, "HTTPS is kept");
    assert!(
        !dc.skip_certificate_check,
        "a file written elsewhere does not decide that this host's certificate goes unchecked"
    );
}

#[test]
fn a_picked_file_never_carries_the_servers_it_trusts_over() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let settings = r#"{"trustedHostKeysV2": {"dc.lab:22":
        {"fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}"#;
    read(
        &mut app,
        "servers.json",
        WINRM_SKIPPING_CHECKS,
        Some(settings),
    );
    app.update(Message::ConfirmDialog);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(summary.host_keys, None, "not said: not done");
    let pins = heimdall_ssh::Pins::beside(&dir.path().join("known_hosts"));
    assert!(
        !pins.path().exists(),
        "a file written elsewhere trusts nothing here"
    );
}

/// A file sharing a bastion with this machine's saved one under its own identifier, and two
/// gateways on the same host that are not that one: another user, another port.
const SHARED_BASTION: &str = r#"{"schemaVersion": 2,
    "servers": [
        {"id": "db", "displayName": "DB", "remoteServer": "db.internal",
         "connectionType": "SSH", "sshGatewayId": "theirs"},
        {"id": "dc", "displayName": "DC", "remoteServer": "dc.internal",
         "connectionType": "RDP", "sshGatewayId": "theirs"},
        {"id": "web", "displayName": "Web", "remoteServer": "web.internal",
         "connectionType": "SSH", "sshGatewayId": "as-admin"},
        {"id": "api", "displayName": "API", "remoteServer": "api.internal",
         "connectionType": "SSH", "sshGatewayId": "other-port"}],
    "gateways": [
        {"id": "theirs", "name": "Their bastion", "host": "bastion.example.org",
         "port": 2222, "user": "jump"},
        {"id": "as-admin", "name": "As admin", "host": "bastion.example.org",
         "port": 2222, "user": "admin"},
        {"id": "other-port", "name": "Other port", "host": "bastion.example.org",
         "port": 22, "user": "jump"}]}"#;

#[test]
fn an_imported_gateway_with_the_address_of_a_saved_one_is_that_one_its_profiles_rewired() {
    use heimdall_core::import::gateways::Reconciliation;
    use heimdall_core::profile::{ProfileId, SshGateway};
    use heimdall_core::store::ProfileStore;

    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge_gateways([SshGateway {
        certificate_path: None,
        id: ProfileId::new("saved"),
        name: "Bastion".to_owned(),
        // The host in other case: the same machine, as the C# compares it.
        host: "Bastion.Example.ORG".to_owned(),
        port: 2222,
        username: Some("jump".to_owned()),
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    store.save().expect("save");
    let mut app = app(dir.path());
    read(&mut app, "servers.json", SHARED_BASTION, None);
    app.update(Message::ConfirmDialog);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(
        summary.gateways,
        Reconciliation {
            created: 2,
            merged: 1,
            orphans: 0
        },
        "as the C# summary counts them"
    );
    assert_eq!(summary.merged.added, 4, "the profiles alone");

    let saved = ProfileStore::open(&profiles_file).expect("saved");
    let ids: Vec<&str> = saved.gateways().iter().map(|g| g.id.as_str()).collect();
    assert_eq!(
        ids,
        ["saved", "as-admin", "other-port"],
        "no second bastion; another user or port stays a gateway of its own"
    );
    let through = |id: &str| {
        saved
            .ssh_profiles()
            .iter()
            .find(|profile| profile.id.as_str() == id)
            .and_then(|profile| profile.gateway.clone())
            .expect("a gateway")
    };
    assert_eq!(through("db"), ProfileId::new("saved"), "rewired");
    assert_eq!(
        saved.rdp_profiles()[0].gateway,
        Some(ProfileId::new("saved")),
        "an RDP profile too"
    );
    assert_eq!(through("web"), ProfileId::new("as-admin"));
    assert_eq!(through("api"), ProfileId::new("other-port"));

    // The same file again: every gateway is one already saved.
    app.update(Message::DismissDialog);
    read(&mut app, "servers.json", SHARED_BASTION, None);
    app.update(Message::ConfirmDialog);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(
        summary.gateways,
        Reconciliation {
            created: 0,
            merged: 3,
            orphans: 0
        }
    );
    assert_eq!(
        ProfileStore::open(&profiles_file)
            .expect("saved")
            .gateways()
            .len(),
        3
    );
}

#[test]
fn an_imported_gateway_whose_identifier_names_another_saved_one_gets_one_of_its_own() {
    use heimdall_core::profile::{ProfileId, SshGateway};
    use heimdall_core::store::ProfileStore;

    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    let elsewhere = SshGateway {
        certificate_path: None,
        id: ProfileId::new("theirs"),
        name: "Elsewhere".to_owned(),
        host: "elsewhere.lab".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    };
    store.merge_gateways([elsewhere.clone()]);
    store.save().expect("save");
    let mut app = app(dir.path());
    read(&mut app, "servers.json", SHARED_BASTION, None);
    app.update(Message::ConfirmDialog);
    let saved = ProfileStore::open(&profiles_file).expect("saved");
    assert_eq!(saved.gateways()[0], elsewhere, "never replaced");
    let bastion = saved
        .gateways()
        .iter()
        .find(|gateway| gateway.name == "Their bastion")
        .expect("added");
    assert_ne!(bastion.id, elsewhere.id, "an identifier of its own");
    let db = saved
        .ssh_profiles()
        .iter()
        .find(|profile| profile.id.as_str() == "db")
        .expect("db");
    assert_eq!(db.gateway.as_ref(), Some(&bastion.id), "rewired to it");
}

/// An export from a build without gateways: its profiles name bastions the file does not
/// hold, one of them saved on this machine.
const WITHOUT_GATEWAYS: &str = r#"{"schemaVersion": 2,
    "servers": [
        {"id": "db", "displayName": "DB", "remoteServer": "db.internal",
         "connectionType": "SSH", "sshGatewayId": "saved"},
        {"id": "dc", "displayName": "DC", "remoteServer": "dc.internal",
         "connectionType": "RDP", "sshGatewayId": "gone"}]}"#;

#[test]
fn a_profile_whose_gateway_is_missing_is_imported_naming_it_and_counted_as_the_csharp_does() {
    use heimdall_core::import::gateways::Reconciliation;
    use heimdall_core::profile::{ProfileId, SshGateway};
    use heimdall_core::store::{ProfileStore, RouteError};

    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge_gateways([SshGateway {
        certificate_path: None,
        id: ProfileId::new("saved"),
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
    read(&mut app, "export.json", WITHOUT_GATEWAYS, None);
    app.update(Message::ConfirmDialog);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(summary.merged.added, 2, "neither left out");
    assert!(summary.skipped.is_empty(), "{:?}", summary.skipped);
    assert_eq!(
        summary.gateways,
        Reconciliation {
            created: 0,
            merged: 0,
            orphans: 1
        },
        "the gateway saved here resolves; the other is counted"
    );

    let saved = ProfileStore::open(&profiles_file).expect("saved");
    assert_eq!(
        saved.ssh_profiles()[0].gateway,
        Some(ProfileId::new("saved"))
    );
    let dc = &saved.rdp_profiles()[0];
    assert_eq!(
        dc.gateway,
        Some(ProfileId::new("gone")),
        "kept, as the C# keeps it, never connected direct"
    );
    assert_eq!(
        saved.route(dc.gateway.as_ref()),
        Err(RouteError::MissingGateway(ProfileId::new("gone"))),
        "connecting says the gateway is missing"
    );
}

#[test]
fn a_mobaxterm_login_variable_takes_the_value_of_the_settings_and_an_unknown_one_is_said() {
    use heimdall_app::SettingsMessage;
    let text = "[Bookmarks]\nweb= #109#0%web.lab%22%[TEAM]\ndb= #109#0%db.lab%22%[GHOST]\n";
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::Settings(SettingsMessage::MobaxtermVariables(
        std::collections::BTreeMap::from([("team".to_owned(), "ops".to_owned())]),
    )));
    assert_eq!(app.settings().mobaxterm_variables["team"], "ops");
    read(&mut app, "sessions.mxtsessions", text, None);
    let Some(Dialog::ConfirmImportFile(pending)) = &app.dialog else {
        panic!("not asked: {:?}", app.dialog);
    };
    assert_eq!(
        pending.warnings,
        [FileWarning::UnresolvedVariable {
            session: "db".to_owned(),
            name: "GHOST".to_owned()
        }]
    );
    app.update(Message::ConfirmDialog);
    let logins: Vec<_> = app
        .profiles()
        .iter()
        .map(|p| (p.host.as_str(), p.username.as_deref()))
        .collect();
    assert!(logins.contains(&("web.lab", Some("ops"))), "{logins:?}");
    assert!(logins.contains(&("db.lab", Some("[GHOST]"))), "{logins:?}");
    // A list a row of which the C# would refuse is not kept.
    app.update(Message::Settings(SettingsMessage::MobaxtermVariables(
        std::collections::BTreeMap::from([("1x".to_owned(), "a".to_owned())]),
    )));
    assert_eq!(app.settings().mobaxterm_variables.len(), 1);
    assert!(app.settings().mobaxterm_variables.contains_key("team"));
}

#[test]
fn a_mobaxterm_gateway_is_created_linked_and_counted_and_a_saved_one_is_reused() {
    use heimdall_core::import::gateways::Reconciliation;
    use heimdall_core::profile::{ProfileId, SshGateway};
    use heimdall_core::store::ProfileStore;

    let text = "[Bookmarks]\n\
        a= #109#0%a.lab%22%root%%%%%jump.lab%22%[team]\n\
        b= #109#0%b.lab%22%root%%%%%JUMP.lab%22%OPS\n\
        c= #109#0%c.lab%22%root%%%%%bastion.lab%2222%jb\n";
    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge_gateways([SshGateway {
        certificate_path: None,
        id: ProfileId::new("saved"),
        name: "Bastion".to_owned(),
        host: "bastion.lab".to_owned(),
        port: 2222,
        username: Some("jb".to_owned()),
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    store.save().expect("save");
    let mut app = app(dir.path());
    app.update(Message::Settings(
        heimdall_app::SettingsMessage::MobaxtermVariables(std::collections::BTreeMap::from([(
            "team".to_owned(),
            "ops".to_owned(),
        )])),
    ));
    read(&mut app, "sessions.mxtsessions", text, None);
    app.update(Message::ConfirmDialog);
    let Some(Dialog::ImportDone(summary)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(
        summary.gateways,
        Reconciliation {
            created: 1,
            merged: 1,
            orphans: 0
        },
        "jump.lab is one gateway for a and b (the variable resolved), bastion.lab is the saved one"
    );
    assert_eq!(app.gateways().len(), 2);
    let jump = app
        .gateways()
        .iter()
        .find(|g| g.host == "jump.lab")
        .expect("jump");
    assert_eq!(jump.username.as_deref(), Some("ops"));
    let route = |host: &str| {
        app.profiles()
            .iter()
            .find(|p| p.host == host)
            .and_then(|p| p.gateway.clone())
    };
    assert_eq!(route("a.lab"), Some(jump.id.clone()));
    assert_eq!(route("b.lab"), Some(jump.id.clone()));
    assert_eq!(route("c.lab"), Some(ProfileId::new("saved")));
}

#[test]
fn a_mobaxterm_session_with_an_unusable_gateway_is_not_imported_and_is_said() {
    let text = "[Bookmarks]\n\
        bad= #109#0%bad.lab%22%root%%%%%bad host%22%ops\n\
        fine= #109#0%fine.lab%22%root\n";
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(&mut app, "sessions.mxtsessions", text, None);
    let Some(Dialog::ConfirmImportFile(pending)) = &app.dialog else {
        panic!("not asked: {:?}", app.dialog);
    };
    assert_eq!(
        pending.warnings,
        [FileWarning::InvalidGatewayHost {
            session: "bad".to_owned(),
            folder: String::new(),
            host: "bad host".to_owned()
        }]
    );
    assert_eq!(pending.count(), 1);
    app.update(Message::ConfirmDialog);
    let hosts: Vec<&str> = app.profiles().iter().map(|p| p.host.as_str()).collect();
    assert_eq!(hosts, ["fine.lab"]);
    assert!(app.gateways().is_empty());
}

#[test]
fn a_mobaxterm_rdp_session_keeps_its_rd_gateway_and_a_smart_card_one_is_said_not_imported() {
    let mut fields = vec![""; 31];
    fields[0] = "pc.lab";
    fields[19] = "rdg.lab";
    fields[30] = "0,2,rdg.lab,svc,,1,";
    let always = fields.join("%");
    fields[30] = "0,2,rdg.lab,,,3,";
    let card = fields.join("%");
    let text = format!("[Bookmarks]\nalways= #91#4%{always}\ncard= #91#4%{card}\n");
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(&mut app, "sessions.mxtsessions", &text, None);
    let Some(Dialog::ConfirmImportFile(pending)) = &app.dialog else {
        panic!("not asked: {:?}", app.dialog);
    };
    assert_eq!(
        pending.warnings,
        [FileWarning::RdGatewayNotSupported {
            session: "card".to_owned(),
            folder: String::new(),
            host: "rdg.lab".to_owned()
        }]
    );
    assert_eq!(pending.count(), 1);
    app.update(Message::ConfirmDialog);
    assert_eq!(app.rdp_profiles().len(), 1);
    assert_eq!(app.rdp_profiles()[0].extras.rd_gateway(), Some("rdg.lab"));
}

#[test]
fn a_session_found_again_with_agent_forwarding_in_its_line_says_nothing_was_turned_off() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let on = "[Bookmarks]\nweb= #109#0%web.lab%22%root%%%%%%%%%1%1\n";
    let first = import(&mut app, "s.mxtsessions", on);
    assert!(
        first
            .warnings
            .iter()
            .any(|w| matches!(w, FileWarning::TrustSwitchesTurnedOff { .. })),
        "a new session is told"
    );
    let again = import(&mut app, "s.mxtsessions", on);
    assert!(
        !again
            .warnings
            .iter()
            .any(|w| matches!(w, FileWarning::TrustSwitchesTurnedOff { .. })),
        "{:?}",
        again.warnings
    );
}

#[test]
fn an_imported_gateway_never_takes_the_agent_key_of_a_saved_profile_with_its_identifier() {
    use heimdall_core::store::ProfileStore;

    const KEY: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";
    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    // The file's gateway "theirs" carries the identifier of a saved profile.
    let taken = ProfileId::new("theirs");
    let mut draft = heimdall_app::profile_draft::ProfileDraft::new_for(
        heimdall_app::profile_draft::DraftProtocol::Ssh,
    );
    draft.set(
        heimdall_app::profile_draft::ProfileField::Name,
        "Mine".into(),
    );
    draft.set(
        heimdall_app::profile_draft::ProfileField::Host,
        "mine.lab".into(),
    );
    let mine = draft.to_profile(taken.clone()).expect("a valid form");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([mine]);
    assert!(store.set_agent_key(&taken, Some(KEY.to_owned())));
    store.save().expect("save");

    let mut app = app(dir.path());
    read(&mut app, "servers.json", SHARED_BASTION, None);
    app.update(Message::ConfirmDialog);

    let saved = ProfileStore::open(&profiles_file).expect("saved");
    assert!(
        saved.gateways().iter().all(|gateway| gateway.id != taken),
        "given an identifier of its own"
    );
    assert!(
        saved
            .gateways()
            .iter()
            .all(|gateway| saved.agent_key(&gateway.id).is_none()),
        "and no key"
    );
    assert_eq!(
        saved.agent_key(&taken),
        Some(KEY),
        "the profile keeps its own"
    );
    let through = saved
        .ssh_profiles()
        .iter()
        .find(|profile| profile.id.as_str() == "db")
        .and_then(|profile| profile.gateway.clone())
        .expect("a gateway");
    assert!(
        saved.gateways().iter().any(|gateway| gateway.id == through),
        "rewired to the renamed one"
    );
}

#[test]
fn an_imported_session_never_takes_a_saved_gateway_s_identifier_nor_clears_its_key() {
    use heimdall_core::profile::SshGateway;
    use heimdall_core::store::ProfileStore;

    const KEY: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";
    // The identifier the MobaXterm file's session is built under.
    let first = tempfile::tempdir().expect("dir");
    let mut scratch = app(first.path());
    read(&mut scratch, "sessions.mxtsessions", MOBA, None);
    scratch.update(Message::ConfirmDialog);
    let id = scratch.profiles().first().expect("a session").id.clone();

    let dir = tempfile::tempdir().expect("dir");
    let profiles_file = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge_gateways([SshGateway {
        certificate_path: None,
        id: id.clone(),
        name: "Edge".to_owned(),
        host: "edge.lab".to_owned(),
        port: 22,
        username: Some("ops".to_owned()),
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }]);
    assert!(store.set_agent_key(&id, Some(KEY.to_owned())));
    store.save().expect("save");

    let mut app = app(dir.path());
    read(&mut app, "sessions.mxtsessions", MOBA, None);
    app.update(Message::ConfirmDialog);

    let saved = ProfileStore::open(&profiles_file).expect("saved");
    assert_eq!(saved.ssh_profiles().len(), 1, "imported all the same");
    assert_ne!(saved.ssh_profiles()[0].id, id);
    assert_eq!(saved.agent_key(&id), Some(KEY), "the gateway keeps its key");
}
