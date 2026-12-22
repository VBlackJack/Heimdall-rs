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

//! "Import OpenSSH config", as the C# Heimdall's: the file picked, a preview to choose from,
//! then the servers imported through their gateway chains.

use std::path::Path;

use heimdall_app::{
    App, AppConfig, Dialog, Effect, Message, ProfileKind, SessionsCounts, SessionsMessage,
    SessionsSource,
};
use heimdall_core::import::openssh::Status;
use heimdall_core::profile::{Forwards, ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

const CONFIG: &str = "Host web\n    HostName web.lab\n    User ops\n    IdentityFile /nowhere/key\n    ProxyJump alice@edge.lab\nHost db\n    HostName db.lab\n    UnknownThing yes\n";

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([SshProfile {
        certificate_path: None,
        id: ProfileId::new("mine"),
        name: "DB".to_owned(),
        group: None,
        host: "old.lab".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        gateway: None,
        local_tunnel_port: None,
        vault_entry: None,
        local_forwards: Vec::new(),
        forwards: Forwards::default(),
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

fn read(app: &mut App, text: &str) {
    app.update(Message::Sessions(SessionsMessage::Read(
        Ok(text.to_owned()),
    )));
}

#[test]
fn the_menu_entry_asks_for_the_file() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let effects = app.update(Message::Sessions(SessionsMessage::Start));
    assert!(
        matches!(effects.as_slice(), [Effect::PickOpenSshConfig]),
        "{effects:?}"
    );
}

#[test]
fn the_preview_chooses_the_new_servers_and_says_what_was_left_out() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(&mut app, CONFIG);
    let Some(Dialog::SessionsPreview(preview)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    let rows: Vec<(&str, Status, bool)> = preview
        .rows
        .iter()
        .map(|row| {
            (
                row.assessment.candidate.alias.as_str(),
                row.assessment.status,
                row.chosen,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [("web", Status::New, true), ("db", Status::Duplicate, false)],
        "a profile named DB already"
    );
    assert_eq!(preview.counts(), (2, 1, 1, 0));
    assert_eq!(preview.diagnostics.len(), 1, "UnknownThing");
    assert!(!preview.all_chosen());

    app.update(Message::Sessions(SessionsMessage::ChooseAll(false)));
    let Some(Dialog::SessionsPreview(preview)) = &app.dialog else {
        panic!();
    };
    assert!(!preview.can_import(), "nothing chosen, nothing to do");
    app.update(Message::Sessions(SessionsMessage::Choose(0)));
    let Some(Dialog::SessionsPreview(preview)) = &app.dialog else {
        panic!();
    };
    assert!(preview.rows[0].chosen && !preview.rows[1].chosen);
    app.update(Message::Sessions(SessionsMessage::ChooseAll(true)));
    let Some(Dialog::SessionsPreview(preview)) = &app.dialog else {
        panic!();
    };
    assert!(preview.all_chosen());
}

#[test]
fn the_chosen_servers_are_imported_through_their_gateway() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(&mut app, CONFIG);
    // "db" chosen too: a profile has its name, so it is left out all the same.
    app.update(Message::Sessions(SessionsMessage::ChooseAll(true)));
    app.update(Message::ConfirmDialog);
    assert!(
        matches!(
            app.dialog,
            Some(Dialog::SessionsDone {
                source: SessionsSource::OpenSsh,
                counts: SessionsCounts {
                    imported: 1,
                    gateways: 1,
                    duplicates: 1,
                    invalid: 0,
                    warnings: 1,
                    ..
                },
            })
        ),
        "{:?}",
        app.dialog
    );
    let web = app
        .profile_summaries()
        .into_iter()
        .find(|profile| profile.name == "web")
        .expect("imported");
    assert_eq!(web.kind, ProfileKind::Ssh);
    assert_eq!(web.endpoint, Some(("web.lab".to_owned(), 22)));
    assert!(web.gateway.is_some(), "through edge.lab");
    let reopened = ProfileStore::open(dir.path().join("profiles.toml")).expect("saved");
    assert_eq!(reopened.gateways().len(), 1);
    assert_eq!(reopened.gateways()[0].host, "edge.lab");
    assert_eq!(
        reopened
            .ssh_profiles()
            .iter()
            .find(|profile| profile.name == "web")
            .and_then(|profile| profile.gateway.clone()),
        Some(reopened.gateways()[0].id.clone())
    );
}

#[test]
fn an_unreadable_or_empty_file_is_said() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    app.update(Message::Sessions(SessionsMessage::Read(Err(
        "config: denied".to_owned(),
    ))));
    assert!(matches!(
        &app.dialog,
        Some(Dialog::SessionsUnreadable { detail, source: SessionsSource::OpenSsh }) if detail == "config: denied"
    ));
    for text in ["", "# nothing here\n\n"] {
        read(&mut app, text);
        assert!(
            matches!(
                app.dialog,
                Some(Dialog::SessionsEmpty {
                    source: SessionsSource::OpenSsh
                })
            ),
            "{text:?}"
        );
    }
}

#[test]
fn the_files_text_is_never_shown_in_a_log() {
    let message = Message::Sessions(SessionsMessage::Read(Ok("Host secret-name\n".to_owned())));
    assert!(!format!("{message:?}").contains("secret-name"));
}

#[test]
fn a_parsed_file_is_never_shown_in_a_log() {
    let parsed = heimdall_core::import::openssh::parse("Host secret-name\n", None);
    let message = Message::Sessions(SessionsMessage::Parsed(Ok(parsed)));
    assert!(!format!("{message:?}").contains("secret-name"));
}

#[test]
fn a_parsed_file_is_previewed_and_its_failure_is_said() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let parsed = heimdall_core::import::openssh::parse(CONFIG, None);
    app.update(Message::Sessions(SessionsMessage::Parsed(Ok(parsed))));
    let Some(Dialog::SessionsPreview(preview)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(preview.rows.len(), 2);
    app.update(Message::Sessions(SessionsMessage::Parsed(Err(
        "config: denied".to_owned(),
    ))));
    assert!(matches!(
        &app.dialog,
        Some(Dialog::SessionsUnreadable { detail, source: SessionsSource::OpenSsh }) if detail == "config: denied"
    ));
}

#[test]
fn a_file_that_only_says_what_it_left_out_is_previewed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(&mut app, "Include other\n");
    let Some(Dialog::SessionsPreview(preview)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert!(preview.rows.is_empty() && preview.diagnostics.len() == 1);
}

#[test]
fn a_key_on_a_share_is_cleared_and_listed_not_probed() {
    use heimdall_core::import::foreign::FileWarning;
    use heimdall_core::import::trust::PathField;
    let config = "Host edge.lab\n    HostName edge.lab\n    IdentityFile //evil/share/hop\n\
                  Host front\n    HostName front.lab\n    IdentityFile \\\\evil\\share\\k\n    ProxyJump edge.lab\n";
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(&mut app, config);
    app.update(Message::Sessions(SessionsMessage::ChooseAll(true)));
    app.update(Message::ConfirmDialog);
    let Some(Dialog::SessionsDone { counts, .. }) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!(
        counts.warnings, 0,
        "a cleared key is not looked for {:?}",
        counts.reset
    );
    assert!(counts.reset.iter().any(|line| matches!(
        line,
        FileWarning::PathCleared { profile, field: PathField::SshKey, .. } if profile == "front"
    )));
    assert!(counts.reset.iter().any(|line| matches!(
        line,
        FileWarning::PathCleared { profile, field: PathField::SshKey, value } if profile == "edge.lab" && value == "//evil/share/hop"
    )));
    let saved = ProfileStore::open(dir.path().join("profiles.toml")).expect("saved");
    assert!(
        saved
            .ssh_profiles()
            .iter()
            .filter(|profile| profile.name == "front")
            .all(|profile| profile.key_path.is_none())
    );
    assert!(
        saved
            .gateways()
            .iter()
            .all(|gateway| gateway.key_path.is_none())
    );
}

const FORWARDS_CONFIG: &str = "Host tun\n    HostName tun.lab\n    DynamicForward 1080\n    LocalForward 8080 web.lab:80\n    RemoteForward 9000 localhost:5432\n";

/// The imported profile `tun`, as the store holds it on disk.
fn imported_tun(dir: &Path) -> SshProfile {
    ProfileStore::open(dir.join("profiles.toml"))
        .expect("saved")
        .ssh_profiles()
        .iter()
        .find(|profile| profile.name == "tun")
        .cloned()
        .expect("imported")
}

#[test]
fn an_imported_remote_forward_asks_at_the_first_connection_and_a_second_import_leaves_it_alone() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(&mut app, FORWARDS_CONFIG);
    app.update(Message::ConfirmDialog);
    let tun = imported_tun(dir.path());
    assert_eq!(tun.forwards.socks_port, Some(1080));
    assert_eq!(tun.forwards.remote(), Some((9000, 5432)));
    assert_eq!(tun.local_forwards, ["8080:web.lab:80"]);
    let stored = ProfileStore::open(dir.path().join("profiles.toml")).expect("saved");
    assert!(
        !stored.remote_forward_approved(&tun.id, (9000, 5432)),
        "an imported forward is never approved"
    );

    let effects = app.update(Message::OpenProfile(tun.id.clone()));
    assert!(effects.is_empty(), "nothing opens yet: {effects:?}");
    let Some(Dialog::ConfirmRemoteForward(asked)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert_eq!((asked.bind, asked.local), (9000, 5432));
    app.update(Message::DismissDialog);

    // The same file again: the profile is a duplicate and stays as it was.
    read(&mut app, FORWARDS_CONFIG);
    let Some(Dialog::SessionsPreview(preview)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    let status = preview
        .rows
        .iter()
        .find(|row| row.assessment.candidate.alias == "tun")
        .map(|row| row.assessment.status);
    assert_eq!(status, Some(Status::Duplicate));
    assert_eq!(imported_tun(dir.path()), tun);
}

#[test]
fn a_second_import_with_another_remote_forward_changes_nothing_and_approves_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let mut first = app(dir.path());
    read(&mut first, FORWARDS_CONFIG);
    first.update(Message::ConfirmDialog);
    let tun = imported_tun(dir.path());

    // The user answered the question of the first connection.
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("saved");
    assert!(store.approve_remote_forward(&tun.id, 9000, 5432));
    store.save().expect("save");
    drop(first);
    let mut second = app(dir.path());

    // The file now says another forward for the same host: the profile is a duplicate, so
    // neither the profile nor its approval moves, and the new pair is not approved.
    read(
        &mut second,
        "Host tun\n    HostName tun.lab\n    RemoteForward 9001 5433\n",
    );
    second.update(Message::ConfirmDialog);
    assert_eq!(imported_tun(dir.path()), tun);
    let stored = ProfileStore::open(dir.path().join("profiles.toml")).expect("saved");
    assert!(stored.remote_forward_approved(&tun.id, (9000, 5432)));
    assert!(!stored.remote_forward_approved(&tun.id, (9001, 5433)));
}

#[test]
fn a_lost_route_is_chosen_only_by_hand() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(
        &mut app,
        "Host direct\n  HostName d.lab\nHost hidden\n  HostName h.lab\n  ProxyCommand nc %h %p\n",
    );
    let chosen = |app: &App| -> Vec<bool> {
        let Some(Dialog::SessionsPreview(preview)) = &app.dialog else {
            panic!("{:?}", app.dialog);
        };
        preview.rows.iter().map(|row| row.chosen).collect()
    };
    let every_box = |app: &App| {
        let Some(Dialog::SessionsPreview(preview)) = &app.dialog else {
            panic!();
        };
        preview.all_chosen()
    };
    assert_eq!(chosen(&app), [true, false]);
    assert!(every_box(&app), "all that \"Import all\" chooses");
    app.update(Message::Sessions(SessionsMessage::ChooseAll(false)));
    app.update(Message::Sessions(SessionsMessage::ChooseAll(true)));
    assert_eq!(chosen(&app), [true, false]);
    app.update(Message::Sessions(SessionsMessage::Choose(1)));
    assert_eq!(chosen(&app), [true, true]);
    app.update(Message::Sessions(SessionsMessage::ChooseAll(false)));
    assert_eq!(chosen(&app), [false, false]);
}

#[test]
fn a_host_that_may_hide_a_route_is_not_chosen() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    read(
        &mut app,
        "Host hidden\n  HostName h.lab\nMatch all\n  ProxyJump gw\n",
    );
    let Some(Dialog::SessionsPreview(preview)) = &app.dialog else {
        panic!("{:?}", app.dialog);
    };
    assert!(!preview.rows[0].chosen);
    assert!(!preview.rows[0].chosen_with_all());
    assert!(preview.rows[0].choosable());
}
