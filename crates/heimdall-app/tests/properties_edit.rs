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

//! "Edit here" in the properties panel, as the C# one: five fields judged by the profile
//! form's rules and saved by the form's own save, touching nothing else.

use std::path::Path;

use heimdall_app::profile_draft::DraftError;
use heimdall_app::{
    App, AppConfig, DropTarget, Message, Notice, ProfileKind, PropertiesCapabilities,
    PropertiesEditMessage, PropertiesField,
};
use heimdall_core::post_connect::{PostConnect, PostConnectStep};
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

fn profile(id: &str, group: Option<&str>, post_connect: PostConnect) -> SshProfile {
    SshProfile {
        id: ProfileId::new(id),
        name: format!("server {id}"),
        group: group.map(str::to_owned),
        host: format!("{id}.lab"),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
        gateway: None,
        local_tunnel_port: None,
        vault_entry: None,
        forwards: heimdall_core::profile::Forwards::default(),
        post_connect,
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

fn app(dir: &Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([
        profile("a", Some("Prod"), PostConnect::default()),
        profile("b", Some("Prod"), PostConnect::default()),
        profile(
            "imported",
            None,
            PostConnect {
                steps: vec![PostConnectStep::from_outside(PostConnectStep::new(
                    "sudo -i",
                ))],
                approved: None,
            },
        ),
    ]);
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

fn edit(app: &mut App, message: PropertiesEditMessage) {
    app.update(Message::PropertiesEdit(message));
}

fn type_in(app: &mut App, field: PropertiesField, value: &str) {
    edit(
        app,
        PropertiesEditMessage::Field {
            field,
            value: value.to_owned(),
        },
    );
}

fn begin(app: &mut App, id: &str) {
    app.update(Message::SelectProfile(ProfileId::new(id)));
    edit(app, PropertiesEditMessage::Begin(ProfileId::new(id)));
}

fn stored(app: &App, id: &str) -> SshProfile {
    app.profiles()
        .iter()
        .find(|profile| profile.id.as_str() == id)
        .expect("profile")
        .clone()
}

#[test]
fn the_fields_a_protocol_has_follow_the_csharp_capabilities() {
    let full = PropertiesCapabilities::of(ProfileKind::Ssh);
    assert!(full.host && full.port && full.username);
    for kind in [
        ProfileKind::Sftp,
        ProfileKind::Rdp,
        ProfileKind::Ftp,
        ProfileKind::WinRm,
        ProfileKind::Web,
    ] {
        assert_eq!(PropertiesCapabilities::of(kind), full, "{kind:?}");
    }
    for kind in [ProfileKind::Vnc, ProfileKind::Telnet] {
        let caps = PropertiesCapabilities::of(kind);
        assert!(caps.host && caps.port && !caps.username, "{kind:?}");
    }
    let none = PropertiesCapabilities::of(ProfileKind::Citrix);
    assert!(!none.host && !none.port && !none.username);
}

#[test]
fn save_is_off_until_something_changed_and_every_field_passes() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    begin(&mut app, "a");
    let open = app.properties_edit().expect("open");
    assert_eq!(open.typed.get(PropertiesField::Host), "a.lab");
    assert_eq!(open.typed.get(PropertiesField::Port), "22");
    assert!(!open.can_save(), "nothing changed");

    type_in(&mut app, PropertiesField::Name, "  ");
    let open = app.properties_edit().expect("open");
    assert_eq!(open.error, Some(DraftError::NameMissing));
    assert_eq!(open.error_field(), Some(PropertiesField::Name));
    assert!(!open.can_save());

    type_in(&mut app, PropertiesField::Name, "Alpha");
    type_in(&mut app, PropertiesField::Port, "99999");
    assert_eq!(
        app.properties_edit().expect("open").error,
        Some(DraftError::PortInvalid)
    );
    type_in(&mut app, PropertiesField::Port, "22");
    type_in(&mut app, PropertiesField::Host, "me@box");
    assert_eq!(
        app.properties_edit().expect("open").error,
        Some(DraftError::HostHasUser),
        "the form's own refusal"
    );
    // A refused save writes nothing and keeps the form.
    edit(&mut app, PropertiesEditMessage::Save);
    assert!(app.properties_edit().is_some());
    assert_eq!(stored(&app, "a").name, "server a");
}

#[test]
fn a_submit_while_the_form_cannot_save_is_a_no_op() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    begin(&mut app, "a");
    // Enter in a field always sends Save; unchanged, it does nothing.
    edit(&mut app, PropertiesEditMessage::Save);
    assert!(app.properties_edit().is_some());
    assert!(app.dialog.is_none());
    assert_eq!(stored(&app, "a").name, "server a");

    // Name emptied: the error stays under its field, nothing is written, no dialog opens
    // and no session is connected.
    type_in(&mut app, PropertiesField::Name, "");
    edit(&mut app, PropertiesEditMessage::Save);
    let open = app.properties_edit().expect("form stays");
    assert_eq!(open.error, Some(DraftError::NameMissing));
    assert!(app.dialog.is_none());
    assert_eq!(stored(&app, "a").name, "server a");
}

#[test]
fn save_writes_the_five_fields_through_the_forms_save_and_closes_the_form() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    begin(&mut app, "a");
    type_in(&mut app, PropertiesField::Name, "Alpha");
    type_in(&mut app, PropertiesField::Host, "alpha.example");
    type_in(&mut app, PropertiesField::Port, "2222");
    type_in(&mut app, PropertiesField::Username, "root");
    type_in(&mut app, PropertiesField::Folder, "Lab/New");
    assert!(app.properties_edit().expect("open").can_save());
    edit(&mut app, PropertiesEditMessage::Save);

    assert!(app.properties_edit().is_none());
    assert!(app.dialog.is_none(), "no dialog: the panel is the form");
    let saved = stored(&app, "a");
    assert_eq!(saved.name, "Alpha");
    assert_eq!(saved.host, "alpha.example");
    assert_eq!(saved.port, 2222);
    assert_eq!(saved.username.as_deref(), Some("root"));
    assert_eq!(saved.group.as_deref(), Some("Lab/New"));
    // The other session is not touched.
    assert_eq!(stored(&app, "b").name, "server b");
}

#[test]
fn cancel_drops_what_was_typed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    begin(&mut app, "a");
    type_in(&mut app, PropertiesField::Name, "Alpha");
    edit(&mut app, PropertiesEditMessage::Cancel);
    assert!(app.properties_edit().is_none());
    assert_eq!(stored(&app, "a").name, "server a");
}

#[test]
fn save_keeps_what_changed_in_the_profile_since_the_form_opened() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    begin(&mut app, "a");
    // A reorder made meanwhile: a place in its folder.
    app.update(Message::DropProfiles {
        ids: vec![ProfileId::new("b")],
        onto: DropTarget::Before(ProfileId::new("a")),
    });
    let rank = app
        .profile_summary(&ProfileId::new("a"))
        .and_then(|profile| profile.metadata.sort_order);
    assert!(rank.is_some());
    type_in(&mut app, PropertiesField::Name, "Alpha");
    edit(&mut app, PropertiesEditMessage::Save);
    assert_eq!(stored(&app, "a").name, "Alpha");
    let after = app
        .profile_summary(&ProfileId::new("a"))
        .and_then(|profile| profile.metadata.sort_order);
    assert_eq!(after, rank, "the place it was given survives");
}

#[test]
fn an_imported_profile_keeps_its_unapproved_steps_when_saved_from_the_panel() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    assert!(stored(&app, "imported").post_connect.needs_approval());
    begin(&mut app, "imported");
    type_in(&mut app, PropertiesField::Name, "Renamed");
    edit(&mut app, PropertiesEditMessage::Save);
    let saved = stored(&app, "imported");
    assert_eq!(saved.name, "Renamed");
    assert!(
        saved.post_connect.needs_approval(),
        "a rename never approves what the import brought"
    );
    assert!(saved.post_connect.to_run().is_empty());
}

#[test]
fn the_form_goes_with_the_selection_and_says_when_typed_changes_are_dropped() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    begin(&mut app, "a");
    app.update(Message::SelectProfile(ProfileId::new("b")));
    assert!(app.properties_edit().is_none(), "nothing typed: silent");
    assert_ne!(
        app.notice(),
        Some(&Notice::PropertiesEditDiscarded("server a".to_owned()))
    );

    begin(&mut app, "a");
    type_in(&mut app, PropertiesField::Name, "Alpha");
    app.update(Message::SelectProfile(ProfileId::new("b")));
    assert!(app.properties_edit().is_none());
    assert_eq!(
        app.notice(),
        Some(&Notice::PropertiesEditDiscarded("server a".to_owned()))
    );
    assert_eq!(stored(&app, "a").name, "server a");
}

#[test]
fn a_profile_that_is_not_edited_here_opens_no_form() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    edit(
        &mut app,
        PropertiesEditMessage::Begin(ProfileId::new("nobody")),
    );
    assert!(app.properties_edit().is_none());
}
