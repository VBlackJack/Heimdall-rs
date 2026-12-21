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

//! Folders in the profile file, as the C# Heimdall keeps them: empty ones kept, a folder
//! renamed or moved with all it holds, deleted with its profiles going to no folder.

use heimdall_core::folder::FolderError;
use heimdall_core::paths::PROFILES_FILE_NAME;
use heimdall_core::profile::{ProfileId, RdpProfile, SshProfile};
use heimdall_core::store::ProfileStore;

fn ssh(id: &str, group: Option<&str>) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: id.to_owned(),
        group: group.map(str::to_owned),
        host: "h".to_owned(),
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

fn rdp(id: &str, group: Option<&str>) -> RdpProfile {
    RdpProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        extras: heimdall_core::profile::RdpExtras::default(),
        id: ProfileId::new(id),
        name: id.to_owned(),
        group: group.map(str::to_owned),
        host: "h".to_owned(),
        port: 3389,
        username: None,
        domain: None,
        allow_tls_only: false,
        gateway: None,
        local_tunnel_port: None,
        redirect_clipboard: true,
        redirect_drives: false,
        options: heimdall_core::profile::RdpOptions::default(),
        vault_entry: None,
        forwards: heimdall_core::profile::Forwards::default(),
        follow_defaults: false,
        several_servers: false,
        anti_idle: false,
        auto_reconnect: true,
    }
}

fn store(dir: &std::path::Path) -> ProfileStore {
    let mut store = ProfileStore::open(dir.join(PROFILES_FILE_NAME)).expect("opens");
    store.merge([
        ssh("web", Some("Prod/Web")),
        ssh("db", Some(" Prod ")),
        ssh("production", Some("Production")),
        ssh("loose", None),
    ]);
    store.merge_rdp([rdp("dc", Some("Prod/Web/Front"))]);
    store
}

fn groups(store: &ProfileStore) -> Vec<(String, Option<String>)> {
    let mut groups: Vec<(String, Option<String>)> = store
        .ssh_profiles()
        .iter()
        .map(|p| (p.id.to_string(), p.group.clone()))
        .chain(
            store
                .rdp_profiles()
                .iter()
                .map(|p| (p.id.to_string(), p.group.clone())),
        )
        .collect();
    groups.sort();
    groups
}

fn group(store: &ProfileStore, id: &str) -> Option<String> {
    groups(store)
        .into_iter()
        .find(|(found, _)| found == id)
        .and_then(|(_, group)| group)
}

#[test]
fn many_folders_are_added_at_once_each_new_one_counted_whatever_its_case() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store(dir.path());
    let kept = store.add_folders(&[
        "prod".to_owned(),
        "Prod/Web".to_owned(),
        "New".to_owned(),
        "NEW".to_owned(),
        "New/Deep/Er".to_owned(),
        "New/deep".to_owned(),
        String::new(),
    ]);
    // `prod` and `Prod/Web` are there already; `NEW` and `New/deep` repeat what the file made.
    assert_eq!(kept, 2);
    assert!(store.folder_paths().contains(&"New/Deep/Er".to_owned()));
}

#[test]
fn every_folder_on_the_way_is_known_and_an_empty_one_is_kept_across_a_save() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store(dir.path());
    assert_eq!(
        store.folder_paths(),
        ["Prod", "Prod/Web", "Prod/Web/Front", "Production"]
    );
    assert_eq!(
        store.add_folder("Prod", " Archive "),
        Ok("Prod/Archive".to_owned())
    );
    assert_eq!(
        store.add_folder("", "prod"),
        Err(FolderError::Collision),
        "whatever the case"
    );
    assert_eq!(
        store.add_folder("Prod", "a/b"),
        Err(FolderError::InvalidName)
    );
    assert_eq!(store.add_folder("Prod", " "), Err(FolderError::InvalidName));
    store.save().expect("saves");
    let text = std::fs::read_to_string(dir.path().join(PROFILES_FILE_NAME)).expect("reads");
    assert!(text.contains("folder = [\"Prod/Archive\"]"), "{text}");
    let reopened = ProfileStore::open(dir.path().join(PROFILES_FILE_NAME)).expect("reopens");
    assert_eq!(reopened.folders(), ["Prod/Archive"]);
    assert!(reopened.folder_paths().contains(&"Prod/Archive".to_owned()));
}

#[test]
fn a_renamed_folder_takes_its_profiles_and_folders_along_and_no_other() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store(dir.path());
    store.add_folder("Prod/Web", "Old").expect("folder");
    assert_eq!(store.rename_folder("Prod", " Live "), Ok("Live".to_owned()));
    assert_eq!(group(&store, "web").as_deref(), Some("Live/Web"));
    assert_eq!(group(&store, "db").as_deref(), Some("Live"));
    assert_eq!(
        group(&store, "dc").as_deref(),
        Some("Live/Web/Front"),
        "another protocol too"
    );
    assert_eq!(
        group(&store, "production").as_deref(),
        Some("Production"),
        "not a sub-folder"
    );
    assert_eq!(group(&store, "loose"), None);
    assert_eq!(store.folders(), ["Live/Web/Old"]);

    assert_eq!(
        store.rename_folder("Live", "production"),
        Err(FolderError::Collision)
    );
    assert_eq!(
        store.rename_folder("Live", "LIVE"),
        Ok("LIVE".to_owned()),
        "its own case"
    );
    assert_eq!(
        store.rename_folder("Nowhere", "x"),
        Err(FolderError::Missing)
    );
    assert_eq!(
        store.rename_folder("LIVE", ""),
        Err(FolderError::InvalidName)
    );
}

#[test]
fn a_moved_folder_goes_under_another_or_to_the_top_but_never_into_itself() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store(dir.path());
    assert_eq!(
        store.move_folder("Prod/Web", "Production"),
        Ok("Production/Web".to_owned())
    );
    assert_eq!(group(&store, "web").as_deref(), Some("Production/Web"));
    assert_eq!(group(&store, "dc").as_deref(), Some("Production/Web/Front"));
    assert_eq!(
        group(&store, "db").as_deref(),
        Some(" Prod "),
        "untouched, as written"
    );
    assert_eq!(
        store.move_folder("Production/Web", ""),
        Ok("Web".to_owned())
    );
    assert_eq!(group(&store, "web").as_deref(), Some("Web"));
    assert_eq!(
        store.move_folder("Web", "Web/Front"),
        Err(FolderError::IntoItself)
    );
    assert_eq!(
        store.move_folder("Web", "Web"),
        Err(FolderError::IntoItself)
    );
    store.add_folder("Prod", "web").expect("folder");
    assert_eq!(
        store.move_folder("Web", "Prod"),
        Err(FolderError::Collision)
    );
}

#[test]
fn a_deleted_folder_sends_its_profiles_to_no_folder() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store(dir.path());
    store.add_folder("Prod/Web", "Old").expect("folder");
    store.add_folder("", "Kept").expect("folder");
    assert_eq!(store.delete_folder("Prod"), 3, "db, web and dc");
    assert_eq!(group(&store, "web"), None);
    assert_eq!(group(&store, "dc"), None);
    assert_eq!(group(&store, "production").as_deref(), Some("Production"));
    assert_eq!(store.folders(), ["Kept"]);
    assert_eq!(store.folder_paths(), ["Kept", "Production"]);
}

#[test]
fn folders_written_by_hand_are_read_the_one_way() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(PROFILES_FILE_NAME);
    std::fs::write(
        &path,
        "version = 8\nfolder = [\" A / B \", \"\", \" / \"]\n",
    )
    .expect("writes");
    let store = ProfileStore::open(&path).expect("opens");
    assert_eq!(store.folders(), ["A/B"], "blank ones dropped");
    assert_eq!(store.folder_paths(), ["A", "A/B"]);
}

#[test]
fn a_folder_s_colour_is_inherited_follows_it_and_goes_with_it() {
    use heimdall_core::folder::FolderColor;

    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(PROFILES_FILE_NAME);
    let mut store = ProfileStore::open(&path).expect("store");
    store.merge([
        ssh("web", Some("Lab/Linux/Web")),
        ssh("db", Some("Lab/Windows")),
    ]);
    assert_eq!(
        store.set_folder_color("Nowhere", Some(FolderColor::Red)),
        Err(FolderError::Missing)
    );
    store
        .set_folder_color("Lab", Some(FolderColor::Blue))
        .expect("set");
    store
        .set_folder_color("Lab/Linux", Some(FolderColor::Green))
        .expect("set");
    assert_eq!(store.folder_color("Lab/Windows"), Some(FolderColor::Blue));
    assert_eq!(store.own_folder_color("Lab/Windows"), None, "inherited");
    assert_eq!(
        store.folder_color("Lab/Linux/Web"),
        Some(FolderColor::Green)
    );
    store.save().expect("save");
    let mut store = ProfileStore::open(&path).expect("read back");
    assert_eq!(
        store.own_folder_color("Lab/Linux"),
        Some(FolderColor::Green)
    );

    // Renamed then moved: its colour, and its folders', follow.
    store.rename_folder("Lab/Linux", "Unix").expect("rename");
    assert_eq!(store.own_folder_color("Lab/Unix"), Some(FolderColor::Green));
    assert_eq!(store.own_folder_color("Lab/Linux"), None);
    store.move_folder("Lab/Unix", "").expect("move");
    assert_eq!(store.folder_color("Unix/Web"), Some(FolderColor::Green));

    // Its own taken away: its parent's shows again.
    store.set_folder_color("Unix", None).expect("unset");
    assert_eq!(
        store.folder_color("Unix/Web"),
        None,
        "at the top, nothing above"
    );
    store.delete_folder("Lab");
    assert_eq!(store.own_folder_color("Lab"), None, "gone with it");

    // A colour the file names that is not known is left out, the others kept.
    std::fs::write(
        &path,
        "version = 1\nfolder = [\"A\", \"B\"]\n\n[folder_color]\nA = \"teal\"\nB = \"Purple\"\n",
    )
    .expect("write");
    let store = ProfileStore::open(&path).expect("read");
    assert_eq!(store.own_folder_color("A"), None);
    assert_eq!(store.own_folder_color("B"), Some(FolderColor::Purple));
}

#[test]
fn a_folder_s_name_on_the_tabs_is_its_own_follows_it_and_goes_with_it() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(PROFILES_FILE_NAME);
    let mut store = ProfileStore::open(&path).expect("store");
    store.merge([ssh("a", Some("Acme/VDM/Web")), ssh("g", Some("Globo/VDM"))]);
    assert_eq!(
        store.set_folder_tab_name("Nowhere", Some("x")),
        Err(FolderError::Missing)
    );
    store
        .set_folder_tab_name("Acme/VDM", Some("  Acme remote desktop "))
        .expect("set");
    assert_eq!(
        store.folder_tab_name("Acme/VDM"),
        Some("Acme remote desktop")
    );
    assert_eq!(
        store.folder_tab_name(" acme / vdm "),
        Some("Acme remote desktop"),
        "folders compare without case, as the tree's"
    );
    assert_eq!(
        store.folder_tab_name("Acme/VDM/Web"),
        None,
        "not inherited by the folders inside"
    );
    assert_eq!(store.folder_tab_name("Globo/VDM"), None);
    store.save().expect("save");
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(text.contains("[folder_tab_name]"), "{text}");
    let mut store = ProfileStore::open(&path).expect("read back");
    assert_eq!(
        store.folder_tab_name("Acme/VDM"),
        Some("Acme remote desktop")
    );

    // Renamed then moved: the name follows.
    store.rename_folder("Acme/VDM", "Desk").expect("rename");
    assert_eq!(
        store.folder_tab_name("Acme/Desk"),
        Some("Acme remote desktop")
    );
    assert_eq!(store.folder_tab_name("Acme/VDM"), None);
    store.move_folder("Acme/Desk", "").expect("move");
    assert_eq!(store.folder_tab_name("Desk"), Some("Acme remote desktop"));

    // Taken away, and clearing a name never given writes nothing.
    store
        .set_folder_tab_name("Desk", Some("  "))
        .expect("clear");
    assert_eq!(store.folder_tab_name("Desk"), None);
    store.set_folder_tab_name("Globo/VDM", None).expect("clear");
    store.save().expect("save");
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(!text.contains("folder_tab_name"), "{text}");

    // Deleted with the folder.
    store
        .set_folder_tab_name("Globo/VDM", Some("Globo"))
        .expect("set");
    store.delete_folder("Globo");
    assert_eq!(store.folder_tab_name("Globo/VDM"), None);
}
