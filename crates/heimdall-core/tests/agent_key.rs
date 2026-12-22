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

//! The SSH agent key a session is limited to: kept on this machine only, beside the profile
//! file's other approvals, and forgotten with the profile or gateway it belongs to.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use heimdall_core::export;
use heimdall_core::import::csharp::import;
use heimdall_core::import::gateways::reconcile_avoiding;
use heimdall_core::paths::PROFILES_FILE_NAME;
use heimdall_core::profile::{
    LocalArguments, ProfileId, RdpDefaults, RdpProfile, SshGateway, SshProfile,
};
use heimdall_core::store::ProfileStore;

const KEY: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";
const OTHER_KEY: &str = "SHA256:Qm9ndXNLZXlGb3JUZXN0c09ubHlOb3RSZWFsMDAwMDA";
/// The table's name in the file, and the field the C# files would carry.
const TABLE_HEADER: &str = "[agent_key]";
const CSHARP_FIELD: &str = "sshAgentKeyFingerprint";
const FINGERPRINT_PREFIX: &str = "SHA256:";

fn ssh(id: &str) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: id.to_uppercase(),
        group: None,
        host: "h.lab".to_owned(),
        port: 22,
        username: Some("admin".to_owned()),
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

fn gateway(id: &str) -> SshGateway {
    SshGateway {
        certificate_path: None,
        id: ProfileId::new(id),
        name: id.to_uppercase(),
        host: "gw.lab".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        parent: None,
        proxy: heimdall_core::proxy::ProxySettings::default(),
    }
}

fn rdp(id: &str) -> RdpProfile {
    RdpProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        extras: heimdall_core::profile::RdpExtras::default(),
        id: ProfileId::new(id),
        name: id.to_uppercase(),
        group: None,
        host: "dc.lab".to_owned(),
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

fn id(text: &str) -> ProfileId {
    ProfileId::new(text)
}

fn store_at(dir: &Path) -> ProfileStore {
    let mut store = ProfileStore::open(dir.join(PROFILES_FILE_NAME)).expect("opens");
    store.merge([ssh("s")]);
    store.merge_gateways([gateway("g")]);
    store
}

fn line(arguments: &LocalArguments) -> String {
    match arguments {
        LocalArguments::WindowsLine(line) => line.clone(),
        LocalArguments::List(words) => words.join(" "),
    }
}

#[test]
fn a_key_is_saved_and_read_back_for_a_profile_and_a_gateway() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    assert!(store.set_agent_key(&id("s"), Some(KEY.to_owned())));
    assert!(store.set_agent_key(&id("g"), Some(OTHER_KEY.to_owned())));
    store.save().expect("saves");
    let text = fs::read_to_string(store.path()).expect("reads");
    assert!(text.contains(TABLE_HEADER), "{text}");
    let reopened = ProfileStore::open(store.path()).expect("reopens");
    assert_eq!(reopened.agent_key(&id("s")), Some(KEY));
    assert_eq!(reopened.agent_key(&id("g")), Some(OTHER_KEY));
    assert_eq!(reopened.agent_key(&id("none")), None);
}

#[test]
fn a_blank_key_takes_the_limit_away_and_a_key_is_trimmed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    assert!(store.set_agent_key(&id("s"), Some(format!("  {KEY}\n"))));
    assert_eq!(store.agent_key(&id("s")), Some(KEY));
    assert!(!store.set_agent_key(&id("s"), Some("   ".to_owned())));
    assert_eq!(store.agent_key(&id("s")), None);
    assert!(store.set_agent_key(&id("s"), Some(KEY.to_owned())));
    assert!(!store.set_agent_key(&id("s"), None));
    assert_eq!(store.agent_key(&id("s")), None);
}

#[test]
fn a_malformed_key_is_kept_as_typed() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    assert!(store.set_agent_key(&id("s"), Some(" not-a-fingerprint ".to_owned())));
    assert_eq!(store.agent_key(&id("s")), Some("not-a-fingerprint"));
    store.save().expect("saves");
    let reopened = ProfileStore::open(store.path()).expect("reopens");
    assert_eq!(reopened.agent_key(&id("s")), Some("not-a-fingerprint"));
}

#[test]
fn an_unknown_or_rdp_identifier_is_refused() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    store.merge_rdp([rdp("r")]);
    assert!(!store.set_agent_key(&id("nobody"), Some(KEY.to_owned())));
    assert!(!store.set_agent_key(&id("r"), Some(KEY.to_owned())));
    assert_eq!(store.agent_key(&id("nobody")), None);
    assert_eq!(store.agent_key(&id("r")), None);
}

#[test]
fn removing_the_profile_forgets_its_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    store.set_agent_key(&id("s"), Some(KEY.to_owned()));
    assert!(store.remove(&id("s")));
    assert_eq!(store.agent_key(&id("s")), None);
    // Added again under the same id, it starts with none.
    store.merge([ssh("s")]);
    assert_eq!(store.agent_key(&id("s")), None);
}

#[test]
fn removing_the_gateway_forgets_its_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    store.set_agent_key(&id("g"), Some(KEY.to_owned()));
    assert!(store.remove_gateway(&id("g")).is_some());
    assert_eq!(store.agent_key(&id("g")), None);
    store.merge_gateways([gateway("g")]);
    assert_eq!(store.agent_key(&id("g")), None);
}

#[test]
fn an_import_reusing_the_id_forgets_the_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    store.set_agent_key(&id("s"), Some(KEY.to_owned()));
    // An edit of the profile keeps it.
    store.merge([ssh("s")]);
    assert_eq!(store.agent_key(&id("s")), Some(KEY));
    store.merge_imported([ssh("s")]);
    assert_eq!(store.agent_key(&id("s")), None);
}

#[test]
fn an_import_reusing_a_gateway_id_forgets_the_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    store.set_agent_key(&id("g"), Some(KEY.to_owned()));
    // An edit of the gateway keeps it.
    store.merge_gateways([gateway("g")]);
    assert_eq!(store.agent_key(&id("g")), Some(KEY));
    store.merge_gateways_imported([gateway("g")]);
    assert_eq!(store.agent_key(&id("g")), None);
}

#[test]
fn a_profile_that_becomes_another_protocol_forgets_the_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    store.set_agent_key(&id("s"), Some(KEY.to_owned()));
    // A file brings an RDP session under the SSH profile's id.
    let (_, moved) = store.merge_mobaxterm([], [rdp("s")], [], []);
    assert_eq!(moved, vec![id("s")]);
    assert!(store.ssh_profiles().is_empty());
    assert_eq!(store.agent_key(&id("s")), None);
    store.save().expect("saves");
    let text = fs::read_to_string(store.path()).expect("reads");
    assert!(!text.contains(TABLE_HEADER), "{text}");
}

#[test]
fn a_found_again_ssh_session_keeps_its_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    store.set_agent_key(&id("s"), Some(KEY.to_owned()));
    store.merge_mobaxterm([ssh("s")], [], [], []);
    assert_eq!(store.agent_key(&id("s")), Some(KEY));
}

#[test]
fn a_stale_key_in_the_file_is_not_read_nor_kept() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(PROFILES_FILE_NAME);
    fs::write(
        &path,
        format!(
            "version = 3\n\n[[ssh]]\nid = \"s\"\nname = \"S\"\nhost = \"h\"\nport = 22\n\n[agent_key]\ns = \"{KEY}\"\nghost = \"{KEY}\"\n"
        ),
    )
    .expect("writes");
    let store = ProfileStore::open(&path).expect("opens");
    assert_eq!(store.agent_key(&id("s")), Some(KEY));
    assert_eq!(store.agent_key(&id("ghost")), None);
    store.save().expect("saves");
    let text = fs::read_to_string(&path).expect("reads");
    assert!(!text.contains("ghost"), "{text}");
}

#[test]
fn a_file_without_the_table_loads_with_no_key() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(PROFILES_FILE_NAME);
    fs::write(
        &path,
        "version = 3\n\n[[ssh]]\nid = \"s\"\nname = \"S\"\nhost = \"h\"\nport = 22\n",
    )
    .expect("writes");
    let store = ProfileStore::open(&path).expect("opens");
    assert_eq!(store.agent_key(&id("s")), None);
}

#[test]
fn an_empty_table_is_not_written_and_a_save_changes_no_byte() {
    let dir = tempfile::tempdir().expect("dir");
    let store = store_at(dir.path());
    store.save().expect("saves");
    let first = fs::read(store.path()).expect("reads");
    assert!(!String::from_utf8_lossy(&first).contains(TABLE_HEADER));
    let mut reopened = ProfileStore::open(store.path()).expect("reopens");
    reopened.save().expect("saves again");
    assert_eq!(fs::read(store.path()).expect("reads"), first);
    // Set and cleared: the table goes with the last key.
    reopened.set_agent_key(&id("s"), Some(KEY.to_owned()));
    reopened.set_agent_key(&id("s"), None);
    reopened.save().expect("saves");
    assert_eq!(fs::read(store.path()).expect("reads"), first);
}

#[test]
fn the_csharp_export_carries_no_agent_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    store.set_agent_key(&id("s"), Some(KEY.to_owned()));
    store.set_agent_key(&id("g"), Some(OTHER_KEY.to_owned()));
    let exported = export::csharp(&store, &line, &RdpDefaults::default());
    assert!(!exported.contains(CSHARP_FIELD), "{exported}");
    assert!(!exported.contains(FINGERPRINT_PREFIX), "{exported}");
}

#[test]
fn a_csharp_file_carrying_a_fingerprint_yields_no_choice() {
    let json = format!(
        r#"[{{"id":"s","displayName":"S","remoteServer":"h.lab","connectionType":"SSH","{CSHARP_FIELD}":"{KEY}"}}]"#
    );
    let report = import(&json, None).expect("the importer reads the file");
    assert_eq!(report.profiles.len(), 1);
    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join(PROFILES_FILE_NAME)).expect("opens");
    store.merge_imported(report.profiles);
    store.merge_gateways_imported(report.gateways);
    assert_eq!(store.agent_key(&id("s")), None);
    store.save().expect("saves");
    let text = fs::read_to_string(store.path()).expect("reads");
    assert!(
        !text.contains(KEY) && !text.contains(TABLE_HEADER),
        "{text}"
    );
}

#[test]
fn a_gateway_of_a_file_never_takes_the_id_of_a_profile() {
    let dir = tempfile::tempdir().expect("dir");
    let store = store_at(dir.path());
    let json = r#"[{"id":"s","displayName":"Jump","remoteServer":"jump.lab","connectionType":"SSH","isGateway":true}]"#;
    let mut report = import(json, None).expect("the importer reads the file");
    let mut taken: HashSet<ProfileId> = store
        .ssh_profiles()
        .iter()
        .map(|profile| profile.id.clone())
        .collect();
    let mut file_gateway = gateway("s");
    file_gateway.host = "elsewhere.lab".to_owned();
    report.gateways = vec![file_gateway];
    reconcile_avoiding(&mut report, store.gateways(), &taken, &mut || id("fresh"));
    assert_eq!(report.gateways.len(), 1);
    assert_eq!(report.gateways[0].id, id("fresh"));
    // Without the profile ids, the id is kept: the guard is what changes it.
    taken.clear();
    let mut report = import(json, None).expect("reads");
    // The file's own sessions count too: the one under this id goes first.
    report.profiles.clear();
    report.gateways = vec![gateway("s")];
    reconcile_avoiding(&mut report, &[], &taken, &mut || id("fresh"));
    assert_eq!(report.gateways[0].id, id("s"));
    // With that session kept, the gateway is given another.
    let mut report = import(json, None).expect("reads");
    report.gateways = vec![gateway("s")];
    reconcile_avoiding(&mut report, &[], &taken, &mut || id("fresh"));
    assert_eq!(report.gateways[0].id, id("fresh"));
}

#[test]
fn a_blank_key_in_the_file_is_no_limit_and_a_malformed_one_stays() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(PROFILES_FILE_NAME);
    fs::write(
        &path,
        "version = 3\n\n[[ssh]]\nid = \"a\"\nname = \"A\"\nhost = \"h\"\nport = 22\n\n[[ssh]]\nid = \"b\"\nname = \"B\"\nhost = \"h\"\nport = 22\n\n[agent_key]\na = \"  \"\nb = \"junk\"\n",
    )
    .expect("writes");
    let store = ProfileStore::open(&path).expect("opens");
    assert_eq!(store.agent_key(&id("a")), None);
    assert_eq!(store.agent_key(&id("b")), Some("junk"));
}

#[test]
fn a_file_holding_the_table_is_saved_byte_for_byte() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    store.set_agent_key(&id("s"), Some(KEY.to_owned()));
    store.set_agent_key(&id("g"), Some(OTHER_KEY.to_owned()));
    store.save().expect("saves");
    let first = fs::read(store.path()).expect("reads");
    assert!(String::from_utf8_lossy(&first).contains(TABLE_HEADER));
    let reopened = ProfileStore::open(store.path()).expect("reopens");
    reopened.save().expect("saves again");
    assert_eq!(fs::read(store.path()).expect("reads"), first);
}

#[test]
fn editing_a_gateway_keeps_its_key() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = store_at(dir.path());
    store.set_agent_key(&id("g"), Some(KEY.to_owned()));
    let mut edited = gateway("g");
    edited.host = "moved.lab".to_owned();
    assert_eq!(store.merge_gateways([edited]).updated, 1);
    assert_eq!(store.agent_key(&id("g")), Some(KEY));
}
