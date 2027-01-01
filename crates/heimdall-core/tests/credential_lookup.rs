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

//! Which imported sessions wait for the user to allow the password manager.

use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;

fn ssh(id: &str, host: &str, entry: Option<&str>) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: "Web".to_owned(),
        group: None,
        host: host.to_owned(),
        port: 22,
        username: Some("admin".to_owned()),
        key_path: None,
        gateway: None,
        local_tunnel_port: None,
        vault_entry: entry.map(str::to_owned),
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

fn import(store: &mut ProfileStore, profile: SshProfile) {
    let before = store.lookups_before([profile.id.clone()]);
    store.merge([profile]);
    store.await_changed_lookups(before);
}

#[test]
fn an_old_file_has_no_session_waiting_and_none_is_written() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&path).expect("store");
    store.merge([ssh("a", "a.lab", None)]);
    store.save().expect("save");
    assert!(
        !std::fs::read_to_string(&path)
            .expect("file")
            .contains("credential_lookup_waiting")
    );
    let store = ProfileStore::open(&path).expect("store");
    assert!(!store.awaits_credential_lookup(&ProfileId::new("a")));
}

#[test]
fn a_new_or_changed_lookup_waits_and_an_unchanged_one_keeps_its_answer() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("profiles.toml");
    let mut store = ProfileStore::open(&path).expect("store");
    let id = ProfileId::new("a");
    import(&mut store, ssh("a", "a.lab", None));
    store.save().expect("save");
    let mut store = ProfileStore::open(&path).expect("store");
    assert!(store.awaits_credential_lookup(&id), "kept in the file");

    import(&mut store, ssh("a", "a.lab", None));
    assert!(store.awaits_credential_lookup(&id), "still not allowed");
    let shown = store.lookup_target(&id).expect("target");
    assert!(store.allow_credential_lookup(&id, &shown));
    import(&mut store, ssh("a", "a.lab", None));
    assert!(!store.awaits_credential_lookup(&id), "nothing changed");

    for changed in [
        ssh("a", "other.lab", None),
        ssh("a", "other.lab", Some("Bank")),
    ] {
        import(&mut store, changed);
        assert!(store.awaits_credential_lookup(&id));
        assert!(!store.allow_credential_lookup(&id, &shown), "stale values");
        let now = store.lookup_target(&id).expect("target");
        assert!(store.allow_credential_lookup(&id, &now));
    }
}

#[test]
fn a_waiting_name_is_never_frozen_as_an_entry_and_removal_forgets_the_wait() {
    let dir = tempfile::tempdir().expect("dir");
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    let id = ProfileId::new("a");
    import(&mut store, ssh("a", "a.lab", None));
    assert!(store.rename_profile(&id, "Renamed"));
    assert_eq!(store.ssh_profiles()[0].vault_entry, None);
    store.remove(&id);
    assert!(!store.awaits_credential_lookup(&id));
}
