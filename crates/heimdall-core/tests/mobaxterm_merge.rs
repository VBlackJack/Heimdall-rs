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

//! A `MobaXterm` file read again: its sessions keep their identifiers and merge into the saved
//! ones, as the C# `MobaXtermImportMerger`.

use std::path::PathBuf;

use heimdall_core::import::csharp::ImportReport;
use heimdall_core::import::foreign::FileWarning;
use heimdall_core::import::mobaxterm;
use heimdall_core::metadata::ProfileMetadata;
use heimdall_core::post_connect::PostConnectStep;
use heimdall_core::profile::{ProfileId, SshProfile};
use heimdall_core::store::{MergeReport, ProfileStore};

/// The file read and converted, its gateways given `gw-1`, `gw-2`, ...
fn read(text: &str) -> ImportReport {
    let mut next = 0;
    mobaxterm::parse(text).report(&mut || {
        next += 1;
        format!("gw-{next}")
    })
}

fn new_store() -> ProfileStore {
    ProfileStore::empty(PathBuf::from("profiles.toml"))
}

/// The file merged into `store`: what was merged and the sessions whose destination changed.
fn merge(store: &mut ProfileStore, text: &str) -> (MergeReport, Vec<ProfileId>) {
    let report = read(text);
    store.merge_gateways(report.gateways);
    store.merge_mobaxterm(report.profiles, report.rdp, report.telnet, report.vnc)
}

/// One SSH line: host, port, account, key path, post-connect command, compression, agent.
fn ssh(name: &str, host: &str, port: &str, user: &str) -> String {
    format!("{name}= #109#0%{host}%{port}%{user}\n")
}

fn ssh_full(name: &str, host: &str, command: &str) -> String {
    format!("{name}= #109#0%{host}%22%root%%%%{command}%%%%%1%1\n")
}

/// An RDP line, through the RD Gateway `rdg` when given.
fn rdp(name: &str, host: &str, port: &str, rdg: Option<&str>) -> String {
    let mut fields = vec![String::new(); 31];
    "admin".clone_into(&mut fields[2]);
    host.clone_into(&mut fields[0]);
    port.clone_into(&mut fields[1]);
    if let Some(rdg) = rdg {
        rdg.clone_into(&mut fields[19]);
        fields[30] = format!("0,2,{rdg},,,0,");
    }
    format!("{name}= #91#4%{}\n", fields.join("%"))
}

fn ssh_of(store: &ProfileStore, name: &str) -> SshProfile {
    store
        .ssh_profiles()
        .iter()
        .find(|p| p.name == name)
        .cloned()
        .expect(name)
}

fn id_of(store: &ProfileStore, name: &str) -> ProfileId {
    ssh_of(store, name).id
}

#[test]
fn the_identifier_comes_from_the_folder_and_the_name_as_the_csharp_builds_it() {
    for (group, name, expected) in [
        ("Lab", "web", "mobaxterm-6e9f83b07c517d055fc1ed2f2ab926e6"),
        ("", "web", "mobaxterm-cfc5481992cbdff0e24e116e35a2c397"),
        ("Lab", "dc", "mobaxterm-fb59de6dec56fbee98061133eef2c925"),
        (
            "\u{c9}quipe",
            "web",
            "mobaxterm-831c0ac12fe0044c795db34a770249b9",
        ),
    ] {
        assert_eq!(
            mobaxterm::stable_id(group, name),
            expected,
            "{group}/{name}"
        );
    }
}

#[test]
fn reading_a_file_twice_names_its_sessions_the_same_and_none_is_a_placeholder() {
    let text = "[Bookmarks]\nSubRep=Lab\nweb= #109#0%web.lab%22%root%%%%%jump.lab%22%ops\n\
                dc= #91#4%dc.lab%3389%admin\ntel= #98#1%tel.lab%23%op\nvnc= #128#5%vnc.lab%5901\n";
    let ids = |report: &ImportReport| -> Vec<String> {
        let ssh = report.profiles.iter().map(|p| p.id.as_str());
        let rdp = report.rdp.iter().map(|p| p.id.as_str());
        let telnet = report.telnet.iter().map(|p| p.id.as_str());
        let vnc = report.vnc.iter().map(|p| p.id.as_str());
        ssh.chain(rdp)
            .chain(telnet)
            .chain(vnc)
            .map(str::to_owned)
            .collect()
    };
    let (first, second) = (read(text), read(text));
    assert_eq!(ids(&first), ids(&second));
    assert_eq!(ids(&first).len(), 4);
    assert!(ids(&first).iter().all(|id| id.starts_with("mobaxterm-")));
    assert_eq!(
        first.profiles[0].id.as_str(),
        "mobaxterm-6e9f83b07c517d055fc1ed2f2ab926e6"
    );
    assert!(first.gateways[0].id.as_str().starts_with("gw-"));
}

#[test]
fn a_second_session_with_the_same_folder_and_name_is_said_and_leaves_no_gateway() {
    let text = "[Bookmarks]\nSubRep=Lab\nweb= #109#0%a.lab%22%root\n\
                [Bookmarks_1]\nSubRep=Lab\nweb= #109#0%b.lab%22%root%%%%%jump.lab%22%ops\n";
    let parsed = mobaxterm::parse(text);
    assert_eq!(
        parsed.warnings,
        [FileWarning::DuplicateSession {
            session: "web".to_owned(),
            folder: "Lab".to_owned()
        }]
    );
    assert_eq!(parsed.servers.len(), 1);
    assert!(
        parsed.gateways.is_empty(),
        "no gateway for a session left out"
    );
    assert_eq!(parsed.servers[0]["remoteServer"], "a.lab");
}

#[test]
fn a_re_import_takes_what_the_file_owns_and_keeps_what_the_user_set() {
    let mut store = new_store();
    merge(
        &mut store,
        "[Bookmarks]\nSubRep=Lab\n web= #109#0%old.lab%22%root\n",
    );
    let mut mine = ssh_of(&store, "web");
    mine.group = Some("Moved/Here".to_owned());
    mine.key_path = Some(PathBuf::from("/keys/mine"));
    mine.compression = true;
    mine.forward_agent = true;
    mine.legacy_algorithms = true;
    store.merge(vec![mine]);

    let (report, moved) = merge(
        &mut store,
        "[Bookmarks]\nSubRep=Lab\nweb= #109#0%new.lab%2200%bob\n",
    );
    assert_eq!(
        report,
        MergeReport {
            added: 0,
            updated: 1,
            unchanged: 0
        }
    );
    let web = ssh_of(&store, "web");
    assert_eq!(
        (web.host.as_str(), web.port, web.username.as_deref()),
        ("new.lab", 2200, Some("bob"))
    );
    assert_eq!(web.group.as_deref(), Some("Moved/Here"));
    assert_eq!(web.key_path, Some(PathBuf::from("/keys/mine")));
    assert!(web.compression && web.forward_agent && web.legacy_algorithms);
    assert_eq!(moved, [web.id]);
    assert_eq!(store.ssh_profiles().len(), 1, "no duplicate");
}

#[test]
fn an_identical_re_import_changes_nothing_and_a_session_missing_from_the_file_stays() {
    let mut store = new_store();
    let file = format!(
        "[Bookmarks]\nSubRep=Lab\n{}{}{}",
        ssh("web", "web.lab", "22", "root"),
        rdp("dc", "dc.lab", "3389", None),
        "tel= #98#1%tel.lab%23%op\nvnc= #128#5%vnc.lab%5901\n"
    );
    let (first, moved) = merge(&mut store, &file);
    assert_eq!(first.added, 4);
    assert!(moved.is_empty());
    let (second, moved) = merge(&mut store, &file);
    assert_eq!(
        second,
        MergeReport {
            added: 0,
            updated: 0,
            unchanged: 4
        }
    );
    assert!(moved.is_empty());
    let (third, _) = merge(
        &mut store,
        "[Bookmarks]\nSubRep=Lab\nvnc= #128#5%vnc.lab%5901\n",
    );
    assert_eq!(third.unchanged, 1);
    assert_eq!(
        store.ssh_profiles().len(),
        1,
        "not removed for being absent"
    );
    assert_eq!(store.rdp_profiles().len(), 1);
    assert_eq!(store.telnet_profiles().len(), 1);
}

#[test]
fn the_approval_of_the_steps_holds_while_the_file_does_not_change_them() {
    let mut store = new_store();
    merge(
        &mut store,
        &format!("[Bookmarks]\n{}", ssh_full("web", "web.lab", "uptime")),
    );
    let id = id_of(&store, "web");
    let steps = ssh_of(&store, "web").post_connect.steps;
    assert_eq!(steps.len(), 1);
    assert!(store.approve_post_connect(&id, &steps));
    let approved = |store: &ProfileStore| ssh_of(store, "web").post_connect.approved.is_some();
    let inputs = |store: &ProfileStore| -> Vec<String> {
        ssh_of(store, "web")
            .post_connect
            .steps
            .iter()
            .map(|s: &PostConnectStep| s.input.clone())
            .collect()
    };

    merge(
        &mut store,
        &format!("[Bookmarks]\n{}", ssh_full("web", "web.lab", "uptime")),
    );
    assert!(approved(&store), "the same command: the approval holds");

    merge(&mut store, "[Bookmarks]\nweb= #109#0%web.lab%22%root\n");
    assert!(approved(&store), "no command in the file: nothing to doubt");

    merge(
        &mut store,
        &format!("[Bookmarks]\n{}", ssh_full("web", "web.lab", "df -h")),
    );
    assert!(!approved(&store), "another command is not approved");
    assert_eq!(inputs(&store), ["uptime"], "the saved steps are kept");
}

#[test]
fn a_session_that_points_elsewhere_is_said_by_field_and_a_host_in_other_case_is_not() {
    let base = "[Bookmarks]\nweb= #109#0%web.lab%22%root\n";
    let cases = [
        ("host", "[Bookmarks]\nweb= #109#0%other.lab%22%root\n", true),
        ("port", "[Bookmarks]\nweb= #109#0%web.lab%2222%root\n", true),
        ("account", "[Bookmarks]\nweb= #109#0%web.lab%22%bob\n", true),
        (
            "protocol",
            "[Bookmarks]\nweb= #140#7%web.lab%22%root\n",
            true,
        ),
        (
            "gateway",
            "[Bookmarks]\nweb= #109#0%web.lab%22%root%%%%%jump.lab%22%ops\n",
            true,
        ),
        ("case", "[Bookmarks]\nweb= #109#0%WEB.LAB%22%root\n", false),
    ];
    for (what, file, changes) in cases {
        let mut store = new_store();
        merge(&mut store, base);
        let (report, moved) = merge(&mut store, file);
        assert_eq!(report.updated, 1, "{what}");
        assert_eq!(moved.len(), usize::from(changes), "{what}");
    }

    // RDP: host, gateway, RD Gateway.
    let rdp_base = format!("[Bookmarks]\n{}", rdp("dc", "dc.lab", "3389", None));
    for (what, file) in [
        ("rdp host", rdp("dc", "dc2.lab", "3389", None)),
        ("rdp port", rdp("dc", "dc.lab", "3390", None)),
        ("rd gateway", rdp("dc", "dc.lab", "3389", Some("rdg.lab"))),
    ] {
        let mut store = new_store();
        merge(&mut store, &rdp_base);
        let (_, moved) = merge(&mut store, &format!("[Bookmarks]\n{file}"));
        assert_eq!(moved.len(), 1, "{what}");
    }
    let mut store = new_store();
    merge(&mut store, &rdp_base);
    let through = "[Bookmarks]\ndc= #91#4%dc.lab%3389%admin%%%%%%%%%%jump.lab%22%ops\n";
    let (_, moved) = merge(&mut store, through);
    assert_eq!(moved.len(), 1, "rdp gateway");

    // Telnet and VNC: the port counts.
    for (first, second) in [
        ("t= #98#1%t.lab%23%op\n", "t= #98#1%t.lab%2323%op\n"),
        ("v= #128#5%v.lab%5901\n", "v= #128#5%v.lab%5902\n"),
    ] {
        let mut store = new_store();
        merge(&mut store, &format!("[Bookmarks]\n{first}"));
        let (report, moved) = merge(&mut store, &format!("[Bookmarks]\n{second}"));
        assert_eq!((report.updated, moved.len()), (1, 1), "{first}");
    }
}

#[test]
fn a_session_changing_protocol_is_one_session_with_its_folder_favorite_and_description() {
    let mut store = new_store();
    merge(
        &mut store,
        "[Bookmarks]\nSubRep=Lab\nx= #109#0%x.lab%22%root\n",
    );
    let id = id_of(&store, "x");
    let mut mine = ssh_of(&store, "x");
    mine.group = Some("Mine".to_owned());
    store.merge(vec![mine]);
    assert!(store.set_favorite(&id, true));
    let described = ProfileMetadata {
        tags: "keep".to_owned(),
        ..ProfileMetadata::default()
    };
    assert!(store.set_metadata(&id, described.clone()));

    let (report, moved) = merge(
        &mut store,
        "[Bookmarks]\nSubRep=Lab\nx= #91#4%x.lab%3389%admin\n",
    );
    assert_eq!(
        report,
        MergeReport {
            added: 0,
            updated: 1,
            unchanged: 0
        }
    );
    assert!(store.ssh_profiles().is_empty());
    assert_eq!(store.rdp_profiles().len(), 1);
    assert_eq!(store.rdp_profiles()[0].id, id);
    assert_eq!(store.rdp_profiles()[0].group.as_deref(), Some("Mine"));
    assert_eq!(moved, std::slice::from_ref(&id));
    assert!(store.is_favorite(&id));
    assert_eq!(store.metadata(&id), Some(&described));
}

#[test]
fn a_remote_forward_approval_is_forgotten_by_a_re_import() {
    let mut store = new_store();
    let file = "[Bookmarks]\nweb= #109#0%web.lab%22%root\n";
    merge(&mut store, file);
    let id = id_of(&store, "web");
    let mut mine = ssh_of(&store, "web");
    mine.forwards.remote_bind_port = Some(8080);
    store.merge(vec![mine]);
    assert!(store.approve_remote_forward(&id, 8080, 8080));
    assert!(store.remote_forward_approved(&id, (8080, 8080)));
    merge(&mut store, file);
    assert!(!store.remote_forward_approved(&id, (8080, 8080)));
    assert_eq!(ssh_of(&store, "web").forwards.remote_bind_port, Some(8080));
}
