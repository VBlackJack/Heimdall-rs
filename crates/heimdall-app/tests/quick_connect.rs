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

//! Quick Connect, as the C# Heimdall's Ctrl+K palette: the sessions it finds, and a host
//! typed that no session matches opened as a session never saved.

use std::path::Path;

use heimdall_app::tools::{ToolCategory, ToolContext, ToolId};
use heimdall_app::{
    App, AppConfig, ConnectionEvent, Effect, Message, Purpose, QuickGroup, QuickResult, ToolWords,
    ToolsMessage, UiError,
};
use heimdall_core::profile::{ProfileId, RdpProfile, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

fn ssh(id: &str, name: &str, host: &str, group: Option<&str>) -> SshProfile {
    SshProfile {
        certificate_path: None,
        id: ProfileId::new(id),
        name: name.to_owned(),
        group: group.map(str::to_owned),
        host: host.to_owned(),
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

fn app_with(dir: &Path, profiles: Vec<SshProfile>) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge(profiles);
    store.merge_rdp([RdpProfile {
        remote_os: heimdall_core::profile::RemoteOs::default(),
        extras: heimdall_core::profile::RdpExtras::default(),
        id: ProfileId::new("dc"),
        name: "Domain controller".to_owned(),
        group: Some("Windows".to_owned()),
        host: "dc01.corp".to_owned(),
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
    }]);
    store.save().expect("save");
    let mut app = App::new(AppConfig {
        profiles_file,
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    // A machine that sets a policy must not change what a test sees.
    app.set_pack_policy(heimdall_core::tool_packs::PackPolicy::none());
    app
}

fn app(dir: &Path) -> App {
    app_with(
        dir,
        vec![
            ssh("web", "webserver", "10.0.0.8", Some("Production")),
            ssh("mail", "Mail", "my-web.lab", None),
            ssh("db", "Database", "db.lab", Some("Production")),
        ],
    )
}

fn names(results: &[QuickResult]) -> Vec<String> {
    results
        .iter()
        .map(|result| match result {
            QuickResult::Profile(profile) => profile.name.clone(),
            other => format!("{other:?}"),
        })
        .collect()
}

#[test]
fn nothing_typed_shows_the_first_sessions_by_name() {
    let dir = tempfile::tempdir().expect("dir");
    let app = app(dir.path());
    assert_eq!(
        names(&app.quick_results("  ")),
        ["Database", "Domain controller", "Mail", "webserver"]
    );

    let many = (0..12)
        .map(|n| ssh(&format!("s{n:02}"), &format!("s{n:02}"), "h.lab", None))
        .collect();
    let dir = tempfile::tempdir().expect("dir");
    let app = app_with(dir.path(), many);
    let first = app.quick_results("");
    assert_eq!(first.len(), 10, "the first ten, as the C# palette");
    assert_eq!(names(&first)[0], "Domain controller");
    assert_eq!(names(&first)[9], "s08");
}

#[test]
fn a_name_starting_with_the_search_comes_before_one_holding_it() {
    let dir = tempfile::tempdir().expect("dir");
    let app = app(dir.path());
    // "webserver" starts with it; Mail's host holds it.
    assert_eq!(names(&app.quick_results("web")), ["webserver", "Mail"]);
    // The host is searched as the name; the folder by half.
    assert_eq!(names(&app.quick_results("dc01")), ["Domain controller"]);
    assert_eq!(
        names(&app.quick_results("prod")),
        ["Database", "webserver"],
        "equal scores by name"
    );
    // The account and the protocol too.
    assert_eq!(
        names(&app.quick_results("RDP")),
        ["Domain controller"],
        "by its protocol"
    );
    assert_eq!(app.quick_results("admin").len(), 3, "by the account");
}

#[test]
fn at_most_twenty_sessions_are_found() {
    let many = (0..25)
        .map(|n| ssh(&format!("s{n:02}"), &format!("node{n:02}"), "h.lab", None))
        .collect();
    let dir = tempfile::tempdir().expect("dir");
    let app = app_with(dir.path(), many);
    let found = app.quick_results("node");
    assert_eq!(found.len(), 20);
    assert_eq!(names(&found)[19], "node19");
}

#[test]
fn a_host_no_session_matches_is_offered_as_ssh_and_rdp() {
    let dir = tempfile::tempdir().expect("dir");
    let app = app(dir.path());
    assert_eq!(
        app.quick_results(" jump.lab "),
        [
            QuickResult::Ssh {
                username: None,
                host: "jump.lab".to_owned(),
                port: 22
            },
            QuickResult::Rdp {
                host: "jump.lab".to_owned()
            }
        ]
    );
    assert_eq!(
        app.quick_results("ssh root@jump.lab:2222"),
        [QuickResult::Ssh {
            username: Some("root".to_owned()),
            host: "jump.lab".to_owned(),
            port: 2222
        }]
    );
    assert!(
        app.quick_results("no such thing").is_empty(),
        "neither a session nor a host"
    );
    assert!(
        !app.quick_results("10.0.0.8")
            .iter()
            .any(|result| !matches!(result, QuickResult::Profile(_))),
        "a host a session matches opens that session"
    );
}

#[test]
fn a_session_found_opens_as_a_click_in_the_tree() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let found = app.quick_results("database").remove(0);
    let effects = app.update(Message::QuickConnect(found));
    let [Effect::Connect { tab, request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert_eq!(request.profile.id.as_str(), "db");
    let opened = app.tab(*tab).expect("tab");
    assert!(app.tab_profile(opened).is_some(), "the saved one");
}

#[test]
fn a_host_typed_opens_a_session_never_saved_that_reconnects_as_it_was() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let effects = app.update(Message::QuickConnect(QuickResult::Ssh {
        username: Some("root".to_owned()),
        host: "jump.lab".to_owned(),
        port: 2222,
    }));
    let [
        Effect::Connect {
            tab,
            attempt,
            request,
        },
    ] = effects.as_slice()
    else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    assert_eq!(
        (
            request.profile.host.as_str(),
            request.profile.port,
            request.profile.username.as_deref()
        ),
        ("jump.lab", 2222, Some("root"))
    );
    assert_eq!(request.purpose, Purpose::Shell);
    assert!(request.route.is_empty());
    let opened = app.tab(tab).expect("tab");
    assert_eq!(opened.display_title(), "jump.lab");
    assert!(app.tab_profile(opened).is_none(), "saved nowhere");
    assert_eq!(app.profile_summaries().len(), 4, "nothing added");

    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Failed(UiError::Timeout),
    });
    let effects = app.update(Message::ReconnectTab(tab));
    let [Effect::Connect { request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert_eq!(
        (request.profile.host.as_str(), request.profile.port),
        ("jump.lab", 2222),
        "again as it was"
    );

    let effects = app.update(Message::QuickConnect(QuickResult::Rdp {
        host: "ts.lab".to_owned(),
    }));
    let [Effect::ConnectRdp { request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert_eq!(
        (request.profile.host.as_str(), request.profile.port),
        ("ts.lab", 3389)
    );
    assert!(!request.profile.allow_tls_only && request.profile.redirect_clipboard);
    assert!(!request.profile.redirect_drives);
}

#[derive(Debug)]
struct NullSink;

impl heimdall_app::InputSink for NullSink {
    fn write(&self, _bytes: Vec<u8>) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn resize(&self, _size: heimdall_ssh::TerminalSize) -> Result<(), heimdall_ssh::SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

/// Opens `result` and connects it.
fn connected(app: &mut App, result: QuickResult) {
    let effects = app.update(Message::QuickConnect(result));
    let (tab, attempt) = match effects.as_slice() {
        [Effect::Connect { tab, attempt, .. } | Effect::ConnectRdp { tab, attempt, .. }] => {
            (*tab, *attempt)
        }
        other => panic!("{other:?}"),
    };
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Connected {
            input: std::sync::Arc::new(NullSink),
        },
    });
}

#[test]
fn the_hosts_last_connected_to_come_first_and_their_protocol_with_them() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let saved = |app: &App, name: &str| {
        app.quick_results(name)
            .into_iter()
            .find(|result| matches!(result, QuickResult::Profile(p) if p.name == name))
            .expect(name)
    };
    let mail = saved(&app, "Mail");
    connected(&mut app, mail);
    let web = saved(&app, "webserver");
    connected(&mut app, web);
    assert_eq!(
        names(&app.quick_results("")),
        ["webserver", "Mail", "Database", "Domain controller"],
        "newest first, then by name, as the C# palette"
    );

    // A bare host is offered with the protocol last used with it first.
    connected(
        &mut app,
        QuickResult::Rdp {
            host: "jump.lab".to_owned(),
        },
    );
    assert!(matches!(
        app.quick_results("JUMP.lab").as_slice(),
        [QuickResult::Rdp { .. }, QuickResult::Ssh { .. }]
    ));
    connected(
        &mut app,
        QuickResult::Ssh {
            username: None,
            host: "jump.lab".to_owned(),
            port: 22,
        },
    );
    assert!(matches!(
        app.quick_results("jump.lab").as_slice(),
        [QuickResult::Ssh { .. }, QuickResult::Rdp { .. }]
    ));
}

#[test]
fn a_session_is_found_by_its_environment_and_its_tags_too() {
    use heimdall_core::metadata::{Environment, ProfileMetadata};

    let dir = tempfile::tempdir().expect("dir");
    drop(app(dir.path()));
    let mut store = ProfileStore::open(dir.path().join("profiles.toml")).expect("store");
    store.set_metadata(
        &ProfileId::new("mail"),
        ProfileMetadata {
            environment: Some(Environment::Staging),
            tags: "smtp relay".to_owned(),
            ..ProfileMetadata::default()
        },
    );
    store.save().expect("save");
    let app = App::new(AppConfig {
        profiles_file: dir.path().join("profiles.toml"),
        known_hosts: dir.path().join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.path().to_owned(),
        system_credentials: heimdall_app::SystemCredentials::memory(),
    });
    assert_eq!(names(&app.quick_results("relay")), ["Mail"], "by a tag");
    assert_eq!(
        names(&app.quick_results("staging")),
        ["Mail"],
        "by its environment, as the C# palette"
    );
}

/// The names of the tools, as the window gives them: here their identifiers, and an
/// argument after a colon.
fn words(tool: ToolId, argument: Option<&str>) -> ToolWords {
    ToolWords {
        name: argument.map_or_else(
            || tool.code().to_owned(),
            |argument| format!("{}: {argument}", tool.code()),
        ),
        category: format!("{:?}", tool.category()),
    }
}

/// What each line of the palette shows for `query`: its section and its name.
fn lines(app: &App, query: &str) -> Vec<(QuickGroup, String)> {
    app.quick_results_in(query, None, &words)
        .into_iter()
        .map(|row| {
            let name = match row.result {
                QuickResult::Profile(profile) => profile.name,
                QuickResult::Tool { name, .. } => name,
                other => format!("{other:?}"),
            };
            (row.group, name)
        })
        .collect()
}

fn folder(name: &str) -> QuickGroup {
    QuickGroup::Folder(name.to_owned())
}

#[test]
fn the_palette_shows_the_sessions_by_folder_then_the_tools_used_lately() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    for (tool, title) in [(ToolId::Hash, "HASH"), (ToolId::JsonFormatter, "JSON")] {
        app.update(Message::Tools(ToolsMessage::Open {
            tool,
            title: title.to_owned(),
            context: ToolContext::default(),
        }));
    }
    // By name, each folder together in the order it first comes, as the C# grouped list;
    // a session in no folder under "Servers".
    assert_eq!(
        lines(&app, ""),
        [
            (folder("Production"), "Database".to_owned()),
            (folder("Production"), "webserver".to_owned()),
            (folder("Windows"), "Domain controller".to_owned()),
            (QuickGroup::Servers, "Mail".to_owned()),
            (QuickGroup::RecentTools, "JSON".to_owned()),
            (QuickGroup::RecentTools, "HASH".to_owned()),
        ]
    );
}

#[test]
fn a_session_in_no_folder_comes_after_the_folders_whatever_its_name() {
    let dir = tempfile::tempdir().expect("dir");
    let app = app_with(
        dir.path(),
        vec![
            ssh("scan", "Alpha scanner", "127.0.0.1", None),
            ssh("web", "webserver", "10.0.0.8", Some("Production")),
        ],
    );
    // The first section is a folder's, as the tree lists "(No Folder)" last, though the
    // loose session's name sorts before every other.
    assert_eq!(
        lines(&app, ""),
        [
            (folder("Windows"), "Domain controller".to_owned()),
            (folder("Production"), "webserver".to_owned()),
            (QuickGroup::Servers, "Alpha scanner".to_owned()),
        ]
    );
}

#[test]
fn the_tools_are_found_with_the_sessions_a_command_word_first() {
    let dir = tempfile::tempdir().expect("dir");
    let app = app_with(dir.path(), vec![ssh("u", "uuid box", "u.lab", Some("Lab"))]);
    // A tool's command word typed whole comes first, as the C# `ToolExactAliasScore`.
    assert_eq!(
        lines(&app, "uuid"),
        [
            (
                QuickGroup::Category(ToolCategory::System),
                "UUID".to_owned()
            ),
            (folder("Lab"), "uuid box".to_owned()),
        ]
    );
    // Its other words find it too: "guid" is the UUID generator's.
    assert_eq!(
        lines(&app, "guid")[0],
        (
            QuickGroup::Category(ToolCategory::System),
            "UUID".to_owned()
        )
    );
    // By its category's name, by half.
    assert!(
        lines(&app, "Encoding")
            .iter()
            .all(|(group, _)| *group == QuickGroup::Category(ToolCategory::Encoding)),
        "the encoding tools"
    );
    // "tools" lists every one, by category.
    let all = lines(&app, "Tools");
    // The audit pack is off on a fresh install: every other tool is offered, no audit one.
    let audit = ToolId::ALL
        .iter()
        .filter(|tool| tool.pack() == heimdall_core::tool_packs::ToolPack::Audit)
        .count();
    assert!(audit > 0);
    assert_eq!(all.len(), ToolId::ALL.len() - audit);
    assert!(
        !all.iter().any(|(_, name)| name == ToolId::PortScan.code()),
        "no audit tool offered"
    );
    assert_eq!(
        all[0],
        (
            QuickGroup::Category(ToolCategory::Network),
            "PING".to_owned()
        )
    );
    // A host found nowhere is offered under Quick Connect.
    assert_eq!(
        lines(&app, "jump.lab")
            .into_iter()
            .map(|(group, _)| group)
            .collect::<Vec<_>>(),
        [QuickGroup::QuickConnect, QuickGroup::QuickConnect]
    );
    // The sessions alone are still found as before.
    assert_eq!(names(&app.quick_results("uuid")), ["uuid box"]);
}

#[test]
fn a_tool_chosen_opens_in_its_tab_named_as_shown() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    let row = app
        .quick_results_in("chmod", None, &words)
        .into_iter()
        .next()
        .expect("found");
    let message = app.quick_open(row.result, None, false);
    app.update(message);
    assert_eq!(app.tabs.len(), 1);
    assert_eq!(app.tabs[0].tool(), Some(ToolId::Chmod));
    assert_eq!(app.tabs[0].title, "CHMOD");
    assert_eq!(app.recent_tools(), [ToolId::Chmod], "used lately");
}

#[test]
fn a_tool_word_and_an_argument_offer_that_tool_alone_opened_on_it() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with(dir.path(), vec![ssh("p", "ping box", "p.lab", None)]);
    // As the C# palette: that tool alone, named with its argument, under "Tools".
    assert_eq!(
        lines(&app, "ping 10.0.0.1"),
        [(QuickGroup::Tools, "PING: 10.0.0.1".to_owned())]
    );
    // The word alone is still scored with the sessions.
    assert!(lines(&app, "ping").len() > 1);
    let row = app
        .quick_results_in("PING  10.0.0.1 ", None, &words)
        .into_iter()
        .next()
        .expect("found");
    assert_eq!(
        row.result,
        QuickResult::Tool {
            tool: ToolId::Ping,
            name: "PING: 10.0.0.1".to_owned(),
            argument: Some("10.0.0.1".to_owned()),
        }
    );
    let message = app.quick_open(row.result, None, false);
    app.update(message);
    assert_eq!(app.tabs.len(), 1);
    assert_eq!(app.tabs[0].tool(), Some(ToolId::Ping));
    assert_eq!(app.tabs[0].title, "PING: 10.0.0.1");
    assert_eq!(
        app.tabs[0].tool_context(),
        &ToolContext::with_argument("10.0.0.1"),
        "given as typed, as the C# `Argument`"
    );
    // A tool chosen without one opens on nothing.
    let row = app
        .quick_results_in("chmod", None, &words)
        .into_iter()
        .next()
        .expect("found");
    let message = app.quick_open(row.result, None, false);
    app.update(message);
    assert!(app.tabs[1].tool_context().is_empty());
}

#[test]
fn a_bare_tool_code_or_localized_name_opens_the_tool_first() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app_with(dir.path(), vec![ssh("p", "cmdlib box", "p.lab", None)]);
    // The identifier, whatever its case, is no command word yet lists its tool first.
    for typed in ["cmdlib", "CmdLib"] {
        let row = app
            .quick_results_in(typed, None, &words)
            .into_iter()
            .next()
            .expect("found");
        assert!(
            matches!(
                row.result,
                QuickResult::Tool {
                    tool: ToolId::CmdLib,
                    ..
                }
            ),
            "{typed}: {:?}",
            row.result
        );
        let message = app.quick_open(row.result, None, false);
        app.update(message);
        assert_eq!(app.tabs.last().expect("tab").tool(), Some(ToolId::CmdLib));
    }
    // The name in the language shown, which is not the code.
    let localized = |tool: ToolId, _argument: Option<&str>| ToolWords {
        name: if tool == ToolId::Ping {
            "Sonde reseau".to_owned()
        } else {
            tool.code().to_owned()
        },
        category: String::new(),
    };
    let first = app
        .quick_results_in("sonde RESEAU", None, &localized)
        .into_iter()
        .next()
        .expect("found");
    assert!(matches!(
        first.result,
        QuickResult::Tool {
            tool: ToolId::Ping,
            ..
        }
    ));
}

#[test]
fn a_bare_word_matching_no_tool_is_still_a_host() {
    let dir = tempfile::tempdir().expect("dir");
    let app = app(dir.path());
    let rows = app.quick_results_in("zzhost", None, &words);
    assert!(matches!(
        rows.first().map(|row| &row.result),
        Some(QuickResult::Ssh { host, .. }) if host == "zzhost"
    ));
}

#[test]
fn a_session_never_saved_takes_no_saved_profile_s_identifier() {
    let dir = tempfile::tempdir().expect("dir");
    // Saved under the identifiers a session never saved would be given.
    let saved = (1..=200)
        .map(|number| {
            let id = format!("connect-as:{number}");
            ssh(&id, &id, "saved.lab", None)
        })
        .collect();
    let mut app = app_with(dir.path(), saved);
    let effects = app.update(Message::QuickConnect(QuickResult::Ssh {
        username: None,
        host: "jump.lab".to_owned(),
        port: 22,
    }));
    let [Effect::Connect { request, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    assert!(
        app.profiles()
            .iter()
            .all(|profile| profile.id != request.profile.id),
        "{}",
        request.profile.id
    );
}
