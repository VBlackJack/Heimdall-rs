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

//! The route the SSH server audit takes to each server.

use std::path::Path;

use heimdall_core::profile::{ProfileId, SshGateway};
use heimdall_core::proxy::ProxySettings;
use heimdall_ssh::AgentSource;
use heimdall_term::GridSize;

use super::{App, AppConfig};
use crate::SystemCredentials;
use crate::ssh_audit_targets::AuditPath;
use crate::tools::ToolContext;

const PROFILES: &str = r#"
version = 1

[[ssh]]
id = "own"
name = "own"
host = "own.lab"
port = 22
gateway = "edge"

[[ssh]]
id = "plain"
name = "plain"
host = "plain.lab"
port = 22

[[ssh]]
id = "lost"
name = "lost"
host = "lost.lab"
port = 22
gateway = "gone"

[[ssh]]
id = "borrowed"
name = "borrowed"
host = "borrowed.lab"
port = 22
gateway = "theirs"

[[ssh]]
id = "proxied"
name = "proxied"
host = "proxied.lab"
port = 22
proxy_type = "socks5"
proxy_host = "proxy.lab"
proxy_port = 1080

[[rdp]]
id = "desk"
name = "desk"
host = "desk.lab"
port = 3389
gateway = "edge"

[[winrm]]
id = "win"
name = "win"
host = "win.lab"
port = 5985
gateway = "gone"

[[gateway]]
id = "outer"
name = "hop"
host = "outer.lab"
port = 22

[[gateway]]
id = "edge"
name = "hop"
host = "edge.lab"
port = 2222
parent = "outer"
"#;

fn id(id: &str) -> ProfileId {
    ProfileId::new(id)
}

fn app(dir: &Path) -> App {
    std::fs::write(dir.join("profiles.toml"), PROFILES).expect("profiles");
    let mut app = App::new(AppConfig {
        profiles_file: dir.join("profiles.toml"),
        known_hosts: dir.join("known_hosts"),
        legacy_dir: None,
        agent: AgentSource::Disabled,
        initial_grid: GridSize { cols: 80, rows: 24 },
        files_start: dir.to_owned(),
        system_credentials: SystemCredentials::memory(),
    });
    // A gateway only a shared file names.
    app.store.set_shared_gateways([SshGateway {
        id: id("theirs"),
        name: "theirs".to_owned(),
        host: "theirs.lab".to_owned(),
        port: 22,
        username: None,
        key_path: None,
        certificate_path: None,
        parent: None,
        proxy: ProxySettings::default(),
    }]);
    app
}

fn path_of(app: &App, session: &str, chosen: Option<&str>) -> AuditPath {
    let chosen = chosen.map(id);
    let targets = app
        .ssh_audit_targets(&[id(session)], "", chosen.as_ref())
        .expect("a target");
    targets[0].path.clone()
}

#[test]
fn a_session_is_reached_by_its_gateway_else_the_one_chosen_and_never_around_it() {
    let dir = tempfile::tempdir().expect("dir");
    let app = app(dir.path());
    for chosen in [None, Some("outer")] {
        let AuditPath::Via { gateway, chain, .. } = path_of(&app, "own", chosen) else {
            panic!("its own gateway");
        };
        assert_eq!(gateway, id("edge"));
        let signed_in: Vec<_> = chain.iter().map(|hop| (&*hop.host, hop.port)).collect();
        assert_eq!(signed_in, [("outer.lab", 22), ("edge.lab", 2222)]);
    }
    assert_eq!(path_of(&app, "plain", None), AuditPath::Direct);
    assert!(matches!(
        path_of(&app, "plain", Some("outer")),
        AuditPath::Via { .. }
    ));
    assert_eq!(path_of(&app, "proxied", None), AuditPath::Proxy);
    assert!(matches!(
        path_of(&app, "proxied", Some("outer")),
        AuditPath::Via { .. }
    ));
    assert_eq!(path_of(&app, "lost", None), AuditPath::Missing(id("gone")));
    assert_eq!(
        path_of(&app, "plain", Some("gone")),
        AuditPath::Missing(id("gone"))
    );
    assert_eq!(
        path_of(&app, "borrowed", None),
        AuditPath::Missing(id("theirs"))
    );
}

#[test]
fn the_gateway_of_the_session_selected_is_taken_whatever_its_kind_and_state() {
    let dir = tempfile::tempdir().expect("dir");
    let mut app = app(dir.path());
    for (session, host, gateway) in [
        ("own", "own.lab", Some("edge")),
        ("desk", "desk.lab", Some("edge")),
        ("win", "win.lab", Some("gone")),
        ("lost", "lost.lab", Some("gone")),
        ("borrowed", "borrowed.lab", Some("theirs")),
        ("plain", "plain.lab", None),
        ("proxied", "proxied.lab", None),
    ] {
        app.selected_profile = Some(id(session));
        assert_eq!(
            app.context_gateway(&ToolContext::on_host(host)),
            gateway.map(id),
            "{session}"
        );
        assert_eq!(
            app.context_gateway(&ToolContext::on_host("elsewhere.lab")),
            None,
            "a tool opened on another host"
        );
    }
}
