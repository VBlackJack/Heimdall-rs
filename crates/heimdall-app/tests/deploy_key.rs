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

//! When "Deploy SSH public key..." is offered, and which session it chooses.

#[path = "../../heimdall-ssh/tests/common/mod.rs"]
mod ssh;

use std::sync::Arc;

use heimdall_app::tools::ToolId;
use heimdall_app::{App, AppConfig, ConnectionEvent, Effect, InputSink, Message, TabId};
use heimdall_core::profile::{Forwards, ProfileId, SshProfile};
use heimdall_core::store::ProfileStore;
use heimdall_ssh::{AgentSource, Connection, SessionClosed, TerminalSize, establish};
use heimdall_term::GridSize;
use tokio_util::sync::CancellationToken;

/// A session nobody reads.
#[derive(Debug)]
struct Quiet;

impl InputSink for Quiet {
    fn write(&self, _bytes: Vec<u8>) -> Result<(), SessionClosed> {
        Ok(())
    }
    fn resize(&self, _size: TerminalSize) -> Result<(), SessionClosed> {
        Ok(())
    }
    fn close(&self) {}
}

fn app_with_web(dir: &std::path::Path) -> App {
    let profiles_file = dir.join("profiles.toml");
    let mut store = ProfileStore::open(&profiles_file).expect("store");
    store.merge([SshProfile {
        certificate_path: None,
        id: ProfileId::new("web"),
        name: "web".to_owned(),
        group: None,
        host: "web.lab".to_owned(),
        port: 22,
        username: Some("admin".to_owned()),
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

/// Opens profile "web" as a shell and says it is connected over `connection`.
fn connected(app: &mut App, connection: &Connection) -> TabId {
    let effects = app.update(Message::OpenProfile(ProfileId::new("web")));
    let [Effect::Connect { tab, attempt, .. }] = effects.as_slice() else {
        panic!("{effects:?}");
    };
    let (tab, attempt) = (*tab, *attempt);
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::Connected {
            input: Arc::new(Quiet) as Arc<dyn InputSink>,
        },
    });
    app.update(Message::Connection {
        tab,
        attempt,
        event: ConnectionEvent::SshConnection(connection.downgrade()),
    });
    tab
}

#[tokio::test]
async fn deploying_is_offered_only_while_a_shell_of_the_server_is_connected() {
    let server = ssh::start(ssh::Spec::default()).await;
    let dir = tempfile::tempdir().expect("dir");
    let options = ssh::options_trusting(dir.path(), server.port, "host-ed25519");
    let prompter = Arc::new(ssh::ScriptedPrompter::passwords(&[ssh::PASSWORD]));
    let connection = tokio::time::timeout(
        ssh::STEP_TIMEOUT,
        establish(
            &ssh::profile(server.port, None),
            &options,
            prompter,
            CancellationToken::new(),
        ),
    )
    .await
    .expect("in time")
    .expect("connected");
    let mut app = app_with_web(dir.path());
    let web = ProfileId::new("web");
    assert!(app.deploy_key_from_profile(&web).is_none(), "not connected");

    let first = connected(&mut app, &connection);
    assert!(app.tool_available(ToolId::AuthorizedKeys));
    let context = app.deploy_key_from_tab(first).expect("offered");
    assert_eq!(context.session_tab, Some(first));
    assert_eq!(context.host.as_deref(), Some("web.lab"));
    let chosen = app.deploy_key_from_profile(&web).expect("offered");
    assert_eq!(chosen.session_tab, Some(first), "the only one");

    let second = connected(&mut app, &connection);
    assert_ne!(first, second);
    let unchosen = app.deploy_key_from_profile(&web).expect("offered");
    assert_eq!(unchosen.session_tab, None, "two to choose from");
    assert!(app.deploy_key_from_tab(second).is_some());

    drop(connection);
    assert!(
        app.deploy_key_from_tab(first).is_none(),
        "the session ended"
    );
    assert!(app.deploy_key_from_profile(&web).is_none());
}
