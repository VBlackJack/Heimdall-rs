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

//! What an FTP delete does on servers whose listings hide or misname entries, against a
//! small scripted server that keeps its files in memory.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heimdall_files::{FtpClient, FtpSecurity, FtpTarget, RemoteError, RemotePath};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};

/// Longest wait for the connection.
const STEP: Duration = Duration::from_secs(20);

#[derive(Clone, PartialEq, Eq, Debug)]
enum Node {
    Folder,
    File,
    Link,
}

/// What the server holds and how it behaves.
#[derive(Default)]
struct Server {
    nodes: BTreeMap<String, Node>,
    /// Whether it has `MLSD`.
    machine_listing: bool,
    /// Whether `LIST -a` is refused.
    no_list_all: bool,
    /// The entries no usual listing shows.
    unlisted: BTreeSet<String>,
    /// The `type` value `MLSD` gives a link.
    link_type: &'static str,
    commands: Vec<String>,
}

type Shared = Arc<Mutex<Server>>;

impl Server {
    fn with(nodes: &[(&str, Node)]) -> Self {
        Self {
            nodes: nodes
                .iter()
                .map(|(path, node)| ((*path).to_owned(), node.clone()))
                .collect(),
            link_type: "OS.unix=symlink",
            ..Self::default()
        }
    }

    fn children(&self, folder: &str) -> Vec<(&str, &str, &Node)> {
        let prefix = format!("{}/", folder.trim_end_matches('/'));
        self.nodes
            .iter()
            .filter_map(|(path, node)| {
                let name = path.strip_prefix(&prefix)?;
                (!name.contains('/')).then_some((path.as_str(), name, node))
            })
            .collect()
    }

    /// The lines of `LIST` or `MLSD` of the folder `argument` names; `None` refused.
    fn listing(&self, verb: &str, argument: &str) -> Option<String> {
        let (all, folder) = match argument.strip_prefix("-a ") {
            Some(folder) => (true, folder),
            None => (false, argument),
        };
        if all && self.no_list_all {
            return None;
        }
        let mut lines = String::new();
        for (path, name, node) in self.children(folder) {
            let hidden = name.starts_with('.') && !self.machine_listing;
            if !all && (hidden || self.unlisted.contains(path)) {
                continue;
            }
            let line = if verb == "MLSD" {
                let kind = match node {
                    Node::Folder => "dir",
                    Node::File => "file",
                    Node::Link => self.link_type,
                };
                format!("type={kind};size=1; {name}")
            } else {
                let (mode, target) = match node {
                    Node::Folder => ('d', ""),
                    Node::File => ('-', ""),
                    Node::Link => ('l', " -> /outside"),
                };
                format!("{mode}rw-r--r-- 1 u g 1 Sep 29 10:00 {name}{target}")
            };
            lines.push_str(&line);
            lines.push_str("\r\n");
        }
        Some(lines)
    }

    /// The reply to `DELE` or `RMD` of `path`.
    fn remove(&mut self, verb: &str, path: &str) -> &'static str {
        let folder = self.nodes.get(path) == Some(&Node::Folder);
        if !self.nodes.contains_key(path) || folder != (verb == "RMD") {
            return "550 no such entry";
        }
        if folder && !self.children(path).is_empty() {
            return "550 Directory not empty";
        }
        self.nodes.remove(path);
        "250 removed"
    }
}

/// Serves one connection of `server`.
async fn serve(stream: TcpStream, server: Shared) -> std::io::Result<()> {
    let (read, mut control) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut passive = None;
    say(&mut control, "220 ready").await?;
    while let Some(line) = lines.next_line().await? {
        let (verb, argument) = line.split_once(' ').unwrap_or((&line, ""));
        server.lock().expect("server").commands.push(line.clone());
        match verb {
            "USER" => say(&mut control, "331 password").await?,
            "PASS" => say(&mut control, "230 in").await?,
            "TYPE" => say(&mut control, "200 set").await?,
            "FEAT" => {
                let has = server.lock().expect("server").machine_listing;
                let feature = if has { " MLST\r\n" } else { " SIZE\r\n" };
                say(&mut control, &format!("211-Features\r\n{feature}211 End")).await?;
            }
            "PASV" => {
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let port = listener.local_addr()?.port();
                passive = Some(listener);
                let reply = format!("227 ok (127,0,0,1,{},{})", port / 256, port % 256);
                say(&mut control, &reply).await?;
            }
            "LIST" | "MLSD" => {
                let listed = server.lock().expect("server").listing(verb, argument);
                let data = passive.take();
                let (Some(listed), Some(data)) = (listed, data) else {
                    say(&mut control, "501 not understood").await?;
                    continue;
                };
                let (mut data, _) = data.accept().await?;
                say(&mut control, "150 opening").await?;
                data.write_all(listed.as_bytes()).await?;
                data.shutdown().await?;
                say(&mut control, "226 done").await?;
            }
            "DELE" | "RMD" => {
                let reply = server.lock().expect("server").remove(verb, argument);
                say(&mut control, reply).await?;
            }
            _ => say(&mut control, "502 not here").await?,
        }
    }
    Ok(())
}

async fn say(control: &mut OwnedWriteHalf, reply: &str) -> std::io::Result<()> {
    control.write_all(format!("{reply}\r\n").as_bytes()).await
}

/// Starts `server` and connects to it.
async fn connect(server: Server) -> (FtpClient, Shared) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("port");
    let port = listener.local_addr().expect("address").port();
    let server = Arc::new(Mutex::new(server));
    let shared = Arc::clone(&server);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream, Arc::clone(&shared)));
        }
    });
    let client = FtpClient::connect(&FtpTarget {
        host: "127.0.0.1".to_owned(),
        port,
        username: None,
        password: String::new(),
        passive: true,
        security: FtpSecurity::Plain,
        timeout: STEP,
    })
    .await
    .expect("connected");
    (client, server)
}

fn left(server: &Shared) -> Vec<String> {
    server
        .lock()
        .expect("server")
        .nodes
        .keys()
        .cloned()
        .collect()
}

fn commands(server: &Shared) -> Vec<String> {
    server.lock().expect("server").commands.clone()
}

async fn remove_tree(client: &FtpClient) -> Result<(), RemoteError> {
    client.remove(&RemotePath::from("/tree")).await
}

fn not_empty(outcome: &Result<(), RemoteError>) -> bool {
    matches!(outcome, Err(RemoteError::Refused { message, .. })
        if String::from_utf8_lossy(message).contains("not empty"))
}

#[tokio::test]
async fn hidden_files_a_list_does_not_show_are_removed_with_their_folder() {
    let (client, server) = connect(Server::with(&[
        ("/tree", Node::Folder),
        ("/tree/.env", Node::File),
        ("/tree/sub", Node::Folder),
        ("/tree/sub/.htaccess", Node::File),
        ("/tree/sub/link", Node::Link),
    ]))
    .await;
    remove_tree(&client).await.expect("removed");
    assert_eq!(left(&server), Vec::<String>::new());
}

#[tokio::test]
async fn a_link_of_either_spelling_is_deleted_and_nothing_under_it_is_touched() {
    for link_type in ["OS.unix=slink:/outside", "OS.unix=symlink", "symlink"] {
        let mut scripted = Server::with(&[
            ("/outside", Node::Folder),
            ("/outside/kept", Node::File),
            ("/tree", Node::Folder),
            ("/tree/link", Node::Link),
        ]);
        scripted.machine_listing = true;
        scripted.link_type = link_type;
        let (client, server) = connect(scripted).await;
        remove_tree(&client).await.expect("removed");
        assert_eq!(left(&server), ["/outside", "/outside/kept"], "{link_type}");
        let sent = commands(&server);
        assert!(sent.contains(&"DELE /tree/link".to_owned()), "{sent:?}");
        assert!(
            !sent.iter().any(|line| line.contains("/outside")
                || line.contains("/tree/link/")
                || line == "RMD /tree/link"
                || line == "MLSD /tree/link"),
            "{sent:?}"
        );
    }
}

#[tokio::test]
async fn a_link_the_machine_listing_leaves_out_is_removed() {
    let mut scripted = Server::with(&[
        ("/tree", Node::Folder),
        ("/tree/sub", Node::Folder),
        ("/tree/sub/link", Node::Link),
    ]);
    scripted.machine_listing = true;
    scripted.unlisted.insert("/tree/sub/link".to_owned());
    let (client, server) = connect(scripted).await;
    remove_tree(&client).await.expect("removed");
    assert_eq!(left(&server), Vec::<String>::new());
}

#[tokio::test]
async fn an_unlisted_file_keeps_the_refusal_and_stays() {
    let mut scripted = Server::with(&[
        ("/tree", Node::Folder),
        ("/tree/file", Node::File),
        ("/tree/link", Node::Link),
    ]);
    scripted.machine_listing = true;
    scripted.unlisted.insert("/tree/file".to_owned());
    scripted.unlisted.insert("/tree/link".to_owned());
    let (client, server) = connect(scripted).await;
    let outcome = remove_tree(&client).await;
    assert!(not_empty(&outcome), "{outcome:?}");
    assert_eq!(left(&server), ["/tree", "/tree/file", "/tree/link"]);
}

#[tokio::test]
async fn a_server_without_list_all_keeps_the_first_refusal() {
    for machine_listing in [false, true] {
        let mut scripted = Server::with(&[("/tree", Node::Folder), ("/tree/.env", Node::File)]);
        scripted.machine_listing = machine_listing;
        scripted.unlisted.insert("/tree/.env".to_owned());
        scripted.no_list_all = true;
        let (client, server) = connect(scripted).await;
        let outcome = remove_tree(&client).await;
        assert!(not_empty(&outcome), "{outcome:?}");
        assert_eq!(left(&server), ["/tree", "/tree/.env"]);
    }
}
