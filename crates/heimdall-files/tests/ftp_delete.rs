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

//! What the FTP client deletes on servers whose listings hide or misname entries, or that
//! refuse a `DELE` for a while, against a small scripted server that keeps its files in
//! memory: folder deletes, and the removal of a cancelled write's upload file.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heimdall_files::{FtpClient, FtpSecurity, FtpTarget, RemoteError, RemotePath};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// What an upload file's name holds.
const UPLOAD_MARK: &str = ".heimdall-upload-";

/// The upload file of a write to `/tree/file`.
const UPLOAD_FILE: &str = "/tree/.heimdall-upload-file";

/// What the log says when an upload file could not be removed.
const LEFT_BEHIND_LINE: &str = "FTP temporary upload file could not be removed";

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
    /// Whether `LIST -a` lists the root whatever path it is given.
    ignores_path: bool,
    /// A folder another client replaces with a link once the server has answered an `RMD`;
    /// what was under it stays, as what a server following the link shows.
    linked_after_rmd: Option<&'static str>,
    /// The entries no usual listing shows.
    unlisted: BTreeSet<String>,
    /// The `type` value `MLSD` gives a link.
    link_type: &'static str,
    /// How many times `DELE` of an upload file is still refused.
    upload_refusals: usize,
    /// A file another client puts there when the server is first sent this command.
    arriving: Option<(&'static str, &'static str)>,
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
        let folder = if all && self.ignores_path { "" } else { folder };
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

    /// Puts the arriving file there, once, when `verb` is its command.
    fn arrive(&mut self, verb: &str) {
        if let Some((_, path)) = self.arriving.take_if(|(command, _)| *command == verb) {
            self.nodes.insert(path.to_owned(), Node::File);
        }
    }

    /// Puts the link there, once, when `verb` is `RMD`.
    fn link_after(&mut self, verb: &str) {
        if let Some(path) = self.linked_after_rmd.take_if(|_| verb == "RMD") {
            self.nodes.insert(path.to_owned(), Node::Link);
        }
    }

    /// The reply to `DELE` or `RMD` of `path`.
    fn remove(&mut self, verb: &str, path: &str) -> &'static str {
        if path.contains(UPLOAD_MARK) && self.upload_refusals > 0 {
            self.upload_refusals -= 1;
            return "550 busy";
        }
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
        {
            let mut server = server.lock().expect("server");
            server.commands.push(line.clone());
            server.arrive(verb);
        }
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
            "SIZE" => say(&mut control, "213 1").await?,
            "MDTM" => say(&mut control, "213 20260929100000").await?,
            "STOR" => {
                let Some(data) = passive.take() else {
                    say(&mut control, "425 no data connection").await?;
                    continue;
                };
                let (mut data, _) = data.accept().await?;
                server
                    .lock()
                    .expect("server")
                    .nodes
                    .insert(argument.to_owned(), Node::File);
                say(&mut control, "150 opening").await?;
                data.read_to_end(&mut Vec::new()).await?;
                say(&mut control, "226 done").await?;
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
                let reply = {
                    let mut server = server.lock().expect("server");
                    let reply = server.remove(verb, argument);
                    server.link_after(verb);
                    reply
                };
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
        // Listed after `sub`, so walked first: `sub` is not listed yet at the refusal.
        ("/tree/zed", Node::Folder),
        ("/tree/zed/.git", Node::Folder),
        ("/tree/zed/.git/config", Node::File),
    ]))
    .await;
    remove_tree(&client).await.expect("removed");
    assert_eq!(left(&server), Vec::<String>::new());
}

#[tokio::test]
async fn a_file_that_arrives_during_a_delete_stays_and_the_refusal_stands() {
    let mut scripted = Server::with(&[("/tree", Node::Folder), ("/tree/old", Node::File)]);
    scripted.arriving = Some(("RMD", "/tree/new.csv"));
    let (client, server) = connect(scripted).await;
    let outcome = remove_tree(&client).await;
    assert!(not_empty(&outcome), "{outcome:?}");
    assert_eq!(left(&server), ["/tree", "/tree/new.csv"]);
}

#[tokio::test]
async fn a_server_that_ignores_the_path_of_list_all_has_nothing_more_deleted() {
    for machine_listing in [false, true] {
        let mut scripted = Server::with(&[
            ("/index", Node::Link),
            ("/tree", Node::Folder),
            ("/tree/.env", Node::File),
        ]);
        scripted.machine_listing = machine_listing;
        scripted.unlisted.insert("/tree/.env".to_owned());
        scripted.ignores_path = true;
        let (client, server) = connect(scripted).await;
        let outcome = remove_tree(&client).await;
        assert!(not_empty(&outcome), "{outcome:?}");
        assert_eq!(left(&server), ["/index", "/tree", "/tree/.env"]);
        let sent = commands(&server);
        let asked: Vec<&String> = sent
            .iter()
            .filter(|line| line.starts_with("LIST -a "))
            .collect();
        assert_eq!(asked.len(), 1, "{sent:?}");
        assert!(asked[0].starts_with("LIST -a /tree/.heimdall-probe-"));
        assert!(
            !sent.iter().any(|line| line.starts_with("DELE")),
            "{sent:?}"
        );
    }
}

#[tokio::test]
async fn a_folder_replaced_by_a_link_during_a_delete_is_not_listed_through() {
    for machine_listing in [false, true] {
        let mut scripted = Server::with(&[("/tree", Node::Folder), ("/tree/.env", Node::Link)]);
        scripted.machine_listing = machine_listing;
        scripted.unlisted.insert("/tree/.env".to_owned());
        scripted.linked_after_rmd = Some("/tree");
        let (client, server) = connect(scripted).await;
        let outcome = remove_tree(&client).await;
        assert!(not_empty(&outcome), "{outcome:?}");
        assert_eq!(left(&server), ["/tree", "/tree/.env"]);
        let sent = commands(&server);
        assert!(
            !sent
                .iter()
                .any(|line| line.starts_with("LIST -a") || line.starts_with("DELE")),
            "{sent:?}"
        );
    }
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

/// The warnings logged, with the name of the thread, a test's own, that logged each.
static LOGGED: Mutex<Vec<(Option<String>, String)>> = Mutex::new(Vec::new());

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if let Ok(mut lines) = LOGGED.lock() {
            let thread = std::thread::current().name().map(str::to_owned);
            lines.push((thread, record.args().to_string()));
        }
    }

    fn flush(&self) {}
}

static CAPTURE: Capture = Capture;

/// Starts keeping the lines logged, once for the test binary.
fn capture_log() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        let _ = log::set_logger(&CAPTURE);
        log::set_max_level(log::LevelFilter::Warn);
    });
}

/// The warnings of an upload file left behind that the calling test logged.
fn left_behind_lines() -> Vec<String> {
    let here = std::thread::current().name().map(str::to_owned);
    LOGGED
        .lock()
        .expect("log")
        .iter()
        .filter(|(thread, line)| *thread == here && line.starts_with(LEFT_BEHIND_LINE))
        .map(|(_, line)| line.clone())
        .collect()
}

/// A server with folder `/tree` that refuses `refusals` times to delete an upload file.
fn refusing(refusals: usize, machine_listing: bool) -> Server {
    let mut scripted = Server::with(&[("/tree", Node::Folder)]);
    scripted.machine_listing = machine_listing;
    scripted.upload_refusals = refusals;
    scripted
}

/// Uploads to `/tree/file`, cancelled once the first bytes are sent.
async fn cancelled_upload(client: &FtpClient) {
    let local = tempfile::tempdir().expect("local");
    let source = local.path().join("file");
    std::fs::write(&source, vec![7u8; 300_000]).expect("source");
    let cancel = CancellationToken::new();
    let outcome = client
        .upload(
            &source,
            &RemotePath::from("/tree/file"),
            false,
            &cancel,
            |_| {
                cancel.cancel();
            },
        )
        .await;
    assert_eq!(outcome, Err(RemoteError::Cancelled));
}

fn deletes(server: &Shared) -> usize {
    let wanted = format!("DELE {UPLOAD_FILE}");
    commands(server)
        .iter()
        .filter(|line| **line == wanted)
        .count()
}

#[tokio::test]
async fn a_cancelled_upload_tries_again_until_its_file_is_removed() {
    capture_log();
    for machine_listing in [false, true] {
        let (client, server) = connect(refusing(2, machine_listing)).await;
        cancelled_upload(&client).await;
        assert_eq!(left(&server), ["/tree"]);
        assert_eq!(deletes(&server), 3);
    }
    assert_eq!(left_behind_lines(), Vec::<String>::new());
}

#[tokio::test]
async fn a_cancelled_upload_whose_file_stays_says_so_once() {
    capture_log();
    for (machine_listing, said) in [(false, 1), (true, 2)] {
        let (client, server) = connect(refusing(usize::MAX, machine_listing)).await;
        cancelled_upload(&client).await;
        assert_eq!(left(&server), ["/tree", UPLOAD_FILE]);
        assert_eq!(deletes(&server), 3);
        let lines = left_behind_lines();
        assert_eq!(lines.len(), said, "{lines:?}");
        assert!(!lines.iter().any(|line| line.contains(UPLOAD_MARK)));
    }
}

#[tokio::test]
async fn an_upload_refused_without_a_cancel_tries_once() {
    capture_log();
    let mut scripted = refusing(usize::MAX, true);
    // Another client takes the name while the data is sent.
    scripted.arriving = Some(("STOR", "/tree/file"));
    let (client, server) = connect(scripted).await;
    let local = tempfile::tempdir().expect("local");
    let source = local.path().join("file");
    std::fs::write(&source, b"new").expect("source");
    let outcome = client
        .upload(
            &source,
            &RemotePath::from("/tree/file"),
            false,
            &CancellationToken::new(),
            |_| {},
        )
        .await;
    assert!(
        matches!(outcome, Err(RemoteError::Refused { .. })),
        "{outcome:?}"
    );
    assert_eq!(deletes(&server), 1);
}

#[tokio::test]
async fn a_replace_refused_before_the_data_is_sent_deletes_nothing() {
    // The upload file of that name is another session's.
    let scripted = Server::with(&[
        ("/tree", Node::Folder),
        ("/tree/file", Node::File),
        (UPLOAD_FILE, Node::File),
    ]);
    let (client, server) = connect(scripted).await;
    let outcome = client
        .replace_if(
            &RemotePath::from("/tree/file"),
            b"new",
            &heimdall_files::Fingerprint {
                size: None,
                modified: None,
                permissions: None,
                uid_gid: None,
            },
            &CancellationToken::new(),
        )
        .await;
    assert_eq!(outcome, Err(RemoteError::Changed));
    assert_eq!(deletes(&server), 0);
    assert_eq!(left(&server), ["/tree", UPLOAD_FILE, "/tree/file"]);
}

#[tokio::test]
async fn a_cancelled_replace_tries_again_until_its_file_is_removed() {
    capture_log();
    let mut scripted = refusing(2, true);
    scripted.nodes.insert("/tree/file".to_owned(), Node::File);
    let (client, server) = connect(scripted).await;
    let target = RemotePath::from("/tree/file");
    let expected = client.fingerprint(&target).await.expect("there");
    let cancel = CancellationToken::new();
    cancel.cancel();
    let outcome = client.replace_if(&target, b"new", &expected, &cancel).await;
    assert_eq!(outcome, Err(RemoteError::Cancelled));
    assert_eq!(left(&server), ["/tree", "/tree/file"]);
    assert_eq!(deletes(&server), 3);
    assert_eq!(left_behind_lines(), Vec::<String>::new());
}

#[tokio::test]
async fn an_upload_file_on_a_server_that_ignores_the_path_is_said_to_stay() {
    capture_log();
    let mut scripted = refusing(usize::MAX, false);
    scripted.ignores_path = true;
    let (client, server) = connect(scripted).await;
    cancelled_upload(&client).await;
    assert_eq!(left(&server), ["/tree", UPLOAD_FILE]);
    let lines = left_behind_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
}
