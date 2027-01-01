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

//! A name an FTP server lists in bytes that are not UTF-8 cannot be sent back: said so, and
//! a folder holding one is not half deleted.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use heimdall_files::{FtpClient, FtpSecurity, FtpTarget, RemoteError, RemotePath};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const STEP: Duration = Duration::from_secs(20);

type Commands = Arc<Mutex<Vec<String>>>;

async fn say(control: &mut OwnedWriteHalf, reply: &str) -> std::io::Result<()> {
    control.write_all(format!("{reply}\r\n").as_bytes()).await
}

/// The listing of `folder`: `/tree` holds a plain file and `sub`, which holds `caf` and the
/// byte E9, a Latin-1 name.
fn listing(folder: &str) -> Vec<u8> {
    let line = |mode: &str, name: &[u8]| {
        [
            format!("{mode}rw-r--r-- 1 u g 1 Sep 29 10:00 ").as_bytes(),
            name,
            b"\r\n",
        ]
        .concat()
    };
    match folder {
        "/" => line("d", b"tree"),
        "/tree" => [line("-", b"plain"), line("d", b"sub")].concat(),
        "/tree/sub" => line("-", b"caf\xe9"),
        _ => Vec::new(),
    }
}

/// Answers 550 to any command naming what was read of the Latin-1 name, as a server that
/// has no file under those bytes.
async fn serve(stream: TcpStream, commands: Commands) -> std::io::Result<()> {
    let (read, mut control) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut passive: Option<TcpListener> = None;
    say(&mut control, "220 ready").await?;
    while let Some(line) = lines.next_line().await? {
        commands.lock().expect("commands").push(line.clone());
        let (verb, argument) = line.split_once(' ').unwrap_or((&line, ""));
        let unknown = argument.contains("caf\u{fffd}") && !argument.contains(".heimdall-");
        match verb {
            "USER" => say(&mut control, "331 password").await?,
            "PASS" => say(&mut control, "230 in").await?,
            "TYPE" => say(&mut control, "200 set").await?,
            "FEAT" => say(&mut control, "211-Features\r\n SIZE\r\n211 End").await?,
            "PASV" => {
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let port = listener.local_addr()?.port();
                passive = Some(listener);
                let reply = format!("227 ok (127,0,0,1,{},{})", port / 256, port % 256);
                say(&mut control, &reply).await?;
            }
            "SIZE" | "MDTM" | "RETR" | "RNFR" | "DELE" | "RMD" if unknown => {
                say(&mut control, "550 no such file").await?;
            }
            "SITE" if unknown => say(&mut control, "550 no such file").await?,
            "SIZE" => say(&mut control, "213 1").await?,
            "MDTM" => say(&mut control, "213 20260929100000").await?,
            "LIST" | "STOR" => {
                let Some(data) = passive.take() else {
                    say(&mut control, "425 no data connection").await?;
                    continue;
                };
                let (mut data, _) = data.accept().await?;
                say(&mut control, "150 opening").await?;
                if verb == "LIST" {
                    data.write_all(&listing(argument)).await?;
                    data.shutdown().await?;
                } else {
                    data.read_to_end(&mut Vec::new()).await?;
                }
                say(&mut control, "226 done").await?;
            }
            "RNFR" => say(&mut control, "350 next").await?,
            "RNTO" | "DELE" | "RMD" => say(&mut control, "250 done").await?,
            _ => say(&mut control, "502 not here").await?,
        }
    }
    Ok(())
}

async fn connect() -> (FtpClient, Commands) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("port");
    let port = listener.local_addr().expect("address").port();
    let commands = Commands::default();
    let shared = Arc::clone(&commands);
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
    (client, commands)
}

/// The file under the name as the client read it.
fn latin1() -> RemotePath {
    RemotePath::from("/tree/sub/caf\u{fffd}")
}

#[tokio::test]
async fn a_folder_holding_an_unreadable_name_is_left_whole() {
    let (client, commands) = connect().await;
    let outcome = client.remove(&RemotePath::from("/tree")).await;
    assert_eq!(
        outcome,
        Err(RemoteError::NameNotSendable { started: false })
    );
    let sent = commands.lock().expect("commands").clone();
    assert!(
        !sent
            .iter()
            .any(|line| line.starts_with("DELE") || line.starts_with("RMD")),
        "{sent:?}"
    );
}

#[tokio::test]
async fn a_command_the_server_refuses_for_the_name_says_the_name_cannot_be_read() {
    let (client, _) = connect().await;
    let unreadable = RemoteError::NameNotSendable { started: false };
    let local = tempfile::tempdir().expect("local");
    let cancel = CancellationToken::new();
    assert_eq!(
        client.remove(&latin1()).await,
        Err(unreadable.clone()),
        "delete"
    );
    assert_eq!(
        client
            .rename(&latin1(), &RemotePath::from("/tree/sub/new"))
            .await,
        Err(unreadable.clone()),
        "rename"
    );
    assert_eq!(
        client.set_permissions(&latin1(), 0o600).await,
        Err(unreadable.clone()),
        "permissions"
    );
    assert_eq!(
        client
            .download(&latin1(), &local.path().join("f"), &cancel, |_| {})
            .await,
        Err(unreadable.clone()),
        "download"
    );
    let fingerprint = client.fingerprint(&latin1()).await.expect("listed");
    assert_eq!(
        client
            .replace_if(&latin1(), b"x", &fingerprint, &cancel)
            .await,
        Err(unreadable),
        "save"
    );
}
