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

//! The walk before a folder's delete goes on past a folder that cannot be listed, and tries
//! a folder whose own name did not read before listing it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use heimdall_files::{FtpClient, FtpSecurity, FtpTarget, RemoteError, RemotePath};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};

const STEP: Duration = Duration::from_secs(20);

type Commands = Arc<Mutex<Vec<String>>>;

/// Takes the folder, then refuses to go back.
const NO_WAY_BACK: &str = "250 there, for good";

async fn say(control: &mut OwnedWriteHalf, reply: &str) -> std::io::Result<()> {
    control.write_all(format!("{reply}\r\n").as_bytes()).await
}

/// `/tree` holds `sub`, with a Latin-1 file name, and `shut`, which cannot be listed and is
/// walked first; `/named` holds a folder of a Latin-1 name.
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
        "/" => [line("d", b"tree"), line("d", b"named")].concat(),
        "/tree" => [line("d", b"sub"), line("d", b"shut")].concat(),
        "/tree/sub" => line("-", b"caf\xe9"),
        "/named" => line("d", b"caf\xe9"),
        _ => Vec::new(),
    }
}

/// Answers 550 to any command naming what was read of the Latin-1 name, as a server that
/// has no file under those bytes.
async fn serve(
    stream: TcpStream,
    commands: Commands,
    cwd_reply: &'static str,
) -> std::io::Result<()> {
    let (read, mut control) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut passive: Option<TcpListener> = None;
    say(&mut control, "220 ready").await?;
    while let Some(line) = lines.next_line().await? {
        commands.lock().expect("commands").push(line.clone());
        let (verb, argument) = line.split_once(' ').unwrap_or((&line, ""));
        let unknown = argument.contains("caf\u{fffd}") && !argument.contains(".heimdall-");
        match verb {
            "PWD" => say(&mut control, "257 \"/\"").await?,
            "CWD" if unknown => say(&mut control, cwd_reply).await?,
            "CWD" if argument == "/" && cwd_reply == NO_WAY_BACK => {
                say(&mut control, "550 not from here").await?;
            }
            "CWD" => say(&mut control, "250 there").await?,
            "LIST" if argument == "/tree/shut" => {
                say(&mut control, "550 not yours").await?;
                passive = None;
            }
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

async fn connect(cwd_reply: &'static str) -> (FtpClient, Commands) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("port");
    let port = listener.local_addr().expect("address").port();
    let commands = Commands::default();
    let shared = Arc::clone(&commands);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream, Arc::clone(&shared), cwd_reply));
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

fn deletes(commands: &Commands) -> bool {
    commands
        .lock()
        .expect("commands")
        .iter()
        .any(|line| line.starts_with("DELE") || line.starts_with("RMD"))
}

#[tokio::test]
async fn a_folder_that_cannot_be_listed_does_not_end_the_check() {
    let (client, commands) = connect("550 no such folder").await;
    assert_eq!(
        client.remove(&RemotePath::from("/tree")).await,
        Err(RemoteError::NameNotSendable { started: false })
    );
    assert!(!deletes(&commands));
}

#[tokio::test]
async fn a_folder_whose_name_the_server_refuses_is_left_whole() {
    let (client, commands) = connect("550 no such folder").await;
    assert_eq!(
        client.remove(&RemotePath::from("/named")).await,
        Err(RemoteError::NameNotSendable { started: false })
    );
    assert!(!deletes(&commands));
}

#[tokio::test]
async fn a_folder_whose_name_the_server_takes_is_left_and_deleted() {
    let (client, commands) = connect("250 there").await;
    assert_eq!(client.remove(&RemotePath::from("/named")).await, Ok(()));
    let sent = commands.lock().expect("commands").clone();
    let at = sent
        .iter()
        .position(|line| line.starts_with("CWD /named/caf"))
        .expect("tried");
    assert_eq!(sent[at - 1], "PWD");
    assert_eq!(sent[at + 1], "CWD /", "back where it was");
    assert!(deletes(&commands));
}

#[tokio::test]
async fn a_way_back_refused_does_not_stop_a_delete_by_absolute_path() {
    let (client, commands) = connect(NO_WAY_BACK).await;
    assert_eq!(client.remove(&RemotePath::from("/named")).await, Ok(()));
    assert!(deletes(&commands));
}
