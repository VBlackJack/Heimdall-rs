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

//! An FTP replace interrupted after the old file was set aside names the backup, against a
//! scripted server whose answers to `RNTO` the test chooses.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heimdall_app::external_edit::{EditCheck, EditSession, check_edit, hash};
use heimdall_app::files::FilesError;
use heimdall_files::{FtpClient, FtpSecurity, FtpTarget, RemoteError, RemotePath, RemoteSession};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const STEP: Duration = Duration::from_secs(20);

/// What the server answers to one `RNTO`.
#[derive(Clone, Copy)]
enum Renamed {
    Done,
    Refused,
    /// The connection is closed with no answer.
    Cut,
}

type Script = Arc<Mutex<VecDeque<Renamed>>>;

async fn say(control: &mut OwnedWriteHalf, reply: &str) -> std::io::Result<()> {
    control.write_all(format!("{reply}\r\n").as_bytes()).await
}

/// One connection to a server holding `/tree/f`; renames succeed once the script is empty.
async fn serve(stream: TcpStream, script: Script) -> std::io::Result<()> {
    let (read, mut control) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut passive: Option<TcpListener> = None;
    say(&mut control, "220 ready").await?;
    while let Some(line) = lines.next_line().await? {
        let verb = line.split(' ').next().unwrap_or_default();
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
            "SIZE" => say(&mut control, "213 3").await?,
            "MDTM" => say(&mut control, "213 20260929100000").await?,
            "LIST" | "STOR" => {
                let Some(data) = passive.take() else {
                    say(&mut control, "425 no data connection").await?;
                    continue;
                };
                let (mut data, _) = data.accept().await?;
                say(&mut control, "150 opening").await?;
                if verb == "LIST" {
                    data.write_all(b"-rw-r--r-- 1 u g 3 Sep 29 10:00 f\r\n")
                        .await?;
                    data.shutdown().await?;
                } else {
                    data.read_to_end(&mut Vec::new()).await?;
                }
                say(&mut control, "226 done").await?;
            }
            "RNFR" => say(&mut control, "350 next").await?,
            "RNTO" => {
                let next = script.lock().expect("script").pop_front();
                match next.unwrap_or(Renamed::Done) {
                    Renamed::Done => say(&mut control, "250 renamed").await?,
                    Renamed::Refused => say(&mut control, "550 refused").await?,
                    Renamed::Cut => return Ok(()),
                }
            }
            "DELE" => say(&mut control, "250 removed").await?,
            _ => say(&mut control, "502 not here").await?,
        }
    }
    Ok(())
}

async fn server(renames: &[Renamed]) -> u16 {
    let script: Script = Arc::new(Mutex::new(renames.iter().copied().collect()));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("port");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream, Arc::clone(&script)));
        }
    });
    port
}

async fn session(port: u16) -> RemoteSession {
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
    RemoteSession::Ftp(client)
}

/// Uploads over `/tree/f` with these answers to its renames.
async fn replaced(renames: &[Renamed]) -> Result<u64, RemoteError> {
    let local = tempfile::tempdir().expect("local");
    let source = local.path().join("f");
    std::fs::write(&source, b"new").expect("source");
    session(server(renames).await)
        .await
        .upload(
            &source,
            &RemotePath::from("/tree/f"),
            true,
            &CancellationToken::new(),
            |_| {},
        )
        .await
}

fn backup_of(outcome: &Result<u64, RemoteError>) -> (String, bool) {
    let Err(RemoteError::LeftAside { backup, moved }) = outcome else {
        panic!("{outcome:?}");
    };
    (String::from_utf8_lossy(backup).into_owned(), *moved)
}

#[tokio::test]
async fn a_replace_that_cannot_put_the_old_file_back_names_its_backup() {
    let outcome = replaced(&[Renamed::Done, Renamed::Refused, Renamed::Refused]).await;
    let (name, moved) = backup_of(&outcome);
    assert!(moved);
    assert!(name.starts_with(".heimdall-backup-"), "{name}");
    assert!(name.ends_with("-f"), "{name}");
}

#[tokio::test]
async fn a_replace_cut_after_the_file_was_set_aside_names_its_backup() {
    let outcome = replaced(&[Renamed::Done, Renamed::Cut]).await;
    assert!(backup_of(&outcome).1);
}

#[tokio::test]
async fn a_replace_that_puts_the_old_file_back_keeps_the_servers_refusal() {
    let outcome = replaced(&[Renamed::Done, Renamed::Refused]).await;
    assert!(
        matches!(outcome, Err(RemoteError::Refused { .. })),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_save_cut_on_the_first_rename_is_sent_after_reconnecting() {
    let dir = tempfile::tempdir().expect("dir");
    let local = dir.path().join("f");
    std::fs::write(&local, b"new").expect("copy");
    let modified = std::fs::metadata(&local)
        .and_then(|found| found.modified())
        .expect("time");
    let port = server(&[Renamed::Cut]).await;
    let client = session(port).await;
    let remote = RemotePath::from("/tree/f");
    let edit = EditSession {
        name: "f".to_owned(),
        fingerprint: client.fingerprint(&remote).await.expect("described"),
        remote,
        local,
        sent: hash(b"old"),
        seen: None,
        candidate: Some(modified),
        refused: None,
        privileged: false,
    };
    let cut = check_edit(&client, &edit, None).await;
    assert!(
        matches!(
            cut,
            EditCheck::Failed(FilesError::LeftAside { moved: false, .. })
        ),
        "{cut:?}"
    );
    let again = check_edit(&session(port).await, &edit, None).await;
    assert!(matches!(again, EditCheck::Sent { .. }), "{again:?}");
}
