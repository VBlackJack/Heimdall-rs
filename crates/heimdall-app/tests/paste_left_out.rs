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

//! A folder pasted from another server says what it left out. The source is a scripted FTP
//! server: a link and a name that is not one segment cannot be put on the test's disk.

use heimdall_test_ftp as ftp_server;

use std::time::Duration;

use heimdall_app::files::{CopySource, copy_across_counted};
use heimdall_files::{FtpClient, FtpSecurity, FtpTarget, RemotePath, RemoteSession};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const STEP: Duration = Duration::from_secs(20);

/// What `/site` holds: a link, a name that would leave the folder, a line that does not
/// read, and nothing else.
const SITE: &str = "lrw-r--r-- 1 u g 1 Sep 29 10:00 current -> /srv/v2\r\n\
                    -rw-r--r-- 1 u g 1 Sep 29 10:00 a/b\r\n\
                    not a listing line\r\n";

async fn say(control: &mut OwnedWriteHalf, reply: &str) -> std::io::Result<()> {
    control.write_all(format!("{reply}\r\n").as_bytes()).await
}

async fn serve_site(stream: TcpStream) -> std::io::Result<()> {
    let (read, mut control) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut passive: Option<TcpListener> = None;
    say(&mut control, "220 ready").await?;
    while let Some(line) = lines.next_line().await? {
        let (verb, argument) = line.split_once(' ').unwrap_or((&line, ""));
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
            "LIST" => {
                let Some(data) = passive.take() else {
                    say(&mut control, "425 no data connection").await?;
                    continue;
                };
                let (mut data, _) = data.accept().await?;
                say(&mut control, "150 opening").await?;
                if argument == "/site" {
                    data.write_all(SITE.as_bytes()).await?;
                }
                data.shutdown().await?;
                say(&mut control, "226 done").await?;
            }
            _ => say(&mut control, "502 not here").await?,
        }
    }
    Ok(())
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

#[tokio::test]
async fn a_pasted_folder_counts_its_link_its_unusable_name_and_its_unread_line() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("port");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_site(stream));
        }
    });
    let target = tempfile::tempdir().expect("target");
    let staging = tempfile::tempdir().expect("staging");
    let across = tokio::time::timeout(
        STEP,
        copy_across_counted(
            session(port).await,
            session(ftp_server::serve(target.path(), None).await).await,
            vec![CopySource {
                path: RemotePath::from("/site"),
                folder: true,
            }],
            RemotePath::from("/"),
            staging.path().join("staging"),
            CancellationToken::new(),
        ),
    )
    .await
    .expect("in time");
    assert!(
        across.results.iter().all(|(_, result)| result.is_ok()),
        "{across:?}"
    );
    assert!(target.path().join("site").is_dir());
    assert_eq!(across.left_out, 3);
}
