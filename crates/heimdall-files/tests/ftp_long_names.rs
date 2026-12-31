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

//! A name close to the longest a file system takes is still uploaded and downloaded, against
//! the test FTP server.

use std::time::Duration;

use heimdall_files::{FtpClient, FtpSecurity, FtpTarget, RemoteError, RemotePath, RemoteSession};
use tokio_util::sync::CancellationToken;

const STEP: Duration = Duration::from_secs(20);

async fn session(root: &std::path::Path) -> RemoteSession {
    let port = heimdall_test_ftp::serve(root, None).await;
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
async fn a_file_with_a_250_byte_name_is_uploaded_over_itself_and_downloaded_again() {
    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let name = "a".repeat(250);
    let source = local.path().join("source");
    std::fs::write(&source, b"first").expect("source");
    let session = session(root.path()).await;
    let remote = RemotePath::from("/").join(name.as_bytes());
    let cancel = CancellationToken::new();
    session
        .upload(&source, &remote, false, &cancel, |_| {})
        .await
        .expect("uploaded");
    // Over itself: the backup's name is longer still.
    std::fs::write(&source, b"second").expect("source");
    session
        .upload(&source, &remote, true, &cancel, |_| {})
        .await
        .expect("replaced");
    assert_eq!(
        std::fs::read(root.path().join(&name)).expect("there"),
        b"second"
    );
    let target = local.path().join(&name);
    session
        .download(&remote, &target, &cancel, |_| {})
        .await
        .expect("downloaded");
    assert_eq!(std::fs::read(&target).expect("there"), b"second");
}

#[tokio::test]
async fn a_stopped_download_of_a_long_name_resumes_only_its_own_file() {
    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let name = "b".repeat(250);
    let payload: Vec<u8> = (0..2_000_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(root.path().join(&name), &payload).expect("remote file");
    let session = session(root.path()).await;
    let remote = RemotePath::from("/").join(name.as_bytes());
    let target = local.path().join(&name);
    let cancel = CancellationToken::new();
    let stopped = session
        .download(&remote, &target, &cancel, |_| cancel.cancel())
        .await;
    assert_eq!(stopped, Err(RemoteError::Cancelled));
    let record = heimdall_sftp::temp_name::fitted_local(&target, ".heimdall-part.ftp-resume");
    let part = heimdall_sftp::temp_name::fitted_local(&target, ".heimdall-part");
    let signature = std::fs::read_to_string(&record).expect("record");
    assert!(std::fs::metadata(&part).expect("part").len() > 0);

    // The same size and date, recorded for another file: its bytes are not taken.
    let other = signature.lines().take(3).collect::<Vec<_>>().join("\n") + "\n2f6f74686572";
    std::fs::write(&record, other).expect("record");
    std::fs::write(&part, vec![0; 100]).expect("part");
    session
        .download(&remote, &target, &CancellationToken::new(), |_| {})
        .await
        .expect("downloaded");
    assert_eq!(std::fs::read(&target).expect("there"), payload);
}
