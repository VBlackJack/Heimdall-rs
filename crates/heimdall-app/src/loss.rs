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

//! Asks a server's shell what replacing files of it would lose.

use std::time::Duration;

use heimdall_files::RemotePath;
use heimdall_files::loss_probe::{Losses, PROBE_PATHS, Probed, probe_script, read_probe};
use heimdall_files::server_copy::random_token;
use heimdall_ssh::Connection;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// The script arrives on the input of a plain shell.
const PROBE_SHELL: &str = "sh -s";

/// Longest wait for all the scripts of one call, the opening of their channels included:
/// the question they inform is not held for longer.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// A file to ask about, with its size and modification time as the file session says them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replaced {
    /// On the server.
    pub path: RemotePath,
    /// In bytes, when known.
    pub size: Option<u64>,
    /// In seconds since 1970, when known.
    pub modified: Option<u64>,
}

/// What saving over `file` would lose, asked alone, as it is opened in an editor.
pub async fn probe_one(shell: &Connection, file: &Replaced) -> Losses {
    let asked = std::slice::from_ref(file);
    let found = probe_losses(shell, asked, &CancellationToken::new()).await;
    found.first().copied().unwrap_or_default()
}

/// What replacing each of `files` would lose, in their order. A shell that refuses, fails or
/// does not answer in time leaves them not fully checked: said in the log alone.
pub async fn probe_losses(
    shell: &Connection,
    files: &[Replaced],
    cancel: &CancellationToken,
) -> Vec<Losses> {
    let mut found = Vec::with_capacity(files.len());
    let deadline = Instant::now() + PROBE_TIMEOUT;
    for chunk in files.chunks(PROBE_PATHS) {
        let asked: Vec<Probed<'_>> = chunk
            .iter()
            .map(|file| Probed {
                path: file.path.as_bytes(),
                size: file.size,
                modified: file.modified,
            })
            .collect();
        let Some(token) = random_token() else {
            found.extend(std::iter::repeat_n(Losses::UNCHECKED, chunk.len()));
            continue;
        };
        let script = probe_script(&asked, token);
        // A task of its own: giving it up here must not drop it, as a channel dropped is
        // not closed and keeps a session of the server's. Told to stop, it closes its
        // channel, even one the server opens late.
        let stop = cancel.child_token();
        let run = tokio::spawn({
            let (shell, stop) = (shell.clone(), stop.clone());
            async move {
                shell
                    .run_command(PROBE_SHELL, &script, PROBE_TIMEOUT, stop)
                    .await
            }
        });
        // Opening the channel has no limit of its own: the whole run is under both.
        let ran = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            ran = tokio::time::timeout_at(deadline, run) => ran,
        };
        // Out of time: what is left is not asked.
        let Ok(ran) = ran else {
            stop.cancel();
            break;
        };
        // A task that failed said nothing.
        let Ok(ran) = ran else {
            found.extend(std::iter::repeat_n(Losses::UNCHECKED, chunk.len()));
            continue;
        };
        match ran {
            Ok(ended) => found.extend(read_probe(&ended.stdout, &asked, token)),
            Err(error) => {
                log::debug!("what a replace would lose could not be asked: {error}");
                found.extend(std::iter::repeat_n(Losses::UNCHECKED, chunk.len()));
            }
        }
    }
    found.resize(files.len(), Losses::UNCHECKED);
    let unchecked = found.iter().filter(|losses| losses.unchecked).count();
    if unchecked > 0 {
        log::info!("what a replace would lose: {unchecked} file(s) not fully checked");
    }
    found
}
