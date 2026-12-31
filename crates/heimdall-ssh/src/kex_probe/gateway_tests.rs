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

//! The probe through a gateway.

use std::time::Duration;

use tokio::io::{AsyncWriteExt, DuplexStream, duplex};

use super::*;
use crate::ConnectError;

const LIMIT: Duration = Duration::from_millis(500);

/// A gateway whose far end says its banner and nothing more, or refuses every channel.
struct Far {
    refuse: bool,
}

impl Opener for Far {
    type Stream = DuplexStream;

    async fn open(&self, host: String, port: u16) -> Result<DuplexStream, ConnectError> {
        tokio::task::yield_now().await;
        if self.refuse {
            return Err(ConnectError::JumpRefused { host, port });
        }
        let (ours, mut theirs) = duplex(1024);
        tokio::spawn(async move {
            let _ = theirs.write_all(b"SSH-1.5-old\r\n").await;
            std::future::pending::<()>().await;
        });
        Ok(ours)
    }
}

#[tokio::test]
async fn the_server_is_read_through_the_gateway_and_reported_as_asked() {
    let gateway = ToolGateway::over(Far { refuse: false }, 1);
    let snapshot = probe_through(&gateway, "far.invalid", 2222, LIMIT)
        .await
        .expect("read");
    assert_eq!(
        (snapshot.host.as_str(), snapshot.port),
        ("far.invalid", 2222)
    );
    assert_eq!(snapshot.server_banner, "SSH-1.5-old");
}

#[tokio::test]
async fn a_refused_channel_is_a_failed_connection() {
    let gateway = ToolGateway::over(Far { refuse: true }, 1);
    let result = probe_through(&gateway, "far.invalid", 22, LIMIT).await;
    assert_eq!(result, Err(ProbeError::Connect));
}
