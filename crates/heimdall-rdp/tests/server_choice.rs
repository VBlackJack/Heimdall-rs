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

//! A server that picks the plain RDP security the client never offers, against a fake server
//! over an in-memory pipe: the connection is refused, nothing is sent in the clear.

#![allow(
    clippy::large_futures,
    reason = "a connection future is large; tests await it once"
)]

use std::time::Duration;

use heimdall_rdp::{
    DEFAULT_KEEP_ALIVE, KnownRdpHosts, RdpConfig, RdpError, Security, Timeouts, connect_over,
};
use ironrdp::pdu::nego::{ConnectionConfirm, ResponseFlags, SecurityProtocol};
use ironrdp::pdu::x224::X224;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const HOST: &str = "rdp.test";
const PORT: u16 = 3389;

/// Bound on waiting for what the client does next.
const WAIT: Duration = Duration::from_secs(10);

/// Reads the client's connection request, then selects standard RDP security
/// (`PROTOCOL_RDP`, no enhanced protocol) and waits for the client to hang up.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.expect("TPKT header");
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let mut request = vec![0; length - header.len()];
    stream
        .read_exact(&mut request)
        .await
        .expect("X.224 request");
    let confirm = ironrdp_core::encode_vec(&X224(ConnectionConfirm::Response {
        flags: ResponseFlags::empty(),
        protocol: SecurityProtocol::empty(),
    }))
    .expect("encode");
    stream.write_all(&confirm).await.expect("confirm");
    // Whatever the client sends next is read and dropped, until it is gone.
    let mut sink = [0; 1024];
    while let Ok(Ok(read)) = tokio::time::timeout(WAIT, stream.read(&mut sink)).await {
        if read == 0 {
            break;
        }
    }
}

fn config(known_hosts: &std::path::Path, security: Security) -> RdpConfig {
    RdpConfig {
        host: HOST.to_owned(),
        port: PORT,
        domain: None,
        desktop: (1024, 768),
        keyboard_layout: 0,
        security,
        known_hosts: KnownRdpHosts::new(known_hosts),
        accepted: None,
        keep_alive: DEFAULT_KEEP_ALIVE,
        timeouts: Timeouts {
            connect: WAIT,
            handshake: WAIT,
            logon: WAIT,
        },
        clipboard: false,
        drives: Vec::new(),
        trusted_for_run: Vec::new(),
        options: heimdall_core::profile::RdpOptions::default(),
        several_servers: false,
        strict_server_authentication: false,
        kerberos: false,
        time_zone: None,
        desktop_scale: 100,
        compression: false,
        progress: None,
    }
}

async fn attempt(security: Security) -> Result<(), RdpError> {
    let dir = tempfile::tempdir().expect("dir");
    let config = config(&dir.path().join("known_rdp_hosts"), security);
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(serve(server));
    let credentials: heimdall_rdp::AskCredentials = Box::new(|| {
        Box::pin(std::future::ready(Some((
            "alice".to_owned(),
            Zeroizing::new("hunter2-password".to_owned()),
        ))))
    });
    let outcome = tokio::time::timeout(
        WAIT * 3,
        connect_over(
            Box::new(client),
            "127.0.0.1:50000".parse().expect("address"),
            &config,
            credentials,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("in time")
    .map(|_| ());
    server.await.expect("server");
    outcome
}

#[tokio::test]
async fn a_server_selecting_standard_rdp_security_is_refused_whichever_security_is_asked() {
    for security in [Security::Nla, Security::NlaOrTls] {
        let outcome = attempt(security).await;
        let error = outcome.expect_err("refused: the connection opened");
        let RdpError::Negotiation { ref detail, .. } = error else {
            panic!("{security:?}: not a negotiation error: {error:?}");
        };
        assert!(
            detail.contains("STANDARD_RDP_SECURITY"),
            "{security:?}: {detail}"
        );
    }
}
