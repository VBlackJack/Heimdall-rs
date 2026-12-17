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

//! The RSA host key size probe: read from a server that has an RSA key, and `None` from one
//! that has none. The test server is in process; nothing leaves the machine.

mod common;

use std::time::Duration;

use common::{LOOPBACK, STEP_TIMEOUT, Spec, start};
use heimdall_ssh::rsa_probe::rsa_host_key_bits;
use tokio::net::TcpStream;

async fn bits_of(spec: Spec) -> Option<u32> {
    let server = start(spec).await;
    let stream = TcpStream::connect((LOOPBACK, server.port))
        .await
        .expect("connect");
    tokio::time::timeout(
        STEP_TIMEOUT,
        rsa_host_key_bits(stream, Duration::from_secs(30)),
    )
    .await
    .expect("the probe finished in time")
}

#[tokio::test]
async fn a_2048_bit_rsa_key_is_read_as_2048() {
    let spec = Spec {
        host_keys: vec!["host-rsa-2048"],
        ..Spec::default()
    };
    assert_eq!(bits_of(spec).await, Some(2048));
}

#[tokio::test]
async fn a_1024_bit_rsa_key_is_read_as_1024() {
    let spec = Spec {
        host_keys: vec!["host-rsa-1024"],
        ..Spec::default()
    };
    assert_eq!(bits_of(spec).await, Some(1024));
}

#[tokio::test]
async fn a_server_without_an_rsa_key_gives_nothing() {
    assert_eq!(bits_of(Spec::default()).await, None);
}

#[tokio::test]
async fn a_2047_bit_key_is_not_rounded_up() {
    let spec = Spec {
        host_keys: vec!["host-rsa-2047"],
        ..Spec::default()
    };
    assert_eq!(bits_of(spec).await, Some(2047));
}

/// A server that sends its banner, then a harmless `SSH_MSG_IGNORE` packet every 20 ms and
/// never a key exchange offer. The probe ends at its timeout, and the connection with it.
#[tokio::test]
async fn a_server_trickling_ignore_packets_does_not_keep_the_probe_alive() {
    use tokio::io::AsyncWriteExt as _;

    let listener = tokio::net::TcpListener::bind((LOOPBACK, 0))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let _ = socket.write_all(b"SSH-2.0-trickle\r\n").await;
        // Length 12, padding 6, SSH_MSG_IGNORE with an empty string, 6 padding bytes.
        let ignore: [u8; 16] = [0, 0, 0, 12, 6, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        loop {
            if socket.write_all(&ignore).await.is_err() {
                let _ = closed_tx.send(());
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let stream = TcpStream::connect((LOOPBACK, port)).await.expect("connect");
    let bits = rsa_host_key_bits(stream, Duration::from_millis(500)).await;
    assert_eq!(bits, None);
    tokio::time::timeout(Duration::from_secs(5), closed_rx)
        .await
        .expect("the connection was closed once the probe ended")
        .expect("the server saw it close");
}
