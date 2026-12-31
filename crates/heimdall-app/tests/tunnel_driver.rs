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

//! The driver of the tunnels opened by hand against an in-process server: a `-D` carries
//! what a SOCKS5 client asks for, a `-R` asks the server to listen and takes it back when
//! closed, and a refusal is said.

#![cfg(unix)]

#[path = "../../heimdall-ssh/tests/common/mod.rs"]
mod ssh;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;

use heimdall_app::session_forward::ForwardMode;
use heimdall_app::tunnel::TunnelEvent;
use heimdall_app::tunnel_driver::{TunnelRequest, tunnel_events};
use heimdall_app::{AnswerRegistry, ConnectionEvent, UiError};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_stream::{Stream, StreamExt as _};
use tokio_util::sync::CancellationToken;

const KEY: &str = "ed25519-openssh";
const REMOTE_PORT: u16 = 8022;

async fn server(forwarding: bool) -> ssh::TestServer {
    ssh::start(ssh::Spec {
        forwarding,
        authorized: vec![ssh::client_public_key(KEY)],
        ..ssh::Spec::default()
    })
    .await
}

fn request(
    server: &ssh::TestServer,
    dir: &Path,
    mode: ForwardMode,
    remote_port: u16,
    local_port: u16,
) -> TunnelRequest {
    TunnelRequest {
        before: Vec::new(),
        gateway: ssh::profile(server.port, Some(KEY)),
        mode,
        remote_host: String::new(),
        remote_port,
        local_port,
        bind: Ipv4Addr::LOCALHOST,
        ssh: ssh::options_trusting(dir, server.port, "host-ed25519"),
        cancel: CancellationToken::new(),
    }
}

/// The next thing the tunnel says that is not a note of its route or its certificates.
async fn next(events: &mut Pin<Box<impl Stream<Item = TunnelEvent>>>) -> TunnelEvent {
    loop {
        let event = tokio::time::timeout(ssh::STEP_TIMEOUT, events.next())
            .await
            .expect("in time")
            .expect("an event");
        match event {
            TunnelEvent::Route(ConnectionEvent::Failed(_)) => return event,
            TunnelEvent::Route(_) | TunnelEvent::Certificates(_) => {}
            other => return other,
        }
    }
}

async fn free_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("free");
    listener.local_addr().expect("address").port()
}

async fn cancelled_on(server: &ssh::TestServer) -> bool {
    let wait = async {
        loop {
            if server
                .observed
                .lock()
                .expect("observed")
                .cancelled
                .contains(&u32::from(REMOTE_PORT))
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(ssh::STEP_TIMEOUT, wait).await.is_ok()
}

#[tokio::test]
async fn a_socks_tunnel_carries_what_its_client_asks_for() {
    let server = server(true).await;
    let dir = tempfile::tempdir().expect("dir");
    let echo = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo");
    let target = echo.local_addr().expect("address").port();
    tokio::spawn(async move {
        let (mut client, _) = echo.accept().await.expect("accept");
        let (mut reader, mut writer) = client.split();
        let _ = tokio::io::copy(&mut reader, &mut writer).await;
    });
    let local = free_port().await;
    let request = request(&server, dir.path(), ForwardMode::Socks, 0, local);
    let cancel = request.cancel.clone();
    let mut events = Box::pin(tunnel_events(request, AnswerRegistry::default()));
    let TunnelEvent::Opened(address) = next(&mut events).await else {
        panic!("not opened");
    };
    assert_eq!(address, SocketAddr::from((Ipv4Addr::LOCALHOST, local)));

    let mut client = TcpStream::connect(address).await.expect("connect");
    client.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut chosen = [0; 2];
    client.read_exact(&mut chosen).await.expect("method");
    let mut ask = vec![5, 1, 0, 1, 127, 0, 0, 1];
    ask.extend(target.to_be_bytes());
    client.write_all(&ask).await.expect("asked");
    let mut answer = [0; 10];
    client.read_exact(&mut answer).await.expect("answer");
    assert_eq!(answer[1], 0, "connected");
    client.write_all(b"through").await.expect("write");
    let mut back = [0; 7];
    client.read_exact(&mut back).await.expect("read");
    assert_eq!(&back, b"through");
    cancel.cancel();
}

#[tokio::test]
async fn a_remote_tunnel_has_the_server_listen_until_it_is_closed() {
    let server = server(true).await;
    let dir = tempfile::tempdir().expect("dir");
    let local = free_port().await;
    let request = request(&server, dir.path(), ForwardMode::Remote, REMOTE_PORT, local);
    let cancel = request.cancel.clone();
    let mut events = Box::pin(tunnel_events(request, AnswerRegistry::default()));
    let TunnelEvent::Opened(address) = next(&mut events).await else {
        panic!("not opened");
    };
    assert_eq!(address, SocketAddr::from((Ipv4Addr::LOCALHOST, local)));
    assert_eq!(
        server.observed.lock().expect("observed").listened,
        [u32::from(REMOTE_PORT)]
    );
    cancel.cancel();
    assert!(cancelled_on(&server).await, "told to stop listening");
}

#[tokio::test]
async fn a_remote_tunnel_the_server_refuses_says_so() {
    let server = server(false).await;
    let dir = tempfile::tempdir().expect("dir");
    let request = request(&server, dir.path(), ForwardMode::Remote, REMOTE_PORT, 9);
    let mut events = Box::pin(tunnel_events(request, AnswerRegistry::default()));
    let event = next(&mut events).await;
    assert!(
        matches!(
            event,
            TunnelEvent::Route(ConnectionEvent::Failed(UiError::RemoteForwardRefused {
                port: REMOTE_PORT
            }))
        ),
        "{event:?}"
    );
}
