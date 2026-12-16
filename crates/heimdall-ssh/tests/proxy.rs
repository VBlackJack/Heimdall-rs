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

//! A connection through an outbound proxy: SSH signs in through an in-process HTTP CONNECT
//! or SOCKS proxy, and a proxy that is on but cannot be used refuses the connection, never
//! letting it go out directly.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{
    LOOPBACK, PASSWORD, STEP_TIMEOUT, ScriptedPrompter, Spec, host_public_key, options_empty,
    profile, start,
};
use heimdall_core::proxy::{ProxySettings, ProxyType};
use heimdall_net::proxy::{ProxyError, Refusal};
use heimdall_ssh::{ConnectError, KnownHosts, ProxyFailure, Secret, connect};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// A name no resolver knows: reached only if the proxy resolves it.
const REMOTE_NAME: &str = "ssh.proxy-test.invalid";
const PROXY_USER: &str = "alice";
const PROXY_PASSWORD: &str = "s3cret";
const HEAD_LIMIT: usize = 4096;

/// What a fake proxy saw.
#[derive(Debug, Default)]
struct Seen {
    target: Option<String>,
    authorization: Option<String>,
}

#[derive(Clone, Copy)]
enum Mode {
    Socks5,
    Socks5Password,
    HttpBasic,
    HttpRefuse,
    Socks4,
}

/// A proxy of `mode` that carries every connection it accepts to `server_port` on loopback.
async fn fake_proxy(mode: Mode, server_port: u16) -> (u16, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let record = Arc::clone(&record);
            tokio::spawn(async move {
                let Some(()) = serve(&mut client, mode, &record).await else {
                    return;
                };
                if let Ok(mut server) = TcpStream::connect((LOOPBACK, server_port)).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                }
            });
        }
    });
    (port, seen)
}

async fn serve(client: &mut TcpStream, mode: Mode, seen: &Mutex<Seen>) -> Option<()> {
    match mode {
        Mode::Socks5 | Mode::Socks5Password => serve_socks5(client, mode, seen).await,
        Mode::Socks4 => serve_socks4(client, seen).await,
        Mode::HttpBasic | Mode::HttpRefuse => serve_http(client, mode, seen).await,
    }
}

async fn serve_socks5(client: &mut TcpStream, mode: Mode, seen: &Mutex<Seen>) -> Option<()> {
    let mut greeting = [0_u8; 2];
    client.read_exact(&mut greeting).await.ok()?;
    let mut methods = vec![0_u8; usize::from(greeting[1])];
    client.read_exact(&mut methods).await.ok()?;
    if matches!(mode, Mode::Socks5Password) {
        client.write_all(&[5, 2]).await.ok()?;
        let mut head = [0_u8; 2];
        client.read_exact(&mut head).await.ok()?;
        let mut user = vec![0_u8; usize::from(head[1])];
        client.read_exact(&mut user).await.ok()?;
        let mut length = [0_u8; 1];
        client.read_exact(&mut length).await.ok()?;
        let mut password = vec![0_u8; usize::from(length[0])];
        client.read_exact(&mut password).await.ok()?;
        let good = user == PROXY_USER.as_bytes() && password == PROXY_PASSWORD.as_bytes();
        client.write_all(&[1, u8::from(!good)]).await.ok()?;
        if !good {
            return None;
        }
    } else {
        client.write_all(&[5, 0]).await.ok()?;
    }
    let mut head = [0_u8; 4];
    client.read_exact(&mut head).await.ok()?;
    let host = match head[3] {
        3 => {
            let mut length = [0_u8; 1];
            client.read_exact(&mut length).await.ok()?;
            let mut name = vec![0_u8; usize::from(length[0])];
            client.read_exact(&mut name).await.ok()?;
            String::from_utf8(name).ok()?
        }
        1 => {
            let mut address = [0_u8; 4];
            client.read_exact(&mut address).await.ok()?;
            std::net::Ipv4Addr::from(address).to_string()
        }
        _ => return None,
    };
    let mut port = [0_u8; 2];
    client.read_exact(&mut port).await.ok()?;
    seen.lock().ok()?.target = Some(format!("{host}:{}", u16::from_be_bytes(port)));
    client
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .ok()?;
    Some(())
}

async fn serve_socks4(client: &mut TcpStream, seen: &Mutex<Seen>) -> Option<()> {
    let mut head = [0_u8; 8];
    client.read_exact(&mut head).await.ok()?;
    if head[0] != 4 || head[1] != 1 {
        return None;
    }
    let port = u16::from_be_bytes([head[2], head[3]]);
    // The user id, then for SOCKS4a (address 0.0.0.x) the name.
    let read_text = async |client: &mut TcpStream| {
        let mut text = Vec::new();
        loop {
            let mut byte = [0_u8; 1];
            client.read_exact(&mut byte).await.ok()?;
            if byte[0] == 0 {
                return String::from_utf8(text).ok();
            }
            text.push(byte[0]);
        }
    };
    let _user = read_text(client).await?;
    let host = if head[4..7] == [0, 0, 0] && head[7] != 0 {
        read_text(client).await?
    } else {
        std::net::Ipv4Addr::new(head[4], head[5], head[6], head[7]).to_string()
    };
    seen.lock().ok()?.target = Some(format!("{host}:{port}"));
    client.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await.ok()?;
    Some(())
}

async fn serve_http(client: &mut TcpStream, mode: Mode, seen: &Mutex<Seen>) -> Option<()> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < HEAD_LIMIT {
        client.read_exact(&mut byte).await.ok()?;
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let target = text.split_whitespace().nth(1).map(str::to_owned);
    let authorization = text
        .lines()
        .find_map(|line| line.strip_prefix("Proxy-Authorization: "))
        .map(str::to_owned);
    {
        let mut seen = seen.lock().ok()?;
        seen.target = target;
        seen.authorization.clone_from(&authorization);
    }
    let allowed = matches!(mode, Mode::HttpBasic)
        && authorization.as_deref() == Some("Basic YWxpY2U6czNjcmV0");
    if allowed {
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .ok()?;
        Some(())
    } else {
        let status = if matches!(mode, Mode::HttpBasic) {
            "407 Proxy Authentication Required"
        } else {
            "403 Forbidden"
        };
        let _ = client
            .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 6\r\n\r\nsecret").as_bytes())
            .await;
        None
    }
}

fn proxied(
    server_port: u16,
    kind: ProxyType,
    proxy_port: u16,
    host: &str,
) -> heimdall_core::profile::SshProfile {
    let mut profile = profile(server_port, None);
    host.clone_into(&mut profile.host);
    profile.proxy = ProxySettings {
        kind,
        host: LOOPBACK.to_owned(),
        port: proxy_port,
        username: None,
    };
    profile
}

async fn sign_in(
    profile: &heimdall_core::profile::SshProfile,
    options: &heimdall_ssh::ConnectOptions,
) -> Result<heimdall_ssh::ShellSession, ConnectError> {
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));
    tokio::time::timeout(
        STEP_TIMEOUT,
        connect(profile, options, prompter, CancellationToken::new()),
    )
    .await
    .expect("connect finished in time")
}

/// The options trusting the server's key under `host`.
fn options_for(dir: &std::path::Path, host: &str, port: u16) -> heimdall_ssh::ConnectOptions {
    let options = options_empty(dir);
    KnownHosts::new(&options.known_hosts)
        .learn(host, port, &host_public_key("host-ed25519"))
        .expect("learn");
    options
}

#[tokio::test]
async fn ssh_signs_in_through_a_socks5_proxy_that_resolves_the_name() {
    let server = start(Spec::default()).await;
    let (proxy_port, seen) = fake_proxy(Mode::Socks5, server.port).await;
    let dir = tempfile::tempdir().expect("temp dir");
    let options = options_for(dir.path(), REMOTE_NAME, server.port);
    let profile = proxied(server.port, ProxyType::Socks5, proxy_port, REMOTE_NAME);

    let session = sign_in(&profile, &options).await;
    assert!(session.is_ok(), "{:?}", session.err());
    let target = seen.lock().expect("seen").target.clone();
    assert_eq!(target, Some(format!("{REMOTE_NAME}:{}", server.port)));
}

#[tokio::test]
async fn ssh_signs_in_through_a_socks5_proxy_with_a_user_name_and_password() {
    let server = start(Spec::default()).await;
    let (proxy_port, _) = fake_proxy(Mode::Socks5Password, server.port).await;
    let dir = tempfile::tempdir().expect("temp dir");
    let mut options = options_for(dir.path(), LOOPBACK, server.port);
    let mut profile = proxied(server.port, ProxyType::Socks5, proxy_port, LOOPBACK);
    profile.proxy.username = Some(PROXY_USER.to_owned());

    // No password saved: the proxy refuses it.
    let refused = sign_in(&profile, &options).await;
    assert!(
        matches!(
            refused,
            Err(ConnectError::Proxy(ProxyFailure::Failed(
                ProxyError::AuthRefused
            )))
        ),
        "{refused:?}"
    );
    options
        .proxy_passwords
        .insert(profile.id.clone(), Secret::new(PROXY_PASSWORD.to_owned()));
    let session = sign_in(&profile, &options).await;
    assert!(session.is_ok(), "{:?}", session.err());
}

#[tokio::test]
async fn ssh_signs_in_through_an_http_connect_proxy_with_basic_authentication() {
    let server = start(Spec::default()).await;
    let (proxy_port, seen) = fake_proxy(Mode::HttpBasic, server.port).await;
    let dir = tempfile::tempdir().expect("temp dir");
    let mut options = options_for(dir.path(), REMOTE_NAME, server.port);
    let mut profile = proxied(server.port, ProxyType::Http, proxy_port, REMOTE_NAME);
    profile.proxy.username = Some(PROXY_USER.to_owned());
    options
        .proxy_passwords
        .insert(profile.id.clone(), Secret::new(PROXY_PASSWORD.to_owned()));

    let session = sign_in(&profile, &options).await;
    assert!(session.is_ok(), "{:?}", session.err());
    let seen = seen.lock().expect("seen");
    assert_eq!(seen.target, Some(format!("{REMOTE_NAME}:{}", server.port)));
    assert!(seen.authorization.is_some());
}

#[tokio::test]
async fn a_proxy_that_refuses_ends_the_connection_and_says_why() {
    let server = start(Spec::default()).await;
    let (proxy_port, _) = fake_proxy(Mode::HttpRefuse, server.port).await;
    let dir = tempfile::tempdir().expect("temp dir");
    let options = options_for(dir.path(), LOOPBACK, server.port);
    let profile = proxied(server.port, ProxyType::Http, proxy_port, LOOPBACK);

    let outcome = sign_in(&profile, &options).await;
    assert!(
        matches!(
            outcome,
            Err(ConnectError::Proxy(ProxyFailure::Failed(
                ProxyError::Refused(Refusal::NotAllowed)
            )))
        ),
        "{outcome:?}"
    );
    // Nothing of the proxy's page is in what is said.
    assert!(!format!("{outcome:?}").contains("secret"));
}

#[tokio::test]
async fn a_proxy_that_is_down_or_unfinished_never_lets_the_connection_go_out_directly() {
    // Where a direct connection would land.
    let bait = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let bait_port = bait.local_addr().expect("address").port();
    let dir = tempfile::tempdir().expect("temp dir");
    let options = options_for(dir.path(), LOOPBACK, bait_port);

    let closed = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let closed_port = closed.local_addr().expect("address").port();
    drop(closed);
    let down = proxied(bait_port, ProxyType::Socks5, closed_port, LOOPBACK);
    let outcome = sign_in(&down, &options).await;
    assert!(
        matches!(
            outcome,
            Err(ConnectError::Proxy(ProxyFailure::Failed(
                ProxyError::Connect(_)
            )))
        ),
        "{outcome:?}"
    );

    for host in ["", "  "] {
        let mut incomplete = proxied(bait_port, ProxyType::Http, 8080, LOOPBACK);
        incomplete.proxy.host = host.to_owned();
        let outcome = sign_in(&incomplete, &options).await;
        assert!(
            matches!(outcome, Err(ConnectError::Proxy(ProxyFailure::Incomplete))),
            "{outcome:?}"
        );
    }
    let mut no_port = proxied(bait_port, ProxyType::Http, 0, LOOPBACK);
    no_port.proxy.port = 0;
    let outcome = sign_in(&no_port, &options).await;
    assert!(
        matches!(outcome, Err(ConnectError::Proxy(ProxyFailure::Incomplete))),
        "{outcome:?}"
    );

    let direct = tokio::time::timeout(Duration::from_millis(300), bait.accept()).await;
    assert!(direct.is_err(), "a direct connection was made");
}

#[tokio::test]
async fn ssh_signs_in_through_socks4_with_the_address_and_through_socks4a_with_the_name() {
    let server = start(Spec::default()).await;
    let dir = tempfile::tempdir().expect("temp dir");

    let (proxy_port, seen) = fake_proxy(Mode::Socks4, server.port).await;
    let options = options_for(dir.path(), LOOPBACK, server.port);
    let profile = proxied(server.port, ProxyType::Socks4, proxy_port, LOOPBACK);
    let session = sign_in(&profile, &options).await;
    assert!(session.is_ok(), "{:?}", session.err());
    assert_eq!(
        seen.lock().expect("seen").target,
        Some(format!("{LOOPBACK}:{}", server.port)),
        "SOCKS4 names an address"
    );

    let (proxy_port, seen) = fake_proxy(Mode::Socks4, server.port).await;
    let options = options_for(dir.path(), REMOTE_NAME, server.port);
    let profile = proxied(server.port, ProxyType::Socks4a, proxy_port, REMOTE_NAME);
    let session = sign_in(&profile, &options).await;
    assert!(session.is_ok(), "{:?}", session.err());
    assert_eq!(
        seen.lock().expect("seen").target,
        Some(format!("{REMOTE_NAME}:{}", server.port)),
        "SOCKS4a leaves the name to the proxy"
    );
}

#[tokio::test]
async fn a_gateway_is_reached_through_its_proxy_and_the_servers_own_proxy_is_ignored() {
    let gateway = start(Spec {
        methods: vec![russh::MethodKind::Password],
        forwarding: true,
        ..Spec::default()
    })
    .await;
    let server = start(Spec {
        methods: vec![russh::MethodKind::Password],
        ..Spec::default()
    })
    .await;
    let (proxy_port, seen) = fake_proxy(Mode::HttpBasic, gateway.port).await;
    // Where the server's own proxy would be, were it used: nothing listens.
    let closed = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let closed_port = closed.local_addr().expect("address").port();
    drop(closed);

    let dir = tempfile::tempdir().expect("temp dir");
    let mut options = options_for(dir.path(), LOOPBACK, gateway.port);
    heimdall_ssh::KnownHosts::new(&options.known_hosts)
        .learn(LOOPBACK, server.port, &host_public_key("host-ed25519"))
        .expect("learn");
    let mut hop = proxied(gateway.port, ProxyType::Http, proxy_port, LOOPBACK);
    hop.id = heimdall_core::profile::ProfileId::new("gw");
    hop.proxy.username = Some(PROXY_USER.to_owned());
    options
        .proxy_passwords
        .insert(hop.id.clone(), Secret::new(PROXY_PASSWORD.to_owned()));
    let target = proxied(server.port, ProxyType::Socks5, closed_port, LOOPBACK);

    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD, PASSWORD]));
    let connection = tokio::time::timeout(
        STEP_TIMEOUT,
        heimdall_ssh::establish_via(
            &[hop],
            &target,
            &options,
            prompter,
            CancellationToken::new(),
        ),
    )
    .await
    .expect("connected in time");
    assert!(connection.is_ok(), "{:?}", connection.err());
    assert_eq!(
        seen.lock().expect("seen").target,
        Some(format!("{LOOPBACK}:{}", gateway.port)),
        "the first hop went through the gateway's proxy"
    );
}
