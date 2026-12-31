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

//! Opening a tunnel the user asked for: the route to its gateway, then what it asks for, a
//! port of this computer or of the gateway listening, held until it is closed or the gateway
//! goes.
//!
//! The route asks its questions as a tab's does, as connection events; the application
//! answers them only from what is saved for the gateways on the way, as the C# opens a
//! tunnel without asking anything.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use heimdall_core::profile::SshProfile;
use heimdall_ssh::{
    ConnectOptions, Connection, RemoteForward, at_gateway, establish_via, local_forward, socks,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt as _};
use tokio_util::sync::CancellationToken;

use crate::certificate_notice;
use crate::driver::{AnswerRegistry, ChannelPrompter, report_failure_for};
use crate::error::UiError;
use crate::event::ConnectionEvent;
use crate::session_forward::ForwardMode;
use crate::tunnel::TunnelEvent;

/// Events held while the application reads them: a tunnel reports a handful.
const EVENT_BUFFER: usize = 8;

/// A tunnel to open.
#[derive(Debug)]
pub struct TunnelRequest {
    /// The gateways to go through to reach [`TunnelRequest::gateway`], nearest first.
    pub before: Vec<SshProfile>,
    /// The gateway that carries the tunnel.
    pub gateway: SshProfile,
    /// Which kind of tunnel.
    pub mode: ForwardMode,
    /// Where the tunnel's connections go, from the last gateway.
    pub remote_host: String,
    /// The port there, or the one the gateway is asked to listen on for `-R`.
    pub remote_port: u16,
    /// The port of this computer's loopback address to listen on, or the one a `-R` leads to.
    pub local_port: u16,
    /// The loopback address to listen on: `127.0.0.1`, or a web console's own.
    pub bind: std::net::Ipv4Addr,
    /// SSH options for the route.
    pub ssh: ConnectOptions,
    /// Stops the attempt, then closes the tunnel.
    pub cancel: CancellationToken,
}

/// Opens the tunnel `request` asks for: what the route reports, then
/// [`TunnelEvent::Opened`], then [`TunnelEvent::Closed`] should the gateway go.
pub fn tunnel_events(
    request: TunnelRequest,
    registry: AnswerRegistry,
) -> impl Stream<Item = TunnelEvent> + Send + 'static {
    let (route, route_events) = mpsc::channel(EVENT_BUFFER);
    let (tunnel, tunnel_events) = mpsc::channel(EVENT_BUFFER);
    tokio::spawn(run(request, registry, route, tunnel));
    // The route's events first, all of them: its sender is gone before the tunnel says
    // anything, so a question never follows the opening.
    ReceiverStream::new(route_events)
        .map(TunnelEvent::Route)
        .chain(ReceiverStream::new(tunnel_events))
}

/// What a tunnel holds while it is open.
#[derive(Debug)]
enum Held {
    Local(local_forward::LocalForward),
    Socks(socks::Proxy),
    Remote {
        /// Dropped to tell the server to stop listening.
        _forward: RemoteForward,
        /// Where its connections come to, here.
        target: SocketAddr,
    },
}

impl Held {
    /// The address of this computer the tunnel names.
    fn address(&self) -> SocketAddr {
        match self {
            Self::Local(forward) => forward.address(),
            Self::Socks(proxy) => proxy.address(),
            Self::Remote { target, .. } => *target,
        }
    }
}

async fn run(
    request: TunnelRequest,
    registry: AnswerRegistry,
    route: mpsc::Sender<ConnectionEvent>,
    tunnel: mpsc::Sender<TunnelEvent>,
) {
    let target = match request.mode {
        ForwardMode::Local => format!("{}:{}", request.remote_host, request.remote_port),
        ForwardMode::Socks => format!("SOCKS5 on port {}", request.local_port),
        ForwardMode::Remote => format!("remote port {}", request.remote_port),
    };
    let prompter = Arc::new(ChannelPrompter {
        events: route.clone(),
        registry,
    });
    let gateway = match establish_via(
        &request.before,
        &request.gateway,
        &request.ssh,
        prompter,
        request.cancel.clone(),
    )
    .await
    {
        Ok(gateway) => Arc::new(gateway),
        // The tunnel's own end is a gateway: a refusal there is said as one.
        Err(error) => {
            let hops = certificate_notice::tunnel_hops(&request.before, &request.gateway);
            return report_failure_for(at_gateway(error, true), &route, &target, hops).await;
        }
    };
    let held = match open(&request, &gateway, &target).await {
        Ok(held) => held,
        Err(failed) => {
            let _ = route.send(ConnectionEvent::Failed(failed)).await;
            return;
        }
    };
    // Nothing more comes on the way: the route's events end here.
    drop(route);
    log::info!("tunnel to {target} open at {}", held.address());
    if tunnel
        .send(TunnelEvent::Opened(held.address()))
        .await
        .is_err()
    {
        return;
    }
    // The count follows the listener, which the panel reads as it draws; only `-L` counts.
    if let Held::Local(forward) = &held
        && tunnel
            .send(TunnelEvent::Counting(forward.connections()))
            .await
            .is_err()
    {
        return;
    }
    // Read off the tunnel's way: a certificate about to expire is told once it is open.
    let hops = certificate_notice::tunnel_hops(&request.before, &request.gateway);
    let told = tunnel.clone();
    tokio::spawn(async move {
        let notes = certificate_notice::notes(hops, certificate_notice::Moment::Connected).await;
        if !notes.is_empty() {
            let _ = told.send(TunnelEvent::Certificates(notes)).await;
        }
    });
    tokio::select! {
        () = request.cancel.cancelled() => log::info!("tunnel to {target} closed"),
        () = gateway.closed() => {
            log::warn!("tunnel to {target} closed: its gateway connection ended");
            let _ = tunnel.send(TunnelEvent::Closed).await;
        }
        () = tunnel.closed() => {}
    }
    // The listener and every connection it carries end here.
    drop(held);
}

/// Opens what `request` asks of `gateway`, named `target` in the log.
async fn open(
    request: &TunnelRequest,
    gateway: &Arc<Connection>,
    target: &str,
) -> Result<Held, UiError> {
    match request.mode {
        ForwardMode::Local => listen(request, gateway, target).await.map(Held::Local),
        ForwardMode::Socks => socks::start(request.local_port, Arc::clone(gateway))
            .await
            .map(Held::Socks)
            .map_err(|error| not_listening(&error, request.local_port, target)),
        // A server that never answers would otherwise hold a closed attempt open.
        ForwardMode::Remote => tokio::select! {
            asked = gateway.forward_remote(request.remote_port, request.local_port) => asked
                .map(|forward| Held::Remote {
                    _forward: forward,
                    target: SocketAddr::from((Ipv4Addr::LOCALHOST, request.local_port)),
                })
                .map_err(UiError::from),
            () = request.cancel.cancelled() => Err(UiError::Cancelled),
            () = gateway.closed() => Err(UiError::ConnectionLost),
        },
    }
}

/// The local listener of a `-L` tunnel.
async fn listen(
    request: &TunnelRequest,
    gateway: &Arc<Connection>,
    target: &str,
) -> Result<local_forward::LocalForward, UiError> {
    let mut listening = local_forward::start_at(
        Arc::clone(gateway),
        request.remote_host.clone(),
        request.remote_port,
        request.bind,
        Some(request.local_port),
    )
    .await;
    // A system with no loopback address but 127.0.0.1 (macOS): the console shares that one
    // with the others, which the browser then gives the same cookies.
    if let Err(error) = &listening
        && error.kind() == std::io::ErrorKind::AddrNotAvailable
        && request.bind != Ipv4Addr::LOCALHOST
    {
        log::warn!(
            "the tunnel to {target} could not listen on {}: {error}; on 127.0.0.1 instead",
            request.bind
        );
        listening = local_forward::start_on(
            Arc::clone(gateway),
            request.remote_host.clone(),
            request.remote_port,
            Some(request.local_port),
        )
        .await;
    }
    listening.map_err(|error| not_listening(&error, request.local_port, target))
}

/// Why `port` of this computer could not be listened on.
fn not_listening(error: &std::io::Error, port: u16, target: &str) -> UiError {
    log::warn!("the tunnel to {target} could not listen on port {port}: {error}");
    if local_forward::port_unavailable(error) {
        UiError::LocalPortUnavailable { port }
    } else {
        UiError::network(error)
    }
}
