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

//! An authenticated SSH connection that several channels share.
//!
//! A shell and SFTP channels on one connection authenticate once. Each channel keeps a
//! clone of the [`Connection`] and closes only itself; the connection sends its disconnect
//! when the last clone goes, so closing a terminal never ends a transfer on the same
//! connection.
//!
//! russh delivers every channel's data from one session loop that waits for each channel's
//! queue: a channel whose reader stops reading stalls the others. Readers of channels
//! opened here must keep reading.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use russh::client::{Handle, Msg};
use russh::{ChannelMsg, ChannelStream, Disconnect, Sig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

use crate::client::{ClientHandler, Reached};
use crate::error::ConnectError;
use crate::forward::{self, RemoteForward, Routes};
use crate::negotiated::Negotiated;
use crate::options::ConnectOptions;
use crate::session::{self, ShellSession};

/// Description sent with the disconnect.
const DISCONNECT_DESCRIPTION: &str = "";

/// Language tag sent with the disconnect.
const DISCONNECT_LANGUAGE: &str = "";

struct Inner {
    /// Present until the last clone drops.
    handle: Option<Handle<ClientHandler>>,
    /// The remote forwards the handler serves.
    routes: Routes,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        // The disconnect is sent from a task: dropping cannot wait. Outside a runtime the
        // TCP connection simply closes with the handle.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = handle
                    .disconnect(
                        Disconnect::ByApplication,
                        DISCONNECT_DESCRIPTION,
                        DISCONNECT_LANGUAGE,
                    )
                    .await;
            });
        }
    }
}

/// Why the chosen agent key of a hop did not sign it in, when another method then did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChosenKeyFailure {
    /// The server refused it.
    Refused,
    /// The agent did not sign with it: nothing reached the server's check.
    NotSigned,
    /// The server does not accept keys at all.
    NotAccepted,
}

/// A hop whose chosen agent key was passed over for another sign-in method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenKeyUnused {
    /// The gateway's name; `None` for the server itself.
    pub gateway: Option<String>,
    /// What became of the key.
    pub failure: ChosenKeyFailure,
}

/// An authenticated connection. Cheap to clone; the last clone dropped disconnects.
#[derive(Clone)]
pub struct Connection {
    inner: Arc<Inner>,
    /// The hops of this connection's route that signed in without their chosen key.
    unused_keys: Vec<ChosenKeyUnused>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

/// A connection held without keeping it open: the session's end disconnects it all the
/// same, and [`WeakConnection::upgrade`] then gives nothing.
#[derive(Clone)]
pub struct WeakConnection {
    inner: std::sync::Weak<Inner>,
    /// What the key exchange agreed on, read without holding the connection.
    negotiated: Arc<std::sync::Mutex<Option<Negotiated>>>,
}

impl std::fmt::Debug for WeakConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WeakConnection").finish_non_exhaustive()
    }
}

impl WeakConnection {
    /// What the last key exchange agreed on; the connection is not held for it.
    #[must_use]
    pub fn negotiated(&self) -> Option<Negotiated> {
        self.negotiated.lock().ok()?.clone()
    }

    /// The connection, while something else keeps it open.
    #[must_use]
    pub fn upgrade(&self) -> Option<Connection> {
        self.inner.upgrade().map(|inner| Connection {
            inner,
            unused_keys: Vec::new(),
        })
    }
}

impl Connection {
    /// This connection, held without keeping it open.
    #[must_use]
    pub fn downgrade(&self) -> WeakConnection {
        WeakConnection {
            inner: Arc::downgrade(&self.inner),
            negotiated: self.inner.routes.negotiated_slot(),
        }
    }

    pub(crate) fn new((handle, routes): Reached) -> Self {
        Self {
            inner: Arc::new(Inner {
                handle: Some(handle),
                routes,
            }),
            unused_keys: Vec::new(),
        }
    }

    /// This connection, with the hops of its route that did not use their chosen key.
    pub(crate) fn with_unused_keys(mut self, unused_keys: Vec<ChosenKeyUnused>) -> Self {
        self.unused_keys = unused_keys;
        self
    }

    /// The hops that signed in by another method than their chosen agent key, gateways
    /// first. Known to the connection the route was walked for, not to one upgraded later.
    #[must_use]
    pub fn unused_chosen_keys(&self) -> &[ChosenKeyUnused] {
        &self.unused_keys
    }

    /// Who signed in, as `user@host:port`, to be shown to the user only: never logged.
    #[must_use]
    pub fn account(&self) -> Option<&str> {
        self.inner.routes.account()
    }

    pub(crate) fn routes(&self) -> &Routes {
        &self.inner.routes
    }

    /// Asks the server to listen on its loopback `port` and to send each connection it takes
    /// there to `local` on this computer's loopback address (`ssh -R`), until the returned
    /// forward is dropped.
    ///
    /// # Errors
    ///
    /// [`ConnectError::RemoteForwardRefused`] when the server will not listen there.
    pub async fn forward_remote(
        &self,
        port: u16,
        local: u16,
    ) -> Result<RemoteForward, ConnectError> {
        forward::start(self, port, local).await
    }

    pub(crate) fn handle(&self) -> &Handle<ClientHandler> {
        self.inner
            .handle
            .as_ref()
            .expect("the handle is present until the last clone drops")
    }

    /// Completes once the server, the network, or this side ended the connection: a
    /// connection reached through gateways ends with any of them.
    pub fn closed(&self) -> impl Future<Output = ()> + Send + 'static {
        self.inner.routes.ended()
    }

    /// Whether the server or the network ended the connection.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.handle().is_closed()
    }

    /// Opens an interactive shell on this connection. `cancel` ends the shell only; the
    /// connection stays while other clones exist.
    ///
    /// # Errors
    ///
    /// [`ConnectError::PtyRefused`], [`ConnectError::ShellRefused`], or a protocol error.
    pub async fn open_shell(
        &self,
        options: &ConnectOptions,
        cancel: CancellationToken,
    ) -> Result<ShellSession, ConnectError> {
        session::open(self.clone(), options, cancel).await
    }

    /// Opens the subsystem `name` (such as `sftp`) as a byte stream. The server's answer is
    /// awaited for at most `timeout`: a server that neither accepts nor refuses cannot hang
    /// the caller.
    ///
    /// # Errors
    ///
    /// [`ConnectError::SubsystemRefused`] when the server says no, [`ConnectError::Timeout`]
    /// without an answer, or a protocol error.
    pub async fn open_subsystem(
        &self,
        name: &str,
        timeout: Duration,
    ) -> Result<SubsystemStream, ConnectError> {
        let opening = async {
            let mut channel = self
                .handle()
                .channel_open_session()
                .await
                .map_err(ConnectError::Protocol)?;
            channel
                .request_subsystem(true, name)
                .await
                .map_err(ConnectError::Protocol)?;
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => return Ok(channel),
                    Some(ChannelMsg::Failure) => {
                        return Err(ConnectError::SubsystemRefused {
                            name: name.to_owned(),
                        });
                    }
                    Some(_) => {}
                    None => {
                        return Err(ConnectError::Disconnected {
                            server_message: None,
                        });
                    }
                }
            }
        };
        let channel = tokio::time::timeout(timeout, opening)
            .await
            .map_err(|_| ConnectError::Timeout)??;
        Ok(ChannelBytes {
            stream: channel.into_stream(),
            _connection: self.clone(),
        })
    }

    /// Runs `command` on the server, gives it `input` then the end of its input, and waits
    /// for it to end, for at most `timeout`. What it writes is kept up to [`OUTPUT_LIMIT`]
    /// bytes a stream and read to the end beyond: the other channels never stall on it.
    ///
    /// On timeout or `cancel`, the command is asked to stop (`TERM`) and its channel closed.
    ///
    /// # Errors
    ///
    /// [`ConnectError::CommandRefused`] when the server will not run it,
    /// [`ConnectError::Timeout`], [`ConnectError::Cancelled`], or a protocol error.
    pub async fn run_command(
        &self,
        command: &str,
        input: &[u8],
        timeout: Duration,
        cancel: CancellationToken,
    ) -> Result<CommandEnd, ConnectError> {
        self.run_command_keeping(command, input, OUTPUT_LIMIT, timeout, cancel)
            .await
    }

    /// [`Connection::run_command`], keeping up to `kept` bytes of its output rather than
    /// [`OUTPUT_LIMIT`]: for a command whose output is what it brings back, a file's content.
    /// Its error stream is kept up to [`OUTPUT_LIMIT`] still.
    ///
    /// # Errors
    ///
    /// As [`Connection::run_command`].
    pub async fn run_command_keeping(
        &self,
        command: &str,
        input: &[u8],
        kept: usize,
        timeout: Duration,
        cancel: CancellationToken,
    ) -> Result<CommandEnd, ConnectError> {
        let mut channel =
            self.handle()
                .channel_open_session()
                .await
                .map_err(|error| match error {
                    russh::Error::ChannelOpenFailure(_) => ConnectError::ChannelRefused(error),
                    other => ConnectError::Protocol(other),
                })?;
        let running = async {
            channel
                .exec(true, command)
                .await
                .map_err(ConnectError::Protocol)?;
            let mut end = CommandEnd::default();
            let mut started = false;
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) if !started => {
                        started = true;
                        channel.data(input).await.map_err(ConnectError::Protocol)?;
                        channel.eof().await.map_err(ConnectError::Protocol)?;
                    }
                    Some(ChannelMsg::Failure) if !started => {
                        return Err(ConnectError::CommandRefused);
                    }
                    Some(ChannelMsg::Data { data }) => keep(&mut end.stdout, &data, kept),
                    Some(ChannelMsg::ExtendedData { data, ext }) if ext == STDERR => {
                        keep(&mut end.stderr, &data, OUTPUT_LIMIT);
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        end.status = Some(exit_status);
                    }
                    Some(ChannelMsg::Close) | None => return Ok(end),
                    Some(_) => {}
                }
            }
        };
        let stopped = tokio::select! {
            ended = tokio::time::timeout(timeout, running) => match ended {
                Ok(ended) => return ended,
                Err(_) => ConnectError::Timeout,
            },
            () = cancel.cancelled() => ConnectError::Cancelled,
        };
        let _ = channel.signal(Sig::TERM).await;
        let _ = channel.close().await;
        Err(stopped)
    }

    /// Asks the server to connect onward to `host:port` and carry the bytes both ways: a TCP
    /// connection made from the server, as a gateway makes one. The server resolves `host`
    /// itself, so it may be a name only the server knows.
    ///
    /// # Errors
    ///
    /// [`ConnectError::JumpRefused`] when the server will not connect onward, or a protocol
    /// error.
    pub async fn open_tunnel(&self, host: &str, port: u16) -> Result<Tunnel, ConnectError> {
        let channel = self
            .handle()
            .channel_open_direct_tcpip(host, u32::from(port), TUNNEL_ORIGINATOR, 0)
            .await
            .map_err(|error| match error {
                russh::Error::ChannelOpenFailure(_) => ConnectError::JumpRefused {
                    host: host.to_owned(),
                    port,
                },
                other => ConnectError::Protocol(other),
            })?;
        Ok(ChannelBytes {
            stream: channel.into_stream(),
            _connection: self.clone(),
        })
    }
}

/// Bytes kept of each stream a command writes; the rest is read and dropped.
pub const OUTPUT_LIMIT: usize = 64 * 1024;

/// The extended data type of a command's error stream (RFC 4254, 5.2).
const STDERR: u32 = 1;

/// How a command run on the server ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandEnd {
    /// Its exit status; `None` when it gave none, ended by a signal or its channel closed.
    pub status: Option<u32>,
    /// What it wrote on its output, up to [`OUTPUT_LIMIT`] bytes.
    pub stdout: Vec<u8>,
    /// What it wrote on its error stream, up to [`OUTPUT_LIMIT`] bytes.
    pub stderr: Vec<u8>,
}

/// Adds `data` to `kept` up to `limit` bytes.
fn keep(kept: &mut Vec<u8>, data: &[u8], limit: usize) {
    let room = limit.saturating_sub(kept.len());
    kept.extend(data.iter().take(room));
}

/// Originator address reported with a tunnel: there is no address of this side to give.
const TUNNEL_ORIGINATOR: &str = "127.0.0.1";

/// A subsystem's bytes, both ways.
pub type SubsystemStream = ChannelBytes;

/// A tunnel's bytes, both ways.
pub type Tunnel = ChannelBytes;

/// The bytes of one channel, both ways. Keeps its connection alive; dropping it closes the
/// channel. Drop it inside the tokio runtime: russh closes the channel from a task.
pub struct ChannelBytes {
    stream: ChannelStream<Msg>,
    _connection: Connection,
}

impl std::fmt::Debug for ChannelBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelBytes").finish_non_exhaustive()
    }
}

impl AsyncRead for ChannelBytes {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChannelBytes {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
