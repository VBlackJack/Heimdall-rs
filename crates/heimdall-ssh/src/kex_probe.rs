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

//! Unauthenticated RFC 4253 probe: the server's identification banner and the eight
//! algorithm name-lists of its `SSH_MSG_KEXINIT`, without any key exchange or login.
//!
//! Port of `SshKexInitProbe` (C# Heimdall v2026.121401, `Heimdall.Ssh`), which feeds the
//! `SecNumCloud` CRY-04 check and the SSH server audit. The probe only reports the lists
//! (the C# probe classifies nothing; grading lives in `SshServerAuditEngine`). The server
//! is hostile input: every length is checked, every read is capped and the whole probe runs
//! under one deadline.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::socks::Opener;
use crate::tool_route::ToolGateway;

/// `SSH_MSG_KEXINIT` message number (RFC 4253 section 12).
const SSH_MSG_KEXINIT: u8 = 20;
/// Random cookie that follows the message number.
const KEXINIT_COOKIE_LENGTH: usize = 16;
/// Lines a server may send before its identification string (RFC 4253 section 4.2).
pub const MAX_PRE_BANNER_LINES: usize = 64;
/// Total bytes read while looking for the banner.
pub const MAX_BANNER_BYTES_TOTAL: usize = 16 * 1024;
/// Characters kept per banner line (the rest of a longer line is dropped).
pub const MAX_BANNER_LINE_LENGTH: usize = 255;
/// Largest packet length, and largest name-list, accepted from the server.
pub const MAX_KEXINIT_PACKET_LENGTH: usize = 65536;
/// Our identification string; no software version beyond the audit label.
const CLIENT_IDENTIFICATION: &[u8] = b"SSH-2.0-Heimdall_Audit\r\n";
const SSH1_BANNER_PREFIX: &str = "SSH-1.";
const SSH1_COMPATIBLE_BANNER_PREFIX: &str = "SSH-1.99-";
const SSH_BANNER_PREFIX: &[u8] = b"SSH-";
/// Deadline for the whole probe (connect included) when the caller gives none.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a probe failed. Kinds only: no host, address or system error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProbeError {
    /// The host to connect to is empty.
    #[error("invalid host")]
    InvalidHost,
    /// The port is 0.
    #[error("invalid port")]
    InvalidPort,
    /// The deadline passed (connect, banner or packet).
    #[error("timed out")]
    TimedOut,
    /// The TCP connection could not be opened.
    #[error("connect failed")]
    Connect,
    /// A read or write failed.
    #[error("i/o failed")]
    Io,
    /// The server closed before sending its banner.
    #[error("closed before banner")]
    ClosedBeforeBanner,
    /// More than the allowed bytes arrived before a banner.
    #[error("banner too large")]
    BannerTooLarge,
    /// No line starting with `SSH-` within the allowed lines.
    #[error("no ssh banner")]
    NoBanner,
    /// The server closed while sending its `SSH_MSG_KEXINIT`.
    #[error("closed during kexinit")]
    ClosedDuringKexInit,
    /// The packet length is below 2 or above the cap.
    #[error("invalid packet length")]
    InvalidPacketLength,
    /// The padding leaves no payload.
    #[error("invalid padding")]
    InvalidPadding,
    /// The payload is too short for a `SSH_MSG_KEXINIT`.
    #[error("truncated kexinit")]
    Truncated,
    /// The first message is not `SSH_MSG_KEXINIT`.
    #[error("unexpected message type")]
    UnexpectedMessage,
    /// A name-list length is missing or exceeds the payload or the cap.
    #[error("truncated name-list")]
    TruncatedNameList,
}

/// What a server offered in its banner and `SSH_MSG_KEXINIT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexInitSnapshot {
    /// Label of the target (the caller's display host, else the connect host).
    pub host: String,
    /// Label port.
    pub port: u16,
    /// Identification string, without the line ending.
    pub server_banner: String,
    /// Key exchange algorithms.
    pub key_exchange: Vec<String>,
    /// Server host key algorithms.
    pub host_keys: Vec<String>,
    /// Ciphers, client to server.
    pub encryption_c2s: Vec<String>,
    /// Ciphers, server to client.
    pub encryption_s2c: Vec<String>,
    /// MACs, client to server.
    pub mac_c2s: Vec<String>,
    /// MACs, server to client.
    pub mac_s2c: Vec<String>,
    /// Compression, client to server.
    pub compression_c2s: Vec<String>,
    /// Compression, server to client.
    pub compression_s2c: Vec<String>,
}

/// Connects to `connect_host:connect_port` and captures the banner and `SSH_MSG_KEXINIT`.
///
/// `display_host` and `display_port` label the snapshot (a tunnel-forwarded loopback
/// connection reports the real target). `timeout` bounds the whole probe, connect included.
///
/// # Errors
///
/// A [`ProbeError`] kind: bad target, deadline, connect or read failure, or malformed server data.
pub async fn probe(
    connect_host: &str,
    connect_port: u16,
    display_host: Option<&str>,
    display_port: Option<u16>,
    timeout: Option<Duration>,
) -> Result<KexInitSnapshot, ProbeError> {
    if connect_host.trim().is_empty() {
        return Err(ProbeError::InvalidHost);
    }
    if connect_port == 0 {
        return Err(ProbeError::InvalidPort);
    }
    let report_host = display_host
        .filter(|h| !h.trim().is_empty())
        .unwrap_or(connect_host)
        .to_owned();
    let report_port = display_port.filter(|p| *p != 0).unwrap_or(connect_port);

    let work = async {
        let mut stream = heimdall_net::connect(connect_host, connect_port)
            .await
            .map_err(|_| ProbeError::Connect)?;
        probe_stream(&mut stream, report_host, report_port).await
    };
    let result = match tokio::time::timeout(timeout.unwrap_or(DEFAULT_TIMEOUT), work).await {
        Ok(result) => result,
        Err(_) => Err(ProbeError::TimedOut),
    };
    if let Err(kind) = &result {
        log::debug!("ssh kexinit probe failed: {kind:?}");
    }
    result
}

/// As [`probe`], the server reached through `gateway` and never from this computer. `limit`
/// bounds the gateway's opening of the channel, then the exchange over it; the wait for a
/// free channel is bounded by neither.
///
/// # Errors
///
/// As [`probe`]; a channel the gateway refuses is [`ProbeError::Connect`].
pub async fn probe_through<O: Opener>(
    gateway: &ToolGateway<O>,
    host: &str,
    port: u16,
    limit: Duration,
) -> Result<KexInitSnapshot, ProbeError> {
    if host.trim().is_empty() {
        return Err(ProbeError::InvalidHost);
    }
    if port == 0 {
        return Err(ProbeError::InvalidPort);
    }
    let result = match gateway.dial_within(host, port, Some(limit)).await {
        Ok(mut stream) => {
            let exchange = probe_stream(&mut stream, host.to_owned(), port);
            tokio::time::timeout(limit, exchange)
                .await
                .unwrap_or(Err(ProbeError::TimedOut))
        }
        Err(e) if e.kind() == io::ErrorKind::TimedOut => Err(ProbeError::TimedOut),
        Err(_) => Err(ProbeError::Connect),
    };
    if let Err(kind) = &result {
        log::debug!("ssh kexinit probe through a gateway failed: {kind:?}");
    }
    result
}

/// Runs the probe over an already open stream (the part of [`probe`] after the connect).
///
/// # Errors
///
/// A [`ProbeError`] kind for a failed read or write or malformed server data.
pub async fn probe_stream<S>(
    stream: &mut S,
    host: String,
    port: u16,
) -> Result<KexInitSnapshot, ProbeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let banner = read_server_banner(stream).await?;
    if is_ssh1_only_banner(&banner) {
        // An SSH-1 only server never sends SSH_MSG_KEXINIT: reading one would hide the
        // critical SSH-1 finding behind a probe error.
        return Ok(ssh1_only_snapshot(host, port, banner));
    }
    stream
        .write_all(CLIENT_IDENTIFICATION)
        .await
        .map_err(|_| ProbeError::Io)?;
    stream.flush().await.map_err(|_| ProbeError::Io)?;
    let payload = read_kexinit_payload(stream).await?;
    parse_kexinit_payload(host, port, banner, &payload)
}

/// Whether `banner` announces SSH protocol 1 only (`SSH-1.x-`), as opposed to `SSH-1.99-`,
/// which RFC 4253 section 5.1 reserves for servers that also speak SSH-2.
#[must_use]
pub fn is_ssh1_only_banner(banner: &str) -> bool {
    banner.starts_with(SSH1_BANNER_PREFIX) && !banner.starts_with(SSH1_COMPATIBLE_BANNER_PREFIX)
}

/// Snapshot of an SSH-1 only server: its banner and no algorithm.
#[must_use]
pub fn ssh1_only_snapshot(host: String, port: u16, banner: String) -> KexInitSnapshot {
    KexInitSnapshot {
        host,
        port,
        server_banner: banner,
        key_exchange: Vec::new(),
        host_keys: Vec::new(),
        encryption_c2s: Vec::new(),
        encryption_s2c: Vec::new(),
        mac_c2s: Vec::new(),
        mac_s2c: Vec::new(),
        compression_c2s: Vec::new(),
        compression_s2c: Vec::new(),
    }
}

/// Parses a raw `SSH_MSG_KEXINIT` payload (starting at the message number) into a snapshot.
///
/// # Errors
///
/// [`ProbeError::Truncated`], [`ProbeError::UnexpectedMessage`] or [`ProbeError::TruncatedNameList`].
pub fn parse_kexinit_payload(
    host: String,
    port: u16,
    server_banner: String,
    payload: &[u8],
) -> Result<KexInitSnapshot, ProbeError> {
    if payload.len() < 1 + KEXINIT_COOKIE_LENGTH {
        return Err(ProbeError::Truncated);
    }
    if payload[0] != SSH_MSG_KEXINIT {
        return Err(ProbeError::UnexpectedMessage);
    }
    let mut offset = 1 + KEXINIT_COOKIE_LENGTH;
    let key_exchange = read_name_list(payload, &mut offset)?;
    let host_keys = read_name_list(payload, &mut offset)?;
    let encryption_c2s = read_name_list(payload, &mut offset)?;
    let encryption_s2c = read_name_list(payload, &mut offset)?;
    let mac_c2s = read_name_list(payload, &mut offset)?;
    let mac_s2c = read_name_list(payload, &mut offset)?;
    let compression_c2s = read_name_list(payload, &mut offset)?;
    let compression_s2c = read_name_list(payload, &mut offset)?;
    Ok(KexInitSnapshot {
        host,
        port,
        server_banner,
        key_exchange,
        host_keys,
        encryption_c2s,
        encryption_s2c,
        mac_c2s,
        mac_s2c,
        compression_c2s,
        compression_s2c,
    })
}

/// Reads lines until one starts with `SSH-`, one byte at a time so nothing of the following
/// packet is consumed. Bytes of a line past the cap are dropped, not an error; non-ASCII bytes
/// become `?` (as the C# ASCII decoder does).
async fn read_server_banner<S>(stream: &mut S) -> Result<String, ProbeError>
where
    S: AsyncRead + Unpin,
{
    let mut total = 0usize;
    let mut lines = 0usize;
    while lines < MAX_PRE_BANNER_LINES && total < MAX_BANNER_BYTES_TOTAL {
        let mut line: Vec<u8> = Vec::with_capacity(128);
        loop {
            let byte = match stream.read_u8().await {
                Ok(byte) => byte,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(ProbeError::ClosedBeforeBanner);
                }
                Err(_) => return Err(ProbeError::Io),
            };
            total += 1;
            if total > MAX_BANNER_BYTES_TOTAL {
                return Err(ProbeError::BannerTooLarge);
            }
            if byte == b'\n' {
                break;
            }
            if byte != b'\r' && line.len() < MAX_BANNER_LINE_LENGTH {
                line.push(byte);
            }
        }
        lines += 1;
        if line.starts_with(SSH_BANNER_PREFIX) {
            return Ok(ascii_lossy(&line));
        }
    }
    Err(ProbeError::NoBanner)
}

/// Reads one unencrypted packet and returns its payload (padding removed).
async fn read_kexinit_payload<S>(stream: &mut S) -> Result<Vec<u8>, ProbeError>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    read_exact(stream, &mut header).await?;
    let packet_length = u32::from_be_bytes(header) as usize;
    if !(2..=MAX_KEXINIT_PACKET_LENGTH).contains(&packet_length) {
        return Err(ProbeError::InvalidPacketLength);
    }
    let mut body = vec![0u8; packet_length];
    read_exact(stream, &mut body).await?;
    let padding = usize::from(body[0]);
    let payload_length = (packet_length - 1)
        .checked_sub(padding)
        .filter(|n| *n > 0)
        .ok_or(ProbeError::InvalidPadding)?;
    Ok(body[1..=payload_length].to_vec())
}

async fn read_exact<S>(stream: &mut S, buffer: &mut [u8]) -> Result<(), ProbeError>
where
    S: AsyncRead + Unpin,
{
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(ProbeError::ClosedDuringKexInit),
        Err(_) => Err(ProbeError::Io),
    }
}

fn read_name_list(payload: &[u8], offset: &mut usize) -> Result<Vec<String>, ProbeError> {
    let length_end = offset
        .checked_add(4)
        .filter(|end| *end <= payload.len())
        .ok_or(ProbeError::TruncatedNameList)?;
    let mut length_bytes = [0u8; 4];
    length_bytes.copy_from_slice(&payload[*offset..length_end]);
    let length = u32::from_be_bytes(length_bytes) as usize;
    let end = length_end
        .checked_add(length)
        .filter(|end| length <= MAX_KEXINIT_PACKET_LENGTH && *end <= payload.len())
        .ok_or(ProbeError::TruncatedNameList)?;
    let raw = &payload[length_end..end];
    *offset = end;
    Ok(ascii_lossy(raw)
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect())
}

fn ascii_lossy(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| if b.is_ascii() { char::from(*b) } else { '?' })
        .collect()
}

#[cfg(test)]
mod gateway_tests;
#[cfg(test)]
mod tests;
