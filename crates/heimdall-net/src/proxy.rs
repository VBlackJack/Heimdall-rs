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

//! Outbound connection proxies: HTTP CONNECT (RFC 9110 section 9.3.6, Basic authentication
//! of RFC 7617), SOCKS4 and `SOCKS4a`, SOCKS5 (RFC 1928) with the username and password method
//! (RFC 1929). The C# Heimdall hands its SSH connections to SSH.NET's `ProxyTypes`; here the
//! handshakes are written out on tokio.
//!
//! What every handshake keeps to:
//!
//! - Every read is bounded: an HTTP answer by [`MAX_HTTP_HEAD`], a SOCKS answer by the size
//!   its own format gives, and the whole handshake by the time the caller allows.
//! - Nothing the proxy says is kept or shown: an answer is reduced to a [`ProxyError`], a
//!   fixed set of cases. The body of an HTTP refusal is never read.
//! - The HTTP answer is read a byte at a time, so that not a byte of what the far end sends
//!   once the tunnel is open (an SSH banner, sent at once) is taken from the connection.
//! - A host name is sent to the proxy as it is, to be looked up there (SOCKS5 and `SOCKS4a`
//!   with the domain name type, HTTP CONNECT): the name does not leave this computer's
//!   resolver. Plain SOCKS4 has no domain type and looks the name up here.

use std::fmt::{self, Write as _};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

/// The most an HTTP answer's status line and headers may take before the proxy is refused.
pub const MAX_HTTP_HEAD: usize = 8 * 1024;

/// The longest host name a proxy is asked to reach: the DNS limit, and the limit of the
/// SOCKS5 domain name type (one length byte).
pub const MAX_TARGET_HOST: usize = 255;

/// The longest user name or password SOCKS5 can carry (RFC 1929: one length byte each).
pub const MAX_SOCKS5_CREDENTIAL: usize = 255;

/// The longest user id SOCKS4 is sent: the protocol bounds none, proxies bound it low.
pub const MAX_SOCKS4_USER: usize = 255;

/// How long the proxy is given for the whole handshake, once connected, unless the caller
/// says otherwise.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const SOCKS5_VERSION: u8 = 5;
const SOCKS5_AUTH_VERSION: u8 = 1;
/// The bytes of a SOCKS5 username/password request besides the account: version and two lengths.
const SOCKS5_AUTH_FRAMING: usize = 3;
/// Room for the fixed text of an HTTP CONNECT request and its authorization header.
const HTTP_REQUEST_SLACK: usize = 128;
const SOCKS5_METHOD_NONE: u8 = 0;
const SOCKS5_METHOD_PASSWORD: u8 = 2;
const SOCKS5_METHOD_REFUSED: u8 = 0xFF;
const SOCKS5_COMMAND_CONNECT: u8 = 1;
const SOCKS5_ADDRESS_IPV4: u8 = 1;
const SOCKS5_ADDRESS_DOMAIN: u8 = 3;
const SOCKS5_ADDRESS_IPV6: u8 = 4;
const SOCKS5_RESERVED: u8 = 0;
const SOCKS5_REPLY_SUCCEEDED: u8 = 0;
const SOCKS5_AUTH_SUCCEEDED: u8 = 0;

const SOCKS4_VERSION: u8 = 4;
/// The version byte of a SOCKS4 reply: zero, not four.
const SOCKS4_REPLY_VERSION: u8 = 0;
const SOCKS4_COMMAND_CONNECT: u8 = 1;
const SOCKS4_GRANTED: u8 = 0x5A;
const SOCKS4_REJECTED: u8 = 0x5B;
const SOCKS4_NO_IDENTD: u8 = 0x5C;
const SOCKS4_IDENTD_MISMATCH: u8 = 0x5D;
/// The size of a SOCKS4 reply: version, status, port, address.
const SOCKS4_REPLY_LEN: usize = 8;
/// The address `SOCKS4a` sends in place of one: `0.0.0.x` with `x` not zero.
const SOCKS4A_MARKER: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);

const HTTP_VERSIONS: [&[u8]; 2] = [b"HTTP/1.1 ", b"HTTP/1.0 "];
const HTTP_STATUS_DIGITS: usize = 3;
const HTTP_PROXY_AUTH_REQUIRED: u16 = 407;
const HTTP_FORBIDDEN: u16 = 403;
const HTTP_SUCCESS: std::ops::RangeInclusive<u16> = 200..=299;
const HTTP_HEAD_END: &[u8] = b"\r\n\r\n";

/// The protocol a proxy speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyKind {
    /// HTTP CONNECT, with Basic authentication when credentials are given.
    Http,
    /// SOCKS4: an IPv4 address, a user id and no password; a name is looked up here.
    Socks4,
    /// `SOCKS4a`: as SOCKS4, a name left to the proxy to look up.
    Socks4a,
    /// SOCKS5: no authentication, or user name and password; names, IPv4 and IPv6.
    Socks5,
}

/// The user name and password a proxy asks for. Borrowed: the caller keeps them, and wipes
/// them.
#[derive(Clone, Copy)]
pub struct ProxyCredentials<'a> {
    /// User name.
    pub username: &'a str,
    /// Password; SOCKS4 has no use for it.
    pub password: &'a str,
}

impl fmt::Debug for ProxyCredentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCredentials")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// Why a proxy did not carry the connection.
#[derive(Debug)]
pub enum ProxyError {
    /// The proxy itself could not be reached.
    Connect(io::Error),
    /// The handshake did not end in time.
    Timeout,
    /// The connection broke while the handshake ran.
    Io(io::Error),
    /// The proxy closed the connection in the middle of the handshake.
    Closed,
    /// The proxy answered something this protocol does not say.
    Malformed,
    /// The proxy's answer went past the limit of what is read.
    Oversized,
    /// The proxy wants credentials and none were given.
    AuthRequired,
    /// The proxy refused the credentials.
    AuthRefused,
    /// The proxy offers none of the authentication methods offered to it.
    NoAcceptableMethod,
    /// The proxy refused to carry the connection.
    Refused(Refusal),
    /// The host name or address cannot be sent through this proxy: empty, too long, or with
    /// a character a request cannot carry.
    InvalidTarget,
    /// The user name or password cannot be sent to this proxy: too long, or with a character
    /// the protocol cannot carry.
    InvalidCredentials,
    /// The address is of a kind this protocol cannot name (an IPv6 address through SOCKS4).
    UnsupportedAddress,
    /// SOCKS4 names no host: the name was to be looked up here, and has no IPv4 address or
    /// could not be looked up.
    TargetLookup,
}

/// How a proxy refused to carry a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A failure with no more said (SOCKS5 1, SOCKS4 rejected, HTTP 5xx and the like).
    General,
    /// The proxy's rules do not allow it (SOCKS5 2, HTTP 403).
    NotAllowed,
    /// The network cannot be reached from the proxy (SOCKS5 3).
    NetworkUnreachable,
    /// The host cannot be reached from the proxy (SOCKS5 4).
    HostUnreachable,
    /// The host refused the connection (SOCKS5 5).
    ConnectionRefused,
    /// The time to live ran out on the way (SOCKS5 6).
    TtlExpired,
    /// The proxy does not carry this kind of command (SOCKS5 7).
    CommandUnsupported,
    /// The proxy cannot name this kind of address (SOCKS5 8).
    AddressUnsupported,
    /// A SOCKS4 proxy that could not reach the identd of this computer, or whose identd
    /// named another user (SOCKS4 0x5C and 0x5D).
    Identity,
    /// An HTTP answer that is not a success, with its status code.
    Http(u16),
    /// A reply code this protocol does not define.
    Unknown,
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(error) => write!(f, "the proxy could not be reached: {error}"),
            Self::Timeout => f.write_str("the proxy did not answer in time"),
            Self::Io(error) => write!(f, "the connection to the proxy broke: {error}"),
            Self::Closed => f.write_str("the proxy closed the connection"),
            Self::Malformed => f.write_str("the proxy's answer is not understood"),
            Self::Oversized => f.write_str("the proxy's answer is too long"),
            Self::AuthRequired => f.write_str("the proxy wants a user name and password"),
            Self::AuthRefused => f.write_str("the proxy refused the user name and password"),
            Self::NoAcceptableMethod => f.write_str("the proxy accepts no authentication offered"),
            Self::Refused(refusal) => write!(f, "the proxy refused the connection: {refusal:?}"),
            Self::InvalidTarget => f.write_str("the host cannot be sent through a proxy"),
            Self::InvalidCredentials => {
                f.write_str("the proxy user name or password cannot be sent")
            }
            Self::UnsupportedAddress => f.write_str("the proxy cannot name this address"),
            Self::TargetLookup => f.write_str("the host name has no IPv4 address to send"),
        }
    }
}

impl std::error::Error for ProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(error) | Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Connects to the proxy at `proxy_host:proxy_port` and has it open a connection to
/// `host:port`; the returned stream then speaks to that host.
///
/// `handshake_timeout` bounds the handshake alone; the connection to the proxy has no limit
/// here, as [`crate::connect`] has none: the caller sets its own around the whole.
///
/// # Errors
///
/// [`ProxyError`].
pub async fn connect_through(
    kind: ProxyKind,
    proxy_host: &str,
    proxy_port: u16,
    credentials: Option<ProxyCredentials<'_>>,
    host: &str,
    port: u16,
    handshake_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    let mut stream = crate::connect(proxy_host, proxy_port)
        .await
        .map_err(ProxyError::Connect)?;
    tokio::time::timeout(
        handshake_timeout,
        negotiate(&mut stream, kind, credentials, host, port),
    )
    .await
    .map_err(|_| ProxyError::Timeout)??;
    Ok(stream)
}

/// Runs the handshake of `kind` on `stream`, a connection to the proxy, asking it to reach
/// `host:port`. No time limit: see [`connect_through`].
///
/// # Errors
///
/// [`ProxyError`].
pub async fn negotiate<S>(
    stream: &mut S,
    kind: ProxyKind,
    credentials: Option<ProxyCredentials<'_>>,
    host: &str,
    port: u16,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let target = Target::parse(host)?;
    match kind {
        ProxyKind::Http => http_connect(stream, credentials, &target, port).await,
        ProxyKind::Socks4 => socks4(stream, credentials, &target, port, false).await,
        ProxyKind::Socks4a => socks4(stream, credentials, &target, port, true).await,
        ProxyKind::Socks5 => socks5(stream, credentials, &target, port).await,
    }
}

/// What the proxy is asked to reach.
enum Target<'a> {
    Address(IpAddr),
    Name(&'a str),
}

impl<'a> Target<'a> {
    /// `host` as an address when it is one (an IPv6 one may be in brackets), else as a name
    /// a request can carry.
    fn parse(host: &'a str) -> Result<Self, ProxyError> {
        let unbracketed = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(address) = unbracketed.parse::<IpAddr>() {
            return Ok(Self::Address(address));
        }
        // Whatever could end a request line or a header, or be read as a second host.
        let usable = !host.is_empty()
            && host.len() <= MAX_TARGET_HOST
            && host.bytes().all(|byte| {
                byte.is_ascii_graphic() && !matches!(byte, b'/' | b'@' | b'[' | b']' | b':')
            });
        if usable {
            Ok(Self::Name(host))
        } else {
            Err(ProxyError::InvalidTarget)
        }
    }

    /// The authority of a CONNECT request: `host:port`, an IPv6 address in brackets.
    fn authority(&self, port: u16) -> String {
        match self {
            Self::Address(IpAddr::V6(address)) => format!("[{address}]:{port}"),
            Self::Address(address) => format!("{address}:{port}"),
            Self::Name(name) => format!("{name}:{port}"),
        }
    }
}

fn io_error(error: io::Error) -> ProxyError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        ProxyError::Closed
    } else {
        ProxyError::Io(error)
    }
}

async fn read_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut [u8],
) -> Result<(), ProxyError> {
    stream
        .read_exact(buffer)
        .await
        .map(|_| ())
        .map_err(io_error)
}

async fn write_all<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> Result<(), ProxyError> {
    stream.write_all(bytes).await.map_err(io_error)?;
    stream.flush().await.map_err(io_error)
}

// --- HTTP CONNECT ---------------------------------------------------------------------

async fn http_connect<S>(
    stream: &mut S,
    credentials: Option<ProxyCredentials<'_>>,
    target: &Target<'_>,
    port: u16,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority = target.authority(port);
    // Sized for the account too, so that the buffer never moves and leaves a copy behind.
    let account = credentials.map_or(0, |credentials| {
        credentials.username.len() + credentials.password.len()
    });
    let mut request = Zeroizing::new(String::with_capacity(
        2 * authority.len() + 2 * account + HTTP_REQUEST_SLACK,
    ));
    // Writing into a `String` cannot fail.
    let _ = write!(
        &mut *request,
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    );
    if let Some(credentials) = credentials {
        // RFC 7617: the user name holds no colon, and nothing a header cannot carry.
        let carryable = |text: &str| text.bytes().all(|byte| !byte.is_ascii_control());
        if credentials.username.contains(':')
            || !carryable(credentials.username)
            || !carryable(credentials.password)
        {
            return Err(ProxyError::InvalidCredentials);
        }
        let pair = Zeroizing::new(format!("{}:{}", credentials.username, credentials.password));
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&base64(pair.as_bytes()));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    write_all(stream, request.as_bytes()).await?;
    let head = read_head(stream).await?;
    match status(&head)? {
        code if HTTP_SUCCESS.contains(&code) => Ok(()),
        HTTP_PROXY_AUTH_REQUIRED => Err(if credentials.is_some() {
            ProxyError::AuthRefused
        } else {
            ProxyError::AuthRequired
        }),
        HTTP_FORBIDDEN => Err(ProxyError::Refused(Refusal::NotAllowed)),
        code => Err(ProxyError::Refused(Refusal::Http(code))),
    }
}

/// The answer up to its blank line, a byte at a time: see the module.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, ProxyError> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0_u8; 1];
    while !head.ends_with(HTTP_HEAD_END) {
        if head.len() >= MAX_HTTP_HEAD {
            return Err(ProxyError::Oversized);
        }
        read_exact(stream, &mut byte).await?;
        head.push(byte[0]);
    }
    Ok(head)
}

/// The status code of the answer's first line, which must be `HTTP/1.x`, three digits, then
/// a space or the end of the line.
fn status(head: &[u8]) -> Result<u16, ProxyError> {
    let line = head.split(|&byte| byte == b'\n').next().unwrap_or_default();
    let rest = HTTP_VERSIONS
        .iter()
        .find_map(|version| line.strip_prefix(*version))
        .ok_or(ProxyError::Malformed)?;
    let digits = rest
        .get(..HTTP_STATUS_DIGITS)
        .ok_or(ProxyError::Malformed)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(ProxyError::Malformed);
    }
    match rest.get(HTTP_STATUS_DIGITS) {
        None | Some(b' ' | b'\r') => {}
        Some(_) => return Err(ProxyError::Malformed),
    }
    Ok(digits
        .iter()
        .fold(0_u16, |code, digit| code * 10 + u16::from(digit - b'0')))
}

/// `bytes` in the base64 of RFC 4648, padded.
fn base64(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const PADDING: char = '=';
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4));
    for chunk in bytes.chunks(3) {
        let group = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (index, shift) in [18_u32, 12, 6, 0].into_iter().enumerate() {
            if index <= chunk.len() {
                out.push(char::from(ALPHABET[((group >> shift) & 0x3F) as usize]));
            } else {
                out.push(PADDING);
            }
        }
    }
    out
}

// --- SOCKS4 and SOCKS4a ---------------------------------------------------------------

async fn socks4<S>(
    stream: &mut S,
    credentials: Option<ProxyCredentials<'_>>,
    target: &Target<'_>,
    port: u16,
    remote_names: bool,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // The user id; the password has no place in SOCKS4.
    let user = credentials.map_or("", |credentials| credentials.username);
    if user.len() > MAX_SOCKS4_USER || user.bytes().any(|byte| byte == 0) {
        return Err(ProxyError::InvalidCredentials);
    }
    let mut request = vec![SOCKS4_VERSION, SOCKS4_COMMAND_CONNECT];
    request.extend_from_slice(&port.to_be_bytes());
    let mut name = None;
    match target {
        Target::Address(IpAddr::V4(address)) => request.extend_from_slice(&address.octets()),
        Target::Address(IpAddr::V6(_)) => return Err(ProxyError::UnsupportedAddress),
        Target::Name(host) if remote_names => {
            request.extend_from_slice(&SOCKS4A_MARKER.octets());
            name = Some(*host);
        }
        Target::Name(host) => {
            let address = lookup_v4(host, port).await?;
            request.extend_from_slice(&address.octets());
        }
    }
    request.extend_from_slice(user.as_bytes());
    request.push(0);
    if let Some(name) = name {
        request.extend_from_slice(name.as_bytes());
        request.push(0);
    }
    write_all(stream, &request).await?;
    let mut reply = [0_u8; SOCKS4_REPLY_LEN];
    read_exact(stream, &mut reply).await?;
    if reply[0] != SOCKS4_REPLY_VERSION {
        return Err(ProxyError::Malformed);
    }
    match reply[1] {
        SOCKS4_GRANTED => Ok(()),
        SOCKS4_REJECTED => Err(ProxyError::Refused(Refusal::General)),
        SOCKS4_NO_IDENTD | SOCKS4_IDENTD_MISMATCH => Err(ProxyError::Refused(Refusal::Identity)),
        _ => Err(ProxyError::Malformed),
    }
}

/// The first IPv4 address of `host`, which SOCKS4 alone can name.
async fn lookup_v4(host: &str, port: u16) -> Result<Ipv4Addr, ProxyError> {
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| ProxyError::TargetLookup)?
        .find_map(|address| match address {
            SocketAddr::V4(address) => Some(*address.ip()),
            SocketAddr::V6(_) => None,
        })
        .ok_or(ProxyError::TargetLookup)
}

// --- SOCKS5 ---------------------------------------------------------------------------

async fn socks5<S>(
    stream: &mut S,
    credentials: Option<ProxyCredentials<'_>>,
    target: &Target<'_>,
    port: u16,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(credentials) = credentials
        && (credentials.username.len() > MAX_SOCKS5_CREDENTIAL
            || credentials.password.len() > MAX_SOCKS5_CREDENTIAL
            || credentials.username.is_empty())
    {
        return Err(ProxyError::InvalidCredentials);
    }
    // Every request is built before the first byte leaves, so that a target the protocol
    // cannot carry fails without having told the proxy anything.
    let mut connect = vec![SOCKS5_VERSION, SOCKS5_COMMAND_CONNECT, SOCKS5_RESERVED];
    match target {
        Target::Address(IpAddr::V4(address)) => {
            connect.push(SOCKS5_ADDRESS_IPV4);
            connect.extend_from_slice(&address.octets());
        }
        Target::Address(IpAddr::V6(address)) => {
            connect.push(SOCKS5_ADDRESS_IPV6);
            connect.extend_from_slice(&address.octets());
        }
        Target::Name(name) => {
            let length = u8::try_from(name.len()).map_err(|_| ProxyError::InvalidTarget)?;
            connect.push(SOCKS5_ADDRESS_DOMAIN);
            connect.push(length);
            connect.extend_from_slice(name.as_bytes());
        }
    }
    connect.extend_from_slice(&port.to_be_bytes());

    let mut methods = vec![SOCKS5_METHOD_NONE];
    if credentials.is_some() {
        methods.push(SOCKS5_METHOD_PASSWORD);
    }
    let mut greeting = vec![SOCKS5_VERSION, u8::try_from(methods.len()).unwrap_or(1)];
    greeting.extend_from_slice(&methods);
    write_all(stream, &greeting).await?;
    let mut choice = [0_u8; 2];
    read_exact(stream, &mut choice).await?;
    if choice[0] != SOCKS5_VERSION {
        return Err(ProxyError::Malformed);
    }
    match choice[1] {
        SOCKS5_METHOD_NONE => {}
        SOCKS5_METHOD_PASSWORD => {
            let Some(credentials) = credentials else {
                // Chosen though not offered: the proxy does not follow the protocol, and
                // the user, not knowing it, is told what it wants.
                return Err(ProxyError::AuthRequired);
            };
            socks5_password(stream, credentials).await?;
        }
        SOCKS5_METHOD_REFUSED => {
            return Err(if credentials.is_some() {
                ProxyError::NoAcceptableMethod
            } else {
                ProxyError::AuthRequired
            });
        }
        _ => return Err(ProxyError::Malformed),
    }
    write_all(stream, &connect).await?;
    let mut head = [0_u8; 4];
    read_exact(stream, &mut head).await?;
    if head[0] != SOCKS5_VERSION || head[2] != SOCKS5_RESERVED {
        return Err(ProxyError::Malformed);
    }
    if head[1] != SOCKS5_REPLY_SUCCEEDED {
        return Err(ProxyError::Refused(socks5_refusal(head[1])));
    }
    // The address the proxy connected from: read to its end, to leave the stream at the
    // first byte of the far end's, and kept nowhere.
    let bound = match head[3] {
        SOCKS5_ADDRESS_IPV4 => 4,
        SOCKS5_ADDRESS_IPV6 => 16,
        SOCKS5_ADDRESS_DOMAIN => {
            let mut length = [0_u8; 1];
            read_exact(stream, &mut length).await?;
            usize::from(length[0])
        }
        _ => return Err(ProxyError::Malformed),
    };
    // The longest is a domain name (255) and the port (2).
    let mut rest = [0_u8; MAX_SOCKS5_CREDENTIAL + 2];
    read_exact(stream, &mut rest[..bound + 2]).await?;
    Ok(())
}

async fn socks5_password<S>(
    stream: &mut S,
    credentials: ProxyCredentials<'_>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (username, password) = (
        credentials.username.as_bytes(),
        credentials.password.as_bytes(),
    );
    let mut request = Zeroizing::new(Vec::with_capacity(
        SOCKS5_AUTH_FRAMING + username.len() + password.len(),
    ));
    request.push(SOCKS5_AUTH_VERSION);
    request.push(u8::try_from(username.len()).map_err(|_| ProxyError::InvalidCredentials)?);
    request.extend_from_slice(username);
    request.push(u8::try_from(password.len()).map_err(|_| ProxyError::InvalidCredentials)?);
    request.extend_from_slice(password);
    write_all(stream, &request).await?;
    let mut answer = [0_u8; 2];
    read_exact(stream, &mut answer).await?;
    if answer[0] != SOCKS5_AUTH_VERSION {
        return Err(ProxyError::Malformed);
    }
    if answer[1] == SOCKS5_AUTH_SUCCEEDED {
        Ok(())
    } else {
        Err(ProxyError::AuthRefused)
    }
}

fn socks5_refusal(code: u8) -> Refusal {
    match code {
        1 => Refusal::General,
        2 => Refusal::NotAllowed,
        3 => Refusal::NetworkUnreachable,
        4 => Refusal::HostUnreachable,
        5 => Refusal::ConnectionRefused,
        6 => Refusal::TtlExpired,
        7 => Refusal::CommandUnsupported,
        8 => Refusal::AddressUnsupported,
        _ => Refusal::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::net::TcpListener;

    use super::*;

    const PIPE: usize = 64 * 1024;
    const SHORT: Duration = Duration::from_millis(150);

    fn credentials() -> ProxyCredentials<'static> {
        ProxyCredentials {
            username: "alice",
            password: "s3cret",
        }
    }

    /// Runs `kind`'s handshake to `host:port` against a fake proxy that reads `expect` and
    /// answers `reply`; the outcome, and what the stream gives after.
    async fn run(
        kind: ProxyKind,
        credentials: Option<ProxyCredentials<'static>>,
        host: &'static str,
        expect: &'static [u8],
        reply: Vec<u8>,
    ) -> (Result<(), ProxyError>, Vec<u8>) {
        let (mut client, mut proxy) = duplex(PIPE);
        let server = tokio::spawn(async move {
            let mut seen = vec![0_u8; expect.len()];
            proxy.read_exact(&mut seen).await.expect("request");
            assert_eq!(
                String::from_utf8_lossy(&seen),
                String::from_utf8_lossy(expect)
            );
            proxy.write_all(&reply).await.expect("reply");
            proxy.shutdown().await.expect("shutdown");
        });
        let outcome = negotiate(&mut client, kind, credentials, host, 22).await;
        let mut after = Vec::new();
        let _ = client.read_to_end(&mut after).await;
        server.await.expect("proxy task");
        (outcome, after)
    }

    /// As [`run`], for an answer given in whole whatever was asked.
    async fn answered(
        kind: ProxyKind,
        credentials: Option<ProxyCredentials<'static>>,
        host: &'static str,
        reply: Vec<u8>,
    ) -> Result<(), ProxyError> {
        let (mut client, mut proxy) = duplex(PIPE);
        let server = tokio::spawn(async move {
            let mut sink = vec![0_u8; 4096];
            let _ = proxy.read(&mut sink).await;
            let _ = proxy.write_all(&reply).await;
            let _ = proxy.shutdown().await;
            // Held open until the client is done, so that its next write finds a reader.
            let _ = proxy.read_to_end(&mut Vec::new()).await;
        });
        let outcome = negotiate(&mut client, kind, credentials, host, 22).await;
        drop(client);
        server.await.expect("proxy task");
        outcome
    }

    #[test]
    fn base64_matches_the_rfc_vectors() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()).as_str(), coded);
        }
    }

    #[tokio::test]
    async fn http_connect_sends_basic_credentials_and_leaves_the_tunnel_untouched() {
        let expect = b"CONNECT srv.lab:22 HTTP/1.1\r\nHost: srv.lab:22\r\nProxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n\r\n";
        // The banner comes in the same write as the answer: it must not be eaten.
        let reply =
            b"HTTP/1.1 200 Connection established\r\nVia: p\r\n\r\nSSH-2.0-test\r\n".to_vec();
        let (outcome, after) = run(
            ProxyKind::Http,
            Some(credentials()),
            "srv.lab",
            expect,
            reply,
        )
        .await;
        assert!(outcome.is_ok(), "{outcome:?}");
        assert_eq!(after, b"SSH-2.0-test\r\n");
    }

    #[tokio::test]
    async fn http_connect_brackets_an_ipv6_address() {
        let expect = b"CONNECT [2001:db8::1]:22 HTTP/1.1\r\nHost: [2001:db8::1]:22\r\n\r\n";
        let (outcome, _) = run(
            ProxyKind::Http,
            None,
            "2001:db8::1",
            expect,
            b"HTTP/1.0 204 \r\n\r\n".to_vec(),
        )
        .await;
        assert!(outcome.is_ok(), "{outcome:?}");
        let expect = b"CONNECT [::1]:22 HTTP/1.1\r\nHost: [::1]:22\r\n\r\n";
        let (outcome, _) = run(
            ProxyKind::Http,
            None,
            "[::1]",
            expect,
            b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
        )
        .await;
        assert!(outcome.is_ok(), "{outcome:?}");
    }

    #[tokio::test]
    async fn http_connect_reads_refusals_without_keeping_what_the_proxy_says() {
        let page = |status: &str| {
            format!("HTTP/1.1 {status}\r\nContent-Length: 9\r\n\r\nsecret-page").into_bytes()
        };
        assert!(matches!(
            answered(
                ProxyKind::Http,
                None,
                "h",
                page("407 Proxy Authentication Required")
            )
            .await,
            Err(ProxyError::AuthRequired)
        ));
        assert!(matches!(
            answered(ProxyKind::Http, Some(credentials()), "h", page("407 no")).await,
            Err(ProxyError::AuthRefused)
        ));
        assert!(matches!(
            answered(ProxyKind::Http, None, "h", page("403 Forbidden")).await,
            Err(ProxyError::Refused(Refusal::NotAllowed))
        ));
        assert!(matches!(
            answered(ProxyKind::Http, None, "h", page("502 Bad Gateway")).await,
            Err(ProxyError::Refused(Refusal::Http(502)))
        ));
        // Nothing of the page is in the error's words.
        let error = answered(ProxyKind::Http, None, "h", page("502 Bad Gateway"))
            .await
            .unwrap_err();
        assert!(!error.to_string().contains("secret-page"));
    }

    #[tokio::test]
    async fn http_connect_refuses_what_is_not_an_http_answer() {
        for reply in [
            &b"SSH-2.0-oops\r\n\r\n"[..],
            b"HTTP/2 200\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 abc OK\r\n\r\n",
            b"http/1.1 200 OK\r\n\r\n",
            b"\r\n\r\n",
        ] {
            let outcome = answered(ProxyKind::Http, None, "h", reply.to_vec()).await;
            assert!(
                matches!(outcome, Err(ProxyError::Malformed)),
                "{reply:?}: {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn http_connect_refuses_an_answer_that_never_ends_and_one_that_stops() {
        let endless = vec![b'a'; MAX_HTTP_HEAD * 2];
        assert!(matches!(
            answered(ProxyKind::Http, None, "h", endless).await,
            Err(ProxyError::Oversized)
        ));
        assert!(matches!(
            answered(ProxyKind::Http, None, "h", b"HTTP/1.1 200 OK\r\n".to_vec()).await,
            Err(ProxyError::Closed)
        ));
    }

    #[tokio::test]
    async fn a_target_or_credential_a_request_cannot_carry_is_refused_before_anything_is_sent() {
        let bad_hosts = ["", "a b", "a\r\nX: 1", "a/b", "u@h", "a:b", "[x]"];
        for host in bad_hosts {
            let (mut client, mut proxy) = duplex(PIPE);
            let outcome = negotiate(&mut client, ProxyKind::Http, None, host, 22).await;
            assert!(
                matches!(outcome, Err(ProxyError::InvalidTarget)),
                "{host:?}"
            );
            drop(client);
            let mut sent = Vec::new();
            proxy.read_to_end(&mut sent).await.expect("read");
            assert!(sent.is_empty(), "{host:?}");
        }
        let long = "a".repeat(MAX_TARGET_HOST + 1);
        let (mut client, _proxy) = duplex(PIPE);
        let outcome = negotiate(&mut client, ProxyKind::Socks5, None, &long, 22).await;
        assert!(matches!(outcome, Err(ProxyError::InvalidTarget)));
        for (username, password) in [("a:b", "x"), ("a\r\n", "x"), ("a", "x\ny")] {
            let (mut client, _proxy) = duplex(PIPE);
            let credentials = Some(ProxyCredentials { username, password });
            let outcome = negotiate(&mut client, ProxyKind::Http, credentials, "h", 22).await;
            assert!(
                matches!(outcome, Err(ProxyError::InvalidCredentials)),
                "{username:?}"
            );
        }
    }

    #[tokio::test]
    async fn socks4_sends_the_address_and_the_user_id() {
        let expect = b"\x04\x01\x00\x16\x0a\x00\x00\x07alice\x00";
        let reply = b"\x00\x5a\x00\x00\x00\x00\x00\x00SSH".to_vec();
        let (outcome, after) = run(
            ProxyKind::Socks4,
            Some(credentials()),
            "10.0.0.7",
            expect,
            reply,
        )
        .await;
        assert!(outcome.is_ok(), "{outcome:?}");
        assert_eq!(after, b"SSH");
    }

    #[tokio::test]
    async fn socks4a_leaves_the_name_to_the_proxy() {
        let expect = b"\x04\x01\x00\x16\x00\x00\x00\x01\x00srv.lab\x00";
        let reply = b"\x00\x5a\x00\x00\x00\x00\x00\x00".to_vec();
        let (outcome, _) = run(ProxyKind::Socks4a, None, "srv.lab", expect, reply).await;
        assert!(outcome.is_ok(), "{outcome:?}");
        // An address is sent as an address even to a 4a proxy.
        let expect = b"\x04\x01\x00\x16\x7f\x00\x00\x01\x00";
        let reply = b"\x00\x5a\x00\x00\x00\x00\x00\x00".to_vec();
        let (outcome, _) = run(ProxyKind::Socks4a, None, "127.0.0.1", expect, reply).await;
        assert!(outcome.is_ok(), "{outcome:?}");
    }

    #[tokio::test]
    async fn socks4_looks_a_name_up_here_and_cannot_name_ipv6() {
        let expect = b"\x04\x01\x00\x16\x7f\x00\x00\x01\x00";
        let reply = b"\x00\x5a\x00\x00\x00\x00\x00\x00".to_vec();
        let (outcome, _) = run(ProxyKind::Socks4, None, "localhost", expect, reply).await;
        assert!(outcome.is_ok(), "{outcome:?}");
        let (mut client, _proxy) = duplex(PIPE);
        let outcome = negotiate(&mut client, ProxyKind::Socks4a, None, "::1", 22).await;
        assert!(matches!(outcome, Err(ProxyError::UnsupportedAddress)));
    }

    #[tokio::test]
    async fn socks4_refusals_and_bad_answers() {
        let reply = |version: u8, status: u8| vec![version, status, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            answered(ProxyKind::Socks4, None, "10.0.0.1", reply(0, 0x5B)).await,
            Err(ProxyError::Refused(Refusal::General))
        ));
        for status in [0x5C, 0x5D] {
            assert!(matches!(
                answered(ProxyKind::Socks4, None, "10.0.0.1", reply(0, status)).await,
                Err(ProxyError::Refused(Refusal::Identity))
            ));
        }
        for (version, status) in [(4, 0x5A), (0, 0x00), (0, 0xFF)] {
            assert!(matches!(
                answered(ProxyKind::Socks4, None, "10.0.0.1", reply(version, status)).await,
                Err(ProxyError::Malformed)
            ));
        }
        assert!(matches!(
            answered(ProxyKind::Socks4, None, "10.0.0.1", vec![0, 0x5A, 0]).await,
            Err(ProxyError::Closed)
        ));
        let long = Some(ProxyCredentials {
            username: Box::leak("u".repeat(MAX_SOCKS4_USER + 1).into_boxed_str()),
            password: "",
        });
        assert!(matches!(
            answered(ProxyKind::Socks4, long, "10.0.0.1", Vec::new()).await,
            Err(ProxyError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn socks5_without_authentication_sends_the_name_for_the_proxy_to_resolve() {
        let (mut client, mut proxy) = duplex(PIPE);
        let server = tokio::spawn(async move {
            let mut greeting = [0_u8; 3];
            proxy.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting, [5, 1, 0]);
            proxy.write_all(&[5, 0]).await.expect("method");
            let mut request = vec![0_u8; 4 + 1 + 7 + 2];
            proxy.read_exact(&mut request).await.expect("request");
            assert_eq!(&request[..5], &[5, 1, 0, 3, 7]);
            assert_eq!(&request[5..12], b"srv.lab");
            assert_eq!(&request[12..], &[0x01, 0xBB]);
            // A bound domain name in the answer, then the far end's first bytes.
            proxy
                .write_all(&[5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 80])
                .await
                .expect("answer");
            proxy.write_all(b"SSH-2.0").await.expect("banner");
        });
        negotiate(&mut client, ProxyKind::Socks5, None, "srv.lab", 443)
            .await
            .expect("negotiated");
        let mut banner = [0_u8; 7];
        client.read_exact(&mut banner).await.expect("banner");
        assert_eq!(&banner, b"SSH-2.0");
        server.await.expect("proxy task");
    }

    #[tokio::test]
    async fn socks5_names_ipv4_and_ipv6_addresses() {
        let (mut client, mut proxy) = duplex(PIPE);
        let v6: Ipv6Addr = "2001:db8::5".parse().expect("address");
        let server = tokio::spawn(async move {
            let mut greeting = [0_u8; 3];
            proxy.read_exact(&mut greeting).await.expect("greeting");
            proxy.write_all(&[5, 0]).await.expect("method");
            let mut request = vec![0_u8; 4 + 16 + 2];
            proxy.read_exact(&mut request).await.expect("request");
            assert_eq!(&request[..4], &[5, 1, 0, 4]);
            assert_eq!(&request[4..20], &v6.octets());
            assert_eq!(&request[20..], &[0, 22]);
            proxy.write_all(&[5, 0, 0, 4]).await.expect("answer");
            proxy.write_all(&[0; 18]).await.expect("bound");
        });
        negotiate(&mut client, ProxyKind::Socks5, None, "2001:db8::5", 22)
            .await
            .expect("v6");
        server.await.expect("proxy task");
        let expect = b"\x05\x01\x00";
        let (outcome, _) = run(ProxyKind::Socks5, None, "192.0.2.9", expect, vec![5, 0xFF]).await;
        assert!(matches!(outcome, Err(ProxyError::AuthRequired)));
    }

    #[tokio::test]
    async fn socks5_username_and_password() {
        let (mut client, mut proxy) = duplex(PIPE);
        let server = tokio::spawn(async move {
            let mut greeting = [0_u8; 4];
            proxy.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting, [5, 2, 0, 2]);
            proxy.write_all(&[5, 2]).await.expect("method");
            let mut auth = vec![0_u8; 1 + 1 + 5 + 1 + 6];
            proxy.read_exact(&mut auth).await.expect("auth");
            assert_eq!(auth, b"\x01\x05alice\x06s3cret");
            proxy.write_all(&[1, 0]).await.expect("auth ok");
            let mut request = vec![0_u8; 10];
            proxy.read_exact(&mut request).await.expect("request");
            proxy
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .expect("answer");
        });
        negotiate(
            &mut client,
            ProxyKind::Socks5,
            Some(credentials()),
            "10.1.2.3",
            22,
        )
        .await
        .expect("negotiated");
        server.await.expect("proxy task");
    }

    #[tokio::test]
    async fn socks5_authentication_failures() {
        // The proxy wants a password and the profile has none.
        assert!(matches!(
            answered(ProxyKind::Socks5, None, "10.0.0.1", vec![5, 2]).await,
            Err(ProxyError::AuthRequired)
        ));
        // Refused, with credentials.
        assert!(matches!(
            answered(
                ProxyKind::Socks5,
                Some(credentials()),
                "10.0.0.1",
                vec![5, 2, 1, 1]
            )
            .await,
            Err(ProxyError::AuthRefused)
        ));
        assert!(matches!(
            answered(
                ProxyKind::Socks5,
                Some(credentials()),
                "10.0.0.1",
                vec![5, 0xFF]
            )
            .await,
            Err(ProxyError::NoAcceptableMethod)
        ));
        assert!(matches!(
            answered(
                ProxyKind::Socks5,
                Some(credentials()),
                "10.0.0.1",
                vec![5, 2, 2, 0]
            )
            .await,
            Err(ProxyError::Malformed)
        ));
        assert!(matches!(
            answered(ProxyKind::Socks5, None, "10.0.0.1", vec![5, 9]).await,
            Err(ProxyError::Malformed)
        ));
        let long = Some(ProxyCredentials {
            username: "u",
            password: Box::leak("p".repeat(MAX_SOCKS5_CREDENTIAL + 1).into_boxed_str()),
        });
        assert!(matches!(
            answered(ProxyKind::Socks5, long, "10.0.0.1", Vec::new()).await,
            Err(ProxyError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn socks5_refusals_and_malformed_answers() {
        for (code, expected) in [
            (1, Refusal::General),
            (2, Refusal::NotAllowed),
            (3, Refusal::NetworkUnreachable),
            (4, Refusal::HostUnreachable),
            (5, Refusal::ConnectionRefused),
            (6, Refusal::TtlExpired),
            (7, Refusal::CommandUnsupported),
            (8, Refusal::AddressUnsupported),
            (9, Refusal::Unknown),
        ] {
            // The method answer, then the refusal; the fake reads both asks at once.
            let reply = vec![5, 0, 5, code, 0, 1, 0, 0, 0, 0, 0, 0];
            let outcome = answered(ProxyKind::Socks5, None, "10.0.0.1", reply).await;
            assert!(
                matches!(outcome, Err(ProxyError::Refused(found)) if found == expected),
                "{code}: {outcome:?}"
            );
        }
        for bad in [
            vec![5, 0, 4, 0, 0, 1],
            vec![5, 0, 5, 0, 1, 1],
            vec![5, 0, 5, 0, 0, 9, 0, 0, 0, 0, 0, 0],
        ] {
            let outcome = answered(ProxyKind::Socks5, None, "10.0.0.1", bad).await;
            assert!(matches!(outcome, Err(ProxyError::Malformed)), "{outcome:?}");
        }
        // Cut short in the middle of the bound address.
        let outcome = answered(
            ProxyKind::Socks5,
            None,
            "10.0.0.1",
            vec![5, 0, 5, 0, 0, 1, 0, 0],
        )
        .await;
        assert!(matches!(outcome, Err(ProxyError::Closed)));
    }

    #[tokio::test]
    async fn connect_through_reports_a_proxy_that_is_down_and_one_that_stays_silent() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        let silent = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(stream);
        });
        let outcome = connect_through(
            ProxyKind::Socks5,
            "127.0.0.1",
            port,
            None,
            "srv.lab",
            22,
            SHORT,
        )
        .await;
        assert!(matches!(outcome, Err(ProxyError::Timeout)), "{outcome:?}");
        silent.abort();
        // Joined, so that the listener is gone before the port is dialled again.
        let _ = silent.await;
        let outcome = connect_through(
            ProxyKind::Http,
            "127.0.0.1",
            port,
            None,
            "srv.lab",
            22,
            SHORT,
        )
        .await;
        assert!(
            matches!(outcome, Err(ProxyError::Connect(_))),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn connect_through_hands_back_the_tunnel() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        let proxy = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut greeting = [0_u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            stream.write_all(&[5, 0]).await.expect("method");
            let mut request = [0_u8; 4 + 1 + 3 + 2];
            stream.read_exact(&mut request).await.expect("request");
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .expect("answer");
            stream.write_all(b"hello").await.expect("tunnel");
        });
        let mut tunnel = connect_through(
            ProxyKind::Socks5,
            "127.0.0.1",
            port,
            None,
            "abc",
            22,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
        .expect("tunnel");
        let mut hello = [0_u8; 5];
        tunnel.read_exact(&mut hello).await.expect("hello");
        assert_eq!(&hello, b"hello");
        proxy.await.expect("proxy task");
    }
}
