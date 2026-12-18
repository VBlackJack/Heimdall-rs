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

//! The hand-built TLS probes shared by the TLS auditor and the `SecNumCloud` audit, as the C#
//! `TlsHelloProbe`: a hello is sent in the exact shape wanted, so a version or a suite this
//! computer's TLS stack refuses to offer can still be asked for, and what the server
//! answers is read without finishing any handshake. Every connection goes through
//! [`connect_routed`], so with a gateway a probe is a channel it opens, never a connection
//! from this computer.

use std::io::ErrorKind;
use std::time::Duration;

use heimdall_app::net_tools::connect_routed;
use heimdall_core::tools::legacy_tls::{ChoiceReader, LegacyTlsError, MAX_RECORD_LEN};
use heimdall_core::tools::tls_audit::{
    self, HelloOutcome, TlsProtocol, WEAK_CIPHER_SUITES, WeakHello, WeakProbeResult, WeakStep,
};
use heimdall_ssh::socks::Opener;
use heimdall_ssh::tool_route::ToolGateway;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The bytes read of a server's first answer.
const FIRST_ANSWER_BYTES: usize = 4096;
/// The bytes read of a server's whole first flight, up to its certificate.
const FLIGHT_BYTES: usize = 16_384;
/// The length of a TLS record header.
const RECORD_HEADER_BYTES: usize = 5;
/// The content types of a TLS record: change cipher spec, alert, handshake, application data.
const TLS_CONTENT_TYPES: [u8; 4] = [20, 21, 22, 23];
/// The major version of every TLS record.
const TLS_MAJOR_VERSION: u8 = 3;
/// The bytes read at a time while a `ServerHello` is awaited.
const READ_CHUNK_BYTES: usize = 2048;

/// The suites offered when only an old version is under test (SSL 3.0, TLS 1.0, TLS 1.1):
/// what a server of that era accepts, so a refusal means the version and not the suites. As
/// the C# `TlsHelloProbe.VersionProbeSuites`.
pub const LEGACY_VERSION_SUITES: [u16; 12] = [
    0xC014, 0xC013, 0xC00A, 0xC009, // ECDHE with AES-CBC
    0x0039, 0x0033, // DHE-RSA with AES-CBC
    0x0035, 0x002F, // RSA with AES-CBC
    0x000A, 0x0016, // 3DES
    0x0005, 0x0004, // RC4
];

/// The suites offered to test TLS 1.2: the 16 of the cipher loop, then the two ChaCha ones, so
/// that a server that speaks nothing else is still seen speaking TLS 1.2.
pub const TLS12_VERSION_SUITES: [u16; 18] = [
    0xC030, 0xC02F, 0xC02C, 0xC02B, 0x009F, 0x009E, 0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F,
    0xC028, 0xC027, 0xC014, 0xC013, 0xCCA8, 0xCCA9,
];

/// The suites offered to test TLS 1.3, and the two TLS 1.2 ECDHE ones a fallback may take.
pub const TLS13_VERSION_SUITES: [u16; 5] = [0x1301, 0x1302, 0x1303, 0xC02F, 0xC030];

/// The suites a version probe offers.
#[must_use]
pub fn version_probe_suites(protocol: TlsProtocol) -> &'static [u16] {
    match protocol {
        TlsProtocol::Ssl3 | TlsProtocol::Tls10 | TlsProtocol::Tls11 => &LEGACY_VERSION_SUITES,
        TlsProtocol::Tls12 => &TLS12_VERSION_SUITES,
        TlsProtocol::Tls13 => &TLS13_VERSION_SUITES,
    }
}

/// What came of one connection, one hello and one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exchange {
    /// The server answered with these bytes.
    Answer(Vec<u8>),
    /// The server closed the connection without a byte.
    Eof,
    /// The connection was reset or broken right after the hello.
    Reset,
    /// The connection was made and the server stayed silent until the timeout.
    TimedOut,
    /// The server refused the connection: the host is there, nothing listens.
    Refused(String),
    /// The connection could not be made or written to, for this reason.
    Failed(String),
}

/// Whether `kind` is a connection torn down by the other side.
fn is_reset(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
    )
}

/// `error` of a connection already made, as what the server did.
fn broken(error: &std::io::Error) -> Exchange {
    if is_reset(error.kind()) {
        Exchange::Reset
    } else {
        Exchange::Failed(error.to_string())
    }
}

/// Connects to (host, port) and sends `packet`; the connection, or why there is none.
async fn open_and_send<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    port: u16,
    packet: &[u8],
    timeout: Duration,
) -> Result<tokio::net::TcpStream, Exchange> {
    let mut stream = match connect_routed(gateway, host, port, timeout).await {
        Ok(stream) => stream,
        Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
            return Err(Exchange::Refused(error.to_string()));
        }
        Err(error) => return Err(Exchange::Failed(error.to_string())),
    };
    // Both the timeout and the write itself can fail; a failed send is never a successful one.
    match tokio::time::timeout(timeout, stream.write_all(packet)).await {
        Ok(Ok(())) => Ok(stream),
        Ok(Err(error)) => Err(broken(&error)),
        Err(error) => Err(Exchange::Failed(error.to_string())),
    }
}

/// Connects to (host, port), sends `packet` and reads the server's first answer.
pub async fn exchange<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    port: u16,
    packet: &[u8],
    timeout: Duration,
) -> Exchange {
    let mut stream = match open_and_send(gateway, host, port, packet, timeout).await {
        Ok(stream) => stream,
        Err(done) => return done,
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; FIRST_ANSWER_BYTES];
    let first = match tokio::time::timeout(timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        Ok(Ok(_)) => return Exchange::Eof,
        Ok(Err(error)) => return broken(&error),
        Err(_) => return Exchange::TimedOut,
    };
    buf.truncate(first);
    // A TLS answer is judged on its first record, whole: a server may send it in several
    // writes, and a hello cut short must never read as a refusal.
    // A record that declares more than a record can hold is not read as a refusal either.
    if is_oversized_record(&buf) {
        return Exchange::TimedOut;
    }
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    while let Some(missing) = missing_record_bytes(&buf) {
        let want = missing.min(READ_CHUNK_BYTES);
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, stream.read(&mut chunk[..want])).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            // Fewer bytes than the record declares arrived: nothing can be said of it.
            Ok(Ok(_)) | Err(_) => return Exchange::TimedOut,
            Ok(Err(error)) => return broken(&error),
        }
    }
    Exchange::Answer(buf)
}

/// How many bytes of the first TLS record `answer` still lacks, when it is one and not whole.
/// Bytes that do not start a TLS record, or a record longer than a TLS record can be, are
/// left to the reader of the answer.
fn missing_record_bytes(answer: &[u8]) -> Option<usize> {
    let is_record = answer
        .first()
        .is_some_and(|kind| TLS_CONTENT_TYPES.contains(kind))
        && answer
            .get(1)
            .is_none_or(|major| *major == TLS_MAJOR_VERSION);
    if !is_record {
        return None;
    }
    let Some(header) = answer.get(..RECORD_HEADER_BYTES) else {
        return Some(RECORD_HEADER_BYTES - answer.len());
    };
    let declared = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if declared > MAX_RECORD_LEN {
        return None;
    }
    (RECORD_HEADER_BYTES + declared)
        .checked_sub(answer.len())
        .filter(|missing| *missing > 0)
}

/// Whether `answer` starts an alert or a handshake record declaring more than a TLS record
/// can hold.
fn is_oversized_record(answer: &[u8]) -> bool {
    matches!(answer.first(), Some(0x15 | 0x16))
        && answer.get(1) == Some(&TLS_MAJOR_VERSION)
        && answer.get(3..RECORD_HEADER_BYTES).is_some_and(|length| {
            usize::from(u16::from_be_bytes([length[0], length[1]])) > MAX_RECORD_LEN
        })
}

/// The suite a server chose, read from `answer` with the bounded reader of the legacy TLS
/// module; `None` when the answer holds no `ServerHello`.
#[must_use]
pub fn chosen_suite(answer: &[u8]) -> Option<u16> {
    match ChoiceReader::new().feed(answer) {
        Ok(Some(choice)) => Some(choice.cipher_suite),
        Ok(None) | Err(_) => None,
    }
}

/// Probes a TLS endpoint reading a larger flight to locate the server certificate.
///
/// # Errors
///
/// The connection or the write failed.
pub async fn probe_handshake_flight<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    port: u16,
    packet: &[u8],
    timeout: Duration,
) -> Result<Option<Vec<u8>>, String> {
    let mut stream = match open_and_send(gateway, host, port, packet, timeout).await {
        Ok(stream) => stream,
        Err(Exchange::Refused(error) | Exchange::Failed(error)) => return Err(error),
        Err(_) => return Err(ErrorKind::ConnectionReset.to_string()),
    };

    let mut buf = vec![0u8; FLIGHT_BYTES];
    let mut total_read = 0;
    let deadline = tokio::time::Instant::now() + timeout;

    while total_read < buf.len() && tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, stream.read(&mut buf[total_read..])).await {
            Ok(Ok(n)) if n > 0 => {
                total_read += n;
                if tls_audit::extract_certificate_from_handshake(&buf[..total_read]).is_some() {
                    break;
                }
            }
            _ => break,
        }
    }

    if total_read > 0 {
        buf.truncate(total_read);
        Ok(Some(buf))
    } else {
        Ok(None)
    }
}

/// What one probe of a hello found, and why the host could not be reached when it could not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloProbe {
    /// What the server answered.
    pub outcome: HelloOutcome,
    /// The connection failure, when the host was not reached at all.
    pub error: Option<String>,
    /// The bytes the server answered, when it did.
    pub answer: Option<Vec<u8>>,
}

impl HelloProbe {
    /// Whether the host was reached: a connection was made, whatever it answered.
    #[must_use]
    pub fn reached(&self) -> bool {
        self.error.is_none()
    }
}

/// Sends a hello of `protocol` offering `suites` and reads what the server makes of it.
pub async fn probe_hello<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    port: u16,
    protocol: TlsProtocol,
    suites: &[u16],
    timeout: Duration,
) -> HelloProbe {
    let hello = tls_audit::build_client_hello(protocol, host, suites);
    let mut answer = None;
    let (outcome, error) = match exchange(gateway, host, port, &hello, timeout).await {
        Exchange::Answer(bytes) => {
            let outcome = tls_audit::outcome_of_answer(&bytes, protocol);
            answer = Some(bytes);
            (outcome, None)
        }
        Exchange::Eof => (HelloOutcome::Closed, None),
        Exchange::Reset => (HelloOutcome::Reset, None),
        Exchange::TimedOut => (HelloOutcome::Unread, None),
        Exchange::Refused(error) | Exchange::Failed(error) => (HelloOutcome::Unread, Some(error)),
    };
    HelloProbe {
        outcome,
        error,
        answer,
    }
}

/// Offers `suites` at `protocol` and reads the suite the server chooses, with the bounded
/// reader of the legacy TLS module: a `ServerHello` is all that is read.
async fn probe_choice<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    port: u16,
    protocol: TlsProtocol,
    suites: &[u16],
    timeout: Duration,
) -> WeakHello {
    let hello = tls_audit::build_client_hello(protocol, host, suites);
    let Ok(mut stream) = open_and_send(gateway, host, port, &hello, timeout).await else {
        return WeakHello::Unread;
    };
    let mut reader = ChoiceReader::new();
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let n = match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            Ok(Ok(_)) => return WeakHello::Gone,
            Ok(Err(error)) if is_reset(error.kind()) => return WeakHello::Gone,
            Ok(Err(_)) | Err(_) => return WeakHello::Unread,
        };
        match reader.feed(&chunk[..n]) {
            Ok(Some(choice)) if choice.version_code == protocol.version_code() => {
                return WeakHello::Chose(choice.cipher_suite);
            }
            // Another version than offered: a refusal of what was asked.
            Ok(Some(_)) | Err(LegacyTlsError::Alert(_) | LegacyTlsError::Closed) => {
                return WeakHello::Refused;
            }
            Ok(None) => {}
            Err(_) => return WeakHello::Unread,
        }
    }
}

/// Probes the weak suites against a server at `protocol` with repeated multi-suite offers, as
/// the C# `ProbeWeakCipherSuitesAsync`: what the server chooses is taken out of the offer and
/// the rest offered again, until it refuses (complete) or cannot be read (not complete).
/// At most one connection per suite of the list.
pub async fn probe_weak_suites<O: Opener>(
    gateway: Option<&ToolGateway<O>>,
    host: &str,
    port: u16,
    protocol: TlsProtocol,
    timeout: Duration,
) -> WeakProbeResult {
    let mut remaining: Vec<u16> = WEAK_CIPHER_SUITES.iter().map(|suite| suite.id).collect();
    let mut accepted = Vec::new();
    while !remaining.is_empty() {
        let hello = probe_choice(gateway, host, port, protocol, &remaining, timeout).await;
        match tls_audit::weak_probe_step(hello, &remaining) {
            WeakStep::Accepted(suite) => {
                remaining.retain(|id| *id != suite);
                accepted.push(suite);
            }
            WeakStep::Complete => {
                return WeakProbeResult {
                    accepted,
                    completed: true,
                };
            }
            WeakStep::Incomplete => {
                return WeakProbeResult {
                    accepted,
                    completed: false,
                };
            }
        }
    }
    WeakProbeResult {
        accepted,
        completed: true,
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::super::route_bar::doubles::{Loopback, Refusing, bait};
    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);
    const TLS12: u16 = 0x0303;
    /// A whole alert record: handshake failure.
    const ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

    /// A `ServerHello` record of `version` choosing `suite`.
    fn server_hello(version: u16, suite: u16) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend([0x5A; 32]);
        body.push(0);
        body.extend(suite.to_be_bytes());
        body.push(0);
        let mut message = vec![0x02, 0, 0, u8::try_from(body.len()).expect("short")];
        message.extend(body);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend(u16::try_from(message.len()).expect("short").to_be_bytes());
        record.extend(message);
        record
    }

    /// The cipher suites a hello offers, read back from its record.
    fn offered_suites(hello: &[u8]) -> Vec<u16> {
        // record header 5, handshake header 4, version 2, random 32, session id length 1.
        let at = 5 + 4 + 2 + 32;
        let session = usize::from(hello[at]);
        let at = at + 1 + session;
        let len = usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
        hello[at + 2..at + 2 + len]
            .chunks(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect()
    }

    /// A server accepting the first of `accepts` it is offered, then an alert once none is.
    async fn weak_server(accepts: Vec<u16>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut hello = vec![0u8; 4096];
                let n = socket.read(&mut hello).await.unwrap_or(0);
                let offered = offered_suites(&hello[..n]);
                let answer = accepts
                    .iter()
                    .find(|suite| offered.contains(suite))
                    .map_or_else(
                        || vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
                        |suite| server_hello(TLS12, *suite),
                    );
                let _ = socket.write_all(&answer).await;
            }
        });
        address
    }

    #[tokio::test]
    async fn a_probe_goes_over_the_channel_and_reads_what_the_server_says() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut hello = [0_u8; 16];
            let _ = socket.read(&mut hello).await;
            socket.write_all(&ALERT).await.expect("write");
        });
        let gateway = ToolGateway::over(Loopback(address), 4);
        let answered = exchange(Some(&gateway), "tls.internal", 443, &[1, 2, 3], TIMEOUT).await;
        assert_eq!(answered, Exchange::Answer(ALERT.to_vec()));
    }

    /// A server sending `parts` one write after the other, with a pause between.
    async fn piecewise(parts: Vec<Vec<u8>>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut hello = vec![0u8; 4096];
                let _ = socket.read(&mut hello).await;
                for part in &parts {
                    let _ = socket.write_all(part).await;
                    let _ = socket.flush().await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        });
        address
    }

    #[tokio::test]
    async fn a_server_hello_sent_in_two_writes_is_read_whole() {
        let hello = server_hello(TLS12, 0xC02F);
        let (head, tail) = hello.split_at(3);
        let address = piecewise(vec![head.to_vec(), tail.to_vec()]).await;
        let gateway = ToolGateway::over(Loopback(address), 4);
        let probe = probe_hello(
            Some(&gateway),
            "lab.internal",
            443,
            TlsProtocol::Tls12,
            &TLS12_VERSION_SUITES,
            TIMEOUT,
        )
        .await;
        assert_eq!(probe.outcome, HelloOutcome::Accepted);
        assert_eq!(chosen_suite(&probe.answer.expect("answer")), Some(0xC02F));
    }

    #[tokio::test]
    async fn a_hello_cut_short_is_unread_and_never_a_refusal() {
        let hello = server_hello(TLS12, 0xC02F);
        let address = piecewise(vec![hello[..hello.len() - 4].to_vec()]).await;
        let gateway = ToolGateway::over(Loopback(address), 4);
        let probe = probe_hello(
            Some(&gateway),
            "lab.internal",
            443,
            TlsProtocol::Tls12,
            &TLS12_VERSION_SUITES,
            Duration::from_millis(800),
        )
        .await;
        assert_eq!(probe.outcome, HelloOutcome::Unread);
        assert_eq!(
            tls_audit::classify_outcome(probe.outcome, true),
            heimdall_core::tools::tls_audit::TlsProbeStatus::NotTested
        );
    }

    #[test]
    fn only_a_tls_record_is_waited_for() {
        assert_eq!(missing_record_bytes(b"SSH-2.0-x\r\n"), None);
        assert_eq!(missing_record_bytes(&ALERT), None);
        assert_eq!(missing_record_bytes(&ALERT[..3]), Some(2));
        assert_eq!(missing_record_bytes(&ALERT[..6]), Some(1));
        assert_eq!(
            missing_record_bytes(&[0x16, 0x03, 0x03, 0xFF, 0xFF, 0]),
            None
        );
        // ...but a record declaring more than a record can hold is never taken for a refusal.
        assert!(is_oversized_record(&[0x16, 0x03, 0x03, 0xFF, 0xFF, 0]));
        assert!(is_oversized_record(&[0x15, 0x03, 0x03, 0xFF, 0xFF]));
        assert!(!is_oversized_record(&ALERT));
        assert!(!is_oversized_record(b"SSH-2.0-OpenSSH_9.6\r\n"));
    }

    #[tokio::test]
    async fn an_oversized_alert_is_unread_and_never_a_refusal() {
        let address = piecewise(vec![vec![0x15, 0x03, 0x03, 0xFF, 0xFF, 0x02, 0x28]]).await;
        let gateway = ToolGateway::over(Loopback(address), 4);
        let probe = probe_hello(
            Some(&gateway),
            "lab.internal",
            443,
            TlsProtocol::Tls12,
            &TLS12_VERSION_SUITES,
            TIMEOUT,
        )
        .await;
        assert_eq!(probe.outcome, HelloOutcome::Unread);
    }

    #[tokio::test]
    async fn a_refused_channel_is_an_error_and_never_a_direct_connection() {
        let (port, watch) = bait().await;
        let gateway = ToolGateway::over(Refusing, 4);
        assert!(matches!(
            exchange(Some(&gateway), "127.0.0.1", port, &[1], TIMEOUT).await,
            Exchange::Failed(_) | Exchange::Refused(_)
        ));
        assert!(
            probe_handshake_flight(Some(&gateway), "127.0.0.1", port, &[1], TIMEOUT)
                .await
                .is_err()
        );
        let probe = probe_hello(
            Some(&gateway),
            "127.0.0.1",
            port,
            TlsProtocol::Tls12,
            &TLS12_VERSION_SUITES,
            TIMEOUT,
        )
        .await;
        assert!(!probe.reached(), "a refused channel never reached the host");
        assert!(!watch.await.expect("watch"), "nothing connected from here");
    }

    #[tokio::test]
    async fn the_weak_probe_offers_again_until_the_server_refuses() {
        // A server that takes DES, then 3DES, then nothing more.
        let address = weak_server(vec![0x0009, 0x000A]).await;
        let gateway = ToolGateway::over(Loopback(address), 4);
        let result = probe_weak_suites(
            Some(&gateway),
            "lab.internal",
            443,
            TlsProtocol::Tls12,
            TIMEOUT,
        )
        .await;
        assert_eq!(result.accepted, vec![0x0009, 0x000A]);
        assert!(result.completed, "an alert ends the probe, completed");
    }

    #[tokio::test]
    async fn a_server_taking_no_weak_suite_completes_with_none() {
        let address = weak_server(Vec::new()).await;
        let gateway = ToolGateway::over(Loopback(address), 4);
        let result = probe_weak_suites(
            Some(&gateway),
            "lab.internal",
            443,
            TlsProtocol::Tls12,
            TIMEOUT,
        )
        .await;
        assert!(result.accepted.is_empty());
        assert!(result.completed);
    }

    #[tokio::test]
    async fn an_unreadable_answer_leaves_the_weak_probe_unfinished() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut hello = vec![0u8; 4096];
                let _ = socket.read(&mut hello).await;
                let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            }
        });
        let gateway = ToolGateway::over(Loopback(address), 4);
        let result = probe_weak_suites(
            Some(&gateway),
            "lab.internal",
            443,
            TlsProtocol::Tls12,
            TIMEOUT,
        )
        .await;
        assert!(result.accepted.is_empty());
        assert!(!result.completed, "no TLS answer proves nothing");
    }

    #[tokio::test]
    async fn a_closed_connection_is_gone_and_a_refused_port_is_a_reach() {
        // A server that reads the hello and closes: EOF, the host did answer.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut hello = vec![0u8; 4096];
                let _ = socket.read(&mut hello).await;
            }
        });
        let gateway = ToolGateway::over(Loopback(address), 4);
        let probe = probe_hello(
            Some(&gateway),
            "lab.internal",
            443,
            TlsProtocol::Tls10,
            &LEGACY_VERSION_SUITES,
            TIMEOUT,
        )
        .await;
        assert_eq!(probe.outcome, HelloOutcome::Closed);
        assert!(probe.reached());
    }

    #[test]
    fn each_version_has_its_own_suites() {
        assert!(version_probe_suites(TlsProtocol::Tls10).contains(&0xC014));
        assert!(version_probe_suites(TlsProtocol::Tls12).contains(&0xCCA8));
        assert!(version_probe_suites(TlsProtocol::Tls13).contains(&0x1301));
    }
}
