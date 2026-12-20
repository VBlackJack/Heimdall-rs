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

//! A port of this computer whose connections all go to one destination from an SSH gateway,
//! as `ssh -L` opens one: a program that can only dial a host and a port (the `WinRM` client
//! of `PowerShell`, for one) reaches through it what the gateway reaches.
//!
//! [`start`] listens on the loopback address, on a port the system picks, and [`start_on`] on
//! a port the user chose, for as long as the [`LocalForward`] returned lives: every connection
//! it carries ends with it. [`start_limited`] carries fewer clients at once, for a forward made
//! for one program alone, and [`start_preferred`] does too, on a profile's own port when it
//! can be had, else on one the system picks, as the C# `TunnelManager.AllocatePort`.
//!
//! A client that is not on the loopback address is refused, whatever the listener: only a
//! program of this computer goes the gateway's way.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::socks::Opener;

/// Clients carried at once: a `WinRM` session keeps two or three; more is refused, so a
/// program of this computer cannot open the gateway's way without bound.
pub const MAX_CLIENTS: usize = 16;

/// Wait after a failed accept, so a listener in trouble does not spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// A forward that runs until dropped.
#[derive(Debug)]
pub struct LocalForward {
    address: SocketAddr,
    connections: Arc<AtomicU64>,
    _stop: DropGuard,
}

impl LocalForward {
    /// Where the forward listens.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// How many clients the forward has taken since it started, for the tunnels panel's live
    /// "Connections" count, as the C# `TunnelSession.TotalConnections`. The counter lives as
    /// long as any clone of it, so a reader keeps its last value once the forward is dropped.
    #[must_use]
    pub fn connections(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.connections)
    }
}

/// Starts a forward on a port of the loopback address the system picks, each connection it
/// takes opened onward by `opener` to `host:port`.
///
/// # Errors
///
/// No port of the loopback address could be taken.
pub async fn start<O: Opener>(opener: Arc<O>, host: String, port: u16) -> io::Result<LocalForward> {
    start_on(opener, host, port, None).await
}

/// Starts a forward on port `local` of the loopback address, or on one the system picks when
/// `None`, each connection it takes opened onward by `opener` to `host:port`.
///
/// # Errors
///
/// The port could not be taken: see [`port_unavailable`].
pub async fn start_on<O: Opener>(
    opener: Arc<O>,
    host: String,
    port: u16,
    local: Option<u16>,
) -> io::Result<LocalForward> {
    listen(
        opener,
        (host, port),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        local,
        MAX_CLIENTS,
    )
    .await
}

/// Starts a forward as [`start_on`] does, on loopback address `address`: `127.0.0.1` or `::1`,
/// as a profile's local forward names it (the C# `SshLocalForwardSpec` keeps only those two).
///
/// # Errors
///
/// `address` is not a loopback address ([`io::ErrorKind::InvalidInput`]), or the port could
/// not be taken there: see [`port_unavailable`]. A system with no IPv6 loopback answers
/// [`io::ErrorKind::AddrNotAvailable`].
pub async fn start_on_address<O: Opener>(
    opener: Arc<O>,
    host: String,
    port: u16,
    address: IpAddr,
    local: Option<u16>,
) -> io::Result<LocalForward> {
    if !address.is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a forward listens on the loopback address only",
        ));
    }
    listen(opener, (host, port), address, local, MAX_CLIENTS).await
}

/// Starts a forward as [`start_on`] does, on `address`, an address of the loopback network
/// (`127.0.0.0/8`) other than `127.0.0.1` when given one: a web console's own, so that the
/// browser keeps each console's cookies and saved sign-in apart, as it scopes them by host.
///
/// # Errors
///
/// `address` is not a loopback address ([`io::ErrorKind::InvalidInput`]), or the port could
/// not be taken there: see [`port_unavailable`]. A system that has no such address (macOS
/// configures `127.0.0.1` alone) answers [`io::ErrorKind::AddrNotAvailable`].
pub async fn start_at<O: Opener>(
    opener: Arc<O>,
    host: String,
    port: u16,
    address: Ipv4Addr,
    local: Option<u16>,
) -> io::Result<LocalForward> {
    if !address.is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a forward listens on the loopback address only",
        ));
    }
    listen(
        opener,
        (host, port),
        IpAddr::V4(address),
        local,
        MAX_CLIENTS,
    )
    .await
}

/// Starts a forward as [`start`] does, carrying at most `limit` clients at once: a forward
/// made for one program takes no more than what that program opens.
///
/// # Errors
///
/// No port of the loopback address could be taken.
pub async fn start_limited<O: Opener>(
    opener: Arc<O>,
    host: String,
    port: u16,
    limit: usize,
) -> io::Result<LocalForward> {
    listen(
        opener,
        (host, port),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        limit,
    )
    .await
}

/// Starts a forward as [`start_limited`] does, on port `preferred` of the loopback address
/// when given and free, as the C# `TunnelManager.AllocatePort`: a port taken, or refused by
/// the system, is said in the log and one the system picks is taken instead, never a launch
/// refused for it.
///
/// # Errors
///
/// No port of the loopback address could be taken.
pub async fn start_preferred<O: Opener>(
    opener: Arc<O>,
    host: String,
    port: u16,
    preferred: Option<u16>,
    limit: usize,
) -> io::Result<LocalForward> {
    let destination = (host, port);
    if let Some(preferred) = preferred {
        match listen(
            Arc::clone(&opener),
            destination.clone(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some(preferred),
            limit,
        )
        .await
        {
            Ok(forward) => return Ok(forward),
            Err(error) if port_unavailable(&error) => log::info!(
                "the preferred local port {preferred} is held by another program; using one \
                 the system picks"
            ),
            Err(error) => log::warn!(
                "the preferred local port {preferred} could not be taken ({}); using one \
                 the system picks",
                crate::forward::log_text::io_kind(&error)
            ),
        }
    }
    listen(
        opener,
        destination,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        limit,
    )
    .await
}

/// Listens on port `local` of loopback address `address`, or on one the system picks,
/// carrying at most `limit` clients at once to `destination`.
async fn listen<O: Opener>(
    opener: Arc<O>,
    destination: (String, u16),
    address: IpAddr,
    local: Option<u16>,
    limit: usize,
) -> io::Result<LocalForward> {
    debug_assert!(address.is_loopback(), "a forward listens on loopback only");
    let listener = TcpListener::bind((address, local.unwrap_or(0))).await?;
    let address = listener.local_addr()?;
    let stop = CancellationToken::new();
    let connections = Arc::new(AtomicU64::new(0));
    tokio::spawn(serve(
        listener,
        opener,
        destination,
        limit,
        stop.clone(),
        Arc::clone(&connections),
    ));
    Ok(LocalForward {
        address,
        connections,
        _stop: stop.drop_guard(),
    })
}

/// Whether `error`, from [`start_on`], means the port is taken or not to be had: another
/// program listens there, or Windows keeps it for itself (an excluded range answers "access
/// denied").
#[must_use]
pub fn port_unavailable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
    )
}

/// Whether the client at `peer` may go the gateway's way: only from the loopback address.
fn admits(peer: SocketAddr) -> bool {
    peer.ip().is_loopback()
}

/// Takes clients on `listener` until `cancel`, each one carried both ways to `destination`,
/// at most `limit` at once.
async fn serve<O: Opener>(
    listener: TcpListener,
    opener: Arc<O>,
    destination: (String, u16),
    limit: usize,
    cancel: CancellationToken,
    connections: Arc<AtomicU64>,
) {
    let carried = Arc::new(AtomicUsize::new(0));
    loop {
        let accepted = tokio::select! {
            () = cancel.cancelled() => return,
            accepted = listener.accept() => accepted,
        };
        let (mut client, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                log::warn!(
                    "the local forward could not take a client: {}",
                    crate::forward::log_text::io_kind(&error)
                );
                tokio::time::sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        if !admits(peer) {
            log::warn!("the local forward refused a client: not on the loopback address");
            continue;
        }
        if carried.load(Ordering::Acquire) >= limit {
            log::warn!("the local forward refused a client: {limit} clients already");
            continue;
        }
        log::debug!("the local forward took a client");
        carried.fetch_add(1, Ordering::AcqRel);
        connections.fetch_add(1, Ordering::Relaxed);
        let opener = Arc::clone(&opener);
        let cancel = cancel.clone();
        let carried = Arc::clone(&carried);
        let (host, port) = destination.clone();
        tokio::spawn(async move {
            let carry = async {
                let mut onward = opener
                    .open(host, port)
                    .await
                    .map_err(|error| io::Error::other(error.to_string()))?;
                tokio::io::copy_bidirectional(&mut client, &mut onward).await
            };
            tokio::select! {
                () = cancel.cancelled() => {}
                result = carry => {
                    if let Err(error) = result {
                        log::debug!(
                            "a local forward client ended: {}",
                            crate::forward::log_text::io_kind(&error)
                        );
                    }
                }
            }
            carried.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::net::TcpStream;

    use super::*;
    use crate::error::ConnectError;

    /// Opens onward into pipes whose other ends the test holds; says where it was asked to go.
    #[derive(Default)]
    struct FakeGateway {
        asked: Mutex<Vec<(String, u16)>>,
        far: Mutex<Vec<DuplexStream>>,
        refuse: bool,
    }

    impl Opener for FakeGateway {
        type Stream = DuplexStream;

        fn open(
            &self,
            host: String,
            port: u16,
        ) -> impl Future<Output = Result<DuplexStream, ConnectError>> + Send {
            self.asked.lock().expect("asked").push((host.clone(), port));
            let result = if self.refuse {
                Err(ConnectError::JumpRefused { host, port })
            } else {
                let (near, far) = tokio::io::duplex(1024);
                self.far.lock().expect("far").push(far);
                Ok(near)
            };
            async move { result }
        }
    }

    /// The far end of the oldest connection onward not taken yet, once opened.
    async fn far(gateway: &FakeGateway) -> DuplexStream {
        loop {
            if let Some(far) = {
                let mut far = gateway.far.lock().expect("far");
                (!far.is_empty()).then(|| far.remove(0))
            } {
                return far;
            }
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_forward_never_listens_beyond_the_loopback_network() {
        for address in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(192, 0, 2, 1)] {
            let refused = start_at(
                Arc::new(FakeGateway::default()),
                "ilo.lab".to_owned(),
                443,
                address,
                None,
            )
            .await
            .expect_err("refused");
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{address}");
        }
        let forward = start_at(
            Arc::new(FakeGateway::default()),
            "ilo.lab".to_owned(),
            443,
            Ipv4Addr::LOCALHOST,
            None,
        )
        .await
        .expect("start");
        assert_eq!(forward.address().ip(), Ipv4Addr::LOCALHOST);
    }

    #[tokio::test]
    async fn a_forward_on_a_loopback_address_listens_there_and_never_beyond() {
        for address in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        ] {
            let refused = start_on_address(
                Arc::new(FakeGateway::default()),
                "db.lab".to_owned(),
                5432,
                address,
                None,
            )
            .await
            .expect_err("refused");
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{address}");
        }
        let v4 = start_on_address(
            Arc::new(FakeGateway::default()),
            "db.lab".to_owned(),
            5432,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            None,
        )
        .await
        .expect("start");
        assert_eq!(v4.address().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        // A machine with no IPv6 loopback has nothing to listen on: the rule is proven above.
        if TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0))
            .await
            .is_err()
        {
            return;
        }
        let gateway = Arc::new(FakeGateway::default());
        let v6 = start_on_address(
            Arc::clone(&gateway),
            "db.lab".to_owned(),
            5432,
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            None,
        )
        .await
        .expect("start on ::1");
        assert_eq!(v6.address().ip(), IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        let mut client = TcpStream::connect(v6.address()).await.expect("connects");
        client.write_all(b"ping").await.expect("write");
        let mut far_end = far(&gateway).await;
        let mut read = [0; 4];
        far_end.read_exact(&mut read).await.expect("read");
        assert_eq!(&read, b"ping");
    }

    #[tokio::test]
    async fn it_listens_on_the_loopback_on_a_port_the_system_picks() {
        let forward = start(Arc::new(FakeGateway::default()), "dc.lab".to_owned(), 5985)
            .await
            .expect("start");
        assert!(forward.address().ip().is_loopback());
        assert_ne!(forward.address().port(), 0);
    }

    /// How many freed ports the test tries: another test running beside it can take the port
    /// between its probe and the forward's own bind.
    const PORT_TRIES: usize = 5;

    #[tokio::test]
    async fn a_port_chosen_is_listened_on_and_a_taken_one_is_said_unavailable() {
        // A port the system has just freed, chosen as a user would choose one; another one if
        // a parallel test took it first.
        let mut started = None;
        for _ in 0..PORT_TRIES {
            let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("probe")
                .local_addr()
                .expect("address")
                .port();
            match start_on(
                Arc::new(FakeGateway::default()),
                "dc.lab".to_owned(),
                80,
                Some(free),
            )
            .await
            {
                Ok(forward) => {
                    started = Some((free, forward));
                    break;
                }
                Err(error) if port_unavailable(&error) => {}
                Err(error) => panic!("start on the port chosen: {error:?}"),
            }
        }
        let (free, forward) = started.expect("a freed port taken by this test");
        assert_eq!(
            forward.address(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, free))
        );

        let taken = start_on(
            Arc::new(FakeGateway::default()),
            "dc.lab".to_owned(),
            80,
            Some(free),
        )
        .await
        .expect_err("the port is the first forward's");
        assert!(port_unavailable(&taken), "{taken:?}");
        assert!(!port_unavailable(&io::Error::other("something else")));
    }

    #[tokio::test]
    async fn each_client_reaches_the_one_destination_both_ways() {
        let gateway = Arc::new(FakeGateway::default());
        let forward = start(Arc::clone(&gateway), "dc.lab".to_owned(), 5985)
            .await
            .expect("start");
        let mut first = TcpStream::connect(forward.address()).await.expect("first");
        let mut second = TcpStream::connect(forward.address()).await.expect("second");
        first.write_all(b"one").await.expect("write");
        let mut far_first = far(&gateway).await;
        let mut read = [0; 3];
        far_first.read_exact(&mut read).await.expect("read");
        assert_eq!(&read, b"one");
        far_first.write_all(b"back").await.expect("write back");
        let mut back = [0; 4];
        first.read_exact(&mut back).await.expect("read back");
        assert_eq!(&back, b"back");
        second.write_all(b"two").await.expect("write");
        let mut far_second = far(&gateway).await;
        far_second.read_exact(&mut read).await.expect("read");
        assert_eq!(&read, b"two");
        assert_eq!(
            *gateway.asked.lock().expect("asked"),
            [("dc.lab".to_owned(), 5985), ("dc.lab".to_owned(), 5985)]
        );
        // Both clients were taken: the live count a tunnels panel shows.
        assert_eq!(forward.connections().load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn a_client_the_gateway_cannot_carry_is_closed() {
        let gateway = Arc::new(FakeGateway {
            refuse: true,
            ..FakeGateway::default()
        });
        let forward = start(gateway, "dc.lab".to_owned(), 5985)
            .await
            .expect("start");
        let mut client = TcpStream::connect(forward.address())
            .await
            .expect("connect");
        let mut read = [0; 1];
        let closed = client.read(&mut read).await;
        assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
    }

    #[tokio::test]
    async fn once_dropped_it_takes_no_client_and_ends_those_it_carried() {
        let gateway = Arc::new(FakeGateway::default());
        let forward = start(Arc::clone(&gateway), "dc.lab".to_owned(), 5985)
            .await
            .expect("start");
        let address = forward.address();
        let mut client = TcpStream::connect(address).await.expect("connect");
        client.write_all(b"x").await.expect("write");
        let _far = far(&gateway).await;
        drop(forward);
        let mut read = [0; 1];
        let ended = tokio::time::timeout(Duration::from_secs(5), client.read(&mut read))
            .await
            .expect("ended in time");
        assert!(matches!(ended, Ok(0) | Err(_)), "{ended:?}");
        // The listener is gone with it: a new client is refused, or closed at once.
        tokio::task::yield_now().await;
        if let Ok(mut late) = TcpStream::connect(address).await {
            let late = tokio::time::timeout(Duration::from_secs(5), late.read(&mut read))
                .await
                .expect("closed in time");
            assert!(matches!(late, Ok(0) | Err(_)), "{late:?}");
        }
    }

    #[test]
    fn only_a_client_on_the_loopback_address_is_admitted() {
        for (peer, admitted) in [
            ("127.0.0.1:50000", true),
            ("127.8.9.10:50000", true),
            ("[::1]:50000", true),
            ("192.0.2.7:50000", false),
            ("10.0.0.1:50000", false),
            ("[2001:db8::7]:50000", false),
        ] {
            let peer: SocketAddr = peer.parse().expect("address");
            assert_eq!(admits(peer), admitted, "{peer}");
        }
    }

    #[tokio::test]
    async fn a_limited_forward_carries_no_more_than_its_limit() {
        let gateway = Arc::new(FakeGateway::default());
        let forward = start_limited(Arc::clone(&gateway), "web.lab".to_owned(), 22, 1)
            .await
            .expect("start");
        assert!(forward.address().ip().is_loopback());
        let mut first = TcpStream::connect(forward.address()).await.expect("first");
        first.write_all(b"x").await.expect("write");
        let _far = far(&gateway).await;
        let mut second = TcpStream::connect(forward.address()).await.expect("second");
        let mut read = [0; 1];
        let refused = tokio::time::timeout(Duration::from_secs(5), second.read(&mut read))
            .await
            .expect("closed in time");
        assert!(matches!(refused, Ok(0) | Err(_)), "{refused:?}");
        assert_eq!(gateway.asked.lock().expect("asked").len(), 1);
    }

    /// A port the system has just freed, chosen as a user would choose one.
    async fn free_port() -> u16 {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("probe")
            .local_addr()
            .expect("address")
            .port()
    }

    /// Whether a forward of `limit` 1 carries its first client and refuses a second.
    async fn carries_one_client_only(forward: &LocalForward, gateway: &FakeGateway) {
        let mut first = TcpStream::connect(forward.address()).await.expect("first");
        first.write_all(b"x").await.expect("write");
        let _far = far(gateway).await;
        let mut second = TcpStream::connect(forward.address()).await.expect("second");
        let mut read = [0; 1];
        let refused = tokio::time::timeout(Duration::from_secs(5), second.read(&mut read))
            .await
            .expect("closed in time");
        assert!(matches!(refused, Ok(0) | Err(_)), "{refused:?}");
        assert_eq!(gateway.asked.lock().expect("asked").len(), 1);
    }

    #[tokio::test]
    async fn a_preferred_port_that_is_free_is_the_one_listened_on() {
        let free = free_port().await;
        let gateway = Arc::new(FakeGateway::default());
        let forward = start_preferred(
            Arc::clone(&gateway),
            "web.lab".to_owned(),
            22,
            Some(free),
            1,
        )
        .await
        .expect("start");
        assert_eq!(
            forward.address(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, free)),
            "on the loopback address, on the port preferred"
        );
        carries_one_client_only(&forward, &gateway).await;
    }

    #[tokio::test]
    async fn no_preferred_port_takes_one_the_system_picks() {
        let forward = start_preferred(
            Arc::new(FakeGateway::default()),
            "dc.lab".to_owned(),
            5985,
            None,
            MAX_CLIENTS,
        )
        .await
        .expect("start");
        assert!(forward.address().ip().is_loopback());
        assert_ne!(forward.address().port(), 0);
    }

    /// Records what is logged, for the fallback's line.
    struct Recorder;

    static RECORDED: Mutex<Vec<String>> = Mutex::new(Vec::new());

    impl log::Log for Recorder {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }

        fn log(&self, record: &log::Record<'_>) {
            RECORDED.lock().expect("recorded").push(format!(
                "{} {}",
                record.level(),
                record.args()
            ));
        }

        fn flush(&self) {}
    }

    static RECORDER: Recorder = Recorder;

    #[tokio::test]
    async fn a_preferred_port_held_elsewhere_falls_back_to_one_the_system_picks_and_says_so() {
        // The only test of this binary that sets a logger.
        let recording = log::set_logger(&RECORDER).is_ok();
        if recording {
            log::set_max_level(log::LevelFilter::Info);
        }
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("held");
        let taken = held.local_addr().expect("address").port();
        let gateway = Arc::new(FakeGateway::default());
        let forward = start_preferred(
            Arc::clone(&gateway),
            "web.lab".to_owned(),
            22,
            Some(taken),
            1,
        )
        .await
        .expect("fell back, not refused");
        assert!(forward.address().ip().is_loopback());
        assert_ne!(forward.address().port(), taken, "not the port held");
        assert_ne!(forward.address().port(), 0);
        assert!(recording, "the logger is this test's");
        let recorded = RECORDED.lock().expect("recorded").clone();
        assert!(
            recorded.iter().any(|line| line.starts_with("INFO")
                && line.contains(&format!("preferred local port {taken} is held"))),
            "{recorded:?}"
        );
        // The limit holds on the port it fell back to.
        carries_one_client_only(&forward, &gateway).await;
        drop(held);
    }

    #[tokio::test]
    async fn clients_beyond_the_limit_are_refused() {
        let gateway = Arc::new(FakeGateway::default());
        let forward = start(Arc::clone(&gateway), "dc.lab".to_owned(), 5985)
            .await
            .expect("start");
        let (mut held, mut clients) = (Vec::new(), Vec::new());
        for _ in 0..MAX_CLIENTS {
            let mut client = TcpStream::connect(forward.address())
                .await
                .expect("connect");
            client.write_all(b"x").await.expect("write");
            held.push(far(&gateway).await);
            clients.push(client);
        }
        let mut over = TcpStream::connect(forward.address())
            .await
            .expect("connect");
        let mut read = [0; 1];
        let refused = tokio::time::timeout(Duration::from_secs(5), over.read(&mut read))
            .await
            .expect("closed in time");
        assert!(matches!(refused, Ok(0) | Err(_)), "{refused:?}");
        assert_eq!(gateway.asked.lock().expect("asked").len(), MAX_CLIENTS);
    }
}
