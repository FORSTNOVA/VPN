//! Hysteria 2 over an authenticated, multiplexed QUIC connection.
pub(crate) mod socket;
mod udp;

use bytes::Bytes;
use futures_util::{
    future::{Shared, WeakShared},
    FutureExt,
};
use quinn::{Connection, Endpoint, Runtime};
use rand::{distributions::Alphanumeric, Rng};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{atomic::Ordering, Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::Notify,
    time::{sleep_until, timeout, Instant},
};

use super::quic_relay::{prepare_relay, FirstExchange, Relay};
use crate::{
    dialer::{
        BoxFuture, BoxedStream, ChainFault, ChainIssue, OutboundDialer, OutboundUdpDialer,
        TargetAddr, UdpPacketSocket,
    },
    transport::tls::{client_config, TlsConfig},
};
use socket::PacketTransport;
use tokio_util::task::AbortOnDropHandle;
use udp::Sessions;

#[derive(Clone)]
pub struct Hysteria2Config {
    pub server: TargetAddr,
    pub password: String,
    pub sni: Option<String>,
    pub insecure: bool,
    pub keepalive: bool,
    pub up_mbps: u64,
    pub down_mbps: u64,
    pub obfs_salamander: Option<String>,
    /// Destination ports in rotation order, with a 30-second hop interval.
    pub hop_ports: Vec<u16>,
}

pub struct Hysteria2Dialer {
    connector: Arc<Connector>,
    state: Arc<Mutex<SessionPool>>,
}

struct Connector {
    cfg: Hysteria2Config,
    underlay: Option<Arc<dyn OutboundDialer>>,
}

type Handshake = BoxFuture<'static, Result<Arc<Session>, Arc<io::Error>>>;

enum SessionState {
    Idle,
    Connecting(WeakShared<Handshake>),
    Connected(Arc<Session>),
}

struct SessionPool {
    current: SessionState,
    // A new attempt does not prove recovery. Keep the fault until authentication succeeds.
    issue: Option<ChainIssue>,
    watch: Option<Arc<Notify>>,
    // An authenticated relay was lost. No background login before first use.
    retry: Option<Retry>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Retry {
    at: Instant,
    delay: Duration,
}

impl Retry {
    fn after(delay: Duration) -> Self {
        Self {
            at: Instant::now() + delay,
            delay,
        }
    }
}

struct ActiveWatch {
    pool: Arc<Mutex<SessionPool>>,
    changed: Arc<Notify>,
}

impl Drop for ActiveWatch {
    fn drop(&mut self) {
        let mut state = self.pool.lock().unwrap();
        self.changed.notify_waiters();
        // Reconfiguring the same path can install its next watcher before the
        // old task is dropped. Only the current owner may unpin the cache.
        if state.is_owner(self) {
            state.watch = None;
            let issue = state.issue;
            state.report(issue, None);
            if matches!(state.current, SessionState::Connected(_)) {
                // Live TCP streams and UDP associations keep their own Arc.
                state.current = SessionState::Idle;
            }
        }
    }
}

impl SessionPool {
    fn is_owner(&self, watcher: &ActiveWatch) -> bool {
        self.watch
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &watcher.changed))
    }

    fn connecting(&self) -> Option<Shared<Handshake>> {
        match &self.current {
            SessionState::Connecting(attempt) => attempt.upgrade(),
            _ => None,
        }
    }

    fn fault(&self) -> Option<ChainFault> {
        self.issue.map(|issue| ChainFault {
            issue,
            retrying: self.retry.is_some(),
        })
    }

    fn report(&mut self, issue: Option<ChainIssue>, retry: Option<Retry>) {
        let before = self.fault();
        self.issue = issue;
        self.retry = retry;
        if before != self.fault() {
            crate::adaptive::changed();
        }
        if let Some(watch) = &self.watch {
            watch.notify_waiters();
        }
    }

    fn retire(&mut self, session: &Arc<Session>, issue: ChainIssue) {
        // A delayed stream failure must not retire its replacement.
        if matches!(&self.current, SessionState::Connected(active) if Arc::ptr_eq(active, session))
        {
            #[cfg(target_os = "android")]
            crate::android_network_log(match issue {
                ChainIssue::SilentRelay => "HY2 selected relay retired after QUIC silence",
                _ => "HY2 selected relay closed",
            });
            self.current = SessionState::Idle;
            let retry = self.watch.as_ref().map(|_| Retry::after(RETRY_MIN));
            self.report(Some(issue), retry);
        }
    }

    fn failed(&mut self, error: &io::Error) {
        let issue = match setup_issue(error) {
            Some(issue) => issue,
            None if error.kind() == io::ErrorKind::TimedOut => ChainIssue::SetupTimeout,
            None => ChainIssue::SetupFailed,
        };
        let retry = match error.kind() {
            io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidData
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::Unsupported => None,
            _ => self
                .retry
                .map(|r| Retry::after((r.delay * 2).min(RETRY_MAX))),
        };
        self.report(Some(issue), retry);
    }
}

// Bound the shared handshake (including all concurrent callers) and distinguish
// an unresponsive relay from a slow origin which is still ACKing QUIC frames.
const CHAIN_SETUP: Duration = Duration::from_secs(12);
const CHAIN_SILENCE: Duration = Duration::from_secs(6);
const KEEPALIVE: Duration = Duration::from_secs(5);
// Two missed heartbeats are concrete evidence of loss. In particular, a
// single delayed burst over the TCP underlay can span the old 6s deadline.
const KEEPALIVE_SILENCE: Duration = KEEPALIVE.saturating_mul(2);
const KEEPALIVE_IDLE: Duration = Duration::from_secs(12);
const TARGET_SETUP: Duration = Duration::from_secs(24);
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);
// During an outage, bound the time a new caller holds its local TCP/UDP flow
// before the next login starts. The login itself has a separate deadline.
const RENEWAL_WAIT: Duration = Duration::from_secs(5);

/// Correlate failures on one authenticated connection without exposing its
/// identifier in diagnostics or treating an arbitrary timeout as relay loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SilentRelay(pub(crate) usize);

impl std::fmt::Display for SilentRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("chained Hysteria relay received no QUIC packets")
    }
}

impl std::error::Error for SilentRelay {}

struct Session {
    relay: Option<Relay>,
    _driver: AbortOnDropHandle<()>,
    conn: Connection,
    sessions: Option<Arc<Sessions>>,
    _auth: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _endpoint: Endpoint,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"session closed");
    }
}

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn rate(mbps: u64) -> io::Result<u64> {
    mbps.checked_mul(125_000).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "bandwidth exceeds u64 bytes per second",
        )
    })
}

fn padding() -> String {
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(32..=128);
    rng.sample_iter(Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

fn address(target: &TargetAddr) -> io::Result<String> {
    if let TargetAddr::Domain(host, _) = target {
        if host.is_empty()
            || host.len() > 253
            || host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b':')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Hysteria domain name",
            ));
        }
    }
    Ok(target.to_string())
}

// All locally emitted lengths and frame types fit a two-byte QUIC integer.
fn put_short_varint(buf: &mut Vec<u8>, value: u16) {
    assert!(value < 16384);
    if value < 64 {
        buf.push(value as u8);
    } else {
        buf.extend_from_slice(&(value | 0x4000).to_be_bytes());
    }
}

async fn read_field<R: AsyncRead + Unpin>(reader: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    let first = reader.read_u8().await?;
    let width = 1 << (first >> 6);
    let mut integer = [0; 8];
    integer[8 - width] = first & 63;
    reader.read_exact(&mut integer[9 - width..]).await?;
    let n = u64::from_be_bytes(integer);
    if n > limit as u64 {
        return Err(invalid(format!(
            "Hysteria field length {n} exceeds {limit}"
        )));
    }
    let mut bytes = vec![0; n as usize];
    reader.read_exact(&mut bytes).await?;
    Ok(bytes)
}

impl Hysteria2Dialer {
    pub fn new(cfg: Hysteria2Config) -> Self {
        Self::configured(cfg, None)
    }

    pub fn with_underlay(cfg: Hysteria2Config, underlay: Arc<dyn OutboundDialer>) -> Self {
        Self::configured(cfg, Some(underlay))
    }

    fn configured(cfg: Hysteria2Config, underlay: Option<Arc<dyn OutboundDialer>>) -> Self {
        Self {
            connector: Arc::new(Connector { cfg, underlay }),
            state: Arc::new(Mutex::new(SessionPool {
                current: SessionState::Idle,
                issue: None,
                watch: None,
                retry: None,
            })),
        }
    }

    async fn session(&self) -> io::Result<Arc<Session>> {
        let mut waited = false;
        let setup = loop {
            let (started, issue) = {
                let mut state = self.state.lock().unwrap();
                if let SessionState::Connected(session) = &state.current {
                    if session.usable() {
                        return Ok(session.clone());
                    }
                    if self.connector.underlay.is_some() {
                        let lost = session.clone();
                        state.retire(&lost, lost.closed_issue());
                    }
                }
                if let Some(pending) = state.connecting() {
                    break pending;
                }
                if waited {
                    // A failed login can finish before this waiter runs. Never
                    // initiate another login or wait across a second failure.
                    return Err(match state.issue {
                        Some(issue) => io::Error::new(io::ErrorKind::NotConnected, issue),
                        None => io::Error::new(io::ErrorKind::NotConnected, "HY2 path retired"),
                    });
                }
                if state.retry.is_none() {
                    break self.handshake(&mut state);
                }
                // Only the active watcher may end a backoff, including on a
                // real network change. Register under the same lock as start.
                let watch = state.watch.clone().expect("active renewal owner");
                (watch.notified_owned(), state.issue.expect("renewal fault"))
            };
            timeout(RENEWAL_WAIT, started)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, issue))?;
            waited = true;
        };
        setup.await.map_err(|e| match setup_issue(&e) {
            Some(issue) => io::Error::new(e.kind(), issue),
            None => io::Error::new(e.kind(), e),
        })
    }

    // Foreground requests and maintenance share one cancellable handshake.
    fn handshake(&self, state: &mut SessionPool) -> Shared<Handshake> {
        let connector = self.connector.clone();
        let pool = self.state.clone();
        let managed = state.watch.is_some();
        let handshake = async move {
            let result = connector.establish().await.map(Arc::new).map_err(Arc::new);
            let mut state = pool.lock().unwrap();
            if managed && state.watch.is_none() {
                // A foreground waiter may outlive selection. Let that waiter
                // finish without reviving the deselected path's idle pool.
                state.current = SessionState::Idle;
                return result;
            }
            match &result {
                Ok(session) => {
                    state.current = SessionState::Connected(session.clone());
                    #[cfg(target_os = "android")]
                    if state.retry.is_some() {
                        crate::android_network_log("HY2 relay reauthenticated on selected path");
                    }
                    state.report(None, None);
                }
                Err(error) => {
                    state.current = SessionState::Idle;
                    if connector.underlay.is_some() {
                        state.failed(error);
                    }
                }
            }
            result
        }
        .boxed()
        .shared();
        // Only callers own the future. Cancelling the last waiter drops its relay.
        state.current = SessionState::Connecting(handshake.downgrade().expect("new handshake"));
        if let Some(watch) = &state.watch {
            watch.notify_waiters();
        }
        handshake
    }

    async fn maintain(self: Arc<Self>, watch: ActiveWatch, uplink: Arc<Notify>) {
        #[cfg(target_os = "android")]
        crate::android_network_log("HY2 keepalive watch started on active relay");
        loop {
            let (changed, active, retry) = {
                let state = self.state.lock().unwrap();
                let active = match &state.current {
                    SessionState::Connected(s) => Some(s.clone()),
                    _ => None,
                };
                (watch.changed.notified(), active, state.retry)
            };
            if let Some(session) = active {
                tokio::select! {
                    _ = changed => {}
                    _ = session.conn.closed() => {
                        self.state.lock().unwrap().retire(&session, session.closed_issue());
                    }
                }
            } else if let Some(pending) = retry {
                // A newly available network may end a pending backoff. It must
                // not start a second login alongside an existing attempt.
                let due = async {
                    tokio::select! {
                        _ = uplink.notified() => {}
                        _ = sleep_until(pending.at) => {}
                    }
                };
                tokio::select! {
                    _ = changed => {}
                    _ = due => {
                        let attempt = {
                            let mut state = self.state.lock().unwrap();
                            // A replaced watcher cannot start an old timer's login.
                            if !state.is_owner(&watch) {
                                return;
                            }
                            if state.retry != retry {
                                continue;
                            }
                            match state.connecting() {
                                Some(pending) => pending,
                                None => self.handshake(&mut state),
                            }
                        };
                        #[cfg(target_os = "android")]
                        crate::android_network_log("HY2 keepalive renewing selected relay");
                        if let Err(error) = attempt.await {
                            // SessionPool owns the fault, backoff and stop decision.
                            #[cfg(target_os = "android")]
                            crate::android_network_log("HY2 keepalive renewal failed");
                            eprintln!("HY2 keepalive renewal failed: {:?}", error.kind());
                        }
                    }
                }
            } else {
                changed.await;
            }
        }
    }
}

fn setup_issue(error: &io::Error) -> Option<ChainIssue> {
    error.get_ref()?.downcast_ref::<ChainIssue>().copied()
}

impl Connector {
    async fn establish(&self) -> io::Result<Session> {
        if self.underlay.is_none() {
            return self.connect(None).await;
        }
        let first = Arc::new(FirstExchange::default());
        let setup = timeout(CHAIN_SETUP, self.connect(Some(first.clone())));
        tokio::pin!(setup);
        // Do not charge first-hop DNS or TLS against the UDP reply timer.
        // A single reply preserves the original overall authentication deadline.
        let silence = async {
            first.sent.notified().await;
            tokio::time::sleep(CHAIN_SILENCE).await;
        };
        let result = tokio::select! {
            biased;
            result = &mut setup => result,
            _ = silence => {
                if !first.replied.load(Ordering::Acquire) {
                    #[cfg(target_os = "android")]
                    crate::android_network_log("HY2 setup timed out: no relayed UDP reply for 6s");
                    return Err(io::Error::new(io::ErrorKind::TimedOut, ChainIssue::NoHandshakeReply));
                }
                setup.await
            }
        };
        result.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "chained Hysteria session setup timed out",
            )
        })?
    }

    async fn connect(&self, first: Option<Arc<FirstExchange>>) -> io::Result<Session> {
        let cfg = &self.cfg;
        let up = rate(cfg.up_mbps)?;
        let down = rate(cfg.down_mbps)?;
        if cfg.hop_ports.contains(&0) || cfg.obfs_salamander.as_deref() == Some("") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero hop port or empty Salamander password",
            ));
        }
        let request = http::Request::post("https://hysteria/auth")
            .header("hysteria-auth", &cfg.password)
            .header("hysteria-cc-rx", down)
            .header("hysteria-padding", padding())
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let host = cfg.server.host();
        let runtime = Arc::new(quinn::TokioRuntime);
        let (peer, raw_udp, relay): (_, Arc<dyn quinn::AsyncUdpSocket>, _) =
            if let Some(underlay) = &self.underlay {
                let client = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
                client.set_nonblocking(true)?;
                let (peer, relay) = prepare_relay(
                    underlay.as_ref(),
                    cfg.server.clone(),
                    client.local_addr()?,
                    first,
                )
                .await?;
                (peer, runtime.wrap_udp_socket(client)?, Some(relay))
            } else {
                let peer = match &cfg.server {
                    TargetAddr::Ip(addr) => *addr,
                    TargetAddr::Domain(host, port) => {
                        let addrs: Vec<SocketAddr> =
                            crate::dialer::resolve_proxy_endpoint((host.as_str(), *port))
                                .await?
                                .collect();
                        if addrs.is_empty() {
                            return Err(io::Error::new(
                                io::ErrorKind::NotFound,
                                "Hysteria server has no addresses",
                            ));
                        }
                        // Prefer route-reachable addresses (skipping IPv6 when the host has no IPv6 route).
                        addrs
                            .iter()
                            .copied()
                            .find(|addr| {
                                let bind_addr = if addr.is_ipv4() {
                                    "0.0.0.0:0"
                                } else {
                                    "[::]:0"
                                };
                                std::net::UdpSocket::bind(bind_addr)
                                    .and_then(|s| s.connect(addr))
                                    .is_ok()
                            })
                            .unwrap_or(addrs[0])
                    }
                };
                let bind: SocketAddr = if peer.is_ipv4() {
                    ([0; 4], 0).into()
                } else {
                    ([0; 16], 0).into()
                };
                let wrapped = runtime.wrap_udp_socket(socket::bind_protected(bind, peer)?)?;
                (peer, wrapped, None)
            };
        let socket = Arc::new(PacketTransport::new(
            raw_udp,
            peer,
            if self.underlay.is_some() {
                Vec::new()
            } else {
                cfg.hop_ports.clone()
            },
            cfg.obfs_salamander.clone(),
        ));
        let endpoint =
            Endpoint::new_with_abstract_socket(Default::default(), None, socket.clone(), runtime)?;
        // The loopback peer can disappear without a QUIC close frame. Terminate
        // this session's endpoint immediately, including during handshake/auth.
        let relay = relay.map(|pump| {
            let owner = endpoint.clone();
            Relay::spawn(async move {
                let result = pump.await;
                owner.close(1u32.into(), b"chained UDP relay stopped");
                result
            })
        });
        let tls = client_config(&TlsConfig {
            insecure: cfg.insecure,
            sni: cfg.sni.clone(),
            alpn: vec![b"h3".to_vec()],
        });
        let crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        let mut client = quinn::ClientConfig::new(Arc::new(crypto));
        if cfg.keepalive {
            let mut transport = quinn::TransportConfig::default();
            transport.keep_alive_interval(Some(KEEPALIVE));
            if relay.is_some() {
                // QUIC tracks authenticated progress even with no TCP dials or
                // when one early ACK is followed by a blackholed UDP relay.
                transport.max_idle_timeout(Some(KEEPALIVE_IDLE.try_into().unwrap()));
            }
            client.transport_config(Arc::new(transport));
        }
        let conn = endpoint
            .connect_with(client, peer, cfg.sni.as_deref().unwrap_or(&host))
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let (mut driver, mut auth) = h3::client::builder()
            .send_grease(false)
            // Hysteria UDP uses raw QUIC DATAGRAMs. Advertising HTTP/3
            // datagrams lets the peer's HTTP/3 driver consume them instead.
            .enable_datagram(false)
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(io::Error::other)?;
        let driver = AbortOnDropHandle::new(tokio::spawn(async move {
            driver.wait_idle().await;
        }));
        let mut stream = auth.send_request(request).await.map_err(io::Error::other)?;
        stream.finish().await.map_err(io::Error::other)?;
        let response = stream.recv_response().await.map_err(io::Error::other)?;
        if response.status().as_u16() != 233 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Hysteria authentication returned {}", response.status()),
            ));
        }
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .ok_or_else(|| invalid(format!("missing {name}")))?
                .to_str()
                .map_err(invalid)
        };
        let udp = header("hysteria-udp")?.parse::<bool>().map_err(invalid)?;
        let peer_rate = header("hysteria-cc-rx")?;
        let cap = match peer_rate {
            "auto" => up,
            n => match (up, n.parse::<u64>().map_err(invalid)?) {
                (0, peer) => peer,
                (local, 0) => local,
                (local, peer) => local.min(peer),
            },
        };
        socket.rate.store(cap, Ordering::Relaxed);
        let sessions = udp.then(|| Sessions::start(conn.clone()));
        Ok(Session {
            relay,
            _driver: driver,
            conn,
            sessions,
            _auth: auth,
            _endpoint: endpoint,
        })
    }
}

impl Session {
    fn closed_issue(&self) -> ChainIssue {
        match self.conn.close_reason() {
            Some(quinn::ConnectionError::TimedOut) => ChainIssue::SilentRelay,
            _ => ChainIssue::RelayClosed,
        }
    }

    fn usable(&self) -> bool {
        self.conn.close_reason().is_none() && !self.relay.as_ref().is_some_and(Relay::is_finished)
    }

    async fn request_tcp(
        &self,
        request: &[u8],
        keepalive: bool,
    ) -> io::Result<tokio::io::Join<quinn::RecvStream, quinn::SendStream>> {
        let (mut tx, mut rx) = self.conn.open_bi().await?;
        let received = self
            .relay
            .as_ref()
            .map(|_| self.conn.stats().udp_rx.datagrams);
        tx.write_all(request).await?;
        let response = async move {
            let status = rx.read_u8().await?;
            let message = read_field(&mut rx, 65535).await?;
            read_field(&mut rx, 65535).await?;
            if status != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!(
                        "Hysteria TCP status {status}: {}",
                        String::from_utf8_lossy(&message)
                    ),
                ));
            }
            Ok(tokio::io::join(rx, tx))
        };
        let Some(received) = received else {
            return response.await;
        };
        tokio::pin!(response);
        let silence = if keepalive {
            KEEPALIVE_SILENCE
        } else {
            CHAIN_SILENCE
        };
        match timeout(silence, &mut response).await {
            Ok(result) => result,
            Err(_) if self.conn.stats().udp_rx.datagrams != received => response.await,
            Err(_) => {
                #[cfg(target_os = "android")]
                crate::android_network_log(if keepalive {
                    "HY2 dial timed out: no QUIC replies for 10s"
                } else {
                    "HY2 dial timed out: no QUIC replies for 6s"
                });
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    SilentRelay(self.conn.stable_id()),
                ))
            }
        }
    }
}

struct TcpStream {
    io: tokio::io::Join<quinn::RecvStream, quinn::SendStream>,
    _session: Arc<Session>,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl OutboundDialer for Hysteria2Dialer {
    fn maintain_chain(self: Arc<Self>, uplink: Arc<Notify>) -> Option<BoxFuture<'static, ()>> {
        if self.connector.underlay.is_some() && self.connector.cfg.keepalive {
            let watch = ActiveWatch {
                pool: self.state.clone(),
                changed: Arc::new(Notify::new()),
            };
            self.state.lock().unwrap().watch = Some(watch.changed.clone());
            Some(Box::pin(self.maintain(watch, uplink)))
        } else {
            None
        }
    }

    fn chain_fault(&self) -> Option<ChainFault> {
        self.state.lock().unwrap().fault()
    }

    fn trace_handshake(&self) -> BoxFuture<'_, io::Result<crate::hop_trace::Sample>> {
        Box::pin(async move {
            let start = tokio::time::Instant::now();
            self.session().await?;
            Ok(crate::hop_trace::sample(start, "HY2 认证应答"))
        })
    }
    fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
        Some(self)
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let addr = address(target)?;
            let pad = padding();
            let mut req = Vec::new();
            put_short_varint(&mut req, 0x401);
            for field in [addr, pad] {
                put_short_varint(&mut req, field.len() as u16);
                req.extend_from_slice(field.as_bytes());
            }
            let session = self.session().await?;
            let request = session.request_tcp(&req, self.connector.cfg.keepalive);
            // Bound stream credits, writes and a stalled destination separately
            // from relay liveness. No target data has been forwarded here.
            let result = if session.relay.is_some() {
                timeout(TARGET_SETUP, request).await.map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "HY2 target stream setup timed out")
                })?
            } else {
                request.await
            };
            let io = result.inspect_err(|error| {
                if error.get_ref().is_some_and(|e| e.is::<SilentRelay>()) {
                    self.state
                        .lock()
                        .unwrap()
                        .retire(&session, ChainIssue::SilentRelay);
                } else if session.relay.is_some() && !session.usable() {
                    self.state
                        .lock()
                        .unwrap()
                        .retire(&session, session.closed_issue());
                }
            })?;
            Ok(Box::new(TcpStream {
                io,
                _session: session,
            }) as BoxedStream)
        })
    }
}

impl OutboundUdpDialer for Hysteria2Dialer {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>> {
        Box::pin(async move {
            let session = self.session().await?;
            let sessions = session.sessions.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "Hysteria server disabled UDP")
            })?;
            Ok(Box::new(sessions.open(session.clone())?) as Box<dyn UdpPacketSocket>)
        })
    }
}
