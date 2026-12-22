//! Userspace WireGuard with a packet transport supplied by the preceding hop.
use crate::dialer::{
    BoxFuture, BoxedStream, OutboundDialer, OutboundUdpDialer, TargetAddr, UdpPacketSocket,
};
use boring_noise::noise::{Tunn, TunnResult};
use futures_channel::mpsc;
use futures_util::{future::Shared, FutureExt, Sink, SinkExt, Stream, StreamExt};
use std::future::Future;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{atomic::{AtomicU16, Ordering}, Arc, LazyLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::{sync::Mutex, time::Instant};
use smoltcp_warp::{
    iface,
    phy::{DeviceCapabilities, Medium},
    wire::{HardwareAddress, IpCidr},
};
use tokio_smoltcp::{device::AsyncDevice, Net, NetConfig, TcpConnectOptions};
use tokio_util::task::AbortOnDropHandle;

#[derive(Clone, Copy, serde::Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TunnelSettings {
    #[serde(deserialize_with = "dual_stack_mtu")]
    pub mtu: u16,
    pub persistent_keepalive: u16,
}

fn dual_stack_mtu<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    let mtu = <u16 as serde::Deserialize>::deserialize(d)?;
    if !(1280..=65455).contains(&mtu) {
        return Err(serde::de::Error::custom("invalid dual-stack WARP MTU"));
    }
    Ok(mtu)
}

impl Default for TunnelSettings {
    fn default() -> Self {
        // Existing SmartVPN-generated profiles use a 1280-byte MTU and 25-second keepalive.
        Self { mtu: 1280, persistent_keepalive: 25 }
    }
}

#[derive(Clone)]
pub struct Config {
    pub peer: SocketAddr,
    pub ip: Ipv4Addr,
    pub ipv6: Ipv6Addr,
    pub secret: [u8; 32],
    pub public: [u8; 32],
    pub reserved: [u8; 3],
    pub settings: TunnelSettings,
}

struct Device {
    incoming: mpsc::Receiver<Vec<u8>>,
    outgoing: mpsc::Sender<Vec<u8>>,
    caps: DeviceCapabilities,
}
impl Stream for Device {
    type Item = io::Result<Vec<u8>>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.incoming)
            .poll_next(cx)
            .map(|packet| packet.map(Ok))
    }
}
impl Sink<Vec<u8>> for Device {
    type Error = io::Error;
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.outgoing)
            .poll_ready(cx)
            .map_err(io::Error::other)
    }
    fn start_send(mut self: Pin<&mut Self>, pkt: Vec<u8>) -> io::Result<()> {
        Pin::new(&mut self.outgoing)
            .start_send(pkt)
            .map_err(io::Error::other)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.outgoing)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.outgoing)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}
impl AsyncDevice for Device {
    fn capabilities(&self) -> &DeviceCapabilities {
        &self.caps
    }
}

fn stack(ip: IpAddr, mtu: u16, outgoing: mpsc::Sender<Vec<u8>>) -> (Net, mpsc::Sender<Vec<u8>>) {
    let (tx, incoming) = mpsc::channel(128);
    let mut caps = DeviceCapabilities::default();
    caps.medium = Medium::Ip;
    caps.max_transmission_unit = usize::from(mtu);
    let mut cfg = iface::Config::new(HardwareAddress::Ip);
    cfg.random_seed = rand::random();
    let address = IpCidr::new(ip.into(), if ip.is_ipv4() { 32 } else { 128 });
    let mut config = NetConfig::new(cfg, address, vec![ip.into()]);
    // The WARP peer is a WAN hop away. An 8 KiB advertised receive window
    // limits every download to about 8 KiB per round trip, even on fast links.
    config.buffer_size.tcp_rx_size = 1024 * 1024;
    (
        Net::new(
            Device {
                incoming,
                outgoing,
                caps,
            },
            config,
        ),
        tx,
    )
}

enum Transport {
    Direct(tokio::net::UdpSocket),
    Chain(Box<dyn UdpPacketSocket>),
}
impl Transport {
    async fn open(peer: SocketAddr, previous: Option<&dyn OutboundDialer>) -> io::Result<Self> {
        if let Some(previous) = previous {
            return Ok(Self::Chain(
                previous
                    .udp()
                    .expect("validated WARP underlay")
                    .dial_udp()
                    .await?,
            ));
        }
        let bind = if peer.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let socket = super::hysteria2::socket::bind_protected(SocketAddr::new(bind, 0), peer)?;
        socket.set_nonblocking(true)?;
        let socket = tokio::net::UdpSocket::from_std(socket)?;
        socket.connect(peer).await?;
        Ok(Self::Direct(socket))
    }
    async fn send(&self, pkt: &[u8], peer: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Direct(s) => s.send(pkt).await,
            Self::Chain(s) => s.send_to(pkt, &TargetAddr::Ip(peer)).await,
        }
    }
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(s) => s.recv(buf).await,
            Self::Chain(s) => Ok(s.recv_from(buf).await?.0),
        }
    }
}

async fn pump(
    cfg: Config,
    wire: Transport,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    mut v4: mpsc::Sender<Vec<u8>>,
    mut v6: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let mut tunnel = Tunn::new(
        cfg.secret.into(),
        cfg.public.into(),
        None,
        (cfg.settings.persistent_keepalive != 0).then_some(cfg.settings.persistent_keepalive),
        rand::random::<u32>() >> 8,
        None,
    );
    let (mut incoming, mut packets) = mpsc::channel(128);
    // Stream-based UDP relays must finish reading each frame across timer ticks.
    let receive = async {
        let mut buf = vec![0; 65535];
        loop {
            let n = wire.recv(&mut buf).await?;
            if n < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short WARP datagram",
                ));
            }
            buf[1..4].fill(0);
            incoming
                .send(buf[..n].to_vec())
                .await
                .map_err(io::Error::other)?;
        }
    };
    let drive = async {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        let mut scratch = vec![0; 65535];
        loop {
            let (mut result, drain) = tokio::select! {
                _ = tick.tick() => (tunnel.update_timers(&mut scratch), false),
                Some(pkt) = packets.next() => (tunnel.decapsulate(None, &pkt, &mut scratch), true),
                packet = outgoing.next() => match packet {
                    Some(pkt) => (tunnel.encapsulate(&pkt,&mut scratch),false),
                    None => return Ok(()),
                }
            };
            loop {
                match result {
                    TunnResult::Done => break,
                    TunnResult::WriteToNetwork(pkt) => {
                        pkt[1..4].copy_from_slice(&cfg.reserved);
                        wire.send(pkt, cfg.peer).await?;
                    }
                    TunnResult::WriteToTunnelV4(pkt, _) => {
                        v4.send(pkt.to_vec()).await.map_err(io::Error::other)?;
                        break;
                    }
                    TunnResult::WriteToTunnelV6(pkt, _) => {
                        v6.send(pkt.to_vec()).await.map_err(io::Error::other)?;
                        break;
                    }
                    TunnResult::Err(
                        boring_noise::noise::errors::WireGuardError::DuplicateCounter,
                    ) if drain => break,
                    TunnResult::Err(e) => {
                        return Err(io::Error::other(format!("WireGuard: {e:?}")))
                    }
                }
                if !drain {
                    break;
                }
                result = tunnel.decapsulate(None, &[], &mut scratch);
            }
        }
    };
    tokio::select! { r = receive => r, r = drive => r }
}

type Stopped = Shared<BoxFuture<'static, String>>;

struct ActiveStream {
    stream: BoxedStream,
    stopped: Stopped,
    _session: Arc<Session>,
}
impl ActiveStream {
    fn poll_transport(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        match Pin::new(&mut self.stopped).poll(cx) {
            Poll::Ready(reason) => Err(io::Error::new(io::ErrorKind::ConnectionAborted, reason)),
            Poll::Pending => Ok(()),
        }
    }
}
impl AsyncRead for ActiveStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_transport(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for ActiveStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_transport(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_transport(cx)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_transport(cx)?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
const MAX_CACHED_ADDRESSES: usize = 1024;
type AddressEntry = Arc<Mutex<Option<(IpAddr, Instant)>>>;

#[derive(Default)]
struct AddressCache(std::sync::Mutex<HashMap<String, AddressEntry>>);

impl AddressCache {
    async fn resolve(
        &self,
        host: &str,
        load: impl Future<Output = io::Result<(IpAddr, u32)>>,
    ) -> io::Result<IpAddr> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let entry = {
            let mut entries = self.0.lock().unwrap();
            if entries.len() >= MAX_CACHED_ADDRESSES && !entries.contains_key(&host) {
                // Keep pending lookups so that concurrent callers share them.
                entries.retain(|_, entry| Arc::strong_count(entry) > 1);
                if entries.len() >= MAX_CACHED_ADDRESSES {
                    return Err(io::Error::other("WARP has too many pending DNS lookups"));
                }
            }
            entries.entry(host).or_default().clone()
        };
        let mut current = entry.lock().await;
        if let Some((ip, until)) = *current {
            if Instant::now() < until {
                return Ok(ip);
            }
        }
        let (ip, ttl) = load.await?;
        *current = Some((ip, Instant::now() + Duration::from_secs(ttl.into())));
        Ok(ip)
    }
}

struct Session {
    v4: Net,
    v6: Net,
    addresses: AddressCache,
    doh: crate::domestic::DohClient,
    worker: AbortOnDropHandle<()>,
    stopped: Stopped,
}
impl Session {
    fn family(&self, addr: SocketAddr) -> &Net {
        if addr.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        }
    }
    async fn address(&self, target: &TargetAddr) -> io::Result<SocketAddr> {
        match target {
            TargetAddr::Ip(ip) => Ok(*ip),
            TargetAddr::Domain(host, port) => {
                let ip = match host.parse() {
                    Ok(ip) => ip,
                    Err(_) => {
                        self.addresses
                            .resolve(
                                host,
                                // Both DoH endpoints must stay inside this WARP session.
                                self.doh
                                    .resolve(self, host, Duration::from_millis(500), false),
                            )
                            .await?
                    }
                };
                Ok(SocketAddr::new(ip, *port))
            }
        }
    }
}
impl OutboundDialer for Session {
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let addr = self.address(target).await?;
            // New endpoint probes retain the WARP identity and inner IP. Each
            // fresh Net would otherwise reuse port 10001 against the same peer.
            static NEXT_PORT: LazyLock<AtomicU16> = LazyLock::new(|| AtomicU16::new(rand::random()));
            let port = 49152 + (NEXT_PORT.fetch_add(1, Ordering::Relaxed) % 16384);
            let options = TcpConnectOptions::default().with_source_port(port);
            Ok(Box::new(self.family(addr).tcp_connect_with_options(addr, options).await?) as BoxedStream)
        })
    }
}
pub struct Dialer {
    cfg: Config,
    previous: Option<Arc<dyn OutboundDialer>>,
    active: Mutex<Option<Arc<Session>>>,
}
impl Dialer {
    pub fn new(cfg: Config, previous: Option<Arc<dyn OutboundDialer>>) -> io::Result<Self> {
        if previous.as_ref().is_some_and(|d| d.udp().is_none()) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WARP 前一跳必须支持 UDP 转发",
            ));
        }
        Ok(Self {
            cfg,
            previous,
            active: Mutex::new(None),
        })
    }
    async fn session(&self) -> io::Result<Arc<Session>> {
        let mut active = self.active.lock().await;
        if let Some(s) = active.as_ref().filter(|s| !s.worker.is_finished()) {
            return Ok(s.clone());
        }
        let wire = Transport::open(self.cfg.peer, self.previous.as_deref()).await?;
        let (outgoing, rx) = mpsc::channel(128);
        let (v4, tx4) = stack(self.cfg.ip.into(), self.cfg.settings.mtu, outgoing.clone());
        let (v6, tx6) = stack(self.cfg.ipv6.into(), self.cfg.settings.mtu, outgoing);
        let cfg = self.cfg.clone();
        let (ended, reason) = tokio::sync::oneshot::channel::<String>();
        let stopped = async move {
            match reason.await {
                Ok(message) => message,
                Err(e) => format!("WARP worker terminated: {e}"),
            }
        }
        .boxed()
        .shared();
        let worker = AbortOnDropHandle::new(tokio::spawn(async move {
            let reason = match pump(cfg, wire, rx, tx4, tx6).await {
                Ok(()) => "WARP session closed".to_owned(),
                Err(e) => format!("WARP transport stopped: {e}"),
            };
            // The receiver disappears when the last owning dialer or socket is dropped.
            let _ = ended.send(reason);
        }));
        let session = Arc::new(Session {
            v4,
            v6,
            addresses: AddressCache::default(),
            doh: Default::default(),
            worker,
            stopped,
        });
        *active = Some(session.clone());
        Ok(session)
    }
}
impl OutboundDialer for Dialer {
    fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
        Some(self)
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let session = self.session().await?;
            let stream = tokio::select! {
                stream = session.dial_tcp(target) => stream?,
                reason = session.stopped.clone() => return Err(io::Error::other(reason)),
            };
            Ok(Box::new(ActiveStream {
                stream,
                stopped: session.stopped.clone(),
                _session: session,
            }) as BoxedStream)
        })
    }
}
struct Udp {
    session: Arc<Session>,
    v4: tokio_smoltcp::UdpSocket,
    v6: tokio_smoltcp::UdpSocket,
}
impl OutboundUdpDialer for Dialer {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>> {
        Box::pin(async move {
            let session = self.session().await?;
            let v4 = session
                .v4
                .udp_bind(SocketAddr::new(self.cfg.ip.into(), 0))
                .await?;
            let v6 = session
                .v6
                .udp_bind(SocketAddr::new(self.cfg.ipv6.into(), 0))
                .await?;
            Ok(Box::new(Udp { session, v4, v6 }) as Box<dyn UdpPacketSocket>)
        })
    }
}
impl UdpPacketSocket for Udp {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            tokio::select! {
                r = async {
                    let addr = self.session.address(target).await?;
                    let sock = if addr.is_ipv4() { &self.v4 } else { &self.v6 };
                    sock.send_to(payload,addr).await
                } => r,
                reason = self.session.stopped.clone() => Err(io::Error::other(reason)),
            }
        })
    }
    fn recv_into<'a>(
        &'a self,
        output: crate::dialer::UdpBuffer<'a>,
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let (block, n, addr) = tokio::select! {
                result = std::future::poll_fn(|cx| {
                    let mut block = crate::relay::ReadBlock::acquire();
                    let (n, addr) = match self.v4.poll_recv_from(cx, &mut block.bytes) {
                        Poll::Ready(result) => result?,
                        Poll::Pending => std::task::ready!(self.v6.poll_recv_from(cx, &mut block.bytes))?,
                    };
                    Poll::Ready(Ok::<_, io::Error>((block, n, addr)))
                }) => result?,
                reason = self.session.stopped.clone() => return Err(io::Error::other(reason)),
            };
            let dst = output.prepare(n).get_mut(..n).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "WARP receive buffer too small")
            })?;
            dst.copy_from_slice(&block.bytes[..n]);
            Ok((n, TargetAddr::Ip(addr)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::DirectDialer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use x25519_dalek::{PublicKey, StaticSecret};

    #[tokio::test]
    async fn dns_cache_shares_pending_results_and_honors_ttl_and_errors() -> io::Result<()> {
        let cache = AddressCache::default();
        let v4 = IpAddr::from([192, 0, 2, 1]);
        let v6 = IpAddr::from([1; 16]);
        let miss = || async { Err(io::Error::other("test resolver failure")) };
        let (first, shared) = tokio::join!(
            cache.resolve("Example.test", async {
                tokio::task::yield_now().await;
                Ok((v4, 60))
            }),
            cache.resolve("example.test.", miss()),
        );
        assert_eq!(first?, v4);
        assert_eq!(shared?, v4);
        assert!(cache.resolve("new.test", miss()).await.is_err());
        assert_eq!(cache.resolve("new.test", async { Ok((v6, 0)) }).await?, v6);
        assert_eq!(cache.resolve("new.test", async { Ok((v4, 60)) }).await?, v4);
        Ok(())
    }

    // The chained case points at TEST-NET. Only the preceding relay knows where
    // the peer actually listens, so a direct-socket bypass cannot pass the test.
    struct Previous {
        peer: SocketAddr,
        destination: SocketAddr,
    }
    struct Relay {
        sock: tokio::net::UdpSocket,
        destination: SocketAddr,
    }
    impl OutboundDialer for Previous {
        fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
            Some(self)
        }
        fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
            Box::pin(async { Err(io::Error::other("unexpected TCP underlay")) })
        }
    }
    impl OutboundUdpDialer for Previous {
        fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>> {
            Box::pin(async move {
                let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
                sock.connect(self.peer).await?;
                Ok(Box::new(Relay {
                    sock,
                    destination: self.destination,
                }) as Box<dyn UdpPacketSocket>)
            })
        }
    }
    impl UdpPacketSocket for Relay {
        fn send_to<'a>(
            &'a self,
            pkt: &'a [u8],
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            Box::pin(async move {
                assert_eq!(target, &TargetAddr::Ip(self.destination));
                assert_eq!(pkt[1..4], [3, 6, 9]);
                self.sock.send(pkt).await
            })
        }
        fn recv_into<'a>(
            &'a self,
            output: crate::dialer::UdpBuffer<'a>,
        ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
            Box::pin(
                async move {
                    let (block, n) = crate::relay::ReadBlock::recv_udp(&self.sock).await?;
                    output.prepare(n)[..n].copy_from_slice(&block.bytes[..n]);
                    Ok((n, TargetAddr::Ip(self.destination)))
                },
            )
        }
    }
    async fn roundtrip(chained: bool) -> io::Result<u16> {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let peer = socket.local_addr()?;
        let destination = if chained {
            "192.0.2.44:2408".parse().unwrap()
        } else {
            peer
        };
        let secrets = [[17; 32], [43; 32]];
        let client_cfg = Config {
            peer: destination,
            ip: "10.4.0.1".parse().unwrap(),
            ipv6: "fd00::1".parse().unwrap(),
            secret: secrets[0],
            public: PublicKey::from(&StaticSecret::from(secrets[1])).to_bytes(),
            reserved: [3, 6, 9],
            settings: TunnelSettings { mtu: 1420, persistent_keepalive: 30 },
        };
        assert!(Dialer::new(client_cfg.clone(), Some(Arc::new(DirectDialer))).is_err());
        let previous =
            chained.then(|| Arc::new(Previous { peer, destination }) as Arc<dyn OutboundDialer>);
        let client = Dialer::new(client_cfg, previous)?;
        let server_cfg = Config {
            peer,
            ip: "10.4.0.2".parse().unwrap(),
            ipv6: "fd00::2".parse().unwrap(),
            secret: secrets[1],
            public: PublicKey::from(&StaticSecret::from(secrets[0])).to_bytes(),
            reserved: [0; 3],
            settings: TunnelSettings::default(),
        };
        let (tx, rx) = mpsc::channel(128);
        let (v4, tx4) = stack(server_cfg.ip.into(), server_cfg.settings.mtu, tx.clone());
        let (v6, tx6) = stack(server_cfg.ipv6.into(), server_cfg.settings.mtu, tx);
        let addr4 = SocketAddr::new(server_cfg.ip.into(), 80);
        let mut listener = v4.tcp_bind(addr4).await?;
        let addr6 = SocketAddr::new(server_cfg.ipv6.into(), 53);
        let echo = v6.udp_bind(addr6).await?;
        let _worker = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = [0; 148];
            let (_, from) = socket.peek_from(&mut buf).await.unwrap();
            socket.connect(from).await.unwrap();
            pump(server_cfg, Transport::Direct(socket), rx, tx4, tx6)
                .await
                .unwrap()
        }));
        let tcp = async {
            let mut s = client.dial_tcp(&TargetAddr::Ip(addr4)).await?;
            s.write_all(b"warp").await?;
            let mut buf = [0; 4];
            s.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"pong");
            Ok::<_, io::Error>(s)
        };
        let accept = async {
            let (mut s, peer) = listener.accept().await?;
            let mut buf = [0; 4];
            s.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"warp");
            s.write_all(b"pong").await?;
            s.flush().await?;
            Ok::<_, io::Error>(peer.port())
        };
        let (_stream, source_port) = tokio::try_join!(tcp, accept)?;
        let packets = client.dial_udp().await?;
        packets.send_to(b"dns", &TargetAddr::Ip(addr6)).await?;
        let mut buf = [0; 4];
        let (n, sender) = echo.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], b"dns");
        echo.send_to(b"udp!", sender).await?;
        let (n, from) = packets.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], b"udp!");
        assert_eq!(from, TargetAddr::Ip(addr6));
        Ok(source_port)
    }
    #[tokio::test]
    async fn warp_tcp_udp_direct_and_after_relay() {
        let mut ports = std::collections::HashSet::new();
        for chained in [false, true] {
            let port = tokio::time::timeout(Duration::from_secs(8), roundtrip(chained))
                .await
                .expect("WireGuard echo timeout")
                .unwrap();
            assert!(ports.insert(port), "fresh tunnels reused the same TCP source port");
        }
    }
}
