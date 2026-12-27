//! Core async stream and outbound dialer abstractions for the standalone Rust data plane.

use std::{
    fmt,
    future::Future,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::{TcpSocket, TcpStream},
};

/// Object-safe async bidirectional stream.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncStream for T {}

/// Heap-allocated async bidirectional stream passed across transport and protocol layers.
pub type BoxedStream = Box<dyn AsyncStream>;

/// Boxed future helper for object-safe async traits without proc-macro dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Target destination address for outbound proxy connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn domain(host: impl Into<String>, port: u16) -> Self {
        Self::Domain(host.into(), port)
    }

    pub fn host(&self) -> String {
        match self {
            Self::Ip(addr) => addr.ip().to_string(),
            Self::Domain(host, _) => host.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    /// Encodes this address in SOCKS5 ATYP format (used by SOCKS5, Shadowsocks, Trojan, and AnyTLS).
    pub fn write_socks_addr(&self, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Ip(SocketAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Ip(SocketAddr::V6(v6)) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            Self::Domain(host, port) => {
                let bytes = host.as_bytes();
                let len = u8::try_from(bytes.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "domain exceeds 255 bytes")
                })?;
                if len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "empty domain name",
                    ));
                }
                out.push(0x03);
                out.push(len);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Reads a SOCKS5 ATYP-encoded address from an async reader.
    pub async fn read_socks_addr<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Self> {
        let mut atyp = [0u8; 1];
        reader.read_exact(&mut atyp).await?;
        match atyp[0] {
            0x01 => {
                let mut buf = [0u8; 6];
                reader.read_exact(&mut buf).await?;
                let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                let port = u16::from_be_bytes([buf[4], buf[5]]);
                Ok(Self::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))))
            }
            0x03 => {
                let mut len = [0u8; 1];
                reader.read_exact(&mut len).await?;
                let mut domain = vec![0u8; len[0] as usize];
                reader.read_exact(&mut domain).await?;
                let host = String::from_utf8(domain).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 domain in address")
                })?;
                let mut port_buf = [0u8; 2];
                reader.read_exact(&mut port_buf).await?;
                Ok(Self::Domain(host, u16::from_be_bytes(port_buf)))
            }
            0x04 => {
                let mut buf = [0u8; 18];
                reader.read_exact(&mut buf).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[16], buf[17]]);
                Ok(Self::Ip(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS ATYP: {other:#x}"),
            )),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{addr}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// Failures of the shared transport, independent of the requested destination.
/// Only these fixed descriptions may reach the status UI and connection journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainIssue {
    SetupTimeout,
    EntryTlsTimeout,
    SetupFailed,
    NoHandshakeReply,
    SilentRelay,
    RelayClosed,
}

impl ChainIssue {
    pub fn message(self) -> &'static str {
        match self {
            Self::SetupTimeout => "代理链建连超时",
            Self::EntryTlsTimeout => "AnyTLS 节点的 TLS 握手超时",
            Self::SetupFailed => "代理链建连失败",
            Self::NoHandshakeReply => "HY2 握手数据已交给前置代理，6 秒内未收到 UDP 回包",
            Self::SilentRelay => "代理链的 HY2 中继未收到 QUIC 回包",
            Self::RelayClosed => "代理链的 HY2 中继连接已关闭",
        }
    }
}

impl std::fmt::Display for ChainIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ChainIssue {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainFault {
    pub issue: ChainIssue,
    pub retrying: bool,
}

/// Outbound TCP dialer implemented by direct sockets and all proxy protocols.
/// Wrapping an `underlay: Arc<dyn OutboundDialer>` inside any protocol dialer
/// enables arbitrary multi-hop chaining without extra local proxy ports.
pub trait OutboundDialer: Send + Sync {
    /// A current fault on a shared chain transport, if this dialer owns one.
    fn chain_fault(&self) -> Option<ChainFault> {
        None
    }
    fn chain_issue(&self) -> Option<ChainIssue> {
        self.chain_fault().map(|fault| fault.issue)
    }
    /// The router owns maintenance only while this outbound is selected and permitted.
    fn maintain_chain(
        self: Arc<Self>,
        _uplink: Arc<tokio::sync::Notify>,
    ) -> Option<BoxFuture<'static, ()>> {
        None
    }
    /// Only the physical first hop resolves its own peer. A relay carries the name upstream.
    #[cfg(windows)]
    fn is_physical_connector(&self) -> bool {
        false
    }
    /// Independent peer handshake, or a verified relay when the protocol has no acknowledgement.
    fn trace_handshake(&self) -> BoxFuture<'_, io::Result<crate::hop_trace::Sample>> {
        Box::pin(crate::hop_trace::verify_relay(self, None))
    }
    fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
        None
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>>;
}

pub type SocketProtectHook = extern "C" fn(i32) -> i32;

#[derive(Clone, Copy)]
pub(crate) struct Uplink {
    pub protect: Option<SocketProtectHook>,
    #[cfg(any(unix, test))]
    pub system_proxy_dns: bool,
}

#[derive(Clone, Copy)]
enum Endpoint {
    Destination,
    ProxyServer,
}

/// Only the socket owner knows whether the peer is the selected proxy or
/// the application's resolved destination. Never infer that from a TUN IP.
#[derive(Debug)]
pub(crate) enum ConnectFailure {
    LoopbackRefused(io::Error),
    Proxy(io::Error),
}

impl ConnectFailure {
    pub(crate) fn direct(peer: SocketAddr, error: io::Error) -> io::Error {
        if error.kind() == io::ErrorKind::ConnectionRefused
            && peer.ip().to_canonical().is_loopback()
        {
            io::Error::new(error.kind(), Self::LoopbackRefused(error))
        } else {
            error
        }
    }

    pub(crate) fn get(error: &io::Error) -> Option<&Self> {
        let inner = error.get_ref()?;
        if let Some(detail) = inner.downcast_ref::<DialSummary>() {
            Self::get(&detail.source)
        } else if let Some(shared) = inner.downcast_ref::<Arc<io::Error>>() {
            // A pooled handshake can deliver the same failure to several flows.
            Self::get(shared)
        } else {
            inner.downcast_ref()
        }
    }

    pub(crate) fn is_local(error: &io::Error) -> bool {
        matches!(Self::get(error), Some(Self::LoopbackRefused(_)))
    }

    fn cause(&self) -> &io::Error {
        match self {
            Self::LoopbackRefused(e) | Self::Proxy(e) => e,
        }
    }
}

impl fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.cause(), f)
    }
}

impl std::error::Error for ConnectFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause())
    }
}

/// Retain the final dial's typed cause when reporting multiple attempts.
#[derive(Debug)]
pub(crate) struct DialSummary {
    message: String,
    source: io::Error,
}

impl DialSummary {
    pub(crate) fn wrap(message: String, source: io::Error) -> io::Error {
        io::Error::new(source.kind(), Self { message, source })
    }
}

impl fmt::Display for DialSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DialSummary {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl Uplink {
    pub const IDLE: Self = Self {
        protect: None,
        #[cfg(any(unix, test))]
        system_proxy_dns: false,
    };

    #[cfg(any(target_os = "android", test))]
    fn encrypted_lookup(self, endpoint: Endpoint) -> bool {
        self.protect.is_some() && !(matches!(endpoint, Endpoint::ProxyServer) && self.system_proxy_dns)
    }
}

static UPLINK: std::sync::RwLock<Uplink> = std::sync::RwLock::new(Uplink::IDLE);

pub(crate) fn set_uplink(uplink: Uplink) {
    *UPLINK.write().unwrap() = uplink;
}

/// Install a process-wide protector. Return 1 for VpnService.protect success, 0 or negative on failure.
pub fn set_socket_protect_hook(hook: Option<SocketProtectHook>) {
    set_uplink(Uplink { protect: hook, ..Uplink::IDLE });
}

pub fn protect_socket_fd(fd: i32) -> io::Result<()> {
    let hook = UPLINK.read().unwrap().protect;
    if let Some(protect) = hook {
        let result = protect(fd);
        if result != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("protect socket fd {fd} returned {result}"),
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
static WINDOWS_EGRESS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(windows)]
pub fn set_windows_egress(index: u32) {
    WINDOWS_EGRESS.store(index, std::sync::atomic::Ordering::Release);
}

#[cfg(windows)]
pub fn clear_windows_bypass_routes() {
    crate::windows_routes::clear_host_bypass_routes();
}

#[cfg(windows)]
fn windows_egress_for(peer: std::net::IpAddr) -> io::Result<u32> {
    let owned = WINDOWS_EGRESS.load(std::sync::atomic::Ordering::Acquire);
    match peer {
        std::net::IpAddr::V4(ip) if owned == 0 => crate::windows_routes::prepare_egress_for(ip),
        _ => Ok(owned),
    }
}

#[cfg(windows)]
pub(crate) fn bind_windows_egress(socket: &impl std::os::windows::io::AsRawSocket, peer: std::net::IpAddr) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IPPROTO_IPV6, IP_UNICAST_IF, IPV6_UNICAST_IF};
    let index = windows_egress_for(peer)?;
    if index == 0 { return Ok(()); }
    let (level, option, value) = if peer.is_ipv4() { (IPPROTO_IP, IP_UNICAST_IF, index.to_be()) } else { (IPPROTO_IPV6, IPV6_UNICAST_IF, index) };
    let result = unsafe { setsockopt(socket.as_raw_socket() as usize, level, option, (&value as *const u32).cast(), 4) };
    if result != 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn uses_protected_dns() -> io::Result<bool> {
    Ok(WINDOWS_EGRESS.load(std::sync::atomic::Ordering::Acquire) != 0
        || match crate::windows_routes::tun_captures_default_ipv4() {
            Ok(captured) => captured,
            // On an IPv6-only network SmartVPN's IPv4 split routes cannot capture DNS.
            Err(e) if e.kind() == io::ErrorKind::NetworkUnreachable => false,
            Err(e) => return Err(e),
        })
}

/// Use the same protected egress for relayed data and independent direct probes.
pub(crate) fn direct_udp_socket(peer: std::net::IpAddr) -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.set_nonblocking(true)?;
    #[cfg(unix)]
    protect_socket_fd(std::os::fd::AsRawFd::as_raw_fd(&socket))?;
    #[cfg(windows)]
    if !peer.is_loopback() {
        bind_windows_egress(&socket, peer)?;
    }
    Ok(socket)
}

pub(crate) async fn resolve_endpoint(
    endpoint: (&str, u16),
) -> io::Result<std::vec::IntoIter<SocketAddr>> {
    resolve(endpoint, Endpoint::Destination).await
}

/// The application is excluded from its Android VPN. Resolve only the physical
/// proxy peer on that same uplink when system DNS is selected. The next hop
/// stays a domain carried by the preceding proxy.
pub(crate) async fn resolve_proxy_endpoint(endpoint: (&str, u16)) -> io::Result<std::vec::IntoIter<SocketAddr>> {
    resolve(endpoint, Endpoint::ProxyServer).await
}

async fn resolve((host, port): (&str, u16), _endpoint: Endpoint) -> io::Result<std::vec::IntoIter<SocketAddr>> {
    #[cfg(any(windows, target_os = "android"))]
    if let Ok(ip) = host.parse() {
        return Ok(vec![SocketAddr::new(ip, port)].into_iter());
    }
    #[cfg(windows)]
    let protected = uses_protected_dns()?;
    #[cfg(target_os = "android")]
    let protected = UPLINK.read().unwrap().encrypted_lookup(_endpoint);
    #[cfg(any(windows, target_os = "android"))]
    if protected {
        let address = crate::domestic::bootstrap_address(host).await?.0;
        return Ok(vec![SocketAddr::new(address, port)].into_iter());
    }
    Ok(tokio::net::lookup_host((host,port)).await?.collect::<Vec<_>>().into_iter())
}

async fn connect_with_timeout(
    addr: SocketAddr,
    connect: impl Future<Output = io::Result<TcpStream>>,
) -> io::Result<TcpStream> {
    tokio::time::timeout(Duration::from_secs(10), connect)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("TCP connect timeout for {addr}"),
            )
        })?
}

// Prefer IPv4 while preserving resolver order within each family.
// Socket setup errors are fatal. Only connection failures advance to the next address.
async fn connect_addresses(
    addresses: impl Iterator<Item = SocketAddr>,
    endpoint: Endpoint,
) -> io::Result<TcpStream> {
    let mut addresses: Vec<_> = addresses.collect();
    addresses.sort_by_key(SocketAddr::is_ipv6);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let mut failed = None;
    for addr in addresses {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        #[cfg(unix)]
        protect_socket_fd(std::os::fd::AsRawFd::as_raw_fd(&socket))?;
        #[cfg(windows)]
        if !addr.ip().is_loopback() { bind_windows_egress(&socket, addr.ip())?; }
        socket.set_nonblocking(true)?;
        socket.set_tcp_keepalive(&keepalive)?;
        let socket = TcpSocket::from_std_stream(socket.into());
        match connect_with_timeout(addr, socket.connect(addr)).await {
            Ok(stream) => return Ok(stream),
            Err(err) => failed = Some((addr, err)),
        }
    }
    // Report one final failure per dial, never a losing address on a successful dial.
    let (addr, error) = failed
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no TCP target addresses"))?;
    Err(match endpoint {
        Endpoint::Destination => ConnectFailure::direct(addr, error),
        Endpoint::ProxyServer => io::Error::new(error.kind(), ConnectFailure::Proxy(error)),
    })
}

/// Direct TCP dialer connecting straight to the target address.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectDialer;

pub(crate) struct ProxyConnector;

impl OutboundDialer for DirectDialer {
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(dial_socket(target, Endpoint::Destination))
    }
}

impl OutboundDialer for ProxyConnector {
    #[cfg(windows)]
    fn is_physical_connector(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(&'a self, server: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(dial_socket(server, Endpoint::ProxyServer))
    }
}

async fn dial_socket(target: &TargetAddr, endpoint: Endpoint) -> io::Result<BoxedStream> {
    let stream = match target {
        TargetAddr::Ip(addr) => connect_addresses(std::iter::once(*addr), endpoint).await?,
        TargetAddr::Domain(host, port) => {
            connect_addresses(resolve((host, *port), endpoint).await?, endpoint).await?
        }
    };
    stream.set_nodelay(true)?;
    Ok(Box::new(stream))
}

/// A fixed caller supplies its own capacity. TUN and chained transports
/// only need storage once a frame header or a whole datagram has arrived.
pub enum UdpBuffer<'a> {
    Fixed(&'a mut [u8]),
    Packet(&'a mut Vec<u8>),
}

impl<'a> UdpBuffer<'a> {
    /// Keep common MTU-sized packets reusable without pinning rare large
    /// datagrams for the rest of a session.
    pub fn packet(out: &'a mut Vec<u8>) -> Self {
        if out.capacity() > 4096 {
            *out = Vec::new();
        }
        Self::Packet(out)
    }

    /// Read exactly one length-delimited frame. Even a short fixed buffer
    /// must consume its frame before another receive can use this stream.
    pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
        self,
        reader: &mut R,
        len: u16,
        protocol: &str,
    ) -> io::Result<usize> {
        let len = usize::from(len);
        let buf = self.prepare(len);
        if len > buf.len() {
            let mut discard = crate::relay::ReadBlock::acquire();
            reader.read_exact(&mut discard.bytes[..len]).await?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("receive buffer too small for {protocol} packet"),
            ));
        }
        reader.read_exact(&mut buf[..len]).await?;
        Ok(len)
    }

    pub fn prepare(self, len: usize) -> &'a mut [u8] {
        match self {
            Self::Fixed(out) => out,
            Self::Packet(out) => {
                out.resize(len, 0);
                out
            }
        }
    }
}

/// A packet-oriented outbound session. Each receive preserves one datagram boundary.
pub trait UdpPacketSocket: Send + Sync {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>>;
    fn recv_into<'a>(
        &'a self,
        output: UdpBuffer<'a>,
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>>;

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        self.recv_into(UdpBuffer::Fixed(buf))
    }
}

pub trait OutboundUdpDialer: Send + Sync {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_physical_proxy_can_use_uplink_dns_during_vpn() {
        extern "C" fn protect(_: i32) -> i32 { 1 }
        let protected = Uplink { protect: Some(protect), system_proxy_dns: false };
        let system = Uplink { system_proxy_dns: true, ..protected };
        for endpoint in [Endpoint::ProxyServer, Endpoint::Destination] {
            assert!(!Uplink::IDLE.encrypted_lookup(endpoint));
            assert!(protected.encrypted_lookup(endpoint));
        }
        assert!(!system.encrypted_lookup(Endpoint::ProxyServer));
        assert!(system.encrypted_lookup(Endpoint::Destination));
        assert!(system.protect.is_some());
    }
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn udp_frame_storage_preserves_boundaries_and_releases_large_packets() {
        let mut stream = &b"firstok"[..];
        let mut short = [0; 3];
        let err = UdpBuffer::Fixed(&mut short)
            .read_frame(&mut stream, 5, "fixture")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(short, [0; 3]);
        let mut data = Vec::new();
        UdpBuffer::packet(&mut data)
            .read_frame(&mut stream, 2, "fixture")
            .await
            .unwrap();
        assert_eq!(data, b"ok");
        let packet = vec![7; u16::MAX as usize];
        UdpBuffer::packet(&mut data)
            .read_frame(&mut packet.as_slice(), u16::MAX, "fixture")
            .await
            .unwrap();
        assert_eq!(data, packet);
        UdpBuffer::packet(&mut data)
            .read_frame(&mut stream, 0, "fixture")
            .await
            .unwrap();
        assert_eq!(data.capacity(), 0);
        let err = UdpBuffer::packet(&mut data)
            .read_frame(&mut stream, 1, "fixture")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn connect_prefers_first_ipv4_and_enables_keepalive() {
        let ipv6 = TcpListener::bind("[::1]:0").await.unwrap();
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addresses = [&ipv6, &first, &second].map(|s| s.local_addr().unwrap());
        let stream = connect_addresses(addresses.into_iter(), Endpoint::Destination)
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), addresses[1]);
        assert!(socket2::SockRef::from(&stream).keepalive().unwrap());
    }

    #[tokio::test]
    async fn stalled_connect_reports_timed_out_with_address() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 443));
        let err = connect_with_timeout(addr, std::future::pending())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(err.to_string(), format!("TCP connect timeout for {addr}"));
    }
}
