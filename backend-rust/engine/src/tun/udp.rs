use super::stack::Flow;
use crate::{
    dialer::{TargetAddr, UdpPacketSocket},
    dns_server,
    router::Router,
    rule::RuleAction,
};
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpProtocol, IpRepr, UdpPacket, UdpRepr},
};
use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{sleep_until, Instant},
};

enum Session {
    Direct(UdpSocket),
    Proxy(Box<dyn UdpPacketSocket>),
}
impl Session {
    async fn send(&self, data: &[u8], target: &TargetAddr) -> io::Result<()> {
        let n = match self {
            Self::Direct(s) => s.send(data).await?,
            Self::Proxy(s) => s.send_to(data, target).await?,
        };
        if n != data.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial UDP datagram",
            ));
        }
        Ok(())
    }
    async fn recv(&self, buf: &mut [u8], target: &TargetAddr) -> io::Result<usize> {
        match self {
            Self::Direct(s) => s.recv(buf).await,
            Self::Proxy(s) => {
                let (n, peer) = s.recv_from(buf).await?;
                let valid = match (&peer, target) {
                    (TargetAddr::Ip(_), TargetAddr::Domain(_, port)) => peer.port() == *port,
                    _ => peer == *target,
                };
                if !valid {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("UDP peer {peer} for {target}"),
                    ));
                }
                Ok(n)
            }
        }
    }
}
pub(super) async fn reply(flow: Flow, data: &[u8], tx: &mpsc::Sender<Vec<u8>>) -> io::Result<()> {
    let ip = IpRepr::new(
        flow.dst.ip().into(),
        flow.src.ip().into(),
        IpProtocol::Udp,
        data.len() + 8,
        64,
    );
    let len = ip.header_len() + data.len() + 8;
    if len > 65535 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UDP reply exceeds TUN packet size",
        ));
    }
    let mut packet = vec![0; len];
    let caps = ChecksumCapabilities::default();
    ip.emit(&mut packet, &caps);
    let udp = UdpRepr {
        src_port: flow.dst.port(),
        dst_port: flow.src.port(),
    };
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut packet[ip.header_len()..]),
        &ip.src_addr(),
        &ip.dst_addr(),
        data.len(),
        |b| b.copy_from_slice(data),
        &caps,
    );
    tx.send(packet).await.map_err(io::Error::other)
}
pub(super) async fn run(
    flow: Flow,
    router: &Router,
    upstream: Option<SocketAddr>,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    if flow.dst.port() == 53 {
        let pool = router.fake_ip_pool.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "TUN DNS requires FakeIpPool")
        })?;
        let query = incoming.recv().await.expect("dispatcher enqueues the DNS query");
        if query.len() < 12 || query[2] & 0x80 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DNS query header",
            ));
        }
        let answer = dns_server::answer(&query, pool, &router.rules, upstream).await;
        return reply(flow, &answer, &tx).await;
    }
    let (action, target, app) = router
        .route(flow.src, &TargetAddr::Ip(flow.dst), None, None, true, true)
        .await?;
    let mut route = action.clone();
    let session = match action {
        RuleAction::Reject => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "UDP rejected by rule",
            ))
        }
        RuleAction::Direct => {
            let addr = match &target {
                TargetAddr::Ip(a) => *a,
                TargetAddr::Domain(h, p) => crate::dialer::resolve_endpoint((h.as_str(), *p))
                    .await?
                    .next()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "UDP target has no addresses")
                    })?,
            };
            let socket = UdpSocket::bind(if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })
            .await?;
            #[cfg(unix)]
            crate::dialer::protect_socket_fd(std::os::fd::AsRawFd::as_raw_fd(&socket))?;
            #[cfg(windows)]
            if !addr.ip().is_loopback() { crate::dialer::bind_windows_egress(&socket, addr.ip())?; }
            socket.connect(addr).await?;
            Session::Direct(socket)
        }
        RuleAction::Proxy(tag) => {
            let ticket = router.adaptive.pin(tag)?;
            if let Some(t) = &ticket {
                route = RuleAction::Proxy(t.label());
            }
            let outbound = ticket
                .as_ref()
                .map(|t| &t.dialer)
                .or_else(|| router.outbounds.get(tag))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("unknown UDP outbound {tag}"),
                    )
                })?;
            let dialer = outbound.udp().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("outbound {tag} does not support UDP"),
                )
            })?;
            Session::Proxy(dialer.dial_udp().await?)
        }
    };
    let meter = crate::traffic::Meter::open(router, flow.src, app, true, target.clone(), &route);
    relay_session(flow, session, target, incoming, tx, meter).await
}

async fn relay_session(
    flow: Flow,
    session: Session,
    target: TargetAddr,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    meter: crate::traffic::Meter,
) -> io::Result<()> {
    const IDLE: Duration = Duration::from_secs(60);
    let start = Instant::now();
    let last_activity = AtomicU64::new(0);
    let active = || last_activity.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    let uplink = async {
        while let Some(data) = incoming.recv().await {
            session.send(&data, &target).await?;
            active();
            meter.up(data.len());
        }
        Ok(())
    };
    let downlink = async {
        let mut buf = vec![0; 65535];
        loop {
            let n = session.recv(&mut buf, &target).await?;
            active();
            reply(flow, &buf[..n], &tx).await?;
            meter.down(n);
        }
    };
    let idle = async {
        let mut deadline = start + IDLE;
        loop {
            sleep_until(deadline).await;
            deadline = start + Duration::from_millis(last_activity.load(Ordering::Relaxed)) + IDLE;
            if Instant::now() >= deadline {
                return Ok(());
            }
        }
    };
    // Framed reads and writes may only be cancelled when the entire session is dropped.
    tokio::select! {
        result = uplink => result,
        result = downlink => result,
        result = idle => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dialer::BoxFuture, rule::RuleSet, traffic::Meter};
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
        sync::{Mutex, Notify},
    };

    struct FramedSocket {
        stream: Mutex<DuplexStream>,
        header_read: Arc<Notify>,
        sent: mpsc::Sender<Vec<u8>>,
        peer: TargetAddr,
    }

    impl UdpPacketSocket for FramedSocket {
        fn send_to<'a>(
            &'a self,
            data: &'a [u8],
            _: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            Box::pin(async move {
                self.sent
                    .send(data.to_vec())
                    .await
                    .map_err(io::Error::other)?;
                Ok(data.len())
            })
        }

        fn recv_from<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
            Box::pin(async move {
                let mut stream = self.stream.lock().await;
                let len = stream.read_u16().await? as usize;
                self.header_read.notify_one();
                stream.read_exact(&mut buf[..len]).await?;
                Ok((len, self.peer.clone()))
            })
        }
    }

    #[tokio::test]
    async fn socks_control_close_stops_relay_during_continuous_upload() {
        use crate::dialer::{DirectDialer, OutboundUdpDialer};
        use crate::socks5::SocksOutbound;
        use tokio::net::TcpListener;
        use tokio::time::timeout;

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outbound = SocksOutbound {
            server: TargetAddr::Ip(tcp.local_addr().unwrap()),
            credentials: None,
            first_hop: true,
            underlay: Arc::new(DirectDialer),
        };
        let accept = async {
            let mut control = tcp.accept().await.unwrap().0;
            let mut header = [0; 3];
            control.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [5, 1, 0]);
            control.write_all(&[5, 0]).await.unwrap();
            control.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [5, 3, 0]);
            TargetAddr::read_socks_addr(&mut control).await.unwrap();
            let mut response = vec![5, 0, 0];
            TargetAddr::Ip(relay.local_addr().unwrap())
                .write_socks_addr(&mut response)
                .unwrap();
            control.write_all(&response).await.unwrap();
            control
        };
        let (session, control) = tokio::join!(outbound.dial_udp(), accept);
        let flow = Flow {
            src: "10.0.0.2:51001".parse().unwrap(),
            dst: "192.0.2.2:443".parse().unwrap(),
            tcp: false,
        };
        let target = TargetAddr::Ip(flow.dst);
        let router = Router::new(
            RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            Default::default(),
        );
        let meter = Meter::open(
            &router,
            flow.src,
            None,
            true,
            target.clone(),
            &RuleAction::Direct,
        );
        let (input, incoming) = mpsc::channel(32);
        let (tx, _replies) = mpsc::channel(1);
        let worker = tokio::spawn(relay_session(
            flow,
            Session::Proxy(session.unwrap()),
            target,
            incoming,
            tx,
            meter,
        ));
        let writer =
            tokio::spawn(async move { while input.send(b"data".to_vec()).await.is_ok() {} });
        let mut packet = [0; 64];
        let (n, _) = timeout(Duration::from_secs(2), relay.recv_from(&mut packet))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&packet[10..n], b"data");
        drop(control);
        let error = timeout(Duration::from_millis(100), worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(error
            .get_ref()
            .unwrap()
            .is::<crate::socks5::ControlFailure>());
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn uplink_preserves_partially_read_udp_frames() {
        let flow = Flow {
            src: "10.0.0.2:51000".parse().unwrap(),
            dst: "192.0.2.1:443".parse().unwrap(),
            tcp: false,
        };
        let target = TargetAddr::Ip(flow.dst);
        let router = Router::new(
            RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            Default::default(),
        );
        let meter = Meter::open(
            &router,
            flow.src,
            None,
            true,
            target.clone(),
            &RuleAction::Direct,
        );
        let (stream, mut peer) = tokio::io::duplex(256);
        let header_read = Arc::new(Notify::new());
        let (sent, mut observed) = mpsc::channel(1);
        let session = Session::Proxy(Box::new(FramedSocket {
            stream: Mutex::new(stream),
            header_read: header_read.clone(),
            sent,
            peer: target.clone(),
        }));
        let (input, incoming) = mpsc::channel(1);
        let (tx, mut replies) = mpsc::channel(1);
        let relay = relay_session(flow, session, target, incoming, tx, meter);
        let exercise = async {
            for payload in [b"first reply".as_slice(), b"second", b"third reply"] {
                peer.write_u16(payload.len() as u16).await.unwrap();
                header_read.notified().await;
                for data in [b"one", b"two"] {
                    input.send(data.to_vec()).await.unwrap();
                    assert_eq!(observed.recv().await.unwrap(), data);
                }
                peer.write_all(payload).await.unwrap();
                let packet = replies.recv().await.unwrap();
                let ip = smoltcp::wire::Ipv4Packet::new_checked(packet.as_slice()).unwrap();
                let udp = UdpPacket::new_checked(ip.payload()).unwrap();
                assert_eq!(udp.payload(), payload);
            }
            drop(input);
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (result, ()) = tokio::join!(relay, exercise);
            result.unwrap();
        })
        .await
        .unwrap();
    }
}
