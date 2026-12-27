use super::stack::Flow;
use crate::{
    dialer::{ConnectFailure, TargetAddr, UdpPacketSocket},
    dns_server,
    router::{Route, Router},
    rule::RuleAction,
};
use futures_util::{stream, Stream, StreamExt};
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
    Direct {
        socket: UdpSocket,
        peer: SocketAddr,
        block_stun: bool,
    },
    Proxy(Box<dyn UdpPacketSocket>),
}

// WebRTC can send STUN on a peer's dynamically negotiated UDP port.
// RFC 8489 section 5, including the framing length and magic cookie.
fn is_stun(data: &[u8]) -> bool {
    data.len() >= 20
        && data[0] & 0xc0 == 0
        && data[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && data[3] & 3 == 0
        && usize::from(u16::from_be_bytes([data[2], data[3]])) == data.len() - 20
}

impl Session {
    async fn send(&self, data: &[u8], target: &TargetAddr) -> io::Result<()> {
        let n = match self {
            Self::Direct {
                socket,
                peer,
                block_stun,
            } => {
                if *block_stun && is_stun(data) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "WebRTC protection blocked direct STUN",
                    ));
                }
                socket
                    .send(data)
                    .await
                    .map_err(|e| ConnectFailure::direct(*peer, e))?
            }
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
    async fn recv_reply(
        &self,
        flow: Flow,
        target: &TargetAddr,
        proxy_buf: &mut Vec<u8>,
    ) -> io::Result<(Vec<u8>, usize)> {
        match self {
            Self::Direct { socket, peer, .. } => {
                let (block, n) = crate::relay::ReadBlock::recv_udp(socket)
                    .await
                    .map_err(|e| ConnectFailure::direct(*peer, e))?;
                Ok((encode_reply(flow, &block.bytes[..n])?, n))
            }
            Self::Proxy(s) => {
                let (n, peer) = s
                    .recv_into(crate::dialer::UdpBuffer::packet(proxy_buf))
                    .await?;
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
                Ok((encode_reply(flow, &proxy_buf[..n])?, n))
            }
        }
    }
}
pub(super) async fn reply(flow: Flow, data: &[u8], tx: &mpsc::Sender<Vec<u8>>) -> io::Result<()> {
    tx.send(encode_reply(flow, data)?)
        .await
        .map_err(io::Error::other)
}

fn encode_reply(flow: Flow, data: &[u8]) -> io::Result<Vec<u8>> {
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
    Ok(packet)
}
pub(super) async fn run(
    flow: Flow,
    router: &Router,
    upstream: Option<SocketAddr>,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let first = incoming
        .recv()
        .await
        .expect("dispatcher enqueues the first datagram");
    if flow.dst.port() == 53 {
        let pool = router.fake_ip_pool.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "TUN DNS requires FakeIpPool")
        })?;
        let query = first;
        if query.len() < 12 || query[2] & 0x80 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DNS query header",
            ));
        }
        let answer = dns_server::answer(&query, pool, &router.rules, upstream).await;
        return reply(flow, &answer, &tx).await;
    }
    let Route {
        action,
        target,
        app,
        ..
    } = router
        .route(
            flow.src,
            &TargetAddr::Ip(flow.dst),
            None,
            None,
            Some(&first),
            true,
        )
        .await?;
    let mut route = action.clone();
    let mut observation = None;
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
            let socket = UdpSocket::from_std(crate::dialer::direct_udp_socket(addr.ip())?)?;
            socket
                .connect(addr)
                .await
                .map_err(|e| ConnectFailure::direct(addr, e))?;
            Session::Direct {
                socket,
                peer: addr,
                block_stun: router.block_stun,
            }
        }
        RuleAction::Proxy(tag) => {
            let ticket = router
                .adaptive
                .pin_udp(tag, &target, &first)?
                .map(|(ticket, trace)| {
                    observation = Some(trace);
                    ticket
                });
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
                if let Some(trace) = &observation {
                    trace.failed();
                }
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("outbound {tag} does not support UDP"),
                )
            })?;
            Session::Proxy(dialer.dial_udp().await.inspect_err(|_| {
                if let Some(trace) = &observation {
                    trace.failed();
                }
            })?)
        }
    };
    let meter = crate::traffic::Meter::open(
        router,
        flow.src,
        app,
        true,
        flow.reported_target(router, None),
        &route,
    );
    let idle = match &session {
        Session::Direct { .. } => &router.traffic.udp_direct,
        Session::Proxy(_) => &router.traffic.udp_proxy,
    };
    if let SessionEnd::Idle { replied } = relay_session(
        flow,
        session,
        target,
        datagrams(Some(first), incoming),
        tx,
        meter,
        observation.as_ref(),
    )
    .await
    .inspect_err(|_| {
        if let Some(trace) = &observation {
            trace.failed();
        }
    })? {
        idle.record(replied);
        if let (false, Some(trace)) = (replied, observation) {
            trace.no_reply();
        }
    }
    Ok(())
}

#[derive(Debug)]
enum SessionEnd {
    Closed,
    Idle { replied: bool },
}

fn datagrams(
    first: Option<Vec<u8>>,
    mut incoming: mpsc::Receiver<Vec<u8>>,
) -> impl Stream<Item = Vec<u8>> + Unpin {
    stream::iter(first).chain(stream::poll_fn(move |cx| incoming.poll_recv(cx)))
}

async fn relay_session(
    flow: Flow,
    session: Session,
    target: TargetAddr,
    mut incoming: impl Stream<Item = Vec<u8>> + Unpin,
    tx: mpsc::Sender<Vec<u8>>,
    meter: crate::traffic::Meter,
    observation: Option<&crate::adaptive::UdpFlow>,
) -> io::Result<SessionEnd> {
    const IDLE: Duration = Duration::from_secs(60);
    let start = Instant::now();
    let last_activity = AtomicU64::new(0);
    let active = || last_activity.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    let mut sent = false;
    let mut replied = false;
    let uplink = async {
        while let Some(data) = incoming.next().await {
            session.send(&data, &target).await?;
            if let (false, Some(trace)) = (sent, observation) {
                trace.sent();
            }
            sent = true;
            active();
            meter.up(data.len());
        }
        Ok(SessionEnd::Closed)
    };
    let downlink = async {
        let mut proxy_buf = Vec::new();
        loop {
            let (packet, n) = session.recv_reply(flow, &target, &mut proxy_buf).await?;
            active();
            tx.send(packet).await.map_err(io::Error::other)?;
            if let (false, Some(trace)) = (replied, observation) {
                trace.replied();
            }
            replied = true;
            meter.down(n);
        }
    };
    let idle = async {
        let mut deadline = start + IDLE;
        loop {
            sleep_until(deadline).await;
            deadline = start + Duration::from_millis(last_activity.load(Ordering::Relaxed)) + IDLE;
            if Instant::now() >= deadline {
                break;
            }
        }
    };
    // Framed reads and writes may only be cancelled when the entire session is dropped.
    tokio::select! {
        result = uplink => return result,
        result = downlink => return result,
        () = idle => {},
    }
    // Count only completed idle windows with at least one successful send.
    // Closing the TUN or cancelling an in-flight flow is not packet loss.
    Ok(if sent {
        SessionEnd::Idle { replied }
    } else {
        SessionEnd::Closed
    })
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

    #[tokio::test]
    async fn direct_udp_reports_only_idle_flows_and_preserves_replies() {
        let router = Arc::new(Router::new(
            RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            Default::default(),
        ));
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let flow = Flow {
            src: "10.0.0.2:42000".parse().unwrap(),
            dst: peer.local_addr().unwrap(),
            tcp: false,
        };
        for answer in [true, false] {
            let (input, incoming) = mpsc::channel(2);
            let (tx, mut output) = mpsc::channel(2);
            let r = router.clone();
            input.send(b"query".to_vec()).await.unwrap();
            let task = tokio::spawn(async move { run(flow, &r, None, incoming, tx).await });
            let mut buf = [0; 16];
            let (n, from) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"query");
            if answer {
                peer.send_to(b"reply", from).await.unwrap();
                let packet = tokio::time::timeout(Duration::from_secs(2), output.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(packet.ends_with(b"reply"));
            }
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(61)).await;
            task.await.unwrap().unwrap();
            tokio::time::resume();
        }
        let counters = &router.traffic.transfer_report()["udpIdle"];
        assert_eq!(
            counters["direct"],
            serde_json::json!({"answered":1,"unanswered":1})
        );
        assert_eq!(
            counters["proxy"],
            serde_json::json!({"answered":0,"unanswered":0})
        );
    }

    #[tokio::test]
    async fn web_rtc_protection_blocks_stun_on_nonstandard_direct_ports_only() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = TargetAddr::Ip(peer.local_addr().unwrap());
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        let mut direct = Session::Direct {
            socket,
            peer: peer.local_addr().unwrap(),
            block_stun: true,
        };
        let stun = [
            0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        let mut quic = stun;
        quic[0] = 0xc0;
        assert!(!is_stun(&stun[..19]));
        assert_eq!(
            direct.send(&stun, &target).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        direct.send(&quic, &target).await.unwrap();
        let Session::Direct { block_stun, .. } = &mut direct else {
            unreachable!()
        };
        *block_stun = false;
        direct.send(&stun, &target).await.unwrap();
        for expected in [quic, stun] {
            let mut buf = [0; 32];
            let n = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], expected);
        }
    }

    #[tokio::test]
    async fn direct_replies_keep_their_own_payload_across_pending_reads() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let connect = || async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dst = peer.local_addr().unwrap();
            socket.connect(dst).await.unwrap();
            let flow = Flow {
                src: socket.local_addr().unwrap(),
                dst,
                tcp: false,
            };
            (
                Session::Direct {
                    socket,
                    peer: dst,
                    block_stun: false,
                },
                flow,
                TargetAddr::Ip(dst),
            )
        };
        let (a, first, first_target) = connect().await;
        let (b, second, second_target) = connect().await;
        let mut first_buf = Vec::new();
        let mut second_buf = Vec::new();
        let large = (0..60_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        tokio::time::timeout(Duration::from_secs(5), async {
            let waiting = a.recv_reply(first, &first_target, &mut first_buf);
            tokio::pin!(waiting);
            assert!(futures_util::poll!(&mut waiting).is_pending());
            peer.send_to(&large, second.src).await.unwrap();
            let (queued, len) = b
                .recv_reply(second, &second_target, &mut second_buf)
                .await
                .unwrap();
            assert_eq!(len, large.len());
            peer.send_to(b"next", first.src).await.unwrap();
            assert_eq!(
                waiting.await.unwrap(),
                (encode_reply(first, b"next").unwrap(), 4)
            );
            peer.send_to(&[], second.src).await.unwrap();
            let empty = b
                .recv_reply(second, &second_target, &mut second_buf)
                .await
                .unwrap();
            assert_eq!(empty, (encode_reply(second, &[]).unwrap(), 0));
            assert_eq!(queued, encode_reply(second, &large).unwrap());
        })
        .await
        .unwrap();
        assert_eq!(first_buf.capacity(), 0);
        assert_eq!(second_buf.capacity(), 0);
    }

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

        fn recv_into<'a>(
            &'a self,
            output: crate::dialer::UdpBuffer<'a>,
        ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
            Box::pin(async move {
                let mut stream = self.stream.lock().await;
                let len = stream.read_u16().await? as usize;
                let buf = output.prepare(len);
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
            datagrams(None, incoming),
            tx,
            meter,
            None,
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
        let relay = relay_session(
            flow,
            session,
            target,
            datagrams(None, incoming),
            tx,
            meter,
            None,
        );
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
