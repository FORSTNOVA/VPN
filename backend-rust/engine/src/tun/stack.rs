use super::{udp, IpDevice, TunDevice};
use crate::{
    dialer::TargetAddr,
    inbound::mixed::sniff,
    router::{RouteResult, Router},
};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::ChecksumCapabilities,
    socket::tcp,
    time::{Duration as SmolDuration, Instant as SmolInstant},
    wire::*,
};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{mpsc, Semaphore},
    task::JoinSet,
    time::sleep,
};

const FLOW_LIMIT: usize = 4096;
const DNS_LIMIT: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) struct Flow {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub(super) tcp: bool,
}
struct Incoming {
    flow: Flow,
    opens: bool,
    data: Vec<u8>,
}
fn decode(packet: Vec<u8>) -> smoltcp::wire::Result<Option<Incoming>> {
    if packet.is_empty() {
        return Err(smoltcp::wire::Error);
    }
    let caps = ChecksumCapabilities::default();
    let (src, dst, proto, payload) = match IpVersion::of_packet(&packet)? {
        IpVersion::Ipv4 => {
            let p = Ipv4Packet::new_checked(packet.as_slice())?;
            let repr = Ipv4Repr::parse(&p, &caps)?;
            (
                IpAddress::from(repr.src_addr),
                IpAddress::from(repr.dst_addr),
                repr.next_header,
                p.payload(),
            )
        }
        IpVersion::Ipv6 => {
            let p = Ipv6Packet::new_checked(packet.as_slice())?;
            let repr = Ipv6Repr::parse(&p)?;
            (
                IpAddress::from(repr.src_addr),
                IpAddress::from(repr.dst_addr),
                repr.next_header,
                p.payload(),
            )
        }
    };
    if !src.is_unicast() || !dst.is_unicast() {
        return Err(smoltcp::wire::Error);
    }
    let (sport, dport, opens, data) = match proto {
        IpProtocol::Tcp => {
            let p = TcpPacket::new_checked(payload)?;
            let r = TcpRepr::parse(&p, &src, &dst, &caps)?;
            (
                r.src_port,
                r.dst_port,
                r.control == TcpControl::Syn && r.ack_number.is_none(),
                packet,
            )
        }
        IpProtocol::Udp => {
            let p = UdpPacket::new_checked(payload)?;
            let r = UdpRepr::parse(&p, &src, &dst, &caps)?;
            (r.src_port, r.dst_port, true, p.payload().to_vec())
        }
        _ => return Ok(None),
    };
    Ok(Some(Incoming {
        flow: Flow {
            src: SocketAddr::new(src.into(), sport),
            dst: SocketAddr::new(dst.into(), dport),
            tcp: proto == IpProtocol::Tcp,
        },
        opens,
        data,
    }))
}
/// Accepts flows after the IP stack has decoded UDP or accepted a TCP stream.
pub trait FlowHandler: Send + Sync {
    fn tcp(&self, src: SocketAddr, dst: SocketAddr, stream: DuplexStream)
        -> crate::dialer::BoxFuture<'_, io::Result<()>>;
    /// DNS gets one request per invocation. Other UDP flows share a receiver across datagrams.
    fn udp(&self, src: SocketAddr, dst: SocketAddr, packets: mpsc::Receiver<Vec<u8>>,
        replies: UdpReplies) -> crate::dialer::BoxFuture<'_, io::Result<()>>;
}

pub struct UdpReplies {
    flow: Flow,
    output: mpsc::Sender<Vec<u8>>,
}
impl UdpReplies {
    pub async fn send(&self, payload: &[u8]) -> io::Result<()> {
        udp::reply(self.flow, payload, &self.output).await
    }
}

struct RoutedFlows {
    router: Arc<Router>,
    dns_upstream: Option<SocketAddr>,
}
impl FlowHandler for RoutedFlows {
    fn tcp(&self, src: SocketAddr, dst: SocketAddr, stream: DuplexStream)
        -> crate::dialer::BoxFuture<'_, io::Result<()>> {
        Box::pin(relay(Flow { src, dst, tcp: true }, &self.router, stream))
    }
    fn udp(&self, _: SocketAddr, _: SocketAddr, packets: mpsc::Receiver<Vec<u8>>,
        replies: UdpReplies) -> crate::dialer::BoxFuture<'_, io::Result<()>> {
        Box::pin(udp::run(replies.flow, &self.router, self.dns_upstream, packets, replies.output))
    }
}

pub struct TunStack {
    handler: Arc<dyn FlowHandler>,
}
impl TunStack {
    pub fn new(router: Arc<Router>, dns_upstream: Option<SocketAddr>) -> Self {
        Self::with_handler(Arc::new(RoutedFlows { router, dns_upstream }))
    }
    pub fn with_handler(handler: Arc<dyn FlowHandler>) -> Self {
        Self { handler }
    }
    /// Dropping the run future drops the device and cancels all flow workers.
    pub async fn run(self, mut device: impl TunDevice) -> io::Result<()> {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1024);
        let (dns_tx, mut dns_rx) = mpsc::channel::<Vec<u8>>(256);
        #[cfg(target_os = "android")]
        let mut last_error_log = None::<Instant>;
        let mut workers = JoinSet::new();
        let flow_slots = Arc::new(Semaphore::new(FLOW_LIMIT));
        let dns_slots = Arc::new(Semaphore::new(DNS_LIMIT));
        let mut flows = HashMap::<Flow, (mpsc::Sender<Vec<u8>>, tokio::task::Id)>::new();
        loop {
            drain_dns(&device, &mut dns_rx).await?;
            tokio::select! {
                done = workers.join_next_with_id(), if !workers.is_empty() => {
                    let (id, (flow, result)) = done.expect("active flow worker").map_err(io::Error::other)?;
                    if flows.get(&flow).is_some_and(|(_, current)| *current == id) {
                        flows.remove(&flow);
                    }
                    if let Err(err) = result {
                        #[cfg(target_os = "android")]
                        if last_error_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
                            crate::android_network_log(&format!("TUN {}: {err}", if flow.tcp { "TCP" } else { "UDP" }));
                            last_error_log = Some(Instant::now());
                        }
                        eprintln!("TUN {flow:?}: {err}");
                    }
                }
                Some(packet) = dns_rx.recv() => device.send_packet(&packet).await?,
                Some(packet) = rx.recv() => {
                    drain_dns(&device, &mut dns_rx).await?;
                    device.send_packet(&packet).await?;
                    for _ in 0..16 {
                        let Ok(packet) = rx.try_recv() else { break };
                        drain_dns(&device, &mut dns_rx).await?;
                        device.send_packet(&packet).await?;
                    }
                }
                packet = device.recv_packet() => {
                    let msg = match decode(packet?) {
                        Ok(Some(msg)) => msg,
                        Ok(None) => continue, // Not a TCP or UDP packet.
                        Err(err) => {
                            eprintln!("invalid TUN packet: {err}");
                            continue;
                        }
                    };
                    let flow = msg.flow;
                    if let Some((sender, _)) = flows.get(&flow).filter(|(s, _)| !s.is_closed()) {
                        // Congestion on one flow must not stall unrelated flows.
                        if let Err(err) = sender.try_send(msg.data) {
                            eprintln!("TUN {flow:?}: {err}");
                        }
                        continue;
                    }
                    if !msg.opens {
                        continue; // Only a SYN can create TCP state.
                    }
                    let dns = !flow.tcp && flow.dst.port() == 53;
                    let (slots, output) = if dns { (&dns_slots, &dns_tx) } else { (&flow_slots, &tx) };
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        eprintln!("TUN flow limit reached for {flow:?}");
                        continue;
                    };
                    let (sender, input) = mpsc::channel(if dns { 1 } else { 512 });
                    sender.try_send(msg.data).expect("empty flow queue");
                    let output = output.clone();
                    let handler = self.handler.clone();
                    let worker = workers.spawn(async move {
                        let _permit = permit;
                        let result = if flow.tcp {
                            tcp_flow(flow, handler.as_ref(), input, output).await
                        } else {
                            handler.udp(flow.src, flow.dst, input, UdpReplies { flow, output }).await
                        };
                        (flow, result)
                    });
                    if !dns {
                        flows.insert(flow, (sender, worker.id()));
                    }
                }
            }
        }
    }
}

async fn drain_dns(
    device: &impl TunDevice,
    dns_rx: &mut mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    // Drain the current backlog. New arrivals must still give input and worker joins a turn.
    for _ in 0..dns_rx.max_capacity() {
        let Ok(packet) = dns_rx.try_recv() else { break };
        device.send_packet(&packet).await?;
    }
    Ok(())
}

async fn relay(flow: Flow, router: &Router, mut stream: DuplexStream) -> io::Result<()> {
    let mut prefix = Vec::new();
    let host = if router
        .fake_ip_pool
        .as_ref()
        .is_some_and(|p| p.is_fake_ip(flow.dst.ip()))
    {
        None
    } else {
        sniff(&mut stream, &mut prefix).await?
    };
    match router
        .dial_tcp(flow.src, &TargetAddr::Ip(flow.dst), host.as_deref())
        .await?
    {
        RouteResult::Reject => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP rejected by rule",
        )),
        RouteResult::Connected {
            stream: remote,
            action,
        } => {
            let destination = host.or_else(|| {
                router
                    .fake_ip_pool
                    .as_ref()
                    .and_then(|pool| pool.lookup(flow.dst.ip()))
            });
            let target = destination.map_or_else(
                || TargetAddr::Ip(flow.dst),
                |h| TargetAddr::domain(h, flow.dst.port()),
            );
            let meter =
                crate::traffic::Meter::open(router, flow.src, flow.dst, false, target, &action)?;
            let mut remote = crate::traffic::MeteredStream(remote, meter);
            remote.write_all(&prefix).await?;
            // The client may wait for a reply before writing another byte.
            remote.flush().await?;
            crate::relay::copy(&mut stream, &mut remote).await?;
            Ok(())
        }
    }
}

fn listening_socket(dst: SocketAddr) -> io::Result<tcp::Socket<'static>> {
    let buffer = || tcp::SocketBuffer::new(vec![0; 262144]);
    let mut sock = tcp::Socket::new(buffer(), buffer());
    sock.listen(dst).map_err(io::Error::other)?;
    sock.set_timeout(Some(SmolDuration::from_secs(120)));
    sock.set_keep_alive(Some(SmolDuration::from_secs(30)));
    Ok(sock)
}

async fn abort_and_flush(
    iface: &mut Interface,
    dev: &mut IpDevice,
    sockets: &mut SocketSet<'_>,
    handle: smoltcp::iface::SocketHandle,
    now: SmolInstant,
    output: &mpsc::Sender<Vec<u8>>,
) {
    let sock = sockets.get_mut::<tcp::Socket>(handle);
    if sock.state() != tcp::State::Closed {
        sock.abort();
        iface.poll(now, dev, sockets);
        while let Some(packet) = dev.transmitted.pop_front() {
            if output.send(packet).await.is_err() {
                break; // The TUN output is gone. Preserve the flow's original error.
            }
        }
    }
}

async fn tcp_flow(
    flow: Flow,
    handler: &dyn FlowHandler,
    mut input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let mut dev = IpDevice::default();
    let start = Instant::now();
    let now = || SmolInstant::from_millis(start.elapsed().as_millis() as i64);
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut iface = Interface::new(config, &mut dev, now());
    iface.update_ip_addrs(|a| a.push(IpCidr::new(flow.dst.ip().into(), 0)).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(listening_socket(flow.dst)?);
    let (bridge, client) = tokio::io::duplex(262144);
    let (mut reader, mut writer) = tokio::io::split(bridge);
    let relay = handler.tcp(flow.src, flow.dst, client);
    tokio::pin!(relay);
    let (mut started, mut finished, mut sent_fin, mut received_fin) = (false, false, false, false);
    let mut downstream = vec![0u8; 32768];
    let mut upstream = vec![0u8; 32768];
    // The dispatcher enqueues the initial SYN before spawning us.
    dev.received.push_back(input.recv().await.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "TCP flow closed before initial SYN",
        )
    })?);
    let result = async {
        loop {
            // Include the packet from select (or the initial SYN) in this poll's batch.
            for _ in dev.received.len()..64 {
                let Ok(packet) = input.try_recv() else { break };
                dev.received.push_back(packet);
            }
            let time = now();
            iface.poll(time, &mut dev, &mut sockets);
            if !dev.transmitted.is_empty() {
                // smoltcp dispatches at most one TCP segment per socket per poll.
                // Drain ready segments before waiting for another ACK.
                const MAX_TX_BURST: usize = 32;
                for _ in dev.transmitted.len()..MAX_TX_BURST {
                    if iface.poll_egress(time, &mut dev, &mut sockets)
                        == smoltcp::iface::PollResult::None
                    {
                        break;
                    }
                }
            }
            while let Some(p) = dev.transmitted.pop_front() {
                output.send(p).await.map_err(io::Error::other)?;
            }
            let delay = iface.poll_delay(time, &sockets);
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            if matches!(sock.state(), tcp::State::Closed | tcp::State::Listen) {
                return Ok(());
            }
            started |= matches!(
                sock.state(),
                tcp::State::Established | tcp::State::CloseWait
            );
            let n = if sock.can_recv() {
                sock.peek_slice(&mut upstream).map_err(io::Error::other)?
            } else {
                0
            };
            if started && !sock.may_recv() && n == 0 && !received_fin {
                writer.shutdown().await?;
                received_fin = true;
            }
            let space = downstream
                .len()
                .min(sock.send_capacity() - sock.send_queue());
            tokio::select! {
                result = &mut relay, if started && !finished => {
                    finished = true;
                    result?;
                }
                count = writer.write(&upstream[..n]), if n > 0 => {
                    let count = count?;
                    if count == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    sock.recv_slice(&mut upstream[..count]).map_err(io::Error::other)?;
                }
                count = reader.read(&mut downstream[..space]), if sock.can_send() && !sent_fin => {
                    let count = count?;
                    if count == 0 {
                        sock.close();
                        sent_fin = true;
                    } else {
                        sock.send_slice(&downstream[..count]).map_err(io::Error::other)?;
                    }
                }
                packet = input.recv() => {
                    let Some(packet) = packet else { return Ok(()) };
                    dev.received.push_back(packet);
                }
                _ = async {
                    match delay {
                        Some(delay) => sleep(Duration::from_millis(delay.total_millis())).await,
                        None => std::future::pending().await,
                    }
                } => {}

            }
        }
    }
    .await;
    if result.is_err() {
        abort_and_flush(&mut iface, &mut dev, &mut sockets, handle, now(), &output).await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dialer::BoxFuture, tun::MemoryTun};
    use tokio::sync::Notify;

    fn tcp_test_flow() -> Flow {
        Flow {
            src: SocketAddr::from(([198, 18, 0, 1], 41000)),
            dst: SocketAddr::from(([198, 18, 0, 2], 443)),
            tcp: true,
        }
    }

    // Start at sequence 0. The SYN consumes one byte of sequence space.
    fn client_segment(flow: Flow, ack: Option<TcpSeqNumber>, payload: &[u8]) -> Vec<u8> {
        let tcp = TcpRepr {
            src_port: flow.src.port(),
            dst_port: flow.dst.port(),
            control: if ack.is_some() {
                TcpControl::None
            } else {
                TcpControl::Syn
            },
            seq_number: TcpSeqNumber(i32::from(ack.is_some())),
            ack_number: ack,
            window_len: 65535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload,
        };
        let ip = IpRepr::new(
            flow.src.ip().into(),
            flow.dst.ip().into(),
            IpProtocol::Tcp,
            tcp.buffer_len(),
            64,
        );
        let mut packet = vec![0; ip.header_len() + tcp.buffer_len()];
        let caps = ChecksumCapabilities::default();
        ip.emit(&mut packet, &caps);
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut packet[ip.header_len()..]),
            &ip.src_addr(),
            &ip.dst_addr(),
            &caps,
        );
        packet
    }

    fn server_segment(packet: &[u8]) -> TcpRepr<'_> {
        let ip = Ipv4Packet::new_checked(packet).unwrap();
        let caps = ChecksumCapabilities::default();
        let repr = Ipv4Repr::parse(&ip, &caps).unwrap();
        TcpRepr::parse(
            &TcpPacket::new_checked(ip.payload()).unwrap(),
            &repr.src_addr.into(),
            &repr.dst_addr.into(),
            &caps,
        )
        .unwrap()
    }

    #[test]
    fn idle_tcp_survives_with_keepalive_acks_and_expires_without_them() {
        let flow = tcp_test_flow();
        let mut dev = IpDevice::default();
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::ZERO,
        );
        iface.update_ip_addrs(|a| a.push(IpCidr::new(flow.dst.ip().into(), 0)).unwrap());
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(listening_socket(flow.dst).unwrap());
        dev.received.push_back(client_segment(flow, None, &[]));
        iface.poll(SmolInstant::ZERO, &mut dev, &mut sockets);
        let ack = server_segment(&dev.transmitted.pop_front().unwrap()).seq_number + 1;
        dev.received.push_back(client_segment(flow, Some(ack), &[]));
        iface.poll(SmolInstant::ZERO, &mut dev, &mut sockets);
        for seconds in [30, 60, 90, 120, 150] {
            let now = SmolInstant::from_secs(seconds);
            iface.poll(now, &mut dev, &mut sockets);
            let packet = dev.transmitted.pop_front().expect("missing keepalive");
            let probe = server_segment(&packet);
            assert_eq!(probe.control, TcpControl::None);
            assert_eq!(probe.seq_number, ack - 1);
            assert_eq!(probe.payload, &[0]);
            dev.received.push_back(client_segment(flow, Some(ack), &[]));
            iface.poll(now, &mut dev, &mut sockets);
            assert_eq!(
                sockets.get::<tcp::Socket>(handle).state(),
                tcp::State::Established
            );
        }
        iface.poll(SmolInstant::from_secs(270), &mut dev, &mut sockets);
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Closed
        );
    }

    struct Download(Vec<u8>);

    impl FlowHandler for Download {
        fn tcp(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            mut stream: DuplexStream,
        ) -> BoxFuture<'_, io::Result<()>> {
            Box::pin(async move { stream.write_all(&self.0).await })
        }

        fn udp(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            _: mpsc::Receiver<Vec<u8>>,
            _: UdpReplies,
        ) -> BoxFuture<'_, io::Result<()>> {
            unreachable!("TCP-only test")
        }
    }

    #[tokio::test]
    async fn tcp_flow_services_tun_acks_during_sustained_download() {
        let flow = tcp_test_flow();
        let download = Download((0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect());
        // Room for one 32-segment burst of ACKs. Keep output shallow so the peer
        // can return those ACKs while the relay still has data ready to read.
        let (input, rx) = mpsc::channel(40);
        let (output, tx_packets) = mpsc::channel(1);
        let mut peer = MemoryTun {
            rx: tx_packets,
            tx: input,
        };
        let expected = &download.0;
        let exercise = async move {
            peer.send_packet(&client_segment(flow, None, &[]))
                .await
                .unwrap();
            let syn_ack = peer.recv_packet().await.unwrap();
            let syn = server_segment(&syn_ack);
            assert_eq!(syn.control, TcpControl::Syn);
            let mut ack = syn.seq_number + 1;
            peer.send_packet(&client_segment(flow, Some(ack), &[]))
                .await
                .unwrap();
            let mut received = 0;
            loop {
                let packet = peer.recv_packet().await.unwrap();
                let segment = server_segment(&packet);
                assert_eq!(segment.seq_number, ack);
                let end = received + segment.payload.len();
                assert_eq!(segment.payload, &expected[received..end]);
                received = end;
                let fin = segment.control == TcpControl::Fin;
                ack = ack + segment.payload.len() + usize::from(fin);
                peer.send_packet(&client_segment(flow, Some(ack), &[]))
                    .await
                    .unwrap();
                if fin {
                    assert_eq!(received, expected.len());
                    break;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (result, ()) = tokio::join!(tcp_flow(flow, &download, rx, output), exercise);
            result.unwrap();
        })
        .await
        .expect("download stalled with TUN ACKs pending");
    }

    enum Failure {
        Relay,
        BridgeWrite,
    }

    impl FlowHandler for Failure {
        fn tcp(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            stream: DuplexStream,
        ) -> BoxFuture<'_, io::Result<()>> {
            match self {
                Self::Relay => Box::pin(async move {
                    drop(stream);
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "relay failed",
                    ))
                }),
                Self::BridgeWrite => {
                    // The bridge peer must be gone before the first upstream write.
                    drop(stream);
                    Box::pin(std::future::pending())
                }
            }
        }

        fn udp(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            _: mpsc::Receiver<Vec<u8>>,
            _: UdpReplies,
        ) -> BoxFuture<'_, io::Result<()>> {
            unreachable!("TCP-only test")
        }
    }

    #[tokio::test]
    async fn tcp_flow_flushes_reset_on_relay_and_bridge_write_errors() {
        for (failure, kind) in [
            (Failure::Relay, io::ErrorKind::ConnectionReset),
            (Failure::BridgeWrite, io::ErrorKind::BrokenPipe),
        ] {
            let flow = tcp_test_flow();
            let (input, rx) = mpsc::channel(4);
            let (output, mut tx_packets) = mpsc::channel::<Vec<u8>>(8);
            let peer = async {
                input.send(client_segment(flow, None, &[])).await.unwrap();
                let syn_ack = tx_packets.recv().await.unwrap();
                let reply = server_segment(&syn_ack);
                assert_eq!(reply.control, TcpControl::Syn);
                assert_eq!(reply.ack_number, Some(TcpSeqNumber(1)));
                input
                    .send(client_segment(flow, Some(reply.seq_number + 1), b"x"))
                    .await
                    .unwrap();
                while let Some(packet) = tx_packets.recv().await {
                    if server_segment(&packet).control == TcpControl::Rst {
                        let reset = decode(packet).unwrap().unwrap().flow;
                        assert_eq!((reset.src, reset.dst), (flow.dst, flow.src));
                        return;
                    }
                }
                panic!("flow exited without a TCP reset");
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(tcp_flow(flow, &failure, rx, output), peer)
            })
            .await
            .unwrap();
            assert_eq!(result.unwrap_err().kind(), kind);
        }
    }

    struct HeldFlows(RoutedFlows);

    impl FlowHandler for HeldFlows {
        fn tcp(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            _: DuplexStream,
        ) -> BoxFuture<'_, io::Result<()>> {
            unreachable!("UDP-only test")
        }

        fn udp(
            &self,
            src: SocketAddr,
            dst: SocketAddr,
            mut packets: mpsc::Receiver<Vec<u8>>,
            replies: UdpReplies,
        ) -> BoxFuture<'_, io::Result<()>> {
            if dst.port() == 53 {
                return self.0.udp(src, dst, packets, replies);
            }
            Box::pin(async move {
                while let Some(packet) = packets.recv().await {
                    replies.send(&packet).await?;
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn tun_serves_dns_at_the_ordinary_flow_limit() {
        let mut router = Router::new(
            crate::rule::RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            HashMap::new(),
        );
        router.fake_ip_pool = Some(Arc::new(crate::dns::FakeIpPool::default()));
        let handler = HeldFlows(RoutedFlows {
            router: Arc::new(router),
            dns_upstream: None,
        });
        let (device, mut peer) = MemoryTun::pair(16);
        let stack = TunStack::with_handler(Arc::new(handler)).run(device);
        let exercise = async {
            let return_flow = |dest_port, source_port| Flow {
                src: SocketAddr::from(([198, 18, 0, 2], dest_port)),
                dst: SocketAddr::from(([198, 18, 0, 1], source_port)),
                tcp: false,
            };
            for port in 1..=FLOW_LIMIT as u16 {
                udp::reply(return_flow(443, port), b"hold", &peer.tx)
                    .await
                    .unwrap();
                let msg = decode(peer.recv_packet().await.unwrap()).unwrap().unwrap();
                assert_eq!(msg.flow.dst.port(), port);
                assert_eq!(msg.data, b"hold");
            }
            // Exceed the DNS quota over time. Send two packets per source port before reading.
            for port in 1..=DNS_LIMIT as u16 + 1 {
                let mut query = *b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04load\x04test\x00\x00\x01\x00\x01";
                for id in [1, 2] {
                    query[1] = id;
                    udp::reply(return_flow(53, port), &query, &peer.tx)
                        .await
                        .unwrap();
                }
                let mut ids = Vec::new();
                for _ in 0..2 {
                    let msg = decode(peer.recv_packet().await.unwrap()).unwrap().unwrap();
                    assert_eq!((msg.flow.src.port(), msg.flow.dst.port()), (53, port));
                    assert_eq!(&msg.data[6..8], &[0, 1]);
                    assert!(msg.data.ends_with(&[198, 18, 0, 3]));
                    ids.push(msg.data[1]);
                }
                ids.sort_unstable();
                assert_eq!(ids, [1, 2]);
            }
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::select! {
                result = stack => panic!("TUN stack exited: {result:?}"),
                () = exercise => {}
            }
        })
        .await
        .expect("DNS or ordinary flow stalled");
    }

    struct BurstHandler {
        ordinary_queued: Notify,
        dns_queued: Notify,
    }

    impl FlowHandler for BurstHandler {
        fn tcp(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            _: DuplexStream,
        ) -> BoxFuture<'_, io::Result<()>> {
            unreachable!("UDP-only test")
        }

        fn udp(
            &self,
            _: SocketAddr,
            dst: SocketAddr,
            _: mpsc::Receiver<Vec<u8>>,
            replies: UdpReplies,
        ) -> BoxFuture<'_, io::Result<()>> {
            Box::pin(async move {
                if dst.port() == 53 {
                    self.ordinary_queued.notified().await;
                    replies.send(b"dns").await?;
                    self.dns_queued.notify_one();
                } else {
                    for _ in 0..512 {
                        replies.send(b"data").await?;
                    }
                    self.ordinary_queued.notify_one();
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn tun_dns_reply_overtakes_queued_udp_data() {
        let handler = Arc::new(BurstHandler {
            ordinary_queued: Notify::new(),
            dns_queued: Notify::new(),
        });
        let (device, mut peer) = MemoryTun::pair(1);
        let stack = TunStack::with_handler(handler.clone()).run(device);
        let exercise = async {
            for port in [53, 443] {
                // reply() reverses endpoints, so give it the return flow to inject a request.
                let return_flow = Flow {
                    src: SocketAddr::from(([198, 18, 0, 2], port)),
                    dst: SocketAddr::from(([198, 18, 0, 1], 50000)),
                    tcp: false,
                };
                udp::reply(return_flow, b"request", &peer.tx).await.unwrap();
            }
            handler.dns_queued.notified().await;
            // Only one ordinary packet can be in the device and one more in send_packet.
            let mut ordinary_before_dns = 0;
            loop {
                let msg = decode(peer.recv_packet().await.unwrap()).unwrap().unwrap();
                if msg.flow.src.port() == 53 {
                    assert_eq!(msg.data, b"dns");
                    break;
                }
                assert_eq!(msg.data, b"data");
                ordinary_before_dns += 1;
                assert!(ordinary_before_dns <= 2, "queued ordinary reply overtook DNS");
            }
            let next = decode(peer.recv_packet().await.unwrap()).unwrap().unwrap();
            assert_eq!((next.flow.src.port(), next.data.as_slice()), (443, &b"data"[..]));
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = stack => panic!("TUN stack exited: {result:?}"),
                () = exercise => {}
            }
        })
        .await
        .expect("DNS reply stalled behind ordinary traffic");
    }
}
