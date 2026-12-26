use super::{udp, Incident, IpDevice, TunDevice, TunnelHealth};
use crate::{
    dialer::TargetAddr,
    inbound::mixed::sniff,
    relay::RelayReader,
    router::{RouteResult, Router},
};
use futures_util::FutureExt;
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
    io::{AsyncBufReadExt, AsyncWriteExt, DuplexStream},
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
impl Flow {
    /// The pinned socket address is private to the dialer. Keep the original
    /// destination in the traffic ledger for both TCP and UDP.
    pub(super) fn reported_target(&self, router: &Router, host: Option<String>) -> TargetAddr {
        let name = host.or_else(|| router.fake_ip_pool.as_ref()?.lookup(self.dst.ip()));
        match name {
            Some(name) => TargetAddr::domain(name, self.dst.port()),
            None => TargetAddr::Ip(self.dst),
        }
    }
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
    fn tcp(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        stream: DuplexStream,
    ) -> crate::dialer::BoxFuture<'_, io::Result<()>>;
    /// DNS gets one request per invocation. Other UDP flows share a receiver across datagrams.
    fn udp(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        packets: mpsc::Receiver<Vec<u8>>,
        replies: UdpReplies,
    ) -> crate::dialer::BoxFuture<'_, io::Result<()>>;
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
    fn tcp(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        stream: DuplexStream,
    ) -> crate::dialer::BoxFuture<'_, io::Result<()>> {
        Box::pin(relay(
            Flow {
                src,
                dst,
                tcp: true,
            },
            &self.router,
            stream,
        ))
    }
    fn udp(
        &self,
        _: SocketAddr,
        _: SocketAddr,
        packets: mpsc::Receiver<Vec<u8>>,
        replies: UdpReplies,
    ) -> crate::dialer::BoxFuture<'_, io::Result<()>> {
        Box::pin(udp::run(
            replies.flow,
            &self.router,
            self.dns_upstream,
            packets,
            replies.output,
        ))
    }
}

pub struct TunStack {
    handler: Arc<dyn FlowHandler>,
    health: TunnelHealth,
}
impl TunStack {
    pub fn new(router: Arc<Router>, dns_upstream: Option<SocketAddr>) -> Self {
        Self::with_handler(Arc::new(RoutedFlows {
            router,
            dns_upstream,
        }))
    }
    pub fn with_handler(handler: Arc<dyn FlowHandler>) -> Self {
        Self {
            handler,
            health: TunnelHealth::default(),
        }
    }

    pub fn with_health(mut self, health: TunnelHealth) -> Self {
        self.health = health;
        self
    }

    /// Keep the device, DNS guards, router and active exit outside the failed
    /// packet pump. Dropping this future cancels both the pump and any backoff.
    pub async fn run_supervised(self, mut device: impl TunDevice) -> io::Result<()> {
        self.supervise(&mut device, Duration::from_secs(1)).await
    }

    async fn supervise(&self, device: &mut impl TunDevice, unit: Duration) -> io::Result<()> {
        self.health.note(Incident::TunnelStarted, None, 0);
        let mut attempt = 0u8;
        loop {
            let started = Instant::now();
            let pump = async {
                // The first retry is non-destructive. Only refresh the owned
                // session on repeated failure. Never re-use an external fd.
                if attempt >= 2 {
                    device.restart_io()?;
                }
                self.drive(device, attempt).await
            };
            let (kind, error) = match std::panic::AssertUnwindSafe(pump).catch_unwind().await {
                Ok(Ok(())) => (
                    Incident::TunnelIo,
                    io::Error::from(io::ErrorKind::UnexpectedEof),
                ),
                Ok(Err(e)) => (Incident::TunnelIo, e),
                Err(_) => (
                    Incident::TunnelPanic,
                    io::Error::other("TUN packet pump panicked"),
                ),
            };
            if started.elapsed() >= Duration::from_secs(60) {
                attempt = 0;
            }
            self.health.note(kind, error.raw_os_error(), attempt);
            if attempt >= 3 {
                self.health
                    .note(Incident::Exhausted, error.raw_os_error(), attempt);
                return Err(error);
            }
            attempt += 1;
            self.health.note(Incident::Retrying, None, attempt);
            sleep(unit * (1 << (attempt - 1))).await;
        }
    }

    /// Dropping the run future drops the device and cancels all flow workers.
    pub async fn run(self, mut device: impl TunDevice) -> io::Result<()> {
        self.drive(&mut device, 0).await
    }

    async fn drive(&self, device: &mut impl TunDevice, mut recovering: u8) -> io::Result<()> {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1024);
        let (dns_tx, mut dns_rx) = mpsc::channel::<Vec<u8>>(256);
        let mut workers = JoinSet::new();
        let flow_slots = Arc::new(Semaphore::new(FLOW_LIMIT));
        let dns_slots = Arc::new(Semaphore::new(DNS_LIMIT));
        let mut flows = HashMap::<Flow, (mpsc::Sender<Vec<u8>>, tokio::task::Id)>::new();
        loop {
            drain_dns(device, &mut dns_rx).await?;
            tokio::select! {
                done = workers.join_next_with_id(), if !workers.is_empty() => {
                    let Some(done) = done else { continue };
                    let (id, (flow, result)) = match done {
                        Ok(completed) => completed,
                        Err(error) => {
                            // A flow can be replaced before its failed worker is reaped.
                            // Remove only the exact task, never a successor on the same tuple.
                            flows.retain(|_, (_, id)| *id != error.id());
                            let kind = if error.is_panic() { Incident::FlowPanic } else { Incident::FlowCancelled };
                            self.health.note(kind, None, 0);
                            continue;
                        }
                    };
                    if flows.get(&flow).is_some_and(|(_, current)| *current == id) {
                        flows.remove(&flow);
                    }
                    if let Err(err) = result {
                        self.health.remote_error(&err);
                    }
                }
                Some(packet) = dns_rx.recv() => device.send_packet(&packet).await?,
                Some(packet) = rx.recv() => {
                    drain_dns(device, &mut dns_rx).await?;
                    device.send_packet(&packet).await?;
                    for _ in 0..16 {
                        let Ok(packet) = rx.try_recv() else { break };
                        drain_dns(device, &mut dns_rx).await?;
                        device.send_packet(&packet).await?;
                    }
                }
                packet = device.recv_packet() => {
                    let packet = packet?;
                    // Only announce recovery when packet I/O actually works again.
                    if recovering != 0 {
                        self.health.note(Incident::Recovered, None, recovering);
                        recovering = 0;
                    }
                    let msg = match decode(packet) {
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
                        let _ = sender.try_send(msg.data);
                        continue;
                    }
                    if !msg.opens {
                        continue; // Only a SYN can create TCP state.
                    }
                    let dns = !flow.tcp && flow.dst.port() == 53;
                    let (slots, output) = if dns { (&dns_slots, &dns_tx) } else { (&flow_slots, &tx) };
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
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
        .dial_metered(flow.src, &TargetAddr::Ip(flow.dst), host.as_deref(), None)
        .await?
    {
        RouteResult::Reject => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP rejected by rule",
        )),
        RouteResult::Connected {
            stream: remote,
            action,
            app,
        } => {
            let target = flow.reported_target(router, host);
            let meter = crate::traffic::Meter::open(router, flow.src, app, false, target, &action);
            let mut remote = crate::traffic::MeteredStream(remote, meter);
            remote.write_all(&prefix).await?;
            drop(prefix);
            // The client may wait for a reply before writing another byte.
            remote.flush().await?;
            crate::relay::copy(&mut stream, &mut remote).await?;
            Ok(())
        }
    }
}

const TCP_WINDOW: usize = 256 * 1024;
const BRIDGE_CHUNK: usize = 32 * 1024;

fn listening_socket(dst: SocketAddr) -> io::Result<tcp::Socket<'static>> {
    let mut sock = tcp::Socket::new_growing(TCP_WINDOW);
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
    // TCP already owns the full advertised window. Bound the local handoff
    // to one transfer per direction so a drained queue stays small after a burst.
    let (bridge, client) = tokio::io::duplex(BRIDGE_CHUNK);
    let (reader, mut writer) = tokio::io::split(bridge);
    let mut reader = RelayReader::new(reader);
    let relay = handler.tcp(flow.src, flow.dst, client);
    tokio::pin!(relay);
    let (mut started, mut finished, mut sent_fin, mut received_fin) = (false, false, false, false);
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
            if started && !sock.may_recv() && !received_fin {
                writer.shutdown().await?;
                received_fin = true;
            }
            let can_send = sock.can_send() && !sent_fin;
            let space = BRIDGE_CHUNK.min(sock.send_capacity() - sock.send_queue());
            // Peek only the contiguous part. A cancelled write leaves the ring
            // untouched, and a partial write consumes exactly the accepted bytes.
            let upstream = if sock.can_recv() {
                sock.peek(BRIDGE_CHUNK).map_err(io::Error::other)?
            } else {
                &[]
            };
            tokio::select! {
                result = &mut relay, if started && !finished => {
                    finished = true;
                    result?;
                }
                count = writer.write(upstream), if !upstream.is_empty() => {
                    let count = count?;
                    if count == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    sock.recv(|_| (count, ())).map_err(io::Error::other)?;
                }
                data = reader.fill_up_to(space), if can_send => {
                    let data = data?;
                    if data.is_empty() {
                        sock.close();
                        sent_fin = true;
                    } else {
                        let sent = sock.send_slice(data).map_err(io::Error::other)?;
                        debug_assert_eq!(sent, data.len());
                        reader.consume(sent);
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
        client_segment_at(flow, ack, 0, payload)
    }

    fn client_segment_at(
        flow: Flow,
        ack: Option<TcpSeqNumber>,
        offset: usize,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp = TcpRepr {
            src_port: flow.src.port(),
            dst_port: flow.dst.port(),
            control: if ack.is_some() {
                TcpControl::None
            } else {
                TcpControl::Syn
            },
            seq_number: TcpSeqNumber(i32::from(ack.is_some())) + offset,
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
    fn tcp_growth_preserves_wrapped_out_of_order_bytes_and_window() {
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
        let socket = sockets.get::<tcp::Socket>(handle);
        assert_eq!(socket.recv_capacity(), TCP_WINDOW);
        assert_eq!(socket.send_capacity(), TCP_WINDOW);
        dev.received.push_back(client_segment(flow, None, &[]));
        iface.poll(SmolInstant::ZERO, &mut dev, &mut sockets);
        let syn_ack = dev.transmitted.pop_front().unwrap();
        let reply = server_segment(&syn_ack);
        assert_eq!(reply.window_len, u16::MAX);
        let ack = Some(reply.seq_number + 1);
        let bytes: Vec<u8> = (0..9200).map(|i| (i % 251) as u8).collect();
        for start in [0, 1000, 2000] {
            dev.received.push_back(client_segment_at(
                flow,
                ack,
                start,
                &bytes[start..start + 1000],
            ));
        }
        iface.poll(SmolInstant::ZERO, &mut dev, &mut sockets);
        let mut received = vec![0; bytes.len()];
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(socket.recv_slice(&mut received[..2700]).unwrap(), 2700);
        // The first out-of-order block wraps around 4 KiB. The next block
        // forces growth while both the hole and 300 unread bytes remain.
        for (start, end) in [
            (3800, 4700),
            (8700, 9200),
            (3000, 3800),
            (4700, 6000),
            (6000, 7350),
            (7350, 8700),
        ] {
            dev.received
                .push_back(client_segment_at(flow, ack, start, &bytes[start..end]));
            iface.poll(SmolInstant::ZERO, &mut dev, &mut sockets);
        }
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(socket.recv_slice(&mut received[2700..]).unwrap(), 6500);
        assert_eq!(received, bytes);
        assert_eq!(socket.recv_capacity(), TCP_WINDOW);
        assert_eq!(
            socket.send_slice(&vec![1; TCP_WINDOW + 1]).unwrap(),
            TCP_WINDOW
        );
        assert!(!socket.can_send());
    }

    #[test]
    fn idle_tcp_preserves_reassembly_then_accepts_data_after_reclaim() {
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
        let ack = Some(server_segment(&dev.transmitted.pop_front().unwrap()).seq_number + 1);
        dev.received.push_back(client_segment(flow, ack, &[]));
        dev.received
            .push_back(client_segment_at(flow, ack, 4, b"tail"));
        iface.poll(SmolInstant::ZERO, &mut dev, &mut sockets);
        assert!(!sockets.get::<tcp::Socket>(handle).can_recv());
        for (seconds, offset, payload, expected) in [
            (31, 0, b"head", b"headtail".as_slice()),
            (62, 8, b"more", b"more".as_slice()),
        ] {
            dev.transmitted.clear();
            let now = SmolInstant::from_secs(seconds);
            iface.poll(now, &mut dev, &mut sockets);
            let probe = dev.transmitted.pop_front().unwrap();
            assert_eq!(server_segment(&probe).payload, &[0]);
            dev.received
                .push_back(client_segment_at(flow, ack, offset, payload));
            iface.poll(now, &mut dev, &mut sockets);
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            let mut data = [0u8; 8];
            let len = socket.recv_slice(&mut data).unwrap();
            assert_eq!(&data[..len], expected);
            assert_eq!(socket.recv_capacity(), TCP_WINDOW);
            // Flush delayed ACKs before the next keep-alive.
            iface.poll(now + SmolDuration::from_millis(50), &mut dev, &mut sockets);
        }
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
                assert!(
                    ordinary_before_dns <= 2,
                    "queued ordinary reply overtook DNS"
                );
            }
            let next = decode(peer.recv_packet().await.unwrap()).unwrap().unwrap();
            assert_eq!(
                (next.flow.src.port(), next.data.as_slice()),
                (443, &b"data"[..])
            );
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

    struct TestEcho;

    impl FlowHandler for TestEcho {
        fn tcp(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            _: DuplexStream,
        ) -> BoxFuture<'_, io::Result<()>> {
            Box::pin(async { panic!("simulated per-connection panic") })
        }

        fn udp(
            &self,
            _: SocketAddr,
            _: SocketAddr,
            mut packets: mpsc::Receiver<Vec<u8>>,
            replies: UdpReplies,
        ) -> BoxFuture<'_, io::Result<()>> {
            Box::pin(async move {
                let mut seq = 0;
                while let Some(mut packet) = packets.recv().await {
                    seq += 1;
                    packet.push(seq);
                    replies.send(&packet).await?;
                }
                Ok(())
            })
        }
    }

    async fn echo_round(peer: &mut MemoryTun, seq: u8) {
        let reverse = Flow {
            src: "198.18.0.2:443".parse().unwrap(),
            dst: "198.18.0.1:21001".parse().unwrap(),
            tcp: false,
        };
        udp::reply(reverse, b"ok", &peer.tx).await.unwrap();
        loop {
            let packet = peer.recv_packet().await.unwrap();
            let reply = decode(packet).unwrap().unwrap();
            if reply.flow.tcp {
                // An already queued FIN/RST can race the UDP echo on the shared TUN.
                assert_eq!(reply.flow.dst, tcp_test_flow().src);
                assert!(matches!(
                    server_segment(&reply.data).control,
                    TcpControl::Fin | TcpControl::Rst
                ));
                continue;
            }
            assert_eq!(reply.flow, reverse);
            assert_eq!(reply.data, [b'o', b'k', seq]);
            break;
        }
    }

    #[tokio::test]
    async fn panicked_tcp_flow_does_not_tear_down_a_live_udp_flow() {
        let health = TunnelHealth::default();
        let stack = TunStack::with_handler(Arc::new(TestEcho)).with_health(health.clone());
        let (device, mut peer) = MemoryTun::pair(16);
        let task = tokio::spawn(stack.run(device));
        tokio::time::timeout(Duration::from_secs(3), async {
            echo_round(&mut peer, 1).await;
            for n in 1..=2 {
                // Reuse the same tuple. An old join must never remove a new connection.
                let flow = tcp_test_flow();
                peer.send_packet(&client_segment(flow, None, &[]))
                    .await
                    .unwrap();
                let syn_ack = peer.recv_packet().await.unwrap();
                let ack = server_segment(&syn_ack).seq_number + 1;
                peer.send_packet(&client_segment(flow, Some(ack), &[]))
                    .await
                    .unwrap();
                while health.report()["isolatedFlows"] != n {
                    tokio::task::yield_now().await;
                }
                echo_round(&mut peer, n + 1).await;
                assert!(!task.is_finished());
            }
        })
        .await
        .unwrap();
        assert_eq!(health.report()["firstFault"]["code"], "flow_panic");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    struct Flaky {
        device: MemoryTun,
        failures: u8,
        restarts: usize,
    }
    impl TunDevice for Flaky {
        fn restart_io(&mut self) -> io::Result<()> {
            self.restarts += 1;
            Ok(())
        }
        fn recv_packet(&mut self) -> BoxFuture<'_, io::Result<Vec<u8>>> {
            if self.failures == 0 {
                return self.device.recv_packet();
            }
            self.failures -= 1;
            Box::pin(async { Err(io::Error::from_raw_os_error(123)) })
        }
        fn send_packet<'a>(&'a self, p: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
            self.device.send_packet(p)
        }
    }

    #[tokio::test]
    async fn recovery_keeps_session_and_requires_a_working_packet() {
        let (device, mut peer) = MemoryTun::pair(8);
        let mut device = Flaky {
            device,
            failures: 2,
            restarts: 0,
        };
        let stack = TunStack::with_handler(Arc::new(TestEcho));
        let health = stack.health.clone();
        let test = async {
            sleep(Duration::from_millis(40)).await;
            assert_eq!(health.report()["recovering"], true);
            echo_round(&mut peer, 1).await;
            let report = health.report();
            assert_eq!(report["recovering"], false);
            assert_eq!(report["events"][0]["code"], "recovered");
            assert_eq!(report["events"][0]["attempt"], 2);
            assert_eq!(report["firstFault"]["os"], 123);
        };
        tokio::select! {
            result=stack.supervise(&mut device,Duration::from_millis(1))=>panic!("unexpected stop {result:?}"),
            result=tokio::time::timeout(Duration::from_secs(2),test)=>result.unwrap(),
        }
        assert_eq!(device.restarts, 1);
    }

    #[tokio::test]
    async fn retry_budget_is_bounded_and_manual_stop_cancels_sleep() {
        let (device, _peer) = MemoryTun::pair(8);
        let mut device = Flaky {
            device,
            failures: 10,
            restarts: 0,
        };
        let stack = TunStack::with_handler(Arc::new(TestEcho));
        let health = stack.health.clone();
        tokio::select! {
            result=stack.supervise(&mut device,Duration::from_secs(60))=>panic!("stop during retry: {result:?}"),
            _=async {while health.report()["recovering"]!=true {tokio::task::yield_now().await;}}=>(),
        }
        assert_eq!(device.failures, 9);
        assert_eq!(device.restarts, 0);
        let err = stack
            .supervise(&mut device, Duration::from_millis(1))
            .await
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(123));
        assert_eq!(device.failures, 5);
        assert_eq!(device.restarts, 2);
        assert!(health.failed());
        assert_eq!(health.report()["events"][0]["code"], "exhausted");
        tokio::time::timeout(Duration::from_secs(1), health.terminal_failure())
            .await
            .unwrap();
    }
}
