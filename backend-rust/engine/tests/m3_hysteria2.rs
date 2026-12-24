use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use bytes::Bytes;
use quinn::{Connection, Endpoint};
use smartvpn_engine::{
    adaptive::Plan,
    dialer::{
        BoxFuture, BoxedStream, ChainIssue, OutboundDialer, OutboundUdpDialer, TargetAddr,
        UdpBuffer, UdpPacketSocket,
    },
    protocol::hysteria2::{Hysteria2Config, Hysteria2Dialer},
    router::Router,
    rule::RuleSet,
    transport::tls::ensure_crypto_provider,
};
use std::{
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

fn server() -> Endpoint {
    ensure_crypto_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap()
}

fn config(peer: SocketAddr) -> Hysteria2Config {
    Hysteria2Config {
        server: TargetAddr::Ip(peer),
        password: "auth pass".into(),
        sni: Some("localhost".into()),
        insecure: true,
        keepalive: false,
        up_mbps: 10,
        down_mbps: 20,
        obfs_salamander: None,
        hop_ports: vec![],
    }
}

async fn authenticate(
    conn: &Connection,
    status: u16,
    udp: bool,
) -> h3::server::Connection<h3_quinn::Connection, Bytes> {
    let mut h3 = h3::server::builder()
        .send_grease(false)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    let (req, mut stream) = h3
        .accept()
        .await
        .unwrap()
        .unwrap()
        .resolve_request()
        .await
        .unwrap();
    assert_eq!(req.method(), "POST");
    assert_eq!(req.uri().to_string(), "https://hysteria/auth");
    assert_eq!(req.headers()["hysteria-auth"], "auth pass");
    assert_eq!(req.headers()["hysteria-cc-rx"], "2500000");
    assert!(!req.headers()["hysteria-padding"].is_empty());
    stream
        .send_response(
            http::Response::builder()
                .status(status)
                .header("hysteria-udp", udp.to_string())
                .header("hysteria-cc-rx", "1000000")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    stream.finish().await.unwrap();
    h3
}

async fn number<R: AsyncRead + Unpin>(r: &mut R) -> usize {
    let first = r.read_u8().await.unwrap();
    let mut n = usize::from(first & 63);
    for _ in 1..(1 << (first >> 6)) {
        n = (n << 8) + usize::from(r.read_u8().await.unwrap());
    }
    n
}

async fn field<R: AsyncRead + Unpin>(r: &mut R) -> Vec<u8> {
    let mut field = vec![0; number(r).await];
    r.read_exact(&mut field).await.unwrap();
    field
}

async fn tcp_round_trip(obfs: bool) {
    let endpoint = server();
    let peer = endpoint.local_addr().unwrap();
    let mut cfg = config(peer);
    let mut bridge = None;
    if obfs {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Only the hop port has a Salamander decoder. Direct traffic to peer fails.
        cfg.hop_ports = vec![socket.local_addr().unwrap().port()];
        cfg.obfs_salamander = Some("wire secret".into());
        bridge = Some(tokio::spawn(salamander_bridge(socket, peer)));
    }
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = echo.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let (mut r, mut w) = s.split();
        tokio::io::copy(&mut r, &mut w).await.unwrap()
    });
    let proxy = tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let _h3 = authenticate(&conn, 233, true).await;
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        assert_eq!(number(&mut rx).await, 0x401);
        let requested = String::from_utf8(field(&mut rx).await).unwrap();
        assert_eq!(requested, target.to_string());
        let _pad = field(&mut rx).await;
        let mut origin = TcpStream::connect(requested).await.unwrap();
        tx.write_all(b"\0\x02ok\x03pad").await.unwrap();
        let mut stream = tokio::io::join(rx, tx);
        tokio::io::copy_bidirectional(&mut stream, &mut origin)
            .await
            .unwrap();
        conn.closed().await;
    });
    let dialer = Hysteria2Dialer::new(cfg);
    let mut s = dialer.dial_tcp(&TargetAddr::Ip(target)).await.unwrap();
    let msg = b"QUIC TCP half close";
    s.write_all(msg).await.unwrap();
    s.shutdown().await.unwrap();
    let mut reply = Vec::new();
    s.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, msg);
    assert_eq!(origin.await.unwrap(), msg.len() as u64);
    drop(s);
    drop(dialer);
    proxy.await.unwrap();
    if let Some(task) = bridge {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
}

// An independent wire peer between a plain Quinn server and the obfuscated client.
async fn salamander_bridge(socket: UdpSocket, server: SocketAddr) {
    let mut client = None;
    let mut buf = vec![0; 65535];
    loop {
        let (n, from) = socket.recv_from(&mut buf).await.unwrap();
        let (salt, mut body, to) = if from == server {
            (
                rand::random::<[u8; 8]>(),
                buf[..n].to_vec(),
                client.unwrap(),
            )
        } else {
            client = Some(from);
            (buf[..8].try_into().unwrap(), buf[8..n].to_vec(), server)
        };
        let mut hash = Blake2bVar::new(32).unwrap();
        hash.update(b"wire secret");
        hash.update(&salt);
        let mut mask = [0; 32];
        hash.finalize_variable(&mut mask).unwrap();
        for (b, k) in body.iter_mut().zip(mask.iter().cycle()) {
            *b ^= k;
        }
        if from == server {
            let mut wire = salt.to_vec();
            wire.extend(body);
            socket.send_to(&wire, to).await.unwrap();
        } else {
            socket.send_to(&body, to).await.unwrap();
        }
    }
}

#[tokio::test]
async fn hysteria2_tcp_round_trip() {
    timeout(Duration::from_secs(10), tcp_round_trip(false))
        .await
        .unwrap();
}

// Only the first relay fails. The remote QUIC server remains available, so
// waiting for its idle timeout or reusing its old session is always a bug.
#[derive(Default)]
struct Underlay {
    stop: Arc<tokio::sync::Notify>,
    opened: AtomicUsize,
    live: Arc<AtomicUsize>,
    stall_connect: bool,
    offline: AtomicBool,
    silent: Arc<AtomicBool>,
    delay_next_reply: Arc<AtomicBool>,
}
struct Link {
    socket: UdpSocket,
    live: Arc<AtomicUsize>,
    stop: Arc<tokio::sync::Notify>,
    silent: Arc<AtomicBool>,
    delay_next_reply: Arc<AtomicBool>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::Relaxed);
    }
}

impl OutboundDialer for Underlay {
    fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
        Some(self)
    }
    fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        panic!("test underlay only carries QUIC datagrams")
    }
}

impl OutboundUdpDialer for Underlay {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>> {
        Box::pin(async move {
            self.opened.fetch_add(1, Ordering::Relaxed);
            if self.offline.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    ChainIssue::EntryTlsTimeout,
                ));
            }
            if self.stall_connect {
                std::future::pending::<()>().await;
            }
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            self.live.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(Link {
                socket,
                live: self.live.clone(),
                stop: self.stop.clone(),
                silent: self.silent.clone(),
                delay_next_reply: self.delay_next_reply.clone(),
            }) as Box<dyn UdpPacketSocket>)
        })
    }
}

impl UdpPacketSocket for Link {
    fn send_to<'a>(
        &'a self,
        bytes: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        let TargetAddr::Ip(peer) = target else {
            panic!("expected the local test server")
        };
        Box::pin(self.socket.send_to(bytes, *peer))
    }
    fn recv_into<'a>(
        &'a self,
        output: UdpBuffer<'a>,
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            tokio::select! {
                _ = self.stop.notified() => Err(io::Error::new(io::ErrorKind::BrokenPipe,"test relay closed")),
                recv = self.socket.recv_from(output.prepare(65535)) => {
                    let (n, from) = recv?;
                    if self.delay_next_reply.swap(false, Ordering::Relaxed) {
                        tokio::time::sleep(Duration::from_millis(6700)).await;
                    }
                    if self.silent.load(Ordering::Relaxed) {
                        std::future::pending::<()>().await;
                    }
                    Ok((n, TargetAddr::Ip(from)))
                }
            }
        })
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_dials_share_the_handshake_until_the_last_waiter_leaves() {
    let underlay = Arc::new(Underlay {
        stall_connect: true,
        ..Default::default()
    });
    let client =
        Hysteria2Dialer::with_underlay(config("127.0.0.1:1".parse().unwrap()), underlay.clone());
    let target = TargetAddr::domain("probe.test", 443);
    let (first, second) = tokio::join!(
        timeout(Duration::from_secs(1), client.dial_tcp(&target)),
        timeout(Duration::from_secs(2), client.dial_tcp(&target))
    );
    assert!(first.is_err() && second.is_err());
    assert_eq!(
        client.chain_issue(),
        None,
        "caller cancellation is not a session failure"
    );
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 1);
    assert!(timeout(Duration::from_secs(1), client.dial_tcp(&target))
        .await
        .is_err());
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
}

#[tokio::test(start_paused = true)]
async fn stalled_chained_handshake_cannot_block_concurrent_callers_indefinitely() {
    let underlay = Arc::new(Underlay {
        stall_connect: true,
        ..Default::default()
    });
    let client =
        Hysteria2Dialer::with_underlay(config("127.0.0.1:1".parse().unwrap()), underlay.clone());
    let target = TargetAddr::domain("probe.test", 443);
    let (first, queued) = timeout(Duration::from_secs(13), async {
        tokio::join!(client.dial_tcp(&target), client.dial_tcp(&target))
    })
    .await
    .expect("the shared dial and its waiters must each have a deadline");
    for result in [first, queued] {
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
    }
    assert_eq!(client.chain_issue(), Some(ChainIssue::SetupTimeout));
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 1);
    assert!(timeout(Duration::from_secs(1), client.dial_tcp(&target))
        .await
        .is_err());
    assert_eq!(client.chain_issue(), Some(ChainIssue::SetupTimeout));
}

#[tokio::test(start_paused = true)]
async fn active_chain_reports_failure_even_before_an_application_can_forward() {
    use smartvpn_engine::{adaptive, router::Router, rule::RuleSet};
    let stalled = Arc::new(Underlay {
        stall_connect: true,
        ..Default::default()
    });
    let outbound: Arc<dyn OutboundDialer> = Arc::new(Hysteria2Dialer::with_underlay(
        config("127.0.0.1:1".parse().unwrap()),
        stalled,
    ));
    let mut router = Router::new(
        RuleSet::from_lines(&["MATCH,SmartVPN"]).unwrap(),
        [("SmartVPN".to_owned(), outbound)].into(),
    );
    router.install_optimizer();
    let changes = adaptive::subscribe();
    let active = &router.outbounds["SmartVPN"];
    assert!(router.adaptive.report()["chainIssue"].is_null());
    let target = TargetAddr::domain("probe.test", 443);
    let error = active.dial_tcp(&target).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(changes.has_changed().unwrap());
    assert_eq!(active.chain_issue(), Some(ChainIssue::SetupTimeout));
    assert_eq!(router.adaptive.report()["chainIssue"], "代理链建连超时");
}

#[tokio::test]
async fn unanswered_initial_udp_is_distinct_from_a_stalled_first_hop() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    underlay.silent.store(true, Ordering::Relaxed);
    let client =
        Hysteria2Dialer::with_underlay(config(endpoint.local_addr().unwrap()), underlay.clone());
    let result = timeout(Duration::from_secs(9), client.trace_handshake())
        .await
        .expect("an unanswered initial QUIC flight waited for the full setup timeout");
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 1);
    assert_eq!(
        client.chain_issue().unwrap().message(),
        "HY2 握手数据已交给前置代理，6 秒内未收到 UDP 回包"
    );
}

#[tokio::test]
async fn initial_udp_reply_preserves_the_slow_authentication_budget() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client =
        Hysteria2Dialer::with_underlay(config(endpoint.local_addr().unwrap()), underlay.clone());
    let accept = async {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        tokio::time::sleep(Duration::from_millis(6700)).await;
        let h3 = authenticate(&conn, 233, true).await;
        (conn, h3)
    };
    let (_server, result) = timeout(Duration::from_secs(11), async {
        tokio::join!(accept, client.trace_handshake())
    })
    .await
    .expect("a responsive peer may take more than six seconds to authenticate");
    result.unwrap();
    assert_eq!(client.chain_issue(), None);
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_refused_destination_does_not_mark_the_entire_chain_unavailable() {
    let endpoint = server();
    let addr = endpoint.local_addr().unwrap();
    let (done, finish) = tokio::sync::oneshot::channel();
    let proxy = tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let _h3 = authenticate(&conn, 233, true).await;
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        assert_eq!(number(&mut rx).await, 0x401);
        let _target = field(&mut rx).await;
        let _padding = field(&mut rx).await;
        tx.write_all(&[1, 0, 0]).await.unwrap();
        tx.finish().unwrap();
        finish.await.unwrap();
    });
    let client = Hysteria2Dialer::with_underlay(config(addr), Arc::new(Underlay::default()));
    let target = TargetAddr::domain("refused.test", 443);
    let result = timeout(Duration::from_secs(5), client.dial_tcp(&target))
        .await
        .unwrap();
    assert_eq!(
        result.err().unwrap().kind(),
        io::ErrorKind::ConnectionRefused
    );
    assert_eq!(client.chain_issue(), None);
    done.send(()).unwrap();
    timeout(Duration::from_secs(5), proxy)
        .await
        .unwrap()
        .unwrap();
}

async fn recover_relay(silent: bool) {
    let endpoint = server();
    let addr = endpoint.local_addr().unwrap();
    let (done, finish) = tokio::sync::oneshot::channel();
    let proxy = tokio::spawn(async move {
        let mut streams = Vec::new();
        for index in [1, 2] {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let h3 = authenticate(&conn, 233, true).await;
            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            assert_eq!(number(&mut rx).await, 0x401);
            assert_eq!(field(&mut rx).await, b"probe.test:443");
            let _padding = field(&mut rx).await;
            tx.write_all(&[0, 0, 0, index]).await.unwrap();
            streams.push((conn, h3, tx, rx));
        }
        finish.await.unwrap();
    });
    let underlay = Arc::new(Underlay::default());
    let client = Hysteria2Dialer::with_underlay(config(addr), underlay.clone());
    let target = TargetAddr::domain("probe.test", 443);
    timeout(Duration::from_secs(10), async {
        let mut first = client.dial_tcp(&target).await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), 1);
        if silent {
            underlay.silent.store(true, Ordering::Relaxed);
            let expired = timeout(Duration::from_secs(8), client.dial_tcp(&target))
                .await
                .expect("silent UDP relay must be retired before the application timeout");
            assert_eq!(expired.err().unwrap().kind(), io::ErrorKind::TimedOut);
            assert_eq!(client.chain_issue(), Some(ChainIssue::SilentRelay));
            assert_eq!(underlay.opened.load(Ordering::Relaxed), 1);
            underlay.silent.store(false, Ordering::Relaxed);
        } else {
            underlay.stop.notify_one();
            timeout(Duration::from_secs(2), first.read_u8())
                .await
                .expect("dead relay must terminate the old stream before the QUIC idle timeout")
                .expect_err("the old stream cannot carry new traffic");
        }
        let mut second = client.dial_tcp(&target).await.unwrap();
        assert_eq!(second.read_u8().await.unwrap(), 2);
        assert_eq!(client.chain_issue(), None);
        assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
    })
    .await
    .unwrap();
    done.send(()).unwrap();
    proxy.await.unwrap();
}

#[tokio::test]
async fn dead_udp_relay_interrupts_open_stream_and_rebuilds_on_next_dial() {
    recover_relay(false).await;
}

#[tokio::test]
async fn silent_udp_relay_is_retired_without_replaying_the_failed_request() {
    recover_relay(true).await;
}

fn manual_plan() -> Plan {
    Plan {
        policy: Default::default(),
        tuning: Default::default(),
        health: serde_json::json!({}),
        catalog: Arc::default(),
        hops: vec!["entry".into(), "exit".into()],
        sessions: [("exit".into(), "keepalive".into())].into(),
        backups: Default::default(),
        verified: None,
        locked_country: None,
        path_checks: false,
        history_dir: None,
        manual_override: None,
    }
}

fn active_router(outbound: Arc<dyn OutboundDialer>) -> Arc<Router> {
    let mut router = Router::new(
        RuleSet::from_lines(&["MATCH,SmartVPN"]).unwrap(),
        [("SmartVPN".to_owned(), outbound)].into(),
    );
    router.install_optimizer();
    let router = Arc::new(router);
    router
        .configure(manual_plan(), &tokio::runtime::Handle::current())
        .unwrap();
    router
}

fn relay_client(
    endpoint: &Endpoint,
    underlay: &Arc<Underlay>,
    keepalive: bool,
) -> Arc<Hysteria2Dialer> {
    let mut cfg = config(endpoint.local_addr().unwrap());
    cfg.keepalive = keepalive;
    Arc::new(Hysteria2Dialer::with_underlay(cfg, underlay.clone()))
}

async fn expect_issue(client: &Hysteria2Dialer, wanted: Option<ChainIssue>) {
    timeout(Duration::from_secs(3), async {
        while client.chain_issue() != wanted {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("unexpected relay state");
}

async fn accept_hy2(
    endpoint: &Endpoint,
) -> (
    Connection,
    h3::server::Connection<h3_quinn::Connection, Bytes>,
) {
    timeout(Duration::from_secs(5), async {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let h3 = authenticate(&conn, 233, true).await;
        (conn, h3)
    })
    .await
    .expect("local HY2 authentication")
}

async fn expect_released(link: &Underlay) {
    timeout(Duration::from_secs(1), async {
        while link.live.load(Ordering::Relaxed) != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the inactive dialer must release its idle QUIC connection");
}

#[tokio::test]
async fn keepalive_recovers_an_idle_udp_only_chain_before_the_next_request() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let active = &router.outbounds["SmartVPN"];
    let ((_first, _auth), socket) = timeout(Duration::from_secs(3), async {
        tokio::join!(accept_hy2(&endpoint), active.udp().unwrap().dial_udp())
    })
    .await
    .unwrap();
    let socket = socket.unwrap();
    underlay.stop.notify_one();
    let mut packet = Vec::new();
    timeout(
        Duration::from_secs(2),
        socket.recv_into(UdpBuffer::packet(&mut packet)),
    )
    .await
    .expect("the failed UDP association must be released")
    .unwrap_err();

    let second = timeout(Duration::from_secs(4), endpoint.accept())
        .await
        .expect("an idle chain requires recovery without an application request")
        .unwrap()
        .await
        .unwrap();
    assert!(active.chain_issue().is_some(), "login is not yet complete");
    assert_eq!(router.adaptive.report()["chainRetrying"], true);
    let _second_auth = authenticate(&second, 233, true).await;
    expect_issue(&client, None).await;
    assert_eq!(router.adaptive.report()["chainRetrying"], false);
    assert!(timeout(Duration::from_millis(100), second.accept_bi())
        .await
        .is_err());
    active.udp().unwrap().dial_udp().await.unwrap();
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
    drop(router);
    second.close(1u32.into(), b"route removed");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn keepalive_does_not_discard_a_dial_after_one_late_heartbeat() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let ((conn, _h3), setup) = tokio::join!(accept_hy2(&endpoint), client.trace_handshake());
    setup.unwrap();
    underlay.delay_next_reply.store(true, Ordering::Relaxed);
    let target = TargetAddr::domain("probe.test", 443);
    let reply = async {
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        assert_eq!(number(&mut rx).await, 0x401);
        assert_eq!(field(&mut rx).await, b"probe.test:443");
        let _padding = field(&mut rx).await;
        tx.write_all(&[0, 0, 0, 7]).await.unwrap();
        tx.finish().unwrap();
    };
    let ((), result) = timeout(Duration::from_secs(9), async {
        tokio::join!(reply, router.outbounds["SmartVPN"].dial_tcp(&target))
    })
    .await
    .unwrap();
    let mut stream = result.expect("the same delayed request can still finish");
    assert_eq!(stream.read_u8().await.unwrap(), 7);
    assert_eq!(client.chain_issue(), None);
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn keepalive_detects_a_blackhole_after_the_first_ack() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let target = TargetAddr::domain("probe.test", 443);
    let server_side = async {
        let (conn, h3) = accept_hy2(&endpoint).await;
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        assert_eq!(number(&mut rx).await, 0x401);
        assert_eq!(field(&mut rx).await, b"probe.test:443");
        let _padding = field(&mut rx).await;
        tx.write_all(&[0]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        underlay.silent.store(true, Ordering::Relaxed);
        (conn, h3, tx, rx)
    };
    let (_first, result) = timeout(Duration::from_secs(19), async {
        tokio::join!(server_side, router.outbounds["SmartVPN"].dial_tcp(&target))
    })
    .await
    .expect("one early ACK must not disable subsequent loss detection");
    assert!(result.is_err());
    assert!(client.chain_issue().is_some());
    underlay.silent.store(false, Ordering::Relaxed);
    let (second, _h3) = timeout(Duration::from_secs(5), accept_hy2(&endpoint))
        .await
        .expect("repair follows the lost session on the same relay");
    assert!(timeout(Duration::from_millis(200), second.accept_bi())
        .await
        .is_err());
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn keepalive_uplink_wakes_backoff_and_foreground_joins_the_same_handshake() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let (_first, auth) = tokio::join!(accept_hy2(&endpoint), client.trace_handshake());
    auth.unwrap();
    underlay.offline.store(true, Ordering::Relaxed);
    underlay.stop.notify_one();
    expect_issue(&client, Some(ChainIssue::EntryTlsTimeout)).await;
    assert_eq!(router.adaptive.report()["chainRetrying"], true);
    assert_eq!(
        router.adaptive.report()["chainIssue"],
        "AnyTLS 节点的 TLS 握手超时"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
    underlay.offline.store(false, Ordering::Relaxed);
    router.uplink_changed("wifi");
    let second = timeout(Duration::from_millis(1200), endpoint.accept())
        .await
        .expect("a new uplink must interrupt the 2s backoff")
        .unwrap()
        .await
        .unwrap();
    let active = &router.outbounds["SmartVPN"];
    let (h3, udp, shared) = timeout(Duration::from_secs(3), async {
        tokio::join!(
            authenticate(&second, 233, true),
            active.udp().unwrap().dial_udp(),
            client.trace_handshake(),
        )
    })
    .await
    .unwrap();
    shared.unwrap();
    udp.unwrap();
    assert_eq!(client.chain_issue(), None);
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 3);
    drop(h3);
}

#[tokio::test]
async fn keepalive_backoff_is_shared_by_active_tcp_and_udp_dials() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let (_first, auth) = tokio::join!(accept_hy2(&endpoint), client.trace_handshake());
    auth.unwrap();
    underlay.offline.store(true, Ordering::Relaxed);
    underlay.stop.notify_one();
    expect_issue(&client, Some(ChainIssue::EntryTlsTimeout)).await;
    let target = TargetAddr::domain("pending.test", 443);
    // Repeated requests and cancelled callers must leave the next login on
    // the same schedule as an idle session. No stream is open at this point.
    for _ in 0..3 {
        assert!(timeout(Duration::from_millis(80), async {
            tokio::join!(client.dial_udp(), client.dial_tcp(&target))
        })
        .await
        .is_err());
        assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
    }
    let resume = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
        underlay.offline.store(false, Ordering::Relaxed);
        router.uplink_changed("wifi");
        accept_hy2(&endpoint).await
    };
    let (_second, socket, login) = timeout(Duration::from_millis(1400), async {
        tokio::join!(resume, client.dial_udp(), client.trace_handshake())
    })
    .await
    .expect("the uplink event must wake queued dials");
    socket.unwrap();
    login.unwrap();
    assert_eq!(client.chain_issue(), None);
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn keepalive_backoff_is_cancelled_on_deselection_even_with_a_waiter() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let (_first, auth) = tokio::join!(accept_hy2(&endpoint), client.trace_handshake());
    auth.unwrap();
    underlay.offline.store(true, Ordering::Relaxed);
    underlay.stop.notify_one();
    expect_issue(&client, Some(ChainIssue::EntryTlsTimeout)).await;
    let pending = client.dial_udp();
    tokio::pin!(pending);
    assert!(timeout(Duration::from_millis(100), &mut pending)
        .await
        .is_err());
    drop(router);
    let error = timeout(Duration::from_millis(500), pending)
        .await
        .expect("a retired path cannot keep a waiter")
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
    assert_eq!(underlay.live.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn keepalive_backoff_paces_a_silent_second_hop_until_udp_returns() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let (_first, auth) = tokio::join!(accept_hy2(&endpoint), client.trace_handshake());
    auth.unwrap();
    underlay.silent.store(true, Ordering::Relaxed);
    underlay.stop.notify_one();
    // The entry is usable, but all replies from the exit disappear.
    let _unanswered = timeout(Duration::from_secs(3), endpoint.accept())
        .await
        .unwrap()
        .unwrap()
        .accept()
        .unwrap();
    timeout(Duration::from_secs(8), async {
        while client.chain_issue() != Some(ChainIssue::NoHandshakeReply) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a missing UDP reply must be reported");
    assert_eq!(router.adaptive.report()["chainRetrying"], true);
    underlay.silent.store(false, Ordering::Relaxed);
    let recovery = async {
        tokio::time::sleep(Duration::from_millis(750)).await;
        assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
        accept_hy2(&endpoint).await
    };
    let (_next, socket, login) = timeout(Duration::from_secs(4), async {
        tokio::join!(recovery, client.dial_udp(), client.trace_handshake())
    })
    .await
    .unwrap();
    socket.unwrap();
    login.unwrap();
    assert_eq!(client.chain_issue(), None);
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn keepalive_backoff_bounds_waiters_without_resetting_the_retry_timer() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let _router = active_router(client.clone());
    let (_first, auth) = tokio::join!(accept_hy2(&endpoint), client.trace_handshake());
    auth.unwrap();
    underlay.offline.store(true, Ordering::Relaxed);
    underlay.stop.notify_one();
    // Three failures after 1, 2 and 4 seconds leave an 8-second cooldown.
    timeout(Duration::from_secs(9), async {
        while underlay.opened.load(Ordering::Relaxed) < 4 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let started = tokio::time::Instant::now();
    let failure = timeout(Duration::from_secs(6), client.dial_udp())
        .await
        .expect("a caller cannot be parked until the end of a long backoff")
        .err()
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(4900));
    assert_eq!(failure.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        failure.get_ref().unwrap().downcast_ref::<ChainIssue>(),
        Some(&ChainIssue::EntryTlsTimeout)
    );
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 4);
    underlay.offline.store(false, Ordering::Relaxed);
    let _replacement = accept_hy2(&endpoint).await;
    expect_issue(&client, None).await;
    client.dial_udp().await.unwrap();
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 5);
}

#[tokio::test]
async fn keepalive_rejection_stops_automatic_logins() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let (_first, auth) = tokio::join!(accept_hy2(&endpoint), client.trace_handshake());
    auth.unwrap();
    underlay.stop.notify_one();
    let second = timeout(Duration::from_secs(3), endpoint.accept())
        .await
        .unwrap()
        .unwrap()
        .await
        .unwrap();
    let _auth = authenticate(&second, 403, false).await;
    expect_issue(&client, Some(ChainIssue::SetupFailed)).await;
    assert_eq!(router.adaptive.report()["chainRetrying"], false);
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn keepalive_replacement_does_not_renew_an_old_route_or_an_opted_out_one() {
    let endpoint = server();
    let old = Arc::new(Underlay::default());
    let new = Arc::new(Underlay::default());
    let first = relay_client(&endpoint, &old, true);
    let second = relay_client(&endpoint, &new, false);
    let router = active_router(first.clone());
    let (_original, auth) = tokio::join!(accept_hy2(&endpoint), first.trace_handshake());
    auth.unwrap();
    let mut plan = manual_plan();
    plan.sessions.clear();
    let replacement: Arc<dyn OutboundDialer> = second.clone();
    plan.manual_override = Some(Arc::new(Router::new(
        RuleSet::from_lines(&["MATCH,SmartVPN"]).unwrap(),
        [("SmartVPN".to_owned(), replacement)].into(),
    )));
    router
        .configure(plan, &tokio::runtime::Handle::current())
        .unwrap();
    let (_replaced, result) = tokio::join!(
        accept_hy2(&endpoint),
        router.outbounds["SmartVPN"].udp().unwrap().dial_udp()
    );
    result.unwrap();
    expect_released(&old).await;
    new.stop.notify_one();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(old.opened.load(Ordering::Relaxed), 1);
    assert_eq!(new.opened.load(Ordering::Relaxed), 1);
    assert_eq!(router.adaptive.chain_issue(), None);
}

#[tokio::test]
async fn keepalive_idle_blackhole_recovers_without_any_user_dials() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        underlay.opened.load(Ordering::Relaxed),
        0,
        "no unsolicited cold login"
    );
    let (_first, result) = tokio::join!(accept_hy2(&endpoint), client.dial_udp());
    let socket = result.unwrap();
    underlay.silent.store(true, Ordering::Relaxed);
    let mut data = Vec::new();
    timeout(
        Duration::from_secs(20),
        socket.recv_into(UdpBuffer::packet(&mut data)),
    )
    .await
    .expect("QUIC idle timeout must wake idle UDP consumers")
    .unwrap_err();
    underlay.silent.store(false, Ordering::Relaxed);
    expect_issue(&client, Some(ChainIssue::SilentRelay)).await;
    let _second = accept_hy2(&endpoint).await;
    expect_issue(&client, None).await;
    assert_eq!(router.adaptive.report()["chainRetrying"], false);
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn keepalive_reconfiguration_preserves_streams_but_respects_region_expiry() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let target = TargetAddr::domain("probe.test", 443);
    let server = async {
        let (conn, h3) = accept_hy2(&endpoint).await;
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        assert_eq!(number(&mut rx).await, 0x401);
        assert_eq!(field(&mut rx).await, b"probe.test:443");
        let _padding = field(&mut rx).await;
        tx.write_all(&[0, 0, 0]).await.unwrap();
        (conn, h3, tx, rx)
    };
    let ((_conn, _h3, mut tx, _rx), stream) = tokio::join!(server, client.dial_tcp(&target));
    let mut stream = stream.unwrap();
    let mut plan = manual_plan();
    plan.verified = Some([("exit".into(), chrono::Utc::now().timestamp() + 2)].into());
    router
        .configure(plan, &tokio::runtime::Handle::current())
        .unwrap();
    client.dial_udp().await.unwrap();
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 1);
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let result = router.outbounds["SmartVPN"].dial_tcp(&target).await;
    assert!(result.err().unwrap().to_string().contains("地区验证已过期"));
    tx.write_all(&[42]).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), 42);
    drop(stream);
    expect_released(&underlay).await;
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn keepalive_stop_cancels_a_pending_renewal() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let (_first, auth) = tokio::join!(accept_hy2(&endpoint), client.trace_handshake());
    auth.unwrap();
    underlay.stop.notify_one();
    let _pending = timeout(Duration::from_secs(3), endpoint.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(underlay.live.load(Ordering::Relaxed), 1);
    drop(router);
    expect_released(&underlay).await;
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn keepalive_healthy_quic_does_not_let_one_stalled_origin_hold_a_dial_forever() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client = relay_client(&endpoint, &underlay, true);
    let router = active_router(client.clone());
    let server = async {
        let (conn, h3) = accept_hy2(&endpoint).await;
        let pending = conn.accept_bi().await.unwrap();
        (conn, h3, pending)
    };
    let target = TargetAddr::domain("stall.test", 443);
    let (_streams, result) = timeout(Duration::from_secs(27), async {
        tokio::join!(server, router.outbounds["SmartVPN"].dial_tcp(&target))
    })
    .await
    .expect("the destination needs an independent setup deadline");
    let error = result.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(error.to_string().contains("target stream setup"));
    assert_eq!(client.chain_issue(), None);
    client.dial_udp().await.unwrap();
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn forwarding_check_rebuilds_a_silent_quic_session_once_and_fails_closed() {
    let endpoint = server();
    let underlay = Arc::new(Underlay::default());
    let client: Arc<dyn OutboundDialer> = Arc::new(Hysteria2Dialer::with_underlay(
        config(endpoint.local_addr().unwrap()),
        underlay.clone(),
    ));
    timeout(Duration::from_secs(17), async {
        // Authenticate normally, then blackhole only replies. Neither the
        // original connection nor its replacement can reach a public target.
        let server_auth = async {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let h3 = authenticate(&conn, 233, true).await;
            (conn, h3)
        };
        let (_live_server, auth) = tokio::join!(server_auth, client.trace_handshake());
        auth.unwrap();
        underlay.silent.store(true, Ordering::Relaxed);
        let failure = smartvpn_engine::verify_forwarding(&client)
            .await
            .unwrap_err();
        assert!(failure.to_string().contains("原线路重新验证失败"));
        assert_eq!(underlay.opened.load(Ordering::Relaxed), 2);
    })
    .await
    .expect("both checks must finish after one bounded rebuild");
}

#[tokio::test]
async fn slow_target_on_responsive_quic_does_not_retire_shared_relay() {
    let endpoint = server();
    let addr = endpoint.local_addr().unwrap();
    let (done, finish) = tokio::sync::oneshot::channel();
    let proxy = tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let _h3 = authenticate(&conn, 233, true).await;
        for delay in [7, 0] {
            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            assert_eq!(number(&mut rx).await, 0x401);
            assert_eq!(field(&mut rx).await, b"probe.test:443");
            let _padding = field(&mut rx).await;
            tokio::time::sleep(Duration::from_secs(delay)).await;
            tx.write_all(&[0, 0, 0, 1]).await.unwrap();
            tx.finish().unwrap();
        }
        finish.await.unwrap();
    });
    let underlay = Arc::new(Underlay::default());
    let client = Hysteria2Dialer::with_underlay(config(addr), underlay.clone());
    let target = TargetAddr::domain("probe.test", 443);
    timeout(Duration::from_secs(10), async {
        for _ in 0..2 {
            let mut stream = client.dial_tcp(&target).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 1);
            assert_eq!(client.chain_issue(), None);
        }
    })
    .await
    .unwrap();
    assert_eq!(underlay.opened.load(Ordering::Relaxed), 1);
    done.send(()).unwrap();
    proxy.await.unwrap();
}

#[tokio::test]
async fn hysteria2_salamander_obfs_round_trip() {
    timeout(Duration::from_secs(10), tcp_round_trip(true))
        .await
        .unwrap();
}

async fn relay_udp(conn: &Connection, target: SocketAddr) -> u32 {
    let first = conn.read_datagram().await.unwrap();
    let count = first[7] as usize;
    assert!(count > 1);
    let session = u32::from_be_bytes(first[..4].try_into().unwrap());
    let id = first[..6].to_vec();
    let mut pieces = vec![None; count];
    let mut frame = first;
    for i in 0..count {
        if i > 0 {
            frame = conn.read_datagram().await.unwrap();
        }
        assert_eq!(&frame[..6], id);
        assert_eq!(frame[7] as usize, count);
        let mut r = &frame[8..];
        assert_eq!(field(&mut r).await, target.to_string().as_bytes());
        assert!(pieces[frame[6] as usize].replace(r.to_vec()).is_none());
    }
    let payload: Vec<u8> = pieces.into_iter().flat_map(Option::unwrap).collect();
    let outbound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    outbound.send_to(&payload, target).await.unwrap();
    let mut reply = vec![0; 65535];
    let (n, src) = outbound.recv_from(&mut reply).await.unwrap();
    let addr = src.to_string();
    let chunks: Vec<_> = reply[..n].chunks(600).collect();
    for (index, chunk) in chunks.iter().enumerate().rev() {
        let mut frame = id.clone();
        frame.extend_from_slice(&[index as u8, chunks.len() as u8, addr.len() as u8]);
        frame.extend_from_slice(addr.as_bytes());
        frame.extend_from_slice(chunk);
        conn.send_datagram_wait(frame.clone().into()).await.unwrap();
        if index == chunks.len() - 1 {
            conn.send_datagram_wait(frame.into()).await.unwrap();
        }
    }
    session
}

#[tokio::test]
async fn hysteria2_udp_round_trip() {
    timeout(Duration::from_secs(10), async {
        let endpoint = server();
        let dialer = Hysteria2Dialer::new(config(endpoint.local_addr().unwrap()));
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let mut buf = vec![0; 8192];
            for _ in 0..2 {
                let (n, from) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..n], from).await.unwrap();
            }
        });
        let proxy = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let _h3 = authenticate(&conn, 233, true).await;
            let one = relay_udp(&conn, target).await;
            let two = relay_udp(&conn, target).await;
            assert_ne!(one, two);
            conn.closed().await;
        });
        let one = dialer.dial_udp().await.unwrap();
        let two = dialer.dial_udp().await.unwrap();
        let target = TargetAddr::Ip(target);
        let a: Vec<_> = (0..5000).map(|i| (i % 251) as u8).collect();
        let b = vec![99; 3500];
        assert_eq!(one.send_to(&a, &target).await.unwrap(), a.len());
        assert_eq!(two.send_to(&b, &target).await.unwrap(), b.len());
        for (socket, msg) in [(two, b), (one, a)] {
            let mut buf = vec![0; msg.len()];
            assert_eq!(
                socket.recv_from(&mut buf).await.unwrap(),
                (msg.len(), target.clone())
            );
            assert_eq!(buf, msg);
        }
        origin.await.unwrap();
        drop(dialer);
        proxy.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hysteria2_auth_and_udp_rejections() {
    timeout(Duration::from_secs(10), async {
        for (status, kind) in [
            (403, io::ErrorKind::PermissionDenied),
            (233, io::ErrorKind::Unsupported),
        ] {
            let endpoint = server();
            let dialer = Hysteria2Dialer::new(config(endpoint.local_addr().unwrap()));
            let proxy = tokio::spawn(async move {
                let conn = endpoint.accept().await.unwrap().await.unwrap();
                let _h3 = authenticate(&conn, status, false).await;
                conn.closed().await;
            });
            assert_eq!(dialer.dial_udp().await.err().unwrap().kind(), kind);
            drop(dialer);
            proxy.await.unwrap();
        }
    })
    .await
    .unwrap();
}
