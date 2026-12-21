//! AnyTLS outbound dialer and v2 frame multiplexer over TLS.

use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
    time::{Duration, Instant},
};

use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};

use crate::{
    dialer::{
        BoxFuture, BoxedStream, DirectDialer, OutboundDialer, OutboundUdpDialer, TargetAddr,
        UdpPacketSocket,
    },
    transport::tls::{TlsClient, TlsConfig},
};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const HEADER_LEN: usize = 7;
const MAX_FRAME_DATA: usize = 16 * 1024;
const MAX_IDLE_SESSIONS: usize = 8;
const IDLE_SESSION_TTL: Duration = Duration::from_secs(30);

struct IdleSession {
    inner: BoxedStream,
    next_sid: u32,
    idle_since: Instant,
}

type SessionPool = Arc<Mutex<VecDeque<IdleSession>>>;

#[derive(Clone, Debug)]
pub struct AnyTlsConfig {
    pub server: TargetAddr,
    pub password: String,
    pub tls: TlsConfig,
}

pub struct AnyTlsDialer {
    server: TargetAddr,
    tls: TlsClient,
    password_sha256: [u8; 32],
    underlay: Arc<dyn OutboundDialer>,
    pool: SessionPool,
}

impl AnyTlsDialer {
    pub fn new(cfg: AnyTlsConfig) -> Self {
        Self::with_underlay(cfg, Arc::new(DirectDialer))
    }

    pub fn with_underlay(cfg: AnyTlsConfig, underlay: Arc<dyn OutboundDialer>) -> Self {
        let password_sha256: [u8; 32] = Sha256::digest(cfg.password.as_bytes()).into();
        Self {
            server: cfg.server,
            tls: TlsClient::new(cfg.tls),
            password_sha256,
            underlay,
            pool: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    fn take_idle(&self) -> Option<IdleSession> {
        let mut pool = self.pool.lock().unwrap();
        pool.retain(|session| session.idle_since.elapsed() <= IDLE_SESSION_TTL);
        pool.pop_back()
    }
}

fn push_frame(out: &mut Vec<u8>, cmd: u8, sid: u32, data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "AnyTLS frame exceeds 65535 bytes")
    })?;
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

const UOT_MAGIC_ADDRESS: &str = "sp.v2.udp-over-tcp.arpa";

impl OutboundDialer for AnyTlsDialer {
    fn trace_handshake(&self) -> BoxFuture<'_, io::Result<crate::hop_trace::Sample>> {
        Box::pin(crate::hop_trace::verify_relay(self, Some("AnyTLS TLS 握手")))
    }
    fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
        Some(self)
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let mut addr_buf = Vec::with_capacity(64);
            target.write_socks_addr(&mut addr_buf)?;
            let mut init = Vec::new();
            loop {
                init.clear();
                let idle = self.take_idle();
                let reused = idle.is_some();
                let (mut inner, sid) = if let Some(session) = idle {
                    (session.inner, session.next_sid)
                } else {
                    let raw = self.underlay.dial_tcp(&self.server).await?;
                    let tls = self.tls.connect(raw, &self.server.host(), None).await?;
                    let padding_len: u16 = rand::thread_rng().gen_range(16..=64);
                    init.extend_from_slice(&self.password_sha256);
                    init.extend_from_slice(&padding_len.to_be_bytes());
                    init.resize(init.len() + usize::from(padding_len), 0);
                    push_frame(
                        &mut init,
                        CMD_SETTINGS,
                        0,
                        b"v=2\nclient=smartvpn-engine/0.3\n",
                    )?;
                    (tls, 1)
                };
                push_frame(&mut init, CMD_SYN, sid, &[])?;
                push_frame(&mut init, CMD_PSH, sid, &addr_buf)?;
                let opened = async {
                    inner.write_all(&init).await?;
                    inner.flush().await
                }
                .await;
                match opened {
                    Ok(()) => {
                        return Ok(
                            Box::new(AnyTlsStream::new(inner, sid, Some(self.pool.clone())))
                                as BoxedStream,
                        )
                    }
                    Err(e)
                        if reused
                            && matches!(
                                e.kind(),
                                io::ErrorKind::BrokenPipe
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::UnexpectedEof
                                    | io::ErrorKind::NotConnected
                                    | io::ErrorKind::WriteZero
                            ) =>
                    {
                        continue
                    }
                    Err(e) => return Err(e),
                }
            }
        })
    }
}

enum FrameReadState {
    Header {
        buf: [u8; HEADER_LEN],
        filled: usize,
    },
    Payload {
        cmd: u8,
        sid: u32,
        filled: usize,
    },
}

pub struct AnyTlsStream {
    inner: Option<BoxedStream>,
    sid: u32,
    pool: Option<SessionPool>,
    corrupted: bool,
    read_state: FrameReadState,
    eof: bool,
    frame_buf: Vec<u8>,
    plain_pos: usize,
    plain_len: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_plain_len: usize,
    fin_queued: bool,
    fin_sent: bool,
}

impl AnyTlsStream {
    fn new(inner: BoxedStream, sid: u32, pool: Option<SessionPool>) -> Self {
        Self {
            inner: Some(inner),
            sid,
            pool,
            corrupted: false,
            read_state: FrameReadState::Header {
                buf: [0u8; HEADER_LEN],
                filled: 0,
            },
            eof: false,
            frame_buf: Vec::new(),
            plain_pos: 0,
            plain_len: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            pending_plain_len: 0,
            fin_queued: false,
            fin_sent: false,
        }
    }

    fn flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(self.inner.as_mut().unwrap())
                .poll_write(cx, &self.write_buf[self.write_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    self.corrupted = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "AnyTLS underlying stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
                Poll::Ready(Err(e)) => {
                    self.corrupted = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        if self.eof && self.fin_sent && self.write_pos == self.write_buf.len() && !self.corrupted {
            if let (Some(pool), Some(next_sid)) = (&self.pool, self.sid.checked_add(1)) {
                let mut pool = pool.lock().unwrap();
                if pool.len() == MAX_IDLE_SESSIONS {
                    pool.pop_front();
                }
                pool.push_back(IdleSession {
                    inner: self.inner.take().unwrap(),
                    next_sid,
                    idle_since: Instant::now(),
                });
            }
        }
    }
}

fn poll_fill_frame(
    inner: &mut BoxedStream,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    filled: &mut usize,
    eof_message: &'static str,
) -> Poll<io::Result<()>> {
    while *filled < buf.len() {
        let mut rb = ReadBuf::new(&mut buf[*filled..]);
        ready!(Pin::new(&mut *inner).poll_read(cx, &mut rb))?;
        if rb.filled().is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                eof_message,
            )));
        }
        *filled += rb.filled().len();
    }
    Poll::Ready(Ok(()))
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain_len {
                let avail = &this.frame_buf[this.plain_pos..this.plain_len];
                let n = avail.len().min(out.remaining());
                out.put_slice(&avail[..n]);
                this.plain_pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.eof || out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }

            let inner = this.inner.as_mut().unwrap();
            match &mut this.read_state {
                FrameReadState::Header { buf, filled } => {
                    ready!(poll_fill_frame(
                        inner,
                        cx,
                        buf,
                        filled,
                        "AnyTLS stream ended before a complete frame header"
                    ))
                    .inspect_err(|_| this.corrupted = true)?;
                    let cmd = buf[0];
                    let sid = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                    let len = u16::from_be_bytes([buf[5], buf[6]]) as usize;
                    this.frame_buf.resize(len, 0);
                    this.read_state = FrameReadState::Payload {
                        cmd,
                        sid,
                        filled: 0,
                    };
                }
                FrameReadState::Payload { cmd, sid, filled } => {
                    ready!(poll_fill_frame(
                        inner,
                        cx,
                        &mut this.frame_buf,
                        filled,
                        "truncated AnyTLS frame payload"
                    ))
                    .inspect_err(|_| this.corrupted = true)?;
                    let cmd_val = *cmd;
                    let sid_val = *sid;
                    this.read_state = FrameReadState::Header {
                        buf: [0u8; HEADER_LEN],
                        filled: 0,
                    };

                    match cmd_val {
                        CMD_PSH if sid_val == this.sid => {
                            this.plain_pos = 0;
                            this.plain_len = this.frame_buf.len();
                        }
                        CMD_FIN if sid_val == this.sid => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        CMD_ALERT => {
                            this.corrupted = true;
                            let msg = String::from_utf8_lossy(&this.frame_buf);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("AnyTLS alert: {msg}"),
                            )));
                        }
                        CMD_WASTE
                        | CMD_SYNACK
                        | CMD_UPDATE_PADDING_SCHEME
                        | CMD_HEART_REQUEST
                        | CMD_HEART_RESPONSE
                        | CMD_SERVER_SETTINGS
                        | _ => {}
                    }
                }
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fin_queued {
            self.corrupted = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "write after AnyTLS FIN",
            )));
        }
        if self.write_pos < self.write_buf.len() {
            match self.as_mut().flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {
                    let accepted = self.pending_plain_len;
                    self.pending_plain_len = 0;
                    if accepted > 0 {
                        return Poll::Ready(Ok(accepted));
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_FRAME_DATA);
        let sid = self.sid;
        let this = self.as_mut().get_mut();
        this.write_buf.clear();
        this.write_pos = 0;
        push_frame(&mut this.write_buf, CMD_PSH, sid, &buf[..take])?;
        this.pending_plain_len = take;
        match self.as_mut().flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {
                self.pending_plain_len = 0;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush_write_buf(cx))?;
        let result = ready!(Pin::new(self.inner.as_mut().unwrap()).poll_flush(cx));
        Poll::Ready(result.inspect_err(|_| self.corrupted = true))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.fin_queued {
            let sid = self.sid;
            push_frame(&mut self.write_buf, CMD_FIN, sid, &[])?;
            self.fin_queued = true;
        }
        ready!(self.as_mut().poll_flush(cx))?;
        self.fin_sent = true;
        if self.pool.is_none() {
            let result = ready!(Pin::new(self.inner.as_mut().unwrap()).poll_shutdown(cx));
            return Poll::Ready(result.inspect_err(|_| self.corrupted = true));
        }
        Poll::Ready(Ok(()))
    }
}

impl OutboundUdpDialer for AnyTlsDialer {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>> {
        Box::pin(async move {
            let magic = TargetAddr::Domain(UOT_MAGIC_ADDRESS.to_string(), 0);
            let stream = self.dial_tcp(&magic).await?;
            Ok(Box::new(AnyTlsUdpSocket {
                stream: tokio::sync::Mutex::new(Some(stream)),
                state: tokio::sync::Mutex::new(None),
                reader: tokio::sync::Mutex::new(None),
                writer: tokio::sync::Mutex::new(None),
                ready: tokio::sync::Notify::new(),
            }) as Box<dyn UdpPacketSocket>)
        })
    }
}

struct AnyTlsUdpSocket {
    stream: tokio::sync::Mutex<Option<BoxedStream>>,
    state: tokio::sync::Mutex<Option<TargetAddr>>,
    reader: tokio::sync::Mutex<Option<ReadHalf<BoxedStream>>>,
    writer: tokio::sync::Mutex<Option<WriteHalf<BoxedStream>>>,
    ready: tokio::sync::Notify,
}

impl UdpPacketSocket for AnyTlsUdpSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let mut w_guard = self.writer.lock().await;
            if w_guard.is_none() {
                let mut stream = self.stream.lock().await.take().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS UoT stream already consumed")
                })?;
                let mut hdr = Vec::with_capacity(64);
                hdr.push(0x01); // isConnect = true
                target.write_socks_addr(&mut hdr)?;
                stream.write_all(&hdr).await?;
                stream.flush().await?;
                let (r, w) = tokio::io::split(stream);
                *self.state.lock().await = Some(target.clone());
                *self.reader.lock().await = Some(r);
                *w_guard = Some(w);
                self.ready.notify_waiters();
            }
            let len = u16::try_from(payload.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload too large"))?;
            let mut pkt = Vec::with_capacity(2 + payload.len());
            pkt.extend_from_slice(&len.to_be_bytes());
            pkt.extend_from_slice(payload);
            let w = w_guard.as_mut().expect("writer initialized");
            w.write_all(&pkt).await?;
            w.flush().await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            loop {
                {
                    let mut r_guard = self.reader.lock().await;
                    if let Some(r) = r_guard.as_mut() {
                        let mut len_buf = [0u8; 2];
                        r.read_exact(&mut len_buf).await?;
                        let len = u16::from_be_bytes(len_buf) as usize;
                        if len > buf.len() {
                            let mut discard = vec![0u8; len];
                            r.read_exact(&mut discard).await?;
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "receive buffer too small for AnyTLS UoT packet",
                            ));
                        }
                        r.read_exact(&mut buf[..len]).await?;
                        let peer = self
                            .state
                            .lock()
                            .await
                            .clone()
                            .unwrap_or_else(|| TargetAddr::Ip(([0, 0, 0, 0], 0).into()));
                        return Ok((len, peer));
                    }
                }
                self.ready.notified().await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::DuplexStream;
    use tokio_rustls::{server::TlsStream, TlsAcceptor};

    struct MockUnderlay {
        calls: AtomicUsize,
        peers: tokio::sync::mpsc::UnboundedSender<DuplexStream>,
    }

    impl OutboundDialer for MockUnderlay {
        fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let (client, peer) = tokio::io::duplex(64 * 1024);
                self.peers.send(peer).unwrap();
                Ok(Box::new(client) as BoxedStream)
            })
        }
    }

    struct TestServer {
        underlay: Arc<MockUnderlay>,
        peers: tokio::sync::mpsc::UnboundedReceiver<DuplexStream>,
        acceptor: TlsAcceptor,
    }

    impl TestServer {
        fn new() -> (AnyTlsDialer, Self) {
            crate::transport::tls::ensure_crypto_provider();
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())
                        .into(),
                )
                .unwrap();
            let (tx, peers) = tokio::sync::mpsc::unbounded_channel();
            let underlay = Arc::new(MockUnderlay {
                calls: AtomicUsize::new(0),
                peers: tx,
            });
            let dialer = AnyTlsDialer::with_underlay(
                AnyTlsConfig {
                    server: TargetAddr::domain("localhost", 443),
                    password: "test".into(),
                    tls: TlsConfig {
                        insecure: true,
                        ..TlsConfig::default()
                    },
                },
                underlay.clone(),
            );
            (
                dialer,
                Self {
                    underlay,
                    peers,
                    acceptor: TlsAcceptor::from(Arc::new(config)),
                },
            )
        }

        async fn fresh(
            &mut self,
            dialer: &AnyTlsDialer,
            target: &TargetAddr,
        ) -> (BoxedStream, TlsStream<DuplexStream>) {
            let (client, peer) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(dialer.dial_tcp(target), async {
                    self.acceptor.accept(self.peers.recv().await.unwrap()).await
                })
            })
            .await
            .unwrap();
            let mut peer = peer.unwrap();
            let mut hash = [0; 32];
            peer.read_exact(&mut hash).await.unwrap();
            assert_eq!(hash[..], Sha256::digest(b"test")[..]);
            let pad = peer.read_u16().await.unwrap();
            assert!((16..=64).contains(&pad));
            let mut padding = vec![0; usize::from(pad)];
            peer.read_exact(&mut padding).await.unwrap();
            assert_frame(
                &mut peer,
                CMD_SETTINGS,
                0,
                b"v=2\nclient=smartvpn-engine/0.3\n",
            )
            .await;
            assert_open(&mut peer, 1, target).await;
            (client.unwrap(), peer)
        }
    }

    async fn assert_frame(peer: &mut TlsStream<DuplexStream>, cmd: u8, sid: u32, data: &[u8]) {
        assert_eq!(peer.read_u8().await.unwrap(), cmd);
        assert_eq!(peer.read_u32().await.unwrap(), sid);
        assert_eq!(usize::from(peer.read_u16().await.unwrap()), data.len());
        let mut payload = vec![0; data.len()];
        peer.read_exact(&mut payload).await.unwrap();
        assert_eq!(payload, data);
    }

    async fn assert_open(peer: &mut TlsStream<DuplexStream>, sid: u32, target: &TargetAddr) {
        let mut addr = Vec::new();
        target.write_socks_addr(&mut addr).unwrap();
        assert_frame(peer, CMD_SYN, sid, &[]).await;
        assert_frame(peer, CMD_PSH, sid, &addr).await;
    }

    async fn finish_first(mut first: BoxedStream, peer: &mut TlsStream<DuplexStream>) {
        first.shutdown().await.unwrap();
        assert_frame(peer, CMD_FIN, 1, &[]).await;
        let mut wire = Vec::new();
        push_frame(&mut wire, CMD_FIN, 1, &[]).unwrap();
        peer.write_all(&wire).await.unwrap();
        peer.flush().await.unwrap();
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn clean_fin_reuses_tls_session_with_next_sid() {
        let (dialer, mut server) = TestServer::new();
        let (first, mut peer) = server
            .fresh(&dialer, &TargetAddr::domain("one.test", 80))
            .await;
        finish_first(first, &mut peer).await;

        let target = TargetAddr::domain("two.test", 443);
        let mut second = tokio::time::timeout(Duration::from_secs(5), dialer.dial_tcp(&target))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(server.underlay.calls.load(Ordering::SeqCst), 1);
        assert_open(&mut peer, 2, &target).await;

        let data = vec![0x5a; MAX_FRAME_DATA + 19];
        second.write_all(&data).await.unwrap();
        second.flush().await.unwrap();
        let mut wire = Vec::new();
        for chunk in data.chunks(MAX_FRAME_DATA) {
            assert_frame(&mut peer, CMD_PSH, 2, chunk).await;
            push_frame(&mut wire, CMD_PSH, 2, chunk).unwrap();
        }
        push_frame(&mut wire, CMD_FIN, 2, &[]).unwrap();
        peer.write_all(&wire).await.unwrap();
        peer.flush().await.unwrap();
        let mut reply = Vec::new();
        second.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, data);
    }

    #[tokio::test]
    async fn closed_idle_session_is_replaced_on_open() {
        let (dialer, mut server) = TestServer::new();
        let target = TargetAddr::domain("stale.test", 443);
        let (first, mut peer) = server.fresh(&dialer, &target).await;
        finish_first(first, &mut peer).await;
        assert_eq!(dialer.pool.lock().unwrap().len(), 1);
        drop(peer);
        let (_second, _peer) = server.fresh(&dialer, &target).await;
        assert_eq!(server.underlay.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn drop_before_peer_fin_requires_fresh_tls_session() {
        let (dialer, mut server) = TestServer::new();
        let target = TargetAddr::domain("abort.test", 443);
        let (mut first, mut peer) = server.fresh(&dialer, &target).await;
        first.shutdown().await.unwrap();
        assert_frame(&mut peer, CMD_FIN, 1, &[]).await;
        drop(first);
        assert!(dialer.pool.lock().unwrap().is_empty());
        let (_second, _peer) = server.fresh(&dialer, &target).await;
        assert_eq!(server.underlay.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn anytls_uot_connected_roundtrip() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let sock = AnyTlsUdpSocket {
            stream: tokio::sync::Mutex::new(Some(Box::new(client_io) as BoxedStream)),
            state: tokio::sync::Mutex::new(None),
            reader: tokio::sync::Mutex::new(None),
            writer: tokio::sync::Mutex::new(None),
            ready: tokio::sync::Notify::new(),
        };
        let target = TargetAddr::Ip("1.2.3.4:8443".parse().unwrap());

        let srv = tokio::spawn(async move {
            let mut hdr = [0u8; 8];
            server_io.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x01); // isConnect
            assert_eq!(hdr[1], 0x01); // SOCKS5 IPv4 ATYP
            assert_eq!(&hdr[2..6], &[1, 2, 3, 4]);
            assert_eq!(u16::from_be_bytes([hdr[6], hdr[7]]), 8443);

            for expected in [b"hello".as_slice(), b"world-packet".as_slice()] {
                let mut l = [0u8; 2];
                server_io.read_exact(&mut l).await.unwrap();
                let n = u16::from_be_bytes(l) as usize;
                let mut data = vec![0u8; n];
                server_io.read_exact(&mut data).await.unwrap();
                assert_eq!(data, expected);
                server_io.write_all(&l).await.unwrap();
                server_io.write_all(&data).await.unwrap();
            }
            server_io.flush().await.unwrap();
        });

        assert_eq!(sock.send_to(b"hello", &target).await.unwrap(), 5);
        assert_eq!(sock.send_to(b"world-packet", &target).await.unwrap(), 12);
        let mut buf = [0u8; 64];
        let (n1, p1) = sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"hello");
        assert_eq!(p1, target);
        let (n2, p2) = sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"world-packet");
        assert_eq!(p2, target);
        srv.await.unwrap();
    }
}
