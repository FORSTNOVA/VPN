//! AnyTLS outbound dialer and v2 frame multiplexer over TLS.

use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{ready, Context, Poll, Waker},
    time::{Duration, Instant},
};

use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};

use crate::{
    dialer::{
        BoxFuture, BoxedStream, ChainIssue, OutboundDialer, OutboundUdpDialer, ProxyConnector,
        TargetAddr, UdpPacketSocket,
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
        Self::with_underlay(cfg, Arc::new(ProxyConnector))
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
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "AnyTLS frame exceeds 65535 bytes",
        )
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
        Box::pin(crate::hop_trace::verify_relay(
            self,
            Some("AnyTLS TLS 握手"),
        ))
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
                    let tls = match self.tls.connect(raw, &self.server.host(), None).await {
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                            #[cfg(target_os = "android")]
                            crate::android_network_log("AnyTLS TLS handshake timed out");
                            return Err(io::Error::new(e.kind(), ChainIssue::EntryTlsTimeout));
                        }
                        result => result?,
                    };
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

#[derive(Clone, Copy, PartialEq)]
enum Output {
    Data,
    Flush,
    Heartbeat,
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
    heartbeat_waiter: Option<Waker>,
    write_waiter: Option<Waker>,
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
            heartbeat_waiter: None,
            write_waiter: None,
            fin_queued: false,
            fin_sent: false,
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>, flush: bool) -> Poll<io::Result<()>> {
        if self.corrupted {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream failed",
            )));
        }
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
        if flush {
            let result = ready!(Pin::new(self.inner.as_mut().unwrap()).poll_flush(cx));
            result.inspect_err(|_| self.corrupted = true)?;
        }
        Poll::Ready(Ok(()))
    }

    // A heartbeat read can finish a partially written application frame, or the
    // writer can flush a queued reply. The TLS writer retains only one waker.
    // Wake the other half on completion, including a transport failure.
    fn poll_output(&mut self, cx: &mut Context<'_>, source: Output) -> Poll<io::Result<()>> {
        let result = self.drain(
            cx,
            source != Output::Data || self.heartbeat_waiter.is_some(),
        );
        let (caller, peer) = if source == Output::Heartbeat {
            (&mut self.heartbeat_waiter, &mut self.write_waiter)
        } else {
            (&mut self.write_waiter, &mut self.heartbeat_waiter)
        };
        if result.is_pending() {
            *caller = Some(cx.waker().clone());
        } else {
            *caller = None;
            if let Some(waker) = peer.take() {
                waker.wake();
            }
        }
        result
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
        let stream = self.get_mut();
        if stream.corrupted {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream failed",
            )));
        }
        let result = stream.read_frames(cx, out);
        if let Poll::Ready(Err(_)) = &result {
            stream.corrupted = true;
            if let Some(waker) = stream.write_waiter.take() {
                waker.wake();
            }
        }
        result
    }
}

impl AnyTlsStream {
    fn read_frames(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self;
        if this.heartbeat_waiter.is_some() {
            ready!(this.poll_output(cx, Output::Heartbeat))?;
        }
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
                    ))?;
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
                    ))?;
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
                            let msg = String::from_utf8_lossy(&this.frame_buf);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("AnyTLS alert: {msg}"),
                            )));
                        }
                        CMD_SYNACK if sid_val == this.sid && !this.frame_buf.is_empty() => {
                            #[cfg(target_os = "android")]
                            crate::android_network_log("AnyTLS upstream rejected stream open");
                            // The server may include a private endpoint in its reason.
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "AnyTLS server rejected stream open (SYNACK)",
                            )));
                        }
                        CMD_HEART_REQUEST => {
                            push_frame(&mut this.write_buf, CMD_HEART_RESPONSE, sid_val, &[])?;
                            ready!(this.poll_output(cx, Output::Heartbeat))?;
                        }
                        CMD_WASTE
                        | CMD_SYNACK
                        | CMD_UPDATE_PADDING_SCHEME
                        | CMD_HEART_RESPONSE
                        | CMD_SERVER_SETTINGS => {}
                        // Frames for closed streams and unknown extension commands.
                        _ => {}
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
        if self.corrupted || !self.write_buf.is_empty() || self.heartbeat_waiter.is_some() {
            ready!(self.poll_output(cx, Output::Data))?;
        }
        if self.pending_plain_len != 0 {
            // A reader may already have drained this frame while sending a pong.
            return Poll::Ready(Ok(std::mem::take(&mut self.pending_plain_len)));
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
        match self.poll_output(cx, Output::Data) {
            Poll::Ready(Ok(())) => {
                self.pending_plain_len = 0;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_output(cx, Output::Flush)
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
            Ok(Box::new(AnyTlsUdpSocket::new(stream)) as Box<dyn UdpPacketSocket>)
        })
    }
}

struct UotWriter {
    stream: WriteHalf<BoxedStream>,
    frame: Vec<u8>,
}

struct AnyTlsUdpSocket {
    peer: OnceLock<TargetAddr>,
    reader: tokio::sync::Mutex<ReadHalf<BoxedStream>>,
    writer: tokio::sync::Mutex<UotWriter>,
}

impl AnyTlsUdpSocket {
    fn new(stream: BoxedStream) -> Self {
        // Read AnyTLS control frames immediately. A rejected UDP stream must
        // interrupt the relay even if QUIC has yet to send its first datagram.
        let (reader, stream) = tokio::io::split(stream);
        Self {
            peer: OnceLock::new(),
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new(UotWriter {
                stream,
                frame: Vec::new(),
            }),
        }
    }
}

impl UdpPacketSocket for AnyTlsUdpSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let len = u16::try_from(payload.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "UDP payload too large")
            })?;
            let mut writer = self.writer.lock().await;
            let UotWriter { stream, frame } = &mut *writer;
            if !frame.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "previous AnyTLS UoT frame was interrupted",
                ));
            }
            // Connected UoT v2 writes the destination once for this whole flow.
            if let Some(peer) = self.peer.get() {
                if peer != target {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot change the peer of a connected AnyTLS UoT stream",
                    ));
                }
            } else {
                frame.push(0x01);
                target.write_socks_addr(frame)?;
                self.peer.set(target.clone()).expect("single UoT writer");
            }
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(payload);
            stream.write_all(frame).await?;
            stream.flush().await?;
            frame.clear();
            Ok(payload.len())
        })
    }

    fn recv_into<'a>(
        &'a self,
        output: crate::dialer::UdpBuffer<'a>,
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut reader = self.reader.lock().await;
            let len = reader.read_u16().await?;
            let peer = self.peer.get().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsolicited AnyTLS UoT packet before destination",
                )
            })?;
            let n = output.read_frame(&mut *reader, len, "AnyTLS UoT").await?;
            Ok((n, peer.clone()))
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

    #[tokio::test(start_paused = true)]
    async fn stalled_tls_is_distinct_from_no_udp_reply() {
        let (dialer, server) = TestServer::new();
        let error = dialer.dial_udp().await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            error.get_ref().unwrap().downcast_ref::<ChainIssue>(),
            Some(&ChainIssue::EntryTlsTimeout)
        );
        assert_eq!(server.underlay.calls.load(Ordering::SeqCst), 1);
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

    async fn assert_frame(peer: &mut (impl AsyncRead + Unpin), cmd: u8, sid: u32, data: &[u8]) {
        assert_eq!(peer.read_u8().await.unwrap(), cmd);
        assert_eq!(peer.read_u32().await.unwrap(), sid);
        assert_eq!(usize::from(peer.read_u16().await.unwrap()), data.len());
        let mut payload = vec![0; data.len()];
        peer.read_exact(&mut payload).await.unwrap();
        assert_eq!(payload, data);
    }

    #[tokio::test]
    async fn v2_heartbeat_echoes_request_id_before_payload() {
        let (io, mut peer) = tokio::io::duplex(32);
        let mut client = AnyTlsStream::new(Box::new(io), 3, None);
        let mut opening = Vec::new();
        push_frame(&mut opening, CMD_SYNACK, 3, &[]).unwrap();
        push_frame(&mut opening, CMD_HEART_REQUEST, 99, &[]).unwrap();
        let remote = async {
            peer.write_all(&opening).await.unwrap();
            assert_frame(&mut peer, CMD_HEART_RESPONSE, 99, &[]).await;
            let mut data = Vec::new();
            push_frame(&mut data, CMD_PSH, 3, &[42]).unwrap();
            peer.write_all(&data).await.unwrap();
        };
        let test = async {
            let (reply, ()) = tokio::join!(client.read_u8(), remote);
            assert_eq!(reply.unwrap(), 42);
        };
        tokio::time::timeout(Duration::from_secs(2), test)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn v2_failed_synack_rejects_only_its_stream_and_prevents_reuse() {
        let (io, mut peer) = tokio::io::duplex(128);
        let pool = Arc::new(Mutex::new(VecDeque::new()));
        let mut client = AnyTlsStream::new(Box::new(io), 3, Some(pool.clone()));
        let mut frames = Vec::new();
        push_frame(&mut frames, CMD_SYNACK, 2, b"old stream").unwrap();
        push_frame(&mut frames, CMD_PSH, 3, &[10]).unwrap();
        push_frame(
            &mut frames,
            CMD_SYNACK,
            3,
            b"remote error with private endpoint",
        )
        .unwrap();
        push_frame(&mut frames, CMD_PSH, 3, &[99]).unwrap();
        peer.write_all(&frames).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 10);
        let err = client.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(!err.to_string().contains("private endpoint"));
        assert!(client.write_all(b"another request").await.is_err());
        assert!(client.read_u8().await.is_err());
        drop(client);
        assert!(pool.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn v2_heartbeat_does_not_duplicate_or_interleave_a_partial_write() {
        let (io, mut peer) = tokio::io::duplex(8);
        let (mut reader, mut writer) = tokio::io::split(AnyTlsStream::new(Box::new(io), 4, None));
        let data = [5u8; 1024];
        let test = async {
            let write = tokio::spawn(async move {
                writer.write_all(&data).await.unwrap();
                writer.write_all(&[7]).await.unwrap();
                writer.flush().await.unwrap();
            });
            let mut initial = [0; 8];
            peer.read_exact(&mut initial).await.unwrap();
            let mut ping = Vec::new();
            push_frame(&mut ping, CMD_HEART_REQUEST, 0, &[]).unwrap();
            peer.write_all(&ping).await.unwrap();
            let read = tokio::spawn(async move { reader.read_u8().await.unwrap() });
            tokio::task::yield_now().await;
            let mut wire = initial.to_vec();
            wire.resize(HEADER_LEN + data.len(), 0);
            peer.read_exact(&mut wire[initial.len()..]).await.unwrap();
            let mut expected = Vec::new();
            push_frame(&mut expected, CMD_PSH, 4, &data).unwrap();
            assert_eq!(wire, expected);
            assert_frame(&mut peer, CMD_HEART_RESPONSE, 0, &[]).await;
            assert_frame(&mut peer, CMD_PSH, 4, &[7]).await;
            let mut reply = Vec::new();
            push_frame(&mut reply, CMD_PSH, 4, &[9]).unwrap();
            peer.write_all(&reply).await.unwrap();
            assert_eq!(read.await.unwrap(), 9);
            write.await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(3), test)
            .await
            .unwrap();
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
    async fn uot_relay_reports_open_failure_before_the_first_packet() {
        let (io, mut server) = tokio::io::duplex(128);
        let sock = AnyTlsUdpSocket::new(Box::new(AnyTlsStream::new(Box::new(io), 1, None)));
        let mut frames = Vec::new();
        push_frame(&mut frames, CMD_SYNACK, 1, b"UDP rejected").unwrap();
        server.write_all(&frames).await.unwrap();
        let mut buf = [0u8; 16];
        let refused = tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn uot_relay_cannot_send_another_destination_to_the_first_peer() {
        let (io, _server) = tokio::io::duplex(128);
        let sock = AnyTlsUdpSocket::new(Box::new(io));
        let first = TargetAddr::domain("one.test", 123);
        let second = TargetAddr::domain("two.test", 123);
        sock.send_to(b"one", &first).await.unwrap();
        let err = sock.send_to(b"two", &second).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        sock.send_to(b"three", &first).await.unwrap();
    }

    #[tokio::test]
    async fn uot_cancelled_partial_frame_retires_the_writer() {
        let (io, _server) = tokio::io::duplex(8);
        let sock = AnyTlsUdpSocket::new(Box::new(io));
        let peer = TargetAddr::domain("example.test", 443);
        let mut send = sock.send_to(&[5; 128], &peer);
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        drop(send);
        let err = sock.send_to(&[6; 128], &peer).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn anytls_uot_connected_roundtrip() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let sock = AnyTlsUdpSocket::new(Box::new(client_io));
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
