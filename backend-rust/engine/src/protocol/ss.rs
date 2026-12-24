//! Shadowsocks AEAD and AEAD-2022 outbound dialer.

#[path = "ss2022.rs"]
mod ss2022;

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes128Gcm, Aes256Gcm, Nonce,
};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest as _, Md5};
use rand::RngCore;
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[cfg(unix)]
use crate::dialer::protect_socket_fd;
use crate::dialer::{
    BoxFuture, BoxedStream, OutboundDialer, OutboundUdpDialer, ProxyConnector, TargetAddr,
    UdpPacketSocket,
};

const MAX_CHUNK_SIZE: usize = 0x3FFF;
const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowsocksCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl ShadowsocksCipher {
    pub fn from_str(name: &str) -> io::Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "aead_chacha20_poly1305" => {
                Ok(Self::ChaCha20Poly1305)
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Shadowsocks cipher: {other}"),
            )),
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ShadowsocksConfig {
    pub server: TargetAddr,
    pub cipher: ShadowsocksCipher,
    pub password: ShadowsocksPassword,
}

#[derive(Clone)]
pub struct ShadowsocksPassword(Credential);

impl std::fmt::Debug for ShadowsocksPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Clone)]
enum Credential {
    Legacy(String),
    Psk(Arc<ss2022::Keys>),
}

impl<T: Into<String>> From<T> for ShadowsocksPassword {
    fn from(value: T) -> Self {
        Self(Credential::Legacy(value.into()))
    }
}

impl ShadowsocksConfig {
    pub fn parse(server: TargetAddr, method: &str, password: String) -> io::Result<Self> {
        let method = method.trim().to_ascii_lowercase();
        let cipher = match method.as_str() {
            "2022-blake3-aes-128-gcm" => ShadowsocksCipher::Aes128Gcm,
            "2022-blake3-aes-256-gcm" => ShadowsocksCipher::Aes256Gcm,
            "2022-blake3-chacha20-poly1305" => ShadowsocksCipher::ChaCha20Poly1305,
            _ => return Ok(Self {
                server,
                cipher: ShadowsocksCipher::from_str(&method)?,
                password: password.into(),
            }),
        };
        let keys = ss2022::Keys::parse(cipher, &password)?;
        Ok(Self {
            server,
            cipher,
            password: ShadowsocksPassword(Credential::Psk(Arc::new(keys))),
        })
    }
}

#[derive(Clone)]
enum Keys {
    Legacy(Vec<u8>),
    Sip022(Arc<ss2022::Keys>),
}

pub struct ShadowsocksDialer {
    server: TargetAddr,
    cipher: ShadowsocksCipher,
    keys: Keys,
    underlay: Option<Arc<dyn OutboundDialer>>,
}

impl ShadowsocksDialer {
    pub fn new(cfg: ShadowsocksConfig) -> Self {
        Self::build(cfg, None)
    }

    pub fn with_underlay(cfg: ShadowsocksConfig, underlay: Arc<dyn OutboundDialer>) -> Self {
        Self::build(cfg, Some(underlay))
    }

    fn build(cfg: ShadowsocksConfig, underlay: Option<Arc<dyn OutboundDialer>>) -> Self {
        let keys = match cfg.password.0 {
            Credential::Legacy(password) => Keys::Legacy(evp_bytes_to_key(password.as_bytes(), cfg.cipher.key_len())),
            Credential::Psk(keys) => Keys::Sip022(keys),
        };
        Self {
            server: cfg.server,
            cipher: cfg.cipher,
            keys,
            underlay,
        }
    }
}

impl OutboundDialer for ShadowsocksDialer {
    fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
        match &self.underlay {
            None => Some(self),
            Some(previous) => previous.udp().map(|_| self as &dyn OutboundUdpDialer),
        }
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let mut raw = self
                .underlay
                .as_deref()
                .unwrap_or(&ProxyConnector)
                .dial_tcp(&self.server)
                .await?;

            let key_len = self.cipher.key_len();
            let mut salt = vec![0u8; key_len];
            rand::thread_rng().fill_bytes(&mut salt);

            let mut init_packet = salt.clone();
            let (master_key, write_cipher, read_state) = match &self.keys {
                Keys::Legacy(key) => {
                    let subkey = derive_subkey(key, &salt, key_len)?;
                    let mut cipher = AeadCipher::new(self.cipher, &subkey);
                    let mut addr = Vec::new();
                    target.write_socks_addr(&mut addr)?;
                    cipher.seal_chunk(&addr, &mut init_packet)?;
                    (key.as_slice(), cipher, ReadState::Salt { buf: vec![0; key_len], filled: 0 })
                }
                Keys::Sip022(keys) => {
                    let cipher = keys.request(self.cipher, target, &salt, &mut init_packet)?;
                    (keys.user(), cipher, ReadState::ResponseHeader { request_salt: salt })
                }
            };

            raw.write_all(&init_packet).await?;
            raw.flush().await?;

            Ok(Box::new(ShadowsocksStream::new(
                raw,
                self.cipher,
                master_key.to_vec(),
                write_cipher,
                read_state,
            )) as BoxedStream)
        })
    }
}

pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut hasher = Md5::new();
        if let Some(p) = prev {
            hasher.update(p);
        }
        hasher.update(password);
        let digest: [u8; 16] = hasher.finalize().into();
        let take = (key_len - key.len()).min(16);
        key.extend_from_slice(&digest[..take]);
        prev = Some(digest);
    }
    key
}

pub fn derive_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> io::Result<Vec<u8>> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut out = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut out)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "hkdf expand failed"))?;
    Ok(out)
}

enum CipherImpl {
    Aes128Gcm(Box<Aes128Gcm>),
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

pub struct AeadCipher {
    cipher: Option<CipherImpl>,
    nonce: [u8; 12],
}

impl AeadCipher {
    pub fn new(kind: ShadowsocksCipher, subkey: &[u8]) -> Self {
        let cipher = match kind {
            ShadowsocksCipher::Aes128Gcm => {
                Aes128Gcm::new_from_slice(subkey).ok().map(|c| CipherImpl::Aes128Gcm(Box::new(c)))
            }
            ShadowsocksCipher::Aes256Gcm => {
                Aes256Gcm::new_from_slice(subkey).ok().map(|c| CipherImpl::Aes256Gcm(Box::new(c)))
            }
            ShadowsocksCipher::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(subkey)
                .ok()
                .map(|c| CipherImpl::ChaCha20Poly1305(Box::new(c))),
        };
        Self {
            cipher,
            nonce: [0u8; 12],
        }
    }

    fn bump_nonce(&mut self) {
        for b in &mut self.nonce {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }

    fn encrypt_in_place_slice(&mut self, buf: &mut [u8]) -> io::Result<[u8; TAG_LEN]> {
        let nonce = Nonce::from_slice(&self.nonce);
        let cipher = self
            .cipher
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid key"))?;
        let tag = match cipher {
            CipherImpl::Aes128Gcm(c) => c.encrypt_in_place_detached(nonce, b"", buf),
            CipherImpl::Aes256Gcm(c) => c.encrypt_in_place_detached(nonce, b"", buf),
            CipherImpl::ChaCha20Poly1305(c) => c.encrypt_in_place_detached(nonce, b"", buf),
        }
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD encrypt failed"))?;
        self.bump_nonce();
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    fn encrypt_in_place(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        let tag = self.encrypt_in_place_slice(buf.as_mut_slice())?;
        buf.extend_from_slice(&tag);
        Ok(())
    }

    fn decrypt_in_place_slice(&mut self, buf: &mut [u8], tag: &[u8]) -> io::Result<()> {
        let nonce = Nonce::from_slice(&self.nonce);
        let cipher = self
            .cipher
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid key"))?;
        let tag = aes_gcm::Tag::from_slice(tag);
        let res = match cipher {
            CipherImpl::Aes128Gcm(c) => c.decrypt_in_place_detached(nonce, b"", buf, tag),
            CipherImpl::Aes256Gcm(c) => c.decrypt_in_place_detached(nonce, b"", buf, tag),
            CipherImpl::ChaCha20Poly1305(c) => c.decrypt_in_place_detached(nonce, b"", buf, tag),
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD decrypt failed"))?;
        self.bump_nonce();
        Ok(())
    }

    fn decrypt_in_place(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        if buf.len() < TAG_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "AEAD decrypt failed"));
        }
        let plain_len = buf.len() - TAG_LEN;
        let (data, tag) = buf.split_at_mut(plain_len);
        self.decrypt_in_place_slice(data, tag)?;
        buf.truncate(plain_len);
        Ok(())
    }

    pub fn seal_chunk(&mut self, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        for chunk in payload.chunks(MAX_CHUNK_SIZE) {
            self.seal_frame(chunk, out)?;
        }
        Ok(())
    }

    fn seal_frame(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let mut len_bytes = (chunk.len() as u16).to_be_bytes();
        let len_tag = self.encrypt_in_place_slice(&mut len_bytes)?;
        out.reserve(2 + TAG_LEN + chunk.len() + TAG_LEN);
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(&len_tag);
        let start = out.len();
        out.extend_from_slice(chunk);
        let data_tag = self.encrypt_in_place_slice(&mut out[start..])?;
        out.extend_from_slice(&data_tag);
        Ok(())
    }
}

enum ReadState {
    ResponseHeader { request_salt: Vec<u8> },
    Salt { buf: Vec<u8>, filled: usize },
    Len { buf: [u8; 2 + TAG_LEN], filled: usize },
    Payload { target_len: usize, filled: usize },
}

pub struct ShadowsocksStream {
    inner: BoxedStream,
    kind: ShadowsocksCipher,
    master_key: Vec<u8>,
    write_cipher: AeadCipher,
    read_cipher: Option<AeadCipher>,
    read_state: ReadState,
    max_chunk_size: usize,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    plain_len: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_plain_len: usize,
}

impl ShadowsocksStream {
    fn new(
        inner: BoxedStream,
        kind: ShadowsocksCipher,
        master_key: Vec<u8>,
        write_cipher: AeadCipher,
        read_state: ReadState,
    ) -> Self {
        let max_chunk_size = if matches!(read_state, ReadState::ResponseHeader { .. }) {
            u16::MAX as usize
        } else {
            MAX_CHUNK_SIZE
        };
        Self {
            inner,
            kind,
            master_key,
            write_cipher,
            read_cipher: None,
            read_state,
            max_chunk_size,
            plain_buf: Vec::new(),
            plain_pos: 0,
            plain_len: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            pending_plain_len: 0,
        }
    }

    fn flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ShadowsocksStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.plain_pos < self.plain_len {
                let avail = &self.plain_buf[self.plain_pos..self.plain_len];
                let n = avail.len().min(out.remaining());
                out.put_slice(&avail[..n]);
                self.plain_pos += n;
                if self.plain_pos == self.plain_len {
                    self.plain_pos = 0;
                    self.plain_len = 0;
                }
                return Poll::Ready(Ok(()));
            }

            let this = self.as_mut().get_mut();
            match &mut this.read_state {
                ReadState::ResponseHeader { request_salt } => {
                    // SIP022 requires salt and the fixed header in one underlying read.
                    let size = 2 * this.kind.key_len() + 11 + TAG_LEN;
                    let mut header = [0; 2 * 32 + 11 + TAG_LEN];
                    let mut rb = ReadBuf::new(&mut header[..size]);
                    std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    if rb.filled().len() != size {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof,
                            "truncated Shadowsocks 2022 response header")));
                    }
                    let (cipher, len) = ss2022::response(this.kind, &this.master_key, request_salt, &mut header[..size])?;
                    this.read_cipher = Some(cipher);
                    let target_len = len + TAG_LEN;
                    this.plain_buf.resize(target_len, 0);
                    this.read_state = ReadState::Payload { target_len, filled: 0 };
                }
                ReadState::Salt { buf, filled } => {
                    while *filled < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return if *filled == 0 {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "truncated Shadowsocks salt",
                                        )))
                                    };
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let subkey = derive_subkey(&this.master_key, buf, this.kind.key_len())?;
                    this.read_cipher = Some(AeadCipher::new(this.kind, &subkey));
                    this.read_state = ReadState::Len {
                        buf: [0u8; 2 + TAG_LEN],
                        filled: 0,
                    };
                }
                ReadState::Len { buf, filled } => {
                    while *filled < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return if *filled == 0 {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "truncated Shadowsocks chunk length",
                                        )))
                                    };
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let (len_data, len_tag) = buf.split_at_mut(2);
                    this.read_cipher
                        .as_mut()
                        .expect("read_cipher initialized")
                        .decrypt_in_place_slice(len_data, len_tag)?;
                    let payload_len = u16::from_be_bytes([len_data[0], len_data[1]]) as usize & this.max_chunk_size;
                    let target_len = payload_len + TAG_LEN;
                    this.plain_buf.resize(target_len, 0);
                    this.read_state = ReadState::Payload {
                        target_len,
                        filled: 0,
                    };
                }
                ReadState::Payload { target_len, filled } => {
                    while *filled < *target_len {
                        let mut rb = ReadBuf::new(&mut this.plain_buf[*filled..*target_len]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated Shadowsocks chunk payload",
                                    )));
                                }
                                *filled += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    this.read_cipher
                        .as_mut()
                        .expect("read_cipher initialized")
                        .decrypt_in_place(&mut this.plain_buf)?;
                    this.plain_pos = 0;
                    this.plain_len = this.plain_buf.len();
                    this.read_state = ReadState::Len {
                        buf: [0u8; 2 + TAG_LEN],
                        filled: 0,
                    };
                }
            }
        }
    }
}

impl AsyncWrite for ShadowsocksStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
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
        let take = buf.len().min(self.max_chunk_size);
        let this = self.as_mut().get_mut();
        this.write_buf.clear();
        this.write_pos = 0;
        this.write_cipher.seal_frame(&buf[..take], &mut this.write_buf)?;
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
        match self.as_mut().flush_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().flush_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

enum SsUdpCarrier {
    Direct(tokio::net::UdpSocket),
    Relay(Box<dyn UdpPacketSocket>),
}

struct ShadowsocksUdpSocket {
    carrier: SsUdpCarrier,
    server: TargetAddr,
    cipher: ShadowsocksCipher,
    session: UdpSession,
}

enum UdpSession {
    Legacy(Vec<u8>),
    Sip022(ss2022::UdpSession),
}

impl OutboundUdpDialer for ShadowsocksDialer {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>> {
        Box::pin(async move {
            let carrier = if let Some(previous) = &self.underlay {
                let u = previous.udp().ok_or_else(|| io::Error::new(
                    io::ErrorKind::Unsupported, "Shadowsocks previous hop does not support UDP relay",
                ))?;
                SsUdpCarrier::Relay(u.dial_udp().await?)
            } else {
                let server_ip = match &self.server {
                    TargetAddr::Ip(addr) => *addr,
                    TargetAddr::Domain(host, port) => {
                        crate::dialer::resolve_proxy_endpoint((host.as_str(), *port))
                            .await?
                            .next()
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::NotFound,
                                    "Shadowsocks server has no addresses",
                                )
                            })?
                    }
                };
                let bind_addr: std::net::SocketAddr = if server_ip.is_ipv4() {
                    ([0, 0, 0, 0], 0).into()
                } else {
                    ([0; 16], 0).into()
                };
                let sock = socket2::Socket::new(
                    socket2::Domain::for_address(bind_addr),
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )?;
                #[cfg(unix)]
                protect_socket_fd(std::os::fd::AsRawFd::as_raw_fd(&sock))?;
                #[cfg(windows)]
                if !server_ip.ip().is_loopback() { crate::dialer::bind_windows_egress(&sock, server_ip.ip())?; }
                sock.set_nonblocking(true)?;
                sock.bind(&bind_addr.into())?;
                let std_sock: std::net::UdpSocket = sock.into();
                let tokio_sock = tokio::net::UdpSocket::from_std(std_sock)?;
                tokio_sock.connect(server_ip).await?;
                SsUdpCarrier::Direct(tokio_sock)
            };
            Ok(Box::new(ShadowsocksUdpSocket {
                carrier,
                server: self.server.clone(),
                cipher: self.cipher,
                session: match &self.keys {
                    Keys::Legacy(key) => UdpSession::Legacy(key.clone()),
                    Keys::Sip022(keys) => UdpSession::Sip022(ss2022::UdpSession::new(keys.clone())),
                },
            }) as Box<dyn UdpPacketSocket>)
        })
    }
}

impl UdpPacketSocket for ShadowsocksUdpSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let packet = match &self.session {
                UdpSession::Sip022(session) => session.encode(self.cipher, target, payload)?,
                UdpSession::Legacy(key) => {
                    let key_len = self.cipher.key_len();
                    let mut packet = vec![0u8; key_len];
                    rand::thread_rng().fill_bytes(&mut packet);
                    let subkey = derive_subkey(key, &packet, key_len)?;
                    target.write_socks_addr(&mut packet)?;
                    packet.extend_from_slice(payload);
                    let tag = AeadCipher::new(self.cipher, &subkey).encrypt_in_place_slice(&mut packet[key_len..])?;
                    packet.extend_from_slice(&tag);
                    packet
                }
            };

            match &self.carrier {
                SsUdpCarrier::Direct(sock) => {
                    sock.send(&packet).await?;
                }
                SsUdpCarrier::Relay(relay) => {
                    relay.send_to(&packet, &self.server).await?;
                }
            }
            Ok(payload.len())
        })
    }

    fn recv_into<'a>(
        &'a self,
        output: crate::dialer::UdpBuffer<'a>,
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut direct;
            let mut chained = Vec::new();
            let pkt = match &self.carrier {
                SsUdpCarrier::Direct(sock) => {
                    let (wire, n) = crate::relay::ReadBlock::recv_udp(sock).await?;
                    direct = wire;
                    &mut direct.bytes[..n]
                }
                SsUdpCarrier::Relay(relay) => {
                    let (n, _) = relay
                        .recv_into(crate::dialer::UdpBuffer::packet(&mut chained))
                        .await?;
                    &mut chained[..n]
                }
            };
            let n = pkt.len();
            let buf = output.prepare(n);
            let plain = match &self.session {
                UdpSession::Sip022(session) => {
                    return session.decode(self.cipher, pkt, buf).await;
                }
                UdpSession::Legacy(key) => {
                    let key_len = self.cipher.key_len();
                    if n < key_len + TAG_LEN {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated Shadowsocks UDP packet"));
                    }
                    let (salt, rest) = pkt.split_at_mut(key_len);
                    let subkey = derive_subkey(key, salt, key_len)?;
                    let (plain, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
                    AeadCipher::new(self.cipher, &subkey).decrypt_in_place_slice(plain, tag)?;
                    plain
                }
            };
            let mut cur = io::Cursor::new(&*plain);
            let addr = TargetAddr::read_socks_addr(&mut cur).await?;
            let pos = cur.position() as usize;
            let data = &plain[pos..];
            if data.len() > buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "receive buffer too small for Shadowsocks UDP packet",
                ));
            }
            buf[..data.len()].copy_from_slice(data);
            Ok((data.len(), addr))
        })
    }
}

#[cfg(test)]
mod udp_path_tests {
    use super::*;

    #[tokio::test]
    async fn ss_chain_udp_uses_the_entry_server() {
        use crate::router::{build_dialer, NodeSpec};

        let entry = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ss = |server| NodeSpec::Shadowsocks(ShadowsocksConfig {
            server: TargetAddr::Ip(server), cipher: ShadowsocksCipher::Aes128Gcm, password: "test".into(),
        });
        let entry_addr = entry.local_addr().unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let chained = build_dialer(&NodeSpec::Chain(vec![ss(entry_addr), ss(exit_addr)])).unwrap();
        let socket = chained.udp().unwrap().dial_udp().await.unwrap();
        socket.send_to(b"relayed", &TargetAddr::domain("example.org", 443)).await.unwrap();
        let mut buf = [0; 256];
        tokio::time::timeout(std::time::Duration::from_secs(2), entry.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(exit.try_recv(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);

        let socks = NodeSpec::Socks5(TargetAddr::Ip(entry_addr), None);
        let blocked = build_dialer(&NodeSpec::Chain(vec![ss(entry_addr), socks, ss(exit_addr)])).unwrap();
        assert!(blocked.udp().is_none());
    }

    #[tokio::test]
    async fn ss_udp_direct_only_without_a_previous_hop() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = TargetAddr::Ip(server.local_addr().unwrap());
        let cfg = ShadowsocksConfig {
            server: target.clone(), cipher: ShadowsocksCipher::Aes128Gcm, password: "test".into(),
        };
        // DirectDialer supplies TCP only, just like a chained SOCKS5 hop.
        let chained =
            ShadowsocksDialer::with_underlay(cfg.clone(), Arc::new(crate::dialer::DirectDialer));
        assert!(chained.udp().is_none());
        assert!(matches!(chained.dial_udp().await, Err(e) if e.kind() == io::ErrorKind::Unsupported));

        let direct = ShadowsocksDialer::new(cfg);
        let socket = direct.udp().unwrap().dial_udp().await.unwrap();
        socket.send_to(b"single-hop", &target).await.unwrap();
        let mut buf = [0; 128];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), server.recv(&mut buf))
            .await.unwrap().unwrap();
        assert!(n > b"single-hop".len());
    }
}
