//! Async TLS client transport powered by `tokio-rustls` and `ring`.

use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Once, OnceLock,
    },
    task::{ready, Context, Poll},
    time::Duration,
};

use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{client::TlsStream, TlsConnector};

use crate::dialer::BoxedStream;

static CRYPTO_INIT: Once = Once::new();

pub fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// TLS client parameters for proxy transports.
#[derive(Clone, Debug, Default)]
pub struct TlsConfig {
    pub sni: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub insecure: bool,
}

#[derive(Debug)]
struct InsecureCertVerifier;

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

pub(crate) fn client_config(cfg: &TlsConfig) -> ClientConfig {
    ensure_crypto_provider();
    let mut client_cfg = if cfg.insecure {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
            .with_no_client_auth()
    } else {
        static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
        let roots = ROOTS.get_or_init(|| {
            Arc::new(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
        });
        ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth()
    };
    if !cfg.alpn.is_empty() {
        client_cfg.alpn_protocols = cfg.alpn.clone();
    }

    client_cfg
}

/// Wraps an existing stream in a TLS client session.
pub async fn connect_tls(
    stream: BoxedStream,
    server_host: &str,
    cfg: &TlsConfig,
) -> io::Result<BoxedStream> {
    TlsClient::new(cfg.clone())
        .connect(stream, server_host, None)
        .await
}

/// One immutable TLS policy per outbound. Only trust anchors are global: each
/// connector owns its own verifier, ALPN settings and session ticket cache.
pub(crate) struct TlsClient {
    cfg: TlsConfig,
    connector: OnceLock<TlsConnector>,
}

impl TlsClient {
    pub(crate) fn new(cfg: TlsConfig) -> Self {
        Self {
            cfg,
            connector: OnceLock::new(),
        }
    }

    async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        server_host: &str,
    ) -> io::Result<TlsStream<S>> {
        let host = self
            .cfg
            .sni
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(server_host);
        let name = ServerName::try_from(host)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid TLS SNI/server name: {host}"),
                )
            })?
            .to_owned();
        let connector = self
            .connector
            .get_or_init(|| TlsConnector::from(Arc::new(client_config(&self.cfg))));
        tokio::time::timeout(Duration::from_secs(10), connector.connect(name, stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))?
            .map_err(|err| io::Error::new(io::ErrorKind::ConnectionAborted, err))
    }

    pub(crate) async fn connect(
        &self,
        raw: BoxedStream,
        host: &str,
        splice: Option<Arc<SpliceFlags>>,
    ) -> io::Result<BoxedStream> {
        if let Some(flags) = splice {
            let io = RecordIo {
                raw,
                header: [0; 5],
                header_len: 0,
                payload_left: 0,
            };
            Ok(Box::new(SpliceTlsStream {
                tls: self.handshake(io, host).await?,
                flags,
            }))
        } else {
            Ok(Box::new(self.handshake(raw, host).await?))
        }
    }
}

#[derive(Default)]
pub(crate) struct SpliceFlags {
    pub read: AtomicBool,
    pub write: AtomicBool,
}

/// Limit each rustls input read to the current TLS record. A raw inner record
/// can immediately follow the last encrypted Vision frame in the same TCP read.
struct RecordIo {
    raw: BoxedStream,
    header: [u8; 5],
    header_len: usize,
    payload_left: usize,
}

impl AsyncRead for RecordIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let header = this.header_len < 5;
        let limit = if header {
            5 - this.header_len
        } else {
            this.payload_left
        };
        let mut part = ReadBuf::new(out.initialize_unfilled_to(limit.min(out.remaining())));
        ready!(Pin::new(&mut this.raw).poll_read(cx, &mut part))?;
        let bytes = part.filled();
        let n = bytes.len();
        if header {
            this.header[this.header_len..this.header_len + n].copy_from_slice(bytes);
            this.header_len += n;
            if this.header_len == 5 {
                this.payload_left = u16::from_be_bytes([this.header[3], this.header[4]]) as usize;
            }
        } else {
            this.payload_left -= n;
        }
        if this.header_len == 5 && this.payload_left == 0 {
            this.header_len = 0;
        }
        out.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RecordIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.raw).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}

struct SpliceTlsStream {
    tls: TlsStream<RecordIo>,
    flags: Arc<SpliceFlags>,
}

impl AsyncRead for SpliceTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.flags.read.load(Ordering::Acquire) {
            return Pin::new(&mut self.tls).poll_read(cx, out);
        }
        let (io, conn) = self.tls.get_mut();
        match conn.reader().into_first_chunk() {
            Ok(bytes) if !bytes.is_empty() => {
                let n = bytes.len().min(out.remaining());
                out.put_slice(&bytes[..n]);
                std::io::BufRead::consume(&mut conn.reader(), n);
                return Poll::Ready(Ok(()));
            }
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(e) => return Poll::Ready(Err(e)),
        }
        Pin::new(&mut io.raw).poll_read(cx, out)
    }
}

impl AsyncWrite for SpliceTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.flags.write.load(Ordering::Acquire) {
            if self.tls.get_ref().1.wants_write() {
                ready!(Pin::new(&mut self.tls).poll_flush(cx))?;
            }
            return Pin::new(&mut self.tls.get_mut().0.raw).poll_write(cx, buf);
        }
        Pin::new(&mut self.tls).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flags.write.load(Ordering::Acquire) {
            ready!(self.as_mut().poll_flush(cx))?;
            return Pin::new(&mut self.tls.get_mut().0.raw).poll_shutdown(cx);
        }
        Pin::new(&mut self.tls).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{pki_types::PrivatePkcs8KeyDer, HandshakeKind, ServerConfig};
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    fn server() -> TlsAcceptor {
        ensure_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }

    async fn handshake(client: &TlsClient, server: &TlsAcceptor) -> HandshakeKind {
        let (io, peer) = duplex(64 * 1024);
        let (client, server) = tokio::join!(client.handshake(io, "localhost"), server.accept(peer));
        let mut client = client.unwrap();
        let mut server = server.unwrap();
        // Read through post-handshake TLS 1.3 tickets before dropping the first connection.
        server.write_all(b"x").await.unwrap();
        server.flush().await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'x');
        let kind = client.get_ref().1.handshake_kind().unwrap();
        assert_eq!(server.get_ref().1.handshake_kind(), Some(kind));
        kind
    }

    #[tokio::test]
    async fn tickets_resume_only_within_one_outbound() {
        let server = server();
        let cfg = TlsConfig {
            insecure: true,
            ..Default::default()
        };
        let client = TlsClient::new(cfg.clone());
        assert!(client.connector.get().is_none());
        assert_eq!(handshake(&client, &server).await, HandshakeKind::Full);
        assert_eq!(handshake(&client, &server).await, HandshakeKind::Resumed);
        assert_eq!(
            handshake(&TlsClient::new(cfg), &server).await,
            HandshakeKind::Full
        );

        let strict = TlsClient::new(TlsConfig::default());
        let (io, peer) = duplex(64 * 1024);
        let (result, _) = tokio::join!(strict.handshake(io, "localhost"), server.accept(peer));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn trusted_reconnect_handles_ticket_loss_and_rejects_wrong_names() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        ensure_crypto_provider();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        let new_server = || {
            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )
                .unwrap();
            TlsAcceptor::from(Arc::new(config))
        };
        let client = TlsClient::new(TlsConfig::default());
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        assert!(client
            .connector
            .set(TlsConnector::from(Arc::new(config)))
            .is_ok());
        let first = new_server();
        assert_eq!(handshake(&client, &first).await, HandshakeKind::Full);
        assert_eq!(handshake(&client, &first).await, HandshakeKind::Resumed);

        // The replacement endpoint retains its certificate, but knows no tickets.
        let restarted = new_server();
        assert_eq!(handshake(&client, &restarted).await, HandshakeKind::Full);
        let (one, two) = tokio::join!(
            handshake(&client, &restarted),
            handshake(&client, &restarted)
        );
        assert_eq!((one, two), (HandshakeKind::Resumed, HandshakeKind::Resumed));

        let (io, peer) = duplex(64 * 1024);
        let (wrong, server) = tokio::join!(
            client.handshake(io, "wrong.fixture.test"),
            restarted.accept(peer),
        );
        let error = wrong.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(error.to_string().contains("not valid for name"), "{error}");
        assert!(server.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn silent_tls_peer_has_a_bounded_handshake() {
        let (io, _silent_peer) = duplex(64 * 1024);
        let start = tokio::time::Instant::now();
        let error = TlsClient::new(TlsConfig::default())
            .handshake(io, "localhost")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }
}
