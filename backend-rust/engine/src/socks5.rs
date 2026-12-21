use crate::dialer::{
    BoxFuture, BoxedStream, OutboundDialer, OutboundUdpDialer, TargetAddr, UdpPacketSocket,
};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NEGOTIATION_LIMIT: Duration = Duration::from_secs(10);

async fn negotiate_with_timeout<T>(
    request: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(NEGOTIATION_LIMIT, request)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 negotiation timed out"))?
}

pub struct SocksOutbound {
    pub server: TargetAddr,
    pub first_hop: bool,
    pub credentials: Option<(String, String)>,
    pub underlay: Arc<dyn OutboundDialer>,
}

impl SocksOutbound {
    async fn authenticate(&self, stream: &mut BoxedStream) -> io::Result<()> {
        let method = if self.credentials.is_some() { 2 } else { 0 };
        async_exchange(stream, &[5, 1, method], [5, method]).await?;
        if let Some((user, password)) = &self.credentials {
            let mut auth = vec![1];
            append_field(&mut auth, user.as_bytes())?;
            append_field(&mut auth, password.as_bytes())?;
            async_exchange(stream, &auth, [1, 0]).await?;
        }
        Ok(())
    }
    async fn open(
        &self,
        command: u8,
        target: &TargetAddr,
    ) -> io::Result<(BoxedStream, TargetAddr)> {
        let mut stream = self.underlay.dial_tcp(&self.server).await?;
        let bound = negotiate_with_timeout(self.negotiate(&mut stream, command, target)).await?;
        Ok((stream, bound))
    }
    async fn negotiate(
        &self,
        stream: &mut BoxedStream,
        command: u8,
        target: &TargetAddr,
    ) -> io::Result<TargetAddr> {
        self.authenticate(stream).await?;
        let mut request = vec![5, command, 0];
        target.write_socks_addr(&mut request)?;
        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut header = [0; 3];
        stream.read_exact(&mut header).await?;
        if header[0] != 5 || header[2] != 0 {
            return Err(invalid_reply());
        }
        if header[1] != 0 {
            return Err(io::Error::other(format!(
                "SOCKS5 command {command} rejected with {}",
                header[1]
            )));
        }
        TargetAddr::read_socks_addr(stream).await
    }
}

impl OutboundDialer for SocksOutbound {
    fn trace_handshake(&self) -> BoxFuture<'_, io::Result<crate::hop_trace::Sample>> {
        Box::pin(async move {
            let start = tokio::time::Instant::now();
            let mut stream = self.underlay.dial_tcp(&self.server).await?;
            negotiate_with_timeout(self.authenticate(&mut stream)).await?;
            Ok(crate::hop_trace::sample(start, "SOCKS5 协商 / 认证"))
        })
    }
    fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
        self.first_hop.then_some(self)
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move { Ok(self.open(1, target).await?.0) })
    }
}

struct Association {
    receiver: tokio::sync::Mutex<Receiver>,
    relay: tokio::net::UdpSocket,
}

struct Receiver {
    control: BoxedStream,
    scratch: Vec<u8>,
}

/// Keep control failures distinct from errors on unrelated UDP or TCP flows.
#[derive(Debug)]
pub(crate) struct ControlFailure(pub io::Error);

impl std::fmt::Display for ControlFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SOCKS5 UDP control connection: {}", self.0)
    }
}

impl std::error::Error for ControlFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl OutboundUdpDialer for SocksOutbound {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>> {
        Box::pin(async move {
            let (control, bound) = self.open(3, &TargetAddr::Ip(([0; 4], 0).into())).await?;
            let host = match &bound {
                TargetAddr::Ip(ip) if ip.ip().is_unspecified() => self.server.host(),
                _ => bound.host(),
            };
            let peer = crate::dialer::resolve_endpoint((host.as_str(), bound.port()))
                .await?
                .next()
                .ok_or_else(|| io::Error::other("SOCKS5 UDP relay address unresolved"))?;
            let bind: std::net::SocketAddr = if peer.is_ipv4() {
                ([0; 4], 0).into()
            } else {
                ([0; 16], 0).into()
            };
            let relay = tokio::net::UdpSocket::bind(bind).await?;
            #[cfg(unix)]
            crate::dialer::protect_socket_fd(std::os::fd::AsRawFd::as_raw_fd(&relay))?;
            #[cfg(windows)]
            if !peer.ip().is_loopback() {
                crate::dialer::bind_windows_egress(&relay, peer.ip())?;
            }
            relay.connect(peer).await?;
            Ok(Box::new(Association {
                receiver: tokio::sync::Mutex::new(Receiver {
                    control,
                    scratch: Vec::new(),
                }),
                relay,
            }) as Box<dyn UdpPacketSocket>)
        })
    }
}

impl UdpPacketSocket for Association {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let header_len = match target {
                TargetAddr::Ip(SocketAddr::V4(_)) => 10,
                TargetAddr::Ip(SocketAddr::V6(_)) => 22,
                TargetAddr::Domain(host, _) => 7 + host.len(),
            };
            let mut frame = Vec::with_capacity(header_len + data.len());
            frame.extend_from_slice(&[0; 3]);
            target.write_socks_addr(&mut frame)?;
            frame.extend_from_slice(data);
            self.relay.send(&frame).await?;
            Ok(data.len())
        })
    }
    fn recv_from<'a>(
        &'a self,
        out: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            const MAX_FRAME: usize = u16::MAX as usize;
            let mut receiver = self.receiver.lock().await;
            let Receiver { control, scratch } = &mut *receiver;
            // Receive in place for TUN. A smaller caller still needs room for
            // the wire headers so recv cannot silently truncate the payload.
            let in_place = out.len() >= MAX_FRAME;
            let wire = if in_place {
                &mut *out
            } else {
                scratch.resize(MAX_FRAME, 0);
                scratch.as_mut_slice()
            };
            let mut signal = [0u8; 1];
            // RFC 1928 section 7. Control EOF wins even with queued datagrams.
            // Both single reads are cancellation safe, unlike framed transports.
            let count = tokio::select! {
                biased;
                status = control.read(&mut signal) => {
                    let cause = match status {
                        Ok(0) => io::Error::new(io::ErrorKind::UnexpectedEof, "closed"),
                        Ok(_) => io::Error::new(io::ErrorKind::InvalidData, "unexpected data"),
                        Err(error) => error,
                    };
                    return Err(io::Error::new(cause.kind(), ControlFailure(cause)));
                }
                n = self.relay.recv(wire) => n?,
            };
            if count < 4 || wire[..3] != [0, 0, 0] {
                return Err(invalid_reply());
            }
            let mut payload = &wire[3..count];
            let source = TargetAddr::read_socks_addr(&mut payload).await?;
            let len = payload.len();
            let data = count - len..count;
            if in_place {
                out.copy_within(data, 0);
            } else {
                let dest = out.get_mut(..len).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "SOCKS5 UDP response exceeds receive buffer",
                    )
                })?;
                dest.copy_from_slice(&scratch[data]);
            }
            Ok((len, source))
        })
    }
}

async fn async_exchange(
    stream: &mut BoxedStream,
    request: &[u8],
    expected: [u8; 2],
) -> io::Result<()> {
    stream.write_all(request).await?;
    stream.flush().await?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    if reply != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 authentication rejected",
        ));
    }
    Ok(())
}

/// Negotiate CONNECT on an already connected upstream stream. The caller owns
/// the socket, its timeouts, and its lifecycle. Leave all tunnel data unread.
pub fn connect(
    stream: &mut (impl Read + Write),
    host: &str,
    port: u16,
    credentials: Option<(&[u8], &[u8])>,
) -> io::Result<()> {
    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend(ip.octets());
        }
        Err(_) => {
            request.push(3);
            append_field(&mut request, host.as_bytes())?;
        }
    }
    request.extend(port.to_be_bytes());
    let mut auth = vec![1];
    let method = if let Some((user, password)) = credentials {
        append_field(&mut auth, user)?;
        append_field(&mut auth, password)?;
        2
    } else {
        0
    };
    exchange(stream, &[5, 1, method], [5, method])?;
    if credentials.is_some() {
        exchange(stream, &auth, [1, 0])?;
    }
    stream.write_all(&request)?;
    stream.flush()?;
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    if header[0] != 5 || header[2] != 0 {
        return Err(invalid_reply());
    }
    if header[1] != 0 {
        return Err(io::Error::other(format!(
            "SOCKS5 CONNECT failed with reply {}",
            header[1]
        )));
    }
    let addr_len = match header[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0];
            stream.read_exact(&mut len)?;
            if len[0] == 0 {
                return Err(invalid_reply());
            }
            usize::from(len[0])
        }
        _ => return Err(invalid_reply()),
    };
    let mut bound = [0; 257];
    stream.read_exact(&mut bound[..addr_len + 2])
}

fn append_field(out: &mut Vec<u8>, value: &[u8]) -> io::Result<()> {
    if value.is_empty() || value.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SOCKS5 field must contain 1 to 255 bytes",
        ));
    }
    out.push(value.len() as u8);
    out.extend_from_slice(value);
    Ok(())
}

fn invalid_reply() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 reply")
}

fn exchange(stream: &mut (impl Read + Write), request: &[u8], expected: [u8; 2]) -> io::Result<()> {
    stream.write_all(request)?;
    stream.flush()?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply)?;
    if reply != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 authentication rejected",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod association_tests {
    use super::*;
    use tokio::{io::DuplexStream, net::UdpSocket, time::timeout};

    async fn pair() -> (Association, DuplexStream, UdpSocket) {
        let (control, peer) = tokio::io::duplex(256);
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        relay.connect(remote.local_addr().unwrap()).await.unwrap();
        remote.connect(relay.local_addr().unwrap()).await.unwrap();
        let association = Association {
            receiver: tokio::sync::Mutex::new(Receiver {
                control: Box::new(control),
                scratch: Vec::new(),
            }),
            relay,
        };
        (association, peer, remote)
    }

    async fn echo(socket: &Association, relay: &UdpSocket, payload: &[u8]) {
        let target = TargetAddr::domain("fixture.test", 7777);
        assert_eq!(
            socket.send_to(payload, &target).await.unwrap(),
            payload.len()
        );
        let mut wire = [0; 512];
        let n = relay.recv(&mut wire).await.unwrap();
        assert_eq!(relay.send(&wire[..n]).await.unwrap(), n);
        socket.relay.readable().await.unwrap();
    }

    #[tokio::test]
    async fn control_eof_wins_over_queued_udp_and_only_ends_its_association() {
        let (ended, control, peer) = pair().await;
        let (live, _live_control, other) = pair().await;
        echo(&ended, &peer, b"queued").await;
        echo(&live, &other, b"ok").await;
        drop(control);
        let mut out = vec![0; 65535];
        let error = timeout(Duration::from_millis(100), ended.recv_from(&mut out))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        let health = crate::tun::TunnelHealth::default();
        health.remote_error(&error);
        health.remote_error(&error);
        let report = health.report();
        assert_eq!(report["events"].as_array().unwrap().len(), 1);
        assert_eq!(report["events"][0]["code"], "socks_udp_closed");
        assert_eq!(report["failed"], false);
        let (n, sender) = live.recv_from(&mut out).await.unwrap();
        assert_eq!(sender, TargetAddr::domain("fixture.test", 7777));
        assert_eq!(&out[..n], b"ok");
        assert_eq!(live.receiver.lock().await.scratch.capacity(), 0);
    }

    #[tokio::test]
    async fn short_caller_buffer_rejects_truncation_and_reuses_wire_storage() {
        let (socket, mut control, relay) = pair().await;
        let mut buffer = [0; 8];
        echo(&socket, &relay, b"123456789").await;
        let e = socket.recv_from(&mut buffer).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(buffer, [0; 8]);
        let base = socket.receiver.lock().await.scratch.as_ptr();
        echo(&socket, &relay, b"12345678").await;
        assert_eq!(socket.recv_from(&mut buffer).await.unwrap().0, 8);
        assert_eq!(&buffer, b"12345678");
        assert_eq!(base, socket.receiver.lock().await.scratch.as_ptr());
        control.write_all(b"x").await.unwrap();
        let e = socket.recv_from(&mut buffer).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.get_ref().unwrap().is::<ControlFailure>());
    }

    #[tokio::test(start_paused = true)]
    async fn silent_socks_negotiation_expires() {
        let start = tokio::time::Instant::now();
        let e = negotiate_with_timeout::<()>(std::future::pending())
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), NEGOTIATION_LIMIT);
    }
}
