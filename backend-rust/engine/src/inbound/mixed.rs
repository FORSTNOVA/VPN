use crate::{
    dialer::TargetAddr,
    dns::{sniff_http_host, sniff_tls_sni},
    router::{RouteResult, Router},
};
use http::{uri::Authority, Uri};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

pub struct MixedServer {
    listener: TcpListener,
    router: Arc<Router>,
}
impl MixedServer {
    pub async fn bind(addr: SocketAddr, router: Arc<Router>) -> io::Result<Self> {
        Ok(Self {
            listener: TcpListener::bind(addr).await?,
            router,
        })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub async fn serve(self) -> io::Result<()> {
        self.serve_monitored(crate::tun::TunnelHealth::default()).await
    }

    pub async fn serve_monitored(self, health: crate::tun::TunnelHealth) -> io::Result<()> {
        let mut delay = Duration::from_millis(50);
        // Each client owns a router reference. Dropping the listener must also
        // cancel idle handshakes and live relays, including on a manual reconnect.
        let mut clients = tokio::task::JoinSet::<()>::new();
        loop {
            let incoming = tokio::select! {
                Some(result) = clients.join_next(), if !clients.is_empty() => {
                    if let Err(error) = result {
                        use crate::tun::Incident;
                        let incident = if error.is_panic() { Incident::FlowPanic } else { Incident::FlowCancelled };
                        health.note(incident, None, 0);
                    }
                    continue;
                }
                incoming = self.listener.accept() => incoming,
            };
            // A single cancelled TCP accept must not tear down the paired TUN.
            let (client, src) = match incoming {
                Ok(pair) => pair,
                Err(error) => {
                    health.note(crate::tun::Incident::ListenerError, error.raw_os_error(), 0);
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(2));
                    continue;
                }
            };
            delay = Duration::from_millis(50);
            let router = self.router.clone();
            let health = health.clone();
            clients.spawn(async move {
                if let Err(e) = handle(client, src, &router).await {
                    health.remote_error(&e);
                }
            });
        }
    }
}
fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
enum Protocol {
    Socks,
    Connect,
    Http,
}
struct Request {
    protocol: Protocol,
    target: TargetAddr,
    prefix: Vec<u8>,
    host: Option<String>,
}
async fn socks_reply(client: &mut TcpStream, status: u8) -> io::Result<()> {
    client.write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0]).await
}
async fn socks(client: &mut TcpStream) -> io::Result<Request> {
    let n = client.read_u8().await?;
    let mut methods = vec![0; n as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        client.write_all(&[5, 255]).await?;
        return Err(invalid("SOCKS5 requires no-auth method"));
    }
    client.write_all(&[5, 0]).await?;
    let mut header = [0; 3];
    client.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        socks_reply(client, 1).await?;
        return Err(invalid("invalid SOCKS5 request header"));
    }
    if header[1] != 1 {
        socks_reply(client, 7).await?;
        return Err(invalid("unsupported SOCKS5 command"));
    }
    let target = match TargetAddr::read_socks_addr(client).await {
        Ok(TargetAddr::Domain(h, _)) if h.is_empty() => {
            socks_reply(client, 8).await?;
            return Err(invalid("empty SOCKS5 domain"));
        }
        Ok(t) => t,
        Err(e) => {
            socks_reply(client, 8).await?;
            return Err(e);
        }
    };
    Ok(Request {
        protocol: Protocol::Socks,
        target,
        prefix: vec![],
        host: None,
    })
}

fn destination(authority: &Authority, default_port: Option<u16>) -> io::Result<TargetAddr> {
    if authority.as_str().contains('@') {
        return Err(invalid("userinfo in proxy authority"));
    }
    let host = authority.host();
    let port = if authority.as_str() == host {
        default_port.ok_or_else(|| invalid("missing target port"))?
    } else {
        authority
            .port_u16()
            .ok_or_else(|| invalid("invalid target port"))?
    };
    if host.is_empty() {
        return Err(invalid("empty target host"));
    }
    let host = host.trim_matches(['[', ']']);
    Ok(match host.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip((ip, port).into()),
        Err(_) => TargetAddr::domain(host, port),
    })
}
async fn http_request(client: &mut TcpStream, first: u8) -> io::Result<Request> {
    let mut data = vec![first];
    let mut buf = [0; 4096];
    let mut scan = 0;
    let end = loop {
        if let Some(i) = data[scan..].windows(4).position(|w| w == b"\r\n\r\n") {
            break scan + i + 4;
        }
        if data.len() >= 32768 {
            return Err(invalid("proxy header exceeds 32 KiB"));
        }
        scan = data.len().saturating_sub(3);
        let limit = buf.len().min(32768 - data.len());
        let n = client.read(&mut buf[..limit]).await?;
        if n == 0 {
            return Err(invalid("truncated HTTP header"));
        }
        data.extend_from_slice(&buf[..n]);
    };
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    req.parse(&data[..end])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let path = req.path.ok_or_else(|| invalid("missing request target"))?;
    if req.method == Some("CONNECT") {
        let authority = path
            .parse::<Authority>()
            .map_err(|_| invalid("invalid CONNECT authority"))?;
        return Ok(Request {
            protocol: Protocol::Connect,
            target: destination(&authority, None)?,
            prefix: data.split_off(end),
            host: None,
        });
    }
    let uri = path
        .parse::<Uri>()
        .map_err(|_| invalid("invalid HTTP URI"))?;
    if uri.scheme_str() != Some("http") {
        return Err(invalid("expected absolute http URI"));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| invalid("missing URI authority"))?;
    let target = destination(authority, Some(80))?;
    let host = sniff_http_host(&data[..end]).filter(|h| h.parse::<IpAddr>().is_err());
    let origin = uri.path_and_query().map_or("/", |p| p.as_str());
    let method = req.method.ok_or_else(|| invalid("missing HTTP method"))?;
    let version = req.version.ok_or_else(|| invalid("missing HTTP version"))?;
    let mut prefix =
        format!("{method} {origin} HTTP/1.{version}\r\nHost: {authority}\r\n").into_bytes();
    for header in req.headers.iter() {
        if ["host", "proxy-authorization", "proxy-connection"]
            .iter()
            .any(|name| header.name.eq_ignore_ascii_case(name))
        {
            continue;
        }
        prefix.extend_from_slice(header.name.as_bytes());
        prefix.extend_from_slice(b": ");
        prefix.extend_from_slice(header.value);
        prefix.extend_from_slice(b"\r\n");
    }
    prefix.extend_from_slice(b"\r\n");
    prefix.extend_from_slice(&data[end..]);
    Ok(Request {
        protocol: Protocol::Http,
        target,
        prefix,
        host,
    })
}

// Retain all bytes consumed before the dial, including an incomplete timed-out prefix.
pub(crate) async fn sniff(
    client: &mut (impl tokio::io::AsyncRead + Unpin),
    data: &mut Vec<u8>,
) -> io::Result<Option<String>> {
    sniff_prefix(client, data, false).await
}

// The four-byte handshake header itself may span multiple TLS records.
fn partial_client_hello(mut records: &[u8]) -> bool {
    let mut header = [0; 4];
    let mut seen = 0;
    while !records.is_empty() {
        if records[0] != 22 || records.get(1).is_some_and(|&major| major != 3) {
            return false;
        }
        if records.len() < 5 {
            return true;
        }
        let len = u16::from_be_bytes([records[3], records[4]]) as usize;
        let payload = &records[5..];
        let available = len.min(payload.len());
        let take = header.len().saturating_sub(seen).min(available);
        if take > 0 {
            header[seen..seen + take].copy_from_slice(&payload[..take]);
        }
        seen += available;
        if seen > 0 && header[0] != 1 {
            return false;
        }
        if available < len {
            return true;
        }
        if seen >= 4 + u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize {
            return false;
        }
        records = &payload[len..];
    }
    true
}

async fn sniff_prefix(
    client: &mut (impl tokio::io::AsyncRead + Unpin),
    data: &mut Vec<u8>,
    early: bool,
) -> io::Result<Option<String>> {
    let read = async {
        let mut buf = [0; 2048];
        loop {
            if let Some(host) = sniff_tls_sni(data).or_else(|| sniff_http_host(data)) {
                return Ok(Some(host));
            }
            if data.len() >= 32768
                || data
                    .first()
                    .is_some_and(|b| *b != 22 && !b.is_ascii_alphabetic())
            {
                return Ok(None);
            }
            if early {
                let partial = if data[0] == 22 {
                    partial_client_hello(data)
                } else {
                    let mut headers = [httparse::EMPTY_HEADER; 128];
                    matches!(
                        httparse::Request::new(&mut headers).parse(data),
                        Ok(httparse::Status::Partial)
                    )
                };
                if !partial {
                    return Ok(None);
                }
            }
            let n = client.read(&mut buf).await?;
            if n == 0 {
                return Ok(None);
            }
            data.extend_from_slice(&buf[..n]);
        }
    };
    match timeout(Duration::from_millis(100), read).await {
        Ok(result) => result,
        Err(_) => Ok(None),
    }
}

async fn sniff_early(client: &mut TcpStream, data: &mut Vec<u8>) -> io::Result<Option<String>> {
    if data.is_empty() {
        let mut buf = [0; 2048];
        match client.try_read(&mut buf) {
            Ok(0) => return Ok(None),
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    sniff_prefix(client, data, true).await
}

async fn handle(mut client: TcpStream, src: SocketAddr, router: &Router) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let first = client.read_u8().await?;
    let mut req = if first == 5 {
        socks(&mut client).await?
    } else {
        match http_request(&mut client, first).await {
            Ok(req) => req,
            Err(e) => {
                client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await?;
                return Err(e);
            }
        }
    };
    if let TargetAddr::Ip(a) = req.target {
        if !matches!(req.protocol, Protocol::Http)
            && !router
                .fake_ip_pool
                .as_ref()
                .is_some_and(|p| p.is_fake_ip(a.ip()))
        {
            req.host = sniff_early(&mut client, &mut req.prefix).await?;
        }
    }
    let result = router
        .dial_metered(
            src,
            &req.target,
            req.host.as_deref(),
            Some(client.local_addr()?),
        )
        .await;
    let routed = match result {
        Ok(RouteResult::Connected {
            stream,
            action,
            app,
        }) => {
            let meter = crate::traffic::Meter::open_source(
                router, src, app, false, req.target, &action, true,
            );
            Ok(crate::traffic::MeteredStream(stream, meter))
        }
        Ok(RouteResult::Reject) => Err((
            2,
            "403 Forbidden",
            io::Error::new(io::ErrorKind::PermissionDenied, "rejected by rule"),
        )),
        Err(e) => {
            let status = match e.kind() {
                io::ErrorKind::ConnectionRefused => 5,
                io::ErrorKind::NetworkUnreachable => 3,
                io::ErrorKind::HostUnreachable => 4,
                _ => 1,
            };
            Err((status, "502 Bad Gateway", e))
        }
    };
    let mut upstream = match routed {
        Ok(stream) => stream,
        Err((status, http, error)) => {
            match req.protocol {
                Protocol::Socks => socks_reply(&mut client, status).await?,
                _ => {
                    client
                        .write_all(
                            format!("HTTP/1.1 {http}\r\nConnection: close\r\n\r\n").as_bytes(),
                        )
                        .await?
                }
            }
            return Err(error);
        }
    };
    match req.protocol {
        Protocol::Socks => socks_reply(&mut client, 0).await?,
        Protocol::Connect => {
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?
        }
        Protocol::Http => {}
    }
    upstream.write_all(&req.prefix).await?;
    drop(req.prefix);
    drop(req.host);
    upstream.flush().await?;
    crate::relay::copy(&mut client, &mut upstream).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    #[tokio::test]
    async fn aborting_server_releases_router_with_incomplete_socks_clients() {
        let router = Arc::new(Router::new(
            crate::rule::RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            Default::default(),
        ));
        let weak = Arc::downgrade(&router);
        let proxy = MixedServer::bind("127.0.0.1:0".parse().unwrap(), router)
            .await
            .unwrap();
        let addr = proxy.local_addr().unwrap();
        let server = tokio::spawn(proxy.serve());
        timeout(Duration::from_secs(3), async {
            let mut clients = Vec::new();
            for _ in 0..8 {
                let mut client = TcpStream::connect(addr).await.unwrap();
                client.write_all(&[5, 1, 0]).await.unwrap();
                assert_eq!(client.read_u16().await.unwrap(), 0x0500);
                clients.push(client);
            }
            assert_eq!(weak.strong_count(), 1 + clients.len());
            server.abort();
            assert!(server.await.unwrap_err().is_cancelled());
            for mut client in clients {
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            }
            assert!(weak.upgrade().is_none());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn early_sniff_only_waits_for_incomplete_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut client, _) = listener.accept().await.unwrap();
        for prefix in [
            b"".as_slice(),
            b"\0binary",
            b"GET / HTTP/1.0\r\n\r\n",
            &[22, 3, 3, 0, 2, 1, 0, 22, 3, 3, 0, 2, 0, 0],
        ] {
            let mut data = prefix.to_vec();
            assert_eq!(
                sniff_early(&mut client, &mut data)
                    .now_or_never()
                    .unwrap()
                    .unwrap(),
                None
            );
            assert_eq!(data, prefix);
        }
        let mut data = b"GET / HTTP/1.1\r\nHo".to_vec();
        peer.write_all(b"st: early.test\r\n\r\n").await.unwrap();
        assert_eq!(
            sniff_early(&mut client, &mut data)
                .await
                .unwrap()
                .as_deref(),
            Some("early.test")
        );
        assert_eq!(data, b"GET / HTTP/1.1\r\nHost: early.test\r\n\r\n");
    }
}
