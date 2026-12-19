use crate::{
    dialer::{BoxFuture, BoxedStream, OutboundDialer, TargetAddr},
    transport::tls::{connect_tls, TlsConfig},
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
    time::{timeout, Instant},
};

#[derive(Clone)]
pub struct ProbeConfig {
    pub(crate) url: http::Uri,
    pub(crate) interval: Duration,
    pub(crate) fastest: bool,
}
type Dialer = Arc<dyn OutboundDialer>;
pub(crate) struct TestedGroup {
    config: ProbeConfig,
    members: Vec<Dialer>,
    selected: Mutex<Option<(Instant, usize)>>,
}
impl TestedGroup {
    pub(crate) fn new(config: ProbeConfig, members: Vec<Dialer>) -> Self {
        Self {
            config,
            members,
            selected: Mutex::new(None),
        }
    }
    async fn choose(&self) -> io::Result<usize> {
        let mut selected = self.selected.lock().await;
        if let Some((at, index)) = *selected {
            if at.elapsed() < self.config.interval {
                return Ok(index);
            }
        }
        let mut probes = FuturesUnordered::new();
        for (index, node) in self.members.iter().enumerate() {
            let url = &self.config.url;
            probes.push(async move {
                let start = Instant::now();
                let result = timeout(Duration::from_secs(5), probe(node, url))
                    .await
                    .map_err(io::Error::other)
                    .and_then(|r| r);
                (index, start.elapsed(), result)
            });
        }
        let mut best = None;
        let mut errors = Vec::new();
        while let Some((index, elapsed, result)) = probes.next().await {
            match result {
                Ok(()) => {
                    let score = if self.config.fastest {
                        (elapsed, index)
                    } else {
                        (Duration::ZERO, index)
                    };
                    if best.is_none_or(|old| score < old) {
                        best = Some(score)
                    }
                }
                Err(e) => errors.push(format!("member {index}: {e}")),
            }
        }
        let (_, index) = best
            .ok_or_else(|| io::Error::other(format!("no healthy proxy: {}", errors.join(", "))))?;
        *selected = Some((Instant::now(), index));
        Ok(index)
    }
}
pub async fn probe_delay(node: &Arc<dyn OutboundDialer>, endpoint: &str, timeout_ms: u64) -> io::Result<u64> {
    let url = endpoint.parse::<http::Uri>().map_err(io::Error::other)?;
    if !matches!(url.scheme_str(), Some("http" | "https")) || url.host().is_none() { return Err(io::Error::other("invalid probe URL")); }
    let start = Instant::now();
    timeout(Duration::from_millis(timeout_ms), probe(node, &url)).await.map_err(io::Error::other)??;
    Ok(start.elapsed().as_millis() as u64)
}

pub const DEFAULT_LATENCY_URL: &str = "https://cp.cloudflare.com/generate_204";
pub const CDN_LATENCY_URL: &str = "https://www.gstatic.com/generate_204";

pub fn default_latency_target(proxy: &serde_json::Value) -> &'static str {
    let host = proxy
        .pointer("/ws-opts/headers/Host")
        .and_then(serde_json::Value::as_str)
        .or_else(|| proxy["servername"].as_str())
        .or_else(|| proxy["sni"].as_str())
        .or_else(|| proxy["server"].as_str());
    // A Cloudflare-hosted WebSocket relay may be unable to dial another
    // Cloudflare hostname. Use the same independent target as CDN optimization.
    if matches!(proxy["type"].as_str(), Some("vless" | "trojan"))
        && proxy["network"] == "ws"
        && host.is_some_and(|name| {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            name.ends_with(".pages.dev") || name.ends_with(".workers.dev")
        })
    {
        CDN_LATENCY_URL
    } else {
        DEFAULT_LATENCY_URL
    }
}

#[cfg(test)]
#[test]
fn hosted_websocket_nodes_use_independent_latency_target() {
    use serde_json::json;
    let mut node = json!({"type":"vless", "network":"ws", "server":"192.0.2.5",
        "servername":"Test.Pages.dev."});
    assert_eq!(default_latency_target(&node), CDN_LATENCY_URL);
    node["type"] = json!("trojan");
    node["ws-opts"] = json!({"headers":{"Host":"test.workers.dev"}});
    assert_eq!(default_latency_target(&node), CDN_LATENCY_URL);
    node["network"] = json!("tcp");
    assert_eq!(default_latency_target(&node), DEFAULT_LATENCY_URL);
    let lookalike = json!({"type":"vless","network":"ws","servername":"test.pages.dev.example"});
    assert_eq!(default_latency_target(&lookalike), DEFAULT_LATENCY_URL);
}

#[derive(Debug)]
pub struct LatencyError {
    pub stage: &'static str,
    source: io::Error,
    first_ms: Option<u64>,
}

impl LatencyError {
    pub fn new(stage: &'static str, source: io::Error) -> Self {
        Self {
            stage,
            source,
            first_ms: None,
        }
    }

    /// Present only if the first HTTP response succeeded and connection reuse failed.
    pub fn first_ms(&self) -> Option<u64> {
        self.first_ms
    }
}

impl std::fmt::Display for LatencyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(f)
    }
}

impl std::error::Error for LatencyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// The first sample includes dialing and TLS. The second starts on the same HTTP connection.
pub async fn probe_latency_pair(node: &Dialer, endpoint: &str, timeout_ms: u64) -> Result<(u64, u64), LatencyError> {
    let mut stage = "校验测速网址";
    let url = endpoint.parse::<http::Uri>().map_err(|e| LatencyError::new(stage, io::Error::other(e)))?;
    if !matches!(url.scheme_str(), Some("http" | "https")) || url.host().is_none() {
        return Err(LatencyError::new(stage, io::Error::other("invalid probe URL")));
    }
    let mut first_ms = None;
    timeout(Duration::from_millis(timeout_ms), async {
        let start = Instant::now();
        let stream = open_probe_stream(node, &url, &mut stage).await?;
        stage = "HTTP 握手";
        let (mut sender, connection) = hyper::client::conn::http1::handshake(
            hyper_util::rt::TokioIo::new(stream)
        ).await.map_err(io::Error::other)?;
        let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
        let mut elapsed = [0; 2];
        for (i, label) in ["first", "unified"].iter().enumerate() {
            stage = if i == 0 { "首次 HTTP 请求" } else { "复用连接请求" };
            let request = http::Request::head(url.path_and_query().map_or("/", |p| p.as_str()))
                .header(http::header::HOST, url.authority().unwrap().as_str())
                .body(http_body_util::Empty::<bytes::Bytes>::new()).map_err(io::Error::other)?;
            let since = if i == 0 { start } else { Instant::now() };
            let response = sender.send_request(request).await
                .map_err(|e| io::Error::other(format!("{label} latency request: {e}")))?;
            if !response.status().is_success() {
                return Err(io::Error::other(format!("{label} latency HTTP {}", response.status())));
            }
            elapsed[i] = since.elapsed().as_millis().max(1) as u64;
            if i == 0 {
                first_ms = Some(elapsed[i]);
            }
        }
        Ok((elapsed[0], elapsed[1]))
    })
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::TimedOut, e))
    .and_then(|result| result)
    .map_err(|source| LatencyError {
        stage,
        source,
        first_ms,
    })
}

async fn open_probe_stream(node: &Dialer, url: &http::Uri, stage: &mut &'static str) -> io::Result<BoxedStream> {
    let host = url
        .host()
        .expect("validated probe URI")
        .trim_matches(['[', ']']);
    let tls = url.scheme_str() == Some("https");
    let target = TargetAddr::domain(host, url.port_u16().unwrap_or(if tls { 443 } else { 80 }));
    *stage = "建立代理连接";
    let mut stream = node.dial_tcp(&target).await?;
    if tls {
        *stage = "TLS 握手";
        stream = connect_tls(stream, host, &TlsConfig::default()).await?;
    }
    Ok(stream)
}

async fn probe(node: &Dialer, url: &http::Uri) -> io::Result<()> {
    let mut stage = "建立代理连接";
    let mut stream = open_probe_stream(node, url, &mut stage).await?;
    let path = url.path_and_query().map_or("/", |p| p.as_str());
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        url.authority().unwrap()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut status = [0; 13];
    stream.read_exact(&mut status).await?;
    if !(status.starts_with(b"HTTP/1.0 ") || status.starts_with(b"HTTP/1.1 "))
        || !matches!(status[9], b'2' | b'3')
        || !status[10..12].iter().all(u8::is_ascii_digit)
    {
        return Err(io::Error::other(
            "health probe returned unsuccessful HTTP status",
        ));
    }
    Ok(())
}
impl OutboundDialer for TestedGroup {
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move { self.members[self.choose().await?].dial_tcp(target).await })
    }
}
pub(crate) struct Reject;
impl OutboundDialer for Reject {
    fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::PermissionDenied, "REJECT")) })
    }
}

struct HopMember {
    dialer: Dialer,
    // Expiry and outcome of the last check, shared by new flows through this hop.
    health: Mutex<Option<(Instant, Option<Duration>)>>,
}

pub(crate) struct OrderedFailover {
    members: Vec<HopMember>,
    check_url: http::Uri,
    budget: Duration,
}

impl OrderedFailover {
    pub(crate) fn new(members: Vec<Dialer>, check_url: http::Uri, budget: Duration) -> Self {
        Self {
            members: members
                .into_iter()
                .map(|dialer| HopMember {
                    dialer,
                    health: Mutex::new(None),
                })
                .collect(),
            check_url,
            budget,
        }
    }

    async fn ready(&self, index: usize, member: &HopMember) -> io::Result<Duration> {
        let mut state = member.health.lock().await;
        if let Some((until, healthy)) = *state {
            if Instant::now() < until {
                return healthy.ok_or_else(|| io::Error::other("node is cooling down"));
            }
        }
        let start = Instant::now();
        let checked = timeout(self.budget, probe(&member.dialer, &self.check_url))
            .await
            .map_err(io::Error::other)
            .and_then(|r| r);
        #[cfg(target_os = "android")]
        if state.as_ref().map(|(_, latency)| latency.is_some()) != Some(checked.is_ok()) {
            let result = match &checked {
                Ok(()) => "healthy".to_string(),
                Err(error) => error.to_string(),
            };
            crate::android_network_log(&format!("hop check (budget={}s) member {}: {result}", self.budget.as_secs(), index + 1));
        }
        #[cfg(not(target_os = "android"))]
        let _ = index;
        *state = Some((Instant::now() + Duration::from_secs(30), checked.as_ref().ok().map(|_| start.elapsed())));
        checked.map(|_| start.elapsed())
    }

    async fn connect<T>(
        &self,
        mut dial: impl FnMut(&Dialer) -> BoxFuture<'_, io::Result<T>>,
        udp: bool,
    ) -> io::Result<T> {
        let mut errors = Vec::new();
        let checks = self.members.iter().enumerate().filter(|(_, member)| {
            !udp || member.dialer.udp().is_some()
        }).map(|(i, member)| async move { (i, self.ready(i, member).await) });
        let mut ranked = Vec::new();
        for (i, check) in futures_util::future::join_all(checks).await {
            match check {
                Ok(latency) => ranked.push((latency, i)),
                Err(e) => errors.push(format!("member {}: {e}", i + 1)),
            }
        }
        ranked.sort_unstable();
        for (_, i) in ranked {
            let member = &self.members[i];
            let result =
                timeout(self.budget + Duration::from_secs(2), dial(&member.dialer))
                    .await
                    .map_err(io::Error::other)
                    .and_then(|r| r);
            if let Err(error) = &result {
                // A destination-specific dial failure does not prove the whole hop is down.
                // Expire a positive check so the next flow can verify it independently.
                let mut health = member.health.lock().await;
                if health.is_some_and(|(_, latency)| latency.is_some()) {
                    *health = None;
                    #[cfg(target_os = "android")]
                    crate::android_network_log(&format!("hop dial (budget={}s) member {}: {error}", self.budget.as_secs(), i + 1));
                    #[cfg(not(target_os = "android"))]
                    let _ = error;
                }
            }
            match result {
                Ok(value) => return Ok(value),
                Err(e) => errors.push(format!("member {}: {e}", i + 1)),
            }
        }
        Err(io::Error::other(format!(
            "hop has no available member: {}",
            errors.join(", ")
        )))
    }
}

impl OutboundDialer for OrderedFailover {
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            self.connect(
                |d| {
                    let target = target.clone();
                    Box::pin(async move { d.dial_tcp(&target).await })
                },
                false,
            )
            .await
        })
    }
    fn udp(&self) -> Option<&dyn crate::dialer::OutboundUdpDialer> {
        self.members
            .iter()
            .any(|m| m.dialer.udp().is_some())
            .then_some(self)
    }
}

impl crate::dialer::OutboundUdpDialer for OrderedFailover {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn crate::dialer::UdpPacketSocket>>> {
        Box::pin(async move {
            self.connect(
                |d| d.udp().expect("checked UDP capability").dial_udp(),
                true,
            )
            .await
        })
    }
}

#[cfg(test)]
mod failover_test {
    use super::*;
    use crate::dialer::DirectDialer;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn cold_probe_selects_fastest_successful_http_response() {
        struct Fixture { delay_ms: u64, response: &'static [u8] }
        impl OutboundDialer for Fixture {
            fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
                Box::pin(async move {
                    let (client, mut server) = tokio::io::duplex(512);
                    let delay = self.delay_ms;
                    let response = self.response;
                    tokio::spawn(async move {
                        let mut req = Vec::new();
                        while !req.ends_with(b"\r\n\r\n") { req.push(server.read_u8().await.unwrap()); }
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        server.write_all(response).await.unwrap();
                    });
                    Ok(Box::new(client) as BoxedStream)
                })
            }
        }
        let ok = b"HTTP/1.1 204 No Content\r\n\r\n";
        let members: Vec<Dialer> = vec![
            Arc::new(Fixture { delay_ms: 0, response: b"HTTP/1.1 503 Unavailable\r\n\r\n" }),
            Arc::new(Fixture { delay_ms: 100, response: ok }),
            Arc::new(Fixture { delay_ms: 5, response: ok }),
        ];
        let fast = members[2].clone();
        let group = OrderedFailover::new(members, "http://fixture.test/".parse().unwrap(), Duration::from_secs(2));
        let chosen = group.connect(|member| {
            let selected = Arc::ptr_eq(member, &fast);
            Box::pin(async move { Ok(selected) })
        }, false).await.unwrap();
        assert!(chosen);
    }

    #[tokio::test]
    async fn faster_healthy_candidate_wins_and_failed_dial_tries_next() {
        let url = "http://localhost/".parse().unwrap();
        let group = OrderedFailover::new(vec![Arc::new(DirectDialer), Arc::new(DirectDialer)], url, Duration::from_secs(2));
        for (member, ms) in group.members.iter().zip([80, 5]) {
            *member.health.lock().await = Some((Instant::now() + Duration::from_secs(30), Some(Duration::from_millis(ms))));
        }
        let mut attempts = Vec::new();
        group.connect(|member| {
            let fast = Arc::ptr_eq(member, &group.members[1].dialer);
            attempts.push(fast);
            Box::pin(async move { if fast { Err(io::Error::other("destination refused")) } else { Ok(()) } })
        }, false).await.unwrap();
        assert_eq!(attempts, [true, false]);
    }

    #[tokio::test]
    async fn second_http_failure_is_reported_as_a_warm_request_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            for status in ["204 No Content", "503 Service Unavailable"] {
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    headers.push(socket.read_u8().await.unwrap());
                }
                socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
            }
        });
        let node: Dialer = Arc::new(DirectDialer);
        let error = probe_latency_pair(&node, &url, 2000).await.unwrap_err();
        assert_eq!(error.stage, "复用连接请求");
        assert!(error.first_ms().is_some_and(|ms| ms > 0));
        assert!(error.to_string().contains("503"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_reuse_keeps_only_the_successful_first_http_time() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(socket.read_u8().await.unwrap());
            }
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            let mut rest = Vec::new();
            socket.read_to_end(&mut rest).await.unwrap();
            assert!(rest.starts_with(b"HEAD / HTTP/1.1"));
        });
        let node: Dialer = Arc::new(DirectDialer);
        let err = probe_latency_pair(&node, &url, 800).await.unwrap_err();
        assert_eq!(err.stage, "复用连接请求");
        assert!(err.first_ms().is_some_and(|ms| ms > 0));
        assert_eq!(err.source.kind(), io::ErrorKind::TimedOut);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn latency_pair_uses_two_heads_on_one_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/check?id=1", listener.local_addr().unwrap());
        let (release, keep_alive) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            for delay in [100, 5] {
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    headers.push(socket.read_u8().await.unwrap());
                }
                assert!(headers.starts_with(b"HEAD /check?id=1 HTTP/1.1\r\n"));
                tokio::time::sleep(Duration::from_millis(delay)).await;
                socket.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
            }
            // The remote may keep the successful HTTP connection open indefinitely.
            keep_alive.await.unwrap();
        });
        let node: Dialer = Arc::new(DirectDialer);
        let (first, unified) = probe_latency_pair(&node, &url, 2000).await.unwrap();
        assert!(first >= 100 && unified >= 5 && unified < first);
        release.send(()).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn refused_destination_does_not_disable_the_member_for_other_targets() {
        let health = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", health.local_addr().unwrap()).parse().unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let respond = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut client, _) = health.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(client.read_u8().await.unwrap());
                }
                client.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
            }
        });
        let group = OrderedFailover::new(vec![Arc::new(DirectDialer)], url, Duration::from_secs(2));
        assert!(group.dial_tcp(&TargetAddr::Ip(closed_addr)).await.is_err());
        group.dial_tcp(&TargetAddr::Ip(target.local_addr().unwrap())).await.unwrap();
        respond.await.unwrap();
    }
}
