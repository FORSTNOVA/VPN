use crate::{
    dialer::{BoxFuture, BoxedStream, ConnectFailure, DialSummary, OutboundDialer, TargetAddr},
    transport::tls::{connect_tls, TlsConfig},
};
use futures_util::{stream::FuturesUnordered, FutureExt, StreamExt};
use std::{cmp::Reverse, collections::BinaryHeap, io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
    time::{timeout, Instant},
};
use tokio_util::sync::CancellationToken;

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
    tcp: Mutex<Option<(Instant, usize)>>,
    udp: Mutex<Option<(Instant, usize)>>,
}
impl TestedGroup {
    pub(crate) fn new(config: ProbeConfig, members: Vec<Dialer>) -> Self {
        Self {
            config,
            members,
            tcp: Mutex::new(None),
            udp: Mutex::new(None),
        }
    }
    async fn choose(&self, udp: bool) -> io::Result<usize> {
        // The URL ranks only candidates capable of carrying this transport.
        // The response is HTTP health, never evidence of a UDP reply.
        let selected = if udp { &self.udp } else { &self.tcp };
        let mut selected = selected.lock().await;
        if let Some((at, index)) = *selected {
            if at.elapsed() < self.config.interval {
                return Ok(index);
            }
        }
        let mut probes = FuturesUnordered::new();
        let mut done = vec![false; self.members.len()];
        for (index, node) in self.members.iter().enumerate() {
            if udp && node.udp().is_none() {
                done[index] = true;
                continue;
            }
            let url = &self.config.url;
            probes.push(async move {
                let result = timeout(Duration::from_secs(5), probe(node, url))
                    .await
                    .map_err(io::Error::other)
                    .and_then(|r| r);
                (index, result)
            });
        }
        // URLTest uses the first healthy response. An ordered fallback only
        // needs to wait for members that could still outrank the best success.
        let mut prefix = 0;
        let mut best = None;
        let mut errors = Vec::new();
        while let Some((index, result)) = probes.next().await {
            done[index] = true;
            match result {
                Ok(()) => best = Some(best.map_or(index, |i: usize| i.min(index))),
                Err(e) => errors.push(format!("member {}: {e}", index + 1)),
            }
            while prefix < done.len() && done[prefix] {
                prefix += 1;
            }
            if best.is_some_and(|i| self.config.fastest || i < prefix) {
                break;
            }
        }
        let index = best
            .ok_or_else(|| io::Error::other(format!("no healthy proxy: {}", errors.join(", "))))?;
        *selected = Some((Instant::now(), index));
        Ok(index)
    }
}
pub async fn probe_delay(
    node: &Arc<dyn OutboundDialer>,
    endpoint: &str,
    timeout_ms: u64,
) -> io::Result<u64> {
    let url = endpoint.parse::<http::Uri>().map_err(io::Error::other)?;
    if !matches!(url.scheme_str(), Some("http" | "https")) || url.host().is_none() {
        return Err(io::Error::other("invalid probe URL"));
    }
    let start = Instant::now();
    timeout(Duration::from_millis(timeout_ms), probe(node, &url))
        .await
        .map_err(io::Error::other)??;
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
pub async fn probe_latency_pair(
    node: &Dialer,
    endpoint: &str,
    timeout_ms: u64,
) -> Result<(u64, u64), LatencyError> {
    let [first, warm] =
        http_samples(node, endpoint, timeout_ms, [Sample::First, Sample::Reuse]).await?;
    Ok((first, warm))
}

#[derive(Debug)]
pub struct ForwardingCheck {
    pub elapsed_ms: u64,
    pub relay_rechecked: bool,
}

/// Verify the live outbound. Both independent destinations run concurrently
/// through this same dialer. Dropping the losing future cancels its HTTP driver.
pub async fn verify_forwarding(node: &Dialer) -> io::Result<ForwardingCheck> {
    verify_targets(node, [DEFAULT_LATENCY_URL, CDN_LATENCY_URL], 12_000).await
}

async fn verify_targets(
    node: &Dialer,
    targets: [&str; 2],
    timeout_ms: u64,
) -> io::Result<ForwardingCheck> {
    let start = Instant::now();
    let relay_rechecked = match verify_pair(node, targets, timeout_ms).await {
        Ok(()) => false,
        Err(error) if !error.shared_loss => return Err(io::Error::other(error.detail)),
        Err(_) => {
            // The two probes shared one retired transport. Only the health check
            // can redial, with the same outbound and targets. No user data is replayed.
            #[cfg(target_os = "android")]
            crate::android_network_log("HY2 relay retired: rechecking the same outbound");
            verify_pair(node, targets, timeout_ms.min(6_000))
                .await
                .map_err(|error| {
                    io::Error::other(format!(
                        "HY2 中继无 QUIC 回包，原线路重新验证失败。{}",
                        error.detail
                    ))
                })?;
            true
        }
    };
    Ok(ForwardingCheck {
        elapsed_ms: start.elapsed().as_millis().max(1) as u64,
        relay_rechecked,
    })
}

struct PairFailure {
    shared_loss: bool,
    detail: String,
}

async fn verify_pair(
    node: &Dialer,
    targets: [&str; 2],
    timeout_ms: u64,
) -> Result<(), PairFailure> {
    use crate::protocol::hysteria2::SilentRelay;

    let mut checks = FuturesUnordered::new();
    for endpoint in targets {
        checks.push(async move {
            (
                endpoint,
                http_samples(node, endpoint, timeout_ms, [Sample::Forwarding]).await,
            )
        });
    }
    let mut failures = Vec::new();
    let mut retired = Vec::new();
    while let Some((endpoint, result)) = checks.next().await {
        match result {
            Ok([_]) => return Ok(()),
            Err(e) => {
                // Persist only the public test target and stage, never a private proxy address.
                if let Some(issue) = e
                    .source
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<crate::dialer::ChainIssue>())
                {
                    failures.push(format!("{endpoint} {}时{issue}", e.stage));
                    continue;
                }
                let cause = match e
                    .source
                    .get_ref()
                    .and_then(|err| err.downcast_ref::<SilentRelay>())
                {
                    Some(relay) => {
                        retired.push(*relay);
                        "时 HY2 中继未收到 QUIC 回包"
                    }
                    None => match e.source.kind() {
                        io::ErrorKind::TimedOut => "超时",
                        io::ErrorKind::ConnectionRefused => "被拒绝",
                        io::ErrorKind::InvalidData if e.stage == "转发验证" => {
                            "未返回 HTTP 204"
                        }
                        _ => "失败",
                    },
                };
                failures.push(format!("{endpoint} {}{cause}", e.stage));
            }
        }
    }
    Err(PairFailure {
        shared_loss: matches!(retired.as_slice(), [a, b] if a == b),
        detail: failures.join("；"),
    })
}

enum Sample {
    First,
    Reuse,
    Forwarding,
}

async fn http_samples<const N: usize>(
    node: &Dialer,
    endpoint: &str,
    timeout_ms: u64,
    samples: [Sample; N],
) -> Result<[u64; N], LatencyError> {
    let mut stage = "校验测速网址";
    let url = endpoint
        .parse::<http::Uri>()
        .map_err(|e| LatencyError::new(stage, io::Error::other(e)))?;
    if !matches!(url.scheme_str(), Some("http" | "https")) || url.host().is_none() {
        return Err(LatencyError::new(
            stage,
            io::Error::other("invalid probe URL"),
        ));
    }
    let mut first_ms = None;
    timeout(Duration::from_millis(timeout_ms), async {
        let start = Instant::now();
        let stream = open_probe_stream(node, &url, &mut stage).await?;
        stage = "HTTP 握手";
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
        let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
        let mut elapsed = [0; N];
        for (i, sample) in samples.into_iter().enumerate() {
            let (name, method) = match sample {
                Sample::First => ("首次 HTTP 请求", http::Method::HEAD),
                Sample::Reuse => ("复用连接请求", http::Method::HEAD),
                Sample::Forwarding => ("转发验证", http::Method::GET),
            };
            stage = name;
            let request = http::Request::builder()
                .method(method)
                .uri(url.path_and_query().map_or("/", |p| p.as_str()))
                .header(http::header::HOST, url.authority().unwrap().as_str())
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .map_err(io::Error::other)?;
            let since = if i == 0 { start } else { Instant::now() };
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| io::Error::other(format!("{name}: {e}")))?;
            let valid = match sample {
                Sample::Forwarding => response.status() == http::StatusCode::NO_CONTENT,
                Sample::First | Sample::Reuse => response.status().is_success(),
            };
            if !valid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{name} HTTP {}", response.status()),
                ));
            }
            elapsed[i] = since.elapsed().as_millis().max(1) as u64;
            if i == 0 {
                first_ms = Some(elapsed[i]);
            }
        }
        Ok(elapsed)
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

async fn open_probe_stream(
    node: &Dialer,
    url: &http::Uri,
    stage: &mut &'static str,
) -> io::Result<BoxedStream> {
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
        Box::pin(async move {
            self.members[self.choose(false).await?]
                .dial_tcp(target)
                .await
        })
    }
    fn udp(&self) -> Option<&dyn crate::dialer::OutboundUdpDialer> {
        self.members
            .iter()
            .any(|m| m.udp().is_some())
            .then_some(self)
    }
}

impl crate::dialer::OutboundUdpDialer for TestedGroup {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn crate::dialer::UdpPacketSocket>>> {
        Box::pin(async move {
            self.members[self.choose(true).await?]
                .udp()
                .expect("selected UDP-capable member")
                .dial_udp()
                .await
        })
    }
}

pub(crate) struct Reject;
impl OutboundDialer for Reject {
    fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::PermissionDenied, "REJECT")) })
    }
}

// Bound one logical dial, including nested probes, comparison and retries.
const MAX_HOP_TIME: Duration = Duration::from_secs(30);
const HEALTH_TTL: Duration = Duration::from_secs(30);
const COMPARE_WINDOW: Duration = Duration::from_millis(25);

struct Health {
    until: Instant,
    result: Result<Duration, String>,
}

struct HopMember {
    dialer: Dialer,
    health: std::sync::Mutex<Option<Health>>,
    in_flight: Arc<Mutex<()>>,
}

impl HopMember {
    fn cached(&self) -> Option<io::Result<(Duration, Instant, bool)>> {
        let health = self.health.lock().unwrap();
        let cached = health.as_ref().filter(|h| Instant::now() < h.until)?;
        Some(match &cached.result {
            Ok(latency) => Ok((*latency, cached.until, false)),
            Err(e) => Err(io::Error::other(format!("node is cooling down: {e}"))),
        })
    }
}

pub(crate) struct OrderedFailover {
    members: Vec<Arc<HopMember>>,
    check_url: http::Uri,
    budget: Duration,
    retired: CancellationToken,
}

impl Drop for OrderedFailover {
    fn drop(&mut self) {
        self.retired.cancel();
    }
}

impl OrderedFailover {
    pub(crate) fn new(members: Vec<Dialer>, check_url: http::Uri, budget: Duration) -> Self {
        Self {
            members: members
                .into_iter()
                .map(|dialer| {
                    Arc::new(HopMember {
                        dialer,
                        health: std::sync::Mutex::new(None),
                        in_flight: Arc::new(Mutex::new(())),
                    })
                })
                .collect(),
            check_url,
            budget: budget.min(MAX_HOP_TIME),
            retired: CancellationToken::new(),
        }
    }

    async fn ready(
        &self,
        _index: usize,
        member: &Arc<HopMember>,
    ) -> io::Result<(Duration, Instant, bool)> {
        let flight = member.in_flight.clone().lock_owned().await;
        if let Some(result) = member.cached() {
            return result; // Another flow finished the probe while we waited.
        }
        // Own the per-member lock for the life of the probe. A winning sibling
        // can start serving traffic while this check completes for later flows.
        let member = member.clone();
        let url = self.check_url.clone();
        let budget = self.budget;
        let retired = self.retired.clone();
        tokio::spawn(async move {
            let start = Instant::now();
            let checked = tokio::select! {
                _ = retired.cancelled() => return Err(io::Error::new(
                    io::ErrorKind::Interrupted, "proxy group retired during probe",
                )),
                result = timeout(budget, probe(&member.dialer, &url)) => result
                    .map_err(|e| io::Error::new(io::ErrorKind::TimedOut, e))
                    .and_then(|r| r),
            };
            let latency = start.elapsed();
            let until = Instant::now() + HEALTH_TTL;
            let _previous = member.health.lock().unwrap().replace(Health {
                until,
                result: checked
                    .as_ref()
                    .map(|_| latency)
                    .map_err(ToString::to_string),
            });
            drop(flight);
            #[cfg(target_os = "android")]
            if _previous.as_ref().map(|h| h.result.is_ok()) != Some(checked.is_ok()) {
                let result = match &checked {
                    Ok(()) => "healthy".to_string(),
                    Err(error) => error.to_string(),
                };
                crate::android_network_log(&format!(
                    "hop check (budget={}s) member {}: {result}",
                    budget.as_secs(),
                    _index + 1
                ));
            }
            checked.map(|_| (latency, until, true))
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn connect<T>(
        &self,
        dial: impl FnMut(&Dialer) -> BoxFuture<'_, io::Result<T>>,
        udp: bool,
    ) -> io::Result<T> {
        timeout(MAX_HOP_TIME, self.connect_ranked(dial, udp))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "proxy hop exceeded 30s total connection budget",
                )
            })?
    }

    async fn connect_ranked<T>(
        &self,
        mut dial: impl FnMut(&Dialer) -> BoxFuture<'_, io::Result<T>>,
        udp: bool,
    ) -> io::Result<T> {
        let mut errors = Vec::new();
        let mut last_dial = None;
        let mut checks = FuturesUnordered::new();
        let mut ranked = BinaryHeap::new();
        for (i, member) in self
            .members
            .iter()
            .enumerate()
            .filter(|(_, m)| !udp || m.dialer.udp().is_some())
        {
            match member.cached() {
                Some(Ok((latency, until, _))) => ranked.push(Reverse((latency, i, until))),
                Some(Err(e)) => errors.push(format!("member {}: {e}", i + 1)),
                None => checks.push(async move { (i, self.ready(i, member).await) }),
            }
        }
        while !checks.is_empty() || !ranked.is_empty() {
            // Race only the health checks. Send application data to one member
            // at a time, considering late successes if earlier dials failed.
            let mut end = (!ranked.is_empty()).then(Instant::now);
            while !checks.is_empty() {
                let next = match end {
                    // A timer set to "now" can sleep until the next Windows clock tick.
                    // Start pending probes but never wait when a cached route is ready.
                    Some(at) if at <= Instant::now() => match checks.next().now_or_never() {
                        Some(result) => result,
                        None => break,
                    },
                    Some(at) => match tokio::time::timeout_at(at, checks.next()).await {
                        Ok(result) => result,
                        Err(_) => break,
                    },
                    None => checks.next().await,
                };
                let Some((i, check)) = next else { break };
                match check {
                    Ok((latency, until, fresh)) => {
                        ranked.push(Reverse((latency, i, until)));
                        let window = if fresh {
                            COMPARE_WINDOW
                        } else {
                            Duration::ZERO
                        };
                        end.get_or_insert_with(|| Instant::now() + window);
                    }
                    Err(e) => errors.push(format!("member {}: {e}", i + 1)),
                }
            }
            let Some(Reverse((_, i, until))) = ranked.pop() else {
                break;
            };
            let member = &self.members[i];
            let result = timeout(self.budget + Duration::from_secs(2), dial(&member.dialer))
                .await
                .map_err(io::Error::other)
                .and_then(|r| r);
            let error = match result {
                Ok(value) => return Ok(value),
                Err(error) => error,
            };
            // A closed loopback destination says nothing about this member.
            // Keep both the cached probe and any newer successful check.
            if !ConnectFailure::is_local(&error) {
                let mut health = member.health.lock().unwrap();
                if health.as_ref().is_some_and(|h| h.until == until) {
                    *health = None;
                }
            }
            #[cfg(target_os = "android")]
            crate::android_network_log(&format!(
                "hop dial (budget={}s) member {}: {error}",
                self.budget.as_secs(),
                i + 1
            ));
            errors.push(format!("member {}: {error}", i + 1));
            last_dial = Some(error);
        }
        let summary = format!("hop has no available member: {}", errors.join(", "));
        Err(match last_dial {
            Some(error) => DialSummary::wrap(summary, error),
            None => io::Error::other(summary),
        })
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

    #[tokio::test(start_paused = true)]
    async fn only_a_shared_retired_relay_gets_one_fresh_validation() {
        use crate::protocol::hysteria2::SilentRelay;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct LostRelay {
            calls: AtomicUsize,
            second_id: Option<usize>,
            recover: bool,
        }
        impl OutboundDialer for LostRelay {
            fn dial_tcp<'a>(
                &'a self,
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<BoxedStream>> {
                Box::pin(async move {
                    let i = self.calls.fetch_add(1, Ordering::Relaxed);
                    assert!(i < 4, "must stop after one fresh validation");
                    if i >= 2 && self.recover {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        return Responses.dial_tcp(target).await;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    match if i % 2 == 0 {
                        Some(1234567)
                    } else {
                        self.second_id
                    } {
                        Some(id) => Err(io::Error::new(io::ErrorKind::TimedOut, SilentRelay(id))),
                        None => Err(io::Error::new(io::ErrorKind::TimedOut, "private address")),
                    }
                })
            }
        }
        for (second_id, recover, expected) in [
            (Some(1234567), true, 4),
            (Some(1234567), false, 4),
            (Some(999), true, 2),
            (None, true, 2),
        ] {
            let fixture = Arc::new(LostRelay {
                calls: AtomicUsize::new(0),
                second_id,
                recover,
            });
            let dialer: Dialer = fixture.clone();
            let urls = [
                "http://ok.test/generate_204",
                "http://other.test/generate_204",
            ];
            let result = verify_targets(&dialer, urls, 100).await;
            assert_eq!(fixture.calls.load(Ordering::Relaxed), expected);
            if recover && expected == 4 {
                let proof = result.unwrap();
                assert!(proof.relay_rechecked);
                assert_eq!(proof.elapsed_ms, 30);
            } else {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("QUIC"));
                assert!(!error.contains("1234567") && !error.contains("private address"));
            }
        }
    }

    struct Responses;
    impl OutboundDialer for Responses {
        fn dial_tcp<'a>(
            &'a self,
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<BoxedStream>> {
            Box::pin(async move {
                let status = match target.host().as_str() {
                    "portal.test" => "200 OK",
                    "redirect.test" => "302 Found",
                    "ok.test" | "other.test" => "204 No Content",
                    "slow.test" => return std::future::pending().await,
                    other => panic!("unrequested target {other}"),
                };
                let (client, mut peer) = tokio::io::duplex(512);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    while !req.ends_with(b"\r\n\r\n") {
                        req.push(peer.read_u8().await.unwrap());
                    }
                    assert!(req.starts_with(b"GET /generate_204 HTTP/1.1\r\n"));
                    peer.write_all(
                        format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                    )
                    .await
                    .unwrap();
                });
                Ok(Box::new(client) as BoxedStream)
            })
        }
    }
    #[tokio::test(start_paused = true)]
    async fn forwarding_requires_a_204_and_shares_one_deadline() {
        let dialer: Dialer = Arc::new(Responses);
        let portal = "http://portal.test/generate_204";
        let redirect = "http://redirect.test/generate_204";
        let valid = "http://ok.test/generate_204";
        let slow = "http://slow.test/generate_204";
        let err = verify_targets(&dialer, [portal, redirect], 100)
            .await
            .unwrap_err();
        assert_eq!(err.to_string().matches("未返回 HTTP 204").count(), 2);
        let start = Instant::now();
        assert!(
            !verify_targets(&dialer, [slow, valid], 100)
                .await
                .unwrap()
                .relay_rechecked
        );
        assert!(start.elapsed() < Duration::from_millis(100));
        let err = verify_targets(&dialer, [slow, slow], 100)
            .await
            .unwrap_err();
        assert_eq!(err.to_string().matches("超时").count(), 2);
        assert_eq!(start.elapsed(), Duration::from_millis(100));
        // A plaintext 204 cannot satisfy a real HTTPS probe.
        let untrusted: Dialer = Arc::new(Delayed(Duration::ZERO));
        assert!(verify_forwarding(&untrusted)
            .await
            .unwrap_err()
            .to_string()
            .contains("TLS 握手"));
    }

    struct Delayed(Duration);
    impl OutboundDialer for Delayed {
        fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
            Box::pin(async move {
                tokio::time::sleep(self.0).await;
                let (client, mut peer) = tokio::io::duplex(512);
                // A probe writes the request into the same bounded duplex stream.
                peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    peer.read_to_end(&mut request).await.unwrap();
                });
                Ok(Box::new(client) as BoxedStream)
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn imported_group_obeys_priority_and_stops_at_first_possible_winner() {
        for (fastest, expected, elapsed) in [(true, 2, 5), (false, 1, 60)] {
            let group = TestedGroup::new(
                ProbeConfig {
                    url: "http://fixture.test/".parse().unwrap(),
                    interval: HEALTH_TTL,
                    fastest,
                },
                vec![
                    Arc::new(Reject),
                    Arc::new(Delayed(Duration::from_millis(60))),
                    Arc::new(Delayed(Duration::from_millis(5))),
                    Arc::new(Delayed(Duration::from_secs(10))),
                ],
            );
            let started = Instant::now();
            assert_eq!(group.choose(false).await.unwrap(), expected);
            assert_eq!(started.elapsed(), Duration::from_millis(elapsed));
            assert_eq!(
                group.choose(false).now_or_never().unwrap().unwrap(),
                expected
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn imported_group_cannot_reuse_a_tcp_only_winner_for_udp() {
        struct Both(Delayed);
        impl OutboundDialer for Both {
            fn dial_tcp<'a>(
                &'a self,
                peer: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<BoxedStream>> {
                self.0.dial_tcp(peer)
            }
            fn udp(&self) -> Option<&dyn crate::dialer::OutboundUdpDialer> {
                Some(self)
            }
        }
        impl crate::dialer::OutboundUdpDialer for Both {
            fn dial_udp(
                &self,
            ) -> BoxFuture<'_, io::Result<Box<dyn crate::dialer::UdpPacketSocket>>> {
                Box::pin(async { Err(io::Error::other("member UDP dial failed")) })
            }
        }
        for fastest in [false, true] {
            let cfg = ProbeConfig {
                url: "http://fixture.test/".parse().unwrap(),
                interval: HEALTH_TTL,
                fastest,
            };
            let tcp: Dialer = Arc::new(Delayed(Duration::from_millis(1)));
            let group = TestedGroup::new(
                cfg.clone(),
                vec![
                    tcp.clone(),
                    Arc::new(Both(Delayed(Duration::from_millis(5)))),
                ],
            );
            assert_eq!(group.choose(false).await.unwrap(), 0);
            assert_eq!(group.choose(true).await.unwrap(), 1);
            assert_eq!(group.choose(false).now_or_never().unwrap().unwrap(), 0);
            let error = group.udp().unwrap().dial_udp().await.err().unwrap();
            assert_eq!(error.to_string(), "member UDP dial failed");
            assert!(TestedGroup::new(cfg, vec![tcp]).udp().is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn negative_cache_preserves_member_errors_and_blocks_business_dials() {
        let group = OrderedFailover::new(
            vec![Arc::new(Reject), Arc::new(Delayed(Duration::from_secs(40)))],
            "http://fixture.test/".parse().unwrap(),
            Duration::from_secs(3),
        );
        for expected in [3, 0] {
            let now = Instant::now();
            let error = group
                .connect::<()>(|_| panic!("unhealthy member dialed"), false)
                .await
                .unwrap_err();
            let detail = error.to_string();
            assert!(
                detail.contains("member 1") && detail.contains("REJECT"),
                "{detail}"
            );
            assert!(
                detail.contains("member 2") && detail.contains("elapsed"),
                "{detail}"
            );
            assert_eq!(now.elapsed(), Duration::from_secs(expected));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn group_budget_caps_sequential_dials_and_retires_detached_checks() {
        let slow = Arc::new(Delayed(Duration::from_secs(90)));
        let group = OrderedFailover::new(
            vec![Arc::new(Delayed(Duration::from_millis(1))), slow.clone()],
            "http://fixture.test/".parse().unwrap(),
            Duration::from_secs(20),
        );
        let now = Instant::now();
        group
            .connect(|_| Box::pin(async { Ok(()) }), false)
            .await
            .unwrap();
        assert!(now.elapsed() < Duration::from_millis(100));
        drop(group);
        tokio::task::yield_now().await;
        assert_eq!(
            Arc::strong_count(&slow),
            1,
            "retired probes must release the dialer"
        );

        let group = OrderedFailover::new(
            vec![
                Arc::new(Delayed(Duration::from_millis(1))),
                Arc::new(Delayed(Duration::from_millis(5))),
            ],
            "http://fixture.test/".parse().unwrap(),
            Duration::from_secs(20),
        );
        let now = Instant::now();
        let error = group
            .connect::<()>(|_| Box::pin(std::future::pending()), false)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(now.elapsed(), MAX_HOP_TIME);
    }

    #[tokio::test]
    async fn cold_probe_selects_fastest_successful_http_response() {
        struct Fixture {
            delay_ms: u64,
            response: &'static [u8],
        }
        impl OutboundDialer for Fixture {
            fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
                Box::pin(async move {
                    let (client, mut server) = tokio::io::duplex(512);
                    let delay = self.delay_ms;
                    let response = self.response;
                    tokio::spawn(async move {
                        let mut req = Vec::new();
                        while !req.ends_with(b"\r\n\r\n") {
                            req.push(server.read_u8().await.unwrap());
                        }
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        server.write_all(response).await.unwrap();
                    });
                    Ok(Box::new(client) as BoxedStream)
                })
            }
        }
        let ok = b"HTTP/1.1 204 No Content\r\n\r\n";
        let members: Vec<Dialer> = vec![
            Arc::new(Fixture {
                delay_ms: 0,
                response: b"HTTP/1.1 503 Unavailable\r\n\r\n",
            }),
            Arc::new(Fixture {
                delay_ms: 100,
                response: ok,
            }),
            Arc::new(Fixture {
                delay_ms: 5,
                response: ok,
            }),
        ];
        let fast = members[2].clone();
        let group = OrderedFailover::new(
            members,
            "http://fixture.test/".parse().unwrap(),
            Duration::from_secs(2),
        );
        let chosen = group
            .connect(
                |member| {
                    let selected = Arc::ptr_eq(member, &fast);
                    Box::pin(async move { Ok(selected) })
                },
                false,
            )
            .await
            .unwrap();
        assert!(chosen);
    }

    #[tokio::test]
    async fn cold_winner_does_not_wait_for_stalled_probe_and_late_member_is_reused() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        #[derive(Default)]
        struct Candidate {
            release: Notify,
            checks: AtomicUsize,
        }
        impl OutboundDialer for Candidate {
            fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
                Box::pin(async move {
                    self.checks.fetch_add(1, Ordering::SeqCst);
                    self.release.notified().await;
                    let (client, mut peer) = tokio::io::duplex(512);
                    tokio::spawn(async move {
                        let mut req = Vec::new();
                        while !req.ends_with(b"\r\n\r\n") {
                            req.push(peer.read_u8().await.unwrap());
                        }
                        peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                            .await
                            .unwrap();
                    });
                    Ok(Box::new(client) as BoxedStream)
                })
            }
        }
        let quick = Arc::new(Candidate::default());
        let held = Arc::new(Candidate::default());
        let members: Vec<Dialer> = vec![held.clone(), quick.clone()];
        let fast = members[1].clone();
        let group = OrderedFailover::new(
            members,
            "http://fixture.test/".parse().unwrap(),
            Duration::from_secs(10),
        );
        quick.release.notify_one();
        // Neither the cold flow nor a warm flow should block on the held check.
        for cold in [true, false] {
            let flow = group.connect(
                |d| {
                    assert!(Arc::ptr_eq(d, &fast));
                    Box::pin(async { Ok(()) })
                },
                false,
            );
            if cold {
                timeout(Duration::from_secs(1), flow)
                    .await
                    .unwrap()
                    .unwrap();
            } else {
                flow.now_or_never()
                    .expect("warm dial must not wait for a timer tick")
                    .unwrap();
            }
        }
        let mut attempts = Vec::new();
        let flow = group.connect(
            |d| {
                let first = Arc::ptr_eq(d, &fast);
                attempts.push(first);
                if first {
                    held.release.notify_one();
                }
                Box::pin(async move {
                    if first {
                        Err(io::Error::other("refused"))
                    } else {
                        Ok(())
                    }
                })
            },
            false,
        );
        timeout(Duration::from_secs(1), flow)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(attempts, [true, false]);
        assert_eq!(quick.checks.load(Ordering::SeqCst), 1);
        assert_eq!(held.checks.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn faster_healthy_candidate_wins_and_failed_dial_tries_next() {
        let url = "http://localhost/".parse().unwrap();
        let group = OrderedFailover::new(
            vec![Arc::new(DirectDialer), Arc::new(DirectDialer)],
            url,
            Duration::from_secs(2),
        );
        for (member, ms) in group.members.iter().zip([80, 5]) {
            *member.health.lock().unwrap() = Some(Health {
                until: Instant::now() + HEALTH_TTL,
                result: Ok(Duration::from_millis(ms)),
            });
        }
        let mut attempts = Vec::new();
        group
            .connect(
                |member| {
                    let fast = Arc::ptr_eq(member, &group.members[1].dialer);
                    attempts.push(fast);
                    Box::pin(async move {
                        if fast {
                            Err(io::Error::other("destination refused"))
                        } else {
                            Ok(())
                        }
                    })
                },
                false,
            )
            .await
            .unwrap();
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
                socket
                    .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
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
                socket
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .unwrap();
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
    async fn loopback_refusal_preserves_the_member_probe_and_typed_cause() {
        let health = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", health.local_addr().unwrap())
            .parse()
            .unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = tokio::net::TcpSocket::new_v4().unwrap();
        closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let closed_addr = closed.local_addr().unwrap();
        let respond = tokio::spawn(async move {
            let (mut client, _) = health.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(client.read_u8().await.unwrap());
            }
            client
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        });
        let group = OrderedFailover::new(vec![Arc::new(DirectDialer)], url, Duration::from_secs(2));
        let Err(error) = group.dial_tcp(&TargetAddr::Ip(closed_addr)).await else {
            panic!("connected to a closed port")
        };
        assert!(ConnectFailure::is_local(&error));
        assert!(matches!(group.members[0].cached(), Some(Ok(_))));
        group
            .dial_tcp(&TargetAddr::Ip(target.local_addr().unwrap()))
            .await
            .unwrap();
        respond.await.unwrap();
    }
}
