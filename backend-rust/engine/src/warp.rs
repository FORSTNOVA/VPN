//! Consumer WARP enrollment and endpoint selection shared by the native clients.
use crate::{
    dialer::{DirectDialer, OutboundDialer, TargetAddr},
    protocol::warp::{Config, Dialer},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;
use x25519_dalek::{PublicKey, StaticSecret};

pub fn key(text: &str) -> io::Result<[u8; 32]> {
    STANDARD
        .decode(text)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid WARP key length or encoding",
            )
        })
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    Generate {
        #[serde(rename = "acceptTerms")]
        accept_terms: bool,
        #[serde(default, rename = "viaCurrent")]
        via_current: bool,
    },
    Optimize {
        name: String,
        #[serde(default, rename = "viaCurrent")]
        via_current: bool,
    },
}
impl Request {
    pub fn via_current(&self) -> bool {
        match self {
            Self::Generate { via_current, .. } | Self::Optimize { via_current, .. } => *via_current,
        }
    }
    pub fn existing<'a>(&self, nodes: &'a [Value]) -> io::Result<Option<&'a Value>> {
        match self {
            Self::Generate { accept_terms: true, .. } => Ok(None),
            Self::Generate {
                accept_terms: false, ..
            } => Err(io::Error::other("请先同意 Cloudflare WARP 服务条款")),
            Self::Optimize { name, .. } => nodes
                .iter()
                .find(|n| n["type"] == "warp" && n["name"] == *name)
                .map(Some)
                .ok_or_else(|| io::Error::other("找不到要优选的 WARP 节点")),
        }
    }
}
#[derive(Deserialize)]
struct Registration {
    config: AccountConfig,
}
#[derive(Deserialize)]
struct AccountConfig {
    client_id: String,
    interface: Interface,
    peers: Vec<Peer>,
}
#[derive(Deserialize)]
struct Interface {
    addresses: Addresses,
}
#[derive(Deserialize)]
struct Addresses {
    v4: Ipv4Addr,
    v6: Ipv6Addr,
}
#[derive(Deserialize)]
struct Peer {
    public_key: String,
    endpoint: Endpoint,
}
#[derive(Deserialize)]
struct Endpoint {
    v4: Option<String>,
    v6: Option<String>,
}

async fn register() -> io::Result<Value> {
    const HOST: &str = "api.cloudflareclient.com";
    let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&secret);
    let serial = format!("{:016x}", rand::random::<u64>());
    let body = json!({"key":STANDARD.encode(public.as_bytes()), "install_id":"","fcm_token":"",
        "tos":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis,false),
        "model":"SmartVPN","serial_number":serial,"key_type":"curve25519","tunnel_type":"wireguard","locale":"en_US"});
    let stream = DirectDialer
        .dial_tcp(&TargetAddr::domain(HOST, 443))
        .await?;
    let tls = crate::transport::tls::connect_tls(stream, HOST, &Default::default()).await?;
    let (mut client, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .map_err(io::Error::other)?;
    let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn));
    let req = http::Request::post("/v0a4471/reg")
        .header("Host", HOST)
        .header("User-Agent", "WARP for Android")
        .header("CF-Client-Version", "a-6.35-4471")
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .map_err(io::Error::other)?;
    let resp = client.send_request(req).await.map_err(io::Error::other)?;
    if !resp.status().is_success() {
        return Err(io::Error::other(format!(
            "Cloudflare WARP 注册 HTTP {}",
            resp.status()
        )));
    }
    let bytes = Limited::new(resp.into_body(), 1024 * 1024)
        .collect()
        .await
        .map_err(|e| io::Error::other(e.to_string()))?
        .to_bytes();
    let reg: Registration = serde_json::from_slice(&bytes)?;
    let peer = reg
        .config
        .peers
        .first()
        .ok_or_else(|| io::Error::other("Cloudflare registration missing peer"))?;
    key(&peer.public_key)?;
    let reserved: [u8; 3] = STANDARD
        .decode(reg.config.client_id)
        .map_err(io::Error::other)?
        .try_into()
        .map_err(|_| io::Error::other("invalid WARP client_id length"))?;
    let mut endpoints = Vec::new();
    for endpoint in [&peer.endpoint.v4, &peer.endpoint.v6]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
    {
        let addr = match endpoint.parse::<SocketAddr>() {
            Ok(a) => a,
            Err(_) => SocketAddr::new(
                endpoint
                    .trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .map_err(io::Error::other)?,
                2408,
            ),
        };
        endpoints.push(if addr.port() == 0 {
            SocketAddr::new(addr.ip(), 2408)
        } else {
            addr
        });
    }
    if endpoints.is_empty() {
        return Err(io::Error::other(
            "Cloudflare registration missing endpoint addresses",
        ));
    }
    Ok(
        json!({"type":"warp","name":format!("Cloudflare WARP {}",&serial[..8]),"ip":reg.config.interface.addresses.v4,
        "ipv6":reg.config.interface.addresses.v6,"public-key":peer.public_key,"private-key":STANDARD.encode(secret.to_bytes()),
        "reserved-bits":reserved,"warp-endpoints":endpoints,"server":endpoints[0].ip(),"port":endpoints[0].port(),"udp":true}),
    )
}

pub type Underlay = Arc<dyn OutboundDialer>;

#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Measurement {
    pub endpoint: SocketAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<String>,
    pub cold_ms: u64,
    pub warm_ms: u64,
    pub udp_ms: u64,
    pub successes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_mbps: Option<f64>,
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
pub struct Ranking {
    pub label: String,
    pub entries: Vec<Measurement>,
}

pub type Rankings = std::collections::BTreeMap<String, Ranking>;

/// Local measurements for a subscription entry. A changed source config invalidates the measurements.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct SubscriptionSelection {
    source: String,
    server: IpAddr,
    port: u16,
    rankings: Value,
}

impl SubscriptionSelection {
    fn fingerprint(node: &Value) -> String {
        use sha2::{Digest, Sha256};
        let mut normalized = node.clone();
        normalized.sort_all_objects();
        format!("{:x}", Sha256::digest(normalized.to_string()))
    }

    pub fn new(source: &Value, measured: &Value) -> io::Result<Self> {
        Ok(Self {
            source: Self::fingerprint(source),
            server: serde_json::from_value(measured["server"].clone())?,
            port: serde_json::from_value(measured["port"].clone())?,
            rankings: measured["warp-rankings"].clone(),
        })
    }

    pub fn apply(&self, node: &mut Value) {
        if Self::fingerprint(node) == self.source {
            node["server"] = json!(self.server);
            node["port"] = json!(self.port);
            node["warp-rankings"] = self.rankings.clone();
        }
    }
}

#[derive(Clone)]
pub struct PathId {
    pub key: String,
    pub label: String,
}

impl PathId {
    pub fn direct() -> Self {
        Self { key: "direct".into(), label: "直连".into() }
    }
}

pub struct ProbePath {
    pub id: PathId,
    pub dialer: Underlay,
}

pub struct LivePath {
    pub runtime: tokio::runtime::Handle,
    pub path: ProbePath,
}

pub async fn provision<F: Future<Output = io::Result<()>> + Send>(
    existing: Option<Value>,
    path: Option<ProbePath>,
    mut save: impl FnMut(Option<Value>, Value) -> F + Send,
) -> io::Result<Value> {
    static SELECTION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = SELECTION
        .try_lock()
        .map_err(|_| io::Error::other("WARP 入口优选正在进行"))?;
    if path.as_ref().is_some_and(|p| p.dialer.udp().is_none()) {
        return Err(io::Error::other("当前节点不支持 UDP 转发，无法测试 WARP 入口"));
    }
    let node = match existing {
        Some(node) => node,
        None => {
            let node = timeout(Duration::from_secs(20), register())
                .await
                .map_err(|_| io::Error::other("Cloudflare WARP 注册超时"))?
                .map_err(|e| io::Error::other(format!("Cloudflare WARP 注册失败：{e}")))?;
            // Retain the enrolled identity even on a network that only permits
            // WireGuard through an upstream proxy. Re-scans never re-register.
            save(None, node.clone()).await?;
            node
        }
    };
    let (optimized, summary) = select(&node, path).await.map_err(|e| {
        io::Error::other(format!(
            "节点「{}」已保存。所选路径优选失败：{e}",
            node["name"].as_str().unwrap()
        ))
    })?;
    save(Some(node), optimized).await?;
    Ok(summary)
}

async fn udp_delay(dialer: &Underlay) -> io::Result<u64> {
    let start = std::time::Instant::now();
    let resolver = TargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 53)));
    let mut query = *b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    query[..2].copy_from_slice(&rand::random::<u16>().to_be_bytes());
    timeout(Duration::from_millis(3500), async {
        let socket = dialer.udp().expect("WARP has a UDP transport").dial_udp().await?;
        socket.send_to(&query, &resolver).await?;
        let mut reply = [0; 1500];
        let (n, from) = socket.recv_from(&mut reply).await?;
        if from != resolver || n <= query.len() || reply[..2] != query[..2]
            || reply[2] & 0xfa != 0x80 || reply[3] & 15 != 0 || reply[4..6] != [0, 1]
            || reply[6..8] == [0, 0] || reply[12..query.len()] != query[12..]
        {
            return Err(io::Error::other("UDP DNS 应答与查询不匹配"));
        }
        Ok(start.elapsed().as_millis() as u64)
    }).await.map_err(|_| io::Error::other("UDP DNS 超时"))?
}

async fn trace_request(sender: &mut hyper::client::conn::http1::SendRequest<http_body_util::Empty<Bytes>>) -> io::Result<String> {
    let request = http::Request::get("/cdn-cgi/trace")
        .header("Host", "1.1.1.1")
        .body(http_body_util::Empty::new()).map_err(io::Error::other)?;
    sender.ready().await.map_err(io::Error::other)?;
    let response = sender.send_request(request).await.map_err(io::Error::other)?;
    if response.status() != http::StatusCode::OK {
        return Err(io::Error::other(format!("trace HTTP {}", response.status())));
    }
    let bytes = Limited::new(response.into_body(), 16 * 1024)
        .collect().await.map_err(|e| io::Error::other(e.to_string()))?.to_bytes();
    let trace = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
    if !trace.lines().any(|line| matches!(line, "warp=on" | "warp=plus")) {
        return Err(io::Error::other("trace 未确认 WARP 出口"));
    }
    let country = trace.lines().find_map(|line| line.strip_prefix("loc="))
        .filter(|code| code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase()))
        .ok_or_else(|| io::Error::other("trace 缺少有效出口地区"))?;
    Ok(country.to_owned())
}

async fn trace_pair(dialer: &Underlay) -> io::Result<(u64, u64, String)> {
    let cold = std::time::Instant::now();
    let (mut sender, _driver) = timeout(Duration::from_secs(6), async {
        let stream = dialer.dial_tcp(&TargetAddr::Ip(SocketAddr::from(([1,1,1,1],443)))).await?;
        let tls = crate::transport::tls::connect_tls(stream, "1.1.1.1", &Default::default()).await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await.map_err(io::Error::other)?;
        let driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
        trace_request(&mut sender).await?;
        Ok::<_, io::Error>((sender, driver))
    }).await.map_err(|_| io::Error::other("TCP/HTTPS 冷连接超时"))??;
    let cold_ms = cold.elapsed().as_millis() as u64;
    let warm = std::time::Instant::now();
    let country = timeout(Duration::from_millis(3500), trace_request(&mut sender))
        .await.map_err(|_| io::Error::other("TCP/HTTPS 热请求超时"))??;
    Ok((cold_ms, warm.elapsed().as_millis() as u64, country))
}

async fn measure(dialer: &Underlay) -> io::Result<(u64, u64, u64, String)> {
    let (cold, warm, country) = trace_pair(dialer)
        .await.map_err(|e| io::Error::other(format!("TCP/HTTPS: {e}")))?;
    let udp = udp_delay(dialer).await.map_err(|e| io::Error::other(format!("UDP: {e}")))?;
    Ok((cold, warm, udp, country))
}

pub(crate) const DOWNLOAD_BYTES: usize = 2 * 1024 * 1024;
#[derive(Clone, Copy)]
pub(crate) enum DownloadTarget {
    Cloudflare,
    Ovh,
}

impl DownloadTarget {
    fn host(self) -> &'static str {
        match self {
            Self::Cloudflare => "speed.cloudflare.com",
            Self::Ovh => "proof.ovh.net",
        }
    }
}

pub(crate) async fn measure_download(dialer: &dyn OutboundDialer, target: DownloadTarget) -> io::Result<Duration> {
    let host = target.host();
    let (mut sender, _driver) = timeout(Duration::from_secs(20), async {
        let stream = dialer.dial_tcp(&TargetAddr::domain(host, 443)).await?;
        let tls = crate::transport::tls::connect_tls(stream, host, &Default::default()).await?;
        let (sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await.map_err(io::Error::other)?;
        Ok::<_, io::Error>((sender, tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn))))
    }).await.map_err(|_| io::Error::other("测速站连接超时（20 秒）"))??;
    timeout(Duration::from_secs(20), download_sample(&mut sender, target))
        .await.map_err(|_| io::Error::other("测速站下载 2 MiB 超时（20 秒）"))?
}

async fn download_sample(sender: &mut hyper::client::conn::http1::SendRequest<http_body_util::Empty<Bytes>>, target: DownloadTarget) -> io::Result<Duration> {
    let request = match target {
        DownloadTarget::Cloudflare => http::Request::get(format!("/__down?bytes={DOWNLOAD_BYTES}")),
        DownloadTarget::Ovh => http::Request::get("/files/10Mb.dat")
            .header("Range", format!("bytes=0-{}", DOWNLOAD_BYTES - 1)),
    }
        .header("Host", target.host())
        .header("Accept-Encoding", "identity")
        .body(http_body_util::Empty::new()).map_err(io::Error::other)?;
    let start = std::time::Instant::now();
    let response = sender.send_request(request).await.map_err(io::Error::other)?;
    let expected = match target {
        DownloadTarget::Cloudflare => http::StatusCode::OK,
        DownloadTarget::Ovh => http::StatusCode::PARTIAL_CONTENT,
    };
    if response.status() != expected {
        return Err(io::Error::other(format!("测速 HTTP {}", response.status())));
    }
    if let DownloadTarget::Ovh = target {
        let prefix = format!("bytes 0-{}/", DOWNLOAD_BYTES - 1);
        let total = response.headers().get(http::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix(&prefix))
            .and_then(|s| s.parse::<u64>().ok());
        if !total.is_some_and(|size| size >= DOWNLOAD_BYTES as u64) {
            return Err(io::Error::other("测速站未返回请求的 2 MiB 字节区间"));
        }
    }
    let mut body = Limited::new(response.into_body(), DOWNLOAD_BYTES);
    let mut bytes = 0;
    while let Some(frame) = body.frame().await {
        if let Some(data) = frame.map_err(|e| io::Error::other(e.to_string()))?.data_ref() {
            bytes += data.len();
        }
    }
    if bytes != DOWNLOAD_BYTES {
        return Err(io::Error::other(format!("测速正文收到 {bytes} 字节，预期 {DOWNLOAD_BYTES}")));
    }
    Ok(start.elapsed())
}

fn shortlist(entries: &mut Vec<Measurement>) {
    entries.sort_by_key(|e| (std::cmp::Reverse(e.successes), e.warm_ms, e.udp_ms, e.cold_ms, e.endpoint));
    entries.truncate(4);
}

async fn select(prior: &Value, path: Option<ProbePath>) -> io::Result<(Value, Value)> {
    let node = prior.clone();
    let configured = SocketAddr::new(serde_json::from_value(node["server"].clone())?, serde_json::from_value(node["port"].clone())?);
    let mut bases = vec![configured];
    if let Some(registered) = node.get("warp-endpoints") {
        bases.extend(serde_json::from_value::<Vec<SocketAddr>>(registered.clone())?);
    }
    let mut candidates = Vec::new();
    for base in bases {
        for port in [base.port(), 2408, 500, 1701, 4500] {
            let addr = SocketAddr::new(base.ip(), port);
            if !candidates.contains(&addr) {
                candidates.push(addr);
            }
        }
    }
    // Sample both published consumer / WireGuard ingress ranges. Alternate IPs use the standard UDP port.
    use rand::seq::index::sample;
    for range in [192, 193] {
        for host in sample(&mut rand::thread_rng(), 254, 2) {
            let peer = SocketAddr::from(([162,159,range,host as u8 + 1],2408));
            if !candidates.contains(&peer) { candidates.push(peer); }
        }
    }
    let field = |k: &str| {
        node[k]
            .as_str()
            .ok_or_else(|| io::Error::other(format!("missing WARP field {k}")))
    };
    let secret = key(field("private-key")?)?;
    let public = key(field("public-key")?)?;
    let ip = serde_json::from_value(node["ip"].clone())?;
    let ipv6 = serde_json::from_value(node["ipv6"].clone())?;
    let reserved = serde_json::from_value(node["reserved-bits"].clone())?;
    let settings = serde_json::from_value(node.clone())?;
    let (id, underlay) = match path {
        Some(path) => (path.id, Some(path.dialer)),
        None => (PathId::direct(), None),
    };
    let mut entries = Vec::new();
    let mut failures = Vec::new();
    // One identity can roam between endpoints. Concurrent handshakes would steal each other's replies.
    let dialer_for = |peer| Dialer::new(Config { peer, ip, ipv6, secret, public, reserved, settings }, underlay.clone());
    for peer in candidates {
        let mut samples = Vec::new();
        for _ in 0..2 {
            let dialer: Underlay = Arc::new(dialer_for(peer)?);
            match measure(&dialer).await {
                Ok(times) => samples.push(times),
                Err(e) => failures.push(format!("{peer}: {e}")),
            }
        }
        let successes = samples.len();
        if successes > 0 {
            let count = successes as u64;
            entries.push(Measurement {
                endpoint: peer, successes, download_mbps: None,
                exit_country: samples.last().map(|s| s.3.clone()),
                cold_ms: samples.iter().map(|s| s.0).sum::<u64>() / count,
                warm_ms: samples.iter().map(|s| s.1).sum::<u64>() / count,
                udp_ms: samples.iter().map(|s| s.2).sum::<u64>() / count,
            });
        }
    }
    if entries.is_empty() {
        return Err(io::Error::other(format!("没有入口同时通过 TCP 和 UDP：{}", failures.join(", "))));
    }
    shortlist(&mut entries);
    let mut downloads = Vec::new();
    let mut download_errors = Vec::new();
    for entry in entries {
        let dialer = dialer_for(entry.endpoint)?;
        match measure_download(&dialer, DownloadTarget::Cloudflare).await {
            Ok(elapsed) => downloads.push((entry, elapsed)),
            Err(e) => download_errors.push(format!("{}：{e}", entry.endpoint)),
        }
    }
    save_ranking(node, id, downloads, download_errors)
}

fn save_ranking(mut node: Value, id: PathId, mut downloads: Vec<(Measurement, Duration)>, download_errors: Vec<String>) -> io::Result<(Value, Value)> {
    // Estimate a warm request for 512 KiB using the 2 MiB transfer sample.
    downloads.sort_by_key(|(e, elapsed)| (std::cmp::Reverse(e.successes),
        Duration::from_millis(e.warm_ms) + *elapsed / 4, e.cold_ms, e.udp_ms, e.endpoint));
    let entries: Vec<_> = downloads.into_iter().take(3).map(|(mut entry, elapsed)| {
        entry.download_mbps = Some(DOWNLOAD_BYTES as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0);
        entry
    }).collect();
    let best = entries.first().ok_or_else(|| io::Error::other(format!(
        "入围入口均未通过下载测速：{}", download_errors.join(", ")
    )))?.endpoint;
    if id.key == "direct" {
        node["server"] = json!(best.ip());
        node["port"] = json!(best.port());
    }
    let ranking = json!(Ranking { label: id.label, entries });
    node["warp-rankings"][id.key] = ranking.clone();
    let summary = json!({"node":{"name":node["name"],"type":"warp","server":best.ip(),"port":best.port()},"ranking":ranking,"downloadErrors":download_errors});
    Ok((node, summary))
}
pub fn provision_blocking(
    existing: Option<Value>,
    path: Option<LivePath>,
    mut save: impl FnMut(Option<&Value>, &Value) -> io::Result<()> + Send,
) -> io::Result<Value> {
    let persist = |prior: Option<Value>, node: Value| std::future::ready(save(prior.as_ref(), &node));
    if let Some(path) = path {
        return path.runtime.block_on(provision(existing, Some(path.path), persist));
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(provision(existing, None, persist))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::{BoxFuture, BoxedStream, OutboundUdpDialer, UdpPacketSocket};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailedRelay(AtomicUsize);

    impl OutboundDialer for FailedRelay {
        fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
            Some(self)
        }

        fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
            panic!("the WARP underlay should carry UDP only");
        }
    }

    impl OutboundUdpDialer for FailedRelay {
        fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(io::Error::other("test relay unavailable")) })
        }
    }

    #[tokio::test]
    async fn trace_reads_two_get_bodies_on_one_connection_and_rejects_non_warp() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (client, server) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut stream = BufReader::new(server);
            for result in ["on", "off"] {
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(line, "GET /cdn-cgi/trace HTTP/1.1\r\n");
                loop {
                    line.clear();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" { break; }
                }
                let body = format!("colo=LAX\nloc=JP\nwarp={result}\n");
                let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(client)).await.unwrap();
        let driver = tokio::spawn(conn);
        assert_eq!(trace_request(&mut sender).await.unwrap(), "JP");
        assert!(trace_request(&mut sender).await.unwrap_err().to_string().contains("WARP"));
        drop(sender);
        server.await.unwrap();
        driver.await.unwrap().unwrap();
    }

    #[test]
    fn rankings_are_independent_and_only_the_matching_prefix_changes_the_peer() {
        use crate::router::NodeSpec;
        fn entries(port: u16) -> Vec<(Measurement, Duration)> {
            [(4, 80), (1, 400), (3, 81), (2, 80)].map(|(n, ms)| (Measurement {
                endpoint: SocketAddr::from(([192, 0, 2, n], port)),
                exit_country: Some("JP".into()), cold_ms: 100, warm_ms: n.into(), udp_ms: 10,
                successes: if n == 4 { 1 } else { 2 }, download_mbps: None,
            }, Duration::from_millis(ms))).to_vec()
        }
        let base = json!({"name":"W","server":"192.0.2.99","port":2408});
        let direct = PathId::direct();
        let (node, _) = save_ranking(base, direct.clone(), entries(500), vec![]).unwrap();
        let mut relay = NodeSpec::Profiled {
            node: Box::new(NodeSpec::Socks5(TargetAddr::domain("example.test", 1080), None)),
            identity: PathId { key: "relay".into(), label: "Relay".into() },
            rankings: Rankings::new(),
        };
        let prefix = relay.apply_warp_path(&direct);
        let (node, _) = save_ranking(node, prefix.clone(), entries(1701), vec![]).unwrap();
        assert_eq!(node["port"], 500);
        let rankings: Rankings = serde_json::from_value(node["warp-rankings"].clone()).unwrap();
        assert_eq!(rankings.len(), 2);
        let selected = &rankings[&prefix.key].entries;
        assert_eq!(selected.iter().map(|e| e.warm_ms).collect::<Vec<_>>(), [2, 3, 1]);
        assert_eq!(selected[0].download_mbps, Some(209.7152));
        let cfg = Config { peer: "192.0.2.99:2408".parse().unwrap(), ip: [10,0,0,2].into(),
            ipv6: "::1".parse().unwrap(), secret: [1;32], public: [2;32], reserved:[0;3], settings: Default::default() };
        let warp = NodeSpec::Profiled { node: Box::new(NodeSpec::Warp(cfg)), rankings,
            identity: PathId { key: "warp".into(), label: "W".into() } };
        let mut chain = NodeSpec::Chain(vec![relay, warp]);
        chain.apply_warp_path(&direct);
        let NodeSpec::Chain(nodes) = chain else { unreachable!() };
        let NodeSpec::Profiled { node, .. } = &nodes[1] else { unreachable!() };
        let NodeSpec::Warp(cfg) = node.as_ref() else { unreachable!() };
        assert_eq!(cfg.peer, "192.0.2.2:1701".parse().unwrap());
    }

    #[test]
    fn latency_shortlist_limits_downloads_and_all_download_failures_are_reported() {
        let mut entries: Vec<Measurement> = (1..=6).rev().map(|n| serde_json::from_value(json!({
            "endpoint": format!("192.0.2.{n}:500"), "coldMs": 200, "warmMs": n, "udpMs": 99,
            "successes": if n == 1 { 1 } else { 2 }
        })).unwrap()).collect();
        assert!(entries[0].download_mbps.is_none()); // Stored before download tests existed.
        shortlist(&mut entries);
        assert_eq!(entries.iter().map(|e| e.warm_ms).collect::<Vec<_>>(), [2, 3, 4, 5]);
        let err = save_ranking(json!({}), PathId::direct(), vec![], vec!["endpoint: timeout".into()]).unwrap_err();
        assert!(err.to_string().contains("endpoint: timeout"));
    }

    #[tokio::test]
    async fn download_accepts_only_a_complete_successful_response() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use DownloadTarget::{Cloudflare, Ovh};
        let range = "Content-Range: bytes 0-2097151/10485760\r\n";
        for (target, status, size, header, valid) in [
            (Cloudflare, 200, DOWNLOAD_BYTES, "", true),
            (Cloudflare, 200, 16, "", false),
            (Cloudflare, 200, DOWNLOAD_BYTES + 1, "", false),
            (Cloudflare, 503, 0, "", false),
            (Ovh, 206, DOWNLOAD_BYTES, range, true),
            (Ovh, 206, 16, range, false),
            (Ovh, 206, 0, "Content-Range: bytes 1-2097152/10485760\r\n", false),
            (Ovh, 200, 0, "", false),
        ] {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let mut stream = BufReader::new(server);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                match target {
                    Cloudflare => assert_eq!(line, format!("GET /__down?bytes={DOWNLOAD_BYTES} HTTP/1.1\r\n")),
                    Ovh => assert_eq!(line, "GET /files/10Mb.dat HTTP/1.1\r\n"),
                }
                let mut requested_range = false;
                loop {
                    line.clear();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" { break; }
                    requested_range |= line.eq_ignore_ascii_case("Range: bytes=0-2097151\r\n");
                }
                assert_eq!(requested_range, matches!(target, Ovh));
                let response = format!("HTTP/1.1 {status} Test\r\n{header}Content-Length: {size}\r\n\r\n");
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.write_all(&vec![0; size]).await.unwrap();
            });
            let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(client)).await.unwrap();
            let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn));
            assert_eq!(download_sample(&mut sender, target).await.is_ok(), valid);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn every_endpoint_probe_uses_the_selected_udp_relay() {
        let relay = Arc::new(FailedRelay(AtomicUsize::new(0)));
        let node = json!({
            "private-key": STANDARD.encode([1;32]), "public-key": STANDARD.encode([2;32]),
            "ip":"10.0.0.2", "ipv6":"fd00::2", "reserved-bits":[0,0,0],
            "server":"192.0.2.1","port":2408
        });
        let err = select(&node, Some(ProbePath { id: PathId::direct(), dialer: relay.clone() })).await.unwrap_err();
        assert!(err.to_string().contains("test relay unavailable"));
        assert_eq!(relay.0.load(Ordering::SeqCst), 16);
    }
}
