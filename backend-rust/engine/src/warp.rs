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

pub struct LivePath {
    pub runtime: tokio::runtime::Handle,
    pub dialer: Underlay,
}

pub async fn provision<F: Future<Output = io::Result<()>> + Send>(
    existing: Option<Value>,
    underlay: Option<Underlay>,
    mut save: impl FnMut(Option<Value>, Value) -> F + Send,
) -> io::Result<Value> {
    static SELECTION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = SELECTION
        .try_lock()
        .map_err(|_| io::Error::other("WARP 入口优选正在进行"))?;
    if underlay.as_ref().is_some_and(|out| out.udp().is_none()) {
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
    let (optimized, summary) = select(&node, underlay).await.map_err(|e| {
        io::Error::other(format!(
            "节点「{}」已保存。所选路径优选失败：{e}",
            node["name"].as_str().unwrap()
        ))
    })?;
    save(Some(node), optimized).await?;
    Ok(summary)
}

async fn select(prior: &Value, underlay: Option<Underlay>) -> io::Result<(Value, Value)> {
    let mut node = prior.clone();
    let bases: Vec<SocketAddr> = serde_json::from_value(node["warp-endpoints"].clone())?;
    let mut candidates = Vec::new();
    for base in bases {
        for port in [base.port(), 2408, 500, 1701, 4500] {
            let addr = SocketAddr::new(base.ip(), port);
            if !candidates.contains(&addr) {
                candidates.push(addr);
            }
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
    let mut best = None;
    let mut failures = Vec::new();
    // One identity can roam between endpoints. Concurrent handshakes would steal each other's replies.
    for peer in candidates {
        let cfg = Config {
            peer,
            ip,
            ipv6,
            secret,
            public,
            reserved,
        };
        let mut samples = Vec::new();
        for _ in 0..2 {
            let dialer: Arc<dyn OutboundDialer> = Arc::new(Dialer::new(cfg.clone(), underlay.clone())?);
            match crate::probe_delay(&dialer, "https://1.1.1.1/cdn-cgi/trace", 3500).await {
                Ok(ms) => samples.push(ms),
                Err(e) => failures.push(format!("{peer}: {e}")),
            }
        }
        if !samples.is_empty() {
            let mean = samples.iter().sum::<u64>() / samples.len() as u64;
            let score = (2 - samples.len(), mean, peer);
            if best.is_none_or(|old| score < old) {
                best = Some(score);
            }
        }
    }
    let (missed, delay, peer) = best.ok_or_else(|| {
        io::Error::other(format!(
            "WARP 入口均未通过隧道 HTTPS 测试：{}",
            failures.join(", ")
        ))
    })?;
    node["server"] = json!(peer.ip());
    node["port"] = json!(peer.port());
    let summary = json!({"node":{"name":node["name"],"type":"warp","server":peer.ip(),"port":peer.port()},"latencyMs":delay,"successfulProbes":2-missed});
    Ok((node, summary))
}
pub fn provision_blocking(
    existing: Option<Value>,
    path: Option<LivePath>,
    mut save: impl FnMut(Option<&Value>, &Value) -> io::Result<()> + Send,
) -> io::Result<Value> {
    let persist = |prior: Option<Value>, node: Value| std::future::ready(save(prior.as_ref(), &node));
    if let Some(path) = path {
        return path.runtime.block_on(provision(existing, Some(path.dialer), persist));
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
    async fn every_endpoint_probe_uses_the_selected_udp_relay() {
        let relay = Arc::new(FailedRelay(AtomicUsize::new(0)));
        let node = json!({
            "private-key": STANDARD.encode([1;32]), "public-key": STANDARD.encode([2;32]),
            "ip":"10.0.0.2", "ipv6":"fd00::2", "reserved-bits":[0,0,0],
            "warp-endpoints":["192.0.2.1:2408"]
        });
        let err = select(&node, Some(relay.clone())).await.unwrap_err();
        assert!(err.to_string().contains("test relay unavailable"));
        assert_eq!(relay.0.load(Ordering::SeqCst), 8);
    }
}
