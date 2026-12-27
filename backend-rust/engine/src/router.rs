use crate::{
    dialer::{BoxedStream, DirectDialer, OutboundDialer, TargetAddr},
    dns::FakeIpPool,
    protocol::{
        anytls::{AnyTlsConfig, AnyTlsDialer},
        hysteria2::{Hysteria2Config, Hysteria2Dialer},
        ss::{ShadowsocksConfig, ShadowsocksDialer},
        trojan::{TrojanConfig, TrojanDialer},
        vless::{VlessConfig, VlessDialer},
    },
    rule::{Decision, RuleAction, RuleContext, RuleSet, Transport},
};
use futures_util::{future::Shared, FutureExt};
use std::{
    collections::{hash_map::Entry, HashMap},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

#[derive(Clone)]
pub enum NodeSpec {
    Profiled {
        node: Box<NodeSpec>,
        identity: crate::warp::PathId,
        rankings: crate::warp::Rankings,
    },
    Warp(crate::protocol::warp::Config),
    Mux(Box<NodeSpec>),
    Direct,
    Reject,
    Socks5(TargetAddr, Option<(String, String)>),
    Tested(crate::proxy_group::ProbeConfig, Vec<NodeSpec>),
    Shadowsocks(ShadowsocksConfig),
    Trojan(TrojanConfig),
    AnyTls(AnyTlsConfig),
    Vless(VlessConfig),
    Vmess(crate::protocol::vmess::Config),
    Tuic(crate::protocol::tuic::Config),
    Hysteria2(Hysteria2Config),
    Chain(Vec<NodeSpec>),
    OrderedFailover {
        members: Vec<NodeSpec>,
        url: http::Uri,
        budget: std::time::Duration,
    },
}

impl NodeSpec {
    // Resolve a saved WARP endpoint against the same prefix that a live probe uses.
    pub(crate) fn apply_warp_path(&mut self, parent: &crate::warp::PathId) -> crate::warp::PathId {
        use crate::warp::PathId;
        use sha2::{Digest, Sha256};
        match self {
            Self::Profiled { node, identity, rankings } => {
                if let Self::Warp(cfg) = node.as_mut() {
                    if let Some(peer) = rankings.get(&parent.key).and_then(|r| r.peer()) {
                        cfg.peer = peer;
                    }
                }
                let key = format!("{:x}", Sha256::digest(format!("{}/{}", parent.key, identity.key)));
                let label = if parent.key == "direct" { identity.label.clone() }
                    else { format!("{} → {}", parent.label, identity.label) };
                PathId { key, label }
            }
            Self::Chain(nodes) => nodes.iter_mut().fold(parent.clone(), |path, node| node.apply_warp_path(&path)),
            Self::OrderedFailover { members, .. } | Self::Tested(_, members) => {
                let paths: Vec<_> = members.iter_mut().map(|n| n.apply_warp_path(parent)).collect();
                if paths.len() == 1 { return paths.into_iter().next().unwrap(); }
                let mode = match self {
                    Self::OrderedFailover { .. } => "ordered",
                    Self::Tested(cfg, _) if cfg.fastest => "fastest",
                    _ => "fallback",
                };
                let keys = paths.iter().map(|p| p.key.as_str()).collect::<Vec<_>>().join("/");
                PathId {
                    key: format!("{:x}", Sha256::digest(format!("{mode}/{keys}"))),
                    label: paths.iter().map(|p| p.label.as_str()).collect::<Vec<_>>().join(" / "),
                }
            }
            _ => parent.clone(),
        }
    }
    pub(crate) fn warp_keys(&self, keys: &mut Vec<[u8; 32]>) {
        match self {
            Self::Warp(cfg) => keys.push(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(cfg.secret)).to_bytes()),
            Self::Mux(node) | Self::Profiled {node, ..} => node.warp_keys(keys),
            Self::Tested(_, nodes) | Self::Chain(nodes) | Self::OrderedFailover { members: nodes, .. } => {
                for node in nodes { node.warp_keys(keys); }
            }
            _ => {}
        }
    }
}

type Dialer = Arc<dyn OutboundDialer>;
pub fn build_dialer(spec: &NodeSpec) -> io::Result<Dialer> {
    Ok(extend(spec, None)?.unwrap_or_else(|| Arc::new(DirectDialer)))
}

// None represents a direct transport, including an explicit Direct chain member.
fn extend(spec: &NodeSpec, underlay: Option<Dialer>) -> io::Result<Option<Dialer>> {
    let under_tcp = || {
        underlay
            .clone()
            .unwrap_or_else(|| Arc::new(crate::dialer::ProxyConnector))
    };
    let dialer: Dialer = match spec {
        NodeSpec::Profiled { node, .. } => return extend(node, underlay),
        NodeSpec::Warp(cfg) => Arc::new(crate::protocol::warp::Dialer::new(cfg.clone(), underlay)?),
        NodeSpec::Mux(node) => Arc::new(crate::protocol::mux::Mux::new(extend(node, underlay)?.ok_or_else(|| io::Error::other("Mux requires a proxy outbound"))?)),
        NodeSpec::Reject => Arc::new(crate::proxy_group::Reject),
        NodeSpec::Tested(config, nodes) => {
            let members = nodes
                .iter()
                .map(|node| {
                    Ok(extend(node, underlay.clone())?.unwrap_or_else(|| Arc::new(DirectDialer)))
                })
                .collect::<io::Result<_>>()?;
            Arc::new(crate::proxy_group::TestedGroup::new(
                config.clone(),
                members,
            ))
        }
        NodeSpec::OrderedFailover {
            members: nodes,
            url,
            budget,
        } => {
            let members = nodes
                .iter()
                .map(|n| {
                    extend(n, underlay.clone()).map(|d| d.unwrap_or_else(|| Arc::new(DirectDialer)))
                })
                .collect::<io::Result<Vec<_>>>()?;
            if members.len() == 1 {
                return Ok(members.into_iter().next());
            }
            Arc::new(crate::proxy_group::OrderedFailover::new(
                members,
                url.clone(),
                *budget,
            ))
        }
        NodeSpec::Direct => return Ok(underlay),
        NodeSpec::Socks5(server, credentials) => Arc::new(crate::socks5::SocksOutbound {
            first_hop: underlay.is_none(), server: server.clone(), credentials: credentials.clone(), underlay: under_tcp(),
        }),
        NodeSpec::Shadowsocks(c) => match underlay {
            Some(previous) => Arc::new(ShadowsocksDialer::with_underlay(c.clone(), previous)),
            None => Arc::new(ShadowsocksDialer::new(c.clone())),
        },
        NodeSpec::Trojan(c) => Arc::new(TrojanDialer::with_underlay(c.clone(), under_tcp())),
        NodeSpec::AnyTls(c) => Arc::new(AnyTlsDialer::with_underlay(c.clone(), under_tcp())),
        NodeSpec::Vmess(c) => Arc::new(crate::protocol::vmess::Dialer::new(c.clone(), under_tcp())),
        NodeSpec::Tuic(c) => {
            if underlay.as_ref().is_some_and(|u| u.udp().is_none()) {
                return Err(io::Error::new(io::ErrorKind::Unsupported, "previous hop does not support UDP relay for TUIC"));
            }
            Arc::new(crate::protocol::tuic::Dialer::new(c.clone(), underlay))
        }
        NodeSpec::Vless(c) => Arc::new(VlessDialer::with_underlay(c.clone(), under_tcp())),
        NodeSpec::Hysteria2(c) => match underlay {
            Some(u) => {
                if u.udp().is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "previous hop does not support UDP relay for Hysteria2",
                    ));
                }
                Arc::new(Hysteria2Dialer::with_underlay(c.clone(), u))
            }
            None => Arc::new(Hysteria2Dialer::new(c.clone())),
        },
        NodeSpec::Chain(hops) => {
            if hops.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty outbound chain",
                ));
            }
            return hops
                .iter()
                .try_fold(underlay, |previous, hop| extend(hop, previous));
        }
    };
    Ok(Some(dialer))
}

/// Resolve the socket the application actually opened. Mixed uses the
/// accepted listener address, TUN uses the original destination (even Fake-IP).
pub trait ProcessResolver: Send + Sync {
    #[cfg(windows)]
    fn try_resolve_for_rules(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        is_udp: bool,
        requires_path: &dyn Fn(&str) -> bool,
    ) -> io::Result<Option<String>> {
        let name = self.try_resolve(src, dst, is_udp)?;
        if name.as_deref().is_some_and(requires_path) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "process path lookup unavailable",
            ));
        }
        Ok(name)
    }
    fn try_resolve(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        is_udp: bool,
    ) -> io::Result<Option<String>>;
}
pub type CountryLookup = Arc<dyn Fn(IpAddr) -> io::Result<Option<String>> + Send + Sync>;

// A per-app DIRECT rule and an unrelated proxy rule may use different
// resolvers for the same name. Never share their answers or pending requests.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct DnsKey {
    name: String,
    direct: bool,
}

impl DnsKey {
    fn new(name: &str, explicit_direct: bool) -> Self {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let direct = explicit_direct || crate::domestic::domestic_dns(&name);
        Self { name, direct }
    }
}

type DnsResult = Result<IpAddr, Arc<io::Error>>;

#[derive(Default)]
struct ClassificationCache {
    family: Arc<crate::family::Selector>,
    origins: HashMap<OriginKey, Origin>,
    raw_udp: u64,
    protected_udp: u64,
    origin_overflow: u64,
    answers: HashMap<DnsKey, Answer>,
    hits: u64,
    refreshes: u64,
    client: Arc<crate::domestic::DohClient>,
    pending: HashMap<DnsKey, Shared<oneshot::Receiver<DnsResult>>>,
}

type OriginKey = (IpAddr, SocketAddr, String);

struct Origin {
    name: Option<String>,
    until: Instant,
}

impl ClassificationCache {
    fn observe_origin(&mut self, key: OriginKey, name: &str) {
        let now = Instant::now();
        let until = now + Duration::from_secs(30);
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if self.origins.len() >= 1024 {
            self.origins.retain(|_, entry| entry.until > now);
        }
        let full = self.origins.len() >= 1024;
        match self.origins.entry(key) {
            Entry::Occupied(mut entry) => {
                let origin = entry.get_mut();
                if origin.until <= now {
                    origin.name = Some(name);
                } else if origin.name.as_ref() != Some(&name) {
                    origin.name = None;
                }
                origin.until = until;
            }
            Entry::Vacant(entry) if !full => {
                entry.insert(Origin {
                    name: Some(name),
                    until,
                });
            }
            Entry::Vacant(_) => self.origin_overflow += 1,
        }
    }

    fn origin(&self, key: &OriginKey) -> Option<&str> {
        self.origins
            .get(key)
            .filter(|entry| entry.until > Instant::now())
            .and_then(|entry| entry.name.as_deref())
    }
}

struct Answer {
    ip: IpAddr,
    until: Instant,
    refresh: Instant,
    hits: u32,
}

struct PendingLookup {
    cache: Arc<Mutex<ClassificationCache>>,
    key: DnsKey,
}

impl Drop for PendingLookup {
    fn drop(&mut self) {
        self.cache.lock().unwrap().pending.remove(&self.key);
    }
}

pub struct Router {
    pub(crate) warp_paths: HashMap<String, crate::warp::PathId>,
    pub(crate) warp_keys: HashMap<String, Vec<[u8;32]>>,
    pub traffic: Arc<crate::traffic::Traffic>,
    pub(crate) block_stun: bool,
    pub(crate) classification_proxy: Option<Dialer>,
    classification_cache: Arc<Mutex<Arc<Mutex<ClassificationCache>>>>,
    pub adaptive: Arc<crate::adaptive::Optimizer>,
    pub rules: RuleSet,
    pub outbounds: HashMap<String, Dialer>,
    pub fake_ip_pool: Option<Arc<FakeIpPool>>,
    pub process_resolver: Option<Arc<dyn ProcessResolver>>,
    pub country_lookup: Option<CountryLookup>,
}

pub(crate) struct Route<'a> {
    pub(crate) action: &'a RuleAction,
    pub(crate) target: TargetAddr,
    pub(crate) app: Option<String>,
    // Constructed only for a DIRECT TCP domain, after normal policy evaluation.
    tcp_video: Option<Box<VideoFlow>>,
}

impl Route<'_> {
    fn rejected(target: &TargetAddr) -> Self {
        Self {
            action: &RuleAction::Reject,
            target: target.clone(),
            app: None,
            tcp_video: None,
        }
    }
}

struct VideoFlow {
    generation: Arc<Mutex<ClassificationCache>>,
    key: DnsKey,
    primary: SocketAddr,
    process_name: Option<String>,
    flow: Transport,
}

impl VideoFlow {
    fn current(&self, router: &Router) -> io::Result<()> {
        if !Arc::ptr_eq(
            &self.generation,
            &router.classification_cache.lock().unwrap(),
        ) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "network changed during video address selection",
            ));
        }
        Ok(())
    }

    fn context(
        &self,
    ) -> (
        Arc<crate::domestic::DohClient>,
        Arc<crate::family::Selector>,
        Instant,
    ) {
        let cache = self.generation.lock().unwrap();
        // A refresh or a zero TTL cannot grant a lifetime to an older address.
        let until = match cache.answers.get(&self.key) {
            Some(answer) if answer.ip == self.primary.ip() => answer.until,
            _ => Instant::now(),
        };
        (cache.client.clone(), cache.family.clone(), until)
    }

    fn allows(&self, router: &Router, ip: IpAddr) -> io::Result<bool> {
        self.current(router)?;
        let country = match &router.country_lookup {
            Some(lookup) => lookup(ip)?,
            None => None,
        };
        let candidate = RuleContext {
            domain: Some(&self.key.name),
            ip: Some(ip),
            process_name: self.process_name.as_deref(),
        };
        Ok(matches!(
            router
                .rules
                .decide(&candidate, Some(self.flow), country.as_deref(), false),
            Some(Decision::Action(RuleAction::Direct))
        ))
    }

    async fn udp(&self, router: &Router) -> io::Result<Option<SocketAddr>> {
        self.current(router)?;
        let (client, selector, until) = self.context();
        if self.primary.port() == 486 {
            selector.observe_edge(&self.key.name, self.primary, until);
            return Ok(None);
        }
        let verified = selector
            .select(&self.key.name, self.primary, until, &client, |ip| {
                self.allows(router, ip)
            })
            .await?;
        self.current(router)?;
        Ok(verified)
    }

    async fn tcp(&self, router: &Router) -> io::Result<BoxedStream> {
        self.current(router)?;
        let (client, selector, until) = self.context();
        let stream = selector
            .tcp
            .connect(&self.key.name, self.primary, until, &client, |ip| {
                self.allows(router, ip)
            })
            .await?;
        self.current(router)?;
        Ok(stream)
    }
}

pub enum RouteResult {
    Connected {
        action: RuleAction,
        stream: BoxedStream,
        app: Option<String>,
    },
    Reject,
}

fn socket_peer(target: &TargetAddr, listener: Option<SocketAddr>) -> Option<SocketAddr> {
    match (listener, target) {
        (Some(local), _) => Some(local),
        (None, TargetAddr::Ip(addr)) => Some(*addr),
        (None, TargetAddr::Domain(..)) => None,
    }
}

impl Router {
    pub fn warp_underlay(&self, name: &str, existing: Option<&serde_json::Value>) -> io::Result<crate::warp::ProbePath> {
        if let (Some(node), Some(keys)) = (existing, self.warp_keys.get(name)) {
            let secret = node["private-key"].as_str().ok_or_else(|| io::Error::other("缺少 WARP 私钥"))?;
            let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(crate::warp::key(secret)?));
            if keys.contains(public.as_bytes()) {
                return Err(io::Error::other("当前代理路径使用了这个 WARP 节点，请先切换到其他节点"));
            }
        }
        let id = self.warp_paths.get(name).ok_or_else(|| io::Error::other("当前节点没有代理路径"))?;
        Ok(crate::warp::ProbePath { id: id.clone(), dialer: self.outbounds[name].clone() })
    }
    pub fn new(rules: RuleSet, outbounds: HashMap<String, Dialer>) -> Self {
        Self {
            warp_paths: HashMap::new(),
            warp_keys: HashMap::new(),
            traffic: Default::default(),
            block_stun: false,
            classification_proxy: None,
            classification_cache: Default::default(),
            adaptive: Default::default(),
            rules,
            outbounds,
            fake_ip_pool: None,
            process_resolver: None,
            country_lookup: None,
        }
    }
    pub async fn dial_tcp(
        &self,
        src: SocketAddr,
        target: &TargetAddr,
        sniffed_host: Option<&str>,
    ) -> io::Result<RouteResult> {
        self.dial(src, target, sniffed_host, None).await
    }
    pub async fn probe_http_204(
        &self,
        host: &str,
        port: u16,
        budget: std::time::Duration,
    ) -> io::Result<i64> {
        if tokio::runtime::Handle::try_current().is_err() {
            static FALLBACK_RT: std::sync::OnceLock<io::Result<tokio::runtime::Runtime>> =
                std::sync::OnceLock::new();
            let rt = FALLBACK_RT
                .get_or_init(|| {
                    tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()
                })
                .as_ref()
                .map_err(|e| io::Error::other(e.to_string()))?;
            let router = Arc::new(self.clone_for_probe());
            let host = host.to_owned();
            return rt
                .spawn(async move { router.probe_http_204_inner(&host, port, budget).await })
                .await
                .map_err(|e| io::Error::other(format!("probe task join error: {e}")))?;
        }
        self.probe_http_204_inner(host, port, budget).await
    }

    fn clone_for_probe(&self) -> Self {
        Self {
            warp_paths: self.warp_paths.clone(),
            warp_keys: self.warp_keys.clone(),
            traffic: self.traffic.clone(),
            block_stun: self.block_stun,
            classification_proxy: self.classification_proxy.clone(),
            classification_cache: self.classification_cache.clone(),
            adaptive: self.adaptive.clone(),
            rules: self.rules.clone(),
            outbounds: self.outbounds.clone(),
            fake_ip_pool: self.fake_ip_pool.clone(),
            process_resolver: self.process_resolver.clone(),
            country_lookup: self.country_lookup.clone(),
        }
    }

    async fn probe_http_204_inner(
        &self,
        host: &str,
        port: u16,
        budget: std::time::Duration,
    ) -> io::Result<i64> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let t0 = std::time::Instant::now();
        let src = SocketAddr::from(([127, 0, 0, 1], 0));
        let target = TargetAddr::domain(host, port);
        let mut stream = match tokio::time::timeout(budget, self.dial_tcp(src, &target, None))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))??
        {
            RouteResult::Connected { stream, .. } => stream,
            RouteResult::Reject => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "rejected by rules",
                ))
            }
        };
        let req =
            format!("GET /generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        tokio::time::timeout(budget, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))??;
        tokio::time::timeout(budget, stream.flush())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "flush timeout"))??;
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let mut response = tokio::io::BufReader::new(stream.take(1024));
        tokio::time::timeout(budget, response.read_line(&mut line))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "response timeout"))??;
        let mut fields = line.split_ascii_whitespace();
        if !line.ends_with("\r\n")
            || !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1"))
            || fields.next() != Some("204")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected HTTP 204 from latency target",
            ));
        }
        Ok(t0.elapsed().as_millis() as i64)
    }
    pub(crate) async fn dial(
        &self,
        src: SocketAddr,
        target: &TargetAddr,
        sniffed_host: Option<&str>,
        listener: Option<SocketAddr>,
    ) -> io::Result<RouteResult> {
        self.dial_inner(src, target, sniffed_host, listener, false)
            .await
    }
    pub(crate) async fn dial_metered(
        &self,
        src: SocketAddr,
        target: &TargetAddr,
        sniffed_host: Option<&str>,
        listener: Option<SocketAddr>,
    ) -> io::Result<RouteResult> {
        self.dial_inner(src, target, sniffed_host, listener, true)
            .await
    }
    async fn dial_inner(
        &self,
        src: SocketAddr,
        target: &TargetAddr,
        sniffed_host: Option<&str>,
        listener: Option<SocketAddr>,
        metered: bool,
    ) -> io::Result<RouteResult> {
        let Route {
            action,
            target: destination,
            app,
            tcp_video,
        } = self
            .route(src, target, sniffed_host, listener, None, metered)
            .await?;
        if metered {
            if let RuleAction::Proxy(tag) = action {
                if let Some(ticket) = self.adaptive.pin(tag)? {
                    let result = ticket.dialer.dial_tcp(&destination).await;
                    self.adaptive.outcome(&ticket, &result);
                    return Ok(RouteResult::Connected {
                        action: RuleAction::Proxy(ticket.label()),
                        stream: result?,
                        app,
                    });
                }
            }
        }
        let outbound: &dyn OutboundDialer = match action {
            RuleAction::Reject => return Ok(RouteResult::Reject),
            RuleAction::Direct => &DirectDialer,
            RuleAction::Proxy(tag) => self
                .outbounds
                .get(tag)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, format!("unknown outbound {tag}"))
                })?
                .as_ref(),
        };
        let stream = match tcp_video {
            Some(plan) => plan.tcp(self).await?,
            None => outbound.dial_tcp(&destination).await?,
        };
        Ok(RouteResult::Connected {
            action: action.clone(),
            stream,
            app,
        })
    }
    /// Retire the entire pool. In-flight replies can only publish to their own generation.
    pub fn reset_dns(&self) {
        *self.classification_cache.lock().unwrap() = Default::default();
    }

    pub fn dns_report(&self) -> serde_json::Value {
        let pool = self.classification_cache.lock().unwrap().clone();
        let cache = pool.lock().unwrap();
        let mut report = cache.client.report();
        report["hits"] = cache.hits.into();
        report["quic"] = cache.family.report();
        report["videoTcp"] = cache.family.tcp.report();
        report["rawUdp"] = cache.raw_udp.into();
        report["protectedUdp"] = cache.protected_udp.into();
        report["originOverflow"] = cache.origin_overflow.into();
        report["refreshes"] = cache.refreshes.into();
        report["enabled"] = self.classification_proxy.is_some().into();
        report
    }

    async fn resolve_flight(
        flight: PendingLookup,
        publish: oneshot::Sender<DnsResult>,
        proxy: Dialer,
        delay: Duration,
    ) -> io::Result<IpAddr> {
        let client = flight.cache.lock().unwrap().client.clone();
        let result = tokio::time::timeout(
            Duration::from_secs(12),
            client.resolve(proxy.as_ref(), &flight.key.name, delay, flight.key.direct),
        )
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::TimedOut, e))
        .and_then(|answer| answer);
        // A failed lookup also completes the flight. Only cancellation can
        // transfer ownership to a waiter. Never cache an upstream error.
        let (ip, ttl) = match result {
            Ok(answer) => answer,
            Err(err) => {
                let err = Arc::new(err);
                publish
                    .send(Err(err.clone()))
                    .expect("pending DNS receiver");
                return Err(io::Error::new(err.kind(), err));
            }
        };
        let mut state = flight.cache.lock().unwrap();
        let cache = &mut state.answers;
        let now = Instant::now();
        if cache.len() >= 4096 {
            cache.retain(|_, entry| entry.until > now);
        }
        if ttl > 0 && cache.len() < 4096 {
            let life = Duration::from_secs(ttl.into());
            cache.insert(
                flight.key.clone(),
                Answer {
                    ip,
                    until: now + life,
                    refresh: now + life - (life / 5).min(Duration::from_secs(15)),
                    hits: 0,
                },
            );
        }
        publish.send(Ok(ip)).expect("pending DNS receiver");
        Ok(ip)
    }

    async fn cached_address(
        &self,
        key: DnsKey,
        port: u16,
        proxy: &Dialer,
    ) -> io::Result<SocketAddr> {
        let pool = self.classification_cache.lock().unwrap().clone();
        let delay = self.adaptive.dns_delay();
        let (publish, stale_soon) = loop {
            let waiter = {
                let mut cache = pool.lock().unwrap();
                let now = Instant::now();
                let hit = cache
                    .answers
                    .get_mut(&key)
                    .filter(|a| a.until > now)
                    .map(|a| {
                        a.hits = a.hits.saturating_add(1);
                        (a.ip, a.hits >= 3 && now >= a.refresh)
                    });
                if let Some((ip, refresh)) = hit {
                    cache.hits += 1;
                    if !refresh || cache.pending.contains_key(&key) {
                        return Ok(SocketAddr::new(ip, port));
                    }
                    // At most one speculative refresh per TTL, even if the resolver fails.
                    let entry = cache.answers.get_mut(&key).unwrap();
                    entry.refresh = entry.until;
                    cache.refreshes += 1;
                }
                match cache.pending.entry(key.clone()) {
                    Entry::Occupied(entry) => entry.get().clone(),
                    Entry::Vacant(entry) => {
                        let (sender, receiver) = oneshot::channel();
                        entry.insert(receiver.shared());
                        break (sender, hit.map(|h| h.0));
                    }
                }
            };
            if let Ok(answer) = waiter.await {
                return answer
                    .map(|ip| SocketAddr::new(ip, port))
                    .map_err(|err| io::Error::new(err.kind(), err));
            }
        };
        let flight = PendingLookup { cache: pool, key };
        let query = Self::resolve_flight(flight, publish, proxy.clone(), delay);
        if let Some(ip) = stale_soon {
            tokio::spawn(query);
            return Ok(SocketAddr::new(ip, port));
        }
        Ok(SocketAddr::new(query.await?, port))
    }

    async fn classify_address(&self, name: &str, port: u16) -> io::Result<SocketAddr> {
        if let Some(proxy) = &self.classification_proxy {
            return self
                .cached_address(DnsKey::new(name, false), port, proxy)
                .await;
        }
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            crate::dialer::resolve_endpoint((name, port)),
        )
        .await
        .map_err(io::Error::other)??
        .next()
        .ok_or_else(|| io::Error::other(format!("no address for domestic classification: {name}")))
    }
    pub(crate) async fn route(
        &self,
        src: SocketAddr,
        target: &TargetAddr,
        sniffed_host: Option<&str>,
        listener: Option<SocketAddr>,
        datagram: Option<&[u8]>,
        metered: bool,
    ) -> io::Result<Route<'_>> {
        let is_udp = datagram.is_some();
        if self.block_stun && is_udp && matches!(target.port(), 3478 | 5349 | 19302..=19309) {
            return Ok(Route::rejected(target));
        }
        let ip = match target {
            TargetAddr::Ip(a) => Some(a.ip()),
            _ => None,
        };
        let dst = socket_peer(target, listener);
        let real_ip = ip.filter(|i| !self.fake_ip_pool.as_ref().is_some_and(|p| p.is_fake_ip(*i)));
        let needs_origin =
            listener.is_none() && real_ip.is_some() && (is_udp || sniffed_host.is_some());
        let need_owner = self.rules.needs_process_name()
            || (metered && (self.traffic.enabled() || needs_origin));
        let process_name = match (&self.process_resolver, dst) {
            (Some(resolver), Some(dst)) if need_owner => {
                #[cfg(windows)]
                {
                    resolver.try_resolve_for_rules(src, dst, is_udp, &|name| {
                        self.rules.needs_process_path(name)
                    })?
                }
                #[cfg(not(windows))]
                {
                    resolver.try_resolve(src, dst, is_udp)?
                }
            }
            _ => None,
        };
        let host = match target {
            TargetAddr::Domain(host, _) => Some(host.clone()),
            TargetAddr::Ip(addr) => match &self.fake_ip_pool {
                Some(pool) if pool.is_fake_ip(addr.ip()) => {
                    Some(pool.lookup(addr.ip()).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("unassigned Fake-IP {addr}"),
                        )
                    })?)
                }
                _ => sniffed_host.map(str::to_owned),
            },
        };
        let mut ctx = RuleContext {
            domain: host.as_deref(),
            ip: real_ip,
            process_name: process_name.as_deref(),
        };
        let transport = Transport {
            src,
            port: target.port(),
            udp: is_udp,
        };
        let flow = Some(transport);
        let country = match (real_ip, &self.country_lookup) {
            (Some(ip), Some(lookup)) => lookup(ip.to_canonical())?,
            _ => None,
        };
        let mut selected = self.rules.decide(&ctx, flow, country.as_deref(), true);
        let video_transport = match (datagram, target.port()) {
            (None, 443 | 4483) => true,
            (Some(data), 443 | 486) => crate::family::initial(data),
            _ => false,
        };
        let video = match (real_ip, &host) {
            (None, Some(name)) if video_transport && self.classification_proxy.is_some() => {
                let key = DnsKey::new(name, true);
                crate::domestic::video_origin(&key.name)
                    .then(|| (key, self.classification_cache.lock().unwrap().clone()))
            }
            _ => None,
        };
        let mut direct_addr = None;
        if let Some(Decision::Resolve { domestic }) = selected {
            let name = host.as_deref().expect("only domain rules request DNS");
            match self.classify_address(name, target.port()).await {
                Ok(addr) => {
                    ctx.ip = Some(addr.ip());
                    direct_addr = Some(addr);
                    selected = self.rules.decide(&ctx, flow, None, false);
                }
                Err(err) if domestic => {
                    // Preserve the existing proxy-only policy on failed CN classification.
                    eprintln!("domestic classification failed for {name}: {err}");
                    selected = self.rules.decide(&ctx, flow, None, false);
                    if matches!(selected, Some(Decision::Action(RuleAction::Direct))) {
                        return Ok(Route::rejected(target));
                    }
                }
                Err(err) => return Err(err),
            }
        }
        let Some(Decision::Action(mut action)) = selected else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no matching rule for {target}"),
            ));
        };
        if is_udp && host.is_none() {
            let pool = self.classification_cache.lock().unwrap().clone();
            pool.lock().unwrap().raw_udp += 1;
        }
        if let (Some(ip), Some(owner), None) = (real_ip, process_name.as_deref(), listener) {
            let key = (
                src.ip(),
                SocketAddr::new(ip, target.port()),
                owner.to_owned(),
            );
            let pool = self.classification_cache.lock().unwrap().clone();
            let mut cache = pool.lock().unwrap();
            if is_udp && host.is_none() && matches!(action, RuleAction::Direct) {
                if let Some(name) = cache.origin(&key) {
                    let inferred = RuleContext {
                        domain: Some(name),
                        ..ctx
                    };
                    // A raw address is shared by many origins. Only tighten a DIRECT
                    // decision, never bypass a proxy or redirect the actual datagram.
                    if let Some(Decision::Action(
                        guard @ (RuleAction::Proxy(_) | RuleAction::Reject),
                    )) = self
                        .rules
                        .decide(&inferred, flow, country.as_deref(), false)
                    {
                        action = guard;
                        cache.protected_udp += 1;
                    }
                }
            } else if let (false, Some(name)) = (is_udp, sniffed_host) {
                cache.observe_origin(key, name);
            }
        }
        // Site and app rules can select DIRECT before the GEOIP rule. Resolve
        // once over direct DoH and pin the same address for either transport.
        if let (RuleAction::Direct, None, None, Some(name), Some(proxy)) = (
            action,
            direct_addr,
            real_ip,
            &host,
            &self.classification_proxy,
        ) {
            direct_addr = Some(
                self.cached_address(DnsKey::new(name, true), target.port(), proxy)
                    .await?,
            );
        }
        let mut tcp_video = None;
        if let (RuleAction::Direct, Some(primary), Some((key, generation))) =
            (action, direct_addr, video)
        {
            if crate::family::public(primary.ip()) {
                let plan = VideoFlow {
                    generation,
                    key,
                    primary,
                    process_name: process_name.clone(),
                    flow: transport,
                };
                if is_udp {
                    if let Some(verified) = plan.udp(self).await? {
                        direct_addr = Some(verified);
                    }
                } else {
                    tcp_video = Some(Box::new(plan));
                }
            }
        }
        // Use the same owner for rules and traffic, but never expose a full
        // executable path in the traffic ledger.
        #[cfg(windows)]
        let process_name = process_name.map(|name| match name.rsplit_once(['/', '\\']) {
            Some((_, base)) => base.to_owned(),
            None => name,
        });
        Ok(Route {
            action,
            target: match (direct_addr, host) {
                (Some(addr), _) if matches!(action, RuleAction::Direct) => TargetAddr::Ip(addr),
                // Transparent TUN traffic keeps the address chosen by the app.
                // The explicit mixed listener uses the requested TLS/HTTP host.
                (_, Some(_))
                    if listener.is_none()
                        && real_ip.is_some()
                        && matches!(action, RuleAction::Direct) =>
                {
                    target.clone()
                }
                (_, Some(h)) => TargetAddr::Domain(h, target.port()),
                (_, None) => target.clone(),
            },
            app: process_name,
            tcp_video,
        })
    }
}

#[cfg(test)]
mod domestic_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn origin_hints_are_app_specific_ambiguous_names_cannot_bypass_an_exit() {
        struct Owner;
        impl ProcessResolver for Owner {
            fn try_resolve(
                &self,
                src: SocketAddr,
                _dst: SocketAddr,
                _udp: bool,
            ) -> io::Result<Option<String>> {
                Ok(Some(if src.port() == 18001 {
                    "browser".into()
                } else {
                    "player".into()
                }))
            }
        }
        let set = RuleSet::from_lines(&[
            "DOMAIN,forced.test,chain",
            "DOMAIN,rejected.test,REJECT",
            "DOMAIN,open.test,DIRECT",
            "IP-CIDR,192.0.2.0/24,DIRECT",
            "MATCH,chain",
        ])
        .unwrap();
        let mut r = Router::new(set, HashMap::new());
        r.process_resolver = Some(Arc::new(Owner));
        assert!(!r.traffic.enabled());
        let app = "10.0.1.2:18001".parse().unwrap();
        let other = "10.0.1.2:18002".parse().unwrap();
        let target = TargetAddr::Ip("192.0.2.15:443".parse().unwrap());
        r.route(app, &target, Some("forced.test"), None, None, true)
            .await
            .unwrap();
        assert_eq!(
            r.route(other, &target, None, None, Some(&[]), true)
                .await
                .unwrap()
                .action,
            &RuleAction::Direct
        );
        let Route {
            action,
            target: endpoint,
            ..
        } = r
            .route(app, &target, None, None, Some(&[]), true)
            .await
            .unwrap();
        assert_eq!(action, &RuleAction::Proxy("chain".into()));
        assert_eq!(endpoint, target);
        assert_eq!(r.dns_report()["rawUdp"], 2);
        assert_eq!(r.dns_report()["protectedUdp"], 1);
        let diffport = TargetAddr::Ip("192.0.2.15:486".parse().unwrap());
        assert_eq!(
            r.route(app, &diffport, None, None, Some(&[]), true)
                .await
                .unwrap()
                .action,
            &RuleAction::Direct
        );
        r.route(app, &target, Some("open.test"), None, None, true)
            .await
            .unwrap();
        assert_eq!(
            r.route(app, &target, None, None, Some(&[]), true)
                .await
                .unwrap()
                .action,
            &RuleAction::Direct
        );
        r.reset_dns();
        r.route(app, &target, Some("rejected.test"), None, None, true)
            .await
            .unwrap();
        assert_eq!(
            r.route(app, &target, None, None, Some(&[]), true)
                .await
                .unwrap()
                .action,
            &RuleAction::Reject
        );
        r.reset_dns();
        assert_eq!(
            r.route(app, &target, None, None, Some(&[]), true)
                .await
                .unwrap()
                .action,
            &RuleAction::Direct
        );
        let external = TargetAddr::Ip("203.0.113.7:443".parse().unwrap());
        r.route(app, &external, Some("open.test"), None, None, true)
            .await
            .unwrap();
        assert!(matches!(
            r.route(app, &external, None, None, Some(&[]), true)
                .await
                .unwrap()
                .action,
            RuleAction::Proxy(_)
        ));
    }

    #[tokio::test]
    async fn a_direct_ip_stays_pinned_in_tun_but_an_explicit_proxy_uses_the_sniffed_origin() {
        let router = Router::new(
            RuleSet::from_lines(&["DOMAIN,fixture.test,DIRECT", "MATCH,REJECT"]).unwrap(),
            HashMap::new(),
        );
        let src = "10.0.0.2:45000".parse().unwrap();
        let target = TargetAddr::Ip("192.0.2.99:443".parse().unwrap());
        let tunnel = router
            .route(src, &target, Some("fixture.test"), None, None, true)
            .await
            .unwrap();
        assert_eq!(tunnel.target, target);
        let listener = "127.0.0.1:7890".parse().unwrap();
        let mixed = router
            .route(
                src,
                &target,
                Some("fixture.test"),
                Some(listener),
                None,
                true,
            )
            .await
            .unwrap();
        assert_eq!(mixed.target, TargetAddr::domain("fixture.test", 443));
    }

    #[tokio::test]
    async fn refused_fake_ip_and_proxy_on_the_same_socket_have_distinct_diagnostics() {
        use crate::tun::TunnelHealth;
        // Reserve an ephemeral port without listening, so no external service is contacted.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = socket.local_addr().unwrap();
        let pool = Arc::new(FakeIpPool::default());
        let name = "local-service.test";
        let direct = TargetAddr::Ip((pool.allocate(name), peer.port()).into());
        let proxied = TargetAddr::domain("through-chain.test", 443);
        let rules = RuleSet::from_clash_lines(
            &[
                "DOMAIN,through-chain.test,chain",
                "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
                "GEOIP,CN,DIRECT",
                "MATCH,chain",
            ],
            crate::domestic::Ranges::new(&["192.0.2.0/24".into()]).unwrap(),
        )
        .unwrap();
        // The second hop shares its setup result across flows. A failed SOCKS
        // control socket must retain its OS code and role through that pool.
        let chain = build_dialer(&NodeSpec::Chain(vec![
            NodeSpec::Socks5(TargetAddr::Ip(peer), None),
            NodeSpec::Hysteria2(Hysteria2Config {
                server: TargetAddr::domain("second-hop.test", 443),
                password: "fixture".into(),
                sni: None,
                insecure: false,
                keepalive: true,
                up_mbps: 0,
                down_mbps: 0,
                obfs_salamander: None,
                hop_ports: vec![],
            }),
        ]))
        .unwrap();
        let mut router = Router::new(rules, HashMap::from([("chain".into(), chain)]));
        router.fake_ip_pool = Some(pool);
        router.classification_proxy = Some(Arc::new(crate::proxy_group::Reject));
        let cache = router.classification_cache.lock().unwrap().clone();
        cache.lock().unwrap().answers.insert(
            DnsKey::new(name, false),
            Answer {
                ip: peer.ip(),
                until: Instant::now() + Duration::from_secs(60),
                refresh: Instant::now() + Duration::from_secs(45),
                hits: 0,
            },
        );
        let src = "198.18.0.1:44001".parse().unwrap();
        let (local, proxy, concurrent) = tokio::join!(
            router.dial_metered(src, &direct, None, None),
            router.dial_metered(src, &proxied, None, None),
            router.dial_metered(src, &proxied, None, None),
        );
        let health = TunnelHealth::default();
        for result in [local, proxy, concurrent] {
            let Err(error) = result else {
                panic!("unexpected connection")
            };
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
            health.remote_error(&error);
        }
        let report = health.report();
        assert_eq!(report["refusedConnections"], 3);
        assert_eq!(report["localRefusedConnections"], 1);
        assert_eq!(report["proxyRefusedConnections"], 2);
        assert_eq!(report["proxyConnectFailures"], 2);
        assert_eq!(report["remoteRefusedConnections"], 0);
        assert_eq!(report["events"][0]["code"], "proxy_refused");
        assert_eq!(report["events"][1]["code"], "local_refused");
        for event in report["events"].as_array().unwrap() {
            let os = event["os"].as_i64().unwrap() as i32;
            assert_eq!(
                io::Error::from_raw_os_error(os).kind(),
                io::ErrorKind::ConnectionRefused
            );
        }
        let replay = health.replay();
        assert_eq!(replay["captures"].as_array().unwrap().len(), 1);
        assert_eq!(replay["captures"][0]["cause"], "proxy");
        assert_eq!(replay["captures"][0]["confidence"], "high");
    }

    #[tokio::test]
    async fn clash_cidrs_resolve_the_real_destination_and_honor_no_resolve_for_both_transports() {
        let src = "10.0.0.4:42000".parse().unwrap();
        let pool = Arc::new(FakeIpPool::default());
        let name = "only-in-fixture.test";
        let target = TargetAddr::Ip((pool.allocate(name), 443).into());
        for (line, expected, hits) in [
            ("IP-CIDR,192.0.2.0/24,REJECT", RuleAction::Reject, 2),
            (
                "IP-CIDR,192.0.2.0/24,REJECT,no-resolve",
                RuleAction::Proxy("proxy".into()),
                0,
            ),
        ] {
            let rules = RuleSet::from_clash_lines(
                &[
                    "IP-CIDR,198.18.0.0/15,DIRECT,no-resolve",
                    line,
                    "MATCH,proxy",
                ],
                Default::default(),
            )
            .unwrap();
            let mut router = Router::new(rules, HashMap::new());
            router.fake_ip_pool = Some(pool.clone());
            router.classification_proxy = Some(Arc::new(crate::proxy_group::Reject));
            let cache = router.classification_cache.lock().unwrap().clone();
            cache.lock().unwrap().answers.insert(
                DnsKey::new(name, false),
                Answer {
                    ip: "192.0.2.2".parse().unwrap(),
                    until: Instant::now() + Duration::from_secs(60),
                    refresh: Instant::now() + Duration::from_secs(45),
                    hits: 0,
                },
            );
            for datagram in [None, Some(&[][..])] {
                let route = router
                    .route(src, &target, None, None, datagram, true)
                    .await
                    .unwrap();
                assert_eq!(*route.action, expected);
            }
            assert_eq!(router.dns_report()["hits"], hits);
            assert_eq!(router.dns_report()["queries"], 0);
        }
    }

    #[tokio::test]
    async fn protocol_specific_rules_run_before_address_classification() {
        let rules = RuleSet::from_lines(&[
            "AND,((NETWORK,UDP),(DOMAIN-SUFFIX,example.test),(DST-PORT,443)),REJECT",
            "AND,((NETWORK,TCP),(DOMAIN-SUFFIX,example.test)),tcp",
            "IP-CIDR,192.0.2.0/24,REJECT,no-resolve",
            "MATCH,chain",
        ])
        .unwrap();
        let mut router = Router::new(rules, HashMap::new());
        let pool = Arc::new(FakeIpPool::default());
        let ip = pool.allocate("app.example.test");
        router.fake_ip_pool = Some(pool);
        router.classification_proxy = Some(Arc::new(crate::proxy_group::Reject));
        for (udp, port, expected) in [
            (true, 443, RuleAction::Reject),
            (false, 443, RuleAction::Proxy("tcp".into())),
            (true, 486, RuleAction::Proxy("chain".into())),
        ] {
            let target = TargetAddr::Ip((ip, port).into());
            assert_eq!(
                router
                    .route(
                        "10.0.0.2:4444".parse().unwrap(),
                        &target,
                        None,
                        None,
                        udp.then_some(&[][..]),
                        false
                    )
                    .await
                    .unwrap()
                    .action,
                &expected
            );
        }
        assert_eq!(router.dns_report()["queries"], 0);
    }

    #[tokio::test]
    async fn tcp_video_is_domain_only_checks_candidate_rules_and_retires_on_network_change() {
        let name = "video.bilivideo.com";
        let rules = RuleSet::from_clash_lines(
            &[
                "DOMAIN,private.bilivideo.com,proxy",
                "DOMAIN,blocked.bilivideo.cn,REJECT",
                "IP-CIDR6,2606:4700::/32,REJECT,no-resolve",
                "IP-CIDR6,2001:4860::/32,policy,no-resolve",
                "DOMAIN-SUFFIX,bilivideo.com,DIRECT",
                "MATCH,DIRECT",
            ],
            Default::default(),
        )
        .unwrap();
        let mut router = Router::new(rules, HashMap::new());
        let pool = Arc::new(FakeIpPool::default());
        router.fake_ip_pool = Some(pool.clone());
        router.classification_proxy = Some(Arc::new(crate::proxy_group::Reject));
        let cache = router.classification_cache.lock().unwrap().clone();
        for (host, ip) in [
            (name, "1.1.1.1"),
            ("other.test", "1.1.1.1"),
            ("lan.bilivideo.com", "10.0.0.3"),
        ] {
            cache.lock().unwrap().answers.insert(
                DnsKey::new(host, true),
                Answer {
                    ip: ip.parse().unwrap(),
                    until: Instant::now() + Duration::from_secs(90),
                    refresh: Instant::now() + Duration::from_secs(70),
                    hits: 0,
                },
            );
        }
        let src = "10.1.0.3:4001".parse().unwrap();
        for (host, port, expected) in [
            (
                "private.bilivideo.com",
                443,
                RuleAction::Proxy("proxy".into()),
            ),
            ("blocked.bilivideo.cn", 4483, RuleAction::Reject),
            ("other.test", 443, RuleAction::Direct),
            ("lan.bilivideo.com", 4483, RuleAction::Direct),
            (name, 486, RuleAction::Direct),
            (name, 80, RuleAction::Direct),
        ] {
            let target = TargetAddr::domain(host, port);
            let route = router
                .route(src, &target, None, None, None, true)
                .await
                .unwrap();
            assert_eq!(*route.action, expected);
            assert!(route.tcp_video.is_none());
        }
        let raw = TargetAddr::Ip("1.1.1.1:443".parse().unwrap());
        let route = router
            .route(src, &raw, Some(name), None, None, true)
            .await
            .unwrap();
        assert!(route.tcp_video.is_none());
        assert_eq!(route.target, raw);
        let target = TargetAddr::Ip((pool.allocate(name), 4483).into());
        let route = router
            .route(src, &target, None, None, None, true)
            .await
            .unwrap();
        let plan = route.tcp_video.unwrap();
        assert_eq!(plan.primary, "1.1.1.1:4483".parse().unwrap());
        assert!(!plan
            .allows(&router, "2606:4700:4700::1111".parse().unwrap())
            .unwrap());
        assert!(!plan
            .allows(&router, "2001:4860:4860::8888".parse().unwrap())
            .unwrap());
        assert!(plan
            .allows(&router, "2400:3200::1".parse().unwrap())
            .unwrap());
        let domain = TargetAddr::domain(name, 443);
        let mixed = router
            .route(
                src,
                &domain,
                None,
                Some("127.0.0.1:7890".parse().unwrap()),
                None,
                true,
            )
            .await
            .unwrap();
        assert_eq!(mixed.tcp_video.unwrap().primary.port(), 443);
        assert_eq!(router.dns_report()["videoTcp"]["aaaaQueries"], 0);
        router.network_changed();
        assert_eq!(
            plan.current(&router).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(router.dns_report()["videoTcp"]["ipv6"], 0);
    }

    #[tokio::test]
    async fn video_routes_share_direct_dns_and_respect_overrides() {
        let mut lines = vec![
            "DOMAIN,blocked.edge.mountaintoys.cn,REJECT".to_owned(),
            "DOMAIN,manual.bilivideo.cn,manual".to_owned(),
        ];
        lines.extend(crate::domestic::direct_rules());
        lines.push("MATCH,chain".into());
        let rules = RuleSet::from_clash_lines(
            &lines.iter().map(String::as_str).collect::<Vec<_>>(),
            crate::domestic::Ranges::new(&["192.0.2.0/24".into()]).unwrap(),
        )
        .unwrap();
        let mut router = Router::new(rules, HashMap::new());
        let pool = Arc::new(FakeIpPool::default());
        router.fake_ip_pool = Some(pool.clone());
        router.classification_proxy = Some(Arc::new(crate::proxy_group::Reject));
        router.block_stun = true;
        let src = "10.0.0.2:41234".parse().unwrap();
        let cache = router.classification_cache.lock().unwrap().clone();
        for name in [
            "cdn.edge.mountaintoys.cn",
            "xy.mcdn.bilivideo.cn",
            "upos.bilivideo.com",
        ] {
            let key = DnsKey::new(name, true);
            assert_eq!(
                key,
                DnsKey::new(&format!("{}.", name.to_uppercase()), false)
            );
            cache.lock().unwrap().answers.insert(
                key,
                Answer {
                    ip: "192.0.2.34".parse().unwrap(),
                    until: Instant::now() + Duration::from_secs(60),
                    refresh: Instant::now() + Duration::from_secs(45),
                    hits: 0,
                },
            );
            let fake = pool.allocate(name);
            for (port, udp) in [(4483, false), (486, true)] {
                let target = TargetAddr::Ip(SocketAddr::new(fake.into(), port));
                let Route {
                    action,
                    target: addr,
                    ..
                } = router
                    .route(src, &target, None, None, udp.then_some(&[][..]), false)
                    .await
                    .unwrap();
                assert_eq!(*action, RuleAction::Direct);
                assert_eq!(
                    addr,
                    TargetAddr::Ip(SocketAddr::from(([192, 0, 2, 34], port)))
                );
            }
        }
        assert_eq!(router.dns_report()["hits"], 6);
        assert_ne!(
            DnsKey::new("outside.test", true),
            DnsKey::new("outside.test", false)
        );
        for (name, port, expected) in [
            ("blocked.edge.mountaintoys.cn", 486, RuleAction::Reject),
            (
                "manual.bilivideo.cn",
                486,
                RuleAction::Proxy("manual".into()),
            ),
            ("cdn.edge.mountaintoys.cn", 3478, RuleAction::Reject),
            ("cdn.edge.mountaintoys.cn", 19302, RuleAction::Reject),
            ("notbilivideo.com", 486, RuleAction::Proxy("chain".into())),
            (
                "edge.mountaintoys.cn.example",
                486,
                RuleAction::Proxy("chain".into()),
            ),
        ] {
            let target = TargetAddr::Ip(SocketAddr::new(pool.allocate(name).into(), port));
            let Route { action, .. } = router
                .route(src, &target, None, None, Some(&[]), false)
                .await
                .unwrap();
            assert_eq!(*action, expected);
        }
    }

    #[tokio::test]
    async fn udp_classifier_keeps_foreign_names_on_proxy_and_shares_tcp_answer() {
        let (server, client) = crate::domestic::tests::MockDoh::new().await;
        let rules = RuleSet::from_clash_lines(
            &["GEOIP,CN,DIRECT", "MATCH,chain"],
            crate::domestic::Ranges::new(&["192.0.2.0/24".into()]).unwrap(),
        )
        .unwrap();
        let mut router = Router::new(rules, HashMap::new());
        router.classification_proxy = Some(server.clone());
        router
            .classification_cache
            .lock()
            .unwrap()
            .lock()
            .unwrap()
            .client = Arc::new(client);
        let src = "10.0.0.2:41234".parse().unwrap();
        let queries = [
            ("local.test", 1, Some("192.0.2.2")),
            ("foreign.test", 1, Some("203.0.113.1")),
        ];
        let run = async {
            for name in ["local.test", "foreign.test"] {
                for (port, udp) in [(486, true), (443, false)] {
                    let target = TargetAddr::domain(name, port);
                    let Route {
                        action,
                        target: addr,
                        ..
                    } = router
                        .route(src, &target, None, None, udp.then_some(&[][..]), false)
                        .await
                        .unwrap();
                    if name == "local.test" {
                        assert_eq!(*action, RuleAction::Direct);
                        assert_eq!(
                            addr,
                            TargetAddr::Ip(SocketAddr::from(([192, 0, 2, 2], port)))
                        );
                    } else {
                        assert_eq!(*action, RuleAction::Proxy("chain".into()));
                        assert_eq!(addr, target);
                    }
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server.serve(&queries), run);
        })
        .await
        .unwrap();
        server.assert_connections(1);
        assert_eq!(router.dns_report()["queries"], 2);
        assert_eq!(router.dns_report()["hits"], 2);
    }

    #[tokio::test]
    async fn failed_doh_classification_preserves_proxy_domain_and_never_falls_back_to_direct() {
        for (last_rule, expected) in [
            ("MATCH,SmartVPN", RuleAction::Proxy("SmartVPN".into())),
            ("MATCH,REJECT", RuleAction::Reject),
            ("MATCH,DIRECT", RuleAction::Reject),
        ] {
            let rules = RuleSet::from_clash_lines(
                &["GEOIP,CN,DIRECT", last_rule],
                crate::domestic::Ranges::new(&["192.0.2.0/24".into()]).unwrap(),
            )
            .unwrap();
            let mut router = Router::new(rules, HashMap::new());
            router.classification_proxy = Some(Arc::new(crate::proxy_group::Reject));
            let target = TargetAddr::domain("overseas.test", 443);
            let src = SocketAddr::from(([127, 0, 0, 1], 4321));
            for udp in [false, true] {
                let Route {
                    action,
                    target: dest,
                    ..
                } = router
                    .route(src, &target, None, None, udp.then_some(&[][..]), false)
                    .await
                    .unwrap();
                assert_eq!(action, &expected);
                assert_eq!(dest, target);
            }
        }
    }

    #[tokio::test]
    async fn concurrent_classification_shares_one_normalized_doh_request() {
        let (server, client) = crate::domestic::tests::MockDoh::new().await;
        let mut router = Router::new(
            RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            HashMap::new(),
        );
        router.classification_proxy = Some(server.clone());
        router
            .classification_cache
            .lock()
            .unwrap()
            .lock()
            .unwrap()
            .client = Arc::new(client);
        let probe = router.clone_for_probe();
        let queries = [("video.test", 1, Some("192.0.2.3"))];
        tokio::time::timeout(Duration::from_secs(5), async {
            let clients = async {
                let (a, b, c) = tokio::join!(
                    router.classify_address("VIDEO.test.", 80),
                    probe.classify_address("video.test", 443),
                    router.classify_address("Video.Test", 8080),
                );
                for (result, port) in [(a, 80), (b, 443), (c, 8080)] {
                    assert_eq!(result.unwrap(), SocketAddr::from(([192, 0, 2, 3], port)));
                }
                assert_eq!(
                    router.classify_address("VIDEO.TEST", 8443).await.unwrap(),
                    SocketAddr::from(([192, 0, 2, 3], 8443))
                );
            };
            tokio::join!(server.serve(&queries), clients);
        })
        .await
        .unwrap();
        server.assert_connections(1);
    }

    #[tokio::test]
    async fn popular_answer_refreshes_once_and_old_flight_cannot_repopulate_new_network() {
        let (server, client) = crate::domestic::tests::MockDoh::new().await;
        let mut router = Router::new(
            RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            HashMap::new(),
        );
        router.classification_proxy = Some(server.clone());
        let old = router.classification_cache.lock().unwrap().clone();
        let cold: IpAddr = "192.0.2.1".parse().unwrap();
        {
            let mut cache = old.lock().unwrap();
            cache.client = Arc::new(client);
            cache.answers.insert(
                DnsKey::new("hot.test", false),
                Answer {
                    ip: cold,
                    until: Instant::now() + Duration::from_secs(8),
                    refresh: Instant::now(),
                    hits: 0,
                },
            );
        }
        // The server has not replied. All callers must still get a valid cached answer.
        for _ in 0..2 {
            assert_eq!(
                router.classify_address("hot.test", 443).await.unwrap().ip(),
                cold
            );
        }
        assert_eq!(router.dns_report()["refreshes"], 0);
        for _ in 0..10 {
            assert_eq!(
                router
                    .classify_address("HOT.test.", 443)
                    .await
                    .unwrap()
                    .ip(),
                cold
            );
        }
        assert_eq!(router.dns_report()["refreshes"], 1);
        assert_eq!(router.dns_report()["hits"], 12);
        router.network_changed();
        let new = router.classification_cache.lock().unwrap().clone();
        assert!(!Arc::ptr_eq(&old, &new));
        tokio::time::timeout(Duration::from_secs(5), async {
            server.serve(&[("hot.test", 1, Some("192.0.2.5"))]).await;
            while !old.lock().unwrap().pending.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            old.lock().unwrap().answers[&DnsKey::new("hot.test", false)]
                .ip
                .to_string(),
            "192.0.2.5"
        );
        assert!(new.lock().unwrap().answers.is_empty());
        assert_eq!(router.dns_report()["queries"], 0);
        server.assert_connections(1);
    }

    #[tokio::test]
    async fn cancelled_classification_wakes_waiter_and_dial_errors_are_not_cached() {
        use crate::dialer::BoxFuture;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct BlockFirstDial(AtomicUsize, tokio::sync::Notify);
        impl OutboundDialer for BlockFirstDial {
            fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
                Box::pin(async {
                    let attempt = self.0.fetch_add(1, Ordering::Relaxed);
                    if attempt == 0 {
                        std::future::pending::<()>().await;
                    } else if attempt == 1 {
                        self.1.notified().await;
                    }
                    Err(io::Error::other(format!("dial {attempt} failed")))
                })
            }
        }

        let outbound = Arc::new(BlockFirstDial(
            AtomicUsize::new(0),
            tokio::sync::Notify::new(),
        ));
        let mut router = Router::new(
            RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            HashMap::new(),
        );
        router.classification_proxy = Some(outbound.clone());
        let mut leader = Box::pin(router.classify_address("video.test", 443));
        let mut waiter = Box::pin(router.classify_address("VIDEO.TEST.", 80));
        let mut concurrent = Box::pin(router.classify_address("video.test", 486));
        assert!(futures_util::poll!(&mut leader).is_pending());
        assert!(futures_util::poll!(&mut waiter).is_pending());
        assert_eq!(outbound.0.load(Ordering::Relaxed), 1);
        drop(leader);
        assert!(futures_util::poll!(&mut waiter).is_pending());
        assert!(futures_util::poll!(&mut concurrent).is_pending());
        outbound.1.notify_one();
        let err = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.to_string(), "dial 1 failed");
        assert_eq!(concurrent.await.unwrap_err().to_string(), "dial 1 failed");
        assert_eq!(outbound.0.load(Ordering::Relaxed), 3);
        let err = router
            .classify_address("video.test", 443)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "dial 3 failed"); // Both upstreams failed on the previous lookup.
        assert!(router
            .classification_cache
            .lock()
            .unwrap()
            .lock()
            .unwrap()
            .pending
            .is_empty());
    }

    #[tokio::test]
    async fn domestic_routing_preserves_precedence_and_pins_tcp_and_udp() {
        let mut rules = RuleSet::from_lines(&[
            "DOMAIN,blocked.invalid,REJECT",
            "GEOIP,CN,DIRECT",
            "MATCH,chain",
        ])
        .unwrap();
        rules.china = Arc::new(
            crate::domestic::Ranges::new(&[
                "127.0.0.0/8".into(),
                "::1/128".into(),
                "2001:db8::/126".into(),
            ])
            .unwrap(),
        );
        let mut router = Router::new(rules, HashMap::new());
        let pool = Arc::new(FakeIpPool::default());
        let fake = pool.allocate("localhost");
        router.fake_ip_pool = Some(pool);
        let src = "127.0.0.1:4321".parse().unwrap();
        for (ip, udp, expected) in [
            ("127.0.0.1", true, RuleAction::Direct),
            ("192.0.2.1", true, RuleAction::Proxy("chain".into())),
            ("2001:db8::3", false, RuleAction::Direct),
            ("2001:db8::3", true, RuleAction::Direct),
            ("2001:db8::4", true, RuleAction::Proxy("chain".into())),
            ("2001:db8::4", false, RuleAction::Proxy("chain".into())),
        ] {
            let target = TargetAddr::Ip(SocketAddr::new(ip.parse().unwrap(), 80));
            assert_eq!(
                router
                    .route(src, &target, None, None, udp.then_some(&[][..]), false)
                    .await
                    .unwrap()
                    .action,
                &expected
            );
        }
        let target = TargetAddr::Ip(SocketAddr::new(fake.into(), 80));
        for udp in [false, true] {
            let Route {
                action,
                target: dest,
                ..
            } = router
                .route(src, &target, None, None, udp.then_some(&[][..]), false)
                .await
                .unwrap();
            assert_eq!(action, &RuleAction::Direct);
            assert!(matches!(dest,TargetAddr::Ip(addr) if addr.ip().is_loopback()));
        }
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TargetAddr::Ip(server.local_addr().unwrap());
        assert_eq!(
            router
                .route(src, &target, Some("blocked.invalid"), None, None, false)
                .await
                .unwrap()
                .action,
            &RuleAction::Reject
        );
        let RouteResult::Connected {
            action, mut stream, ..
        } = router
            .dial_tcp(src, &target, Some("unresolvable.invalid"))
            .await
            .unwrap()
        else {
            panic!("expected direct connection")
        };
        assert_eq!(action, RuleAction::Direct);
        stream.write_all(b"domestic").await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        let mut received = [0; 8];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"domestic");
    }
}
