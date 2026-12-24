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
    rule::{RuleAction, RuleContext, RuleSet},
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

#[derive(Default)]
struct ClassificationCache {
    answers: HashMap<String, Answer>,
    hits: u64,
    refreshes: u64,
    client: Arc<crate::domestic::DohClient>,
    pending: HashMap<String, Shared<oneshot::Receiver<IpAddr>>>,
}

struct Answer {
    ip: IpAddr,
    until: Instant,
    refresh: Instant,
    hits: u32,
}

struct PendingLookup {
    cache: Arc<Mutex<ClassificationCache>>,
    name: String,
}

impl Drop for PendingLookup {
    fn drop(&mut self) {
        self.cache.lock().unwrap().pending.remove(&self.name);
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
        let (action, destination, app) = self
            .route(src, target, sniffed_host, listener, false, metered)
            .await?;
        if metered {
            if let RuleAction::Proxy(tag) = action {
                if let Some(ticket) = self.adaptive.pin(tag)? {
                    let result = ticket.dialer.dial_tcp(&destination).await;
                    self.adaptive.outcome(&ticket, result.is_ok());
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
        let stream = outbound.dial_tcp(&destination).await?;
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
        report["refreshes"] = cache.refreshes.into();
        report["enabled"] = self.classification_proxy.is_some().into();
        report
    }

    async fn resolve_flight(
        flight: PendingLookup,
        publish: oneshot::Sender<IpAddr>,
        proxy: Dialer,
        delay: Duration,
    ) -> io::Result<IpAddr> {
        let client = flight.cache.lock().unwrap().client.clone();
        let (ip, ttl) = tokio::time::timeout(
            Duration::from_secs(12),
            client.adaptive_address(proxy.as_ref(), &flight.name, delay),
        )
        .await
        .map_err(io::Error::other)??;
        let mut state = flight.cache.lock().unwrap();
        let cache = &mut state.answers;
        let now = Instant::now();
        if cache.len() >= 4096 {
            cache.retain(|_, entry| entry.until > now);
        }
        if ttl > 0 && cache.len() < 4096 {
            let life = Duration::from_secs(ttl.into());
            cache.insert(
                flight.name.clone(),
                Answer {
                    ip,
                    until: now + life,
                    refresh: now + life - (life / 5).min(Duration::from_secs(15)),
                    hits: 0,
                },
            );
        }
        let _ = publish.send(ip);
        Ok(ip)
    }

    async fn classify_address(&self, name: &str, port: u16) -> io::Result<SocketAddr> {
        if let Some(proxy) = &self.classification_proxy {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            let pool = self.classification_cache.lock().unwrap().clone();
            let delay = self.adaptive.dns_delay();
            let (publish, stale_soon) = loop {
                let waiter = {
                    let mut cache = pool.lock().unwrap();
                    let now = Instant::now();
                    let hit = cache
                        .answers
                        .get_mut(&name)
                        .filter(|a| a.until > now)
                        .map(|a| {
                            a.hits = a.hits.saturating_add(1);
                            (a.ip, a.hits >= 3 && now >= a.refresh)
                        });
                    if let Some((ip, refresh)) = hit {
                        cache.hits += 1;
                        if !refresh || cache.pending.contains_key(&name) {
                            return Ok(SocketAddr::new(ip, port));
                        }
                        // At most one speculative refresh per TTL, even if the resolver fails.
                        let entry = cache.answers.get_mut(&name).unwrap();
                        entry.refresh = entry.until;
                        cache.refreshes += 1;
                    }
                    match cache.pending.entry(name.clone()) {
                        Entry::Occupied(entry) => entry.get().clone(),
                        Entry::Vacant(entry) => {
                            let (sender, receiver) = oneshot::channel();
                            entry.insert(receiver.shared());
                            break (sender, hit.map(|h| h.0));
                        }
                    }
                };
                if let Ok(ip) = waiter.await {
                    return Ok(SocketAddr::new(ip, port));
                }
            };
            let flight = PendingLookup { cache: pool, name };
            let query = Self::resolve_flight(flight, publish, proxy.clone(), delay);
            if let Some(ip) = stale_soon {
                tokio::spawn(query);
                return Ok(SocketAddr::new(ip, port));
            }
            return Ok(SocketAddr::new(query.await?, port));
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
        is_udp: bool,
        metered: bool,
    ) -> io::Result<(&RuleAction, TargetAddr, Option<String>)> {
        if self.block_stun && is_udp && matches!(target.port(), 3478 | 5349 | 19302..=19309) {
            return Ok((&RuleAction::Reject, target.clone(), None));
        }
        let ip = match target {
            TargetAddr::Ip(a) => Some(a.ip()),
            _ => None,
        };
        let dst = socket_peer(target, listener);
        let need_owner = self.rules.needs_process_name() || (metered && self.traffic.enabled());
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
        let real_ip = ip.filter(|i| !self.fake_ip_pool.as_ref().is_some_and(|p| p.is_fake_ip(*i)));
        let ctx = RuleContext {
            domain: host.as_deref(),
            ip: real_ip,
            process_name: process_name.as_deref(),
        };
        let candidate = !is_udp
            && !self.rules.china.is_empty()
            && real_ip.map_or(host.is_some(), |ip| self.rules.china.contains(ip));
        let country = match (real_ip, &self.country_lookup) {
            (Some(ip), Some(lookup)) => lookup(ip.to_canonical())?,
            _ => None,
        };
        let mut selected = self.rules.match_rule(&ctx, candidate, country.as_deref());
        let mut direct_addr = None;
        if let Some((crate::rule::Rule::China, _)) = selected {
            let addr = match real_ip {
                Some(ip) => Ok(SocketAddr::new(ip, target.port())),
                None => {
                    let host = host.as_deref().expect("domain classification candidate");
                    self.classify_address(host, target.port()).await.inspect_err(|err| {
                        eprintln!("domestic classification failed for {host}, falling back to non-China rules: {err}");
                    })
                }
            };
            match addr {
                Ok(addr) if self.rules.china.contains(addr.ip()) => direct_addr = Some(addr),
                other => {
                    selected = self.rules.match_rule(&ctx, false, country.as_deref());
                    if other.is_err() && matches!(selected, Some((_, RuleAction::Direct))) {
                        return Ok((&RuleAction::Reject, target.clone(), None));
                    }
                }
            }
        }
        let action = selected.map(|(_, a)| a).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no matching rule for {target}"),
            )
        })?;
        // Use the same owner for rules and traffic, but never expose a full
        // executable path in the traffic ledger.
        #[cfg(windows)]
        let process_name = process_name.map(|name| match name.rsplit_once(['/', '\\']) {
            Some((_, base)) => base.to_owned(),
            None => name,
        });
        Ok((
            action,
            match (direct_addr, host) {
                (Some(addr), _) if matches!(action, RuleAction::Direct) => TargetAddr::Ip(addr),
                (_, Some(h)) => TargetAddr::Domain(h, target.port()),
                (_, None) => target.clone(),
            },
            process_name,
        ))
    }
}

#[cfg(test)]
mod domestic_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
            let (action, dest, _) = router
                .route(src, &target, None, None, false, false)
                .await
                .unwrap();
            assert_eq!(action, &expected);
            assert_eq!(dest, target);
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
                "hot.test".into(),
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
            old.lock().unwrap().answers["hot.test"].ip.to_string(),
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

        struct BlockFirstDial(AtomicUsize);
        impl OutboundDialer for BlockFirstDial {
            fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
                Box::pin(async {
                    let attempt = self.0.fetch_add(1, Ordering::Relaxed);
                    if attempt == 0 {
                        std::future::pending::<()>().await;
                    }
                    Err(io::Error::other(format!("dial {attempt} failed")))
                })
            }
        }

        let outbound = Arc::new(BlockFirstDial(AtomicUsize::new(0)));
        let mut router = Router::new(
            RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            HashMap::new(),
        );
        router.classification_proxy = Some(outbound.clone());
        let mut leader = Box::pin(router.classify_address("video.test", 443));
        let mut waiter = Box::pin(router.classify_address("VIDEO.TEST.", 80));
        assert!(futures_util::poll!(&mut leader).is_pending());
        assert!(futures_util::poll!(&mut waiter).is_pending());
        assert_eq!(outbound.0.load(Ordering::Relaxed), 1);
        drop(leader);
        let err = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.to_string(), "dial 1 failed");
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
    async fn domestic_routing_preserves_precedence_and_pins_direct_tcp() {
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
            ("127.0.0.1", true, RuleAction::Proxy("chain".into())),
            ("2001:db8::3", false, RuleAction::Direct),
            ("2001:db8::4", false, RuleAction::Proxy("chain".into())),
        ] {
            let target = TargetAddr::Ip(SocketAddr::new(ip.parse().unwrap(), 80));
            assert_eq!(
                router
                    .route(src, &target, None, None, udp, false)
                    .await
                    .unwrap()
                    .0,
                &expected
            );
        }
        let target = TargetAddr::Ip(SocketAddr::new(fake.into(), 80));
        let (action, dest, _) = router
            .route(src, &target, None, None, false, false)
            .await
            .unwrap();
        assert_eq!(action, &RuleAction::Direct);
        assert!(matches!(dest,TargetAddr::Ip(addr) if addr.ip().is_loopback()));
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TargetAddr::Ip(server.local_addr().unwrap());
        assert_eq!(
            router
                .route(src, &target, Some("blocked.invalid"), None, false, false)
                .await
                .unwrap()
                .0,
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
