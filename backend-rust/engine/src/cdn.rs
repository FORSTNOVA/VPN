//! Compare Cloudflare HTTPS ingress addresses using the selected proxy's actual transport.
use crate::{
    hop_trace::{explicit_path, resolve_path},
    probe_latency_pair,
    warp::{measure_download, DownloadTarget, DOWNLOAD_BYTES},
};
use futures_util::{stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io,
    net::IpAddr,
};

// Published Cloudflare ingress networks: https://www.cloudflare.com/ips/
const V4: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
];
const V6: &[&str] = &[
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

fn in_cloudflare(ip: IpAddr, ipv6: bool) -> bool {
    let ranges = if ipv6 { V6 } else { V4 };
    ranges
        .iter()
        .any(|cidr| cidr.parse::<ipnet::IpNet>().unwrap().contains(&ip))
}

#[derive(Deserialize)]
pub struct IngressProbe {
    ip: IpAddr,
    port: u16,
}

impl IngressProbe {
    pub fn run_blocking(self) -> io::Result<Value> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(self.run())
    }

    pub async fn run(self) -> io::Result<Value> {
        let address = std::net::SocketAddr::new(self.ip, self.port);
        if !in_cloudflare(address.ip(), address.is_ipv6())
            || !matches!(address.port(), 80 | 443 | 2052 | 2053 | 2082 | 2083
                | 2086 | 2087 | 2095 | 2096 | 8080 | 8443 | 8880)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                "目标需要是 Cloudflare 官方网段及支持端口"));
        }
        use crate::dialer::{DirectDialer, OutboundDialer, TargetAddr};
        let started = std::time::Instant::now();
        Ok(match tokio::time::timeout(std::time::Duration::from_secs(3),
                DirectDialer.dial_tcp(&TargetAddr::Ip(address))).await {
            Ok(Ok(_)) => json!({"ok": true, "latency": started.elapsed().as_millis().max(1)}),
            Ok(Err(error)) => json!({"ok": false, "latency": -1, "error": error.to_string()}),
            Err(error) => json!({"ok": false, "latency": -1, "error": error.to_string()}),
        })
    }
}

fn advertised_candidates(answers: impl IntoIterator<Item = IpAddr>, ipv6: bool) -> Vec<String> {
    let mut seen = HashSet::new();
    answers.into_iter()
        .filter(|ip| in_cloudflare(*ip, ipv6) && seen.insert(*ip))
        .map(|ip| ip.to_string())
        .collect()
}

struct CandidatePool {
    ips: Vec<String>,
    existing: HashSet<String>,
    domains: BTreeMap<String, Vec<String>>,
    dns_errors: BTreeMap<String, String>,
}

async fn resolve_ingress(host: &str) -> io::Result<Vec<IpAddr>> {
    let addresses = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        tokio::net::lookup_host((host, 443)),
    ).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "系统 DNS 查询超时"))??;
    Ok(addresses.map(|address| address.ip()).collect())
}

fn merge_candidates(
    ipv6: bool, primary: &[&str], published: &[String], baseline: Option<IpAddr>,
    answers: &BTreeMap<String, io::Result<Vec<IpAddr>>>,
) -> io::Result<CandidatePool> {
    let mut existing = HashSet::new();
    let mut domains: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut dns_errors = BTreeMap::new();
    let eligible = |ip: IpAddr| Some(ip) != baseline && in_cloudflare(ip, ipv6);
    for ip in published.iter().filter_map(|host| host.parse::<IpAddr>().ok()).filter(|ip| eligible(*ip)) {
        existing.insert(ip.to_string());
    }
    let published_hosts: HashSet<_> = published.iter().map(String::as_str).collect();
    for (host, result) in answers {
        match result {
            Ok(ips) => {
                for ip in advertised_candidates(ips.iter().copied().filter(|ip| Some(*ip) != baseline), ipv6) {
                    if primary.contains(&host.as_str()) { existing.insert(ip.clone()); }
                    if published_hosts.contains(host.as_str()) { domains.entry(ip).or_default().push(host.to_owned()); }
                }
            }
            Err(e) => { dns_errors.insert(host.to_owned(), e.to_string()); }
        }
    }
    let ips: BTreeSet<_> = existing.iter().chain(domains.keys()).cloned().collect();
    if ips.is_empty() {
        let family = if ipv6 { "IPv6" } else { "IPv4" };
        let details = dns_errors.iter().map(|(host, e)| format!("{host}：{e}")).collect::<Vec<_>>().join("，");
        return Err(io::Error::other(format!("没有独立于原入口的 Cloudflare {family} 地址。{details}")));
    }
    Ok(CandidatePool { ips: ips.into_iter().collect(), existing, domains, dns_errors })
}

async fn candidates(ipv6: bool, primary: &[&str], published: &[String], baseline: Option<IpAddr>) -> io::Result<CandidatePool> {
    let hosts: BTreeSet<String> = primary.iter().copied().chain(
        published.iter().map(String::as_str).filter(|s| s.parse::<IpAddr>().is_err())
    ).map(str::to_owned).collect();
    let answers = stream::iter(hosts).map(|host| async move {
        let answer = resolve_ingress(&host).await;
        (host, answer)
    }).buffer_unordered(4).collect::<BTreeMap<_, _>>().await;
    merge_candidates(ipv6, primary, published, baseline, &answers)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    name: String,
    prefix: Vec<String>,
    sessions: HashMap<String, String>,
    ipv6: bool,
    #[serde(rename = "downloadLimit")]
    download_limit: usize,
    #[serde(skip)]
    panel_addresses: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelProbe {
    pub uri: String,
    pub ipv6: bool,
    pub addresses: Vec<String>,
    #[serde(rename = "downloadLimit")]
    download_limit: usize,
}

impl PanelProbe {
    pub const NAME: &'static str = "CFNext";
    pub fn probe(&self) -> Probe {
        Probe {
            name: Self::NAME.to_owned(),
            prefix: Vec::new(),
            sessions: HashMap::new(),
            ipv6: self.ipv6,
            download_limit: self.download_limit,
            panel_addresses: Some(self.addresses.clone()),
        }
    }
}

fn prepare_ingress(node: &mut Value) -> io::Result<String> {
    if node["network"] != "ws"
        || (node["tls"] != true && node["type"] != "trojan")
        || !matches!(node["type"].as_str(), Some("vless" | "vmess" | "trojan"))
        || !node["reality-opts"].is_null()
    {
        return Err(io::Error::other("CDN 入口需要 WebSocket + TLS 节点"));
    }
    let server = node["server"]
        .as_str()
        .ok_or_else(|| io::Error::other("缺少节点主机"))?
        .to_owned();
    let sni = node["sni"]
        .as_str()
        .or(node["servername"].as_str())
        .unwrap_or(&server).to_owned();
    if sni.is_empty() || sni.parse::<IpAddr>().is_ok() {
        return Err(io::Error::other("请先设置可验证的 TLS 域名"));
    }
    if node["sni"].is_null() && node["servername"].is_null() {
        node["sni"] = json!(server);
    }
    if !node["ws-opts"]["headers"]
        .as_object()
        .is_some_and(|h| h.keys().any(|k| k.eq_ignore_ascii_case("host")))
    {
        node["ws-opts"]["headers"]["Host"] = json!(server);
    }
    node["skip-cert-verify"] = json!(false);
    Ok(sni)
}

fn fingerprint(path: &[Value]) -> String {
    format!("{:x}", Sha256::digest(serde_json::to_vec(path).unwrap()))
}

impl Probe {
    fn path(&self, catalog: &[Value]) -> io::Result<Vec<Value>> {
        let names: HashSet<_> = self.prefix.iter().chain([&self.name]).collect();
        if self.prefix.len() >= 8
            || names.len() != self.prefix.len() + 1
            || !self.sessions.keys().all(|n| names.contains(n))
        {
            return Err(io::Error::other("前置路径重复、过长或含无关会话设置"));
        }
        resolve_path(catalog, &self.prefix, &self.name)
    }

    pub fn run_blocking(&self, catalog: &[Value]) -> io::Result<Value> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(self.run(catalog))
    }

    pub async fn run(&self, catalog: &[Value]) -> io::Result<Value> {
        let path = self.path(catalog)?;
        let node = path.last().unwrap();
        let port = node["port"]
            .as_u64()
            .ok_or_else(|| io::Error::other("缺少节点端口"))?;
        let mut pinned = node.clone();
        let sni = prepare_ingress(&mut pinned)?;
        let baseline = node["server"].as_str().unwrap().parse::<IpAddr>().ok();
        let pool = match &self.panel_addresses {
            Some(addresses) => candidates(self.ipv6, &[&sni], addresses, baseline).await?,
            None => candidates(self.ipv6, &["www.cloudflare.com", "cdnjs.cloudflare.com",
                "speed.cloudflare.com", "developers.cloudflare.com"], &[], baseline).await?,
        };
        let candidate_total = pool.ips.len();
        let mut trials = Vec::new();
        for ip in std::iter::once(None).chain(pool.ips.into_iter().map(Some)) {
            let mut nodes = path.clone();
            if let Some(ip) = ip.as_deref() {
                let last = nodes.last_mut().unwrap();
                *last = pinned.clone();
                last["server"] = json!(ip);
            }
            let dialer = explicit_path(nodes, &self.sessions)?;
            trials.push(async move {
                let timed =
                    probe_latency_pair(&dialer, crate::CDN_LATENCY_URL, 7500)
                        .await;
                (ip, dialer, timed)
            });
        }
        let latency = stream::iter(trials)
            .buffer_unordered(3)
            .collect::<Vec<_>>()
            .await;
        let mut errors = Vec::new();
        let mut shortlisted = Vec::new();
        for (ip, dialer, timed) in latency {
            match timed {
                Ok((ms, _)) => shortlisted.push((ip, dialer, ms)),
                Err(e) => errors.push(json!({"ip":ip,"error":format!("延迟检测 · {}：{e}", e.stage)})),
            }
        }
        shortlisted.sort_by(|a, b| a.2.cmp(&b.2).then(a.0.cmp(&b.0)));
        let candidate_connected = shortlisted.iter().filter(|(ip, _, _)| ip.is_some()).count();
        let mut ranked = Vec::new();
        let mut latency_only = Vec::new();
        let mut count = 0;
        for (ip, dialer, ms) in shortlisted {
            if ip.is_some() {
                if self.download_limit != 0 && count == self.download_limit {
                    latency_only.push(json!({"ip": ip, "ms": ms}));
                    continue;
                }
                count += 1;
            }
            match measure_download(dialer.as_ref(), DownloadTarget::Ovh).await {
                Ok(elapsed) => ranked.push((
                    DOWNLOAD_BYTES as f64 * 8.0 / 1e6 / elapsed.as_secs_f64(),
                    json!({"ip":ip,"ms":ms}),
                )),
                Err(e) => errors.push(json!({"ip":ip,"ms":ms,"error":format!("下载检测 · proof.ovh.net：{e}")})),
            }
        }
        ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
        let mut rows: Vec<_> = ranked
            .into_iter()
            .map(|(mbps, mut row)| {
                row["mbps"] = json!(mbps);
                row
            })
            .collect();
        for row in rows.iter_mut().chain(&mut latency_only).chain(&mut errors) {
            if let Some(ip) = row["ip"].as_str() {
                if let Some(hosts) = pool.domains.get(ip) {
                    let added = !pool.existing.contains(ip);
                    row["domainOnly"] = json!(added);
                    row["domains"] = json!(hosts);
                }
            }
        }
        Ok(json!({
            "dnsErrors": pool.dns_errors, "rows": rows, "latencyOnly": latency_only, "errors": errors, "port": port, "fingerprint": fingerprint(&path),
            "candidateTotal": candidate_total, "candidateConnected": candidate_connected,
            "candidateDownloads": count
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Save {
    probe: Probe,
    ip: String,
    fingerprint: String,
}

impl Save {
    pub fn node(&self, catalog: &[Value]) -> io::Result<Value> {
        let mut path = self.probe.path(catalog)?;
        if fingerprint(&path) != self.fingerprint {
            return Err(io::Error::other("测速后节点配置已变化，请重新测速"));
        }
        let ip: IpAddr = self.ip.parse().map_err(io::Error::other)?;
        if !in_cloudflare(ip, self.probe.ipv6) {
            return Err(io::Error::other("无效的 CDN 候选入口"));
        }
        let mut node = path.pop().unwrap();
        prepare_ingress(&mut node)?;
        node["server"] = json!(ip.to_string());
        let via = if self.probe.prefix.is_empty() {
            "单跳".to_owned()
        } else {
            self.probe.prefix.join(" → ")
        };
        node["name"] = json!(format!("{} · CDN {}（{}）", self.probe.name, self.ip, via));
        Ok(node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_use_only_distinct_advertised_addresses_from_the_selected_family() {
        let answers = ["192.0.2.1", "104.16.0.8", "2606:4700::1", "104.16.0.8", "104.16.0.7"];
        let ips = answers.map(|s| s.parse::<IpAddr>().unwrap());
        assert_eq!(advertised_candidates(ips, false), ["104.16.0.8", "104.16.0.7"]);
        assert_eq!(advertised_candidates(ips, true), ["2606:4700::1"]);
        let many = (1..=12).map(|i| std::net::Ipv4Addr::new(104, 16, 0, i).into());
        assert_eq!(advertised_candidates(many, false).len(), 12);
    }

    #[test]
    fn domain_answers_merge_with_literals_and_keep_dns_failures_separate() {
        let ips = |s: &[&str]| Ok(s.iter().map(|ip| ip.parse().unwrap()).collect());
        let answers = BTreeMap::from([
            ("panel.example".to_owned(), ips(&["104.16.0.1", "104.16.0.2"])),
            ("a.example".to_owned(), ips(&["104.16.0.2", "104.16.0.3", "104.16.0.4", "104.16.0.4", "192.0.2.1", "2606:4700::1"])),
            ("b.example".to_owned(), ips(&["104.16.0.4"])),
            ("bad.example".to_owned(), Err(io::Error::other("DNS failure"))),
        ]);
        let published = ["104.16.0.3", "a.example", "b.example", "bad.example"].map(String::from);
        let pool = merge_candidates(false, &["panel.example"], &published, Some("104.16.0.1".parse().unwrap()), &answers).unwrap();
        assert_eq!(pool.ips, ["104.16.0.2", "104.16.0.3", "104.16.0.4"]);
        assert_eq!(pool.existing.len(), 2);
        assert!(!pool.existing.contains("104.16.0.4"));
        assert_eq!(pool.domains["104.16.0.4"], ["a.example", "b.example"]);
        assert_eq!(pool.dns_errors["bad.example"], "DNS failure");
    }

    #[test]
    fn saving_pins_only_the_measured_endpoint_and_detects_changes() {
        let nodes = vec![
            json!({"name":"jp"}),
            json!({"name":"cdn","network":"ws","tls":true,"type":"vless",
            "server":"origin.example","port":443,"servername":"tls.example","ws-opts":{"path":"/video","headers":{"host":"ws.example"}}}),
        ];
        let save = Save {
            probe: Probe {
                name: "cdn".into(),
                prefix: vec!["jp".into()],
                sessions: HashMap::new(),
                ipv6: false,
                download_limit: 3,
                panel_addresses: None,
            },
            ip: "104.16.0.1".into(),
            fingerprint: fingerprint(&nodes),
        };
        let saved = save.node(&nodes).unwrap();
        assert_eq!(saved["server"], "104.16.0.1");
        assert_eq!(saved["servername"], "tls.example");
        assert!(saved["sni"].is_null());
        assert_eq!(saved["ws-opts"], nodes[1]["ws-opts"]);
        let mut changed = nodes;
        changed[0]["server"] = json!("changed.example");
        assert!(save.node(&changed).is_err());
    }

    #[test]
    fn pinning_preserves_implicit_host_names_and_validates_tls() {
        let mut node = json!({"name":"cdn","network":"ws","type":"trojan","server":"edge.example","skip-cert-verify":true});
        prepare_ingress(&mut node).unwrap();
        assert_eq!(node["sni"], "edge.example");
        assert_eq!(node["ws-opts"]["headers"]["Host"], "edge.example");
        assert_eq!(node["skip-cert-verify"], false);
        node["network"] = json!("tcp");
        assert!(prepare_ingress(&mut node).is_err());
    }
}
