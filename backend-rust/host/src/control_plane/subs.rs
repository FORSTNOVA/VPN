use super::state::{QuotaInfo, SavedSubscription};
use super::node_uri as node;
use hyper::http as http_uri;
use serde_yaml_ng as yaml_serde;
#[path = "../../../../shared/subscription_catalog.rs"]
mod catalog;
pub use catalog::{Catalog, OriginalNode};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{body::Bytes, Request};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use smartvpn_engine::{
    dialer::{BoxedStream, TargetAddr},
    router::{RouteResult, Router},
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConfig, RootCertStore},
    TlsConnector,
};

pub fn parse_userinfo_header(header: &str) -> Option<QuotaInfo> {
    let mut upload = 0_i64;
    let mut download = 0_i64;
    let mut total = 0_i64;
    let mut expire = 0_i64;
    let mut seen = false;
    for pair in header.split(';') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let Ok(val) = v.trim().parse::<i64>() else {
            continue;
        };
        seen = true;
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => upload = val,
            "download" => download = val,
            "total" => total = val,
            "expire" => expire = val,
            _ => {}
        }
    }
    seen.then_some(QuotaInfo {
        upload,
        download,
        total,
        expire,
    })
}

pub async fn fetch_subscription_text(
    url: &str,
    tunnel: Option<i64>,
) -> Result<(String, Option<QuotaInfo>), String> {
    let url = url.trim();
    let scheme = url.split_once("://").ok_or("missing source URI scheme")?.0;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        // Node URIs carry their own configuration and have no remote quota header.
        return Ok((url.to_owned(), None));
    }
    let router = tunnel
        .map(smartvpn_engine::ffi::tun_router)
        .transpose()
        .map_err(|e| format!("active subscription tunnel: {e}"))?;
    let (bytes, quota) = fetch_bytes(url, None, router.as_deref(), 16 << 20, false).await?;
    Ok((String::from_utf8_lossy(&bytes).into_owned(), quota))
}

pub(super) async fn fetch_https_list(
    url: &str,
    protect: Option<smartvpn_engine::dialer::SocketProtectHook>,
    limit: usize,
) -> Result<String, String> {
    let (bytes, _) = fetch_bytes(url, protect, None, limit, true).await?;
    String::from_utf8(bytes.to_vec()).map_err(|e| e.to_string())
}

async fn fetch_bytes(
    url: &str,
    protect: Option<smartvpn_engine::dialer::SocketProtectHook>,
    router: Option<&Router>,
    limit: usize,
    https_only: bool,
) -> Result<(Bytes, Option<QuotaInfo>), String> {
    let mut current = url.trim().to_owned();
    let mut last_user_info = None;
    for _hop in 0..6 {
        if https_only && !current.starts_with("https://") {
            return Err("list download requires HTTPS".into());
        }
        let (status, location, user_info, body_bytes) =
            fetch_once(&current, protect, router, limit).await?;
        if user_info.is_some() {
            last_user_info = user_info;
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = location {
                current = resolve_redirect(&current, &loc)?;
                continue;
            }
        }
        if !(200..300).contains(&status) {
            return Err(format!("HTTP {status}"));
        }
        return Ok((body_bytes, last_user_info));
    }
    Err("too many redirects".to_owned())
}

fn resolve_redirect(base: &str, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_owned());
    }
    let (scheme, rest) = base
        .split_once("://")
        .ok_or_else(|| "invalid redirect base URL".to_owned())?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if loc.starts_with('/') {
        Ok(format!("{scheme}://{authority}{loc}"))
    } else {
        Ok(format!("{scheme}://{authority}/{loc}"))
    }
}

async fn fetch_once(
    url: &str,
    protect: Option<smartvpn_engine::dialer::SocketProtectHook>,
    router: Option<&Router>,
    limit: usize,
) -> Result<(u16, Option<String>, Option<QuotaInfo>, Bytes), String> {
    let uri: hyper::Uri = url.trim().parse().map_err(|_| "invalid subscription URL")?;
    let tls = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err("invalid subscription URL scheme".into()),
    };
    let authority = uri.authority().ok_or("missing subscription host")?;
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = authority.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let ip = host.parse::<IpAddr>().ok();
    let req = Request::get(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header("Host", authority.as_str())
        .header("User-Agent", "clash-verge/v2.0.0")
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;
    let wrap_stream = |stream: BoxedStream| async move {
        if !tls {
            return Ok::<BoxedStream, String>(stream);
        }
        smartvpn_engine::transport::tls::ensure_crypto_provider();
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server =
            ServerName::try_from(host.to_owned()).map_err(|_| "invalid TLS server name")?;
        let tls = timeout(
            Duration::from_secs(6),
            TlsConnector::from(Arc::new(cfg)).connect(server, stream),
        )
        .await
        .map_err(|_| "TLS handshake timeout")?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
        Ok(Box::new(tls))
    };
    if let Some(router) = router.filter(|_| {
        !host.eq_ignore_ascii_case("localhost") && !ip.is_some_and(|addr| addr.is_loopback())
    }) {
        let target = match ip {
            Some(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
            None => TargetAddr::domain(host, port),
        };
        let route = timeout(
            Duration::from_secs(12),
            router.dial_tcp(([127, 0, 0, 1], 0).into(), &target, None),
        )
        .await
        .map_err(|_| "subscription tunnel connection timeout")?
        .map_err(|e| format!("subscription tunnel connection: {e}"))?;
        let RouteResult::Connected { stream, .. } = route else {
            return Err("subscription rejected by routing policy".into());
        };
        return send_http1(wrap_stream(stream).await?, req, limit).await;
    }

    let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS lookup failed: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("no address for host".to_owned());
    }
    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });

    let mut last_err = String::from("connect failed");
    for addr in addrs.into_iter().take(8) {
        let tcp_res = timeout(Duration::from_secs(3), async {
            let sock = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()
            } else {
                tokio::net::TcpSocket::new_v6()
            }
            .map_err(|e| e.to_string())?;
            #[cfg(unix)]
            if let Some(hook) = protect {
                use std::os::fd::AsRawFd;
                let rc = hook(sock.as_raw_fd());
                if rc <= 0 {
                    return Err(format!("protect socket failed: {rc}"));
                }
            }
            #[cfg(not(unix))]
            let _ = protect;
            sock.connect(addr).await.map_err(|e| e.to_string())
        })
        .await;
        let std_stream = match tcp_res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                last_err = e;
                continue;
            }
            Err(_) => {
                last_err = "connect timeout".to_owned();
                continue;
            }
        };

        match wrap_stream(Box::new(std_stream)).await {
            Ok(stream) => return send_http1(stream, req, limit).await,
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

async fn send_http1<S>(
    stream: S,
    req: Request<Empty<Bytes>>,
    limit: usize,
) -> Result<(u16, Option<String>, Option<QuotaInfo>, Bytes), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let res = timeout(Duration::from_secs(12), tx.send_request(req))
        .await
        .map_err(|_| "HTTP response timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    let status = res.status().as_u16();
    let location = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let user_info = res
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_userinfo_header);
    let body = Limited::new(res.into_body(), limit)
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, location, user_info, body))
}

pub fn parse_catalog(payload: &str) -> Result<Catalog, String> {
    parse(payload).map_err(|e| e.to_string())
}

pub(super) fn parse(payload: &str) -> anyhow::Result<Catalog> {
    const STRICT_RULES: bool = true;
    catalog::parse(payload, STRICT_RULES, |n| {
        let n = catalog::normalize_node(n)?;
        smartvpn_engine::config_bridge::validate_node(&n)?;
        Ok(n)
    })
}

pub fn active_rules(state: &super::state::PersistedState) -> impl Iterator<Item = &String> {
    state
        .subscriptions
        .iter()
        .filter(move |s| {
            if state.subscription_url == "__merged__" {
                s.enabled
            } else {
                s.active || (!s.url.is_empty() && s.url == state.subscription_url)
            }
        })
        .flat_map(|s| &s.rules)
}

pub fn applied_rule(settings: &super::state::PersistedState, source: &str) -> Option<String> {
    let parts: Vec<_> = source.split(',').map(str::trim).collect();
    let [kind @ ("DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "IP-CIDR" | "IP-CIDR6"), value, target, rest @ ..] =
        parts.as_slice()
    else {
        return None;
    };
    if !rest.is_empty() && rest != ["no-resolve"] {
        return None;
    }
    let action = match *target {
        "DIRECT"
            if !settings.domestic_web
                && (settings.dns_protection || settings.webrtc_protection) =>
        {
            return None
        }
        "DIRECT" => "DIRECT",
        "REJECT" | "REJECT-DROP" => "REJECT",
        "" => return None,
        _ => "SmartVPN",
    };
    let line = format!("{kind},{value},{action}");
    smartvpn_engine::rule::RuleSet::from_lines(&[&line])
        .ok()
        .map(|_| line)
}

pub fn parse_proxies_from_payload(payload: &str) -> Result<Vec<Value>, String> {
    Ok(parse_catalog(payload)?.proxies)
}

pub fn merge_enabled_subscriptions(subs: &[SavedSubscription]) -> Vec<Value> {
    merged_subscription_nodes(subs).map(|(name, _, proxy)| {
        let mut item = proxy.clone();
        item["name"] = json!(name);
        item
    }).collect()
}

pub(super) fn unique_node_name(
    seen: &mut std::collections::HashSet<String>,
    name: &str,
    label: &str,
) -> String {
    let name = name.trim();
    if !matches!(name, "" | "DIRECT" | "REJECT" | "SmartVPN" | "GLOBAL") && seen.insert(name.to_owned()) {
        return name.to_owned();
    }
    let label = label.trim();
    let base = if label.is_empty() {
        name.to_owned()
    } else {
        let labeled = format!("{name} ({label})").trim_start().to_owned();
        if seen.insert(labeled.clone()) {
            return labeled;
        }
        labeled
    };
    let mut n = 2;
    loop {
        let candidate = format!("{base} ({n})").trim_start().to_owned();
        if seen.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

pub(super) fn merged_subscription_nodes(
    subs: &[SavedSubscription],
) -> impl Iterator<Item = (String, &SavedSubscription, &Value)> {
    let mut seen = std::collections::HashSet::new();
    subs.iter().filter(|s| s.enabled)
        .flat_map(|sub| sub.raw_proxies.iter().map(move |proxy| (sub, proxy)))
        .filter_map(move |(sub, proxy)| {
            let name = proxy["name"].as_str()?;
            let unique = unique_node_name(&mut seen, &format!("{}{name}", sub.prefix), &sub.label);
            Some((unique, sub, proxy))
        })
}
#[cfg(test)]
mod rule_tests {
    use super::{applied_rule, parse_catalog};
    use crate::control_plane::state::PersistedState;

    #[tokio::test]
    async fn inline_node_source_needs_no_network() {
        let uri = "hy2://test@127.0.0.1:1?sni=test.invalid#fixture";
        let (text, quota) = super::fetch_subscription_text(uri, None).await.unwrap();
        let super::Catalog { proxies: nodes, rules, .. } = parse_catalog(&text).unwrap();
        assert!(quota.is_none() && rules.is_empty());
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["name"], "fixture");
        assert_eq!(nodes[0]["type"], "hysteria2");
        assert!(parse_catalog("vless://").is_err());
    }

    #[tokio::test]
    async fn remote_subscription_uses_tunnel_for_redirect_and_quota() {
        use smartvpn_engine::{
            dialer::{BoxFuture, BoxedStream, OutboundDialer, TargetAddr},
            router::Router,
            rule::RuleSet,
        };
        use std::{io, sync::Arc};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        struct Feed;
        impl OutboundDialer for Feed {
            fn dial_tcp<'a>(
                &'a self,
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<BoxedStream>> {
                Box::pin(async move {
                    let response = match target {
                        TargetAddr::Domain(host,80) if host == "feed.invalid" =>
                            "HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1:8443/list\r\nContent-Length: 0\r\n\r\n",
                        TargetAddr::Ip(addr) if *addr == "192.0.2.1:8443".parse().unwrap() =>
                            "HTTP/1.1 200 OK\r\nSubscription-Userinfo: total=9876\r\nContent-Length: 2\r\n\r\nok",
                        _ => panic!("unexpected destination {target}"),
                    };
                    let (client, server) = tokio::io::duplex(1024);
                    tokio::spawn(async move {
                        let mut server = BufReader::new(server);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            assert!(server.read_line(&mut line).await.unwrap() > 0);
                            if line == "\r\n" {
                                break;
                            }
                        }
                        server
                            .get_mut()
                            .write_all(response.as_bytes())
                            .await
                            .unwrap();
                    });
                    Ok(Box::new(client) as BoxedStream)
                })
            }
        }
        let router = Router::new(
            RuleSet::from_lines(&["MATCH,feed"]).unwrap(),
            [("feed".to_owned(), Arc::new(Feed) as Arc<dyn OutboundDialer>)].into(),
        );
        let (body, info) = super::fetch_bytes(
            "http://feed.invalid/start",
            None,
            Some(&router),
            1024,
            false,
        )
        .await
        .unwrap();
        assert_eq!(body.as_ref(), b"ok");
        assert_eq!(info.unwrap().total, 9876);
    }

    #[test]
    fn imports_mixed_clash_subscription_with_ss2022_at_position_five() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let password = format!("{}:{}", STANDARD.encode([1; 16]), STANDARD.encode([2; 16]));
        let mut yaml = String::from("proxies:\n");
        for i in 0..68 {
            let fields = match i {
                4..=34 => format!("type: ss, cipher: 2022-blake3-aes-128-gcm, password: '{password}'"),
                35..=37 => "type: hysteria2, password: fixture".into(),
                _ => "type: anytls, password: fixture".into(),
            };
            yaml.push_str(&format!("  - {{name: node-{i}, server: example.org, port: 443, {fields}}}\n"));
        }
        let full = parse_catalog(&yaml).unwrap();
        assert_eq!((full.proxies.len(), full.skipped), (68, 0));
        assert_eq!(full.proxies[4]["password"], password);
        yaml.push_str("  - {name: future, type: unknown, server: example.org, port: 443}\n");
        yaml.push_str("  - {name: bad, type: ss, cipher: unknown, password: x, server: example.org, port: 443}");
        let partial = parse_catalog(&yaml).unwrap();
        assert_eq!(partial.proxies, full.proxies);
        assert_eq!(partial.skipped, 2);
        assert!(parse_catalog("proxies: [").is_err());
    }

    #[test]
    fn validates_rule_list_and_applies_supported_policies() {
        let catalog = "proxies: [{name: example, type: socks5, server: localhost, port: 1080}]\n";
        let super::Catalog { rules, .. } = parse_catalog(&format!("{catalog}rules: ['DOMAIN,example.org,DIRECT', 'DOMAIN,blocked.example,REJECT', 'DOMAIN,proxy.example,Group']")).unwrap();
        assert!(parse_catalog(&format!("{catalog}rules: true")).is_err());
        assert!(parse_catalog(&format!("{catalog}rules: [null]")).is_err());
        let mixed = parse_catalog("trojan://test@example.org:443#one\ninvalid-link").unwrap();
        assert_eq!(mixed.proxies.len(), 1);
        assert_eq!(mixed.proxies[0]["name"], "one");
        assert_eq!(mixed.skipped, 1);
        assert_eq!(parse_catalog("unknown://example.org\ninvalid-link").err().unwrap(),
            "subscription contains no usable nodes");
        let mut settings = PersistedState::default();
        settings.domestic_web = false;
        settings.dns_protection = true;
        assert_eq!(applied_rule(&settings, &rules[0]), None);
        assert_eq!(
            applied_rule(&settings, &rules[1]).as_deref(),
            Some("DOMAIN,blocked.example,REJECT")
        );
        assert_eq!(
            applied_rule(&settings, &rules[2]).as_deref(),
            Some("DOMAIN,proxy.example,SmartVPN")
        );
        settings.domestic_web = true;
        assert_eq!(applied_rule(&settings, &rules[0]).as_ref(), Some(&rules[0]));
    }
}
