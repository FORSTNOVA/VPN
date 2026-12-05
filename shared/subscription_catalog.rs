use super::{http_uri, node, yaml_serde};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

#[derive(Default, Serialize, Deserialize)]
pub struct Catalog {
    pub proxies: Vec<Value>,
    pub rules: Vec<String>,
    #[serde(default)]
    pub rule_providers: BTreeMap<String, Value>,
    #[serde(default)]
    pub skipped: usize,
    #[serde(default)]
    pub applied_format: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub originals: BTreeMap<String, OriginalNode>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "format", content = "data", rename_all = "kebab-case")]
pub enum OriginalNode {
    Link(String),
    Base64(String),
    Clash(Value),
    ClashJson(Value),
    SingBox(Value),
}
const NOTICES: [&str; 7] = [
    "剩余流量",
    "过期时间",
    "官网",
    "通知",
    "到期",
    "公告",
    "永久网址",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_socks_list_round_trips_credentials_and_names() {
        let input =
            "# exports\n192.0.2.1:1080:al%ice:p@:/?%+\nbob:p@ss@[2001:db8::2]:65535#英国 London";
        let catalog = parse(input, true, normalize_node).unwrap();
        assert_eq!(catalog.proxies.len(), 2);
        for (node, (name, user, pass)) in catalog.proxies.iter().zip([
            ("192.0.2.1:1080", "al%ice", "p@:/?%+"),
            ("英国 London", "bob", "p@ss"),
        ]) {
            assert_eq!(node["name"], name);
            assert_eq!(node["username"], user);
            assert_eq!(node["password"], pass);
            let OriginalNode::Link(link) = &catalog.originals[name] else {
                panic!("expected URI")
            };
            assert_eq!(node::parse(link, None).unwrap(), *node);
        }
    }

    #[test]
    fn socks_uri_list_rejects_one_sided_authentication() {
        for line in ["socks5://alice@host:80", "socks://:pass@host:80"] {
            let text = format!("socks5://example.test:1080#First\n{line}");
            let error = parse(&text, true, normalize_node).err().unwrap();
            assert!(
                error.to_string().contains("同时提供用户名和密码"),
                "{error}"
            );
        }
    }

    #[test]
    fn static_socks_list_rejects_whole_source_on_invalid_line() {
        for bad in [
            "not a node",
            "host:x:u:p",
            "host:0:u:p",
            "host:65536:u:p",
            "host:80:user",
            "host:80::pass",
            "u:@host:80",
            "bad/host:80:u:p",
            "999.0.0.1:80:u:p",
        ] {
            let text = format!("first.example:1234:user:pass\n{bad}");
            let err = parse(&text, true, normalize_node).err().unwrap();
            assert!(err.to_string().contains("line 2"), "{err}");
        }
    }

    #[test]
    fn throne_warp_subscription_preserves_keys_addresses_and_peer_settings() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let key = STANDARD.encode([251; 32]);
        let encoded_key = key.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
        let uri = format!("wg://[2001:db8::5]:2408?private_key={key}&public_key={encoded_key}&local_address=10.0.0.2%2F32-fd00%3A%3A2%2F128&mtu=1280&reserved=1-2-255&persistent_keepalive_interval=30#WARP%20One");
        let list = format!("{uri}\ntrojan://fixture@example.org:443#Other");
        for input in [&list, &STANDARD.encode(&list)] {
            let catalog = parse(input, true, normalize_node).unwrap();
            assert_eq!(catalog.proxies.len(), 2);
            assert_eq!(catalog.proxies[0], json!({"type":"warp","name":"WARP One","server":"2001:db8::5","port":2408,"udp":true,
                "private-key":key,"public-key":key,"ip":"10.0.0.2","ipv6":"fd00::2","mtu":1280,"reserved-bits":[1,2,255],"persistent-keepalive":30}));
        }
        let minimal = uri.replace("&mtu=1280&reserved=1-2-255&persistent_keepalive_interval=30", "");
        let defaults = node::parse(&minimal, None).unwrap();
        assert_eq!(defaults["mtu"], 1420);
        assert_eq!(defaults["persistent-keepalive"], 0);
        assert_eq!(defaults["reserved-bits"], json!([0,0,0]));
        for invalid in [
            uri.replace("1-2-255", "1-2-256"), uri.replace(&key, "bad"),
            uri.replace("10.0.0.2%2F32-", ""), uri.replace("&mtu=1280", "&mtu=1280&mtu=1400"),
            uri.replace("&mtu=1280", "&enable_amnezia=true"), uri.replace("mtu=1280", "mtu=0"),
        ] {
            assert!(node::parse(&invalid, None).is_err());
        }
    }

    #[test]
    fn clash_singbox_and_encoded_links_produce_the_same_endpoint() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let uri = "trojan://secret@example.org:443#fixture";
        let clash = "proxies:\n  - {name: fixture, type: trojan, server: example.org, port: 443, password: secret}";
        let singbox = json!({"outbounds":[{"type":"trojan","tag":"fixture","server":"example.org","server_port":443,"password":"secret"}]}).to_string();
        for (input, format) in [
            (clash, "clash"),
            (singbox.as_str(), "sing-box"),
            (uri, "uri"),
            (&STANDARD.encode(uri), "uri"),
        ] {
            let catalog = parse(input, true, normalize_node).unwrap();
            assert_eq!(catalog.applied_format, format);
            assert_eq!(catalog.skipped, 0);
            assert_eq!(catalog.proxies.len(), 1);
            let node = &catalog.proxies[0];
            assert_eq!(
                (&node["name"], &node["port"], &node["password"]),
                (&json!("fixture"), &json!(443), &json!("secret"))
            );
        }
    }
}
fn notice(text: &str) -> bool {
    NOTICES.iter().any(|mark| text.contains(mark))
}
#[derive(Debug)]
pub(crate) struct Announcement;
impl std::fmt::Display for Announcement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("subscription contains only announcements")
    }
}
impl std::error::Error for Announcement {}
fn singbox(v: &Value) -> Result<Value> {
    let kind = match v["type"].as_str().context("missing outbound type")? {
        "shadowsocks" => "ss",
        "socks" => "socks5",
        k => k,
    };
    let mut n = json!({"type":kind,"name":v["tag"],"server":v["server"],"port":v["server_port"]});
    for (source, target) in [
        ("uuid", "uuid"),
        ("method", "cipher"),
        ("security", "cipher"),
        ("password", "password"),
        ("username", "username"),
        ("flow", "flow"),
        ("alter_id", "alter-id"),
        ("up_mbps", "up"),
        ("down_mbps", "down"),
        ("congestion_control", "congestion-controller"),
        ("udp_relay_mode", "udp-relay-mode"),
        ("private_key", "private-key"),
        ("peer_public_key", "public-key"),
        ("pre_shared_key", "pre-shared-key"),
        ("mtu", "mtu"),
        ("reserved", "reserved-bits"),
        ("min_idle_session", "min-idle-session"),
        ("idle_session_check_interval", "idle-session-check-interval"),
        ("idle_session_timeout", "idle-session-timeout"),
        ("plugin", "plugin"),
    ] {
        if let Some(x) = v.get(source) {
            n[target] = x.clone();
        }
    }
    if let Some(plugin) = v["plugin"].as_str() {
        let opts = v["plugin_opts"].as_str().unwrap_or("");
        node::ss_plugin(&mut n, &format!("{plugin};{opts}"))?;
    }
    if kind == "wireguard" {
        for addr in v["local_address"]
            .as_array()
            .context("missing wireguard addresses")?
        {
            let cidr = addr
                .as_str()
                .context("invalid WireGuard CIDR")?
                .parse::<ipnet::IpNet>()?;
            n[if cidr.addr().is_ipv4() { "ip" } else { "ipv6" }] = json!(cidr.to_string());
        }
    }
    if let Some(obfs) = v.get("obfs") {
        n["obfs"] = obfs["type"].clone();
        n["obfs-password"] = obfs["password"].clone();
    }
    if let Some(tls) = v.get("tls") {
        for (source, target) in [
            ("enabled", "tls"),
            (
                "server_name",
                if matches!(kind, "vless" | "vmess") {
                    "servername"
                } else {
                    "sni"
                },
            ),
            ("insecure", "skip-cert-verify"),
            ("alpn", "alpn"),
        ] {
            if let Some(x) = tls.get(source) {
                n[target] = x.clone();
            }
        }
        if tls
            .pointer("/reality/enabled")
            .is_some_and(|v| v == true || v == "true" || v == "1")
        {
            n["reality-opts"] = json!({"public-key":tls["reality"]["public_key"],"short-id":tls["reality"]["short_id"].as_str().unwrap_or("")});
        }
        if let Some(fp) = tls.pointer("/utls/fingerprint") {
            n["client-fingerprint"] = fp.clone();
        }
    }
    if let Some(t) = v.get("transport") {
        match t["type"].as_str() {
            Some("httpupgrade") => {
                n["network"] = json!("httpupgrade");
                n["ws-opts"] = json!({"path":t["path"],"headers":t["headers"]});
                if let Some(host) = t.get("host") {
                    n["ws-opts"]["headers"]["Host"] = host.clone();
                }
            }
            Some("ws") => {
                n["network"] = json!("ws");
                n["ws-opts"] = json!({"path":t["path"],"headers":t["headers"],"max-early-data":t["max_early_data"],"early-data-header-name":t["early_data_header_name"]});
            }
            Some("grpc") => {
                n["network"] = json!("grpc");
                n["grpc-opts"] = json!({"grpc-service-name":t["service_name"]});
            }
            Some("http" | "h2") => {
                n["network"] = json!("h2");
                n["h2-opts"] = json!({"path":t["path"],"host":t["host"]});
            }
            _ => bail!("unsupported outbound transport"),
        }
    }
    Ok(n)
}

pub(crate) fn normalize_node(mut n: Value) -> Result<Value> {
    node::prepare_for_kernel(&mut n)?;
    let name = n["name"].as_str().context("missing node name")?;
    ensure!(
        !name.trim().is_empty()
            && !matches!(name, "SmartVPN" | "DIRECT" | "REJECT" | "GLOBAL")
            && n["server"].as_str().is_some_and(|s| !s.is_empty())
            && n["port"].as_u64().is_some_and(|p| (1..=65535).contains(&p)),
        "invalid node endpoint or name"
    );
    let required: &[&str] = match n["type"].as_str() {
        Some("socks5") => {
            ensure!(
                match (n.get("username"), n.get("password")) {
                    (None, None) => true,
                    (Some(u), Some(p)) =>
                        u.as_str().is_some_and(|v| !v.is_empty())
                            && p.as_str().is_some_and(|v| !v.is_empty()),
                    _ => false,
                },
                "SOCKS5 认证需要同时提供用户名和密码"
            );
            &[]
        }
        Some("ss") => &["cipher", "password"],
        Some("vless" | "vmess") => &["uuid"],
        Some("tuic") => &["uuid", "password"],
        Some("trojan" | "anytls" | "hysteria2") => &["password"],
        Some("warp" | "wireguard") => &["ip", "private-key", "public-key"],
        Some("ssh") => &["username"],
        _ => bail!("unsupported node type"),
    };
    ensure!(
        required
            .iter()
            .all(|k| n[k].as_str().is_some_and(|s| !s.is_empty())),
        "missing proxy credentials"
    );
    if let Some(reality) = n.get("reality-opts") {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let pk = reality["public-key"]
            .as_str()
            .context("missing Reality public key")?;
        ensure!(
            URL_SAFE_NO_PAD.decode(pk)?.len() == 32,
            "invalid Reality public key length"
        );
        let sid = reality["short-id"]
            .as_str()
            .context("missing Reality short id")?;
        ensure!(
            sid.len() <= 16 && sid.len() % 2 == 0 && sid.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid Reality short id"
        );
    }
    Ok(n)
}

pub(crate) fn sanitize_provider(name: &str, def: &Value) -> Option<Value> {
    if name.is_empty()
        || name.trim() != name
        || name == "SmartVPNChina"
        || name.contains([',', '(', ')'])
        || name.chars().any(char::is_control)
        || def["type"] != "http"
    {
        return None;
    }
    let url = url::Url::parse(def["url"].as_str()?).ok()?;
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return None;
    }
    url.as_str().parse::<http_uri::Uri>().ok()?;
    let behavior = def["behavior"].as_str()?;
    let format = match def.get("format") {
        Some(value) => value.as_str()?,
        None => "yaml",
    };
    if !matches!(behavior, "domain" | "ipcidr" | "classical")
        || !matches!(format, "yaml" | "text" | "mrs")
        || (format == "mrs" && behavior == "classical")
    {
        return None;
    }
    let interval = match def.get("interval") {
        Some(value) => value.as_u64()?.clamp(300, 31_536_000),
        None => 86400,
    };
    let hash = Sha256::digest(
        serde_json::to_vec(&(url.as_str(), behavior, format, name)).expect("strings serialize"),
    );
    let ext = if format == "text" { "txt" } else { format };
    Some(
        json!({"type":"http","url":url.as_str(),"behavior":behavior,"format":format,"interval":interval,
        "path":format!("providers/sub-rules/{hash:x}.{ext}")}),
    )
}

fn has_uri_scheme(line: &str) -> bool {
    line.split_once("://").is_some_and(|(scheme, _)| {
        !scheme.is_empty() && scheme.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

fn proxy_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, line)| (i + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
}

fn host_field(text: &str) -> Result<(&str, &str)> {
    if text.starts_with('[') {
        let end = text.find("]:").context("expected [IPv6]:port")? + 1;
        Ok((&text[..end], &text[end + 1..]))
    } else {
        text.split_once(':').context("expected SOCKS5 host:port")
    }
}

// Identify endpoint syntax without treating YAML mapping keys as proxy lines.
fn looks_like_static_socks(line: &str) -> bool {
    !has_uri_scheme(line)
        && !line.starts_with(['{', '"', '\''])
        && host_field(line).is_ok_and(|(field, rest)| {
            !field.is_empty()
                && !field.chars().any(char::is_whitespace)
                && !rest.starts_with(char::is_whitespace)
                && (rest.contains(':') || rest.contains('@'))
        })
}

fn static_socks_uri(line: &str) -> Result<String> {
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
    ensure!(
        !line.chars().any(|c| c.is_control() || c == '\u{fffd}'),
        "invalid character in SOCKS5 proxy line"
    );
    let (address, name) = line.split_once('#').unwrap_or((line, ""));
    let (first, rest) = host_field(address)?;
    let (host, port, user, pass) = match rest.split_once(':') {
        Some((port, auth)) if port.bytes().all(|b| b.is_ascii_digit()) => {
            let (user, pass) = auth
                .split_once(':')
                .context("SOCKS5 认证需要同时提供用户名和密码")?;
            (first, port, user, pass)
        }
        _ if address.contains('@') => {
            let (auth, endpoint) = address.rsplit_once('@').unwrap();
            let (user, pass) = auth
                .split_once(':')
                .context("SOCKS5 认证需要同时提供用户名和密码")?;
            let (host, port) = host_field(endpoint)?;
            (host, port, user, pass)
        }
        Some(_) => bail!("invalid SOCKS5 port"),
        None => bail!("expected authenticated SOCKS5 proxy line"),
    };
    let valid_host = if host.starts_with('[') && host.ends_with(']') {
        host[1..host.len() - 1]
            .parse::<std::net::Ipv6Addr>()
            .is_ok()
    } else if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        host.parse::<std::net::Ipv4Addr>().is_ok()
    } else {
        let domain = host.strip_suffix('.').unwrap_or(host);
        domain.len() <= 253
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    };
    ensure!(valid_host, "invalid SOCKS5 host");
    ensure!(
        port.bytes().all(|b| b.is_ascii_digit()),
        "invalid SOCKS5 port"
    );
    let port = port.parse::<u16>().context("invalid SOCKS5 port")?;
    ensure!(port > 0, "invalid SOCKS5 port");
    ensure!(
        !user.is_empty() && !pass.is_empty(),
        "SOCKS5 认证需要同时提供用户名和密码"
    );
    let endpoint = format!("{host}:{port}");
    let name = if name.trim().is_empty() {
        &endpoint
    } else {
        name.trim()
    };
    Ok(format!(
        "socks5://{}:{}@{endpoint}#{}",
        utf8_percent_encode(user, NON_ALPHANUMERIC),
        utf8_percent_encode(pass, NON_ALPHANUMERIC),
        utf8_percent_encode(name, NON_ALPHANUMERIC)
    ))
}

pub(crate) fn parse(
    text: &str,
    strict_rules: bool,
    validate_node: impl Fn(Value) -> Result<Value>,
) -> Result<Catalog> {
    let text = text.trim_start_matches('\u{feff}');
    let plain = text.trim();
    let first_uri = proxy_lines(plain).next().is_some_and(|(_, line)| has_uri_scheme(line));
    let has_raw = proxy_lines(plain).any(|(_, line)| looks_like_static_socks(line));
    let inline = first_uri || has_raw;
    if !inline && !plain.contains("proxies:") && !plain.starts_with('{') && notice(plain) {
        return Err(Announcement.into());
    }
    let doc: Value = if first_uri || (has_raw && proxy_lines(plain).all(|(_, line)| {
        has_uri_scheme(line) || looks_like_static_socks(line)
    })) {
        Value::Null
    } else {
        // A mixed candidate can be a structured profile or a broken proxy list.
        // Only the list parser can report the offending physical line in the latter.
        match yaml_serde::from_str(text) {
            Ok(value) => value,
            Err(_) if has_raw => Value::Null,
            Err(_) => bail!("invalid subscription syntax"),
        }
    };
    let mut rule_providers = BTreeMap::new();
    let mut strict_socks_list = false;
    let (nodes, rules) = if doc.is_object() {
        let nodes = if let Some(outbounds) = doc.get("outbounds") {
            outbounds
                .as_array()
                .context("expected outbound list")?
                .iter()
                .map(|entry| (singbox(entry), OriginalNode::SingBox(entry.clone())))
                .collect::<Vec<_>>()
        } else {
            doc["proxies"]
                .as_array()
                .context("expected proxies list")?
                .iter()
                .map(|entry| {
                    let original = if plain.starts_with('{') {
                        OriginalNode::ClashJson(entry.clone())
                    } else {
                        OriginalNode::Clash(entry.clone())
                    };
                    (Ok(entry.clone()), original)
                })
                .collect()
        };
        if let Some(defs) = doc["rule-providers"].as_object() {
            for (name, def) in defs {
                if let Some(provider) = sanitize_provider(name, def) {
                    rule_providers.insert(name.clone(), provider);
                }
            }
        }
        let rules = match doc.get("rules") {
            Some(rules) if strict_rules => {
                serde_json::from_value(rules.clone()).context("invalid subscription rules")?
            }
            Some(rules) => rules
                .as_array()
                .context("expected subscription rule list")?
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            None => Vec::new(),
        };
        (nodes, rules)
    } else {
        let decoded;
        let lines = if inline {
            text
        } else {
            decoded = node::decode(&text.split_whitespace().collect::<String>())
                .map_err(|_| anyhow!("invalid subscription encoding"))?;
            &decoded
        };
        let mut schemes =
            proxy_lines(lines).filter_map(|(_, line)| line.split_once("://").map(|(s, _)| s));
        let socks_scheme =
            |s: &str| s.eq_ignore_ascii_case("socks5") || s.eq_ignore_ascii_case("socks");
        strict_socks_list = proxy_lines(lines).any(|(_, line)| looks_like_static_socks(line))
            || (schemes.next().is_some_and(socks_scheme) && schemes.all(socks_scheme));
        if !strict_socks_list && !lines.contains("://") && notice(lines) {
            return Err(Announcement.into());
        }
        let nodes = proxy_lines(lines)
            .map(|(number, line)| -> Result<_> {
                let normalized;
                let line = if strict_socks_list && !has_uri_scheme(line) {
                    normalized =
                        static_socks_uri(line).map_err(|e| anyhow!("line {number}: {e}"))?;
                    &normalized
                } else {
                    line
                };
                let original = if inline {
                    OriginalNode::Link(line.to_owned())
                } else {
                    OriginalNode::Base64(line.to_owned())
                };
                let parsed = (|| {
                    // Providers also put notices in fragments of intentionally unusable URIs.
                    if let Some((_, fragment)) = line.rsplit_once('#') {
                        let name = percent_encoding::percent_decode_str(fragment).decode_utf8()?;
                        if notice(&name) {
                            return Err(Announcement.into());
                        }
                    }
                    node::parse(line, None).map_err(|_| anyhow!("invalid subscription node URI"))
                })();
                Ok((parsed, original))
            })
            .collect::<Result<Vec<_>>>()?;
        (nodes, Vec::new())
    };
    let mut proxies = Vec::new();
    let mut originals = BTreeMap::new();
    let mut seen = HashSet::new();
    let mut announcements = 0;
    let mut skipped = 0;
    let total = nodes.len();
    for (candidate, original) in nodes {
        let candidate = candidate.and_then(|node| {
            if node["name"].as_str().is_some_and(notice) {
                return Err(Announcement.into());
            }
            validate_node(node)
        });
        match candidate {
            Ok(node) => {
                let name = node["name"].as_str().unwrap().to_owned();
                if seen.insert(name.clone()) {
                    originals.insert(name, original);
                    proxies.push(node);
                } else {
                    skipped += 1;
                }
            }
            Err(error) if error.is::<Announcement>() => announcements += 1,
            Err(error) if strict_socks_list => return Err(error),
            // sing-box profiles and partial-import sources may contain non-proxy entries.
            Err(_) => skipped += 1,
        }
    }
    if total > 0 && announcements == total {
        return Err(Announcement.into());
    }
    ensure!(!proxies.is_empty(), "subscription contains no usable nodes");
    Ok(Catalog {
        skipped: skipped + announcements,
        proxies,
        rule_providers,
        rules,
        originals,
        applied_format: if doc.get("outbounds").is_some() {
            "sing-box"
        } else if doc.is_object() {
            "clash"
        } else {
            "uri"
        }
        .into(),
    })
}
