use super::subscriptions::{self, OriginalNode};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose, Engine};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Value};

pub(crate) fn render_original(node: &Value, original: &OriginalNode) -> Result<String> {
    let (format, text) = match original {
        OriginalNode::Link(uri) => ("link", uri.clone()),
        OriginalNode::Base64(uri) => ("base64", general_purpose::STANDARD.encode(uri)),
        OriginalNode::Clash(entry) => ("clash", share_yaml::to_string(&json!({"proxies":[entry]}))?),
        OriginalNode::ClashJson(entry) => ("clash-json", json!({"proxies":[entry]}).to_string()),
        OriginalNode::SingBox(entry) => ("sing-box", json!({"outbounds":[entry]}).to_string()),
    };
    if matches_config(node, &text)? {
        return Ok(text);
    }
    render(node, format).context("节点配置已变更，无法保留原始格式")
}

pub(crate) fn render(node: &Value, format: &str) -> Result<String> {
    let output = match format {
        "clash" => return Ok(share_yaml::to_string(&json!({"proxies":[node]}))?),
        "clash-json" => return Ok(serde_json::to_string_pretty(&json!({"proxies":[node]}))?),
        "link" => link(node)?,
        "base64" => general_purpose::STANDARD.encode(link(node)?),
        "sing-box" => {
            let mut outbound = sing_box(node)?;
            trim_null(&mut outbound);
            serde_json::to_string_pretty(&json!({"outbounds":[outbound]}))?
        }
        _ => bail!("不支持的分享格式"),
    };
    ensure!(matches_config(node, &output)?, "所选格式无法完整表达此节点参数，请选择 Clash YAML 或 JSON");
    Ok(output)
}

fn matches_config(node: &Value, output: &str) -> Result<bool> {
    let catalog = subscriptions::parse(output)?;
    ensure!(catalog.proxies.len() == 1, "导出内容必须只有一个节点");
    fn canonical(mut node: Value) -> Value {
        let fields = node.as_object_mut().unwrap();
        for key in ["name", "smartvpn-source", "warp-rankings"] {
            fields.remove(key);
        }
        if fields.get("tls") == Some(&json!(false)) {
            fields.remove("tls");
        }
        trim_null(&mut node);
        node
    }
    Ok(canonical(node.clone()) == canonical(catalog.proxies.into_iter().next().unwrap()))
}

fn trim_null(value: &mut Value) {
    if let Some(fields) = value.as_object_mut() {
        fields.retain(|_, value| !value.is_null());
        for value in fields.values_mut() {
            trim_null(value);
        }
        fields.retain(|_, value| !value.as_object().is_some_and(|object| object.is_empty()));
    }
}

fn text<'a>(node: &'a Value, key: &str) -> &'a str {
    node[key].as_str().unwrap()
}

fn atom(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Array(values) => values.iter().map(atom).collect::<Vec<_>>().join(","),
        value => value.to_string(),
    }
}

fn link(n: &Value) -> Result<String> {
    let name = text(n, "name");
    let kind = text(n, "type");
    let server = text(n, "server");
    let port = n["port"].as_u64().unwrap();
    let host = if server.contains(':') { format!("[{server}]") } else { server.to_owned() };
    if kind == "vmess" {
        let ws = n["network"] == "ws";
        let payload = json!({
            "v":"2", "ps":name, "add":server, "port":port, "id":n["uuid"], "aid":n["alter-id"], "scy":n["cipher"],
            "net": n["network"].as_str().unwrap_or("tcp"), "tls": if n["tls"] == true { "tls" } else { "" },
            "host": if ws {&n["ws-opts"]["headers"]["Host"]} else {&n["h2-opts"]["host"]},
            "path": if ws {&n["ws-opts"]["path"]} else if n["network"] == "grpc" {
                &n["grpc-opts"]["grpc-service-name"]
            } else { &n["h2-opts"]["path"] },
            "sni":n["servername"], "alpn":n["alpn"], "fp":n["client-fingerprint"], "allowInsecure":n["skip-cert-verify"],
        });
        return Ok(format!("vmess://{}", general_purpose::STANDARD.encode(payload.to_string())));
    }
    let escape = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
    let (scheme, user) = match kind {
        "vless" => (kind, escape(text(n, "uuid"))),
        "trojan" | "hysteria2" | "anytls" => (kind, escape(text(n, "password"))),
        "tuic" => (kind, format!("{}:{}", escape(text(n, "uuid")), escape(text(n, "password")))),
        "socks5" => {
            let username = n["username"].as_str().map(escape).unwrap_or_default();
            let user = match n["password"].as_str() {
                Some(password) => format!("{username}:{}", escape(password)),
                None => username,
            };
            (kind, user)
        }
        "ss" => (kind, general_purpose::URL_SAFE_NO_PAD.encode(format!("{}:{}", text(n, "cipher"), text(n, "password")))),
        "warp" => ("wg", String::new()),
        _ => bail!("此协议没有可用的节点链接格式"),
    };
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if kind == "warp" {
        let ip = n["ip"].as_str().context("缺少 WARP IPv4")?;
        let ipv6 = n["ipv6"].as_str().context("缺少 WARP IPv6")?;
        let cidr = |ip: &str, length: u8| if ip.contains('/') {ip.to_owned()} else {format!("{ip}/{length}")};
        query.append_pair("local_address", &format!("{}-{}", cidr(ip, 32), cidr(ipv6, 128)));
        for (key, field) in [("private-key","private_key"), ("public-key","public_key"),
            ("mtu","mtu"), ("persistent-keepalive","persistent_keepalive_interval")] {
            if let Some(value) = n.get(key) {
                query.append_pair(field, &atom(value));
            }
        }
        if let Some(bits) = n["reserved-bits"].as_array() {
            query.append_pair("reserved", &bits.iter().map(atom).collect::<Vec<_>>().join("-"));
        }
    } else {
        let ws = &n["ws-opts"];
        let reality = &n["reality-opts"];
        if n["tls"] == true || !reality.is_null() {
            query.append_pair("security", if reality.is_null() { "tls" } else { "reality" });
        }
        let transport = if ws["v2ray-http-upgrade"] == true { json!("httpupgrade") } else { n["network"].clone() };
        for (key, value) in [
            ("type", &transport), ("sni", if kind == "vless" { &n["servername"] } else { &n["sni"] }),
            ("flow", &n["flow"]), ("fp", &n["client-fingerprint"]), ("alpn", &n["alpn"]),
            ("allowInsecure", &n["skip-cert-verify"]), ("host", if n["network"] == "h2" { &n["h2-opts"]["host"] } else { &ws["headers"]["Host"] }),
            ("path", if n["network"] == "h2" { &n["h2-opts"]["path"] } else { &ws["path"] }),
            ("serviceName", &n["grpc-opts"]["grpc-service-name"]),
            ("pbk", &reality["public-key"]), ("sid", &reality["short-id"]),
            ("support-x25519mlkem768", &reality["support-x25519mlkem768"]), ("spx", &reality["spider-x"]),
        ] {
            if !value.is_null() { query.append_pair(key, &atom(value)); }
        }
        for key in ["obfs", "obfs-password", "up", "down", "ports", "hop-interval", "cwnd",
            "congestion-controller", "udp-relay-mode", "disable-sni", "reduce-rtt",
            "min-idle-session", "idle-session-check-interval", "idle-session-timeout", "udp", "packet-encoding"] {
            if let Some(value) = n.get(key) { query.append_pair(key, &atom(value)); }
        }
        if let Some(plugin) = plugin(n) { query.append_pair("plugin", &plugin); }
    }
    let auth = if user.is_empty() { user } else { format!("{user}@") };
    let mut uri = format!("{scheme}://{auth}{host}:{port}");
    let query = query.finish();
    if !query.is_empty() {
        uri.push('?');
        uri.push_str(&query);
    }
    Ok(format!("{uri}#{}", escape(name)))
}

fn plugin(n: &Value) -> Option<String> {
    let mut name = n["plugin"].as_str()?.to_owned();
    if let Some(opts) = n["plugin-opts"].as_object() {
        for (key, value) in opts {
            name.push_str(&format!(";{key}={}", atom(value)));
        }
    }
    Some(name)
}

fn sing_box(n: &Value) -> Result<Value> {
    let protocol = match text(n, "type") {
        "ss" => "shadowsocks",
        "socks5" => "socks",
        kind @ ("vless" | "vmess" | "trojan" | "hysteria2" | "tuic" | "anytls") => kind,
        _ => bail!("此协议不支持转换为单节点 sing-box JSON"),
    };
    let mut out = json!({"type":protocol,"tag":n["name"],"server":n["server"],"server_port":n["port"]});
    for (key, field) in [
        ("uuid","uuid"), ("username","username"), ("password","password"), ("flow","flow"),
        ("cipher",if protocol == "vmess" { "security" } else { "method" }), ("alter-id","alter_id"),
        ("up","up_mbps"), ("down","down_mbps"), ("congestion-controller","congestion_control"),
        ("udp-relay-mode","udp_relay_mode"), ("min-idle-session","min_idle_session"),
        ("idle-session-check-interval","idle_session_check_interval"), ("idle-session-timeout","idle_session_timeout"),
    ] {
        if let Some(value) = n.get(key) { out[field] = value.clone(); }
    }
    if let Some(plugin) = plugin(n) {
        let (name, opts) = plugin.split_once(';').unwrap_or((&plugin, ""));
        out["plugin"] = json!(name);
        out["plugin_opts"] = json!(opts);
    }
    if let Some(obfs) = n.get("obfs") { out["obfs"] = json!({"type":obfs,"password":n["obfs-password"]}); }
    let mut tls = json!({});
    for (key, field) in [("tls","enabled"), ("sni","server_name"), ("servername","server_name"),
        ("skip-cert-verify","insecure"), ("alpn","alpn")] {
        if let Some(value) = n.get(key) { tls[field] = value.clone(); }
    }
    if let Some(reality) = n.get("reality-opts") {
        tls["reality"] = json!({"enabled":true,"public_key":reality["public-key"],"short_id":reality["short-id"]});
    }
    if let Some(fp) = n.get("client-fingerprint") {
        tls["utls"] = json!({"enabled":true,"fingerprint":fp});
    }
    if !tls.as_object().unwrap().is_empty() { out["tls"] = tls; }
    let ws = &n["ws-opts"];
    let transport = match n["network"].as_str() {
        Some("ws") if ws["v2ray-http-upgrade"] == true =>
            json!({"type":"httpupgrade","path":ws["path"],"headers":ws["headers"]}),
        Some("ws") => json!({"type":"ws","path":ws["path"],"headers":ws["headers"],
            "max_early_data":ws["max-early-data"],"early_data_header_name":ws["early-data-header-name"]}),
        Some("grpc") => json!({"type":"grpc","service_name":n["grpc-opts"]["grpc-service-name"]}),
        Some("h2") => json!({"type":"http","path":n["h2-opts"]["path"],"host":n["h2-opts"]["host"]}),
        None | Some("tcp") => Value::Null,
        _ => bail!("该传输方式不能转换为 sing-box JSON"),
    };
    if !transport.is_null() { out["transport"] = transport; }
    Ok(out)
}
