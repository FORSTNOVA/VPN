use super::state::PersistedState;
use serde_json::{json, Value};
use smartvpn_engine::config_bridge::build_router_from_clash_yaml;

async fn dial_and_measure_yaml(
    yaml: &str,
    timeout_ms: u64,
    target: &str,
) -> Result<(i64, i64), String> {
    if tokio::runtime::Handle::try_current().is_err() {
        return Err("no tokio handle in nodes.rs".to_owned());
    }
    let bundle =
        build_router_from_clash_yaml(yaml, None).map_err(|e| format!("proxy config error: {e}"))?;
    measure(&bundle.router, timeout_ms, target).await.map_err(|e| format!("{}: {e}", e.stage))
}

pub async fn measure(
    router: &smartvpn_engine::router::Router,
    timeout_ms: u64,
    target: &str,
) -> Result<(i64, i64), smartvpn_engine::LatencyError> {
    let dialer = router.outbounds.get("SmartVPN").ok_or_else(|| smartvpn_engine::LatencyError::new("准备代理路径", std::io::Error::other("missing SmartVPN probe outbound")))?;
    let (first, unified) = smartvpn_engine::probe_latency_pair(
        dialer, target, timeout_ms,
    ).await?;
    Ok((first as i64, unified as i64))
}

fn latency_row(target: &str, result: Result<(i64, i64), smartvpn_engine::LatencyError>) -> Value {
    match result {
        Ok((first, warm)) => json!({"target":target,"delay":first,"warmDelay":warm}),
        Err(err) => match err.first_ms() {
            Some(first) => json!({"target":target,"delay":first,"warmDelay":null,
                "warmError":err.to_string(),"failureStage":err.stage}),
            None => json!({"target":target,"error":err.to_string(),"failureStage":err.stage}),
        },
    }
}

// Built-in targets may fail independently of the route. Keep the exact
// outbound and preserve any successful first request (even if reuse failed).
pub(super) async fn probe_path(
    router: &smartvpn_engine::router::Router,
    target: &str,
    single: bool,
) -> Value {
    let alternate = match target {
        smartvpn_engine::DEFAULT_LATENCY_URL => smartvpn_engine::CDN_LATENCY_URL,
        // Cloudflare-hosted relays need an independent service even on retry.
        _ => "https://www.google.com/generate_204",
    };
    let builtin = matches!(
        target,
        smartvpn_engine::DEFAULT_LATENCY_URL | smartvpn_engine::CDN_LATENCY_URL
    );
    if single || !builtin {
        return probe_endpoints(router, target, builtin.then_some(alternate)).await;
    }
    probe_with_budget(router, target, Some(alternate), 9000, 12000).await
}

async fn probe_endpoints(
    router: &smartvpn_engine::router::Router,
    target: &str,
    alternate: Option<&str>,
) -> Value {
    probe_with_budget(
        router,
        target,
        alternate,
        if alternate.is_some() { 6000 } else { 12000 },
        8000,
    )
    .await
}
async fn probe_with_budget(
    router: &smartvpn_engine::router::Router,
    target: &str,
    alternate: Option<&str>,
    first_budget: u64,
    total: u64,
) -> Value {
    let started = tokio::time::Instant::now();
    let first = measure(router, first_budget, target).await;
    let Some(backup) = alternate else {
        return latency_row(target, first);
    };
    let err = match first {
        Err(e) if e.first_ms().is_none() && !matches!(e.stage, "准备代理路径" | "校验测速网址") => {
            e
        }
        other => return latency_row(target, other),
    };
    // Respect the total deadline, including a single new connection to the second
    // endpoint. Both requests still use the same named outbound.
    let remaining = total.saturating_sub(started.elapsed().as_millis() as u64);
    if remaining == 0 {
        return latency_row(target, Err(err));
    }
    let mut row = latency_row(backup, measure(router, remaining.min(3000), backup).await);
    row["primaryTarget"] = json!(target);
    row["primaryFailureStage"] = json!(err.stage);
    row["primaryError"] = json!(err.to_string());
    row
}

pub(super) fn record_single(state: &mut super::state::RuntimeState, name: &str, row: &Value) {
    for (map, field) in [
        (&mut state.node_first_delays, "delay"),
        (&mut state.node_delays, "warmDelay"),
    ] {
        if let Some(ms) = row[field].as_i64() {
            map.insert(name.to_owned(), ms);
        } else {
            map.remove(name);
        }
    }
}

pub async fn probe_proxy_latency(
    proxy: &Value,
    timeout_ms: u64,
) -> Result<(i64, i64), String> {
    let name = proxy
        .get("name")
        .and_then(|n| n.as_str())
        .ok_or_else(|| "missing proxy name".to_owned())?;
    let yaml_doc = json!({
        "mixed-port": 0,
        "proxies": [proxy],
        "proxy-groups": [{
            "name": "SmartVPN",
            "type": "select",
            "proxies": [name]
        }],
        "rules": ["MATCH,SmartVPN"]
    });
    let yaml = serde_yaml_ng::to_string(&yaml_doc).map_err(|e| e.to_string())?;
    dial_and_measure_yaml(&yaml, timeout_ms, smartvpn_engine::default_latency_target(proxy)).await
}

pub fn path_router(
    state: &super::state::RuntimeState,
    hops: &[String],
    backups: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<std::sync::Arc<smartvpn_engine::router::Router>, String> {
    use smartvpn_engine::{router::Router, rule::RuleSet};
    use std::sync::Arc;
    let proxies = state.all_proxy_values();
    let first = hops.first().ok_or("empty probe path")?;
    if let Some(handle) = state.tun_handle {
        let target = if hops.len() == 1 && backups.is_empty() {
            Some(first.as_str())
        } else if state
            .probe_chain
            .as_ref()
            .is_some_and(|c| c.hops == hops && &c.backups == backups)
        {
            Some("SmartVPN")
        } else {
            None
        };
        if let Some(target) = target.filter(|_| state.probe_nodes.as_ref() == proxies.as_slice()) {
            let live = smartvpn_engine::ffi::tun_router(handle).map_err(|e| e.to_string())?;
            let dialer = live
                .outbounds
                .get(target)
                .ok_or("probe outbound unavailable")?;
            let rules = RuleSet::from_lines(&["MATCH,SmartVPN"]).map_err(|e| e.to_string())?;
            return Ok(Arc::new(Router::new(
                rules,
                [("SmartVPN".into(), dialer.clone())].into(),
            )));
        }
    }
    if hops.len() == 1 {
        let proxy = proxies
            .iter()
            .find(|p| p["name"].as_str() == Some(first))
            .ok_or("unknown probe node")?;
        let yaml = serde_yaml_ng::to_string(
            &json!({"mixed-port":0,"proxies":[proxy],"proxy-groups":[{"name":"SmartVPN","type":"select","proxies":[first]}],"rules":["MATCH,SmartVPN"]}),
        )
        .map_err(|e| e.to_string())?;
        return build_router_from_clash_yaml(&yaml, None)
            .map(|b| b.router)
            .map_err(|e| e.to_string());
    }
    let mut probe = PersistedState::default();
    probe.active_chain_id = "probe".into();
    probe.chains.push(super::state::ProxyChain {
        id: probe.active_chain_id.clone(),
        name: "测速".into(),
        hops: hops.to_vec(),
        sessions: state.persisted.chains.iter().find(|c| c.id == state.persisted.active_chain_id && c.hops == hops && &c.backups == backups).map(|c| c.sessions.clone()).unwrap_or_default(),
        backups: backups.clone(),
    });
    let yaml = super::tunnel::build_engine_yaml(&probe, &proxies)?;
    build_router_from_clash_yaml(&yaml, None)
        .map(|b| b.router)
        .map_err(|e| e.to_string())
}

pub fn infer_region_from_name(name: &str) -> &'static str {
    if name.contains("香港") || name.contains("HK") || name.contains("Hong Kong") {
        "HK"
    } else if name.contains("日本")
        || name.contains("JP")
        || name.contains("Tokyo")
        || name.contains("Osaka")
    {
        "JP"
    } else if name.contains("新加坡") || name.contains("SG") || name.contains("Singapore") {
        "SG"
    } else if name.contains("台湾") || name.contains("TW") || name.contains("Taiwan") {
        "TW"
    } else if name.contains("美国") || name.contains("US") || name.contains("America") {
        "US"
    } else if name.contains("韩国") || name.contains("KR") || name.contains("Korea") {
        "KR"
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smartvpn_engine::{dialer::DirectDialer, router::Router, rule::RuleSet};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn direct() -> Router {
        Router::new(
            RuleSet::from_lines(&["MATCH,SmartVPN"]).unwrap(),
            [(
                "SmartVPN".into(),
                Arc::new(DirectDialer) as Arc<dyn smartvpn_engine::dialer::OutboundDialer>,
            )]
            .into(),
        )
    }

    async fn fixture(statuses: &'static [u16]) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/generate_204", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            for status in statuses {
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    headers.push(socket.read_u8().await.unwrap());
                }
                assert!(headers.starts_with(b"HEAD /generate_204 "));
                socket
                    .write_all(
                        format!("HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        (url, task)
    }

    #[tokio::test]
    async fn single_uses_a_second_target_only_when_the_first_request_fails() {
        let (primary, a) = fixture(&[403]).await;
        let (backup, b) = fixture(&[204, 204]).await;
        let row = probe_endpoints(&direct(), &primary, Some(&backup)).await;
        assert_eq!(row["target"], backup);
        assert_eq!(row["primaryTarget"], primary);
        assert_eq!(row["primaryFailureStage"], "首次 HTTP 请求");
        assert!(row["primaryError"].as_str().unwrap().contains("403"));
        assert!(row["delay"].is_number() && row["warmDelay"].is_number());
        assert!(row["error"].is_null());
        a.await.unwrap();
        b.await.unwrap();
    }

    #[tokio::test]
    async fn closed_keepalive_preserves_first_and_discards_old_warm_value() {
        use super::super::state::{NoopBridge, RuntimeState};
        let (primary, a) = fixture(&[204]).await;
        let row = probe_endpoints(&direct(), &primary, Some("http://127.0.0.1:1/")).await;
        a.await.unwrap();
        assert_eq!(row["target"], primary);
        assert!(row["delay"].is_number() && row["warmDelay"].is_null());
        assert!(row["warmError"].is_string() && row["error"].is_null());
        assert_eq!(row["failureStage"], "复用连接请求");
        assert!(row["primaryTarget"].is_null());
        let dir = std::env::temp_dir().join(format!("smartvpn-probe-{}", rand::random::<u64>()));
        {
            let mut state = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
            state.node_delays.insert("node".to_string(), 123);
            record_single(&mut state, "node", &row);
            assert!(!state.node_delays.contains_key("node"));
            assert_eq!(Some(state.node_first_delays["node"]), row["delay"].as_i64());
            record_single(&mut state, "node", &json!({"error":"timeout"}));
            assert!(!state.node_first_delays.contains_key("node"));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn two_failed_targets_never_count_as_success_even_after_tcp_connects() {
        let (primary, a) = fixture(&[403]).await;
        let (backup, b) = fixture(&[503]).await;
        let row = probe_endpoints(&direct(), &primary, Some(&backup)).await;
        assert_eq!(row["target"], backup);
        assert!(row["primaryError"].as_str().unwrap().contains("403"));
        assert!(row["error"].as_str().unwrap().contains("503"));
        assert!(row["delay"].is_null() && row["warmDelay"].is_null());
        a.await.unwrap();
        b.await.unwrap();
    }

    #[tokio::test]
    async fn chain_does_not_retry_a_different_target() {
        let (primary, a) = fixture(&[403]).await;
        let row = probe_path(&direct(), &primary, false).await;
        assert!(row["primaryTarget"].is_null());
        assert!(row["error"].as_str().unwrap().contains("403"));
        assert_eq!(row["target"], primary);
        a.await.unwrap();
    }

    #[tokio::test]
    async fn refreshed_node_does_not_use_a_stale_named_tun_outbound() {
        use super::super::state::{NoopBridge, RuntimeState};
        let dir =
            std::env::temp_dir().join(format!("smartvpn-stale-node-{}", rand::random::<u64>()));
        {
            let mut state = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
            let mut proxy = json!({"name":"demo","type":"socks5","server":"127.0.0.1","port":1080});
            state.persisted.merged_proxies = vec![proxy.clone()];
            state.probe_nodes = state.all_proxy_values().into();
            state.tun_handle = Some(-1);
            let hops = ["demo".to_owned()];
            assert!(path_router(&state, &hops, &Default::default()).is_err());
            proxy["port"] = json!(1081);
            state.persisted.merged_proxies = vec![proxy];
            let router = path_router(&state, &hops, &Default::default()).unwrap();
            assert!(router.outbounds.contains_key("SmartVPN"));
            state.tun_handle = None;
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn probe_protocol_configs_return_error_not_panic() {
        let samples = vec![
            json!({
                "name": "hy2-sample",
                "type": "hysteria2",
                "server": "127.0.0.1",
                "port": 1,
                "password": "secret",
                "sni": "example.com",
                "skip-cert-verify": true
            }),
            json!({
                "name": "vless-sample",
                "type": "vless",
                "server": "127.0.0.1",
                "port": 1,
                "uuid": "11111111-1111-1111-1111-111111111111",
                "network": "tcp",
                "tls": true,
                "servername": "example.com",
                "reality-opts": {
                    "public-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "short-id": "01234567"
                }
            }),
            json!({
                "name": "anytls-sample",
                "type": "anytls",
                "server": "127.0.0.1",
                "port": 1,
                "password": "secret",
                "sni": "example.com",
                "skip-cert-verify": true
            }),
        ];
        for p in samples {
            let res = probe_proxy_latency(&p, 1500).await;
            assert!(
                res.is_err(),
                "closed local port should fail cleanly: {:?}",
                res
            );
        }
    }
}
