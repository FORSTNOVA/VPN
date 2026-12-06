#[path = "../../../../shared/chain_plan.rs"]
mod chain_plan;
pub(super) use chain_plan::ProbePath;
use super::state::{PersistedState, RuntimeState, TunnelReport};
use serde_json::{json, Value};
use std::ffi::CString;

pub fn build_engine_yaml(persisted: &PersistedState, proxies: &[Value]) -> Result<String, String> {
    engine_yaml(persisted, proxies, &[])
}

pub(super) fn platform_probe_outbound(
    path: ProbePath,
    catalog: Vec<Value>,
) -> anyhow::Result<std::sync::Arc<dyn smartvpn_engine::dialer::OutboundDialer>> {
    let (nodes, exit) = path.compile(
        catalog,
        |name, members, timeout| Ok(chain_plan::native_group(name, members, timeout, "https://www.gstatic.com/generate_204")),
        |node, _| Ok(smartvpn_engine::config_bridge::validate_node(node)?),
    )?;
    let (groups, proxies): (Vec<_>, Vec<_>) = nodes.into_iter()
        .partition(|n| n["type"] == "ordered-failover");
    let profile = json!({"mixed-port":0, "proxies":proxies, "proxy-groups":groups, "rules":[format!("MATCH,{exit}")]});
    let router = smartvpn_engine::config_bridge::build_router_from_clash_yaml(&profile.to_string(), None)?.router;
    router.outbounds.get(&exit).cloned().ok_or_else(|| anyhow::anyhow!("缺少平台检测出站"))
}

fn engine_yaml(
    persisted: &PersistedState,
    proxies: &[Value],
    ranges: &[String],
) -> Result<String, String> {
    let mut active_proxies: Vec<Value> = proxies.to_vec();
    let mut main_target = persisted.selected_node.clone();

    let mut policy_groups = Vec::new();
    let mut chain_exits = std::collections::HashMap::new();
    let mut chain_exit = |id: &str| -> Result<String, String> {
        if let Some(exit) = chain_exits.get(id) {
            return Ok(String::clone(exit));
        }
        let (index, chain) = persisted
            .chains
            .iter()
            .enumerate()
            .find(|(_, c)| c.id == id)
            .ok_or_else(|| format!("找不到代理链 {id}"))?;
        if !(2..=8).contains(&chain.hops.len()) {
            return Err(format!("代理链「{}」需要 2 至 8 跳", chain.name));
        }
        let mut catalog = proxies.to_vec();
        chain_plan::apply_sessions(&mut catalog, &chain.sessions, true).map_err(|e| e.to_string())?;
        let reuse_first = chain.backups.is_empty() && chain.sessions.is_empty();
        let (generated, previous) = chain_plan::compile_chain(
            |name, members, timeout| Ok(chain_plan::native_group(name, members, timeout, "https://www.gstatic.com/generate_204")),
            |_, _| Ok(()), reuse_first, &catalog, &chain.hops, &chain.backups,
            &format!("__smartvpn_chain_{index}"),
        ).map_err(|e| format!("代理链「{}」: {e}", chain.name))?;
        for node in generated {
            if active_proxies.iter().chain(policy_groups.iter()).any(|p| p["name"] == node["name"]) {
                return Err(format!("代理链内部节点名冲突：{}", node["name"]));
            }
            if node["type"] == "ordered-failover" { policy_groups.push(node); }
            else { active_proxies.push(node); }
        }
        chain_exits.insert(id.to_owned(), previous.clone());
        Ok(previous)
    };
    if !persisted.active_chain_id.is_empty() {
        main_target = chain_exit(&persisted.active_chain_id)?;
    }

    if main_target.is_empty() {
        main_target = proxies
            .first()
            .and_then(|p| p.get("name").and_then(|n| n.as_str()))
            .unwrap_or("DIRECT")
            .to_owned();
    }

    let known = proxies.iter().filter_map(|p| p["name"].as_str()).collect();
    let mut route_groups = Vec::new();
    for (i, site) in persisted.site_routes.iter().enumerate().filter(|(_, s)| !s.target_nodes.is_empty()) {
        route_groups.push(super::site_routes::policy_group(&site.target(i), &site.target_nodes, &known, true)?);
    }
    let mut rules: Vec<String> = persisted.site_routes.iter().enumerate().map(|(i,r)| r.clash_rule(i)).collect();
    for g in persisted.app_groups.iter().filter(|g| g.enabled) {
        let target = match g.target_type.as_str() {
            "direct" => "DIRECT".to_owned(),
            "reject" => "REJECT".to_owned(),
            "node" if !g.target_node.trim().is_empty() => g.target_node.clone(),
            "policy" => {
                let name = format!("SmartVPN-AppPolicy-{}", route_groups.len());
                route_groups.push(super::site_routes::policy_group(&name, &g.target_nodes, &known, true)?);
                name
            }
            "chain" => chain_exit(&g.target_chain_id)
                .map_err(|e| format!("应用分组「{}」{e}", g.name))?,
            other => return Err(format!("分组「{}」的路由目标无效：{other}", g.name)),
        };
        for app in &g.apps {
            rules.push(format!("PROCESS-NAME,{app},{target}"));
        }
    }
    if persisted.import_policy == "enabled" {
        rules.extend(
            super::subs::active_rules(persisted)
                .filter_map(|r| super::subs::applied_rule(persisted, r)),
        );
    }
    if persisted.domestic_web && !ranges.is_empty() {
        rules.push("GEOIP,CN,DIRECT".to_owned());
    }
    rules.push("MATCH,SmartVPN".to_owned());

    let mut group_members: Vec<String> = active_proxies
        .iter()
        .filter_map(|p| p.get("name").and_then(|n| n.as_str()).map(str::to_owned))
        .collect();
    if policy_groups
        .iter()
        .any(|group| group["name"] == main_target)
    {
        group_members = vec![main_target.clone()];
    }
    if group_members.is_empty() {
        group_members.push("DIRECT".to_owned());
    }

    // Move selected main_target to front of SmartVPN select group so config_bridge picks it.
    if let Some(pos) = group_members.iter().position(|n| n == &main_target) {
        let item = group_members.remove(pos);
        group_members.insert(0, item);
    }

    policy_groups.extend(route_groups);
    policy_groups.insert(
        0,
        json!({"name":"SmartVPN","type":"select","proxies":group_members}),
    );
    let doc = json!({
        "smartvpn-china-ranges": ranges,
        "smartvpn-block-stun": persisted.webrtc_protection,
        "mixed-port": 0,
        "dns": {
            "enable": persisted.dns_protection,
            "listen": "0.0.0.0:1053"
        },
        "proxies": active_proxies,
        "proxy-groups": policy_groups,
        "rules": rules
    });

    serde_yaml_ng::to_string(&doc).map_err(|e| format!("YAML serialize failed: {e}"))
}

pub fn start_tun(state: &mut RuntimeState) -> Result<(), String> {
    let Some(fd) = state.tun_fd else {
        return Err("VPN tunnel is not authorized yet".to_owned());
    };
    if state.tun_handle.is_some() {
        return Ok(());
    }
    let proxies = state.all_proxy_values();
    if proxies.is_empty() {
        return Err("no proxy nodes available; add or refresh a subscription first".to_owned());
    }
    let ranges = if state.persisted.domestic_web {
        &state.china.rows[..]
    } else {
        &[]
    };
    let mut profile = state.persisted.clone();
    if !profile.locked_region.is_empty() {
        let pool = super::regions::pool(state, &profile.locked_region);
        if let Some(chain) = state.active_chain() {
            let exit = chain.hops.last().ok_or("代理链缺少出口")?;
            if std::iter::once(exit)
                .chain(chain.backups.get(exit).into_iter().flatten())
                .any(|n| !pool.contains(n))
            {
                return Err("代理链出口或其备用节点未通过锁定地区验证".into());
            }
        } else if !pool.contains(&profile.selected_node) {
            profile.selected_node = pool.into_iter().next().ok_or("锁定地区没有已验证节点")?;
            state.persisted.selected_node = profile.selected_node.clone();
        }
    }
    let yaml = engine_yaml(&profile, &proxies, ranges)?;
    let c_yaml = CString::new(yaml).map_err(|_| "invalid YAML NUL byte".to_owned())?;
    let protect = state.bridge.protect_hook();
    let resolve = state.bridge.resolve_hook();
    let handle = unsafe {
        smartvpn_engine::ffi::smartvpn_engine_tun_start_v1(fd, c_yaml.as_ptr(), protect, resolve)
    };
    if handle <= 0 {
        return Err(format!("pure-Rust TUN engine start failed (code {handle})"));
    }
    state.probe_nodes = proxies;
    state.probe_chain = state.active_chain().cloned();
    state.tun_handle = Some(handle);
    let router = smartvpn_engine::ffi::tun_router(handle).map_err(|e| e.to_string())?;
    state.traffic.attach(router.traffic.clone());
    state.china.active = !ranges.is_empty();
    state.connected = true;
    state.push_event(
        "tunnel",
        "纯 Rust TUN 已启动",
        "libsmartvpn_engine.so 已接管流量",
        true,
    );
    Ok(())
}

pub fn stop_tun(state: &mut RuntimeState) -> Result<(), String> {
    state.probe_nodes.clear();
    state.probe_chain = None;
    state.china.active = false;
    if let Some(handle) = state.tun_handle.take() {
        let rc = smartvpn_engine::ffi::smartvpn_engine_tun_stop_v1(handle);
        if rc != 0 {
            return Err(format!("failed to stop TUN: {rc}"));
        }
    }
    if state.connected {
        state.connected = false;
        state.push_event("tunnel", "代理已断开", "纯 Rust TUN 已停止", true);
    }
    state.traffic.finish()?;
    state.traffic_snapshot = json!({"available":false,"reason":"未连接"});
    Ok(())
}

pub fn apply_tunnel_report(
    state: &mut RuntimeState,
    authorized: bool,
    fd: i32,
    info_json: &str,
) -> Result<(), String> {
    if !authorized || fd < 0 {
        state.tun_fd = None;
        state.tunnel_report = None;
        return stop_tun(state);
    }
    let report: TunnelReport = serde_json::from_str(info_json).unwrap_or_default();
    state.tun_fd = Some(fd);
    state.tunnel_report = Some(report);
    if state.connected && state.tun_handle.is_none() {
        start_tun(state)?;
    }
    Ok(())
}

pub fn tun_status_json(state: &RuntimeState) -> Value {
    json!({
        "available": true,
        "active": state.connected && state.tun_handle.is_some(),
        "reason": "",
        "mode": state.persisted.connection_mode,
        "rustEngine": true,
        "interface": state.tunnel_report.as_ref().map(|r| r.interface.as_str()).unwrap_or(""),
        "routes": state.tunnel_report.as_ref().map(|r| &r.routes).cloned().unwrap_or_default(),
        "dns": state.tunnel_report.as_ref().map(|r| &r.dns).cloned().unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::state::ProxyChain;

    #[tokio::test]
    async fn platform_probe_does_not_bypass_failed_entry() -> anyhow::Result<()> {
        use smartvpn_engine::dialer::TargetAddr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::time::{timeout, Duration};

        let entry = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let exit = std::net::TcpListener::bind("127.0.0.1:0")?;
        exit.set_nonblocking(true)?;
        let proxy = |name, port| json!({"name":name,"type":"socks5","server":"127.0.0.1","port":port});
        let nodes = vec![proxy("entry", entry.local_addr()?.port()), proxy("exit", exit.local_addr()?.port())];
        let request = serde_json::from_value(json!({"hops":["entry","exit"],"backups":{},"sessions":{}}))?;
        let dialer = platform_probe_outbound(request, nodes)?;
        let refuse = async {
            let (mut stream, _) = entry.accept().await?;
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await?;
            assert_eq!(greeting, [5,1,0]);
            stream.write_all(&[5,255]).await
        };
        let target = TargetAddr::domain("fixture.invalid", 443);
        let (entry_result, dial_result) = timeout(Duration::from_secs(3), async {
            tokio::join!(refuse, dialer.dial_tcp(&target))
        }).await?;
        entry_result?;
        assert!(dial_result.is_err());
        assert_eq!(exit.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        Ok(())
    }

    #[test]
    fn website_routes_match_host_boundaries_and_child_exceptions() {
        use smartvpn_engine::rule::{RuleAction, RuleContext, RuleSet};
        let mut state = PersistedState::default();
        state.site_routes = super::super::site_routes::normalize(serde_json::from_value(json!([
            {"host":"EXAMPLE.org","action":"direct","includeSubdomains":true},
            {"host":"api.example.org","action":"proxy","includeSubdomains":false}
        ])).unwrap()).unwrap();
        let proxies = [json!({"name":"exit","type":"socks5","server":"127.0.0.1","port":1080})];
        state.selected_node = "exit".into();
        state.domestic_web = false;
        let yaml = build_engine_yaml(&state, &proxies).unwrap();
        let doc: Value = serde_yaml_ng::from_str(&yaml).unwrap();
        let lines: Vec<_> = doc["rules"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        let rules = RuleSet::from_lines(&lines).unwrap();
        for (domain, direct) in [("example.org",true),("img.example.org",true),
            ("api.example.org",false),("x.api.example.org",true),
            ("notexample.org",false),("external.example",false)] {
            let expected = if direct { RuleAction::Direct } else { RuleAction::Proxy("SmartVPN".into()) };
            assert_eq!(rules.evaluate(&RuleContext { domain: Some(domain), ..Default::default() }),Some(&expected),"{domain}");
        }
    }
    #[test]
    fn app_and_site_policies_survive_reload_and_build_independent_routes() {
        let mut state = PersistedState::default();
        state.site_routes = serde_json::from_value(json!([{"host":"example.org","action":"policy",
            "includeSubdomains":true,"targetNodes":["A","B"]}])).unwrap();
        state.app_groups = serde_json::from_value(json!([{"id":"games","name":"Games","enabled":true,
            "apps":["com.example.game"],"targetType":"policy","targetNodes":["B","A"]}])).unwrap();
        let restored = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        let proxies: Vec<_> = ["A","B"].iter().map(|name| json!({
            "type":"socks5","name":name,"server":"127.0.0.1","port":1080
        })).collect();
        let yaml = build_engine_yaml(&restored, &proxies).unwrap();
        let doc: Value = serde_yaml_ng::from_str(&yaml).unwrap();
        for (i, rule, members) in [(1,"DOMAIN-SUFFIX,example.org",["A","B"]),
                                    (2,"PROCESS-NAME,com.example.game",["B","A"])] {
            let group = &doc["proxy-groups"][i];
            assert_eq!(group["proxies"],json!(members));
            assert!(doc["rules"].as_array().unwrap().contains(&json!(format!("{rule},{}",group["name"].as_str().unwrap()))));
        }
        smartvpn_engine::config_bridge::build_router_from_clash_yaml(&yaml,None).unwrap();
    }

    #[test]
    fn saved_hop_policies_drive_global_and_app_rules_after_reload() {
        let mut state = PersistedState::default();
        state.chains = serde_json::from_value(json!([{
            "id": "policy", "name": "route", "hops": ["A", "B"],
            "backups": {"A": ["C"], "B": ["D"]}
        }]))
        .unwrap();
        state.active_chain_id = "policy".into();
        state.app_groups = serde_json::from_value(json!([{
            "id": "app", "name":"app", "apps":["app.test"], "enabled":true,
            "targetType":"chain", "targetChainId":"policy"
        }]))
        .unwrap();
        let restored = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        let proxies: Vec<_> = ["A", "B", "C", "D"].iter().map(|name| json!({
            "name": name, "type":"trojan", "server":"localhost", "port":443, "password":"test"
        })).collect();
        let yaml = build_engine_yaml(&restored, &proxies).unwrap();
        let doc: Value = serde_yaml_ng::from_str(&yaml).unwrap();
        let groups = &doc["proxy-groups"];
        let nodes = doc["proxies"].as_array().unwrap();
        // Both candidates of the exit stage must dial through the entry policy.
        assert_eq!(groups[1]["proxies"], json!([nodes[4]["name"],nodes[5]["name"]]));
        assert_eq!(groups[2]["proxies"], json!([nodes[6]["name"],nodes[7]["name"]]));
        assert_eq!(nodes[6]["dialer-proxy"], groups[1]["name"]);
        assert_eq!(nodes[7]["dialer-proxy"], groups[1]["name"]);
        assert_eq!(groups[0]["proxies"], json!([groups[2]["name"]]));
        assert_eq!(doc["rules"][0], format!("PROCESS-NAME,app.test,{}", groups[2]["name"].as_str().unwrap()));
        smartvpn_engine::config_bridge::build_router_from_clash_yaml(&yaml, None).unwrap();
        assert!(build_engine_yaml(&restored, &proxies[..1]).is_err());
    }

    #[test]
    fn session_setting_belongs_to_one_chain_candidate() {
        let mut state = PersistedState::default();
        state.chains = serde_json::from_value(json!([{
            "id":"route","name":"route","hops":["A","B"],"backups":{"A":["C"]},
            "sessions":{"C":"mux"}
        }])).unwrap();
        state.active_chain_id = "route".into();
        let proxies: Vec<_> = ["A","B","C"].iter().map(|name| json!({
            "name":name,"type":"trojan","server":"localhost","port":443,"password":"test"
        })).collect();
        let yaml = build_engine_yaml(&state, &proxies).unwrap();
        let doc: Value = serde_yaml_ng::from_str(&yaml).unwrap();
        assert_eq!(doc["proxies"][4]["smartvpn-session"], "mux");
        assert_eq!(doc["proxy-groups"][1]["proxies"][1], doc["proxies"][4]["name"]);
        for original in &doc["proxies"].as_array().unwrap()[..3] {
            assert!(original.get("smartvpn-session").is_none());
        }
        smartvpn_engine::config_bridge::build_router_from_clash_yaml(&yaml, None).unwrap();
    }

    #[test]
    fn app_groups_share_chain_and_preserve_global_route() {
        let chain = |id: &str, hops: &[&str]| ProxyChain {
            sessions: Default::default(),
            backups: Default::default(),
            id: id.into(),
            name: id.into(),
            hops: hops.iter().map(|s| s.to_string()).collect(),
        };
        let mut state = PersistedState::default();
        state.active_chain_id = "global".into();
        state.chains = vec![
            chain("global", &["A", "C"]),
            chain("apps", &["B", "A", "C"]),
        ];
        state.app_groups = ["app.a", "app.b"]
            .iter()
            .map(|app| {
                serde_json::from_value(json!({
                    "id": app, "name": app, "enabled": true, "apps": [app],
                    "targetType": "chain", "targetChainId": "apps"
                }))
                .unwrap()
            })
            .collect();
        let proxies: Vec<_> = ["A", "B", "C"].iter().map(|name| json!({
            "name": name, "type": "trojan", "server": "localhost", "port": 443, "password": "fixture"
        })).collect();
        state.domestic_web = true;
        let yaml = engine_yaml(&state, &proxies, &["223.5.5.0/24".into()]).unwrap();
        let engine =
            smartvpn_engine::config_bridge::build_router_from_clash_yaml(&yaml, None).unwrap();
        let doc: Value = serde_yaml_ng::from_str(&yaml).unwrap();
        let nodes = doc["proxies"].as_array().unwrap();
        assert_eq!(nodes.len(), 6);
        assert_eq!(nodes[3]["dialer-proxy"], "A");
        assert_eq!(nodes[4]["dialer-proxy"], "B");
        assert_eq!(nodes[5]["dialer-proxy"], nodes[4]["name"]);
        assert_eq!(doc["proxy-groups"][0]["proxies"][0], nodes[3]["name"]);
        for (i, app) in ["app.a", "app.b"].iter().enumerate() {
            assert_eq!(
                doc["rules"][i],
                format!("PROCESS-NAME,{app},{}", nodes[5]["name"].as_str().unwrap())
            );
        }
        use smartvpn_engine::rule::{RuleAction, RuleContext};
        for (process, target) in [
            ("app.a", nodes[5]["name"].as_str().unwrap()),
            ("app.b", nodes[5]["name"].as_str().unwrap()),
            ("other.app", "SmartVPN"),
        ] {
            let context = RuleContext {
                process_name: Some(process),
                ..Default::default()
            };
            assert_eq!(
                engine.router.rules.evaluate(&context),
                Some(&RuleAction::Proxy(target.into()))
            );
        }
        let domestic = "223.5.5.5".parse().unwrap();
        for (process, expected) in [
            (
                "app.a",
                RuleAction::Proxy(nodes[5]["name"].as_str().unwrap().into()),
            ),
            ("other.app", RuleAction::Direct),
        ] {
            let context = RuleContext {
                process_name: Some(process),
                ip: Some(domestic),
                domain: None,
            };
            assert_eq!(engine.router.rules.evaluate(&context), Some(&expected));
        }
        state.chains[1].hops[1] = "missing".into();
        assert!(build_engine_yaml(&state, &proxies)
            .unwrap_err()
            .contains("missing"));
    }
}
