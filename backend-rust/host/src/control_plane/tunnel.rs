#[path = "../../../../shared/chain_plan.rs"]
mod chain_plan;
pub(super) use chain_plan::ProbePath;
use super::state::{PersistedState, RuntimeState, TunnelReport};
use serde_json::{json, Value};
use smartvpn_engine::{router::Router, ForwardingCheck};
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::task::JoinHandle;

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
    let known: HashSet<_> = proxies.iter().filter_map(|p| p["name"].as_str()).collect();
    let require_node = |name: &str| {
        if known.contains(name) {
            Ok(())
        } else {
            Err(format!("指定的节点「{name}」不存在，请在更新订阅后重新选择"))
        }
    };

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
        for node in chain.hops.iter().chain(chain.backups.values().flatten()) {
            require_node(node).map_err(|e| format!("代理链「{}」{e}", chain.name))?;
        }
        let mut catalog = std::borrow::Cow::Borrowed(proxies);
        if !chain.sessions.is_empty() {
            chain_plan::apply_sessions(catalog.to_mut(), &chain.sessions, true)
                .map_err(|e| e.to_string())?;
        }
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

    let mut route_groups = Vec::new();
    for (i, site) in persisted.site_routes.iter().enumerate().filter(|(_, s)| !s.target_nodes.is_empty()) {
        for node in &site.target_nodes {
            require_node(node).map_err(|e| format!("网站规则「{}」{e}", site.clash_rule(i)))?;
        }
        route_groups.push(super::site_routes::policy_group(
            &site.target(i),
            &site.target_nodes,
            &known,
            true,
        )?);
    }
    let mut rules = Vec::new();
    if persisted.dns_protection {
        rules.extend([53, 853].map(|port| format!("DST-PORT,{port},REJECT")));
    }
    rules.extend(
        persisted
            .site_routes
            .iter()
            .enumerate()
            .map(|(i, r)| r.clash_rule(i)),
    );
    for g in persisted.app_groups.iter().filter(|g| g.enabled) {
        let target = match g.target_type.as_str() {
            "direct" => "DIRECT".to_owned(),
            "reject" => "REJECT".to_owned(),
            "node" => {
                require_node(&g.target_node).map_err(|e| format!("应用分组「{}」{e}", g.name))?;
                g.target_node.clone()
            }
            "policy" => {
                for node in &g.target_nodes {
                    require_node(node).map_err(|e| format!("应用分组「{}」{e}", g.name))?;
                }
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
    let mut policy_issues = std::collections::BTreeMap::new();
    if persisted.import_policy == "enabled" {
        for (index, raw) in super::subs::active_rules(persisted).enumerate() {
            match super::subs::applied_rule(persisted, raw, !ranges.is_empty()) {
                Ok(line) => rules.push(line),
                Err(reason) => {
                    policy_issues.insert(index.to_string(), reason);
                }
            }
        }
    }
    if persisted.domestic_web && !ranges.is_empty() {
        rules.extend(smartvpn_engine::domestic::direct_rules());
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
    let mut doc = json!({
        "smartvpn-china-ranges": ranges,
        "smartvpn-policy-issues": policy_issues,
        "smartvpn-block-stun": persisted.webrtc_protection,
        "mixed-port": 0,
        "dns": {
            "enable": persisted.dns_protection,
            "listen": "0.0.0.0:1053"
        },
        "rules": rules
    });
    doc["proxies"] = Value::Array(active_proxies);
    doc["proxy-groups"] = Value::Array(policy_groups);

    serde_yaml_ng::to_string(&doc).map_err(|e| format!("YAML serialize failed: {e}"))
}

pub(super) fn mixed_bind_addr(allow_lan: bool, port: u16) -> SocketAddr {
    let ip = if allow_lan { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST };
    SocketAddr::from((ip, port))
}

pub(super) async fn start_mixed(
    router: Arc<smartvpn_engine::router::Router>,
    allow_lan: bool,
    port: u16,
    health: smartvpn_engine::tun::TunnelHealth,
) -> Result<(u16, JoinHandle<()>), String> {
    let addr = mixed_bind_addr(allow_lan, port);
    let server = smartvpn_engine::inbound::MixedServer::bind(addr, router).await
        .map_err(|e| format!("bind HTTP/SOCKS5 proxy at {addr}: {e}"))?;
    let port = server.local_addr().map_err(|e| format!("read HTTP/SOCKS5 proxy address: {e}"))?.port();
    let task = tokio::spawn(async move {
        if let Err(e) = server.serve_monitored(health).await {
            eprintln!("HTTP/SOCKS5 proxy stopped: {e}");
        }
    });
    Ok((port, task))
}

pub(super) fn reconfigure_router(state: &RuntimeState, router: &Arc<Router>) -> Result<(), String> {
    configure_router(state, router, state.all_proxy_values().into(), true)
}

fn configure_router(
    state: &RuntimeState,
    router: &Arc<Router>,
    catalog: Arc<[Value]>,
    live: bool,
) -> Result<(), String> {
    let settings = &state.persisted;
    let chain = state.active_chain();
    let hops = if let Some(chain) = chain {
        chain.hops.clone()
    } else {
        let name = if settings.selected_node.is_empty() {
            catalog
                .first()
                .and_then(|n| n["name"].as_str())
                .ok_or("没有可用节点")?
        } else {
            &settings.selected_node
        };
        if !catalog.iter().any(|p| p["name"] == name) {
            return Err("选择的节点已失效".into());
        }
        vec![name.to_owned()]
    };
    let verified = if settings.locked_region.is_empty() {
        if settings.adaptive.mode == smartvpn_engine::adaptive::Mode::Manual
            && settings.path_checks.enabled
        {
            let origin = hops.last().ok_or("缺少主线路")?;
            let mut pool = std::collections::HashMap::new();
            if let Some(country) = settings
                .regions
                .get(origin)
                .and_then(|r| r["country"].as_str())
            {
                let verified = super::regions::pool(state, country);
                if verified.contains(origin) {
                    for name in verified {
                        pool.insert(
                            name.clone(),
                            settings.regions[&name]["expires"]
                                .as_i64()
                                .unwrap_or_default(),
                        );
                    }
                }
            }
            pool.insert(origin.clone(), i64::MAX);
            Some(pool)
        } else {
            None
        }
    } else {
        let pool = super::regions::pool(state, &settings.locked_region);
        let exit = hops.last().ok_or("未设置出口")?;
        if !pool.contains(exit)
            || chain
                .and_then(|c| c.backups.get(exit))
                .is_some_and(|b| b.iter().any(|name| !pool.contains(name)))
        {
            return Err("出口未通过锁定地区验证".into());
        }
        Some(
            pool.into_iter()
                .map(|name| {
                    let expiry = settings.regions[&name]["expires"]
                        .as_i64()
                        .unwrap_or_default();
                    (name, expiry)
                })
                .collect(),
        )
    };
    let manual_override = if live && settings.adaptive.mode == smartvpn_engine::adaptive::Mode::Manual
        && !settings.path_checks.enabled
    {
        let yaml = engine_yaml(settings, &catalog, &[])?;
        let bundle = smartvpn_engine::config_bridge::build_router_from_clash_yaml(&yaml, None)
            .map_err(|e| e.to_string())?;
        if !bundle.router.outbounds.contains_key("SmartVPN") {
            return Err("主出站不可用".into());
        }
        Some(bundle.router)
    } else {
        None
    };
    router
        .configure(
            smartvpn_engine::adaptive::Plan {
                policy: settings.adaptive,
                tuning: settings.tuning.clone(),
                history_dir: Some(state.home.clone()),
                health: json!(settings.health_params),
                catalog,
                hops,
                backups: chain.map(|c| c.backups.clone()).unwrap_or_default(),
                sessions: chain
                    .map(|c| c.sessions.clone().into_iter().collect())
                    .unwrap_or_default(),
                path_checks: settings.path_checks.enabled,
                verified,
                manual_override,
                locked_country: (!settings.locked_region.is_empty())
                    .then(|| settings.locked_region.clone()),
            },
            &tokio::runtime::Handle::current(),
        )
        .map_err(|e| e.to_string())
}

pub(super) fn commit_routing(
    state: &mut RuntimeState,
    previous: PersistedState,
) -> Result<(), String> {
    if state.pending_forwarding.is_some() {
        state.persisted = previous;
        return Err("正在验证代理链，请稍后再修改线路".into());
    }
    if let Err(e) = state.save() {
        state.persisted = previous;
        return Err(e);
    }
    if let Some(handle) = state.tun_handle {
        let result = smartvpn_engine::ffi::tun_router(handle)
            .map_err(|e| e.to_string())
            .and_then(|router| reconfigure_router(state, &router));
        if let Err(e) = result {
            state.persisted = previous;
            state
                .save()
                .map_err(|err| format!("{e}；恢复设置失败：{err}"))?;
            return Err(e);
        }
        // Reconfiguration replaces the SmartVPN route, not the TUN's individual
        // named outbounds. Keep the start-time catalog so a subscription refresh
        // cannot make those stale dialers look current to single-node probes.
        state.probe_chain = state.active_chain().cloned();
    }
    Ok(())
}

pub(super) async fn connect(shared: &tokio::sync::Mutex<RuntimeState>) -> Result<(), String> {
    let mut state = shared.lock().await;
    if state.tun_handle.is_some() {
        if state.tunnel_health.failed() {
            reap_failed(&mut state).await;
            return Err("隧道已停止，请重新授权并连接".to_owned());
        }
        return if state.connected {
            Ok(())
        } else {
            Err("代理链正在验证中".into())
        };
    }
    let (handle, router) = start_tun(&mut state).await?;
    let result = if state.active_chain().is_some() {
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        state.pending_forwarding = Some(cancel);
        drop(state);
        // Revocation and shutdown must be able to interrupt even a stuck handshake.
        let check = tokio::select! {
            _ = cancelled => return Err("代理链验证已取消".into()),
            result = check_forwarding(&router) => result,
        };
        state = shared.lock().await;
        if state.tun_handle != Some(handle) {
            return Err("代理链验证期间隧道已关闭或更换".into());
        }
        state.pending_forwarding = None;
        check.map(Some)
    } else {
        Ok(None)
    };
    drop(router);
    finish_start(&mut state, result).await
}

async fn check_forwarding(router: &Router) -> Result<ForwardingCheck, String> {
    let outbound = router
        .outbounds
        .get("SmartVPN")
        .ok_or("当前代理出站不存在")?;
    router
        .adaptive
        .wait_for_exit()
        .await
        .map_err(|e| e.to_string())?;
    smartvpn_engine::verify_forwarding(outbound)
        .await
        .map_err(|e| format!("代理线路未通过 HTTPS 转发验证。{e}"))
}

async fn finish_start(
    state: &mut RuntimeState,
    validation: Result<Option<ForwardingCheck>, String>,
) -> Result<(), String> {
    let ready = validation.and_then(|delay| {
        if state.tunnel_health.failed() {
            return Err("连接期间隧道已停止".into());
        }
        let fd = state.tun_fd.ok_or("VPN 授权已撤销")?;
        state.bridge.tunnel_status(fd, true)?;
        Ok(delay)
    });
    let delay = match ready {
        Ok(delay) => delay,
        Err(cause) => {
            state.push_event("tunnel", "代理连接失败", &cause, false);
            state.tun_fd = None;
            state.tunnel_report = None;
            let stopped = stop_tun(state).await;
            state.bridge.drop_tunnel();
            stopped.map_err(|e| format!("{cause}；停止隧道失败：{e}"))?;
            return Err(cause);
        }
    };
    state.connected = true;
    smartvpn_engine::adaptive::changed();
    let message = match delay {
        Some(check) if check.relay_rechecked => format!(
            "HY2 中继无 QUIC 回包，原线路重新验证 HTTPS 转发通过（{} ms）",
            check.elapsed_ms
        ),
        Some(check) => format!("代理链 HTTPS 转发验证通过（{} ms）", check.elapsed_ms),
        None => "libsmartvpn_engine.so 已接管流量".into(),
    };
    state.push_event("tunnel", "纯 Rust TUN 已启动", &message, true);
    Ok(())
}

async fn start_tun(state: &mut RuntimeState) -> Result<(i64, Arc<Router>), String> {
    let fd = state.tun_fd.ok_or("VPN tunnel is not authorized yet")?;
    let proxies: Arc<[Value]> = state.all_proxy_values().into();
    if proxies.is_empty() {
        return Err("no proxy nodes available; add or refresh a subscription first".to_owned());
    }
    let ranges = if state.persisted.domestic_web {
        &state.china.rows[..]
    } else {
        &[]
    };
    if !state.persisted.locked_region.is_empty() {
        let pool = super::regions::pool(state, &state.persisted.locked_region);
        if let Some(chain) = state.active_chain() {
            let exit = chain.hops.last().ok_or("代理链缺少出口")?;
            if std::iter::once(exit)
                .chain(chain.backups.get(exit).into_iter().flatten())
                .any(|n| !pool.contains(n))
            {
                return Err("代理链出口或其备用节点未通过锁定地区验证".into());
            }
        } else if !pool.contains(&state.persisted.selected_node) {
            state.persisted.selected_node =
                pool.into_iter().next().ok_or("锁定地区没有已验证节点")?;
        }
    }
    let profile = &state.persisted;
    let yaml = engine_yaml(profile, &proxies, ranges)?;
    if yaml.as_bytes().contains(&0) {
        return Err("invalid YAML NUL byte".to_owned());
    }
    let protect = state.bridge.protect_hook();
    let resolve = state.bridge.resolve_hook();
    let handle = unsafe {
        smartvpn_engine::ffi::start_managed_tun(
            fd,
            &yaml,
            protect,
            resolve,
            state.tunnel_health.clone(),
            smartvpn_engine::ffi::TunOptions {
                strict_exit: profile.tuning.strict_exit
                    && profile.adaptive.mode == smartvpn_engine::adaptive::Mode::Fixed,
                system_proxy_dns: cfg!(target_os = "android")
                    && !profile.dns_protection
                    && !profile.strict_privacy,
            },
        )
    }
        .map_err(|err| format!("pure-Rust TUN engine start failed: {err}"))?;
    state.tun_handle = Some(handle);
    let mixed = async {
        let router = smartvpn_engine::ffi::tun_router(handle).map_err(|e| e.to_string())?;
        if let Some(report) = &state.tunnel_report {
            router.uplink_changed(&report.uplink_type);
        }
        // The probe identity and recovery plan refer to exactly the same
        // immutable start-time node definitions, even after a live refresh.
        configure_router(state, &router, proxies.clone(), false)?;
        let (port, task) =
            start_mixed(router.clone(), profile.allow_lan, profile.socks_port, state.tunnel_health.clone()).await?;
        Ok::<_, String>((router, port, task))
    }.await;
    let (router, port, task) = match mixed {
        Ok(started) => started,
        Err(error) => {
            stop_tun(state).await.map_err(|e| format!("{error}; rollback failed: {e}"))?;
            return Err(error);
        }
    };
    state.mixed_port = port;
    state.mixed_task = Some(task);
    state.probe_nodes = proxies;
    state.probe_chain = state.active_chain().cloned();
    state.traffic.attach(router.traffic.clone());
    tokio::spawn(
        state
            .tunnel_health
            .clone()
            .sample_until_drop(Arc::downgrade(&router)),
    );
    state.china.active = !ranges.is_empty();
    Ok((handle, router))
}

/// The active dialer owns the fault. Read it again after acquiring the state
/// lock so a probe of another route or a replaced tunnel cannot change the UI.
pub(super) fn sync_chain_status(state: &mut RuntimeState) -> Result<(), String> {
    if !state.connected || state.tunnel_health.failed() {
        return Ok(());
    }
    let handle = state.tun_handle.ok_or("已连接的 VPN 缺少隧道句柄")?;
    let router = smartvpn_engine::ffi::tun_router(handle).map_err(|e| e.to_string())?;
    update_chain_status(state, router.adaptive.chain_issue())
}

fn update_chain_status(
    state: &mut RuntimeState,
    issue: Option<smartvpn_engine::dialer::ChainIssue>,
) -> Result<(), String> {
    if state.reported_issue == issue {
        return Ok(());
    }
    let fd = state.tun_fd.ok_or("VPN 授权已撤销")?;
    state.bridge.tunnel_status(fd, issue.is_none())?;
    state.reported_issue = issue;
    match issue {
        Some(error) => state.push_event("tunnel", "代理链异常", error.message(), false),
        None => state.push_event("tunnel", "代理链恢复", "当前线路的代理会话可用", true),
    }
    Ok(())
}

/// Called by the host even when the Flutter activity is in the background.
/// A stale notification after manual disconnect must not stop a new session.
pub(super) async fn reap_failed(state: &mut RuntimeState) {
    if !state.tunnel_health.failed() || state.tun_handle.is_none() {
        return;
    }
    state.tun_fd = None;
    state.tunnel_report = None;
    let _ = stop_tun(state).await;
    state.bridge.drop_tunnel();
}

pub async fn stop_tun(state: &mut RuntimeState) -> Result<(), String> {
    state.pending_forwarding = None;
    state.reported_issue = None;
    let failed = state.tunnel_health.failed();
    state.mixed_port = 0;
    let mut mixed_result = Ok(());
    if let Some(task) = state.mixed_task.take() {
        task.abort();
        if let Err(e) = task.await {
            if !e.is_cancelled() {
                mixed_result = Err(format!("stop HTTP/SOCKS5 proxy: {e}"));
            }
        }
    }
    state.probe_nodes = Arc::default();
    state.probe_chain = None;
    state.china.active = false;
    if let Some(handle) = state.tun_handle.take() {
        let rc = smartvpn_engine::ffi::smartvpn_engine_tun_stop_v1(handle);
        // -2 means the already-terminated worker reported its original error.
        // Always clear session state, even on join failure.
        if rc != 0 && !(failed && rc == -2) {
            mixed_result = Err(format!("failed to stop TUN: {rc}"));
        }
    }
    if state.connected {
        state.connected = false;
        smartvpn_engine::adaptive::changed();
        if failed {
            state.push_event("tunnel", "隧道恢复失败", "已停止 VPN，请重新连接", false);
        } else {
            state.tunnel_health.note(smartvpn_engine::tun::Incident::Stopped, None, 0);
            state.push_event("tunnel", "代理已断开", "纯 Rust TUN 已停止", true);
        }
    }
    state.traffic_snapshot = json!({"available":false,"reason":"未连接"});
    state.traffic.finish()?;
    mixed_result
}

pub async fn apply_tunnel_report(
    state: &mut RuntimeState,
    authorized: bool,
    fd: i32,
    info_json: &str,
) -> Result<(), String> {
    if !authorized || fd < 0 {
        state.tun_fd = None;
        state.tunnel_report = None;
        return stop_tun(state).await;
    }
    let report: TunnelReport = serde_json::from_str(info_json).unwrap_or_default();
    if state.tun_fd == Some(fd)
        && report.uplink_generation > 0
        && state
            .tunnel_report
            .as_ref()
            .is_some_and(|last| report.uplink_generation != last.uplink_generation)
    {
        if let Some(router) = state
            .tun_handle
            .and_then(|h| smartvpn_engine::ffi::tun_router(h).ok())
        {
            router.uplink_changed(&report.uplink_type);
        }
    }
    state.tun_fd = Some(fd);
    state.tunnel_report = Some(report);
    Ok(())
}

pub(super) async fn check_path(shared: &tokio::sync::Mutex<RuntimeState>) -> Value {
    let state = shared.lock().await;
    let interface = state
        .tunnel_report
        .as_ref()
        .map(|r| r.interface.as_str())
        .unwrap_or("")
        .to_owned();
    let inactive = |reason: &str| {
        json!({
            "ok":false,"active":false,"rustEngine":true,"interface":interface,"message":reason,
            "checks":[{"name":"VPN 隧道","state":"warn","detail":reason,"value":interface}]
        })
    };
    let Some(handle) = state
        .tun_handle
        .filter(|_| state.connected && !state.tunnel_health.failed())
    else {
        return inactive(if state.pending_forwarding.is_some() {
            "正在验证代理链"
        } else {
            "VPN 尚未连接"
        });
    };
    let router = match smartvpn_engine::ffi::tun_router(handle) {
        Ok(router) => router,
        Err(e) => return inactive(&format!("无法读取当前路由：{e}")),
    };
    let route = router.adaptive.active_label();
    drop(state);
    let result = check_forwarding(&router).await;
    let state = shared.lock().await;
    if state.tun_handle != Some(handle)
        || !state.connected
        || state.tunnel_health.failed()
        || route != router.adaptive.active_label()
    {
        return inactive("检查期间连接或线路已变化，请重新检查");
    }
    let (status, detail, value) = match result {
        Ok(check) => {
            let detail = if check.relay_rechecked {
                "HY2 中继无 QUIC 回包，原线路重新验证已返回 HTTP 204"
            } else {
                "当前代理线路已返回 HTTP 204"
            };
            ("ok", detail.to_owned(), format!("{} ms", check.elapsed_ms))
        }
        Err(e) => ("fail", e, String::new()),
    };
    json!({
        "ok":status=="ok","active":true,"rustEngine":true,"interface":interface,"message":detail,
        "checks":[
            {"name":"VPN 隧道","state":"ok","detail":"系统已建立隧道，内核正在运行","value":interface},
            {"name":"HTTPS 转发","state":status,"detail":detail,"value":value}
        ]
    })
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
    async fn chain_faults_are_reported_once_without_disconnecting_the_tunnel() {
        use super::super::state::NoopBridge;
        use smartvpn_engine::dialer::ChainIssue;
        let dir = std::env::temp_dir().join(format!("smartvpn-alert-{}", rand::random::<u64>()));
        let mut state = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        state.connected = true;
        state.tun_fd = Some(123);
        let before = state.persisted.events.len();
        for _ in 0..2 {
            update_chain_status(&mut state, Some(ChainIssue::SetupTimeout)).unwrap();
        }
        assert_eq!(state.persisted.events.len(), before + 1);
        assert_eq!(state.persisted.events[0].detail, "代理链建连超时");
        assert!(!state.persisted.events[0].ok);
        assert!(state.connected);
        update_chain_status(&mut state, None).unwrap();
        assert_eq!(state.persisted.events.len(), before + 2);
        assert!(state.persisted.events[0].ok);
        update_chain_status(&mut state, Some(ChainIssue::SilentRelay)).unwrap();
        stop_tun(&mut state).await.unwrap();
        assert_eq!(state.reported_issue, None);
        assert!(!state.connected);
        drop(state);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn failing_forwarding_rolls_back_even_with_a_live_listener() {
        use super::super::state::NoopBridge;
        let dir = std::env::temp_dir().join(format!("smartvpn-gate-{}", rand::random::<u64>()));
        let mut state = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        let router = smartvpn_engine::config_bridge::build_router_from_clash_yaml(
            "mixed-port: 0\nrules: ['MATCH,DIRECT']",
            None,
        )
        .unwrap()
        .router;
        // The health check may never substitute DIRECT for a missing SmartVPN outbound.
        assert!(check_forwarding(&router)
            .await
            .unwrap_err()
            .contains("出站不存在"));
        let (port, listener) = start_mixed(router, false, 0, state.tunnel_health.clone())
            .await
            .unwrap();
        state.mixed_port = port;
        state.mixed_task = Some(listener);
        state.tun_fd = Some(100);
        state.tunnel_report = Some(Default::default());
        let cause = "代理线路未通过 HTTPS 转发验证";
        assert_eq!(
            finish_start(&mut state, Err(cause.into()))
                .await
                .unwrap_err(),
            cause
        );
        assert!(!state.connected);
        assert!(state.tun_fd.is_none() && state.tunnel_report.is_none());
        assert!(state.mixed_task.is_none());
        assert_eq!(state.mixed_port, 0);
        assert!(!state.persisted.events[0].ok);
        let rebound = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        drop(rebound);
        let shared = tokio::sync::Mutex::new(state);
        let checks = check_path(&shared).await;
        assert_eq!(checks["active"], false);
        assert_eq!(checks["ok"], false);
        assert_eq!(checks["checks"][0]["state"], "warn");
        drop(shared);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn pending_forwarding_rejects_route_changes_and_is_cancelled_on_revoke() {
        use super::super::state::NoopBridge;
        let dir = std::env::temp_dir().join(format!("smartvpn-pending-{}", rand::random::<u64>()));
        let mut state = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        state.tun_fd = Some(102);
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        state.pending_forwarding = Some(cancel);
        state.persisted.selected_node = "saved".into();
        let previous = state.persisted.clone();
        state.persisted.selected_node = "replacement".into();
        assert!(commit_routing(&mut state, previous)
            .unwrap_err()
            .contains("正在验证"));
        assert_eq!(state.persisted.selected_node, "saved");
        apply_tunnel_report(&mut state, false, 0, "{}")
            .await
            .unwrap();
        assert!(cancelled.await.is_err());
        assert!(!state.connected && state.tun_fd.is_none());
        drop(state);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn terminal_failure_releases_android_state_once_and_respects_revoke() {
        use super::super::state::{NoopBridge, RuntimeState};
        use smartvpn_engine::tun::Incident;
        let dir = std::env::temp_dir().join(format!("smartvpn-reap-{}", rand::random::<u64>()));
        let mut state = RuntimeState::load(&dir, std::sync::Arc::new(NoopBridge)).unwrap();
        state.connected = true;
        state.tun_handle = Some(-1);
        state.tun_fd = Some(104);
        state.mixed_port = 4321;
        state.tunnel_health.note(Incident::Exhausted, None, 3);
        // A queued wakeup from the previous tunnel cannot close a replacement.
        state.tunnel_health.note(Incident::TunnelStarted, None, 0);
        reap_failed(&mut state).await;
        assert!(state.connected);
        assert_eq!(state.tun_fd, Some(104));

        state.tunnel_health.note(Incident::Exhausted, None, 3);
        reap_failed(&mut state).await;
        assert!(!state.connected && state.tun_handle.is_none());
        assert!(state.tun_fd.is_none() && state.tunnel_report.is_none());
        assert_eq!(state.mixed_port, 0);
        assert!(!state.persisted.events[0].ok);
        let count = state.persisted.events.len();
        reap_failed(&mut state).await;
        assert_eq!(count, state.persisted.events.len());
        apply_tunnel_report(&mut state, false, 0, "{}").await.unwrap();
        assert!(start_tun(&mut state).await.err().unwrap().contains("not authorized"));
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn socks_node(name: &str) -> Value {
        json!({"name":name,"type":"socks5","server":"127.0.0.1","port":1080})
    }

    #[tokio::test]
    async fn live_adaptive_chain_respects_verification_and_persists_on_android() {
        use crate::control_plane::state::NoopBridge;
        use smartvpn_engine::adaptive::{Energy, Mode};
        let dir = std::env::temp_dir().join(format!("smartvpn-adaptive-{}", rand::random::<u64>()));
        {
            let mut st = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
            st.persisted.merged_proxies = vec![socks_node("A"), socks_node("B"), socks_node("C")];
            st.persisted.chains = vec![ProxyChain {
                id: "1".into(),
                name: "live".into(),
                hops: vec!["A".into(), "C".into()],
                backups: std::collections::BTreeMap::from([("A".into(), vec!["B".into()])]),
                ..Default::default()
            }];
            st.persisted.active_chain_id = "1".into();
            st.persisted.adaptive.mode = Mode::Fixed;
            st.persisted.adaptive.energy = Energy::Saver;
            let yaml = engine_yaml(&st.persisted, &st.all_proxy_values(), &[]).unwrap();
            let mut router =
                smartvpn_engine::config_bridge::build_router_from_clash_yaml(&yaml, None)
                    .unwrap()
                    .router;
            Arc::get_mut(&mut router).unwrap().install_optimizer();
            let catalog: Arc<[Value]> = st.all_proxy_values().into();
            configure_router(&st, &router, catalog.clone(), false).unwrap();
            assert_eq!(Arc::strong_count(&catalog), 2);
            assert_eq!(router.adaptive.report()["active"], json!(["A", "C"]));
            let generation = router.adaptive.report()["generation"].clone();
            st.persisted.locked_region = "JP".into();
            assert!(reconfigure_router(&st, &router).is_err());
            assert_eq!(router.adaptive.report()["generation"], generation);
            st.persisted.regions.insert("C".into(),json!({
                "country":"JP", "expires":chrono::Utc::now().timestamp()+3600,
                "status":"verified", "fingerprint":crate::control_plane::regions::fingerprint(&socks_node("C"))
            }));
            reconfigure_router(&st, &router).unwrap();
            assert_eq!(router.adaptive.active_label().as_deref(), Some("A → C"));
            st.save().unwrap();
        }
        {
            let mut reload = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
            assert_eq!(reload.persisted.adaptive.mode, Mode::Fixed);
            assert_eq!(reload.persisted.adaptive.energy, Energy::Saver);
            assert_eq!(reload.active_chain().unwrap().hops, ["A", "C"]);
            reload.persisted.active_chain_id.clear();
            reload.persisted.selected_node = "SmartVPNAuto".into();
            reload.save().unwrap();
        }
        {
            let migrated = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
            assert!(migrated.persisted.selected_node.is_empty());
            assert_eq!(migrated.persisted.adaptive.mode, Mode::Auto);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn mixed_proxy_binds_serves_and_releases_the_reported_port() {
        use crate::control_plane::state::NoopBridge;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dir = std::env::temp_dir().join(format!("smartvpn-mixed-{}", rand::random::<u64>()));
        let mut st = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        let router = smartvpn_engine::config_bridge::build_router_from_clash_yaml(
            "mixed-port: 0\nrules: ['MATCH,DIRECT']", None,
        ).unwrap().router;
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = upstream.local_addr().unwrap();
        for (allow_lan, ip) in [(false, Ipv4Addr::LOCALHOST), (true, Ipv4Addr::UNSPECIFIED)] {
            assert_eq!(mixed_bind_addr(allow_lan, 1080), SocketAddr::from((ip, 1080)));
            let (port, task) = start_mixed(router.clone(), allow_lan, 0, Default::default()).await.unwrap();
            assert_ne!(port, 0);
            st.mixed_port = port;
            st.mixed_task = Some(task);
            assert_eq!(st.state_json()["mixedPort"], port);
            assert!(start_mixed(router.clone(), allow_lan, port, Default::default()).await.is_err());

            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut greeting = [0; 2];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 0]);
            let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
            request.extend(target.port().to_be_bytes());
            client.write_all(&request).await.unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..2], &[5, 0]);
            let (mut peer, _) = upstream.accept().await.unwrap();
            peer.write_all(b"S").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'S');
            drop(peer);
            drop(client);

            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
            client.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
            let expected = b"HTTP/1.1 200 Connection Established\r\n\r\n";
            let mut reply = vec![0; expected.len()];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, expected);
            let (mut peer, _) = upstream.accept().await.unwrap();
            peer.write_all(b"H").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'H');

            stop_tun(&mut st).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            })
            .await
            .unwrap();
            assert_eq!(st.state_json()["mixedPort"], 0);
            assert!(st.mixed_task.is_none());
            let (fixed, task) = start_mixed(router.clone(), allow_lan, port, Default::default()).await.unwrap();
            assert_eq!(fixed, port);
            st.mixed_task = Some(task);
            stop_tun(&mut st).await.unwrap();
        }
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn occupied_mixed_port_rolls_back_tun_and_allows_retry() {
        use crate::control_plane::state::NoopBridge;
        use std::os::{fd::AsRawFd, unix::net::UnixDatagram};
        let dir = std::env::temp_dir().join(format!("smartvpn-tun-rollback-{}", rand::random::<u64>()));
        let mut st = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        let (tun, _peer) = UnixDatagram::pair().unwrap();
        let occupied = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        st.tun_fd = Some(tun.as_raw_fd());
        st.persisted.socks_port = occupied.local_addr().unwrap().port();
        st.persisted.merged_proxies.push(socks_node("fixture"));
        assert!(start_tun(&mut st)
            .await
            .err()
            .unwrap()
            .contains("bind HTTP/SOCKS5 proxy"));
        assert!(!st.connected && st.tun_handle.is_none() && st.mixed_task.is_none());
        assert_eq!(st.mixed_port, 0);
        drop(occupied);
        start_tun(&mut st).await.unwrap();
        assert_eq!(st.mixed_port, st.persisted.socks_port);
        stop_tun(&mut st).await.unwrap();
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn subscription_and_saved_node_names_build_a_valid_router() {
        use crate::control_plane::{state::{ManualNode, NoopBridge, SavedSubscription}, subs};
        let subscription = |label: &str, names: &[&str]| SavedSubscription {
            label: label.into(),
            enabled: true,
            raw_proxies: names.iter().map(|name| socks_node(name)).collect(),
            ..Default::default()
        };
        let merged = subs::merge_enabled_subscriptions(&[
            subscription("feed", &["A", "A (feed) (2)", "DIRECT"]),
            subscription("feed", &["A"]),
            subscription("feed", &["A", "REJECT", "SmartVPN"]),
            subscription("", &["A"]),
            subscription("  ", &["A", "", " ", "GLOBAL"]),
        ]);
        let names = |nodes: &[Value]| nodes.iter().map(|n| n["name"].as_str().unwrap().to_owned()).collect::<Vec<_>>();
        assert_eq!(names(&merged), ["A", "A (feed) (2)", "DIRECT (feed)", "A (feed)",
            "A (feed) (3)", "REJECT (feed)", "SmartVPN (feed)", "A (2)", "A (3)", "(2)", "(3)", "GLOBAL (2)"]);
        let dir = std::env::temp_dir().join(format!("smartvpn-node-names-{}", rand::random::<u64>()));
        let mut state = RuntimeState::load(&dir, std::sync::Arc::new(NoopBridge)).unwrap();
        state.persisted.merged_proxies = merged.clone();
        assert_eq!(state.all_proxy_values(), merged);
        let yaml = build_engine_yaml(&state.persisted, &merged).unwrap();
        smartvpn_engine::config_bridge::build_router_from_clash_yaml(&yaml, None).unwrap();

        state.persisted.merged_proxies = ["A", "A", "DIRECT", "REJECT", "SmartVPN", ""]
            .iter().map(|name| socks_node(name)).collect();
        state.persisted.manual_nodes = ["A", "DIRECT"].iter().map(|&name| ManualNode {
            name: name.into(), proxy: socks_node(name), ..Default::default()
        }).collect();
        state.persisted.manual_nodes.push(ManualNode {
            name: "incomplete".into(),
            proxy: Value::Null,
            ..Default::default()
        });
        state.save().unwrap();
        drop(state);
        let state = RuntimeState::load(&dir, std::sync::Arc::new(NoopBridge)).unwrap();
        let nodes = state.all_proxy_values();
        assert_eq!(state.state_json()["health"]["poolSize"], nodes.len());
        assert_eq!(names(&nodes), ["A", "A (2)", "DIRECT (2)", "REJECT (2)", "SmartVPN (2)",
            "(2)", "A (3)", "DIRECT (3)"]);
        let yaml = build_engine_yaml(&state.persisted, &nodes).unwrap();
        smartvpn_engine::config_bridge::build_router_from_clash_yaml(&yaml, None).unwrap();
        drop(state);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stale_app_and_site_targets_fail_before_yaml_is_emitted() {
        let proxies = [socks_node("A"), socks_node("B")];
        let mut state = PersistedState::default();
        state.chains = serde_json::from_value(json!([{
            "id":"c","name":"主链","hops":["A","B"],"backups":{"B":["已删除"]}
        }])).unwrap();
        for kind in ["node", "policy", "chain"] {
            state.app_groups = serde_json::from_value(json!([{
                "id":"g","name":"游戏","apps":["com.example.game"],"enabled":true,
                "targetType":kind,"targetNode":"已删除","targetNodes":["A","已删除"],"targetChainId":"c"
            }])).unwrap();
            let err = build_engine_yaml(&state, &proxies).unwrap_err();
            assert!(err.contains("应用分组「游戏」") && err.contains("节点「已删除」不存在"), "{err}");
            state.app_groups[0].enabled = false;
            assert!(build_engine_yaml(&state, &proxies).is_ok());
        }
        state.site_routes = serde_json::from_value(json!([{
            "host":"example.org","action":"policy","includeSubdomains":false,"targetNodes":["A","已删除"]
        }])).unwrap();
        let err = build_engine_yaml(&state, &proxies).unwrap_err();
        assert!(err.contains("example.org") && err.contains("节点「已删除」不存在"), "{err}");
    }

    #[test]
    fn rust_tun_start_reports_the_cause() {
        let invalid = "mixed-port: 0\nproxy-groups: [{name: DIRECT, type: select, proxies: [DIRECT]}]\nrules: []";
        assert!(matches!(smartvpn_engine::config_bridge::build_router_from_clash_yaml(invalid, None),
            Err(e) if e.to_string() == "invalid or duplicate outbound name DIRECT"));
        #[cfg(unix)]
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        #[cfg(unix)]
        let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
        #[cfg(not(unix))]
        let fd = -1;
        let error = unsafe { smartvpn_engine::ffi::start_tun_v1(fd, invalid, None, None) }.unwrap_err();
        #[cfg(unix)]
        assert_eq!(error, "invalid or duplicate outbound name DIRECT");
        #[cfg(not(unix))]
        assert_eq!(error, "TUN stack is only supported on Unix");
    }

    #[tokio::test]
    async fn host_preserves_native_tun_start_failure() {
        use crate::control_plane::state::NoopBridge;
        let dir = std::env::temp_dir().join(format!("smartvpn-start-error-{}", rand::random::<u64>()));
        let mut state = RuntimeState::load(&dir, std::sync::Arc::new(NoopBridge)).unwrap();
        let mut node = socks_node("fixture");
        node["smartvpn-session"] = json!("invalid-mode");
        state.persisted.merged_proxies.push(node);
        #[cfg(unix)]
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        #[cfg(unix)]
        { state.tun_fd = Some(std::os::fd::AsRawFd::as_raw_fd(&file)); }
        #[cfg(not(unix))]
        { state.tun_fd = Some(0); }
        let cause = if cfg!(unix) {
            "unsupported session mode invalid-mode for fixture"
        } else {
            "TUN stack is only supported on Unix"
        };
        assert_eq!(
            start_tun(&mut state).await.err().unwrap(),
            format!("pure-Rust TUN engine start failed: {cause}")
        );
        assert!(!state.connected && state.tun_handle.is_none());
        drop(state);
        std::fs::remove_dir_all(dir).unwrap();
    }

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
        assert_eq!(
            doc["rules"][if restored.dns_protection { 2 } else { 0 }],
            format!(
                "PROCESS-NAME,app.test,{}",
                groups[2]["name"].as_str().unwrap()
            )
        );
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
                doc["rules"][i + if state.dns_protection { 2 } else { 0 }],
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
