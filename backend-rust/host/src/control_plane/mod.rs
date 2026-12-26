#[path = "../../../../shared/cfnext_panel.rs"]
mod cfnext_panel;
mod checks;
mod backup;
#[path = "../../../../shared/config_backup.rs"]
mod portable;
#[path = "../../../../shared/node_ip.rs"]
mod node_ip;
#[path = "../../../../shared/node_uri.rs"]
mod node_uri;
mod china;
mod legacy_chains;
mod regions;
mod traffic;
use smartvpn_store::traffic_archive;
#[path = "../../../../shared/traffic_api.rs"]
mod traffic_api;
#[path = "../../../../shared/tasks.rs"]
mod tasks;
pub mod nodes;
#[path = "../../../../shared/game_migration.rs"]
mod game_migration;
#[path = "../../../../shared/site_routes.rs"]
pub mod site_routes;
pub mod state;
pub mod subs;
use self::subs as subscriptions;
mod share {
    use serde_yaml_ng as share_yaml;
    include!("../../../../shared/node_share.rs");
}
pub mod tunnel;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming,
    header::{AUTHORIZATION, CONTENT_TYPE},
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use rand::RngCore;
use serde_json::{json, Value};
use state::{
    sanitize_chain_references, validate_app_groups, AppGroup, HealthParams, ManualNode,
    PathChecksConfig, PlatformBridge, ProxyChain, RuntimeState, SavedSubscription,
};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    net::Ipv4Addr,
    path::PathBuf,
    sync::Arc,
};
use tokio::{
    net::TcpListener,
    sync::{oneshot, Mutex},
};

fn original_node_share(state: &RuntimeState, name: &str) -> anyhow::Result<subs::OriginalNode> {
    use anyhow::Context;

    fn inline_original(uri: &str) -> anyhow::Result<subs::OriginalNode> {
        let mut catalog = subs::parse(uri)?;
        anyhow::ensure!(catalog.proxies.len() == 1, "原始配置必须只有一个节点");
        let name = catalog.proxies[0]["name"].as_str().expect("parsed node has a name");
        catalog.originals.remove(name).context("原始节点格式缺失")
    }

    let settings = &state.persisted;
    if !settings.merged_proxies.iter().any(|node| node["name"] == name) {
        let entry = settings.manual_nodes.iter().find(|entry| entry.name == name)
            .context("手动节点不存在")?;
        anyhow::ensure!(!entry.uri.is_empty(), "此节点在本机生成，请选择页面上的其它格式");
        return inline_original(&entry.uri);
    }
    let source = if settings.subscription_url == "__merged__" {
        subs::merged_subscription_nodes(&settings.subscriptions)
            .find(|(key, _, _)| key == name)
            .map(|(_, sub, proxy)| (sub, proxy))
    } else {
        settings.subscriptions.iter().find(|sub| sub.url == settings.subscription_url)
            .and_then(|sub| sub.raw_proxies.iter().find(|proxy| proxy["name"] == name)
                .map(|proxy| (sub, proxy)))
    };
    let (sub, proxy) = source.context("找不到此节点所属订阅")?;
    let key = proxy["name"].as_str().expect("parsed node has a name");
    if let Some(original) = sub.originals.get(key) {
        return Ok(original.clone());
    }
    let web_source = sub.url.starts_with("https://") || sub.url.starts_with("http://");
    anyhow::ensure!(!web_source, "此旧节点未记录原始格式，请刷新订阅或选择页面上的其它格式");
    inline_original(&sub.url)
}

enum MergeRequest<'a> {
    Scheduled,
    Subscriptions(&'a tasks::Progress),
    Nodes(&'a tasks::Progress),
}

struct ControlListener {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

pub struct ControlPlane {
    pub port: u16,
    pub token: String,
    pub state: Arc<Mutex<RuntimeState>>,
    listener: Mutex<Option<ControlListener>>,
    merge_lock: Mutex<()>,
    tasks: tasks::Tasks,
}

impl ControlPlane {
    pub async fn start(home: PathBuf, bridge: Arc<dyn PlatformBridge>) -> Result<Arc<Self>, String> {
        smartvpn_engine::transport::tls::ensure_crypto_provider();
        let mut token_bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut token_bytes);
        let token: String = token_bytes.iter().map(|b| format!("{b:02x}")).collect();

        let mut loaded = RuntimeState::load(&home, bridge)?;
        let health = smartvpn_engine::tun::TunnelHealth::persistent(
            &home, include_str!("../../../../smartvpn-rust/WINDOWS_VERSION").trim(),
        );
        loaded.tunnel_health = health.clone();
        let state = Arc::new(Mutex::new(loaded));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| format!("bind loopback failed: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?
            .port();

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let cp = Arc::new(Self {
            port,
            token,
            state,
            listener: Mutex::new(None),
            merge_lock: Mutex::new(()),
            tasks: Default::default(),
        });

        let state_ref = Arc::downgrade(&cp.state);
        tokio::spawn(async move {
            let mut interval = std::time::Duration::from_secs(5);
            loop {
                tokio::time::sleep(interval).await;
                let Some(shared) = state_ref.upgrade() else {
                    break;
                };
                let mut st = shared.lock().await;
                interval = st.persisted.adaptive.energy.history_interval();
                // The visible client already samples on demand. Do not duplicate its writes.
                if st.connected && st.traffic.due(interval) {
                    if let Err(e) = traffic::refresh(&mut st) {
                        st.traffic_snapshot = json!({"available":false,"reason":e});
                    }
                }
            }
        });
        let weak = Arc::downgrade(&cp);
        tokio::spawn(async move {
            let mut last_check = std::time::Instant::now();
            let mut last_merge_attempt = 0;
            let mut maintenance: Option<std::time::Instant> = None;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                let Some(cp) = weak.upgrade() else { break };
                if maintenance.is_none_or(|at| at.elapsed().as_secs() >= 3600) {
                    maintenance = Some(std::time::Instant::now());
                    let dir = cp.state.lock().await.home.clone();
                    tokio::task::spawn_blocking(move || {
                        let _ = traffic_api::maintain(&dir, true);
                    });
                }
                let (merge, check) = {
                    let st = cp.state.lock().await;
                    let hours = st.persisted.auto_merge_hours;
                    (
                        st.persisted.subscription_url == "__merged__"
                            && hours > 0
                            && chrono::Utc::now()
                                .timestamp()
                                .saturating_sub(st.persisted.last_merge_at.max(last_merge_attempt))
                                as i128
                                >= i128::from(hours) * 3600,
                        st.connected
                            && st.persisted.path_checks.enabled
                            && last_check.elapsed().as_secs()
                                >= st.persisted.path_checks.interval_sec,
                    )
                };
                if merge {
                    last_merge_attempt = chrono::Utc::now().timestamp();
                    let res = cp.handle_sub_merge(MergeRequest::Scheduled).await;
                    if !res.status().is_success() {
                        cp.state.lock().await.push_event(
                            "subscription",
                            "定时合并失败",
                            &res.status().to_string(),
                            false,
                        );
                    }
                }
                if check {
                    last_check = std::time::Instant::now();
                    let _response = cp.handle_run_path_checks().await;
                }
            }
        });
        let cp_srv = Arc::downgrade(&cp);
        let shared = cp.state.clone();
        let mut changes = smartvpn_engine::adaptive::subscribe();
        let task = tokio::spawn(async move {
            let mut clients = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    Some(result) = clients.join_next(), if !clients.is_empty() => {
                        if let Err(error) = result {
                            eprintln!("control connection task failed (panic={})", error.is_panic());
                            health.note(smartvpn_engine::tun::Incident::ControllerError, None, 0);
                        }
                    }
                    revision = changes.changed() => {
                        revision.expect("process-wide route publisher closed");
                        let mut st = shared.lock().await;
                        if let Err(error) = tunnel::sync_chain_status(&mut st) {
                            st.push_event("error", "更新代理链状态失败", &error, false);
                        }
                    }
                    _ = health.terminal_failure() => {
                        let mut st = shared.lock().await;
                        tunnel::reap_failed(&mut st).await;
                    }
                    accepted = listener.accept() => {
                        let (stream, _) = match accepted {
                            Ok(conn) => conn,
                            Err(err) => {
                                health.note(smartvpn_engine::tun::Incident::ControllerError, err.raw_os_error(), 0);
                                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                                continue;
                            }
                        };
                        let cp_conn = cp_srv.clone();
                        clients.spawn(async move {
                            let svc = hyper::service::service_fn(move |req| {
                                let cp_req = cp_conn.upgrade();
                                async move {
                                    let Some(cp_req) = cp_req else {
                                        return Ok(text_resp(StatusCode::SERVICE_UNAVAILABLE, "controller stopped"));
                                    };
                                    let cp_err = Arc::clone(&cp_req);
                                    let res = tokio::spawn(async move { cp_req.handle(req).await }).await;
                                    match res {
                                        Ok(resp) => Ok::<_, Infallible>(resp),
                                        Err(join_err) => {
                                            // Never persist a panic payload or use a global "last panic".
                                            // It can belong to an unrelated flow and contain private data.
                                            let msg = if join_err.is_panic() {
                                                "本地控制请求发生异常，请重试"
                                            } else {
                                                "本地控制请求已取消"
                                            };
                                            let mut st = cp_err.state.lock().await;
                                            st.tunnel_health.note(smartvpn_engine::tun::Incident::ControllerError, None, 0);
                                            st.push_event("error", "handler", msg, false);
                                            let _ = st.save();
                                            Ok(json_resp(
                                                StatusCode::INTERNAL_SERVER_ERROR,
                                                json!({"error": msg}),
                                            ))
                                        }
                                    }
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
            drop(listener);
            clients.abort_all();
            while let Some(result) = clients.join_next().await {
                if let Err(error) = result {
                    if !error.is_cancelled() {
                        eprintln!("control connection task panicked during shutdown");
                    }
                }
            }
        });
        *cp.listener.lock().await = Some(ControlListener {
            stop: shutdown_tx,
            task,
        });

        Ok(cp)
    }

    pub async fn shutdown(&self) {
        // Closing the accept loop also releases its state and idle HTTP sockets.
        // Wait for that ownership to end before returning to the platform.
        if let Some(listener) = self.listener.lock().await.take() {
            if listener.stop.send(()).is_err() {
                eprintln!("control listener exited before shutdown");
            }
            if let Err(error) = listener.task.await {
                eprintln!("control listener failed (panic={})", error.is_panic());
            }
        }
        {
            let mut st = self.state.lock().await;
            if let Err(e) = tunnel::stop_tun(&mut st).await {
                eprintln!("shutdown: {e}");
            }
            let _ = st.save();
        }
    }

    pub async fn set_tunnel(
        &self,
        authorized: bool,
        fd: i32,
        info_json: &str,
    ) -> Result<(), String> {
        let mut st = self.state.lock().await;
        tunnel::apply_tunnel_report(&mut st, authorized, fd, info_json).await
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let auth_ok = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .is_some_and(|t| t == self.token);
        if !auth_ok {
            return text_resp(StatusCode::UNAUTHORIZED, "unauthorized\n");
        }

        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let query = req.uri().query().unwrap_or("").to_owned();
        let max = if path.starts_with("/api/backup/") {
            portable::MAX_BODY
        } else {
            2 << 20
        };
        let body = match Limited::new(req.into_body(), max).collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(_) => return text_resp(StatusCode::BAD_REQUEST, "body too large\n"),
        };

        match (method.clone(), path.as_str()) {
            (
                Method::POST,
                "/api/backup/export" | "/api/backup/preview" | "/api/backup/restore",
            ) => {
                let state = self.state.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let request: Value = serde_json::from_slice(&body)
                        .map_err(|_| anyhow::anyhow!("备份请求格式无效"))?;
                    let action = path.rsplit('/').next().unwrap();
                    let mut st = state.blocking_lock();
                    let value = backup::handle(&mut st, action, &request)?;
                    if action == "restore" {
                        smartvpn_engine::adaptive::changed();
                    }
                    Ok::<_, anyhow::Error>(value)
                })
                .await;
                match result {
                    Ok(Ok(value)) => json_resp(StatusCode::OK, value),
                    Ok(Err(e)) => text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                    Err(_) => text_resp(StatusCode::INTERNAL_SERVER_ERROR, "恢复任务异常中断"),
                }
            }
            (Method::GET, "/api/state/watch") => {
                let rev = query_param(&query, "since")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_default();
                let rev = smartvpn_engine::adaptive::wait_for_change(rev).await;
                json_resp(StatusCode::OK, json!({"revision":rev}))
            }
            (Method::GET, "/api/state") => {
                let st = self.state.lock().await;
                let mut report = st.state_json();
                report["tunnelHealth"] = st.tunnel_health.report();
                report["adaptive"] = json!(st.persisted.adaptive);
                report["tuning"] = json!(st.persisted.tuning);
                if let Some(router) = st
                    .tun_handle
                    .and_then(|h| smartvpn_engine::ffi::tun_router(h).ok())
                {
                    report["routing"] = router.adaptive.report();
                    report["dnsStats"] = router.dns_report();
                    if let Some(path) = report["routing"]["active"]
                        .as_array()
                        .filter(|v| !v.is_empty())
                    {
                        report["activeNode"] = json!(path
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" → "));
                    }
                }
                json_resp(StatusCode::OK, report)
            }
            (Method::GET, "/api/tuning") => json_resp(
                StatusCode::OK,
                json!(self.state.lock().await.persisted.tuning),
            ),
            (Method::PUT, "/api/tuning") => {
                let tuning = match serde_json::from_slice(&body)
                    .map_err(std::io::Error::from)
                    .and_then(smartvpn_engine::adaptive::Tuning::parse)
                {
                    Ok(v) => v,
                    Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                };
                let mut st = self.state.lock().await;
                let previous = st.persisted.clone();
                st.persisted.tuning = tuning;
                if let Err(e) = tunnel::commit_routing(&mut st, previous) {
                    return text_resp(StatusCode::CONFLICT, &e);
                }
                json_resp(StatusCode::OK, json!(st.persisted.tuning))
            }
            (Method::PUT, "/api/adaptive") => {
                let policy = match serde_json::from_slice(&body)
                    .map_err(std::io::Error::from)
                    .and_then(smartvpn_engine::adaptive::Policy::parse)
                {
                    Ok(p) => p,
                    Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                };
                let mut st = self.state.lock().await;
                let previous = st.persisted.clone();
                st.persisted.adaptive = policy;
                if let Err(e) = tunnel::commit_routing(&mut st, previous) {
                    return text_resp(StatusCode::CONFLICT, &e);
                }
                json_resp(StatusCode::OK, json!(policy))
            }
            (Method::POST, "/api/network/changed") => {
                if let Ok(router) = self.active_router().await {
                    router.network_changed();
                }
                json_resp(StatusCode::OK, json!({"ok":true}))
            }
            (Method::PUT, "/api/settings") => self.handle_update_settings(&body).await,
            (Method::POST, "/api/connect") => self.handle_connect().await,
            (Method::POST, "/api/disconnect") => {
                let mut st = self.state.lock().await;
                if let Err(e) = tunnel::stop_tun(&mut st).await {
                    return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
                }
                json_resp(StatusCode::OK, json!({"ok": true}))
            }
            (Method::POST, "/api/shutdown") => {
                let mut st = self.state.lock().await;
                if let Err(e) = tunnel::stop_tun(&mut st).await {
                    return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
                }
                if let Err(e) = st.save() {
                    return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
                }
                json_resp(StatusCode::OK, json!({"ok": true}))
            }
            (Method::POST, "/api/direct/refresh") => {
                china::start_refresh(self.state.clone()).await;
                json_resp(StatusCode::OK,json!({"ok":true}))
            }
            (Method::POST, "/api/proxy/reapply") => {
                json_resp(StatusCode::OK, json!({"ok": true}))
            }
            (Method::GET, "/api/tun") => {
                let st = self.state.lock().await;
                json_resp(StatusCode::OK, tunnel::tun_status_json(&st))
            }
            (Method::POST, "/api/tun/check") => {
                json_resp(StatusCode::OK, tunnel::check_path(&self.state).await)
            }
            (Method::GET, "/api/nodes") => {
                let st = self.state.lock().await;
                json_resp(StatusCode::OK, self.nodes_payload(&st))
            }
            (Method::PUT, "/api/nodes/select") => self.handle_select_node(&body).await,
            (Method::POST, "/api/nodes/share") => self.handle_share_node(&body).await,
            (Method::GET, "/api/cfnext/panels") => {
                let st = self.state.lock().await;
                json_resp(StatusCode::OK,json!({"panels":st.persisted.cfnext_panels}))
            }
            (Method::POST, "/api/cfnext/panels") => {
                let edit: cfnext_panel::Edit = match serde_json::from_slice(&body) {
                    Ok(v) => v, Err(e) => return text_resp(StatusCode::BAD_REQUEST,&e.to_string()),
                };
                let address = match edit.address() {Ok(v) => v,Err(e) => return text_resp(StatusCode::BAD_REQUEST,e)};
                let mut st = self.state.lock().await;
                let prior = st.persisted.cfnext_panels.clone();
                match edit.action {
                    cfnext_panel::Action::Add => {
                        if !prior.contains(&address) { st.persisted.cfnext_panels.push(address); }
                    }
                    cfnext_panel::Action::Remove => st.persisted.cfnext_panels.retain(|p|p!=&address),
                }
                if let Err(e) = st.save() {
                    st.persisted.cfnext_panels = prior;
                    return text_resp(StatusCode::INTERNAL_SERVER_ERROR,&e);
                }
                json_resp(StatusCode::OK,json!({"panels":st.persisted.cfnext_panels}))
            }
            (Method::POST, "/api/nodes/warp") => self.handle_warp(&body).await,
            (Method::POST, "/api/nodes/cdn") => {
                let probe: smartvpn_engine::cdn::Probe = match serde_json::from_slice(&body) {
                    Ok(v) => v, Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                };
                let catalog = self.state.lock().await.all_proxy_values();
                match probe.run(&catalog).await {
                    Ok(v) => json_resp(StatusCode::OK,v),
                    Err(e) => text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                }
            }
            (Method::POST, "/api/cfnext/optimize") => {
                use smartvpn_engine::cdn::PanelProbe;
                let task: PanelProbe = match serde_json::from_slice(&body) {
                    Ok(v) => v, Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                };
                let node = match node_uri::parse(&task.uri, Some(PanelProbe::NAME)) {
                    Ok(v) => v, Err(_) => return text_resp(StatusCode::BAD_REQUEST, "无法解析面板下发的节点"),
                };
                match task.probe().run(&[node]).await {
                    Ok(v) => json_resp(StatusCode::OK, v),
                    Err(e) => text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                }
            }
            (Method::POST, "/api/cfnext/ingress") => {
                let probe: smartvpn_engine::cdn::IngressProbe = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                };
                match probe.run().await {
                    Ok(value) => json_resp(StatusCode::OK, value),
                    Err(e) => text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                }
            }
            (Method::POST, "/api/nodes/cdn/save") => {
                let save: smartvpn_engine::cdn::Save = match serde_json::from_slice(&body) {
                    Ok(v) => v, Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                };
                let mut st = self.state.lock().await;
                match save.node(&st.all_proxy_values()).and_then(|node| {
                    Self::save_generated(&mut st,None,&node)?;
                    Ok(json!({"name":node["name"]}))
                }) {
                    Ok(v) => json_resp(StatusCode::OK,v),
                    Err(e) => text_resp(StatusCode::BAD_REQUEST,&e.to_string()),
                }
            }
            (Method::POST, "/api/nodes/manual") => self.handle_add_manual_node(&body).await,
            (Method::DELETE, "/api/nodes/manual") => self.handle_delete_manual_node(&query).await,
            (Method::PUT, "/api/nodes/chain") => self.handle_set_chain(&body).await,
            (Method::PUT, "/api/nodes/chain/profile") => self.handle_save_chain_profile(&body).await,
            (Method::DELETE, "/api/nodes/chain/profile") => {
                self.handle_delete_chain_profile(&query, &body).await
            }
            (Method::POST, "/api/nodes/chain/probe") => self.handle_probe_chain(&body, false).await,
            (Method::POST, "/api/nodes/capabilities") => self.handle_capabilities(&body).await,
            (Method::POST, "/api/nodes/platforms") => self.handle_platforms(&body).await,
            (Method::POST, "/api/nodes/ip") => self.handle_node_ip(&body).await,
            (Method::POST, "/api/nodes/chain/stage") => {
                let stage: smartvpn_engine::hop_trace::Stage = match serde_json::from_slice(&body) {
                    Ok(stage) => stage,
                    Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                };
                let catalog = self.state.lock().await.all_proxy_values();
                match stage.measure(&catalog).await {
                    Ok(row) => json_resp(StatusCode::OK, row),
                    Err(e) => text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
                }
            }
            (Method::POST, "/api/nodes/chain/speed") => self.handle_probe_chain(&body, true).await,
            (Method::GET, "/api/nodes/probes") => {
                let st = self.state.lock().await;
                let results: Vec<Value> = st.chain_probes.values().cloned().collect();
                json_resp(StatusCode::OK, json!({"results": results}))
            }
            (Method::GET, "/api/diagnostics/transfer") => match self.active_router().await {
                Ok(r) => json_resp(StatusCode::OK, r.traffic.transfer_report()),
                Err(_) => json_resp(StatusCode::OK, json!({"disconnected":true})),
            },
            (Method::GET, "/api/diagnostics/replay") => json_resp(
                StatusCode::OK,
                self.state.lock().await.tunnel_health.replay(),
            ),
            (Method::GET, "/api/tasks") => json_resp(StatusCode::OK, self.tasks.list()),
            (Method::POST, "/api/tasks/cancel") => {
                let id = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|v| v["id"].as_u64())
                    .unwrap_or_default();
                json_resp(StatusCode::OK, self.tasks.cancel(id))
            }
            (
                Method::POST,
                "/api/speedtest"
                | "/api/diagnose"
                | "/api/subscriptions/refresh"
                | "/api/subscriptions/quota"
                | "/api/subscriptions/merge"
                | "/api/nodes/fetch"
                | "/api/nodes/refresh",
            ) => {
                let kind = match path.as_str() {
                    "/api/speedtest" => "speedtest",
                    "/api/diagnose" => "diagnose",
                    _ => "subscription",
                };
                let job = match self.tasks.start(kind) {
                    Ok(job) => job,
                    Err(error) => return text_resp(StatusCode::TOO_MANY_REQUESTS, error),
                };
                let progress = &job.0;
                progress.begin(
                    match path.as_str() {
                        "/api/subscriptions/quota" => "获取额度",
                        "/api/subscriptions/merge" => "准备合并",
                        _ if kind == "subscription" => "刷新订阅",
                        _ => "正在连接",
                    },
                    0,
                );
                let run = async {
                    match path.as_str() {
                        "/api/speedtest" => self.handle_speedtest(&body, progress).await,
                        "/api/diagnose" => self.handle_diagnose(progress).await,
                        "/api/subscriptions/quota" => self.handle_sub_quota(&body).await,
                        "/api/subscriptions/merge" => {
                            self.handle_sub_merge(MergeRequest::Subscriptions(progress))
                                .await
                        }
                        "/api/nodes/refresh" | "/api/nodes/fetch" => {
                            self.handle_nodes_fetch(progress).await
                        }
                        _ => self.handle_sub_refresh(&body).await,
                    }
                };
                tokio::select! {
                 result=run=>result,
                 _=async{while progress.check().is_ok(){tokio::time::sleep(std::time::Duration::from_millis(100)).await;}}=>text_resp(StatusCode::CONFLICT,"任务已取消"),
                }
            }
            (Method::GET, "/api/subscriptions") => {
                let st = self.state.lock().await;
                json_resp(
                    StatusCode::OK,
                    json!({
                        "subscriptions": st.persisted.subscriptions,
                        "merged": true,
                        "autoMergeHours": st.persisted.auto_merge_hours,
                    }),
                )
            }
            (Method::POST, "/api/subscriptions/add") => self.handle_sub_add(&body).await,
            (Method::POST, "/api/subscriptions/update") => self.handle_sub_update(&body).await,
            (Method::DELETE, "/api/subscriptions") => self.handle_sub_delete(&query).await,
            (Method::POST, "/api/subscriptions/activate") => self.handle_sub_activate(&body).await,
            (Method::POST, "/api/subscriptions/auto-merge") => self.handle_sub_auto_merge(&body).await,
            (Method::GET, "/api/diagnostics/subscription") => {
                self.handle_sub_diagnostics().await
            }
            (Method::GET, "/api/subscription/policy") => {
                let st = self.state.lock().await;
                json_resp(
                    StatusCode::OK,
                    json!({"enabled":st.persisted.import_policy == "enabled","running":st.connected,
                        "rules":subs::active_rules(&st.persisted).map(|r| {
                            match subs::applied_rule(&st.persisted,r,st.persisted.domestic_web) {
                                Ok(line) => json!({"source":r,"applied":line}),
                                Err(reason) => json!({"source":r,"applied":null,"reason":reason}),
                            }
                        }).collect::<Vec<_>>()}),
                )
            }
            (Method::GET, "/api/regions") => {
                let st = self.state.lock().await;
                json_resp(StatusCode::OK, regions::report(&st))
            }
            (Method::POST, "/api/regions/verify") => self.handle_regions_verify(&body).await,
            (Method::POST, "/api/region/lock") => self.handle_region_lock(&body).await,
            (Method::POST, "/api/health/patrol") => {
                let (proxies, timeout) = {
                    let st = self.state.lock().await;
                    (
                        st.all_proxy_values(),
                        st.persisted.health_params.connect_timeout_ms,
                    )
                };
                let mut pending = proxies.into_iter();
                let mut jobs = tokio::task::JoinSet::new();
                loop {
                    while jobs.len() < 4 {
                        let Some(proxy) = pending.next() else { break };
                        jobs.spawn(async move {
                            let result = nodes::probe_proxy_latency(&proxy, timeout).await;
                            (proxy, result)
                        });
                    }
                    let Some(result) = jobs.join_next().await else {
                        break;
                    };
                    let (proxy, sample) = match result {
                        Ok(v) => v,
                        Err(e) => {
                            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())
                        }
                    };
                    let row = match sample {
                        Ok((_, ms)) => json!({"state":"HEALTHY","latencyMs":ms}),
                        Err(e) => json!({"state":"UNHEALTHY","detail":e}),
                    };
                    let mut row = row;
                    row["updatedAt"] = json!(chrono::Utc::now().to_rfc3339());
                    self.state
                        .lock()
                        .await
                        .health
                        .insert(proxy["name"].as_str().unwrap().to_owned(), row);
                }
                json_resp(
                    StatusCode::OK,
                    json!({"health":self.state.lock().await.state_json()["health"]}),
                )
            }
            (Method::PUT, "/api/health/params") => self.handle_health_params(&body).await,
            (Method::GET, "/api/path-checks") => {
                let st = self.state.lock().await;
                json_resp(
                    StatusCode::OK,
                    json!({
                        "settings": st.persisted.path_checks,
                        "status": st.path_status,
                        "limits": {"minIntervalSec": 10}
                    }),
                )
            }
            (Method::PUT, "/api/path-checks") => self.handle_put_path_checks(&body).await,
            (Method::POST, "/api/path-checks/run") => self.handle_run_path_checks().await,
            (Method::POST, "/api/path-checks/recovery/cancel") => {
                json_resp(StatusCode::OK, json!({"ok": true}))
            }
            (Method::GET, "/api/traffic") => {
                let summary =
                    match traffic_api::summary_requested(query_param(&query, "view").as_deref()) {
                        Ok(summary) => summary,
                        Err(error) => return text_resp(StatusCode::BAD_REQUEST, &error),
                    };
                let mut st = self.state.lock().await;
                if st.connected
                    && (st.traffic_snapshot["available"] != true
                        || st.traffic.due(std::time::Duration::from_millis(750)))
                {
                    if let Err(e) = traffic::refresh(&mut st) {
                        st.traffic_snapshot = json!({"available":false,"reason":e});
                    }
                }
                let mut snapshot = st.traffic_snapshot.clone();
                if !summary && snapshot["available"] == true {
                    let rows = st.traffic.connection_rows();
                    snapshot["shownCount"] = json!(rows.len());
                    snapshot["connections"] = Value::Array(rows);
                }
                drop(st);
                json_resp(StatusCode::OK, snapshot)
            }
            (
                Method::GET,
                "/api/traffic/history" | "/api/traffic/usage" | "/api/traffic/storage",
            )
            | (Method::POST, "/api/traffic/storage") => {
                let op = path.rsplit('/').next().unwrap().to_owned();
                let input = (method == Method::POST)
                    .then(|| serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null));
                let dir = {
                    let st = self.state.lock().await;
                    if st.connected && input.as_ref().is_some_and(|v| v["compact"] == true) {
                        return text_resp(StatusCode::CONFLICT, "请断开 VPN 后再压缩数据库");
                    }
                    st.home.clone()
                };
                static QUERIES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(3);
                let Ok(permit) = QUERIES.try_acquire() else {
                    return text_resp(StatusCode::TOO_MANY_REQUESTS, "历史查询繁忙");
                };
                match tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    traffic_api::request(
                        &dir,
                        true,
                        &op,
                        |k| query_param(&query, k),
                        input.as_ref(),
                    )
                })
                .await
                {
                    Ok(Ok(report)) => json_resp(StatusCode::OK, report),
                    Ok(Err(error)) => text_resp(StatusCode::BAD_REQUEST, &error),
                    Err(_) => text_resp(StatusCode::INTERNAL_SERVER_ERROR, "历史查询失败"),
                }
            }
            (Method::GET, "/api/events") => {
                let st = self.state.lock().await;
                let events: Vec<Value> = st
                    .persisted
                    .events
                    .iter()
                    .map(|e| {
                        json!({
                            "id": e.id,
                            "kind": e.kind,
                            "time": e.time,
                            "title": e.title,
                            "detail": e.detail,
                            "ok": e.ok,
                            "trigger": e.kind,
                            "from": "",
                            "to": e.title,
                            "evidence": e.detail,
                            "at": e.time,
                        })
                    })
                    .collect();
                let service_logs: Vec<String> = st
                    .persisted
                    .events
                    .iter()
                    .map(|e| format!("[{}] [{}] {}: {}", e.time, e.kind, e.title, e.detail))
                    .collect();
                json_resp(
                    StatusCode::OK,
                    json!({
                        "events": events,
                        "logs": events,
                        "kernelLogs": [],
                        "serviceLogs": service_logs,
                    }),
                )
            }
            _ => text_resp(StatusCode::NOT_FOUND, "not found\n"),
        }
    }

    async fn handle_update_settings(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(patch) = serde_json::from_slice::<Value>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let Some(obj) = patch.as_object() else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let mut st = self.state.lock().await;
        if st.pending_forwarding.is_some() {
            return text_resp(StatusCode::CONFLICT, "正在验证代理链，请稍后再修改设置");
        }
        let mut allow_lan = st.persisted.allow_lan;
        let mut dns_protection = st.persisted.dns_protection;
        let mut strict_privacy = st.persisted.strict_privacy;
        for (name, setting) in [
            ("allowLan", &mut allow_lan),
            ("dnsProtection", &mut dns_protection),
            ("strictPrivacy", &mut strict_privacy),
        ] {
            if let Some(value) = obj.get(name) {
                let Some(enabled) = value.as_bool() else {
                    return text_resp(StatusCode::BAD_REQUEST, &format!("{name} must be boolean"));
                };
                *setting = enabled;
            }
        }
        let mut socks_port = st.persisted.socks_port;
        if let Some(value) = obj.get("socksPort") {
            let Some(port @ (0 | 1024..=65535)) = value.as_u64() else {
                return text_resp(StatusCode::BAD_REQUEST, "socksPort must be 0 or an integer from 1024 to 65535");
            };
            socks_port = port as u16;
        }
        // These policies are captured when the managed TUN and listener start.
        // Reject a change before persisting any other fields in the same request.
        if st.connected
            && (allow_lan != st.persisted.allow_lan
                || socks_port != st.persisted.socks_port
                || dns_protection != st.persisted.dns_protection
                || strict_privacy != st.persisted.strict_privacy)
        {
            return text_resp(StatusCode::CONFLICT, "disconnect before changing tunnel settings");
        }
        let site_routes = if let Some(value) = obj.get("siteRoutes") {
            if st.connected {
                return text_resp(StatusCode::CONFLICT, "请断开连接后修改网址规则");
            }
            match serde_json::from_value(value.clone()).map_err(|e| e.to_string()).and_then(site_routes::normalize) {
                Ok(rules) => Some(rules),
                Err(error) => return text_resp(StatusCode::BAD_REQUEST, &error),
            }
        } else { None };
        if let Some(groups_val) = obj.get("appGroups") {
            let Ok(groups) = serde_json::from_value::<Vec<AppGroup>>(groups_val.clone()) else {
                return text_resp(StatusCode::BAD_REQUEST, "invalid appGroups\n");
            };
            match validate_app_groups(groups, &st.persisted.chains) {
                Ok(valid) => {
                    if st.connected {
                        return text_resp(StatusCode::CONFLICT, "disconnect before updating appGroups\n");
                    }
                    st.persisted.app_groups = valid;
                }
                Err(msg) => return text_resp(StatusCode::BAD_REQUEST, &format!("{msg}\n")),
            }
        }
        if let Some(rules) = site_routes { st.persisted.site_routes = rules; }
        if let Some(v) = obj.get("subscriptionUrl").and_then(|v| v.as_str()) {
            st.persisted.subscription_url = v.trim().to_owned();
        }
        if let Some(v) = obj.get("importPolicy") {
            let Some(enabled) = v.as_bool() else {
                return text_resp(StatusCode::BAD_REQUEST, "importPolicy must be boolean");
            };
            if st.connected {
                return text_resp(
                    StatusCode::CONFLICT,
                    "disconnect before changing subscription policy",
                );
            }
            st.persisted.import_policy = if enabled { "enabled" } else { "default" }.to_owned();
        }
        if let Some(v) = obj.get("connectionMode").and_then(|v| v.as_str()) {
            st.persisted.connection_mode = v.to_owned();
        }
        if let Some(v) = obj.get("domesticWeb").and_then(|v| v.as_bool()) {
            st.persisted.domestic_web = v;
        }
        if let Some(v) = obj.get("webRTCProtection").and_then(|v| v.as_bool()) {
            st.persisted.webrtc_protection = v;
        }
        st.persisted.dns_protection = dns_protection;
        st.persisted.strict_privacy = strict_privacy;
        st.persisted.allow_lan = allow_lan;
        st.persisted.socks_port = socks_port;
        if let Err(e) = st.save() {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}\n"));
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_connect(&self) -> Response<Full<Bytes>> {
        if let Err(e) = tunnel::connect(&self.state).await {
            return text_resp(StatusCode::BAD_REQUEST, &format!("{e}\n"));
        }
        json_resp(StatusCode::OK, json!({"ok": true, "connected": true}))
    }

    fn nodes_payload(&self, st: &RuntimeState) -> Value {
        let mut source_by_name: std::collections::HashMap<&str, &str> =
            std::collections::HashMap::new();
        for sub in &st.persisted.subscriptions {
            if !sub.enabled && !sub.active {
                continue;
            }
            let label = if sub.label.trim().is_empty() {
                sub.id.as_str()
            } else {
                sub.label.as_str()
            };
            for rp in &sub.raw_proxies {
                if let Some(n) = rp.get("name").and_then(|v| v.as_str()) {
                    source_by_name.entry(n).or_insert(label);
                }
            }
        }
        let proxies = st.all_proxy_values();
        let list: Vec<Value> = proxies
            .iter()
            .filter_map(|p| {
                let name = p.get("name")?.as_str()?;
                let kind = p.get("type").and_then(|t| t.as_str()).unwrap_or("proxy");
                let network = p.get("network").and_then(|v| v.as_str()).unwrap_or("");
                let tls = p.get("tls").and_then(|v| v.as_bool()).unwrap_or(false)
                    || p.get("reality-opts").is_some();
                let source_label = source_by_name.get(name).copied().unwrap_or("");
                let delay = st.node_delays.get(name).copied().unwrap_or(0);
                let first_delay = st.node_first_delays.get(name).copied().unwrap_or(delay);
                let exit_country = st
                    .persisted
                    .regions
                    .get(name)
                    .filter(|r| regions::fresh(r, p))
                    .and_then(|r| r["country"].as_str());
                let region = exit_country.unwrap_or_else(|| nodes::infer_region_from_name(name));
                Some(json!({
                    "name": name,
                    "type": kind,
                    "network": network,
                    "tls": tls,
                    "delay": delay,
                    "firstDelay": first_delay,
                    "warpRankings": p["warp-rankings"],
                    "region": region,
                    "exitCountry": exit_country,
                    "manual": st.persisted.manual_nodes.iter().any(|m| m.name == name),
                    "sourceLabel": source_label,
                    "source": if source_label.is_empty() { "merged" } else { source_label }
                }))
            })
            .collect();
        let chains_map: BTreeMap<&str, &Vec<String>> = st
            .persisted
            .chains
            .iter()
            .map(|c| (c.name.as_str(), &c.hops))
            .collect();
        let active_chain = st.active_chain();
        json!({
            "nodes": list,
            "selectedNode": st.persisted.selected_node,
            "chain": {
                "enabled": active_chain.is_some_and(|c| !c.hops.is_empty()),
                "name": active_chain.map(|c| c.name.as_str()).unwrap_or(""),
                "hops": active_chain.map(|c| c.hops.clone()).unwrap_or_default(),
            },
            "chains": chains_map,
        })
    }

    async fn handle_nodes_fetch(&self, progress: &tasks::Progress) -> Response<Full<Bytes>> {
        let (url, tunnel) = {
            let st = self.state.lock().await;
            (st.persisted.subscription_url.clone(), st.tun_handle)
        };
        if url.trim().is_empty() || url == "__merged__" {
            return self.handle_sub_merge(MergeRequest::Nodes(progress)).await;
        }
        match subs::fetch_subscription_text(&url, tunnel).await {
            Ok((text, _)) => match subs::parse_catalog(&text) {
                Ok(subs::Catalog { proxies, rules, rule_providers, originals, .. }) => {
                    let mut st = self.state.lock().await;
                    if st.persisted.subscription_url != url {
                        return text_resp(StatusCode::CONFLICT, "下载期间订阅已更改");
                    }
                    if let Some(sub) = st.persisted.subscriptions.iter_mut().find(|s| s.url == url)
                    {
                        sub.raw_proxies = proxies.clone();
                        sub.rules = rules;
                        sub.rule_providers = rule_providers;
                        sub.originals = originals;
                        sub.node_count = proxies.len();
                    }
                    st.persisted.merged_proxies = proxies;
                    if st.persisted.selected_node.is_empty() {
                        if let Some(first) = st
                            .persisted
                            .merged_proxies
                            .first()
                            .and_then(|p| p.get("name").and_then(|n| n.as_str()))
                        {
                            st.persisted.selected_node = first.to_owned();
                        }
                    }
                    if let Err(e) = st.save() {
                        return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
                    }
                    json_resp(StatusCode::OK, self.nodes_payload(&st))
                }
                Err(e) => text_resp(StatusCode::BAD_REQUEST, &format!("{e}\n")),
            },
            Err(e) => text_resp(StatusCode::BAD_GATEWAY, &format!("{e}\n")),
        }
    }

    async fn handle_select_node(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let Some(name) = val.get("name").and_then(|n| n.as_str()) else {
            return text_resp(StatusCode::BAD_REQUEST, "missing name\n");
        };
        let mut st = self.state.lock().await;
        use smartvpn_engine::adaptive::Mode;
        let previous = st.persisted.clone();
        let known = st
            .all_proxy_values()
            .iter()
            .any(|node| node["name"] == name);
        if !known && matches!(name, "SmartVPNAuto" | "SmartVPNFallback") {
            st.persisted.adaptive.mode = if name == "SmartVPNAuto" {
                Mode::Auto
            } else {
                Mode::Fallback
            };
        } else {
            if !known {
                return text_resp(StatusCode::BAD_REQUEST, "未找到节点");
            }
            st.persisted.selected_node = name.to_owned();
            st.persisted.active_chain_id.clear();
            st.persisted.adaptive.mode = Mode::Manual;
        }
        if let Err(e) = tunnel::commit_routing(&mut st, previous) {
            return text_resp(StatusCode::CONFLICT, &e);
        }
        st.push_event("switch", "切换节点", name, true);
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_warp(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let request: smartvpn_engine::warp::Request = match serde_json::from_slice(body) {
            Ok(v) => v, Err(e) => return text_resp(StatusCode::BAD_REQUEST,&e.to_string()),
        };
        let (prior, underlay) = {
            let st = self.state.lock().await;
            let nodes = st.all_proxy_values();
            let prior = match request.existing(&nodes) {
                Ok(Some(_)) if st.connected && !request.via_current() && !matches!(request, smartvpn_engine::warp::Request::Choose { .. }) => return text_resp(StatusCode::CONFLICT,"请断开连接后重新优选 WARP 入口"),
                Ok(v) => v.cloned(), Err(e) => return text_resp(StatusCode::BAD_REQUEST,&e.to_string()),
            };
            let underlay = if request.via_current() {
                let Some(handle) = st.tun_handle else { return text_resp(StatusCode::CONFLICT, "请先连接代理节点"); };
                let router = match smartvpn_engine::ffi::tun_router(handle) {
                    Ok(v) => v, Err(e) => return text_resp(StatusCode::CONFLICT, &e.to_string()),
                };
                match router
                    .adaptive
                    .warp_path(prior.as_ref())
                    .unwrap_or_else(|| router.warp_underlay("SmartVPN", prior.as_ref()))
                {
                    Ok(out) => Some(out),
                    Err(e) => return text_resp(StatusCode::CONFLICT, &e.to_string()),
                }
            } else { None };
            (prior, underlay)
        };
        match smartvpn_engine::warp::provision(request, prior, underlay, |old, node| async move {
            let mut st = self.state.lock().await;
            Self::save_generated(&mut st, old.as_ref(), &node)
        }).await {
            Ok(summary) => json_resp(StatusCode::OK,summary),
            Err(e) => text_resp(StatusCode::BAD_REQUEST,&e.to_string()),
        }
    }

    fn save_generated(st: &mut state::RuntimeState, prior: Option<&Value>, node:&Value) -> std::io::Result<()> {
        let name = node["name"].as_str().unwrap().to_owned();
        if let Some((old, source)) = prior.and_then(|old| st.persisted.merged_proxies.iter()
            .find(|p| p["name"] == name).map(|source| (old, source))) {
            let mut current = source.clone();
            if let Some(selection) = st.persisted.warp_selections.get(&name) {
                selection.apply(&mut current);
            }
            if current != *old { return Err(std::io::Error::other("测速期间订阅节点已变化，请重新优选")); }
            let selection = smartvpn_engine::warp::SubscriptionSelection::new(source, node)?;
            let previous = st.persisted.warp_selections.clone();
            st.persisted.warp_selections.insert(name, selection);
            if let Err(e) = st.save() {
                st.persisted.warp_selections = previous;
                return Err(std::io::Error::other(e));
            }
            return Ok(());
        }
        let previous = st.persisted.manual_nodes.clone();
        if let Some(old) = prior {
            let entry = st.persisted.manual_nodes.iter_mut().find(|m| &m.proxy == old)
                .ok_or_else(|| std::io::Error::other("WARP 节点已修改或删除"))?;
            entry.proxy = node.clone();
        } else {
            if st.all_proxy_values().iter().any(|p| p["name"] == name) {
                return Err(std::io::Error::other("已存在同名节点"));
            }
            st.persisted.manual_nodes.push(ManualNode { name, uri: String::new(), proxy: node.clone() });
        }
        if let Err(e) = st.save() {
            st.persisted.manual_nodes = previous;
            return Err(std::io::Error::other(e));
        }
        Ok(())
    }

    async fn handle_add_manual_node(&self, body: &[u8]) -> Response<Full<Bytes>> {
        #[derive(serde::Deserialize)]
        struct Input {
            uri: String,
            name: Option<String>,
            #[serde(default)]
            preview: bool,
        }
        let input = match serde_json::from_slice::<Input>(body) {
            Ok(input) => input,
            Err(e) => return text_resp(StatusCode::BAD_REQUEST, &format!("invalid node request: {e}")),
        };
        let uri = input.uri.trim();
        let label = input.name.as_deref().map(str::trim);
        let mut catalog = match subs::parse_catalog(uri) {
            Ok(catalog) if catalog.proxies.len() == 1 && catalog.skipped == 0 => catalog,
            Ok(_) => return text_resp(StatusCode::BAD_REQUEST, "请只添加一个节点"),
            Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e),
        };
        let mut proxy = catalog.proxies.remove(0);
        if let Some(label) = label.filter(|label| !label.is_empty()) {
            proxy["name"] = json!(label);
        }
        let final_name = proxy["name"].as_str().expect("parsed node has a name").to_owned();
        let summary = json!({"name":final_name,"type":proxy["type"],"server":proxy["server"],"port":proxy["port"]});
        if input.preview {
            return json_resp(StatusCode::OK, json!({"node":summary}));
        }
        let mut st = self.state.lock().await;
        let previous = st.persisted.manual_nodes.clone();
        st.persisted.manual_nodes.retain(|m| m.name != final_name);
        st.persisted.manual_nodes.push(ManualNode {
            name: final_name,
            uri: uri.to_owned(),
            proxy,
        });
        if let Err(e) = st.save() {
            st.persisted.manual_nodes = previous;
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        let mut response = self.nodes_payload(&st);
        response["node"] = summary;
        json_resp(StatusCode::OK, response)
    }

    async fn handle_share_node(&self, body: &[u8]) -> Response<Full<Bytes>> {
        #[derive(serde::Deserialize)]
        struct ShareRequest { name: String, format: String }
        let input: ShareRequest = match serde_json::from_slice(body) {
            Ok(input) => input,
            Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        let state = self.state.lock().await;
        let Some(mut proxy) = state.all_proxy_values().into_iter().find(|node| node["name"] == input.name) else {
            return text_resp(StatusCode::NOT_FOUND, "节点不存在");
        };
        let country = state.persisted.regions.get(&input.name)
            .filter(|row| regions::fresh(row, &proxy))
            .and_then(|row| row["country"].as_str());
        let fields = proxy.as_object_mut().expect("node is an object");
        fields.remove("smartvpn-source");
        fields.remove("warp-rankings");
        if let Some(country) = country {
            let prefix = format!("【{country}】");
            if !input.name.starts_with(&prefix) {
                fields.insert("name".into(), json!(format!("{prefix}{}", input.name)));
            }
        }
        let result = if input.format == "original" {
            original_node_share(&state, &input.name)
                .and_then(|original| share::render_original(&proxy, &original))
        } else {
            share::render(&proxy, &input.format)
        };
        match result {
            Ok(text) => json_resp(StatusCode::OK, json!({"text": text})),
            Err(e) => text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
        }
    }

    async fn handle_delete_manual_node(&self, query: &str) -> Response<Full<Bytes>> {
        let name = query_param(query, "name").unwrap_or_default();
        let mut st = self.state.lock().await;
        st.persisted.manual_nodes.retain(|m| m.name != name);
        if let Err(e) = st.save() {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_set_chain(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let mut st = self.state.lock().await;
        let previous = st.persisted.clone();
        if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
            if !id.is_empty() && !st.persisted.chains.iter().any(|c| c.id == id) {
                return text_resp(StatusCode::BAD_REQUEST, "找不到已保存的代理链");
            }
            st.persisted.active_chain_id = id.to_owned();
        } else if let Some(name) = val["name"].as_str().filter(|s| !s.is_empty() && val["enabled"] == true) {
            let Some(chain) = st.persisted.chains.iter().find(|c| c.name == name) else {
                return text_resp(StatusCode::BAD_REQUEST, "找不到已保存的代理链");
            };
            st.persisted.active_chain_id = chain.id.clone();
        } else if let Some(hops) = val.get("hops").and_then(|v| v.as_array()) {
            let clean: Vec<String> = hops
                .iter()
                .filter_map(|h| h.as_str().map(str::to_owned))
                .collect();
            if clean.is_empty() {
                st.persisted.active_chain_id.clear();
            } else {
                let id = "default-chain".to_owned();
                st.persisted.chains.retain(|c| c.id != id);
                st.persisted.chains.push(ProxyChain {
                    sessions: Default::default(),
                    backups: Default::default(),
                    id: id.clone(),
                    name: clean.join(" → "),
                    hops: clean,
                });
                st.persisted.active_chain_id = id;
            }
        }
        if let Err(e) = tunnel::commit_routing(&mut st, previous) {
            return text_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("保存代理链失败：{e}"),
            );
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_save_chain_profile(&self, body: &[u8]) -> Response<Full<Bytes>> {
        #[derive(serde::Deserialize)]
        struct ProfileEdit {
            id: Option<String>,
            name: String,
            #[serde(default)]
            original: String,
            #[serde(default)]
            sessions: std::collections::BTreeMap<String, String>,
            hops: Vec<String>,
            #[serde(default)]
            backups: std::collections::BTreeMap<String, Vec<String>>,
        }
        let ProfileEdit { id, name, original, hops, backups, sessions } = match serde_json::from_slice(body) {
            Ok(edit) => edit,
            Err(e) => return text_resp(StatusCode::BAD_REQUEST, &format!("代理链参数无效：{e}")),
        };
        let name = name.trim().to_owned();
        if name.is_empty() {
            return text_resp(StatusCode::BAD_REQUEST, "请填写代理链名称");
        }
        let used = match state::validate_chain_members(&hops, &backups) {
            Ok(used) => used,
            Err(error) => return text_resp(StatusCode::BAD_REQUEST, error),
        };
        let mut st = self.state.lock().await;
        let nodes = st.all_proxy_values();
        for (node, mode) in &sessions {
            let proxy = nodes.iter().find(|p| p["name"] == node.as_str());
            let kind = proxy.and_then(|p| p["type"].as_str());
            let early_data = mode == "ws-early-data" && proxy.is_some_and(|p|
                p["type"] == "vless" && p["network"] == "ws" && p["tls"] == true && p["reality-opts"].is_null());
            if !used.contains(node.as_str()) || !(early_data || matches!((kind, mode.as_str()),
                (Some("vmess" | "vless" | "ss" | "trojan"), "mux") |
                (Some("hysteria2" | "hy2" | "tuic"), "keepalive"))) {
                return text_resp(StatusCode::BAD_REQUEST, &format!("节点 {node} 不支持连接选项 {mode}"));
            }
        }
        // Resolve the draft identity under the same lock as the write. A name
        // typed into a new draft must never select a profile to overwrite.
        let original = original.trim();
        let id = id.filter(|id| !id.is_empty());
        let id = if original.is_empty() {
            id.unwrap_or_else(|| format!("chain-{:032x}", rand::random::<u128>()))
        } else {
            let Some(current) = st.persisted.chains.iter().find(|c| c.name == original) else {
                return text_resp(StatusCode::CONFLICT, "原代理链已变更，请重新打开编辑器");
            };
            if id.is_some_and(|id| id != current.id) {
                return text_resp(StatusCode::CONFLICT, "代理链标识和原名称不匹配");
            }
            current.id.clone()
        };
        if st.persisted.chains.iter().any(|c| c.name == name && c.id != id) {
            return text_resp(StatusCode::CONFLICT, "代理链名称已存在，请使用其他名称");
        }
        let previous = st.persisted.clone();
        st.persisted.chains.retain(|c| c.id != id);
        st.persisted.chains.push(ProxyChain {
            id: id.clone(),
            name,
            hops,
            backups,
            sessions,
        });
        st.persisted.active_chain_id = id;
        if let Err(e) = tunnel::commit_routing(&mut st, previous) {
            return text_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("保存代理链失败：{e}"),
            );
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_delete_chain_profile(&self, query: &str, body: &[u8]) -> Response<Full<Bytes>> {
        let mut target_name = query_param(query, "name").unwrap_or_default();
        if target_name.is_empty() {
            if let Ok(val) = serde_json::from_slice::<Value>(body) {
                if let Some(n) = val.get("name").and_then(|v| v.as_str()) {
                    target_name = n.trim().to_owned();
                }
            }
        }
        if target_name.is_empty() {
            return text_resp(StatusCode::BAD_REQUEST, "chain name required\n");
        }
        let mut st = self.state.lock().await;
        let previous = st.persisted.clone();
        st.persisted
            .chains
            .retain(|c| c.name != target_name && c.id != target_name);
        sanitize_chain_references(&mut st.persisted);
        if let Err(e) = tunnel::commit_routing(&mut st, previous) {
            return text_resp(StatusCode::CONFLICT, &e);
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_platforms(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let path = match serde_json::from_slice(body) {
            Ok(path) => path,
            Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        let catalog = self.state.lock().await.all_proxy_values();
        let node = match tunnel::platform_probe_outbound(path, catalog) {
            Ok(node) => node,
            Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        json_resp(StatusCode::OK, smartvpn_engine::protocol::platforms::measure(node.as_ref()).await)
    }

    async fn handle_capabilities(&self, body: &[u8]) -> Response<Full<Bytes>> {
        #[derive(serde::Deserialize)]
        struct Query { hops: [String; 1] }
        let Ok(Query { hops }) = serde_json::from_slice(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "请选择一个节点");
        };
        let router = {
            let state = self.state.lock().await;
            match nodes::path_router(&state, &hops, &Default::default()) {
                Ok(router) => router,
                Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e),
            }
        };
        let Some(node) = router.outbounds.get("SmartVPN") else {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR,"缺少节点检测出站");
        };
        json_resp(StatusCode::OK, smartvpn_engine::protocol::capabilities::measure(node.as_ref()).await)
    }

    async fn handle_node_ip(&self, body: &[u8]) -> Response<Full<Bytes>> {
        #[derive(serde::Deserialize)]
        struct Query { hops: [String; 1] }
        let Ok(Query { hops }) = serde_json::from_slice(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "请选择一个节点");
        };
        let (router, entry) = {
            let state = self.state.lock().await;
            let Some(proxy) = state.all_proxy_values().into_iter().find(|p| p["name"] == hops[0]) else {
                return text_resp(StatusCode::NOT_FOUND, "节点不存在");
            };
            let Some(entry) = proxy["server"].as_str() else {
                return text_resp(StatusCode::BAD_REQUEST, "节点缺少服务器地址");
            };
            match nodes::path_router(&state, &hops, &Default::default()) {
                Ok(router) => (router, entry.to_owned()),
                Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e),
            }
        };
        let fetch = |url| {
            let router = &router;
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(15), checks::request(router,url,None,16384,true))
                    .await.map_err(|e| e.to_string())?.map(|(_,body)|body).map_err(|e|e.to_string())
            }
        };
        let (pure, trace) = tokio::join!(fetch(node_ip::IPPURE), fetch(node_ip::TRACE));
        json_resp(StatusCode::OK, node_ip::report(&entry, pure, trace))
    }

    async fn handle_probe_chain(&self, body: &[u8], bandwidth: bool) -> Response<Full<Bytes>> {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let hops: Vec<String> = match serde_json::from_value(val["hops"].clone()) {
            Ok(hops) => hops,
            Err(_) => return text_resp(StatusCode::BAD_REQUEST, "expected node names in hops"),
        };
        let backups: std::collections::BTreeMap<String, Vec<String>> = match val.get("backups") {
            None => Default::default(),
            Some(raw) => match serde_json::from_value(raw.clone()) {
                Ok(map) => map,
                Err(_) => return text_resp(StatusCode::BAD_REQUEST, "invalid hop backups"),
            }
        };
        let (router, target) = {
            let state = self.state.lock().await;
            let target = hops.last().and_then(|exit| state.all_proxy_values().into_iter()
                .find(|node| node["name"].as_str() == Some(exit)))
                .as_ref().map_or(smartvpn_engine::DEFAULT_LATENCY_URL, smartvpn_engine::default_latency_target);
            (nodes::path_router(&state, &hops, &backups), target)
        };
        if bandwidth {
            let Some(mb @ (10 | 30 | 100)) = val["megaBytes"].as_u64() else {
                return text_resp(StatusCode::BAD_REQUEST, "expected megaBytes of 10, 30 or 100");
            };
            let router = match router { Ok(router) => router, Err(e) => return text_resp(StatusCode::BAD_REQUEST, &e) };
            let mut sample = match checks::download(&router, mb as usize).await {
                Ok(sample) => sample,
                Err(e) => return text_resp(StatusCode::BAD_GATEWAY, &e.to_string()),
            };
            sample["hops"] = json!(hops);
            sample["backups"] = json!(backups);
            sample["measured"] = json!(chrono::Utc::now().timestamp_millis());
            return json_resp(StatusCode::OK, sample);
        }
        let key = if backups.is_empty() { hops.join(" → ") } else { json!([hops,backups]).to_string() };
        let measured = chrono::Utc::now().timestamp_millis();
        let single = hops.len() == 1;
        let mut row = match router {
            Ok(router) => nodes::probe_path(&router, target, single).await,
            Err(error) => json!({"error":error,"failureStage":"准备代理路径","target":target}),
        };
        row["hops"] = json!(hops);
        row["backups"] = json!(backups);
        row["measured"] = json!(measured);
        let mut st = self.state.lock().await;
        if single {
            nodes::record_single(&mut st, &hops[0], &row);
        }
        if let Some(first) = row["delay"].as_i64() {
            let warm = row["warmDelay"]
                .as_i64()
                .map(|ms| format!("连接后 {ms} ms"))
                .unwrap_or_else(|| "连接复用失败".to_owned());
            let via = if row["primaryTarget"].is_string() {
                " · 备用测速站"
            } else {
                ""
            };
            st.push_event(
                "probe",
                if single { "单节点" } else { "代理链" },
                &format!("{key}{via} · 首次 {first} ms · {warm}"),
                true,
            );
        } else {
            let error = row["error"].as_str().unwrap_or("测速失败");
            st.push_event("probe", "测速失败", &format!("{key}: {error}"), false);
        }
        st.chain_probes.insert(key, row.clone());
        if let Err(e) = st.save() {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        json_resp(StatusCode::OK, row)
    }

    async fn handle_speedtest(
        &self,
        body: &[u8],
        stats: &Arc<tasks::Progress>,
    ) -> Response<Full<Bytes>> {
        let mb = match serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v["megaBytes"].as_u64())
        {
            Some(mb @ (10 | 30 | 100)) => mb as usize,
            _ => {
                return text_resp(
                    StatusCode::BAD_REQUEST,
                    "expected megaBytes of 10, 30 or 100",
                )
            }
        };
        let router = match self.active_router().await {
            Ok(router) => router,
            Err(error) => return text_resp(StatusCode::CONFLICT, &error),
        };
        let before = router.adaptive.report();
        match checks::speed(&router, mb, stats).await {
            Ok(speed) => {
                router.adaptive.speed_result(&before, &speed);
                json_resp(StatusCode::OK, speed)
            }
            Err(error) => text_resp(StatusCode::BAD_GATEWAY, &error.to_string()),
        }
    }

    async fn active_router(&self) -> Result<Arc<smartvpn_engine::router::Router>, String> {
        let handle = self.state.lock().await.tun_handle.ok_or("请先连接 VPN")?;
        smartvpn_engine::ffi::tun_router(handle).map_err(|e| e.to_string())
    }

    async fn handle_diagnose(&self, stats: &tasks::Progress) -> Response<Full<Bytes>> {
        let router = match self.active_router().await {
            Ok(router) => router,
            Err(e) => return text_resp(StatusCode::CONFLICT, &e),
        };
        let node = match router.adaptive.active_label() {
            Some(label) => json!(label),
            None => self.state.lock().await.state_json()["activeNode"].clone(),
        };
        stats.begin("核对出口", 0);
        let egress = match checks::egress(&router).await {
            Ok(std::net::IpAddr::V4(addr)) => json!({"ipv4":addr}),
            Ok(std::net::IpAddr::V6(addr)) => json!({"ipv6":addr}),
            Err(e) => json!({"error":e.to_string()}),
        };
        stats.begin("站点连通性", 0);
        let site = checks::site(&router, "YouTube", "https://www.youtube.com/generate_204").await;
        json_resp(
            StatusCode::OK,
            json!({"node":node,"temporary":false,"egress":egress,"sites":[site]}),
        )
    }

    async fn handle_sub_add(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let url = val.get("url").and_then(|u| u.as_str()).unwrap_or("").trim().to_owned();
        if url.is_empty() {
            return text_resp(StatusCode::BAD_REQUEST, "subscription url required\n");
        }
        let label = val
            .get("label")
            .or_else(|| val.get("name"))
            .and_then(|n| n.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::trim);
        let tunnel = self.state.lock().await.tun_handle;
        let (subs::Catalog { proxies, rules, rule_providers, originals, .. }, user_info) = match subs::fetch_subscription_text(&url, tunnel).await
        {
            Ok((text, uinfo)) => {
                let proxies = subs::parse_catalog(&text)
                    .map_err(|e| text_resp(StatusCode::BAD_REQUEST, &format!("{e}\n")));
                match proxies {
                    Ok(p) => (p, uinfo),
                    Err(resp) => return resp,
                }
            }
            Err(e) => return text_resp(StatusCode::BAD_GATEWAY, &format!("{e}\n")),
        };
        let label = match label {
            Some(name) => name.to_owned(),
            None => match url::Url::parse(&url) {
                Ok(link) if matches!(link.scheme(), "http" | "https") => link.host_str().unwrap().to_owned(),
                _ => proxies[0]["name"].as_str().unwrap().to_owned(),
            },
        };
        let now = chrono::Utc::now().timestamp();
        let id = format!("sub-{}", chrono::Utc::now().timestamp_millis());
        let mut st = self.state.lock().await;
        if st.persisted.subscriptions.iter().any(|sub| sub.url == url) {
            return text_resp(StatusCode::CONFLICT, "订阅链接已存在");
        }
        st.persisted.subscriptions.push(SavedSubscription {
            id,
            label,
            prefix: val["prefix"].as_str().unwrap_or_default().trim().to_owned(),
            url,
            sealed_url: String::new(),
            enabled: val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
            active: false,
            node_count: proxies.len(),
            updated_at: now,
            last_error: String::new(),
            quota_updated_at: now,
            quota_error: String::new(),
            user_info,
            raw_proxies: proxies,
            originals,
            rule_providers,
            rules,
        });
        if let Err(e) = st.save() {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_sub_update(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let id = val.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let mut st = self.state.lock().await;
        let Some(index) = st.persisted.subscriptions.iter().position(|s| s.id == id) else {
            return text_resp(StatusCode::NOT_FOUND, "找不到待编辑的订阅");
        };
        let prior = &st.persisted.subscriptions[index];
        let follows =
            prior.active || (!prior.url.is_empty() && prior.url == st.persisted.subscription_url);
        let mut updated = prior.clone();
        if let Some(label) = val
            .get("label")
            .or_else(|| val.get("name"))
            .and_then(Value::as_str)
        {
            if label.trim().is_empty() {
                return text_resp(StatusCode::BAD_REQUEST, "名称不能为空");
            }
            updated.label = label.trim().to_owned();
        }
        if let Some(prefix) = val.get("prefix").and_then(Value::as_str) {
            if prefix.chars().any(char::is_control) {
                return text_resp(StatusCode::BAD_REQUEST, "前缀无效");
            }
            updated.prefix = prefix.trim().to_owned();
        }
        let mut follow_url = None;
        if let Some(url) = val.get("url").and_then(Value::as_str) {
            let link = url.trim();
            if link != prior.url {
                if !portable::valid_link(link) && subs::parse_catalog(link).is_err() {
                    return text_resp(StatusCode::BAD_REQUEST, "请填写有效的订阅地址或节点链接");
                }
                if st
                    .persisted
                    .subscriptions
                    .iter()
                    .any(|s| s.id != id && s.url == link)
                {
                    return text_resp(StatusCode::CONFLICT, "订阅链接已存在");
                }
                updated.url = link.to_owned();
                updated.sealed_url.clear();
                updated.user_info = None;
                updated.quota_updated_at = 0;
                updated.quota_error.clear();
                updated.last_error.clear();
                if follows {
                    follow_url = Some(link.to_owned());
                }
            }
        }
        if let Some(enabled) = val["enabled"].as_bool() {
            updated.enabled = enabled;
        }
        st.persisted.subscriptions[index] = updated;
        if let Some(url) = follow_url {
            st.persisted.subscription_url = url;
            st.persisted.sealed_subscription_url.clear();
        }
        if let Err(e) = st.save() {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_sub_delete(&self, query: &str) -> Response<Full<Bytes>> {
        let id = query_param(query, "id").unwrap_or_default();
        let mut st = self.state.lock().await;
        st.persisted.subscriptions.retain(|s| s.id != id);
        if let Err(e) = st.save() {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_sub_activate(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let id = val.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let url = val.get("url").and_then(|v| v.as_str()).unwrap_or("");
        let mut st = self.state.lock().await;
        if url == "__merged__" || id == "__merged__" || (id.is_empty() && url.is_empty()) {
            for sub in &mut st.persisted.subscriptions {
                sub.active = false;
            }
            st.persisted.subscription_url = "__merged__".to_owned();
            st.persisted.merged_proxies =
                subs::merge_enabled_subscriptions(&st.persisted.subscriptions);
            if let Err(e) = st.save() {
                return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
            }
            return json_resp(StatusCode::OK, json!({"ok": true}));
        }
        if !st.persisted.subscriptions.iter().any(|s| s.id == id) {
            return text_resp(StatusCode::NOT_FOUND, "订阅不存在");
        }
        let mut found_proxies = None;
        let mut found_url = None;
        for sub in &mut st.persisted.subscriptions {
            sub.active = sub.id == id;
            if sub.active {
                found_proxies = Some(sub.raw_proxies.clone());
                found_url = Some(sub.url.clone());
            }
        }
        let Some(proxies) = found_proxies else {
            return text_resp(StatusCode::NOT_FOUND, "subscription not found\n");
        };
        st.persisted.merged_proxies = proxies;
        if let Some(u) = found_url {
            st.persisted.subscription_url = u;
        }
        if let Err(e) = st.save() {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_sub_merge(&self, request: MergeRequest<'_>) -> Response<Full<Bytes>> {
        let _merge = self.merge_lock.lock().await;
        let progress = match request {
            MergeRequest::Scheduled => None,
            MergeRequest::Subscriptions(job) | MergeRequest::Nodes(job) => Some(job),
        };
        let (targets, tunnel, selection) = {
            let st = self.state.lock().await;
            let targets: Vec<(String, String)> = st
                .persisted
                .subscriptions
                .iter()
                .filter(|s| s.enabled && !s.url.trim().is_empty())
                .map(|s| (s.id.clone(), s.url.clone()))
                .collect();
            (
                targets,
                st.tun_handle,
                st.persisted.subscription_url.clone(),
            )
        };

        if targets.is_empty() {
            return text_resp(StatusCode::BAD_REQUEST, "没有启用的订阅");
        }
        if let Some(job) = progress {
            job.begin("刷新订阅", targets.len() as u64);
        }
        // Bound the concurrent downloads. Dropping this join set cancels
        // pending network requests without publishing a partial catalog.
        let mut tasks = tokio::task::JoinSet::new();
        let mut queue = targets.iter().cloned();
        let mut fetched = Vec::with_capacity(targets.len());
        loop {
            while tasks.len() < 4 {
                let Some((id, url)) = queue.next() else { break };
                tasks.spawn(async move {
                    let res = match tokio::time::timeout(
                        std::time::Duration::from_secs(25),
                        subs::fetch_subscription_text(&url, tunnel),
                    )
                    .await
                    {
                        Ok(Ok((text, quota))) => subs::parse_catalog(&text).map(|doc| (doc, quota)),
                        Ok(Err(err)) => Err(err),
                        Err(_) => Err("subscription fetch timeout".to_owned()),
                    };
                    (id, res)
                });
            }
            let Some(joined) = tasks.join_next().await else {
                break;
            };
            match joined {
                Ok(item) => fetched.push(item),
                Err(e) => {
                    return text_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("订阅下载任务失败: {e}"),
                    )
                }
            }
            if let Some(job) = progress {
                job.add(1);
            }
        }
        if let Some(job) = progress {
            job.begin("合并节点", 0);
        }
        let now = chrono::Utc::now().timestamp();
        let mut st = self.state.lock().await;
        let active: Vec<_> = st
            .persisted
            .subscriptions
            .iter()
            .filter(|s| s.enabled && !s.url.trim().is_empty())
            .map(|s| (s.id.clone(), s.url.clone()))
            .collect();
        if progress.is_some_and(|job| job.check().is_err()) {
            return text_resp(StatusCode::CONFLICT, "任务已取消");
        }
        if targets != active
            || st.persisted.subscription_url != selection
            || (matches!(request, MergeRequest::Scheduled)
                && (st.persisted.subscription_url != "__merged__"
                    || st.persisted.auto_merge_hours == 0))
        {
            return text_resp(StatusCode::CONFLICT, "下载期间订阅配置已更改");
        }
        let mut warnings = Vec::new();
        for (id, res) in fetched {
            if let Some(sub) = st.persisted.subscriptions.iter_mut().find(|s| s.id == id) {
                match res {
                    Ok((
                        subs::Catalog {
                            proxies,
                            rules,
                            rule_providers,
                            originals,
                            ..
                        },
                        uinfo,
                    )) => {
                        sub.rules = rules;
                        sub.rule_providers = rule_providers;
                        sub.originals = originals;
                        sub.node_count = proxies.len();
                        sub.raw_proxies = proxies;
                        sub.updated_at = now;
                        sub.last_error.clear();
                        if uinfo.is_some() {
                            sub.user_info = uinfo;
                            sub.quota_updated_at = now;
                            sub.quota_error.clear();
                        }
                    }
                    Err(e) => {
                        warnings.push(json!({"id":id,"error":e}));
                        sub.last_error = e;
                    }
                }
            }
        }
        if !warnings.is_empty() {
            st.push_event(
                "subscription",
                "订阅合并遇到下载或解析错误",
                &Value::Array(warnings.clone()).to_string(),
                false,
            );
            if let Err(e) = st.save() {
                return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
            }
            return json_resp(StatusCode::BAD_GATEWAY,
                json!({"error":"订阅合并失败，当前节点列表未更新","warnings":warnings}));
        }

        let merged = subs::merge_enabled_subscriptions(&st.persisted.subscriptions);
        st.persisted.merged_proxies = merged;
        for sub in &mut st.persisted.subscriptions {
            sub.active = false;
        }
        st.persisted.last_merge_at = now;
        st.persisted.subscription_url = "__merged__".to_owned();
        if st.persisted.selected_node.is_empty() {
            if let Some(first) = st
                .persisted
                .merged_proxies
                .first()
                .and_then(|p| p.get("name").and_then(|n| n.as_str()))
            {
                st.persisted.selected_node = first.to_owned();
            }
        }
        if let Err(e) = st.save() {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        if matches!(request, MergeRequest::Nodes(_)) {
            return json_resp(StatusCode::OK, self.nodes_payload(&st));
        }
        json_resp(
            StatusCode::OK,
            json!({
                "ok": true,
                "warnings":warnings,
                "nodes": st.persisted.merged_proxies.len(),
                "nodeCount": st.persisted.merged_proxies.len()
            }),
        )
    }

    async fn handle_sub_auto_merge(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let Some(hours) = val["hours"].as_u64() else {
            return text_resp(
                StatusCode::BAD_REQUEST,
                "hours must be a non-negative integer",
            );
        };
        let mut st = self.state.lock().await;
        st.persisted.auto_merge_hours = hours;
        st.persisted.last_merge_at = chrono::Utc::now().timestamp();
        if let Err(e) = st.save() {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_sub_refresh(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let id = val.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let (url, tunnel) = {
            let st = self.state.lock().await;
            let Some(sub) = st.persisted.subscriptions.iter().find(|s| s.id == id) else {
                return text_resp(StatusCode::NOT_FOUND, "subscription not found\n");
            };
            (sub.url.clone(), st.tun_handle)
        };
        match subs::fetch_subscription_text(&url, tunnel).await {
            Ok((text, uinfo)) => match subs::parse_catalog(&text) {
                Ok(subs::Catalog { proxies, rules, rule_providers, originals, .. }) => {
                    let now = chrono::Utc::now().timestamp();
                    let mut st = self.state.lock().await;
                    if !st
                        .persisted
                        .subscriptions
                        .iter()
                        .any(|s| s.id == id && s.url == url)
                    {
                        return text_resp(StatusCode::CONFLICT, "下载期间订阅已更改");
                    }
                    let mut updated_sub = None;
                    if let Some(sub) = st.persisted.subscriptions.iter_mut().find(|s| s.id == id) {
                        sub.node_count = proxies.len();
                        sub.raw_proxies = proxies;
                        sub.rules = rules;
                        sub.rule_providers = rule_providers;
                        sub.originals = originals;
                        sub.updated_at = now;
                        sub.last_error.clear();
                        if uinfo.is_some() {
                            sub.user_info = uinfo;
                            sub.quota_updated_at = now;
                            sub.quota_error.clear();
                        }
                        updated_sub = Some(sub.clone());
                    }
                    if st.persisted.subscription_url == "__merged__" {
                        st.persisted.merged_proxies =
                            subs::merge_enabled_subscriptions(&st.persisted.subscriptions);
                    } else if st.persisted.subscription_url == url {
                        st.persisted.merged_proxies =
                            updated_sub.as_ref().unwrap().raw_proxies.clone();
                    }
                    if let Err(e) = st.save() {
                        return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
                    }
                    json_resp(
                        StatusCode::OK,
                        json!({"ok": true, "subscription": updated_sub}),
                    )
                }
                Err(e) => text_resp(StatusCode::BAD_REQUEST, &format!("{e}\n")),
            },
            Err(e) => text_resp(StatusCode::BAD_GATEWAY, &format!("{e}\n")),
        }
    }

    async fn handle_sub_quota(&self, body: &[u8]) -> Response<Full<Bytes>> {
        self.handle_sub_refresh(body).await
    }

    async fn handle_sub_diagnostics(&self) -> Response<Full<Bytes>> {
        let (url, tunnel) = {
            let st = self.state.lock().await;
            (st.persisted.subscription_url.clone(), st.tun_handle)
        };
        if url.trim().is_empty() {
            return text_resp(StatusCode::BAD_REQUEST, "invalid subscription URL\n");
        }
        match subs::fetch_subscription_text(&url, tunnel).await {
            Ok((text, uinfo)) => {
                let count = subs::parse_proxies_from_payload(&text)
                    .map(|p| p.len())
                    .unwrap_or(0);
                json_resp(
                    StatusCode::OK,
                    json!({"ok": true, "nodeCount": count, "userInfo": uinfo}),
                )
            }
            Err(e) => text_resp(StatusCode::BAD_GATEWAY, &format!("{e}\n")),
        }
    }

    async fn handle_regions_verify(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Some(refresh) = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v["refresh"].as_bool())
        else {
            return text_resp(StatusCode::BAD_REQUEST, "missing refresh flag");
        };
        let mut st = self.state.lock().await;
        if st.verifying {
            return json_resp(StatusCode::OK, regions::report(&st));
        }
        let nodes: Vec<_> = st
            .all_proxy_values()
            .into_iter()
            .filter(|n| {
                refresh
                    || !st
                        .persisted
                        .regions
                        .get(n["name"].as_str().unwrap())
                        .is_some_and(|r| regions::fresh(r, n))
            })
            .collect();
        st.verifying = true;
        let state = self.state.clone();
        tokio::spawn(async move {
            let mut pending = nodes.into_iter();
            let mut jobs = tokio::task::JoinSet::new();
            loop {
                while jobs.len() < 4 {
                    let Some(node) = pending.next() else { break };
                    jobs.spawn(async move {
                        let row = regions::verify(&node).await;
                        (node, row)
                    });
                }
                let Some(result) = jobs.join_next().await else {
                    break;
                };
                let mut st = state.lock().await;
                match result {
                    Ok((node, row)) => {
                        st.persisted
                            .regions
                            .insert(node["name"].as_str().unwrap().to_owned(), row);
                    }
                    Err(e) => st.push_event("region", "地区验证中断", &e.to_string(), false),
                }
            }
            let mut st = state.lock().await;
            st.verifying = false;
            if let Some(router) = st
                .tun_handle
                .and_then(|h| smartvpn_engine::ffi::tun_router(h).ok())
            {
                if let Err(e) = tunnel::reconfigure_router(&st, &router) {
                    st.push_event("region", "地区候选未更新", &e, false);
                }
            }
            smartvpn_engine::adaptive::changed();
            if let Err(e) = st.save() {
                st.push_event("region", "无法保存地区验证结果", &e, false);
            }
        });
        json_resp(StatusCode::OK, regions::report(&st))
    }

    async fn handle_region_lock(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(val) = serde_json::from_slice::<Value>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let country = val.get("country").and_then(|v| v.as_str()).unwrap_or("").to_owned();
        let mut st = self.state.lock().await;
        if st.connected {
            return text_resp(StatusCode::CONFLICT, "修改地区锁前请断开连接");
        }
        if !country.is_empty() && regions::pool(&st, &country).is_empty() {
            return text_resp(StatusCode::BAD_REQUEST, "没有该地区的已验证节点");
        }
        st.persisted.locked_region = country;
        if let Err(e) = st.save() {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_health_params(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(params) = serde_json::from_slice::<HealthParams>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let mut st = self.state.lock().await;
        let previous = st.persisted.clone();
        st.persisted.health_params = params.clone();
        if let Err(e) = tunnel::commit_routing(&mut st, previous) {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        json_resp(StatusCode::OK, json!({"ok": true, "params": params}))
    }

    async fn handle_put_path_checks(&self, body: &[u8]) -> Response<Full<Bytes>> {
        let Ok(cfg) = serde_json::from_slice::<PathChecksConfig>(body) else {
            return text_resp(StatusCode::BAD_REQUEST, "invalid JSON\n");
        };
        let mut st = self.state.lock().await;
        let previous = st.persisted.clone();
        st.persisted.path_checks = cfg;
        if let Err(e) = tunnel::commit_routing(&mut st, previous) {
            return text_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
        json_resp(StatusCode::OK, json!({"ok": true}))
    }

    async fn handle_run_path_checks(&self) -> Response<Full<Bytes>> {
        let router = match self.active_router().await {
            Ok(router) => router,
            Err(e) => return text_resp(StatusCode::CONFLICT, &e),
        };
        let (targets, node) = {
            let mut st = self.state.lock().await;
            if st.path_status["running"] == true {
                return text_resp(StatusCode::CONFLICT, "path check already running");
            }
            st.path_status["running"] = json!(true);
            (
                st.persisted.path_checks.targets.clone(),
                router
                    .adaptive
                    .active_label()
                    .map(Value::String)
                    .unwrap_or_else(|| st.state_json()["activeNode"].clone()),
            )
        };
        let mut results = Vec::new();
        let mut failures = Vec::new();
        for target in targets.into_iter().filter(|t| t.enabled) {
            let site = checks::site(&router, &target.label, &target.url).await;
            if !self
                .active_router()
                .await
                .is_ok_and(|r| Arc::ptr_eq(&router, &r))
            {
                self.state.lock().await.path_status["running"] = json!(false);
                return text_resp(StatusCode::CONFLICT, "连接已变化，取消本次探测");
            }
            if site["state"] == "error" {
                router.adaptive.path_failure(&target.url);
                failures.push(target.label);
            }
            results.push(site);
        }
        let mut st = self.state.lock().await;
        smartvpn_engine::adaptive::changed();
        st.path_status = json!({"at": chrono::Utc::now().to_rfc3339(), "activeNode":node, "running":false,"results":results,"failures":failures});
        json_resp(
            StatusCode::OK,
            json!({"settings":st.persisted.path_checks,"status":st.path_status}),
        )
    }
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if url_decode(k) == key {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn text_resp(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(msg.as_bytes().to_vec())))
        .unwrap()
}

fn json_resp(status: StatusCode, val: Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use state::NoopBridge;

    #[tokio::test]
    async fn editing_subscriptions_keeps_id_and_rolls_back_on_error() {
        let home =
            std::env::temp_dir().join(format!("smartvpn-test-links-{}", rand::random::<u64>()));
        let cp = ControlPlane::start(home.clone(), Arc::new(NoopBridge))
            .await
            .unwrap();
        let input = json!({"label":"A","prefix":"P-","url":"socks5://127.0.0.1:9001#fixture","enabled":true});
        assert_eq!(
            cp.handle_sub_add(input.to_string().as_bytes())
                .await
                .status(),
            200
        );
        let sub = cp.state.lock().await.persisted.subscriptions[0].clone();
        assert_eq!(sub.prefix, "P-");
        assert_eq!(
            subs::merge_enabled_subscriptions(&[sub.clone()])[0]["name"],
            "P-fixture"
        );
        cp.handle_sub_activate(json!({"id":sub.id}).to_string().as_bytes())
            .await;
        let patch =
            json!({"id":sub.id,"label":"B","prefix":"B-","url":"https://example.invalid/feed"});
        assert_eq!(
            cp.handle_sub_update(patch.to_string().as_bytes())
                .await
                .status(),
            200
        );
        std::fs::create_dir(home.join("rust_host_state.json.tmp")).unwrap();
        let failed = json!({"id":sub.id,"label":"C","url":"https://example.invalid/fail"});
        assert_eq!(
            cp.handle_sub_update(failed.to_string().as_bytes())
                .await
                .status(),
            500
        );
        {
            let st = cp.state.lock().await;
            let new = &st.persisted.subscriptions[0];
            assert_eq!(
                (&new.id, &new.prefix, &new.label),
                (&sub.id, &"B-".to_owned(), &"B".to_owned())
            );
            assert_eq!(new.url, st.persisted.subscription_url);
            assert_eq!(new.url, "https://example.invalid/feed");
            assert_eq!(new.raw_proxies.len(), 1);
        }
        std::fs::remove_dir(home.join("rust_host_state.json.tmp")).unwrap();
        cp.shutdown().await;
        drop(cp);
        tokio::task::yield_now().await;
        std::fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn merged_refresh_returns_nodes_and_preserves_the_merge_count_response() {
        let home =
            std::env::temp_dir().join(format!("smartvpn-merged-refresh-{}", rand::random::<u64>()));
        let cp = ControlPlane::start(home.clone(), Arc::new(NoopBridge))
            .await
            .unwrap();
        // Exercise more sources than the concurrency limit using local inline nodes.
        for n in 1..=6 {
            let input = json!({"label":format!("fixture-{n}"),"url":format!("socks5://127.0.0.1:900{n}#node-{n}"),"enabled":true});
            assert_eq!(
                cp.handle_sub_add(input.to_string().as_bytes())
                    .await
                    .status(),
                StatusCode::OK
            );
        }
        let job = cp.tasks.start("subscription").unwrap();
        let merged = cp
            .handle_sub_merge(MergeRequest::Subscriptions(&job.0))
            .await;
        assert_eq!(merged.status(), StatusCode::OK);
        let data: Value =
            serde_json::from_slice(&merged.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(data["nodes"], 6);
        let refreshed = cp.handle_nodes_fetch(&job.0).await;
        assert_eq!(refreshed.status(), StatusCode::OK);
        let data: Value =
            serde_json::from_slice(&refreshed.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(data["nodes"].as_array().unwrap().len(), 6);
        assert!(
            cp.tasks
                .cancel(cp.tasks.list()["tasks"][0]["id"].as_u64().unwrap())["cancelled"]
                == true
        );
        assert_eq!(
            cp.handle_nodes_fetch(&job.0).await.status(),
            StatusCode::CONFLICT
        );
        cp.shutdown().await;
        drop(cp);
        tokio::task::yield_now().await;
        std::fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn proxy_dns_policy_is_validated_before_mutation_and_frozen_while_connected() {
        let dir = std::env::temp_dir().join(format!(
            "smartvpn-uplink-settings-{}",
            rand::random::<u64>()
        ));
        let cp = ControlPlane::start(dir.clone(), Arc::new(NoopBridge))
            .await
            .unwrap();
        for name in ["dnsProtection", "strictPrivacy"] {
            for invalid in [Value::Null, json!(0), json!("true")] {
                let patch = json!({"allowLan":true, (name):invalid});
                let res = cp
                    .handle_update_settings(patch.to_string().as_bytes())
                    .await;
                assert_eq!(res.status(), StatusCode::BAD_REQUEST);
                assert!(!cp.state.lock().await.persisted.allow_lan);
            }
        }
        let enable = br#"{"dnsProtection":true,"strictPrivacy":true}"#;
        assert_eq!(
            cp.handle_update_settings(enable).await.status(),
            StatusCode::OK
        );
        cp.state.lock().await.connected = true;
        assert_eq!(
            cp.handle_update_settings(enable).await.status(),
            StatusCode::OK
        );
        for name in ["dnsProtection", "strictPrivacy"] {
            let patch = json!({"connectionMode":"changed", (name):false});
            let res = cp
                .handle_update_settings(patch.to_string().as_bytes())
                .await;
            assert_eq!(res.status(), StatusCode::CONFLICT);
            let state = cp.state.lock().await;
            assert!(state.persisted.dns_protection && state.persisted.strict_privacy);
            assert_ne!(state.persisted.connection_mode, "changed");
        }
        cp.shutdown().await;
        drop(cp);
        let reloaded = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        assert!(reloaded.persisted.dns_protection && reloaded.persisted.strict_privacy);
        drop(reloaded);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn mixed_proxy_settings_validate_before_mutating_and_persist() {
        let dir = std::env::temp_dir().join(format!("smartvpn-proxy-settings-{}", rand::random::<u64>()));
        let cp = ControlPlane::start(dir.clone(), Arc::new(NoopBridge)).await.unwrap();
        let state = cp.state.lock().await.state_json();
        assert_eq!(state["allowLan"], false);
        assert_eq!(state["mixedPort"], 0);
        for invalid in [json!(1), json!(null), json!("true")] {
            let body = json!({"allowLan":invalid}).to_string();
            assert_eq!(cp.handle_update_settings(body.as_bytes()).await.status(), StatusCode::BAD_REQUEST);
        }
        for invalid in [json!(-1), json!(1), json!(1023), json!(65536), json!(1024.5), json!("1080"), Value::Null] {
            let body = json!({"allowLan":true,"socksPort":invalid}).to_string();
            assert_eq!(cp.handle_update_settings(body.as_bytes()).await.status(), StatusCode::BAD_REQUEST);
            assert!(!cp.state.lock().await.persisted.allow_lan);
        }
        for port in [0, 1024, 65535] {
            let body = json!({"allowLan":true,"socksPort":port}).to_string();
            assert_eq!(cp.handle_update_settings(body.as_bytes()).await.status(), StatusCode::OK);
        }
        cp.state.lock().await.connected = true;
        for patch in [json!({"allowLan":false}), json!({"socksPort":0})] {
            let response = cp.handle_update_settings(patch.to_string().as_bytes()).await;
            assert_eq!(response.status(), StatusCode::CONFLICT);
            assert_eq!(response.into_body().collect().await.unwrap().to_bytes(), "disconnect before changing tunnel settings");
        }
        assert_eq!(cp.handle_update_settings(br#"{"allowLan":true,"socksPort":65535}"#).await.status(), StatusCode::OK);
        cp.shutdown().await;
        drop(cp);
        tokio::task::yield_now().await;
        let reloaded = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        assert!(reloaded.persisted.allow_lan);
        assert_eq!(reloaded.persisted.socks_port, 65535);
        drop(reloaded);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_allow_lan_import_preserves_a_later_opt_out() {
        let dir = std::env::temp_dir().join(format!("smartvpn-legacy-lan-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("settings.json"), br#"{"allowLan":true}"#).unwrap();
        std::fs::write(dir.join("rust_host_state.json"), b"{}").unwrap();
        let mut st = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        assert!(st.persisted.allow_lan);
        st.persisted.allow_lan = false;
        st.save().unwrap();
        drop(st);
        let reloaded = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        assert!(!reloaded.persisted.allow_lan);
        drop(reloaded);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_games_migrate_once_from_both_files() {
        let dir = std::env::temp_dir().join(format!("smartvpn_game_migration_{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let group = json!({"id":"legacy-games-direct","name":"manual","apps":["app.b"],"targetType":"reject","enabled":true});
        let old = json!({"gameBypass":["app.a","app.b"],"appGroups":[group.clone()]});
        std::fs::write(dir.join("settings.json"), old.to_string()).unwrap();
        let mut current = serde_json::to_value(state::PersistedState::default()).unwrap();
        current["gameBypass"] = json!(["app.b","app.c"]);
        current["appGroups"] = json!([group.clone()]);
        std::fs::write(dir.join("rust_host_state.json"), current.to_string()).unwrap();
        let mut first = state::RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        let groups = &first.persisted.app_groups;
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].target_type, "reject");
        assert_ne!(groups[0].id, groups[1].id);
        assert_eq!(groups[1].apps, ["app.c","app.a"]);
        assert_eq!(groups[1].target_type, "direct");
        first.persisted.app_groups.clear();
        first.save().unwrap();
        drop(first);
        let next = state::RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        assert!(next.persisted.app_groups.is_empty());
        drop(next);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires SMARTVPN_TEST_NODE_JSON and live provider connectivity"]
    async fn node_ip_live() {
        let dir = std::env::temp_dir().join(format!("smartvpn-ip-test-{}",rand::random::<u64>()));
        let cp = ControlPlane::start(dir.clone(),Arc::new(NoopBridge)).await.unwrap();
        let mut proxy: Value = serde_json::from_str(&std::env::var("SMARTVPN_TEST_NODE_JSON").unwrap()).unwrap();
        proxy["name"] = json!("test-node");
        cp.state.lock().await.persisted.merged_proxies.push(proxy);
        let response = cp.handle_node_ip(br#"{"hops":["test-node"]}"#).await;
        assert_eq!(response.status(), StatusCode::OK);
        let row: Value = serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
        cp.state.lock().await.persisted.merged_proxies.clear();
        cp.shutdown().await;
        drop(cp);
        tokio::task::yield_now().await;
        std::fs::remove_dir_all(dir).unwrap();
        assert!(row["profile"]["ip"].is_string(), "IPPure: {}",row["profileError"]);
        assert!(row["traceIp"].is_string(),"Cloudflare: {}",row["traceError"]);
        println!("IPPure IP: {}, Cloudflare IP: {}, ASN: {}, risk score: {}", row["profile"]["ip"], row["traceIp"], row["profile"]["asn"], row["profile"]["fraudScore"]);
    }

    #[tokio::test]
    async fn control_plane_state_and_app_groups_contract() {
        let dir = std::env::temp_dir().join(format!(
            "smartvpn_cp_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cp = ControlPlane::start(dir.clone(), Arc::new(NoopBridge))
            .await
            .unwrap();

        let stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, cp.port))
            .await
            .unwrap();
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::get("/api/state")
            .header(AUTHORIZATION, format!("Bearer {}", cp.token))
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let res = tx.send_request(req).await.unwrap();
        assert_eq!(res.status(), 200);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["rustCore"], true);
        assert_eq!(json["tunAvailable"], true);

        // Reject empty apps in appGroups with explicit validation message
        let bad_patch = json!({
            "appGroups": [{
                "id": "g1",
                "name": "Bad",
                "apps": [],
                "targetType": "direct",
                "enabled": true
            }]
        });
        let req2 = Request::put("/api/settings")
            .header(AUTHORIZATION, format!("Bearer {}", cp.token))
            .body(Full::new(Bytes::from(serde_json::to_vec(&bad_patch).unwrap())))
            .unwrap();
        let stream2 = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, cp.port))
            .await
            .unwrap();
        let (mut tx2, conn2) = hyper::client::conn::http1::handshake(TokioIo::new(stream2))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn2.await;
        });
        let res2 = tx2.send_request(req2).await.unwrap();
        assert_eq!(res2.status(), 400);

        // Probe unknown node returns 200 with error + failureStage (never panics or 502)
        let probe_req = Request::post("/api/nodes/chain/probe")
            .header(AUTHORIZATION, format!("Bearer {}", cp.token))
            .body(Full::new(Bytes::from_static(br#"{"hops":["missing-node"]}"#)))
            .unwrap();
        let stream3 = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, cp.port))
            .await
            .unwrap();
        let (mut tx3, conn3) = hyper::client::conn::http1::handshake(TokioIo::new(stream3))
            .await
            .unwrap();
        let driver = tokio::spawn(conn3);
        let res3 = tx3.send_request(probe_req).await.unwrap();
        assert_eq!(res3.status(), 200);
        let body3 = res3.into_body().collect().await.unwrap().to_bytes();
        let json3: Value = serde_json::from_slice(&body3).unwrap();
        assert_eq!(json3["failureStage"], "准备代理路径");

        cp.shutdown().await;
        tokio::time::timeout(std::time::Duration::from_secs(2), driver)
            .await
            .expect("idle local HTTP connection outlived shutdown")
            .unwrap()
            .unwrap();
        assert!(tx3.is_closed());
        assert_eq!(Arc::strong_count(&cp.state), 1);
        drop(cp);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn chain_profile_rejects_conflicts_without_changing_saved_or_active_chains() {
        let dir = std::env::temp_dir().join(format!("smartvpn-edit-{}", rand::random::<u64>()));
        let cp = ControlPlane::start(dir.clone(), Arc::new(NoopBridge)).await.unwrap();
        for name in ["A", "B"] {
            let edit = json!({"original":"", "name":name, "hops":["first", "second"]});
            let save = cp.handle_save_chain_profile(&serde_json::to_vec(&edit).unwrap()).await;
            assert_eq!(save.status(), StatusCode::OK);
        }
        let snapshot = cp.state.lock().await.state_json();
        let edit = |original: &str, name: &str| {
            serde_json::to_vec(&json!({
                "original":original,"name":name,"hops":["second","first"]
            })).unwrap()
        };
        for (original, name) in [("", " A "), ("A", "B"), ("missing", "C")] {
            let result = cp.handle_save_chain_profile(&edit(original, name)).await;
            assert_eq!(result.status(), StatusCode::CONFLICT);
        }
        let empty = cp.handle_save_chain_profile(&edit("", "  ")).await;
        assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
        let unchanged = cp.state.lock().await.state_json();
        for key in ["chain", "chains", "activeChainId", "appGroupChains"] {
            assert_eq!(snapshot[key], unchanged[key]);
        }
        let saved = cp.handle_save_chain_profile(&edit("B", "C")).await;
        assert_eq!(saved.status(), StatusCode::OK);
        let renamed = cp.state.lock().await.state_json();
        assert_eq!(renamed["activeChainId"], snapshot["activeChainId"]);
        assert_eq!(renamed["chains"]["A"], json!(["first", "second"]));
        assert_eq!(renamed["chains"]["C"], json!(["second", "first"]));
        assert!(renamed["chains"].get("B").is_none());
        cp.shutdown().await;
        drop(cp);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn chain_profile_save_rename_and_percent_encoded_delete() {
        let dir = std::env::temp_dir().join(format!(
            "smartvpn-chain-del-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let cp = ControlPlane::start(dir.clone(), Arc::new(NoopBridge))
            .await
            .unwrap();

        let save_req = Request::put("/api/nodes/chain/profile")
            .header(AUTHORIZATION, format!("Bearer {}", cp.token))
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&json!({
                    "original": "",
                    "name": "11%",
                    "hops": ["nodeA", "nodeB"], "backups": {"nodeA":["nodeC"]}
                }))
                .unwrap(),
            )))
            .unwrap();
        let stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, cp.port))
            .await
            .unwrap();
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        assert_eq!(tx.send_request(save_req).await.unwrap().status(), 200);

        let disabled = cp.handle_set_chain(br#"{"enabled":false,"hops":[]}"#).await;
        assert_eq!(disabled.status(), 200);
        let selected = cp.handle_set_chain(br#"{"name":"11%","enabled":true,"hops":["nodeA","nodeB"]}"#).await;
        assert_eq!(selected.status(), 200);
        {
            let st = cp.state.lock().await;
            let chain = st.persisted.chains.iter().find(|c| c.id == st.persisted.active_chain_id).unwrap();
            assert_eq!(chain.backups["nodeA"], ["nodeC"]);
            assert_eq!(st.state_json()["chainBackups"]["11%"]["nodeA"], json!(["nodeC"]));
        }

        let del_req = Request::delete("/api/nodes/chain/profile?name=11%25")
            .header(AUTHORIZATION, format!("Bearer {}", cp.token))
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let stream2 = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, cp.port))
            .await
            .unwrap();
        let (mut tx2, conn2) = hyper::client::conn::http1::handshake(TokioIo::new(stream2))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn2.await;
        });
        assert_eq!(tx2.send_request(del_req).await.unwrap().status(), 200);

        let st = cp.state.lock().await;
        assert!(st.persisted.chains.is_empty(), "chain should be deleted");
        drop(st);

        cp.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn delete_chain_disables_referencing_app_groups_and_load_sanitizes_stale_refs() {
        let dir = std::env::temp_dir().join(format!("smartvpn_chain_del_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cp = ControlPlane::start(dir.clone(), Arc::new(NoopBridge))
            .await
            .unwrap();

        let save = cp
            .handle_save_chain_profile(
                br#"{"name":"my-chain","hops":["nodeA","nodeB"]}"#,
            )
            .await;
        assert_eq!(save.status(), 200);
        let chain_id = {
            let st = cp.state.lock().await;
            st.persisted.chains[0].id.clone()
        };

        // Unknown chain id must be rejected.
        let bad = cp.handle_set_chain(br#"{"id":"nonexistent-chain"}"#).await;
        assert_eq!(bad.status(), 400);

        // Attach an enabled app group to the chain.
        {
            let mut st = cp.state.lock().await;
            st.persisted.selected_node = "nodeA".into();
            st.persisted.app_groups = vec![serde_json::from_value(json!({
                "id": "g1",
                "name": "Browser",
                "enabled": true,
                "apps": ["chrome.exe"],
                "targetType": "chain",
                "targetChainId": chain_id
            }))
            .unwrap()];
            st.save().unwrap();
        }

        // Delete the chain; app group should be disabled (membership preserved) and active_chain_id cleared.
        let del = cp.handle_delete_chain_profile("name=my-chain", &[]).await;
        assert_eq!(del.status(), 200);
        {
            let st = cp.state.lock().await;
            assert!(st.persisted.chains.is_empty());
            assert!(st.persisted.active_chain_id.is_empty());
            assert_eq!(st.persisted.app_groups.len(), 1);
            assert!(!st.persisted.app_groups[0].enabled);
            assert_eq!(st.persisted.app_groups[0].apps, ["chrome.exe"]);
            let proxies = vec![json!({
                "name": "nodeA", "type": "trojan", "server": "localhost", "port": 443, "password": "pw"
            })];
            assert!(tunnel::build_engine_yaml(&st.persisted, &proxies).is_ok());
        }

        // Simulate pre-existing corrupted state on disk with stale active_chain_id and enabled app group.
        {
            let mut st = cp.state.lock().await;
            st.persisted.active_chain_id = "stale-chain".into();
            st.persisted.app_groups[0].enabled = true;
            st.save().unwrap();
        }
        cp.shutdown().await;

        let reloaded = RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        assert!(reloaded.persisted.active_chain_id.is_empty());
        assert!(!reloaded.persisted.app_groups[0].enabled);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
