#[cfg(all(feature = "clash-kernel", feature = "smartvpn-engine"))]
compile_error!("select exactly one kernel backend for smartvpn-runtime");
#[cfg(not(any(feature = "clash-kernel", feature = "smartvpn-engine")))]
compile_error!("a kernel backend is required for smartvpn-runtime");

pub use config::install_chain_members;
#[cfg(any(target_os = "android", test))]
mod android_dns;
mod checks;
mod backup;
#[path = "../../../../shared/config_backup.rs"]
mod portable;
#[path = "../../../../shared/node_ip.rs"]
mod node_ip;
pub use checks::{download_speed, node_ip_report};
#[path = "../../../../shared/game_migration.rs"]
mod game_migration;
#[path = "../../../../shared/site_routes.rs"]
mod site_routes;
pub mod config;
mod direct;
mod history;
mod background;
#[path = "../../../../shared/traffic_archive.rs"]
mod traffic_archive;
#[path = "../../../../shared/traffic_api.rs"]
mod traffic_api;
#[path = "../../../../shared/tasks.rs"]
mod tasks;
mod http;
mod metrics;
mod monitor;
#[cfg(feature = "clash-kernel")]
pub mod probe;
mod share;
mod regions;
pub use regions::region;
#[path = "../../../../shared/node_uri.rs"]
mod node;
mod store;
mod subscriptions;
use anyhow::{anyhow, ensure, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::net::TcpListener;
use std::path::Path;
use std::{
    io::Read,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use store::Store;
use tiny_http::{Header, Request, Response, Server};

#[cfg(windows)]
pub const VERSION: &str = include_str!("../../../WINDOWS_VERSION").trim_ascii();
#[cfg(not(windows))]
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "clash-kernel")]
pub const KERNEL_NAME: &str = "clash-rs";

#[cfg(all(feature = "smartvpn-engine", not(feature = "clash-kernel")))]
pub const KERNEL_NAME: &str = "smartvpn-engine";

pub fn token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow!("OS random: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub type ProbeJob = Box<dyn FnOnce() -> Result<(u64, u64)> + Send>;
pub type SpeedJob = Box<dyn FnOnce() -> Result<Value> + Send>;

pub enum NodeReport {
    Capabilities,
    Platforms,
}

#[cfg(feature = "smartvpn-engine")]
mod adaptive;

pub trait TunnelDataPlane: Send {
    #[cfg(feature = "smartvpn-engine")]
    fn tunnel_health(&self) -> Option<&smartvpn_engine_core::tun::TunnelHealth> { None }
    #[cfg(feature = "smartvpn-engine")]
    fn adaptive_router(
        &self,
    ) -> Option<(
        &Arc<smartvpn_engine_core::router::Router>,
        &smartvpn_engine_core::adaptive::RuntimeHandle,
    )> {
        None
    }
    #[cfg(feature = "smartvpn-engine")]
    fn warp_path(&self, _existing: Option<&Value>) -> Result<smartvpn_engine_core::warp::LivePath> {
        anyhow::bail!("当前内核无法提供代理出站")
    }
    fn status(&mut self) -> Result<PlaneStatus>;
    fn connect(&mut self, body: &[u8], stored: &[Value]) -> Result<()>;
    /// Hot-swap the active SmartVPN outbound without tearing down the tunnel or listeners.
    /// Returns false when the backend requires a full restart.
    fn swap_main_outbound(&mut self, _active: &str, _nodes: &[Value]) -> Result<bool> {
        Ok(false)
    }
    fn disconnect(&mut self) -> Result<()>;
    fn controller(&self) -> Result<&Controller>;
    fn connections(&self) -> Result<Value> {
        self.controller()?.json("/connections")
    }
    fn traffic_totals(&self) -> Result<(u64, u64, usize)> {
        metrics::traffic_totals(&self.connections()?)
    }
    fn sample_connections(&self, record: &mut dyn FnMut(&Value) -> Result<()>) -> Result<()> {
        record(&self.connections()?)
    }
    fn region(&self, _nodes: Vec<Value>) -> Result<Value> {
        anyhow::bail!("region probe unavailable")
    }

    fn node_report_job(&self, _nodes: Vec<Value>, _report: NodeReport) -> Result<SpeedJob> {
        anyhow::bail!("该项检测需要原生内核")
    }
    fn ip_job(&self, _nodes: Vec<Value>) -> Result<SpeedJob> {
        anyhow::bail!("node IP query unavailable")
    }
    fn speed_job(&self, _nodes: Vec<Value>, _mb: u64) -> Result<SpeedJob> {
        anyhow::bail!("speed test unavailable")
    }
    fn probe_job(&self, _nodes: Vec<Value>, _url: String) -> Result<ProbeJob> {
        anyhow::bail!("probe unavailable")
    }
    #[cfg(target_os = "android")]
    fn tunnel_interface(&self) -> Result<String>;
    #[cfg(target_os = "android")]
    fn running_policy(&self) -> Option<&Value>;
}
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaneStatus {
    pub connected: bool,
    pub mixed_port: u16,
    pub controller_port: u16,
    pub tunnel_authorized: bool,
    pub tunnel_fd: Option<i32>,
}
#[derive(Clone)]
pub struct Controller {
    pub port: u16,
    pub secret: String,
}
impl Controller {
    pub fn request(&self, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>)> {
        let agent = http::agent();
        let req = agent
            .request(method, &format!("http://127.0.0.1:{}{path}", self.port))
            .set("Authorization", &format!("Bearer {}", self.secret))
            .set("Content-Type", "application/json");
        let result = if body.is_empty() {
            req.call()
        } else {
            req.send_bytes(body)
        };
        let resp = match result {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(http::error(e)),
        };
        let code = resp.status();
        let mut bytes = http::body(resp)?;
        if method == "GET" && code == 200 && path == "/connections" {
            let mut data: Value = serde_json::from_slice(&bytes)?;
            normalize_connections(&mut data)?;
            bytes = serde_json::to_vec(&data)?;
        }
        Ok((code, bytes))
    }
}

fn normalize_connections(data: &mut Value) -> Result<()> {
    for conn in data["connections"]
        .as_array_mut()
        .context("expected connections array")?
    {
        let meta = &mut conn["metadata"];
        let net = meta["network"].as_str().context("expected network")?;
        meta["network"] = json!(net.to_ascii_lowercase());
        for field in ["sourcePort", "destinationPort"] {
            let v = &meta[field];
            let port = if let Some(s) = v.as_str() {
                s.parse::<u16>()?
            } else {
                u16::try_from(v.as_u64().context("expected integer port")?)?
            };
            meta[field] = json!(port.to_string());
        }
    }
    Ok(())
}
#[derive(Serialize)]
pub struct Bootstrap {
    pub address: String,
    pub port: u16,
    pub token: String,
    pub version: &'static str,
    pub edition: &'static str,
}

pub struct Runtime {
    pub bootstrap: Bootstrap,
    server: Arc<Server>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    worker: thread::JoinHandle<Result<()>>,
}
impl Runtime {
    pub fn start<P: TunnelDataPlane + 'static>(plane: Arc<Mutex<P>>, dir: &Path) -> Result<Self> {
        let store = Store::open(dir)?;
        let db = store::existing_connection(dir, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        Self::run(plane, store, Some(db))
    }
    #[cfg(test)]
    fn with_store<P: TunnelDataPlane + 'static>(
        plane: Arc<Mutex<P>>,
        store: Store,
    ) -> Result<Self> {
        Self::run(plane, store, None)
    }
    fn run<P: TunnelDataPlane + 'static>(
        plane: Arc<Mutex<P>>,
        mut store: Store,
        sampler: Option<rusqlite::Connection>,
    ) -> Result<Self> {
        let server =
            Arc::new(Server::http("127.0.0.1:0").map_err(|e| anyhow!("bind loopback: {e}"))?);
        let address = server
            .server_addr()
            .to_ip()
            .context("expected TCP address")?;
        let bootstrap = Bootstrap {
            address: address.to_string(),
            port: address.port(),
            token: token()?,
            version: VERSION,
            edition: "rust-pure",
        };
        let worker_server = server.clone();
        let auth = format!("Bearer {}", bootstrap.token);
        let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_stop = stop_flag.clone();
        let worker = thread::spawn(move || -> Result<()> {
            let (stop, stopped) = std::sync::mpsc::channel::<()>();
            let sampling_plane = plane.clone();
            let sampling_error = Arc::new(Mutex::new(None));
            let last_error = sampling_error.clone();
            let have_db = sampler.is_some();
            let tasks = tasks::Tasks::default();
            let mut history_check: Option<std::time::Instant> = None;
            let sampler = sampler.map(|mut db| {
                thread::spawn(move || -> Result<()> {
                    #[cfg(feature = "smartvpn-engine")]
                    let mut interval = Duration::from_secs(5);
                    #[cfg(not(feature = "smartvpn-engine"))]
                    let interval = Duration::from_secs(1);
                    while matches!(
                        stopped.recv_timeout(interval),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                    ) {
                        let mut plane = sampling_plane.lock().unwrap();
                        #[cfg(feature = "smartvpn-engine")]
                        {
                            interval = plane
                                .adaptive_router()
                                .map(|(router, _)| router.adaptive.energy().history_interval())
                                .unwrap_or(Duration::from_secs(5));
                        }
                        let result = (|| -> Result<()> {
                            if plane.status()?.connected {
                                plane.sample_connections(&mut |doc| history::record(&mut db, doc))?;
                            }
                            Ok(())
                        })();
                        *last_error.lock().unwrap() = result
                            .err()
                            .map(|e| http::redact(&format!("traffic sampler: {e:#}")));
                    }
                    Ok(())
                })
            });
            let mut http_responses = std::collections::BTreeMap::<u16, u64>::new();

            let (pending, workers, completed) = {
                type Task = (Request, Box<dyn FnOnce() -> Result<Vec<u8>> + Send>);
                let (tx, rx) = std::sync::mpsc::sync_channel::<Task>(4);
                let rx = Arc::new(Mutex::new(rx));
                let (done, completed) = std::sync::mpsc::channel();
                let workers = (0..4)
                    .map(|_| {
                        let rx = rx.clone();
                        let done = done.clone();
                        thread::spawn(move || loop {
                            let task = rx.lock().unwrap().recv();
                            let Ok((req, job)) = task else { break };
                            let (code, body) = http_reply(job().map(|body| (200, body)));
                            respond(req, code, body);
                            done.send(code).expect("probe server stopped");
                        })
                    })
                    .collect::<Vec<_>>();
                (tx, workers, completed)
            };
            #[cfg(feature = "smartvpn-engine")]
            let mut watching: Vec<(Request, u64, std::time::Instant)> = Vec::new();
            let mut last_attempt = None;
            let mut refresh: Option<thread::JoinHandle<Result<()>>> = None;
            let mut maintenance = std::time::Instant::now();
            loop {
                if maintenance.elapsed() >= Duration::from_secs(1) {
                    maintenance = std::time::Instant::now();
                    if have_db
                        && history_check.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600))
                    {
                        history_check = Some(maintenance);
                        let dir = store.dir.clone();
                        thread::spawn(move || {
                            let _ = traffic_api::maintain(&dir, false);
                        });
                    }
                    // Background housekeeping must not own the lifetime of the
                    // loopback API. A failed status/read is retried next tick.
                    let result = (|| -> Result<()> {
                        let now = chrono::Utc::now();
                        let hours = store.pref("mergeHours")?.as_i64().context("invalid mergeHours")?;
                        if refresh.as_ref().is_some_and(|job| job.is_finished()) {
                            if let Err(error) = refresh
                                .take()
                                .unwrap()
                                .join()
                                .map_err(|_| anyhow!("subscription refresh worker panicked"))?
                            {
                                eprintln!(
                                    "scheduled merge failed: {}",
                                    http::redact(&error.to_string())
                                );
                            }
                        }
                        if refresh.is_none()
                            && last_attempt.is_none_or(|t: std::time::Instant| {
                                t.elapsed() >= Duration::from_secs(60)
                            })
                            && subscriptions::due(
                                hours,
                                store.pref("mergeAt")?.as_i64().context("invalid mergeAt")?,
                                now.timestamp(),
                            )
                        {
                            last_attempt = Some(std::time::Instant::now());
                            let status = plane.lock().unwrap().status()?;
                            refresh = Some(subscriptions::start_refresh(store.dir.clone(), status.connected.then_some(status.mixed_port)));
                        }
                        if store.scan.is_some() {
                            store.finish_scan(&*plane.lock().unwrap())?;
                        }
                        let paths = store.pref("paths")?;
                        if paths["enabled"] == true && store.scan.is_none() {
                            let mut kernel = plane.lock().unwrap();
                            let status = kernel.status()?;
                            let last = store.pref("pathStatus")?;
                            let last_at = last["at"]
                                .as_str()
                                .map(chrono::DateTime::parse_from_rfc3339)
                                .transpose()?;
                            let interval = paths["intervalSec"].as_i64().context("invalid path interval")?;
                            if status.connected
                                && last_at.is_none_or(|t| {
                                    now.timestamp() - t.timestamp()
                                        >= interval
                                })
                            {
                                if let Err(e) = store.run_paths(kernel.controller()?, status.mixed_port)
                                {
                                    store.set_pref("pathStatus",&json!({"at":now.to_rfc3339(),"note":http::redact(&e.to_string()),"failures":["monitor"]}))?;
                                }
                            }
                        }
                        Ok(())
                    })();
                    if result.is_err() {
                        #[cfg(feature = "smartvpn-engine")]
                        if let Ok(active) = plane.lock() {
                            if let Some(health) = active.tunnel_health() {
                                health.note(smartvpn_engine_core::tun::Incident::MaintenanceError, None, 0);
                            }
                        }
                    }
                }
                #[cfg(feature = "smartvpn-engine")]
                if !watching.is_empty() {
                    // Windows can share the same service between multiple windows. A new
                    // watcher must not cause an earlier one to reconnect in a tight loop.
                    let revision = smartvpn_engine_core::adaptive::revision();
                    for index in (0..watching.len()).rev() {
                        let (_, previous, at) = &watching[index];
                        if *previous != revision || at.elapsed() >= Duration::from_secs(60) {
                            let (req, _, _) = watching.swap_remove(index);
                            respond(req, 200, json!({"revision":revision}).to_string().into_bytes());
                        }
                    }
                }
                let Some(mut req) = worker_server.recv_timeout(Duration::from_secs(1))? else {
                    if worker_stop.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    continue;
                };

                #[cfg(feature = "smartvpn-engine")]
                if req.method().as_str() == "GET"
                    && req.url().split('?').next() == Some("/api/state/watch")
                    && req
                        .headers()
                        .iter()
                        .any(|h| h.field.equiv("Authorization") && h.value.as_str() == auth)
                {
                    let since = req
                        .url()
                        .split_once("?since=")
                        .and_then(|(_, v)| v.parse().ok())
                        .unwrap_or(0);
                    if watching.len() >= 16 {
                        respond(req, 429, br#"{"error":"too many state watchers"}"#.to_vec());
                    } else {
                        watching.push((req, since, std::time::Instant::now()));
                    }
                    continue;
                }
                let authorized = req
                    .headers()
                    .iter()
                    .any(|h| h.field.equiv("Authorization") && h.value.as_str() == auth);
                if authorized
                    && matches!(
                        (req.method().as_str(), req.url()),
                        ("GET", "/api/tasks") | ("POST", "/api/tasks/cancel")
                    )
                {
                    let value = if req.method().as_str() == "GET" {
                        tasks.list()
                    } else {
                        let id = serde_json::from_reader::<_, Value>(req.as_reader().take(1024))
                            .ok()
                            .and_then(|v| v["id"].as_u64())
                            .unwrap_or(0);
                        tasks.cancel(id)
                    };
                    respond(req, 200, serde_json::to_vec(&value)?);
                    continue;
                }
                let background = have_db && background::handles(req.method().as_str(), req.url());
                if (background
                    || (req.method().as_str() == "POST"
                        && matches!(
                            req.url().split('?').next(),
                            Some(
                                "/api/cfnext/optimize"
                                    | "/api/cfnext/ingress"
                                    | "/api/nodes/cdn"
                                    | "/api/nodes/warp"
                                    | "/api/nodes/chain/stage"
                                    | "/api/nodes/chain/probe"
                                    | "/api/nodes/chain/speed"
                                    | "/api/nodes/ip"
                                    | "/api/nodes/capabilities"
                                    | "/api/nodes/platforms"
                            )
                        )))
                    && authorized
                {
                    let task = if background {
                        let last = sampling_error.lock().unwrap().clone();
                        background::prepare(&mut req, &store, &plane, &tasks, last)
                    } else {
                        prepare_probe(&mut req, &store, &plane)
                    };
                    match task {
                        Ok(job) => match pending.try_send((req, job)) {
                            Ok(()) => (),
                            Err(std::sync::mpsc::TrySendError::Full((req, _))) => {
                                *http_responses.entry(429).or_default() += 1;
                                respond(req, 429, br#"{"error":"probe queue full"}"#.to_vec());
                            }
                            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                                anyhow::bail!("probe workers exited")
                            }
                        },
                        Err(e) => {
                            let (code, body) = http_reply(Err(e));
                            *http_responses.entry(code).or_default() += 1;
                            respond(req, code, body);
                        }
                    }
                    continue;
                }

                for code in completed.try_iter() {
                    *http_responses.entry(code).or_default() += 1;
                }
                let shutdown = req.method().as_str() == "POST"
                    && req.url().split('?').next() == Some("/api/shutdown");
                #[cfg(feature = "smartvpn-engine")]
                let notify = req.method().as_str() == "POST"
                    && matches!(req.url(), "/api/connect" | "/api/disconnect");
                let reply = route(
                    &mut req,
                    &auth,
                    &plane,
                    &mut store,
                    &sampling_error,
                    &http_responses,
                );
                let (code, body) = http_reply(reply);
                *http_responses.entry(code).or_default() += 1;
                respond(req, code, body);
                #[cfg(feature = "smartvpn-engine")]
                if notify && code == 200 {
                    smartvpn_engine_core::adaptive::changed();
                }
                if shutdown && code == 200 {
                    break;
                }
            }

            drop(pending);

            for p in workers {
                p.join().map_err(|_| anyhow!("probe worker panicked"))?;
            }
            if let Some(job) = refresh {
                if let Err(error) = job
                    .join()
                    .map_err(|_| anyhow!("subscription refresh worker panicked"))?
                {
                    eprintln!(
                        "scheduled merge failed: {}",
                        http::redact(&error.to_string())
                    );
                }
            }
            drop(stop);
            if let Some(s) = sampler {
                s.join()
                    .map_err(|_| anyhow!("traffic sampler panicked"))??
            }
            let mut active = plane.lock().unwrap();
            checkpoint_before_stop(&mut *active, &mut store);
            active.disconnect()
        });
        Ok(Self {
            bootstrap,
            stop_flag,
            server,
            worker,
        })
    }
    pub fn is_finished(&self) -> bool {
        self.worker.is_finished()
    }
    pub fn stop(self) -> Result<()> {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::Release);
        self.server.unblock();
        self.wait()
    }
    pub fn wait(self) -> Result<()> {
        self.worker
            .join()
            .map_err(|_| anyhow!("loopback worker panicked"))?
    }
}

fn http_reply(result: Result<(u16, Vec<u8>)>) -> (u16, Vec<u8>) {
    match result {
        Ok(v) => v,
        Err(e) => (
            400,
            json!({"error":http::redact(&format!("{e:#}"))})
                .to_string()
                .into_bytes(),
        ),
    }
}
fn respond(req: Request, code: u16, body: Vec<u8>) {
    let response = Response::from_data(body)
        .with_status_code(code)
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap());
    if let Err(e) = req.respond(response) {
        eprintln!("loopback response: {e}");
    }
}

fn prepare_probe<P: TunnelDataPlane>(
    req: &mut Request,
    store: &Store,
    plane: &Mutex<P>,
) -> Result<Box<dyn FnOnce() -> Result<Vec<u8>> + Send>> {
    let mut bytes = Vec::new();
    req.as_reader()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 1024 * 1024, "request exceeds 1 MiB");
    let args: Value = serde_json::from_slice(&bytes)?;
    #[cfg(feature = "smartvpn-engine")]
    if req.url().split('?').next() == Some("/api/cfnext/ingress") {
        let probe: smartvpn_engine_core::cdn::IngressProbe = serde_json::from_value(args)?;
        return Ok(Box::new(move || {
            Ok(serde_json::to_vec(&probe.run_blocking()?)?)
        }));
    }
    if req.url().split('?').next() == Some("/api/cfnext/optimize") {
        #[cfg(feature = "smartvpn-engine")]
        {
            use smartvpn_engine_core::cdn::PanelProbe;
            let task: PanelProbe = serde_json::from_value(args)?;
            let node = node::parse(&task.uri, Some(PanelProbe::NAME))
                .map_err(|_| anyhow::anyhow!("无法解析面板下发的节点"))?;
            return Ok(Box::new(move || Ok(serde_json::to_vec(&task.probe().run_blocking(&[node])?)?)));
        }
        #[cfg(not(feature = "smartvpn-engine"))]
        anyhow::bail!("CDN 优选需要原生内核");
    }
    if req.url().split('?').next() == Some("/api/nodes/cdn") {
        #[cfg(feature = "smartvpn-engine")]
        {
            let probe: smartvpn_engine_core::cdn::Probe = serde_json::from_value(args)?;
            let catalog = store.configs()?;
            return Ok(Box::new(move || Ok(serde_json::to_vec(&probe.run_blocking(&catalog)?)?)));
        }
        #[cfg(not(feature = "smartvpn-engine"))]
        anyhow::bail!("CDN 优选需要原生内核");
    }
    if req.url().split('?').next() == Some("/api/nodes/warp") {
        #[cfg(feature = "smartvpn-engine")]
        {
            let request: smartvpn_engine_core::warp::Request = serde_json::from_value(args)?;
            let existing = store.warp_input(&request)?;
            let mut plane = plane.lock().unwrap();
            let path = if request.via_current() {
                Some(plane.warp_path(existing.as_ref())?)
            } else {
                ensure!(matches!(request, smartvpn_engine_core::warp::Request::Choose { .. }) || existing.is_none() || !plane.status()?.connected, "直连重新优选前请先断开连接");
                None
            };
            let dir = store.dir.clone();
            return Ok(Box::new(move || {
                let mut store = Store::background(&dir)?;
                let summary = smartvpn_engine_core::warp::provision_blocking(request, existing, path, |prior, node| {
                    store.save_generated(prior, node).map_err(std::io::Error::other)
                })?;
                Ok(serde_json::to_vec(&summary)?)
            }));
        }
        #[cfg(not(feature = "smartvpn-engine"))]
        anyhow::bail!("WARP 需要原生内核");
    }
    if req.url().split('?').next() == Some("/api/nodes/chain/stage") {
        #[cfg(feature = "smartvpn-engine")]
        {
            let stage: smartvpn_engine_core::hop_trace::Stage = serde_json::from_value(args)?;
            let catalog = store.configs()?;
            return Ok(Box::new(move || {
                Ok(serde_json::to_vec(&stage.measure_blocking(&catalog)?)?)
            }));
        }
        #[cfg(not(feature = "smartvpn-engine"))]
        anyhow::bail!("逐跳检测需要原生内核");
    }
    if req.url().split('?').next() == Some("/api/nodes/platforms") {
        #[cfg(feature = "smartvpn-engine")]
        {
            let nodes = config::platform_probe_nodes(&store.dir, args, store.configs()?)?;
            let job = plane.lock().unwrap().node_report_job(nodes, NodeReport::Platforms)?;
            return Ok(Box::new(move || Ok(serde_json::to_vec(&job()?)?)));
        }
        #[cfg(not(feature = "smartvpn-engine"))]
        anyhow::bail!("平台可用性检测需要原生内核");
    }
    let hops: Vec<String> = serde_json::from_value(args["hops"].clone())?;
    let backups: config::Backups = args
        .get("backups")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    let mut catalog = store.configs()?;
    if req.url().split('?').next() == Some("/api/nodes/ip") {
        ensure!(hops.len() == 1 && backups.is_empty(), "请选择一个节点");
        let node = catalog.iter().find(|node| node["name"] == hops[0])
            .context("unknown IP check node")?.clone();
        let job = plane.lock().unwrap().ip_job(config::chain_nodes(catalog, &hops)?)?;
        let db = store::existing_connection(&store.dir, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        return Ok(Box::new(move || {
            let mut row = job()?;
            let country = row["profile"]["countryCode"].as_str()
                .filter(|code| code.len() == 2 && code.bytes().all(|c| c.is_ascii_uppercase()));
            if let Some(code) = country {
                regions::record_exit_country(&db, &node, code)?;
                row["exitCountry"] = json!(code);
            } else {
                row["exitCountryError"] = json!("IPPure 未返回有效的国家代码");
            }
            Ok(serde_json::to_vec(&row)?)
        }));
    }
    let active = store.chain()?;
    if active["hops"] == args["hops"] {
        if let Some(name) = active["name"].as_str() {
            if store.profile_backups(name)? == backups {
                config::apply_sessions(&mut catalog, &store.profile_sessions(name)?)?;
            }
        }
    }
    let chain = if backups.is_empty() {
        config::chain_nodes(catalog, &hops)
    } else {
        config::compile_chain(&store.dir, &catalog, &hops, &backups, config::ROUTE_PREFIX)
    };
    if req.url().split('?').next() == Some("/api/nodes/capabilities") {
        ensure!(hops.len() == 1 && backups.is_empty(), "请选择一个节点");
        let job = plane.lock().unwrap().node_report_job(chain?, NodeReport::Capabilities)?;
        return Ok(Box::new(move || Ok(serde_json::to_vec(&job()?)?)));
    }
    let measured = chrono::Utc::now().timestamp_millis();
    if req.url().split('?').next() == Some("/api/nodes/chain/speed") {
        let mb = match args.get("megaBytes") {
            None => 10,
            Some(size) => size
                .as_u64()
                .filter(|n| matches!(n, 10 | 30 | 100))
                .context("invalid speed test size")?,
        };
        let job = plane.lock().unwrap().speed_job(chain?, mb)?;
        return Ok(Box::new(move || {
            let mut row = match job() {
                Ok(sample) => sample,
                Err(e) => json!({"error":http::redact(&format!("{e:#}"))}),
            };
            row["hops"] = json!(hops);
            row["backups"] = json!(backups);
            row["measured"] = json!(chrono::Utc::now().timestamp_millis());
            Ok(serde_json::to_vec(&row)?)
        }));
    }
    let target = match args.get("url") {
        Some(url) => store::web_url(url.as_str().context("invalid probe URL")?)?.to_string(),
        None => checks::target(&store.dir)?,
    };
    #[cfg(feature = "smartvpn-engine")]
    let target = match chain.as_ref().ok().and_then(|nodes| nodes.last()) {
        Some(node) if args.get("url").is_none() && target == checks::TARGET =>
            smartvpn_engine_core::default_latency_target(node).to_owned(),
        _ => target,
    };
    #[cfg(feature = "smartvpn-engine")]
    let retry = if args.get("url").is_none() {
        let alternate = match target.as_str() {
            smartvpn_engine_core::DEFAULT_LATENCY_URL => {
                Some(smartvpn_engine_core::CDN_LATENCY_URL)
            }
            smartvpn_engine_core::CDN_LATENCY_URL => Some("https://www.google.com/generate_204"),
            _ => None,
        };
        alternate.and_then(|url| {
            let nodes = chain.as_ref().ok()?.clone();
            Some((
                url,
                plane.lock().unwrap().probe_job(nodes, url.into()).ok()?,
            ))
        })
    } else {
        None
    };
    let job = chain.and_then(|nodes| plane.lock().unwrap().probe_job(nodes, target.clone()));
    let db = store::existing_connection(&store.dir, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    Ok(Box::new(move || {
        let result = job.and_then(|run| run());
        let key = if backups.is_empty() {
            json!(hops)
        } else {
            json!([hops, backups])
        };
        let mut row = json!({"hops":hops,"backups":backups,"measured":measured,"target":target});
        #[cfg(feature = "smartvpn-engine")]
        let result = match (result, retry) {
            (Err(e), Some((url, run)))
                if e.downcast_ref::<smartvpn_engine_core::LatencyError>()
                    .is_some_and(|e| {
                        e.first_ms().is_none()
                            && !matches!(e.stage, "准备代理路径" | "校验测速网址")
                    }) =>
            {
                row["primaryTarget"] = json!(target);
                row["target"] = json!(url);
                row["primaryFailureStage"] = json!(
                    e.downcast_ref::<smartvpn_engine_core::LatencyError>()
                        .unwrap()
                        .stage
                );
                row["primaryError"] = json!(http::redact(&e.to_string()));
                run()
            }
            (result, _) => result,
        };
        match result {
            Ok((first, warm)) => {
                row["delay"] = json!(first);
                row["warmDelay"] = json!(warm);
            }
            Err(e) => {
                row["error"] = json!(http::redact(&e.to_string()));
                #[cfg(feature = "smartvpn-engine")]
                {
                    if let Some(first) = e
                        .downcast_ref::<smartvpn_engine_core::LatencyError>()
                        .and_then(|e| e.first_ms())
                    {
                        row["delay"] = json!(first);
                        row["warmError"] = row["error"].take();
                        row["warmDelay"] = Value::Null;
                    }
                    row["failureStage"] = json!(e.downcast_ref::<smartvpn_engine_core::LatencyError>()
                        .map_or("准备代理路径", |failure| failure.stage));
                }
            }
        }
        db.execute("INSERT OR REPLACE INTO probe_results(name,latency_ms,error,timestamp,report) VALUES(?,?,?,?,?)",rusqlite::params![serde_json::to_vec(&key)?,row["delay"].as_i64(),row["error"].as_str(),measured/1000,row.to_string()])?;
        Ok(serde_json::to_vec(&row)?)
    }))
}
fn checkpoint_before_stop(plane: &mut impl TunnelDataPlane, store: &mut Store) {
    #[cfg(feature = "smartvpn-engine")]
    if plane.adaptive_router().is_some() {
        if let Err(e) = plane.sample_connections(&mut |doc| history::record(&mut store.db, doc)) {
            eprintln!("traffic checkpoint: {}", http::redact(&e.to_string()));
        }
    }
    #[cfg(not(feature = "smartvpn-engine"))]
    let _ = (plane, store);
}

fn check_chain_region(
    plane: &impl TunnelDataPlane,
    store: &Store,
    chain: &Value,
    country: &str,
) -> Result<()> {
    let mut hops: Vec<String> = serde_json::from_value(chain["hops"].clone())?;
    let mut backups = store.profile_backups(chain["name"].as_str().unwrap_or(""))?;
    let last = hops.last().context("chain has no exit")?.clone();
    let exits = std::iter::once(last.clone()).chain(backups.remove(&last).into_iter().flatten());
    let mut catalog = store.configs()?;
    config::apply_sessions(&mut catalog, &store.profile_sessions(chain["name"].as_str().unwrap_or(""))?)?;
    for exit in exits {
        *hops.last_mut().unwrap() = exit;
        let nodes = if backups.is_empty() {
            config::chain_nodes(catalog.clone(), &hops)?
        } else {
            config::compile_chain(&store.dir, &catalog, &hops, &backups, "SmartVPN-Region")?
        };
        ensure!(
            plane.region(nodes)?["country"] == country,
            "chain exit outside locked region"
        );
    }
    #[cfg(feature = "smartvpn-engine")]
    store
        .chain_verified_until
        .set(chrono::Utc::now().timestamp() + 86400);
    Ok(())
}

fn active_node_label(
    plane: &impl TunnelDataPlane,
    store: &Store,
    connected: bool,
) -> Result<Option<String>> {
    if !connected {
        return Ok(None);
    }
    #[cfg(feature = "smartvpn-engine")]
    if let Some((router, _)) = plane.adaptive_router() {
        if let Some(label) = router.adaptive.active_label() {
            return Ok(Some(label));
        }
    }
    if store.chain()?["enabled"] == true {
        return Ok(Some("SmartVPNChain".into()));
    }
    let group = plane.controller()?.json("/proxies/SmartVPN")?;
    Ok(Some(
        group["now"]
            .as_str()
            .context("missing active proxy")?
            .to_owned(),
    ))
}

#[cfg(windows)]
fn wintun_status(custom: &str, bundled: &Path, data_dir: &Path) -> Result<Value> {
    use sha2::{Digest, Sha256};
    let data_path = data_dir.join("wintun.dll");
    let candidates = if custom.is_empty() {
        vec![bundled, data_path.as_path()]
    } else {
        vec![Path::new(custom)]
    };
    let missing = |path: &Path, detail: String| {
        json!({
            "installed":false, "path":path, "version":"", "sha256":"", "detail":detail
        })
    };
    for path in &candidates {
        let metadata = match std::fs::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            result => result.with_context(|| format!("检查 {}", path.display()))?,
        };
        if !metadata.is_file() {
            return Ok(missing(path, format!("{} 不是文件", path.display())));
        }
        let bytes = std::fs::read(path).with_context(|| format!("读取 {}", path.display()))?;
        let pe = bytes
            .get(60..64)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
        if !bytes.starts_with(b"MZ")
            || !pe.is_some_and(|p| bytes.get(p..p + 6) == Some(b"PE\0\0\x64\x86"))
            || !bytes
                .windows(b"WintunCreateAdapter".len())
                .any(|w| w == b"WintunCreateAdapter")
            || !path
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("wintun.dll"))
        {
            return Ok(missing(
                path,
                format!("{} 不是有效的 x64 wintun.dll", path.display()),
            ));
        }
        let hash = format!("{:x}", Sha256::digest(&bytes));
        let version = if hash == "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
        {
            "0.14.1".to_owned()
        } else {
            format!("sha256:{}", &hash[..12])
        };
        return Ok(
            json!({"installed":true,"path":std::path::absolute(path)?,"sha256":hash,"version":version,"detail":"已找到 x64 wintun.dll"}),
        );
    }
    Ok(missing(
        candidates[0],
        format!(
            "未找到 wintun.dll（{}）",
            candidates
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join("、")
        ),
    ))
}

#[cfg(windows)]
pub fn windows_is_elevated() -> bool {
    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    unsafe { IsUserAnAdmin() != 0 }
}

#[cfg(windows)]
fn windows_tun(settings: &Value, dir: &Path, connected: bool) -> Result<Value> {
    let elevated = windows_is_elevated();
    let bundled = std::env::current_exe()?.with_file_name("wintun.dll");
    let wintun = wintun_status(settings["wintunPath"].as_str().unwrap(), &bundled, dir)?;
    let installed = wintun["installed"] == true;
    let mut reasons = Vec::new();
    if !elevated {
        reasons.push("需要以管理员身份运行 SmartVPN");
    }
    if !installed {
        reasons.push(wintun["detail"].as_str().unwrap());
    }
    Ok(
        json!({"mode":settings["connectionMode"],"active":connected && settings["connectionMode"] == "tun",
        "available":elevated && installed,"elevated":elevated,"reason":reasons.join("；"),
        "interface":"SmartVPN","stack":"clash-rs","mtu":65535,"checks":[
            {"name":"管理员权限","state":if elevated {"ok"} else {"warn"},"detail":if elevated {"已取得管理员权限"} else {"需要管理员权限"}},
            {"name":"wintun.dll","state":if installed {"ok"} else {"warn"},"detail":wintun["detail"]}],"wintun":wintun}),
    )
}

#[cfg(windows)]
fn connect_wintun(store: &Store) -> Result<Option<Value>> {
    let settings = store.settings()?;
    if settings["connectionMode"] == "tun" {
        let tun = windows_tun(&settings, &store.dir, false)?;
        ensure!(
            tun["available"] == true,
            "{}",
            tun["reason"].as_str().unwrap()
        );
        Ok(Some(tun["wintun"]["path"].clone()))
    } else {
        Ok(None)
    }
}

fn policy_node_names(settings: &Value) -> std::collections::HashSet<&str> {
    settings["appGroups"].as_array().unwrap().iter()
        .filter(|g| g["enabled"] == true && g["targetType"] == "policy")
        .chain(settings["siteRoutes"].as_array().unwrap().iter().filter(|g| g["action"] == "policy"))
        .flat_map(|g| g["targetNodes"].as_array().unwrap()).map(|name| name.as_str().unwrap()).collect()
}

fn main_chain_nodes(
    plane: &impl TunnelDataPlane,
    store: &Store,
    chain: &Value,
    mut catalog: Vec<Value>,
    policy_aliases: bool,
) -> Result<Vec<Value>> {
    let hops: Vec<String> = serde_json::from_value(chain["hops"].clone())?;
    let profile = chain["name"].as_str().unwrap_or("");
    let backups = store.profile_backups(profile)?;
    let sessions = store.profile_sessions(profile)?;
    config::apply_sessions(&mut catalog, &sessions)?;
    let nodes = if policy_aliases || !backups.is_empty() || !sessions.is_empty() {
        // The shared compiler permits missing candidates for probes. A saved live path must be complete.
        for name in hops.iter().chain(backups.values().flatten()) {
            ensure!(catalog.iter().any(|node| node["name"] == *name), "unknown chain node: {name}");
        }
        config::compile_chain(&store.dir, &catalog, &hops, &backups, config::ROUTE_PREFIX)?
    } else {
        config::chain_nodes(catalog, &hops)?
    };
    let lock = store.pref("lockedRegion")?;
    if lock != "" {
        check_chain_region(plane, store, chain, lock.as_str().unwrap())?;
    }
    Ok(nodes)
}

fn single_outbound(store: &Store, selected: Option<&str>) -> Result<(String, Vec<Value>)> {
    let mut nodes = store.configs()?;
    let lock = store.pref("lockedRegion")?;
    if lock != "" {
        let pool: std::collections::HashSet<_> = store.region_pool(lock.as_str().unwrap())?.into_iter().collect();
        nodes.retain(|n| pool.contains(n["name"].as_str().unwrap()));
        ensure!(!nodes.is_empty() && selected.is_none_or(|name| pool.contains(name)), "outside locked region");
    }
    let active = match selected {
        Some(name) => {
            ensure!(nodes.iter().any(|n| n["name"] == name), "unknown node in active profile");
            name.to_owned()
        }
        None => nodes.first().context("empty single-node catalog")?["name"].as_str().unwrap().to_owned(),
    };
    for node in &mut nodes {
        node.as_object_mut().unwrap().remove("smartvpn-source");
    }
    Ok((active, nodes))
}

fn compile_main_outbound(plane: &impl TunnelDataPlane, store: &Store) -> Result<(String, Vec<Value>)> {
    let chain = store.chain()?;
    if chain["enabled"] == true {
        let policy_aliases = !policy_node_names(&store.settings()?).is_empty();
        let nodes = main_chain_nodes(plane, store, &chain, store.configs()?, policy_aliases)?;
        Ok((nodes.last().unwrap()["name"].as_str().unwrap().to_owned(), nodes))
    } else {
        single_outbound(store, store.selected()?.as_deref())
    }
}

fn connect_saved(plane: &mut impl TunnelDataPlane, store: &mut Store, mixed_port: Option<u16>) -> Result<bool> {
    #[cfg(windows)]
    let wintun = connect_wintun(store)?;
    let mut nodes = store.configs()?;
    for n in &mut nodes {
        n.as_object_mut().unwrap().remove("smartvpn-source");
    }
    ensure!(!nodes.is_empty(), "add a manual node before connecting");
    let settings = store.settings()?;
    let selected = store.selected()?;
    let chain = store.chain()?;
    let mut group_nodes = Vec::new();
    let mut app_groups = settings["appGroups"].clone();
    let profiles = store.nodes()?;
    let mut app_exits = std::collections::BTreeMap::new();
    for group in app_groups
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter(|g| g["enabled"] == true && g["targetType"] == "chain")
    {
        let id = group["targetChainId"]
            .as_str()
            .context("missing app chain")?
            .to_owned();
        let exit = if let Some(exit) = app_exits.get(&id) {
            String::clone(exit)
        } else {
            let hops: Vec<String> =
                serde_json::from_value(profiles["chains"][&id].clone())
                    .context("unknown application chain")?;
            let backups =
                serde_json::from_value(profiles["chainBackups"][&id].clone())?;
            let mut catalog = nodes.clone();
            config::apply_sessions(&mut catalog, &store.profile_sessions(&id)?)?;
            let members = config::compile_chain(
                &store.dir,
                &catalog,
                &hops,
                &backups,
                &format!("SmartVPN-AppChain-{}", app_exits.len()),
            )?;
            let exit = members.last().unwrap()["name"].as_str().unwrap().to_owned();
            app_exits.insert(id, exit.clone());
            group_nodes.extend(members);
            exit
        };
        group["targetType"] = json!("node");
        group["targetNode"] = json!(exit);
    }
    let mut choices: Vec<_> = nodes
        .iter()
        .map(|n| n["name"].as_str().unwrap().to_owned())
        .collect();
    if chain["enabled"] == true {
        let policy_nodes = policy_node_names(&settings);
        let targets: std::collections::HashSet<_> = settings["appGroups"].as_array().unwrap().iter()
            .filter(|g| g["enabled"] == true && g["targetType"] == "node" && !g["apps"].as_array().unwrap().is_empty())
            .map(|g| g["targetNode"].as_str().unwrap()).chain(policy_nodes.iter().copied()).collect();
        let main = main_chain_nodes(plane, store, &chain, nodes.clone(), !policy_nodes.is_empty())?;
        group_nodes.extend(nodes.into_iter().filter(|node| {
            targets.contains(node["name"].as_str().unwrap())
                && !main.iter().any(|member| member["name"] == node["name"])
        }));
        nodes = main;
        choices = vec![nodes.last().unwrap()["name"].as_str().unwrap().to_owned()];
    } else if let Some(name) = selected.as_deref() {
        let i = choices
            .iter()
            .position(|n| *n == name)
            .context("selected node absent from profile")?;
        choices.swap(0, i);
    }
    {
        let lock = store.pref("lockedRegion")?;
        if lock != "" && chain["enabled"] != true {
            store.verify_regions(plane, false)?;
            let pool = store.region_pool(lock.as_str().unwrap())?;
            choices.retain(|n| pool.contains(n));
            ensure!(!choices.is_empty(), "locked region has no verified proxy");
        }
    }
    let mixed = TcpListener::bind((
        if settings["allowLan"] == true { "0.0.0.0" } else { "127.0.0.1" },
        mixed_port.unwrap_or(settings["socksPort"].as_u64().unwrap() as u16),
    ))?;
    let ctrl = TcpListener::bind(("127.0.0.1", 0))?;
    let mut providers = json!({});
    let downloaded = store.dir.join("providers/china-ip.txt");
    let use_downloaded = downloaded.try_exists()?;
    if use_downloaded {
        providers["SmartVPNChina"] = json!(downloaded);
    } else if settings["domesticWeb"] == true || settings["importPolicy"] == true {
        let dir = store.dir.join("providers");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("china-bundled.txt");
        std::fs::write(&path, include_bytes!("../assets/china-ip.txt"))?;
        providers["SmartVPNChina"] = json!(path);
    }
    let catalog = store.active_catalog()?;
    nodes.extend(group_nodes);
    let stored_names: Vec<_> = nodes.iter().map(|n| &n["name"]).collect();
    let profile = json!({"allowLan":settings["allowLan"],"storedNodeNames":stored_names,"appGroups":app_groups,"siteRoutes":settings["siteRoutes"],"mixedPort":mixed.local_addr()?.port(),"controllerPort":ctrl.local_addr()?.port(),"proxies":[],"choices":choices,
        "proxyProviders":{},"ruleProviders":providers,"webRtcProtection":settings["webRTCProtection"],"importPolicy":settings["importPolicy"],"subscriptionRuleProviders":catalog.rule_providers,"subscriptionRules":catalog.rules,"domesticDirect":settings["domesticWeb"],"preventDnsLeaks":settings["dnsProtection"]});
    drop((mixed, ctrl));
    #[cfg(target_os = "windows")]
    let profile = {
        let mut config = profile;
        config["tun"] = json!(wintun.is_some());
        let strict = store.pref("tuning")?["strictExit"] == true
            && store.pref("adaptive")?["mode"] == "fixed";
        json!({"directory":store.dir,"config":config,"wintunPath":wintun,"strictStart":strict})
    };
    store.direct.mounted = if use_downloaded
        && (settings["domesticWeb"] == true
            || (settings["dnsProtection"] == false
                && settings["webRTCProtection"] == false))
    {
        Some(std::fs::metadata(store.dir.join("providers/china-ip.txt"))?.modified()?)
    } else {
        None
    };
    if settings["domesticWeb"] == true {
        store.direct.refresh(&store.dir, false)?;
    }
    plane.connect(&serde_json::to_vec(&profile)?, &nodes)?;
    let auto_switched = {
        let selection = (|| -> Result<bool> {
            // An adaptive session owns startup probes, thresholds and candidate order.
            // A second startup chooser would duplicate downloads and could change the pinned exit.
            #[cfg(feature = "smartvpn-engine")]
            if plane.adaptive_router().is_some()
                && (smartvpn_engine_core::adaptive::Policy::parse(store.pref("adaptive")?)?.mode
                    != smartvpn_engine_core::adaptive::Mode::Manual
                    || store.pref("paths")?["enabled"] == true)
            {
                return Ok(false);
            }
            if chain["enabled"] == true {
                return Ok(false);
            }
            let c = plane.controller()?;
            let from = c.active_leaf()?;
            let target = checks::target(&store.dir)?;
            let Some(best) =
                metrics::connect_choice(&from, &choices, store, |name, timeout| {
                    #[cfg(feature = "smartvpn-engine")]
                    let target = if target == checks::TARGET {
                        let node = nodes.iter().find(|node| node["name"] == name)
                            .context("startup probe node absent from profile")?;
                        smartvpn_engine_core::default_latency_target(node)
                    } else {
                        target.as_str()
                    };
                    #[cfg(not(feature = "smartvpn-engine"))]
                    let target = target.as_str();
                    let ms = metrics::probe_delay(c, name, target, timeout)?.0;
                    if ms.is_none() && name == from {
                        return Ok(metrics::probe_delay(c, name, target, timeout)?.0);
                    }
                    Ok(ms)
                })?
            else {
                return Ok(false);
            };
            let (code, _) = c.request(
                "PUT",
                "/proxies/SmartVPN",
                &serde_json::to_vec(&json!({"name":best}))?,
            )?;
            ensure!(code == 202, "controller selection HTTP {code}");
            store.select(best)?;
            store.record_switch(&from, best, "unhealthy")?;
            Ok(true)
        })();
        match selection {
            Ok(changed) => changed,
            Err(e) => {
                plane.disconnect()?;
                return Err(e);
            }
        }
    };
    #[cfg(feature = "smartvpn-engine")]
    if let Err(e) = adaptive::configure(plane, store) {
        plane.disconnect()?;
        return Err(e);
    }
    store.sample = None;
    Ok(auto_switched)
}

fn change_chain(plane: &mut impl TunnelDataPlane, store: &mut Store, status: PlaneStatus, profile: bool, doc: &Value) -> Result<Value> {
    let active = store.chain()?;
    let mut affects_app_groups = false;
    let in_use = if profile {
        let original = doc["original"].as_str().context("missing original profile name")?;
        affects_app_groups = !original.is_empty() && store.settings()?["appGroups"]
            .as_array().unwrap().iter().any(|g| g["enabled"] == true
                && g["targetType"] == "chain" && g["targetChainId"] == original);
        affects_app_groups || (!original.is_empty() && active["enabled"] == true && active["name"] == original)
    } else {
        active != *doc
    };
    let apply = |store: &mut Store| if profile { store.save_profile(doc) } else { store.set_chain(doc) };
    if !status.connected || !in_use {
        return apply(store);
    }

    live_change(plane, store, status, "live_chain", apply, |plane, store| {
        if affects_app_groups {
            return Ok(false);
        }
        let (active, nodes) = compile_main_outbound(plane, store)?;
        if store.chain()?["enabled"] != true {
            store.select(&active)?;
        }
        plane.swap_main_outbound(&active, &nodes)
    })
}

fn live_change<P: TunnelDataPlane>(
    plane: &mut P,
    store: &mut Store,
    status: PlaneStatus,
    savepoint: &str,
    apply: impl FnOnce(&mut Store) -> Result<Value>,
    swap: impl FnOnce(&mut P, &Store) -> Result<bool>,
) -> Result<Value> {
    store.db.execute_batch(&format!("SAVEPOINT {savepoint}"))?;
    let port = Some(status.mixed_port);
    let mut stopped = false;
    let mut swapped = false;
    let result = (|| -> Result<Value> {
        let reply = apply(store)?;
        if status.connected {
            swapped = swap(plane, store)?;
            #[cfg(feature = "smartvpn-engine")]
            if swapped {
                adaptive::configure(plane, store)?;
            }
            if !swapped {
                plane.disconnect()?;
                stopped = true;
                ensure!(!connect_saved(plane, store, port)?, "启动探测未能保留所选主出站");
            }
        }
        store.db.execute_batch(&format!("RELEASE {savepoint}"))?;
        store.sample = None;
        Ok(reply)
    })();
    if let Err(error) = result {
        store.db.execute_batch(&format!("ROLLBACK TO {savepoint}; RELEASE {savepoint}"))
            .with_context(|| format!("链路更新失败：{error:#}；配置回滚失败"))?;
        if stopped {
            let restore = (|| -> Result<()> {
                if plane.status()?.connected { plane.disconnect()?; }
                connect_saved(plane, store, port)?;
                Ok(())
            })();
            restore.with_context(|| format!("链路更新失败：{error:#}；恢复原连接失败"))?;
            return Err(error.context("链路更新失败，已恢复原配置和连接"));
        }
        if swapped {
            let restore = (|| -> Result<()> {
                let (active, nodes) = compile_main_outbound(plane, store)?;
                ensure!(
                    plane.swap_main_outbound(&active, &nodes)?,
                    "无法恢复原主出站"
                );
                #[cfg(feature = "smartvpn-engine")]
                adaptive::configure(plane, store)?;
                Ok(())
            })();
            restore.with_context(|| format!("提交配置失败：{error:#}；恢复原主出站失败"))?;
        }
        return Err(error);
    }
    result
}

#[derive(Debug)]
struct SelectionRejected(u16, Vec<u8>);

impl std::fmt::Display for SelectionRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "controller selection HTTP {}", self.0)
    }
}

impl std::error::Error for SelectionRejected {}

fn route<P: TunnelDataPlane>(
    req: &mut Request,
    auth: &str,
    plane: &Mutex<P>,
    store: &mut Store,
    sampling_error: &Mutex<Option<String>>,
    http_responses: &std::collections::BTreeMap<u16, u64>,
) -> Result<(u16, Vec<u8>)> {
    let method = req.method().as_str().to_owned();
    let path = req.url().split('?').next().unwrap().to_owned();
    let json_reply = |code, value: Value| Ok((code, serde_json::to_vec(&value)?));
    let public = method == "GET" && path == "/api/identify";
    if !public
        && !req
            .headers()
            .iter()
            .any(|h| h.field.equiv("Authorization") && h.value.as_str() == auth)
    {
        return json_reply(401, json!({"error":"Bearer token required"}));
    }
    let mut plane = plane.lock().unwrap();
    let mut body = Vec::new();
    if method == "POST" || method == "PUT" {
        let max = if path.starts_with("/api/backup/") {
            portable::MAX_BODY
        } else {
            1 << 20
        };
        req.as_reader()
            .take(max as u64 + 1)
            .read_to_end(&mut body)?;
        ensure!(body.len() <= max, "请求超出容量上限");
    }
    let target = url::Url::parse(&format!("http://localhost{}", req.url()))?;
    let query = |key: &str| {
        target
            .query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    };
    let data = || serde_json::from_slice::<Value>(&body);
    if matches!(
        (method.as_str(), path.as_str()),
        ("PUT", "/api/proxies/SmartVPN")
    ) && store.chain()?["enabled"] == true
    {
        return json_reply(
            409,
            json!({"error":"disable the active chain before selecting a single node"}),
        );
    }
    match (method.as_str(), path.as_str()) {
        #[cfg(feature = "smartvpn-engine")]
        ("GET", "/api/diagnostics/transfer") => json_reply(
            200,
            plane
                .adaptive_router()
                .map(|(r, _)| r.traffic.transfer_report())
                .unwrap_or_else(|| json!({"disconnected":true})),
        ),
        #[cfg(feature = "smartvpn-engine")]
        ("GET", "/api/diagnostics/replay") => json_reply(
            200,
            plane
                .tunnel_health()
                .map(|h| h.replay())
                .unwrap_or_else(|| json!({"captures":[]})),
        ),
        #[cfg(feature = "smartvpn-engine")]
        ("GET", "/api/tuning") => json_reply(
            200,
            json!(smartvpn_engine_core::adaptive::Tuning::parse(
                store.pref("tuning")?
            )?),
        ),
        #[cfg(feature = "smartvpn-engine")]
        ("PUT", "/api/tuning") => {
            let value = json!(smartvpn_engine_core::adaptive::Tuning::parse(data()?)?);
            adaptive::update(&*plane, store, "tuning", &value)?;
            json_reply(200, value)
        }
        #[cfg(feature = "smartvpn-engine")]
        ("PUT", "/api/adaptive") => {
            let policy = smartvpn_engine_core::adaptive::Policy::parse(data()?)?;
            adaptive::update(&*plane, store, "adaptive", &json!(policy))?;
            json_reply(200, json!(policy))
        }
        #[cfg(feature = "smartvpn-engine")]
        ("POST", "/api/network/changed") => {
            if let Some((r, _)) = plane.adaptive_router() {
                r.network_changed();
            }
            json_reply(200, json!({"ok":true}))
        }
        ("GET", "/api/state") => {
            let settings = store.settings()?;
            let mut state = settings.clone();
            let nodes = store.nodes()?;
            state
                .as_object_mut()
                .unwrap()
                .extend(nodes.as_object().unwrap().clone());
            let status = plane.status()?;
            state["health"] = json!({"params":store.pref("health")?});
            #[cfg(feature = "smartvpn-engine")]
            {
                if let Some(health) = plane.tunnel_health() {
                    state["tunnelHealth"] = health.report();
                }
                state["adaptive"] = store.pref("adaptive")?;
                state["tuning"] = store.pref("tuning")?;
                if let Some((r, _)) = plane.adaptive_router() {
                    state["routing"] = r.adaptive.report();
                    state["dnsStats"] = r.dns_report();
                }
            }
            #[cfg(windows)]
            {
                let tun = windows_tun(&settings, &store.dir, status.connected)?;
                state["elevated"] = tun["elevated"].clone();
                state["tunAvailable"] = tun["available"].clone();
                state["tunActive"] = tun["active"].clone();
            }
            #[cfg(not(windows))]
            {
                state["tunAvailable"] = json!(cfg!(target_os = "android"));
                state["tunActive"] = json!(status.connected && status.tunnel_authorized);
            }
            state["chinaDirect"] = store.direct.state(&store.dir, status.connected)?;
            state["lockedRegion"] = store.pref("lockedRegion")?;
            if let Some(name) = active_node_label(&*plane, store, status.connected)? {
                state["activeNode"] = json!(name);
            }
            state.as_object_mut().unwrap().extend(json!({"connected":status.connected,"mixedPort":status.mixed_port,"settings":settings,
            "trafficPolicy":{"domesticWeb":settings["domesticWeb"],"dnsProtection":settings["dnsProtection"],"webRTCProtection":settings["webRTCProtection"]},
            "edition":"rust-pure","kernel":KERNEL_NAME,"version":VERSION,"dataDir":store.dir,"home":store.dir}).as_object().unwrap().clone());
            json_reply(200, state)
        }
        ("POST", "/api/direct/refresh") => {
            store.direct.refresh(&store.dir, true)?;
            json_reply(
                200,
                store.direct.state(&store.dir, plane.status()?.connected)?,
            )
        }
        ("POST", "/api/backup/export" | "/api/backup/preview" | "/api/backup/restore") => {
            let action = path.rsplit('/').next().unwrap();
            let result = store.backup_action(action, &data()?, plane.status()?.connected)?;
            json_reply(200, result)
        }
        ("GET", "/api/settings") => json_reply(200, store.settings()?),
        ("POST" | "PUT", "/api/settings") => {
            let patch = data()?;
            if plane.status()?.connected {
                let settings = store.settings()?;
                if patch.get("appGroups").is_some() {
                    return json_reply(409, json!({"error":"请断开连接后再修改软件分流分组"}));
                }
                let changes_runtime = patch
                    .as_object()
                    .context("expected settings object")?
                    .iter()
                    .any(|(key, value)| key != "subscriptionUrl" && settings[key] != *value);
                if changes_runtime {
                    return json_reply(
                        409,
                        json!({"error":"disconnect before changing tunnel settings"}),
                    );
                }
            }
            json_reply(200, store.update(&patch)?)
        }
        ("GET", "/api/cfnext/panels") => json_reply(200,json!({"panels":store.cfnext_panels()?})),
        ("POST", "/api/cfnext/panels") => {
            #[path = "../../../../shared/cfnext_panel.rs"]
            mod cfnext_panel;
            let edit: cfnext_panel::Edit = serde_json::from_value(data()?)?;
            let address = edit.address().map_err(anyhow::Error::msg)?;
            let sql = match edit.action {
                cfnext_panel::Action::Add => "INSERT INTO cfnext_panels(address) VALUES (?) ON CONFLICT DO NOTHING",
                cfnext_panel::Action::Remove => "DELETE FROM cfnext_panels WHERE address=?",
            };
            store.db.execute(sql,[address])?;
            json_reply(200,json!({"panels":store.cfnext_panels()?}))
        }
        ("GET", "/api/nodes") => json_reply(200, store.nodes()?),
        #[cfg(feature = "smartvpn-engine")]
        ("POST", "/api/nodes/cdn/save") => {
            let save: smartvpn_engine_core::cdn::Save = serde_json::from_value(data()?)?;
            let node = save.node(&store.configs()?)?;
            store.save_generated(None, &node)?;
            json_reply(200,json!({"name":node["name"]}))
        }
        ("GET", "/api/nodes/manual") => json_reply(
            200,
            json!({"nodes":store.manual_nodes()?,"running":plane.status()?.connected}),
        ),
        ("POST", "/api/nodes/manual") => json_reply(200, store.add_node(&data()?)?),
        ("POST", "/api/nodes/share") => {
            let args = data()?;
            let name = args["name"].as_str().context("missing node name")?;
            let format = args.get("format").map(|value| value.as_str().context("invalid share format"))
                .transpose()?.unwrap_or("original");
            json_reply(200, json!({"text": store.share_node(name, format)?}))
        }
        ("DELETE", "/api/nodes/manual") => {
            store.remove_node(&query("name").context("missing name")?)?;
            json_reply(200, json!({"ok":true}))
        }
        ("POST" | "PUT", "/api/nodes/select") => {
            let data = data()?;
            let name = data["name"].as_str().context("missing node name")?;
            #[cfg(feature = "smartvpn-engine")]
            if matches!(name, "SmartVPNAuto" | "SmartVPNFallback")
                && !store.configs()?.iter().any(|n| n["name"] == name)
            {
                let mut policy = store.pref("adaptive")?;
                policy["mode"] = json!(if name == "SmartVPNAuto" {
                    "auto"
                } else {
                    "fallback"
                });
                adaptive::update(&*plane, store, "adaptive", &policy)?;
                return json_reply(200, store.nodes()?);
            }
            let (_, nodes) = single_outbound(store, Some(name))?;
            let status = plane.status()?;
            let mut chain = store.chain()?;
            let was_chain = chain["enabled"] == true;
            let apply = |store: &mut Store| {
                if was_chain {
                    chain["enabled"] = json!(false);
                    store.set_chain(&chain)?;
                }
                if let Some(previous) = store.selected()? {
                    if previous != name {
                        store.record_switch(&previous, name, "manual")?;
                    }
                }
                store.select(name)?;
                #[cfg(feature = "smartvpn-engine")]
                {
                    let mut policy = store.pref("adaptive")?;
                    policy["mode"] = json!("manual");
                    store.set_pref("adaptive", &policy)?;
                }
                store.nodes()
            };
            let reply = live_change(&mut *plane, store, status, "live_select", apply, |plane, _| {
                if !was_chain {
                    let (code, bytes) = plane.controller()?.request("PUT", "/proxies/SmartVPN", &body)?;
                    if code == 202 {
                        return Ok(true);
                    }
                    // Only an explicitly absent member can be loaded by a hot swap.
                    if code != 404 || !serde_json::from_slice::<Value>(&bytes)
                        .is_ok_and(|error| error["code"] == "member_not_loaded")
                    {
                        return Err(SelectionRejected(code, bytes).into());
                    }
                }
                plane.swap_main_outbound(name, &nodes)
            });
            match reply {
                Ok(data) => json_reply(200, data),
                Err(error) => match error.downcast::<SelectionRejected>() {
                    Ok(SelectionRejected(code, bytes)) => Ok((code, bytes)),
                    Err(error) => Err(error),
                },
            }
        }
        ("GET", "/api/subscription/policy") => {
            let doc = store.active_catalog()?;
            let settings = store.settings()?;
            #[cfg(feature = "smartvpn-engine")]
            let preview = |r: &String| {
                let china = settings["domesticWeb"] == true;
                let direct = china
                    || (settings["dnsProtection"] == false
                        && settings["webRTCProtection"] == false);
                match smartvpn_engine_core::rule::subscription_rule(r, direct, china, cfg!(windows))
                {
                    Ok(line) => json!({"source":r, "applied":line}),
                    Err(reason) => json!({"source":r, "applied":null, "reason":reason}),
                }
            };
            #[cfg(not(feature = "smartvpn-engine"))]
            let preview = |r: &String| json!({"source":r,"applied":r});
            let rules: Vec<_> = doc.rules.iter().map(preview).collect();
            json_reply(
                200,
                json!({"rules":rules,"running":plane.status()?.connected,"enabled":settings["importPolicy"]}),
            )
        }
        ("POST", "/api/health/patrol") => {
            let target = checks::target(&store.dir)?;
            let timeout = store.pref("health")?["connectTimeoutMs"].as_u64().unwrap();
            json_reply(
                200,
                metrics::latency(plane.controller()?, store, &target, timeout as u32)?,
            )
        }
        ("POST", "/api/regions/verify") => {
            let refresh = data()?["refresh"]
                .as_bool()
                .context("invalid refresh flag")?;
            store.verify_regions(&*plane, refresh)?;
            #[cfg(feature = "smartvpn-engine")]
            {
                let chain = store.chain()?;
                let lock = store.pref("lockedRegion")?;
                if chain["enabled"] == true && lock != "" {
                    check_chain_region(&*plane, store, &chain, lock.as_str().unwrap_or_default())?;
                }
                adaptive::configure(&*plane, store)?;
            }
            json_reply(200, store.region_report()?)
        }
        ("POST", "/api/region/lock") => {
            let args = data()?;
            let country = args["country"].as_str().context("missing country")?;
            let chain = store.chain()?;
            if !country.is_empty() && chain["enabled"] == true {
                check_chain_region(&*plane, store, &chain, country)?;
            } else if !country.is_empty() {
                let pool = store.region_pool(country)?;
                ensure!(!pool.is_empty(), "no verified nodes in region");
                if plane.status()?.connected {
                    let c = plane.controller()?;
                    let current = c.active_leaf()?;
                    if !pool.contains(&current) {
                        let (code, _) = c.request(
                            "PUT",
                            "/proxies/SmartVPN",
                            &serde_json::to_vec(&json!({"name":pool[0]}))?,
                        )?;
                        ensure!(code == 202, "region switch HTTP {code}");
                        store.record_switch(&current, &pool[0], "region_lock")?;
                    }
                }
            }
            #[cfg(feature = "smartvpn-engine")]
            adaptive::update(&*plane, store, "lockedRegion", &json!(country))?;
            #[cfg(not(feature = "smartvpn-engine"))]
            store.set_pref("lockedRegion", &json!(country))?;
            json_reply(200, store.region_report()?)
        }
        ("GET", "/api/regions") => json_reply(200, store.region_report()?),
        ("GET", "/api/events") => json_reply(
            200,
            json!({"events":store.events(query("limit").as_deref().unwrap_or("50").parse()?)?}),
        ),
        ("GET", "/api/health/params") => json_reply(200, store.pref("health")?),
        ("PUT" | "POST", "/api/health/params") => {
            let v = data()?;
            for key in store.pref("health")?.as_object().unwrap().keys() {
                ensure!(
                    v[key].as_u64().is_some_and(|n| n > 0 && n <= 86400),
                    "invalid {key}"
                );
            }
            #[cfg(feature = "smartvpn-engine")]
            adaptive::update(&*plane, store, "health", &v)?;
            #[cfg(not(feature = "smartvpn-engine"))]
            store.set_pref("health", &v)?;
            json_reply(200, v)
        }
        ("GET", "/api/path-checks") => json_reply(200, store.path_report()?),
        ("PUT", "/api/path-checks") => {
            #[cfg(feature = "smartvpn-engine")]
            let old = store.pref("paths")?;
            store.save_paths(data()?)?;
            #[cfg(feature = "smartvpn-engine")]
            if let Err(e) = adaptive::configure(&*plane, store) {
                store.set_pref("paths", &old)?;
                return Err(e);
            }
            json_reply(200, store.path_report()?)
        }
        ("POST", "/api/path-checks/run") => {
            let status = plane.status()?;
            json_reply(
                200,
                store.run_paths(plane.controller()?, status.mixed_port)?,
            )
        }
        ("POST", "/api/path-checks/recovery/cancel") => {
            let mut status = store.pref("pathStatus")?;
            status["retryAt"] = json!("");
            status["retryMode"] = json!("");
            store.set_pref("pathStatus", &status)?;
            json_reply(200, store.path_report()?)
        }
        ("POST", "/api/subscriptions/auto-merge") => {
            let hours = data()?["hours"]
                .as_u64()
                .context("invalid auto-merge hours")?;
            ensure!(hours <= 8760, "auto-merge interval too large");
            store.set_pref("mergeHours", &json!(hours))?;
            json_reply(200, json!({"autoMergeHours":hours}))
        }
        ("GET", "/api/nodes/probes") => json_reply(200, json!({"results":store.probes()?})),
        ("GET", "/api/latency") => {
            let c = plane.controller()?;
            let name = c.active_leaf()?;
            let (overall, delay) = c.delay(
                &name,
                query("url")
                    .as_deref()
                    .unwrap_or(&checks::target(&store.dir)?),
            )?;
            json_reply(
                200,
                json!({"node":name,"overall":overall,"delay":delay,"latency":delay,"latencyMs":delay}),
            )
        }
        ("POST", "/api/speedtest") => {
            #[cfg(feature = "smartvpn-engine")]
            let before = plane.adaptive_router().map(|(r, _)| r.adaptive.report());
            let result = checks::speed(
                &store.dir,
                plane.status()?.mixed_port,
                data()?["megaBytes"]
                    .as_u64()
                    .context("invalid speed test size")?,
            )?;
            #[cfg(feature = "smartvpn-engine")]
            if let (Some(before), Some((r, _))) = (before, plane.adaptive_router()) {
                r.adaptive.speed_result(&before, &result);
            }
            json_reply(200, result)
        }
        ("POST", "/api/diagnose") => {
            let status = plane.status()?;
            let mut report = checks::diagnose(plane.controller()?, status, &store.dir)?;
            if let Some(name) = active_node_label(&*plane, store, true)? {
                report["node"] = json!(name);
            }
            json_reply(200, report)
        }
        #[cfg(windows)]
        ("GET", "/api/tun") | ("POST", "/api/tun/check") => json_reply(
            200,
            windows_tun(&store.settings()?, &store.dir, plane.status()?.connected)?,
        ),
        #[cfg(windows)]
        ("POST", "/api/tun/wintun") => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Location {
                #[serde(default)]
                path: String,
            }
            let path = if body.is_empty() {
                String::new()
            } else {
                serde_json::from_slice::<Location>(&body)?.path
            };
            let path = path.trim();
            let bundled = std::env::current_exe()?.with_file_name("wintun.dll");
            let wintun = wintun_status(path, &bundled, &store.dir)?;
            if wintun["installed"] != true {
                return json_reply(400, json!({"error":wintun["detail"]}));
            }
            let saved = if path.is_empty() {
                ""
            } else {
                wintun["path"].as_str().unwrap()
            };
            store.update(&json!({"wintunPath":saved}))?;
            json_reply(200, json!({"wintun":wintun}))
        }
        #[cfg(target_os = "android")]
        ("GET", "/api/tun") | ("POST", "/api/tun/check") => {
            let s = plane.status()?;
            let iface = plane.tunnel_interface()?;
            json_reply(
                200,
                json!({"mode":"vpn","available":true,"active":s.connected,"interface":iface,"mtu":1500,"policy":plane.running_policy(),
                "checks":[{"name":"VpnService fd","state":if s.tunnel_fd.is_some(){"ok"}else{"warn"},"detail":if s.connected{"connected"}else{"disconnected"}}]}),
            )
        }
        ("GET" | "POST", "/api/nodes/latency") => {
            let target = match query("url") {
                Some(url) => url,
                None => checks::target(&store.dir)?,
            };
            let timeout = query("timeout")
                .map(|v| v.parse())
                .transpose()?
                .unwrap_or(checks::DEFAULT_PROBE_TIMEOUT_MS);
            json_reply(
                200,
                metrics::latency(plane.controller()?, store, &target, timeout)?,
            )
        }
        ("GET", "/api/traffic/history") => {
            let mut history = history::query(
                store,
                query("granularity")
                    .or_else(|| query("period"))
                    .as_deref()
                    .unwrap_or("day"),
                query("date").as_deref(),
                query("group").as_deref().unwrap_or("connection"),
                query("app").as_deref(),
                query("offset").as_deref().unwrap_or("0").parse()?,
                query("limit").as_deref().unwrap_or("100").parse()?,
            )?;
            history["samplingError"] = json!(*sampling_error.lock().unwrap());
            json_reply(200, history)
        }
        ("DELETE", "/api/nodes/chain/profile") => {
            if plane.status()?.connected {
                return json_reply(409, json!({"error":"disconnect before changing chain"}));
            }
            store.delete_profile(&query("name").context("missing profile name")?)?;
            json_reply(200, json!({"ok":true}))
        }
        ("GET", "/api/nodes/chain") => json_reply(200, store.chain()?),
        ("PUT", "/api/nodes/chain/profile") | ("POST" | "PUT", "/api/nodes/chain") => {
            let status = plane.status()?;
            if status.connected && !cfg!(windows) {
                return json_reply(409, json!({"error":"disconnect before changing chain"}));
            }
            let result = change_chain(&mut *plane, store, status, path.ends_with("/profile"), &data()?)?;
            json_reply(200, result)
        }
        (
            "POST",
            "/api/subscriptions/quota"
            | "/api/subscriptions/refresh"
            | "/api/subscriptions/activate"
            | "/api/subscriptions/fetch"
            | "/api/nodes/fetch"
            | "/api/nodes/refresh"
            | "/api/subscriptions/merge",
        ) => {
            let status = plane.status()?;
            let port = status.connected.then_some(status.mixed_port);
            drop(plane);
            if status.connected && path == "/api/subscriptions/activate" {
                return json_reply(
                    409,
                    json!({"error":"disconnect before changing active subscription"}),
                );
            }
            if path.ends_with("/merge") {
                return json_reply(200, store.merge_sources(true, port)?);
            }
            let args = if body.is_empty() { json!({}) } else { data()? };
            let id = store.source_id(
                args.get("id")
                    .map(|v| v.as_str().context("invalid subscription id"))
                    .transpose()?,
            )?;
            if path.ends_with("/quota") {
                json_reply(200, store.quota(&id, port)?)
            } else {
                let mut result = if id == "__merged__" && path != "/api/subscriptions/activate" {
                    store.merge_sources(true, port)?
                } else {
                    store.fetch(&id, path != "/api/subscriptions/refresh", port)?
                };
                if path.starts_with("/api/nodes/") {
                    result["nodes"] = store.nodes()?["nodes"].take()
                }
                if path == "/api/subscriptions/refresh" && id != "__merged__" {
                    result["subscription"] = store
                        .subscriptions()?
                        .into_iter()
                        .find(|s| s["id"] == id)
                        .context("missing subscription")?;
                }
                json_reply(200, result)
            }
        }
        ("GET", "/api/subscriptions") => json_reply(
            200,
            json!({"subscriptions":store.subscriptions()?,"autoMergeHours":store.pref("mergeHours")?,"running":plane.status()?.connected}),
        ),
        ("GET", "/api/diagnostics/subscription") => {
            let doc = store.active_catalog()?;
            json_reply(
                200,
                json!({"userAgent":"clash.meta","appliedFormat":doc.applied_format,"cache":{"format":"clash","selectableNodes":doc.proxies.len(),"rules":doc.rules.len()},"running":plane.status()?.connected}),
            )
        }
        ("POST", "/api/subscriptions/update") => json_reply(200, store.update_sub(&data()?)?),
        ("POST", "/api/subscriptions/add") => json_reply(200, store.add_sub(&data()?)?),
        ("PUT", "/api/subscriptions") => {
            #[derive(serde::Deserialize)]
            struct Rename {
                id: String,
                label: String,
            }
            let rename: Rename = serde_json::from_slice(&body)?;
            let label = rename.label.trim();
            ensure!(
                (1..=40).contains(&label.chars().count()),
                "invalid subscription label"
            );
            if store.db.execute(
                "UPDATE subscriptions SET name=? WHERE id=?",
                rusqlite::params![label, rename.id],
            )? == 0
            {
                return json_reply(404, json!({"error":"unknown subscription"}));
            }
            json_reply(200, json!({"ok":true}))
        }
        ("DELETE", "/api/subscriptions") => {
            ensure!(
                store.db.execute(
                    "DELETE FROM subscriptions WHERE id=?",
                    [query("id").context("missing id")?]
                )? == 1,
                "unknown subscription"
            );
            json_reply(200, json!({"ok":true}))
        }
        ("GET", "/api/traffic") => {
            let summary = traffic_api::summary_requested(query("view").as_deref())
                .map_err(anyhow::Error::msg)?;
            if !plane.status()?.connected {
                return json_reply(200, json!({"available":false,"reason":"disconnected"}));
            }
            if summary {
                return json_reply(
                    200,
                    metrics::traffic_summary(plane.traffic_totals()?, store)?,
                );
            }
            json_reply(200, metrics::traffic(plane.connections()?, store)?)
        }
        ("POST", "/api/shutdown") => {
            checkpoint_before_stop(&mut *plane, store);
            plane.disconnect()?;
            json_reply(200, json!({"ok":true}))
        }

        ("GET", "/api/identify") => json_reply(
            200,
            json!({"app":"SmartVPN","edition":"rust-pure","version":VERSION,"kernel":KERNEL_NAME,"running":plane.status()?.connected}),
        ),
        ("GET", "/api/status") => {
            let snapshot = plane.status()?;
            let active = active_node_label(&*plane, store, snapshot.connected)?;
            let mut status = serde_json::to_value(snapshot)?;
            if let Some(name) = active {
                status["activeNode"] = json!(name);
            }
            status["version"] = json!(VERSION);
            status["kernel"] = json!(KERNEL_NAME);
            status["proxyEnabled"] = json!(false);
            status["httpResponses"] = json!(http_responses);
            json_reply(200, status)
        }
        ("POST", "/api/connect") => {
            let mut auto_switched = false;
            if body.is_empty() {
                auto_switched = connect_saved(&mut *plane, store, None)?;
            } else {
                if store.chain()?["enabled"] == true {
                    return json_reply(
                        409,
                        json!({"error":"custom connect profile conflicts with active chain"}),
                    );
                }
                let request: Value = data()?;
                let custom = &request;
                #[cfg(target_os = "windows")]
                let custom = &custom["config"];
                ensure!(
                    custom.get("storedNodeNames").is_none(),
                    "storedNodeNames is runtime-owned"
                );
                #[cfg(windows)]
                let body = {
                    let wintun = connect_wintun(store)?;
                    let mut request = request;
                    ensure!(request["config"].is_object(), "expected config object");
                    request["config"]["tun"] = json!(wintun.is_some());
                    request["wintunPath"] = json!(wintun);
                    serde_json::to_vec(&request)?
                };
                plane.connect(&body, &[])?;
                store.direct.mounted = None;
            }
            store.sample = None;
            json_reply(200, json!({"connected":true,"autoSwitched":auto_switched}))
        }
        ("POST", "/api/disconnect") => {
            checkpoint_before_stop(&mut *plane, store);
            plane.disconnect()?;
            json_reply(200, json!({"connected":false}))
        }
        ("GET", "/api/proxies" | "/api/connections") | ("PUT", "/api/proxies/SmartVPN") => {
            plane.controller()?.request(&method, &path[4..], &body)
        }
        _ => json_reply(404, json!({"error":"unknown route"})),
    }
}

#[cfg(test)]
struct TestPlane;
#[cfg(test)]
impl TunnelDataPlane for TestPlane {
    fn status(&mut self) -> Result<PlaneStatus> {
        Ok(PlaneStatus::default())
    }
    fn connect(&mut self, _: &[u8], _: &[Value]) -> Result<()> {
        anyhow::bail!("test plane has no kernel")
    }
    fn disconnect(&mut self) -> Result<()> {
        Ok(())
    }
    fn controller(&self) -> Result<&Controller> {
        anyhow::bail!("no running controller")
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "smartvpn-engine")]
    #[test]
    fn stopped_engine_during_scheduled_refresh_keeps_loopback_reachable() -> Result<()> {
        use smartvpn_engine_core::tun::TunnelHealth;

        struct FlakyStatus {
            health: TunnelHealth,
            failed: bool,
        }

        impl TunnelDataPlane for FlakyStatus {
            fn tunnel_health(&self) -> Option<&TunnelHealth> {
                Some(&self.health)
            }
            fn status(&mut self) -> Result<PlaneStatus> {
                if !self.failed {
                    self.failed = true;
                    anyhow::bail!("native engine stopped")
                }
                Ok(PlaneStatus::default())
            }
            fn connect(&mut self, _: &[u8], _: &[Value]) -> Result<()> {
                unreachable!()
            }
            fn disconnect(&mut self) -> Result<()> {
                Ok(())
            }
            fn controller(&self) -> Result<&Controller> {
                anyhow::bail!("disconnected")
            }
        }

        let temp = tempfile::tempdir()?;
        let store = Store::open(temp.path())?;
        store.set_pref("mergeHours", &json!(24))?;
        store.set_pref("mergeAt", &json!(0))?;
        let health = TunnelHealth::default();
        let plane = Arc::new(Mutex::new(FlakyStatus { health: health.clone(), failed: false }));
        let runtime = Runtime::with_store(plane, store)?;
        let started = std::time::Instant::now();
        while health.report()["events"][0]["code"] != "maintenance_error" {
            assert!(started.elapsed() < Duration::from_secs(6));
            assert!(!runtime.is_finished());
            thread::sleep(Duration::from_millis(25));
        }
        let state: Value = http::agent()
            .get(&format!("http://{}/api/state", runtime.bootstrap.address))
            .set("Authorization", &format!("Bearer {}", runtime.bootstrap.token))
            .call()?.into_json()?;
        assert_eq!(state["connected"], false);
        assert_eq!(state["tunnelHealth"]["events"][0]["code"], "maintenance_error");
        runtime.stop()
    }


    #[cfg(windows)]
    mod live_outbound {
        use super::*;
        use tiny_http::{Method, TestRequest};

        struct Plane {
            controller: Controller,
            port: u16,
            connects: usize,
            disconnects: usize,
            swaps: Vec<String>,
        }

        impl TunnelDataPlane for Plane {
            fn status(&mut self) -> Result<PlaneStatus> {
                Ok(PlaneStatus { connected: self.port != 0, mixed_port: self.port, ..Default::default() })
            }
            fn connect(&mut self, body: &[u8], _: &[Value]) -> Result<()> {
                let request: Value = serde_json::from_slice(body)?;
                self.port = serde_json::from_value(request["config"]["mixedPort"].clone())?;
                self.connects += 1;
                Ok(())
            }
            fn disconnect(&mut self) -> Result<()> {
                self.port = 0;
                self.disconnects += 1;
                Ok(())
            }
            fn swap_main_outbound(&mut self, active: &str, nodes: &[Value]) -> Result<bool> {
                assert!(nodes.iter().any(|node| node["name"] == active));
                ensure!(active != "bad", "fixture compile failure");
                self.swaps.push(active.to_owned());
                Ok(true)
            }
            fn controller(&self) -> Result<&Controller> { Ok(&self.controller) }
            fn region(&self, _: Vec<Value>) -> Result<Value> { Ok(json!({"country":"US"})) }
        }

        fn fixture(dir: &Path, controller_port: u16) -> Result<(Store, Mutex<Plane>)> {
            let store = Store::open(dir)?;
            for name in ["a", "b", "c", "single", "bad"] {
                store.add_node(&json!({"name":name,"uri":"socks5://127.0.0.1:1080"}))?;
            }
            store.select("single")?;
            Ok((store, Mutex::new(Plane {
                controller: Controller { port: controller_port, secret: String::new() },
                port: 0, connects: 0, disconnects: 0, swaps: Vec::new(),
            })))
        }

        fn api(store: &mut Store, plane: &Mutex<Plane>, method: Method, path: &str, body: &'static str) -> Result<Value> {
            let mut req = TestRequest::new().with_method(method).with_path(path).with_body(body)
                .with_header(Header::from_bytes("Authorization","Bearer fixture").unwrap()).into();
            let (code, bytes) = route(&mut req, "Bearer fixture", plane, store, &Mutex::new(None), &Default::default())?;
            ensure!(code == 200, "API HTTP {code}: {}", String::from_utf8_lossy(&bytes));
            Ok(serde_json::from_slice(&bytes)?)
        }

        const A: &str = r#"{"name":"A","enabled":true,"hops":["a","b"]}"#;
        const B: &str = r#"{"name":"B","enabled":true,"hops":["b","c"]}"#;

        #[test]
        fn four_live_switches_keep_the_original_connection() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let server = Server::http("127.0.0.1:0").unwrap();
            let (mut store, plane) = fixture(dir.path(), server.server_addr().to_ip().unwrap().port())?;
            let mock = thread::spawn(move || {
                for (path, reply) in [
                    ("/proxies/SmartVPN", json!({"now":"single","all":["single"]})),
                    ("/proxies/single", json!({"type":"socks5"})),
                    ("/proxies/single/delay", json!({"delay":1,"overall":2})),
                    ("/proxies/SmartVPN", json!({"now":"a","all":["a"]})),
                ] {
                    let req = server.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
                    assert_eq!(req.url().split('?').next(), Some(path));
                    req.respond(Response::from_string(reply.to_string())).unwrap();
                }
            });
            api(&mut store, &plane, Method::Post, "/api/connect", "")?;
            let port = plane.lock().unwrap().port;
            for (path, body, profile, exit, active) in [
                ("/api/nodes/chain", A, "A", "b", "SmartVPNChain"),
                ("/api/nodes/chain", B, "B", "c", "SmartVPNChain"),
                ("/api/nodes/select", r#"{"name":"a"}"#, "B", "a", "a"),
                ("/api/nodes/chain", A, "A", "b", "SmartVPNChain"),
            ] {
                api(&mut store, &plane, Method::Put, path, body)?;
                let state = api(&mut store, &plane, Method::Get, "/api/state", "")?;
                assert_eq!(state["chain"], store.chain()?);
                assert_eq!(state["chain"]["name"], profile);
                assert_eq!(state["chain"]["enabled"], active == "SmartVPNChain");
                assert_eq!(state["activeNode"], active);
                assert_eq!(state["selectedNode"], exit);
                assert_eq!(state["mixedPort"], port);
                assert_eq!(state["connected"], true);
            }
            mock.join().unwrap();
            let plane = plane.lock().unwrap();
            assert_eq!((plane.connects, plane.disconnects), (1, 0));
            assert_eq!(plane.swaps, ["b", "c", "a", "b"]);
            Ok(())
        }

        #[test]
        fn invalid_live_edits_and_selections_roll_back_without_disconnect() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let (mut store, plane) = fixture(dir.path(), 0)?;
            store.save_profile(&json!({"name":"A","original":"","hops":["a","b"]}))?;
            api(&mut store, &plane, Method::Put, "/api/nodes/chain", A)?;
            api(&mut store, &plane, Method::Post, "/api/connect", "")?;
            let before = store.nodes()?;
            for (path, body, reason) in [
                ("/api/nodes/chain", r#"{"hops":["a","missing"]}"#, "unknown or repeated hop"),
                ("/api/nodes/chain/profile", r#"{"original":"A","name":"edited","hops":["a","bad"]}"#, "fixture compile failure"),
                ("/api/nodes/select", r#"{"name":"bad"}"#, "fixture compile failure"),
            ] {
                let err = api(&mut store, &plane, Method::Put, path, body).unwrap_err();
                assert!(format!("{err:#}").contains(reason));
                assert_eq!(store.nodes()?, before);
                assert_eq!(store.selected()?.as_deref(), Some("single"));
            }
            store.set_pref("lockedRegion", &json!("JP"))?;
            let err = api(&mut store, &plane, Method::Put, "/api/nodes/chain", B).unwrap_err();
            assert!(err.to_string().contains("outside locked region"));
            assert_eq!(store.nodes()?, before);
            store.set_pref("lockedRegion", &json!(""))?;
            api(&mut store, &plane, Method::Put, "/api/nodes/chain/profile",
                r#"{"original":"A","name":"edited","hops":["a","c"]}"#)?;
            assert_eq!(store.chain()?["name"], "edited");
            let plane = plane.lock().unwrap();
            assert_eq!(plane.swaps, ["c"]);
            assert_eq!((plane.connects, plane.disconnects), (1, 0));
            Ok(())
        }

        #[test]
        fn editing_a_chain_used_by_an_enabled_app_group_rebuilds_the_router() -> Result<()> {
            let dir = tempfile::tempdir()?;
            let (mut store, plane) = fixture(dir.path(), 0)?;
            store.save_profile(&json!({"name":"A","original":"","hops":["a","b"]}))?;
            store.update(&json!({"appGroups":[{"id":"app","name":"App","enabled":true,
                "apps":["app.exe"],"targetType":"chain","targetChainId":"A"}]}))?;
            api(&mut store, &plane, Method::Put, "/api/nodes/chain", A)?;
            api(&mut store, &plane, Method::Post, "/api/connect", "")?;
            let port = plane.lock().unwrap().port;
            api(&mut store, &plane, Method::Put, "/api/nodes/chain/profile",
                r#"{"original":"A","name":"A","hops":["a","c"]}"#)?;
            let plane = plane.lock().unwrap();
            assert_eq!((plane.connects, plane.disconnects), (2, 1));
            assert!(plane.swaps.is_empty());
            assert_eq!(plane.port, port);
            Ok(())
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_tun_api_resolves_persists_and_rejects_missing_driver() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data_dll = dir.path().join("wintun.dll");
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../../.tools/gopath/pkg/mod/github.com/metacubex/sing-tun@v0.4.24/internal/wintun/amd64/wintun.dll");
        std::fs::copy(&source, &data_dll)?;
        let absent = dir.path().join("missing/wintun.dll");
        assert_eq!(
            wintun_status("", &absent, dir.path())?["path"],
            json!(data_dll)
        );
        assert_eq!(
            wintun_status("", &source, dir.path())?["path"],
            json!(std::path::absolute(&source)?)
        );
        assert_eq!(
            wintun_status(absent.to_str().unwrap(), &source, dir.path())?["installed"],
            false
        );
        let runtime = Runtime::start(Arc::new(Mutex::new(TestPlane)), dir.path())?;
        let api = |method, path| {
            http::agent()
                .request(
                    method,
                    &format!("http://{}/api/{path}", runtime.bootstrap.address),
                )
                .set(
                    "Authorization",
                    &format!("Bearer {}", runtime.bootstrap.token),
                )
        };
        let installed: Value = api("POST", "tun/wintun")
            .send_json(json!({"path":data_dll}))?
            .into_json()?;
        assert_eq!(installed["wintun"]["version"], "0.14.1");
        assert_eq!(
            installed["wintun"]["sha256"],
            "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
        );
        assert!(matches!(
            api("POST", "tun/wintun").send_json(json!({"path":absent})),
            Err(ureq::Error::Status(400, _))
        ));
        let tun: Value = api("GET", "tun").call()?.into_json()?;
        assert_eq!(tun["wintun"], installed["wintun"]);
        assert_eq!(tun["available"], tun["elevated"]);
        assert_eq!(tun["active"], false);
        assert_eq!(tun, api("POST", "tun/check").call()?.into_json::<Value>()?);
        let state: Value = api("GET", "state").call()?.into_json()?;
        assert_eq!(state["tunAvailable"], tun["available"]);
        assert_eq!(state["tunActive"], tun["active"]);
        api("PUT", "settings").send_json(json!({"connectionMode":"tun","wintunPath":absent}))?;
        let Err(ureq::Error::Status(400, response)) = api("POST", "connect").call() else {
            panic!("expected missing driver to block connect");
        };
        assert!(response.into_json::<Value>()?["error"]
            .as_str()
            .unwrap()
            .contains("未找到 wintun.dll"));
        api("POST", "tun/wintun").call()?;
        let state: Value = api("GET", "state").call()?.into_json()?;
        assert_eq!(state["settings"]["wintunPath"], "");
        runtime.stop()
    }
    struct OnlinePlane(Controller);
    impl TunnelDataPlane for OnlinePlane {
        fn status(&mut self) -> Result<PlaneStatus> {
            Ok(PlaneStatus {
                connected: true,
                ..Default::default()
            })
        }
        fn controller(&self) -> Result<&Controller> {
            Ok(&self.0)
        }
        fn connect(&mut self, _: &[u8], _: &[Value]) -> Result<()> {
            unreachable!()
        }
        fn disconnect(&mut self) -> Result<()> {
            Ok(())
        }
        fn connections(&self) -> Result<Value> {
            Ok(json!({"connections":[]}))
        }
        fn probe_job(&self, _: Vec<Value>, _: String) -> Result<ProbeJob> {
            Ok(Box::new(|| Ok((5, 2))))
        }
        #[cfg(feature = "smartvpn-engine")]
        fn node_report_job(&self, nodes: Vec<Value>, report: NodeReport) -> Result<SpeedJob> {
            ensure!(matches!(report, NodeReport::Platforms), "unexpected fixture report");
            Ok(Box::new(move || Ok(json!({"compiled":nodes}))))
        }
        fn speed_job(&self, chain: Vec<Value>, mb: u64) -> Result<SpeedJob> {
            Ok(Box::new(move || {
                ensure!(mb == 10, "fixture download failed");
                assert_eq!(chain.len(), 1);
                Ok(json!({"downBytes":250000,"downMs":1000,"downMbps":2.0,"target":"Cloudflare"}))
            }))
        }
    }

    #[cfg(feature = "smartvpn-engine")]
    #[test]
    fn platform_endpoint_uses_draft_sessions_without_mutating_active_profile() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path())?;
        for name in ["entry", "exit"] {
            store.add_node(&json!({"name":name,"uri":"trojan://fixture@localhost:443"}))?;
        }
        let hops = json!(["entry","exit"]);
        store.save_profile(&json!({"name":"active","original":"","hops":hops,"sessions":{"entry":"mux"}}))?;
        store.set_chain(&json!({"name":"active","hops":hops}))?;
        let active = store.chain()?;
        let plane = OnlinePlane(Controller {port:0, secret:String::new()});
        let runtime = Runtime::start(Arc::new(Mutex::new(plane)), dir.path())?;
        let request = http::agent().post(&format!("http://{}/api/nodes/platforms", runtime.bootstrap.address))
            .set("Authorization", &format!("Bearer {}", runtime.bootstrap.token));
        let response: Value = request.send_json(json!({"hops":hops,"sessions":{"exit":"mux"}}))?.into_json()?;
        let nodes = response["compiled"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        assert!(nodes[0].get("smartvpn-session").is_none());
        assert_eq!(nodes[1]["smartvpn-session"], "mux");
        assert_eq!(nodes[1]["dialer-proxy"], nodes[0]["name"]);
        assert_eq!(store.chain()?, active);
        assert_eq!(json!(store.profile_sessions("active")?), json!({"entry":"mux"}));
        runtime.stop()
    }

    #[test]
    fn connected_settings_reject_lan_changes_and_app_group_updates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let plane = OnlinePlane(Controller {
            port: 0,
            secret: String::new(),
        });
        let runtime = Runtime::start(Arc::new(Mutex::new(plane)), dir.path())?;
        for method in ["POST", "PUT"] {
            let request = http::agent()
                .request(
                    method,
                    &format!("http://{}/api/settings", runtime.bootstrap.address),
                )
                .set(
                    "Authorization",
                    &format!("Bearer {}", runtime.bootstrap.token),
                );
            for patch in [json!({"appGroups":[]}), json!({"allowLan":true})] {
                assert!(matches!(request.clone().send_json(patch), Err(ureq::Error::Status(409, _))));
            }
        }
        runtime.stop()
    }

    #[test]
    fn connected_routes_report_chain_or_current_controller_selection() -> Result<()> {
        let server = Server::http("127.0.0.1:0").unwrap();
        let plane = Arc::new(Mutex::new(OnlinePlane(Controller {
            port: server.server_addr().to_ip().unwrap().port(),
            secret: String::new(),
        })));
        let mock = thread::spawn(move || {
            for _ in 0..2 {
                let req = server
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .unwrap();
                assert_eq!(req.url(), "/proxies/SmartVPN");
                req.respond(Response::from_string(r#"{"now":"Single-Old"}"#))
                    .unwrap();
            }
        });
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        for name in ["Hop-A", "Hop-B", "Single-Old"] {
            store.add_node(&json!({"name":name,"uri":"socks5://localhost:12345"}))?;
        }
        store.select("Single-Old")?;
        let runtime = Runtime::with_store(plane, store)?;
        let control = Store::background(dir.path())?;
        for (enabled, exit, expected) in [
            (false, "Single-Old", "Single-Old"),
            (true, "Hop-B", "SmartVPNChain"),
            (true, "Single-Old", "SmartVPNChain"),
        ] {
            control.set_chain(&json!({"enabled":enabled,"hops":["Hop-A",exit]}))?;
            for route in ["state", "status"] {
                let url = format!("http://{}/api/{route}", runtime.bootstrap.address);
                let doc: Value = http::agent()
                    .get(&url)
                    .set(
                        "Authorization",
                        &format!("Bearer {}", runtime.bootstrap.token),
                    )
                    .call()?
                    .into_json()?;
                assert_eq!(doc["activeNode"], expected);
                if route == "state" {
                    assert_eq!(doc["selectedNode"], exit);
                }
            }
        }
        mock.join().unwrap();
        runtime.stop()
    }

    #[test]
    fn maintenance_rejects_vacuum_while_connected() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let plane = OnlinePlane(Controller {
            port: 0,
            secret: String::new(),
        });
        // Exercise the production worker path, including the on-disk sampler.
        let service = Runtime::start(Arc::new(Mutex::new(plane)), dir.path())?;
        let response = http::agent()
            .post(&format!(
                "http://{}/api/traffic/storage",
                service.bootstrap.address
            ))
            .set(
                "Authorization",
                &format!("Bearer {}", service.bootstrap.token),
            )
            .send_json(json!({"confirm":true,"compact":true}));
        let Err(ureq::Error::Status(400, reply)) = response else {
            panic!("live database compaction was not refused");
        };
        assert!(reply.into_string()?.contains("断开 VPN"));
        service.stop()
    }

    #[test]
    fn merge_button_updates_catalog_while_connected() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        for i in 1..=7 {
            store.add_sub(&json!({"label":format!("source-{i}"),"prefix":"","enabled":true,
                "url":format!("socks5://127.0.0.1:1000{i}#node-{i}")}))?;
        }
        let plane = OnlinePlane(Controller { port: 0, secret: String::new() });
        let service = Runtime::with_store(Arc::new(Mutex::new(plane)), store)?;
        let post = |path: &str| http::agent()
            .post(&format!("http://{}/api/subscriptions/{path}",service.bootstrap.address))
            .set("Authorization",&format!("Bearer {}",service.bootstrap.token));
        for _ in 0..2 {
            let merged: Value = post("merge").send_json(json!({}))?.into_json()?;
            assert_eq!(merged["nodes"],7);
            assert_eq!(merged["warnings"],json!([]));
        }
        assert!(matches!(post("activate").send_json(json!({"id":"__merged__"})),Err(ureq::Error::Status(409,_))));
        service.stop()?;
        let saved = Store::open(dir.path())?;
        assert_eq!(saved.settings()?["subscriptionUrl"], "__merged__");
        assert_eq!(saved.active_catalog()?.proxies.len(),7);
        Ok(())
    }

    #[test]
    fn path_speed_route_reports_measurements_and_failures() -> Result<()> {
        let dir = tempfile::tempdir()?;
        Store::open(dir.path())?
            .add_node(&json!({"name":"hop","uri":"socks5://localhost:12345"}))?;
        let plane = OnlinePlane(Controller {
            port: 0,
            secret: String::new(),
        });
        let runtime = Runtime::start(Arc::new(Mutex::new(plane)), dir.path())?;
        let request = http::agent()
            .post(&format!(
                "http://{}/api/nodes/chain/speed",
                runtime.bootstrap.address
            ))
            .set(
                "Authorization",
                &format!("Bearer {}", runtime.bootstrap.token),
            );
        let row: Value = request
            .clone()
            .send_json(json!({"hops":["hop"]}))?
            .into_json()?;
        assert_eq!(row["downMbps"], 2.0);
        assert_eq!(row["downBytes"], 250000);
        assert_eq!(row["downMs"], 1000);
        assert_eq!(row["target"], "Cloudflare");
        assert_eq!(row["hops"], json!(["hop"]));
        assert_eq!(row["backups"], json!({}));
        assert!(row["measured"].is_i64());
        let failed: Value = request
            .clone()
            .send_json(json!({"hops":["hop"],"megaBytes":30}))?
            .into_json()?;
        assert_eq!(failed["error"], "fixture download failed");
        assert!(matches!(
            request.send_json(json!({"hops":["hop"],"megaBytes":5})),
            Err(ureq::Error::Status(400, _))
        ));
        runtime.stop()
    }

    #[test]
    fn concurrent_probe_writes_and_runtime_reads_preserve_wal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        for i in 0..4 {
            store.add_node(&json!({"name":format!("hop{i}"),"uri":"socks5://localhost:12345"}))?;
        }
        store.set_chain(&json!({"hops":["hop0","hop1"]}))?;
        drop(store);
        let plane = OnlinePlane(Controller {
            port: 0,
            secret: String::new(),
        });
        let runtime = Runtime::start(Arc::new(Mutex::new(plane)), dir.path())?;
        let base = format!("http://{}/api", runtime.bootstrap.address);
        let bearer = format!("Bearer {}", runtime.bootstrap.token);
        thread::scope(|scope| -> Result<()> {
            let mut workers = Vec::new();
            for i in 0..4 {
                let url = format!("{base}/nodes/chain/probe");
                let auth = &bearer;
                workers.push(scope.spawn(move || -> Result<()> {
                    for _ in 0..32 {
                        let doc: Value = http::agent()
                            .post(&url)
                            .set("Authorization", auth)
                            .send_json(
                                json!({"hops":[format!("hop{i}")],"url":"http://localhost/check"}),
                            )?
                            .into_json()?;
                        assert_eq!(doc["delay"], 5);
                    }
                    Ok(())
                }));
            }
            let background = Store::background(dir.path())?;
            for i in 0..32 {
                background.set_pref("mergeAt", &json!(i))?;
                let doc: Value = http::agent()
                    .get(&format!("{base}/state"))
                    .set("Authorization", &bearer)
                    .call()?
                    .into_json()?;
                assert_eq!(doc["activeNode"], "SmartVPNChain");
            }
            for worker in workers {
                worker.join().unwrap()?;
            }
            Ok(())
        })?;
        runtime.stop()?;
        let db = Store::background(dir.path())?.db;
        assert_eq!(
            db.query_row("SELECT count(*) FROM probe_results", [], |r| r
                .get::<_, i64>(0))?,
            4
        );
        assert_eq!(
            db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))?,
            "ok"
        );
        Ok(())
    }

    #[test]
    fn legacy_games_migrate_once_with_exact_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        store.db.execute("INSERT INTO settings VALUES('gameBypass',?)", [json!([r"C:\Games\One.exe","one.EXE","one.exe"]).to_string()])?;
        drop(store);
        let mut upgraded = Store::open(dir.path())?;
        let settings = upgraded.settings()?;
        assert!(settings.get("gameBypass").is_none());
        assert_eq!(settings["appGroups"][0]["apps"], json!([r"C:\Games\One.exe","one.EXE"]));
        upgraded.update(&json!({"appGroups":[]}))?;
        drop(upgraded);
        assert_eq!(Store::open(dir.path())?.settings()?["appGroups"], json!([]));
        Ok(())
    }

    #[test]
    fn connect_requests_only_the_selected_delay_in_large_catalog() {
        struct Connected(Controller);
        impl TunnelDataPlane for Connected {
            fn status(&mut self) -> Result<PlaneStatus> {
                Ok(PlaneStatus::default())
            }
            fn connect(&mut self, _: &[u8], nodes: &[Value]) -> Result<()> {
                ensure!(nodes.len() == 40);
                Ok(())
            }
            fn disconnect(&mut self) -> Result<()> {
                Ok(())
            }
            fn controller(&self) -> Result<&Controller> {
                Ok(&self.0)
            }
        }
        let server = Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let mock = thread::spawn(move || {
            for (path, reply) in [
                (
                    "/proxies/SmartVPN",
                    json!({"now":"selected","all":["selected"]}),
                ),
                ("/proxies/selected", json!({"type":"Socks5"})),
                ("/proxies/selected/delay", json!({"delay":15,"overall":48})),
            ] {
                let request = server
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap()
                    .unwrap();
                assert_eq!(request.url().split('?').next().unwrap(), path);
                if path.ends_with("/delay") {
                    assert!(request.url().contains("timeout=5000"));
                }
                request
                    .respond(Response::from_string(reply.to_string()))
                    .unwrap();
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for i in 0..39 {
            store
                .add_node(&json!({"name":format!("dead-{i}"),"uri":"socks5://localhost:9"}))
                .unwrap();
        }
        store
            .add_node(&json!({"name":"selected","uri":"socks5://localhost:12345"}))
            .unwrap();
        store.select("selected").unwrap();
        let plane = Arc::new(Mutex::new(Connected(Controller {
            port,
            secret: String::new(),
        })));
        let runtime = Runtime::with_store(plane, store).unwrap();
        let start = std::time::Instant::now();
        let response: Value = http::agent()
            .post(&format!("http://{}/api/connect", runtime.bootstrap.address))
            .set(
                "Authorization",
                &format!("Bearer {}", runtime.bootstrap.token),
            )
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(response, json!({"connected":true,"autoSwitched":false}));
        assert!(start.elapsed() < Duration::from_secs(2));
        mock.join().unwrap();
        runtime.stop().unwrap();
    }

    #[test]
    fn connect_probes_only_active_or_one_bounded_batch() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let names: Vec<_> = (0..40).map(|n| format!("node-{n}")).collect();
        // Chain probes store a JSON-encoded BLOB key, bulk delays a TEXT name.
        for hops in [vec!["node-39"], vec!["node-38", "node-37"]] {
            store
                .db
                .execute(
                    "INSERT INTO probe_results(name,latency_ms,timestamp,report) VALUES(?,2,1,?)",
                    rusqlite::params![
                        serde_json::to_vec(&hops).unwrap(),
                        json!({"hops":hops,"delay":2}).to_string()
                    ],
                )
                .unwrap();
        }
        assert_eq!(
            metrics::connect_choice(&names[0], &names, &store, |n, _| Ok(
                (n == "node-39").then_some(2)
            ))
            .unwrap(),
            Some("node-39")
        );
        let count = std::sync::atomic::AtomicUsize::new(0);
        let order = std::sync::atomic::Ordering::SeqCst;
        for reachable in [true, false] {
            count.store(0, order);
            let best = metrics::connect_choice(&names[0], &names, &store, |name, _| {
                count.fetch_add(1, order);
                Ok(if name == names[0] && reachable {
                    Some(10)
                } else if name == names[7] {
                    Some(5)
                } else {
                    None
                })
            })
            .unwrap();
            assert_eq!(count.load(order), if reachable { 1 } else { 9 });
            assert_eq!(best, if reachable { None } else { Some("node-7") });
        }
        assert_eq!(
            metrics::connect_choice(&names[0], &names, &store, |_, _| Ok(None)).unwrap(),
            None
        );
    }
    #[test]
    fn four_probes_leave_status_responsive() {
        struct Delayed(std::sync::mpsc::Sender<std::sync::mpsc::Sender<()>>);
        impl TunnelDataPlane for Delayed {
            fn probe_job(&self, _: Vec<Value>, _: String) -> Result<ProbeJob> {
                let started = self.0.clone();
                Ok(Box::new(move || {
                    let (release, rx) = std::sync::mpsc::channel();
                    started.send(release)?;
                    rx.recv_timeout(Duration::from_secs(4))?;
                    Ok((31, 19))
                }))
            }
            fn connect(&mut self, _: &[u8], _: &[Value]) -> Result<()> {
                unreachable!()
            }
            fn disconnect(&mut self) -> Result<()> {
                Ok(())
            }
            fn status(&mut self) -> Result<PlaneStatus> {
                Ok(PlaneStatus::default())
            }
            fn controller(&self) -> Result<&Controller> {
                unreachable!()
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.db.execute("INSERT INTO active_catalog VALUES(1,?)",[json!({"proxies":[{"name":"n","server":"localhost","port":1080,"type":"socks5"}],"rules":[]}).to_string()]).unwrap();
        drop(s);
        let (started, rx) = std::sync::mpsc::channel();
        let r = Runtime::start(Arc::new(Mutex::new(Delayed(started))), dir.path()).unwrap();
        let base = format!("http://{}/api", r.bootstrap.address);
        let bearer = format!("Bearer {}", r.bootstrap.token);
        thread::scope(|scope| {
            let mut requests = Vec::new();
            for _ in 0..4 {
                requests.push(scope.spawn(|| {
                    http::agent()
                        .post(&format!("{base}/nodes/chain/probe"))
                        .set("Authorization", &bearer)
                        .send_json(json!({"hops":["n"]}))
                        .unwrap()
                        .into_json::<Value>()
                        .unwrap()
                }));
            }
            let releases = (0..4)
                .map(|_| rx.recv_timeout(Duration::from_secs(3)).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                http::agent()
                    .get(&format!("{base}/status"))
                    .set("Authorization", &bearer)
                    .call()
                    .unwrap()
                    .status(),
                200
            );
            for release in releases {
                release.send(()).unwrap();
            }
            for task in requests {
                let r = task.join().unwrap();
                assert_eq!(
                    (r["delay"].as_u64(), r["warmDelay"].as_u64()),
                    (Some(31), Some(19))
                );
            }
        });
        r.stop().unwrap();
    }
    #[test]
    fn bearer_is_per_run_and_required_for_every_private_route() {
        let first = Runtime::with_store(
            Arc::new(Mutex::new(TestPlane)),
            Store::init(
                rusqlite::Connection::open_in_memory().unwrap(),
                Path::new(":memory:"),
            )
            .unwrap(),
        )
        .unwrap();
        let second = Runtime::with_store(
            Arc::new(Mutex::new(TestPlane)),
            Store::init(
                rusqlite::Connection::open_in_memory().unwrap(),
                Path::new(":memory:"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_ne!(first.bootstrap.token, second.bootstrap.token);
        for (method, path) in [
            ("GET", "state"),
            ("GET", "settings"),
            ("POST", "direct/refresh"),
            ("GET", "latency"),
            ("POST", "diagnose"),
            ("POST", "nodes/chain/probe"),
            ("POST", "nodes/chain/speed"),
            ("GET", "events"),
            ("GET", "path-checks"),
            ("PUT", "health/params"),
            ("POST", "subscriptions/update"),
            ("POST", "settings"),
            ("PUT", "settings"),
            ("GET", "nodes"),
            ("POST", "nodes/select"),
            ("PUT", "nodes/select"),
            ("POST", "nodes/manual"),
            ("DELETE", "nodes/manual"),
            ("GET", "nodes/latency"),
            ("GET", "subscriptions"),
            ("POST", "subscriptions/add"),
            ("DELETE", "subscriptions"),
            ("GET", "traffic/history"),
            ("POST", "subscriptions/activate"),
            ("POST", "subscriptions/refresh"),
            ("POST", "subscriptions/fetch"),
            ("POST", "nodes/fetch"),
            ("POST", "subscriptions/merge"),
            ("POST", "subscriptions/quota"),
            ("GET", "nodes/chain"),
            ("POST", "nodes/chain"),
            ("GET", "traffic"),
            ("POST", "shutdown"),
            ("GET", "status"),
            ("POST", "connect"),
            ("POST", "disconnect"),
            ("GET", "proxies"),
            ("PUT", "proxies/SmartVPN"),
            ("GET", "connections"),
        ] {
            let url = format!("http://{}/api/{path}", second.bootstrap.address);
            let req = http::agent().request(method, &url);
            assert!(matches!(
                req.clone().call(),
                Err(ureq::Error::Status(401, _))
            ));
            assert!(matches!(
                req.set(
                    "Authorization",
                    &format!("Bearer {}", first.bootstrap.token)
                )
                .call(),
                Err(ureq::Error::Status(401, _))
            ));
        }
        second.stop().unwrap();
        first.stop().unwrap();
    }
    #[test]
    fn loopback_contract() {
        let service = Runtime::with_store(
            Arc::new(Mutex::new(TestPlane)),
            Store::init(
                rusqlite::Connection::open_in_memory().unwrap(),
                Path::new(":memory:"),
            )
            .unwrap(),
        )
        .unwrap();
        let url = format!("http://{}", service.bootstrap.address);
        let id: Value = http::agent()
            .get(&format!("{url}/api/identify"))
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(
            id,
            json!({"app":"SmartVPN","edition":"rust-pure","version":VERSION,"kernel":KERNEL_NAME,"running":false})
        );
        let req = http::agent().get(&format!("{url}/api/status"));
        assert!(matches!(
            req.clone().call(),
            Err(ureq::Error::Status(401, _))
        ));
        let state: Value = req
            .set(
                "Authorization",
                &format!("Bearer {}", service.bootstrap.token),
            )
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        let report: Value = http::agent()
            .get(&format!("http://{}/api/regions", service.bootstrap.address))
            .set(
                "Authorization",
                &format!("Bearer {}", service.bootstrap.token),
            )
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(report["job"]["total"], 0);
        assert_eq!(report["pool"], json!([]));
        assert_eq!(state["kernel"], KERNEL_NAME);
        assert_eq!(state["connected"], false);
        assert_eq!(state["mixedPort"], 0);
        service.stop().unwrap();
    }
    #[test]
    fn slow_scheduled_download_leaves_api_responsive() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = Server::http("127.0.0.1:0").unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.add_sub(&json!({"label":"background","url":format!("http://{}/list",fixture.server_addr())})).unwrap();
        store.set_pref("mergeHours", &json!(1)).unwrap();
        let service = Runtime::with_store(Arc::new(Mutex::new(TestPlane)), store).unwrap();
        let download = fixture
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        let api = |route: &str| -> Value {
            http::agent()
                .get(&format!("http://{}/api/{route}", service.bootstrap.address))
                .set(
                    "Authorization",
                    &format!("Bearer {}", service.bootstrap.token),
                )
                .timeout(Duration::from_secs(1))
                .call()
                .unwrap()
                .into_json()
                .unwrap()
        };
        assert_eq!(api("status")["connected"], false);
        download
            .respond(
                Response::from_string("socks5://127.0.0.1:10001#background")
                    .with_header(Header::from_bytes("sUbScRiPtIoN-uSeRiNfO", "total=900").unwrap()),
            )
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while api("subscriptions")["subscriptions"][0]["userInfo"]["total"] != 900 {
            assert!(std::time::Instant::now() < deadline);
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(api("settings")["subscriptionUrl"], "__merged__");
        assert_eq!(api("nodes")["nodes"].as_array().unwrap().len(), 1);
        service.stop().unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn failed_live_edit_restores_profile_and_listener_port() -> Result<()> {
        #[derive(Default)]
        struct Capture { port: u16, exits: Vec<String> }
        impl TunnelDataPlane for Capture {
            fn status(&mut self) -> Result<PlaneStatus> {
                Ok(PlaneStatus { connected: self.port != 0, mixed_port: self.port, ..Default::default() })
            }
            fn connect(&mut self, body: &[u8], nodes: &[Value]) -> Result<()> {
                let request: Value = serde_json::from_slice(body)?;
                let exit = nodes.last().unwrap()["name"].as_str().unwrap();
                ensure!(exit != "bad", "test exit rejected");
                self.port = serde_json::from_value(request["config"]["mixedPort"].clone())?;
                self.exits.push(exit.to_owned());
                Ok(())
            }
            fn disconnect(&mut self) -> Result<()> { self.port = 0; Ok(()) }
            fn controller(&self) -> Result<&Controller> { anyhow::bail!("unexpected controller request") }
        }
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path())?;
        for name in ["a", "b", "c", "bad"] {
            store.add_node(&json!({"name":name,"uri":"socks5://127.0.0.1:1080"}))?;
        }
        let mut plane = Capture::default();
        let profile = |name: &str, original: &str, exit: &str|
            json!({"name":name,"original":original,"hops":["a",exit]});
        store.save_profile(&profile("one","","b"))?;
        store.set_chain(&json!({"name":"one","enabled":true,"hops":["a","b"]}))?;
        connect_saved(&mut plane, &mut store, None)?;
        let port = plane.port;
        for (edit, doc) in [
            (true, profile("two","","c")),
            (false, json!({"name":"two","enabled":true,"hops":["a","c"]})),
            (true, profile("renamed","two","b")),
        ] {
            let status = plane.status()?;
            change_chain(&mut plane, &mut store, status, edit, &doc)?;
            assert_eq!(plane.port, port);
        }
        assert_eq!(plane.exits, ["b","c","b"]);
        let status = plane.status()?;
        let err = change_chain(&mut plane, &mut store, status, true, &profile("broken","renamed","bad")).unwrap_err();
        assert!(format!("{err:#}").contains("test exit rejected"));
        assert_eq!(store.chain()?["name"], "renamed");
        assert!(store.nodes()?["chains"].get("broken").is_none());
        assert_eq!(plane.exits, ["b","c","b","b"]);
        assert_eq!(plane.port, port);
        Ok(())
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn connect_uses_pinned_exit_and_every_predecessor() {
        #[derive(Default)]
        struct Capture {
            profile: Value,
            nodes: Vec<Value>,
        }
        impl TunnelDataPlane for Capture {
            fn connect(&mut self, body: &[u8], nodes: &[Value]) -> Result<()> {
                self.profile = serde_json::from_slice(body)?;
                self.nodes = nodes.to_vec();
                Ok(())
            }
            fn status(&mut self) -> Result<PlaneStatus> {
                Ok(PlaneStatus::default())
            }
            fn disconnect(&mut self) -> Result<()> {
                Ok(())
            }
            fn controller(&self) -> Result<&Controller> {
                anyhow::bail!("capture has no controller")
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(temp.path()).unwrap();
        let hops = ["入口 [A]", "中继 B", "出口 [C]"];
        for name in hops.iter().rev() {
            store
                .add_node(&json!({"name":name,"uri":"socks5://127.0.0.1:1080"}))
                .unwrap();
        }
        store
            .set_chain(&json!({"enabled":true,"hops":hops}))
            .unwrap();
        let plane = Arc::new(Mutex::new(Capture::default()));
        let runtime = Runtime::with_store(plane.clone(), store).unwrap();
        let reply: Value = http::agent()
            .post(&format!("http://{}/api/connect", runtime.bootstrap.address))
            .set(
                "Authorization",
                &format!("Bearer {}", runtime.bootstrap.token),
            )
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(reply["connected"], true);
        {
            let captured = plane.lock().unwrap();
            assert_eq!(captured.profile["config"]["choices"], json!([hops[2]]));
            assert_eq!(captured.nodes.len(), 3);
            for (i, node) in captured.nodes.iter().enumerate() {
                assert_eq!(node["name"], hops[i]);
                assert_eq!(
                    node.get("dialer-proxy").and_then(Value::as_str),
                    i.checked_sub(1).map(|n| hops[n])
                );
            }
        }
        runtime.stop().unwrap();
    }

    #[test]
    fn connections_normalized() {
        for net in ["Tcp", "Udp"] {
            let mut doc = json!({"connections":[{"metadata":{"sourcePort":123,"destinationPort":"443","network":net}}]});
            normalize_connections(&mut doc).unwrap();
            assert_eq!(
                doc["connections"][0]["metadata"],
                json!({"sourcePort":"123","destinationPort":"443","network":net.to_lowercase()})
            );
        }
        assert!(normalize_connections(
            &mut json!({"connections":[{"metadata":{"network":"Tcp","sourcePort":65536}}]})
        )
        .is_err());
    }
}
