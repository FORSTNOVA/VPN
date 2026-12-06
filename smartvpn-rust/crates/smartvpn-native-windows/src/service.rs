use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use smartvpn_engine::{
    config_bridge::build_router_from_clash_yaml,
    dialer::{
        BoxFuture, BoxedStream, OutboundDialer, OutboundUdpDialer, TargetAddr, UdpPacketSocket,
    },
    inbound::MixedServer,
    process_win::WindowsProcessResolver,
    router::{build_dialer, NodeSpec, Router},
    tun::{wintun_win::WintunDevice, TunStack},
};
use smartvpn_runtime::{
    config::{probe_config, Connect},
    Controller, PlaneStatus, Runtime, TunnelDataPlane,
};
use std::{
    collections::HashMap,
    io::{self, Write},
    net::Ipv4Addr,
    path::PathBuf,
    sync::{atomic::Ordering, Arc, Mutex, RwLock},
    thread,
};
use tokio::runtime::Runtime as Tokio;

#[path = "../../smartvpn-win-service/src/dns_guard.rs"]
mod dns_guard;
type Dialer = Arc<dyn OutboundDialer>;
struct Selection {
    members: HashMap<String, Dialer>,
    active: RwLock<String>,
}
impl Selection {
    fn current(&self) -> Dialer {
        self.members[&*self.active.read().unwrap()].clone()
    }
}
impl OutboundDialer for Selection {
    fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
        Some(self)
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move { self.current().dial_tcp(target).await })
    }
}
impl OutboundUdpDialer for Selection {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>> {
        Box::pin(async move {
            self.current()
                .udp()
                .ok_or_else(|| io::Error::other("selected node has no UDP transport"))?
                .dial_udp()
                .await
        })
    }
}
fn runtime() -> Result<Tokio> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}
struct Kernel {
    state: Arc<Control>,
    controller: Controller,
    mixed: u16,
    rt: Tokio,
    worker: tokio::task::JoinHandle<io::Result<()>>,
    server: Arc<tiny_http::Server>,
    control: Option<thread::JoinHandle<Result<()>>>,
    _guard: Option<dns_guard::DnsGuard>,
}
impl Drop for Kernel {
    fn drop(&mut self) {
        self.server.unblock();
        if let Some(t) = self.control.take() {
            if !matches!(t.join(), Ok(Ok(()))) {
                eprintln!("native controller exited with error");
            }
        }
        self.worker.abort();
        let _cancelled = self.rt.block_on(&mut self.worker);
        smartvpn_engine::dialer::set_windows_egress(0);
    }
}
struct Windows {
    dir: PathBuf,
    kernel: Option<Kernel>,
}
fn prepare_profile(req: &Connect, stored: &[Value], secret: &str) -> Result<Value> {
    req.config.prepare_runtime(&req.directory)?;
    let mut cfg = req.config.generate(secret)?;
    smartvpn_runtime::install_chain_members(&mut cfg, stored);
    for (name, path) in &req.config.proxy_providers {
        let data: Value = serde_yaml_ng::from_slice(&std::fs::read(req.directory.join(path))?)?;
        for p in data["proxies"]
            .as_array()
            .context("provider proxies missing")?
        {
            let n = p["name"].as_str().context("provider node name missing")?;
            if !cfg["proxies"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == n)
            {
                cfg["proxies"].as_array_mut().unwrap().push(p.clone());
            }
            for g in cfg["proxy-groups"].as_array_mut().unwrap() {
                if g["use"]
                    .as_array()
                    .is_some_and(|v| v.contains(&json!(name)))
                {
                    let members = g["proxies"]
                        .as_array_mut()
                        .context("provider group members missing")?;
                    if !members.contains(&json!(n)) {
                        members.push(json!(n));
                    }
                }
            }
        }
    }
    let mut ranges = Vec::new();
    if req.config.domestic_direct {
        for path in req.config.rule_providers.values() {
            let file = std::fs::read_to_string(req.directory.join(path))?;
            ranges.extend(
                file.lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.starts_with('#'))
                    .map(str::to_owned),
            );
        }
    }
    if !ranges.is_empty() {
        let rules = cfg["rules"].as_array_mut().unwrap();
        let end = rules.len() - 1;
        rules.insert(end, json!("GEOIP,CN,DIRECT"));
    }
    cfg["smartvpn-china-ranges"] = json!(ranges);
    cfg["smartvpn-block-stun"] = json!(req.config.web_rtc_protection);
    Ok(cfg)
}
fn ps(script: &str) -> Result<String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("powershell.exe")
        .creation_flags(0x08000000)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("$ErrorActionPreference='Stop'; {script}"),
        ])
        .output()?;
    ensure!(
        out.status.success(),
        "Windows network setup: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?.trim().into())
}
fn probe_router(nodes: &[Value]) -> Result<Arc<Router>> {
    let cfg = probe_config(nodes, 0, "127.0.0.1:0".parse()?, "");
    Ok(build_router_from_clash_yaml(&cfg.to_string(), None)?.router)
}
fn with_mixed<T>(nodes: &[Value], f: impl FnOnce(u16) -> Result<T>) -> Result<T> {
    let rt = runtime()?;
    let server = rt.block_on(MixedServer::bind(
        (Ipv4Addr::LOCALHOST, 0).into(),
        probe_router(nodes)?,
    ))?;
    let port = server.local_addr()?.port();
    let task = rt.spawn(server.serve());
    let r = f(port);
    task.abort();
    r
}
struct Control {
    session_id: String,
    retired_bytes: Mutex<(u64, u64)>,
    cfg: Value,
    selection: Arc<Selection>,
    router: Arc<Router>,
    rt: tokio::runtime::Handle,
}
impl Control {
    async fn delay(&self, raw_url: &str) -> Result<Value> {
        let url = url::Url::parse(&format!("http://localhost{raw_url}"))?;
        let name = url.path().strip_prefix("/proxies/").and_then(|p| p.strip_suffix("/delay")).context("invalid delay endpoint")?;
            let name = percent_encoding::percent_decode_str(name).decode_utf8()?;
            let query: HashMap<_, _> = url.query_pairs().collect();
            let dest = query.get("url").context("missing delay URL")?;
            let timeout = query.get("timeout").context("missing timeout")?.parse()?;
            let dialer = self
                .router
                .outbounds
                .get(name.as_ref())
                .context("unknown probe node")?;
        let (first, unified) = smartvpn_engine::probe_latency_pair(dialer, dest, timeout).await?;
        Ok(json!({"delay":unified,"overall":first}))
    }
    fn connections(&self, record: Option<&mut dyn FnMut(&Value) -> Result<()>>) -> Result<Value> {
        let mut retired = self.retired_bytes.lock().unwrap();
        let (mut up, mut down) = *retired;
        let mut closed_bytes = (0, 0);
        let mut completed = Vec::new();
        let mut rows = Vec::new();
        for flow in self.router.traffic.snapshot() {
            let closed = flow.closed.load(Ordering::Acquire);
            let u = flow.upload.load(Ordering::Relaxed);
            let d = flow.download.load(Ordering::Relaxed);
            up += u;
            down += d;
            if closed {
                completed.push(flow.id);
                closed_bytes.0 += u;
                closed_bytes.1 += d;
            }
            if !closed || record.is_some() {
                let ip = match &flow.target {
                    TargetAddr::Ip(addr) => Some(addr.ip()),
                    TargetAddr::Domain(_, _) => None,
                };
                rows.push(json!({
                    "id": format!("{}:{}", self.session_id, flow.id),
                    "metadata": {"network":flow.network, "sourceIP":flow.source.ip(), "destinationIP":ip,
                        "sourcePort":flow.source.port().to_string(), "destinationPort":flow.target.port().to_string(),
                        "host":flow.target.host(), "process":flow.app, "processPath":flow.app},
                    "upload":u, "download":d, "chains":[flow.route], "rule":flow.route
                }));
            }
        }
        let doc = json!({"connections":rows, "uploadTotal":up, "downloadTotal":down});
        if let Some(record) = record {
            record(&doc)?;
            self.router.traffic.acknowledge(&completed);
            retired.0 += closed_bytes.0;
            retired.1 += closed_bytes.1;
        }
        Ok(doc)
    }
    fn request(&self, req: &mut tiny_http::Request) -> Result<(u16, Value)> {
        let url = url::Url::parse(&format!("http://localhost{}", req.url()))?;
        let path = url.path();
        if path == "/version" {
            return Ok((200, json!({"version":smartvpn_runtime::VERSION,"kernel":"smartvpn-engine"})));
        }
        if path == "/connections" {
            return Ok((200, self.connections(None)?));
        }
        if path == "/proxies" {
            let mut records = serde_json::Map::new();
            for row in self.cfg["proxies"]
                .as_array()
                .unwrap()
                .iter()
                .chain(self.cfg["proxy-groups"].as_array().unwrap())
            {
                let name = row["name"].as_str().context("missing proxy name")?;
                records.insert(name.to_owned(), self.describe(name)?);
            }
            for name in ["DIRECT", "REJECT"] {
                records.insert(name.to_owned(), self.describe(name)?);
            }
            return Ok((200, json!({"proxies":records})));
        }
        let name = path
            .strip_prefix("/proxies/")
            .context("unknown native controller endpoint")?;
        let name = percent_encoding::percent_decode_str(name).decode_utf8()?;
        if req.method() == &tiny_http::Method::Put && name == "SmartVPN" {
            let body: Value = serde_json::from_reader(req.as_reader())?;
            let n = body["name"].as_str().context("missing group selection")?;
            ensure!(
                self.selection.members.contains_key(n),
                "unknown selectable node {n}"
            );
            *self.selection.active.write().unwrap() = n.into();
            return Ok((202, json!({"message":format!("selected proxy {n} for SmartVPN")})));
        }
        Ok((200, self.describe(&name)?))
    }
    fn describe(&self, name: &str) -> Result<Value> {
        if let Some(g) = self.cfg["proxy-groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"] == name)
        {
            let active = if name == "SmartVPN" {
                json!(*self.selection.active.read().unwrap())
            } else {
                g["proxies"][0].clone()
            };
            return Ok(json!({"name":name,"type":g["type"],"all":g["proxies"],"now":active}));
        }
        let node = self.cfg["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name);
        if let Some(p) = node {
            return Ok(json!({"name":name,"type":p["type"]}));
        }
        ensure!(matches!(name, "DIRECT" | "REJECT"), "unknown node {name}");
        Ok(json!({"name":name,"type":name}))
    }
}
impl TunnelDataPlane for Windows {
    fn warp_path(&self, existing: Option<&Value>) -> Result<smartvpn_engine::warp::LivePath> {
        let kernel = self.kernel.as_ref().context("请先连接代理节点")?;
        let active = kernel.state.selection.active.read().unwrap();
        let path = kernel.state.router.warp_underlay(&active, existing)?;
        Ok(smartvpn_engine::warp::LivePath { runtime: kernel.rt.handle().clone(), path })
    }
    fn connect(&mut self, body: &[u8], stored: &[Value]) -> Result<()> {
        ensure!(self.kernel.is_none(), "already connected");
        let req: Connect = serde_json::from_slice(body)?;
        let secret = smartvpn_runtime::token()?;
        let cfg = prepare_profile(&req, stored, &secret)?;
        let mut router =
            build_router_from_clash_yaml(&cfg.to_string(), Some(Arc::new(WindowsProcessResolver)))?
                .router;
        let r = Arc::get_mut(&mut router).context("shared router before startup")?;
        if r.rules.needs_country_lookup() {
            let reader = maxminddb::Reader::open_readfile(req.directory.join("Country.mmdb"))?;
            r.country_lookup = Some(Arc::new(move |ip| {
                let record = reader.lookup(ip).map_err(io::Error::other)?
                    .decode::<maxminddb::geoip2::Country>().map_err(io::Error::other)?;
                Ok(record.and_then(|r| r.country.iso_code.map(str::to_owned)))
            }));
        }
        let group = cfg["proxy-groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"] == "SmartVPN")
            .context("missing SmartVPN group")?;
        for (name, spec) in [("DIRECT", NodeSpec::Direct), ("REJECT", NodeSpec::Reject)] {
            r.outbounds.insert(name.into(), build_dialer(&spec)?);
        }
        let mut members = HashMap::new();
        for n in group["proxies"]
            .as_array()
            .context("missing group members")?
        {
            let n = n.as_str().context("invalid group member")?;
            let dialer = r.outbounds.get(n).with_context(|| format!("unsupported node {n}"))?.clone();
            members.insert(n.to_owned(), dialer);
        }
        let active = group["proxies"][0]
            .as_str()
            .context("empty selection")?
            .to_owned();
        let selection = Arc::new(Selection {
            members,
            active: RwLock::new(active),
        });
        r.outbounds.insert("SmartVPN".into(), selection.clone());
        r.traffic.enable();
        let rt = runtime()?;
        let mixed = req.config.mixed_port.get();
        let listener = rt.block_on(MixedServer::bind(
            (Ipv4Addr::LOCALHOST, mixed).into(),
            router.clone(),
        ))?;
        let port = req.config.controller_port.get();
        let server = Arc::new(
            tiny_http::Server::http((Ipv4Addr::LOCALHOST, port))
                .map_err(|e| anyhow::anyhow!("{e}"))?,
        );
        let mut guard = None;
        let device = if req.config.tun {
            let expected = std::env::current_exe()?
                .with_file_name("wintun.dll")
                .canonicalize()?;
            ensure!(
                req.wintun_path
                    .context("missing wintun.dll")?
                    .canonicalize()?
                    == expected,
                "unexpected Wintun DLL path"
            );
            let dev = WintunDevice::create("SmartVPN")?;
            let setup = ps(include_str!("tun.ps1"))?;
            let (uplink, tunnel) = setup.split_once(',').context("invalid Windows interface indices")?;
            let physical = uplink.parse::<u32>()?;
            let index = tunnel.parse()?;
            if req.config.prevent_dns_leaks {
                guard = Some(dns_guard::DnsGuard::install(index)?);
            }
            smartvpn_engine::dialer::set_windows_egress(physical);
            Some(dev)
        } else {
            if let Ok(raw) = std::env::var("SMARTVPN_WINDOWS_EGRESS_INDEX") {
                let physical = raw
                    .trim()
                    .parse::<u32>()
                    .with_context(|| format!("invalid SMARTVPN_WINDOWS_EGRESS_INDEX: {raw}"))?;
                smartvpn_engine::dialer::set_windows_egress(physical);
            }
            None
        };
        let traffic_router = router.clone();
        let worker=rt.spawn(async move{
        if let Some(dev)=device{tokio::select!{r=listener.serve()=>r,r=TunStack::new(traffic_router,None).run(dev)=>r}}
        else{listener.serve().await}
    });
        let ctl = Arc::new(Control {
            session_id: smartvpn_runtime::token()?,
            retired_bytes: Mutex::default(),
            cfg,
            router,
            selection,
            rt: rt.handle().clone(),
        });
        let state = ctl.clone();
        let api = server.clone();
        let bearer = format!("Bearer {secret}");
        let control = thread::spawn(move || -> Result<()> {
            while let Ok(mut req) = api.recv() {
                let authorized = req
                    .headers()
                    .iter()
                    .any(|h| h.field.equiv("Authorization") && h.value.as_str() == bearer);
                let path = req.url().split('?').next().unwrap();
                if authorized && path.starts_with("/proxies/") && path.ends_with("/delay") {
                    let probe = ctl.clone();
                    ctl.rt.spawn(async move {
                        let (status, body) = match probe.delay(req.url()).await {
                            Ok(v) => (200, v),
                            Err(e) => (400, json!({"message":format!("{e:#}")})),
                        };
                        if let Err(e) = req.respond(tiny_http::Response::from_string(body.to_string()).with_status_code(status)) {
                            eprintln!("send delay response: {e}");
                        }
                    });
                    continue;
                }
                let (status, body) = if authorized {
                    match ctl.request(&mut req) {
                        Ok(response) => response,
                        Err(e) => (400, json!({"message":format!("{e:#}")})),
                    }
                } else {
                    (401, json!({"message":"unauthorized"}))
                };
                req.respond(
                    tiny_http::Response::from_string(body.to_string()).with_status_code(status),
                )?;
            }
            Ok(())
        });
        self.kernel = Some(Kernel {
            state,
            controller: Controller { port, secret },
            mixed,
            rt,
            worker,
            server,
            control: Some(control),
            _guard: guard,
        });
        Ok(())
    }
    fn status(&mut self) -> Result<PlaneStatus> {
        if let Some(k) = &self.kernel {
            ensure!(!k.worker.is_finished(), "native engine stopped");
            return Ok(PlaneStatus {
                connected: true,
                mixed_port: k.mixed,
                controller_port: k.controller.port,
                ..Default::default()
            });
        }
        Ok(Default::default())
    }
    fn disconnect(&mut self) -> Result<()> {
        drop(self.kernel.take());
        Ok(())
    }
    fn sample_connections(&self, record: &mut dyn FnMut(&Value) -> Result<()>) -> Result<()> {
        self.kernel.as_ref().context("disconnected")?.state.connections(Some(record))?;
        Ok(())
    }
    fn controller(&self) -> Result<&Controller> {
        Ok(&self.kernel.as_ref().context("disconnected")?.controller)
    }
    fn probe_job(&self, nodes: Vec<Value>, url: String) -> Result<smartvpn_runtime::ProbeJob> {
        Ok(Box::new(move || {
            let router = probe_router(&nodes)?;
            let n = nodes.last().context("empty probe")?["name"]
                .as_str()
                .context("missing name")?;
            let pair = runtime()?.block_on(smartvpn_engine::probe_latency_pair(
                router.outbounds.get(n).context("unknown probe node")?,
                &url,
                5000,
            ))?;
            Ok(pair)
        }))
    }
    fn node_report_job(&self, nodes: Vec<Value>, report: smartvpn_runtime::NodeReport) -> Result<smartvpn_runtime::SpeedJob> {
        Ok(Box::new(move || {
            let name = nodes.last().context("empty probe")?["name"].as_str().context("missing name")?;
            runtime()?.block_on(async {
                let router = probe_router(&nodes)?;
                let node = router.outbounds.get(name).context("unknown probe node")?;
                use smartvpn_engine::protocol::{capabilities, platforms};
                Ok(match report {
                    smartvpn_runtime::NodeReport::Capabilities => capabilities::measure(node.as_ref()).await,
                    smartvpn_runtime::NodeReport::Platforms => platforms::measure(node.as_ref()).await,
                })
            })
        }))
    }
    fn ip_job(&self, nodes: Vec<Value>) -> Result<smartvpn_runtime::SpeedJob> {
        let entry = nodes.last().and_then(|n|n["server"].as_str()).context("missing server")?.to_owned();
        Ok(Box::new(move || with_mixed(&nodes, |port| smartvpn_runtime::node_ip_report(port, &entry))))
    }
    fn speed_job(&self, nodes: Vec<Value>, mb: u64) -> Result<smartvpn_runtime::SpeedJob> {
        let dir = self.dir.clone();
        Ok(Box::new(move || {
            with_mixed(&nodes, |p| smartvpn_runtime::download_speed(&dir, p, mb))
        }))
    }
    fn region(&self, nodes: Vec<Value>) -> Result<Value> {
        with_mixed(&nodes, |p| smartvpn_runtime::region(p, &self.dir))
    }
}
pub fn run() -> Result<()> {
    let dir = match std::env::var_os("SMARTVPN_DATA_DIR") {
        Some(p) => p.into(),
        None => std::env::current_exe()?.with_file_name("SmartVPN-data"),
    };
    let runtime = Runtime::start(
        Arc::new(Mutex::new(Windows {
            dir: dir.clone(),
            kernel: None,
        })),
        &dir,
    )?;
    println!("{}", serde_json::to_string(&runtime.bootstrap)?);
    io::stdout().flush()?;
    runtime.wait()
}
