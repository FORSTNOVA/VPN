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
    tun::{wintun_win::WintunDevice, Incident, TunStack, TunnelHealth},
};
use smartvpn_runtime::{
    config::{probe_config, Connect},
    Controller, PlaneStatus, Runtime, TunnelDataPlane,
};
use std::{
    collections::HashMap,
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{atomic::Ordering, Arc, Mutex, RwLock},
    thread,
};
use tokio::runtime::Runtime as Tokio;

#[path = "../../smartvpn-win-service/src/dns_guard.rs"]
mod dns_guard;
#[path = "uplink.rs"]
mod uplink;
type Dialer = Arc<dyn OutboundDialer>;
struct Selection {
    members: RwLock<HashMap<String, Dialer>>,
    active: RwLock<String>,
}
impl Selection {
    fn current(&self) -> Dialer {
        let members = self.members.read().unwrap();
        members[&*self.active.read().unwrap()].clone()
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
    rt: Option<Tokio>,
    worker: tokio::task::JoinHandle<io::Result<()>>,
    server: Arc<tiny_http::Server>,
    control: Option<thread::JoinHandle<Result<()>>>,
    _guard: Option<dns_guard::DnsGuard>,
    _lan_firewall: Option<LanFirewallGuard>,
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
        let rt = self.rt.take().expect("Kernel owns its runtime until drop");
        let _cancelled = rt.block_on(&mut self.worker);
        // Detached connection tasks can still dial after the listener is aborted.
        drop(rt);
        smartvpn_engine::dialer::set_windows_egress(0);
        smartvpn_engine::dialer::clear_windows_bypass_routes();
    }
}
struct Windows {
    health: TunnelHealth,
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
        rules.splice(
            end..end,
            smartvpn_engine::domestic::direct_rules().map(Value::String),
        );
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
fn mixed_bind_addr(allow_lan: bool, port: u16) -> SocketAddr {
    let ip = if allow_lan { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST };
    (ip, port).into()
}

const LAN_RULE: &str = "SmartVPN-LAN-Proxy";

fn remove_lan_rule_script() -> String {
    format!("Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -eq '{LAN_RULE}' | Remove-NetFirewallRule")
}

fn install_lan_rule_script(program: &str, port: u16) -> String {
    // A literal here-string preserves apostrophes, dollar signs and backticks in the path.
    format!(
        "$program = @'\n{program}\n'@\n{}\nNew-NetFirewallRule -PolicyStore PersistentStore -Name '{LAN_RULE}' -DisplayName '{LAN_RULE}' -Direction Inbound -Action Allow -Protocol TCP -LocalPort {port} -Program $program -Profile Any | Out-Null",
        remove_lan_rule_script()
    )
}

struct LanFirewallGuard;

impl LanFirewallGuard {
    fn install(port: u16) -> Result<Self> {
        let exe = std::env::current_exe()?;
        let program = exe.to_str().context("invalid Unicode in executable path")?;
        ps(&install_lan_rule_script(program, port)).context("install SmartVPN LAN firewall rule")?;
        Ok(Self)
    }
}

impl Drop for LanFirewallGuard {
    fn drop(&mut self) {
        if let Err(err) = ps(&remove_lan_rule_script()) {
            eprintln!("remove SmartVPN LAN firewall rule: {err:#}");
        }
    }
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
// Entries from the live main graph shadow their startup descriptions and probe paths.
struct MainProfile {
    cfg: Value,
    router: Arc<Router>,
}

fn proxy_rows(cfg: &Value) -> impl Iterator<Item = &Value> {
    cfg["proxies"].as_array().unwrap().iter().chain(cfg["proxy-groups"].as_array().unwrap())
}

struct Control {
    session_id: String,
    retired_bytes: Mutex<(u64, u64)>,
    cfg: Value,
    main: RwLock<Option<MainProfile>>,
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
        let dialer = self.probe_dialer(&name)?;
        let (first, unified) = smartvpn_engine::probe_latency_pair(&dialer, dest, timeout).await?;
        Ok(json!({"delay":unified,"overall":first}))
    }
    fn probe_dialer(&self, name: &str) -> Result<Dialer> {
        let main = self.main.read().unwrap();
        let members = self.selection.members.read().unwrap();
        members.get(name)
            .or_else(|| main.as_ref().and_then(|m| m.router.outbounds.get(name)))
            .or_else(|| self.router.outbounds.get(name))
            .cloned().with_context(|| format!("unknown probe node {name}"))
    }

    fn swap_main_outbound(&self, active: &str, nodes: &[Value]) -> Result<()> {
        let mut cfg = json!({"mixed-port":0,"proxies":[],"proxy-groups":[],"rules":[format!("MATCH,{active}")]});
        smartvpn_runtime::install_chain_members(&mut cfg, nodes);
        let router = build_router_from_clash_yaml(&cfg.to_string(), None)?.router;
        // Dependencies belong to the chain. Only top-level exits may be selected directly.
        let mut dependencies = std::collections::HashSet::new();
        for node in nodes {
            if let Some(parent) = node["dialer-proxy"].as_str() {
                dependencies.insert(parent);
            }
            if let Some(children) = node["proxies"].as_array() {
                for child in children {
                    dependencies.insert(child.as_str().context("invalid chain group member")?);
                }
            }
        }
        for dependency in &dependencies {
            ensure!(router.outbounds.contains_key(*dependency), "unknown outbound dependency {dependency}");
        }
        let mut members = HashMap::new();
        let mut choices = Vec::new();
        for node in nodes {
            let name = node["name"].as_str().context("missing outbound name")?;
            let dialer = router.outbounds.get(name).with_context(|| format!("unsupported outbound {name}"))?;
            if !dependencies.contains(name) {
                choices.push(name);
                members.insert(name.to_owned(), dialer.clone());
            }
        }
        ensure!(members.contains_key(active), "unknown selectable exit {active}");
        cfg["proxy-groups"].as_array_mut().unwrap().push(json!({"name":"SmartVPN","type":"select","proxies":choices}));

        // All readers use the same lock order: profile, members, active.
        let mut main = self.main.write().unwrap();
        let mut loaded = self.selection.members.write().unwrap();
        let mut current = self.selection.active.write().unwrap();
        *loaded = members;
        *current = active.to_owned();
        *main = Some(MainProfile { cfg, router });
        Ok(())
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
        let mut doc = json!({"uploadTotal":up, "downloadTotal":down});
        doc["connections"] = Value::Array(rows);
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
            let main = self.main.read().unwrap();
            for row in proxy_rows(&self.cfg).chain(main.iter().flat_map(|m| proxy_rows(&m.cfg))) {
                let name = row["name"].as_str().context("missing proxy name")?;
                records.insert(name.to_owned(), self.describe_row(row));
            }
            for name in ["DIRECT", "REJECT"] {
                records.insert(name.to_owned(), json!({"name":name,"type":name}));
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
            let members = self.selection.members.read().unwrap();
            if !members.contains_key(n) {
                return Ok((404, json!({"code":"member_not_loaded","message":format!("unknown selectable node {n}")})));
            }
            *self.selection.active.write().unwrap() = n.into();
            return Ok((202, json!({"message":format!("selected proxy {n} for SmartVPN")})));
        }
        Ok((200, self.describe(&name)?))
    }
    fn describe(&self, name: &str) -> Result<Value> {
        let main = self.main.read().unwrap();
        if let Some(row) = main.iter().flat_map(|m| proxy_rows(&m.cfg)).chain(proxy_rows(&self.cfg))
            .find(|row| row["name"] == name)
        {
            return Ok(self.describe_row(row));
        }
        ensure!(matches!(name, "DIRECT" | "REJECT"), "unknown node {name}");
        Ok(json!({"name":name,"type":name}))
    }

    fn describe_row(&self, row: &Value) -> Value {
        let mut desc = json!({"name":row["name"],"type":row["type"]});
        if let Some(choices) = row["proxies"].as_array() {
            desc["all"] = json!(choices);
            desc["now"] = if row["name"] == "SmartVPN" {
                json!(*self.selection.active.read().unwrap())
            } else {
                row["proxies"][0].clone()
            };
        }
        desc
    }
}
impl Windows {
    fn reap_stopped(&mut self) {
        if self.kernel.as_ref().is_some_and(|kernel| kernel.worker.is_finished()) {
            if !self.health.failed() {
                self.health.note(Incident::Exhausted, None, 0);
            }
            // Release controller, routes and guards exactly once. The outer
            // authenticated API remains alive for status and manual reconnect.
            drop(self.kernel.take());
            // The worker may have reported its last error before it finished.
            // Wake state watchers again now that the session is disconnected.
            smartvpn_engine::adaptive::changed();
        }
    }
}
impl TunnelDataPlane for Windows {
    fn tunnel_health(&self) -> Option<&TunnelHealth> {
        Some(&self.health)
    }
    fn adaptive_router(&self) -> Option<(&Arc<Router>, &tokio::runtime::Handle)> {
        self.kernel.as_ref().map(|k| (&k.state.router, &k.state.rt))
    }
    fn swap_main_outbound(&mut self, active: &str, nodes: &[Value]) -> Result<bool> {
        let Some(kernel) = &self.kernel else { return Ok(false) };
        kernel.state.swap_main_outbound(active, nodes)?;
        Ok(true)
    }

    fn warp_path(&self, existing: Option<&Value>) -> Result<smartvpn_engine::warp::LivePath> {
        let kernel = self.kernel.as_ref().context("请先连接代理节点")?;
        let main = kernel.state.main.read().unwrap();
        let router = main.as_ref().map_or(&kernel.state.router, |m| &m.router);
        let active = kernel.state.selection.active.read().unwrap();
        let path = match kernel.state.router.adaptive.warp_path(existing) {
            Some(result) => result?,
            None => router.warp_underlay(&active, existing)?,
        };
        Ok(smartvpn_engine::warp::LivePath { runtime: kernel.state.rt.clone(), path })
    }
    fn connect(&mut self, body: &[u8], stored: &[Value]) -> Result<()> {
        self.reap_stopped();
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
            members: RwLock::new(members),
            active: RwLock::new(active),
        });
        r.outbounds.insert("SmartVPN".into(), selection.clone());
        r.install_optimizer();
        if req.strict_start {
            r.adaptive.guard_startup();
        }
        r.traffic.enable();
        let rt = runtime()?;
        let mixed = req.config.mixed_port.get();
        let listener = rt.block_on(MixedServer::bind(
            mixed_bind_addr(req.config.allow_lan, mixed),
            router.clone(),
        ))?;
        let port = req.config.controller_port.get();
        let server = Arc::new(
            tiny_http::Server::http((Ipv4Addr::LOCALHOST, port))
                .map_err(|e| anyhow::anyhow!("{e}"))?,
        );
        let session_id = smartvpn_runtime::token()?;
        let egress = match std::env::var("SMARTVPN_WINDOWS_EGRESS_INDEX") {
            Ok(raw) => raw
                .trim()
                .parse::<u32>()
                .with_context(|| format!("invalid SMARTVPN_WINDOWS_EGRESS_INDEX: {raw}"))?,
            Err(std::env::VarError::NotPresent) => 0,
            Err(e) => return Err(e).context("reading SMARTVPN_WINDOWS_EGRESS_INDEX"),
        };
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
            let (uplink, tunnel) = setup
                .split_once(',')
                .context("invalid Windows interface indices")?;
            let physical = uplink.parse::<u32>().context("invalid uplink index from tun.ps1")?;
            let index = tunnel.parse::<u32>().context("invalid TUN index from tun.ps1")?;
            ensure!(
                physical != 0 && index != 0 && physical != index,
                "invalid Windows TUN setup: uplink index {physical}, SmartVPN index {index}"
            );
            ensure!(
                egress != index,
                "SMARTVPN_WINDOWS_EGRESS_INDEX points to SmartVPN ({index})"
            );
            guard = Some(if req.config.prevent_dns_leaks {
                dns_guard::DnsGuard::install(index)?
            } else {
                dns_guard::DnsGuard::install_nrpt_only()?
            });
            Some(dev)
        } else {
            None
        };
        let lan_firewall = if req.config.allow_lan && smartvpn_runtime::windows_is_elevated() {
            Some(LanFirewallGuard::install(mixed)?)
        } else {
            None
        };
        smartvpn_engine::dialer::set_windows_egress(egress);
        uplink::watch(&rt, &router);
        rt.spawn(
            self.health
                .clone()
                .sample_until_drop(Arc::downgrade(&router)),
        );
        let traffic_router = router.clone();
        let health = self.health.clone();
        let worker = if let Some(dev) = device {
            // The listener and TUN have independent lifetimes inside this kernel's
            // runtime. Dropping the kernel shuts down both, including any retry.
            rt.spawn(listener.serve_monitored(health.clone()));
            rt.spawn(TunStack::new(traffic_router, None).with_health(health).run_supervised(dev))
        } else {
            health.note(Incident::TunnelStarted, None, 0);
            rt.spawn(listener.serve_monitored(health))
        };
        let ctl = Arc::new(Control {
            session_id,
            retired_bytes: Mutex::default(),
            cfg,
            main: RwLock::new(None),
            router,
            selection,
            rt: rt.handle().clone(),
        });
        let state = ctl.clone();
        let api = server.clone();
        let bearer = format!("Bearer {secret}");
        let control_health = self.health.clone();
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
                if let Err(e) = req.respond(
                    tiny_http::Response::from_string(body.to_string()).with_status_code(status),
                ) {
                    control_health.note(Incident::ControllerError, e.raw_os_error(), 0);
                }
            }
            Ok(())
        });
        self.kernel = Some(Kernel {
            state,
            controller: Controller { port, secret },
            mixed,
            rt: Some(rt),
            worker,
            server,
            control: Some(control),
            _guard: guard,
            _lan_firewall: lan_firewall,
        });
        Ok(())
    }
    fn status(&mut self) -> Result<PlaneStatus> {
        self.reap_stopped();
        if let Some(k) = &self.kernel {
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
        if let Some(kernel) = self.kernel.take() {
            drop(kernel);
            self.health.note(Incident::Stopped, None, 0);
        }
        Ok(())
    }
    fn traffic_totals(&self) -> Result<(u64, u64, usize)> {
        Ok(self
            .kernel
            .as_ref()
            .context("disconnected")?
            .state
            .router
            .traffic
            .totals())
    }
    fn connections(&self) -> Result<Value> {
        self.kernel
            .as_ref()
            .context("disconnected")?
            .state
            .connections(None)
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
    std::fs::create_dir_all(&dir)?;
    let health = TunnelHealth::persistent(&dir, smartvpn_runtime::VERSION);
    let runtime = Runtime::start(
        Arc::new(Mutex::new(Windows {
            health: health.clone(),
            dir: dir.clone(),
            kernel: None,
        })),
        &dir,
    )?;
    println!("{}", serde_json::to_string(&runtime.bootstrap)?);
    io::stdout().flush()?;
    let result = runtime.wait();
    if result.is_err() {
        health.note(Incident::ServiceFailed, None, 0);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_listener_exposes_only_the_selected_ipv4_scope() {
        assert_eq!(mixed_bind_addr(false, 7890), SocketAddr::from(([127, 0, 0, 1], 7890)));
        assert_eq!(mixed_bind_addr(true, 7890), SocketAddr::from(([0, 0, 0, 0], 7890)));
    }

    #[test]
    fn firewall_script_replaces_the_named_rule_and_quotes_the_program_literally() -> Result<()> {
        let program = r"C:\Smart VPN\O'Brien’s $test`dir\proxy.exe";
        let mock = r#"
            [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
            function Get-NetFirewallRule($PolicyStore) {
                [pscustomobject]@{ Name = 'Other' }
                [pscustomobject]@{ Name = 'SmartVPN-LAN-Proxy' }
            }
            function Remove-NetFirewallRule { process { 'remove ' + $_.Name } }
            function New-NetFirewallRule($PolicyStore,$Name,$DisplayName,$Direction,$Action,$Protocol,$LocalPort,$Program,$Profile) {
                $script:created = @($PolicyStore,$Name,$DisplayName,$Direction,$Action,$Protocol,$LocalPort,$Program,$Profile) -join '|'
            }
        "#;
        let install = install_lan_rule_script(program, 17890);
        let output = ps(&format!("{mock}\n{install}\n$created\n{}", remove_lan_rule_script()))?;
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(lines, [
            "remove SmartVPN-LAN-Proxy",
            &format!("PersistentStore|SmartVPN-LAN-Proxy|SmartVPN-LAN-Proxy|Inbound|Allow|TCP|17890|{program}|Any"),
            "remove SmartVPN-LAN-Proxy",
        ]);
        Ok(())
    }

    #[test]
    fn swaps_live_selector_and_controller_view_together() -> Result<()> {
        let socks = |name: &str| json!({"name":name,"type":"socks5","server":"127.0.0.1","port":1080});
        let single = socks("single");
        let cfg = json!({"mixed-port":0,"proxies":[single],"proxy-groups":[
            {"name":"SmartVPN","type":"select","proxies":["single"]}],"rules":["MATCH,SmartVPN"]});
        let mut router = build_router_from_clash_yaml(&cfg.to_string(), None)?.router;
        let initial = router.outbounds["single"].clone();
        let selection = Arc::new(Selection {
            members: RwLock::new(HashMap::from([("single".into(), initial.clone())])),
            active: RwLock::new("single".into()),
        });
        Arc::get_mut(&mut router).unwrap().outbounds.insert("SmartVPN".into(), selection.clone());
        let rt = runtime()?;
        let control = Control {
            session_id: String::new(), retired_bytes: Mutex::default(), cfg,
            main: RwLock::new(None), selection, router, rt: rt.handle().clone(),
        };
        assert!(Arc::ptr_eq(&control.selection.current(), &initial));
        let group = json!({"name":"first","type":"ordered-failover","proxies":["entry","backup"],
            "url":"https://example.org/","hop-timeout":6});
        let mut exit = socks("single");
        exit["dialer-proxy"] = json!("first");
        let start = std::time::Instant::now();
        control.swap_main_outbound("single", &[socks("entry"), socks("backup"), group, exit])?;
        let to_chain = start.elapsed();
        let chain = control.selection.current();
        assert!(!Arc::ptr_eq(&chain, &initial));
        assert!(Arc::ptr_eq(&chain, &control.probe_dialer("single")?));
        assert_eq!(control.describe("SmartVPN")?, json!({"name":"SmartVPN","type":"select","all":["single"],"now":"single"}));
        assert_eq!(control.describe("first")?["all"], json!(["entry","backup"]));
        assert!(!control.selection.members.read().unwrap().contains_key("entry"));
        assert!(control.swap_main_outbound("missing", std::slice::from_ref(&single)).is_err());
        assert!(Arc::ptr_eq(&chain, &control.selection.current()));

        let start = std::time::Instant::now();
        control.swap_main_outbound("other", &[single, socks("other")])?;
        let to_single = start.elapsed();
        assert_eq!(control.describe("SmartVPN")?, json!({"name":"SmartVPN","type":"select","all":["single","other"],"now":"other"}));
        assert!(Arc::ptr_eq(&control.probe_dialer("other")?, &control.selection.current()));
        assert!(!Arc::ptr_eq(&chain, &control.probe_dialer("single")?));
        assert!(control.describe("first").is_err());
        assert!(control.probe_dialer("entry").is_err());
        eprintln!("local in-memory swap to chain {to_chain:?}, to single {to_single:?}");
        Ok(())
    }
}
