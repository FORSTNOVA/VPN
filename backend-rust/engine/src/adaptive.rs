//! Session-scoped route selection. Only new connections consult the active dialer.
//! A monitor owns no tunnel resources and never holds a control-plane lock over I/O.
use crate::{
    dialer::{
        BoxFuture, BoxedStream, ChainFault, ChainIssue, ConnectFailure, OutboundDialer,
        OutboundUdpDialer, TargetAddr, UdpPacketSocket,
    },
    hop_trace::{explicit_router, resolve_path},
    router::Router,
};
use futures_util::{stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::{runtime::Handle, sync::Notify, time::timeout};
use tokio_util::task::AbortOnDropHandle;
pub type RuntimeHandle = Handle;
#[path = "route_quality.rs"]
mod quality;
mod datagrams;
pub(crate) use datagrams::Flow as UdpFlow;
pub use quality::Tuning;
use quality::{verified_ip, Dials, ExitGuard};

// A revision is deliberately content-free. Only authenticated local clients can
// wait for it; the normal state endpoint remains the single source of truth.
static REVISION: std::sync::LazyLock<tokio::sync::watch::Sender<u64>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::channel(1).0);
pub fn changed() {
    REVISION.send_modify(|n| *n = n.wrapping_add(1));
}
pub fn revision() -> u64 {
    *REVISION.borrow()
}
pub fn subscribe() -> tokio::sync::watch::Receiver<u64> {
    REVISION.subscribe()
}
pub async fn wait_for_change(previous: u64) -> u64 {
    let mut rx = REVISION.subscribe();
    if *rx.borrow_and_update() == previous {
        let _ = timeout(Duration::from_secs(60), rx.changed()).await;
    }
    revision()
}
type Dialer = Arc<dyn OutboundDialer>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    #[default]
    Manual,
    Auto,
    Fallback,
    Fixed,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Strategy {
    Economy,
    Latency,
    Speed,
    #[default]
    Stability,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Energy {
    Saver,
    #[default]
    Balanced,
    Performance,
}

impl Energy {
    /// UI rate reads use live counters. Background history checkpoints can be batched.
    pub fn history_interval(self) -> Duration {
        Duration::from_secs(match self {
            Self::Saver => 15,
            Self::Balanced => 5,
            Self::Performance => 2,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub mode: Mode,
    pub strategy: Strategy,
    pub energy: Energy,
    pub hedge_ms: u64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::Manual,
            strategy: Strategy::Stability,
            energy: Energy::Balanced,
            hedge_ms: 500,
        }
    }
}
impl Policy {
    pub fn parse(data: Value) -> io::Result<Self> {
        let value: Self = serde_json::from_value(data)?;
        if !(100..=2000).contains(&value.hedge_ms) {
            return Err(io::Error::other("DNS 备用延迟范围为 100–2000 ms"));
        }
        Ok(value)
    }
}

/// Each locked exit has its own verification deadline. An empty locked pool is fail-closed.
pub struct Plan {
    pub policy: Policy,
    pub tuning: Tuning,
    pub health: Value,
    pub catalog: Arc<[Value]>,
    pub hops: Vec<String>,
    pub backups: BTreeMap<String, Vec<String>>,
    pub sessions: HashMap<String, String>,
    pub verified: Option<HashMap<String, i64>>,
    pub locked_country: Option<String>,
    pub path_checks: bool,
    pub history_dir: Option<std::path::PathBuf>,
    /// Android replaces the saved selection without rebuilding the VPN interface.
    pub manual_override: Option<Arc<Router>>,
}

impl Plan {
    fn paths(&self) -> Vec<Vec<String>> {
        let mut paths = Vec::new();
        let Some(exit) = self.hops.last() else {
            return paths;
        };
        if self.hops.len() == 1 {
            paths.push(self.hops.clone());
            if self.policy.mode != Mode::Fixed {
                paths.extend(
                    self.catalog
                        .iter()
                        .filter_map(|p| p["name"].as_str())
                        .filter(|name| *name != exit)
                        .map(|name| vec![name.to_owned()]),
                );
            }
        } else {
            // Bounded breadth-first expansion: try single-hop substitutions before combinations.
            paths.push(self.hops.clone());
            for depth in 0..self.hops.len() {
                let mut next = Vec::new();
                for path in paths.iter().filter(|path| {
                    path.iter().zip(&self.hops).filter(|(a, b)| a != b).count() == depth
                }) {
                    for (i, primary) in self.hops.iter().enumerate() {
                        if path[i] != *primary
                            || (i + 1 == path.len() && self.policy.mode == Mode::Fixed)
                        {
                            continue;
                        }
                        for other in self.backups.get(primary).into_iter().flatten() {
                            if path.contains(other) {
                                continue;
                            }
                            let mut alt = path.clone();
                            alt[i] = other.clone();
                            if !next.contains(&alt) {
                                next.push(alt);
                            }
                            if next.len() + paths.len() >= 64 {
                                break;
                            }
                        }
                        if next.len() + paths.len() >= 64 {
                            break;
                        }
                    }
                    if next.len() + paths.len() >= 64 {
                        break;
                    }
                }
                if next.is_empty() {
                    break;
                }
                paths.extend(next);
                if paths.len() >= 64 {
                    break;
                }
            }
        }
        let now = chrono::Utc::now().timestamp();
        paths.retain(|p| self.valid(p, now));
        paths
    }
    fn valid(&self, path: &[String], now: i64) -> bool {
        self.verified.as_ref().is_none_or(|pool| {
            path.last()
                .and_then(|n| pool.get(n))
                .is_some_and(|until| *until > now)
        })
    }
    fn circuit(&self, path: &[String]) -> io::Result<Circuit> {
        let (last, prefix) = path
            .split_last()
            .ok_or_else(|| io::Error::other("空代理链"))?;
        let (router, name) =
            explicit_router(resolve_path(&self.catalog, prefix, last)?, &self.sessions)?;
        Ok(Circuit { router, name })
    }
    fn build(&self, path: &[String]) -> io::Result<Dialer> {
        Ok(self.circuit(path)?.dialer())
    }
    fn target(&self, path: &[String]) -> &'static str {
        self.catalog
            .iter()
            .find(|p| p["name"] == path.last().unwrap().as_str())
            .map(crate::default_latency_target)
            .unwrap_or(crate::DEFAULT_LATENCY_URL)
    }
    fn param(&self, key: &str, default: u64) -> u64 {
        self.health[key].as_u64().unwrap_or(default).clamp(1, 86400)
    }
    fn timeout_ms(&self) -> u64 {
        self.param("connectTimeoutMs", 3000).clamp(500, 15000)
    }
    fn interval(&self, rounds: u32, failed: bool) -> Duration {
        let base = self.param("patrolIntervalSec", 60).clamp(10, 3600);
        let seconds = if failed {
            5
        } else {
            match self.policy.energy {
                Energy::Saver => base * if rounds >= 3 { 6 } else { 3 },
                Energy::Balanced => base * if rounds >= 5 { 2 } else { 1 },
                Energy::Performance => (base / 2).max(10),
            }
        };
        Duration::from_secs(seconds.min(3600))
    }
}

#[derive(Default, Clone)]
struct Stats {
    rate: f64,
    dials: Dials,
    good: u64,
    bad: u64,
    misses: u16, // one bit per recent observation, newest in bit 0
    consecutive: u64,
    recovered: u64,
    latency: f64,
    jitter: f64,
    kbps: Option<f64>,
    periods: Periods,
    last_speed: Option<Instant>,
    blocked: Option<Instant>,
}
// Persist hashed path identities, bounded success counts and mean latency per time slot. No subscription
// URLs, domains, credentials, or exit addresses go into this optional performance cache.
type Periods = [(u32, u32, u32); 4];
#[derive(Default)]
struct History {
    file: Option<std::path::PathBuf>,
    keys: Vec<String>,
    saved: Option<Instant>,
}
impl History {
    fn load(plan: &Plan, paths: &[Vec<String>], stats: &mut [Stats], network: &str) -> Self {
        use sha2::{Digest, Sha256};
        let Some(dir) = &plan.history_dir else {
            return Self::default();
        };
        let file = dir.join(match network {
            "wifi" => "adaptive-history-wifi.json",
            "cellular" => "adaptive-history-cellular.json",
            "ethernet" => "adaptive-history-ethernet.json",
            _ => "adaptive-history-unknown.json",
        });
        let rows: HashMap<String, Periods> = std::fs::metadata(&file)
            .ok()
            .filter(|m| {
                m.len() < 1024 * 1024
                    && m.modified()
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|d| d < Duration::from_secs(7 * 86400))
            })
            .and_then(|_| std::fs::read(&file).ok())
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default();
        let ids: HashMap<_, _> = plan
            .catalog
            .iter()
            .filter_map(|node| Some((node["name"].as_str()?, Sha256::digest(node.to_string()))))
            .collect();
        let keys = paths
            .iter()
            .zip(stats)
            .map(|(path, s)| {
                let mut id = Sha256::new();
                for name in path {
                    if let Some(digest) = ids.get(name.as_str()) {
                        id.update(digest);
                    }
                }
                let key = format!("{:x}", id.finalize());
                if let Some(p) = rows.get(&key) {
                    s.periods =
                        p.map(|(w, n, ms)| (w.min(n).min(1024), n.min(1024), ms.min(60000)));
                }
                key
            })
            .collect();
        Self {
            file: Some(file),
            keys,
            saved: None,
        }
    }
    fn save(&mut self, stats: &[Stats], switched: bool) {
        let Some(file) = self.file.clone() else {
            return;
        };
        if self
            .saved
            .is_some_and(|at| at.elapsed() < Duration::from_secs(if switched { 30 } else { 300 }))
        {
            return;
        }
        self.saved = Some(Instant::now());
        let rows: BTreeMap<_, _> = self
            .keys
            .iter()
            .cloned()
            .zip(stats.iter().map(|s| s.periods))
            .filter(|(_, p)| p.iter().any(|(_, n, _)| *n > 0))
            .take(4096)
            .collect();
        tokio::task::spawn_blocking(move || {
            let tmp = file.with_extension(format!("{}.tmp", rand::random::<u64>()));
            if let Ok(data) = serde_json::to_vec(&rows) {
                if std::fs::write(&tmp, data)
                    .and_then(|_| std::fs::rename(&tmp, file))
                    .is_err()
                {
                    let _ = std::fs::remove_file(tmp);
                }
            }
        });
    }
}

fn period() -> usize {
    use chrono::Timelike;
    chrono::Local::now().hour() as usize / 6
}
impl Stats {
    fn cool_down(&mut self, plan: &Plan) {
        self.blocked = Some(Instant::now() + Duration::from_secs(plan.param("cooldownSec", 60)));
        self.recovered = 0;
    }
    fn observe(&mut self, ms: Option<u64>, speed: Option<f64>, slot: usize) {
        self.misses = (self.misses << 1) | u16::from(ms.is_none());
        if self.periods[slot].1 >= 256 {
            self.periods[slot].0 /= 2;
            self.periods[slot].1 /= 2;
        }
        self.periods[slot].1 += 1;
        if let Some(ms) = ms {
            let ms = ms.max(1) as f64;
            let (wins, _, mean) = &mut self.periods[slot];
            *mean = (*mean * (*wins).min(15) + ms.min(60000.) as u32) / ((*wins).min(15) + 1);
            *wins += 1;
            if self.good == 0 {
                self.latency = ms
            } else {
                self.jitter = 0.7 * self.jitter + 0.3 * (self.latency - ms).abs();
                self.latency = 0.6 * self.latency + 0.4 * ms;
            }
            if let Some(speed) = speed {
                self.kbps = Some(speed);
            }
            self.good += 1;
            self.recovered += 1;
            self.consecutive = 0;
        } else {
            self.bad += 1;
            self.consecutive += 1;
            self.recovered = 0;
        }
    }
    fn recent_count(&self) -> u32 {
        (self.good + self.bad).min(u16::BITS as u64) as u32
    }

    fn recent_failures(&self) -> u32 {
        self.misses.count_ones()
    }

    fn loss(&self) -> f64 {
        self.recent_failures() as f64 / self.recent_count().max(1) as f64
    }

    // Compare whole paths in milliseconds. One isolated failure ages out after
    // 16 observations, while the local time slot remains a small prior. No
    // throughput estimate: stability mode never schedules a download sample.
    fn stability_cost(&self, slot: usize, budget: u64) -> f64 {
        let (wins, total, mean) = self.periods[slot];
        let historic_loss = 1.0 - wins as f64 / total.max(1) as f64;
        let (latency, loss) = if self.recent_count() == 0 {
            (mean as f64, historic_loss)
        } else {
            let recent = if self.good > 0 {
                self.latency
            } else {
                budget as f64
            };
            let delay = if wins == 0 {
                recent
            } else {
                0.8 * recent + 0.2 * mean as f64
            };
            let risk = if total == 0 {
                self.loss()
            } else {
                0.8 * self.loss() + 0.2 * historic_loss
            };
            (delay, risk)
        };
        latency + self.jitter + budget as f64 * loss + self.dials.penalty(budget)
    }

    fn score(&self, strategy: Strategy, slot: usize, budget: u64) -> f64 {
        let weights = match strategy {
            Strategy::Latency => [25., 50., 5., 15., 5.],
            Strategy::Speed => [25., 15., 45., 5., 10.],
            Strategy::Stability | Strategy::Economy => {
                return 100.0 / (1.0 + self.stability_cost(slot, budget) / 1000.0)
            }
        };
        let (wins, total, mean) = self.periods[slot];
        let metrics = [
            (self.good as f64 + 1.) / ((self.good + self.bad) as f64 + 1.),
            200. / (200. + self.latency),
            self.kbps.map_or(0.5, |rate| rate / (rate + 1024.)),
            60. / (60. + self.jitter),
            (wins as f64 + 1.) / (total as f64 + 1.) * (0.7 + 0.3 * 200. / (200. + mean as f64)),
        ];
        (weights
            .into_iter()
            .zip(metrics)
            .map(|(w, m)| w * m)
            .sum::<f64>()
            - self.dials.penalty(budget) / 50.)
            .max(0.)
    }
}

#[derive(Clone)]
struct Circuit {
    router: Arc<Router>,
    name: String,
}

impl Circuit {
    fn dialer(&self) -> Dialer {
        self.router.outbounds[&self.name].clone()
    }
}

struct Maintenance {
    _task: AbortOnDropHandle<()>,
    uplink: Arc<Notify>,
}

#[derive(Default)]
struct State {
    network: &'static str,
    base: Option<Dialer>,
    dials: HashMap<Vec<String>, Dials>,
    datagrams: datagrams::Window,
    path_checks: bool,
    exit: ExitGuard,
    policy: Policy,
    generation: u64,
    active: Option<Circuit>,
    measured_speed: Option<f64>,
    path: Vec<String>,
    configured: Vec<String>,
    until: Option<i64>,
    running: bool,
    status: Value,
    switches: Vec<Value>,
    worker: Option<tokio::task::JoinHandle<()>>,
    maintenance: Option<Maintenance>,
    wake: Arc<Notify>,
    failed_target: Option<String>,
    network_epoch: u64,
    switch_count: u64,
}
#[derive(Default)]
pub struct Optimizer(Mutex<State>);
impl Drop for Optimizer {
    fn drop(&mut self) {
        if let Some(task) = self.0.get_mut().unwrap().worker.take() {
            task.abort();
        }
    }
}

struct Live {
    optimizer: Arc<Optimizer>,
}
impl Live {
    fn current(&self) -> io::Result<Dialer> {
        let state = self.optimizer.0.lock().unwrap();
        state.permit()?;
        Ok(state
            .dialer()
            .expect("live outbound installed without base"))
    }
}
impl OutboundDialer for Live {
    fn chain_fault(&self) -> Option<ChainFault> {
        self.optimizer.0.lock().unwrap().chain_fault()
    }
    fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
        Some(self)
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move { self.current()?.dial_tcp(target).await })
    }
}
impl OutboundUdpDialer for Live {
    fn dial_udp(&self) -> BoxFuture<'_, io::Result<Box<dyn UdpPacketSocket>>> {
        Box::pin(async move {
            self.current()?
                .udp()
                .ok_or_else(|| io::Error::other("当前线路不支持 UDP"))?
                .dial_udp()
                .await
        })
    }
}
impl State {
    fn dialer(&self) -> Option<Dialer> {
        self.active
            .as_ref()
            .map(Circuit::dialer)
            .or_else(|| self.base.clone())
    }
    fn chain_fault(&self) -> Option<ChainFault> {
        self.dialer()?.chain_fault()
    }

    /// Only the active path may renew a transport. Candidates, one-off probes
    /// and replaced paths must never keep reconnecting in the background.
    fn maintain_active(&mut self, rt: &Handle) {
        if self.exit.blocked() {
            self.maintenance = None;
            return;
        }
        let uplink = Arc::new(Notify::new());
        let Some(task) = self.dialer().and_then(|d| d.maintain_chain(uplink.clone())) else {
            self.maintenance = None;
            return;
        };
        let region = self.until.map(|expiry| {
            let remaining = expiry
                .saturating_mul(1000)
                .saturating_sub(chrono::Utc::now().timestamp_millis());
            Duration::from_millis(remaining.max(0) as u64)
        });
        let strict = self.exit.strict.then(|| self.exit.verified_for());
        let valid_for = region.into_iter().chain(strict).min();
        let worker = rt.spawn(async move {
            if let Some(limit) = valid_for {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep(limit) => {}
                    _ = task => {}
                }
            } else {
                task.await;
            }
        });
        self.maintenance = Some(Maintenance {
            _task: AbortOnDropHandle::new(worker),
            uplink,
        });
    }

    fn permit(&self) -> io::Result<()> {
        if self
            .until
            .is_some_and(|t| t <= chrono::Utc::now().timestamp())
        {
            return Err(io::Error::other("地区验证已过期，请重新验证"));
        }
        if self.exit.blocked() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "固定出口尚未通过双源核验，已暂停新的代理连接",
            ));
        }
        Ok(())
    }
}
pub(crate) struct Ticket {
    pub dialer: Dialer,
    generation: u64,
    epoch: u64,
    path: Vec<String>,
}
impl Ticket {
    pub fn label(&self) -> String {
        self.path.join(" → ")
    }
}
impl Optimizer {
    pub fn chain_issue(&self) -> Option<ChainIssue> {
        self.0
            .lock()
            .unwrap()
            .chain_fault()
            .map(|fault| fault.issue)
    }

    /// Freeze the outbound and the accounting path under the same lock.
    pub(crate) fn pin(&self, tag: &str) -> io::Result<Option<Ticket>> {
        Self::pin_state(&self.0.lock().unwrap(), tag)
    }

    pub(crate) fn pin_udp(
        &self,
        tag: &str,
        target: &TargetAddr,
        first: &[u8],
    ) -> io::Result<Option<(Ticket, UdpFlow)>> {
        let mut state = self.0.lock().unwrap();
        let Some(ticket) = Self::pin_state(&state, tag)? else {
            return Ok(None);
        };
        let checks = state.path_checks && ticket.dialer.udp().is_some();
        let flow = state.datagrams.start(checks, &ticket.dialer, target, first);
        Ok(Some((ticket, flow)))
    }

    fn pin_state(s: &State, tag: &str) -> io::Result<Option<Ticket>> {
        if tag != "SmartVPN" {
            return Ok(None);
        }
        s.permit()?;
        let path = if s.path.is_empty() {
            &s.configured
        } else {
            &s.path
        };
        let dialer = s.dialer();
        Ok(dialer.filter(|_| !path.is_empty()).map(|dialer| Ticket {
            dialer,
            generation: s.generation,
            epoch: s.network_epoch,
            path: path.clone(),
        }))
    }
    pub(crate) fn outcome(&self, ticket: &Ticket, result: &io::Result<BoxedStream>) {
        // A policy group may select DIRECT. A closed local application port
        // provides no evidence about the quality of the pinned path.
        if result.as_ref().is_err_and(ConnectFailure::is_local) {
            return;
        }
        let mut s = self.0.lock().unwrap();
        if s.running && ticket.generation == s.generation && ticket.epoch == s.network_epoch {
            s.dials
                .entry(ticket.path.clone())
                .or_default()
                .note(result.is_ok());
        }
    }
    /// The TUN worker may receive traffic before the control plane has loaded
    /// the first plan. A strict profile must be closed even during that gap.
    pub fn guard_startup(&self) {
        let mut s = self.0.lock().unwrap();
        if s.generation == 0 {
            s.exit.strict = true;
            s.exit.enabled = true;
        }
    }
    /// A strict fixed exit must complete its existing two-source check before
    /// the first forwarding probe is allowed to use the live dialer.
    pub async fn wait_for_exit(&self) -> io::Result<()> {
        let mut updates = REVISION.subscribe();
        timeout(Duration::from_secs(12), async {
            loop {
                {
                    let state = self.0.lock().unwrap();
                    if !state.exit.pending() {
                        return state.permit();
                    }
                }
                updates.changed().await.map_err(io::Error::other)?;
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "等待固定出口双源核验超时"))?
    }
    pub fn energy(&self) -> Energy {
        self.0.lock().unwrap().policy.energy
    }
    pub(crate) fn dns_delay(&self) -> Duration {
        Duration::from_millis(self.0.lock().unwrap().policy.hedge_ms)
    }
    pub fn path_failure(&self, url: &str) {
        let mut state = self.0.lock().unwrap();
        if state.running
            && matches!(
                url,
                "https://www.youtube.com/generate_204"
                    | "https://www.google.com/generate_204"
                    | "https://www.gstatic.com/generate_204"
                    | "https://cp.cloudflare.com/generate_204"
            )
        {
            state.failed_target = Some(url.to_owned());
            state.wake.notify_one();
        }
    }
    pub fn wake(&self) {
        self.uplink(None)
    }
    fn uplink(&self, kind: Option<&str>) {
        let mut state = self.0.lock().unwrap();
        if let Some(kind) = kind {
            state.network = match kind {
                "wifi" => "wifi",
                "cellular" => "cellular",
                "ethernet" => "ethernet",
                _ => "unknown",
            };
        }
        state.exit.reset();
        if state.exit.blocked() {
            state.maintenance = None;
        } else if let Some(keeper) = &state.maintenance {
            keeper.uplink.notify_waiters();
        }
        state.dials.clear();
        state.datagrams = datagrams::Window::default();
        state.network_epoch = state.network_epoch.wrapping_add(1);
        state.wake.notify_one();
    }
    pub fn warp_path(
        &self,
        existing: Option<&Value>,
    ) -> Option<io::Result<crate::warp::ProbePath>> {
        let state = self.0.lock().unwrap();
        let current = state.active.as_ref()?;
        Some(current.router.warp_underlay(&current.name, existing))
    }
    pub fn speed_result(&self, before: &Value, report: &Value) {
        let Some(mbps) = report["speed"]["downMbps"]
            .as_f64()
            .filter(|v| v.is_finite() && *v > 0.)
        else {
            return;
        };
        let mut state = self.0.lock().unwrap();
        if !state.running
            || before["active"] != json!(state.path)
            || before["generation"] != state.generation
        {
            return;
        }
        state.measured_speed = Some(mbps * 1_000_000. / 8192.);
    }
    pub fn active_label(&self) -> Option<String> {
        let state = self.0.lock().unwrap();
        (!state.path.is_empty()).then(|| state.path.join(" → "))
    }
    pub(crate) fn telemetry(
        &self,
    ) -> (u64, u64, Option<u64>, bool, Option<u64>, usize, bool, bool) {
        let s = self.0.lock().unwrap();
        let last = &s.status;
        let failed = last["failures"].as_u64().unwrap_or(0) > 0;
        (
            s.network_epoch,
            s.switch_count,
            last["latencyMs"].as_u64().filter(|ms| *ms > 0 && !failed),
            failed,
            last["failedHop"].as_u64(),
            s.path.len(),
            s.exit.drift(),
            last["fallbackTarget"] == true,
        )
    }
    pub fn report(&self) -> Value {
        let state = self.0.lock().unwrap();
        let fault = state.chain_fault();
        json!({"exit":state.exit.report(),"network":state.network,"generation":state.generation,
            "datagrams":state.datagrams.report(), "active":state.path,"monitoring":state.running,"last":state.status,"events":state.switches,
            "chainIssue":fault.map(|f| f.issue.message()),"chainRetrying":fault.is_some_and(|f| f.retrying)})
    }
}

impl Router {
    pub fn install_optimizer(&mut self) {
        if let Some(base) = self.outbounds.get("SmartVPN").cloned() {
            self.adaptive.0.lock().unwrap().base = Some(base);
            let live: Dialer = Arc::new(Live {
                optimizer: self.adaptive.clone(),
            });
            self.outbounds.insert("SmartVPN".into(), live.clone());
            if self.classification_proxy.is_some() {
                self.classification_proxy = Some(live);
            }
        }
    }
    pub fn uplink_changed(&self, kind: &str) {
        self.reset_dns();
        self.adaptive.uplink(Some(kind));
        changed();
    }
    pub fn network_changed(&self) {
        self.reset_dns();
        self.adaptive.wake();
        changed();
    }
    pub fn configure(self: &Arc<Self>, plan: Plan, rt: &Handle) -> io::Result<()> {
        self.configure_with(plan, rt, Plan::target)
    }
    fn configure_with(
        self: &Arc<Self>,
        plan: Plan,
        rt: &Handle,
        target: ProbeTarget,
    ) -> io::Result<()> {
        let manual = plan.policy.mode == Mode::Manual && !plan.path_checks;
        if !plan.valid(&plan.hops, chrono::Utc::now().timestamp()) {
            return Err(io::Error::other("所选出口未通过当前地区验证"));
        }
        let mut paths = if manual { Vec::new() } else { plan.paths() };
        // Tuning a timeout or power preference must not bounce a live connection back
        // to the first catalog entry. Explicit selections and newly locked regions win.
        if !manual {
            let old = self.adaptive.0.lock().unwrap();
            if old.configured == plan.hops
                && (old.policy.mode == plan.policy.mode || plan.policy.mode != Mode::Manual)
            {
                if let Some(i) = paths.iter().position(|p| p == &old.path) {
                    paths.swap(0, i);
                }
            }
        }
        let initial = if manual {
            None
        } else {
            Some(
                plan.circuit(
                    paths
                        .first()
                        .ok_or_else(|| io::Error::other("没有满足地区限制的可用线路"))?,
                )?,
            )
        };
        let mut s = self.adaptive.0.lock().unwrap();
        if let Some(task) = s.worker.take() {
            task.abort();
        }
        let generation = s.generation.wrapping_add(1);
        let mut next = State {
            exit: s
                .exit
                .configured(s.configured.last() == plan.hops.last(), &plan),
            base: s.base.clone(),
            network: s.network,
            generation,
            switch_count: s.switch_count
                + u64::from(!s.configured.is_empty() && s.configured != plan.hops),
            switches: std::mem::take(&mut s.switches),
            configured: plan.hops.clone(),
            path_checks: plan.path_checks,
            policy: plan.policy,
            active: plan.manual_override.clone().map(|router| Circuit {
                router,
                name: "SmartVPN".to_owned(),
            }),
            ..Default::default()
        };
        if let Some(initial) = initial {
            next.path = paths[0].clone();
            next.until = plan
                .verified
                .as_ref()
                .and_then(|v| v.get(next.path.last()?).copied());
            next.active = Some(initial.clone());
            next.running = true;
            next.maintain_active(rt);
            next.worker = Some(rt.spawn(monitor(
                Arc::downgrade(self),
                generation,
                plan,
                paths,
                initial,
                next.wake.clone(),
                target,
            )));
        } else {
            // Manual route checks run on uplink changes. Transport maintenance
            // below only renews a previously authenticated, opted-in session.
            next.until = plan
                .verified
                .as_ref()
                .and_then(|v| v.get(plan.hops.last()?).copied());
            next.maintain_active(rt);
            if next.maintenance.is_none() {
                next.worker = Some(rt.spawn(recover_manual(
                    Arc::downgrade(self),
                    generation,
                    plan,
                    next.wake.clone(),
                )));
            }
        }
        *s = next;
        self.reset_dns();
        changed();
        Ok(())
    }
}

async fn recover_manual(router: Weak<Router>, generation: u64, plan: Plan, wake: Arc<Notify>) {
    loop {
        wake.notified().await;
        let Some(active) = router
            .upgrade()
            .and_then(|r| r.outbounds.get("SmartVPN").cloned())
        else {
            return;
        };
        let Some(exit) = plan.hops.last() else {
            continue;
        };
        let target = plan
            .catalog
            .iter()
            .find(|n| n["name"] == exit.as_str())
            .map(crate::default_latency_target)
            .unwrap_or(crate::DEFAULT_LATENCY_URL);
        let budget = plan.timeout_ms();
        if crate::probe_delay(&active, target, budget).await.is_ok() {
            continue;
        }
        if !plan.valid(&plan.hops, chrono::Utc::now().timestamp()) {
            continue;
        }
        // Re-create stale multiplexed transports only after verifying the new one.
        let Ok(replacement) = plan.circuit(&plan.hops) else {
            continue;
        };
        if crate::probe_delay(&replacement.dialer(), target, budget)
            .await
            .is_err()
        {
            continue;
        }
        let Some(r) = router.upgrade() else { return };
        let mut s = r.adaptive.0.lock().unwrap();
        if s.generation != generation {
            return;
        }
        s.datagrams = datagrams::Window::default();
        s.active = Some(replacement);
        s.maintain_active(&Handle::current());
        r.reset_dns();
        changed();
        if s.maintenance.is_some() {
            return;
        }
    }
}

async fn get(dialer: &Dialer, host: &str, path: &str, limit: usize) -> io::Result<Vec<u8>> {
    use http_body_util::{BodyExt, Empty, Limited};
    let raw = dialer.dial_tcp(&TargetAddr::domain(host, 443)).await?;
    let tls = crate::transport::tls::connect_tls(raw, host, &Default::default()).await?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .map_err(io::Error::other)?;
    let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn));
    let req = http::Request::get(path)
        .header("Host", host)
        .body(Empty::<bytes::Bytes>::new())
        .map_err(io::Error::other)?;
    let res = sender.send_request(req).await.map_err(io::Error::other)?;
    if res.status() != http::StatusCode::OK {
        return Err(io::Error::other("测速请求失败"));
    }
    Ok(Limited::new(res.into_body(), limit)
        .collect()
        .await
        .map_err(|e| io::Error::other(e.to_string()))?
        .to_bytes()
        .to_vec())
}
async fn exit_ip(dialer: &Dialer) -> Option<std::net::IpAddr> {
    let data = timeout(
        Duration::from_secs(5),
        get(dialer, "www.cloudflare.com", "/cdn-cgi/trace", 16384),
    )
    .await
    .ok()?
    .ok()?;
    std::str::from_utf8(&data)
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("ip=")?.parse().ok())
}
async fn speed_sample(dialer: &Dialer) -> Option<f64> {
    let start = Instant::now();
    let data = timeout(
        Duration::from_secs(5),
        get(
            dialer,
            "speed.cloudflare.com",
            "/__down?bytes=131072",
            131072,
        ),
    )
    .await
    .ok()?
    .ok()?;
    (data.len() == 131072).then(|| 128. / start.elapsed().as_secs_f64().max(0.001))
}

// Keep eligibility separate from rank. A failed route can always use a
// currently verified fallback, without waiting for a performance advantage.
fn hold_reason(
    plan: &Plan,
    current: &Stats,
    candidate: &Stats,
    dwell: Duration,
    now: Instant,
) -> Option<&'static str> {
    if candidate.consecutive > 0 || candidate.good == 0 {
        return Some("本轮未通过");
    }
    let recover = plan.param("recoverySuccesses", 3);
    if let Some(until) = candidate.blocked {
        if now < until {
            return Some("冷却中");
        }
        if candidate.recovered < recover {
            return Some("等待连续恢复");
        }
    }
    if current.consecutive >= plan.param("failureThreshold", 2) {
        return None;
    }
    if matches!(plan.policy.mode, Mode::Manual | Mode::Fallback) {
        return Some("仅在故障时切换");
    }
    if current.consecutive > 0 {
        return Some("等待确认当前线路故障");
    }
    if matches!(
        plan.policy.strategy,
        Strategy::Stability | Strategy::Economy
    ) {
        if candidate.recent_failures() >= 2 && candidate.loss() > current.loss() {
            return Some("近期多次失败");
        }
        if candidate.recent_failures() > 0 && candidate.recovered < recover {
            return Some("等待连续恢复");
        }
        if candidate.recovered < 2 {
            return Some("等待第二次成功");
        }
    }
    if dwell < Duration::from_secs(plan.param("minDwellSec", 30)) {
        return Some("尚在最短驻留期");
    }
    None
}

fn improves(plan: &Plan, current: &Stats, candidate: &Stats, slot: usize) -> bool {
    let budget = plan.timeout_ms();
    if matches!(
        plan.policy.strategy,
        Strategy::Stability | Strategy::Economy
    ) {
        let from = current.stability_cost(slot, budget);
        let to = candidate.stability_cost(slot, budget);
        if plan.policy.strategy == Strategy::Economy
            && comparable(candidate, current, slot, budget)
            && candidate.rate < current.rate
            && candidate.rate <= current.rate * 0.90
        {
            return true;
        }
        from - to >= (from * 0.10).max(30.)
    } else {
        let score = |s: &Stats| s.score(plan.policy.strategy, slot, budget);
        score(candidate) > score(current) + 4.
    }
}
fn comparable(a: &Stats, b: &Stats, slot: usize, budget: u64) -> bool {
    let best = b.stability_cost(slot, budget);
    a.loss() <= b.loss() && a.stability_cost(slot, budget) <= best + (best * 0.10).clamp(15., 60.)
}

fn choose(
    plan: &Plan,
    stats: &[Stats],
    active: usize,
    tested: &[usize],
    dwell: Duration,
    slot: usize,
) -> usize {
    let current = &stats[active];
    let now = Instant::now();
    let score = |i: usize| stats[i].score(plan.policy.strategy, slot, plan.timeout_ms());
    let candidates = tested
        .iter()
        .copied()
        .filter(|&i| i != active && hold_reason(plan, current, &stats[i], dwell, now).is_none());
    let best = if plan.policy.mode == Mode::Fallback {
        candidates.min()
    } else {
        let best = candidates
            .clone()
            .max_by(|&a, &b| score(a).total_cmp(&score(b)).then_with(|| b.cmp(&a)));
        if plan.policy.strategy == Strategy::Economy {
            best.and_then(|fast| {
                candidates
                    .filter(|&i| {
                        comparable(&stats[i], &stats[fast], slot, plan.timeout_ms())
                            && (current.consecutive > 0 || improves(plan, current, &stats[i], slot))
                    })
                    .min_by(|&a, &b| {
                        stats[a]
                            .rate
                            .total_cmp(&stats[b].rate)
                            .then_with(|| score(b).total_cmp(&score(a)))
                    })
            })
            .or(best)
        } else {
            best
        }
    };
    let broken = current.consecutive >= plan.param("failureThreshold", 2);
    best.filter(|&i| broken || improves(plan, current, &stats[i], slot))
        .unwrap_or(active)
}

// Verify only paths that passed this round and satisfied the normal switch
// criteria. A failed exit check should not consume an entire patrol interval.
async fn verify_ranked<F, Fut>(
    plan: &Plan,
    stats: &mut [Stats],
    active: usize,
    tested: &[usize],
    dwell: Duration,
    slot: usize,
    mut verify: F,
) -> (usize, &'static str, usize)
where
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = Result<(), &'static str>>,
{
    let limit = if plan.policy.mode == Mode::Fixed {
        3
    } else {
        1
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut reason = "";
    let mut attempts = 0;
    let mut remaining = tested.to_vec();
    while attempts < limit {
        let i = choose(plan, stats, active, &remaining, dwell, slot);
        if i == active || tokio::time::Instant::now() >= deadline {
            break;
        }
        attempts += 1;
        match tokio::time::timeout_at(deadline, verify(i)).await {
            Ok(Ok(())) => {
                return (
                    i,
                    if attempts > 1 {
                        "首选备用未通过核验，已切到同轮通过核验的备用路径"
                    } else {
                        ""
                    },
                    attempts,
                );
            }
            Ok(Err(note)) => reason = note,
            Err(_) => reason = "备用路径核验总耗时超限，保留原路径",
        }
        stats[i].cool_down(plan);
        remaining.retain(|&k| k != i);
    }
    (active, reason, attempts)
}

fn candidate_report(
    plan: &Plan,
    paths: &[Vec<String>],
    stats: &[Stats],
    active: usize,
    tested: &[usize],
    dwell: Duration,
    slot: usize,
) -> Vec<Value> {
    let current = &stats[active];
    let now = Instant::now();
    let mut order = tested.to_vec();
    order.sort_unstable_by_key(|&i| (i != active, i));
    order.into_iter().map(|i| {
        let s = &stats[i];
        let reason = if i == active {
            if s.consecutive == 0 { "当前路径" } else { "当前路径未通过" }
        } else if let Some(reason) = hold_reason(plan, current, s, dwell, now) {
            reason
        } else if improves(plan, current, s, slot) {
            "等待核验"
        } else if s.stability_cost(slot, plan.timeout_ms()) < current.stability_cost(slot, plan.timeout_ms()) {
            "优势未达切换门槛"
        } else {
            "综合耗时较高"
        };
        json!({
            "path": paths[i].join(" → "), "active": i == active,
            "rate":s.rate,"dialSuccesses":s.dials.summary().0,"dialSamples":s.dials.summary().1,"reason":reason, "successes":s.recent_count()-s.recent_failures(), "samples":s.recent_count(),
            "latencyMs":(s.good>0).then(||s.latency.round() as u64),
            "jitterMs":(s.good>0).then(||s.jitter.round() as u64),
            "costMs":(s.consecutive==0 && s.good>0).then(||s.stability_cost(slot,plan.timeout_ms()).round() as u64)
        })
    }).collect()
}

async fn diagnose_prefix(plan: &Plan, path: &[String], budget: u64) -> Option<usize> {
    for end in 1..path.len() {
        let prefix = plan.build(&path[..end]).ok()?;
        if crate::probe_delay(&prefix, crate::CDN_LATENCY_URL, budget)
            .await
            .is_err()
        {
            return Some(end);
        }
    }
    Some(path.len())
}

type ProbeTarget = fn(&Plan, &[String]) -> &'static str;
async fn monitor(
    router: Weak<Router>,
    generation: u64,
    plan: Plan,
    paths: Vec<Vec<String>>,
    initial: Circuit,
    wake: Arc<Notify>,
    target: ProbeTarget,
) {
    let mut stats = vec![Stats::default(); paths.len()];
    let mut active = 0;
    let mut current = initial;
    let mut since = Instant::now();
    let mut cursor = 1;
    let mut stable = 0;
    let require_same_ip = plan.policy.mode == Mode::Fixed;
    let mut speed_window = Instant::now();
    let mut speed_budget = 4;
    let limit = match plan.policy.energy {
        Energy::Saver => 2,
        Energy::Balanced => 4,
        Energy::Performance => 8,
    };
    let budget = plan.timeout_ms();
    let mut last_hop = None;
    let mut special = None;
    let mut network_epoch = 0;
    let Some(mut network) = router
        .upgrade()
        .map(|r| r.adaptive.0.lock().unwrap().network)
    else {
        return;
    };
    let mut history = History::load(&plan, &paths, &mut stats, network);
    let mut last_slot = None;
    loop {
        let now = chrono::Utc::now().timestamp();
        let slot = period();
        let Some(epoch) = router
            .upgrade()
            .map(|r| r.adaptive.0.lock().unwrap().network_epoch)
        else {
            return;
        };
        if network_epoch != epoch {
            network_epoch = epoch;
            // Existing streams keep their old sockets. Fresh probes and dials use the new network.
            if let Ok(fresh) = plan.circuit(&paths[active]) {
                current = fresh;
                if let Some(r) = router.upgrade() {
                    let mut s = r.adaptive.0.lock().unwrap();
                    if s.generation != generation {
                        return;
                    }
                    s.datagrams = datagrams::Window::default();
                    s.active = Some(current.clone());
                    s.maintain_active(&Handle::current());
                    r.reset_dns();
                }
            }
            stable = 0;
            last_slot = None;
            stats.fill(Stats::default());
            let Some(kind) = router
                .upgrade()
                .map(|r| r.adaptive.0.lock().unwrap().network)
            else {
                return;
            };
            network = kind;
            history = History::load(&plan, &paths, &mut stats, network);
        }
        let Some(mut exit) = router.upgrade().map(|r| {
            let s = r.adaptive.0.lock().unwrap();
            for (i, path) in paths.iter().enumerate() {
                stats[i].dials = s.dials.get(path).cloned().unwrap_or_default();
                stats[i].rate = plan.tuning.rate(&path[0]);
            }
            s.exit.clone()
        }) else {
            return;
        };
        if exit.due() {
            let result = verified_ip(&current.dialer()).await;
            let Some(r) = router.upgrade() else { return };
            let mut s = r.adaptive.0.lock().unwrap();
            if s.generation != generation {
                return;
            }
            if s.network_epoch != network_epoch {
                continue;
            }
            exit.record(result);
            s.exit = exit.clone();
            if s.exit.strict {
                s.maintain_active(&Handle::current());
            }
            changed();
        }
        let fixed = exit.baseline;
        if let Some(target) = router
            .upgrade()
            .and_then(|r| r.adaptive.0.lock().unwrap().failed_target.take())
        {
            special = Some(target);
        }
        let mut batch = vec![active];
        let preselect = matches!(plan.policy.mode, Mode::Auto | Mode::Fixed);
        if preselect && last_slot != Some(slot) {
            // Probe the historically best choice for this time slot first. Never
            // activate a historical winner until the current network confirms it.
            if let Some((best, _)) = stats
                .iter()
                .enumerate()
                .filter(|(i, s)| *i != active && s.periods[slot].0 > 0)
                .max_by(|(_, a), (_, b)| {
                    a.score(plan.policy.strategy, slot, budget)
                        .total_cmp(&b.score(plan.policy.strategy, slot, budget))
                })
            {
                cursor = best;
            }
            last_slot = Some(slot);
        }
        if preselect
            || stats[active].consecutive > 0
            || (plan.param("failureThreshold", 2) == 1 && paths.len() > 1)
            || !plan.valid(&paths[active], now)
        {
            for _ in 0..paths.len() {
                let i = cursor % paths.len();
                cursor = i + 1;
                if i != active && plan.valid(&paths[i], now) {
                    batch.push(i);
                }
                if batch.len() >= limit {
                    break;
                }
            }
        }
        if speed_window.elapsed() >= Duration::from_secs(1800) {
            speed_window = Instant::now();
            speed_budget = 4;
        }
        let mut jobs = Vec::new();
        let mut busy_keys = std::collections::HashSet::<[u8; 32]>::new();
        if let Some(kbps) = router
            .upgrade()
            .and_then(|r| r.adaptive.0.lock().unwrap().measured_speed.take())
        {
            stats[active].kbps = Some(kbps);
            stats[active].last_speed = Some(Instant::now());
        }
        let round_url = special
            .as_deref()
            .unwrap_or_else(|| target(&plan, &paths[active]))
            .to_owned();
        for i in batch {
            let circuit = if i == active {
                current.clone()
            } else if let Ok(node) = plan.circuit(&paths[i]) {
                node
            } else {
                continue;
            };
            // Parallel handshakes with a shared WARP identity would move its live endpoint.
            // Test that replacement only during recovery, one candidate per round.
            let keys = circuit.router.warp_keys.get(&circuit.name);
            if i != active
                && keys.is_some_and(|keys| keys.iter().any(|key| busy_keys.contains(key)))
            {
                continue;
            }
            if let Some(keys) = keys {
                busy_keys.extend(keys.iter().copied());
            }
            let dialer = circuit.dialer();
            let url = round_url.clone();
            let speed = plan.policy.strategy == Strategy::Speed
                && plan.policy.energy != Energy::Saver
                && speed_budget > 0
                && stats[i]
                    .last_speed
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(1800));
            if speed {
                speed_budget -= 1;
                stats[i].last_speed = Some(Instant::now());
            }
            let valid = plan.valid(&paths[i], now);
            jobs.push(async move {
                let ms = if valid {
                    crate::probe_delay(&dialer, &url, budget).await.ok()
                } else {
                    None
                };
                let kbps = if ms.is_some() && speed {
                    speed_sample(&dialer).await
                } else {
                    None
                };
                (i, circuit, ms, kbps)
            });
        }
        let mut tested = Vec::new();
        let mut nodes = HashMap::new();
        let mut round = stream::iter(jobs)
            .buffer_unordered(4)
            .collect::<Vec<_>>()
            .await;
        // A target outage is not a dead line. Re-test the entire batch on the
        // same backup URL; never rank delays from two endpoints against each other.
        let backup = match round_url.as_str() {
            crate::DEFAULT_LATENCY_URL => Some(crate::CDN_LATENCY_URL),
            crate::CDN_LATENCY_URL
            | "https://www.youtube.com/generate_204"
            | "https://www.google.com/generate_204" => Some(crate::DEFAULT_LATENCY_URL),
            _ => None,
        };
        let mut fallback = false;
        let mut incomparable = Vec::new();
        if let Some(url) = backup.filter(|_| round.iter().any(|v| v.2.is_none())) {
            let checks = round
                .iter()
                .filter(|(i, _, _, _)| plan.valid(&paths[*i], now))
                .map(|(i, circuit, _, _)| {
                    let d = circuit.dialer();
                    let i = *i;
                    async move { (i, crate::probe_delay(&d, url, budget.min(4500)).await.ok()) }
                })
                .collect::<Vec<_>>();
            let retries = stream::iter(checks)
                .buffer_unordered(4)
                .collect::<HashMap<_, _>>()
                .await;
            let new_ok = |i: &usize| retries.get(i).copied().flatten();
            fallback = round
                .iter()
                .any(|(i, _, ms, _)| ms.is_none() && new_ok(i).is_some())
                && (round
                    .iter()
                    .all(|(i, _, ms, _)| ms.is_none() || new_ok(i).is_some())
                    || round
                        .iter()
                        .any(|(i, _, ms, _)| *i == active && ms.is_none() && new_ok(i).is_some()));
            for (i, _, ms, _) in &mut round {
                let second = new_ok(i);
                if (fallback && second.is_none() && ms.is_some())
                    || (!fallback && ms.is_none() && second.is_some())
                {
                    incomparable.push(*i);
                }
                if fallback {
                    *ms = second;
                }
            }
        }
        for (i, circuit, ms, kbps) in round {
            if incomparable.contains(&i) {
                continue;
            }
            stats[i].observe(ms, kbps, slot);
            tested.push(i);
            nodes.insert(i, circuit);
        }
        if stats[active].consecutive >= plan.param("failureThreshold", 2) && !busy_keys.is_empty() {
            // The active probe has finished. A serial recovery attempt may reuse its WARP identity.
            for i in (0..paths.len()).map(|offset| (cursor + offset) % paths.len()) {
                if i == active || tested.contains(&i) || !plan.valid(&paths[i], now) {
                    continue;
                }
                let Ok(candidate) = plan.circuit(&paths[i]) else {
                    continue;
                };
                let url = if fallback {
                    backup.unwrap()
                } else {
                    &round_url
                };
                let ms = crate::probe_delay(&candidate.dialer(), url, budget)
                    .await
                    .ok();
                stats[i].observe(ms, None, slot);
                tested.push(i);
                nodes.insert(i, candidate);
                break;
            }
        }
        if stats[active].consecutive == 0 {
            special = None;
        }
        if exit.drift() {
            // Try a verified replacement without treating the new IP as a baseline.
            stats[active].consecutive = stats[active]
                .consecutive
                .max(plan.param("failureThreshold", 2));
        }
        let (next, mut reason, verification_attempts) = if require_same_ip && fixed.is_none() {
            (active, "当前出口 IP 无法核验，保留原路径", 0)
        } else {
            verify_ranked(
                &plan,
                &mut stats,
                active,
                &tested,
                since.elapsed(),
                slot,
                |i| {
                    let candidate = &nodes[&i];
                    let valid = plan.valid(&paths[i], chrono::Utc::now().timestamp());
                    let expected_country = plan.locked_country.as_deref();
                    async move {
                        if !valid {
                            return Err("备用线路地区验证过期，保留原路径");
                        }
                        if require_same_ip && verified_ip(&candidate.dialer()).await.ok() != fixed {
                            return Err("备用路径出口 IP 不一致或无法核验，保留原路径");
                        }
                        if let Some(country) = expected_country {
                            let observed = timeout(
                                Duration::from_secs(5),
                                get(&candidate.dialer(), "ipinfo.io", "/country", 64),
                            )
                            .await
                            .ok()
                            .and_then(Result::ok);
                            if observed
                                .as_deref()
                                .and_then(|b| std::str::from_utf8(b).ok())
                                .map(str::trim)
                                != Some(country)
                            {
                                return Err("备用线路地区不匹配或验证失败，保留原路径");
                            }
                        }
                        Ok(())
                    }
                },
            )
            .await
        };
        if stats[active].consecutive == plan.param("failureThreshold", 2) && paths[active].len() > 1
        {
            last_hop = timeout(
                Duration::from_secs(6),
                diagnose_prefix(&plan, &paths[active], budget),
            )
            .await
            .ok()
            .flatten();
        }
        if stats[active].consecutive == 0 {
            last_hop = None;
        }
        let failed = stats[active].consecutive > 0;
        if !failed && next == active {
            stable += 1;
        } else {
            stable = 0;
        }
        let mut wait = plan.interval(stable, failed && next == active);
        if failed && next == active && stats[active].consecutive > 3 {
            wait = Duration::from_secs((5u64 << (stats[active].consecutive - 3).min(5)).min(120));
        }
        if preselect && paths.len() > 1 && !failed && stable == 1 {
            wait = wait.min(Duration::from_secs(plan.param("minDwellSec", 30)));
        }
        if exit.enabled {
            wait = wait.min(Duration::from_secs(exit.remaining()));
        }
        if router
            .upgrade()
            .is_none_or(|r| r.adaptive.0.lock().unwrap().network_epoch != network_epoch)
        {
            continue;
        }
        history.save(&stats, active != next);
        {
            let Some(router) = router.upgrade() else {
                return;
            };
            let mut state = router.adaptive.0.lock().unwrap();
            if state.generation != generation {
                return;
            }
            if state.network_epoch != network_epoch {
                continue;
            }
            if !plan.valid(&paths[active], chrono::Utc::now().timestamp()) && next == active {
                reason = "地区验证已过期，请重新验证节点";
            }
            if failed
                && next == active
                && reason.is_empty()
                && stats[active].consecutive >= plan.param("failureThreshold", 2)
            {
                reason = "暂无通过复测的备用路径，正在重试";
            }
            if next != active && plan.valid(&paths[next], chrono::Utc::now().timestamp()) {
                let trigger = if exit.drift() {
                    "exitDrift"
                } else if failed {
                    "unhealthy"
                } else if plan.policy.strategy == Strategy::Economy
                    && stats[next].rate < stats[active].rate
                {
                    "economy"
                } else {
                    "score"
                };
                if require_same_ip {
                    if let Some(confirmed) = fixed {
                        exit.record(Ok(confirmed));
                        state.exit = exit.clone();
                    }
                }
                let mut event = json!({"at":chrono::Utc::now().to_rfc3339(),"fromNode":paths[active].join(" → "),"toNode":paths[next].join(" → "),"trigger":trigger,"failedHop":last_hop});
                if !failed
                    && matches!(
                        plan.policy.strategy,
                        Strategy::Stability | Strategy::Economy
                    )
                {
                    event["fromCostMs"] =
                        json!(stats[active].stability_cost(slot, budget).round() as u64);
                    event["toCostMs"] =
                        json!(stats[next].stability_cost(slot, budget).round() as u64);
                }
                state.switch_count = state.switch_count.wrapping_add(1);
                state.switches.insert(0, event);
                state.switches.truncate(32);
                stats[active].cool_down(&plan);
                special = None;
                active = next;
                current = nodes.remove(&active).unwrap();
                since = Instant::now();
                state.datagrams = datagrams::Window::default();
                state.active = Some(current.clone());
                state.path = paths[active].clone();
                state.until = plan
                    .verified
                    .as_ref()
                    .and_then(|v| v.get(state.path.last()?).copied());
                state.maintain_active(&Handle::current());
                router.reset_dns();
            }
            let candidates = if preselect
                && matches!(
                    plan.policy.strategy,
                    Strategy::Stability | Strategy::Economy
                ) {
                candidate_report(
                    &plan,
                    &paths,
                    &stats,
                    active,
                    &tested,
                    since.elapsed(),
                    slot,
                )
            } else {
                vec![]
            };
            let s = &stats[active];
            state.status = json!({"at":chrono::Utc::now().to_rfc3339(),"checked":tested.len(),"total":paths.len(),
                "latencyMs":s.latency.round() as u64,"jitterMs":s.jitter.round() as u64,"speedKiBs":s.kbps,
                "score":s.score(plan.policy.strategy,slot,budget).round() as u64,"failures":s.consecutive,"failedHop":last_hop,
                "dialSuccesses":s.dials.summary().0,"dialSamples":s.dials.summary().1,"rate":s.rate,
                "fallbackTarget":fallback,"unpaired":incomparable.len(),
                "candidates":candidates,"verificationAttempts":verification_attempts,"nextSec":wait.as_secs(),"note":reason,"exitVerified":exit.verified()});
        }
        changed();
        tokio::select! {
            _=tokio::time::sleep(wait)=>{},
            _=wake.notified()=>{stable=0;}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn loopback_failures_do_not_enter_the_chain_dial_window() {
        let optimizer = Optimizer(Mutex::new(State {
            running: true,
            base: Some(Arc::new(crate::dialer::DirectDialer)),
            configured: vec!["policy".to_owned()],
            ..Default::default()
        }));
        let ticket = optimizer.pin("SmartVPN").unwrap().unwrap();
        let local = Err(ConnectFailure::direct(
            "[::1]:14016".parse().unwrap(),
            io::ErrorKind::ConnectionRefused.into(),
        ));
        for _ in 0..27 {
            optimizer.outcome(&ticket, &local);
        }
        assert!(optimizer.0.lock().unwrap().dials.is_empty());

        let proxy = Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            ConnectFailure::Proxy(io::ErrorKind::ConnectionRefused.into()),
        ));
        optimizer.outcome(&ticket, &proxy);
        let state = optimizer.0.lock().unwrap();
        assert_eq!(state.dials[&ticket.path].summary(), (0, 1));
        assert_eq!(state.dials[&ticket.path].penalty(1000), 0.);
    }

    fn plan(mode: Mode) -> Plan {
        Plan {
            policy: Policy {
                mode,
                ..Default::default()
            },
            health: json!({}),
            tuning: Default::default(),
            catalog: Arc::default(),
            hops: vec!["A".into()],
            backups: BTreeMap::new(),
            sessions: HashMap::new(),
            verified: None,
            path_checks: false,
            manual_override: None,
            history_dir: None,
            locked_country: None,
        }
    }
    #[tokio::test]
    async fn fixed_exit_continues_but_never_accepts_unverified_paths() {
        let p = plan(Mode::Fixed);
        let cases = |ms: u64| {
            let mut s = Stats::default();
            for _ in 0..3 {
                s.observe(Some(ms), None, 0);
            }
            s
        };
        let fixture = vec![cases(1200), cases(300), cases(400), cases(500), cases(600)];
        let mut stats = fixture.clone();
        let mut seen = vec![];
        let (chosen, _, count) = verify_ranked(
            &p,
            &mut stats,
            0,
            &[0, 3, 2, 1, 4],
            Duration::from_secs(100),
            0,
            |i| {
                seen.push(i);
                std::future::ready(if i == 1 { Err("wrong IP") } else { Ok(()) })
            },
        )
        .await;
        assert_eq!((chosen, count), (2, 2));
        assert_eq!(seen, vec![1, 2]);
        assert!(stats[1].blocked.is_some());
        assert!(stats[2].blocked.is_none());
        let mut stats = fixture.clone();
        stats[0].consecutive = 2;
        let (picked, reason, attempts) = verify_ranked(
            &p,
            &mut stats,
            0,
            &[0, 1, 2, 3, 4],
            Duration::ZERO,
            0,
            |i| std::future::ready(if i == 4 { Ok(()) } else { Err("mismatch") }),
        )
        .await;
        assert_eq!((picked, reason, attempts), (0, "mismatch", 3));
        let mut stats = fixture;
        let (picked, _, attempts) =
            verify_ranked(&p, &mut stats, 0, &[0, 1, 2], Duration::ZERO, 0, |_| {
                std::future::ready(Ok(()))
            })
            .await;
        assert_eq!((picked, attempts), (0, 0));
    }

    #[test]
    fn modes_are_strict_and_old_profiles_remain_manual() {
        assert_eq!(Policy::parse(json!({})).unwrap(), Policy::default());
        for data in [
            json!({"hedgeMs":99}),
            json!({"mode":"direct"}),
            json!({"energy":"bad"}),
            json!({"unrecognized":true}),
        ] {
            assert!(Policy::parse(data).is_err());
        }
    }
    #[test]
    fn fixed_exit_combinations_never_replace_last_hop_and_expired_region_fails_closed() {
        let mut p = plan(Mode::Fixed);
        p.hops = vec!["A".into(), "B".into(), "exit".into()];
        p.backups = BTreeMap::from([
            ("A".into(), vec!["altA".into()]),
            ("B".into(), vec!["altB".into()]),
            ("exit".into(), vec!["other".into()]),
        ]);
        let choices = p.paths();
        assert_eq!(choices.len(), 4);
        assert!(choices.iter().all(|path| path.last().unwrap() == "exit"));
        assert!(choices.iter().any(|path| path == &["altA", "altB", "exit"]));
        p.policy.mode = Mode::Auto;
        assert_eq!(p.paths().len(), 8);
        p.verified = Some(HashMap::from([
            ("exit".into(), i64::MAX),
            ("other".into(), 0),
        ]));
        assert_eq!(p.paths(), choices);
        p.verified = Some(HashMap::new());
        assert!(p.paths().is_empty());
    }
    #[test]
    fn bounded_candidates_and_power_intervals() {
        let mut p = plan(Mode::Auto);
        p.hops = (0..8).map(|i| format!("p{i}")).collect();
        for i in 0..8 {
            p.backups
                .insert(format!("p{i}"), vec![format!("b{i}"), format!("c{i}")]);
        }
        assert_eq!(p.paths().len(), 64);
        let normal = p.interval(0, false);
        assert!(p.interval(5, false) > normal);
        p.policy.energy = Energy::Saver;
        assert!(p.interval(0, false) > normal);
        p.policy.energy = Energy::Performance;
        assert!(p.interval(5, false) < normal);
    }
    #[test]
    fn scoring_respects_dwell_failure_threshold_cooldown_and_recovery() {
        let mut p = plan(Mode::Auto);
        let mut stats = vec![Stats::default(); 2];
        stats[0].observe(Some(900), Some(6000.), 0);
        stats[1].observe(Some(40), Some(30.), 0);
        let dwell = Duration::from_secs(50);
        p.policy.strategy = Strategy::Speed;
        assert_eq!(choose(&p, &stats, 0, &[0, 1], dwell, 0), 0);
        p.policy.strategy = Strategy::Latency;
        assert_eq!(choose(&p, &stats, 0, &[0, 1], Duration::ZERO, 0), 0);
        assert_eq!(choose(&p, &stats, 0, &[0, 1], dwell, 0), 1);
        p.policy.mode = Mode::Fallback;
        assert_eq!(choose(&p, &stats, 0, &[0, 1], dwell, 0), 0);
        stats[0].observe(None, None, 0);
        assert_eq!(choose(&p, &stats, 0, &[0, 1], dwell, 0), 0);
        stats[0].observe(None, None, 0);
        assert_eq!(choose(&p, &stats, 0, &[0, 1], dwell, 0), 1);
        stats[1].blocked = Some(Instant::now());
        assert_eq!(choose(&p, &stats, 0, &[0, 1], dwell, 0), 0);
        stats[1].observe(Some(50), None, 0);
        stats[1].observe(Some(50), None, 0);
        assert_eq!(choose(&p, &stats, 0, &[0, 1], dwell, 0), 1);
        stats[1].blocked = Some(Instant::now() + dwell);
        assert_eq!(choose(&p, &stats, 0, &[0, 1], dwell, 0), 0);
        assert_eq!(choose(&p, &stats, 0, &[0], dwell, 0), 0);
    }

    #[test]
    fn rejected_exit_does_not_starve_other_verified_candidates() {
        let p = plan(Mode::Fixed);
        let mut stats = vec![Stats::default(); 3];
        stats[0].observe(None, None, 0);
        stats[0].observe(None, None, 0);
        stats[1].observe(Some(10), None, 0);
        stats[2].observe(Some(100), None, 0);
        assert_eq!(choose(&p, &stats, 0, &[0, 1, 2], Duration::ZERO, 0), 1);
        stats[1].cool_down(&p);
        assert_eq!(choose(&p, &stats, 0, &[0, 1, 2], Duration::ZERO, 0), 2);
    }
    #[test]
    fn stable_fast_path_recovers_after_a_miss_even_with_slow_paths_perfect_record() {
        let p = plan(Mode::Fixed);
        let mut list = vec![Stats::default(); 2];
        let dwell = Duration::from_secs(60);
        for idx in 0..20 {
            list[0].observe(Some(1324), Some(12000.), 0);
            list[1].observe((idx != 4).then_some(886), None, 0);
            if idx == 4 || idx == 5 {
                assert_eq!(choose(&p, &list, 0, &[0, 1], dwell, 0), 0);
            }
        }
        assert_eq!(list[1].periods[0], (19, 20, 886));
        assert_eq!(list[1].recent_failures(), 1);
        assert_eq!(list[1].recent_count(), 16);
        assert_eq!(choose(&p, &list, 0, &[0, 1], dwell, 0), 1);
        assert_eq!(choose(&p, &list, 1, &[1, 0], dwell, 0), 1);
        assert_eq!(choose(&p, &list, 0, &[0], dwell, 0), 0);
        assert_eq!(choose(&p, &list, 0, &[0, 1], Duration::from_secs(29), 0), 0);
        list[1].observe(Some(886), None, 0);
        assert_eq!(list[1].recent_failures(), 0);
    }

    #[test]
    fn stability_avoids_one_off_winners_flapping_and_lossy_shortcuts() {
        let p = plan(Mode::Fixed);
        let mut list = vec![Stats::default(); 5];
        for _ in 0..10 {
            list[0].observe(Some(1000), None, 0);
            list[1].observe(Some(920), None, 0);
        }
        list[2].observe(Some(90), None, 0);
        for ms in [100, 1700, 100, 1700, 100] {
            list[3].observe(Some(ms), None, 0);
        }
        for ms in [None, None, Some(10), Some(10), Some(10)] {
            list[4].observe(ms, None, 0);
        }
        let dwell = Duration::from_secs(50);
        assert_eq!(choose(&p, &list, 0, &[0, 1, 2, 3, 4], dwell, 0), 0);
        let paths: Vec<Vec<String>> = (0..5)
            .map(|i| vec![i.to_string(), "exit".to_owned()])
            .collect();
        let rows = candidate_report(&p, &paths, &list, 0, &[4, 1, 3, 2, 0], dwell, 0);
        assert_eq!(rows[0]["active"], true);
        assert_eq!(rows[1]["reason"], "优势未达切换门槛");
        assert_eq!(rows[2]["reason"], "等待第二次成功");
        assert_eq!(rows[3]["reason"], "综合耗时较高");
        assert_eq!(rows[4]["reason"], "近期多次失败");
        assert_eq!(rows[4]["successes"], 3);
        assert_eq!(rows[4]["samples"], 5);
        list[2].observe(Some(100), None, 0);
        assert_eq!(choose(&p, &list, 0, &[0, 1, 2, 3, 4], dwell, 0), 2);
        list[0].observe(None, None, 0);
        assert_eq!(choose(&p, &list, 0, &[0, 2], dwell, 0), 0);
        list[0].observe(None, None, 0);
        assert_eq!(choose(&p, &list, 0, &[0, 4], Duration::ZERO, 0), 4);
    }

    #[test]
    fn fixed_selection_requires_real_improvement_and_recent_recovery() {
        let mut p = plan(Mode::Fixed);
        p.health = json!({"connectTimeoutMs":500,"recoverySuccesses":3});
        let dwell = Duration::from_secs(60);
        let mut list = vec![Stats::default(); 3];
        for _ in 0..2 {
            list[0].observe(Some(135), None, 0);
            list[1].observe(Some(110), None, 0);
            list[2].observe(Some(100), None, 0);
        }
        assert_eq!(choose(&p, &list, 0, &[0, 1], dwell, 0), 0);
        assert_eq!(choose(&p, &list, 0, &[0, 1, 2], dwell, 0), 2);
        list[0] = Stats::default();
        list[0].observe(Some(850), None, 0);
        list[2].observe(None, None, 0);
        for _ in 0..2 {
            list[2].observe(Some(100), None, 0);
            assert_eq!(choose(&p, &list, 0, &[0, 2], dwell, 0), 0);
        }
        list[2].observe(Some(100), None, 0);
        assert_eq!(choose(&p, &list, 0, &[0, 2], dwell, 0), 2);
        list[2].cool_down(&p);
        assert_eq!(choose(&p, &list, 0, &[0, 2], dwell, 0), 0);
    }

    #[test]
    fn saved_slot_counts_are_only_a_prior_and_never_authorize_a_switch() {
        let p = plan(Mode::Fixed);
        let mut list = vec![Stats::default(); 2];
        list[0].periods[3] = (20, 20, 1324);
        list[1].periods[3] = (19, 20, 886);
        let dwell = Duration::from_secs(60);
        let tested = [0, 1];
        for round in 0..3 {
            assert_eq!(
                choose(&p, &list, 0, &tested, dwell, 3),
                if round == 2 { 1 } else { 0 }
            );
            list[0].observe(Some(1324), None, 3);
            list[1].observe(Some(886), None, 3);
        }
    }

    #[test]
    fn historical_scores_use_local_time_slot_and_recent_latency() {
        let mut a = Stats::default();
        let mut b = Stats::default();
        a.periods = [(10, 10, 25), (10, 10, 650), (9, 10, 250), (2, 10, 120)];
        b.periods = [(10, 10, 650), (10, 10, 25), (9, 10, 250), (9, 10, 120)];
        assert!(a.score(Strategy::Stability, 0, 3000) > b.score(Strategy::Stability, 0, 3000));
        assert!(a.score(Strategy::Stability, 1, 3000) < b.score(Strategy::Stability, 1, 3000));
        assert_eq!(
            a.score(Strategy::Stability, 2, 3000),
            b.score(Strategy::Stability, 2, 3000)
        );
        assert!(a.score(Strategy::Stability, 3, 3000) < b.score(Strategy::Stability, 3, 3000));
    }

    async fn mock_socks(name: &'static str, failed: Arc<AtomicBool>) -> Value {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = server.accept().await {
                let failed = failed.clone();
                tokio::spawn(async move {
                    let mut h = [0; 3];
                    stream.read_exact(&mut h).await.unwrap();
                    assert_eq!(h, [5, 1, 0]);
                    stream.write_all(&[5, 0]).await.unwrap();
                    let mut header = [0; 5];
                    stream.read_exact(&mut header).await.unwrap();
                    assert_eq!(header[..4], [5, 1, 0, 3]);
                    let mut addr = vec![0; header[4] as usize + 2];
                    stream.read_exact(&mut addr).await.unwrap();
                    stream
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                        .await
                        .unwrap();
                    if addr.starts_with(b"probe.test") {
                        let mut http = [0; 512];
                        let _ = stream.read(&mut http).await;
                        let code = if failed.load(Ordering::Relaxed) {
                            "503 Down"
                        } else {
                            "204 OK"
                        };
                        stream
                            .write_all(
                                format!("HTTP/1.1 {code}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                            )
                            .await
                            .unwrap();
                    } else {
                        while stream.read_u8().await.is_ok() {
                            stream.write_all(name.as_bytes()).await.unwrap();
                        }
                    }
                });
            }
        });
        json!({"name":name,"type":"socks5","server":"127.0.0.1","port":port})
    }

    #[tokio::test]
    async fn fixed_exit_probes_traverse_each_configured_first_hop() {
        use crate::{inbound::MixedServer, rule::RuleSet};
        let mut p = plan(Mode::Fixed);
        p.hops = vec!["A".into(), "C".into()];
        p.backups.insert("A".into(), vec!["B".into()]);
        p.backups.insert("C".into(), vec!["forbidden".into()]);
        let mut relays = Vec::new();
        let mut catalog = Vec::new();
        for name in ["A", "B"] {
            let router = Arc::new(Router::new(
                RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
                HashMap::new(),
            ));
            router.traffic.enable();
            let proxy = MixedServer::bind("127.0.0.1:0".parse().unwrap(), router.clone())
                .await
                .unwrap();
            let port = proxy.local_addr().unwrap().port();
            relays.push((router, tokio::spawn(proxy.serve())));
            catalog.push(json!({"name":name,"type":"socks5","server":"127.0.0.1","port":port}));
        }
        // C is the only component that answers probe.test. No host DNS or WAN is needed.
        let exit = mock_socks("C", Default::default()).await;
        let exit_port = exit["port"].as_u64().unwrap() as u16;
        catalog.push(exit);
        p.catalog = catalog.into();
        let paths = p.paths();
        assert_eq!(paths.len(), 2);
        for (index, path) in paths.iter().enumerate() {
            let dialer = p.build(path).unwrap();
            crate::probe_delay(&dialer, "http://probe.test/", 3000)
                .await
                .unwrap();
            let flows = relays[index].0.traffic.snapshot();
            assert_eq!(flows.len(), 1);
            assert_eq!(flows[0].target.port(), exit_port);
        }
        for (_, task) in relays {
            task.abort();
        }
    }

    #[test]
    fn strict_startup_blocks_new_main_connections_before_the_first_patrol() {
        let opt = Optimizer::default();
        opt.guard_startup();
        assert!(opt.pin("SmartVPN").is_err());
        assert!(opt.pin("separate-policy").unwrap().is_none());
        opt.wake();
        assert!(opt.pin("SmartVPN").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn forwarding_check_waits_for_strict_exit_and_rejects_failed_verification() {
        let opt = Optimizer::default();
        opt.wait_for_exit().await.unwrap();
        opt.guard_startup();
        let check = opt.wait_for_exit();
        tokio::pin!(check);
        assert!(futures_util::poll!(&mut check).is_pending());
        opt.0.lock().unwrap().exit.record(Err("mismatch"));
        changed();
        assert_eq!(
            check.await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        opt.0
            .lock()
            .unwrap()
            .exit
            .record(Ok("192.0.2.1".parse().unwrap()));
        opt.wait_for_exit().await.unwrap();

        let stalled = Optimizer::default();
        stalled.guard_startup();
        assert_eq!(
            stalled.wait_for_exit().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
    #[test]
    fn economy_respects_stability_and_near_ties() {
        let mut plan = plan(Mode::Fixed);
        let sample = |ms, rate| {
            let mut s = Stats {
                rate,
                ..Default::default()
            };
            for _ in 0..4 {
                s.observe(Some(ms), None, 0);
            }
            s
        };
        let mut stats = [sample(220, 2.), sample(231, 0.8), sample(500, 0.1)];
        let dwell = Duration::from_secs(150);
        assert_eq!(choose(&plan, &stats, 0, &[0, 1, 2], dwell, 0), 0);
        plan.policy.strategy = Strategy::Economy;
        assert_eq!(choose(&plan, &stats, 0, &[0, 1, 2], dwell, 0), 1);
        assert_eq!(choose(&plan, &stats, 0, &[0, 1, 2], Duration::ZERO, 0), 0);
        stats[1].observe(None, None, 0);
        assert_eq!(choose(&plan, &stats, 0, &[0, 1, 2], dwell, 0), 0);
        stats[0].observe(None, None, 0);
        stats[0].observe(None, None, 0);
        assert_eq!(choose(&plan, &stats, 0, &[0, 1, 2], dwell, 0), 2);
    }

    #[tokio::test]
    async fn live_failure_switches_new_tcp_only_and_retains_old_stream() {
        let failed = Arc::new(AtomicBool::new(false));
        let mut p = plan(Mode::Fallback);
        p.catalog = vec![
            mock_socks("A", failed.clone()).await,
            mock_socks("B", Default::default()).await,
        ]
        .into();
        let mut r = Router::new(
            crate::rule::RuleSet::from_lines(&["MATCH,SmartVPN"]).unwrap(),
            HashMap::from([("SmartVPN".to_owned(), p.build(&p.hops).unwrap())]),
        );
        r.install_optimizer();
        let r = Arc::new(r);
        r.configure_with(p, &Handle::current(), |_, _| "http://probe.test/")
            .unwrap();
        let status = || r.adaptive.report();
        let tick = || r.adaptive.0.lock().unwrap().wake.notify_one();
        let wait = |n: u64| {
            let router = r.clone();
            async move {
                timeout(Duration::from_secs(4), async {
                    while router.adaptive.report()["last"]["failures"] != n {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
            }
        };
        wait(0).await;
        let outbound = &r.outbounds["SmartVPN"];
        let target = TargetAddr::domain("echo.test", 80);
        let original_ticket = r.adaptive.pin("SmartVPN").unwrap().unwrap();
        assert_eq!(original_ticket.label(), "A");
        let mut original = original_ticket.dialer.dial_tcp(&target).await.unwrap();
        original.write_u8(1).await.unwrap();
        assert_eq!(original.read_u8().await.unwrap(), b'A');
        failed.store(true, Ordering::Relaxed);
        tick();
        wait(1).await;
        assert_eq!(status()["active"], json!(["A"]));
        tick();
        wait(0).await;
        assert_eq!(status()["active"], json!(["B"]));
        assert_eq!(status()["events"][0]["trigger"], "unhealthy");
        assert_eq!(original_ticket.label(), "A");
        assert_eq!(r.adaptive.pin("SmartVPN").unwrap().unwrap().label(), "B");
        let mut new = outbound.dial_tcp(&target).await.unwrap();
        new.write_u8(1).await.unwrap();
        assert_eq!(new.read_u8().await.unwrap(), b'B');
        original.write_u8(1).await.unwrap();
        assert_eq!(original.read_u8().await.unwrap(), b'A');
    }
}
