//! Short windows around failures, sampled by the running service. Every field
//! has a closed type. Do not persist route labels, remote addresses or errors.
use super::{Incident, TunnelHealth};
use crate::{adaptive::Energy, router::Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    fs, io,
    path::{Path, PathBuf},
    sync::Weak,
    time::{Duration, Instant},
};

const WINDOW: i64 = 60_000;
const LIMIT: u64 = 256 * 1024;
const KEEP: usize = 8;

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Sample {
    at: i64,
    up: u64,
    down: u64,
    connections: usize,
    memory_kib: Option<u64>,
    latency_ms: Option<u64>,
    switched: bool,
    network_change: bool,
    failed: bool,
    failed_hop: Option<u64>,
    hops: usize,
    exit_drift: bool,
    alternate: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Capture {
    at: i64,
    incident: Incident,
    os: Option<i32>,
    samples: Vec<Sample>,
    complete: bool,
}
impl Capture {
    fn describe(&self) -> Value {
        use Incident::*;
        let near = || {
            self.samples
                .iter()
                .filter(|p| p.at.abs_diff(self.at) <= 15000)
        };
        let (cause, confidence) = if matches!(self.incident, ProxyRefused | ProxyConnectFailed) {
            // The failure is tied to this dial. Concurrent flows cannot identify a different hop.
            ("proxy", "high")
        } else if matches!(
            self.incident,
            ServiceFailed
                | ControllerError
                | TunnelPanic
                | TunnelIo
                | Exhausted
                | ListenerError
                | FlowPanic
                | MaintenanceError
        ) {
            ("local", "high")
        } else if near().any(|p| p.exit_drift) {
            ("exit", "high")
        } else if near().any(|p| p.network_change) {
            ("network", "medium")
        } else if let Some(p) = near().find(|p| p.failed_hop.is_some()) {
            (
                if p.failed_hop.unwrap_or(0) < p.hops as u64 {
                    "front"
                } else {
                    "exit"
                },
                "medium",
            )
        } else if near().any(|p| p.alternate && !p.failed) {
            ("target", "medium")
        } else if matches!(self.incident, RemoteRefused) && near().any(|p| !p.failed && p.down > 0)
        {
            ("target", "low")
        } else {
            ("unknown", "low")
        };
        let mut out = json!(self);
        out["cause"] = json!(cause);
        out["confidence"] = json!(confidence);
        out
    }
}
#[derive(Default)]
pub(super) struct Replay {
    file: Option<PathBuf>,
    recent: VecDeque<Sample>,
    captures: VecDeque<Capture>,
    flushed: i64,
    write_failed: bool,
}
impl Replay {
    pub fn load(dir: &Path) -> Self {
        let file = dir.join("outage-replay.json");
        let mut captures = fs::symlink_metadata(&file)
            .ok()
            .filter(|m| m.is_file() && m.len() <= LIMIT)
            .and_then(|_| fs::read(&file).ok())
            .and_then(|v| serde_json::from_slice::<VecDeque<Capture>>(&v).ok())
            .unwrap_or_default();
        captures.retain(|item| {
            item.samples.len() <= 64
                && (0..=253402300799999).contains(&item.at)
                && item
                    .samples
                    .iter()
                    .all(|p| p.at.abs_diff(item.at) <= WINDOW as u64)
        });
        captures.truncate(KEEP);
        Self {
            file: Some(file),
            captures,
            ..Default::default()
        }
    }
    fn save(&mut self, at: i64) {
        self.flushed = at;
        if let Some(file) = &self.file {
            self.write_failed = write(file, &self.captures).is_err();
        }
    }
    pub fn report(&self) -> Value {
        json!({"windowSec":60,"writeFailed":self.write_failed,"captures":self.captures.iter().map(Capture::describe).collect::<Vec<_>>()})
    }
    pub fn event(&mut self, incident: Incident, os: Option<i32>, at: i64) {
        use Incident::*;
        // Local port probes stay in the journal and never evict a forwarding incident.
        if !matches!(
            incident,
            ServiceFailed
                | FlowPanic
                | ProxyRefused
                | ProxyConnectFailed
                | RemoteRefused
                | ListenerError
                | ControllerError
                | MaintenanceError
                | TunnelIo
                | TunnelPanic
                | Exhausted
                | RouteFailure
                | ExitChanged
        ) {
            return;
        }
        if self
            .captures
            .iter()
            .any(|c| c.incident == incident && at.abs_diff(c.at) < WINDOW as u64)
        {
            return;
        }
        self.captures.push_front(Capture {
            at,
            incident,
            os,
            complete: false,
            samples: self
                .recent
                .iter()
                .filter(|p| at.abs_diff(p.at) <= WINDOW as u64)
                .cloned()
                .collect(),
        });
        self.captures.truncate(KEEP);
        self.save(at);
    }
    fn sample(&mut self, p: Sample) -> Option<Incident> {
        let now = p.at;
        self.recent.retain(|s| s.at <= now && now - s.at <= WINDOW);
        let trigger = if p.exit_drift && !self.recent.back().is_some_and(|x| x.exit_drift) {
            Some(Incident::ExitChanged)
        } else if p.failed && !self.recent.back().is_some_and(|x| x.failed) {
            Some(Incident::RouteFailure)
        } else {
            None
        };
        self.recent.push_back(p.clone());
        while self.recent.len() > 32 {
            self.recent.pop_front();
        }
        let mut finished = false;
        let mut any = false;
        for c in &mut self.captures {
            if c.complete || now <= c.at || now - c.at > WINDOW + 6000 {
                continue;
            }
            if now - c.at <= WINDOW && c.samples.len() < 64 {
                c.samples.push(p.clone());
            }
            if now - c.at >= WINDOW {
                c.complete = true;
                finished = true;
            }
            any = true;
        }
        if finished || (any && now - self.flushed >= 15_000) {
            self.save(now);
        }
        trigger
    }
}
fn write(file: &Path, reports: &VecDeque<Capture>) -> io::Result<()> {
    use std::io::Write;
    let data = serde_json::to_vec(reports)?;
    if data.len() as u64 > LIMIT {
        return Err(io::Error::other("replay capacity"));
    }
    let tmp = file.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let res = out.write_all(&data);
    drop(out);
    if let Err(e) = res.and_then(|_| fs::rename(&tmp, file)) {
        let _ = fs::remove_file(tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(windows)]
fn memory() -> Option<u64> {
    use windows_sys::Win32::System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    unsafe {
        let mut m = PROCESS_MEMORY_COUNTERS::default();
        let size = std::mem::size_of_val(&m) as u32;
        (GetProcessMemoryInfo(GetCurrentProcess(), &mut m, size) != 0)
            .then_some(m.WorkingSetSize as u64 / 1024)
    }
}
#[cfg(not(windows))]
fn memory() -> Option<u64> {
    fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|s| {
            s.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
}
impl TunnelHealth {
    fn record_sample(&self, sample: Sample) {
        let (trigger, counts_pending) = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let trigger = state.replay.sample(sample);
            (trigger, std::mem::take(&mut state.counts_pending))
        };
        if let Some(code) = trigger {
            self.note(code, None, 0);
        } else if counts_pending {
            crate::adaptive::changed();
        }
    }

    pub fn replay(&self) -> Value {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replay
            .report()
    }
    /// Each router owns the lifetime of its sampler. Hold only a weak reference
    /// between ticks so disconnect releases sockets immediately.
    pub async fn sample_until_drop(self, source: Weak<Router>) {
        let mut previous: Option<(Instant, u64, u64, u64, u64)> = None;
        loop {
            let interval = {
                let Some(router) = source.upgrade() else {
                    return;
                };
                let (up, down, connections) = router.traffic.totals();
                let (epoch, switch, latency, failed, hop, hops, drift, alternate) =
                    router.adaptive.telemetry();
                let mut p = Sample {
                    at: chrono::Utc::now().timestamp_millis(),
                    connections,
                    memory_kib: memory(),
                    latency_ms: latency,
                    failed,
                    failed_hop: hop,
                    hops,
                    exit_drift: drift,
                    alternate,
                    ..Default::default()
                };
                if let Some((since, u, d, n, s)) = previous {
                    let secs = since.elapsed().as_secs_f64().max(0.001);
                    p.up = (up.saturating_sub(u) as f64 / secs) as u64;
                    p.down = (down.saturating_sub(d) as f64 / secs) as u64;
                    p.network_change = n != epoch;
                    p.switched = s != switch;
                }
                previous = Some((Instant::now(), up, down, epoch, switch));
                self.record_sample(p);
                match router.adaptive.energy() {
                    Energy::Saver => 5,
                    Energy::Balanced => 3,
                    Energy::Performance => 2,
                }
            };
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn throttled_counts_are_published_without_creating_a_replay() {
        let health = TunnelHealth::default();
        health.note(Incident::LocalRefused, Some(10061), 0);
        let updates = crate::adaptive::subscribe();
        for _ in 0..26 {
            health.note(Incident::LocalRefused, Some(10061), 0);
        }
        assert!(health.0.lock().unwrap().counts_pending);
        health.record_sample(Sample::default());
        assert!(!health.0.lock().unwrap().counts_pending);
        assert!(updates.has_changed().unwrap());
        assert_eq!(health.report()["events"].as_array().unwrap().len(), 1);
        assert_eq!(health.report()["localRefusedConnections"], 27);
        assert_eq!(health.replay()["captures"], json!([]));
    }

    #[test]
    fn windows_are_bounded_and_evidence_is_typed() {
        let mut r = Replay::default();
        for n in 1..=80 {
            r.sample(Sample {
                at: n * 2000,
                ..Default::default()
            });
        }
        r.event(Incident::RemoteRefused, Some(10061), 160000);
        for n in 81..=112 {
            r.sample(Sample {
                at: n * 2000,
                network_change: n == 81,
                ..Default::default()
            });
        }
        let c = &r.report()["captures"][0];
        assert_eq!(c["complete"], true);
        assert_eq!(c["samples"].as_array().unwrap().len(), 61);
        assert_eq!(c["samples"][0]["at"], 100000);
        assert_eq!(c["samples"][60]["at"], 220000);
        assert_eq!(c["cause"], "network");
        for n in 1..=30 {
            r.event(Incident::ControllerError, None, n * 1000000);
        }
        assert_eq!(r.captures.len(), KEEP);
        assert_eq!(r.report()["captures"][0]["cause"], "local");
        assert!(serde_json::to_vec(&r.captures).unwrap().len() as u64 <= LIMIT);
    }
}
