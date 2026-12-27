//! Connection diagnostics shared by the desktop backend and the Android host.
//! Only typed events and OS codes reach disk. Never accept free-form error text.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[path = "replay.rs"]
mod replay;
const HISTORY: usize = 24;
const MAX_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Incident {
    RouteFailure,
    ExitChanged,
    ServiceStarted,
    ServiceFailed,
    TunnelStarted,
    FlowPanic,
    FlowCancelled,
    LocalRefused,
    ProxyRefused,
    ProxyConnectFailed,
    RemoteRefused,
    SocksUdpClosed,
    OwnerDenied,
    OwnerConflict,
    OwnerExited,
    OwnerLookupFailed,
    ListenerError,
    ControllerError,
    MaintenanceError,
    TunnelIo,
    TunnelPanic,
    Retrying,
    Recovered,
    Exhausted,
    Stopped,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    at: i64,
    version: String,
    code: Incident,
    #[serde(skip_serializing_if = "Option::is_none")]
    os: Option<i32>,
    #[serde(default)]
    attempt: u8,
}

#[derive(Default)]
struct ConnectionErrors {
    local_refused: u64,
    remote_refused: u64,
    proxy_refused: u64,
    proxy_other: u64,
}

impl ConnectionErrors {
    fn refused(&self) -> u64 {
        self.local_refused
            .saturating_add(self.remote_refused)
            .saturating_add(self.proxy_refused)
    }

    fn proxy_failures(&self) -> u64 {
        self.proxy_refused.saturating_add(self.proxy_other)
    }
}

#[derive(Default)]
struct State {
    replay: replay::Replay,
    path: Option<PathBuf>,
    version: String,
    events: VecDeque<Entry>,
    last_logged: HashMap<Incident, Instant>,
    first_fault: Option<Entry>,
    retrying: bool,
    exhausted: bool,
    isolated: u64,
    connections: ConnectionErrors,
    counts_pending: bool,
    write_failed: bool,
}

#[derive(Clone, Default)]
pub struct TunnelHealth(Arc<Mutex<State>>, Arc<tokio::sync::Notify>);

impl TunnelHealth {
    pub fn persistent(dir: &Path, version: &str) -> Self {
        let path = dir.join("tunnel-diagnostics.jsonl");
        let mut state = State {
            replay: replay::Replay::load(dir),
            path: Some(path.clone()),
            version: version.to_string(),
            ..Default::default()
        };
        if let Ok(meta) = path.symlink_metadata() {
            if meta.is_file() && meta.len() <= MAX_BYTES {
                if let Ok(log) = fs::read_to_string(&path) {
                    for event in log
                        .lines()
                        .rev()
                        .filter_map(|line| serde_json::from_str::<Entry>(line).ok())
                        .filter(|e| {
                            e.version.len() <= 48
                                && e.version
                                    .bytes()
                                    .all(|c| c.is_ascii_alphanumeric() || b".-+".contains(&c))
                                && (0..=253402300799999).contains(&e.at)
                        })
                        .take(HISTORY)
                    {
                        state.events.push_front(event);
                    }
                }
            }
        }
        let health = Self(Arc::new(Mutex::new(state)), Default::default());
        health.note(Incident::ServiceStarted, None, 0);
        health
    }

    pub fn report(&self) -> Value {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let errors = &state.connections;
        json!({"recovering":state.retrying,"failed":state.exhausted,
            "isolatedFlows":state.isolated,"refusedConnections":errors.refused(),
            "localRefusedConnections":errors.local_refused,
            "remoteRefusedConnections":errors.remote_refused,
            "proxyRefusedConnections":errors.proxy_refused,
            "proxyConnectFailures":errors.proxy_failures(),
            "firstFault":state.first_fault,"writeFailed":state.write_failed,
            "events":state.events.iter().rev().take(12).collect::<Vec<_>>()})
    }

    pub async fn terminal_failure(&self) {
        self.1.notified().await;
    }

    pub fn failed(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).exhausted
    }

    pub fn remote_error(&self, e: &io::Error) {
        use crate::dialer::ConnectFailure;
        #[cfg(windows)]
        {
            use crate::process_win::{lookup_failure, OwnerChange};
            if let Some((_, code)) = lookup_failure(e) {
                let event = match e.kind() {
                    io::ErrorKind::PermissionDenied => Incident::OwnerDenied,
                    io::ErrorKind::NotFound => Incident::OwnerExited,
                    _ => Incident::OwnerLookupFailed,
                };
                self.note(event, Some(code), 0);
                return;
            }
            if let Some(change) = e
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<OwnerChange>())
            {
                let event = match change {
                    OwnerChange::Ambiguous => Incident::OwnerConflict,
                    OwnerChange::Reused | OwnerChange::Missing => Incident::OwnerExited,
                };
                self.note(event, None, 0);
                return;
            }
        }
        if let Some(control) = e
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<crate::socks5::ControlFailure>())
        {
            self.note(Incident::SocksUdpClosed, control.0.raw_os_error(), 0);
        } else {
            let (incident, source) = match ConnectFailure::get(e) {
                Some(ConnectFailure::LoopbackRefused(source)) => (Incident::LocalRefused, source),
                Some(ConnectFailure::Proxy(source)) => {
                    let incident = if source.kind() == io::ErrorKind::ConnectionRefused {
                        Incident::ProxyRefused
                    } else {
                        Incident::ProxyConnectFailed
                    };
                    (incident, source)
                }
                None if e.kind() == io::ErrorKind::ConnectionRefused => {
                    (Incident::RemoteRefused, e)
                }
                None => return,
            };
            self.note(incident, source.raw_os_error(), 0);
        }
    }

    pub fn note(&self, code: Incident, os: Option<i32>, attempt: u8) {
        use Incident::*;
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // Count every outcome, including repeated failures within a journal interval.
        let counter = match code {
            FlowPanic | FlowCancelled => Some(&mut s.isolated),
            LocalRefused => Some(&mut s.connections.local_refused),
            RemoteRefused => Some(&mut s.connections.remote_refused),
            ProxyRefused => Some(&mut s.connections.proxy_refused),
            ProxyConnectFailed => Some(&mut s.connections.proxy_other),
            _ => None,
        };
        let counted = counter.is_some();
        if let Some(n) = counter {
            *n = n.saturating_add(1);
        }
        match code {
            TunnelStarted => {
                s.first_fault = None;
                s.isolated = 0;
                s.connections = ConnectionErrors::default();
                s.last_logged.clear();
                s.exhausted = false;
                s.retrying = false;
            }
            Retrying => s.retrying = true,
            Recovered | Stopped => {
                s.retrying = false;
                s.exhausted = false;
            }
            Exhausted => {
                s.exhausted = true;
                s.retrying = false;
            }
            _ => {}
        }
        // A broken upstream or a noisy flow must never flood disk or wake the UI per packet.
        if counted
            || matches!(
                code,
                SocksUdpClosed
                    | OwnerDenied
                    | OwnerConflict
                    | OwnerExited
                    | OwnerLookupFailed
                    | ListenerError
                    | MaintenanceError
                    | ControllerError
            )
        {
            if s.last_logged
                .get(&code)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(30))
            {
                // The next sampler tick publishes the accumulated count in one update.
                s.counts_pending |= counted;
                return;
            }
            s.last_logged.insert(code, Instant::now());
        }
        s.counts_pending = false;
        let event = Entry {
            at: chrono::Utc::now().timestamp_millis(),
            version: s.version.clone(),
            code,
            os,
            attempt,
        };
        if matches!(code, TunnelPanic | TunnelIo | ServiceFailed | FlowPanic)
            && s.first_fault.is_none()
        {
            s.first_fault = Some(event.clone());
        }
        if s.events.len() >= HISTORY {
            s.events.pop_front();
        }
        s.replay.event(code, os, event.at);
        s.events.push_back(event);
        if let Some(path) = s.path.as_ref() {
            s.write_failed = append(path, &s.events).is_err();
        }
        drop(s);
        if code == Exhausted {
            self.1.notify_one();
        }
        crate::adaptive::changed();
    }
}

fn append(path: &Path, events: &VecDeque<Entry>) -> io::Result<()> {
    let len = match path.symlink_metadata() {
        Ok(m) if m.is_file() => m.len(),
        Ok(_) => return Err(io::ErrorKind::InvalidInput.into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    let mut line = serde_json::to_vec(events.back().expect("new journal entry"))?;
    line.push(b'\n');
    if len + line.len() as u64 > MAX_BYTES {
        let mut recent = Vec::new();
        for e in events {
            serde_json::to_writer(&mut recent, e)?;
            recent.push(b'\n');
        }
        let tmp = path.with_extension("jsonl.tmp");
        let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        let res = f.write_all(&recent);
        drop(f);
        if let Err(err) = res.and_then(|_| fs::rename(&tmp, path)) {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        Ok(())
    } else {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?
            .write_all(&line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::ConnectFailure;

    #[test]
    fn local_bursts_keep_counts_without_masking_node_failures_or_claiming_an_outage() {
        let dir = std::env::temp_dir().join(format!("smartvpn-refused-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let health = TunnelHealth::persistent(&dir, "test");
        health.note(Incident::TunnelStarted, None, 0);
        let refused = || io::Error::new(io::ErrorKind::ConnectionRefused, "private endpoint");
        for addr in ["127.0.0.2:8080", "[::1]:8080", "[::ffff:127.0.0.1]:8080"] {
            let error = ConnectFailure::direct(addr.parse().unwrap(), refused());
            for _ in 0..9 {
                health.remote_error(&error);
            }
        }
        assert_eq!(health.report()["localRefusedConnections"], 27);
        assert_eq!(health.report()["refusedConnections"], 27);
        assert_eq!(health.report()["proxyConnectFailures"], 0);
        assert_eq!(health.replay()["captures"], json!([]));
        assert!(!dir.join("outage-replay.json").exists());

        let proxy =
            |source: io::Error| io::Error::new(source.kind(), ConnectFailure::Proxy(source));
        for _ in 0..2 {
            health.remote_error(&proxy(refused()));
        }
        health.remote_error(&proxy(io::ErrorKind::TimedOut.into()));
        for addr in ["192.168.1.8:8080", "198.18.0.4:8080", "[2001:db8::1]:80"] {
            health.remote_error(&ConnectFailure::direct(addr.parse().unwrap(), refused()));
        }
        // A protocol refusal has no confirmed socket peer.
        health.remote_error(&refused());
        let report = health.report();
        assert_eq!(report["localRefusedConnections"], 27);
        assert_eq!(report["proxyRefusedConnections"], 2);
        assert_eq!(report["proxyConnectFailures"], 3);
        assert_eq!(report["remoteRefusedConnections"], 4);
        assert_eq!(report["refusedConnections"], 33);
        assert_eq!(report["firstFault"], Value::Null);
        assert_eq!(report["isolatedFlows"], 0);
        assert_eq!(report["recovering"], false);
        assert_eq!(report["failed"], false);
        let file = dir.join("tunnel-diagnostics.jsonl");
        let log = fs::read_to_string(&file).unwrap();
        for code in [
            "local_refused",
            "proxy_refused",
            "proxy_connect_failed",
            "remote_refused",
        ] {
            assert_eq!(log.matches(code).count(), 1, "{code}");
        }
        assert!(!log.contains("private endpoint"));
        assert!(!log.contains("127.0.0.2"));
        assert!(!log.contains("]:8080"));
        assert!(!health.replay().to_string().contains("private endpoint"));
        let restarted = TunnelHealth::persistent(&dir, "test");
        assert_eq!(restarted.report()["events"][4]["code"], "local_refused");
        assert_eq!(restarted.replay()["captures"].as_array().unwrap().len(), 3);

        health.note(Incident::TunnelStarted, None, 0);
        let reset = health.report();
        for key in [
            "localRefusedConnections",
            "remoteRefusedConnections",
            "proxyRefusedConnections",
            "refusedConnections",
            "proxyConnectFailures",
        ] {
            assert_eq!(reset[key], 0, "{key}");
        }
        fs::remove_file(dir.join("outage-replay.json")).unwrap();
        fs::remove_file(file).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn diagnostics_survive_restart_without_remote_addresses_or_messages() {
        let dir = std::env::temp_dir().join(format!("smartvpn-health-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("tunnel-diagnostics.jsonl");
        let health = TunnelHealth::persistent(&dir, "test.55");
        health.note(Incident::TunnelStarted, None, 0);
        let error = io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "secret and endpoint must not be written",
        );
        for _ in 0..30 {
            health.remote_error(&error);
        }
        assert_eq!(health.report()["refusedConnections"], 30);
        let log = fs::read_to_string(&file).unwrap();
        assert_eq!(log.matches("remote_refused").count(), 1);
        assert!(!log.contains("secret"));
        fs::write(&file, vec![b' '; MAX_BYTES as usize]).unwrap();
        health.note(Incident::TunnelIo, Some(27), 0);
        health.note(Incident::Recovered, None, 1);
        let restarted = TunnelHealth::persistent(&dir, "test.55");
        assert_eq!(restarted.report()["events"][1]["code"], "recovered");
        assert_eq!(restarted.report()["events"][2]["os"], 27);
        assert!(fs::metadata(&file).unwrap().len() < MAX_BYTES);
        let replay = restarted.replay();
        assert!(!replay.to_string().contains("secret"));
        assert!(replay["captures"].as_array().unwrap().len() >= 2);
        fs::remove_file(dir.join("outage-replay.json")).unwrap();
        fs::remove_file(file).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
