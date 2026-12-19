use super::{
    checks,
    store::{web_url, Store},
    Controller,
};
use anyhow::{ensure, Context, Result};
use rusqlite::params;
use serde_json::{json, Value};

pub const SCHEMA:&str="CREATE TABLE IF NOT EXISTS preferences(key TEXT PRIMARY KEY,doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,doc TEXT NOT NULL);
INSERT OR IGNORE INTO preferences VALUES('health','{\"connectTimeoutMs\":3000,\"patrolIntervalSec\":60,\"failureThreshold\":2,\"cooldownSec\":60,\"minDwellSec\":30,\"recoverySuccesses\":3}'),
('paths','{\"enabled\":false,\"intervalSec\":120,\"targets\":[{\"label\":\"YouTube\",\"url\":\"https://www.youtube.com/generate_204\",\"enabled\":true,\"builtin\":true}]}'),
('adaptive','{}'),('tuning','{}'),('regions','{}'),('exitCountries','{}'),('lockedRegion','\"\"'),('pathStatus','{}'),('mergeHours','0'),('mergeAt','0');";
pub(super) struct Scan {
    controller: Controller,
    settings: Value,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    task: std::thread::JoinHandle<Result<(Value, Vec<String>)>>,
}
impl Store {
    pub fn pref(&self, key: &str) -> Result<Value> {
        let s: String =
            self.db
                .query_row("SELECT doc FROM preferences WHERE key=?", [key], |r| {
                    r.get(0)
                })?;
        Ok(serde_json::from_str(&s)?)
    }
    pub fn set_pref(&self, key: &str, v: &Value) -> Result<()> {
        ensure!(
            self.db.execute(
                "UPDATE preferences SET doc=? WHERE key=?",
                params![v.to_string(), key]
            )? == 1,
            "unknown preference"
        );
        Ok(())
    }
    pub fn path_report(&self) -> Result<Value> {
        let mut status = self.pref("pathStatus")?;
        status["running"] = json!(self.scan.is_some());
        Ok(
            json!({"settings":self.pref("paths")?,"status":status,"limits":{"minIntervalSec":30,"maxIntervalSec":3600,"maxTargets":20}}),
        )
    }
    pub fn save_paths(&self, mut v: Value) -> Result<()> {
        ensure!(
            v["enabled"].is_boolean()
                && v["intervalSec"]
                    .as_u64()
                    .is_some_and(|n| (30..=3600).contains(&n)),
            "invalid path monitor settings"
        );
        let targets = v["targets"]
            .as_array_mut()
            .context("expected path targets")?;
        ensure!(targets.len() <= 20, "too many path targets");
        for t in targets {
            let url = t["url"].as_str().context("missing target URL")?;
            web_url(url)?;
            ensure!(
                t["enabled"].is_boolean() && t["label"].is_string(),
                "invalid path target"
            );
            t["builtin"] = json!(url == checks::TARGET);
        }
        self.set_pref("paths", &v)
    }
    pub fn run_paths(&mut self, c: &Controller, port: u16) -> Result<Value> {
        if self.scan.is_some() {
            return self.path_report();
        }
        let settings = self.pref("paths")?;
        let targets = settings["targets"]
            .as_array()
            .context("missing targets")?
            .clone();
        let active = c.active_leaf()?;
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped = cancel.clone();
        let task = std::thread::spawn(move || {
            let agent = checks::through_mixed(port)?;
            let mut results = Vec::new();
            let mut failures = Vec::new();
            let mut urls = Vec::new();
            for t in targets.iter().filter(|t| t["enabled"] == true) {
                if stopped.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let url = t["url"].as_str().context("invalid URL")?;
                let site = checks::site(&agent, t["label"].as_str().context("invalid label")?, url);
                if site["state"] != "ok" {
                    failures.push(t["label"].clone());
                    urls.push(url.to_owned());
                }
                results.push(site);
            }
            Ok((
                json!({"at":chrono::Utc::now().to_rfc3339(),"activeNode":active,"results":results,"failures":failures,"running":false}),
                urls,
            ))
        });
        self.scan = Some(Scan {
            controller: c.clone(),
            settings,
            cancel,
            task,
        });
        self.path_report()
    }
    pub fn finish_scan(&mut self, plane: &impl super::TunnelDataPlane) -> Result<()> {
        let Some(scan) = self.scan.as_ref() else {
            return Ok(());
        };
        let current = plane
            .controller()
            .is_ok_and(|c| c.secret == scan.controller.secret && c.port == scan.controller.port)
            && self.pref("paths")? == scan.settings;
        if !current {
            scan.cancel
                .store(true, std::sync::atomic::Ordering::Release);
        }
        if !scan.task.is_finished() {
            return Ok(());
        }
        let scan = self.scan.take().unwrap();
        if !current || scan.cancel.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        let result = scan
            .task
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("path worker stopped")));
        let status = match result {
            Ok((mut v, _urls)) => {
                #[cfg(feature = "smartvpn-engine")]
                if let Some((router, _)) = plane.adaptive_router() {
                    for url in _urls {
                        router.adaptive.path_failure(&url);
                    }
                    let report = router.adaptive.report();
                    if let Some(path) = report["active"].as_array().filter(|p| !p.is_empty()) {
                        v["activeNode"] = json!(path
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" → "));
                    }
                }
                v
            }
            Err(e) => {
                json!({"at":chrono::Utc::now().to_rfc3339(),"note":crate::http::redact(&e.to_string()),"failures":["monitor"]})
            }
        };
        self.set_pref("pathStatus", &status)?;
        #[cfg(feature = "smartvpn-engine")]
        smartvpn_engine_core::adaptive::changed();
        Ok(())
    }
    pub fn record_switch(&self, from: &str, to: &str, trigger: &str) -> Result<()> {
        self.db.execute("INSERT INTO events(doc) VALUES(?)",[json!({"at":chrono::Utc::now().to_rfc3339(),"fromNode":from,"toNode":to,"trigger":trigger}).to_string()])?;
        Ok(())
    }
    pub fn events(&self, limit: u32) -> Result<Vec<Value>> {
        let mut q = self
            .db
            .prepare("SELECT doc FROM events ORDER BY id DESC LIMIT ?")?;
        let rows = q.query_map([limit], |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }
}
