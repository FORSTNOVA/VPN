//! Bounded foreground checks. No credentials, parameters or URLs in task status.
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Instant,
};
#[derive(Clone, Default)]
pub struct Tasks(Arc<Mutex<Vec<Arc<Progress>>>>);
static NEXT: AtomicU64 = AtomicU64::new(1);
pub struct Job(pub Arc<Progress>, Tasks);
pub struct Progress {
    pub kind: &'static str,
    id: u64,
    phase: Mutex<&'static str>,
    since: Instant,
    cancelled: AtomicBool,
    total: AtomicU64,
    done: AtomicU64,
}
impl Progress {
    pub fn begin(&self, phase: &'static str, total: u64) {
        let mut label = self.phase.lock().unwrap();
        self.done.store(0, Relaxed);
        self.total.store(total, Relaxed);
        *label = phase;
    }
    pub fn add(&self, n: u64) {
        self.done.fetch_add(n, Relaxed);
    }
    pub fn check(&self) -> std::io::Result<()> {
        if self.cancelled.load(Relaxed) {
            Err(std::io::Error::other("任务已取消"))
        } else {
            Ok(())
        }
    }
    fn status(&self) -> Value {
        let phase = self.phase.lock().unwrap();
        json!({"id":self.id,"kind":self.kind,"stage":*phase,"elapsedMs":self.since.elapsed().as_millis(),"done":self.done.load(Relaxed),"total":self.total.load(Relaxed),"cancelled":self.cancelled.load(Relaxed)})
    }
}
impl Tasks {
    pub fn start(&self, kind: &'static str) -> Result<Job, &'static str> {
        let mut jobs = self.0.lock().unwrap();
        if jobs.len() >= 4 || jobs.iter().any(|p| p.kind == kind) {
            return Err("同类任务正在进行中，请稍候");
        }
        let p = Arc::new(Progress {
            kind,
            id: NEXT.fetch_add(1, Relaxed),
            phase: Mutex::new("排队"),
            since: Instant::now(),
            cancelled: AtomicBool::new(false),
            total: AtomicU64::new(0),
            done: AtomicU64::new(0),
        });
        jobs.push(p.clone());
        Ok(Job(p, self.clone()))
    }
    pub fn list(&self) -> Value {
        json!({"tasks":self.0.lock().unwrap().iter().map(|p|p.status()).collect::<Vec<_>>()})
    }
    pub fn cancel(&self, id: u64) -> Value {
        let jobs = self.0.lock().unwrap();
        let job = jobs.iter().find(|p| p.id == id);
        if let Some(p) = job {
            p.cancelled.store(true, Relaxed);
        }
        json!({"cancelled":job.is_some()})
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        self.1 .0.lock().unwrap().retain(|p| p.id != self.0.id);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn isolated_and_scoped() {
        let t = Tasks::default();
        let j = t.start("check").unwrap();
        assert!(t.start("check").is_err());
        let b = t.start("other").unwrap();
        j.0.begin("下载", 300);
        j.0.add(9);
        assert_eq!(t.list()["tasks"][0]["done"], 9);
        t.cancel(j.0.id);
        assert!(j.0.check().is_err());
        assert!(b.0.check().is_ok());
        drop(j);
        assert_eq!(t.list()["tasks"].as_array().unwrap().len(), 1);
        assert!(t.start("check").is_ok());
    }
}
