//! UDP reports are scoped to the pinned chain, not used as TCP path failures.
use super::{Dialer, TargetAddr};
use serde::Serialize;
use std::{
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio_util::task::AbortOnDropHandle;

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct Counts {
    sent: u64,
    replied: u64,
    idle_no_reply: u64,
    errors: u64,
    last_reply_ms: Option<u64>,
    h3: crate::family::Outcomes,
    last_h3_ms: Option<u64>,
}

#[derive(Default)]
pub(super) struct Window {
    counts: Arc<Mutex<Counts>>,
    check: Option<(Instant, AbortOnDropHandle<()>)>,
}

impl Window {
    pub(super) fn report(&self) -> serde_json::Value {
        serde_json::json!(&*self.counts.lock().unwrap())
    }

    pub(super) fn start(
        &mut self,
        checks: bool,
        node: &Dialer,
        target: &TargetAddr,
        first: &[u8],
    ) -> Flow {
        // Only the same domain, port and already permitted path. Never run a
        // synthetic probe for an IP-only flow or when path checks are disabled.
        if let TargetAddr::Domain(name, 443) = target {
            if checks
                && crate::family::initial(first)
                && self
                    .check
                    .as_ref()
                    .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(120))
            {
                let counts = self.counts.clone();
                let node = node.clone();
                let name = name.clone();
                let at = Instant::now();
                let task = tokio::spawn(async move {
                    let result = crate::protocol::capabilities::path_h3(node.as_ref(), &name).await;
                    let mut report = counts.lock().unwrap();
                    report.h3.record(result);
                    report.last_h3_ms = result.ok().map(|()| at.elapsed().as_millis() as u64);
                });
                self.check = Some((at, AbortOnDropHandle::new(task)));
            }
        }
        Flow {
            counts: self.counts.clone(),
            sent: OnceLock::new(),
        }
    }
}

pub(crate) struct Flow {
    counts: Arc<Mutex<Counts>>,
    sent: OnceLock<Instant>,
}

impl Flow {
    pub(crate) fn sent(&self) {
        self.sent
            .set(Instant::now())
            .expect("first successful datagram");
        self.counts.lock().unwrap().sent += 1;
    }
    pub(crate) fn replied(&self) {
        let mut report = self.counts.lock().unwrap();
        report.replied += 1;
        report.last_reply_ms = self.sent.get().map(|at| at.elapsed().as_millis() as u64);
    }
    pub(crate) fn no_reply(&self) {
        self.counts.lock().unwrap().idle_no_reply += 1;
    }
    pub(crate) fn failed(&self) {
        self.counts.lock().unwrap().errors += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_and_idle_retirement_are_scoped_to_the_original_path() {
        let node: Dialer = Arc::new(crate::proxy_group::Reject);
        let target = TargetAddr::domain("unreachable.invalid", 443);
        let mut first = vec![0; 1200];
        first[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
        let mut window = Window::default();
        let sample = window.start(false, &node, &target, &first);
        assert!(window.check.is_none());
        sample.sent();
        sample.replied();
        let stalled = window.start(true, &node, &target, b"not QUIC");
        stalled.sent();
        stalled.no_reply();
        assert!(window.check.is_none());
        assert_eq!(window.report()["sent"], 2);
        assert_eq!(window.report()["replied"], 1);
        assert_eq!(window.report()["idleNoReply"], 1);
        assert_eq!(window.report()["h3"]["passed"], 0);
        window = Window::default();
        sample.failed();
        assert_eq!(window.report()["errors"], 0);
        assert_eq!(window.report()["sent"], 0);
    }
}
