use crate::{
    dialer::{BoxedStream, TargetAddr},
    router::Router,
    rule::RuleAction,
};
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct FlowCounters {
    pub id: u64,
    pub app: Option<String>,
    pub target: TargetAddr,
    pub source: SocketAddr,
    pub network: &'static str,
    pub route: String,
    pub started: Instant,
    pub upload: AtomicU64,
    pub download: AtomicU64,
    pub closed: AtomicBool,
}

/// Counters for the built-in stability test only. Separate TUN, mixed proxy
/// and direct rule traffic, including flows already retired from the meter.
#[derive(Default)]
struct CheckBytes {
    up: AtomicU64,
    down: AtomicU64,
}
impl CheckBytes {
    fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({"up":self.up.load(Relaxed),"down":self.down.load(Relaxed)})
    }
}

#[derive(Default)]
pub(crate) struct UdpIdle {
    answered: AtomicU64,
    unanswered: AtomicU64,
}

impl UdpIdle {
    pub(crate) fn record(&self, replied: bool) {
        let counter = if replied {
            &self.answered
        } else {
            &self.unanswered
        };
        counter.fetch_add(1, Relaxed);
    }

    fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "answered": self.answered.load(Relaxed),
            "unanswered": self.unanswered.load(Relaxed)
        })
    }
}

#[derive(Default)]
pub struct Traffic {
    session: std::sync::OnceLock<uuid::Uuid>,
    tun_test: Arc<CheckBytes>,
    proxy_test: Arc<CheckBytes>,
    direct_test: Arc<CheckBytes>,
    pub(crate) udp_direct: UdpIdle,
    pub(crate) udp_proxy: UdpIdle,
    enabled: AtomicBool,
    next: AtomicU64,
    retired_up: AtomicU64,
    retired_down: AtomicU64,
    flows: Mutex<BTreeMap<u64, Arc<FlowCounters>>>,
}
impl Traffic {
    pub fn transfer_report(&self) -> serde_json::Value {
        serde_json::json!({"session":self.session.get_or_init(uuid::Uuid::new_v4).to_string(),
            "tun":self.tun_test.snapshot(),"proxy":self.proxy_test.snapshot(),"direct":self.direct_test.snapshot(),
            "udpIdle":{"direct":self.udp_direct.snapshot(),"proxy":self.udp_proxy.snapshot()}})
    }
    pub(crate) fn enabled(&self) -> bool {
        self.enabled.load(Relaxed)
    }
    pub fn enable(&self) {
        self.enabled.store(true, Relaxed);
    }
    /// Session bytes (including retired flows) and the number still open.
    /// Take the same lock as acknowledge so a retired flow is counted once.
    pub fn totals(&self) -> (u64, u64, usize) {
        let flows = self.flows.lock().unwrap();
        let retired = (
            self.retired_up.load(Relaxed),
            self.retired_down.load(Relaxed),
            0,
        );
        flows.values().fold(retired, |(u, d, n), f| {
            let closed = f.closed.load(std::sync::atomic::Ordering::Acquire);
            (
                u.saturating_add(f.upload.load(Relaxed)),
                d.saturating_add(f.download.load(Relaxed)),
                n + usize::from(!closed),
            )
        })
    }
    pub fn snapshot(&self) -> Vec<Arc<FlowCounters>> {
        self.flows.lock().unwrap().values().cloned().collect()
    }
    pub fn acknowledge(&self, completed: &[u64]) {
        let mut flows = self.flows.lock().unwrap();
        for id in completed {
            if let Some(flow) = flows.remove(id) {
                self.retired_up
                    .fetch_add(flow.upload.load(Relaxed), Relaxed);
                self.retired_down
                    .fetch_add(flow.download.load(Relaxed), Relaxed);
            }
        }
    }
}

pub(crate) struct Meter(Option<Arc<FlowCounters>>, Option<Arc<CheckBytes>>);
impl Meter {
    pub fn open(
        router: &Router,
        src: SocketAddr,
        app: Option<String>,
        udp: bool,
        target: TargetAddr,
        action: &RuleAction,
    ) -> Self {
        Self::open_source(router, src, app, udp, target, action, false)
    }
    pub(crate) fn open_source(
        router: &Router,
        src: SocketAddr,
        app: Option<String>,
        udp: bool,
        target: TargetAddr,
        action: &RuleAction,
        mixed: bool,
    ) -> Self {
        if !router.traffic.enabled() {
            return Self(None, None);
        }
        let counter = match &target {
            TargetAddr::Domain(h, 443)
                if h.trim_end_matches('.')
                    .eq_ignore_ascii_case("speed.cloudflare.com") =>
            {
                Some(if matches!(action, RuleAction::Direct) {
                    router.traffic.direct_test.clone()
                } else if mixed {
                    router.traffic.proxy_test.clone()
                } else {
                    router.traffic.tun_test.clone()
                })
            }
            _ => None,
        };
        let id = router.traffic.next.fetch_add(1, Relaxed);
        let flow = Arc::new(FlowCounters {
            id,
            app,
            target,
            source: src,
            network: if udp { "udp" } else { "tcp" },
            route: match action {
                RuleAction::Direct => "DIRECT".into(),
                RuleAction::Reject => "REJECT".into(),
                RuleAction::Proxy(name) => name.clone(),
            },
            started: Instant::now(),
            upload: 0.into(),
            download: 0.into(),
            closed: false.into(),
        });
        router
            .traffic
            .flows
            .lock()
            .unwrap()
            .insert(id, flow.clone());
        Self(Some(flow), counter)
    }
    pub fn up(&self, n: usize) {
        if let Some(c) = &self.1 {
            c.up.fetch_add(n as u64, Relaxed);
        }
        if let Some(flow) = &self.0 {
            flow.upload.fetch_add(n as u64, Relaxed);
        }
    }
    pub fn down(&self, n: usize) {
        if let Some(c) = &self.1 {
            c.down.fetch_add(n as u64, Relaxed);
        }
        if let Some(flow) = &self.0 {
            flow.download.fetch_add(n as u64, Relaxed);
        }
    }
}
impl Drop for Meter {
    fn drop(&mut self) {
        if let Some(flow) = &self.0 {
            flow.closed
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }
}
pub(crate) struct MeteredStream(pub BoxedStream, pub Meter);
impl AsyncRead for MeteredStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        let result = Pin::new(&mut self.0).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            self.1.down(buf.filled().len() - start);
        }
        result
    }
}
impl AsyncWrite for MeteredStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.0).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.1.up(n);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::RuleSet;

    #[test]
    fn summary_counts_traffic_once_across_close_and_archive() {
        let router = Router::new(
            RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            Default::default(),
        );
        router.traffic.enable();
        let open = |port| Meter::open(
            &router,
            SocketAddr::from(([10, 0, 0, 2], port)),
            None,
            false,
            TargetAddr::domain("example.test", 443),
            &RuleAction::Direct,
        );
        let a = open(40001);
        let b = open(40002);
        a.up(100);
        b.down(200);
        assert_eq!(router.traffic.totals(), (100, 200, 2));
        drop(a);
        assert_eq!(router.traffic.totals(), (100, 200, 1));
        let id = router.traffic.snapshot()[0].id;
        router.traffic.acknowledge(&[id]);
        b.up(20);
        assert_eq!(router.traffic.totals(), (120, 200, 1));
        drop(b);
        let last = router.traffic.snapshot()[0].id;
        router.traffic.acknowledge(&[last]);
        assert!(router.traffic.snapshot().is_empty());
        assert_eq!(router.traffic.totals(), (120, 200, 0));
    }
}
