use super::state::RuntimeState;
use serde_json::{json, Value};
use smartvpn_engine::traffic::{FlowCounters, Traffic};
use smartvpn_store::{traffic::TrafficSample, Store};
use std::{
    sync::{atomic::Ordering, Arc},
    time::Instant,
};

pub(super) struct Monitor {
    db: Store,
    session: Option<Session>,
}
struct Session {
    key: String,
    source: Arc<Traffic>,
    completed_up: u64,
    completed_down: u64,
    previous: (Instant, u64, u64),
    active: Vec<ActiveFlow>,
}

// Keep the sample consistent without retaining a second copy of each flow's
// address, process and route in a JSON tree between UI refreshes.
struct ActiveFlow {
    flow: Arc<FlowCounters>,
    upload: u64,
    download: u64,
}

fn app_name(flow: &FlowCounters) -> &str {
    flow.app.as_deref().unwrap_or("未知应用")
}
impl Monitor {
    pub(super) fn open(home: &std::path::Path) -> Result<Self, String> {
        Ok(Self {
            db: Store::open(home.join("rust_traffic.db")).map_err(|e| e.to_string())?,
            session: None,
        })
    }
    pub(super) fn attach(&mut self, source: Arc<Traffic>) {
        source.enable();
        self.session = Some(Session {
            key: format!("{:032x}", rand::random::<u128>()),
            source,
            completed_up: 0,
            completed_down: 0,
            previous: (Instant::now(), 0, 0),
            active: Vec::new(),
        });
    }
    pub(super) fn due(&self, interval: std::time::Duration) -> bool {
        self.session
            .as_ref()
            .is_some_and(|s| s.previous.0.elapsed() >= interval)
    }
    pub(super) fn sample(&mut self) -> Result<Value, String> {
        let Some(session) = self.session.as_mut() else {
            return Ok(json!({"available":false,"reason":"未连接"}));
        };
        let (up, down) = Self::record(&self.db, session, false)?;
        let (last, last_up, last_down) = session.previous;
        let seconds = last.elapsed().as_secs_f64();
        session.previous = (Instant::now(), up, down);
        Ok(json!({
            "available":true, "uploadTotal":up, "downloadTotal":down,
            "uploadRate":((up-last_up) as f64/seconds) as u64,
            "downloadRate":((down-last_down) as f64/seconds) as u64,
            "connectionCount":session.active.len(),
        }))
    }

    fn record(db: &Store, session: &mut Session, finishing: bool) -> Result<(u64, u64), String> {
        let rows = session.source.snapshot();
        let mut active = Vec::with_capacity(if finishing {
            0
        } else {
            session.active.len().min(rows.len())
        });
        let mut samples = Vec::with_capacity(rows.len());
        let mut finished = Vec::new();
        let (mut up, mut down) = (session.completed_up, session.completed_down);
        let (mut closed_up, mut closed_down) = (0, 0);
        for row in rows {
            let closed = finishing || row.closed.load(Ordering::Acquire);
            let u = row.upload.load(Ordering::Relaxed);
            let d = row.download.load(Ordering::Relaxed);
            let app = app_name(&row);
            up += u;
            down += d;
            samples.push(TrafficSample {
                has_id: true,
                connection_key: format!("{}:{}", session.key, row.id),
                app_key: format!("app:{app}"),
                app: app.into(),
                target: row.target.to_string(),
                network: row.network.into(),
                chain: row.route.clone(),
                upload: u as i64,
                download: d as i64,
            });
            if closed {
                finished.push(row.id);
                closed_up += u;
                closed_down += d;
            } else {
                active.push(ActiveFlow {
                    flow: row,
                    upload: u,
                    download: d,
                });
            }
        }
        let now = chrono::Local::now();
        db.record_traffic_snapshot(
                &session.key,
                &samples,
                &now.format("%Y-%m-%dT%H").to_string(),
                now.timestamp(),
                &finished
                    .iter()
                    .map(|id| format!("{}:{id}", session.key))
                    .collect::<Vec<_>>(),
            )
            .map_err(|e| e.to_string())?;
        session.source.acknowledge(&finished);
        session.completed_up += closed_up;
        session.completed_down += closed_down;
        session.active = active;
        Ok((up, down))
    }

    pub(super) fn connection_rows(&self) -> Vec<Value> {
        let session = self.session.as_ref().expect("available traffic sample");
        session.active.iter().map(|sample| {
            let row = &sample.flow;
            json!({
                "process":app_name(row), "target":row.target.to_string(),
                "network":row.network, "type":"Tun", "chain":row.route,
                "upload":sample.upload, "download":sample.download,
                "durationMs":session.previous.0.duration_since(row.started).as_millis(),
            })
        }).collect()
    }
    pub(super) fn finish(&mut self) -> Result<(), String> {
        // A storage failure must be reported without retaining a dead router's flows.
        if let Some(mut session) = self.session.take() {
            Self::record(&self.db, &mut session, true)?;
        }
        Ok(())
    }
}

pub(super) fn refresh(st: &mut RuntimeState) -> Result<(), String> {
    st.traffic_snapshot = st.traffic.sample()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use smartvpn_engine::{inbound::mixed::MixedServer, router::Router, rule::RuleSet};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::{timeout, Duration},
    };

    #[test]
    fn failed_last_write_still_releases_the_traffic_source() {
        let home = std::env::temp_dir().join(format!("smartvpn-close-{}", rand::random::<u64>()));
        std::fs::create_dir(&home).unwrap();
        let mut monitor = Monitor::open(&home).unwrap();
        let router = Router::new(
            RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            Default::default(),
        );
        let source = Arc::downgrade(&router.traffic);
        monitor.attach(router.traffic.clone());
        drop(router);
        monitor.db.close().unwrap();
        assert!(monitor.finish().is_err());
        assert!(source.upgrade().is_none());
        assert!(monitor.session.is_none());
        drop(monitor);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn summary_and_detail_keep_the_same_sample_until_next_refresh() {
        let home = std::env::temp_dir().join(format!("smartvpn-monitor-{}", rand::random::<u64>()));
        std::fs::create_dir(&home).unwrap();
        let mut monitor = Monitor::open(&home).unwrap();
        let router = Arc::new(Router::new(
            RuleSet::from_lines(&["MATCH,DIRECT"]).unwrap(),
            Default::default(),
        ));
        monitor.attach(router.traffic.clone());
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        let proxy = MixedServer::bind("127.0.0.1:0".parse().unwrap(), router)
            .await
            .unwrap();
        let local = proxy.local_addr().unwrap();
        let server = tokio::spawn(proxy.serve());
        timeout(Duration::from_secs(5), async {
            let mut client = TcpStream::connect(local).await.unwrap();
            let connect = format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n");
            client.write_all(connect.as_bytes()).await.unwrap();
            let mut status = [0; 39];
            client.read_exact(&mut status).await.unwrap();
            assert_eq!(&status, b"HTTP/1.1 200 Connection Established\r\n\r\n");
            client.write_all(b"x").await.unwrap();
            let (mut peer, _) = origin.accept().await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), b'x');
            let summary = monitor.sample().unwrap();
            assert_eq!(summary["connectionCount"], 1);
            assert_eq!(summary["uploadTotal"], 1);
            assert!(summary.get("connections").is_none());
            let rows = monitor.connection_rows();
            assert_eq!(rows[0]["target"], addr.to_string());
            assert_eq!(rows[0]["upload"], 1);
            assert_eq!(rows[0]["download"], 0);

            peer.write_all(b"ok").await.unwrap();
            let mut reply = [0; 2];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ok");
            assert_eq!(monitor.connection_rows(), rows);
            assert_eq!(monitor.sample().unwrap()["downloadTotal"], 2);
            assert_eq!(monitor.connection_rows()[0]["download"], 2);
            monitor.finish().unwrap();
            assert_eq!(monitor.sample().unwrap()["available"], false);
        })
        .await
        .unwrap();
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        drop(monitor);
        std::fs::remove_dir_all(home).unwrap();
    }
}
