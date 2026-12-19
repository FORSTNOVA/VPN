//! Snapshot the handles, release the data plane, then perform network I/O.
use super::*;
pub(super) fn handles(method: &str, url: &str) -> bool {
    let path = url.split('?').next().unwrap_or("");
    matches!(
        (method, path),
        (
            "POST",
            "/api/speedtest"
                | "/api/diagnose"
                | "/api/subscriptions/quota"
                | "/api/subscriptions/refresh"
                | "/api/subscriptions/fetch"
                | "/api/subscriptions/merge"
                | "/api/nodes/fetch"
                | "/api/nodes/refresh"
                | "/api/traffic/storage"
        ) | (
            "GET",
            "/api/latency" | "/api/traffic/history" | "/api/traffic/usage" | "/api/traffic/storage"
        ) | ("GET" | "POST", "/api/nodes/latency")
    )
}
pub(super) fn prepare<P: TunnelDataPlane>(
    req: &mut Request,
    store: &Store,
    plane: &Mutex<P>,
    tasks: &tasks::Tasks,
    sampling: Option<String>,
) -> Result<Box<dyn FnOnce() -> Result<Vec<u8>> + Send>> {
    let url = url::Url::parse(&format!("http://localhost{}", req.url()))?;
    let path = url.path().to_owned();
    let write = req.method().as_str() == "POST";
    let mut bytes = Vec::new();
    req.as_reader()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 1024 * 1024, "request exceeds 1 MiB");
    let args = if bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&bytes)?
    };
    let dir = store.dir.clone();
    let query = move |key: &str| {
        url.query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    };
    if path.starts_with("/api/traffic/") {
        if write && args["compact"] == true {
            ensure!(
                !plane.lock().unwrap().status()?.connected,
                "请断开 VPN 后再压缩数据库"
            );
        }
        return Ok(Box::new(move || {
            let mut value = traffic_api::request(
                &dir,
                false,
                path.rsplit('/').next().unwrap(),
                query,
                write.then_some(&args),
            )
            .map_err(anyhow::Error::msg)?;
            value["samplingError"] = json!(sampling);
            Ok(serde_json::to_vec(&value)?)
        }));
    }
    let mut plane = plane.lock().unwrap();
    let status = plane.status()?;
    let port = status.connected.then_some(status.mixed_port);
    if path.starts_with("/api/subscriptions/")
        || matches!(path.as_str(), "/api/nodes/fetch" | "/api/nodes/refresh")
    {
        let id = if path.ends_with("/merge") {
            "__merged__".into()
        } else {
            store.source_id(
                args.get("id")
                    .map(|v| v.as_str().context("invalid subscription id"))
                    .transpose()?,
            )?
        };
        let job = tasks.start("subscription").map_err(anyhow::Error::msg)?;
        return Ok(Box::new(move || {
            Ok(serde_json::to_vec(
                &Store::background(&dir)?.refresh_job(&path, &id, port, &job.0)?,
            )?)
        }));
    }
    if path == "/api/speedtest" {
        let mb = args["megaBytes"]
            .as_u64()
            .context("invalid speed test size")?;
        let job = tasks.start("speedtest").map_err(anyhow::Error::msg)?;
        #[cfg(feature = "smartvpn-engine")]
        let router = plane.adaptive_router().map(|(r, _)| r.clone());
        return Ok(Box::new(move || {
            #[cfg(feature = "smartvpn-engine")]
            let before = router.as_ref().map(|r| r.adaptive.report());
            let value = checks::observed_speed(&dir, status.mixed_port, mb, Some(&job.0))?;
            job.0.check()?;
            #[cfg(feature = "smartvpn-engine")]
            if let (Some(before), Some(r)) = (before, router) {
                r.adaptive.speed_result(&before, &value);
            }
            Ok(serde_json::to_vec(&value)?)
        }));
    }
    let controller = plane.controller()?.clone();
    if path == "/api/diagnose" {
        let job = tasks.start("diagnose").map_err(anyhow::Error::msg)?;
        #[cfg(feature = "smartvpn-engine")]
        let name = plane
            .adaptive_router()
            .and_then(|(r, _)| r.adaptive.active_label());
        #[cfg(not(feature = "smartvpn-engine"))]
        let name: Option<String> = None;
        return Ok(Box::new(move || {
            let mut value = checks::diagnosis(&controller, status, &dir, Some(&job.0))?;
            job.0.check()?;
            if let Some(name) = name {
                value["node"] = json!(name);
            }
            Ok(serde_json::to_vec(&value)?)
        }));
    }
    let target = query("url").unwrap_or(checks::target(&dir)?);
    let timeout = query("timeout")
        .map(|v| v.parse())
        .transpose()?
        .unwrap_or(checks::DEFAULT_PROBE_TIMEOUT_MS);
    Ok(Box::new(move || {
        let value = if path == "/api/latency" {
            let name = controller.active_leaf()?;
            let (overall, delay) = controller.delay(&name, &target)?;
            json!({"node":name,"overall":overall,"delay":delay,"latency":delay,"latencyMs":delay})
        } else {
            metrics::latency(&controller, &mut Store::background(&dir)?, &target, timeout)?
        };
        Ok(serde_json::to_vec(&value)?)
    }))
}
