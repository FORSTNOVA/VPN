//! Probe a concrete prefix, pinning the previously observed candidate at each hop.
use crate::{
    config_bridge::build_router_from_clash_yaml,
    dialer::{OutboundDialer, TargetAddr},
    transport::tls::{connect_tls, TlsConfig},
};
use futures_util::{stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    io,
    time::Duration,
};
use tokio::time::{timeout, Instant};

pub struct Sample {
    ms: u64,
    phase: &'static str,
}

pub(crate) fn sample(start: Instant, phase: &'static str) -> Sample {
    Sample {
        ms: start.elapsed().as_millis().max(1) as u64,
        phase,
    }
}

pub(crate) async fn verify_relay<D: OutboundDialer + ?Sized>(
    dialer: &D,
    handshake: Option<&'static str>,
) -> io::Result<Sample> {
    // One-way proxy requests (e.g. Shadowsocks) cannot confirm the peer until data comes back.
    let host = "cp.cloudflare.com";
    let start = Instant::now();
    let stream = dialer.dial_tcp(&TargetAddr::domain(host, 443)).await?;
    let transport = handshake.map(|phase| sample(start, phase));
    let result = timeout(
        Duration::from_secs(6),
        connect_tls(stream, host, &TlsConfig::default()),
    )
    .await
    .map_err(io::Error::other)
    .and_then(|r| r);
    if let Err(e) = result {
        let completed = transport
            .as_ref()
            .map(|s| format!("{}已完成（{} ms），", s.phase, s.ms))
            .unwrap_or_default();
        return Err(io::Error::new(
            e.kind(),
            format!("{completed}转发验证（{host} TLS）：{e}"),
        ));
    }
    Ok(transport.unwrap_or_else(|| sample(start, "转发应答（含验证目标 TLS）")))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    prefix: Vec<String>,
    candidates: Vec<String>,
    sessions: HashMap<String, String>,
}

impl Stage {
    pub fn measure_blocking(&self, catalog: &[Value]) -> io::Result<Value> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(self.measure(catalog))
    }

    pub async fn measure(&self, catalog: &[Value]) -> io::Result<Value> {
        let mut names = HashSet::new();
        if self.prefix.len() >= 8
            || self.candidates.is_empty()
            || !self
                .prefix
                .iter()
                .chain(&self.candidates)
                .all(|n| !n.is_empty() && names.insert(n))
            || !self.sessions.keys().all(|n| names.contains(n))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "无效的前置路径、候选节点或会话设置",
            ));
        }
        let mut results = stream::iter(self.candidates.clone().into_iter().enumerate().map(|(index, name)| async move {
            let deadline = Duration::from_secs(8 + 4 * self.prefix.len() as u64);
            let result = timeout(deadline, self.candidate(catalog, &name)).await;
            let row = match result {
                Ok(Ok(s)) => json!({"name":name,"ms":s.ms,"phase":s.phase}),
                Ok(Err(e)) => json!({"name":name,"error":e.to_string()}),
                Err(_) => json!({"name":name,"error":format!("等待握手或转发应答超时（{} 秒）", deadline.as_secs())}),
            };
            (index, row)
        })).buffer_unordered(4).collect::<Vec<_>>().await;
        results.sort_by_key(|(i, _)| *i);
        let rows: Vec<_> = results.into_iter().map(|(_, v)| v).collect();
        let chosen = rows
            .iter()
            .filter_map(|r| Some((r["ms"].as_u64()?, r)))
            .min_by_key(|(ms, _)| *ms)
            .map(|(_, r)| r);
        Ok(json!({"selected":chosen,"candidates":rows}))
    }

    async fn candidate(&self, catalog: &[Value], name: &str) -> io::Result<Sample> {
        explicit_path(resolve_path(catalog, &self.prefix, name)?, &self.sessions)?
            .trace_handshake()
            .await
    }
}

pub(crate) fn resolve_path(
    catalog: &[Value],
    prefix: &[String],
    name: &str,
) -> io::Result<Vec<Value>> {
    prefix
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(name))
        .map(|n| {
            catalog
                .iter()
                .find(|p| p["name"] == n)
                .cloned()
                .ok_or_else(|| io::Error::other(format!("找不到节点：{n}")))
        })
        .collect()
}

pub(crate) fn explicit_path(
    nodes: Vec<Value>,
    sessions: &HashMap<String, String>,
) -> io::Result<std::sync::Arc<dyn OutboundDialer>> {
    let (router, name) = explicit_router(nodes, sessions)?;
    Ok(router.outbounds[&name].clone())
}

pub(crate) fn explicit_router(
    nodes: Vec<Value>,
    sessions: &HashMap<String, String>,
) -> io::Result<(std::sync::Arc<crate::router::Router>, String)> {
    let mut path = Vec::new();
    let mut previous = None;
    for mut proxy in nodes {
        let node = proxy["name"].as_str().unwrap().to_owned();
        let fields = proxy.as_object_mut().unwrap();
        fields.remove("dialer-proxy");
        if let Some(parent) = previous {
            fields.insert("dialer-proxy".into(), json!(parent));
        }
        if let Some(mode) = sessions.get(&node) {
            fields.insert("smartvpn-session".into(), json!(mode));
        }
        path.push(proxy);
        previous = Some(node);
    }
    let config = json!({"proxies":path,"rules":[],"proxy-groups":[],"mixed-port":0});
    let router = build_router_from_clash_yaml(&config.to_string(), None)?.router;
    let name = previous.ok_or_else(|| io::Error::other("代理路径为空"))?;
    if !router.outbounds.contains_key(&name) {
        return Err(io::Error::other(format!("无法构建到 {name} 的代理路径")));
    }
    Ok((router, name))
}
