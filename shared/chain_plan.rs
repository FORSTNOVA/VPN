use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};

pub(crate) fn native_group(name: String, members: &[String], timeout: usize, url: &str) -> Value {
    json!({"name":name,"type":"ordered-failover","proxies":members,"url":url,"hop-timeout":timeout})
}

pub(crate) type Backups = BTreeMap<String, Vec<String>>;

pub(crate) type Sessions = BTreeMap<String, String>;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProbePath {
    hops: Vec<String>,
    #[serde(default)]
    backups: Backups,
    #[serde(default)]
    sessions: Sessions,
}

impl ProbePath {
    /// Compile only the requested draft. Stored chain/session selections never enter this graph.
    pub(crate) fn compile(
        self,
        mut catalog: Vec<Value>,
        group: impl Fn(String, &[String], usize) -> Result<Value>,
        validate: impl Fn(&Value, usize) -> Result<()>,
    ) -> Result<(Vec<Value>, String)> {
        let members: HashSet<_> = self.hops.iter().chain(self.backups.values().flatten()).collect();
        let known: HashSet<_> = catalog.iter().filter_map(|node| node["name"].as_str()).collect();
        for name in &members {
            ensure!(known.contains(name.as_str()), "unknown node in probe path: {name}");
        }
        for name in self.sessions.keys() {
            ensure!(members.contains(name), "session option outside probe path: {name}");
        }
        apply_sessions(&mut catalog, &self.sessions, true)?;
        compile_chain(group, validate, false, &catalog, &self.hops, &self.backups, "__smartvpn_probe")
    }
}

pub(crate) fn apply_sessions(
    catalog: &mut [Value],
    sessions: &Sessions,
    native: bool,
) -> Result<()> {
    for proxy in catalog {
        let name = proxy["name"].as_str().context("node is missing its name")?;
        let Some(mode) = sessions.get(name) else {
            continue;
        };
        match (proxy["type"].as_str(), mode.as_str()) {
            (Some("vmess" | "vless" | "ss" | "trojan"), "mux") => {
                proxy["smartvpn-mux"] = json!(true)
            }
            (Some("vless"), "ws-early-data") => {
                ensure!(
                    proxy["network"] == "ws" && proxy["tls"] == true,
                    "WebSocket early data requires VLESS over WebSocket and TLS: {name}"
                );
                let opts = &mut proxy["ws-opts"];
                opts["max-early-data"] = json!(2048);
                opts["early-data-header-name"] = json!("Sec-WebSocket-Protocol");
            }
            (Some("hysteria2"), "keepalive") => proxy["keep-alive-interval"] = json!(5),
            (Some("tuic"), "keepalive") => {
                // Keep the heartbeat below the Windows TUIC transport's idle deadline.
                let interval = match proxy.get("heartbeat-interval") {
                    Some(v) => v
                        .as_u64()
                        .filter(|n| *n > 0)
                        .context("invalid TUIC heartbeat")?
                        .min(3000),
                    None => 3000,
                };
                proxy["heartbeat-interval"] = json!(interval);
            }
            _ => anyhow::bail!("unsupported session option {mode} for {name}"),
        }
        if native {
            proxy["smartvpn-session"] = json!(mode);
        }
    }
    Ok(())
}

pub(crate) fn compile_chain(
    group: impl Fn(String, &[String], usize) -> Result<Value>,
    validate: impl Fn(&Value, usize) -> Result<()>,
    reuse_first: bool,
    catalog: &[Value],
    hops: &[String],
    backups: &Backups,
    prefix: &str,
) -> Result<(Vec<Value>, String)> {
    ensure!(!hops.is_empty() && hops.len() <= 8, "invalid hop count");
    ensure!(
        backups.keys().all(|hop| hops.contains(hop)),
        "unknown primary hop in backup policy"
    );
    let mut generated = Vec::new();
    let mut exit = None;
    let mut all = HashSet::new();
    let mut timeout = 6;
    for (index, primary) in hops.iter().enumerate() {
        let mut members = Vec::new();
        for (candidate, name) in std::iter::once(primary)
            .chain(backups.get(primary).into_iter().flatten())
            .enumerate()
        {
            ensure!(all.insert(name), "repeated node in chain policy: {name}");
            let Some(found) = catalog.iter().find(|p| p["name"] == name.as_str()) else {
                continue;
            };
            validate(found, index)?;
            if reuse_first && index == 0 {
                members.push(name.clone());
                continue;
            }
            let mut proxy = found.clone();
            let alias = format!("{prefix}-{index}-{candidate}");
            ensure!(
                !catalog.iter().any(|p| p["name"] == alias),
                "chain alias collision: {alias}"
            );
            let object = proxy.as_object_mut().unwrap();
            object.remove("smartvpn-source");
            object.remove("dialer-proxy");
            if let Some(previous) = &exit {
                object.insert("dialer-proxy".into(), json!(previous));
            }
            object.insert("name".into(), json!(alias));
            generated.push(proxy);
            members.push(alias);
        }
        ensure!(
            !members.is_empty(),
            "no configured candidate available at hop {} ({primary})",
            index + 1
        );
        let candidates = members.len();
        exit = Some(if members.len() == 1 {
            members.pop().unwrap()
        } else {
            let alias = format!("{prefix}-{index}-policy");
            ensure!(
                !catalog.iter().any(|p| p["name"] == alias),
                "chain group collision"
            );
            generated.push(group(alias.clone(), &members, timeout)?);
            alias
        });
        timeout += 8 * candidates;
    }
    Ok((generated, exit.expect("validated non-empty chain")))
}

#[cfg(test)]
mod probe_path_tests {
    use super::*;

    fn compile(input: Value) -> Result<(Vec<Value>, String)> {
        let catalog = ["a", "b", "unused"].map(|name| json!({"name":name,"type":"trojan"}));
        serde_json::from_value::<ProbePath>(input)?.compile(
            catalog.into(), |name, members, budget| Ok(native_group(name, members, budget, "https://example.org")),
            |_, _| Ok(()),
        )
    }

    #[test]
    fn single_stage_compiles_all_candidates_with_explicit_session_modes() -> Result<()> {
        let (nodes, exit) = compile(json!({"hops":["a"],"backups":{"a":["b"]},"sessions":{"b":"mux"}}))?;
        assert!(nodes[0].get("smartvpn-session").is_none());
        assert_eq!(nodes[1]["smartvpn-session"], "mux");
        assert_eq!(nodes[2]["name"], exit);
        assert_eq!(nodes[2]["proxies"], json!([nodes[0]["name"],nodes[1]["name"]]));
        let (nodes, _) = compile(json!({"hops":["a"],"sessions":{}}))?;
        assert!(nodes[0].get("smartvpn-session").is_none());
        Ok(())
    }

    #[test]
    fn invalid_draft_references_are_rejected() {
        for request in [
            json!({"hops":[]}),
            json!({"hops":["absent"],"backups":{"absent":["a"]}}),
            json!({"hops":["a"],"backups":{"a":["missing"]}}),
            json!({"hops":["a"],"backups":{"b":["unused"]}}),
            json!({"hops":["a","b"],"backups":{"a":["b"]}}),
            json!({"hops":["a"],"sessions":{"unused":"mux"}}),
            json!({"hops":["a"],"sessions":{"a":"bad-mode"}}),
        ] {
            assert!(compile(request.clone()).is_err(), "{request}");
        }
    }
}
