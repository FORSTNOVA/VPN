use crate::{http, node, store::Store};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::{collections::HashSet, fs};

use {http_uri, yaml_serde};
#[path = "../../../../shared/subscription_catalog.rs"]
mod catalog;
pub use catalog::{Catalog, OriginalNode};
pub(crate) use catalog::sanitize_provider;
use catalog::Announcement;

pub(crate) fn validate_node(n: Value) -> Result<Value> {
    let n = catalog::normalize_node(n)?;
    #[cfg(feature = "clash-kernel")]
    serde_json::from_value::<clash_lib::config::internal::proxy::OutboundProxyProtocol>(n.clone())
        .map_err(|_| anyhow::anyhow!("invalid kernel proxy schema"))?;
    #[cfg(all(feature = "smartvpn-engine", not(feature = "clash-kernel")))]
    smartvpn_engine_core::config_bridge::validate_node(&n)?;
    Ok(n)
}

pub(crate) fn parse(text: &str) -> Result<Catalog> {
    parse_with(text, validate_node)
}

fn parse_subscription(text: &str) -> Result<Catalog> {
    let names = std::cell::RefCell::new(HashSet::new());
    parse_with(text, |node| {
        let mut node = validate_source_node(node)?;
        let raw_name = node["name"].as_str().unwrap();
        let mut seen = names.borrow_mut();
        // The parser indexes originals by name, before a subscription prefix or label is known.
        if !seen.insert(raw_name.to_owned()) {
            node["name"] = Value::String(unique_node_name(&mut seen, raw_name, ""));
        }
        Ok(node)
    })
}

#[cfg(feature = "smartvpn-engine")]
fn parse_with(text: &str, validate: impl Fn(Value) -> Result<Value>) -> Result<Catalog> {
    // Retain each original expression for the native preview, including its
    // rejection reason. Configuration and preview use the same engine parser.
    catalog::parse(text, true, validate)
}

#[cfg(not(feature = "smartvpn-engine"))]
fn parse_with(text: &str, validate: impl Fn(Value) -> Result<Value>) -> Result<Catalog> {
    let mut catalog = catalog::parse(text, false, validate)?;
    catalog.rules = catalog.rules.into_iter().filter_map(|raw| {
        crate::config::import_rule(&raw, |name| catalog.rule_providers.get_key_value(name).map(|(k, _)| k.clone())).map(|rule| rule.line)
    }).collect();
    Ok(catalog)
}

fn read_catalog(raw: &str) -> Result<Catalog> {
    let mut c: Catalog = serde_json::from_str(raw)?;
    let count = c.proxies.len();
    c.proxies = c
        .proxies
        .into_iter()
        .filter_map(|n| validate_source_node(n).ok())
        .collect();
    ensure!(
        count == 0 || !c.proxies.is_empty(),
        "cached subscription contains no usable nodes"
    );
    c.skipped += count - c.proxies.len();
    Ok(c)
}
// Providers may omit fields, particularly expiry on non-expiring plans.
fn userinfo(header: Option<&str>) -> Option<Value> {
    let mut info = json!({});
    for field in header?
        .split(';')
        .map(str::trim)
        .filter(|field| !field.is_empty())
    {
        let (key, value) = field.split_once('=')?;
        let key = key.trim();
        if info.get(key).is_some() {
            return None;
        }
        info[key] = match key {
            "expire" => json!(value.trim().parse::<i64>().ok()?),
            "upload" | "download" | "total" => json!(value.trim().parse::<u64>().ok()?),
            _ => return None,
        };
    }
    (!info.as_object().unwrap().is_empty()).then_some(info)
}
pub(crate) fn source_label(source: &str) -> Result<String> {
    if is_web_source(source) {
        return Ok(crate::store::web_url(source)?.host_str().unwrap().into());
    }
    let catalog = parse_subscription(source)?;
    Ok(catalog.proxies[0]["name"].as_str().unwrap().into())
}
fn is_web_source(source: &str) -> bool {
    source.split_once(':').is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    })
}
fn download(url: &str, port: Option<u16>) -> Result<(Catalog, Option<Value>)> {
    if !is_web_source(url) {
        return Ok((parse_subscription(url)?, None));
    }
    let agent = http::subscription_agent(url, port)?;
    let resp = http::subscription_get(&agent, url)?;
    let quota = userinfo(resp.header("Subscription-Userinfo"));
    let bytes = http::body(resp)?;
    let text = std::str::from_utf8(&bytes)?;
    let primary = parse_subscription(text);
    if primary.as_ref().is_err_and(|e| e.is::<Announcement>()) {
        let mut alternate = crate::store::web_url(url)?;
        if !alternate.query_pairs().any(|(k, v)| k == "cla" && v == "1") {
            let pairs: Vec<_> = alternate
                .query_pairs()
                .filter(|(k, _)| k != "cla")
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            alternate
                .query_pairs_mut()
                .clear()
                .extend_pairs(pairs)
                .append_pair("cla", "1");
            let retry = http::subscription_get(&agent, alternate.as_str())?;
            let quota = userinfo(retry.header("Subscription-Userinfo"));
            let mut doc = parse_subscription(std::str::from_utf8(&http::body(retry)?)?)?;
            doc.applied_format = "cla=1".into();
            return Ok((doc, quota));
        }
    }
    primary.map(|doc| (doc, quota))
}

pub(crate) fn start_refresh(dir: std::path::PathBuf, port: Option<u16>) -> std::thread::JoinHandle<Result<()>> {
    std::thread::spawn(move || {
        let mut store = Store::background(&dir)?;
        let sources = store.subscriptions()?;
        let last = store.pref("mergeAt")?;
        let hours = store.pref("mergeHours")?;
        if !due(
            hours.as_i64().unwrap(),
            last.as_i64().unwrap(),
            chrono::Utc::now().timestamp(),
        ) {
            return Ok(());
        }
        let mut downloads = Vec::new();
        for source in sources.iter().filter(|source| source["enabled"] == true) {
            let (doc, quota) = download(source["url"].as_str().unwrap(), port)?;
            downloads.push((source["id"].as_str().unwrap(), doc, quota));
        }
        if downloads.is_empty() {
            return Ok(());
        }
        // The worker owns this connection. Dropping it rolls back on any error.
        store.db.execute_batch("BEGIN IMMEDIATE")?;
        if store.subscriptions()? != sources
            || store.pref("mergeAt")? != last
            || store.pref("mergeHours")? != hours
        {
            return Ok(());
        }
        for (id, doc, quota) in downloads {
            store.save_download(id, &doc, quota)?;
        }
        store.merge_sources(false, None)?;
        store.db.execute_batch("COMMIT")?;
        Ok(())
    })
}
pub(crate) fn due(hours: i64, last: i64, now: i64) -> bool {
    hours > 0 && now.saturating_sub(last) >= hours * 3600
}

fn reserved_node_name(name: &str) -> bool {
    matches!(name, "" | "DIRECT" | "REJECT" | "SmartVPN" | "GLOBAL")
}

fn validate_source_node(mut node: Value) -> Result<Value> {
    let name = node["name"].as_str().context("missing subscription node name")?;
    if !reserved_node_name(name.trim()) {
        return validate_node(node);
    }
    // Validate the endpoint under its standalone name. Keep the provider's name until
    // publishing, when the merge prefix, source label and other nodes are known.
    let standalone = unique_node_name(&mut HashSet::new(), name, "");
    let raw_name = std::mem::replace(&mut node["name"], Value::String(standalone));
    let mut node = validate_node(node)?;
    node["name"] = raw_name;
    Ok(node)
}

fn unique_node_name(seen: &mut HashSet<String>, name: &str, label: &str) -> String {
    let name = name.trim();
    if !reserved_node_name(name) && seen.insert(name.to_owned()) {
        return name.to_owned();
    }
    let label = label.trim();
    let base = if label.is_empty() {
        name.to_owned()
    } else {
        let labeled = format!("{name} ({label})").trim_start().to_owned();
        if seen.insert(labeled.clone()) {
            return labeled;
        }
        labeled
    };
    let mut n = 2;
    loop {
        let candidate = format!("{base} ({n})").trim_start().to_owned();
        if seen.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn disambiguate_catalog(doc: &mut Catalog) -> Result<()> {
    let mut seen = HashSet::new();
    let mut originals = std::mem::take(&mut doc.originals);
    for proxy in &mut doc.proxies {
        let raw_name = proxy["name"].as_str().context("missing subscription node name")?;
        let unique = unique_node_name(&mut seen, raw_name, "");
        if let Some(original) = originals.remove(raw_name) {
            doc.originals.insert(unique.clone(), original);
        }
        proxy["name"] = Value::String(unique);
    }
    Ok(())
}

impl Store {
    pub fn source_id(&self, id: Option<&str>) -> Result<String> {
        if let Some(id) = id {
            return Ok(id.into());
        }
        let active = self.settings()?["subscriptionUrl"]
            .as_str()
            .unwrap()
            .to_owned();
        if active == "__merged__" {
            return Ok(active);
        }
        if active.is_empty() {
            return Ok(self
                .db
                .query_row(
                    "SELECT id FROM subscriptions WHERE enabled ORDER BY rowid LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .context("no enabled subscription")?);
        }
        Ok(self
            .db
            .query_row("SELECT id FROM subscriptions WHERE url=?", [active], |r| {
                r.get(0)
            })
            .context("unknown current subscription")?)
    }
    fn sub_url(&self, id: &str) -> Result<String> {
        Ok(self
            .db
            .query_row("SELECT url FROM subscriptions WHERE id=?", [id], |r| {
                r.get(0)
            })
            .context("unknown subscription")?)
    }
    pub(crate) fn cached(&self, id: &str) -> Result<Option<Catalog>> {
        let raw: Option<String> = self
            .db
            .query_row("SELECT doc FROM catalogs WHERE id=?", [id], |r| r.get(0))
            .optional()?;
        raw.map(|s| read_catalog(&s)).transpose()
    }
    fn save_download(&mut self, id: &str, doc: &Catalog, quota: Option<Value>) -> Result<()> {
        let tx = self.db.savepoint()?;
        tx.execute(
            "INSERT OR REPLACE INTO catalogs VALUES(?,?,unixepoch())",
            params![id, serde_json::to_string(doc)?],
        )?;
        if let Some(info) = quota {
            tx.execute(
                "INSERT OR REPLACE INTO quotas VALUES(?,?,unixepoch())",
                params![id, info.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
    /// Download with no write transaction held. Revalidate source identities
    /// before publishing so an edit, delete, or cancellation wins the race.
    pub(crate) fn refresh_job(
        &mut self,
        path: &str,
        id: &str,
        port: Option<u16>,
        progress: &crate::tasks::Progress,
    ) -> Result<Value> {
        let sources = self.subscriptions()?;
        let selection = self.settings()?["subscriptionUrl"].clone();
        let merge = path.ends_with("/merge") || id == "__merged__";
        let mut downloads = Vec::new();
        let mut warnings = Vec::new();
        let selected = sources
            .iter()
            .filter(|s| {
                if merge {
                    s["enabled"] == true
                } else {
                    s["id"] == id
                }
            })
            .collect::<Vec<_>>();
        progress.begin("刷新订阅", selected.len() as u64);
        for source in selected {
            progress.check()?;
            let key = source["id"].as_str().context("missing id")?;
            let url = source["url"].as_str().context("missing subscription")?;
            if path.ends_with("/quota") {
                ensure!(is_web_source(url), "inline node has no subscription quota");
                let resp = http::subscription_get(&http::subscription_agent(url, port)?, url)?;
                let quota = userinfo(resp.header("Subscription-Userinfo"))
                    .context("missing or invalid quota header")?;
                progress.check()?;
                let tx = self
                    .db
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                ensure!(
                    tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM subscriptions WHERE id=? AND url=?)",
                        params![key, url],
                        |r| r.get::<_, bool>(0)
                    )?,
                    "订阅已更改"
                );
                tx.execute(
                    "INSERT OR REPLACE INTO quotas VALUES(?,?,unixepoch())",
                    params![key, quota.to_string()],
                )?;
                tx.commit()?;
                return Ok(json!({"id":key,"userInfo":quota}));
            }
            match download(url, port) {
                Ok((doc, quota)) => downloads.push((key, doc, quota)),
                Err(error) => {
                    if !merge && self.cached(key)?.is_none() {
                        return Err(error);
                    }
                    warnings.push(json!({"id":key,"error":http::redact(&error.to_string())}));
                }
            }
            progress.add(1);
        }
        progress.check()?;
        self.db.execute_batch("BEGIN IMMEDIATE")?;
        ensure!(
            self.subscriptions()? == sources && self.settings()?["subscriptionUrl"] == selection,
            "订阅已更改，请重新刷新"
        );
        progress.check()?;
        for (key, doc, quota) in downloads {
            self.save_download(key, &doc, quota)?;
        }
        let mut result = if merge {
            let mut result = self.merge_sources(false, None)?;
            if let Some(list) = result["warnings"].as_array_mut() {
                list.extend(warnings);
            }
            result
        } else {
            let mut doc = self.cached(id)?.context("no subscription cache")?;
            if warnings.is_empty() {
                self.set_pref("mergeAt", &json!(chrono::Utc::now().timestamp()))?;
            }
            let url = self.sub_url(id)?;
            if !path.ends_with("/refresh")
                || path.starts_with("/api/nodes/")
                || selection == url
                || selection == ""
            {
                self.publish(&url, &mut doc)?;
            } else if selection == "__merged__" {
                self.merge_sources(false, None)?;
            }
            let mut result = json!({"nodes":doc.proxies.len(),"skipped":doc.skipped,"fromCache":!warnings.is_empty(),"warning":warnings.first().map(|w|&w["error"]),"appliedFormat":doc.applied_format});
            if path == "/api/subscriptions/refresh" {
                result["subscription"] = self
                    .subscriptions()?
                    .into_iter()
                    .find(|s| s["id"] == id)
                    .context("missing subscription")?;
            }
            result
        };
        if path.starts_with("/api/nodes/") {
            result["nodes"] = self.nodes()?["nodes"].take();
        }
        self.db.execute_batch("COMMIT")?;
        Ok(result)
    }
    fn fetch_one(&mut self, id: &str, port: Option<u16>) -> Result<(Catalog, Option<String>)> {
        let fresh = download(&self.sub_url(id)?, port);
        match fresh {
            Ok((doc, quota)) => {
                self.save_download(id, &doc, quota)?;
                Ok((doc, None))
            }
            Err(err) => match self.cached(id)? {
                Some(doc) => Ok((doc, Some(err.to_string()))),
                None => Err(err),
            },
        }
    }
    pub fn active_catalog(&self) -> Result<Catalog> {
        let raw: Option<String> = self
            .db
            .query_row("SELECT doc FROM active_catalog", [], |r| r.get(0))
            .optional()?;
        match raw {
            Some(s) => {
                let mut doc = read_catalog(&s)?;
                disambiguate_catalog(&mut doc)?;
                Ok(doc)
            }
            None => Ok(Catalog::default()),
        }
    }
    fn publish(&mut self, url: &str, doc: &mut Catalog) -> Result<()> {
        disambiguate_catalog(doc)?;
        let raw = serde_json::to_string(doc)?;
        let providers = self.dir.join("providers");
        fs::create_dir_all(&providers)?;
        let tx = self.db.savepoint()?;
        tx.execute("INSERT OR REPLACE INTO active_catalog VALUES(1,?)", [&raw])?;
        tx.execute(
            "UPDATE settings SET value=json_quote(?) WHERE key='subscriptionUrl'",
            [url],
        )?;
        tx.execute("DELETE FROM selection WHERE name NOT IN(SELECT name FROM manual_nodes UNION SELECT json_extract(value,'$.name') FROM json_each(?,'$.proxies'))",[&raw])?;
        let conflicts:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM manual_nodes JOIN json_each(?,'$.proxies') ON name=json_extract(value,'$.name'))",[&raw],|r|r.get(0))?;
        ensure!(!conflicts, "subscription name conflicts with manual node");
        let tmp = providers.join("subscription.tmp");
        fs::write(&tmp, &raw)?;
        fs::rename(tmp, providers.join("subscription.yaml"))?;
        tx.commit()?;
        Ok(())
    }
    pub fn fetch(&mut self, id: &str, activate: bool, port: Option<u16>) -> Result<Value> {
        if id == "__merged__" {
            let mut doc = self.cached(id)?.context("no merged catalog")?;
            self.publish(id, &mut doc)?;
            return Ok(json!({"nodes":doc.proxies.len(),"skipped":doc.skipped,"fromCache":true}));
        }
        let (mut doc, warning) = self.fetch_one(id, port)?;
        if warning.is_none() {
            self.set_pref("mergeAt", &json!(chrono::Utc::now().timestamp()))?;
        }
        let url = self.sub_url(id)?;
        let active = self.settings()?["subscriptionUrl"].clone();
        if activate || active == url || active == "" {
            self.publish(&url, &mut doc)?;
        } else if active == "__merged__" {
            self.merge_sources(false, None)?;
        }
        Ok(
            json!({"nodes":doc.proxies.len(),"skipped":doc.skipped,"fromCache":warning.is_some(),"warning":warning,"appliedFormat":doc.applied_format}),
        )
    }
    pub fn merge_sources(&mut self, download: bool, port: Option<u16>) -> Result<Value> {
        let mut doc = Catalog::default();
        let mut names = HashSet::new();
        let mut warnings = Vec::new();
        for (index, sub) in self.subscriptions()?.into_iter().enumerate() {
            if sub["enabled"] != true {
                continue;
            }
            let id = sub["id"].as_str().unwrap();
            let fetched = if download {
                self.fetch_one(id, port)
                    .with_context(|| format!("subscription {id} has no usable cache"))
            } else {
                self.cached(id)?
                    .with_context(|| format!("subscription {id} has no usable cache"))
                    .map(|cached| (cached, None))
            };
            let (mut cached, warning) = match fetched {
                Ok(pair) => pair,
                Err(reason) => {
                    warnings.push(json!({"id":id,"error":reason.to_string()}));
                    continue;
                }
            };
            if let Some(reason) = warning {
                warnings.push(json!({"id":id,"error":reason}))
            }
            doc.skipped += cached.skipped;
            for mut n in cached.proxies {
                n["smartvpn-source"] = sub["name"].clone();
                let original_name = n["name"].as_str().unwrap();
                let name = format!(
                    "{}{}",
                    sub["prefix"].as_str().unwrap(),
                    original_name
                );
                let unique = unique_node_name(&mut names, &name, sub["label"].as_str().unwrap());
                if let Some(original) = cached.originals.remove(original_name) {
                    doc.originals.insert(unique.clone(), original);
                }
                n["name"] = Value::String(unique);
                doc.proxies.push(n);
            }
            #[cfg(not(feature = "smartvpn-engine"))]
            let mut renamed = std::collections::BTreeMap::new();
            for (name, provider) in cached.rule_providers {
                let key = format!("source-{index}-{name}");
                #[cfg(not(feature = "smartvpn-engine"))]
                renamed.insert(name, key.clone());
                doc.rule_providers.insert(key, provider);
            }
            #[cfg(feature = "smartvpn-engine")]
            doc.rules.extend(cached.rules);
            #[cfg(not(feature = "smartvpn-engine"))]
            doc.rules.extend(cached.rules.iter().filter_map(|raw| {
                crate::config::import_rule(raw, |name| renamed.get(name).cloned())
                    .map(|rule| rule.line)
            }));
        }
        ensure!(!doc.proxies.is_empty(), "no enabled subscription nodes");
        self.db.execute(
            "INSERT OR REPLACE INTO catalogs VALUES('__merged__',?,unixepoch())",
            [serde_json::to_string(&doc)?],
        )?;
        self.publish("__merged__", &mut doc)?;
        self.set_pref("mergeAt", &json!(chrono::Utc::now().timestamp()))?;
        Ok(json!({"nodes":doc.proxies.len(),"warnings":warnings}))
    }
    pub fn quota(&self, id: &str, port: Option<u16>) -> Result<Value> {
        let url = self.sub_url(id)?;
        ensure!(is_web_source(&url), "inline node has no subscription quota");
        let agent = http::subscription_agent(&url, port)?;
        let resp = http::subscription_get(&agent, &url)?;
        let quota = userinfo(resp.header("Subscription-Userinfo"))
            .context("missing or invalid quota header")?;
        self.db.execute(
            "INSERT OR REPLACE INTO quotas VALUES(?,?,unixepoch())",
            params![id, quota.to_string()],
        )?;
        Ok(json!({"id":id,"userInfo":quota}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_published_names(store: &Store, expected: &[&str]) -> Catalog {
        let raw: String = store.db.query_row("SELECT doc FROM active_catalog", [], |r| r.get(0)).unwrap();
        assert_eq!(fs::read_to_string(store.dir.join("providers/subscription.yaml")).unwrap(), raw);
        let doc: Catalog = serde_json::from_str(&raw).unwrap();
        let names: Vec<_> = doc.proxies.iter().map(|n| n["name"].as_str().unwrap()).collect();
        assert_eq!(names, expected);
        let profile: crate::config::Profile = serde_json::from_value(json!({
            "mixedPort":18080, "controllerPort":18081, "choices":names, "storedNodeNames":names,
            "proxies":[], "proxyProviders":{}, "ruleProviders":{}, "domesticDirect":false,
            "preventDnsLeaks":false
        })).unwrap();
        let mut config = profile.generate_for("test", false).unwrap();
        config["proxies"] = json!(doc.proxies);
        #[cfg(feature = "clash-kernel")]
        clash_lib::Config::Str(config.to_string()).try_parse_strict().unwrap();
        #[cfg(feature = "smartvpn-engine")]
        smartvpn_engine_core::config_bridge::build_router_from_clash_yaml(&config.to_string(), None).unwrap();
        doc
    }

    #[test]
    fn publish_disambiguates_reserved_and_duplicate_names_without_overwriting_originals() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let mut doc = Catalog::default();
        for (index, name) in [" DIRECT ", "DIRECT (2)", "REJECT", "SmartVPN", "GLOBAL", " ", "exit", "exit"]
            .into_iter().enumerate()
        {
            let proxy = json!({"name":name,"type":"socks5","server":"localhost","port":1080 + index});
            doc.originals.entry(name.into()).or_insert_with(|| OriginalNode::Clash(proxy.clone()));
            doc.proxies.push(proxy);
        }
        store.save_download("__merged__", &doc, None).unwrap();
        store.fetch("__merged__", true, None).unwrap();
        let names = ["DIRECT (2)", "DIRECT (2) (2)", "REJECT (2)", "SmartVPN (2)", "GLOBAL (2)", "(2)", "exit", "exit (2)"];
        let saved = assert_published_names(&store, &names);
        for (index, name) in names[..7].iter().enumerate() {
            let OriginalNode::Clash(original) = &saved.originals[*name] else { panic!("expected Clash node") };
            assert_eq!(original["port"], 1080 + index);
        }
        // A legacy catalog keyed by raw name only has provenance for the first duplicate.
        assert!(!saved.originals.contains_key("exit (2)"));
        store.add_node(&json!({"uri":"socks5://localhost:9000#manual"})).unwrap();
        doc.proxies[0]["name"] = json!(" manual ");
        assert_eq!(store.publish("conflicting", &mut doc).unwrap_err().to_string(),
            "subscription name conflicts with manual node");
        assert_published_names(&store, &names);
    }

    #[test]
    fn subscription_fetch_and_merge_preserve_each_clash_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let names = ["DIRECT", "REJECT", "SmartVPN", "GLOBAL", "", "exit", "exit"];
        let single = ["DIRECT (2)", "REJECT (2)", "SmartVPN (2)", "GLOBAL (2)", "(2)", "exit", "exit (2)"];
        for (label, port) in [("first", 1080), ("second", 2080)] {
            let proxies: Vec<_> = names.iter().enumerate().map(|(i, name)| {
                json!({"type":"socks5","name":name,"server":"localhost","port":port+i})
            }).collect();
            let sub = store.add_sub(&json!({
                "label":label, "url":json!({"proxies":proxies}).to_string()
            })).unwrap();
            let result = store.fetch(sub["id"].as_str().unwrap(), true, None).unwrap();
            assert_eq!(result["skipped"], 0);
            let doc = assert_published_names(&store, &single);
            for (i, name) in single.iter().enumerate() {
                let OriginalNode::ClashJson(original) = &doc.originals[*name] else { panic!("expected Clash JSON") };
                assert_eq!(original, &proxies[i]);
            }
        }
        let expected = ["DIRECT (first)", "REJECT (first)", "SmartVPN (first)", "GLOBAL (first)",
            "(first)", "exit", "exit (2)", "DIRECT (second)", "REJECT (second)", "SmartVPN (second)",
            "GLOBAL (second)", "(second)", "exit (second)", "exit (2) (second)"];
        store.merge_sources(false, None).unwrap();
        let doc = assert_published_names(&store, &expected);
        for proxy in &doc.proxies {
            let OriginalNode::ClashJson(original) = &doc.originals[proxy["name"].as_str().unwrap()]
                else { panic!("expected Clash JSON") };
            assert_eq!(original["port"], proxy["port"]);
        }
    }

    #[test]
    fn merge_disambiguates_identical_prefixes_and_labels_on_refresh_and_cache_replay() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        for port in 1080..1083 {
            store.add_sub(&json!({
                "label":" provider ", "prefix":"D",
                "url":format!("socks5://localhost:{port}#IRECT\nsocks5://localhost:{port}#up")
            })).unwrap();
        }
        let names = ["DIRECT (provider)", "Dup", "DIRECT (provider) (2)", "Dup (provider)",
            "DIRECT (provider) (3)", "Dup (provider) (2)"];
        for download in [true, false] {
            assert_eq!(store.merge_sources(download, None).unwrap()["nodes"], 6);
            let doc = assert_published_names(&store, &names);
            for (i, name) in names.iter().enumerate() {
                let OriginalNode::Link(link) = &doc.originals[*name] else { panic!("expected URI") };
                assert_eq!(node::parse(link, None).unwrap()["port"], 1080 + i / 2);
            }
        }
    }

    #[test]
    fn malformed_notice_endpoints_trigger_format_negotiation() {
        use base64::Engine;
        let raw = ["永久网址", "剩余流量", "过期时间"]
            .map(|name| {
                format!(
                    "vless://fixture@sample.invalid:1000:10086#{}",
                    percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC)
                )
            })
            .join("\n");
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
        assert!(parse(&encoded).err().unwrap().is::<Announcement>());
    }
    #[test]
    fn disabled_inline_subscription_can_be_added_and_fetched() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let sub = store
            .add_sub(&json!({
                "label":"sample", "enabled":false,
                "url":"hysteria2://fixture@sample.invalid:443?security=tls&fastopen=0#sample"
            }))
            .unwrap();
        let result = store.fetch(sub["id"].as_str().unwrap(), true, None).unwrap();
        assert_eq!(result["nodes"], 1);
        assert_eq!(result["skipped"], 0);
        assert_eq!(result["appliedFormat"], "uri");
        let saved = &store.subscriptions().unwrap()[0];
        assert_eq!(saved["enabled"], false);
        assert!(saved["userInfo"].is_null());
    }
    #[test]
    fn headers_and_schedule() {
        assert_eq!(
            userinfo(Some("upload=1; download=2; total=3; expire=-1")),
            Some(json!({"upload":1,"download":2,"total":3,"expire":-1}))
        );
        assert_eq!(
            userinfo(Some("total=18446744073709551615")),
            Some(json!({"total":u64::MAX}))
        );
        for header in [
            None,
            Some(""),
            Some("total=-1"),
            Some("upload=1;total=x"),
            Some("upload=1;upload=2"),
        ] {
            assert!(userinfo(header).is_none());
        }
        assert!(!due(0, 0, 3601));
        assert!(!due(1, 2, 3601));
        assert!(due(1, 2, 3602));
    }
    #[test]
    fn sanitized_policy_parses_on_both_platforms() {
        let nodes = json!([{"type":"socks5","name":"exit","server":"localhost","port":1080}]);
        let mut defs = json!({});
        for (key, behavior, format) in [
            ("zones", "domain", "yaml"),
            ("net", "ipcidr", "mrs"),
            ("ports", "classical", "text"),
        ] {
            defs[key] = json!({"type":"http","url":"https://example.invalid/feed","path":"../../outside",
                "behavior":behavior,"format":format,"interval":1,"payload":["ignored"]});
        }
        defs["default"] = json!({"type":"http","url":"http://localhost/list","behavior":"domain"});
        defs["SmartVPNChina"] = defs["zones"].clone();
        defs["local"] = json!({"type":"file","behavior":"domain","path":"secrets"});
        defs["invalid"] = json!({"type":"http","behavior":"domain","url":"file:///outside"});
        defs["unsupported"] =
            json!({"type":"http","behavior":"classical","format":"mrs","url":"http://localhost/a"});
        let valid = [
            (
                "DOMAIN-REGEX,^(foo|bar)\\.,Group",
                "DOMAIN-REGEX,^(foo|bar)\\.,SmartVPN",
            ),
            ("GEOIP,CN,DIRECT", "GEOIP,CN,DIRECT"),
            ("GEOIP,LAN,DIRECT,no-resolve", "GEOIP,LAN,DIRECT,no-resolve"),
            (
                "DST-PORT,42/80-85/100:200,REJECT-DROP",
                "DST-PORT,42/80-85/100:200,REJECT",
            ),
            ("SRC-PORT,1000,Group", "SRC-PORT,1000,SmartVPN"),
            (
                "SRC-IP-CIDR,::1/128,DIRECT,no-resolve",
                "SRC-IP-CIDR,::1/128,DIRECT,no-resolve",
            ),
            (
                "PROCESS-NAME,browser,Proxy",
                "PROCESS-NAME,browser,SmartVPN",
            ),
            (
                "PROCESS-PATH,/bin/app,REJECT",
                "PROCESS-PATH,/bin/app,REJECT",
            ),
            ("NETWORK,udp,Group", "NETWORK,UDP,SmartVPN"),
            (
                "RULE-SET,net,DIRECT,no-resolve",
                "RULE-SET,net,DIRECT,no-resolve",
            ),
            (
                "AND,((NETWORK,TCP),(OR,((RULE-SET,zones),(NOT,((DST-PORT,443)))))),Group",
                "AND,((NETWORK,TCP),(OR,((RULE-SET,zones),(NOT,((DST-PORT,443)))))),SmartVPN",
            ),
        ];
        let mut rules: Vec<_> = valid.iter().map(|(input, _)| json!(input)).collect();
        for bad in [
            "DOMAIN-WILDCARD,*,Group",
            "GEOSITE,CN,DIRECT",
            "UID,1,DIRECT",
            "DSCP,1,DIRECT",
            "SUB-RULE,(NETWORK,TCP),group",
            "IP-ASN,123,DIRECT",
            "RULE-SET,local,DIRECT",
            "DOMAIN-REGEX,[,DIRECT",
            "NOT,((NETWORK,TCP),(NETWORK,UDP)),DIRECT",
            "OR,((NETWORK,both)),DIRECT",
            "RULE-SET,absent,Group",
            "AND,((RULE-SET,absent)),DIRECT",
            "AND,((NETWORK,TCP),DIRECT",
            "IP-CIDR,10.0.0.0/33,DIRECT",
            "SRC-PORT,65536,DIRECT",
            "DST-PORT,9-1,Group",
            "NETWORK,udp,DIRECT,no-resolve",
        ] {
            rules.push(json!(bad));
        }
        #[cfg(feature = "smartvpn-engine")]
        assert!(parse(&json!({"proxies":nodes,"rules":[null]}).to_string()).is_err());
        #[cfg(not(feature = "smartvpn-engine"))]
        rules.push(Value::Null);
        let doc = parse(&json!({"proxies":nodes,"rules":rules,"rule-providers":defs}).to_string())
            .unwrap();
        #[cfg(not(feature = "smartvpn-engine"))]
        assert_eq!(doc.rules, valid.map(|(_, out)| out));
        #[cfg(feature = "smartvpn-engine")]
        assert_eq!(json!(doc.rules), json!(rules));
        assert_eq!(doc.rule_providers.len(), 4);
        for (name, provider) in &doc.rule_providers {
            assert_eq!(
                provider["interval"],
                if name == "default" { 86400 } else { 300 }
            );
            assert!(provider.get("payload").is_none());
            assert!(
                regex::Regex::new(r"^providers/sub-rules/[0-9a-f]{64}\.(txt|yaml|mrs)$")
                    .unwrap()
                    .is_match(provider["path"].as_str().unwrap())
            );
        }
        for android in [true, false] {
            for domestic in [true, false] {
                let profile:crate::config::Profile=serde_json::from_value(json!({"mixedPort":18080,"controllerPort":18081,
                    "choices":["exit"],"proxies":[{"name":"exit","server":"localhost","port":1080}],"proxyProviders":{},
                    "ruleProviders":{"SmartVPNChina":"china.txt"},"domesticDirect":domestic,"preventDnsLeaks":true,"webRtcProtection":true,
                    "importPolicy":true,"subscriptionRules":doc.rules,"subscriptionRuleProviders":doc.rule_providers})).unwrap();
                let cfg = profile.generate_for("fixture", android).unwrap();
                #[cfg(feature = "clash-kernel")]
                clash_lib::Config::Str(cfg.to_string())
                    .try_parse_strict()
                    .unwrap();
                assert_eq!(cfg["rule-providers"].as_object().unwrap().len(), 5);
                let rules = cfg["rules"].as_array().unwrap();
                let idx = |s: &str| rules.iter().position(|r| r == s).unwrap();
                assert_eq!(
                    &rules[..3],
                    &[
                        json!("DST-PORT,53,REJECT"),
                        json!("DST-PORT,853,REJECT"),
                        json!("AND,((NETWORK,UDP),(DST-PORT,3478/5349/19302-19309)),REJECT")
                    ]
                );
                for (kind, nets) in [
                    ("IP-CIDR", crate::config::LAN_V4),
                    ("IP-CIDR6", crate::config::LAN_V6),
                ] {
                    for net in nets {
                        let pos = idx(&format!("{kind},{net},DIRECT,no-resolve"));
                        assert!(pos > 2 && pos < idx(valid[0].1));
                    }
                }
                assert_eq!(rules.last().unwrap(), "MATCH,SmartVPN");
                assert_eq!(rules.contains(&json!("GEOIP,CN,DIRECT")), domestic);
                assert!(!rules.iter().any(|r| {
                    let line = r.as_str().unwrap();
                    line.starts_with("AND,((NETWORK,TCP),(DOMAIN-SUFFIX,")
                        || line.contains("(DST-PORT,443),(RULE-SET,SmartVPNChina)")
                }));
                #[cfg(feature = "smartvpn-engine")]
                {
                    assert!(rules.contains(&json!("NETWORK,UDP,SmartVPN")));
                    assert!(rules.contains(&json!("DST-PORT,42/80-85/100:200,REJECT")));
                    let issues = cfg["smartvpn-policy-issues"].as_object().unwrap();
                    for (i, line) in doc.rules.iter().enumerate() {
                        if i >= valid.len() || line.contains("RULE-SET") {
                            assert!(issues[&i.to_string()].is_string(), "no reason for {line}");
                        }
                    }
                    assert!(!rules
                        .iter()
                        .any(|r| r.as_str().unwrap().contains("RULE-SET,")));
                }
                let china = if android {
                    "RULE-SET,SmartVPNChina,DIRECT,no-resolve"
                } else {
                    "RULE-SET,SmartVPNChina,DIRECT"
                };
                assert_eq!(
                    rules.contains(&json!(china)),
                    domestic && !cfg!(feature = "smartvpn-engine")
                );
                assert_eq!(
                    cfg["dns"]["default-nameserver"],
                    json!(["223.5.5.5", "119.29.29.29"])
                );
                assert_eq!(
                    cfg["dns"]["proxy-server-nameserver"],
                    json!(["223.5.5.5", "119.29.29.29", "https://223.5.5.5/dns-query"])
                );
                assert_eq!(
                    cfg["dns"]["nameserver"],
                    json!([
                        "https://1.1.1.1/dns-query#SmartVPN",
                        "https://8.8.8.8/dns-query#SmartVPN"
                    ])
                );
                if android {
                    for filter in ["*.localdomain", "+.home.arpa"] {
                        assert!(cfg["dns"]["fake-ip-filter"]
                            .as_array()
                            .unwrap()
                            .contains(&json!(filter)));
                    }
                }
            }
        }
    }
    #[test]
    fn mixed_subscription_and_legacy_db() {
        let nodes = json!([
            {"name":"bad","type":"ssr"},{"name":"skip","type":"snell"},
            {"name":"hy","server":"localhost","type":"hysteria2","password":"fixture","port":"443","upmbps":"100 mbps","down":"3000 Mbps","skip-cert-verify":"0","alpn":"h3"}
        ]);
        let yaml = yaml_serde::to_string(&json!({"proxies":nodes})).unwrap();
        let parsed = parse(&yaml).unwrap();
        assert_eq!(parsed.proxies.len(), 1);
        let n = &parsed.proxies[0];
        assert_eq!(
            (n["up"].as_u64(), n["down"].as_u64()),
            (Some(100), Some(3000))
        );
        assert_eq!(n["alpn"], json!(["h3"]));
        assert_eq!(n["skip-cert-verify"], false);
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(temp.path()).unwrap();
        store
            .db
            .execute(
                "INSERT INTO active_catalog VALUES(1,?)",
                [json!({"rules":[],"proxies":nodes}).to_string()],
            )
            .unwrap();
        drop(store);
        assert_eq!(
            Store::open(temp.path()).unwrap().configs().unwrap(),
            parsed.proxies
        );
        for (raw, expected) in [("1 Gbps", 1000), ("500 kbps", 1), ("200", 200)] {
            let mut n = n.clone();
            n["up"] = json!(raw);
            node::prepare_for_kernel(&mut n).unwrap();
            assert_eq!(n["up"], expected);
        }
    }
    #[test]
    fn mixed_uri_formats() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let vm = STANDARD.encode(r#"{"ps":"vm","port":"443","add":"localhost","id":"00000000-0000-4000-8000-000000000002"}"#);
        let text=format!("hy2://pw@host:443?upmbps=9&x=1#hy\nvless://00000000-0000-4000-8000-000000000003@host:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ff&fp=chrome&support-x25519mlkem768=0#vl\ntuic://00000000-0000-4000-8000-000000000001:pw@host:443?alpn=h3#tu\ntrojan://pw@host:443?future=1#tr\nvmess://{vm}\nss://YWVzLTEyOC1nY206cA@host:443#ss\nsocks://host:1080#sk\nmalformed\nssr://bad");
        for encoded in [&text, &STANDARD.encode(&text)] {
            let d = parse(encoded).unwrap();
            assert_eq!(d.proxies.len(), 7);
            assert_eq!(d.proxies[0]["up"], 9);
            assert_eq!(d.proxies[1]["reality-opts"]["short-id"], "ff");
            assert_eq!(d.proxies[1]["reality-opts"]["support-x25519mlkem768"], false);
        }
    }
    #[test]
    fn sing_box_outbounds() {
        let d=parse(&json!({"outbounds":[{"type":"direct"},{"type":"trojan","tag":"one","server":"localhost","server_port":"443","password":"pw","tls":{"enabled":true,"insecure":"false","server_name":"example.invalid","alpn":"h2"},"transport":{"type":"grpc","service_name":"test"}}]}).to_string()).unwrap();
        assert_eq!(d.applied_format, "sing-box");
        assert_eq!(d.proxies.len(), 1);
        assert_eq!(d.proxies[0]["grpc-opts"]["grpc-service-name"], "test");
        assert_eq!(d.proxies[0]["alpn"], json!(["h2"]));
    }
    #[test]
    fn uri_lists_and_bad_subscriptions() {
        let doc = parse("socks5://one:1080#a\nsocks5://two:1080#b").unwrap();
        assert_eq!(doc.proxies.len(), 2);
        for input in [
            "",
            "proxies: []",
            "proxies: [{name: 到期}]",
            "proxies: [{name: invalid, server: a, type: unknown, port: 1}]",
            "proxies: [{name: invalid, server: a, type: trojan, port: 1}]",
        ] {
            assert!(parse(input).is_err());
        }
        assert_eq!(
            http::redact("contact https://user:pass@example.invalid/path?token=secret"),
            "contact [redacted URL]"
        );
    }
}

#[cfg(test)]
mod download_tests {
    use super::*;
    #[test]
    fn saves_and_fetches_multiline_inline_subscription() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let source = "socks5://a:b@one.example:1080#First\nsocks5://two.example:1081#Second";
        let label = source_label(source).unwrap();
        assert_eq!(label, "First");
        let sub = store
            .add_sub(&json!({"label":label, "url":source}))
            .unwrap();
        let fetched = store
            .fetch(sub["id"].as_str().unwrap(), true, None)
            .unwrap();
        assert_eq!(fetched["nodes"], 2);
    }
    #[test]
    fn refreshes_remote_static_socks_text() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr();
        let mock = std::thread::spawn(move || {
            for body in [
                "one.test:1080:user:pass",
                "one.test:1080:user:newpass\ntwo.test:1081:user:pass",
            ] {
                let request = server.recv().unwrap();
                assert_eq!(request.url(), "/download");
                request
                    .respond(tiny_http::Response::from_string(body))
                    .unwrap();
            }
        });
        let sub = store
            .add_sub(&json!({"label":"fixture","url":format!("http://{addr}/download")}))
            .unwrap();
        let id = sub["id"].as_str().unwrap();
        for expected in [1, 2] {
            assert_eq!(store.fetch(id, true, None).unwrap()["nodes"], expected);
        }
        mock.join().unwrap();
    }

    #[test]
    fn follows_redirect_and_retries_announcements_with_clash_format() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr();
        let mock = std::thread::spawn(move || {
            for (path,payload) in [("/entry?cla=0",""),("/notice","线路公告"),("/entry?cla=1","\u{feff}proxies: [{name: sample, type: socks5, server: localhost, port: 1080}]")]{
                let request=server.recv().unwrap();
                assert_eq!(request.url(),path);
                assert!(request.headers().iter().any(|h|h.field.equiv("User-Agent") && h.value.as_str()=="clash.meta"));
                let mut resp=tiny_http::Response::from_string(payload);
                if path.ends_with("cla=0"){
                    resp=resp.with_status_code(301).with_header(tiny_http::Header::from_bytes("Location","/notice").unwrap());
                }
                request.respond(resp).unwrap();
            }
        });
        let sub = store
            .add_sub(&json!({"label":"fixture","url":format!("http://{addr}/entry?cla=0")}))
            .unwrap();
        let result = store.fetch(sub["id"].as_str().unwrap(), true, None).unwrap();
        assert_eq!(result["appliedFormat"], "cla=1");
        assert_eq!(result["nodes"], 1);
        mock.join().unwrap();
    }

    #[test]
    fn merge_sources_skips_failing_source_without_cache_when_other_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        store
            .add_sub(&json!({"label":"ok","url":"socks5://127.0.0.1:1080#ok-node","enabled":true}))
            .unwrap();
        store
            .add_sub(&json!({"label":"bad","url":"http://127.0.0.1:1/unreachable","enabled":true}))
            .unwrap();
        let merged = store.merge_sources(true, None).unwrap();
        assert_eq!(merged["nodes"], 1);
        assert_eq!(merged["warnings"].as_array().unwrap().len(), 1);
        assert_eq!(store.active_catalog().unwrap().proxies.len(), 1);
    }
}
