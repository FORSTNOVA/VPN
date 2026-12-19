use crate::token;
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use url::Url;

pub struct Store {
    pub db: Connection,
    pub(super) scan: Option<crate::monitor::Scan>,
    #[cfg(feature = "smartvpn-engine")]
    pub(super) chain_verified_until: std::cell::Cell<i64>,
    pub dir: PathBuf,
    pub direct: crate::direct::Direct,
    pub sample: Option<(Instant, u64, u64)>,
}
pub(crate) fn defaults() -> Value {
    json!({"subscriptionUrl":"","connectionMode":if cfg!(target_os="android"){"vpn"}else{"system-proxy"},"allowLan":false,"domesticWeb":false,"webRTCProtection":false,"dnsProtection":false,"importPolicy":false,"siteRoutes":[],"appGroups":[],"socksPort":0,"mihomoPath":"","wintunPath":""})
}
pub(crate) fn existing_connection(dir: &Path, flags: rusqlite::OpenFlags) -> Result<Connection> {
    let db = Connection::open_with_flags(dir.join("smartvpn.db"), flags)?;
    db.busy_timeout(Duration::from_secs(5))?;
    Ok(db)
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let db = Connection::open(dir.join("smartvpn.db"))?;
        let store = Self::init(db, dir)?;
        // Reconcile the exported file if publication was interrupted before SQL commit.
        let provider = dir.join("providers/subscription.yaml");
        let active = store.active_catalog()?;
        if !active.proxies.is_empty() {
            std::fs::create_dir_all(provider.parent().unwrap())?;
            let tmp = provider.with_extension("tmp");
            std::fs::write(&tmp, serde_json::to_vec(&active)?)?;
            std::fs::rename(tmp, provider)?;
        }
        Ok(store)
    }
    pub fn init(mut db: Connection, dir: &Path) -> Result<Self> {
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS config_rollback(id INTEGER PRIMARY KEY CHECK(id=1),data TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS subscriptions(id TEXT PRIMARY KEY,name TEXT NOT NULL,url TEXT UNIQUE NOT NULL,enabled INTEGER NOT NULL,prefix TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS manual_nodes(name TEXT PRIMARY KEY,uri TEXT NOT NULL,config TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS selection(id INTEGER PRIMARY KEY CHECK(id=1),name TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS probe_results(name TEXT PRIMARY KEY,latency_ms INTEGER,error TEXT,timestamp INTEGER NOT NULL);")?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('manual_nodes') WHERE name='added_at')",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            tx.execute("ALTER TABLE manual_nodes ADD COLUMN added_at INTEGER", [])?;
        }
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('probe_results') WHERE name='report')",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            tx.execute("ALTER TABLE probe_results ADD COLUMN report TEXT", [])?;
        }
        tx.execute_batch("CREATE TABLE IF NOT EXISTS cfnext_panels(address TEXT PRIMARY KEY)")?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS warp_selections(name TEXT PRIMARY KEY, selection TEXT NOT NULL)")?;
        tx.execute_batch(crate::history::SCHEMA)?;
        tx.execute_batch(crate::monitor::SCHEMA)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS catalogs(id TEXT PRIMARY KEY,doc TEXT NOT NULL,updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS quotas(id TEXT PRIMARY KEY,doc TEXT NOT NULL,updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS active_catalog(singleton INTEGER PRIMARY KEY CHECK(singleton=1),doc TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS chain_profiles(name TEXT PRIMARY KEY,hops TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS chain(singleton INTEGER PRIMARY KEY CHECK(singleton=1),doc TEXT NOT NULL);")?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('chain_profiles') WHERE name='backups')",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            tx.execute(
                "ALTER TABLE chain_profiles ADD COLUMN backups TEXT NOT NULL DEFAULT '{}'",
                [],
            )?;
        }
        if !tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('chain_profiles') WHERE name='sessions')", [], |r| r.get::<_,bool>(0))? {
            tx.execute("ALTER TABLE chain_profiles ADD COLUMN sessions TEXT NOT NULL DEFAULT '{}'", [])?;
        }
        for (k, v) in defaults().as_object().unwrap() {
            tx.execute(
                "INSERT OR IGNORE INTO settings VALUES(?,?)",
                params![k, v.to_string()],
            )?;
        }
        let legacy: Option<String> = tx.query_row(
            "SELECT (SELECT value FROM settings WHERE key='gameBypass')", [], |r| r.get(0)
        )?;
        if let Some(legacy) = legacy {
            let raw: String = tx.query_row("SELECT value FROM settings WHERE key='appGroups'", [], |r| r.get(0))?;
            let mut groups: Vec<Value> = serde_json::from_str(&raw)?;
            let ids = groups.iter().map(|g| g["id"].as_str().context("invalid app group id")).collect::<Result<Vec<_>>>()?;
            if let Some(group) = crate::game_migration::migrated_group(serde_json::from_str(&legacy)?, ids.into_iter()).map_err(anyhow::Error::msg)? {
                groups.push(group);
            }
            let mut groups = crate::config::parse_app_groups(Value::Array(groups))?;
            crate::config::unique_members(&mut groups, true)?;
            tx.execute("UPDATE settings SET value=? WHERE key='appGroups'", [serde_json::to_string(&groups)?])?;
            tx.execute("DELETE FROM settings WHERE key='gameBypass'", [])?;
        }
        #[cfg(target_os = "android")]
        tx.execute("UPDATE settings SET value=json_quote('vpn') WHERE key='connectionMode' AND value<>json_quote('vpn')", [])?;
        tx.commit()?;
        Ok(Self::from_connection(db, dir))
    }

    pub(crate) fn background(dir: &Path) -> Result<Self> {
        let db = existing_connection(dir, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        Ok(Self::from_connection(db, dir))
    }
    fn from_connection(db: Connection, dir: &Path) -> Self {
        Self {
            db,
            dir: dir.to_owned(),
            direct: Default::default(),
            sample: None,
            scan: None,
            #[cfg(feature = "smartvpn-engine")]
            chain_verified_until: std::cell::Cell::new(0),
        }
    }
    pub(crate) fn values(&self, sql: &str) -> Result<Vec<Value>> {
        let mut q = self.db.prepare(sql)?;
        let rows = q.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }
    pub fn settings(&self) -> Result<Value> {
        let s: String = self.db.query_row(
            "SELECT json_group_object(key,json(value)) FROM settings",
            [],
            |r| r.get(0),
        )?;
        Ok(serde_json::from_str(&s)?)
    }
    pub fn update(&mut self, data: &Value) -> Result<Value> {
        let schema = defaults();
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for (k, v) in data.as_object().context("expected settings object")? {
            ensure!(
                schema.get(k).is_some()
                    && std::mem::discriminant(&schema[k]) == std::mem::discriminant(v),
                "invalid setting {k}"
            );
            let normalized;
            let v = if k == "appGroups" {
                let mut groups = crate::config::parse_app_groups(v.clone())?;
                crate::config::unique_members(&mut groups, false)?;
                normalized = serde_json::to_value(groups)?;
                &normalized
            } else if k == "siteRoutes" {
                let rules = crate::site_routes::normalize(serde_json::from_value(v.clone())?)
                    .map_err(anyhow::Error::msg)?;
                normalized = serde_json::to_value(rules)?;
                &normalized
            } else {
                v
            };
            match k.as_str() {
                "connectionMode" => ensure!(
                    if cfg!(target_os = "android") {
                        v == "vpn"
                    } else {
                        matches!(v.as_str(), Some("system-proxy" | "tun"))
                    },
                    "invalid connection mode"
                ),
                "socksPort" => ensure!(
                    v.as_u64()
                        .is_some_and(|p| p == 0 || (1024..=65535).contains(&p)),
                    "invalid port"
                ),
                "subscriptionUrl" if v != "" && v != "__merged__" => {
                    let label = crate::subscriptions::source_label(v.as_str().unwrap())?;
                    tx.execute(
                        "INSERT INTO subscriptions VALUES(?,?,?,1,'') ON CONFLICT(url) DO NOTHING",
                        params![token()?, label, v.as_str()],
                    )?;
                }
                _ => (),
            }
            tx.execute(
                "UPDATE settings SET value=? WHERE key=?",
                params![v.to_string(), k],
            )?;
        }
        tx.commit()?;
        self.settings()
    }
    pub fn configs(&self) -> Result<Vec<Value>> {
        let mut nodes: Vec<_> = self
            .values("SELECT config FROM manual_nodes ORDER BY rowid")?
            .into_iter()
            .filter_map(|n| crate::subscriptions::validate_node(n).ok())
            .collect();
        let mut subscribed = self.active_catalog()?.proxies;
        #[cfg(feature = "smartvpn-engine")]
        for node in subscribed.iter_mut().filter(|n| n["type"] == "warp") {
            Self::apply_warp_selection(&self.db, node)?;
        }
        nodes.extend(subscribed);
        let mut names = std::collections::HashSet::new();
        ensure!(
            nodes
                .iter()
                .all(|n| names.insert(n["name"].as_str().unwrap())),
            "duplicate node name in active profile"
        );
        Ok(nodes)
    }
    pub fn chain(&self) -> Result<Value> {
        let raw: Option<String> = self
            .db
            .query_row("SELECT (SELECT doc FROM chain)", [], |r| r.get(0))?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s)?),
            None => Ok(json!({"enabled":false,"hops":[]})),
        }
    }
    fn validate_hops(&self, hops: &[String]) -> Result<()> {
        ensure!((2..=8).contains(&hops.len()), "expected 2 to 8 hops");
        let configs = self.configs()?;
        let mut seen = std::collections::HashSet::new();
        for name in hops {
            ensure!(
                seen.insert(name) && configs.iter().any(|n| n["name"] == *name),
                "unknown or repeated hop"
            )
        }
        Ok(())
    }
    pub fn profile_sessions(&self, name: &str) -> Result<crate::config::Sessions> {
        let raw: String = self.db.query_row("SELECT coalesce((SELECT sessions FROM chain_profiles WHERE name=?),'{}')", [name], |r| r.get(0))?;
        Ok(serde_json::from_str(&raw)?)
    }
    pub fn profile_backups(&self, name: &str) -> Result<crate::config::Backups> {
        let doc: String = self.db.query_row(
            "SELECT coalesce((SELECT backups FROM chain_profiles WHERE name=?),'{}')",
            [name],
            |r| r.get(0),
        )?;
        Ok(serde_json::from_str(&doc)?)
    }
    pub fn save_profile(&mut self, doc: &Value) -> Result<Value> {
        #[derive(serde::Deserialize)]
        struct Profile {
            name: String,
            original: String,
            hops: Vec<String>,
            #[serde(default)]
            backups: crate::config::Backups,
            #[serde(default)]
            sessions: crate::config::Sessions,
        }
        let p: Profile = serde_json::from_value(doc.clone())?;
        ensure!(!p.name.trim().is_empty(), "empty chain name");
        self.validate_hops(&p.hops)?;
        ensure!(p.sessions.keys().all(|n| p.hops.contains(n) || p.backups.values().flatten().any(|b| b == n)), "session option outside chain");
        crate::config::apply_sessions(&mut self.configs()?, &p.sessions)?;
        crate::config::compile_chain(&self.dir, &self.configs()?, &p.hops, &p.backups, crate::config::ROUTE_PREFIX)?;
        let chain = self.chain()?;
        let tx = self.db.savepoint()?;
        if !p.original.is_empty() {
            ensure!(
                tx.execute("DELETE FROM chain_profiles WHERE name=?", [&p.original])? == 1,
                "unknown chain profile"
            );
            if p.original != p.name {
                tx.execute("UPDATE settings SET value=(SELECT json_group_array(json(CASE WHEN item.value->>'targetType'='chain' AND item.value->>'targetChainId'=?1 THEN json_set(item.value,'$.targetChainId',?2) ELSE item.value END)) FROM json_each(settings.value) item) WHERE key='appGroups'",params![p.original,p.name])?;
            }
            if chain["enabled"] == true && chain["name"] == p.original {
                tx.execute(
                    "UPDATE chain SET doc=?",
                    [json!({"name":p.name,"enabled":true,"hops":p.hops}).to_string()],
                )?;
            }
        }
        tx.execute(
            "INSERT INTO chain_profiles(name,hops,backups,sessions) VALUES(?,?,?,?)",
            params![
                p.name,
                serde_json::to_string(&p.hops)?,
                serde_json::to_string(&p.backups)?, serde_json::to_string(&p.sessions)?
            ],
        )?;
        tx.commit()?;
        Ok(json!({"ok":true}))
    }
    pub fn delete_profile(&mut self, name: &str) -> Result<()> {
        let used=self.db.query_row("SELECT EXISTS(SELECT 1 FROM settings,json_each(settings.value) g WHERE settings.key='appGroups' AND g.value->>'targetType'='chain' AND g.value->>'targetChainId'=?)",[name],|r|r.get::<_,bool>(0))?;
        ensure!(!used, "代理链正在被应用分组使用");
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        ensure!(
            tx.execute("DELETE FROM chain_profiles WHERE name=?", [name])? == 1,
            "unknown chain profile"
        );
        tx.execute(
            "DELETE FROM chain WHERE json_extract(doc,'$.name')=?",
            [name],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn set_chain(&self, doc: &Value) -> Result<Value> {
        #[derive(serde::Deserialize)]
        struct Chain {
            hops: Vec<String>,
            enabled: Option<bool>,
            name: Option<String>,
        }
        let c: Chain = serde_json::from_value(doc.clone())?;
        let active = c.enabled.unwrap_or(true);
        if active || !c.hops.is_empty() {
            self.validate_hops(&c.hops)?;
        }
        let result = json!({"enabled":active,"hops":c.hops,"name":c.name});
        self.db.execute(
            "INSERT OR REPLACE INTO chain VALUES(1,?)",
            [result.to_string()],
        )?;
        Ok(result)
    }
    pub fn selected(&self) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row("SELECT (SELECT name FROM selection)", [], |r| r.get(0))?)
    }
    pub fn select(&self, name: &str) -> Result<()> {
        self.db
            .execute("INSERT OR REPLACE INTO selection VALUES(1,?)", [name])?;
        Ok(())
    }
    pub fn nodes(&self) -> Result<Value> {
        let chain = self.chain()?;
        let selected = if chain["enabled"] == true {
            Some(
                chain["hops"]
                    .as_array()
                    .and_then(|hops| hops.last())
                    .and_then(Value::as_str)
                    .context("enabled chain has no exit")?
                    .to_owned(),
            )
        } else {
            self.selected()?
        };
        let manual = self.values("SELECT json_quote(name) FROM manual_nodes")?;
        let profiles: String = self.db.query_row(
            "SELECT json_group_object(name,json(hops)) FROM chain_profiles",
            [],
            |r| r.get(0),
        )?;
        let (backups,names,sessions):(String,String,String)=self.db.query_row("SELECT json_group_object(name,json(backups)),json_group_object(name,name),json_group_object(name,json(sessions)) FROM chain_profiles",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        let active_label:Option<String>=self.db.query_row("SELECT (SELECT name FROM subscriptions WHERE url=(SELECT json_extract(value,'$') FROM settings WHERE key='subscriptionUrl'))",[],|r|r.get(0))?;
        let verified = self.pref("regions")?;
        let observed = self.pref("exitCountries")?;
        let nodes=self.configs()?.into_iter().map(|n|json!({"name":n["name"],"type":n["type"],"warpRankings":n["warp-rankings"],"network":n["network"],"tls":n["tls"],"exitCountry":crate::regions::node_exit_country(&n,&verified,&observed),"sourceLabel":if manual.contains(&n["name"]){Some("手动节点")}else{n["smartvpn-source"].as_str().or(active_label.as_deref())},"manual":manual.contains(&n["name"]),"selected":n["name"].as_str()==selected.as_deref()})).collect::<Vec<_>>();
        Ok(
            json!({"nodes":nodes,"selectedNode":selected,"selectionMode":"manual","chain":chain,"chains":serde_json::from_str::<Value>(&profiles)?,"chainSessions":serde_json::from_str::<Value>(&sessions)?,"wsEarlyDataSupported":true,"chainBackups":serde_json::from_str::<Value>(&backups)?,"appGroupChains":serde_json::from_str::<Value>(&names)?}),
        )
    }
    pub fn cfnext_panels(&self) -> Result<Vec<Value>> {
        self.values("SELECT json_quote(address) FROM cfnext_panels ORDER BY rowid")
    }

    pub fn manual_nodes(&self) -> Result<Vec<Value>> {
        self.values("SELECT json_object('name',name,'type',json_extract(config,'$.type'),'server',json_extract(config,'$.server'),'port',json_extract(config,'$.port'),'addedAt',added_at) FROM manual_nodes ORDER BY rowid")
    }
    #[cfg(feature = "smartvpn-engine")]
    pub fn warp_input(&self, request: &smartvpn_engine_core::warp::Request) -> Result<Option<Value>> {
        let rows = self.configs()?;
        Ok(request.existing(&rows)?.cloned())
    }

    #[cfg(feature = "smartvpn-engine")]
    fn apply_warp_selection(db: &Connection, node: &mut Value) -> Result<()> {
        use rusqlite::OptionalExtension;
        let raw: Option<String> = db.query_row("SELECT selection FROM warp_selections WHERE name=?", [node["name"].as_str().unwrap()], |r| r.get(0)).optional()?;
        if let Some(raw) = raw {
            serde_json::from_str::<smartvpn_engine_core::warp::SubscriptionSelection>(&raw)?.apply(node);
        }
        Ok(())
    }

    #[cfg(feature = "smartvpn-engine")]
    pub fn save_generated(&mut self, prior: Option<&Value>, node: &Value) -> Result<()> {
        let name = node["name"].as_str().unwrap();
        let tx = self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(old) = prior {
            use rusqlite::OptionalExtension;
            let manual: Option<String> = tx.query_row("SELECT config FROM manual_nodes WHERE name=?", [name], |r| r.get(0)).optional()?;
            if let Some(raw) = manual {
                ensure!(crate::subscriptions::validate_node(serde_json::from_str(&raw)?)? == *old, "WARP 节点已修改");
                tx.execute("UPDATE manual_nodes SET config=? WHERE name=?", params![node.to_string(), name])?;
            } else {
                let raw: String = tx.query_row("SELECT value FROM active_catalog,json_each(doc,'$.proxies') WHERE json_extract(value,'$.name')=?", [name], |r| r.get(0)).context("订阅 WARP 节点已删除")?;
                let source = crate::subscriptions::validate_node(serde_json::from_str(&raw)?)?;
                let mut current = source.clone();
                Self::apply_warp_selection(&tx, &mut current)?;
                ensure!(current == *old, "测速期间订阅节点已变化，请重新优选");
                let selection = smartvpn_engine_core::warp::SubscriptionSelection::new(&source,node)?;
                tx.execute("INSERT INTO warp_selections(name,selection) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET selection=excluded.selection",params![name,serde_json::to_string(&selection)?])?;
            }
        } else {
            ensure!(tx.execute("INSERT INTO manual_nodes(name,uri,config,added_at) SELECT ?1,'',?2,unixepoch() WHERE NOT EXISTS(SELECT 1 FROM active_catalog, json_each(active_catalog.doc,'$.proxies') WHERE json_extract(value,'$.name')=?1)", params![name,node.to_string()])? == 1, "已存在同名节点");
        }
        tx.commit()?;
        Ok(())
    }
    pub fn share_node(&self, name: &str, format: &str) -> Result<String> {
        use rusqlite::OptionalExtension;
        let mut node = self.configs()?.into_iter().find(|node| node["name"] == name)
            .context("unknown node")?;
        let verified = self.pref("regions")?;
        let observed = self.pref("exitCountries")?;
        let country = crate::regions::node_exit_country(&node, &verified, &observed);
        let fields = node.as_object_mut().unwrap();
        fields.remove("smartvpn-source");
        fields.remove("warp-rankings");
        if let Some(country) = country {
            let prefix = format!("【{country}】");
            if !name.starts_with(&prefix) {
                fields.insert("name".into(), json!(format!("{prefix}{name}")));
            }
        }
        if format != "original" {
            return crate::share::render(&node, format);
        }
        let raw: Option<String> = self.db.query_row(
            "SELECT uri FROM manual_nodes WHERE name=? AND uri<>''", [name], |row| row.get(0)
        ).optional()?;
        if let Some(raw) = raw {
            let mut catalog = crate::subscriptions::parse(&raw)?;
            let original_name = catalog.proxies[0]["name"].as_str().unwrap();
            let source = catalog.originals.remove(original_name).context("missing manual share provenance")?;
            return crate::share::render_original(&node, &source);
        }
        let catalog = self.active_catalog()?;
        if let Some(source) = catalog.originals.get(name) {
            return crate::share::render_original(&node, source);
        }
        if catalog.applied_format == "sing-box"
            && catalog.proxies.iter().any(|entry| entry["name"] == name)
        {
            return crate::share::render(&node, "sing-box");
        }
        anyhow::bail!("此旧节点未记录原始格式。订阅节点可刷新订阅，或选择页面上的其它格式")
    }
    pub fn add_node(&self, data: &Value) -> Result<Value> {
        let uri = data["uri"].as_str().context("missing uri")?;
        let name = data.get("name")
            .map(|v| v.as_str().context("invalid name")).transpose()?;
        let mut catalog = crate::subscriptions::parse(uri)?;
        ensure!(catalog.proxies.len() == 1 && catalog.skipped == 0, "请只添加一个节点");
        let mut n = catalog.proxies.remove(0);
        if let Some(name) = name {
            n["name"] = json!(name);
            n = crate::subscriptions::validate_node(n)?;
        }
        let preview = data
            .get("preview")
            .map(|v| v.as_bool().context("invalid preview"))
            .transpose()?
            .unwrap_or(false);
        if !preview {
            ensure!(
                !self
                    .active_catalog()?
                    .proxies
                    .iter()
                    .any(|node| node["name"] == n["name"]),
                "name already used by subscription"
            );
            self.db.execute(
                "INSERT INTO manual_nodes(name,uri,config,added_at) VALUES(?,?,?,unixepoch())",
                params![n["name"].as_str(), uri, n.to_string()],
            )?;
        }
        Ok(
            json!({"node":{"name":n["name"],"port":n["port"],"server":n["server"],"type":n["type"]}}),
        )
    }
    pub fn remove_node(&mut self, name: &str) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        ensure!(
            tx.execute("DELETE FROM manual_nodes WHERE name=?", [name])? == 1,
            "unknown manual node"
        );
        tx.execute("DELETE FROM selection WHERE name=?", [name])?;
        tx.execute("DELETE FROM probe_results WHERE name=?1 OR EXISTS(SELECT 1 FROM json_each(report,'$.hops') WHERE value=?1)", [name])?;
        tx.commit()?;
        Ok(())
    }
    pub fn subscriptions(&self) -> Result<Vec<Value>> {
        self.values("SELECT json_object('id',id,'name',name,'label',name,'prefix',prefix,'url',url,'userInfo',json((SELECT doc FROM quotas WHERE quotas.id=subscriptions.id)),'quotaUpdatedAt',(SELECT updated FROM quotas WHERE quotas.id=subscriptions.id),'updatedAt',(SELECT updated FROM catalogs WHERE catalogs.id=subscriptions.id),'nodeCount',(SELECT json_array_length(doc,'$.proxies') FROM catalogs WHERE catalogs.id=subscriptions.id),'enabled',json(CASE enabled WHEN 1 THEN 'true' ELSE 'false' END)) FROM subscriptions ORDER BY rowid")
    }
    pub(crate) fn update_sub(&mut self, patch: &Value) -> Result<Value> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Update {
            id: String,
            label: Option<String>,
            prefix: Option<String>,
            enabled: Option<bool>,
            url: Option<String>,
        }
        let p: Update = serde_json::from_value(patch.clone())?;
        ensure!(
            p.label.is_some() || p.prefix.is_some() || p.enabled.is_some() || p.url.is_some(),
            "请提供修改内容"
        );
        let name = p.label.as_deref().map(str::trim);
        let prefix = p.prefix.as_deref().map(str::trim);
        ensure!(
            !name.is_some_and(str::is_empty)
                && !prefix.is_some_and(|s| s.chars().any(char::is_control)),
            "订阅名称或前缀无效"
        );
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let old: String = tx
            .query_row("SELECT url FROM subscriptions WHERE id=?", [&p.id], |r| {
                r.get(0)
            })
            .context("订阅不存在")?;
        let new_url = p.url.as_deref().map(str::trim).unwrap_or(&old);
        if new_url != old {
            crate::subscriptions::source_label(new_url)
                .map_err(|_| anyhow::anyhow!("订阅链接格式无效"))?;
            ensure!(
                !tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM subscriptions WHERE url=?)",
                    [new_url],
                    |r| r.get::<_, bool>(0)
                )?,
                "订阅链接已存在"
            );
            tx.execute("UPDATE settings SET value=json_quote(?1) WHERE key='subscriptionUrl' AND json_extract(value,'$')=?2",params![new_url,old])?;
            tx.execute("DELETE FROM quotas WHERE id=?", [&p.id])?;
        }
        tx.execute("UPDATE subscriptions SET name=coalesce(?1,name),prefix=coalesce(?2,prefix),enabled=coalesce(?3,enabled),url=?4 WHERE id=?5",params![name,prefix,p.enabled,new_url,p.id])?;
        tx.commit()?;
        Ok(json!({"ok":true}))
    }
    pub fn add_sub(&self, data: &Value) -> Result<Value> {
        #[derive(serde::Deserialize)]
        struct Sub {
            url: String,
            #[serde(alias = "label")]
            name: String,
            enabled: Option<bool>,
            #[serde(default)]
            prefix: String,
        }
        let sub: Sub = serde_json::from_value(data.clone())?;
        crate::subscriptions::source_label(&sub.url)?;
        let id = token()?;
        self.db.execute(
            "INSERT INTO subscriptions VALUES(?,?,?,?,?)",
            params![
                id,
                sub.name,
                sub.url,
                sub.enabled.unwrap_or(true),
                sub.prefix
            ],
        )?;
        Ok(json!({"id":id}))
    }
    pub fn probes(&self) -> Result<Vec<Value>> {
        self.values("WITH rows AS (
            SELECT CASE WHEN report IS NULL THEN json_object('name',name,'hops',json_array(name),'delay',latency_ms,'latencyMs',latency_ms,'error',error,'timestamp',timestamp,'measured',timestamp*1000) ELSE report END AS doc,
                   report IS NOT NULL AS detailed FROM probe_results
        ), ranked AS (
            SELECT doc,row_number() OVER(PARTITION BY json_extract(doc,'$.hops') ORDER BY detailed DESC,json_extract(doc,'$.measured') DESC) AS priority FROM rows
        ) SELECT doc FROM ranked WHERE priority=1 ORDER BY json_extract(doc,'$.hops')")
    }
}
pub(crate) fn install_country_db(dir: &Path) -> Result<()> {
    use std::io::{ErrorKind, Write};
    const COUNTRY: &[u8] = include_bytes!("../../../vendor/Country.mmdb");
    let path = dir.join("Country.mmdb");
    match std::fs::read(&path) {
        Ok(bytes) if bytes == COUNTRY => return Ok(()),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("reading kernel country database"),
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(COUNTRY)?;
    tmp.persist(path)
        .context("installing kernel country database")?;
    Ok(())
}

pub fn web_url(value: &str) -> Result<Url> {
    let u = Url::parse(value)?;
    ensure!(
        matches!(u.scheme(), "http" | "https") && u.has_host(),
        "expected HTTP(S) URL"
    );
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "smartvpn-engine")]
    #[test]
    fn warp_reselection_preserves_identity_and_saved_chain() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path())?;
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let original = json!({"name":"warp-fixture","type":"warp","server":"192.0.2.9","port":2408,
            "ip":"10.8.0.2","ipv6":"fd00::2","public-key":key,"private-key":key,"reserved-bits":[3,2,1],
            "warp-endpoints":["192.0.2.9:2408"],"udp":true});
        store.save_generated(None, &original)?;
        store.select("warp-fixture")?;
        store.add_node(&json!({"name":"entry","uri":"socks5://127.0.0.1:1080"}))?;
        let chain = json!({"original":"","name":"test","hops":["entry","warp-fixture"]});
        store.save_profile(&chain)?;
        store.set_chain(&chain)?;
        let mut optimized = original.clone();
        optimized["port"] = json!(1701);
        store.save_generated(Some(&original), &optimized)?;
        assert!(store.save_generated(Some(&original), &original).is_err());
        drop(store);
        let store = Store::open(dir.path())?;
        let request = serde_json::from_value(json!({"action":"optimize","name":"warp-fixture"}))?;
        assert_eq!(store.warp_input(&request)?, Some(optimized));
        let public = store.nodes()?;
        assert_eq!(public["chain"]["hops"], chain["hops"]);
        assert!(!public.to_string().contains(key));
        Ok(())
    }

    #[cfg(feature = "smartvpn-engine")]
    #[test]
    fn subscribed_warp_selection_survives_reload_and_rejects_changed_source() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path())?;
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let mut base = json!({"name":"sub-warp","type":"warp","server":"192.0.2.9","port":2408,
            "ip":"10.8.0.2","ipv6":"fd00::2","public-key":key,"private-key":key,"reserved-bits":[0,0,0]});
        let publish = |store: &Store, base: &Value| -> Result<()> {
            store.db.execute("INSERT OR REPLACE INTO active_catalog(singleton,doc) VALUES(1,?)",
                [json!({"proxies":[base],"rules":[]}).to_string()])?;
            Ok(())
        };
        publish(&store,&base)?;
        let request = serde_json::from_value(json!({"action":"optimize","name":"sub-warp"}))?;
        let original = store.warp_input(&request)?.unwrap();
        let mut winner = original.clone();
        winner["server"] = json!("162.159.192.42");
        let candidates = ["162.159.192.42:2408","192.0.2.7:500"].map(|endpoint| json!({
            "endpoint":endpoint,"coldMs":50,"warmMs":20,"udpMs":10,"successes":2,
            "exitIp":"203.0.113.9","exitCountry":"JP"}));
        winner["warp-rankings"] = json!({"direct":{"label":"直连","entries":candidates}});
        store.save_generated(Some(&original),&winner)?;
        let choose = serde_json::from_value(json!({"action":"choose","name":"sub-warp",
            "path":"direct","endpoint":"192.0.2.7:500"}))?;
        let prior = store.warp_input(&choose)?;
        smartvpn_engine_core::warp::provision_blocking(choose, prior, None, |old,node|
            store.save_generated(old,node).map_err(std::io::Error::other))?;
        let chosen = store.warp_input(&request)?.unwrap();
        assert_eq!(chosen["server"], "192.0.2.7");
        assert_eq!(chosen["port"], 500);
        assert_eq!(chosen["warp-rankings"]["direct"]["entries"], json!(candidates));
        drop(store);
        let mut store = Store::open(dir.path())?;
        publish(&store,&base)?;
        assert_eq!(store.warp_input(&request)?,Some(chosen));
        assert!(store.manual_nodes()?.is_empty());
        base["ip"] = json!("10.8.0.3");
        publish(&store,&base)?;
        assert!(store.save_generated(Some(&winner),&winner).is_err());
        assert!(store.warp_input(&request)?.unwrap()["warp-rankings"].is_null());
        Ok(())
    }

    #[test]
    fn deleting_active_profile_releases_selection() {
        let mut s =
            Store::init(Connection::open_in_memory().unwrap(), Path::new(":memory:")).unwrap();
        for name in ["入口 [A]", "出口 [B]"] {
            s.add_node(&json!({"name":name,"uri":"socks5://localhost:12345"}))
                .unwrap();
        }
        let profile = json!({"original":"","name":"测试","hops":["入口 [A]","出口 [B]"]});
        s.save_profile(&profile).unwrap();
        s.select("入口 [A]").unwrap();
        s.set_chain(&profile).unwrap();
        let nodes = s.nodes().unwrap();
        assert_eq!(nodes["selectedNode"], "出口 [B]");
        assert!(nodes["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["selected"] == (n["name"] == "出口 [B]")));
        s.delete_profile("测试").unwrap();
        assert_eq!(s.chain().unwrap()["enabled"], false);
        assert_eq!(s.nodes().unwrap()["selectedNode"], "入口 [A]");
        assert_eq!(s.nodes().unwrap()["chains"], json!({}));
        assert!(s.delete_profile("测试").is_err());
    }
    #[test]
    fn app_groups_normalize_and_reject_invalid_updates_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        assert_eq!(store.settings().unwrap()["appGroups"], json!([]));
        let group = json!({"id":"1","name":" Google ","apps":[" Chrome.exe ","chrome.exe","com.google"],
            "targetType":"node","targetNode":"Japan","enabled":true});
        let saved = store.update(&json!({"appGroups":[group]})).unwrap();
        assert_eq!(saved["appGroups"][0]["name"], "Google");
        assert_eq!(
            saved["appGroups"][0]["apps"],
            json!(["Chrome.exe", "com.google"])
        );
        drop(store);
        let mut store = Store::open(dir.path()).unwrap();
        for (key, value) in [
            ("id", json!(" ")),
            ("name", json!("test,")),
            ("name", json!("\ntest")),
            ("apps", json!(["*"])),
            ("apps", json!([" "])),
            ("apps", json!(["hello\r"])),
            ("targetType", json!("auto")),
            ("targetNode", json!(" ")),
            ("enabled", json!(1)),
        ] {
            let mut invalid = group.clone();
            invalid[key] = value;
            assert!(
                store.update(&json!({"appGroups":[invalid]})).is_err(),
                "{key}"
            );
        }
        assert_eq!(store.settings().unwrap(), saved);
    }
    #[test]
    fn allow_lan_persists_only_boolean_values() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path())?;
        assert_eq!(store.settings()?["allowLan"], false);
        store.update(&json!({"allowLan":true}))?;
        drop(store);
        let mut store = Store::open(dir.path())?;
        for invalid in [json!("true"), json!(1)] {
            assert!(store.update(&json!({"allowLan":invalid})).is_err());
        }
        assert_eq!(store.settings()?["allowLan"], true);
        Ok(())
    }
    #[test]
    fn invalid_settings_patch_is_atomic() {
        let mut store =
            Store::init(Connection::open_in_memory().unwrap(), Path::new(":memory:")).unwrap();
        let initial = store.settings().unwrap();
        assert!(store
            .update(&json!({"domesticWeb":true,"socksPort":70000}))
            .is_err());
        assert_eq!(initial, store.settings().unwrap());
        let timeout: u64 = store
            .db
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(timeout, 5000);
    }
}
