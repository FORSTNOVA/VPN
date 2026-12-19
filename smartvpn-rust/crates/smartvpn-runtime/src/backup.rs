use crate::{
    portable::{self, rows},
    store::Store,
};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::{collections::HashMap, io::Write};

fn val(row: &Value, k: &str) -> String {
    row[k].as_str().unwrap_or("").to_owned()
}

impl Store {
    fn portable_snapshot(&self) -> Result<Value> {
        let mut c = self.settings()?;
        let obj = c.as_object_mut().unwrap();
        obj.remove("mihomoPath");
        obj.remove("wintunPath");
        c["importPolicy"] = json!(if c["importPolicy"] == true {
            "enabled"
        } else {
            "default"
        });
        c["webrtcProtection"] = c["webRTCProtection"].take();
        c.as_object_mut().unwrap().remove("webRTCProtection");
        c["gamesMigrated"] = json!(true);
        c["selectedNode"] = json!(self.selected()?.unwrap_or_default());
        c["cfnextPanels"] = json!(self.cfnext_panels()?);
        for (src, key) in [
            ("health", "healthParams"),
            ("paths", "pathChecks"),
            ("lockedRegion", "lockedRegion"),
            ("adaptive", "adaptive"),
            ("tuning", "tuning"),
            ("mergeHours", "autoMergeHours"),
            ("mergeAt", "lastMergeAt"),
        ] {
            c[key] = self.pref(src)?;
        }
        let mut subs = self.subscriptions()?;
        for s in &mut subs {
            s.as_object_mut().unwrap().remove("name");
            let id = val(s, "id");
            s["active"] = json!(s["url"] == c["subscriptionUrl"]);
            for k in ["updatedAt", "quotaUpdatedAt", "nodeCount"] {
                if s[k].is_null() {
                    s[k] = json!(0);
                }
            }
            if s["userInfo"].is_object() {
                for k in ["upload", "download", "total", "expire"] {
                    if !s["userInfo"][k].is_i64() {
                        s["userInfo"][k] = json!(0);
                    }
                }
            }
            if let Some(catalog) = self.cached(&id)? {
                s["rawProxies"] = json!(catalog.proxies);
                s["rules"] = json!(catalog.rules);
                s["ruleProviders"] = json!(catalog.rule_providers);
                s["originals"] = json!(catalog.originals);
                s["appliedFormat"] = json!(catalog.applied_format);
            }
        }
        c["subscriptions"] = Value::Array(subs);
        let mut active = serde_json::to_value(self.active_catalog()?)?;
        c["mergedProxies"] = active["proxies"].take();
        c["activeMeta"] = active;
        c["manualNodes"]=Value::Array(self.values("SELECT json_object('name',name,'uri',uri,'proxy',json(config)) FROM manual_nodes ORDER BY rowid")?);
        let warp: String = self.db.query_row(
            "SELECT json_group_object(name,json(selection)) FROM warp_selections",
            [],
            |r| r.get(0),
        )?;
        c["warpSelections"] = serde_json::from_str(&warp)?;
        let mut profiles=self.values("SELECT json_object('id',name,'name',name,'hops',json(hops),'backups',json(backups),'sessions',json(sessions)) FROM chain_profiles ORDER BY rowid")?;
        let chain = self.chain()?;
        c["activeChainId"] = json!("");
        if chain["enabled"] == true {
            let mut name = val(&chain, "name");
            if name.is_empty() || !profiles.iter().any(|p| p["name"] == name) {
                name = "已启用的代理链".into();
                while profiles.iter().any(|p| p["name"] == name) {
                    name.push('_');
                }
                profiles.push(json!({"id":name,"name":name,"hops":chain["hops"]}));
                c["transientChain"] = json!(name);
            }
            c["activeChainId"] = json!(name);
        }
        c["chains"] = Value::Array(profiles);
        c["windowsChain"] = chain;
        Ok(c)
    }

    pub(crate) fn backup_action(
        &self,
        action: &str,
        body: &Value,
        connected: bool,
    ) -> Result<Value> {
        let tx = self.db.unchecked_transaction()?;
        let current = self.portable_snapshot()?;
        if action == "export" {
            tx.commit()?;
            return Ok(json!({"data":portable::encrypt("windows",&current,body)?}));
        }
        let rollback: Option<String> = if body["source"] == "rollback" {
            tx.query_row("SELECT data FROM config_rollback WHERE id=1", [], |r| {
                r.get(0)
            })
            .optional()?
        } else {
            None
        };
        let mut import = portable::read(body, &current, rollback.as_deref(), false)?;
        if action == "preview" {
            return Ok(import.preview("windows"));
        }
        ensure!(action == "restore", "未知配置操作");
        ensure!(
            !connected && self.scan.is_none(),
            "请先断开连接并等待巡检结束"
        );
        import.confirm(body)?;
        let rollback = portable::encrypt("windows", &current, body)?;
        tx.execute(
            "INSERT OR REPLACE INTO config_rollback VALUES(1,?)",
            [&rollback],
        )?;
        let active = replace(&tx, &import.config, import.platform == "windows")
            .context("导入校验失败或写入异常，保留原配置")?;
        self.configs().context("节点缓存无效或节点名称重复")?;
        // SQLite is authoritative. Stage the derived provider export before
        // publishing either version and reconcile it on a failed SQL commit.
        let path = self.dir.join("providers/subscription.yaml");
        let write = |data: &[u8]| -> Result<()> {
            let parent = path.parent().unwrap();
            std::fs::create_dir_all(parent)?;
            let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
            tmp.write_all(data)?;
            tmp.as_file().sync_all()?;
            tmp.persist(&path).map_err(|e| e.error)?;
            Ok(())
        };
        let previous = serde_json::to_vec(&self.active_catalog_from_snapshot(&current))?;
        write(&serde_json::to_vec(&active)?).context("无法保存订阅缓存，已取消恢复")?;
        if tx.commit().is_err() {
            write(&previous).context("数据库提交失败，重新打开程序以同步订阅缓存")?;
            anyhow::bail!("保存配置失败，已恢复原配置");
        }
        #[cfg(feature = "smartvpn-engine")]
        self.chain_verified_until.set(0);
        Ok(json!({"ok":true,"rollback":true}))
    }
    fn active_catalog_from_snapshot(&self, c: &Value) -> Value {
        let mut v = c["activeMeta"].clone();
        v["proxies"] = c["mergedProxies"].clone();
        v
    }
}

fn catalog(sub: &Value) -> Value {
    json!({"proxies":rows(sub,"rawProxies"),"rules":rows(sub,"rules"),
        "rule_providers":sub.get("ruleProviders").cloned().unwrap_or(json!({})),
        "originals":sub.get("originals").cloned().unwrap_or(json!({})),
        "applied_format":val(sub,"appliedFormat")})
}
fn replace(db: &Connection, c: &Value, windows: bool) -> Result<Value> {
    let mut settings = crate::store::defaults();
    for k in [
        "subscriptionUrl",
        "allowLan",
        "domesticWeb",
        "dnsProtection",
        "socksPort",
        "appGroups",
        "siteRoutes",
    ] {
        if let Some(v) = c.get(k) {
            ensure!(
                std::mem::discriminant(v) == std::mem::discriminant(&settings[k]),
                "设置类型无效"
            );
            settings[k] = v.clone();
        }
    }
    settings["webRTCProtection"] = json!(c["webrtcProtection"] == true);
    settings["importPolicy"] = json!(c["importPolicy"] == "enabled");
    if windows && c["connectionMode"] == "tun" {
        settings["connectionMode"] = json!("tun");
    }
    ensure!(
        settings["socksPort"]
            .as_u64()
            .is_some_and(|n| n == 0 || (1024..=65535).contains(&n)),
        "无效的监听端口"
    );
    let ids: HashMap<String, String> = rows(c, "chains")
        .iter()
        .map(|p| (val(p, "id"), val(p, "name")))
        .collect();
    for group in settings["appGroups"].as_array_mut().unwrap() {
        if group["targetType"] == "chain" {
            if let Some(name) = ids.get(&val(group, "targetChainId")) {
                group["targetChainId"] = json!(name);
            }
        }
    }
    let mut groups = crate::config::parse_app_groups(settings["appGroups"].clone())?;
    crate::config::unique_members(&mut groups, false)?;
    settings["appGroups"] = json!(groups);
    settings["siteRoutes"] = json!(crate::site_routes::normalize(serde_json::from_value(
        settings["siteRoutes"].clone()
    )?)
    .map_err(anyhow::Error::msg)?);
    // Paths to binaries and drivers always belong to the receiving machine.
    for (key, value) in settings.as_object().unwrap() {
        if !matches!(key.as_str(), "mihomoPath" | "wintunPath") {
            db.execute(
                "UPDATE settings SET value=?1 WHERE key=?2",
                params![value.to_string(), key],
            )?;
        }
    }
    db.execute_batch("DELETE FROM subscriptions;DELETE FROM catalogs;DELETE FROM quotas;DELETE FROM active_catalog;
        DELETE FROM manual_nodes;DELETE FROM warp_selections;DELETE FROM cfnext_panels;DELETE FROM selection;
        DELETE FROM chain_profiles;DELETE FROM chain;DELETE FROM probe_results;
        UPDATE preferences SET doc='{}' WHERE key IN ('regions','exitCountries','pathStatus');")?;
    let mut active = if windows {
        c["activeMeta"].clone()
    } else {
        json!({"rules":[],"rule_providers":{},"originals":{}})
    };
    ensure!(active.is_object(), "无效的活动配置");
    active["proxies"] = c["mergedProxies"].clone();
    let mut merged_rules = Vec::new();
    let mut providers = serde_json::Map::new();
    for s in rows(c, "subscriptions") {
        let id = val(s, "id");
        let url = val(s, "url");
        ensure!(!url.is_empty(), "跨平台导入需补全订阅链接");
        crate::subscriptions::source_label(&url)?;
        db.execute(
            "INSERT INTO subscriptions VALUES(?,?,?,?,?)",
            params![
                id,
                val(s, "label"),
                url,
                s["enabled"] == true,
                val(s, "prefix")
            ],
        )?;
        if s["rawProxies"].is_array() {
            let doc = catalog(s);
            let _: crate::subscriptions::Catalog = serde_json::from_value(doc.clone())?;
            db.execute(
                "INSERT INTO catalogs VALUES(?,?,?)",
                params![id, doc.to_string(), s["updatedAt"].as_i64().unwrap_or(0)],
            )?;
            if !windows
                && (c["subscriptionUrl"] == url
                    || (c["subscriptionUrl"] == "__merged__" && s["enabled"] == true))
            {
                merged_rules.extend(rows(s, "rules").iter().cloned());
                if let Some(obj) = s["ruleProviders"].as_object() {
                    providers.extend(obj.clone());
                }
            }
        }
        if s["userInfo"].is_object() {
            db.execute(
                "INSERT INTO quotas VALUES(?,?,?)",
                params![
                    id,
                    s["userInfo"].to_string(),
                    s["quotaUpdatedAt"].as_i64().unwrap_or(0)
                ],
            )?;
        }
    }
    if !windows {
        active["rules"] = Value::Array(merged_rules);
        active["rule_providers"] = Value::Object(providers);
    }
    let _: crate::subscriptions::Catalog = serde_json::from_value(active.clone())?;
    if c["subscriptionUrl"] == "__merged__" {
        db.execute(
            "INSERT INTO catalogs VALUES('__merged__',?,unixepoch())",
            [active.to_string()],
        )?;
    }
    db.execute(
        "INSERT INTO active_catalog VALUES(1,?)",
        [active.to_string()],
    )?;
    for m in rows(c, "manualNodes") {
        let mut proxy = m["proxy"].clone();
        proxy["name"] = m["name"].clone();
        db.execute(
            "INSERT INTO manual_nodes(name,uri,config,added_at) VALUES(?,?,?,unixepoch())",
            params![val(m, "name"), val(m, "uri"), proxy.to_string()],
        )?;
    }
    if let Some(warp) = c["warpSelections"].as_object() {
        for (key, v) in warp {
            db.execute(
                "INSERT INTO warp_selections VALUES(?,?)",
                params![key, v.to_string()],
            )?;
        }
    }
    for p in rows(c, "cfnextPanels") {
        db.execute(
            "INSERT INTO cfnext_panels VALUES(?)",
            [p.as_str().context("面板地址无效")?],
        )?;
    }

    let mut chain = json!({"enabled":false,"hops":[],"name":""});
    for p in rows(c, "chains") {
        let name = val(p, "name");
        if !(windows && c["transientChain"] == name) {
            let backups = p.get("backups").cloned().unwrap_or(json!({}));
            let sessions = p.get("sessions").cloned().unwrap_or(json!({}));
            let _: crate::config::Sessions = serde_json::from_value(sessions.clone())?;
            db.execute(
                "INSERT INTO chain_profiles(name,hops,backups,sessions) VALUES(?,?,?,?)",
                params![
                    name,
                    p["hops"].to_string(),
                    backups.to_string(),
                    sessions.to_string()
                ],
            )?;
        }
        if p["id"] == c["activeChainId"] {
            chain = json!({"name":name,"enabled":true,"hops":p["hops"]});
            if windows && c["transientChain"] == name {
                chain["name"] = json!("");
            }
        }
    }
    if windows && chain["enabled"] == false && c["windowsChain"]["enabled"] == false {
        chain = c["windowsChain"].clone();
    }
    db.execute("INSERT INTO chain VALUES(1,?)", [chain.to_string()])?;
    let selected = val(c, "selectedNode");
    if !selected.is_empty() {
        db.execute("INSERT INTO selection VALUES(1,?)", [selected])?;
    }
    #[cfg(feature = "smartvpn-engine")]
    smartvpn_engine_core::adaptive::Policy::parse(c["adaptive"].clone())?;
    let tuning = c.get("tuning").cloned().unwrap_or_else(|| json!({}));
    #[cfg(feature = "smartvpn-engine")]
    smartvpn_engine_core::adaptive::Tuning::parse(tuning.clone())?;
    db.execute(
        "UPDATE preferences SET doc=? WHERE key='tuning'",
        [tuning.to_string()],
    )?;
    for (key, src) in [
        ("health", "healthParams"),
        ("paths", "pathChecks"),
        ("lockedRegion", "lockedRegion"),
        ("adaptive", "adaptive"),
        ("mergeHours", "autoMergeHours"),
        ("mergeAt", "lastMergeAt"),
    ] {
        let value = c.get(src).context("缺少配置字段")?;
        match key {
            "paths" => ensure!(
                value["targets"].is_array()
                    && value["intervalSec"].is_u64()
                    && value["enabled"].is_boolean(),
                "通路检测设置无效"
            ),
            "health" => ensure!(
                value["connectTimeoutMs"]
                    .as_u64()
                    .is_some_and(|t| (500..=15000).contains(&t)),
                "巡检超时无效"
            ),
            "mergeHours" | "mergeAt" => ensure!(value.is_u64(), "自动合并参数无效"),
            "lockedRegion" => ensure!(value.is_string(), "地区参数无效"),
            _ => {}
        }
        db.execute(
            "UPDATE preferences SET doc=? WHERE key=?",
            params![value.to_string(), key],
        )?;
    }
    Ok(active)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn updating_subscription_keeps_identity_and_is_atomic() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path())?;
        let initial = "https://example.invalid/old";
        let next = "https://example.invalid/new";
        let id = store.add_sub(&json!({"name":"source","prefix":"original","url":initial}))?["id"]
            .clone();
        store.update(&json!({"subscriptionUrl":initial}))?;
        store.update_sub(&json!({"id":id,"url":next,"prefix":"current","label":"updated"}))?;
        let edited = store.subscriptions()?;
        assert_eq!(edited.len(), 1);
        assert_eq!(edited[0]["id"], id);
        assert_eq!(edited[0]["prefix"], "current");
        assert_eq!(store.settings()?["subscriptionUrl"], next);
        let other = "https://example.invalid/other";
        store.add_sub(&json!({"name":"another","url":other}))?;
        let frozen = store.subscriptions()?;
        assert!(store
            .update_sub(&json!({"id":id,"label":"collision","url":other}))
            .is_err());
        assert!(store
            .update_sub(&json!({"id":id,"url":"bogus://invalid"}))
            .is_err());
        store.db.execute_batch("CREATE TEMP TRIGGER fail_edit BEFORE UPDATE ON subscriptions BEGIN SELECT RAISE(ABORT,'read only'); END;")?;
        assert!(store.update_sub(&json!({"id":id,"url":initial})).is_err());
        assert_eq!(store.settings()?["subscriptionUrl"], next);
        assert_eq!(store.subscriptions()?, frozen);
        Ok(())
    }

    #[test]
    fn windows_restore_and_rollback_are_transactional() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = Store::open(root.path())?;
        for (i, name) in ["front", "backup", "exit"].iter().enumerate() {
            store.add_node(
                &json!({"name":name,"uri":format!("socks5://127.0.0.1:{}#{name}",4300+i)}),
            )?;
        }
        let chain = json!({"name":"test","original":"","enabled":true,"hops":["front","exit"],"backups":{"front":["backup"]}});
        store.save_profile(&chain)?;
        store.set_chain(&chain)?;
        let source = store
            .add_sub(&json!({"name":"demo","prefix":"unit","url":"https://example.invalid/key"}))?;
        store.set_pref(
            "adaptive",
            &json!({"mode":"fixed","strategy":"stability","energy":"balanced","hedgeMs":500}),
        )?;
        let mut req = json!({"password":"simulated backup key","source":"file"});
        let export = store.backup_action("export", &req, false)?;
        req["data"] = export["data"].clone();
        store.update(&json!({"dnsProtection":true}))?;
        let summary = store.backup_action("preview", &req, false)?;
        assert_eq!(summary["manual"], 3);
        req["review"] = summary["review"].clone();
        assert!(store.backup_action("restore", &req, true).is_err());
        store.backup_action("restore", &req, false)?;
        assert_eq!(store.settings()?["dnsProtection"], false);
        assert_eq!(store.pref("adaptive")?["mode"], "fixed");
        assert_eq!(store.subscriptions()?[0]["id"], source["id"]);
        assert_eq!(store.profile_backups("test")?["front"], ["backup"]);
        assert_eq!(store.chain()?["enabled"], true);
        drop(store);
        let store = Store::open(root.path())?;
        req["source"] = json!("rollback");
        req["review"] = store.backup_action("preview", &req, false)?["review"].clone();
        store.backup_action("restore", &req, false)?;
        assert_eq!(store.settings()?["dnsProtection"], true);
        Ok(())
    }
}
