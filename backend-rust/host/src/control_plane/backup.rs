use super::portable;
use super::state::{
    atomic_replace, validate_app_groups, PersistedState, PlatformBridge, RuntimeState,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{json, Value};
use std::fs;
use zeroize::Zeroizing;

const KEY_ERROR: &str = "Android 密钥不可用，原配置未被覆盖";
const FILE_ERROR: &str = "无法验证本地加密配置，请保留原文件并从加密备份恢复";
const STATE_AAD: &[u8] = b"SmartVPN Android local state v1";
fn local_key(bytes: &[u8]) -> Result<aead::LessSafeKey, String> {
    aead::UnboundKey::new(&aead::AES_256_GCM, bytes)
        .map(aead::LessSafeKey::new)
        .map_err(|_| KEY_ERROR.to_owned())
}

pub(super) fn seal_state(
    config: &PersistedState,
    bridge: &dyn PlatformBridge,
) -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let mut key = Zeroizing::new([0u8; 32]);
    let mut iv = [0u8; 12];
    rng.fill(&mut *key).map_err(|_| KEY_ERROR)?;
    rng.fill(&mut iv).map_err(|_| KEY_ERROR)?;
    let encoded = Zeroizing::new(STANDARD.encode(&*key));
    let wrapped = bridge.seal(&encoded).map_err(|_| KEY_ERROR)?;
    if wrapped.is_empty() || wrapped == *encoded {
        return Err(KEY_ERROR.into());
    }
    let mut bytes = Zeroizing::new(serde_json::to_vec(config).map_err(|_| FILE_ERROR)?);
    local_key(&*key)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(iv),
            aead::Aad::from(STATE_AAD),
            &mut *bytes,
        )
        .map_err(|_| KEY_ERROR)?;
    serde_json::to_vec(
        &json!({"sealedState":1,"key":wrapped,"nonce":STANDARD.encode(iv),
        "body":STANDARD.encode(&*bytes)}),
    )
    .map_err(|_| FILE_ERROR.to_owned())
}
pub(super) fn open_state(doc: &Value, bridge: &dyn PlatformBridge) -> Result<Value, String> {
    if doc["sealedState"] != 1 {
        return Err(FILE_ERROR.into());
    }
    let text = Zeroizing::new(
        bridge
            .open(doc["key"].as_str().ok_or(FILE_ERROR)?)
            .map_err(|_| KEY_ERROR)?,
    );
    let key = Zeroizing::new(STANDARD.decode(text.as_bytes()).map_err(|_| KEY_ERROR)?);
    let nonce = STANDARD
        .decode(doc["nonce"].as_str().ok_or(FILE_ERROR)?)
        .map_err(|_| FILE_ERROR)?;
    let mut bytes = Zeroizing::new(
        STANDARD
            .decode(doc["body"].as_str().ok_or(FILE_ERROR)?)
            .map_err(|_| FILE_ERROR)?,
    );
    let clear = local_key(&key)?
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(&nonce).map_err(|_| FILE_ERROR)?,
            aead::Aad::from(STATE_AAD),
            &mut bytes,
        )
        .map_err(|_| FILE_ERROR)?;
    serde_json::from_slice(clear).map_err(|_| FILE_ERROR.to_owned())
}

fn snapshot(st: &RuntimeState) -> Result<Value> {
    let mut config = serde_json::to_value(&st.persisted)?;
    let obj = config.as_object_mut().unwrap();
    for k in ["sealedSubscriptionUrl", "events", "rollbackSlot", "regions"] {
        obj.remove(k);
    }
    for s in config["subscriptions"].as_array_mut().unwrap() {
        s.as_object_mut().unwrap().remove("sealedUrl");
        // Statistics and error messages are not portable configuration.
        for k in ["lastError", "quotaError"] {
            s.as_object_mut().unwrap().remove(k);
        }
    }
    Ok(config)
}

fn parse(config: &Value) -> Result<PersistedState> {
    let mut parsed: PersistedState = serde_json::from_value(config.clone())
        .map_err(|_| anyhow::anyhow!("备份格式与 Android 客户端不兼容"))?;
    parsed.connection_mode = "vpn".into();
    parsed.tuning = smartvpn_engine::adaptive::Tuning::parse(json!(parsed.tuning))?;
    parsed.sealed_subscription_url.clear();
    parsed.events.clear();
    parsed.regions.clear();
    parsed.adaptive = smartvpn_engine::adaptive::Policy::parse(config["adaptive"].clone())
        .map_err(|_| anyhow::anyhow!("智能选路参数无效"))?;
    parsed.app_groups = validate_app_groups(parsed.app_groups, &parsed.chains)
        .map_err(|_| anyhow::anyhow!("应用分组或代理链引用无效"))?;
    ensure!(
        parsed.socks_port == 0 || parsed.socks_port >= 1024,
        "共享端口无效"
    );
    ensure!(
        parsed.health_params.connect_timeout_ms <= 15000
            && parsed.health_params.connect_timeout_ms >= 500,
        "巡检超时参数无效"
    );
    for sub in &mut parsed.subscriptions {
        sub.sealed_url.clear();
        ensure!(
            sub.raw_proxies.iter().all(|n| n["name"].is_string()),
            "订阅缓存名称缺失"
        );
    }
    Ok(parsed)
}

pub(super) fn handle(st: &mut RuntimeState, action: &str, body: &Value) -> Result<Value> {
    let current = snapshot(st)?;
    if action == "export" {
        return Ok(json!({"data":portable::encrypt("android",&current,body)?}));
    }
    let rollback = if body["source"] == "rollback" {
        ensure!(
            (1..=2).contains(&st.persisted.rollback_slot),
            "没有可用的回滚副本"
        );
        Some(
            fs::read_to_string(
                st.home
                    .join(format!("rollback-{}.svpn", st.persisted.rollback_slot)),
            )
            .context("无法读取回滚副本")?,
        )
    } else {
        None
    };
    let mut import = portable::read(body, &current, rollback.as_deref(), true)?;
    if action == "preview" {
        parse(&import.config)?;
        return Ok(import.preview("android"));
    }
    ensure!(action == "restore", "未知配置操作");
    ensure!(
        !st.connected && st.tun_handle.is_none() && !st.verifying,
        "请先断开 VPN 并等待检测完成"
    );
    import.confirm(body)?;
    for sub in portable::rows(&import.config, "subscriptions") {
        let link = sub["url"].as_str().unwrap_or("");
        if body["links"]
            .get(sub["id"].as_str().unwrap_or(""))
            .is_some()
            && !link.is_empty()
        {
            ensure!(
                portable::valid_link(link) || super::subs::parse_catalog(link).is_ok(),
                "请填写有效的订阅地址或节点链接"
            );
        }
    }
    let mut next = parse(&import.config)?;
    // Commit the rollback pointer with the new configuration. An interrupted
    // restore leaves the last committed slot and configuration paired.
    let old = st.persisted.rollback_slot;
    next.rollback_slot = if old == 1 { 2 } else { 1 };
    let path = st
        .home
        .join(format!("rollback-{}.svpn", next.rollback_slot));
    let prior = portable::encrypt("android", &current, body)?;
    atomic_replace(&path, prior.as_bytes())
        .map_err(|_| anyhow::anyhow!("无法保存加密回滚副本，未更改配置"))?;
    let saved = fs::read(&path).context("无法核对回滚副本")?;
    ensure!(saved == prior.as_bytes(), "回滚副本校验失败");
    st.persisted = next;
    st.save().map_err(anyhow::Error::msg)?;
    if (1..=2).contains(&old) {
        let _ = fs::remove_file(st.home.join(format!("rollback-{old}.svpn")));
    }
    st.node_delays.clear();
    st.node_first_delays.clear();
    st.health.clear();
    st.chain_probes.clear();
    st.probe_nodes = Default::default();
    st.probe_chain = None;
    st.path_status = json!({"running":false});
    Ok(json!({"ok":true,"rollback":true}))
}

#[cfg(test)]
mod tests {
    use super::super::state::TunnelReport;
    use super::*;
    use std::{
        collections::HashMap,
        path::PathBuf,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        },
    };
    #[derive(Default)]
    struct KeyBridge {
        fail: AtomicBool,
        keys: Mutex<HashMap<String, String>>,
    }
    impl PlatformBridge for KeyBridge {
        fn seal(&self, plain: &str) -> Result<String, String> {
            if self.fail.load(Ordering::SeqCst) {
                return Err("injected failure".into());
            }
            let mut map = self.keys.lock().unwrap();
            let tag = format!("handle-{}", map.len());
            map.insert(tag.clone(), plain.into());
            Ok(tag)
        }
        fn open(&self, cipher: &str) -> Result<String, String> {
            self.keys
                .lock()
                .unwrap()
                .get(cipher)
                .cloned()
                .ok_or("no such key".into())
        }
        fn tunnel_status(&self, _: i32, _: bool) -> Result<(), String> {
            Ok(())
        }
        fn drop_tunnel(&self) {}
        fn describe_tunnel(&self) -> Option<TunnelReport> {
            None
        }
        fn protect_hook(&self) -> Option<smartvpn_engine::dialer::SocketProtectHook> {
            None
        }
        fn resolve_hook(&self) -> Option<smartvpn_engine::ffi::OwnerCallback> {
            None
        }
    }
    fn dir() -> PathBuf {
        std::env::temp_dir().join(format!("smartvpn-restore-test-{}", rand::random::<u64>()))
    }
    #[test]
    fn write_and_keystore_failure_never_leak_or_acknowledge_pending_edits() {
        let home = dir();
        let bridge = Arc::new(KeyBridge::default());
        let mut st = RuntimeState::load(&home, bridge.clone()).unwrap();
        let dst = home.join("rust_host_state.json");
        st.persisted.subscription_url = "https://example.invalid/sensitive".into();
        st.persisted.manual_nodes.push(
            serde_json::from_value(
                json!({"name":"example","uri":"private-node-link","proxy":{"name":"example"}}),
            )
            .unwrap(),
        );
        st.save().unwrap();
        let raw = fs::read_to_string(&dst).unwrap();
        assert!(!raw.contains("sensitive") && !raw.contains("private-node-link"));
        bridge.fail.store(true, Ordering::SeqCst);
        st.persisted.subscription_url = "https://example.invalid/never".into();
        assert!(st.save().is_err());
        assert_eq!(
            st.persisted.subscription_url,
            "https://example.invalid/sensitive"
        );
        bridge.fail.store(false, Ordering::SeqCst);
        fs::create_dir(home.join("rust_host_state.json.tmp")).unwrap();
        st.persisted.manual_nodes.clear();
        assert!(st.save().is_err());
        assert_eq!(st.persisted.manual_nodes.len(), 1);
        drop(st);
        assert!(RuntimeState::load(&home, Arc::new(KeyBridge::default())).is_err());
        assert_eq!(fs::read_to_string(&dst).unwrap(), raw);
        let st = RuntimeState::load(&home, bridge).unwrap();
        assert_eq!(st.persisted.manual_nodes[0].uri, "private-node-link");
        drop(st);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn dev50_rebind_survives_reload_and_rollback_without_old_device_keys() {
        let home = dir();
        let bridge = Arc::new(KeyBridge::default());
        let mut st = RuntimeState::load(&home, bridge.clone()).unwrap();
        st.persisted.socks_port = 7777;
        st.save().unwrap();
        let mut legacy = serde_json::to_value(PersistedState::default()).unwrap();
        legacy.as_object_mut().unwrap().remove("adaptive");
        legacy.as_object_mut().unwrap().remove("subscriptionUrl");
        legacy["sealedSubscriptionUrl"] = json!("device-secret");
        legacy["subscriptions"] = json!([{"id":"same-id","label":"source","enabled":true,"active":true,"sealedUrl":"old","rawProxies":[{"name":"front"}]}]);
        legacy["mergedProxies"] = json!([{"name":"front"},{"name":"spare"}]);
        legacy["manualNodes"] =
            json!([{"name":"exit","uri":"local-exit","proxy":{"name":"exit","port":443}}]);
        legacy["chains"] = json!([{"id":"c","name":"primary","hops":["front","exit"],"backups":{"front":["spare"]}}]);
        legacy["activeChainId"] = json!("c");
        legacy["appGroups"] = json!([{"id":"g","name":"apps","targetType":"chain","targetChainId":"c","apps":["org.example"],"enabled":true}]);
        let mut req = json!({"source":"legacy","data":legacy.to_string(),"password":"test rollback password"});
        let report = handle(&mut st, "preview", &req).unwrap();
        assert_eq!(report["missing"][0]["id"], "same-id");
        assert_eq!(report["unknown"], 0);
        assert_eq!(st.persisted.socks_port, 7777);
        req["review"] = report["review"].clone();
        assert!(handle(&mut st, "restore", &req).is_err());
        req["links"] = json!({"same-id":"bogus://not-a-node"});
        assert!(handle(&mut st, "restore", &req).is_err());
        assert_eq!(st.persisted.socks_port, 7777);
        req["links"] = json!({"same-id":"https://test.invalid/renewed"});
        handle(&mut st, "restore", &req).unwrap();
        drop(st);
        let mut st = RuntimeState::load(&home, bridge).unwrap();
        assert_eq!(st.persisted.subscriptions[0].id, "same-id");
        assert_eq!(
            st.persisted.subscription_url,
            "https://test.invalid/renewed"
        );
        assert!(st.persisted.subscriptions[0].sealed_url.is_empty());
        assert_eq!(st.active_chain().unwrap().backups["front"], ["spare"]);
        assert!(st.persisted.app_groups[0].enabled);
        let mut rollback = json!({"source":"rollback","password":"test rollback password"});
        rollback["review"] = handle(&mut st, "preview", &rollback).unwrap()["review"].clone();
        handle(&mut st, "restore", &rollback).unwrap();
        assert!(st.persisted.subscriptions.is_empty());
        assert_eq!(st.persisted.socks_port, 7777);
        drop(st);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn dev50_absent_url_fields_can_restore_a_merged_chain_offline() {
        let home = dir();
        let bridge = Arc::new(KeyBridge::default());
        let mut st = RuntimeState::load(&home, bridge.clone()).unwrap();
        // The published APK omits subscriptionUrl and each url on disk.
        let mut input = serde_json::to_value(PersistedState::default()).unwrap();
        for key in ["subscriptionUrl", "adaptive", "rollbackSlot"] {
            input.as_object_mut().unwrap().remove(key);
        }
        input["sealedSubscriptionUrl"] = json!("old-device-value");
        input["autoMergeHours"] = json!(12);
        input["subscriptions"] = Value::Array(
            ["primary", "exit", "reserve"]
                .iter()
                .map(|name| {
                    json!({"id":name,"label":"same label","enabled":true,"active":false,
                "sealedUrl":"only-on-original-device","rawProxies":[{"name":name}],"nodeCount":1})
                })
                .collect(),
        );
        input["mergedProxies"] = json!([{"name":"primary"},{"name":"exit"},{"name":"reserve"}]);
        input["chains"] = json!([{"id":"path","name":"test","hops":["primary","exit"],
            "backups":{"primary":["reserve"]}}]);
        input["activeChainId"] = json!("path");
        let mut req = json!({"source":"legacy","data":input.to_string(),"password":"sample rollback password"});
        let report = handle(&mut st, "preview", &req).unwrap();
        assert_eq!(report["merged"], true);
        assert_eq!(report["missing"].as_array().unwrap().len(), 3);
        assert_eq!(report["unknown"], 0);
        req["review"] = report["review"].clone();
        req["links"] = json!({"exit":"https://example.invalid/renewed"});
        assert!(handle(&mut st, "restore", &req).is_err());
        assert!(st.persisted.subscriptions.is_empty());
        req["allowMissing"] = json!(true);
        handle(&mut st, "restore", &req).unwrap();
        drop(st);
        let st = RuntimeState::load(&home, bridge).unwrap();
        assert_eq!(st.persisted.auto_merge_hours, 0);
        assert_eq!(st.persisted.subscription_url, "__merged__");
        assert!(st.persisted.subscriptions[0].url.is_empty());
        assert_eq!(
            st.persisted.subscriptions[1].url,
            "https://example.invalid/renewed"
        );
        assert!(st
            .persisted
            .subscriptions
            .iter()
            .all(|s| s.sealed_url.is_empty()));
        assert_eq!(st.persisted.merged_proxies.len(), 3);
        assert_eq!(st.active_chain().unwrap().backups["primary"], ["reserve"]);
        drop(st);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn same_app_update_seals_legacy_state_only_after_a_successful_write() {
        let home = dir();
        fs::create_dir_all(&home).unwrap();
        let bridge = Arc::new(KeyBridge::default());
        let link = "https://example.invalid/legacy";
        let sealed = bridge.seal(link).unwrap();
        let mut input = serde_json::to_value(PersistedState::default()).unwrap();
        input["gamesMigrated"] = json!(true);
        input["sealedSubscriptionUrl"] = json!(sealed);
        input["subscriptions"] = json!([{"id":"existing","label":"example","url":"",
            "active":true,"sealedUrl":sealed,"rawProxies":[{"name":"original"}]}]);
        let path = home.join("rust_host_state.json");
        let original = serde_json::to_vec(&input).unwrap();
        fs::write(&path, &original).unwrap();
        bridge.fail.store(true, Ordering::SeqCst);
        assert!(RuntimeState::load(&home, bridge.clone()).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        bridge.fail.store(false, Ordering::SeqCst);
        let first = RuntimeState::load(&home, bridge.clone()).unwrap();
        assert_eq!(first.persisted.subscription_url, link);
        drop(first);
        let disk: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(disk["sealedState"], 1);
        assert!(disk.get("subscriptions").is_none());
        let second = RuntimeState::load(&home, bridge).unwrap();
        assert_eq!(second.persisted.subscriptions[0].url, link);
        assert_eq!(
            second.persisted.subscriptions[0].raw_proxies[0]["name"],
            "original"
        );
        drop(second);
        fs::remove_dir_all(home).unwrap();
    }
}
