use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelReport {
    #[serde(default)]
    pub uplink_generation: u64,
    #[serde(default)]
    pub uplink_type: String,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
}

pub trait PlatformBridge: Send + Sync {
    fn protect_state(&self) -> bool {
        true
    }
    fn seal(&self, plain: &str) -> Result<String, String>;
    fn open(&self, sealed: &str) -> Result<String, String>;
    fn tunnel_status(&self, fd: i32, forwarding: bool) -> Result<(), String>;
    fn drop_tunnel(&self);
    fn describe_tunnel(&self) -> Option<TunnelReport>;
    fn protect_hook(&self) -> Option<smartvpn_engine::dialer::SocketProtectHook>;
    fn resolve_hook(&self) -> Option<smartvpn_engine::ffi::OwnerCallback>;
}

#[derive(Default)]
pub struct NoopBridge;

impl PlatformBridge for NoopBridge {
    fn protect_state(&self) -> bool {
        false
    }
    fn seal(&self, plain: &str) -> Result<String, String> {
        Ok(plain.to_owned())
    }
    fn open(&self, sealed: &str) -> Result<String, String> {
        Ok(sealed.to_owned())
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppGroup {
    pub id: String,
    pub name: String,
    pub apps: Vec<String>,
    pub target_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_node: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_chain_id: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QuotaInfo {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SavedSubscription {
    pub id: String,
    #[serde(alias = "name")]
    pub label: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sealed_url: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub node_count: usize,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub quota_updated_at: i64,
    #[serde(default)]
    pub quota_error: String,
    #[serde(default)]
    pub user_info: Option<QuotaInfo>,
    #[serde(default)]
    pub raw_proxies: Vec<Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub originals: BTreeMap<String, super::subs::OriginalNode>,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub rule_providers: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ManualNode {
    pub name: String,
    pub uri: String,
    #[serde(default)]
    pub proxy: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProxyChain {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sessions: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub backups: BTreeMap<String, Vec<String>>,
    pub id: String,
    pub name: String,
    pub hops: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HealthParams {
    #[serde(alias = "intervalSec")]
    pub patrol_interval_sec: u64,
    #[serde(alias = "timeoutMs")]
    pub connect_timeout_ms: u64,
    pub cooldown_sec: u64,
    pub failure_threshold: u64,
    pub min_dwell_sec: u64,
    pub recovery_successes: u64,
}
impl Default for HealthParams {
    fn default() -> Self {
        Self {
            patrol_interval_sec: 60,
            connect_timeout_ms: 3000,
            cooldown_sec: 60,
            failure_threshold: 2,
            min_dwell_sec: 30,
            recovery_successes: 3,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PathTarget {
    pub label: String,
    pub url: String,
    pub enabled: bool,
}

fn read_targets<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<PathTarget>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Entry {
        Current(PathTarget),
        Old(String),
    }
    Ok(Vec::<Entry>::deserialize(d)?
        .into_iter()
        .map(|entry| match entry {
            Entry::Current(t) => t,
            Entry::Old(url) => PathTarget {
                label: url.clone(),
                url,
                enabled: true,
            },
        })
        .collect())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathChecksConfig {
    pub enabled: bool,
    pub interval_sec: u64,
    #[serde(deserialize_with = "read_targets")]
    pub targets: Vec<PathTarget>,
}

impl Default for PathChecksConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_sec: 120,
            targets: vec![
                PathTarget {
                    label: "Google".into(),
                    url: "https://www.google.com/generate_204".into(),
                    enabled: true,
                },
                PathTarget {
                    label: "YouTube".into(),
                    url: "https://www.youtube.com/generate_204".into(),
                    enabled: true,
                },
            ],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventEntry {
    pub id: u64,
    pub kind: String,
    pub time: String,
    pub title: String,
    pub detail: String,
    pub ok: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedState {
    #[serde(default)]
    pub(super) rollback_slot: u8,
    #[serde(default)]
    pub subscription_url: String,
    #[serde(default)]
    pub sealed_subscription_url: String,
    #[serde(default)]
    pub import_policy: String,
    #[serde(default)]
    pub selected_node: String,
    #[serde(default)]
    pub selection_mode: String,
    #[serde(default)]
    pub locked_region: String,
    #[serde(default)]
    pub regions: BTreeMap<String, Value>,
    #[serde(default)]
    pub locked_node: String,
    #[serde(default = "default_connection_mode")]
    pub connection_mode: String,
    #[serde(default = "default_true")]
    pub domestic_web: bool,
    #[serde(default = "default_true")]
    pub webrtc_protection: bool,
    #[serde(default = "default_true")]
    pub dns_protection: bool,
    #[serde(default)]
    pub strict_privacy: bool,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub socks_port: u16,
    #[serde(default, deserialize_with = "super::site_routes::deserialize")]
    pub site_routes: Vec<super::site_routes::SiteRoute>,
    #[serde(default, skip_serializing)]
    pub game_bypass: Vec<String>,
    #[serde(default)]
    games_migrated: bool,
    #[serde(default)]
    pub app_groups: Vec<AppGroup>,
    #[serde(default)]
    pub auto_merge_hours: u64,
    #[serde(default)]
    pub cfnext_panels: Vec<String>,
    #[serde(default)]
    pub last_merge_at: i64,
    #[serde(default)]
    pub subscriptions: Vec<SavedSubscription>,
    #[serde(default)]
    pub merged_proxies: Vec<Value>,
    #[serde(default)]
    pub warp_selections: BTreeMap<String, smartvpn_engine::warp::SubscriptionSelection>,
    #[serde(default)]
    pub manual_nodes: Vec<ManualNode>,
    #[serde(default)]
    pub chains: Vec<ProxyChain>,
    #[serde(default)]
    pub active_chain_id: String,
    #[serde(default)]
    pub adaptive: smartvpn_engine::adaptive::Policy,
    #[serde(default)]
    pub tuning: smartvpn_engine::adaptive::Tuning,
    #[serde(default)]
    pub health_params: HealthParams,
    #[serde(default)]
    pub path_checks: PathChecksConfig,
    #[serde(default)]
    pub events: Vec<EventEntry>,
}

fn default_connection_mode() -> String {
    if cfg!(target_os = "android") {
        "vpn".to_owned()
    } else {
        "tun".to_owned()
    }
}
fn default_true() -> bool {
    true
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            rollback_slot: 0,
            subscription_url: String::new(),
            sealed_subscription_url: String::new(),
            import_policy: "default".to_owned(),
            selected_node: String::new(),
            selection_mode: "manual".to_owned(),
            locked_region: String::new(),
            regions: BTreeMap::new(),
            locked_node: String::new(),
            connection_mode: default_connection_mode(),
            domestic_web: true,
            webrtc_protection: true,
            dns_protection: true,
            strict_privacy: false,
            allow_lan: false,
            socks_port: 0,
            site_routes: Vec::new(),
            game_bypass: Vec::new(),
            games_migrated: false,
            app_groups: Vec::new(),
            auto_merge_hours: 0,
            cfnext_panels: Vec::new(),
            last_merge_at: 0,
            subscriptions: Vec::new(),
            merged_proxies: Vec::new(),
            warp_selections: BTreeMap::new(),
            manual_nodes: Vec::new(),
            chains: Vec::new(),
            active_chain_id: String::new(),
            adaptive: Default::default(),
            tuning: Default::default(),
            health_params: HealthParams::default(),
            path_checks: PathChecksConfig::default(),
            events: Vec::new(),
        }
    }
}

pub struct RuntimeState {
    pub(super) china: super::china::China,
    pub home: PathBuf,
    pub bridge: Arc<dyn PlatformBridge>,
    pub persisted: PersistedState,
    committed: PersistedState,
    pub connected: bool,
    pub tun_fd: Option<i32>,
    pub tun_handle: Option<i64>,
    pub(super) pending_forwarding: Option<tokio::sync::oneshot::Sender<()>>,
    pub(super) reported_issue: Option<smartvpn_engine::dialer::ChainIssue>,
    pub tunnel_health: smartvpn_engine::tun::TunnelHealth,
    pub mixed_port: u16,
    pub mixed_task: Option<tokio::task::JoinHandle<()>>,
    pub probe_nodes: Arc<[Value]>,
    pub probe_chain: Option<ProxyChain>,
    pub tunnel_report: Option<TunnelReport>,
    pub started_at: String,
    pub node_delays: BTreeMap<String, i64>,
    pub node_first_delays: BTreeMap<String, i64>,
    pub verifying: bool,
    pub health: BTreeMap<String, Value>,
    pub chain_probes: BTreeMap<String, Value>,
    pub path_status: Value,
    pub next_event_id: u64,
    pub(super) traffic: super::traffic::Monitor,
    pub traffic_snapshot: Value,
}

fn migrate_game_groups(home: &Path, persisted: &mut PersistedState) -> Result<(), String> {
    #[derive(Deserialize)]
    struct Legacy {
        #[serde(default, rename = "gameBypass")]
        games: Option<Vec<String>>,
    }
    let mut games = std::mem::take(&mut persisted.game_bypass);
    match fs::read(home.join("settings.json")) {
        Ok(bytes) => games.extend(serde_json::from_slice::<Legacy>(&bytes)
            .map_err(|e| format!("read gameBypass in settings.json: {e}"))?.games.into_iter().flatten()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("read settings.json: {e}")),
    }
    let ids = persisted.app_groups.iter().map(|g| g.id.as_str());
    if let Some(group) = super::game_migration::migrated_group(games, ids)? {
        persisted.app_groups.push(serde_json::from_value(group).map_err(|e| e.to_string())?);
    }
    let groups = &mut persisted.app_groups;
    let members: Vec<_> = groups.iter().map(|g| (g.name.as_str(), g.enabled, g.apps.as_slice())).collect();
    let kept = super::game_migration::membership(&members, cfg!(windows), true)?;
    for (g, apps) in groups.iter_mut().zip(kept) { g.apps = apps; }
    groups.retain(|g| !g.apps.is_empty());
    persisted.games_migrated = true;
    Ok(())
}

pub(super) fn atomic_replace(dst: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut tmp = dst.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let result = (|| -> std::io::Result<()> {
        let mut out = fs::File::create(&tmp)?;
        out.write_all(bytes)?;
        out.sync_all()?;
        drop(out);
        fs::rename(&tmp, dst)?;
        if let Some(parent) = dst.parent() {
            let _ = fs::File::open(parent).and_then(|f| f.sync_all());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|_| "配置写入失败，已保留原配置，请检查存储空间和权限".to_owned())
}

impl RuntimeState {
    pub fn load(home: &Path, bridge: Arc<dyn PlatformBridge>) -> Result<Self, String> {
        fs::create_dir_all(home).map_err(|e| e.to_string())?;
        let path = home.join("rust_host_state.json");
        let mut upgrade_encryption = false;
        let mut already_encrypted = false;
        let (mut persisted, import_allow_lan, first_import): (PersistedState, bool, bool) = match fs::read(&path) {
            Ok(bytes) => {
                let mut doc: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("invalid rust_host_state.json: {e}"))?;
                if doc.get("sealedState").is_some() {
                    doc = super::backup::open_state(&doc, &*bridge)?;
                    already_encrypted = true;
                } else {
                    upgrade_encryption = bridge.protect_state();
                }
                let missing = doc.get("allowLan").is_none();
                (serde_json::from_value(doc).map_err(|e| format!("invalid rust_host_state.json: {e}"))?, missing, false)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (PersistedState::default(), true, true),
            Err(error) => return Err(format!("read rust_host_state.json: {error}")),
        };
        if persisted.subscription_url.starts_with("enc:v1:") {
            if let Some(opened) = open_maybe_sealed(&*bridge, &persisted.subscription_url) {
                persisted.subscription_url = opened;
            }
        } else if persisted.subscription_url.is_empty() && !persisted.sealed_subscription_url.is_empty() {
            if let Some(opened) = open_maybe_sealed(&*bridge, &persisted.sealed_subscription_url) {
                persisted.subscription_url = opened;
            }
        }
        for sub in &mut persisted.subscriptions {
            if sub.url.starts_with("enc:v1:") {
                if let Some(opened) = open_maybe_sealed(&*bridge, &sub.url) {
                    sub.sealed_url = sub.url.clone();
                    sub.url = opened;
                }
            } else if sub.url.is_empty() && !sub.sealed_url.is_empty() {
                if let Some(opened) = open_maybe_sealed(&*bridge, &sub.sealed_url) {
                    sub.url = opened;
                }
            }
        }
        // A restored empty subscription list must stay empty even when the
        // original installation still has an older Go database alongside it.
        if !already_encrypted && (import_allow_lan || persisted.subscriptions.is_empty()) {
            migrate_legacy_go_state(
                home,
                &*bridge,
                &mut persisted,
                import_allow_lan,
                first_import,
            )?;
        }
        for (i, node) in persisted.merged_proxies.iter().enumerate() {
            if !node["name"].is_string() {
                return Err(format!("已保存的订阅节点 mergedProxies[{i}] 缺少字符串名称"));
            }
        }
        if cfg!(target_os = "android")
            && (persisted.connection_mode == "system-proxy"
                || persisted.connection_mode.trim().is_empty())
        {
            persisted.connection_mode = "vpn".to_owned();
        }
        let next_event_id = persisted.events.iter().map(|e| e.id).max().unwrap_or(0) + 1;
        let migrate = !persisted.games_migrated;
        if migrate {
            migrate_game_groups(home, &mut persisted)?;
        }
        let cleaned = sanitize_chain_references(&mut persisted);
        let mut state = Self {
            china: super::china::China::load(home),
            home: home.to_path_buf(),
            bridge,
            committed: persisted.clone(),
            persisted,
            connected: false,
            tun_fd: None,
            tun_handle: None,
            pending_forwarding: None,
            reported_issue: None,
            tunnel_health: Default::default(),
            mixed_port: 0,
            mixed_task: None,
            probe_nodes: Arc::default(),
            probe_chain: None,
            tunnel_report: None,
            started_at: chrono::Utc::now().to_rfc3339(),
            node_delays: BTreeMap::new(),
            node_first_delays: BTreeMap::new(),
            verifying: false,
            health: BTreeMap::new(),
            chain_probes: BTreeMap::new(),
            path_status: json!({"running":false}),
            next_event_id,
            traffic: super::traffic::Monitor::open(home)?,
            traffic_snapshot: json!({"available":false,"reason":"未连接"}),
        };
        // Older clients wrote quick-select group identifiers as literal node names.
        // Respect real subscriptions with those names and migrate only missing groups.
        let name = state.persisted.selected_node.as_str();
        let migrate_group = state.persisted.active_chain_id.is_empty()
            && matches!(name, "SmartVPNAuto" | "SmartVPNFallback")
            && !state
                .all_proxy_values()
                .iter()
                .any(|node| node["name"] == name);
        if migrate_group {
            state.persisted.adaptive.mode = if name == "SmartVPNAuto" {
                smartvpn_engine::adaptive::Mode::Auto
            } else {
                smartvpn_engine::adaptive::Mode::Fallback
            };
            state.persisted.selected_node.clear();
        }
        if migrate || cleaned || import_allow_lan || migrate_group || upgrade_encryption {
            state.save()?;
        }
        Ok(state)
    }

    pub fn save(&mut self) -> Result<(), String> {
        match self.save_inner() {
            Ok(()) => {
                self.committed = self.persisted.clone();
                Ok(())
            }
            Err(e) => {
                self.persisted = self.committed.clone();
                Err(e)
            }
        }
    }

    fn save_inner(&self) -> Result<(), String> {
        fs::create_dir_all(&self.home).map_err(|_| "无法创建应用数据目录")?;
        let mut disk = self.persisted.clone();
        let bytes = if self.bridge.protect_state() {
            // Encrypt manual nodes, raw provider catalogs and URLs together. Only
            // the small, ASCII-encoded data key crosses the JNI string boundary.
            if !disk.subscription_url.is_empty() {
                disk.sealed_subscription_url.clear();
            }
            for sub in &mut disk.subscriptions {
                if !sub.url.is_empty() {
                    sub.sealed_url.clear();
                }
            }
            super::backup::seal_state(&disk, &*self.bridge)?
        } else {
            if !disk.subscription_url.is_empty() {
                disk.sealed_subscription_url = self.bridge.seal(&disk.subscription_url)?;
                if disk.sealed_subscription_url.is_empty() {
                    return Err("订阅加密失败".into());
                }
                disk.subscription_url.clear();
            }
            for sub in &mut disk.subscriptions {
                if !sub.url.is_empty() {
                    sub.sealed_url = self.bridge.seal(&sub.url)?;
                    if sub.sealed_url.is_empty() {
                        return Err("订阅加密失败".into());
                    }
                    sub.url.clear();
                }
            }
            serde_json::to_vec_pretty(&disk).map_err(|_| "配置序列化失败")?
        };
        atomic_replace(&self.home.join("rust_host_state.json"), &bytes)
    }

    pub fn active_protect_hook(&self) -> Option<smartvpn_engine::dialer::SocketProtectHook> {
        if self.connected && self.tun_handle.is_some() {
            self.bridge.protect_hook()
        } else {
            None
        }
    }

    pub fn push_event(&mut self, kind: &str, title: &str, detail: &str, ok: bool) {
        let id = self.next_event_id;
        self.next_event_id += 1;
        let time = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        self.persisted.events.insert(
            0,
            EventEntry {
                id,
                kind: kind.to_owned(),
                time,
                title: title.to_owned(),
                detail: detail.to_owned(),
                ok,
            },
        );
        if self.persisted.events.len() > 200 {
            self.persisted.events.truncate(200);
        }
    }

    fn manual_proxies(&self) -> impl Iterator<Item = &ManualNode> {
        self.persisted
            .manual_nodes
            .iter()
            .filter(|m| m.proxy.is_object())
    }

    pub fn all_proxy_values(&self) -> Vec<Value> {
        let mut seen = HashSet::new();
        let mut out = self.persisted.merged_proxies.clone();
        for node in &mut out {
            let name = node["name"].as_str().expect("validated subscription node name");
            let unique = super::subs::unique_node_name(&mut seen, name, "");
            if let Some(selection) = self.persisted.warp_selections.get(name) {
                selection.apply(node);
            }
            node["name"] = Value::String(unique);
        }
        for m in self.manual_proxies() {
            let mut node = m.proxy.clone();
            node["name"] = json!(super::subs::unique_node_name(&mut seen, &m.name, ""));
            out.push(node);
        }
        out
    }

    pub fn active_chain(&self) -> Option<&ProxyChain> {
        self.persisted
            .chains
            .iter()
            .find(|c| c.id == self.persisted.active_chain_id)
    }

    pub fn state_json(&self) -> Value {
        let active_chain = self.active_chain();
        let active_chain_name = active_chain.map(|c| c.name.as_str()).unwrap_or("");
        let active_chain_hops = active_chain
            .map(|c| c.hops.as_slice())
            .unwrap_or_default();
        let chains_map: BTreeMap<&str, &Vec<String>> = self
            .persisted
            .chains
            .iter()
            .map(|c| (c.name.as_str(), &c.hops))
            .collect();
        let active_node = if !active_chain_hops.is_empty() {
            active_chain_hops.join(" → ")
        } else {
            self.persisted.selected_node.clone()
        };
        // State polling needs only the count, never a cloned, renamed catalog.
        let total_nodes = self.persisted.merged_proxies.len() + self.manual_proxies().count();
        json!({
            "connected": self.connected,
            "subscriptionUrl": self.persisted.subscription_url,
            "mihomoPath": "pure-rust-engine",
            "mihomoResolved": "libsmartvpn_engine.so",
            "home": self.home.to_string_lossy(),
            "portable": false,
            "proxyEnabled": false,
            "allowLan": self.persisted.allow_lan,
            "mixedPort": self.mixed_port,
            "socksPort": self.persisted.socks_port,
            "startedAt": self.started_at,
            "selectedNode": self.persisted.selected_node,
            "activeNode": active_node,
            "chain": {
                "enabled": !active_chain_hops.is_empty(),
                "name": active_chain_name,
                "hops": active_chain_hops,
            },
            "chains": chains_map,
            "chainSessions": self.persisted.chains.iter().map(|c| (&c.name, &c.sessions)).collect::<BTreeMap<_, _>>(),
            "wsEarlyDataSupported": true,
            "chainBackups": self.persisted.chains.iter().map(|c| (&c.name, &c.backups)).collect::<BTreeMap<_, _>>(),
            "activeChainId": self.persisted.active_chain_id,
            "activeRegion": self.persisted.locked_region,
            "lockedRegion": self.persisted.locked_region,
            "blocked": false,
            "blockReason": "",
            "health": {
                "counts": {"healthy":self.health.values().filter(|n|n["state"]=="HEALTHY").count(),"cooldown":0,"unhealthy":self.health.values().filter(|n|n["state"]=="UNHEALTHY").count()},
                "params": self.persisted.health_params,
                "lockedRegion": self.persisted.locked_region,
                "poolSize": total_nodes,
                "sweepNote": ""
            },
            "regionJob": {"running": self.verifying, "done": 0, "total": 0},
            "connectionMode": self.persisted.connection_mode,
            "strictPrivacy": self.persisted.strict_privacy,
            "domesticWeb": self.persisted.domestic_web,
            "appGroups": self.persisted.app_groups,
            "appGroupChains": self.persisted.chains.iter().map(|c| (&c.id, &c.name)).collect::<BTreeMap<_, _>>(),
            "siteRoutes": self.persisted.site_routes,
            "webRTCProtection": self.persisted.webrtc_protection,
            "dnsProtection": self.persisted.dns_protection,
            "wintunPath": "",
            "elevated": true,
            "tunAvailable": true,
            "tunReason": "",
            "tunActive": self.connected && self.tun_handle.is_some(),
            "chinaDirect": self.china.status(self.persisted.domestic_web),
            "rustCore": true,
            "rustEngineActive": self.tun_handle.is_some()
        })
    }
}

pub(super) fn validate_chain_members<'a>(
    hops: &'a [String],
    backups: &'a BTreeMap<String, Vec<String>>,
) -> Result<HashSet<&'a str>, &'static str> {
    let mut used = HashSet::new();
    if !(2..=8).contains(&hops.len())
        || backups.keys().any(|key| !hops.contains(key))
        || hops
            .iter()
            .chain(backups.values().flatten())
            .any(|n| n.trim().is_empty() || !used.insert(n.as_str()))
    {
        return Err("代理链需要 2 至 8 跳，首选和备用节点不可重复");
    }
    Ok(used)
}

pub fn sanitize_chain_references(persisted: &mut PersistedState) -> bool {
    let mut changed = false;
    if !persisted.active_chain_id.is_empty()
        && !persisted.chains.iter().any(|c| c.id == persisted.active_chain_id)
    {
        persisted.active_chain_id.clear();
        changed = true;
    }
    for group in &mut persisted.app_groups {
        if group.enabled
            && group.target_type == "chain"
            && !persisted.chains.iter().any(|c| c.id == group.target_chain_id)
        {
            group.enabled = false;
            changed = true;
        }
    }
    changed
}

pub fn valid_app_group_text(s: &str) -> bool {
    !s.trim().is_empty() && !s.contains([',', '*']) && !s.chars().any(char::is_control)
}

pub fn validate_app_groups(groups: Vec<AppGroup>, chains: &[ProxyChain]) -> Result<Vec<AppGroup>, String> {
    let mut out = Vec::with_capacity(groups.len());
    for (i, mut g) in groups.into_iter().enumerate() {
        if !valid_app_group_text(&g.id) || !valid_app_group_text(&g.name) || g.apps.is_empty() {
            return Err(format!(
                "appGroups[{i}] requires valid id, name, apps and enabled"
            ));
        }
        g.id = g.id.trim().to_owned();
        g.name = g.name.trim().to_owned();
        match g.target_type.as_str() {
            "policy" => super::site_routes::validate_nodes(&g.target_nodes)?,
            "node" => {
                if g.target_node.trim().is_empty() {
                    return Err(format!("appGroups[{i}] requires a target node"));
                }
            }
            "chain" => {
                if g.target_chain_id.is_empty() || (g.enabled && !chains.iter().any(|c| c.id == g.target_chain_id)) {
                    return Err(format!("分组「{}」请选择可用的代理链", g.name));
                }
            }
            "direct" | "reject" => {}
            other => return Err(format!("appGroups[{i}] has invalid targetType {other:?}")),
        }
        let mut seen = HashSet::new();
        let mut clean_apps = Vec::with_capacity(g.apps.len());
        for app in g.apps {
            if !valid_app_group_text(&app) {
                return Err(format!("appGroups[{i}] has invalid application {app:?}"));
            }
            let trimmed = app.trim().to_owned();
            if seen.insert(trimmed.clone()) {
                clean_apps.push(trimmed);
            }
        }
        g.apps = clean_apps;
        out.push(g);
    }
    let members: Vec<_> = out.iter().map(|g| (g.name.as_str(), g.enabled, g.apps.as_slice())).collect();
    super::game_migration::membership(&members, cfg!(windows), false)?;
    Ok(out)
}

fn open_maybe_sealed(bridge: &dyn PlatformBridge, value: &str) -> Option<String> {
    if let Some(raw) = value.strip_prefix("enc:v1:") {
        bridge.open(raw).ok()
    } else if !value.is_empty() && !value.contains("://") {
        bridge.open(value).ok()
    } else if !value.is_empty() {
        Some(value.to_owned())
    } else {
        None
    }
}

fn migrate_legacy_go_state(
    home: &Path,
    bridge: &dyn PlatformBridge,
    persisted: &mut PersistedState,
    import_allow_lan: bool,
    first_import: bool,
) -> Result<(), String> {
    // 1. Import settings.json if present.
    let settings = match fs::read(home.join("settings.json")) {
        Ok(bytes) => Some(serde_json::from_slice::<Value>(&bytes)
            .map_err(|e| format!("invalid settings.json: {e}"))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("read settings.json: {e}")),
    };
    if let Some(v) = settings {
        if import_allow_lan {
            if let Some(enabled) = v["allowLan"].as_bool() {
                persisted.allow_lan = enabled;
            }
        }
        if persisted.subscriptions.is_empty() {
            if persisted.subscription_url.is_empty() {
                if let Some(u) = v.get("subscriptionUrl").and_then(|s| s.as_str()) {
                    if let Some(opened) = open_maybe_sealed(bridge, u) {
                        persisted.subscription_url = opened;
                    }
                } else if let Some(s) = v.get("sealedSubscriptionUrl").and_then(|s| s.as_str()) {
                    if let Some(opened) = open_maybe_sealed(bridge, s) {
                        persisted.subscription_url = opened;
                    }
                }
            }
            if persisted.selected_node.is_empty() {
                if let Some(n) = v.get("selectedNode").and_then(|s| s.as_str()) {
                    persisted.selected_node = n.to_owned();
                }
            }
            if let Some(b) = v.get("domesticWeb").and_then(|x| x.as_bool()) {
                persisted.domestic_web = b;
            }
            if let Some(b) = v.get("webRTCProtection").and_then(|x| x.as_bool()) {
                persisted.webrtc_protection = b;
            }
            if let Some(b) = v.get("dnsProtection").and_then(|x| x.as_bool()) {
                persisted.dns_protection = b;
            }
            if let Some(b) = v.get("strictPrivacy").and_then(Value::as_bool) {
                persisted.strict_privacy = b;
            }
            if let Some(h) = v.get("autoMergeHours").and_then(|x| x.as_u64()) {
                persisted.auto_merge_hours = h;
            }
            if !persisted.games_migrated && persisted.app_groups.is_empty() {
                if let Some(g) = v.get("appGroups").filter(|g| !g.is_null()) {
                    persisted.app_groups = serde_json::from_value(g.clone())
                        .map_err(|e| format!("settings.json 的应用分组无效：{e}"))?;
                }
            }
        }
        // A Rust profile with no chains can represent an explicit deletion or restore.
        if first_import {
            super::legacy_chains::import(&v, persisted)?;
        }
    }

    // 2. Import saved subscriptions from smartvpn.db (settings_kv["subscriptions"]).
    let db_path = home.join("smartvpn.db");
    if db_path.exists() && persisted.subscriptions.is_empty() {
        if let Ok(store) = smartvpn_store::Store::open(&db_path) {
            if let Ok(Some(raw)) = store.get_value("subscriptions") {
                if let Ok(mut subs) = serde_json::from_str::<Vec<SavedSubscription>>(&raw) {
                    for sub in &mut subs {
                        if let Some(opened) = open_maybe_sealed(bridge, &sub.url) {
                            if sub.url.starts_with("enc:v1:") {
                                sub.sealed_url = sub.url.clone();
                            }
                            sub.url = opened;
                        }
                        let cache_path = home.join("subscriptions").join(format!("{}.yaml", sub.id));
                        if let Ok(yaml) = fs::read_to_string(&cache_path) {
                            if let Ok(proxies) = super::subs::parse_proxies_from_payload(&yaml) {
                                sub.node_count = proxies.len();
                                sub.raw_proxies = proxies;
                            }
                        }
                    }
                    if !subs.is_empty() {
                        persisted.merged_proxies = super::subs::merge_enabled_subscriptions(&subs);
                        persisted.subscriptions = subs;
                    }
                }
            }
            let _ = store.close();
        }
    }
    Ok(())
}
