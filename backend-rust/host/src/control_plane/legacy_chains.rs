//! The Go client stored profiles by name and a separate copy of the selection.
use super::state::{validate_chain_members, PersistedState, ProxyChain};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Selection {
    name: String,
    enabled: bool,
    hops: Vec<String>,
}

#[derive(Deserialize)]
struct Settings {
    #[serde(default)]
    chains: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    chain: Selection,
}

fn profile_id(name: &str) -> String {
    format!("go:{name}")
}

pub(super) fn import(settings: &Value, state: &mut PersistedState) -> Result<(), String> {
    let Settings {
        mut chains,
        mut chain,
    } = Settings::deserialize(settings).map_err(|e| format!("settings.json 的代理链无效：{e}"))?;

    // Older single-chain settings did not have a profile map. Use the name
    // assigned by the original client's legacy-chain migration.
    if chains.is_empty() && !chain.hops.is_empty() {
        if chain.name.is_empty() {
            chain.name = "我的代理链".into();
        }
        chains.insert(chain.name.clone(), std::mem::take(&mut chain.hops));
    }
    if chain.enabled {
        let saved = chains.get(&chain.name).ok_or("旧版选中的代理链未找到")?;
        if !chain.hops.is_empty() && saved != &chain.hops {
            return Err("旧版选中链与同名配置的节点或顺序不一致".into());
        }
    }

    for (name, hops) in chains {
        if name.trim().is_empty() {
            return Err("旧版代理链名称为空".into());
        }
        let profile = ProxyChain {
            id: profile_id(&name),
            name,
            hops,
            sessions: BTreeMap::new(),
            backups: BTreeMap::new(),
        };
        validate_chain_members(&profile.hops, &profile.backups)
            .map_err(|e| format!("旧版代理链「{}」无效：{e}", profile.name))?;
        if chain.enabled && chain.name == profile.name {
            state.active_chain_id = profile.id.clone();
        }
        state.chains.push(profile);
    }
    // Go used names for all references. Preserve dangling references so
    // sanitize_chain_references can disable them without selecting a different chain.
    for group in &mut state.app_groups {
        if group.target_type == "chain" && !group.target_chain_id.is_empty() {
            group.target_chain_id = profile_id(&group.target_chain_id);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::state::{NoopBridge, RuntimeState};
    use serde_json::json;
    use std::{fs, sync::Arc};

    #[test]
    fn migrate_once_retains_selected_pair_and_group_references() {
        let dir = std::env::temp_dir().join(format!("smartvpn-go-chain-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let settings = json!({
            "chains":{"a":["x","y"], "原名":["entry","exit"]},
            "chain":{"name":"原名","enabled":true,"hops":["entry","exit"]},
            "selectedNode":"SmartVPNAuto","strictPrivacy":true,
            "appGroups":[
                {"id":"group","name":"g","apps":["app.a"],"enabled":true,
                 "targetType":"chain","targetChainId":"原名"},
                {"id":"lost","name":"q","apps":["app.b"],"enabled":true,
                 "targetType":"chain","targetChainId":"go:a"}
            ]
        });
        fs::write(dir.join("settings.json"), settings.to_string()).unwrap();
        let load = || RuntimeState::load(&dir, Arc::new(NoopBridge)).unwrap();
        for _ in 0..2 {
            let current = load();
            assert_eq!(current.persisted.chains.len(), 2);
            let active = current.active_chain().unwrap();
            assert_eq!(active.name, "原名");
            assert_eq!(active.hops, ["entry", "exit"]);
            assert!(current.persisted.strict_privacy);
            assert_eq!(current.persisted.app_groups[0].target_chain_id, active.id);
            assert!(current.persisted.app_groups[0].enabled);
            assert!(!current.persisted.app_groups[1].enabled);
        }
        let mut current = load();
        current.persisted.chains.clear();
        current.persisted.active_chain_id.clear();
        current.persisted.app_groups.clear();
        current.save().unwrap();
        drop(current);
        let next = load();
        assert!(next.persisted.chains.is_empty());
        assert!(next.active_chain().is_none());
        assert!(next.persisted.app_groups.is_empty());
        drop(next);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disabled_selection_and_old_single_chain() {
        let mut state = PersistedState::default();
        import(
            &json!({"chains":{"a":["a","b"]},"chain":{"name":"a","enabled":false}}),
            &mut state,
        )
        .unwrap();
        assert!(state.active_chain_id.is_empty());
        assert_eq!(state.chains[0].name, "a");
        let mut old = PersistedState::default();
        import(
            &json!({"chain":{"enabled":true,"hops":["first","second"]}}),
            &mut old,
        )
        .unwrap();
        assert_eq!(old.chains[0].name, "我的代理链");
        assert_eq!(old.active_chain_id, old.chains[0].id);
    }

    #[test]
    fn reject_conflicting_or_invalid_legacy_chains() {
        for invalid in [
            json!({"chain":{"name":"absent","enabled":true}}),
            json!({"chains":{"a":["x","y"]},"chain":{"enabled":true,"name":"a","hops":["y","x"]}}),
            json!({"chains":{"a":["x","x"]}}),
            json!({"chains":{"a":"invalid"}}),
            json!({"chains":{"a":["x"]}}),
            json!({"chains":{" ":["x","y"]}}),
        ] {
            assert!(import(&invalid, &mut PersistedState::default()).is_err());
        }
    }
}
