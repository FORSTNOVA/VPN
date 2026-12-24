use super::{Store, TunnelDataPlane};
use anyhow::Result;
use serde_json::Value;
use smartvpn_engine_core::adaptive::{Plan, Policy};

pub(super) fn update(
    plane: &impl TunnelDataPlane,
    store: &Store,
    key: &str,
    value: &Value,
) -> Result<()> {
    let prior = store.pref(key)?;
    store.set_pref(key, value)?;
    if let Err(e) = configure(plane, store) {
        store.set_pref(key, &prior)?;
        return Err(e);
    }
    Ok(())
}

pub(super) fn configure(plane: &impl TunnelDataPlane, store: &Store) -> Result<()> {
    let Some((router, rt)) = plane.adaptive_router() else {
        return Ok(());
    };
    let policy = Policy::parse(store.pref("adaptive")?)?;
    let chain = store.chain()?;
    let mut backups: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut sessions = Default::default();
    let hops = if chain["enabled"] == true {
        let name = chain["name"].as_str().unwrap_or_default();
        backups = store.profile_backups(name)?.into_iter().collect();
        sessions = store.profile_sessions(name)?.into_iter().collect();
        serde_json::from_value(chain["hops"].clone())?
    } else {
        vec![plane.controller()?.active_leaf()?]
    };
    let lock = store.pref("lockedRegion")?;
    let rows = store.pref("regions")?;
    let locked = lock.as_str().filter(|s| !s.is_empty());
    let checks = store.pref("paths")?["enabled"] == true;
    let origin = hops.last().ok_or_else(|| anyhow::anyhow!("缺少主线路"))?;
    let verified = if locked.is_some() && chain["enabled"] == true {
        // check_chain_region verifies each exit through its configured prefix, which
        // can differ from the standalone node's location.
        // Only a real check can renew the deadline, never a policy edit.
        let until = store.chain_verified_until.get();
        Some(
            std::iter::once(origin)
                .chain(backups.get(origin).into_iter().flatten())
                .map(|n| (n.clone(), until))
                .collect(),
        )
    } else if let Some(country) = locked {
        Some(
            store
                .region_pool(country)?
                .into_iter()
                .map(|n| {
                    let expiry = rows[&n]["expires"].as_i64().unwrap_or(0);
                    (n, expiry)
                })
                .collect(),
        )
    } else if policy.mode == smartvpn_engine_core::adaptive::Mode::Manual && checks {
        let mut pool = std::collections::HashMap::new();
        if let Some(country) = rows[origin]["country"].as_str() {
            let verified = store.region_pool(country)?;
            if verified.contains(origin) {
                for name in verified {
                    pool.insert(
                        name.clone(),
                        rows[&name]["expires"].as_i64().unwrap_or_default(),
                    );
                }
            }
        }
        pool.insert(origin.clone(), i64::MAX);
        Some(pool)
    } else {
        None
    };
    router.configure(
        Plan {
            policy,
            tuning: smartvpn_engine_core::adaptive::Tuning::parse(store.pref("tuning")?)?,
            history_dir: Some(store.dir.clone()),
            health: store.pref("health")?,
            catalog: store.configs()?.into(),
            hops,
            backups,
            sessions,
            verified,
            path_checks: checks,
            manual_override: None,
            locked_country: locked.map(str::to_owned),
        },
        rt,
    )?;
    Ok(())
}
