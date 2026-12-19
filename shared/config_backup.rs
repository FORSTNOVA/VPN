//! Offline, authenticated backups shared between the two service hosts.
//! Version 1 fixes all KDF parameters. A file can never request extra CPU or memory.
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{
    aead, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, num::NonZeroU32};
use zeroize::Zeroizing;

pub const MAX_CONFIG: usize = 24 << 20;
pub const MAX_BODY: usize = 40 << 20;
const HEADER: &str = "SmartVPN-Backup-1.";
const BAD_FILE: &str = "口令错误、备份损坏或文件版本不支持";
const AAD: &[u8] = b"SmartVPN/backup/v1/PBKDF2-SHA256-600000/AES256-GCM";

fn secret(request: &Value) -> Result<&str> {
    let s = request["password"].as_str().unwrap_or("");
    ensure!(
        s.trim().chars().count() >= 10 && s.len() <= 512,
        "备份口令需至少 10 个字符，最多 512 字节"
    );
    Ok(s)
}
fn key(password: &str, salt: &[u8]) -> Result<aead::LessSafeKey> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        salt,
        password.as_bytes(),
        &mut *bytes,
    );
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &*bytes)
            .map_err(|_| anyhow::anyhow!("无法初始化备份加密"))?,
    ))
}
pub fn encrypt(platform: &str, config: &Value, request: &Value) -> Result<String> {
    let password = secret(request)?;
    let mut body = Zeroizing::new(serde_json::to_vec(
        &json!({"platform":platform,"created":chrono::Utc::now().timestamp(),"config":config}),
    )?);
    ensure!(body.len() <= MAX_CONFIG, "配置超出备份上限 24 MiB");
    let mut prefix = [0_u8; 28];
    SystemRandom::new()
        .fill(&mut prefix)
        .map_err(|_| anyhow::anyhow!("无法生成备份随机数"))?;
    let nonce = aead::Nonce::assume_unique_for_key(prefix[16..].try_into().unwrap());
    key(password, &prefix[..16])?
        .seal_in_place_append_tag(nonce, aead::Aad::from(AAD), &mut *body)
        .map_err(|_| anyhow::anyhow!("加密失败，未生成文件"))?;
    let mut raw = prefix.to_vec();
    raw.extend_from_slice(&body);
    Ok(format!("{HEADER}{}", STANDARD.encode(raw)))
}
fn decrypt(text: &str, password: &str) -> Result<Value> {
    let text = text.trim().strip_prefix(HEADER).context(BAD_FILE)?;
    ensure!(text.len() <= MAX_BODY, BAD_FILE);
    let mut raw = Zeroizing::new(
        STANDARD
            .decode(text)
            .map_err(|_| anyhow::anyhow!(BAD_FILE))?,
    );
    ensure!((45..=MAX_CONFIG + 44).contains(&raw.len()), BAD_FILE);
    let (prefix, body) = raw.split_at_mut(28);
    let nonce = aead::Nonce::assume_unique_for_key(prefix[16..].try_into().unwrap());
    let plain = key(password, &prefix[..16])?
        .open_in_place(nonce, aead::Aad::from(AAD), body)
        .map_err(|_| anyhow::anyhow!(BAD_FILE))?;
    serde_json::from_slice(plain).map_err(|_| anyhow::anyhow!(BAD_FILE))
}

pub struct Import {
    pub config: Value,
    pub platform: String,
    pub created: i64,
    pub review: String,
    pub legacy: bool,
}

pub fn rows<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn label(value: &Value) -> String {
    let s = value.as_str().unwrap_or("").trim();
    if s.contains("://") || s.contains('?') || s.contains('@') {
        return "订阅".into();
    }
    s.chars().filter(|c| !c.is_control()).take(48).collect()
}

/// The Android import host passes only a read-only copy of the old JSON.
/// Existing key aliases and ciphertext are never reused in another installation.
fn normalize_legacy(config: &mut Value) -> Result<()> {
    ensure!(
        config.is_object()
            && config["subscriptions"].is_array()
            && config["manualNodes"].is_array()
            && config["mergedProxies"].is_array()
            && config["chains"].is_array(),
        "不是可识别的 dev.50 配置"
    );
    let mut active = None;
    let mut enabled = false;
    for s in config["subscriptions"].as_array_mut().unwrap() {
        let obj = s.as_object_mut().context("旧订阅结构不完整")?;
        obj.remove("sealedUrl");
        // The released dev.50 omits url entirely once it has sealed it.
        // Older in-development files instead contain an empty or tagged string.
        if missing(s) {
            s["url"] = json!("");
        }
        if s["active"] == true {
            active = Some(s["id"].clone());
        }
        enabled |= s["enabled"] == true;
    }
    let lost = config["subscriptionUrl"]
        .as_str()
        .is_none_or(|s| s.is_empty() || s.starts_with("enc:v1:"));
    let sealed = config["sealedSubscriptionUrl"]
        .as_str()
        .is_some_and(|s| !s.is_empty());
    config
        .as_object_mut()
        .unwrap()
        .remove("sealedSubscriptionUrl");
    if lost {
        config["subscriptionUrl"] = json!(if active.is_none() && enabled && sealed {
            "__merged__"
        } else {
            ""
        });
    }
    config["events"] = json!([]);
    config["regions"] = json!({});
    config["adaptive"] = json!({});
    config["connectionMode"] = json!("vpn");
    Ok(())
}

pub fn read(
    request: &Value,
    current: &Value,
    rollback: Option<&str>,
    allow_legacy: bool,
) -> Result<Import> {
    let password = secret(request)?;
    let kind = request["source"].as_str().context("请指定配置来源")?;
    let legacy = kind == "legacy";
    let data = match kind {
        "rollback" => rollback.context("没有可用的回滚副本")?,
        "file" => request["data"].as_str().context("未选择备份")?,
        "legacy" if allow_legacy => request["data"].as_str().context("旧版配置为空")?,
        _ => bail!("不支持此配置来源"),
    };
    let mut doc = if legacy {
        ensure!(data.len() <= MAX_CONFIG, "旧配置超过 24 MiB");
        let mut old: Value =
            serde_json::from_str(data).map_err(|_| anyhow::anyhow!("旧配置损坏或被截断"))?;
        normalize_legacy(&mut old)?;
        json!({"platform":"android","created":0,"config":old})
    } else {
        decrypt(data, password)?
    };
    let platform = doc["platform"].as_str().context(BAD_FILE)?.to_owned();
    ensure!(matches!(platform.as_str(), "windows" | "android"), BAD_FILE);
    let created = doc["created"].as_i64().context(BAD_FILE)?;
    let config = doc["config"].take();
    validate(&config)?;
    // A confirmation cannot be replayed against a changed source or target.
    let mut hash = Sha256::new();
    hash.update(kind.as_bytes());
    hash.update([0]);
    hash.update(data.as_bytes());
    hash.update([0]);
    hash.update(serde_json::to_vec(current)?);
    let review = STANDARD.encode(hash.finalize());
    Ok(Import {
        config,
        platform,
        created,
        review,
        legacy,
    })
}

fn validate(c: &Value) -> Result<()> {
    for k in [
        "subscriptions",
        "manualNodes",
        "mergedProxies",
        "chains",
        "appGroups",
        "siteRoutes",
    ] {
        ensure!(c[k].is_array(), "配置缺少必需的列表");
    }
    let mut ids = HashSet::new();
    for s in rows(c, "subscriptions") {
        let id = s["id"].as_str().context("订阅缺少 ID")?;
        ensure!(
            !id.trim().is_empty() && id.len() <= 256 && ids.insert(id),
            "订阅 ID 空白或重复"
        );
        ensure!(
            s["label"].is_string() && s["url"].is_string(),
            "订阅字段不完整"
        );
        ensure!(
            s["sealedUrl"].as_str().unwrap_or("").is_empty(),
            "备份包含其他设备的密文"
        );
    }
    let mut names = HashSet::new();
    for n in rows(c, "manualNodes") {
        ensure!(
            n["proxy"].is_object()
                && n["name"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty() && names.insert(s)),
            "手动节点重复或不完整"
        );
    }
    for n in rows(c, "mergedProxies") {
        ensure!(
            n["name"].as_str().is_some_and(|s| !s.trim().is_empty()),
            "缓存节点缺少名称"
        );
    }
    let mut chains = HashSet::new();
    let mut chain_names = HashSet::new();
    for p in rows(c, "chains") {
        ensure!(
            p["id"]
                .as_str()
                .is_some_and(|id| !id.trim().is_empty() && chains.insert(id))
                && p["name"]
                    .as_str()
                    .is_some_and(|n| !n.trim().is_empty() && chain_names.insert(n)),
            "代理链名称或 ID 重复"
        );
        let hops = rows(p, "hops");
        let mut used = HashSet::new();
        ensure!(
            (2..=8).contains(&hops.len())
                && hops.iter().all(|h| h
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty() && used.insert(s))),
            "代理链跳数或名称无效"
        );
        if let Some(map) = p.get("backups") {
            for (hop, items) in map.as_object().context("代理链备用格式无效")? {
                ensure!(
                    hops.iter().any(|h| h == hop)
                        && items.as_array().is_some_and(|items| items.iter().all(|n| n
                            .as_str()
                            .is_some_and(|s| !s.trim().is_empty() && used.insert(s)))),
                    "代理链备用引用无效"
                );
            }
        }
    }
    let active = c["activeChainId"].as_str().unwrap_or("");
    ensure!(
        active.is_empty() || chains.contains(active),
        "当前代理链不存在"
    );
    for g in rows(c, "appGroups") {
        if g["enabled"] == true && g["targetType"] == "chain" {
            ensure!(
                g["targetChainId"]
                    .as_str()
                    .is_some_and(|id| chains.contains(id)),
                "分流分组引用的代理链不存在"
            );
        }
    }
    Ok(())
}

pub fn valid_link(link: &str) -> bool {
    let Ok(url) = url::Url::parse(link) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && !link.chars().any(char::is_control)
}

fn missing(s: &Value) -> bool {
    s["url"]
        .as_str()
        .is_none_or(|v| v.trim().is_empty() || v.starts_with("enc:v1:"))
}
impl Import {
    pub fn preview(&self, target: &str) -> Value {
        let c = &self.config;
        let subs = rows(c, "subscriptions");
        let links: Vec<_> = subs
            .iter()
            .enumerate()
            .filter(|(_, s)| missing(s))
            .map(|(i, s)| json!({"id":s["id"],"label":label(&s["label"]),"index":i+1}))
            .collect();
        let known: HashSet<_> = rows(c, "manualNodes")
            .iter()
            .chain(rows(c, "mergedProxies"))
            .filter_map(|v| v["name"].as_str())
            .collect();
        let unknown = rows(c, "chains")
            .iter()
            .flat_map(|p| {
                rows(p, "hops").iter().chain(
                    p["backups"]
                        .as_object()
                        .into_iter()
                        .flat_map(|m| m.values())
                        .filter_map(Value::as_array)
                        .flatten(),
                )
            })
            .filter(|name| name.as_str().is_none_or(|s| !known.contains(s)))
            .count();
        json!({"review":self.review,"source":if self.legacy{"dev.50"}else{self.platform.as_str()},
           "created":self.created,"crossPlatform":self.platform!=target,
           "subscriptions":subs.len(),"manual":rows(c,"manualNodes").len(),
           "cached":rows(c,"mergedProxies").len(),"chains":rows(c,"chains").len(),
           "groups":rows(c,"appGroups").len(),"sites":rows(c,"siteRoutes").len(),
           "missing":links,"unknown":unknown,"allowLan":c["allowLan"]==true,
           "merged":c["subscriptionUrl"]=="__merged__"})
    }

    pub fn confirm(&mut self, request: &Value) -> Result<()> {
        ensure!(
            request["review"] == self.review,
            "请重新预览，配置或备份已变化"
        );
        let c = &mut self.config;
        let mut current = None;
        let mut seen = HashSet::new();
        let mut pending = false;
        for s in c["subscriptions"].as_array_mut().unwrap() {
            let id = s["id"].as_str().context("订阅 ID 缺失")?.to_owned();
            if missing(s) {
                let link = request["links"]
                    .get(&id)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if link.is_empty() {
                    ensure!(
                        request["allowMissing"] == true,
                        "请补回每个订阅链接或选择仅迁移缓存"
                    );
                    pending = true;
                } else {
                    let web = link.split_once(':').is_some_and(|(scheme, _)| {
                        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
                    });
                    ensure!(
                        link.len() <= 1024 * 1024
                            && link.contains("://")
                            && (!web || valid_link(link))
                            && !link.starts_with("enc:v1:")
                            && !link.contains('\0'),
                        "请填写有效的原始订阅链接"
                    );
                }
                s["url"] = json!(link);
            }
            let url = s["url"].as_str().unwrap().to_owned();
            ensure!(
                url.is_empty() || seen.insert(url.clone()),
                "存在重复订阅链接，请逐一核对"
            );
            if s["active"] == true {
                current = Some(url);
            }
        }
        if c["subscriptionUrl"] != "__merged__" {
            if let Some(link) = current {
                c["subscriptionUrl"] = json!(link);
            }
        }
        if pending {
            c["autoMergeHours"] = json!(0);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Value {
        json!({"subscriptions":[{"id":"a","label":"one","url":"https://example.invalid/private","active":true}],"manualNodes":[],"chains":[],"mergedProxies":[],"siteRoutes":[],"appGroups":[]})
    }
    #[test]
    fn encrypted_backup_is_authenticated_and_preview_is_bound() {
        let config = fixture();
        let mut input = json!({"password":"a test password","source":"file"});
        let file = encrypt("android", &config, &input).unwrap();
        assert!(!file.contains("example.invalid"));
        assert_ne!(file, encrypt("android", &config, &input).unwrap());
        input["data"] = json!(file);
        let mut imported = read(&input, &config, None, false).unwrap();
        let report = imported.preview("windows");
        assert_eq!(report["crossPlatform"], true);
        assert!(!report.to_string().contains("private"));
        assert!(imported.confirm(&input).is_err());
        input["review"] = report["review"].clone();
        imported.confirm(&input).unwrap();
        let mut changed = config.clone();
        changed["selectedNode"] = json!("another");
        assert!(read(&input, &changed, None, false)
            .unwrap()
            .confirm(&input)
            .is_err());
        assert!(decrypt(&file, "different password").is_err());
        let mut tampered = file.clone().into_bytes();
        tampered[84] = if tampered[84] == b'A' { b'B' } else { b'A' };
        assert!(decrypt(std::str::from_utf8(&tampered).unwrap(), "a test password").is_err());
        assert!(encrypt("windows", &config, &json!({"password":"weak"})).is_err());
    }
    #[test]
    fn legacy_import_rebinds_by_id_and_never_reuses_device_ciphertext() {
        let mut c = fixture();
        c["subscriptions"][0].as_object_mut().unwrap().remove("url");
        c.as_object_mut().unwrap().remove("subscriptionUrl");
        c["subscriptions"][0]["sealedUrl"] = json!("old-key");
        c["sealedSubscriptionUrl"] = json!("old-key");
        let mut req = json!({"source":"legacy","password":"test-password","data":c.to_string()});
        assert!(read(&req, &c, None, false).is_err());
        let mut import = read(&req, &c, None, true).unwrap();
        let preview = import.preview("android");
        assert_eq!(preview["missing"][0]["id"], "a");
        req["review"] = preview["review"].clone();
        assert!(import.confirm(&req).is_err());
        req["links"] = json!({"a":"https://"});
        assert!(import.confirm(&req).is_err());
        req["links"] = json!({"a":"https://example.invalid/new"});
        import.confirm(&req).unwrap();
        assert_eq!(
            import.config["subscriptionUrl"],
            "https://example.invalid/new"
        );
        assert!(!import.config.to_string().contains("old-key"));
        assert!(validate(&json!({})).is_err());
    }
}
