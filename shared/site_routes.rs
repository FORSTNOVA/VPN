use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SiteRoute {
    host: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_nodes: Vec<String>,
    action: Action,
    include_subdomains: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Direct,
    Proxy,
    Policy,
}

pub fn validate_nodes(nodes: &[String]) -> Result<(), String> {
    let mut seen = HashSet::new();
    if nodes.len() < 2 || nodes.iter().any(|n| n.trim().is_empty() || !seen.insert(n)) {
        return Err("策略组至少需要两个不同的节点".into());
    }
    Ok(())
}

pub fn policy_group(
    name: &str,
    members: &[String],
    known: &HashSet<&str>,
    native: bool,
) -> Result<serde_json::Value, String> {
    if known.contains(name) {
        return Err(format!("策略组名称冲突：{name}"));
    }
    let available: Vec<_> = members
        .iter()
        .filter(|n| known.contains(n.as_str()))
        .collect();
    if available.is_empty() {
        return Err(format!("策略组 {name} 的节点均不可用"));
    }
    Ok(
        serde_json::json!({"name":name, "type":if native {"ordered-failover"} else {"url-test"},
        "url":"https://www.gstatic.com/generate_204", "interval":30, "proxies":available}),
    )
}

pub fn normalize(mut rules: Vec<SiteRoute>) -> Result<Vec<SiteRoute>, String> {
    let mut hosts = HashSet::new();
    for rule in &mut rules {
        if matches!(rule.action, Action::Policy) {
            validate_nodes(&rule.target_nodes)?;
        } else if !rule.target_nodes.is_empty() {
            return Err("unexpected site policy members".into());
        }
        let host = rule.host.trim_end_matches('.').to_ascii_lowercase();
        rule.host = if let Ok(ip) = host.parse::<IpAddr>() {
            rule.include_subdomains = false;
            ip.to_string()
        } else {
            if !host.contains('.')
                || host.len() > 253
                || host.bytes().all(|b| b == b'.' || b.is_ascii_digit())
                || !host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(format!("无效域名：{host}"));
            }
            host
        };
        if !hosts.insert(rule.host.clone()) {
            return Err(format!("域名规则重复：{}", rule.host));
        }
    }
    // First match wins in both engines. A child can override its parent.
    rules.sort_by_key(|r| std::cmp::Reverse(r.host.len()));
    Ok(rules)
}

pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<SiteRoute>, D::Error> {
    normalize(Vec::deserialize(d)?).map_err(serde::de::Error::custom)
}

impl SiteRoute {
    pub fn dns_policy(&self, index: usize) -> Option<(String, String)> {
        if self.host.parse::<IpAddr>().is_ok() {
            return None;
        }
        let key = if self.include_subdomains {
            format!("+.{}", self.host)
        } else {
            self.host.clone()
        };
        let upstream = match self.action {
            Action::Direct => "https://223.5.5.5/dns-query#DIRECT".to_owned(),
            _ => format!("https://1.1.1.1/dns-query#{}", self.target(index)),
        };
        Some((key, upstream))
    }
    pub fn target(&self, index: usize) -> String {
        match self.action {
            Action::Direct => "DIRECT".into(),
            Action::Proxy => "SmartVPN".into(),
            Action::Policy => format!("SmartVPN-SitePolicy-{index}"),
        }
    }
    pub fn clash_rule(&self, index: usize) -> String {
        let target = self.target(index);
        match self.host.parse::<IpAddr>() {
            // A literal site must not trigger DNS for every other website before
            // an explicit domain or process rule gets a chance to match.
            Ok(IpAddr::V4(ip)) => format!("IP-CIDR,{ip}/32,{target},no-resolve"),
            Ok(IpAddr::V6(ip)) => format!("IP-CIDR6,{ip}/128,{target},no-resolve"),
            Err(_) => {
                let kind = if self.include_subdomains {
                    "DOMAIN-SUFFIX"
                } else {
                    "DOMAIN"
                };
                format!("{kind},{},{target}", self.host)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_sites_match_known_addresses_without_initiating_dns() {
        for (host, expected) in [
            ("192.0.2.1", "IP-CIDR,192.0.2.1/32,SmartVPN,no-resolve"),
            (
                "2001:db8::1",
                "IP-CIDR6,2001:db8::1/128,SmartVPN,no-resolve",
            ),
            ("example.test", "DOMAIN,example.test,SmartVPN"),
        ] {
            let site = SiteRoute {
                host: host.into(),
                target_nodes: Vec::new(),
                action: Action::Proxy,
                include_subdomains: false,
            };
            assert_eq!(site.clash_rule(0), expected);
        }
    }
}
