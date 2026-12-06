use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;

pub const IPPURE: &str = "https://my.ippure.com/v1/info";
pub const TRACE: &str = "https://www.cloudflare.com/cdn-cgi/trace";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    ip: IpAddr,
    country: Option<String>,
    country_code: Option<String>,
    region: Option<String>,
    city: Option<String>,
    asn: Option<u32>,
    as_organization: Option<String>,
    fraud_score: Option<u32>,
    is_residential: Option<bool>,
}

pub fn report(entry: &str, pure: Result<Vec<u8>, String>, trace: Result<Vec<u8>, String>) -> Value {
    let profile =
        pure.and_then(|bytes| serde_json::from_slice::<Profile>(&bytes).map_err(|e| e.to_string()));
    let observed = trace.and_then(|bytes| {
        std::str::from_utf8(&bytes)
            .map_err(|e| e.to_string())?
            .lines()
            .find_map(|line| line.strip_prefix("ip="))
            .ok_or("响应缺少出口 IP")?
            .parse::<IpAddr>()
            .map_err(|e| e.to_string())
    });
    let mut row = json!({"entry": entry});
    match profile {
        Ok(value) => row["profile"] = json!(value),
        Err(error) => row["profileError"] = json!(error),
    }
    match observed {
        Ok(ip) => row["traceIp"] = json!(ip),
        Err(error) => row["traceError"] = json!(error),
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separate_provider_observations_and_errors() {
        let r = report(
            "entry.example",
            Ok(br#"{"ip":"192.0.2.1","fraudScore":0,"isResidential":false}"#.to_vec()),
            Ok(b"ip=2001:db8::1".to_vec()),
        );
        assert_eq!(r["profile"]["fraudScore"], 0);
        assert_eq!(r["profile"]["isResidential"], false);
        assert!(r["profile"]["asn"].is_null());
        assert_eq!(r["traceIp"], "2001:db8::1");
        let r = report("entry.example", Ok(b"{}".to_vec()), Err("HTTP 429".into()));
        assert!(r["profileError"].is_string());
        assert_eq!(r["traceError"], "HTTP 429");
    }
}
