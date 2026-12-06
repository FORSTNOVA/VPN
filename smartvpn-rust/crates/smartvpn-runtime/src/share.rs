use yaml_serde as share_yaml;
include!("../../../../shared/node_share.rs");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    const VLESS: &str = "vless://c68128d5-cc2a-4df9-9f42-fbf770ecf642@sample.invalid:443?security=tls&type=ws&host=panel.example&sni=panel.example&path=%2Fproxy%3Fed%3D2048#fixture";

    #[test]
    fn share_formats_round_trip_current_configuration() {
        let mut node = subscriptions::parse(VLESS).unwrap().proxies.remove(0);
        node["name"] = json!("【JP】Shared");
        for format in ["link", "base64", "clash", "clash-json", "sing-box"] {
            let output = render(&node, format).unwrap();
            assert!(matches_config(&node, &output).unwrap(), "{format}");
        }
        node["ws-opts"]["headers"]["X-Custom"] = json!("required");
        assert!(render(&node, "link").is_err());
        assert!(render(&node, "sing-box").is_ok());
    }

    #[test]
    fn manual_and_merged_nodes_retain_original_link_and_base64() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = Store::open(directory.path()).unwrap();
        store.add_node(&json!({"uri": VLESS, "name":"manual"})).unwrap();
        assert_eq!(store.share_node("manual", "original").unwrap(), VLESS);
        let sub = store.add_sub(&json!({"name":"fixture", "url":VLESS, "prefix":"subscription-"})).unwrap();
        store.fetch(sub["id"].as_str().unwrap(), false, None).unwrap();
        store.merge_sources(false, None).unwrap();
        assert_eq!(store.share_node("subscription-fixture", "original").unwrap(), VLESS);

        let encoded = general_purpose::STANDARD.encode(VLESS);
        let config = subscriptions::parse(&encoded).unwrap();
        assert_eq!(render_original(&config.proxies[0], &config.originals["fixture"]).unwrap(), encoded);
        assert!(store.add_node(&json!({"uri":encoded,"name":"base64"})).is_ok());
        assert_eq!(store.share_node("base64", "original").unwrap(), encoded);
    }
}
