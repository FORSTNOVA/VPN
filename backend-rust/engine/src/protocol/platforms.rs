use crate::{
    dialer::{OutboundDialer, TargetAddr},
    transport::tls::{connect_tls, TlsConfig},
};
use bytes::Bytes;
use http::{header, HeaderMap, StatusCode, Uri};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{io, time::Duration};
use tokio_util::task::AbortOnDropHandle;

// Read a prefix: YouTube and ChatGPT HTML frequently continue for several MiB.
const BODY_LIMIT: usize = 128 * 1024;
const MAX_REDIRECTS: usize = 2;
const DEADLINE: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
enum Platform {
    ChatGpt,
    Netflix,
    YouTube,
    Claude,
    Gemini,
    DisneyPlus,
    OpenAiApi,
    TikTok,
    Spotify,
    PrimeVideo,
    HboMax,
    Bahamut,
    BilibiliHktw,
    AbemaTv,
}
use Platform::{
    AbemaTv, Bahamut, BilibiliHktw, ChatGpt, Claude, DisneyPlus, Gemini, HboMax, Netflix,
    OpenAiApi, PrimeVideo, Spotify, TikTok, YouTube,
};

const PLATFORMS: [Platform; 14] = [
    ChatGpt,
    Netflix,
    YouTube,
    Claude,
    Gemini,
    DisneyPlus,
    OpenAiApi,
    TikTok,
    Spotify,
    PrimeVideo,
    HboMax,
    Bahamut,
    BilibiliHktw,
    AbemaTv,
];

impl Platform {
    fn endpoint(self) -> (&'static str, &'static str, &'static str) {
        match self {
            ChatGpt => ("ChatGPT", "chatgpt.com", "/"),
            Netflix => ("Netflix", "www.netflix.com", "/title/70143836"),
            YouTube => ("YouTube", "www.youtube.com", "/premium"),
            Claude => ("Claude", "claude.ai", "/"),
            Gemini => ("Gemini", "gemini.google.com", "/app"),
            DisneyPlus => ("Disney+", "www.disneyplus.com", "/"),
            OpenAiApi => ("OpenAI API", "api.openai.com", "/v1/models"),
            TikTok => ("TikTok", "www.tiktok.com", "/"),
            Spotify => ("Spotify", "open.spotify.com", "/"),
            PrimeVideo => ("Amazon Prime Video", "www.primevideo.com", "/"),
            HboMax => ("Max (HBO)", "www.hbomax.com", "/"),
            Bahamut => (
                "巴哈姆特动画疯",
                "ani.gamer.com.tw",
                "/ajax/token.php?adID=89422&sn=14667",
            ),
            BilibiliHktw => (
                "Bilibili 港澳台",
                "api.bilibili.com",
                "/pgc/player/web/playurl?avid=18281381&cid=29892777&qn=0&type=&otype=json&ep_id=183799&fourk=1&fnver=0&fnval=16&module=bangumi",
            ),
            AbemaTv => ("AbemaTV", "api.abema.io", "/v1/ip/check?device=android"),
        }
    }
}

fn outcome(status: &str, detail: impl Into<String>) -> Value {
    json!({"status":status, "detail":detail.into()})
}

fn header_str<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    headers.get(key)?.to_str().ok()
}

fn challenge(headers: &HeaderMap, html: &str) -> bool {
    header_str(headers, "cf-mitigated") == Some("challenge")
        || (html.contains("<title>just a moment") && html.contains("/cdn-cgi/challenge-platform/"))
}

// gl in the INNERTUBE client context is YouTube's page region. It is distinct
// from a video's playability status or an account's billing country.
fn youtube_context(html: &str) -> Option<Value> {
    let (_, tail) = html.split_once("\"INNERTUBE_CONTEXT\"")?;
    let object = tail.trim_start().strip_prefix(':')?;
    serde_json::Deserializer::from_str(object)
        .into_iter::<Value>()
        .next()?
        .ok()
}

fn json_string_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":\"");
    let (_, tail) = text.split_once(&needle)?;
    let (val, _) = tail.split_once('"')?;
    Some(val)
}

fn valid_region(s: &str) -> Option<String> {
    let up = s.trim().to_ascii_uppercase();
    if up.len() == 2 && up.bytes().all(|b| b.is_ascii_uppercase()) {
        Some(up)
    } else {
        None
    }
}

// Examine stand-alone headings and notices. A restriction string in a bundled
// translation dictionary or JavaScript template says nothing about this visitor.
fn page_region_notice(platform: Platform, mut html: &str) -> bool {
    let phrases: &[&str] = match platform {
        YouTube => &[
            "youtube premium is not available in your country",
            "premium is not available in your country",
        ],
        Netflix => &[
            "this title currently isn't available to watch in your country",
            "this title is not available to watch in your country",
            "this title is not available in your region",
        ],
        Claude => &[
            "claude is not available in your region",
            "claude is not available in your country",
        ],
        Gemini => &[
            "gemini isn’t currently supported in your country",
            "gemini isn't currently supported in your country",
            "gemini is not available in your country",
        ],
        DisneyPlus => &[
            "disney+ is not available in your region",
            "disney+ isn't available in your region",
            "disney+ is not available in your country",
        ],
        TikTok => &[
            "tiktok isn't available in your region",
            "tiktok is not available in your region",
            "tiktok is not available in your country",
        ],
        Spotify => &[
            "spotify is currently not available in your country",
            "spotify is not available in your country",
        ],
        PrimeVideo => &[
            "prime video isn't available in your location",
            "prime video is not available in your country",
            "service area restriction",
        ],
        HboMax => &[
            "hbo max is not available in your region",
            "hbo max isn't available in your region",
            "max is not available in your region",
            "max isn't available in your region",
            "not available in your region yet",
        ],
        ChatGpt | OpenAiApi | Bahamut | BilibiliHktw | AbemaTv => return false,
    };
    while let Some((_, after)) = html.split_once('<') {
        if after.starts_with("!--") {
            let Some((_, rest)) = after.split_once("-->") else {
                break;
            };
            html = rest;
            continue;
        }
        let Some((tag, after_tag)) = after.split_once('>') else {
            break;
        };
        let name = tag.split_ascii_whitespace().next().unwrap_or("");
        html = after_tag;
        match name {
            "script" | "style" | "template" | "noscript" | "textarea" => {
                let Some((_, rest)) = html.split_once(&format!("</{name}>")) else {
                    break;
                };
                html = rest;
            }
            "title" | "h1" | "h2" | "p" | "span" => {
                if let Some((text, close)) = html.split_once('<') {
                    if close.starts_with(&format!("/{name}>"))
                        && phrases.contains(&text.trim().trim_end_matches('.'))
                    {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn classify(
    platform: Platform,
    status: StatusCode,
    headers: &HeaderMap,
    path: &str,
    body: &[u8],
) -> Value {
    let raw = String::from_utf8_lossy(body);
    let html = raw.to_ascii_lowercase();
    let code = status.as_u16();
    if challenge(headers, &html) {
        return outcome("challenge", format!("HTTP {code}，平台返回了人机验证页。"));
    }
    if matches!(platform, ChatGpt | OpenAiApi) && matches!(code, 401 | 403 | 451) {
        if let Ok(payload) = serde_json::from_slice::<Value>(body) {
            let error = &payload["error"];
            if matches!(code, 403 | 451) && error["code"] == "unsupported_country_region_territory"
            {
                return outcome(
                    "region_blocked",
                    format!(
                        "HTTP {code}，{} 明确返回 unsupported_country_region_territory。",
                        platform.endpoint().0
                    ),
                );
            }
            if matches!(platform, OpenAiApi)
                && code == 401
                && error["type"] == "invalid_request_error"
                && error["message"] == "Missing bearer authentication in header"
            {
                return outcome("auth_required","HTTP 401，OpenAI 的 /v1/models 返回缺少 Bearer 认证。接口可达，模型调用未验证。");
            }
        }
    }
    if matches!(platform, AbemaTv) && code == 403 {
        if let Ok(payload) = serde_json::from_slice::<Value>(body) {
            if payload["message"] == "anonymous_ip" {
                return outcome(
                    "region_blocked",
                    "HTTP 403，AbemaTV 判定当前出口为代理或机房 IP（anonymous_ip）。",
                );
            }
        }
    }
    if matches!(platform, Bahamut)
        && code == 403
        && (raw.contains("巴哈姆特") || raw.contains("系統異常回報"))
    {
        return outcome(
            "region_blocked",
            "HTTP 403，巴哈姆特动画疯拒绝当前出口访问（非台湾原生或触发风控）。",
        );
    }
    if matches!(code, 200 | 403 | 451) && page_region_notice(platform, &html) {
        return outcome(
            "region_blocked",
            format!("HTTP {code}，目标页面明确提示此内容在当前地区不可用。"),
        );
    }
    if status == StatusCode::UNAUTHORIZED && !matches!(platform, OpenAiApi) {
        return outcome("login_required", "HTTP 401，平台要求身份验证。");
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        return outcome("unknown", "HTTP 429，平台限制了请求频率，本次无法判断。");
    }
    if status != StatusCode::OK {
        return outcome(
            "unknown",
            format!("HTTP {code}，平台未提供足够信息判断此项是否可用。"),
        );
    }
    match platform {
        ChatGpt
            if html.contains("property=\"og:title\" content=\"chatgpt\"")
                && html.contains("property=\"og:url\" content=\"https://chatgpt.com/\"") =>
        {
            outcome(
                "reachable",
                "HTTP 200，已识别 ChatGPT 官方首页。账号登录和发送消息未验证。",
            )
        }
        Claude
            if html.contains("property=\"og:title\" content=\"claude\"")
                && (html.contains("property=\"og:url\" content=\"https://claude.ai/\"")
                    || html.contains("property=\"og:site_name\" content=\"claude\"")) =>
        {
            outcome(
                "reachable",
                "HTTP 200，已识别 Claude 官方网页。账号登录和发送消息未验证。",
            )
        }
        Gemini
            if path.split('?').next() == Some("/app")
                && html.contains("<meta property=\"og:site_name\" content=\"gemini\"") =>
        {
            outcome(
                "reachable",
                "HTTP 200，Gemini 应用页面返回官方站点标识。账号登录和发送消息未验证。",
            )
        }
        DisneyPlus
            if html.contains("property=\"og:title\" content=\"disney+ | stream ")
                && html
                    .split_once("property=\"og:url\" content=\"")
                    .and_then(|(_, tail)| tail.split_once('"'))
                    .is_some_and(|(url, _)| {
                        url == "https://www.disneyplus.com"
                            || url.starts_with("https://www.disneyplus.com/")
                    }) =>
        {
            outcome(
                "reachable",
                "HTTP 200，已识别 Disney+ 官方流媒体首页。订阅、片库和实际播放未验证。",
            )
        }
        Netflix
            if path
                .split('?')
                .next()
                .is_some_and(|p| p.ends_with("/title/70143836"))
                && html
                    .contains("property=\"og:title\" content=\"watch breaking bad | netflix\"")
                && html
                    .split_once("property=\"og:url\" content=\"https://www.netflix.com/")
                    .and_then(|(_, tail)| tail.split_once('\"'))
                    .is_some_and(|(url, _)| url.ends_with("title/70143836")) =>
        {
            outcome(
                "reachable",
                "HTTP 200，已识别《绝命毒师》公开片目页（70143836）。订阅和播放权限未验证。",
            )
        }
        YouTube if path.split('?').next() == Some("/premium") && html.contains("ytcfg.set(") => {
            if let Some(client) = youtube_context(&raw)
                .and_then(|context| context.get("client").cloned())
                .filter(|client| client["clientName"] == "WEB")
            {
                let mut row = outcome("reachable","HTTP 200，Premium 页面返回 YouTube 客户端配置。网页可达，购买资格和视频播放未验证。");
                if let Some(region) = client["gl"]
                    .as_str()
                    .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
                {
                    row["region"] = json!(region);
                    row["detail"] = json!("HTTP 200，已识别 Premium 页面；地区来自 YouTube 网页客户端 gl 字段。购买资格和视频播放未验证。");
                }
                return row;
            }
            outcome(
                "unknown",
                "HTTP 200，响应中未识别到完整的 YouTube 网页客户端配置。",
            )
        }
        TikTok
            if html.contains("<title>tiktok")
                || html.contains("property=\"og:site_name\" content=\"tiktok\"") =>
        {
            let mut row = outcome(
                "reachable",
                "HTTP 200，已识别 TikTok 官方网页。账号登录和视频播放未验证。",
            );
            if let Some(region) = raw
                .split_once("\"webapp.app-context\"")
                .and_then(|(_, tail)| json_string_field(tail, "region"))
                .and_then(valid_region)
            {
                row["region"] = json!(region);
                row["detail"] = json!("HTTP 200，已识别 TikTok 网页并读取客户端 region 字段。账号登录和视频播放未验证。");
            }
            row
        }
        TikTok
            if html.contains("tiktok_web_login_static") || html.contains("_wafchallengeid") =>
        {
            outcome(
                "challenge",
                "HTTP 200，TikTok 返回了网页风控验证脚本，需浏览器环境进一步确认。",
            )
        }
        Spotify
            if html.contains("<title>spotify")
                || html.contains("property=\"og:site_name\" content=\"spotify\"") =>
        {
            outcome(
                "reachable",
                "HTTP 200，已识别 Spotify 官方网页播放器。账号注册与播放未验证。",
            )
        }
        PrimeVideo
            if html.contains("<title>prime video")
                || html.contains("<title>welcome to prime video")
                || html.contains("property=\"og:site_name\" content=\"prime video\"") =>
        {
            let mut row = outcome(
                "reachable",
                "HTTP 200，已识别 Amazon Prime Video 官方首页。订阅片库和播放未验证。",
            );
            if let Some(region) = json_string_field(&raw, "currentTerritory").and_then(valid_region)
            {
                row["region"] = json!(region);
                row["detail"] = json!("HTTP 200，已识别 Prime Video 首页并读取 currentTerritory 地区字段。订阅和播放未验证。");
            }
            row
        }
        HboMax
            if (html.contains("property=\"og:site_name\" content=\"hbo max\"")
                || html.contains("property=\"og:site_name\" content=\"max\""))
                && (html.contains("property=\"og:url\" content=\"https://www.hbomax.com")
                    || html.contains("property=\"og:url\" content=\"https://www.max.com")) =>
        {
            outcome(
                "reachable",
                "HTTP 200，已识别 Max (HBO) 官方流媒体首页。订阅和实际播放未验证。",
            )
        }
        Bahamut => {
            if let Ok(payload) = serde_json::from_slice::<Value>(body) {
                if payload.get("animeSn").is_some() && payload.get("error").is_none() {
                    let mut row = outcome(
                        "reachable",
                        "HTTP 200，巴哈姆特动画疯接口返回有效片目令牌（台湾地区可用）。",
                    );
                    row["region"] = json!("TW");
                    return row;
                }
                if let Some(err) = payload.get("error") {
                    let msg = err["message"].as_str().unwrap_or("");
                    if err["code"] == 1007 {
                        let mut row = outcome(
                            "reachable",
                            "HTTP 200，巴哈姆特动画疯通过台湾地区校验（匿名探测返回 code 1007 装置验证提示）。",
                        );
                        row["region"] = json!("TW");
                        return row;
                    }
                    if err["code"] == 1001
                        || msg.contains("台灣")
                        || msg.contains("地區")
                        || msg.contains("地区")
                    {
                        return outcome(
                            "region_blocked",
                            "HTTP 200，巴哈姆特动画疯明确提示仅限台湾地区使用。",
                        );
                    }
                }
            }
            outcome(
                "unknown",
                "HTTP 200，巴哈姆特动画疯接口未返回可判定的令牌或地区错误。",
            )
        }
        BilibiliHktw => {
            if let Ok(payload) = serde_json::from_slice::<Value>(body) {
                match payload["code"].as_i64() {
                    Some(0) => {
                        return outcome(
                            "reachable",
                            "HTTP 200，Bilibili 港澳台番剧接口返回 code 0（地区解锁）。",
                        );
                    }
                    Some(-10403) => {
                        return outcome(
                            "region_blocked",
                            "HTTP 200，Bilibili 港澳台番剧接口返回 code -10403（当前地区不可观看）。",
                        );
                    }
                    _ => {}
                }
            }
            outcome(
                "unknown",
                "HTTP 200，Bilibili 港澳台接口未返回预期的状态码。",
            )
        }
        AbemaTv => {
            if let Ok(payload) = serde_json::from_slice::<Value>(body) {
                if let Some(region) = payload["isoCountryCode"].as_str().and_then(valid_region) {
                    if region == "JP" {
                        let mut row = outcome(
                            "reachable",
                            "HTTP 200，AbemaTV 地区接口确认当前出口为日本（JP）。",
                        );
                        row["region"] = json!("JP");
                        return row;
                    }
                    let mut row = outcome(
                        "region_blocked",
                        format!("HTTP 200，AbemaTV 识别当前出口地区为 {region}（仅限日本 JP）。"),
                    );
                    row["region"] = json!(region);
                    return row;
                }
            }
            outcome(
                "unknown",
                "HTTP 200，AbemaTV 接口未返回 isoCountryCode 字段。",
            )
        }
        _ => outcome(
            "unknown",
            "HTTP 200，已读取的响应中未识别到预期的平台页面。",
        ),
    }
}

enum Redirect {
    Follow(String),
    Report(Value),
}

fn redirect(platform: Platform, value: &str, code: u16) -> Redirect {
    let (_, host, _) = platform.endpoint();
    let unknown = || {
        Redirect::Report(outcome(
            "unknown",
            format!("HTTP {code}，收到未验证的重定向，未发送后续请求。"),
        ))
    };
    let Ok(uri) = value.parse::<Uri>() else {
        return unknown();
    };
    let target_host = match (uri.scheme_str(), uri.authority()) {
        (Some("https"), Some(authority))
            if authority.port().is_none() && !authority.as_str().contains('@') =>
        {
            authority.host()
        }
        (None, None) if value.starts_with('/') && !value.starts_with("//") => host,
        _ => return unknown(),
    };
    let path = uri.path();
    let is_login = match platform {
        ChatGpt => {
            (target_host == host && matches!(path, "/auth/login" | "/auth/login/"))
                || (target_host == "auth.openai.com" && path == "/log-in")
        }
        Netflix => target_host == host && matches!(path, "/login" | "/login/"),
        Claude => target_host == host && matches!(path, "/login" | "/login/"),
        DisneyPlus => {
            target_host == host && matches!(path, "/login" | "/login/" | "/identity/login")
        }
        OpenAiApi | Bahamut | BilibiliHktw | AbemaTv => false,
        TikTok => target_host == host && (path == "/login" || path.starts_with("/login/")),
        Spotify => target_host == "accounts.spotify.com",
        PrimeVideo => {
            target_host == host && (path.starts_with("/auth/") || path.starts_with("/signin"))
        }
        HboMax => target_host == host && matches!(path, "/login" | "/login/" | "/signin"),
        YouTube | Gemini => {
            target_host == "accounts.google.com"
                && (path == "/ServiceLogin" || path.starts_with("/v3/signin/"))
        }
    };
    if is_login {
        return Redirect::Report(outcome(
            "login_required",
            format!("HTTP {code}，平台指向官方登录页。"),
        ));
    }
    if matches!(platform, HboMax) && target_host == host && path.starts_with("/geo-availability") {
        return Redirect::Report(outcome(
            "region_blocked",
            format!("HTTP {code}，Max (HBO) 重定向至地区不可用页面。"),
        ));
    }
    if (matches!(platform, YouTube) && target_host == "consent.youtube.com")
        || (matches!(platform, Gemini) && target_host == "consent.google.com")
    {
        return Redirect::Report(outcome(
            "unknown",
            format!("HTTP {code}，平台要求先处理隐私同意页。"),
        ));
    }
    if matches!(platform, OpenAiApi) || target_host != host || path.starts_with("//") {
        return unknown();
    }
    Redirect::Follow(uri.path_and_query().map_or("/", |p| p.as_str()).to_owned())
}

async fn fetch(node: &dyn OutboundDialer, platform: Platform) -> io::Result<Value> {
    let (_, host, initial) = platform.endpoint();
    let mut path = initial.to_string();
    for redirects in 0..=MAX_REDIRECTS {
        let stream = node
            .dial_tcp(&TargetAddr::domain(host, 443))
            .await
            .map_err(|e| io::Error::other(format!("建立代理连接失败（{:?}）", e.kind())))?;
        let tls = connect_tls(stream, host, &TlsConfig::default())
            .await
            .map_err(|e| io::Error::other(format!("TLS 握手失败：{e}")))?;
        let (mut client, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(io::Error::other)?;
        let _driver = AbortOnDropHandle::new(tokio::spawn(conn));
        let request = http::Request::get(&path)
            .header(header::HOST, host)
            .header(header::USER_AGENT, "SmartVPN-PlatformCheck/1.0")
            .header(header::ACCEPT, "text/html, application/json")
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.8")
            .body(Empty::<Bytes>::new())
            .map_err(io::Error::other)?;
        let response = client
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        let (parts, mut body) = response.into_parts();
        let status = parts.status;
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let Some(location) = header_str(&parts.headers, "location") else {
                return Ok(outcome(
                    "unknown",
                    format!("HTTP {}，重定向缺少有效的 Location。", status.as_u16()),
                ));
            };
            match redirect(platform, location, status.as_u16()) {
                Redirect::Report(row) => return Ok(row),
                Redirect::Follow(next) if redirects < MAX_REDIRECTS => {
                    path = next;
                    continue;
                }
                Redirect::Follow(_) => {
                    return Ok(outcome("unknown", "平台重定向超过两次，本次无法判断。"))
                }
            }
        }
        let mut prefix = Vec::new();
        while prefix.len() < BODY_LIMIT {
            let Some(frame) = body.frame().await else {
                break;
            };
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                prefix.extend_from_slice(&data[..data.len().min(BODY_LIMIT - prefix.len())]);
            }
        }
        return Ok(classify(platform, status, &parts.headers, &path, &prefix));
    }
    unreachable!("redirect limit returns a report")
}

async fn check(node: &dyn OutboundDialer, platform: Platform) -> Value {
    let mut result = match tokio::time::timeout(DEADLINE, fetch(node, platform)).await {
        Ok(Ok(row)) => row,
        Ok(Err(err)) => outcome("network_error", err.to_string()),
        Err(_) => outcome("network_error", "15 秒内未完成平台探测。"),
    };
    result["platform"] = json!(platform.endpoint().0);
    result
}

pub async fn measure(node: &dyn OutboundDialer) -> Value {
    let results =
        futures_util::future::join_all(PLATFORMS.map(|platform| check(node, platform))).await;
    json!({"results":results})
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::{BoxFuture, BoxedStream};
    use std::sync::Mutex;

    fn classify_body(platform: Platform, status: u16, body: &str) -> Value {
        classify(
            platform,
            StatusCode::from_u16(status).unwrap(),
            &HeaderMap::new(),
            platform.endpoint().2,
            body.as_bytes(),
        )
    }

    #[test]
    fn response_status_and_generic_branding_do_not_prove_availability() {
        for p in PLATFORMS {
            assert_eq!(
                classify_body(p, 200, "<title>Home</title>")["status"],
                "unknown"
            );
            assert_eq!(classify_body(p, 403, "Access denied")["status"], "unknown");
            assert_eq!(
                classify_body(p, 429, "Try again later")["status"],
                "unknown"
            );
        }
        assert_eq!(
            classify_body(
                ChatGpt,
                403,
                r#"{"error":{"code":"unsupported_country_region_territory"}}"#
            )["status"],
            "region_blocked"
        );
        assert_eq!(
            classify_body(ChatGpt, 200, "unsupported_country_region_territory")["status"],
            "unknown"
        );
        let mut headers = HeaderMap::new();
        headers.insert("cf-mitigated", "challenge".parse().unwrap());
        assert_eq!(
            classify(ChatGpt, StatusCode::FORBIDDEN, &headers, "/", b"")["status"],
            "challenge"
        );
    }

    #[test]
    fn page_evidence_matches_target_and_bounds_the_claim() {
        let chat = r#"<meta property="og:title" content="ChatGPT"><meta property="og:url" content="https://chatgpt.com/">"#;
        assert_eq!(classify_body(ChatGpt, 200, chat)["status"], "reachable");
        let title = r#"<meta property="og:title" content="Watch Breaking Bad | Netflix"><meta property="og:url" content="https://www.netflix.com/us/title/70143836">"#;
        assert_eq!(classify_body(Netflix, 200, title)["status"], "reachable");
        assert_eq!(
            classify_body(Netflix, 200, &title.replace("70143836", "999"))["status"],
            "unknown"
        );
        let yt = r#"ytcfg.set({"INNERTUBE_CONTEXT":{"client":{"gl":"JP","clientName":"WEB"}}});"#;
        let youtube = classify_body(YouTube, 200, yt);
        assert_eq!(youtube["status"], "reachable");
        assert_eq!(youtube["region"], "JP");
        assert!(classify_body(YouTube, 200, &yt.replace("JP", "jp?"))
            .get("region")
            .is_none());
        assert_eq!(
            classify_body(YouTube, 200, r#"ytcfg.set({"gl":"JP"});"#)["status"],
            "unknown"
        );
    }

    #[test]
    fn explicit_notice_overrides_page_metadata_but_translations_do_not() {
        let ctx = r#"ytcfg.set({"INNERTUBE_CONTEXT":{"client":{"gl":"JP","clientName":"WEB"}}});"#;
        let notice = "<h2>YouTube Premium is not available in your country.</h2>";
        assert_eq!(
            classify_body(YouTube, 200, &format!("{ctx}{notice}"))["status"],
            "region_blocked"
        );
        for (a, b) in [
            ("<script>", "</script>"),
            ("<!--", "-->"),
            ("<template>", "</template>"),
        ] {
            assert_eq!(
                classify_body(YouTube, 200, &format!("{ctx}{a}{notice}{b}"))["status"],
                "reachable"
            );
        }
        assert_eq!(
            classify_body(
                Netflix,
                403,
                "<p>This title currently isn't available to watch in your country.</p>"
            )["status"],
            "region_blocked"
        );
        assert_eq!(
            classify_body(
                Netflix,
                200,
                r#"<meta property="og:title" content="Netflix"><meta property="og:url" content="https://www.netflix.com/title/70143836"><p>Breaking Bad</p>"#
            )["status"],
            "unknown"
        );
    }

    #[test]
    fn claude_handles_challenge_login_home_and_restriction() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-mitigated", "challenge".parse().unwrap());
        assert_eq!(
            classify(Claude, StatusCode::FORBIDDEN, &headers, "/", b"")["status"],
            "challenge"
        );
        assert!(
            matches!(redirect(Claude,"/login?next=/",302),Redirect::Report(row) if row["status"]=="login_required")
        );
        let home = r#"<meta property="og:title" content="Claude"><meta property="og:url" content="https://claude.ai/">"#;
        assert_eq!(classify_body(Claude, 200, home)["status"], "reachable");
        assert_eq!(
            classify_body(
                Claude,
                200,
                &format!("{home}<h1>Claude is not available in your region</h1>")
            )["status"],
            "region_blocked"
        );
    }

    #[test]
    fn gemini_requires_the_app_page_and_an_explicit_geographic_notice() {
        let home = r#"<meta property="og:site_name" content="Gemini">"#;
        assert_eq!(classify_body(Gemini, 200, home)["status"], "reachable");
        assert_eq!(
            classify(
                Gemini,
                StatusCode::OK,
                &HeaderMap::new(),
                "/help",
                home.as_bytes()
            )["status"],
            "unknown"
        );
        assert!(
            matches!(redirect(Gemini,"https://accounts.google.com/v3/signin/identifier",302),Redirect::Report(row) if row["status"]=="login_required")
        );
        let notice = "<h1>Gemini isn't currently supported in your country</h1>";
        assert_eq!(
            classify_body(Gemini, 200, &format!("{home}{notice}"))["status"],
            "region_blocked"
        );
        assert_eq!(
            classify_body(Gemini, 200, &format!("{home}<script>{notice}</script>"))["status"],
            "reachable"
        );
    }

    #[test]
    fn disney_identifies_the_streaming_page_not_an_unrelated_page_title() {
        let home = r#"<meta property="og:title" content="Disney+ | Stream Movies"><meta property="og:url" content="https://www.disneyplus.com">"#;
        assert_eq!(classify_body(DisneyPlus, 200, home)["status"], "reachable");
        assert_eq!(
            classify_body(
                DisneyPlus,
                200,
                &home.replace("www.disneyplus.com", "www.disneyplus.com.invalid")
            )["status"],
            "unknown"
        );
        assert_eq!(
            classify_body(
                DisneyPlus,
                200,
                &format!("{home}<p>Disney+ is not available in your region.</p>")
            )["status"],
            "region_blocked"
        );
        assert!(
            matches!(redirect(DisneyPlus,"/identity/login",302),Redirect::Report(row) if row["status"]=="login_required")
        );
    }

    #[test]
    fn api_identifies_exact_official_anonymous_models_response_only() {
        let auth = r#"{"error":{"type":"invalid_request_error","message":"Missing bearer authentication in header"}}"#;
        assert_eq!(
            classify_body(OpenAiApi, 401, auth)["status"],
            "auth_required"
        );
        for (status, body) in [
            (401, "Not authorized"),
            (
                401,
                r#"{"error":{"type":"invalid_request_error","message":"Something else"}}"#,
            ),
            (200, auth),
        ] {
            assert_eq!(classify_body(OpenAiApi, status, body)["status"], "unknown");
        }
        assert_eq!(
            classify_body(
                OpenAiApi,
                403,
                r#"{"error":{"code":"unsupported_country_region_territory"}}"#
            )["status"],
            "region_blocked"
        );
        assert!(
            matches!(redirect(OpenAiApi,"/v1/other",302),Redirect::Report(row) if row["status"]=="unknown")
        );
    }

    #[test]
    fn redirects_only_dial_same_https_origin() {
        assert!(
            matches!(redirect(Netflix,"/gb/title/70143836",302),Redirect::Follow(p) if p=="/gb/title/70143836")
        );
        for url in [
            "https://www.netflix.com.evil.invalid/title/70143836",
            "//fake.invalid/",
            "http://www.netflix.com/title/70143836",
            "https://www.netflix.com:9443/title/70143836",
            "https://user@www.netflix.com/",
        ] {
            assert!(
                matches!(redirect(Netflix,url,302),Redirect::Report(r) if r["status"]=="unknown")
            );
        }
        assert!(
            matches!(redirect(YouTube,"https://accounts.google.com/ServiceLogin?token=redacted",302),Redirect::Report(r) if r["status"]=="login_required" && !r.to_string().contains("redacted"))
        );
    }

    #[test]
    fn new_streaming_platforms_classify_reachable_region_and_blocks() {
        let tt = classify_body(
            TikTok,
            200,
            r#"<title>TikTok - Make Your Day</title><script>{"webapp.app-context":{"language":"en","region":"JP"}}</script>"#,
        );
        assert_eq!(tt["status"], "reachable");
        assert_eq!(tt["region"], "JP");

        let sp = classify_body(Spotify, 200, "<title>Spotify - Web Player</title>");
        assert_eq!(sp["status"], "reachable");

        let pv = classify_body(
            PrimeVideo,
            200,
            r#"<title>Prime Video: Watch movies</title><script>{"currentTerritory":"US"}</script>"#,
        );
        assert_eq!(pv["status"], "reachable");
        assert_eq!(pv["region"], "US");

        let max = classify_body(
            HboMax,
            200,
            r#"<meta property="og:site_name" content="HBO Max"/><meta property="og:url" content="https://www.hbomax.com"/>"#,
        );
        assert_eq!(max["status"], "reachable");
        assert!(matches!(
            redirect(HboMax, "/geo-availability", 302),
            Redirect::Report(r) if r["status"] == "region_blocked"
        ));

        let baha_ok = classify_body(Bahamut, 200, r#"{"animeSn":14667,"time":1}"#);
        assert_eq!(baha_ok["status"], "reachable");
        assert_eq!(baha_ok["region"], "TW");
        assert_eq!(
            classify_body(Bahamut, 403, "<title>巴哈姆特電玩資訊站 - 系統異常回報</title>")["status"],
            "region_blocked"
        );

        assert_eq!(
            classify_body(BilibiliHktw, 200, r#"{"code":0,"result":{}}"#)["status"],
            "reachable"
        );
        assert_eq!(
            classify_body(BilibiliHktw, 200, r#"{"code":-10403,"message":"抱歉您所在地区不可观看！"}"#)["status"],
            "region_blocked"
        );

        let abema_jp = classify_body(AbemaTv, 200, r#"{"isoCountryCode":"JP"}"#);
        assert_eq!(abema_jp["status"], "reachable");
        assert_eq!(abema_jp["region"], "JP");
        let abema_us = classify_body(AbemaTv, 200, r#"{"isoCountryCode":"US"}"#);
        assert_eq!(abema_us["status"], "region_blocked");
        assert_eq!(abema_us["region"], "US");
        assert_eq!(
            classify_body(AbemaTv, 403, r#"{"message":"anonymous_ip"}"#)["status"],
            "region_blocked"
        );
    }

    #[tokio::test]
    async fn all_probes_use_selected_dialer_and_keep_failures_separate() {
        struct Closed(Mutex<Vec<String>>);
        impl OutboundDialer for Closed {
            fn dial_tcp<'a>(
                &'a self,
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<BoxedStream>> {
                let TargetAddr::Domain(host, 443) = target else {
                    panic!("expected platform hostname and HTTPS")
                };
                self.0.lock().unwrap().push(host.to_owned());
                Box::pin(async {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "private fixture",
                    ))
                })
            }
        }
        let node = Closed(Mutex::new(Vec::new()));
        let report = measure(&node).await;
        let rows = report["results"].as_array().unwrap();
        assert_eq!(rows.len(), PLATFORMS.len());
        assert!(rows.iter().all(|r| r["status"] == "network_error"));
        assert!(!report.to_string().contains("private fixture"));
        let mut hosts = node.0.into_inner().unwrap();
        hosts.sort();
        assert_eq!(
            hosts,
            [
                "ani.gamer.com.tw",
                "api.abema.io",
                "api.bilibili.com",
                "api.openai.com",
                "chatgpt.com",
                "claude.ai",
                "gemini.google.com",
                "open.spotify.com",
                "www.disneyplus.com",
                "www.hbomax.com",
                "www.netflix.com",
                "www.primevideo.com",
                "www.tiktok.com",
                "www.youtube.com"
            ]
        );
    }
}
