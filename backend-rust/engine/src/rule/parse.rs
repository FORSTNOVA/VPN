use super::Rule;
use std::net::IpAddr;

type Parsed<T> = Result<T, &'static str>;

fn fields(line: &str) -> Parsed<Vec<&str>> {
    let mut start = 0;
    let mut depth = 0u8;
    let mut terms = Vec::new();
    for (i, ch) in line.char_indices() {
        match ch {
            '(' if depth < 64 => depth += 1,
            '(' => return Err("规则嵌套超过 64 层"),
            ')' => depth = depth.checked_sub(1).ok_or("规则括号不配对")?,
            ',' if depth == 0 => {
                terms.push(line[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    terms.push(line[start..].trim());
    if depth != 0 || terms.contains(&"") {
        return Err("规则括号或字段不完整");
    }
    Ok(terms)
}

fn group(s: &str) -> Parsed<&str> {
    s.strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or("组合规则缺少括号")
}

fn port(s: &str) -> Parsed<u16> {
    s.trim().parse().map_err(|_| "端口必须是 0 至 65535 的整数")
}

fn predicate(
    kind: &str,
    value: &str,
    opts: &[&str],
    clash: bool,
    china: bool,
    windows: bool,
) -> Parsed<Rule> {
    let resolve = match opts {
        [] => true,
        ["no-resolve"] if matches!(kind, "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "GEOIP") => false,
        _ => return Err("规则附加参数不受支持"),
    };
    Ok(match kind {
        "AND" | "OR" | "NOT" => {
            let mut nested = Vec::new();
            for term in fields(group(value)?)? {
                let parts = fields(group(term)?)?;
                let [kind, value, opts @ ..] = parts.as_slice() else {
                    return Err("子规则缺少匹配值");
                };
                nested.push(predicate(kind, value, opts, clash, china, windows)?);
            }
            match kind {
                "AND" => Rule::All(nested),
                "OR" => Rule::Any(nested),
                _ if nested.len() == 1 => Rule::Not(Box::new(nested.pop().unwrap())),
                _ => return Err("NOT 需要一个子规则"),
            }
        }
        "DOMAIN" | "DOMAIN-SUFFIX" => {
            let name = value.trim_end_matches('.').to_ascii_lowercase();
            if name.is_empty() {
                return Err("域名不能为空");
            }
            if kind == "DOMAIN" {
                Rule::Domain(name)
            } else {
                Rule::DomainSuffix(name)
            }
        }
        "DOMAIN-KEYWORD" => Rule::DomainKeyword(value.to_ascii_lowercase()),
        "DOMAIN-REGEX" => Rule::DomainRegex(
            regex::RegexBuilder::new(value)
                .case_insensitive(true)
                .size_limit(1024 * 1024)
                .build()
                .map_err(|_| "域名正则表达式无效或过大")?,
        ),
        "PROCESS-NAME" => Rule::ProcessName(value.to_owned()),
        "PROCESS-PATH" if windows => Rule::ProcessPath(value.replace('/', "\\")),
        "PROCESS-PATH" => return Err("本平台使用应用包名，无法匹配 Windows 进程路径"),
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            let net = value.parse::<ipnet::IpNet>().map_err(|_| "IP 地址段无效")?;
            match (kind, net.addr()) {
                ("IP-CIDR6", IpAddr::V4(_)) => return Err("IP-CIDR6 需要 IPv6 地址"),
                ("SRC-IP-CIDR", _) => Rule::Source(net),
                // Bare address predicates consume only supplied addresses.
                // The Clash profile owns lookup semantics and no-resolve.
                _ => Rule::IpCidr(net, clash && resolve),
            }
        }
        "NETWORK" => match value.to_ascii_uppercase().as_str() {
            "UDP" => Rule::Network { udp: true },
            "TCP" => Rule::Network { udp: false },
            _ => return Err("协议必须是 TCP 或 UDP"),
        },
        "DST-PORT" | "PORT-RANGE" | "DST-PORT-RANGE" | "SRC-PORT" | "SRC-PORT-RANGE" => {
            let mut ranges = Vec::new();
            for s in value.split('/') {
                let (lo, hi) = match s.split_once(['-', ':']) {
                    Some((a, b)) => (port(a)?, port(b)?),
                    None => {
                        let p = port(s)?;
                        (p, p)
                    }
                };
                if lo > hi {
                    return Err("端口范围起点大于终点");
                }
                ranges.push(lo..=hi);
            }
            Rule::Port {
                source: kind.starts_with("SRC-"),
                ranges,
            }
        }
        "GEOIP" if clash && value.eq_ignore_ascii_case("LAN") => {
            let nets = [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "::1/128",
                "fc00::/7",
                "fe80::/10",
            ];
            Rule::Any(
                nets.iter()
                    .map(|n| Rule::IpCidr(n.parse().unwrap(), false))
                    .collect(),
            )
        }
        "GEOIP" if china && value.eq_ignore_ascii_case("CN") => Rule::China { resolve },
        "GEOIP"
            if !resolve
                && windows
                && value.len() == 2
                && value.bytes().all(|b| b.is_ascii_alphabetic()) =>
        {
            Rule::CountryNoResolve(value.to_ascii_uppercase())
        }
        "GEOIP" => return Err("需要已加载的国内地址库或支持该地区的 no-resolve 数据库"),
        "RULE-SET" => return Err("原生内核未加载此订阅规则集"),
        _ => return Err("原生内核不支持该规则类型"),
    })
}

pub(super) fn line(raw: &str, clash: bool, china: bool, windows: bool) -> Parsed<(Rule, &str)> {
    if raw.chars().any(char::is_control) {
        return Err("规则包含控制字符");
    }
    let parts = fields(raw)?;
    match parts.as_slice() {
        ["MATCH", tag] => Ok((Rule::Match, tag)),
        [kind, value, tag, opts @ ..] => {
            Ok((predicate(kind, value, opts, clash, china, windows)?, tag))
        }
        _ => Err("规则缺少目标或匹配值"),
    }
}

/// Preview and connection setup must use the same native parser. A subscription
/// cannot replace the user's default route or supply arbitrary outbound names.
pub fn subscription_rule(
    raw: &str,
    allow_direct: bool,
    china: bool,
    windows: bool,
) -> Parsed<String> {
    let (rule, tag) = line(raw, true, china, windows)?;
    if matches!(rule, Rule::Match) {
        return Err("默认出口由当前连接决定");
    }
    let target = match tag {
        "DIRECT" if !allow_direct => return Err("当前防泄露策略不允许订阅直连"),
        "DIRECT" => "DIRECT",
        "REJECT" | "REJECT-DROP" => "REJECT",
        _ => "SmartVPN",
    };
    let mut parts = fields(raw)?;
    if let Rule::Network { udp } = rule {
        parts[1] = if udp { "UDP" } else { "TCP" };
    }
    parts[2] = target;
    Ok(parts.join(","))
}
