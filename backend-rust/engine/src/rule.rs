use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

mod parse;
pub use parse::subscription_rule;

#[derive(Debug, Clone)]
enum Rule {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(regex::Regex),
    IpCidr(ipnet::IpNet, bool),
    Source(ipnet::IpNet),
    Port {
        source: bool,
        ranges: Vec<std::ops::RangeInclusive<u16>>,
    },
    Network {
        udp: bool,
    },
    ProcessName(String),
    ProcessPath(String),
    China {
        resolve: bool,
    },
    CountryNoResolve(String),
    All(Vec<Rule>),
    Any(Vec<Rule>),
    Not(Box<Rule>),
    Match,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleAction {
    Direct,
    Reject,
    Proxy(String),
}

#[derive(Default)]
pub struct RuleContext<'a> {
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub process_name: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub(crate) struct Transport {
    pub src: SocketAddr,
    pub port: u16,
    pub udp: bool,
}

struct Facts<'a> {
    domain: Option<&'a str>,
    ip: Option<IpAddr>,
    process: Option<&'a str>,
    transport: Option<Transport>,
    country: Option<&'a str>,
    china: &'a crate::domestic::Ranges,
    may_resolve: bool,
}

// DNS queries have no application socket. An unknown predicate must stay
// unknown under NOT, rather than accidentally making a DNS rule match.
#[derive(PartialEq, Eq, Clone, Copy)]
enum Verdict {
    Match(bool),
    NeedIp,
    Unknown,
}

impl Rule {
    fn visit(&self, visitor: &mut impl FnMut(&Self)) {
        visitor(self);
        match self {
            Self::All(children) | Self::Any(children) => {
                for child in children {
                    child.visit(visitor);
                }
            }
            Self::Not(inner) => inner.visit(visitor),
            _ => {}
        }
    }

    fn matches(&self, f: &Facts<'_>) -> Verdict {
        use Verdict::*;
        let by_ip = |resolve: bool| {
            if resolve && f.may_resolve && f.domain.is_some() {
                NeedIp
            } else {
                Unknown
            }
        };
        match self {
            Self::All(children) | Self::Any(children) => {
                let any = matches!(self, Self::Any(_));
                let mut result = Match(!any);
                for child in children {
                    match child.matches(f) {
                        Match(v) if v == any => return Match(any),
                        NeedIp => result = NeedIp,
                        Unknown if result != NeedIp => result = Unknown,
                        _ => {}
                    }
                }
                result
            }
            Self::Not(child) => match child.matches(f) {
                Match(v) => Match(!v),
                state => state,
            },
            Self::Domain(v) => f.domain.map_or(Unknown, |d| Match(d == v)),
            Self::DomainSuffix(v) => f.domain.map_or(Unknown, |d| {
                Match(
                    d.strip_suffix(v)
                        .is_some_and(|p| p.is_empty() || p.ends_with('.')),
                )
            }),
            Self::DomainKeyword(v) => f.domain.map_or(Unknown, |d| Match(d.contains(v))),
            Self::DomainRegex(re) => f.domain.map_or(Unknown, |d| Match(re.is_match(d))),
            Self::IpCidr(net, resolve) => match f.ip {
                Some(ip) => Match(net.contains(&ip.to_canonical())),
                None => by_ip(*resolve),
            },
            Self::Source(net) => f
                .transport
                .map_or(Unknown, |t| Match(net.contains(&t.src.ip().to_canonical()))),
            Self::Port { source, ranges } => f.transport.map_or(Unknown, |t| {
                let p = if *source { t.src.port() } else { t.port };
                Match(ranges.iter().any(|r| r.contains(&p)))
            }),
            Self::Network { udp } => f.transport.map_or(Unknown, |t| Match(t.udp == *udp)),
            Self::ProcessPath(v) => f
                .process
                .map_or(Unknown, |p| Match(p.eq_ignore_ascii_case(v))),
            Self::ProcessName(v) => f.process.map_or(Unknown, |p| Match(process_matches(p, v))),
            Self::China { resolve } => match f.ip {
                Some(ip) => Match(f.china.contains(ip)),
                None => by_ip(*resolve),
            },
            Self::CountryNoResolve(code) => f.country.map_or(Unknown, |c| Match(c == code)),
            Self::Match => Match(true),
        }
    }
}

pub(crate) enum Decision<'a> {
    Action(&'a RuleAction),
    Resolve { domestic: bool },
}

#[derive(Clone)]
pub struct RuleSet {
    rules: Vec<(Rule, RuleAction)>,
    uses_process: bool,
    uses_country: bool,
    #[cfg(windows)]
    path_names: std::collections::HashSet<String>,
    pub(crate) china: Arc<crate::domestic::Ranges>,
}

impl RuleSet {
    /// Build a standalone ruleset. CIDRs match known addresses only.
    /// Imported Clash profiles also support resolver-backed IP-CIDR rules.
    pub fn from_lines(lines: &[&str]) -> io::Result<Self> {
        Self::parse(lines, false, Default::default())
    }

    pub(crate) fn from_clash_lines(
        lines: &[&str],
        china: crate::domestic::Ranges,
    ) -> io::Result<Self> {
        Self::parse(lines, true, china)
    }

    fn parse(lines: &[&str], clash: bool, china: crate::domestic::Ranges) -> io::Result<Self> {
        let mut rules = Vec::with_capacity(lines.len());
        let mut uses_process = false;
        let mut uses_country = false;
        #[cfg(windows)]
        let mut path_names = std::collections::HashSet::new();
        for (i, line) in lines.iter().enumerate() {
            let (rule, tag) = parse::line(line, clash, !china.is_empty() || !clash, cfg!(windows))
                .map_err(|reason| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid rule on line {}: {reason} ({line})", i + 1),
                    )
                })?;
            rule.visit(&mut |part| match part {
                Rule::ProcessName(_) => uses_process = true,
                Rule::ProcessPath(path) => {
                    uses_process = true;
                    #[cfg(windows)]
                    path_names.insert(path.rsplit('\\').next().unwrap().to_ascii_lowercase());
                    #[cfg(not(windows))]
                    let _ = path;
                }
                Rule::CountryNoResolve(_) => uses_country = true,
                _ => {}
            });
            let action = match tag {
                "DIRECT" => RuleAction::Direct,
                "REJECT" => RuleAction::Reject,
                name => RuleAction::Proxy(name.into()),
            };
            rules.push((rule, action));
        }
        Ok(Self {
            rules,
            uses_process,
            uses_country,
            #[cfg(windows)]
            path_names,
            china: Arc::new(china),
        })
    }

    #[cfg(windows)]
    pub(crate) fn needs_process_path(&self, name: &str) -> bool {
        !self.path_names.is_empty() && self.path_names.contains(&name.to_ascii_lowercase())
    }

    pub fn needs_country_lookup(&self) -> bool {
        self.uses_country
    }

    pub(crate) fn needs_process_name(&self) -> bool {
        self.uses_process
    }

    pub(crate) fn resolve_actions(
        &mut self,
        mut resolve: impl FnMut(&str) -> io::Result<RuleAction>,
    ) -> io::Result<()> {
        for (_, action) in &mut self.rules {
            if let RuleAction::Proxy(tag) = action {
                *action = resolve(tag)?;
            }
        }
        Ok(())
    }

    pub fn evaluate(&self, ctx: &RuleContext<'_>) -> Option<&RuleAction> {
        match self.decide(ctx, None, None, false) {
            Some(Decision::Action(action)) => Some(action),
            None => None,
            Some(Decision::Resolve { .. }) => unreachable!("static evaluation never requests DNS"),
        }
    }

    pub(crate) fn decide(
        &self,
        ctx: &RuleContext<'_>,
        transport: Option<Transport>,
        country: Option<&str>,
        may_resolve: bool,
    ) -> Option<Decision<'_>> {
        let domain = ctx
            .domain
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase());
        let f = Facts {
            domain: domain.as_deref(),
            ip: ctx.ip,
            process: ctx.process_name,
            transport,
            country,
            china: &self.china,
            may_resolve,
        };
        self.rules
            .iter()
            .find_map(|(rule, action)| match rule.matches(&f) {
                Verdict::Match(true) => Some(Decision::Action(action)),
                Verdict::NeedIp => Some(Decision::Resolve {
                    domestic: matches!((rule, action), (Rule::China { .. }, RuleAction::Direct)),
                }),
                Verdict::Match(false) | Verdict::Unknown => None,
            })
    }
}

fn process_matches(actual: &str, expected: &str) -> bool {
    if cfg!(windows) {
        let a = actual
            .rsplit(['/', '\\'])
            .next()
            .unwrap()
            .to_ascii_lowercase();
        let b = expected.to_ascii_lowercase();
        a.strip_suffix(".exe").unwrap_or(&a) == b.strip_suffix(".exe").unwrap_or(&b)
    } else {
        actual == expected
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_rules_and_cidr_boundaries() {
        let set = RuleSet::from_lines(&[
            "DOMAIN-SUFFIX,Example.COM,S",
            "DOMAIN-KEYWORD,Needle,K",
            "IP-CIDR,2001:db8::3/127,V6",
            "IP-CIDR,128.0.0.1/1,V4",
            "PROCESS-NAME,Chrome,P",
            "MATCH,REJECT",
        ])
        .unwrap();
        for (domain, ip, tag) in [
            (Some("x.eXample.com"), None, Some("S")),
            (Some("x.eXample.com."), None, Some("S")),
            (Some("notexample.com"), None, None),
            (Some("aNEEDLEb"), None, Some("K")),
            (None, Some("2001:db8::2"), Some("V6")),
            (None, Some("2001:db8::1"), None),
            (None, Some("255.255.255.255"), Some("V4")),
        ] {
            let ctx = RuleContext {
                domain,
                ip: ip.map(|s| s.parse().unwrap()),
                process_name: None,
            };
            let action = tag.map_or(RuleAction::Reject, |s| RuleAction::Proxy(s.into()));
            assert_eq!(set.evaluate(&ctx), Some(&action));
        }
        assert_eq!(process_matches("chrome.EXE", "Chrome"), cfg!(windows));
        for bad in [
            "MATCH",
            "IP-CIDR,::1/129,DIRECT",
            "IP-CIDR,0.0.0.0/33,DIRECT",
            "DOMAIN,,DIRECT",
            "DOMAIN,a,DIRECT,no-resolve",
        ] {
            assert!(RuleSet::from_lines(&[bad]).is_err());
        }
    }

    #[test]
    fn transport_predicates_respect_order_and_missing_metadata() {
        let rules = RuleSet::from_clash_lines(&[
            "AND,((NETWORK,UDP),(DST-PORT,443/485-488),(NOT,((DOMAIN,allowed.test)))),REJECT",
            r"AND,((DOMAIN-REGEX,^(video|static)\.test$),(OR,((NETWORK,TCP),(DST-PORT,8443)))),DIRECT",
            "AND,((SRC-IP-CIDR,10.0.0.0/24),(SRC-PORT,8900:9100)),local",
            "MATCH,global",
        ],Default::default()).unwrap();
        let src = "10.0.0.3:9000".parse().unwrap();
        for (host, port, udp, expected) in [
            ("Video.TEST.", 443, true, RuleAction::Reject),
            ("video.test", 443, false, RuleAction::Direct),
            ("video.test", 8443, true, RuleAction::Direct),
            ("static.test", 486, true, RuleAction::Reject),
            ("allowed.test", 486, true, RuleAction::Proxy("local".into())),
            (
                "allowed.test",
                8888,
                false,
                RuleAction::Proxy("local".into()),
            ),
        ] {
            let ctx = RuleContext {
                domain: Some(host),
                ..Default::default()
            };
            let Some(Decision::Action(actual)) =
                rules.decide(&ctx, Some(Transport { src, port, udp }), None, true)
            else {
                panic!("flow has an unconditional route")
            };
            assert_eq!(*actual, expected);
        }
        assert_eq!(
            rules.evaluate(&RuleContext {
                domain: Some("video.test"),
                ..Default::default()
            }),
            Some(&RuleAction::Proxy("global".into()))
        );
        assert!(
            RuleSet::from_lines(&["AND,((PROCESS-NAME,worker),(NETWORK,UDP)),DIRECT"])
                .unwrap()
                .needs_process_name()
        );
        #[cfg(windows)]
        assert!(
            RuleSet::from_lines(&[r"OR,((PROCESS-PATH,C:\tools\x.exe),(NETWORK,UDP)),DIRECT"])
                .unwrap()
                .needs_process_path("X.EXE")
        );
    }

    #[test]
    fn parser_and_preview_reject_invalid_expressions_instead_of_hiding_them() {
        for raw in [
            "NETWORK,INVALID,DIRECT",
            "DST-PORT,445:443,REJECT",
            "SRC-PORT,99999,DIRECT",
            "AND,((NETWORK,UDP),(RULE-SET,not-loaded)),REJECT",
            "NOT,((NETWORK,TCP),(NETWORK,UDP)),a",
            "DOMAIN-REGEX,[,REJECT",
            "NETWORK,UDP,proxy,no-resolve",
            "OR,((DOMAIN,a),(NETWORK,UDP),DIRECT",
        ] {
            assert!(subscription_rule(raw, true, true, true).is_err(), "{raw}");
            assert!(
                RuleSet::from_clash_lines(&[raw, "MATCH,DIRECT"], Default::default()).is_err(),
                "{raw}"
            );
        }
        assert_eq!(
            subscription_rule("NETWORK,udp,节点", true, true, true).unwrap(),
            "NETWORK,UDP,SmartVPN"
        );
        assert_eq!(
            subscription_rule(
                "IP-CIDR,10.0.0.0/8,REJECT-DROP,no-resolve",
                true,
                true,
                false
            )
            .unwrap(),
            "IP-CIDR,10.0.0.0/8,REJECT,no-resolve"
        );
        assert!(subscription_rule("DOMAIN,denied.test,DIRECT", false, true, true).is_err());
        assert!(subscription_rule("GEOIP,US,DIRECT,no-resolve", true, true, false).is_err());
    }
}
