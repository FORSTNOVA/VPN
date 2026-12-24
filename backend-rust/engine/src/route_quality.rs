//! Session-only exit evidence and bounded statistics. No browsing destinations
//! or exit addresses are persisted in the route history.
use super::*;
use std::net::IpAddr;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Tuning {
    pub strict_exit: bool,
    pub rates: BTreeMap<String, f64>,
    pub quota_percent: u8,
}
impl Default for Tuning {
    fn default() -> Self {
        Self {
            strict_exit: false,
            rates: BTreeMap::new(),
            quota_percent: 10,
        }
    }
}
impl Tuning {
    pub fn parse(value: Value) -> io::Result<Self> {
        let t: Self = serde_json::from_value(value)?;
        if t.quota_percent > 100
            || t.rates.len() > 2048
            || t.rates.iter().any(|(k, v)| {
                k.trim().is_empty() || k.len() > 512 || !v.is_finite() || !(0.0..=100.0).contains(v)
            })
        {
            return Err(io::Error::other(
                "倍率需要在 0–100 之间，剩余额度提醒需要在 0–100% 之间",
            ));
        }
        Ok(t)
    }
    pub fn rate(&self, label: &str) -> f64 {
        self.rates
            .get(label)
            .copied()
            .or_else(|| label_rate(label))
            .unwrap_or(1.)
    }
}
fn label_rate(label: &str) -> Option<f64> {
    let valid = |s: &str| s.parse::<f64>().ok().filter(|n| (0.0..=100.).contains(n));
    let numeric = |c: char| c.is_ascii_digit() || c == '.';
    for (i, c) in label.char_indices() {
        if !matches!(c, 'x' | 'X' | '×' | '倍') {
            continue;
        }
        let left = label[..i].trim_end();
        let right = label[i + c.len_utf8()..].trim_start();
        if c != '倍' && !label[..i].ends_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '.') {
            let end = right.find(|ch| !numeric(ch)).unwrap_or(right.len());
            if !right[end..].starts_with(|ch: char| ch.is_ascii_alphabetic()) {
                if let Some(n) = valid(&right[..end]) {
                    return Some(n);
                }
            }
        }
        if !right.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '.') {
            let start = left.trim_end_matches(numeric).len();
            if !left[..start].ends_with(|ch: char| ch.is_ascii_alphanumeric()) {
                if let Some(n) = valid(&left[start..]) {
                    return Some(n);
                }
            }
        }
    }
    None
}

#[derive(Default, Clone)]
pub(super) struct ExitGuard {
    pub baseline: Option<IpAddr>,
    pub strict: bool,
    pub enabled: bool,
    checked: Option<Instant>,
    at: Option<String>,
    last_ok: Option<String>,
    state: Option<&'static str>,
    interval: u64,
    mask: Option<String>,
}
impl ExitGuard {
    pub fn configured(&self, same: bool, plan: &Plan) -> Self {
        let enabled = plan.policy.mode == Mode::Fixed;
        let mut next = if enabled && self.enabled && same {
            self.clone()
        } else {
            Self::default()
        };
        next.enabled = enabled;
        next.strict = enabled && plan.tuning.strict_exit;
        next.interval = match plan.policy.energy {
            Energy::Performance => 300,
            Energy::Balanced => 600,
            Energy::Saver => 900,
        };
        next.reset();
        next
    }
    pub fn reset(&mut self) {
        self.checked = None;
        self.state = None;
        self.mask = None;
    }
    pub fn due(&self) -> bool {
        self.enabled
            && self.checked.is_none_or(|at| {
                at.elapsed()
                    >= Duration::from_secs(if self.state == Some("verified") {
                        self.interval
                    } else {
                        15
                    })
            })
    }
    pub fn remaining(&self) -> u64 {
        let delay = if self.state == Some("verified") {
            self.interval
        } else {
            15
        };
        delay
            .saturating_sub(self.checked.map_or(0, |at| at.elapsed().as_secs()))
            .max(1)
    }
    pub fn verified_for(&self) -> Duration {
        match (self.state, self.checked) {
            (Some("verified"), Some(at)) => {
                Duration::from_secs(self.interval + 30).saturating_sub(at.elapsed())
            }
            _ => Duration::ZERO,
        }
    }
    pub fn verified(&self) -> bool {
        !self.verified_for().is_zero()
    }
    pub fn blocked(&self) -> bool {
        self.strict && !self.verified()
    }
    pub fn pending(&self) -> bool {
        self.strict && self.checked.is_none()
    }
    pub fn drift(&self) -> bool {
        self.state == Some("drift")
    }
    pub fn record(&mut self, result: Result<IpAddr, &'static str>) {
        self.checked = Some(Instant::now());
        self.at = Some(chrono::Utc::now().to_rfc3339());
        self.mask = None;
        self.state = Some(match result {
            Err(code) => code,
            Ok(ip) => {
                self.mask = Some(match ip {
                    IpAddr::V4(a) => format!("{}.{}.*.*", a.octets()[0], a.octets()[1]),
                    IpAddr::V6(a) => format!("{:x}:{:x}:…", a.segments()[0], a.segments()[1]),
                });
                if self.baseline.get_or_insert(ip) == &ip {
                    self.last_ok = self.at.clone();
                    "verified"
                } else {
                    "drift"
                }
            }
        });
    }
    pub fn report(&self) -> Value {
        if !self.enabled {
            return Value::Null;
        }
        let label = if self.state == Some("verified") && !self.verified() {
            "expired"
        } else {
            self.state.unwrap_or("checking")
        };
        json!({"state":label,"verified":self.verified(),"strict":self.strict,"blocked":self.blocked(),"maskedIp":self.mask,"at":self.at,"lastVerified":self.last_ok,"intervalSec":self.interval})
    }
}
fn agreement(a: Option<IpAddr>, b: Option<IpAddr>) -> Result<IpAddr, &'static str> {
    match (a, b) {
        (Some(a), Some(b)) if a == b && !a.is_unspecified() && !a.is_loopback() => Ok(a),
        (Some(a), Some(b)) if a.is_ipv4() != b.is_ipv4() => Err("families"),
        (Some(_), Some(_)) => Err("conflict"),
        _ => Err("unavailable"),
    }
}
pub(super) async fn verified_ip(d: &Dialer) -> Result<IpAddr, &'static str> {
    let second = async {
        let body = timeout(Duration::from_secs(5), get(d, "api64.ipify.org", "/", 128))
            .await
            .ok()?
            .ok()?;
        std::str::from_utf8(&body)
            .ok()?
            .trim()
            .parse::<IpAddr>()
            .ok()
    };
    let (a, b) = tokio::join!(exit_ip(d), second);
    agreement(a, b)
}

#[derive(Clone, Default)]
pub(super) struct Dials {
    samples: u32,
    misses: u32,
    last: Option<Instant>,
}
impl Dials {
    pub fn note(&mut self, ok: bool) {
        if self.expired() {
            *self = Self::default();
        }
        self.samples = (self.samples + 1).min(32);
        self.misses = (self.misses << 1) | u32::from(!ok);
        self.last = Some(Instant::now());
    }
    fn expired(&self) -> bool {
        self.last.is_none_or(|at| at.elapsed().as_secs() > 300)
    }
    pub fn summary(&self) -> (u32, u32) {
        if self.expired() {
            return (0, 0);
        }
        (self.samples - self.misses.count_ones(), self.samples)
    }
    pub fn penalty(&self, budget: u64) -> f64 {
        let (ok, total) = self.summary();
        // Refusals may be destination-specific. Do not redirect based on one
        // refusal or stale evidence, even if the active probe is healthy.
        if total < 5 || total - ok < 2 {
            return 0.;
        }
        budget.min(3000) as f64 * 0.15 * (total - ok) as f64 / total as f64
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rates_are_conservative() {
        let mut t = Tuning::default();
        for (label, n) in [
            ("日本 V1 x0.8", 0.8),
            ("HK 2x", 2.),
            ("JP ×1.5", 1.5),
            ("台湾 0.1倍", 0.1),
            ("TX2", 1.),
            ("x64node", 1.),
            ("日本 V3", 1.),
        ] {
            assert_eq!(t.rate(label), n, "{label}");
        }
        t.rates.insert("日本 x2".into(), 0.5);
        assert_eq!(t.rate("日本 x2"), 0.5);
        assert!(Tuning::parse(json!({"rates":{"x":-1}})).is_err());
    }
    #[test]
    fn fail_closed_does_not_rebase() {
        let ip = "203.0.113.5".parse().unwrap();
        let drift = "203.0.113.6".parse().unwrap();
        let mut g = ExitGuard {
            strict: true,
            enabled: true,
            interval: 600,
            ..Default::default()
        };
        assert!(g.blocked());
        g.record(agreement(Some(ip), None));
        assert!(g.blocked());
        g.record(agreement(Some(ip), Some(ip)));
        assert!(!g.blocked());
        g.reset();
        assert!(g.blocked());
        g.record(agreement(Some(ip), Some(drift)));
        assert!(g.blocked());
        assert!(!g.drift());
        g.record(agreement(Some(drift), Some(drift)));
        assert!(g.blocked());
        assert!(g.drift());
        assert_eq!(g.baseline, Some(ip));
        g.record(Ok(ip));
        assert!(!g.blocked());
        assert!(!g.report().to_string().contains("203.0.113.5"));
        g.checked = Some(Instant::now() - Duration::from_secs(640));
        assert!(g.blocked());
    }
    #[test]
    fn dial_penalty_needs_multiple_failures() {
        let mut d = Dials::default();
        for _ in 0..4 {
            d.note(true)
        }
        d.note(false);
        assert_eq!(d.penalty(3000), 0.);
        d.note(false);
        assert!(d.penalty(3000) > 0.);
        for _ in 0..32 {
            d.note(true)
        }
        assert_eq!(d.summary(), (32, 32));
    }
}
