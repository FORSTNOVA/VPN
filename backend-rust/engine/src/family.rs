//! TCP and QUIC path observations belong to one DNS/network generation.
//! A verified recommendation can change the endpoint of a new DIRECT flow only.
//! Diagnostics never reject a packet, rewrite SNI, or change the selected rule.
mod probe;
mod tcp;
#[cfg(test)]
mod tests;
pub(crate) use probe::{classify, Failure};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

const CAPACITY: usize = 256;
const ACTIVE: usize = 8;
const MAX_AGE: Duration = Duration::from_secs(90);
const HEAD_START: Duration = Duration::from_millis(100);

pub(crate) fn initial(data: &[u8]) -> bool {
    // RFC 9000 §17.2.2, §14.1 and RFC 9369 §3.2. Only the public header.
    if data.len() < 1200 || !(8..=20).contains(&data[5]) {
        return false;
    }
    matches!(
        (data[0] & 0xf0, &data[1..5]),
        (0xc0, [0, 0, 0, 1]) | (0xd0, [0x6b, 0x33, 0x43, 0xcf])
    )
}

pub(crate) fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            a != 0
                && a < 224
                && !ip.is_loopback()
                && !ip.is_private()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !(a == 100 && (64..128).contains(&b))
                && !(a == 198 && (18..=19).contains(&b))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (a & 0xe000) == 0x2000 && (a, b) != (0x2001, 0xdb8)
        }
    }
}

#[derive(Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Outcomes {
    passed: u64,
    no_reply: u64,
    timeout: u64,
    expired: u64,
    name_mismatch: u64,
    other: u64,
}

impl Outcomes {
    pub(crate) fn record(&mut self, result: Result<(), Failure>) {
        match result {
            Ok(()) => self.passed += 1,
            Err(Failure::NoReply) => self.no_reply += 1,
            Err(Failure::TimedOut) => self.timeout += 1,
            Err(Failure::Expired) => self.expired += 1,
            Err(Failure::NameMismatch) => self.name_mismatch += 1,
            Err(Failure::Other) => self.other += 1,
        }
    }
}

#[derive(Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Counters {
    ipv4: u64,
    ipv6: u64,
    hits: u64,
    unverified: u64,
    capacity_limited: u64,
    policy_limited: u64,
    aaaa_queries: u64,
    aaaa_errors: u64,
    no_aaaa: u64,
    v4: Outcomes,
    v6: Outcomes,
    edge486: Outcomes,
}

#[derive(Clone, Copy)]
struct Entry<T> {
    peer: T,
    until: Instant,
}
// Only QUIC uses a negative entry when the independent probes fail.
type Record = Entry<Option<SocketAddr>>;
type Slot<T> = Arc<AsyncMutex<Option<Entry<T>>>>;
type Slots<T> = Mutex<HashMap<Key, Slot<T>>>;
type Key = (String, SocketAddr);

pub(crate) struct Selector {
    pub(crate) tcp: tcp::Tcp,
    slots: Slots<Option<SocketAddr>>,
    active: Semaphore,
    counters: Mutex<Counters>,
}

impl Default for Selector {
    fn default() -> Self {
        Self {
            tcp: Default::default(),
            slots: Default::default(),
            active: Semaphore::new(ACTIVE),
            counters: Default::default(),
        }
    }
}

fn slot_for<T>(map: &Slots<T>, name: &str, primary: SocketAddr) -> Option<Slot<T>> {
    let key = (name.to_owned(), primary);
    let mut slots = map.lock().unwrap();
    if let Some(slot) = slots.get(&key) {
        return Some(slot.clone());
    }
    if slots.len() >= CAPACITY {
        let now = Instant::now();
        slots.retain(|_, slot| {
            Arc::strong_count(slot) > 1
                || slot
                    .try_lock()
                    .expect("unshared slot")
                    .as_ref()
                    .is_some_and(|r| r.until > now)
        });
        if slots.len() >= CAPACITY {
            return None;
        }
    }
    let slot = Slot::default();
    slots.insert(key, slot.clone());
    Some(slot)
}

async fn lookup_ipv6(
    lookup: impl Future<Output = io::Result<(IpAddr, u32)>>,
) -> io::Result<(IpAddr, u32)> {
    tokio::time::timeout(Duration::from_millis(850), lookup)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::TimedOut, e))?
}

impl Selector {
    pub(crate) fn report(&self) -> serde_json::Value {
        serde_json::json!(&*self.counters.lock().unwrap())
    }

    fn slot(&self, name: &str, primary: SocketAddr) -> Option<Slot<Option<SocketAddr>>> {
        let result = slot_for(&self.slots, name, primary);
        if result.is_none() {
            self.counters.lock().unwrap().capacity_limited += 1;
        }
        result
    }

    // Port 486 is an independent diagnostic, never on the forwarding critical path.
    pub(crate) fn observe_edge(self: &Arc<Self>, name: &str, primary: SocketAddr, until: Instant) {
        let Some(slot) = self.slot(name, primary) else {
            return;
        };
        let Ok(mut record) = slot.try_lock_owned() else {
            return;
        };
        let now = Instant::now();
        if record.is_some_and(|r| r.until > now) {
            return;
        }
        let selector = self.clone();
        let name = name.to_owned();
        tokio::spawn(async move {
            let Ok(_permit) = selector.active.try_acquire() else {
                selector.counters.lock().unwrap().capacity_limited += 1;
                return;
            };
            let result = probe::check(&name, primary).await;
            selector.counters.lock().unwrap().edge486.record(result);
            *record = Some(Record {
                peer: result.ok().map(|_| primary),
                until: until.min(now + MAX_AGE),
            });
        });
    }

    async fn checked(&self, name: &str, addr: SocketAddr, until: Instant) -> Option<Record> {
        let result = probe::check(name, addr).await;
        let mut counters = self.counters.lock().unwrap();
        if addr.is_ipv4() {
            counters.v4.record(result);
        } else {
            counters.v6.record(result);
        }
        result.ok().map(|_| Record {
            peer: Some(addr),
            until,
        })
    }

    async fn alternative(
        &self,
        name: &str,
        primary: SocketAddr,
        until: Instant,
        client: &crate::domestic::DohClient,
        allowed: &impl Fn(IpAddr) -> io::Result<bool>,
    ) -> io::Result<Option<Record>> {
        // The ordinary DoH lookup already observed NODATA for A if it returned IPv6.
        if primary.is_ipv6() {
            return Ok(None);
        }
        self.counters.lock().unwrap().aaaa_queries += 1;
        let (ip, ttl) = match lookup_ipv6(client.direct_ipv6(name)).await {
            Ok(answer) => answer,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.counters.lock().unwrap().no_aaaa += 1;
                return Ok(None);
            }
            Err(err) => {
                self.counters.lock().unwrap().aaaa_errors += 1;
                eprintln!("direct h3 probe AAAA lookup failed: {err:?}");
                return Ok(None);
            }
        };
        if !public(ip) || !allowed(ip)? {
            self.counters.lock().unwrap().policy_limited += 1;
            return Ok(None);
        }
        let valid = until.min(Instant::now() + Duration::from_secs(ttl.into()));
        Ok(self
            .checked(name, SocketAddr::new(ip, primary.port()), valid)
            .await)
    }

    pub(crate) async fn select(
        &self,
        name: &str,
        primary: SocketAddr,
        until: Instant,
        client: &crate::domestic::DohClient,
        allowed: impl Fn(IpAddr) -> io::Result<bool>,
    ) -> io::Result<Option<SocketAddr>> {
        let until = until.min(Instant::now() + MAX_AGE);
        self.choose(
            name,
            primary,
            until,
            &allowed,
            self.checked(name, primary, until),
            self.alternative(name, primary, until, client, &allowed),
        )
        .await
    }

    async fn choose(
        &self,
        name: &str,
        primary: SocketAddr,
        until: Instant,
        allowed: &impl Fn(IpAddr) -> io::Result<bool>,
        first: impl Future<Output = Option<Record>>,
        second: impl Future<Output = io::Result<Option<Record>>>,
    ) -> io::Result<Option<SocketAddr>> {
        let Some(slot) = self.slot(name, primary) else {
            return Ok(None);
        };
        let mut cached = slot.lock().await;
        let now = Instant::now();
        let choice = if let Some(hit) = cached.filter(|r| r.until > now) {
            // Site and process rules may differ for two applications sharing this cache.
            if let Some(peer) = hit.peer {
                if peer != primary && !allowed(peer.ip())? {
                    self.counters.lock().unwrap().policy_limited += 1;
                    return Ok(None);
                }
            }
            self.counters.lock().unwrap().hits += 1;
            hit.peer
        } else {
            let Ok(_permit) = self.active.try_acquire() else {
                self.counters.lock().unwrap().capacity_limited += 1;
                return Ok(None);
            };
            tokio::pin!(first, second);
            // A fast healthy primary needs neither a second DNS query nor a
            // second handshake. A failed primary starts the other family immediately.
            let result = match tokio::time::timeout(HEAD_START, &mut first).await {
                Ok(Some(verified)) => Some(verified),
                Ok(None) => second.await?,
                Err(_) => tokio::select! {
                    a = &mut first => match a { Some(r) => Some(r), None => second.await? },
                    b = &mut second => match b? { Some(r) => Some(r), None => first.await },
                },
            };
            let record = match result {
                Some(record) => record,
                None => Record {
                    peer: None,
                    until: until.min(now + Duration::from_secs(5)),
                },
            };
            *cached = Some(record);
            record.peer
        };
        let mut counters = self.counters.lock().unwrap();
        match choice {
            Some(SocketAddr::V4(_)) => counters.ipv4 += 1,
            Some(SocketAddr::V6(_)) => counters.ipv6 += 1,
            None => counters.unverified += 1,
        }
        Ok(choice)
    }
}
