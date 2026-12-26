//! Staggered TCP connects for permitted video destinations. Only the winning
//! socket leaves this module. TLS, including SNI and authentication, stays in
//! the application. A TCP success says nothing about QUIC or TLS validity.
use super::{public, slot_for, Entry, Slots, ACTIVE, MAX_AGE};
use crate::dialer::{BoxedStream, DirectDialer, OutboundDialer, TargetAddr};
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

const HEAD_START: Duration = Duration::from_millis(200);

#[derive(Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Counts {
    ipv4: u64,
    ipv6: u64,
    slow: u64,
    races: u64,
    aaaa_queries: u64,
    aaaa_hits: u64,
    no_aaaa: u64,
    aaaa_errors: u64,
    policy_limited: u64,
    capacity_limited: u64,
    alternate_errors: u64,
    failed: u64,
}

pub(crate) struct Tcp {
    // Cache DNS answers only. Re-check policy on every use and never pin
    // subsequent TLS sessions to a peer just because it completed a SYN.
    answers: Slots<SocketAddr>,
    active: Semaphore,
    counts: Mutex<Counts>,
}

impl Default for Tcp {
    fn default() -> Self {
        Self {
            answers: Default::default(),
            active: Semaphore::new(ACTIVE),
            counts: Default::default(),
        }
    }
}

impl Tcp {
    pub(crate) fn report(&self) -> serde_json::Value {
        serde_json::json!(&*self.counts.lock().unwrap())
    }

    async fn candidate(
        &self,
        name: &str,
        primary: SocketAddr,
        until: Instant,
        lookup: impl Future<Output = io::Result<(IpAddr, u32)>>,
        allowed: impl Fn(IpAddr) -> io::Result<bool>,
    ) -> io::Result<Option<SocketAddr>> {
        let Some(slot) = slot_for(&self.answers, name, primary) else {
            self.counts.lock().unwrap().capacity_limited += 1;
            return Ok(None);
        };
        let mut cache = slot.lock().await;
        let peer = if let Some(hit) = cache.filter(|v| v.until > Instant::now()) {
            self.counts.lock().unwrap().aaaa_hits += 1;
            hit.peer
        } else {
            self.counts.lock().unwrap().aaaa_queries += 1;
            let (ip, ttl) = match super::lookup_ipv6(lookup).await {
                Ok(answer) => answer,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.counts.lock().unwrap().no_aaaa += 1;
                    return Ok(None);
                }
                Err(e) => {
                    self.counts.lock().unwrap().aaaa_errors += 1;
                    return Err(e);
                }
            };
            let addr = SocketAddr::new(ip, primary.port());
            let life = MAX_AGE.min(Duration::from_secs(ttl.into()));
            *cache = Some(Entry {
                peer: addr,
                until: until.min(Instant::now() + life),
            });
            addr
        };
        drop(cache);
        if !peer.is_ipv6() || !public(peer.ip()) || !allowed(peer.ip())? {
            self.counts.lock().unwrap().policy_limited += 1;
            return Ok(None);
        }
        Ok(Some(peer))
    }

    pub(crate) async fn connect(
        &self,
        name: &str,
        primary: SocketAddr,
        until: Instant,
        client: &crate::domestic::DohClient,
        allowed: impl Fn(IpAddr) -> io::Result<bool>,
    ) -> io::Result<BoxedStream> {
        let first = TargetAddr::Ip(primary);
        let result = self
            .race(primary, DirectDialer.dial_tcp(&first), async {
                let Some(peer) = self
                    .candidate(name, primary, until, client.direct_ipv6(name), allowed)
                    .await?
                else {
                    return Ok(None);
                };
                self.counts.lock().unwrap().races += 1;
                let stream = DirectDialer.dial_tcp(&TargetAddr::Ip(peer)).await?;
                Ok(Some(stream))
            })
            .await;
        let mut counts = self.counts.lock().unwrap();
        match &result {
            Ok((true, _)) => counts.ipv4 += 1,
            Ok((false, _)) => counts.ipv6 += 1,
            Err(_) => counts.failed += 1,
        }
        result.map(|(_, stream)| stream)
    }

    async fn race<T>(
        &self,
        primary: SocketAddr,
        first: impl Future<Output = io::Result<T>>,
        other: impl Future<Output = io::Result<Option<T>>>,
    ) -> io::Result<(bool, T)> {
        // The native resolver returns IPv6 as primary only when A is absent.
        if primary.is_ipv6() {
            return first.await.map(|s| (false, s));
        }
        tokio::pin!(first);
        if let Ok(result) = tokio::time::timeout(HEAD_START, &mut first).await {
            return result.map(|s| (true, s));
        }
        self.counts.lock().unwrap().slow += 1;
        let Ok(_permit) = self.active.try_acquire() else {
            self.counts.lock().unwrap().capacity_limited += 1;
            return first.await.map(|s| (true, s));
        };
        // Neither future is spawned. Dropping the loser closes its socket,
        // including when the client disappears during connection setup.
        tokio::pin!(other);
        let (v4, v6) = tokio::select! {
            result = &mut first => match result {
                Ok(s) => return Ok((true,s)),
                Err(e) => (Err(e), other.await),
            },
            result = &mut other => match result {
                Ok(Some(s)) => return Ok((false,s)),
                other => (first.await,other),
            }
        };
        match v6 {
            Ok(Some(s)) => Ok((false, s)),
            Ok(None) => v4.map(|s| (true, s)),
            Err(error) => {
                self.counts.lock().unwrap().alternate_errors += 1;
                eprintln!(
                    "video TCP IPv6 candidate on port {}: {error}",
                    primary.port()
                );
                v4.map(|s| (true, s)).map_err(|e| {
                    io::Error::new(e.kind(), format!("video TCP IPv4: {e}, IPv6: {error}"))
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::{sleep, Instant as Clock},
    };

    const NAME: &str = "fixture.bilivideo.com";
    fn v4() -> SocketAddr {
        "192.0.2.10:4483".parse().unwrap()
    }
    fn v6() -> IpAddr {
        "2606:4700:4700::1111".parse().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn fast_primary_and_ipv6_only_never_query_the_other_family() {
        let dial = Tcp::default();
        let forbidden = || async { panic!("unexpected second attempt") };
        assert_eq!(
            dial.race(v4(), async { Ok(1) }, forbidden()).await.unwrap(),
            (true, 1)
        );
        let ipv6 = (v6(), 443).into();
        assert_eq!(
            dial.race(
                ipv6,
                async {
                    sleep(Duration::from_secs(1)).await;
                    Ok(2)
                },
                forbidden()
            )
            .await
            .unwrap(),
            (false, 2)
        );
        let fail = dial
            .race::<i32>(
                v4(),
                async {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "protect socket",
                    ))
                },
                forbidden(),
            )
            .await
            .unwrap_err();
        assert_eq!(fail.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(dial.report()["slow"], 0);
    }

    #[tokio::test(start_paused = true)]
    async fn first_connected_socket_alone_gets_the_app_bytes() {
        let dial = Tcp::default();
        let (first, mut a) = tokio::io::duplex(64);
        let (second, mut b) = tokio::io::duplex(64);
        let start = Clock::now();
        let (ipv4, mut winner) = dial
            .race(
                v4(),
                async move {
                    sleep(Duration::from_secs(1)).await;
                    Ok(first)
                },
                async move {
                    assert!(start.elapsed() >= HEAD_START);
                    sleep(Duration::from_millis(40)).await;
                    Ok(Some(second))
                },
            )
            .await
            .unwrap();
        assert!(!ipv4);
        assert_eq!(start.elapsed(), HEAD_START + Duration::from_millis(40));
        winner.write_all(b"one client hello").await.unwrap();
        drop(winner);
        let mut buf = Vec::new();
        assert_eq!(a.read_to_end(&mut buf).await.unwrap(), 0);
        b.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"one client hello");
        assert_eq!(dial.report()["slow"], 1);
        assert_eq!(dial.active.available_permits(), ACTIVE);
        let won = dial
            .race(
                v4(),
                async {
                    sleep(HEAD_START + Duration::from_millis(20)).await;
                    Ok(7)
                },
                pending(),
            )
            .await
            .unwrap();
        assert_eq!(won, (true, 7));
    }

    #[tokio::test(start_paused = true)]
    async fn race_keeps_both_errors_and_releases_capacity_when_cancelled() {
        let dial = Tcp::default();
        let slow_fail = || async {
            sleep(Duration::from_secs(1)).await;
            Err::<u32, _>(io::Error::new(io::ErrorKind::TimedOut, "first"))
        };
        let err = dial
            .race(v4(), slow_fail(), async { Err(io::Error::other("second")) })
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("first") && err.to_string().contains("second"));
        assert_eq!(dial.report()["alternateErrors"], 1);
        assert_eq!(
            dial.race(v4(), slow_fail(), async {
                sleep(Duration::from_secs(1)).await;
                Ok(Some(3))
            })
            .await
            .unwrap(),
            (false, 3)
        );
        assert_eq!(
            dial.race(v4(), slow_fail(), async { Ok(None) })
                .await
                .unwrap_err()
                .to_string(),
            "first"
        );
        assert!(tokio::time::timeout(
            Duration::from_secs(1),
            dial.race::<u8>(v4(), pending(), pending())
        )
        .await
        .is_err());
        assert_eq!(dial.active.available_permits(), ACTIVE);
        let _permits = dial.active.acquire_many(ACTIVE as u32).await.unwrap();
        assert_eq!(
            dial.race(
                v4(),
                async {
                    sleep(Duration::from_secs(1)).await;
                    Ok(4)
                },
                async { panic!("over capacity") }
            )
            .await
            .unwrap(),
            (true, 4)
        );
        assert_eq!(dial.report()["capacityLimited"], 1);
    }

    #[tokio::test]
    async fn tcp_aaaa_is_single_flight_per_name_primary_and_port_and_rechecks_rules() {
        let dial = Tcp::default();
        let until = Instant::now() + MAX_AGE;
        let lookup = || async {
            tokio::task::yield_now().await;
            Ok((v6(), 300))
        };
        let run = || dial.candidate(NAME, v4(), until, lookup(), |_| Ok(true));
        let (x, y, z) = tokio::join!(run(), run(), run());
        for result in [x, y, z] {
            assert_eq!(result.unwrap(), Some((v6(), 4483).into()));
        }
        assert_eq!(dial.report()["aaaaQueries"], 1);
        assert_eq!(dial.report()["aaaaHits"], 2);
        assert_eq!(
            dial.candidate(NAME, v4(), until, pending(), |ip| Ok(ip != v6()))
                .await
                .unwrap(),
            None
        );
        assert_eq!(dial.report()["policyLimited"], 1);
        let err = dial
            .candidate(NAME, v4(), until, pending(), |_| {
                Err(io::Error::other("country lookup failed"))
            })
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "country lookup failed");
        for (name, peer) in [
            (NAME, "192.0.2.10:443"),
            (NAME, "192.0.2.11:4483"),
            ("other.bilivideo.cn", "192.0.2.10:4483"),
        ] {
            let primary = peer.parse().unwrap();
            assert_eq!(
                dial.candidate(name, primary, until, lookup(), |_| Ok(true))
                    .await
                    .unwrap(),
                Some((v6(), primary.port()).into())
            );
        }
        assert_eq!(dial.report()["aaaaQueries"], 4);
        assert!(dial.answers.lock().unwrap().values().all(|s| s
            .try_lock()
            .unwrap()
            .unwrap()
            .until
            <= until));
    }

    #[tokio::test(start_paused = true)]
    async fn missing_expired_local_and_timed_out_aaaa_are_distinct() {
        let dial = Tcp::default();
        let allow = |_| Ok(true);
        let until = Instant::now() + MAX_AGE;
        let result = dial
            .candidate(
                NAME,
                v4(),
                until,
                async { Err(io::Error::new(io::ErrorKind::NotFound, "no AAAA")) },
                allow,
            )
            .await
            .unwrap();
        assert_eq!(result, None);
        let err = dial
            .candidate(NAME, v4(), until, pending(), allow)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        for (valid, ttl) in [(Instant::now(), 20), (until, 0)] {
            assert!(dial
                .candidate(NAME, v4(), valid, async { Ok((v6(), ttl)) }, allow)
                .await
                .unwrap()
                .is_some());
        }
        let result = dial
            .candidate(
                NAME,
                v4(),
                until,
                async { Ok(("::1".parse().unwrap(), 300)) },
                |_| panic!("local address"),
            )
            .await
            .unwrap();
        assert_eq!(result, None);
        let counts = dial.report();
        assert_eq!(counts["aaaaQueries"], 5);
        assert_eq!(counts["noAaaa"], 1);
        assert_eq!(counts["aaaaErrors"], 1);
        assert_eq!(counts["policyLimited"], 1);
        assert_eq!(counts["aaaaHits"], 0);
    }
}
