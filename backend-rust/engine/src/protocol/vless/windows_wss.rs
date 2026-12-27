//! Windows direct WSS peers. A TCP SYN-ACK alone cannot show that TLS or
//! the WebSocket upgrade will work. Race through the upgrade, before user data.
use super::{BoxedStream, ProxyTransport, TargetAddr, TlsClient};
use crate::dialer::{ConnectFailure, DialSummary};
use std::{future::Future, io, net::SocketAddr, time::Duration};
use tokio::time::{sleep, timeout};

use std::net::IpAddr;
use tokio::sync::Mutex;
use tokio::time::Instant;

#[derive(Default)]
pub(super) struct Answers {
    v6: Address,
    v4: Address,
}

/// Owned by one proxy transport. Concurrent connections share a lookup, never a
/// stale address. The resolver supplies the shortest TTL along the CNAME chain.
#[derive(Default)]
struct Address(Mutex<Option<(IpAddr, Instant)>>);

impl Address {
    async fn resolve(
        &self,
        query: impl Future<Output = io::Result<(IpAddr, u32)>>,
    ) -> io::Result<IpAddr> {
        let mut saved = self.0.lock().await;
        if let Some((ip, until)) = *saved {
            if Instant::now() < until {
                return Ok(ip);
            }
        }
        let (ip, ttl) = query.await?;
        *saved = Some((ip, Instant::now() + Duration::from_secs(u64::from(ttl))));
        Ok(ip)
    }
}

const STAGGER: Duration = Duration::from_millis(250);
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);

async fn staggered<T>(
    ipv6: impl Future<Output = io::Result<T>>,
    ipv4: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let both = |v6: io::Error, v4: io::Error| {
        let message = format!("WSS IPv6: {v6}; IPv4: {v4}");
        // A missing A record must not hide a failed connection to an IPv6 peer.
        if v4.kind() == io::ErrorKind::NotFound && ConnectFailure::get(&v6).is_some() {
            DialSummary::wrap(message, v6)
        } else {
            DialSummary::wrap(message, v4)
        }
    };
    tokio::pin!(ipv6, ipv4);
    tokio::select! {
        biased;
        result = &mut ipv6 => return match result {
            Ok(stream) => Ok(stream),
            Err(v6) => ipv4.await.map_err(|v4| both(v6, v4)),
        },
        _ = sleep(STAGGER) => {}
    }
    // Neither leg is spawned. Returning a winner drops the unfinished socket.
    tokio::select! {
        result = &mut ipv6 => match result {
            Ok(stream) => Ok(stream),
            Err(v6) => ipv4.await.map_err(|v4| both(v6, v4)),
        },
        result = &mut ipv4 => match result {
            Ok(stream) => Ok(stream),
            Err(v4) => ipv6.await.map_err(|v6| both(v6, v4)),
        },
    }
}

async fn upgrade(
    transport: &ProxyTransport,
    tls: &TlsClient,
    peer: SocketAddr,
) -> io::Result<BoxedStream> {
    timeout(HANDSHAKE_LIMIT, async {
        let raw = transport.underlay.dial_tcp(&TargetAddr::Ip(peer)).await?;
        let secure = tls.connect(raw, &transport.host, None).await?;
        transport
            .network
            .wrap_with_header(secure, &transport.host, &[])
            .await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WSS handshake timed out"))?
}

async fn system_family(
    transport: &ProxyTransport,
    tls: &TlsClient,
    peers: Vec<SocketAddr>,
) -> io::Result<BoxedStream> {
    let mut errors = Vec::new();
    for peer in peers {
        match upgrade(transport, tls, peer).await {
            Ok(stream) => return Ok(stream),
            Err(e) => errors.push(e),
        }
    }
    let message = errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let last = errors.pop().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "no DNS record for address family")
    })?;
    Err(DialSummary::wrap(message, last))
}

pub(super) async fn open(
    transport: &ProxyTransport,
    tls: &TlsClient,
    name: &str,
    port: u16,
) -> io::Result<BoxedStream> {
    if crate::dialer::uses_protected_dns()? {
        let answers = transport.wss_answers.get_or_init(Default::default);
        let leg = |ipv6| async move {
            let cache = if ipv6 { &answers.v6 } else { &answers.v4 };
            let ip = cache
                .resolve(crate::domestic::bootstrap_family(name, ipv6))
                .await?;
            upgrade(transport, tls, SocketAddr::new(ip, port)).await
        };
        return staggered(leg(true), leg(false)).await;
    }

    let answers = tokio::net::lookup_host((name, port)).await?;
    let (v6, v4) = answers.partition(SocketAddr::is_ipv6);
    staggered(
        system_family(transport, tls, v6),
        system_family(transport, tls, v4),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::{BoxFuture, OutboundDialer};
    use crate::protocol::vless::{VlessNetwork, VlessSecurity};
    use crate::transport::{tls::TlsConfig, ws::WsConfig};

    #[tokio::test(start_paused = true)]
    async fn cached_address_obeys_ttl_and_never_resurrects_expired_data() {
        let cache = Address::default();
        let v6 = "2001:db8::7".parse::<IpAddr>().unwrap();
        assert_eq!(cache.resolve(async { Ok((v6, 3)) }).await.unwrap(), v6);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(
            cache
                .resolve(async { panic!("fresh lookup repeated") })
                .await
                .unwrap(),
            v6
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        let failed = cache
            .resolve(async { Err(io::Error::other("expired")) })
            .await;
        assert_eq!(failed.unwrap_err().to_string(), "expired");
        let next = "2001:db8::8".parse::<IpAddr>().unwrap();
        assert_eq!(cache.resolve(async { Ok((next, 0)) }).await.unwrap(), next);
        assert_eq!(cache.resolve(async { Ok((v6, 5)) }).await.unwrap(), v6);
    }

    #[tokio::test(start_paused = true)]
    async fn requests_share_a_pending_lookup() {
        let cache = Address::default();
        let ip = "192.0.2.4".parse::<IpAddr>().unwrap();
        let first = cache.resolve(async {
            sleep(STAGGER).await;
            Ok((ip, 30))
        });
        let second = cache.resolve(async { panic!("duplicate lookup") });
        let (a, b) = tokio::join!(biased; first,second);
        assert_eq!(a.unwrap(), ip);
        assert_eq!(b.unwrap(), ip);
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_success_keeps_the_second_leg_cold() {
        let unused = async { panic!("unexpected second dial") };
        assert_eq!(staggered(async { Ok(6) }, unused).await.unwrap(), 6);
    }

    #[tokio::test(start_paused = true)]
    async fn missing_aaaa_starts_ipv4_without_a_timer() {
        let started = Instant::now();
        let absent = async { Err(io::Error::from(io::ErrorKind::NotFound)) };
        assert_eq!(staggered(absent, async { Ok(4) }).await.unwrap(), 4);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn hung_leg_is_cancelled_after_the_peer_wins() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let stalled = async move {
            rx.await.unwrap();
            Ok(6)
        };
        let started = Instant::now();
        assert_eq!(staggered(stalled, async { Ok(4) }).await.unwrap(), 4);
        assert_eq!(started.elapsed(), STAGGER);
        assert!(tx.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn early_ipv4_failure_does_not_abort_the_ipv6_handshake() {
        let slow = async {
            sleep(STAGGER * 2).await;
            Ok(6)
        };
        assert_eq!(
            staggered(slow, async { Err(io::Error::other("v4 refused")) })
                .await
                .unwrap(),
            6
        );
    }

    #[tokio::test(start_paused = true)]
    async fn missing_v4_does_not_erase_a_v6_node_refusal() {
        let refused = io::Error::new(
            io::ErrorKind::ConnectionRefused,
            ConnectFailure::Proxy(io::Error::from_raw_os_error(10061)),
        );
        let error = staggered(async { Err::<(), _>(refused) }, async {
            Err(io::ErrorKind::NotFound.into())
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        let Some(ConnectFailure::Proxy(source)) = ConnectFailure::get(&error) else {
            panic!("lost proxy peer");
        };
        assert_eq!(source.raw_os_error(), Some(10061));
    }

    #[tokio::test(start_paused = true)]
    async fn both_errors_are_reported() {
        let v6 = async {
            sleep(STAGGER * 2).await;
            Err::<(), _>(io::Error::other("v6 tls"))
        };
        let v4 = async { Err(io::Error::other("v4 reset")) };
        let error = staggered(v6, v4).await.unwrap_err().to_string();
        assert!(error.contains("v6 tls") && error.contains("v4 reset"));
    }

    struct ExpectedPeer(TargetAddr, bool);

    impl OutboundDialer for ExpectedPeer {
        fn is_physical_connector(&self) -> bool {
            self.1
        }
        fn dial_tcp<'a>(&'a self, peer: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
            assert_eq!(peer, &self.0);
            Box::pin(async { Err(io::Error::other("expected peer")) })
        }
    }

    #[tokio::test]
    async fn inner_hop_ip_and_early_data_keep_the_original_peer() {
        let domain = TargetAddr::domain("server.invalid", 8443);
        let ip = TargetAddr::Ip("192.0.2.1:8443".parse().unwrap());
        let ws = VlessNetwork::Ws(WsConfig::default());
        let early = VlessNetwork::WsEarlyData(WsConfig::default(), http::HeaderMap::new());
        for (peer, physical, net) in [
            (domain.clone(), false, ws.clone()),
            (ip, true, ws),
            (domain, true, early),
        ] {
            let tr = ProxyTransport::new(
                peer.clone(),
                std::sync::Arc::new(ExpectedPeer(peer, physical)),
                VlessSecurity::Tls(TlsConfig::default()),
                net,
            );
            let Err(error) = tr.open(b"once", None).await else {
                panic!("test peer cannot connect")
            };
            assert_eq!(error.to_string(), "expected peer");
        }
    }
}
