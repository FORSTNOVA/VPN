use super::quic_relay;
use crate::{
    dialer::{OutboundDialer, OutboundUdpDialer, TargetAddr},
    transport::tls::{client_config, connect_tls, TlsConfig},
};
use serde_json::{json, Value};
use std::{
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};
use tokio::time::{timeout, Instant};

async fn sample(test: impl Future<Output = io::Result<()>>) -> Value {
    let start = Instant::now();
    match timeout(Duration::from_secs(12), test).await {
        Ok(Ok(())) => json!({"status":"passed", "ms":start.elapsed().as_millis()}),
        Ok(Err(e)) => json!({"status":"failed", "error":e.to_string()}),
        Err(_) => json!({"status":"failed", "error":"12 秒内未收到有效响应"}),
    }
}

async fn ntp(node: &dyn OutboundUdpDialer) -> io::Result<()> {
    let udp = node.dial_udp().await?;
    let peer = SocketAddr::from(([162, 159, 200, 1], 123));
    let mut request = [0u8; 48];
    request[0] = 0x23;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let seconds = (now.as_secs() + 2_208_988_800) as u32;
    let fraction = ((u64::from(now.subsec_nanos()) << 32) / 1_000_000_000) as u32;
    request[40..44].copy_from_slice(&seconds.to_be_bytes());
    request[44..].copy_from_slice(
        &((fraction & 0xffff0000) | u32::from(rand::random::<u16>())).to_be_bytes(),
    );
    udp.send_to(&request, &TargetAddr::Ip(peer)).await?;
    let mut reply = [0; 512];
    let (n, _) = udp.recv_from(&mut reply).await?;
    if n < 48
        || reply[0] & 7 != 4
        || !(1..=15).contains(&reply[1])
        || reply[24..32] != request[40..]
        || reply[40..48] == [0; 8]
    {
        return Err(io::Error::other("NTP 应答未通过校验"));
    }
    Ok(())
}

async fn quic(node: &dyn OutboundDialer) -> io::Result<()> {
    let target = TargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 443)));
    quic_to(node, target, "cloudflare-dns.com", None).await
}

async fn quic_to(
    node: &dyn OutboundDialer,
    target: TargetAddr,
    name: &str,
    exchange: Option<Arc<quic_relay::FirstExchange>>,
) -> io::Result<()> {
    // Quinn writes only to loopback. The relay sends every public datagram via this node.
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_nonblocking(true)?;
    let (peer, pump) =
        quic_relay::prepare_relay(node, target, socket.local_addr()?, exchange).await?;
    let endpoint = quinn::Endpoint::new(
        Default::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    tokio::select! {
        result = verify_h3(&endpoint, peer, name) => result,
        result = pump => {
            result?;
            Err(io::Error::new(io::ErrorKind::UnexpectedEof,"QUIC probe relay closed"))
        }
    }
}

/// Independent check on the selected outbound. The request has no application data.
pub(crate) async fn path_h3(
    node: &dyn OutboundDialer,
    name: &str,
) -> Result<(), crate::family::Failure> {
    use crate::family::{classify, Failure};
    use futures_util::FutureExt;
    let first = Arc::new(quic_relay::FirstExchange::default());
    let target = TargetAddr::domain(name, 443);
    let check = quic_to(node, target, name, Some(first.clone()));
    match timeout(Duration::from_secs(5), check).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            let failure = classify(&e);
            if failure == Failure::Other {
                eprintln!("proxy h3 probe failed: {e}");
            }
            Err(failure)
        }
        Err(_) if first.replied.load(std::sync::atomic::Ordering::Acquire) => {
            Err(Failure::TimedOut)
        }
        Err(_) if first.sent.notified().now_or_never().is_some() => Err(Failure::NoReply),
        Err(_) => {
            eprintln!("proxy h3 probe timed out before the first UDP send");
            Err(Failure::Other)
        }
    }
}

pub(crate) async fn verify_h3(
    endpoint: &quinn::Endpoint,
    peer: SocketAddr,
    name: &str,
) -> io::Result<()> {
    let tls = client_config(&TlsConfig {
        alpn: vec![b"h3".to_vec()],
        ..Default::default()
    });
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    let cfg = quinn::ClientConfig::new(Arc::new(crypto));
    let connection = endpoint
        .connect_with(cfg, peer, name)
        .map_err(io::Error::other)?
        .await
        .map_err(io::Error::other)?;
    let negotiated = connection
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    if negotiated.and_then(|d| d.protocol).as_deref() != Some(b"h3") {
        return Err(io::Error::other("QUIC 握手未协商 h3"));
    }
    connection.close(0u32.into(), b"");
    Ok(())
}

async fn ipv6(node: &dyn OutboundDialer) -> io::Result<()> {
    let addr = std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
    let stream = node
        .dial_tcp(&TargetAddr::Ip(SocketAddr::from((addr, 443))))
        .await?;
    connect_tls(stream, "one.one.one.one", &TlsConfig::default()).await?;
    Ok(())
}

pub async fn measure(node: &dyn OutboundDialer) -> Value {
    let udp_tests = async {
        let Some(udp) = node.udp() else {
            let unavailable = json!({"status":"unsupported","error":"当前节点协议未提供 UDP 转发"});
            return (unavailable.clone(), unavailable);
        };
        tokio::join!(sample(ntp(udp)), sample(quic(node)))
    };
    let ((udp, quic), ipv6) = tokio::join!(udp_tests, sample(ipv6(node)));
    json!({"udp":udp,"quic":quic,"ipv6":ipv6})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::{BoxFuture, BoxedStream};

    struct TcpOnly;
    impl OutboundDialer for TcpOnly {
        fn dial_tcp<'a>(
            &'a self,
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<BoxedStream>> {
            assert!(matches!(target, TargetAddr::Ip(SocketAddr::V6(_))));
            Box::pin(async { Err(io::Error::other("IPv6 fixture unreachable")) })
        }
    }

    #[tokio::test]
    async fn missing_udp_does_not_skip_ipv6_or_attempt_direct_network() {
        let report = measure(&TcpOnly).await;
        assert_eq!(report["udp"]["status"], "unsupported");
        assert_eq!(report["quic"]["status"], "unsupported");
        assert_eq!(report["ipv6"]["status"], "failed");
        assert_eq!(report["ipv6"]["error"], "IPv6 fixture unreachable");
    }
}
