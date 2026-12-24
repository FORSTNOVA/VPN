use crate::dialer::{OutboundDialer, TargetAddr};
use std::{
    future::Future,
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

/// Only the first datagram in each direction participates in setup timing.
#[derive(Default)]
pub(super) struct FirstExchange {
    pub sent: tokio::sync::Notify,
    pub replied: AtomicBool,
}

pub(super) struct Relay(tokio::task::JoinHandle<()>);
impl Relay {
    pub(super) fn spawn(pump: impl Future<Output = io::Result<()>> + Send + 'static) -> Self {
        Self(tokio::spawn(async move {
            if let Err(e) = pump.await {
                eprintln!("QUIC chained UDP relay ended: {e}");
            }
        }))
    }

    pub(super) fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn open_relay(
    upstream: &dyn OutboundDialer,
    remote: TargetAddr,
    client: SocketAddr,
) -> io::Result<(SocketAddr, Relay)> {
    let (peer, pump) = prepare_relay(upstream, remote, client, None).await?;
    Ok((peer, Relay::spawn(pump)))
}

/// Bind the local peer first so a transport can tie its lifetime to the pump
/// before the first upstream datagram is sent.
pub(super) async fn prepare_relay(
    upstream: &dyn OutboundDialer,
    remote: TargetAddr,
    client: SocketAddr,
    first: Option<Arc<FirstExchange>>,
) -> io::Result<(
    SocketAddr,
    impl Future<Output = io::Result<()>> + Send + 'static,
)> {
    let packets = upstream
        .udp()
        .expect("validated QUIC underlay")
        .dial_udp()
        .await?;
    let relay = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    relay.connect(client).await?;
    let peer = relay.local_addr()?;
    let pump = async move {
        let mut inbound = Vec::new();
        let mut sent = first.clone();
        let mut received = first;
        let forward = async {
            loop {
                let (outbound, n) = crate::relay::ReadBlock::recv_udp(&relay).await?;
                packets.send_to(&outbound.bytes[..n], &remote).await?;
                if let Some(first) = sent.take() {
                    first.sent.notify_one();
                }
            }
        };
        let reverse = async {
            loop {
                let (n, _) = packets
                    .recv_into(crate::dialer::UdpBuffer::packet(&mut inbound))
                    .await?;
                if let Some(first) = received.take() {
                    first.replied.store(true, Ordering::Release);
                }
                relay.send(&inbound[..n]).await?;
            }
        };
        tokio::select! { r = forward => r, r = reverse => r }
    };
    Ok((peer, pump))
}
