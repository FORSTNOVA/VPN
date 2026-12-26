//! Independent handshake only. No browser packet, cookie or request is ever replayed.
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, Runtime, UdpPoller,
};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};

/// Quinn's endpoint counters don't distinguish silence from a partial handshake.
#[derive(Debug)]
struct Observed {
    socket: Arc<dyn AsyncUdpSocket>,
    peer: SocketAddr,
    received: AtomicBool,
}

impl AsyncUdpSocket for Observed {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }
    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        self.socket.try_send(tx)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let result = self.socket.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(n)) = &result {
            if meta[..*n].iter().any(|m| m.addr == self.peer) {
                self.received.store(true, Ordering::Relaxed);
            }
        }
        result
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Failure {
    NoReply,
    TimedOut,
    NameMismatch,
    Expired,
    Other,
}

pub(crate) fn classify(error: &io::Error) -> Failure {
    // Quinn exposes the TLS alert and a textual rustls reason, not a typed CertificateError.
    let Some(quinn::ConnectionError::TransportError(alert)) = error
        .get_ref()
        .and_then(|err| err.downcast_ref::<quinn::ConnectionError>())
    else {
        return Failure::Other;
    };
    if alert.reason.contains("certificate not valid for name") {
        Failure::NameMismatch
    } else if alert.reason.contains("certificate expired") {
        Failure::Expired
    } else {
        Failure::Other
    }
}

fn endpoint(peer: SocketAddr) -> io::Result<(quinn::Endpoint, Arc<Observed>)> {
    let runtime = Arc::new(quinn::TokioRuntime);
    let socket = crate::dialer::direct_udp_socket(peer.ip())?;
    let observed = Arc::new(Observed {
        socket: runtime.wrap_udp_socket(socket)?,
        peer,
        received: AtomicBool::new(false),
    });
    let ep = quinn::Endpoint::new_with_abstract_socket(
        Default::default(),
        None,
        observed.clone(),
        runtime,
    )?;
    Ok((ep, observed))
}

pub(super) async fn check(name: &str, peer: SocketAddr) -> Result<(), Failure> {
    let (endpoint, observed) = endpoint(peer).map_err(|e| {
        eprintln!("direct h3 probe socket on port {}: {e}", peer.port());
        Failure::Other
    })?;
    let check = crate::protocol::capabilities::verify_h3(&endpoint, peer, name);
    match tokio::time::timeout(Duration::from_millis(1600), check).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            let reason = classify(&e);
            if reason == Failure::Other {
                eprintln!("direct h3 probe on port {}: {e}", peer.port());
            }
            Err(reason)
        }
        Err(_) if observed.received.load(Ordering::Relaxed) => Err(Failure::TimedOut),
        Err(_) => Err(Failure::NoReply),
    }
}
