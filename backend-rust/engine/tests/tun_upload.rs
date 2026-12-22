//! Drive the actual TUN dispatcher with a memory peer. A slow receiver can fill
//! the bridge and the 256 KiB TCP window, exercising scaling near a zero window.
//! No platform VPN, external proxy or network access is required.

use smartvpn_engine::{
    dialer::BoxFuture,
    tun::{FlowHandler, IpDevice, MemoryTun, TunDevice, TunStack, TunnelHealth, UdpReplies},
};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    socket::tcp,
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpCidr, Ipv4Packet, TcpPacket},
};
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    sync::mpsc,
    time::{sleep, timeout},
};
struct Sink {
    goal: usize,
    done: mpsc::Sender<usize>,
    slow: bool,
    reset: bool,
}
impl FlowHandler for Sink {
    fn tcp(
        &self,
        _: SocketAddr,
        _: SocketAddr,
        mut stream: DuplexStream,
    ) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            let mut i = 0;
            let mut b = vec![0u8; 32768];
            while i < self.goal {
                if self.slow && (i % 131072) < 32768 {
                    sleep(Duration::from_millis(if i == 0 { 190 } else { 6 })).await;
                }
                let n = stream.read(&mut b).await?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                if b[..n]
                    .iter()
                    .enumerate()
                    .any(|(j, &x)| x != ((i + j) % 251) as u8)
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                i += n;
            }
            let _ = self.done.send(i).await;
            if self.reset {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            std::future::pending().await
        })
    }
    fn udp(
        &self,
        _: SocketAddr,
        _: SocketAddr,
        _: mpsc::Receiver<Vec<u8>>,
        _: UdpReplies,
    ) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(std::future::pending())
    }
}
async fn upload(goal: usize, slow: bool, reset: bool) -> io::Result<()> {
    let start = Instant::now();
    let (server, mut client) = MemoryTun::pair(1024);
    let (tx, mut rx) = mpsc::channel(1);
    let health = TunnelHealth::default();
    let mut task = tokio::spawn(
        TunStack::with_handler(Arc::new(Sink {
            goal,
            done: tx,
            slow,
            reset,
        }))
        .with_health(health.clone())
        .run(server),
    );
    let mut dev = IpDevice::default();
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut dev,
        SmolInstant::ZERO,
    );
    iface.update_ip_addrs(|a| a.push("198.18.0.1/0".parse::<IpCidr>().unwrap()).unwrap());
    let mut sockets = SocketSet::new(vec![]);
    let buf = || tcp::SocketBuffer::new(vec![0; 512 * 1024]);
    let mut s = tcp::Socket::new(buf(), buf());
    let remote = "198.18.0.2:443".parse::<SocketAddr>().unwrap();
    s.connect(iface.context(), remote, 40962).unwrap();
    s.set_nagle_enabled(false);
    let handle = sockets.add(s);
    let mut n = 0;
    let data = (0..goal).map(|k| (k % 251) as u8).collect::<Vec<_>>();
    let mut zero = 0;
    let mut recv_bytes = 0;
    let run = async {
        loop {
            let t = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            if n < goal && sock.can_send() {
                n += sock.send_slice(&data[n..]).unwrap()
            }
            iface.poll(t, &mut dev, &mut sockets);
            for _ in 0..64 {
                if iface.poll_egress(t, &mut dev, &mut sockets) == smoltcp::iface::PollResult::None
                {
                    break;
                }
            }
            let pending = dev.transmitted.len();
            while let Some(p) = dev.transmitted.pop_front() {
                client.send_packet(&p).await?;
            }
            if let Ok(count) = rx.try_recv() {
                recv_bytes = count;
                break;
            }
            if let Ok(p) = timeout(
                Duration::from_millis(if pending > 0 { 1 } else { 3 }),
                client.recv_packet(),
            )
            .await
            {
                let p = p?;
                let ip = Ipv4Packet::new_checked(p.as_slice()).unwrap();
                if TcpPacket::new_checked(ip.payload()).unwrap().window_len() == 0 {
                    zero += 1
                }
                dev.received.push_back(p);
            }
        }
        sleep(Duration::from_millis(120)).await;
        Ok::<_, io::Error>(())
    };
    let result = timeout(Duration::from_secs(45), run).await;
    if !matches!(result, Ok(Ok(()))) || task.is_finished() {
        println!("client result={result:?}, bytes submitted={n}, goal={goal} slow={slow} reset={reset} zero_window={zero} task_finished={}",task.is_finished());
        if let Ok(status) = timeout(Duration::from_millis(300), &mut task).await {
            println!("TUN worker ended: {status:?}");
        } else {
            task.abort();
        }
        return Err(io::Error::other("did not complete"));
    }
    println!("goal={goal} received={recv_bytes} elapsed={:?} slow={slow} simulated_reset={reset} zero_window={zero} tun_alive={}",start.elapsed(),!task.is_finished());
    assert_eq!(recv_bytes, goal);
    assert!(!task.is_finished());
    assert_eq!(
        health.report()["isolatedFlows"],
        0,
        "a TCP flow crashed during upload"
    );
    task.abort();
    let _ = task.await;
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sustained_upload_survives_backpressure_and_remote_resets() -> io::Result<()> {
    let rounds = std::env::var("SMARTVPN_UPLOAD_REPETITIONS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let mut failures = 0;
    for (goal, slow, reset) in [
        (524_288, false, true),
        (25_755_000, false, false),
        (23_030_000, true, false),
        (10_665_603, true, true),
    ] {
        let mut failed = 0;
        for _ in 0..rounds {
            if upload(goal, slow, reset).await.is_err() {
                failed += 1;
            }
        }
        println!("SUMMARY {goal} slow={slow} reset={reset} rounds={rounds} failed={failed}");
        failures += failed;
    }
    assert_eq!(failures, 0);
    Ok(())
}
