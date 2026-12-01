use crate::dialer::{BoxFuture, BoxedStream, OutboundDialer, OutboundUdpDialer, TargetAddr};
use smartvpn_sing_mux::{SessionPool, HOST, PORT};
use std::{io, sync::Arc};

pub struct Mux {
    outbound: Arc<dyn OutboundDialer>,
    pool: SessionPool,
}
impl Mux {
    pub fn new(outbound: Arc<dyn OutboundDialer>) -> Self {
        Self {
            outbound,
            pool: SessionPool::default(),
        }
    }
}
impl OutboundDialer for Mux {
    fn trace_handshake(&self) -> BoxFuture<'_, io::Result<crate::hop_trace::Sample>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        Box::pin(async move {
            let start = tokio::time::Instant::now();
            let mut stream = self.outbound.dial_tcp(&TargetAddr::Domain(HOST.into(), PORT)).await?;
            stream.write_all(&[0, 1]).await?;
            // Yamux v0 PING/SYN, stream 0. The ACK must echo the nonce.
            let nonce = rand::random::<u32>().to_be_bytes();
            let mut frame = [0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            frame[8..].copy_from_slice(&nonce);
            stream.write_all(&frame).await?;
            stream.flush().await?;
            loop {
                let mut reply = [0; 12];
                stream.read_exact(&mut reply).await.map_err(|e| io::Error::new(e.kind(),format!("等待 sing-mux/Yamux PING 应答：{e}")))?;
                if reply[..8] == [0,2,0,2,0,0,0,0] && reply[8..] == nonce {
                    return Ok(crate::hop_trace::sample(start, "sing-mux/Yamux PING 应答"));
                }
                if reply[..8] != [0,2,0,1,0,0,0,0] {
                    return Err(io::Error::other("无效的 Yamux PING 应答"));
                }
                reply[3] = 2;
                stream.write_all(&reply).await?;
                stream.flush().await?;
            }
        })
    }
    fn udp(&self) -> Option<&dyn OutboundUdpDialer> {
        self.outbound.udp()
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let mut header = vec![0, 0];
            target.write_socks_addr(&mut header)?;
            let server = TargetAddr::Domain(HOST.into(), PORT);
            let stream = self
                .pool
                .open(header, self.outbound.dial_tcp(&server))
                .await?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}
