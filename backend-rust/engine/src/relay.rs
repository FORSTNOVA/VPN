use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const BUFFER_SIZE: usize = 64 * 1024;

#[derive(Default)]
struct Wait {
    since: Option<Instant>,
    sum: Duration,
    max: Duration,
    bytes: u64,
}
impl Wait {
    fn update(&mut self, ready: bool, n: usize) {
        if ready {
            if let Some(at) = self.since.take() {
                let elapsed = at.elapsed();
                self.sum += elapsed;
                self.max = self.max.max(elapsed);
            }
            self.bytes += n as u64;
        } else if self.since.is_none() {
            self.since = Some(Instant::now());
        }
    }
}
struct Timed<S> {
    stream: S,
    read: Wait,
    write: Wait,
    label: &'static str,
    id: u64,
}
impl<S> Timed<S> {
    fn new(stream: S, label: &'static str, id: u64) -> Self {
        Self {
            stream,
            label,
            id,
            read: Wait::default(),
            write: Wait::default(),
        }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for Timed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        let previous = self.read.bytes;
        self.read
            .update(result.is_ready(), buf.filled().len() - before);
        if self.label == "upstream" && self.read.bytes / 131072 > previous / 131072 {
            eprintln!(
                "relay_progress flow={} bytes={} upstream_wait_ms={} upstream_max_ms={}",
                self.id,
                self.read.bytes,
                self.read.sum.as_millis(),
                self.read.max.as_millis()
            );
        }
        result
    }
}
impl<S> Drop for Timed<S> {
    fn drop(&mut self) {
        let w = if self.label == "upstream" {
            &self.read
        } else {
            &self.write
        };
        eprintln!(
            "relay_end flow={} side={} bytes={} wait_us={} max_us={} pending_us={}",
            self.id,
            self.label,
            w.bytes,
            w.sum.as_micros(),
            w.max.as_micros(),
            w.since.map(|t| t.elapsed().as_micros()).unwrap_or(0)
        );
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Timed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.write.update(
            result.is_ready(),
            match &result {
                Poll::Ready(Ok(n)) => *n,
                _ => 0,
            },
        );
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
pub(crate) async fn copy<C: AsyncRead + AsyncWrite + Unpin, U: AsyncRead + AsyncWrite + Unpin>(
    client: &mut C,
    up: &mut U,
) -> io::Result<()> {
    if std::env::var_os("SMARTVPN_RELAY_TRACE").is_none() {
        tokio::io::copy_bidirectional_with_sizes(client, up, BUFFER_SIZE, BUFFER_SIZE).await?;
        return Ok(());
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let (mut upstream, mut client) = (
        Timed::new(up, "upstream", id),
        Timed::new(client, "client", id),
    );
    tokio::io::copy_bidirectional_with_sizes(&mut client, &mut upstream, BUFFER_SIZE, BUFFER_SIZE)
        .await
        .map(|_| ())
}
