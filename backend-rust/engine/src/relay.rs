use std::{
    cell::RefCell,
    io,
    ops::Range,
    pin::Pin,
    task::{ready, Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{
    copy_buf, split, AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf,
};

const BULK_BUFFER: usize = 64 * 1024;

thread_local! {
    // A full-duplex transfer can have both directions in flight. Keep only
    // one pair per worker, independent of how many sockets have been active.
    static SPARES: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// A read owns its block until all bytes are consumed. Pending reads return
/// the block immediately, so an idle connection never pins a 64 KiB allocation.
#[derive(Default)]
pub(crate) struct ReadBlock {
    pub(crate) bytes: Vec<u8>,
}

impl ReadBlock {
    pub(crate) fn acquire() -> Self {
        let bytes = match SPARES.with_borrow_mut(Vec::pop) {
            Some(block) => block,
            None => vec![0; BULK_BUFFER],
        };
        Self { bytes }
    }

    pub(crate) async fn recv_udp(socket: &tokio::net::UdpSocket) -> io::Result<(Self, usize)> {
        std::future::poll_fn(|cx| {
            let mut block = Self::acquire();
            let mut buf = ReadBuf::new(&mut block.bytes);
            ready!(socket.poll_recv(cx, &mut buf))?;
            let len = buf.filled().len();
            Poll::Ready(Ok((block, len)))
        })
        .await
    }
}

impl Drop for ReadBlock {
    fn drop(&mut self) {
        if !self.bytes.is_empty() {
            SPARES.with_borrow_mut(|pool| {
                if pool.len() < 2 {
                    pool.push(std::mem::take(&mut self.bytes));
                }
            });
        }
    }
}

pub(crate) struct RelayReader<R> {
    inner: R,
    buffer: ReadBlock,
    unread: Range<usize>,
    limit: usize,
}

impl<R: AsyncRead + Unpin> RelayReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            buffer: ReadBlock::default(),
            unread: 0..0,
            limit: BULK_BUFFER,
        }
    }

    // The TUN bridge must never read ahead of its current TCP send window.
    pub(crate) async fn fill_up_to(&mut self, limit: usize) -> io::Result<&[u8]> {
        self.limit = limit;
        let data = self.fill_buf().await?;
        Ok(&data[..data.len().min(limit)])
    }
}

impl<R: AsyncRead + Unpin> AsyncBufRead for RelayReader<R> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        if this.unread.is_empty() {
            let mut buffer = ReadBlock::acquire();
            let mut buf = ReadBuf::new(&mut buffer.bytes[..this.limit]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(Ok(&[]));
            }
            this.unread = 0..buf.filled().len();
            this.buffer = buffer;
        }
        Poll::Ready(Ok(&this.buffer.bytes[this.unread.clone()]))
    }

    fn consume(self: Pin<&mut Self>, amount: usize) {
        let this = self.get_mut();
        assert!(amount <= this.unread.len());
        this.unread.start += amount;
        if this.unread.is_empty() {
            this.buffer = ReadBlock::default();
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for RelayReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.unread.is_empty() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let data = &self.buffer.bytes[self.unread.clone()];
        let n = data.len().min(buf.remaining());
        buf.put_slice(&data[..n]);
        self.consume(n);
        Poll::Ready(Ok(()))
    }
}

async fn transfer<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: R,
    mut writer: W,
) -> io::Result<()> {
    copy_buf(&mut RelayReader::new(reader), &mut writer).await?;
    writer.shutdown().await
}

async fn relay<C: AsyncRead + AsyncWrite + Unpin, U: AsyncRead + AsyncWrite + Unpin>(
    client: &mut C,
    upstream: &mut U,
) -> io::Result<()> {
    let (client_rx, client_tx) = split(client);
    let (upstream_rx, upstream_tx) = split(upstream);
    tokio::try_join!(
        transfer(client_rx, upstream_tx),
        transfer(upstream_rx, client_tx)
    )?;
    Ok(())
}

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
        return relay(client, up).await;
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let (mut upstream, mut client) = (
        Timed::new(up, "upstream", id),
        Timed::new(client, "client", id),
    );
    relay(&mut client, &mut upstream).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, BufStream};
    use tokio::time::timeout;

    #[test]
    fn worker_reuses_a_bounded_pair_of_full_duplex_blocks() {
        let first = ReadBlock::acquire();
        let second = ReadBlock::acquire();
        let third = ReadBlock::acquire();
        let a = first.bytes.as_ptr();
        let b = second.bytes.as_ptr();
        assert_ne!(a, b);
        drop(first);
        drop(second);
        drop(third);
        assert_eq!(SPARES.with_borrow(Vec::len), 2);
        let rx = ReadBlock::acquire();
        let tx = ReadBlock::acquire();
        assert_eq!(rx.bytes.as_ptr(), b);
        assert_eq!(tx.bytes.as_ptr(), a);
        assert_eq!(SPARES.with_borrow(Vec::len), 0);
    }

    #[tokio::test]
    async fn partial_writes_keep_exclusive_bytes_and_idle_reads_release_storage() {
        let (mut sender, input) = duplex(1024);
        let mut reader = RelayReader::new(input);
        assert!(futures_util::poll!(std::pin::pin!(reader.fill_buf())).is_pending());
        assert_eq!(reader.buffer.bytes.capacity(), 0);
        sender.write_all(b"abcdef").await.unwrap();
        assert_eq!(reader.fill_up_to(4).await.unwrap(), b"abcd");
        reader.consume(2);
        let mut other = RelayReader::new(&b"XYZ"[..]);
        assert_eq!(other.fill_buf().await.unwrap(), b"XYZ");
        other.consume(3);
        assert_eq!(reader.fill_buf().await.unwrap(), b"cd");
        reader.consume(2);
        assert_eq!(reader.buffer.bytes.capacity(), 0);
        assert_eq!(reader.fill_buf().await.unwrap(), b"ef");
        reader.consume(2);
        assert!(futures_util::poll!(std::pin::pin!(reader.fill_buf())).is_pending());
        assert_eq!(reader.buffer.bytes.capacity(), 0);
    }

    #[tokio::test]
    async fn chunk_boundaries_preserve_data_and_half_close() {
        for n in [
            BULK_BUFFER - 1,
            BULK_BUFFER,
            BULK_BUFFER + 1,
            3 * BULK_BUFFER,
        ] {
            let payload = (0..n).map(|v| (v % 251) as u8).collect::<Vec<_>>();
            let (mut user, mut local) = duplex(997);
            let (mut remote, mut peer) = duplex(571);
            let exchange = async {
                let request = async {
                    user.write_all(&payload).await.unwrap();
                    user.shutdown().await.unwrap();
                    let mut response = Vec::new();
                    user.read_to_end(&mut response).await.unwrap();
                    assert_eq!(response, payload);
                };
                let response = async {
                    let mut received = Vec::new();
                    peer.read_to_end(&mut received).await.unwrap();
                    assert_eq!(received, payload);
                    peer.write_all(&received).await.unwrap();
                    peer.shutdown().await.unwrap();
                };
                let (result, (), ()) =
                    tokio::join!(copy(&mut local, &mut remote), request, response);
                result.unwrap();
            };
            timeout(Duration::from_secs(5), exchange).await.unwrap();
        }
    }

    #[tokio::test]
    async fn idle_reader_flushes_buffered_writes_in_both_directions() {
        let (mut user, local) = duplex(512);
        let (remote, mut peer) = duplex(512);
        let mut local = BufStream::new(local);
        let mut remote = BufStream::new(remote);
        let exchange = async {
            let request = async {
                user.write_u8(1).await.unwrap();
                assert_eq!(user.read_u8().await.unwrap(), 2);
                user.shutdown().await.unwrap();
            };
            let response = async {
                assert_eq!(peer.read_u8().await.unwrap(), 1);
                peer.write_u8(2).await.unwrap();
                // Do not signal EOF until the client has received the reply.
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
                peer.shutdown().await.unwrap();
            };
            let (result, (), ()) = tokio::join!(copy(&mut local, &mut remote), request, response);
            result.unwrap();
        };
        timeout(Duration::from_secs(3), exchange).await.unwrap();
    }
}
