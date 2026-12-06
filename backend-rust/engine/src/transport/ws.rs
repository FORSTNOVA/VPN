//! WebSocket transport wrapper over any `BoxedStream`.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{client::IntoClientRequest, Message},
    WebSocketStream,
};

#[path = "../../../../shared/ws_upgrade.rs"]
mod ws_upgrade;

use crate::dialer::BoxedStream;

#[derive(Clone, Debug)]
pub struct WsConfig {
    pub path: String,
    pub host: Option<String>,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            path: "/".to_string(),
            host: None,
        }
    }
}

/// Upgrades a connected stream to a WebSocket binary stream.
pub async fn connect_ws(
    stream: BoxedStream,
    server_host: &str,
    cfg: &WsConfig,
) -> io::Result<BoxedStream> {
    connect_ws_headers(stream, server_host, cfg, &http::HeaderMap::new()).await
}

pub(crate) async fn connect_ws_headers(
    stream: BoxedStream,
    server_host: &str,
    cfg: &WsConfig,
    headers: &http::HeaderMap,
) -> io::Result<BoxedStream> {
    let req = upgrade_request(server_host, cfg, headers)?;
    let (ws, _) = client_async_with_config(req, stream, None)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e))?;
    Ok(Box::new(WsByteStream {
        inner: ws,
        read_buf: Vec::new(),
        read_pos: 0,
        eof: false,
    }) as BoxedStream)
}

fn upgrade_request(
    server_host: &str,
    cfg: &WsConfig,
    headers: &http::HeaderMap,
) -> io::Result<http::Request<()>> {
    let host_header = cfg
        .host
        .as_deref()
        .filter(|h| !h.is_empty())
        .unwrap_or(server_host);
    let path = if cfg.path.starts_with('/') {
        cfg.path.as_str()
    } else {
        "/"
    };
    let uri = format!("ws://{host_header}{path}");
    let mut req = uri
        .into_client_request()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    req.headers_mut().insert(
        "Host",
        host_header
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
    );

    req.headers_mut().extend(headers.clone());
    Ok(req)
}

pub(crate) async fn connect_ws_early(
    stream: BoxedStream,
    host: &str,
    cfg: &WsConfig,
    headers: &http::HeaderMap,
    preface: &[u8],
) -> io::Result<BoxedStream> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use hyper_util::rt::TokioIo;
    use tokio_tungstenite::tungstenite::{handshake::derive_accept_key, protocol::Role};

    let mut req = upgrade_request(host, cfg, headers)?;
    let key = derive_accept_key(req.headers()["Sec-WebSocket-Key"].as_bytes());
    let protocol =
        http::HeaderValue::try_from(URL_SAFE_NO_PAD.encode(preface)).map_err(io::Error::other)?;
    req.headers_mut()
        .insert("Sec-WebSocket-Protocol", protocol.clone());
    *req.uri_mut() = req
        .uri()
        .path_and_query()
        .expect("upgrade path")
        .as_str()
        .parse()
        .map_err(io::Error::other)?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    let request = async {
        let response = sender
            .send_request(req.map(|_| http_body_util::Empty::<bytes::Bytes>::new()))
            .await
            .map_err(io::Error::other)?;
        ws_upgrade::validate(&response, Some(&key), Some(&protocol))?;
        hyper::upgrade::on(response).await.map_err(io::Error::other)
    };
    let (_, upgraded) = tokio::try_join!(
        async { conn.with_upgrades().await.map_err(io::Error::other) },
        request
    )?;
    let stream: BoxedStream = Box::new(TokioIo::new(upgraded));
    let ws = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    Ok(Box::new(WsByteStream {
        inner: ws,
        read_buf: Vec::new(),
        read_pos: 0,
        eof: false,
    }))
}

struct WsByteStream {
    inner: WebSocketStream<BoxedStream>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
}

#[cfg(test)]
mod early_data_tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

    #[tokio::test]
    async fn early_data_round_trip_without_subprotocol_echo() {
        let (client, peer) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut ws =
                tokio_tungstenite::accept_hdr_async(peer, |req: &Request, resp: Response| {
                    assert_eq!(req.uri().path(), "/video");
                    assert_eq!(req.headers()["Host"], "example.org");
                    assert_eq!(
                        URL_SAFE_NO_PAD
                            .decode(req.headers()["Sec-WebSocket-Protocol"].as_bytes())
                            .unwrap(),
                        b"preface"
                    );
                    Ok(resp)
                })
                .await
                .unwrap();
            ws.send(Message::Binary(b"first".as_slice().into()))
                .await
                .unwrap();
            assert_eq!(
                ws.next().await.unwrap().unwrap().into_data().as_ref(),
                b"next"
            );
        });
        let cfg = WsConfig {
            path: "/video".into(),
            host: Some("example.org".into()),
        };
        let mut ws = connect_ws_early(
            Box::new(client),
            "127.0.0.1",
            &cfg,
            &http::HeaderMap::new(),
            b"preface",
        )
        .await
        .unwrap();
        let mut first = [0; 5];
        ws.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"first");
        ws.write_all(b"next").await.unwrap();
        ws.flush().await.unwrap();
        server.await.unwrap();
    }
}

impl AsyncRead for WsByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_pos < self.read_buf.len() {
                let avail = &self.read_buf[self.read_pos..];
                let n = avail.len().min(out.remaining());
                out.put_slice(&avail[..n]);
                self.read_pos += n;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.inner.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    self.read_buf = data.to_vec();
                    self.read_pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    self.read_buf = text.as_bytes().to_vec();
                    self.read_pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Ping(_))))
                | Poll::Ready(Some(Ok(Message::Pong(_))))
                | Poll::Ready(Some(Ok(Message::Frame(_)))) => {}
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, e)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for WsByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_ready_unpin(cx) {
            Poll::Ready(Ok(())) => {
                let data = bytes::Bytes::copy_from_slice(buf);
                self.inner
                    .start_send_unpin(Message::Binary(data))
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner
            .poll_flush_unpin(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner
            .poll_close_unpin(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }
}
