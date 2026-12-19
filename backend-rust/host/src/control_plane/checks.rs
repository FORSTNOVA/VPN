use super::tasks::Progress;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
/// A clonable fixed-size backing buffer regardless of test quota.
struct Upload {
    remaining: usize,
    stats: Option<Arc<Progress>>,
}
impl Body for Upload {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.remaining == 0 {
            return std::task::Poll::Ready(None);
        }
        static BUFFER: [u8; 32768] = [0; 32768];
        let n = self.remaining.min(BUFFER.len());
        if let Some(stats) = &self.stats {
            stats.check()?;
            stats.add(n as u64);
        }
        self.remaining -= n;
        std::task::Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&BUFFER[..n])))))
    }
    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining as u64)
    }
}
// Ensure a timed-out/cancelled check doesn't leave a detached POST running.
struct RequestGuard(tokio::task::AbortHandle);
impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.0.abort()
    }
}
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use smartvpn_engine::{
    dialer::{BoxedStream, TargetAddr},
    router::{RouteResult, Router},
};
use std::{
    error::Error,
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConfig, RootCertStore},
    TlsConnector,
};

type CheckError = Box<dyn Error + Send + Sync>;

pub(super) async fn request(
    router: &Router,
    url: &str,
    upload: Option<usize>,
    limit: usize,
    capture: bool,
) -> Result<(usize, Vec<u8>), CheckError> {
    request_counted(router, url, upload, limit, capture, &mut 0, None).await
}

async fn request_counted(
    router: &Router,
    url: &str,
    upload: Option<usize>,
    limit: usize,
    capture: bool,
    received: &mut usize,
    stats: Option<&Arc<Progress>>,
) -> Result<(usize, Vec<u8>), CheckError> {
    tokio::time::timeout(Duration::from_secs(90), async {
        let uri: hyper::Uri = url.parse()?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(io::Error::other("expected HTTP or HTTPS URL").into()),
        };
        let host = uri
            .host()
            .ok_or_else(|| io::Error::other("missing target host"))?;
        let target = TargetAddr::domain(host, uri.port_u16().unwrap_or(if tls { 443 } else { 80 }));
        let RouteResult::Connected { stream, .. } = router
            .dial_tcp(([127, 0, 0, 1], 0).into(), &target, None)
            .await
            .map_err(|e| io::Error::other(format!("建立代理连接到 {host}: {e}")))?
        else {
            return Err(io::Error::other("target rejected by routing policy").into());
        };
        let stream: BoxedStream = if tls {
            let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut config = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            Box::new(
                TlsConnector::from(Arc::new(config))
                    .connect(ServerName::try_from(host.to_owned())?, stream)
                    .await
                    .map_err(|e| io::Error::other(format!("{host} TLS 握手: {e}")))?,
            )
        } else {
            stream
        };
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let connection = tokio::spawn(async move {
            if let Err(error) = conn.await {
                eprintln!("route check HTTP connection: {error}");
            }
        });
        let _guard = RequestGuard(connection.abort_handle());
        let req = Request::builder()
            .method(if upload.is_some() { "POST" } else { "GET" })
            .uri(uri.path_and_query().map_or("/", |path| path.as_str()))
            .header("Host", uri.authority().unwrap().as_str())
            .header("User-Agent", "SmartVPN/0.5")
            .header("Accept-Encoding", "identity")
            .body(Upload {
                remaining: upload.unwrap_or_default(),
                stats: stats.cloned(),
            })?;
        let response = sender
            .send_request(req)
            .await
            .map_err(|e| io::Error::other(format!("读取 {host} HTTP 响应头: {e}")))?;
        if !response.status().is_success() {
            return Err(io::Error::other(format!("HTTP {}", response.status())).into());
        }
        let mut body = response.into_body();
        let mut count = 0;
        let mut data = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(chunk) = frame
                .map_err(|e| {
                    io::Error::other(format!("读取 {host} 响应正文（已收到 {count} 字节）: {e}"))
                })?
                .into_data()
            {
                count += chunk.len();
                if upload.is_none() {
                    if let Some(p) = stats {
                        p.add(chunk.len() as u64);
                    }
                }
                if count > limit {
                    return Err(io::Error::other("response exceeds size limit").into());
                }
                *received = count;
                if capture {
                    data.extend_from_slice(&chunk);
                }
            }
        }
        Ok((count, data))
    })
    .await?
}

pub(super) async fn download(router: &Router, mb: usize) -> Result<Value, CheckError> {
    download_observed(router, mb, None).await
}
async fn download_observed(
    router: &Router,
    mb: usize,
    stats: Option<&Arc<Progress>>,
) -> Result<Value, CheckError> {
    if let Some(p) = stats {
        p.begin("下载", mb as u64 * 1_000_000);
    }
    let quota = mb * 500_000;
    let url = format!("https://speed.cloudflare.com/__down?bytes={quota}");
    let start = Instant::now();
    let (mut a, mut b) = (0, 0);
    let streams = async {
        tokio::try_join!(
            request_counted(router, &url, None, quota, false, &mut a, stats),
            request_counted(router, &url, None, quota, false, &mut b, stats)
        )
    };
    let result = tokio::time::timeout(Duration::from_secs(10), streams).await;
    let bytes = a + b;
    match result {
        Ok(streams) => {
            streams?;
        }
        Err(timeout) if bytes == 0 => return Err(timeout.into()),
        Err(_) => return Ok(download_sample(mb, bytes, start.elapsed())),
    }
    if bytes == 0 {
        return Err(io::Error::other("empty speed test download").into());
    }
    Ok(download_sample(mb, bytes, start.elapsed()))
}

fn download_sample(mb: usize, bytes: usize, elapsed: Duration) -> Value {
    json!({"target":"Cloudflare","megaBytes":mb,"downBytes":bytes,
        "downMbps":8.0 * bytes as f64 / 1e6 / elapsed.as_secs_f64(),"downMs":elapsed.as_millis()})
}

pub(super) async fn speed(
    router: &Router,
    mb: usize,
    stats: &Arc<Progress>,
) -> Result<Value, CheckError> {
    let mut sample = download_observed(router, mb, Some(stats)).await?;
    let up = mb * 1_000_000 / 3;
    stats.begin("上传", up as u64);
    let start = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(10),
        request_counted(
            router,
            "https://speed.cloudflare.com/__up",
            Some(up),
            65536,
            false,
            &mut 0,
            Some(stats),
        ),
    )
    .await??;
    let elapsed = start.elapsed();
    sample["upBytes"] = json!(up);
    sample["upMs"] = json!(elapsed.as_millis());
    sample["upMbps"] = json!(8.0 * up as f64 / 1e6 / elapsed.as_secs_f64());
    Ok(json!({"speed":sample}))
}

pub(super) async fn site(router: &Router, name: &str, url: &str) -> Value {
    let start = Instant::now();
    match request(router, url, None, 8 * 1024 * 1024, false).await {
        Ok(_) => json!({"name":name,"state":"ok","latencyMs":start.elapsed().as_millis()}),
        Err(e) => {
            json!({"name":name,"state":"error","detail":e.to_string(),"latencyMs":start.elapsed().as_millis()})
        }
    }
}

pub(super) async fn egress(router: &Router) -> Result<std::net::IpAddr, CheckError> {
    let (_, data) = request(router, "https://api.ipify.org", None, 128, true).await?;
    Ok(std::str::from_utf8(&data)?.trim().parse()?)
}
