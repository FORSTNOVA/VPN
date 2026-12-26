//! Validated CIDR prefixes and a sorted, disjoint interval index.
use crate::{
    dialer::{DirectDialer, OutboundDialer, TargetAddr},
    transport::tls::{connect_tls, TlsConfig},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use std::{io, net::IpAddr, sync::Mutex, time::Duration};
use tokio::time::timeout;

const VIDEO_SUFFIXES: [&str; 3] = ["edge.mountaintoys.cn", "bilivideo.cn", "bilivideo.com"];

pub(crate) fn video_origin(name: &str) -> bool {
    VIDEO_SUFFIXES.iter().any(|suffix| {
        name.strip_suffix(suffix)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
    })
}

/// Append after site, application and subscription rules on both platforms.
/// Bilibili hands playback off to independent hosts outside bilibili.com.
pub fn direct_rules() -> impl Iterator<Item = String> {
    VIDEO_SUFFIXES
        .into_iter()
        .map(|suffix| format!("DOMAIN-SUFFIX,{suffix},DIRECT"))
        .chain(std::iter::once("GEOIP,CN,DIRECT".to_owned()))
}

pub fn prefix(line: &str) -> io::Result<(IpAddr, u8)> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid domestic CIDR: {line}"),
        )
    };
    let (ip, bits) = line.split_once('/').ok_or_else(invalid)?;
    let ip: IpAddr = ip.parse().map_err(|_| invalid())?;
    let bits: u8 = bits.parse().map_err(|_| invalid())?;
    let (value, width) = number(ip);
    if bits == 0 || bits > width || value.trailing_zeros() < u32::from(width - bits) {
        return Err(invalid());
    }
    Ok((ip, bits))
}

fn number(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v) => (u32::from(v) as u128, 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}

#[derive(Clone, Default)]
pub struct Ranges {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
}

impl Ranges {
    pub fn new(lines: &[String]) -> io::Result<Self> {
        let mut result = Self::default();
        for line in lines {
            let (ip, bits) = prefix(line)?;
            let (start, width) = number(ip);
            let rows = if ip.is_ipv4() {
                &mut result.v4
            } else {
                &mut result.v6
            };
            rows.push((start, start | ((1u128 << (width - bits)) - 1)));
        }
        for rows in [&mut result.v4, &mut result.v6] {
            rows.sort_unstable();
            let mut compact: Vec<(u128, u128)> = Vec::new();
            for (start, end) in rows.drain(..) {
                if let Some(last) = compact
                    .last_mut()
                    .filter(|r| start <= r.1.saturating_add(1))
                {
                    last.1 = last.1.max(end);
                } else {
                    compact.push((start, end));
                }
            }
            *rows = compact;
        }
        Ok(result)
    }
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let rows = if ip.is_ipv4() { &self.v4 } else { &self.v6 };
        let (n, _) = number(ip);
        let i = rows.partition_point(|r| r.0 <= n);
        i > 0 && n <= rows[i - 1].1
    }
}

/// The router normalizes the name once for both policy and cache lookup.
pub(crate) fn domestic_dns(name: &str) -> bool {
    use std::{collections::HashSet, sync::LazyLock};
    static SUFFIXES: LazyLock<HashSet<&str>> = LazyLock::new(|| {
        include_str!("../../../backend/domestic_dns_suffixes.txt")
            .split_whitespace()
            .collect()
    });
    std::iter::successors(Some(name), |suffix| {
        suffix.split_once('.').map(|(_, tail)| tail)
    })
    .any(|suffix| SUFFIXES.contains(suffix))
}

type Sender = SendRequest<Empty<Bytes>>;
const REUSED_DOH_TIMEOUT: Duration = Duration::from_secs(2);
const NEW_DOH_TIMEOUT: Duration = Duration::from_millis(2500);

struct DohEndpoint<'a> {
    address: &'a str,
    server_name: &'a str,
    path: &'a str,
    sender: Mutex<Option<Sender>>,
}

pub(crate) struct DohClient {
    domestic: DohEndpoint<'static>,
    overseas: DohEndpoint<'static>,
    backup: DohEndpoint<'static>,
    ranking: Mutex<Ranking>,
    tls: TlsConfig,
}

fn alidns() -> DohEndpoint<'static> {
    DohEndpoint::new("223.5.5.5:443", "dns.alidns.com", "/resolve")
}

impl Default for DohClient {
    fn default() -> Self {
        Self {
            domestic: alidns(),
            backup: DohEndpoint::new("8.8.8.8:443", "dns.google", "/resolve"),
            ranking: Mutex::default(),
            overseas: DohEndpoint::new("1.1.1.1:443", "cloudflare-dns.com", "/dns-query"),
            tls: TlsConfig::default(),
        }
    }
}

#[derive(Default)]
struct Ranking {
    cost: [u64; 2],
    queries: u64,
    failures: u64,
    hedges: u64,
    elapsed_ms: u64,
    direct_queries: u64,
    direct_failures: u64,
    direct_elapsed_ms: u64,
}

impl Ranking {
    fn first(&self) -> usize {
        // Occasionally re-sample a recovered upstream. A cold client starts on Cloudflare.
        let preferred = usize::from(self.cost[1] != 0 && self.cost[1] < self.cost[0]);
        if self.queries > 0 && self.queries % 32 == 0 {
            1 - preferred
        } else {
            preferred
        }
    }
    fn observe(&mut self, index: usize, ms: u64) {
        let old = self.cost[index];
        self.cost[index] = if old == 0 {
            ms.max(1)
        } else {
            (old * 3 + ms.max(1)) / 4
        };
    }
}

async fn race<T>(
    first: impl std::future::Future<Output = io::Result<T>>,
    other: impl std::future::Future<Output = io::Result<T>>,
    delay: Duration,
    hedged: impl FnOnce(),
) -> io::Result<T> {
    tokio::pin!(first, other);
    tokio::select! {
        biased;
        result = &mut first => match result {
            Ok(value) => return Ok(value),
            Err(original) => {
                hedged();
                return other.await.map_err(|_| original);
            }
        },
        _ = tokio::time::sleep(delay) => {}
    }
    hedged();
    tokio::select! {
        result = &mut first => match result { Ok(v) => Ok(v), Err(_) => other.await },
        result = &mut other => match result { Ok(v) => Ok(v), Err(_) => first.await },
    }
}

impl DohClient {
    pub(crate) fn report(&self) -> serde_json::Value {
        let r = self.ranking.lock().unwrap();
        serde_json::json!({
            "queries":r.queries, "failures":r.failures, "hedges":r.hedges,
            "latencyMs":r.elapsed_ms.checked_div(r.queries).unwrap_or(0), "upstreamMs":r.cost,
            "directQueries":r.direct_queries, "directFailures":r.direct_failures,
            "directLatencyMs":r.direct_elapsed_ms.checked_div(r.direct_queries)
        })
    }

    pub(crate) async fn direct_ipv6(&self, name: &str) -> io::Result<(IpAddr, u32)> {
        self.domestic
            .lookup_types(&DirectDialer, name, &self.tls, &[28])
            .await
    }

    pub(crate) async fn resolve(
        &self,
        dialer: &dyn OutboundDialer,
        name: &str,
        delay: Duration,
        direct: bool,
    ) -> io::Result<(IpAddr, u32)> {
        let start = std::time::Instant::now();
        let result = if direct {
            self.domestic.lookup(&DirectDialer, name, &self.tls).await
        } else {
            let primary = self.ranking.lock().unwrap().first();
            let query = |index: usize| async move {
                let at = std::time::Instant::now();
                let upstream = if index == 0 {
                    &self.overseas
                } else {
                    &self.backup
                };
                let answer = upstream.lookup(dialer, name, &self.tls).await;
                let cost = if answer.is_ok() {
                    at.elapsed().as_millis() as u64
                } else {
                    5000
                };
                self.ranking.lock().unwrap().observe(index, cost);
                answer
            };
            race(query(primary), query(1 - primary), delay, || {
                let mut rank = self.ranking.lock().unwrap();
                rank.hedges += 1;
                if start.elapsed() >= delay {
                    rank.observe(primary, delay.as_millis() as u64);
                }
            })
            .await
        };
        let elapsed = start.elapsed().as_millis() as u64;
        let mut rank = self.ranking.lock().unwrap();
        rank.queries += 1;
        rank.failures += u64::from(result.is_err());
        rank.elapsed_ms += elapsed;
        if direct {
            rank.direct_queries += 1;
            rank.direct_failures += u64::from(result.is_err());
            rank.direct_elapsed_ms += elapsed;
        }
        result
    }

    #[cfg(test)]
    async fn encrypted_address(
        &self,
        dialer: &dyn OutboundDialer,
        name: &str,
    ) -> io::Result<(IpAddr, u32)> {
        self.overseas.lookup(dialer, name, &self.tls).await
    }
}

pub(crate) async fn bootstrap_address(name: &str) -> io::Result<(IpAddr, u32)> {
    alidns()
        .lookup(&DirectDialer, name, &TlsConfig::default())
        .await
}

#[derive(Debug)]
struct DnsStatus(u16);

impl std::fmt::Display for DnsStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNS status {}", self.0)
    }
}

impl std::error::Error for DnsStatus {}

#[cfg(windows)]
async fn query_peer<F, Fut>(query: F) -> io::Result<(IpAddr, u32)>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = io::Result<(IpAddr, u32)>>,
{
    // SERVFAIL is transient. Do not retry negative DNS answers or a bad TLS identity.
    match query().await {
        Err(e) if matches!(e.get_ref().and_then(|s| s.downcast_ref::<DnsStatus>()), Some(DnsStatus(2))) => {
            eprintln!("WSS bootstrap DNS returned SERVFAIL, retrying the same resolver once");
            tokio::time::sleep(Duration::from_secs(1)).await;
            query().await.map_err(|retry| {
                io::Error::new(retry.kind(), format!("DNS SERVFAIL, retry failed: {retry}"))
            })
        }
        result => result,
    }
}

#[cfg(windows)]
pub(crate) async fn bootstrap_family(name: &str, ipv6: bool) -> io::Result<(IpAddr, u32)> {
    let kind = if ipv6 { 28 } else { 1 };
    query_peer(|| async {
        alidns()
            .lookup_types(&DirectDialer, name, &TlsConfig::default(), &[kind])
            .await
    })
    .await
}

async fn exchange(tx: &mut Sender, req: http::Request<Empty<Bytes>>) -> io::Result<Bytes> {
    let response = tx
        .send_request(req)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e))?;
    if !response.status().is_success() {
        return Err(io::Error::other(format!(
            "domestic classification DoH HTTP {}",
            response.status()
        )));
    }
    Limited::new(response.into_body(), 65536)
        .collect()
        .await
        .map(|body| body.to_bytes())
        .map_err(|e| {
            let kind = if e.is::<http_body_util::LengthLimitError>() {
                io::ErrorKind::InvalidData
            } else {
                io::ErrorKind::ConnectionAborted
            };
            io::Error::new(kind, e)
        })
}

impl<'a> DohEndpoint<'a> {
    fn new(address: &'a str, server_name: &'a str, path: &'a str) -> Self {
        Self {
            address,
            server_name,
            path,
            sender: Mutex::new(None),
        }
    }

    async fn request(
        &self,
        resolver: &dyn OutboundDialer,
        tls: &TlsConfig,
        req: http::Request<Empty<Bytes>>,
    ) -> io::Result<Bytes> {
        // End the lock's scope before awaiting. Cancellation drops only this request's sender.
        let idle = self.sender.lock().expect("DoH sender poisoned").take();
        if let Some(mut tx) = idle {
            let reused = timeout(REUSED_DOH_TIMEOUT, async {
                tx.ready().await.map_err(io::Error::other)?;
                exchange(&mut tx, req.clone()).await
            })
            .await;
            match reused {
                Ok(Ok(bytes)) => {
                    self.cache_sender(tx);
                    return Ok(bytes);
                }
                Ok(Err(err)) => eprintln!(
                    "DoH {}: retrying failed idle connection: {err}",
                    self.server_name
                ),
                Err(_) => eprintln!(
                    "DoH {}: idle connection timed out, reconnecting",
                    self.server_name
                ),
            }
        }
        let target = TargetAddr::Ip(self.address.parse().map_err(io::Error::other)?);
        timeout(NEW_DOH_TIMEOUT, async {
            let raw = resolver.dial_tcp(&target).await?;
            let stream = connect_tls(raw, self.server_name, tls).await?;
            let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
            tokio::spawn(conn);
            let bytes = exchange(&mut tx, req).await?;
            self.cache_sender(tx);
            Ok(bytes)
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DoH {}: new connection timed out", self.server_name),
            )
        })?
    }

    fn cache_sender(&self, tx: Sender) {
        self.sender
            .lock()
            .expect("DoH sender poisoned")
            .get_or_insert(tx);
    }

    async fn lookup(
        &self,
        resolver: &dyn OutboundDialer,
        name: &str,
        tls: &TlsConfig,
    ) -> io::Result<(IpAddr, u32)> {
        self.lookup_types(resolver, name, tls, &[1, 28]).await
    }

    async fn lookup_types(
        &self,
        resolver: &dyn OutboundDialer,
        name: &str,
        tls: &TlsConfig,
        kinds: &[u16],
    ) -> io::Result<(IpAddr, u32)> {
        let query: String = name
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        for &kind in kinds {
            let req = http::Request::get(format!("{}?name={query}&type={kind}", self.path))
                .header("Host", self.server_name)
                .header("Accept", "application/dns-json")
                .body(Empty::new())
                .map_err(io::Error::other)?;
            let bytes = self.request(resolver, tls, req).await?;
            #[derive(serde::Deserialize)]
            struct Answer {
                name: String,
                #[serde(rename = "type")]
                kind: u16,
                #[serde(rename = "TTL")]
                ttl: u32,
                data: String,
            }
            #[derive(serde::Deserialize)]
            struct Reply {
                #[serde(rename = "Status")]
                status: u16,
                #[serde(default, rename = "Answer")]
                answers: Vec<Answer>,
            }
            let reply: Reply = serde_json::from_slice(&bytes)?;
            if reply.status != 0 {
                return Err(io::Error::other(DnsStatus(reply.status)));
            }
            let mut owner = name.trim_end_matches('.');
            let mut ttl = 300;
            for _ in 0..=reply.answers.len() {
                let matches =
                    |r: &&Answer| r.name.trim_end_matches('.').eq_ignore_ascii_case(owner);
                if let Some(rr) = reply
                    .answers
                    .iter()
                    .filter(matches)
                    .find(|r| r.kind == kind)
                {
                    let ip: IpAddr = rr.data.parse().map_err(io::Error::other)?;
                    if ip.is_ipv4() != (kind == 1) {
                        return Err(io::Error::other("unexpected DNS address family"));
                    }
                    return Ok((ip, ttl.min(rr.ttl)));
                }
                let Some(alias) = reply.answers.iter().filter(matches).find(|r| r.kind == 5) else {
                    break;
                };
                owner = alias.data.trim_end_matches('.');
                ttl = ttl.min(alias.ttl);
            }
        }
        Err(io::Error::new(io::ErrorKind::NotFound, "DNS answer has no requested address type"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dialer::{BoxFuture, BoxedStream};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
    };
    use tokio_rustls::{server::TlsStream, TlsAcceptor};

    pub(crate) struct MockDoh {
        listener: TcpListener,
        tls: TlsAcceptor,
        dials: AtomicUsize,
        accepts: AtomicUsize,
    }

    impl OutboundDialer for MockDoh {
        fn dial_tcp<'a>(
            &'a self,
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<BoxedStream>> {
            Box::pin(async move {
                assert!(
                    *target == TargetAddr::Ip("1.1.1.1:443".parse().unwrap())
                        || *target == TargetAddr::Ip("8.8.8.8:443".parse().unwrap())
                );
                self.dials.fetch_add(1, Ordering::Relaxed);
                Ok(Box::new(TcpStream::connect(self.listener.local_addr()?).await?) as BoxedStream)
            })
        }
    }

    impl MockDoh {
        pub(crate) async fn new() -> (Arc<Self>, DohClient) {
            crate::transport::tls::ensure_crypto_provider();
            let cert =
                rcgen::generate_simple_self_signed(vec!["cloudflare-dns.com".into()]).unwrap();
            let config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())
                        .into(),
                )
                .unwrap();
            let server = Self {
                listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
                tls: TlsAcceptor::from(Arc::new(config)),
                dials: AtomicUsize::new(0),
                accepts: AtomicUsize::new(0),
            };
            let mut client = DohClient::default();
            client.tls.insecure = true;
            (Arc::new(server), client)
        }

        async fn accept(&self) -> BufReader<TlsStream<TcpStream>> {
            let (tcp, _) = self.listener.accept().await.unwrap();
            self.accepts.fetch_add(1, Ordering::Relaxed);
            BufReader::new(self.tls.accept(tcp).await.unwrap())
        }

        pub(crate) async fn serve(&self, queries: &[(&str, u16, Option<&str>)]) {
            let mut stream = self.accept().await;
            for &(name, kind, answer) in queries {
                answer_query(&mut stream, name, kind, answer).await;
            }
        }

        pub(crate) fn assert_connections(&self, count: usize) {
            assert_eq!(self.dials.load(Ordering::Relaxed), count);
            assert_eq!(self.accepts.load(Ordering::Relaxed), count);
        }
    }

    #[tokio::test]
    async fn slow_primary_hedges_through_same_proxy_and_promotes_fast_backup() {
        let (server, client) = MockDoh::new().await;
        let upstream = async {
            let mut first = server.accept().await;
            expect_query(&mut first, "hedge.test", 1).await;
            let mut second = server.accept().await;
            for name in ["hedge.test", "second.test"] {
                let mut line = String::new();
                second.read_line(&mut line).await.unwrap();
                assert_eq!(
                    line,
                    format!("GET /resolve?name={name}&type=1 HTTP/1.1\r\n")
                );
                loop {
                    line.clear();
                    assert_ne!(second.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let body=serde_json::json!({"Status":0,"Answer":[{"name":name,"type":1,"TTL":45,"data":"192.0.2.99"}]}).to_string();
                second
                    .get_mut()
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                second.get_mut().flush().await.unwrap();
            }
        };
        let downstream = async {
            for name in ["hedge.test", "second.test"] {
                let (ip, ttl) = client
                    .resolve(server.as_ref(), name, Duration::from_millis(200), false)
                    .await
                    .unwrap();
                assert_eq!(ip.to_string(), "192.0.2.99");
                assert_eq!(ttl, 45);
            }
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(upstream, downstream);
        })
        .await
        .unwrap();
        assert_eq!(client.report()["hedges"], 1);
        assert_eq!(client.report()["failures"], 0);
        server.assert_connections(2);
    }

    #[tokio::test]
    async fn fast_success_never_polls_the_backup_and_fast_failure_does_not_wait() {
        let unused = async { panic!("backup should remain cold") };
        assert_eq!(
            race(
                async { Ok(7) },
                unused,
                Duration::from_secs(10),
                || panic!()
            )
            .await
            .unwrap(),
            7
        );
        let immediate = race(
            async { Err(io::Error::other("offline")) },
            async { Ok(42) },
            Duration::from_secs(10),
            || {},
        );
        assert_eq!(
            timeout(Duration::from_millis(100), immediate)
                .await
                .unwrap()
                .unwrap(),
            42
        );
    }

    async fn answer_query(
        stream: &mut BufReader<TlsStream<TcpStream>>,
        name: &str,
        kind: u16,
        answer: Option<&str>,
    ) {
        expect_query(stream, name, kind).await;
        let body = match answer {
            Some(ip) => serde_json::json!({"Status":0, "Answer":[{"name":name, "type":kind, "TTL":90, "data":ip}]}),
            None => serde_json::json!({"Status":0}),
        }.to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn expect_query(stream: &mut BufReader<TlsStream<TcpStream>>, name: &str, kind: u16) {
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(
            line,
            format!("GET /dns-query?name={name}&type={kind} HTTP/1.1\r\n")
        );
        loop {
            line.clear();
            assert_ne!(
                stream.read_line(&mut line).await.unwrap(),
                0,
                "incomplete HTTP headers"
            );
            if line == "\r\n" {
                break;
            }
        }
    }

    #[cfg(windows)]
    #[tokio::test(start_paused = true)]
    async fn peer_dns_only_retries_servfail_once() {
        for (status, attempts) in [(2, 2), (3, 1), (5, 1)] {
            let count = AtomicUsize::new(0);
            let result = query_peer(|| async {
                count.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::other(DnsStatus(status)))
            }).await;
            assert!(result.unwrap_err().to_string().contains(&format!("DNS status {status}")));
            assert_eq!(count.load(Ordering::SeqCst), attempts);
        }
        let count = AtomicUsize::new(0);
        let recovered = query_peer(|| async {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(io::Error::other(DnsStatus(2)));
            }
            Ok(("2001:db8::10".parse().unwrap(), 90))
        }).await.unwrap();
        assert_eq!(recovered.1, 90);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn family_queries_keep_dns_answers_separate() {
        let (server, client) = MockDoh::new().await;
        let steps = [
            ("dual.test", 28, Some("2001:db8::1")),
            ("dual.test", 1, Some("192.0.2.7")),
            ("v4.test", 28, None),
        ];
        let lookup = async {
            for (name, kind, expected) in steps {
                let answer = client.overseas.lookup_types(server.as_ref(), name, &client.tls, &[kind]).await;
                match expected {
                    Some(ip) => assert_eq!(answer.unwrap().0, ip.parse::<IpAddr>().unwrap()),
                    None => assert_eq!(answer.unwrap_err().kind(), io::ErrorKind::NotFound),
                }
            }
        };
        timeout(Duration::from_secs(4), async {
            tokio::join!(server.serve(&steps), lookup);
        }).await.unwrap();
        server.assert_connections(1);
    }

    #[tokio::test]
    async fn doh_reuses_one_tls_connection_across_domains_and_record_types() {
        let (server, client) = MockDoh::new().await;
        let queries = [
            ("one.test", 1, Some("192.0.2.1")),
            ("two.test", 1, None),
            ("two.test", 28, Some("2001:db8::2")),
        ];
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let lookup = async {
                for (name, ip) in [("one.test", "192.0.2.1"), ("two.test", "2001:db8::2")] {
                    assert_eq!(
                        client
                            .encrypted_address(server.as_ref(), name)
                            .await
                            .unwrap(),
                        (ip.parse().unwrap(), 90)
                    );
                }
            };
            tokio::join!(server.serve(&queries), lookup);
        })
        .await
        .unwrap();
        server.assert_connections(1);
    }

    #[tokio::test]
    async fn stalled_doh_reuse_and_reconnect_allow_other_lookups() {
        let (server, client) = MockDoh::new().await;
        let stalled = tokio::sync::Notify::new();
        let retry_stalled = tokio::sync::Notify::new();
        let upstream = async {
            let mut first = server.accept().await;
            answer_query(&mut first, "warm.test", 1, Some("192.0.2.1")).await;
            expect_query(&mut first, "slow.test", 1).await;
            stalled.notify_one();

            let mut fast = server.accept().await;
            answer_query(&mut fast, "fast.test", 1, Some("192.0.2.2")).await;
            let mut retry = server.accept().await;
            expect_query(&mut retry, "slow.test", 1).await;
            retry_stalled.notify_one();
            answer_query(&mut fast, "during-retry.test", 1, Some("192.0.2.2")).await;
            // Keep both slow sockets open until the client's own deadlines expire.
            answer_query(&mut fast, "after.test", 1, Some("192.0.2.2")).await;
        };
        let lookup = |name| client.encrypted_address(server.as_ref(), name);
        let slow = async {
            lookup("warm.test").await.unwrap();
            // Allow scheduling overhead on top of the 2 s reuse and 2.5 s retry.
            let error = timeout(Duration::from_millis(5500), lookup("slow.test"))
                .await
                .expect("DoH reuse and retry exceeded their combined deadline")
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            lookup("after.test").await.unwrap();
        };
        let fast = async {
            for (gate, name) in [
                (&stalled, "fast.test"),
                (&retry_stalled, "during-retry.test"),
            ] {
                gate.notified().await;
                let (ip, _) = timeout(Duration::from_secs(2), lookup(name))
                    .await
                    .expect("unrelated DoH lookup blocked")
                    .unwrap();
                assert_eq!(ip, "192.0.2.2".parse::<IpAddr>().unwrap());
            }
        };
        timeout(
            REUSED_DOH_TIMEOUT + NEW_DOH_TIMEOUT + Duration::from_secs(4),
            async {
                tokio::join!(upstream, slow, fast);
            },
        )
        .await
        .expect("stalled DoH request did not time out");
        server.assert_connections(3);
    }

    #[tokio::test]
    async fn doh_retries_a_truncated_reused_response_only_once() {
        async fn truncate(mut stream: BufReader<TlsStream<TcpStream>>, name: &str) {
            expect_query(&mut stream, name, 1).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        }
        let (server, client) = MockDoh::new().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let upstream = async {
                let mut first = server.accept().await;
                answer_query(&mut first, "one.test", 1, Some("192.0.2.1")).await;
                truncate(first, "retry.test").await;
                let mut second = server.accept().await;
                answer_query(&mut second, "retry.test", 1, Some("192.0.2.2")).await;
                truncate(second, "broken.test").await;
                truncate(server.accept().await, "broken.test").await;
            };
            let lookup = async {
                for (name, ip) in [("one.test", "192.0.2.1"), ("retry.test", "192.0.2.2")] {
                    assert_eq!(
                        client
                            .encrypted_address(server.as_ref(), name)
                            .await
                            .unwrap()
                            .0,
                        ip.parse::<IpAddr>().unwrap()
                    );
                }
                let error = client
                    .encrypted_address(server.as_ref(), "broken.test")
                    .await
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            };
            tokio::join!(upstream, lookup);
        })
        .await
        .unwrap();
        server.assert_connections(3);
    }

    #[test]
    fn domestic_resolver_uses_whole_labels() {
        for name in [
            "www.baidu.com",
            "example.cn",
            "baidu.com",
            "edge.mountaintoys.cn",
            "bilivideo.com",
        ] {
            assert!(super::domestic_dns(name));
        }
        for name in ["notbaidu.com", "baidu.com.example.org"] {
            assert!(!super::domestic_dns(name));
        }
    }
}
