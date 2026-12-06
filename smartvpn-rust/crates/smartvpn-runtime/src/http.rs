use anyhow::{anyhow, ensure, Result};
use std::{io::Read, time::Duration};

pub fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .timeout(Duration::from_secs(12))
        .redirects(0)
        .build()
}
pub fn download_agent() -> ureq::Agent {
    download_builder().build()
}

fn download_builder() -> ureq::AgentBuilder {
    let builder = ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .redirects(5)
        .user_agent("clash.meta")
        .timeout(Duration::from_secs(12));
    #[cfg(target_os = "android")]
    let builder = builder.resolver(crate::android_dns::resolve);
    builder
}

/// The mixed listener belongs to this running kernel, independent of system proxy settings.
pub fn subscription_agent(url: &str, mixed_port: Option<u16>) -> Result<ureq::Agent> {
    let url = crate::store::web_url(url)?;
    if let Some(port) = mixed_port {
        let loopback = match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
            None => false,
        };
        if !loopback {
            ensure!(port != 0, "已连接，但本地代理端口不可用");
            let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{port}"))?;
            return Ok(download_builder().proxy(proxy).build());
        }
    }
    Ok(download_agent())
}
pub fn subscription_get(agent: &ureq::Agent, url: &str) -> Result<ureq::Response> {
    use std::{error::Error, io};
    match agent.get(url).call() {
        Err(err) if err.source().and_then(|e| e.downcast_ref::<io::Error>()).is_some_and(|e| {
            matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset)
        }) => {
            eprintln!("订阅连接在收到完整响应头前中断，正在通过原链路重试一次");
            agent.get(url).call().map_err(|e| anyhow!("订阅连接中断，原链路重试失败：{}", error(e)))
        }
        result => result.map_err(error),
    }
}

#[cfg(test)]
#[test]
fn remote_subscription_uses_running_mixed_listener() {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = "https://subscription.invalid:8443/private";
    let agent = subscription_agent(url, Some(port)).unwrap();
    let request = std::thread::spawn(move || subscription_get(&agent, url));
    listener.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("expected subscription CONNECT on mixed listener: {e}"),
        }
    };
    let mut line = String::new();
    BufReader::new(&socket).read_line(&mut line).unwrap();
    assert!(line.starts_with("CONNECT subscription.invalid:8443 "));
    socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").unwrap();
    drop(socket);
    assert!(request.join().unwrap().is_err());
}
pub fn body(resp: ureq::Response) -> Result<Vec<u8>> {
    const MAX: u64 = 8 * 1024 * 1024;
    let mut bytes = Vec::new();
    resp.into_reader()
        .take(MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| anyhow!("HTTP response read failed ({:?})", e.kind()))?;
    ensure!(bytes.len() as u64 <= MAX, "response exceeds 8 MiB");
    Ok(bytes)
}
// Transport messages can embed the complete URL, including path credentials.
pub fn error(err: ureq::Error) -> anyhow::Error {
    match err {
        ureq::Error::Status(code, _) => anyhow!("upstream HTTP {code}"),
        ureq::Error::Transport(t) => anyhow!("upstream transport failed ({:?})", t.kind()),
    }
}

pub fn redact(message: &str) -> String {
    use std::sync::LazyLock;
    static PRIVATE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
        r#"(?ix)\b(?:[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}|(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?\b|\[?[a-f\d]{0,4}(?::[a-f\d]{0,4}){2,7}\]?(?::\d+)?|\b(?:bearer\s+|(?:password|token|secret|uuid)\s*[=:]\s*)[^\s,;]+"#
    ).unwrap()
    });
    let lower = message.to_ascii_lowercase();
    if let Some(pos) = lower.find("://") {
        let end = message[..pos]
            .rfind(|c: char| c.is_ascii_whitespace())
            .map_or(0, |p| p + 1);
        return format!(
            "{}[redacted URL]",
            PRIVATE.replace_all(&message[..end], "[redacted]")
        );
    }
    PRIVATE.replace_all(message, "[redacted]").into_owned()
}
