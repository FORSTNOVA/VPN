/// Validate the HTTP upgrade, including optional echo of the early-data header.
pub fn validate<T>(
    response: &http::Response<T>,
    expected: Option<&str>,
    protocol: Option<&http::HeaderValue>,
) -> std::io::Result<()> {
    let headers = response.headers();
    let token = |name: &str, token: &str| {
        headers
            .get_all(name)
            .iter()
            .flat_map(|v| v.as_bytes().split(|byte| *byte == b','))
            .any(|v| v.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
    };
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS
        || !token("connection", "upgrade")
        || !token("upgrade", "websocket")
    {
        return Err(std::io::Error::other(format!(
            "HTTP upgrade returned {}",
            response.status()
        )));
    }
    if let Some(expected) = expected {
        if headers.contains_key("Sec-WebSocket-Extensions")
            || headers.get("Sec-WebSocket-Accept").map(|v| v.as_bytes())
                != Some(expected.as_bytes())
            || headers
                .get("Sec-WebSocket-Protocol")
                .is_some_and(|v| Some(v) != protocol)
        {
            return Err(std::io::Error::other(
                "invalid WebSocket handshake response",
            ));
        }
    }
    Ok(())
}
