//! Shared pure-Rust outbound HTTP/HTTPS & TLS client with SSRF protection.
//!
//! Consolidates the cached `rustls` root-store configuration, URL parsing,
//! SSRF-safe DNS resolution, chunked transfer decoding, and bounded GET
//! requests used by webhooks, updater, SMTP, AI sidecars, MCP, and migrators.

use crate::guardrails::is_ssrf_safe_ip;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Returns the current UNIX epoch timestamp in seconds.
pub fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

static SHARED_TLS_CFG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedHttpUrl {
    pub fn host_header(&self) -> String {
        let host_disp = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if (self.is_https && self.port == 443) || (!self.is_https && self.port == 80) {
            host_disp
        } else {
            format!("{host_disp}:{}", self.port)
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// Returns a process-wide cached `rustls::ClientConfig` built with WebPKI roots and `rustls-rustcrypto`.
pub fn shared_tls_config() -> Result<Arc<ClientConfig>, String> {
    SHARED_TLS_CFG
        .get_or_init(|| {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS protocol config error: {e}"))?
                .with_root_certificates(root_store)
                .with_no_client_auth();
            Ok(Arc::new(cfg))
        })
        .clone()
}

/// Wraps an established TCP stream in a verified TLS client connection using the shared config.
pub fn connect_tls(
    tcp: TcpStream,
    host: &str,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let tls_cfg = shared_tls_config()?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("Invalid TLS server name: {host}"))?;
    let conn = ClientConnection::new(tls_cfg, server_name)
        .map_err(|e| format!("TLS connection init failed: {e}"))?;
    Ok(StreamOwned::new(conn, tcp))
}

/// Parses an `http://` or `https://` URL, rejecting userinfo (`@`), control chars, and invalid ports.
pub fn parse_http_url(url: &str, require_https: bool) -> Result<ParsedHttpUrl, String> {
    let trimmed = url.trim();
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        if require_https {
            return Err("URL must use HTTPS in production mode".to_string());
        }
        (false, r)
    } else {
        return Err("URL must start with http:// or https://".to_string());
    };

    if trimmed.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("URL contains invalid control characters".to_string());
    }

    let (authority, path_part) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid URL host authority".to_string());
    }

    let (host, port) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err("Invalid IPv6 host in URL".to_string());
        };
        let h = &authority[1..end];
        let rest_after = &authority[end + 1..];
        let p = if rest_after.is_empty() {
            if is_https { 443 } else { 80 }
        } else if let Some(p_str) = rest_after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| "Invalid port in URL".to_string())?
        } else {
            return Err("Invalid IPv6 authority in URL".to_string());
        };
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| "Invalid port in URL".to_string())?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if is_https { 443 } else { 80 })
    };

    if host.is_empty() || host.chars().any(|c| c.is_whitespace()) {
        return Err("Invalid hostname in URL".to_string());
    }

    // Drop fragment (#...) before sending HTTP request-target
    let without_frag = path_part.split('#').next().unwrap_or("/");
    let clean_path = if without_frag.is_empty() {
        "/".to_string()
    } else if without_frag.starts_with('?') {
        format!("/{without_frag}")
    } else {
        without_frag.to_string()
    };

    Ok(ParsedHttpUrl {
        is_https,
        host,
        port,
        path_and_query: clean_path,
    })
}

/// Resolves `host:port` and enforces SSRF blocking unless `allow_local` is true.
pub fn resolve_ssrf_safe_addr(
    host: &str,
    port: u16,
    allow_local: bool,
) -> Result<SocketAddr, String> {
    let lower = host.to_ascii_lowercase();
    if !allow_local && (lower == "localhost" || lower.ends_with(".local")) {
        return Err("Blocked localhost/.local target (SSRF guard)".to_string());
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No IP addresses resolved for {host}"));
    }
    for addr in addrs {
        if allow_local || is_ssrf_safe_ip(addr.ip()) {
            return Ok(addr);
        }
    }
    Err(format!(
        "Resolved IP for {host} is private/loopback/reserved (SSRF guard)"
    ))
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body with a strict output byte cap.
pub fn decode_chunked_body_bounded(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("Malformed chunked HTTP response".to_string());
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("Invalid chunk size '{size_hex}'"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err("Chunked HTTP response exceeded size limit".to_string());
        }
        if pos.saturating_add(chunk_len) > raw.len() {
            return Err("Truncated chunked HTTP response".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body.
pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    decode_chunked_body_bounded(raw, usize::MAX)
}

/// Executes an SSRF-safe bounded HTTP/HTTPS GET request (`Connection: close`, zero automatic redirects).
pub fn http_get_bytes(
    url: &str,
    accept: &str,
    extra_headers: &[(&str, &str)],
    max_bytes: usize,
    timeout_secs: u64,
    require_https: bool,
    allow_local: bool,
) -> Result<HttpResponse, String> {
    let parsed = parse_http_url(url, require_https)?;
    let addr = resolve_ssrf_safe_addr(&parsed.host, parsed.port, allow_local)?;
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Could not connect to '{}:{}': {e}", parsed.host, parsed.port))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ZeeML-CMS/{}\r\nAccept: {accept}\r\nConnection: close\r\n",
        parsed.path_and_query,
        parsed.host_header(),
        env!("CARGO_PKG_VERSION")
    );
    for (k, v) in extra_headers {
        let key = k.trim();
        let val = v.trim();
        if !key.is_empty()
            && !key.chars().any(|c| matches!(c, '\r' | '\n' | '\0' | ':'))
            && !val.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            req.push_str(&format!("{key}: {val}\r\n"));
        }
    }
    req.push_str("\r\n");

    let header_slack = 16 * 1024usize;
    let read_cap = max_bytes.saturating_add(header_slack) as u64;
    let mut raw = Vec::new();
    if parsed.is_https {
        let mut tls = connect_tls(tcp, &parsed.host)?;
        tls.write_all(req.as_bytes())
            .and_then(|_| tls.flush())
            .map_err(|e| format!("TLS write failed: {e}"))?;
        let mut limited = tls.take(read_cap);
        limited
            .read_to_end(&mut raw)
            .map_err(|e| format!("TLS read failed: {e}"))?;
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes())
            .and_then(|_| tcp.flush())
            .map_err(|e| format!("HTTP write failed: {e}"))?;
        let mut limited = tcp.take(read_cap);
        limited
            .read_to_end(&mut raw)
            .map_err(|e| format!("HTTP read failed: {e}"))?;
    }

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response".to_string())?;
    let header_str = String::from_utf8_lossy(&raw[..split_pos]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);

    let mut content_type = String::new();
    let mut location = None;
    let mut is_chunked = false;
    for line in header_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            match kl.as_str() {
                "content-type" => {
                    content_type = vt.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
                }
                "location" => {
                    if !vt.is_empty() {
                        location = Some(vt.to_string());
                    }
                }
                "transfer-encoding" => {
                    if vt.to_ascii_lowercase().contains("chunked") {
                        is_chunked = true;
                    }
                }
                _ => {}
            }
        }
    }

    let raw_body = &raw[split_pos + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    if body.len() > max_bytes {
        return Err(format!(
            "Downloaded payload exceeds {max_bytes} byte limit"
        ));
    }

    Ok(HttpResponse {
        status,
        content_type,
        location,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parse_http_url_handles_schemes_ipv6_and_rejects_bad_inputs() {
        let https = parse_http_url("https://example.com/posts?page=2#top", true).unwrap();
        assert!(https.is_https);
        assert_eq!(https.host, "example.com");
        assert_eq!(https.port, 443);
        assert_eq!(https.path_and_query, "/posts?page=2");
        assert_eq!(https.host_header(), "example.com");

        let ipv6 = parse_http_url("http://[::1]:8080/api", false).unwrap();
        assert!(!ipv6.is_https);
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 8080);
        assert_eq!(ipv6.host_header(), "[::1]:8080");

        let q_only = parse_http_url("https://example.com?foo=bar", false).unwrap();
        assert_eq!(q_only.path_and_query, "/?foo=bar");

        assert!(parse_http_url("http://example.com/a", true).is_err());
        assert!(parse_http_url("ftp://example.com/a", false).is_err());
        assert!(parse_http_url("https://user:pass@example.com/a", false).is_err());
        assert!(parse_http_url("https://example.com/a\r\nX-Inject: 1", false).is_err());
    }

    #[test]
    fn decode_chunked_body_decodes_valid_and_rejects_truncated() {
        let chunked = b"5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(chunked).unwrap(), b"Hello World");
        let truncated = b"A\r\nshort";
        assert!(decode_chunked_body(truncated).is_err());
        let bad_hex = b"ZZ\r\nabc\r\n0\r\n\r\n";
        assert!(decode_chunked_body(bad_hex).is_err());
    }

    #[test]
    fn resolve_ssrf_safe_addr_blocks_local_and_private() {
        assert!(resolve_ssrf_safe_addr("localhost", 80, false).is_err());
        assert!(resolve_ssrf_safe_addr("127.0.0.1", 80, false).is_err());
        assert!(resolve_ssrf_safe_addr("192.168.1.1", 80, false).is_err());
        assert!(resolve_ssrf_safe_addr("10.0.0.5", 80, false).is_err());
        assert!(resolve_ssrf_safe_addr("127.0.0.1", 8080, true).is_ok());
    }

    #[test]
    fn http_get_bytes_handles_plain_and_chunked_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                if idx == 0 {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nLocation: /next\r\nConnection: close\r\n\r\nplain-ok";
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n7\r\n{\"ok\":1\r\n1\r\n}\r\n0\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let r1 = http_get_bytes(
            &format!("http://127.0.0.1:{port}/one"),
            "text/plain",
            &[("X-Test", "1")],
            1024,
            5,
            false,
            true,
        )
        .unwrap();
        assert_eq!(r1.status, 200);
        assert_eq!(r1.content_type, "text/plain");
        assert_eq!(r1.location.as_deref(), Some("/next"));
        assert_eq!(r1.body, b"plain-ok");

        let r2 = http_get_bytes(
            &format!("http://127.0.0.1:{port}/two"),
            "application/json",
            &[],
            1024,
            5,
            false,
            true,
        )
        .unwrap();
        assert_eq!(r2.status, 200);
        assert_eq!(r2.content_type, "application/json");
        assert_eq!(r2.body, br#"{"ok":1}"#);

        let _ = srv.join();
    }
}
