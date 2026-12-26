use crate::crypto::hmac_sha256_hex;
use crate::guardrails::is_ssrf_safe_ip;
use crate::storage::{CmsStorage, WebhookDelivery, WebhookSubscription};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WEBHOOK_TIMEOUT_SECS: u64 = 5;
const MAX_RESPONSE_SNIPPET: usize = 240;

struct ParsedUrl {
    is_https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_http_url(url: &str) -> Result<ParsedUrl, String> {
    let trimmed = url.trim();
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("Webhook URL must start with http:// or https://".to_string());
    };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid webhook host authority".to_string());
    }
    let (host, port) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err("Invalid IPv6 host in webhook URL".to_string());
        };
        let h = &authority[1..end];
        let p = authority[end + 1..]
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(if is_https { 443 } else { 80 });
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| "Invalid port in webhook URL".to_string())?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if is_https { 443 } else { 80 })
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err("Invalid hostname in webhook URL".to_string());
    }
    let clean_path: String = path_part
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    Ok(ParsedUrl {
        is_https,
        host,
        port,
        path_and_query: if clean_path.is_empty() {
            "/".to_string()
        } else {
            clean_path
        },
    })
}

fn is_valid_custom_header(key: &str, value: &str) -> bool {
    let k = key.trim();
    if k.is_empty() || k.len() > 64 || value.len() > 1024 {
        return false;
    }
    if k.chars()
        .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    {
        return false;
    }
    if value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return false;
    }
    let lower = k.to_ascii_lowercase();
    !matches!(
        lower.as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection" | "content-type"
    )
}

fn resolve_ssrf_safe_addr(host: &str, port: u16, allow_local_for_test: bool) -> Result<SocketAddr, String> {
    let lower = host.to_ascii_lowercase();
    if !allow_local_for_test && (lower == "localhost" || lower.ends_with(".local")) {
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
        if allow_local_for_test || is_ssrf_safe_ip(addr.ip()) {
            return Ok(addr);
        }
    }
    Err(format!("Resolved IP for {host} is private/loopback/reserved (SSRF guard)"))
}

fn read_http_response<R: Read>(mut stream: R) -> Result<(u16, String), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let mut total = 0usize;
    while total < 4096 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                total += n;
                if buf.windows(4).any(|w| w == b"\r\n\r\n") && total >= 256 {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(e) => {
                if buf.is_empty() {
                    return Err(format!("Read error: {e}"));
                }
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let first_line = text.lines().next().unwrap_or("");
    let status = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_part = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.trim())
        .unwrap_or("")
        .chars()
        .take(MAX_RESPONSE_SNIPPET)
        .collect::<String>();
    Ok((status, body_part))
}

/// Synchronously delivers one signed webhook event over HTTP or HTTPS (no redirects, SSRF-verified IP).
pub fn deliver_webhook_now(
    hook: &WebhookSubscription,
    event: &str,
    payload: &Value,
    allow_local_for_test: bool,
) -> WebhookDelivery {
    let started = Instant::now();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let delivery_id = format!("dlv_{ts}_{}", hook.id);

    let envelope = json!({
        "event": event,
        "delivery_id": delivery_id,
        "timestamp": ts,
        "data": payload
    });
    let body_bytes = envelope.to_string().into_bytes();

    let result: Result<(u16, String), String> = (|| {
        let parsed = parse_http_url(&hook.url)?;
        let addr = resolve_ssrf_safe_addr(&parsed.host, parsed.port, allow_local_for_test)?;
        let timeout = Duration::from_secs(WEBHOOK_TIMEOUT_SECS);
        let tcp = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| format!("Connect failed: {e}"))?;
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));

        let host_hdr = if (parsed.is_https && parsed.port == 443)
            || (!parsed.is_https && parsed.port == 80)
        {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };

        let mut req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ZeeML-CMS-Webhook/0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-ZeeML-Event: {}\r\nX-ZeeML-Delivery: {}\r\nConnection: close\r\n",
            parsed.path_and_query,
            host_hdr,
            body_bytes.len(),
            event.replace(['\r', '\n'], ""),
            delivery_id.replace(['\r', '\n'], "")
        );
        if !hook.secret.trim().is_empty() {
            let sig = hmac_sha256_hex(hook.secret.trim().as_bytes(), &body_bytes);
            req.push_str(&format!("X-ZeeML-Signature-256: sha256={sig}\r\n"));
        }
        for hdr in &hook.headers {
            if is_valid_custom_header(&hdr.key, &hdr.value) {
                req.push_str(&format!("{}: {}\r\n", hdr.key.trim(), hdr.value.trim()));
            }
        }
        req.push_str("\r\n");

        if parsed.is_https {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let tls_cfg = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS protocol config error: {e}"))?
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| format!("Invalid TLS server name: {}", parsed.host))?;
            let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
                .map_err(|e| format!("TLS connection init failed: {e}"))?;
            let mut tls = StreamOwned::new(conn, tcp);
            tls.write_all(req.as_bytes())
                .and_then(|_| tls.write_all(&body_bytes))
                .and_then(|_| tls.flush())
                .map_err(|e| format!("TLS write failed: {e}"))?;
            read_http_response(tls)
        } else {
            let mut tcp = tcp;
            tcp.write_all(req.as_bytes())
                .and_then(|_| tcp.write_all(&body_bytes))
                .and_then(|_| tcp.flush())
                .map_err(|e| format!("HTTP write failed: {e}"))?;
            read_http_response(tcp)
        }
    })();

    let latency_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok((status_code, snippet)) => WebhookDelivery {
            id: 0,
            webhook_id: hook.id.clone(),
            event: event.to_string(),
            url: hook.url.clone(),
            status_code,
            ok: (200..300).contains(&status_code),
            latency_ms,
            response_snippet: snippet,
            error: if (200..300).contains(&status_code) {
                None
            } else {
                Some(format!("Non-2xx HTTP status: {status_code}"))
            },
            created_at_epoch_sec: ts,
        },
        Err(err) => WebhookDelivery {
            id: 0,
            webhook_id: hook.id.clone(),
            event: event.to_string(),
            url: hook.url.clone(),
            status_code: 0,
            ok: false,
            latency_ms,
            response_snippet: String::new(),
            error: Some(err),
            created_at_epoch_sec: ts,
        },
    }
}

/// Downloads a remote image (HTTP/HTTPS, <= 5 MB, SSRF-verified IP, zero redirects) for Media Library "Import from URL".
pub fn download_remote_image(url: &str) -> Result<(String, String, Vec<u8>), String> {
    const MAX_IMAGE_BYTES: usize = 5 * 1024 * 1024;
    let parsed = parse_http_url(url)?;
    let addr = resolve_ssrf_safe_addr(&parsed.host, parsed.port, false)?;
    let timeout = Duration::from_secs(WEBHOOK_TIMEOUT_SECS);
    let tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Connect failed: {e}"))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let host_hdr = if (parsed.is_https && parsed.port == 443)
        || (!parsed.is_https && parsed.port == 80)
    {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ZeeML-CMS-MediaImporter/0.1\r\nAccept: image/*\r\nConnection: close\r\n\r\n",
        parsed.path_and_query, host_hdr
    );

    let mut raw = Vec::new();
    if parsed.is_https {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let server_name = ServerName::try_from(parsed.host.clone())
            .map_err(|_| format!("Invalid TLS server name: {}", parsed.host))?;
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|e| format!("TLS init failed: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(req.as_bytes())
            .and_then(|_| tls.flush())
            .map_err(|e| format!("TLS write failed: {e}"))?;
        let mut limited = tls.take((MAX_IMAGE_BYTES + 16_384) as u64);
        let _ = limited.read_to_end(&mut raw);
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes())
            .and_then(|_| tcp.flush())
            .map_err(|e| format!("HTTP write failed: {e}"))?;
        let mut limited = tcp.take((MAX_IMAGE_BYTES + 16_384) as u64);
        let _ = limited.read_to_end(&mut raw);
    }

    let Some(split_pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("Invalid HTTP response from remote image URL".to_string());
    };
    let hdr_text = String::from_utf8_lossy(&raw[..split_pos]);
    let status = hdr_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(format!("Remote image URL returned HTTP {status}"));
    }
    let mut mime = String::new();
    for line in hdr_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-type") {
                mime = v.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            }
        }
    }
    let body = raw[split_pos + 4..].to_vec();
    if body.is_empty() || body.len() > MAX_IMAGE_BYTES {
        return Err("Downloaded image must be between 1 byte and 5 MB".to_string());
    }
    let filename = parsed
        .path_and_query
        .split('?')
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("imported-image.png")
        .to_string();
    Ok((filename, mime, body))
}

/// Fires all enabled webhooks subscribed to `event` asynchronously on a background thread.
pub fn dispatch_webhooks_async(storage: Arc<CmsStorage>, event: &str, payload: Value) {
    let hooks = match storage.list_webhooks() {
        Ok(list) => list,
        Err(_) => return,
    };
    let matching: Vec<WebhookSubscription> = hooks
        .into_iter()
        .filter(|h| {
            h.enabled
                && (h.events.iter().any(|e| e == event || e == "*"))
        })
        .collect();
    if matching.is_empty() {
        return;
    }
    let ev = event.to_string();
    std::thread::spawn(move || {
        for hook in matching {
            let delivery = deliver_webhook_now(&hook, &ev, &payload, false);
            let _ = storage.record_webhook_delivery(&delivery);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::WebhookHeader;
    use std::io::BufRead;
    use std::net::TcpListener;

    #[test]
    fn webhook_delivers_signed_payload_and_custom_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut headers = Vec::new();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let t = line.trim().to_string();
                if t.is_empty() {
                    break;
                }
                if let Some((k, v)) = t.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                headers.push(t);
            }
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).unwrap();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            stream.write_all(resp.as_bytes()).unwrap();
            (headers, String::from_utf8_lossy(&body).to_string())
        });

        let hook = WebhookSubscription {
            id: "wh_test".to_string(),
            name: "Local Test".to_string(),
            url: format!("http://127.0.0.1:{port}/hook"),
            events: vec!["entry.published".to_string()],
            secret: "my-hmac-secret".to_string(),
            headers: vec![WebhookHeader {
                key: "X-Custom-Key".to_string(),
                value: "alpha-42".to_string(),
            }],
            enabled: true,
        };

        let delivery = deliver_webhook_now(
            &hook,
            "entry.published",
            &json!({ "slug": "/hello" }),
            true,
        );
        assert!(delivery.ok);
        assert_eq!(delivery.status_code, 200);
        assert_eq!(delivery.response_snippet, "{\"ok\":true}");

        let (hdrs, body) = server.join().unwrap();
        let expected_sig = format!(
            "X-ZeeML-Signature-256: sha256={}",
            hmac_sha256_hex(b"my-hmac-secret", body.as_bytes())
        );
        assert!(hdrs.iter().any(|h| h == &expected_sig));
        assert!(hdrs.iter().any(|h| h == "X-Custom-Key: alpha-42"));
        assert!(hdrs.iter().any(|h| h == "X-ZeeML-Event: entry.published"));

        // Verify SSRF blocks loopback when allow_local_for_test is false
        let blocked = deliver_webhook_now(&hook, "entry.published", &json!({}), false);
        assert!(!blocked.ok);
        assert!(blocked.error.unwrap().contains("SSRF"));
    }
}
