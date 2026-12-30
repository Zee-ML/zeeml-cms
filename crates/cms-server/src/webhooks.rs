use crate::crypto::hmac_sha256_hex;
use crate::http_client::{connect_tls, http_get_bytes, parse_http_url, resolve_ssrf_safe_addr};
use crate::storage::{CmsStorage, WebhookDelivery, WebhookSubscription};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WEBHOOK_TIMEOUT_SECS: u64 = 5;
const MAX_RESPONSE_SNIPPET: usize = 240;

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
        let parsed = parse_http_url(&hook.url, false)?;
        let addr = resolve_ssrf_safe_addr(&parsed.host, parsed.port, allow_local_for_test)?;
        let timeout = Duration::from_secs(WEBHOOK_TIMEOUT_SECS);
        let tcp = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| format!("Connect failed: {e}"))?;
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));

        let host_hdr = parsed.host_header();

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
            let mut tls = connect_tls(tcp, &parsed.host)?;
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
    let parsed = parse_http_url(url, false)?;
    let resp = http_get_bytes(
        url,
        "image/*",
        &[],
        MAX_IMAGE_BYTES,
        WEBHOOK_TIMEOUT_SECS,
        false,
        false,
    )?;
    if resp.status != 200 {
        return Err(format!("Remote image URL returned HTTP {}", resp.status));
    }
    if resp.body.is_empty() || resp.body.len() > MAX_IMAGE_BYTES {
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
    Ok((filename, resp.content_type, resp.body))
}

struct WebhookJob {
    storage: Arc<CmsStorage>,
    hooks: Vec<WebhookSubscription>,
    event: String,
    payload: Value,
}

fn webhook_worker_tx() -> &'static mpsc::SyncSender<WebhookJob> {
    static TX: OnceLock<mpsc::SyncSender<WebhookJob>> = OnceLock::new();
    TX.get_or_init(|| {
        const WORKER_COUNT: usize = 2;
        const QUEUE_CAPACITY: usize = 256;
        let (tx, rx) = mpsc::sync_channel::<WebhookJob>(QUEUE_CAPACITY);
        let shared_rx = Arc::new(Mutex::new(rx));
        for _ in 0..WORKER_COUNT {
            let rx_clone = Arc::clone(&shared_rx);
            std::thread::spawn(move || loop {
                let job = {
                    let guard = match rx_clone.lock() {
                        Ok(g) => g,
                        Err(e) => e.into_inner(),
                    };
                    guard.recv()
                };
                match job {
                    Ok(j) => {
                        for hook in j.hooks {
                            let delivery = deliver_webhook_now(&hook, &j.event, &j.payload, false);
                            let _ = j.storage.record_webhook_delivery(&delivery);
                        }
                    }
                    Err(_) => break,
                }
            });
        }
        tx
    })
}

/// Enqueues enabled webhooks subscribed to `event` onto a bounded background worker pool.
pub fn dispatch_webhooks_async(storage: Arc<CmsStorage>, event: &str, payload: Value) {
    let hooks = match storage.list_webhooks() {
        Ok(list) => list,
        Err(_) => return,
    };
    let matching: Vec<WebhookSubscription> = hooks
        .into_iter()
        .filter(|h| h.enabled && h.events.iter().any(|e| e == event || e == "*"))
        .collect();
    if matching.is_empty() {
        return;
    }
    let job = WebhookJob {
        storage,
        hooks: matching,
        event: event.to_string(),
        payload,
    };
    if let Err(mpsc::TrySendError::Full(_)) = webhook_worker_tx().try_send(job) {
        eprintln!("[zeeml-cms] webhook queue full (256); dropping event '{event}'");
    }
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
