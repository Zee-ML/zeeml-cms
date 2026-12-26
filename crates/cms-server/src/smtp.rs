use crate::guardrails::is_ssrf_safe_ip;
use crate::storage::SmtpConfig;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SMTP_TIMEOUT_SECS: u64 = 6;

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn read_smtp_reply<R: Read>(reader: &mut BufReader<R>) -> Result<(u16, String), String> {
    let mut full = String::new();
    let mut code = 0u16;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("SMTP read error: {e}"))?;
        if n == 0 {
            return Err("SMTP connection closed unexpectedly".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.len() >= 3 {
            if let Ok(c) = trimmed[..3].parse::<u16>() {
                code = c;
            }
        }
        if !full.is_empty() {
            full.push(' ');
        }
        full.push_str(trimmed);
        if trimmed.len() < 4 || trimmed.as_bytes()[3] == b' ' {
            break;
        }
    }
    Ok((code, full))
}

fn send_cmd<S: Read + Write>(
    stream: &mut S,
    cmd: &str,
    expected_prefix: u16,
) -> Result<String, String> {
    stream
        .write_all(cmd.as_bytes())
        .and_then(|_| stream.write_all(b"\r\n"))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("SMTP write error: {e}"))?;
    let mut reader = BufReader::new(stream);
    let (code, msg) = read_smtp_reply(&mut reader)?;
    if code / 100 != expected_prefix {
        return Err(format!("SMTP {code}: {msg}"));
    }
    Ok(msg)
}

fn sanitize_header_val(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')).collect()
}

fn run_smtp_session<S: Read + Write>(
    stream: &mut S,
    cfg: &SmtpConfig,
    to_email: &str,
    subject: &str,
    body_text: &str,
    already_greeted: bool,
) -> Result<String, String> {
    let banner = if !already_greeted {
        let mut reader = BufReader::new(&mut *stream);
        let (code, msg) = read_smtp_reply(&mut reader)?;
        if code != 220 {
            return Err(format!("SMTP greeting rejected ({code}): {msg}"));
        }
        msg
    } else {
        "STARTTLS active".to_string()
    };

    let _ = send_cmd(stream, "EHLO zeeml-cms.local", 2)?;

    if !cfg.username.trim().is_empty() && !cfg.password.is_empty() {
        let mut auth_bytes = Vec::new();
        auth_bytes.push(0);
        auth_bytes.extend_from_slice(cfg.username.trim().as_bytes());
        auth_bytes.push(0);
        auth_bytes.extend_from_slice(cfg.password.as_bytes());
        let b64 = encode_base64(&auth_bytes);
        let _ = send_cmd(stream, &format!("AUTH PLAIN {b64}"), 2)?;
    }

    let from_clean = sanitize_header_val(cfg.from_email.trim());
    let to_clean = sanitize_header_val(to_email.trim());
    let _ = send_cmd(stream, &format!("MAIL FROM:<{from_clean}>"), 2)?;
    let _ = send_cmd(stream, &format!("RCPT TO:<{to_clean}>"), 2)?;
    let _ = send_cmd(stream, "DATA", 3)?;

    let from_hdr = if cfg.from_name.trim().is_empty() {
        from_clean.clone()
    } else {
        format!("{} <{from_clean}>", sanitize_header_val(cfg.from_name.trim()))
    };
    let msg_data = format!(
        "From: {from_hdr}\r\nTo: {to_clean}\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n.",
        sanitize_header_val(subject),
        body_text.replace("\r\n.", "\r\n..")
    );
    let _ = send_cmd(stream, &msg_data, 2)?;
    let _ = send_cmd(stream, "QUIT", 2);
    Ok(banner)
}

/// Sends a plain-text email via pure-Rust SMTP (supports implicit TLS on 465, STARTTLS on 587, or plain).
pub fn send_smtp_email(
    cfg: &SmtpConfig,
    to_email: &str,
    subject: &str,
    body_text: &str,
    allow_local_for_test: bool,
) -> Result<(u64, String), String> {
    let host = cfg.host.trim();
    if host.is_empty() {
        return Err("SMTP host is not configured".to_string());
    }
    if cfg.from_email.trim().is_empty() || !cfg.from_email.contains('@') {
        return Err("SMTP from_email must be a valid email address".to_string());
    }
    if to_email.trim().is_empty() || !to_email.contains('@') {
        return Err("Recipient email must be a valid email address".to_string());
    }
    let lower = host.to_ascii_lowercase();
    if !allow_local_for_test && (lower == "localhost" || lower.ends_with(".local")) {
        return Err("Blocked localhost/.local SMTP host (SSRF guard)".to_string());
    }

    let started = Instant::now();
    let addrs: Vec<SocketAddr> = (host, cfg.port)
        .to_socket_addrs()
        .map_err(|_| format!("Could not find mail server '{host}'. Check the SMTP Host spelling and your internet connection in Settings → Team, Access & Email."))?
        .collect();
    let addr = addrs
        .into_iter()
        .find(|a| allow_local_for_test || is_ssrf_safe_ip(a.ip()))
        .ok_or_else(|| format!("Blocked mail server '{host}' because it resolves to a private/local address. Use a public SMTP provider host."))?;

    let timeout = Duration::from_secs(SMTP_TIMEOUT_SECS);
    let mut tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|_| format!("Could not connect to mail server '{host}:{}'. Verify the SMTP port (587 for STARTTLS or 465 for SSL) and firewall rules.", cfg.port))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let banner = if cfg.use_tls && cfg.port == 465 {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS config error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("Invalid TLS server name: {host}"))?;
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|e| format!("TLS init error: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        run_smtp_session(&mut tls, cfg, to_email, subject, body_text, false)?
    } else if cfg.use_tls {
        {
            let mut reader = BufReader::new(&mut tcp);
            let (code, msg) = read_smtp_reply(&mut reader)?;
            if code != 220 {
                return Err(format!("SMTP greeting rejected ({code}): {msg}"));
            }
        }
        let _ = send_cmd(&mut tcp, "EHLO zeeml-cms.local", 2)?;
        let _ = send_cmd(&mut tcp, "STARTTLS", 2)?;
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS config error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("Invalid TLS server name: {host}"))?;
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|e| format!("STARTTLS handshake error: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        run_smtp_session(&mut tls, cfg, to_email, subject, body_text, true)?
    } else {
        run_smtp_session(&mut tcp, cfg, to_email, subject, body_text, false)?
    };

    Ok((started.elapsed().as_millis() as u64, banner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn smtp_sends_test_email_to_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"220 mock-smtp ESMTP\r\n").unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut in_data = false;
            let mut received = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if in_data {
                    if line.trim() == "." {
                        in_data = false;
                        stream.write_all(b"250 Queued\r\n").unwrap();
                    } else {
                        received.push_str(&line);
                    }
                    continue;
                }
                let upper = line.trim().to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("MAIL") || upper.starts_with("RCPT") {
                    stream.write_all(b"250 OK\r\n").unwrap();
                } else if upper.starts_with("DATA") {
                    in_data = true;
                    stream.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n").unwrap();
                } else if upper.starts_with("QUIT") {
                    stream.write_all(b"221 Bye\r\n").unwrap();
                    break;
                }
            }
            received
        });

        let cfg = SmtpConfig {
            host: "127.0.0.1".to_string(),
            port,
            username: String::new(),
            password: String::new(),
            from_email: "noreply@zeeml.com".to_string(),
            from_name: "ZeeML CMS".to_string(),
            use_tls: false,
            notify_on_form_submit: false,
            notify_to_email: String::new(),
        };
        let (_, banner) = send_smtp_email(&cfg, "admin@example.com", "Test Subject", "Hello P3!", true).unwrap();
        assert!(banner.contains("mock-smtp"));
        let received = server.join().unwrap();
        assert!(received.contains("Subject: Test Subject"));
        assert!(received.contains("Hello P3!"));
    }
}
