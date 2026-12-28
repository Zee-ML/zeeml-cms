use crate::config::CmsConfig;
use crate::media::{decode_base64, max_bytes_for_mime};
use crate::storage::CmsStorage;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeeml_cms_core::Block;

const MAX_AI_RESPONSE_BYTES: usize = 2 * 1024 * 1024; // 2 MB cap for text AI JSON
const MAX_TTS_RESPONSE_BYTES: usize = 24 * 1024 * 1024; // 24 MB cap for TTS WAV-in-JSON
const PROBE_TIMEOUT_SECS: u64 = 3;
const CONNECT_TIMEOUT_CAP_SECS: u64 = 5;
const MAX_TEXT_CHARS: usize = 6000;
const MAX_DETECT_CHARS: usize = 12000;
const MAX_TTS_CHARS: usize = 12000;
const REWRITE_CHUNK_MAX_CHARS: usize = 1100;
const TTS_CHUNK_MAX_CHARS: usize = 650;
const TTS_INTER_CHUNK_SILENCE_MS: u32 = 350;
const MAX_DIFF_WORDS: usize = 280;

static ACTIVE_AI_JOBS: AtomicUsize = AtomicUsize::new(0);

/// Concurrency slot guard ensuring heavy AI/TTS sidecar calls never starve SSR traffic.
pub struct AiSlotGuard;

impl AiSlotGuard {
    pub fn try_acquire(max_concurrent: usize) -> Option<Self> {
        let cap = max_concurrent.max(1);
        loop {
            let cur = ACTIVE_AI_JOBS.load(Ordering::SeqCst);
            if cur >= cap {
                return None;
            }
            if ACTIVE_AI_JOBS
                .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Some(Self);
            }
        }
    }
}

impl Drop for AiSlotGuard {
    fn drop(&mut self) {
        ACTIVE_AI_JOBS.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VoiceOption {
    pub id: &'static str,
    pub label: &'static str,
    pub dialect: &'static str,
}

/// Plain-English voice catalog backed by the audio narration sidecar (no internal codenames).
pub const TTS_VOICES: &[VoiceOption] = &[
    VoiceOption { id: "orion_heart_f", label: "Heart — US Female, Warm Narrator", dialect: "en-US" },
    VoiceOption { id: "orion_bella_f", label: "Bella — US Female, Expressive", dialect: "en-US" },
    VoiceOption { id: "orion_nicole_f", label: "Nicole — US Female, Calm Studio", dialect: "en-US" },
    VoiceOption { id: "orion_michael_m", label: "Michael — US Male, Deep Documentary", dialect: "en-US" },
    VoiceOption { id: "orion_fenrir_m", label: "Fenrir — US Male, Dynamic Presenter", dialect: "en-US" },
    VoiceOption { id: "orion_puck_m", label: "Puck — US Male, Crisp Technical", dialect: "en-US" },
    VoiceOption { id: "orion_emma_uk_f", label: "Emma — UK Female, Academic", dialect: "en-GB" },
    VoiceOption { id: "orion_fable_uk_m", label: "Fable — UK Male, Classic", dialect: "en-GB" },
];

pub fn validate_voice_id(raw: &str) -> &'static str {
    let clean = raw.trim();
    for v in TTS_VOICES {
        if v.id == clean {
            return v.id;
        }
    }
    "orion_heart_f"
}

#[derive(Debug)]
pub enum AiError {
    NotConfigured(&'static str),
    BadInput(String),
    UpstreamUnavailable(String),
}

impl AiError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::NotConfigured(_) | Self::UpstreamUnavailable(_) => 503,
            Self::BadInput(_) => 400,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::NotConfigured(msg) => (*msg).to_string(),
            Self::BadInput(msg) => msg.clone(),
            Self::UpstreamUnavailable(msg) => msg.clone(),
        }
    }
}

struct ParsedSidecarUrl {
    is_https: bool,
    host: String,
    port: u16,
    base_path: String,
}

fn parse_sidecar_url(raw: &str) -> Result<ParsedSidecarUrl, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("Invalid sidecar URL configuration.".to_string());
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("Sidecar URL must start with http:// or https://".to_string());
    };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid sidecar host authority.".to_string());
    }
    let (host, port) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err("Invalid IPv6 host in sidecar URL.".to_string());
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
            .map_err(|_| "Invalid port in sidecar URL.".to_string())?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if is_https { 443 } else { 80 })
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err("Invalid hostname in sidecar URL.".to_string());
    }
    let clean_path = path_part.trim_end_matches('/').to_string();
    Ok(ParsedSidecarUrl {
        is_https,
        host,
        port,
        base_path: clean_path,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("Truncated chunked response from assistant service.".to_string());
        };
        let line_end = pos + rel_end;
        let size_line = String::from_utf8_lossy(&raw[pos..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "Malformed chunk size from assistant service.".to_string())?;
        pos = line_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err("Assistant response exceeded size limit.".to_string());
        }
        if pos.saturating_add(chunk_len) > raw.len() {
            return Err("Incomplete chunk body from assistant service.".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

fn read_http_response_bounded<R: Read>(
    mut stream: R,
    max_body_bytes: usize,
) -> Result<(u16, Vec<u8>), String> {
    const MAX_HEADER_BYTES: usize = 32 * 1024;
    let max_total = max_body_bytes.saturating_add(MAX_HEADER_BYTES);
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let mut header_end: Option<usize> = None;
    let mut expected_content_len: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_total {
                    return Err("Assistant response exceeded maximum allowed size.".to_string());
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = find_header_end(&buf) {
                        header_end = Some(pos);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    expected_content_len = v.trim().parse::<usize>().ok();
                                } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                                    && v.to_ascii_lowercase().contains("chunked")
                                {
                                    is_chunked = true;
                                }
                            }
                        }
                        if let Some(cl) = expected_content_len {
                            if cl > max_body_bytes {
                                return Err("Assistant response exceeded maximum allowed size.".to_string());
                            }
                        }
                    } else if buf.len() > MAX_HEADER_BYTES {
                        return Err("Assistant response headers exceeded size limit.".to_string());
                    }
                }
                if let (Some(pos), Some(cl)) = (header_end, expected_content_len) {
                    if buf.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if header_end.is_none() {
                    return Err("Assistant service timed out before responding.".to_string());
                }
                break;
            }
            Err(e) => {
                if header_end.is_none() {
                    return Err(format!("Assistant read failed: {e}"));
                }
                break;
            }
        }
    }

    let Some(hdr_pos) = header_end else {
        return Err("Empty or invalid response from assistant service.".to_string());
    };
    let hdr_text = String::from_utf8_lossy(&buf[..hdr_pos]);
    let status = hdr_text
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let raw_body = &buf[hdr_pos + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body, max_body_bytes)?
    } else if let Some(cl) = expected_content_len {
        let end = cl.min(raw_body.len());
        raw_body[..end].to_vec()
    } else {
        raw_body.to_vec()
    };
    Ok((status, body))
}

fn sidecar_http_request(
    base_url: &str,
    api_key: Option<&str>,
    method: &str,
    endpoint_path: &str,
    json_body: Option<&[u8]>,
    timeout_secs: u64,
    max_body_bytes: usize,
) -> Result<(u16, Vec<u8>), String> {
    let parsed = parse_sidecar_url(base_url)?;
    let addrs: Vec<SocketAddr> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|_| "Could not resolve assistant service host.".to_string())?
        .collect();
    let addr = addrs
        .into_iter()
        .next()
        .ok_or_else(|| "Assistant service host resolved to no addresses.".to_string())?;

    let connect_timeout = Duration::from_secs(timeout_secs.min(CONNECT_TIMEOUT_CAP_SECS).max(1));
    let rw_timeout = Duration::from_secs(timeout_secs.max(1));
    let tcp = TcpStream::connect_timeout(&addr, connect_timeout)
        .map_err(|_| "Assistant service is unreachable.".to_string())?;
    let _ = tcp.set_read_timeout(Some(rw_timeout));
    let _ = tcp.set_write_timeout(Some(rw_timeout));

    let host_hdr = if (parsed.is_https && parsed.port == 443)
        || (!parsed.is_https && parsed.port == 80)
    {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let clean_ep = if endpoint_path.starts_with('/') {
        endpoint_path.to_string()
    } else {
        format!("/{endpoint_path}")
    };
    let full_path = format!("{}{}", parsed.base_path, clean_ep);
    let body_slice = json_body.unwrap_or(&[]);

    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: ZeeML-CMS/0.1\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(key) = api_key {
        let clean_key = key.trim();
        if !clean_key.is_empty() && !clean_key.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
            req.push_str(&format!("Authorization: Bearer {clean_key}\r\n"));
        }
    }
    if json_body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_slice.len()
        ));
    }
    req.push_str("\r\n");

    if parsed.is_https {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| "TLS initialization failed for assistant service.".to_string())?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let server_name = ServerName::try_from(parsed.host.clone())
            .map_err(|_| "Invalid TLS server name for assistant service.".to_string())?;
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|_| "TLS handshake initialization failed.".to_string())?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(req.as_bytes())
            .and_then(|_| {
                if !body_slice.is_empty() {
                    tls.write_all(body_slice)
                } else {
                    Ok(())
                }
            })
            .and_then(|_| tls.flush())
            .map_err(|_| "Failed sending request to assistant service.".to_string())?;
        read_http_response_bounded(tls, max_body_bytes)
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes())
            .and_then(|_| {
                if !body_slice.is_empty() {
                    tcp.write_all(body_slice)
                } else {
                    Ok(())
                }
            })
            .and_then(|_| tcp.flush())
            .map_err(|_| "Failed sending request to assistant service.".to_string())?;
        read_http_response_bounded(tcp, max_body_bytes)
    }
}

fn post_sidecar_json(
    url: &str,
    api_key: Option<&str>,
    endpoint_path: &str,
    payload: &Value,
    timeout_secs: u64,
    max_body_bytes: usize,
) -> Result<Value, AiError> {
    let body_bytes = serde_json::to_vec(payload)
        .map_err(|_| AiError::BadInput("Could not serialize request payload.".to_string()))?;
    let (status, resp_bytes) = sidecar_http_request(
        url,
        api_key,
        "POST",
        endpoint_path,
        Some(&body_bytes),
        timeout_secs,
        max_body_bytes,
    )
    .map_err(AiError::UpstreamUnavailable)?;
    if !(200..300).contains(&status) {
        return Err(AiError::UpstreamUnavailable(format!(
            "Assistant service returned HTTP {status}."
        )));
    }
    serde_json::from_slice::<Value>(&resp_bytes)
        .map_err(|_| AiError::UpstreamUnavailable("Assistant service returned invalid JSON.".to_string()))
}

/// Fail-open capability probe. Never exposes configured URLs or bearer keys.
pub fn probe_sidecars(cfg: &CmsConfig) -> Value {
    let ai_configured = cfg.ai_sidecar_url.is_some();
    let ai_reachable = cfg
        .ai_sidecar_url
        .as_deref()
        .map(|url| {
            sidecar_http_request(
                url,
                cfg.ai_api_key.as_deref(),
                "GET",
                "/api/triangulum/routes",
                None,
                PROBE_TIMEOUT_SECS,
                256 * 1024,
            )
            .map(|(st, _)| st == 200)
            .unwrap_or(false)
        })
        .unwrap_or(false);

    let tts_configured = cfg.tts_sidecar_url.is_some();
    let tts_reachable = cfg
        .tts_sidecar_url
        .as_deref()
        .map(|url| {
            sidecar_http_request(
                url,
                cfg.tts_api_key.as_deref(),
                "GET",
                "/health",
                None,
                PROBE_TIMEOUT_SECS,
                256 * 1024,
            )
            .map(|(st, _)| st == 200)
            .unwrap_or(false)
        })
        .unwrap_or(false);

    json!({
        "status": "ok",
        "ai": {
            "configured": ai_configured,
            "reachable": ai_reachable,
            "tools": ["grammar", "rewrite", "detect"]
        },
        "tts": {
            "configured": tts_configured,
            "reachable": tts_reachable,
            "voices": TTS_VOICES
        }
    })
}

/// Splits text cleanly on paragraph and sentence boundaries without cutting words.
pub fn chunk_text_for_limit(text: &str, max_chars: usize) -> Vec<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let cap = max_chars.max(80);
    let mut chunks = Vec::new();

    for para in trimmed.split("\n\n").map(str::trim).filter(|s| !s.is_empty()) {
        if para.chars().count() <= cap {
            chunks.push(para.to_string());
            continue;
        }
        // Subdivide long paragraphs on sentence endings
        let mut current = String::new();
        let sentences = split_sentences(para);
        for sent in sentences {
            let s = sent.trim();
            if s.is_empty() {
                continue;
            }
            if !current.is_empty() && current.chars().count() + 1 + s.chars().count() > cap {
                chunks.push(current.trim().to_string());
                current.clear();
            }
            if s.chars().count() <= cap {
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(s);
            } else {
                // Hard fallback on whitespace boundaries for very long run-on sentences
                let mut part = String::new();
                for word in s.split_whitespace() {
                    if !part.is_empty() && part.chars().count() + 1 + word.chars().count() > cap {
                        chunks.push(part.trim().to_string());
                        part.clear();
                    }
                    if !part.is_empty() {
                        part.push(' ');
                    }
                    part.push_str(word);
                }
                if !part.is_empty() {
                    current = part;
                }
            }
        }
        if !current.trim().is_empty() {
            chunks.push(current.trim().to_string());
        }
    }
    chunks
}

fn split_sentences(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = text.chars().collect();
    for i in 0..chars.len() {
        let ch = chars[i];
        cur.push(ch);
        let is_end = matches!(ch, '.' | '!' | '?');
        let followed_by_space = i + 1 < chars.len() && chars[i + 1].is_whitespace();
        if is_end && followed_by_space && cur.trim().len() >= 12 {
            out.push(cur.trim().to_string());
            cur.clear();
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DiffToken {
    pub op: &'static str, // "eq" | "del" | "ins"
    pub text: String,
}

/// Safe structured word-level diff using LCS (bounded for latency).
pub fn build_word_diff(original: &str, revised: &str) -> Vec<DiffToken> {
    let a: Vec<&str> = original.split_whitespace().collect();
    let b: Vec<&str> = revised.split_whitespace().collect();
    if a.is_empty() && b.is_empty() {
        return Vec::new();
    }
    if a.len() > MAX_DIFF_WORDS || b.len() > MAX_DIFF_WORDS {
        let mut out = Vec::new();
        if !a.is_empty() {
            out.push(DiffToken { op: "del", text: a.join(" ") });
        }
        if !b.is_empty() {
            out.push(DiffToken { op: "ins", text: b.join(" ") });
        }
        return out;
    }
    let m = a.len();
    let n = b.len();
    let mut dp = vec![vec![0u16; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut tokens: Vec<DiffToken> = Vec::new();
    let push_tok = |list: &mut Vec<DiffToken>, op: &'static str, word: &str| {
        if let Some(last) = list.last_mut() {
            if last.op == op {
                last.text.push(' ');
                last.text.push_str(word);
                return;
            }
        }
        list.push(DiffToken { op, text: word.to_string() });
    };

    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if a[i] == b[j] {
            push_tok(&mut tokens, "eq", a[i]);
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            push_tok(&mut tokens, "del", a[i]);
            i += 1;
        } else {
            push_tok(&mut tokens, "ins", b[j]);
            j += 1;
        }
    }
    while i < m {
        push_tok(&mut tokens, "del", a[i]);
        i += 1;
    }
    while j < n {
        push_tok(&mut tokens, "ins", b[j]);
        j += 1;
    }
    tokens
}

fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "the" | "and" | "for" | "that" | "this" | "with" | "are" | "was" | "were"
            | "have" | "has" | "had" | "not" | "but" | "from" | "you" | "your"
            | "they" | "their" | "them" | "will" | "would" | "could" | "should"
            | "can" | "all" | "any" | "more" | "very" | "also" | "into" | "about"
            | "than" | "then" | "been" | "being" | "what" | "when" | "where"
            | "which" | "while" | "who" | "how" | "why" | "our" | "its" | "just"
            | "one" | "two" | "some" | "such" | "only" | "over" | "each" | "other"
            | "people" | "lot"
    )
}

fn content_words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() >= 3 && !is_stopword(s))
        .collect()
}

/// Checks whether a candidate rewrite stays semantically anchored to the original text
/// (blocks off-topic hallucinations and broken punctuation/quote garbage).
pub fn is_plausible_rewrite(original: &str, candidate: &str) -> bool {
    let orig_words = original.split_whitespace().count();
    let cand_words = candidate.split_whitespace().count();
    if cand_words == 0 || orig_words == 0 {
        return false;
    }
    let ratio = cand_words as f64 / orig_words as f64;
    if !(0.25..=2.8).contains(&ratio) {
        return false;
    }
    // Reject obvious unbalanced trailing paren/quote artifacts
    let open_parens = candidate.chars().filter(|&c| c == '(').count();
    let close_parens = candidate.chars().filter(|&c| c == ')').count();
    if open_parens != close_parens {
        return false;
    }
    let orig_content = content_words(original);
    if orig_content.len() >= 4 {
        let cand_content = content_words(candidate);
        let shared = orig_content
            .iter()
            .filter(|w| cand_content.contains(w))
            .count();
        let overlap = shared as f64 / orig_content.len() as f64;
        if overlap < 0.15 {
            return false;
        }
    }
    true
}

fn build_tool_system_prompt(route: &str, mode: &str) -> &'static str {
    if route == "/grammar-checker" {
        "Fix spelling, grammar, and punctuation errors in the user text while preserving its exact meaning, tone, and structure. Return only the corrected text."
    } else if route == "/ai-humanizer" {
        "Rewrite the user text so it sounds natural, clear, and human-written while keeping every fact and core meaning intact. Return only the rewritten text."
    } else {
        match mode {
            "concise" => "Rewrite the user text more concisely while keeping the exact meaning intact. Return only the rewritten text.",
            "academic" => "Rewrite the user text in a clear, formal tone while keeping the exact meaning intact. Return only the rewritten text.",
            _ => "Paraphrase the user text clearly and smoothly while keeping every key fact and meaning intact. Return only the rewritten text.",
        }
    }
}

fn invoke_single_writing_chunk(
    url: &str,
    api_key: Option<&str>,
    timeout_secs: u64,
    route: &str,
    mode: &str,
    intensity: u8,
    chunk: &str,
) -> Result<String, AiError> {
    let words = chunk.split_whitespace().count();
    let max_new = (((words as f64) * 1.5).ceil() as usize + 16).clamp(32, 220);
    let sys_prompt = build_tool_system_prompt(route, mode);
    let payload = json!({
        "route": route,
        "userPrompt": chunk,
        "messages": [
            { "role": "system", "content": sys_prompt },
            { "role": "user", "content": chunk }
        ],
        "options": {
            "route": route,
            "mode": mode,
            "intensity": intensity,
            "max_new_tokens": max_new
        }
    });
    let resp = post_sidecar_json(
        url,
        api_key,
        "/api/triangulum/tool",
        &payload,
        timeout_secs,
        MAX_AI_RESPONSE_BYTES,
    )?;
    if resp.get("handled").and_then(|v| v.as_bool()) == Some(false) {
        let reason = resp
            .get("reason")
            .or_else(|| resp.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or("Writing Assistant could not process this text.");
        return Err(AiError::UpstreamUnavailable(scrub_internal_names(reason)));
    }
    resp.get("text")
        .or_else(|| resp.get("response"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .ok_or_else(|| AiError::UpstreamUnavailable("Writing Assistant returned an empty response.".to_string()))
}

fn call_writing_tool_chunks(
    cfg: &CmsConfig,
    route: &str,
    mode: &str,
    intensity: u8,
    text: &str,
) -> Result<String, AiError> {
    let url = cfg.ai_sidecar_url.as_deref().ok_or(AiError::NotConfigured(
        "Writing Assistant is not configured. Set ZEEML_AI_URL on the server.",
    ))?;
    let chunks = chunk_text_for_limit(text, REWRITE_CHUNK_MAX_CHARS);
    if chunks.is_empty() {
        return Err(AiError::BadInput("Please enter text before running this tool.".to_string()));
    }
    let mut results = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let out_text = invoke_single_writing_chunk(
            url,
            cfg.ai_api_key.as_deref(),
            cfg.ai_timeout_secs,
            route,
            mode,
            intensity,
            &chunk,
        )?;
        // Semantic-preservation guard: retry once on gentle fluency rewrite if candidate drifts off-topic
        if route != "/grammar-checker" && !is_plausible_rewrite(&chunk, &out_text) {
            if route == "/ai-humanizer" || intensity > 1 {
                if let Ok(fallback) = invoke_single_writing_chunk(
                    url,
                    cfg.ai_api_key.as_deref(),
                    cfg.ai_timeout_secs,
                    "/paraphrasing-tool",
                    "fluency",
                    1,
                    &chunk,
                ) {
                    if is_plausible_rewrite(&chunk, &fallback) {
                        results.push(fallback);
                        continue;
                    }
                }
            }
            // Last-resort fail-safe: preserve original chunk rather than returning hallucinated text
            results.push(chunk);
        } else {
            results.push(out_text);
        }
    }
    Ok(results.join("\n\n"))
}

fn validate_text_input(body: &[u8], max_chars: usize) -> Result<(Value, String), AiError> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| AiError::BadInput("Invalid JSON request body.".to_string()))?;
    let text = v
        .get("text")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let len = text.chars().count();
    if len < 3 {
        return Err(AiError::BadInput("Please enter at least 3 characters of text.".to_string()));
    }
    if len > max_chars {
        return Err(AiError::BadInput(format!(
            "Text exceeds the {max_chars}-character limit per request."
        )));
    }
    Ok((v, text))
}

fn scrub_internal_names(raw: &str) -> String {
    raw.replace("M33-Triangulum", "Writing Assistant")
        .replace("M33", "Writing Assistant")
        .replace("M42-Orion", "Audio Narration")
        .replace("M42", "Audio Narration")
        .replace("Generator Matrix Lock", "automated phrasing patterns")
        .replace("Off-Manifold Prose", "natural phrasing")
        .replace("SVD matrix trajectory triangulation", "writing pattern analysis")
}

pub fn run_grammar_check(cfg: &CmsConfig, body: &[u8]) -> Result<Value, AiError> {
    let started = Instant::now();
    let (_v, text) = validate_text_input(body, MAX_TEXT_CHARS)?;
    let revised = call_writing_tool_chunks(cfg, "/grammar-checker", "standard", 2, &text)?;
    let word_diff = build_word_diff(&text, &revised);
    let changed = text.trim() != revised.trim();
    Ok(json!({
        "status": "ok",
        "tool": "grammar",
        "original": text,
        "revised": revised,
        "changed": changed,
        "word_diff": word_diff,
        "latency_ms": started.elapsed().as_millis() as u64
    }))
}

pub fn run_rewrite(cfg: &CmsConfig, body: &[u8]) -> Result<Value, AiError> {
    let started = Instant::now();
    let (v, text) = validate_text_input(body, MAX_TEXT_CHARS)?;
    let raw_mode = v
        .get("mode")
        .and_then(|s| s.as_str())
        .unwrap_or("clear")
        .trim()
        .to_ascii_lowercase();
    let (route, sidecar_mode, public_mode) = match raw_mode.as_str() {
        "concise" => ("/paraphrasing-tool", "concise", "concise"),
        "formal" => ("/paraphrasing-tool", "academic", "formal"),
        "natural" => ("/ai-humanizer", "conversational", "natural"),
        _ => ("/paraphrasing-tool", "fluency", "clear"),
    };
    let revised = call_writing_tool_chunks(cfg, route, sidecar_mode, 2, &text)?;
    let word_diff = build_word_diff(&text, &revised);
    let changed = text.trim() != revised.trim();
    Ok(json!({
        "status": "ok",
        "tool": "rewrite",
        "mode": public_mode,
        "original": text,
        "revised": revised,
        "changed": changed,
        "word_diff": word_diff,
        "latency_ms": started.elapsed().as_millis() as u64
    }))
}

/// Strips inline Markdown and raw URLs so spoken narration and originality checks see clean prose.
pub fn strip_markdown_for_prose(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        // Inline link [label](url) -> label
        if chars[i] == '[' {
            if let Some(close_br) = chars[i + 1..].iter().position(|&c| c == ']') {
                let close_idx = i + 1 + close_br;
                if close_idx + 1 < chars.len() && chars[close_idx + 1] == '(' {
                    if let Some(close_paren) = chars[close_idx + 2..].iter().position(|&c| c == ')') {
                        for &lc in &chars[i + 1..close_idx] {
                            out.push(lc);
                        }
                        i = close_idx + 2 + close_paren + 1;
                        continue;
                    }
                }
            }
        }
        // Skip emphasis/code markers
        if matches!(chars[i], '*' | '`') {
            i += 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }

    let mut clean_lines = Vec::new();
    for line in out.lines() {
        let mut t = line.trim();
        while let Some(rest) = t.strip_prefix("> ").or_else(|| t.strip_prefix("- ")).or_else(|| t.strip_prefix("• ")) {
            t = rest.trim_start();
        }
        if t.is_empty() {
            continue;
        }
        let words: Vec<&str> = t
            .split_whitespace()
            .filter(|w| !w.starts_with("http://") && !w.starts_with("https://"))
            .collect();
        if !words.is_empty() {
            clean_lines.push(words.join(" "));
        }
    }
    clean_lines.join(" ")
}

/// Extracts clean, readable prose from structured CMS blocks (skips code, tables, embeds, galleries).
pub fn extract_spoken_text_from_blocks(title: &str, blocks: &[Block]) -> String {
    let mut parts = Vec::new();
    let clean_title = strip_markdown_for_prose(title);
    if !clean_title.is_empty() {
        parts.push(ensure_sentence_end(&clean_title));
    }
    for block in blocks {
        match block {
            Block::Hero { heading, subheading, .. } => {
                let h = strip_markdown_for_prose(heading);
                if !h.is_empty() && h.to_ascii_lowercase() != clean_title.to_ascii_lowercase() {
                    parts.push(ensure_sentence_end(&h));
                }
                let sub = strip_markdown_for_prose(subheading);
                if !sub.is_empty() {
                    parts.push(ensure_sentence_end(&sub));
                }
            }
            Block::RichText { heading, paragraphs, .. } => {
                if let Some(h) = heading {
                    let ch = strip_markdown_for_prose(h);
                    if !ch.is_empty() {
                        parts.push(ensure_sentence_end(&ch));
                    }
                }
                for p in paragraphs {
                    let cp = strip_markdown_for_prose(p);
                    if !cp.is_empty() {
                        parts.push(ensure_sentence_end(&cp));
                    }
                }
            }
            Block::Callout { title, body, .. } => {
                let t = strip_markdown_for_prose(title);
                let b = strip_markdown_for_prose(body);
                if !t.is_empty() {
                    parts.push(ensure_sentence_end(&t));
                }
                if !b.is_empty() {
                    parts.push(ensure_sentence_end(&b));
                }
            }
            Block::Faq { items, .. } => {
                for item in items {
                    let q = strip_markdown_for_prose(&item.question);
                    let a = strip_markdown_for_prose(&item.answer);
                    if !q.is_empty() {
                        parts.push(ensure_sentence_end(&q));
                    }
                    if !a.is_empty() {
                        parts.push(ensure_sentence_end(&a));
                    }
                }
            }
            Block::CtaBanner { heading, body, .. } => {
                let h = strip_markdown_for_prose(heading);
                let b = strip_markdown_for_prose(body);
                if !h.is_empty() {
                    parts.push(ensure_sentence_end(&h));
                }
                if !b.is_empty() {
                    parts.push(ensure_sentence_end(&b));
                }
            }
            _ => {}
        }
    }
    parts.join("\n\n")
}

fn ensure_sentence_end(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() {
        return String::new();
    }
    let last = t.chars().last().unwrap_or('.');
    if matches!(last, '.' | '!' | '?' | ':' | ';') {
        t.to_string()
    } else {
        format!("{t}.")
    }
}

pub fn run_ai_detect(cfg: &CmsConfig, body: &[u8]) -> Result<Value, AiError> {
    let started = Instant::now();
    let url = cfg.ai_sidecar_url.as_deref().ok_or(AiError::NotConfigured(
        "Originality Check is not configured. Set ZEEML_AI_URL on the server.",
    ))?;
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| AiError::BadInput("Invalid JSON request body.".to_string()))?;

    let prose = if let Some(t) = v.get("text").and_then(|s| s.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
        t.to_string()
    } else if let Some(blocks_val) = v.get("blocks") {
        let blocks: Vec<Block> = serde_json::from_value(blocks_val.clone())
            .map_err(|_| AiError::BadInput("Invalid blocks array for originality check.".to_string()))?;
        extract_spoken_text_from_blocks("", &blocks)
    } else {
        String::new()
    };

    let word_count = prose.split_whitespace().count();
    if word_count < 5 {
        return Err(AiError::BadInput(
            "Please add at least 5 words of page text before running an originality check.".to_string(),
        ));
    }
    if prose.chars().count() > MAX_DETECT_CHARS {
        return Err(AiError::BadInput(format!(
            "Text exceeds the {MAX_DETECT_CHARS}-character check limit."
        )));
    }

    let payload = json!({
        "text": prose,
        "mode": "deep_matrix",
        "skip_neural_text": false
    });
    let resp = post_sidecar_json(
        url,
        cfg.ai_api_key.as_deref(),
        "/api/triangulum/detect",
        &payload,
        cfg.ai_timeout_secs,
        MAX_AI_RESPONSE_BYTES,
    )?;
    if resp.get("handled").and_then(|v| v.as_bool()) == Some(false) {
        let msg = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Originality check could not analyze this text.");
        return Err(AiError::UpstreamUnavailable(scrub_internal_names(msg)));
    }

    let ai_prob = resp
        .get("ai_probability")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
        .clamp(0.0, 100.0);
    let human_prob = (100.0 - ai_prob).clamp(0.0, 100.0);
    let verdict = if ai_prob >= 65.0 {
        "Likely AI-Written"
    } else if ai_prob >= 42.0 {
        "Mixed / Lightly Edited"
    } else {
        "Likely Human-Written"
    };
    let sentences: Vec<Value> = resp
        .get("sentences")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|s| {
                    let sp = s
                        .get("ai_probability")
                        .or_else(|| s.get("score"))
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0)
                        .clamp(0.0, 100.0);
                    json!({
                        "text": s.get("text").and_then(|v| v.as_str()).unwrap_or(""),
                        "ai_probability": (sp * 10.0).round() / 10.0,
                        "flagged": sp >= 60.0
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let total_sents = sentences.len().max(1);
    let flagged_count = sentences
        .iter()
        .filter(|s| s.get("flagged").and_then(|v| v.as_bool()) == Some(true))
        .count();
    let sent_word = if total_sents == 1 { "sentence" } else { "sentences" };
    let summary = if flagged_count > 0 {
        format!(
            "Analyzed {word_count} words across {total_sents} {sent_word}. {flagged_count} {} repetitive or automated phrasing patterns.",
            if flagged_count == 1 { "sentence shows" } else { "sentences show" }
        )
    } else if ai_prob >= 42.0 {
        format!(
            "Analyzed {word_count} words across {total_sents} {sent_word}. Overall phrasing is mixed; consider tightening transitional phrases."
        )
    } else {
        format!(
            "Analyzed {word_count} words across {total_sents} {sent_word}. Phrasing reads naturally with no individual sentences flagged."
        )
    };

    Ok(json!({
        "status": "ok",
        "tool": "detect",
        "verdict": verdict,
        "ai_probability": (ai_prob * 10.0).round() / 10.0,
        "human_probability": (human_prob * 10.0).round() / 10.0,
        "word_count": word_count,
        "summary": summary,
        "sentences": sentences,
        "latency_ms": started.elapsed().as_millis() as u64
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWav {
    pub sample_rate: u32,
    pub channels: u16,
    pub pcm16_bytes: Vec<u8>,
}

/// Bounds-checked RIFF/WAVE PCM16 parser (handles optional metadata chunks like LIST/INFO safely).
pub fn parse_pcm16_wav(bytes: &[u8]) -> Result<ParsedWav, String> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("Invalid WAV header from audio service.".to_string());
    }
    let mut pos = 12usize;
    let mut fmt: Option<(u16, u16, u32, u16)> = None;
    let mut data: Option<Vec<u8>> = None;

    while pos + 8 <= bytes.len() {
        let id = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        pos += 8;
        if pos.saturating_add(size) > bytes.len() {
            return Err("Truncated WAV chunk from audio service.".to_string());
        }
        if id == b"fmt " {
            if size < 16 {
                return Err("Malformed WAV fmt chunk.".to_string());
            }
            let audio_fmt = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            let channels = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]);
            let sample_rate = u32::from_le_bytes([
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]);
            let bits = u16::from_le_bytes([bytes[pos + 14], bytes[pos + 15]]);
            fmt = Some((audio_fmt, channels, sample_rate, bits));
        } else if id == b"data" {
            data = Some(bytes[pos..pos + size].to_vec());
        }
        pos += size;
        if size % 2 == 1 && pos < bytes.len() {
            pos += 1;
        }
    }

    let (audio_fmt, channels, sample_rate, bits) =
        fmt.ok_or_else(|| "WAV missing fmt chunk.".to_string())?;
    if audio_fmt != 1 || bits != 16 || channels == 0 || sample_rate == 0 {
        return Err("Unsupported WAV encoding (expected PCM 16-bit).".to_string());
    }
    let pcm = data.ok_or_else(|| "WAV missing audio data chunk.".to_string())?;
    Ok(ParsedWav {
        sample_rate,
        channels,
        pcm16_bytes: pcm,
    })
}

/// Stitches PCM16 WAV chunks with silence padding into a single canonical RIFF/WAVE buffer.
pub fn stitch_pcm16_wavs(chunks: &[ParsedWav], silence_ms: u32) -> Result<(Vec<u8>, u32), String> {
    if chunks.is_empty() {
        return Err("No audio chunks to stitch.".to_string());
    }
    let sample_rate = chunks[0].sample_rate;
    let channels = chunks[0].channels;
    let max_total = max_bytes_for_mime("audio/wav");
    let frame_bytes = (channels as usize) * 2;
    let silence_frames = ((sample_rate as u64) * (silence_ms as u64) / 1000) as usize;
    let silence_bytes = silence_frames.saturating_mul(frame_bytes);

    let mut total_pcm_len = 0usize;
    for (idx, c) in chunks.iter().enumerate() {
        if c.sample_rate != sample_rate || c.channels != channels {
            return Err("Inconsistent audio format across narration chunks.".to_string());
        }
        if idx > 0 {
            total_pcm_len = total_pcm_len.saturating_add(silence_bytes);
        }
        total_pcm_len = total_pcm_len.saturating_add(c.pcm16_bytes.len());
    }
    if 44usize.saturating_add(total_pcm_len) > max_total {
        return Err(
            "Generated audio exceeds the 25 MB media library limit. Shorten the page text and try again."
                .to_string(),
        );
    }

    let mut out = Vec::with_capacity(44 + total_pcm_len);
    let riff_size = (36usize + total_pcm_len) as u32;
    let byte_rate = sample_rate * (channels as u32) * 2;
    let block_align = channels * 2;
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&(total_pcm_len as u32).to_le_bytes());

    let zeros = vec![0u8; silence_bytes];
    for (idx, c) in chunks.iter().enumerate() {
        if idx > 0 && !zeros.is_empty() {
            out.extend_from_slice(&zeros);
        }
        out.extend_from_slice(&c.pcm16_bytes);
    }

    let total_frames = (total_pcm_len / frame_bytes.max(1)) as f64;
    let duration_sec = (total_frames / sample_rate as f64).round().max(1.0) as u32;
    Ok((out, duration_sec))
}

fn sanitize_slug_for_filename(slug: &str) -> String {
    let cleaned: String = slug
        .trim_matches('/')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let collapsed: String = cleaned
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if collapsed.is_empty() {
        "page".to_string()
    } else {
        collapsed.chars().take(48).collect()
    }
}

pub fn run_tts_synthesize(
    cfg: &CmsConfig,
    storage: &CmsStorage,
    body: &[u8],
) -> Result<Value, AiError> {
    let started = Instant::now();
    let url = cfg.tts_sidecar_url.as_deref().ok_or(AiError::NotConfigured(
        "Audio Narration is not configured. Set ZEEML_TTS_URL on the server.",
    ))?;
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| AiError::BadInput("Invalid JSON request body.".to_string()))?;

    let title = v.get("title").and_then(|s| s.as_str()).unwrap_or("").trim();
    let slug = v.get("slug").and_then(|s| s.as_str()).unwrap_or("page");
    let voice_id = validate_voice_id(v.get("voice_id").and_then(|s| s.as_str()).unwrap_or("orion_heart_f"));
    let speed = v
        .get("speed")
        .and_then(|n| n.as_f64())
        .unwrap_or(1.0)
        .clamp(0.75, 1.35);

    let script = if let Some(t) = v.get("text").and_then(|s| s.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
        strip_markdown_for_prose(t)
    } else if let Some(blocks_val) = v.get("blocks") {
        let blocks: Vec<Block> = serde_json::from_value(blocks_val.clone())
            .map_err(|_| AiError::BadInput("Invalid blocks array for audio narration.".to_string()))?;
        extract_spoken_text_from_blocks(title, &blocks)
    } else {
        String::new()
    };

    let char_count = script.chars().count();
    if char_count < 5 {
        return Err(AiError::BadInput(
            "Add readable text sections (such as Hero or Rich Text) before generating audio.".to_string(),
        ));
    }
    if char_count > MAX_TTS_CHARS {
        return Err(AiError::BadInput(format!(
            "Page text exceeds the {MAX_TTS_CHARS}-character narration limit."
        )));
    }

    let text_chunks = chunk_text_for_limit(&script, TTS_CHUNK_MAX_CHARS);
    if text_chunks.is_empty() {
        return Err(AiError::BadInput("No speakable text found on this page.".to_string()));
    }

    let mut wav_chunks = Vec::with_capacity(text_chunks.len());
    for chunk in &text_chunks {
        let payload = json!({
            "text": chunk,
            "voice_id": voice_id,
            "slot_idx": -1,
            "speed": speed
        });
        let resp = post_sidecar_json(
            url,
            cfg.tts_api_key.as_deref(),
            "/api/synthesize",
            &payload,
            cfg.tts_timeout_secs,
            MAX_TTS_RESPONSE_BYTES,
        )?;
        let wav_b64 = resp
            .get("m42_wav_b64")
            .or_else(|| resp.get("wav_b64"))
            .and_then(|s| s.as_str())
            .ok_or_else(|| AiError::UpstreamUnavailable("Audio service did not return WAV data.".to_string()))?;
        let raw_wav = decode_base64(wav_b64)
            .map_err(|_| AiError::UpstreamUnavailable("Audio service returned invalid base64 audio.".to_string()))?;
        let parsed = parse_pcm16_wav(&raw_wav).map_err(AiError::UpstreamUnavailable)?;
        wav_chunks.push(parsed);
    }

    let (stitched_wav, duration_sec) =
        stitch_pcm16_wavs(&wav_chunks, TTS_INTER_CHUNK_SILENCE_MS).map_err(AiError::BadInput)?;
    let filename = format!("narration-{}.wav", sanitize_slug_for_filename(slug));
    let alt = if title.is_empty() {
        "Audio narration".to_string()
    } else {
        format!("Audio narration: {title}")
    };
    let asset = storage
        .save_media_in_folder(
            &filename,
            "audio/wav",
            &alt,
            "Generated audio edition",
            "/audio",
            &stitched_wav,
        )
        .map_err(AiError::BadInput)?;

    Ok(json!({
        "status": "ok",
        "tool": "tts",
        "asset": asset,
        "audio_url": asset.url,
        "duration_sec": duration_sec,
        "chunks_synthesized": text_chunks.len(),
        "voice_id": voice_id,
        "latency_ms": started.elapsed().as_millis() as u64
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeeml_cms_core::blocks::FaqItem;

    fn make_pcm16_wav(sample_rate: u32, channels: u16, pcm_samples: &[i16]) -> Vec<u8> {
        let mut pcm = Vec::with_capacity(pcm_samples.len() * 2);
        for &s in pcm_samples {
            pcm.extend_from_slice(&s.to_le_bytes());
        }
        let mut out = Vec::with_capacity(44 + pcm.len());
        let riff_size = (36 + pcm.len()) as u32;
        let byte_rate = sample_rate * (channels as u32) * 2;
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&riff_size.to_le_bytes());
        out.extend_from_slice(b"WAVE");
        out.extend_from_slice(b"fmt ");
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&channels.to_le_bytes());
        out.extend_from_slice(&sample_rate.to_le_bytes());
        out.extend_from_slice(&byte_rate.to_le_bytes());
        out.extend_from_slice(&(channels * 2).to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
        out.extend_from_slice(&pcm);
        out
    }

    #[test]
    fn extracts_clean_spoken_prose_and_skips_code() {
        let blocks = vec![
            Block::Hero {
                heading: "Fast Rust CMS".to_string(),
                subheading: "Read the [guide](/docs) and **build fast**.".to_string(),
                cta_label: None,
                cta_href: None,
                align: None,
                image_src: None,
                image_alt: None,
            },
            Block::CodeBlock {
                heading: Some("Install".to_string()),
                language: "bash".to_string(),
                code: "cargo build --release".to_string(),
            },
            Block::RichText {
                heading: Some("Overview".to_string()),
                heading_level: 2,
                paragraphs: vec!["Check `config.rs` at https://example.com/secret for details.".to_string()],
            },
            Block::Faq {
                heading: "FAQ".to_string(),
                items: vec![FaqItem {
                    question: "Does it scale?".to_string(),
                    answer: "Yes, easily.".to_string(),
                }],
            },
        ];
        let text = extract_spoken_text_from_blocks("Fast Rust CMS", &blocks);
        assert!(text.contains("Fast Rust CMS."));
        assert!(text.contains("Read the guide and build fast."));
        assert!(text.contains("Check config.rs at for details."));
        assert!(text.contains("Does it scale?"));
        assert!(!text.contains("cargo build"));
        assert!(!text.contains("https://example.com"));
        assert!(!text.contains("**"));
    }

    #[test]
    fn stitches_wav_chunks_and_rejects_corrupt_bytes() {
        let w1 = make_pcm16_wav(24000, 1, &[100, -100, 200, -200]);
        let w2 = make_pcm16_wav(24000, 1, &[300, -300]);
        let p1 = parse_pcm16_wav(&w1).expect("parse wav 1");
        let p2 = parse_pcm16_wav(&w2).expect("parse wav 2");
        let (stitched, dur) = stitch_pcm16_wavs(&[p1, p2], 100).expect("stitch");
        assert!(dur >= 1);
        let parsed = parse_pcm16_wav(&stitched).expect("re-parse stitched");
        assert_eq!(parsed.sample_rate, 24000);
        // 4 samples + 2400 silence samples (100ms @ 24kHz) + 2 samples = 2406 samples = 4812 bytes
        assert_eq!(parsed.pcm16_bytes.len(), (4 + 2400 + 2) * 2);
        assert!(parse_pcm16_wav(b"<html>not wav</html>").is_err());
    }

    #[test]
    fn builds_word_diff_and_chunks_long_text() {
        let diff = build_word_diff("the quick brown fox", "the fast brown dog");
        assert!(diff.iter().any(|t| t.op == "del" && t.text == "quick"));
        assert!(diff.iter().any(|t| t.op == "ins" && t.text == "fast"));
        assert!(diff.iter().any(|t| t.op == "del" && t.text == "fox"));
        assert!(diff.iter().any(|t| t.op == "ins" && t.text == "dog"));

        let long = "This is a clear test sentence that explains the feature well. ".repeat(30);
        let chunks = chunk_text_for_limit(&long, 300);
        assert!(chunks.len() > 2);
        assert!(chunks.iter().all(|c| c.chars().count() <= 300));
    }

    #[test]
    fn decodes_chunked_http_body() {
        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let out = decode_chunked_body(chunked, 1024).expect("decode chunked");
        assert_eq!(out, b"hello world");
    }

    #[test]
    fn concurrency_slot_guard_enforces_cap_and_releases() {
        let g1 = AiSlotGuard::try_acquire(1).expect("first slot");
        assert!(AiSlotGuard::try_acquire(1).is_none());
        drop(g1);
        let g2 = AiSlotGuard::try_acquire(1).expect("released slot");
        drop(g2);
    }

    #[test]
    fn rewrite_plausibility_guard_blocks_hallucination_and_accepts_paraphrases() {
        let orig = "This sentense have two clear grammar mistake and we should make it very clear and concise for every reader reading today.";
        let good = "This sentence has two grammar mistakes and should be very clear and concise for today's readers.";
        let hallucinated = r#"A lot of people are confused about the difference between "per" and "per. ")"#;
        assert!(is_plausible_rewrite(orig, good));
        assert!(!is_plausible_rewrite(orig, hallucinated));
        assert!(!is_plausible_rewrite(orig, ""));
    }
}
