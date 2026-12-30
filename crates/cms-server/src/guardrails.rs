use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use subtle::ConstantTimeEq;

/// Guardrail #10: Blocks loopback, RFC1918 private, link-local, CGNAT, and multicast CIDRs
/// so the built-in site spider and bot verifier cannot be abused for SSRF.
pub fn is_ssrf_safe_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || v4.is_unspecified()
    {
        return false;
    }
    // Block CGNAT 100.64.0.0/10 and 0.0.0.0/8
    if a == 0 || (a == 100 && (64..=127).contains(&b)) {
        return false;
    }
    true
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    let seg0 = v6.segments()[0];
    // Unique local fc00::/7 and link-local fe80::/10
    if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
        return false;
    }
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_public_ipv4(mapped_v4);
    }
    true
}

/// Guardrail #9: Zero-Data-Retention IP redaction (zeroes host bits for telemetry storage).
pub fn redact_ip_zdr(raw_ip: &str) -> String {
    match raw_ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
        Err(_) => "redacted".to_string(),
    }
}

/// Classifies known search/AI crawler user-agent families for Crawler Pulse rollups.
pub fn classify_crawler_ua(user_agent: &str) -> Option<&'static str> {
    let ua = user_agent.to_ascii_lowercase();
    if ua.contains("googlebot")
        || ua.contains("google-inspectiontool")
        || ua.contains("googleother")
        || ua.contains("adsbot-google")
    {
        Some("googlebot")
    } else if ua.contains("bingbot") || ua.contains("adidxbot") || ua.contains("bingpreview") {
        Some("bingbot")
    } else if ua.contains("applebot") {
        Some("applebot")
    } else if ua.contains("duckduckbot") {
        Some("duckduckbot")
    } else if ua.contains("yandexbot") {
        Some("yandexbot")
    } else if ua.contains("gptbot") || ua.contains("oai-searchbot") || ua.contains("chatgpt-user") {
        Some("openai_crawler")
    } else if ua.contains("claudebot") || ua.contains("claude-web") || ua.contains("anthropic-ai") {
        Some("anthropic_crawler")
    } else if ua.contains("perplexitybot") || ua.contains("perplexity-user") {
        Some("perplexity_crawler")
    } else if ua.contains("meta-externalagent") || ua.contains("meta-externalfetcher") {
        Some("meta_crawler")
    } else {
        None
    }
}

/// Groups bot families into `"ai"` vs `"search"` for side-by-side analytics rollups.
pub fn classify_bot_category(bot_family: &str) -> &'static str {
    match bot_family {
        "openai_crawler" | "anthropic_crawler" | "perplexity_crawler" | "meta_crawler" => "ai",
        _ => "search",
    }
}

/// Constant-time comparison via SHA-256 digests and `subtle::ConstantTimeEq`
/// to prevent timing leaks on both token contents and length.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    bool::from(ha.ct_eq(&hb))
}

fn origin_host_matches(url_like: &str, host: &str) -> bool {
    let stripped = url_like
        .trim()
        .strip_prefix("https://")
        .or_else(|| url_like.trim().strip_prefix("http://"))
        .unwrap_or("");
    let extracted = stripped.split('/').next().unwrap_or("");
    !extracted.is_empty() && extracted.eq_ignore_ascii_case(host)
}

/// CSRF Origin check for browser write requests: if an `Origin` header is present,
/// its host[:port] must match the request's `Host` header.
#[cfg(test)]
pub fn is_same_origin_csrf_safe(origin_hdr: Option<&str>, host_hdr: Option<&str>) -> bool {
    let Some(origin) = origin_hdr.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return true; // Non-browser CLI/server clients without Origin header
    };
    let Some(host) = host_hdr.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return false;
    };
    origin_host_matches(origin, host)
}

/// Extended CSRF check adding `Sec-Fetch-Site` and `Referer` verification, and requiring
/// at least one same-origin browser signal on cookie-authenticated write requests.
pub fn is_same_origin_csrf_safe_ext(
    origin_hdr: Option<&str>,
    referer_hdr: Option<&str>,
    sec_fetch_site_hdr: Option<&str>,
    host_hdr: Option<&str>,
    cookie_auth: bool,
) -> bool {
    let origin = origin_hdr.map(|s| s.trim()).filter(|s| !s.is_empty());
    let referer = referer_hdr.map(|s| s.trim()).filter(|s| !s.is_empty());
    let sfs = sec_fetch_site_hdr.map(|s| s.trim()).filter(|s| !s.is_empty());
    let host = host_hdr.map(|s| s.trim()).filter(|s| !s.is_empty());

    if let Some(o) = origin {
        let Some(h) = host else { return false; };
        if !origin_host_matches(o, h) {
            return false;
        }
    }
    if let Some(site) = sfs {
        if site.eq_ignore_ascii_case("cross-site") {
            return false;
        }
    }
    if let Some(r) = referer {
        let Some(h) = host else { return false; };
        if !origin_host_matches(r, h) {
            return false;
        }
    }
    if cookie_auth && origin.is_none() {
        let sfs_ok = sfs
            .map(|s| s.eq_ignore_ascii_case("same-origin") || s.eq_ignore_ascii_case("none"))
            .unwrap_or(false);
        let referer_ok = referer.is_some();
        if !sfs_ok && !referer_ok {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_private_and_loopback_allows_public() {
        assert!(!is_ssrf_safe_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip("10.0.0.5".parse().unwrap()));
        assert!(!is_ssrf_safe_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_ssrf_safe_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip("::1".parse().unwrap()));
        assert!(!is_ssrf_safe_ip("fe80::1".parse().unwrap()));
        assert!(is_ssrf_safe_ip("1.1.1.1".parse().unwrap()));
        assert!(is_ssrf_safe_ip("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn zdr_redacts_host_octets() {
        assert_eq!(redact_ip_zdr("203.0.113.42"), "203.0.113.0/24");
        assert_eq!(redact_ip_zdr("not-an-ip"), "redacted");
    }

    #[test]
    fn constant_time_eq_and_csrf_origin_guard() {
        assert!(constant_time_eq(b"secret_tok", b"secret_tok"));
        assert!(!constant_time_eq(b"secret_tok", b"secret_toX"));
        assert!(!constant_time_eq(b"short", b"longer"));

        assert!(is_same_origin_csrf_safe(None, Some("127.0.0.1:5090")));
        assert!(is_same_origin_csrf_safe(Some("http://127.0.0.1:5090"), Some("127.0.0.1:5090")));
        assert!(!is_same_origin_csrf_safe(Some("https://evil.com"), Some("127.0.0.1:5090")));
        assert!(!is_same_origin_csrf_safe(Some("null"), Some("127.0.0.1:5090")));

        // Extended CSRF guard
        assert!(!is_same_origin_csrf_safe_ext(None, None, None, Some("127.0.0.1:5090"), true));
        assert!(is_same_origin_csrf_safe_ext(None, None, None, Some("127.0.0.1:5090"), false));
        assert!(is_same_origin_csrf_safe_ext(None, None, Some("same-origin"), Some("127.0.0.1:5090"), true));
        assert!(!is_same_origin_csrf_safe_ext(None, None, Some("cross-site"), Some("127.0.0.1:5090"), true));
        assert!(is_same_origin_csrf_safe_ext(None, Some("http://127.0.0.1:5090/admin"), None, Some("127.0.0.1:5090"), true));
        assert!(!is_same_origin_csrf_safe_ext(None, Some("https://evil.example/x"), None, Some("127.0.0.1:5090"), true));
        assert!(!is_same_origin_csrf_safe_ext(Some("https://evil.example"), None, Some("same-origin"), Some("127.0.0.1:5090"), true));
    }
}
