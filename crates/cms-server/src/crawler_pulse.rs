use crate::guardrails::{classify_bot_category, classify_crawler_ua, redact_ip_zdr};
use crate::storage::{CmsStorage, CrawlEvent};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

const BOT_RANGES_META_KEY: &str = "bot_ip_ranges_v1";
const MAX_FEED_BYTES: usize = 512 * 1024;
const MAX_LOG_LINES_PER_INGEST: usize = 5_000;
const MAX_SINGLE_LOG_LINE_BYTES: usize = 4_096;

/// Allowlisted official published crawler IP range feeds (HTTPS only, SSRF-safe).
pub const OFFICIAL_BOT_FEEDS: &[(&str, &str)] = &[
    (
        "googlebot",
        "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
    ),
    (
        "googlebot",
        "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json",
    ),
    ("bingbot", "https://www.bing.com/toolbox/bingbot.json"),
    ("openai_crawler", "https://openai.com/gptbot.json"),
    ("openai_crawler", "https://openai.com/searchbot.json"),
    ("openai_crawler", "https://openai.com/chatgpt-user.json"),
    ("applebot", "https://search.developer.apple.com/applebot.json"),
    (
        "perplexity_crawler",
        "https://www.perplexity.ai/perplexitybot.json",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrRule {
    V4(u32, u8),
    V6(u128, u8),
}

pub fn parse_cidr(raw: &str) -> Option<CidrRule> {
    let (addr_str, prefix_str) = raw.trim().split_once('/')?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    let ip: IpAddr = addr_str.trim().parse().ok()?;
    match ip {
        IpAddr::V4(v4) if prefix <= 32 => Some(CidrRule::V4(u32::from(v4), prefix)),
        IpAddr::V6(v6) if prefix <= 128 => Some(CidrRule::V6(u128::from(v6), prefix)),
        _ => None,
    }
}

fn cidr_matches(ip: IpAddr, rule: CidrRule) -> bool {
    match (ip, rule) {
        (IpAddr::V4(v4), CidrRule::V4(net, prefix)) => {
            if prefix == 0 {
                return true;
            }
            let mask = !0u32 << (32 - prefix);
            (u32::from(v4) & mask) == (net & mask)
        }
        (IpAddr::V6(v6), CidrRule::V6(net, prefix)) => {
            if prefix == 0 {
                return true;
            }
            let mask = !0u128 << (128 - prefix);
            (u128::from(v6) & mask) == (net & mask)
        }
        _ => false,
    }
}

fn builtin_cidrs_for_family(family: &str) -> &'static [&'static str] {
    match family {
        "googlebot" => &[
            "66.249.64.0/19",
            "66.249.96.0/19",
            "64.233.160.0/19",
            "192.178.0.0/15",
            "2001:4860:4801::/48",
        ],
        "bingbot" => &[
            "40.77.167.0/24",
            "157.55.39.0/24",
            "207.46.13.0/24",
            "52.167.144.0/24",
        ],
        "openai_crawler" => &[
            "23.98.142.176/28",
            "52.230.152.0/24",
            "20.171.206.0/24",
            "20.171.207.0/24",
        ],
        "anthropic_crawler" => &["160.79.104.0/23", "2607:6bc0::/48"],
        "perplexity_crawler" => &["18.97.1.0/24", "44.221.0.0/16"],
        "applebot" => &["17.0.0.0/8", "2620:149:a44::/48"],
        "duckduckbot" => &["40.89.243.0/24", "52.142.26.0/24"],
        "meta_crawler" => &["57.141.0.0/16", "2a03:2880::/32"],
        _ => &[],
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BotRangeStore {
    synced_epoch: Option<u64>,
    ranges: HashMap<String, Vec<String>>,
}

struct BotRangeCache {
    synced_epoch: Option<u64>,
    compiled: HashMap<String, Vec<CidrRule>>,
    total_cidrs: usize,
}

impl BotRangeCache {
    fn from_store(store: &BotRangeStore) -> Self {
        let mut compiled: HashMap<String, Vec<CidrRule>> = HashMap::new();
        for family in [
            "googlebot",
            "bingbot",
            "openai_crawler",
            "anthropic_crawler",
            "perplexity_crawler",
            "applebot",
            "duckduckbot",
            "meta_crawler",
        ] {
            let mut seen = HashSet::new();
            let mut rules = Vec::new();
            for raw in builtin_cidrs_for_family(family) {
                if seen.insert(*raw) {
                    if let Some(r) = parse_cidr(raw) {
                        rules.push(r);
                    }
                }
            }
            if let Some(extra) = store.ranges.get(family) {
                for raw in extra {
                    if seen.insert(raw.as_str()) {
                        if let Some(r) = parse_cidr(raw) {
                            rules.push(r);
                        }
                    }
                }
            }
            compiled.insert(family.to_string(), rules);
        }
        let total_cidrs = compiled.values().map(|v| v.len()).sum();
        Self {
            synced_epoch: store.synced_epoch,
            compiled,
            total_cidrs,
        }
    }
}

fn bot_range_cache() -> &'static RwLock<BotRangeCache> {
    static CACHE: OnceLock<RwLock<BotRangeCache>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(BotRangeCache::from_store(&BotRangeStore::default())))
}

pub fn load_cached_bot_ranges(storage: &CmsStorage) {
    if let Ok(Some(raw)) = storage.get_crawl_meta(BOT_RANGES_META_KEY) {
        if let Ok(store) = serde_json::from_str::<BotRangeStore>(&raw) {
            if let Ok(mut guard) = bot_range_cache().write() {
                *guard = BotRangeCache::from_store(&store);
            }
        }
    }
}

pub fn bot_ranges_meta() -> (Option<u64>, usize) {
    bot_range_cache()
        .read()
        .map(|g| (g.synced_epoch, g.total_cidrs))
        .unwrap_or((None, 0))
}

/// Parses Google/Bing/OpenAI/Apple/Perplexity official JSON IP range feeds (`{"prefixes": [...]}`).
pub fn parse_official_ip_feed_json(bytes: &[u8]) -> Vec<String> {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(prefixes) = v.get("prefixes").and_then(|a| a.as_array()) {
        for item in prefixes {
            if let Some(cidr) = item
                .get("ipv4Prefix")
                .or_else(|| item.get("ipv6Prefix"))
                .and_then(|s| s.as_str())
            {
                if parse_cidr(cidr).is_some() {
                    out.push(cidr.trim().to_string());
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotRangeSyncStatus {
    pub synced_epoch: u64,
    pub total_cidrs: usize,
    pub feeds_ok: usize,
    pub feeds_failed: usize,
    pub errors: Vec<String>,
}

/// Fetches allowlisted official crawler IP range feeds over HTTPS, merges with defaults, and caches in `cms_crawl.redb`.
pub fn sync_official_bot_ranges(storage: &CmsStorage) -> BotRangeSyncStatus {
    let mut merged: HashMap<String, HashSet<String>> = HashMap::new();
    let mut feeds_ok = 0usize;
    let mut feeds_failed = 0usize;
    let mut errors = Vec::new();

    for &(family, url) in OFFICIAL_BOT_FEEDS {
        match crate::updater::fetch_bytes_http(url, MAX_FEED_BYTES, true, false) {
            Ok(bytes) => {
                let cidrs = parse_official_ip_feed_json(&bytes);
                if !cidrs.is_empty() {
                    feeds_ok += 1;
                    let entry = merged.entry(family.to_string()).or_default();
                    for c in cidrs {
                        entry.insert(c);
                    }
                } else {
                    feeds_failed += 1;
                    errors.push(format!("{family}: empty or unrecognized feed at {url}"));
                }
            }
            Err(e) => {
                feeds_failed += 1;
                errors.push(format!("{family}: {e}"));
            }
        }
    }

    let now = now_epoch_sec();
    let mut store = storage
        .get_crawl_meta(BOT_RANGES_META_KEY)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<BotRangeStore>(&s).ok())
        .unwrap_or_default();

    if feeds_ok > 0 {
        for (fam, set) in merged {
            let mut list: Vec<String> = set.into_iter().collect();
            list.sort();
            store.ranges.insert(fam, list);
        }
        store.synced_epoch = Some(now);
        if let Ok(json) = serde_json::to_string(&store) {
            let _ = storage.set_crawl_meta(BOT_RANGES_META_KEY, &json);
        }
        if let Ok(mut guard) = bot_range_cache().write() {
            *guard = BotRangeCache::from_store(&store);
        }
    }

    let (_, total_cidrs) = bot_ranges_meta();
    BotRangeSyncStatus {
        synced_epoch: store.synced_epoch.unwrap_or(now),
        total_cidrs,
        feeds_ok,
        feeds_failed,
        errors,
    }
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || is_v6_unique_local_or_link(v6),
    }
}

fn is_v6_unique_local_or_link(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Verifies whether `raw_ip` matches known built-in or synced official IPv4/IPv6 CIDR blocks for `bot_family`.
/// Returns `(verified, spoof_suspected)`.
pub fn verify_crawler_ip(bot_family: &str, raw_ip: &str) -> (bool, bool) {
    let Ok(ip) = raw_ip.trim().parse::<IpAddr>() else {
        return (false, false);
    };

    let matched = bot_range_cache()
        .read()
        .ok()
        .and_then(|g| g.compiled.get(bot_family).map(|rules| rules.iter().any(|r| cidr_matches(ip, *r))))
        .unwrap_or_else(|| {
            builtin_cidrs_for_family(bot_family)
                .iter()
                .filter_map(|raw| parse_cidr(raw))
                .any(|r| cidr_matches(ip, r))
        });

    if matched {
        (true, false)
    } else if !is_non_public_ip(ip) {
        (false, true)
    } else {
        (false, false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotFamilyStats {
    pub family: String,
    pub category: String,
    pub total: usize,
    pub verified: usize,
    pub spoofed: usize,
    pub waste_hits: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathCrawlStat {
    pub path: String,
    pub hits: usize,
    pub last_status: u16,
    pub avg_ttfb_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DailyCrawlBucket {
    pub date: String,
    pub search_verified: usize,
    pub ai_verified: usize,
    pub spoofed: usize,
    pub waste_hits: usize,
    pub avg_ttfb_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StalePublishedStat {
    pub path: String,
    pub last_googlebot_epoch: u64,
    pub days_since_visit: u64,
    pub total_hits: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlowPathStat {
    pub path: String,
    pub hits: usize,
    pub avg_ttfb_ms: u32,
    pub max_ttfb_ms: u32,
    pub last_status: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WasteBreakdown {
    pub status_404: usize,
    pub status_3xx: usize,
    pub status_5xx: usize,
    pub other_4xx: usize,
    pub spoofed_hits: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrawlerDiagnostics {
    pub proxy_trust_warning: bool,
    pub trusted_proxies_configured: usize,
    pub tailer_enabled: bool,
    pub tailer_paths: Vec<String>,
    pub tailer_last_poll_epoch: Option<u64>,
    pub tailer_lines_read: u64,
    pub tailer_events_ingested: u64,
    pub tailer_last_error: Option<String>,
    pub bot_ranges_last_synced_epoch: Option<u64>,
    pub bot_ranges_cidr_count: usize,
    pub bot_ip_sync_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlerPulseSummary {
    pub total_crawler_hits: usize,
    pub verified_hits: usize,
    pub spoof_suspected_hits: usize,
    pub crawl_budget_waste_hits: usize,
    pub search_bot_hits: usize,
    pub ai_bot_hits: usize,
    pub total_bytes_sent: u64,
    pub avg_ttfb_ms: u32,
    pub p95_ttfb_ms: u32,
    pub edge_cache_hits: usize,
    pub edge_cache_total: usize,
    pub sources: HashMap<String, usize>,
    pub by_family: Vec<BotFamilyStats>,
    pub top_crawled_paths: Vec<PathCrawlStat>,
    pub waste_paths: Vec<PathCrawlStat>,
    pub never_visited_published: Vec<String>,
    pub daily_series: Vec<DailyCrawlBucket>,
    pub stale_published: Vec<StalePublishedStat>,
    pub slow_paths: Vec<SlowPathStat>,
    pub waste_breakdown: WasteBreakdown,
    pub diagnostics: CrawlerDiagnostics,
}

#[allow(clippy::too_many_arguments)]
pub fn build_crawl_event_rich(
    raw_ip: &str,
    user_agent: &str,
    path: &str,
    status: u16,
    source: &str,
    method: &str,
    bytes_sent: u64,
    ttfb_ms: u32,
    cache_status: &str,
    ts_override: Option<u64>,
) -> Option<CrawlEvent> {
    let family = classify_crawler_ua(user_agent)?;
    let (verified, spoof_suspected) = verify_crawler_ip(family, raw_ip);
    let ts = ts_override.unwrap_or_else(now_epoch_sec);
    let clean_path = path
        .split('?')
        .next()
        .unwrap_or(path)
        .split('#')
        .next()
        .unwrap_or(path)
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect::<String>();
    let clean_method = method
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .take(10)
        .collect::<String>()
        .to_ascii_uppercase();
    let clean_cache = cache_status
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(16)
        .collect::<String>()
        .to_ascii_uppercase();
    Some(CrawlEvent {
        ts_epoch_sec: ts,
        path: if clean_path.is_empty() {
            "/".to_string()
        } else {
            clean_path
        },
        status,
        bot_family: family.to_string(),
        ip_prefix: redact_ip_zdr(raw_ip),
        verified,
        spoof_suspected,
        source: source.to_string(),
        method: if clean_method.is_empty() {
            "GET".to_string()
        } else {
            clean_method
        },
        bytes_sent,
        ttfb_ms,
        cache_status: clean_cache,
    })
}

#[allow(dead_code)]
pub fn build_crawl_event(
    raw_ip: &str,
    user_agent: &str,
    path: &str,
    status: u16,
    source: &str,
) -> Option<CrawlEvent> {
    build_crawl_event_rich(raw_ip, user_agent, path, status, source, "GET", 0, 0, "", None)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

fn epoch_to_utc_date(epoch_sec: u64) -> String {
    let z = (epoch_sec / 86_400) as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Parses Nginx/Apache bracket timestamps like `25/Dec/2026:12:00:00 +0000` into UTC epoch seconds.
fn parse_clf_timestamp(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let (dt_part, tz_part) = trimmed.split_once(' ').unwrap_or((trimmed, "+0000"));
    let (date_part, time_part) = dt_part.split_once(':')?;
    let mut dp = date_part.split('/');
    let day: u32 = dp.next()?.parse().ok()?;
    let mon_str = dp.next()?;
    let year: i64 = dp.next()?.parse().ok()?;
    let month: u32 = match mon_str.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let mut tp = time_part.split(':');
    let hour: i64 = tp.next()?.parse().ok()?;
    let min: i64 = tp.next()?.parse().ok()?;
    let sec: i64 = tp.next()?.parse().ok()?;
    let days = days_from_civil(year, month, day);
    let mut epoch = days * 86_400 + hour * 3600 + min * 60 + sec;

    let tz = tz_part.trim();
    if tz.len() == 5 && (tz.starts_with('+') || tz.starts_with('-')) {
        let sign = if tz.starts_with('+') { 1i64 } else { -1i64 };
        if let (Ok(tzh), Ok(tzm)) = (tz[1..3].parse::<i64>(), tz[3..5].parse::<i64>()) {
            epoch -= sign * (tzh * 3600 + tzm * 60);
        }
    }
    if epoch >= 0 {
        Some(epoch as u64)
    } else {
        None
    }
}

fn parse_rt_token_ms(line: &str) -> u32 {
    for key in ["rt=", "request_time=", "upstream_response_time="] {
        if let Some(pos) = line.find(key) {
            let rest = &line[pos + key.len()..];
            let num_str: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(secs) = num_str.parse::<f64>() {
                if secs.is_finite() && secs >= 0.0 {
                    return (secs * 1000.0).round().min(u32::MAX as f64) as u32;
                }
            }
        }
    }
    0
}

fn parse_json_log_line(trimmed: &str, source: &str) -> Option<CrawlEvent> {
    let v = serde_json::from_str::<serde_json::Value>(trimmed).ok()?;

    // Support both Cloudflare NDJSON and Caddy structured JSON access logs
    let ip = v
        .get("ClientIP")
        .or_else(|| v.get("ip"))
        .or_else(|| v.pointer("/request/remote_ip"))
        .or_else(|| v.pointer("/request/client_ip"))
        .and_then(|s| s.as_str())
        .unwrap_or("");
    let path = v
        .get("ClientRequestURI")
        .or_else(|| v.get("path"))
        .or_else(|| v.get("url"))
        .or_else(|| v.pointer("/request/uri"))
        .and_then(|s| s.as_str())
        .unwrap_or("/");
    let method = v
        .get("ClientRequestMethod")
        .or_else(|| v.get("method"))
        .or_else(|| v.pointer("/request/method"))
        .and_then(|s| s.as_str())
        .unwrap_or("GET");
    let status = v
        .get("EdgeResponseStatus")
        .or_else(|| v.get("status"))
        .and_then(|n| n.as_u64())
        .unwrap_or(200) as u16;
    let bytes_sent = v
        .get("EdgeResponseBytes")
        .or_else(|| v.get("bytes_sent"))
        .or_else(|| v.get("size"))
        .and_then(|n| n.as_u64())
        .unwrap_or(0);
    let ttfb_ms = if let Some(ms) = v
        .get("EdgeTimeToFirstByteMs")
        .or_else(|| v.get("ttfb_ms"))
        .and_then(|n| n.as_u64())
    {
        ms.min(u32::MAX as u64) as u32
    } else if let Some(dur_s) = v.get("duration").and_then(|n| n.as_f64()) {
        if dur_s.is_finite() && dur_s >= 0.0 {
            (dur_s * 1000.0).round().min(u32::MAX as f64) as u32
        } else {
            0
        }
    } else {
        0
    };
    let cache_status = v
        .get("CacheCacheStatus")
        .or_else(|| v.get("cache_status"))
        .and_then(|s| s.as_str())
        .unwrap_or("");
    let ua = v
        .get("ClientRequestUserAgent")
        .or_else(|| v.get("user_agent"))
        .or_else(|| v.get("ua"))
        .or_else(|| v.pointer("/request/headers/User-Agent/0"))
        .or_else(|| v.pointer("/request/headers/user-agent/0"))
        .and_then(|s| s.as_str())
        .unwrap_or("");
    let ts_override = v
        .get("EdgeStartTimestamp")
        .and_then(|n| n.as_u64())
        .map(|raw| if raw > 1_000_000_000_000_000 { raw / 1_000_000_000 } else if raw > 1_000_000_000_000 { raw / 1_000 } else { raw })
        .or_else(|| v.get("ts").and_then(|n| n.as_f64()).map(|f| f.max(0.0) as u64))
        .or_else(|| v.get("ts_epoch_sec").and_then(|n| n.as_u64()));

    build_crawl_event_rich(
        ip,
        ua,
        path,
        status,
        source,
        method,
        bytes_sent,
        ttfb_ms,
        cache_status,
        ts_override,
    )
}

/// Parses Nginx/Apache Combined logs, Caddy JSON, or Cloudflare NDJSON lines into ZDR `CrawlEvent`s.
pub fn parse_access_logs_with_source(raw_logs: &str, source: &str) -> Vec<CrawlEvent> {
    let mut events = Vec::new();
    for line in raw_logs.lines().take(MAX_LOG_LINES_PER_INGEST) {
        if line.len() > MAX_SINGLE_LOG_LINE_BYTES {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') {
            if let Some(ev) = parse_json_log_line(trimmed, source) {
                events.push(ev);
            }
            continue;
        }

        // Nginx/Apache Combined: `<ip> - - [time] "METHOD /path HTTP/1.1" <status> <bytes> "<ref>" "<ua>" [rt=0.042]`
        let ip = trimmed.split_whitespace().next().unwrap_or("");
        let ts_override = trimmed
            .find('[')
            .and_then(|s| trimmed[s + 1..].find(']').map(|e| &trimmed[s + 1..s + 1 + e]))
            .and_then(parse_clf_timestamp);

        let mut quoted: Vec<&str> = Vec::new();
        let mut in_q = false;
        let mut start = 0usize;
        for (idx, ch) in trimmed.char_indices() {
            if ch == '"' {
                if !in_q {
                    in_q = true;
                    start = idx + 1;
                } else {
                    quoted.push(&trimmed[start..idx]);
                    in_q = false;
                }
            }
        }
        if quoted.len() >= 3 {
            let req = quoted[0];
            let ua = quoted[2];
            let mut req_parts = req.split_whitespace();
            let method = req_parts.next().unwrap_or("GET");
            let path = req_parts.next().unwrap_or("/");
            let after_req = trimmed
                .find(&format!("\"{req}\""))
                .map(|pos| &trimmed[pos + req.len() + 2..])
                .unwrap_or("");
            let mut num_parts = after_req.split_whitespace();
            let status = num_parts
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(200);
            let bytes_sent = num_parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let ttfb_ms = parse_rt_token_ms(trimmed);
            if let Some(ev) = build_crawl_event_rich(
                ip,
                ua,
                path,
                status,
                source,
                method,
                bytes_sent,
                ttfb_ms,
                "",
                ts_override,
            ) {
                events.push(ev);
            }
        }
    }
    events
}

pub fn parse_access_logs(raw_logs: &str) -> Vec<CrawlEvent> {
    parse_access_logs_with_source(raw_logs, "log_import")
}

#[allow(dead_code)]
pub fn build_crawler_pulse(
    events: &[CrawlEvent],
    published_slugs: &[String],
) -> CrawlerPulseSummary {
    build_crawler_pulse_with_diagnostics(events, published_slugs, CrawlerDiagnostics::default())
}

pub fn build_crawler_pulse_with_diagnostics(
    events: &[CrawlEvent],
    published_slugs: &[String],
    diagnostics: CrawlerDiagnostics,
) -> CrawlerPulseSummary {
    let mut verified_hits = 0usize;
    let mut spoof_suspected_hits = 0usize;
    let mut crawl_budget_waste_hits = 0usize;
    let mut search_bot_hits = 0usize;
    let mut ai_bot_hits = 0usize;
    let mut total_bytes_sent = 0u64;
    let mut edge_cache_hits = 0usize;
    let mut edge_cache_total = 0usize;
    let mut ttfb_samples: Vec<u32> = Vec::new();
    let mut waste_breakdown = WasteBreakdown::default();

    let mut fam_map: HashMap<String, BotFamilyStats> = HashMap::new();
    let mut path_map: HashMap<String, (usize, u16, u64, usize)> = HashMap::new();
    let mut slow_map: HashMap<String, (usize, u64, u32, u16)> = HashMap::new();
    let mut waste_map: HashMap<String, (usize, u16, u64, usize)> = HashMap::new();
    let mut sources: HashMap<String, usize> = HashMap::new();
    let mut crawled_set: HashSet<String> = HashSet::new();
    let mut last_googlebot: HashMap<String, (u64, usize)> = HashMap::new();
    let mut daily_map: BTreeMap<String, (usize, usize, usize, usize, u64, usize)> = BTreeMap::new();

    for ev in events {
        let cat = classify_bot_category(&ev.bot_family);
        if cat == "ai" {
            ai_bot_hits += 1;
        } else {
            search_bot_hits += 1;
        }
        if ev.verified {
            verified_hits += 1;
        }
        if ev.spoof_suspected {
            spoof_suspected_hits += 1;
            waste_breakdown.spoofed_hits += 1;
        }
        total_bytes_sent = total_bytes_sent.saturating_add(ev.bytes_sent);
        if ev.ttfb_ms > 0 {
            ttfb_samples.push(ev.ttfb_ms);
        }
        if !ev.cache_status.is_empty() && ev.cache_status != "ORIGIN" {
            edge_cache_total += 1;
            if ev.cache_status == "HIT" {
                edge_cache_hits += 1;
            }
        }
        *sources.entry(ev.source.clone()).or_insert(0) += 1;

        let is_waste = ev.status >= 400 || ev.status == 301 || ev.status == 302;
        if is_waste {
            crawl_budget_waste_hits += 1;
            if ev.status == 404 {
                waste_breakdown.status_404 += 1;
            } else if ev.status == 301 || ev.status == 302 {
                waste_breakdown.status_3xx += 1;
            } else if ev.status >= 500 {
                waste_breakdown.status_5xx += 1;
            } else {
                waste_breakdown.other_4xx += 1;
            }
            let entry = waste_map.entry(ev.path.clone()).or_insert((0, ev.status, 0, 0));
            entry.0 += 1;
            entry.1 = ev.status;
            if ev.ttfb_ms > 0 {
                entry.2 += ev.ttfb_ms as u64;
                entry.3 += 1;
            }
        }
        crawled_set.insert(ev.path.clone());

        if ev.bot_family == "googlebot" && !ev.spoof_suspected {
            let g = last_googlebot.entry(ev.path.clone()).or_insert((0, 0));
            g.0 = g.0.max(ev.ts_epoch_sec);
            g.1 += 1;
        }

        let fam = fam_map
            .entry(ev.bot_family.clone())
            .or_insert_with(|| BotFamilyStats {
                family: ev.bot_family.clone(),
                category: cat.to_string(),
                total: 0,
                verified: 0,
                spoofed: 0,
                waste_hits: 0,
            });
        fam.total += 1;
        if ev.verified {
            fam.verified += 1;
        }
        if ev.spoof_suspected {
            fam.spoofed += 1;
        }
        if is_waste {
            fam.waste_hits += 1;
        }

        let p = path_map.entry(ev.path.clone()).or_insert((0, ev.status, 0, 0));
        p.0 += 1;
        p.1 = ev.status;
        if ev.ttfb_ms > 0 {
            p.2 += ev.ttfb_ms as u64;
            p.3 += 1;
            let sp = slow_map.entry(ev.path.clone()).or_insert((0, 0, 0, ev.status));
            sp.0 += 1;
            sp.1 += ev.ttfb_ms as u64;
            sp.2 = sp.2.max(ev.ttfb_ms);
            sp.3 = ev.status;
        }

        let day_key = epoch_to_utc_date(ev.ts_epoch_sec);
        let d = daily_map.entry(day_key).or_insert((0, 0, 0, 0, 0, 0));
        if ev.verified {
            if cat == "ai" {
                d.1 += 1;
            } else {
                d.0 += 1;
            }
        }
        if ev.spoof_suspected {
            d.2 += 1;
        }
        if is_waste {
            d.3 += 1;
        }
        if ev.ttfb_ms > 0 {
            d.4 += ev.ttfb_ms as u64;
            d.5 += 1;
        }
    }

    let (avg_ttfb_ms, p95_ttfb_ms) = if ttfb_samples.is_empty() {
        (0, 0)
    } else {
        let sum: u64 = ttfb_samples.iter().map(|&v| v as u64).sum();
        let avg = (sum / ttfb_samples.len() as u64) as u32;
        ttfb_samples.sort_unstable();
        let idx = ((ttfb_samples.len() as f64) * 0.95).ceil() as usize;
        let p95 = ttfb_samples[idx.saturating_sub(1).min(ttfb_samples.len() - 1)];
        (avg, p95)
    };

    let mut by_family: Vec<BotFamilyStats> = fam_map.into_values().collect();
    by_family.sort_by(|a, b| b.total.cmp(&a.total));

    let mut top_crawled_paths: Vec<PathCrawlStat> = path_map
        .into_iter()
        .map(|(path, (hits, last_status, ttfb_sum, ttfb_n))| PathCrawlStat {
            path,
            hits,
            last_status,
            avg_ttfb_ms: if ttfb_n > 0 { (ttfb_sum / ttfb_n as u64) as u32 } else { 0 },
        })
        .collect();
    top_crawled_paths.sort_by(|a, b| b.hits.cmp(&a.hits));
    top_crawled_paths.truncate(20);

    let mut waste_paths: Vec<PathCrawlStat> = waste_map
        .into_iter()
        .map(|(path, (hits, last_status, ttfb_sum, ttfb_n))| PathCrawlStat {
            path,
            hits,
            last_status,
            avg_ttfb_ms: if ttfb_n > 0 { (ttfb_sum / ttfb_n as u64) as u32 } else { 0 },
        })
        .collect();
    waste_paths.sort_by(|a, b| b.hits.cmp(&a.hits));
    waste_paths.truncate(20);

    let mut slow_paths: Vec<SlowPathStat> = slow_map
        .into_iter()
        .map(|(path, (hits, sum, max_ttfb_ms, last_status))| SlowPathStat {
            path,
            hits,
            avg_ttfb_ms: (sum / hits.max(1) as u64) as u32,
            max_ttfb_ms,
            last_status,
        })
        .collect();
    slow_paths.sort_by(|a, b| b.avg_ttfb_ms.cmp(&a.avg_ttfb_ms));
    slow_paths.truncate(15);

    let never_visited_published: Vec<String> = published_slugs
        .iter()
        .filter(|slug| !crawled_set.contains(*slug))
        .cloned()
        .collect();

    let now = now_epoch_sec();
    let mut stale_published: Vec<StalePublishedStat> = published_slugs
        .iter()
        .filter_map(|slug| {
            let (last_ts, hits) = last_googlebot.get(slug)?;
            let days = now.saturating_sub(*last_ts) / 86_400;
            Some(StalePublishedStat {
                path: slug.clone(),
                last_googlebot_epoch: *last_ts,
                days_since_visit: days,
                total_hits: *hits,
            })
        })
        .collect();
    stale_published.sort_by(|a, b| a.last_googlebot_epoch.cmp(&b.last_googlebot_epoch));
    stale_published.truncate(20);

    let mut daily_series: Vec<DailyCrawlBucket> = daily_map
        .into_iter()
        .map(|(date, (sv, av, sp, w, t_sum, t_n))| DailyCrawlBucket {
            date,
            search_verified: sv,
            ai_verified: av,
            spoofed: sp,
            waste_hits: w,
            avg_ttfb_ms: if t_n > 0 { (t_sum / t_n as u64) as u32 } else { 0 },
        })
        .collect();
    if daily_series.len() > 30 {
        daily_series = daily_series.split_off(daily_series.len() - 30);
    }

    let (synced_epoch, cidr_count) = bot_ranges_meta();
    let mut diag = diagnostics;
    if diag.bot_ranges_last_synced_epoch.is_none() {
        diag.bot_ranges_last_synced_epoch = synced_epoch;
    }
    if diag.bot_ranges_cidr_count == 0 {
        diag.bot_ranges_cidr_count = cidr_count;
    }

    CrawlerPulseSummary {
        total_crawler_hits: events.len(),
        verified_hits,
        spoof_suspected_hits,
        crawl_budget_waste_hits,
        search_bot_hits,
        ai_bot_hits,
        total_bytes_sent,
        avg_ttfb_ms,
        p95_ttfb_ms,
        edge_cache_hits,
        edge_cache_total,
        sources,
        by_family,
        top_crawled_paths,
        waste_paths,
        never_visited_published,
        daily_series,
        stale_published,
        slow_paths,
        waste_breakdown,
        diagnostics: diag,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nginx_and_cloudflare_logs_and_detects_spoofed_bots() {
        let sample = concat!(
            "66.249.66.1 - - [25/Dec/2026:12:00:00 +0000] \"GET / HTTP/1.1\" 200 1234 \"-\" \"Mozilla/5.0 (compatible; Googlebot/2.1)\" rt=0.045\n",
            "198.51.100.77 - - [25/Dec/2026:12:01:00 +0000] \"GET /missing HTTP/1.1\" 404 512 \"-\" \"Mozilla/5.0 (compatible; Googlebot/2.1)\" rt=0.012\n",
            "{\"ClientIP\":\"23.98.142.177\",\"ClientRequestURI\":\"/docs\",\"EdgeResponseStatus\":200,\"EdgeResponseBytes\":4096,\"EdgeTimeToFirstByteMs\":88,\"CacheCacheStatus\":\"HIT\",\"ClientRequestUserAgent\":\"GPTBot/1.0\"}\n",
            "{\"request\":{\"remote_ip\":\"2001:4860:4801:10::1\",\"uri\":\"/guide\",\"method\":\"GET\",\"headers\":{\"User-Agent\":[\"Mozilla/5.0 (compatible; Googlebot/2.1)\"]}},\"status\":200,\"size\":2048,\"duration\":0.120,\"ts\":1766664000}\n"
        );
        let events = parse_access_logs(sample);
        assert_eq!(events.len(), 4);
        assert!(events[0].verified && !events[0].spoof_suspected);
        assert_eq!(events[0].bytes_sent, 1234);
        assert_eq!(events[0].ttfb_ms, 45);
        assert!(!events[1].verified && events[1].spoof_suspected);
        assert!(events[2].verified && events[2].bot_family == "openai_crawler");
        assert_eq!(events[2].cache_status, "HIT");
        assert_eq!(events[2].ttfb_ms, 88);
        assert!(events[3].verified && events[3].bot_family == "googlebot");
        assert_eq!(events[3].ttfb_ms, 120);
        assert_eq!(events[0].ip_prefix, "66.249.66.0/24");

        let pulse = build_crawler_pulse(&events, &["/".to_string(), "/unvisited".to_string()]);
        assert_eq!(pulse.total_crawler_hits, 4);
        assert_eq!(pulse.verified_hits, 3);
        assert_eq!(pulse.spoof_suspected_hits, 1);
        assert_eq!(pulse.crawl_budget_waste_hits, 1);
        assert_eq!(pulse.search_bot_hits, 3);
        assert_eq!(pulse.ai_bot_hits, 1);
        assert_eq!(pulse.edge_cache_hits, 1);
        assert_eq!(pulse.edge_cache_total, 1);
        assert_eq!(pulse.waste_breakdown.status_404, 1);
        assert_eq!(pulse.waste_breakdown.spoofed_hits, 1);
        assert_eq!(pulse.never_visited_published, vec!["/unvisited".to_string()]);
        assert!(!pulse.daily_series.is_empty());
        assert!(!pulse.slow_paths.is_empty());
        assert_eq!(pulse.slow_paths[0].path, "/guide");
        assert_eq!(pulse.stale_published.len(), 1);
        assert_eq!(pulse.stale_published[0].path, "/");
    }

    #[test]
    fn parses_official_ip_feed_json_and_ipv6_cidrs() {
        let feed = br#"{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"},{"ipv6Prefix":"2001:4860:4801::/48"},{"ipv4Prefix":"not-a-cidr"}]}"#;
        let parsed = parse_official_ip_feed_json(feed);
        assert_eq!(parsed.len(), 2);
        let rule = parse_cidr("2001:4860:4801::/48").unwrap();
        assert!(cidr_matches("2001:4860:4801:abcd::5".parse().unwrap(), rule));
        assert!(!cidr_matches("2606:4700::1".parse().unwrap(), rule));
    }

    #[test]
    fn legacy_crawl_event_json_deserializes_backward_compatibly() {
        let legacy = r#"{"ts_epoch_sec":1766664000,"path":"/old","status":200,"bot_family":"googlebot","ip_prefix":"66.249.66.0/24","verified":true,"spoof_suspected":false,"source":"log_import"}"#;
        let ev: CrawlEvent = serde_json::from_str(legacy).expect("legacy CrawlEvent parses");
        assert_eq!(ev.method, "GET");
        assert_eq!(ev.bytes_sent, 0);
        assert_eq!(ev.ttfb_ms, 0);
        assert_eq!(ev.cache_status, "");
    }
}
