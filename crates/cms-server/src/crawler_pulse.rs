use crate::guardrails::{classify_crawler_ua, redact_ip_zdr};
use crate::storage::CrawlEvent;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotFamilyStats {
    pub family: String,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlerPulseSummary {
    pub total_crawler_hits: usize,
    pub verified_hits: usize,
    pub spoof_suspected_hits: usize,
    pub crawl_budget_waste_hits: usize,
    pub by_family: Vec<BotFamilyStats>,
    pub top_crawled_paths: Vec<PathCrawlStat>,
    pub waste_paths: Vec<PathCrawlStat>,
    pub never_visited_published: Vec<String>,
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: [u8; 4], prefix_len: u8) -> bool {
    let ip_u = u32::from(ip);
    let net_u = u32::from(Ipv4Addr::from(net));
    let mask = if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    };
    (ip_u & mask) == (net_u & mask)
}

/// Verifies whether `raw_ip` matches known published IPv4 CIDR blocks for `bot_family`.
/// Returns `(verified, spoof_suspected)`.
pub fn verify_crawler_ip(bot_family: &str, raw_ip: &str) -> (bool, bool) {
    let Ok(ip) = raw_ip.trim().parse::<IpAddr>() else {
        return (false, false);
    };
    let IpAddr::V4(v4) = ip else {
        return (false, false);
    };

    let matched = match bot_family {
        "googlebot" => {
            ipv4_in_cidr(v4, [66, 249, 64, 0], 19)
                || ipv4_in_cidr(v4, [66, 249, 96, 0], 19)
                || ipv4_in_cidr(v4, [64, 233, 160, 0], 19)
                || ipv4_in_cidr(v4, [192, 178, 0, 0], 15)
        }
        "bingbot" => {
            ipv4_in_cidr(v4, [40, 77, 167, 0], 24)
                || ipv4_in_cidr(v4, [157, 55, 39, 0], 24)
                || ipv4_in_cidr(v4, [207, 46, 13, 0], 24)
                || ipv4_in_cidr(v4, [52, 167, 144, 0], 24)
        }
        "openai_crawler" => {
            ipv4_in_cidr(v4, [23, 98, 142, 176], 28)
                || ipv4_in_cidr(v4, [52, 230, 152, 0], 24)
                || ipv4_in_cidr(v4, [20, 171, 206, 0], 24)
                || ipv4_in_cidr(v4, [20, 171, 207, 0], 24)
        }
        "anthropic_crawler" => ipv4_in_cidr(v4, [160, 79, 104, 0], 23),
        "perplexity_crawler" => ipv4_in_cidr(v4, [18, 97, 1, 0], 24),
        "applebot" => ipv4_in_cidr(v4, [17, 0, 0, 0], 8),
        _ => false,
    };

    if matched {
        (true, false)
    } else if !v4.is_loopback() && !v4.is_private() && !v4.is_link_local() && !v4.is_unspecified() {
        // Non-local IP claiming a known search/AI crawler UA outside its known IP ranges
        (false, true)
    } else {
        // Local/private loopback traffic during dev testing
        (false, false)
    }
}

pub fn build_crawl_event(
    raw_ip: &str,
    user_agent: &str,
    path: &str,
    status: u16,
    source: &str,
) -> Option<CrawlEvent> {
    let family = classify_crawler_ua(user_agent)?;
    let (verified, spoof_suspected) = verify_crawler_ip(family, raw_ip);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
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
    Some(CrawlEvent {
        ts_epoch_sec: ts,
        path: if clean_path.is_empty() { "/".to_string() } else { clean_path },
        status,
        bot_family: family.to_string(),
        ip_prefix: redact_ip_zdr(raw_ip),
        verified,
        spoof_suspected,
        source: source.to_string(),
    })
}

const MAX_LOG_LINES_PER_INGEST: usize = 5_000;
const MAX_SINGLE_LOG_LINE_BYTES: usize = 4_096;

/// Parses Nginx/Apache Combined logs or NDJSON/Cloudflare log lines into ZDR `CrawlEvent`s.
pub fn parse_access_logs(raw_logs: &str) -> Vec<CrawlEvent> {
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
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                let ip = v
                    .get("ClientIP")
                    .or_else(|| v.get("ip"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                let path = v
                    .get("ClientRequestURI")
                    .or_else(|| v.get("path"))
                    .or_else(|| v.get("url"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("/");
                let status = v
                    .get("EdgeResponseStatus")
                    .or_else(|| v.get("status"))
                    .and_then(|n| n.as_u64())
                    .unwrap_or(200) as u16;
                let ua = v
                    .get("ClientRequestUserAgent")
                    .or_else(|| v.get("user_agent"))
                    .or_else(|| v.get("ua"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                if let Some(ev) = build_crawl_event(ip, ua, path, status, "log_import") {
                    events.push(ev);
                }
            }
            continue;
        }

        // Nginx/Apache Combined: `<ip> - - [time] "METHOD /path HTTP/1.1" <status> <bytes> "<ref>" "<ua>"`
        let ip = trimmed.split_whitespace().next().unwrap_or("");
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
            let path = req.split_whitespace().nth(1).unwrap_or("/");
            // Status code sits right after the first quoted request segment
            let after_req = trimmed
                .find(&format!("\"{req}\""))
                .map(|pos| &trimmed[pos + req.len() + 2..])
                .unwrap_or("");
            let status = after_req
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(200);
            if let Some(ev) = build_crawl_event(ip, ua, path, status, "log_import") {
                events.push(ev);
            }
        }
    }
    events
}

pub fn build_crawler_pulse(
    events: &[CrawlEvent],
    published_slugs: &[String],
) -> CrawlerPulseSummary {
    let mut verified_hits = 0usize;
    let mut spoof_suspected_hits = 0usize;
    let mut crawl_budget_waste_hits = 0usize;

    let mut fam_map: HashMap<String, BotFamilyStats> = HashMap::new();
    let mut path_map: HashMap<String, (usize, u16)> = HashMap::new();
    let mut waste_map: HashMap<String, (usize, u16)> = HashMap::new();
    let mut crawled_set: HashSet<String> = HashSet::new();

    for ev in events {
        if ev.verified {
            verified_hits += 1;
        }
        if ev.spoof_suspected {
            spoof_suspected_hits += 1;
        }
        let is_waste = ev.status >= 400 || ev.status == 301 || ev.status == 302;
        if is_waste {
            crawl_budget_waste_hits += 1;
            let entry = waste_map.entry(ev.path.clone()).or_insert((0, ev.status));
            entry.0 += 1;
            entry.1 = ev.status;
        }
        crawled_set.insert(ev.path.clone());

        let fam = fam_map
            .entry(ev.bot_family.clone())
            .or_insert_with(|| BotFamilyStats {
                family: ev.bot_family.clone(),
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

        let p = path_map.entry(ev.path.clone()).or_insert((0, ev.status));
        p.0 += 1;
        p.1 = ev.status;
    }

    let mut by_family: Vec<BotFamilyStats> = fam_map.into_values().collect();
    by_family.sort_by(|a, b| b.total.cmp(&a.total));

    let mut top_crawled_paths: Vec<PathCrawlStat> = path_map
        .into_iter()
        .map(|(path, (hits, last_status))| PathCrawlStat {
            path,
            hits,
            last_status,
        })
        .collect();
    top_crawled_paths.sort_by(|a, b| b.hits.cmp(&a.hits));
    top_crawled_paths.truncate(20);

    let mut waste_paths: Vec<PathCrawlStat> = waste_map
        .into_iter()
        .map(|(path, (hits, last_status))| PathCrawlStat {
            path,
            hits,
            last_status,
        })
        .collect();
    waste_paths.sort_by(|a, b| b.hits.cmp(&a.hits));
    waste_paths.truncate(20);

    let never_visited_published: Vec<String> = published_slugs
        .iter()
        .filter(|slug| !crawled_set.contains(*slug))
        .cloned()
        .collect();

    CrawlerPulseSummary {
        total_crawler_hits: events.len(),
        verified_hits,
        spoof_suspected_hits,
        crawl_budget_waste_hits,
        by_family,
        top_crawled_paths,
        waste_paths,
        never_visited_published,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nginx_and_cloudflare_logs_and_detects_spoofed_bots() {
        let sample = concat!(
            "66.249.66.1 - - [25/Dec/2026:12:00:00 +0000] \"GET / HTTP/1.1\" 200 1234 \"-\" \"Mozilla/5.0 (compatible; Googlebot/2.1)\"\n",
            "198.51.100.77 - - [25/Dec/2026:12:01:00 +0000] \"GET /missing HTTP/1.1\" 404 512 \"-\" \"Mozilla/5.0 (compatible; Googlebot/2.1)\"\n",
            "{\"ClientIP\":\"23.98.142.177\",\"ClientRequestURI\":\"/docs\",\"EdgeResponseStatus\":200,\"ClientRequestUserAgent\":\"GPTBot/1.0\"}\n"
        );
        let events = parse_access_logs(sample);
        assert_eq!(events.len(), 3);
        assert!(events[0].verified && !events[0].spoof_suspected);
        assert!(!events[1].verified && events[1].spoof_suspected);
        assert!(events[2].verified && events[2].bot_family == "openai_crawler");
        assert_eq!(events[0].ip_prefix, "66.249.66.0/24");

        let pulse = build_crawler_pulse(&events, &["/".to_string(), "/unvisited".to_string()]);
        assert_eq!(pulse.total_crawler_hits, 3);
        assert_eq!(pulse.verified_hits, 2);
        assert_eq!(pulse.spoof_suspected_hits, 1);
        assert_eq!(pulse.crawl_budget_waste_hits, 1);
        assert_eq!(pulse.never_visited_published, vec!["/unvisited".to_string()]);
    }
}
