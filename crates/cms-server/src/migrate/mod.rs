//! Pure-Rust CMS Migration Engine (`v1.3.0`).

pub mod csv_json;
pub mod ghost;
pub mod html_to_blocks;
pub mod markdown;
pub mod md_to_blocks;
pub mod media;
pub mod plan;
pub mod runner;
pub mod sitemap;
pub mod wp_api;
pub mod wxr;

use serde::{Deserialize, Serialize};
use zeeml_cms_core::{Block, ContentEntry};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MigrationSource {
    WordpressWxr,
    WordpressApi,
    GhostJson,
    Markdown,
    CsvJson,
    Sitemap,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    Skip,
    Overwrite,
    Suffix,
}

impl Default for ConflictPolicy {
    fn default() -> Self {
        Self::Skip
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StatusPolicy {
    Draft,
    Preserve,
}

impl Default for StatusPolicy {
    fn default() -> Self {
        Self::Draft
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MediaPolicy {
    KeepExternal,
    Download,
}

impl Default for MediaPolicy {
    fn default() -> Self {
        Self::KeepExternal
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationOptions {
    #[serde(default = "default_target_collection")]
    pub target_collection: String,
    #[serde(default)]
    pub slug_prefix: String,
    #[serde(default)]
    pub status_policy: StatusPolicy,
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
    #[serde(default = "default_true")]
    pub generate_redirects: bool,
    #[serde(default)]
    pub media_policy: MediaPolicy,
}

fn default_target_collection() -> String {
    "posts".to_string()
}

fn default_true() -> bool {
    true
}

impl Default for MigrationOptions {
    fn default() -> Self {
        Self {
            target_collection: default_target_collection(),
            slug_prefix: String::new(),
            status_policy: StatusPolicy::Draft,
            conflict_policy: ConflictPolicy::Skip,
            generate_redirects: true,
            media_policy: MediaPolicy::KeepExternal,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlannedRedirect {
    pub from_path: String,
    pub to_path: String,
    pub status_code: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaRef {
    pub url: String,
    pub alt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvertedDocument {
    pub entry: ContentEntry,
    pub source_url: Option<String>,
    pub redirects: Vec<PlannedRedirect>,
    pub media_refs: Vec<MediaRef>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct BlockConversionResult {
    pub blocks: Vec<Block>,
    pub extracted_h1: Option<String>,
    pub media_urls: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

/// Decodes common HTML named entities plus decimal (`&#NNN;`) and hex (`&#xHHH;`) numeric entities.
pub fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_semi) = input[i..].find(';') {
                if rel_semi > 1 && rel_semi <= 12 {
                    let entity = &input[i + 1..i + rel_semi];
                    let decoded = decode_single_entity(entity);
                    if let Some(ch_str) = decoded {
                        out.push_str(&ch_str);
                        i += rel_semi + 1;
                        continue;
                    }
                }
            }
        }
        let Some(ch) = input[i..].chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_single_entity(entity: &str) -> Option<String> {
    if let Some(num) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
        let code = u32::from_str_radix(num, 16).ok()?;
        let ch = char::from_u32(code)?;
        return Some(ch.to_string());
    }
    if let Some(num) = entity.strip_prefix('#') {
        let code = num.parse::<u32>().ok()?;
        let ch = char::from_u32(code)?;
        return Some(ch.to_string());
    }
    let s = match entity {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => " ",
        "mdash" => "—",
        "ndash" => "–",
        "hellip" => "…",
        "lsquo" => "‘",
        "rsquo" => "’",
        "ldquo" => "“",
        "rdquo" => "”",
        "copy" => "©",
        "reg" => "®",
        "trade" => "™",
        _ => return None,
    };
    Some(s.to_string())
}

/// Normalizes a raw path or full URL into a clean lowercase ZeeML slug starting with `/`.
pub fn normalize_migrated_slug(raw: &str, prefix: &str) -> String {
    let mut s = raw.trim();
    if let Some(after_scheme) = s.split_once("://").map(|(_, rest)| rest) {
        s = after_scheme
            .find('/')
            .map(|idx| &after_scheme[idx..])
            .unwrap_or("/");
    }
    s = s.split('?').next().unwrap_or(s);
    s = s.split('#').next().unwrap_or(s);

    let clean_path = sanitize_path_segments(s);
    let clean_prefix = sanitize_path_segments(prefix);

    let combined = if clean_prefix == "/" {
        clean_path
    } else if clean_path == "/" {
        clean_prefix
    } else if clean_path == clean_prefix || clean_path.starts_with(&format!("{clean_prefix}/")) {
        clean_path
    } else {
        format!("{clean_prefix}{clean_path}")
    };

    if combined.is_empty() {
        "/".to_string()
    } else {
        combined
    }
}

fn sanitize_path_segments(raw: &str) -> String {
    let mut segments = Vec::new();
    for part in raw.split('/') {
        let mut seg = String::with_capacity(part.len());
        let mut last_dash = false;
        for c in part.trim().chars() {
            if c.is_ascii_alphanumeric() {
                seg.push(c.to_ascii_lowercase());
                last_dash = false;
            } else if c == '_' || c == '-' || c.is_whitespace() || c == '.' {
                if !seg.is_empty() && !last_dash {
                    seg.push('-');
                    last_dash = true;
                }
            }
        }
        let seg = seg.trim_matches('-').to_string();
        if !seg.is_empty() {
            segments.push(seg);
        }
    }
    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

/// Selects and cleans a meta description (`<= 158` chars at a word boundary) for migrated content.
pub fn extract_meta_description(
    explicit: Option<&str>,
    excerpt: Option<&str>,
    blocks: &[Block],
    fallback_title: &str,
) -> String {
    let candidates = [explicit, excerpt];
    for cand in candidates.into_iter().flatten() {
        let clean = collapse_ws(cand);
        if !clean.is_empty() {
            return truncate_word_boundary(&clean, 158);
        }
    }

    for block in blocks {
        match block {
            Block::RichText { paragraphs, .. } => {
                for p in paragraphs {
                    let trimmed = p.trim();
                    if trimmed.is_empty()
                        || trimmed.starts_with("- ")
                        || trimmed.starts_with("1. ")
                    {
                        continue;
                    }
                    let plain = strip_inline_md_syntax(trimmed);
                    let clean = collapse_ws(&plain);
                    if clean.chars().count() >= 25 {
                        return truncate_word_boundary(&clean, 158);
                    }
                }
            }
            Block::Hero { subheading, .. } => {
                let clean = collapse_ws(subheading);
                if clean.chars().count() >= 25 {
                    return truncate_word_boundary(&clean, 158);
                }
            }
            Block::Callout { body, .. } => {
                let clean = collapse_ws(&strip_inline_md_syntax(body));
                if clean.chars().count() >= 25 {
                    return truncate_word_boundary(&clean, 158);
                }
            }
            _ => {}
        }
    }

    let fallback = collapse_ws(fallback_title);
    if !fallback.is_empty() {
        truncate_word_boundary(&fallback, 158)
    } else {
        "Migrated page content.".to_string()
    }
}

pub(crate) fn collapse_ws(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn strip_inline_md_syntax(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '[' {
            if let Some(close_br) = chars[i + 1..].iter().position(|&c| c == ']') {
                let label_end = i + 1 + close_br;
                if label_end + 1 < chars.len() && chars[label_end + 1] == '(' {
                    if let Some(close_pa) = chars[label_end + 2..].iter().position(|&c| c == ')') {
                        for &c in &chars[i + 1..label_end] {
                            out.push(c);
                        }
                        i = label_end + 2 + close_pa + 1;
                        continue;
                    }
                }
            }
        }
        if matches!(chars[i], '*' | '`') {
            i += 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn truncate_word_boundary(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        return text.to_string();
    }
    let prefix: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    let trimmed = if let Some(sp) = prefix.rfind(' ') {
        if sp >= max_chars / 2 {
            prefix[..sp].trim_end_matches([',', ';', ':', '-', ' '])
        } else {
            prefix.trim_end()
        }
    } else {
        prefix.trim_end()
    };
    format!("{trimmed}…")
}

/// Normalizes a raw date/timestamp string into `YYYY-MM-DDTHH:MM:SSZ` UTC format.
/// Accepts ISO-8601, WordPress `YYYY-MM-DD HH:MM:SS`, and date-only `YYYY-MM-DD`.
pub fn normalize_iso_timestamp(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t.starts_with("0000-00-00") {
        return crate::server::now_iso_utc();
    }
    let bytes = t.as_bytes();
    let looks_like_date = bytes.len() >= 10
        && bytes[0..4].iter().all(|b| b.is_ascii_digit())
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(|b| b.is_ascii_digit());
    if !looks_like_date {
        return crate::server::now_iso_utc();
    }
    let date_part = &t[..10];
    if bytes.len() >= 19
        && (bytes[10] == b'T' || bytes[10] == b't' || bytes[10] == b' ')
        && bytes[11..13].iter().all(|b| b.is_ascii_digit())
        && bytes[13] == b':'
        && bytes[14..16].iter().all(|b| b.is_ascii_digit())
        && bytes[16] == b':'
        && bytes[17..19].iter().all(|b| b.is_ascii_digit())
    {
        return format!("{date_part}T{}Z", &t[11..19]);
    }
    format!("{date_part}T00:00:00Z")
}

/// Extracts a clean leading-`/` path from a full URL or path string (strips scheme/host, query, fragment).
/// Preserves original segment casing for accurate `301` redirect `from_path` matching.
pub fn extract_url_path(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.find('/').map(|idx| &rest[idx..]).unwrap_or("/");
    }
    s = s.split('?').next().unwrap_or(s);
    s = s.split('#').next().unwrap_or(s);
    if !s.starts_with('/') {
        return None;
    }
    let segments: Vec<&str> = s
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect();
    if segments.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", segments.join("/")))
    }
}

/// Builds a deterministic, URL-safe entry ID for migrated documents.
pub fn build_entry_id(source_tag: &str, slug: &str) -> String {
    let clean_src: String = source_tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let src = if clean_src.is_empty() {
        "import"
    } else {
        clean_src.as_str()
    };
    let clean_slug: String = slug
        .trim_matches('/')
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    let collapsed = clean_slug
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let base = if collapsed.is_empty() { "home" } else { collapsed.as_str() };
    format!("mig-{src}-{base}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_html_entities_handles_named_decimal_and_hex() {
        assert_eq!(
            decode_html_entities("Tom &amp; Jerry &lt;3&gt; &quot;hi&quot; &#39;ok&#39; &#x2014; &mdash; &nbsp;end"),
            "Tom & Jerry <3> \"hi\" 'ok' — —  end"
        );
        assert_eq!(decode_html_entities("no entities here"), "no entities here");
        assert_eq!(decode_html_entities("unknown &bogus; kept"), "unknown &bogus; kept");
    }

    #[test]
    fn normalize_migrated_slug_strips_origin_query_and_applies_prefix() {
        assert_eq!(
            normalize_migrated_slug("https://old.example.com/2024/03/My_First Post/?ref=rss#top", "/blog"),
            "/blog/2024/03/my-first-post"
        );
        assert_eq!(
            normalize_migrated_slug("/blog/already-prefixed/", "/blog"),
            "/blog/already-prefixed"
        );
        assert_eq!(normalize_migrated_slug("/", ""), "/");
        assert_eq!(normalize_migrated_slug("https://old.example.com/", "/docs"), "/docs");
    }

    #[test]
    fn extract_meta_description_prefers_explicit_then_first_paragraph_and_truncates() {
        let blocks = vec![Block::RichText {
            heading: Some("Intro".to_string()),
            heading_level: 2,
            paragraphs: vec![
                "- bullet ignored".to_string(),
                "This is a **rich** paragraph with a [safe link](https://zeeml.com) explaining the migration workflow in plain detail.".to_string(),
            ],
        }];
        assert_eq!(
            extract_meta_description(Some("  Explicit SEO summary  "), Some("Excerpt"), &blocks, "Fallback"),
            "Explicit SEO summary"
        );
        assert_eq!(
            extract_meta_description(None, None, &blocks, "Fallback"),
            "This is a rich paragraph with a safe link explaining the migration workflow in plain detail."
        );

        let long_text = "word ".repeat(50);
        let truncated = extract_meta_description(Some(&long_text), None, &[], "Fallback");
        assert!(truncated.chars().count() <= 158);
        assert!(truncated.ends_with('…'));
    }

    #[test]
    fn build_entry_id_is_deterministic_and_clean() {
        assert_eq!(build_entry_id("wp_wxr", "/2024/Hello World/"), "mig-wpwxr-2024-hello-world");
        assert_eq!(build_entry_id("ghost", "/"), "mig-ghost-home");
    }

    #[test]
    fn normalize_iso_timestamp_and_extract_url_path() {
        assert_eq!(normalize_iso_timestamp("2025-04-12 14:30:59"), "2025-04-12T14:30:59Z");
        assert_eq!(normalize_iso_timestamp("2025-04-12T14:30:59.123+05:30"), "2025-04-12T14:30:59Z");
        assert_eq!(normalize_iso_timestamp("2025-04-12"), "2025-04-12T00:00:00Z");
        assert!(normalize_iso_timestamp("0000-00-00 00:00:00").ends_with('Z'));
        assert_eq!(
            extract_url_path("https://old.example.com/2024/03/MyPost/?utm=1#sec"),
            Some("/2024/03/MyPost".to_string())
        );
        assert_eq!(extract_url_path("https://old.example.com/"), Some("/".to_string()));
        assert_eq!(extract_url_path(""), None);
    }
}
