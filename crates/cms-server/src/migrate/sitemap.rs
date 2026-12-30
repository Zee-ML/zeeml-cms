//! Generic `sitemap.xml` (including nested `<sitemapindex>`) & URL List HTML Crawler Importer.

use super::html_to_blocks::{get_attr, html_to_blocks, read_tag, strip_all_tags};
use super::{
    build_entry_id, collapse_ws, decode_html_entities, extract_meta_description, extract_url_path,
    normalize_iso_timestamp, normalize_migrated_slug, ConvertedDocument, MediaRef,
    MigrationOptions, PlannedRedirect, StatusPolicy,
};
use crate::http_client::http_get_bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;
use zeeml_cms_core::blocks::is_safe_url;
use zeeml_cms_core::{ContentEntry, EntryStatus, SeoMeta};

const SITEMAP_TIMEOUT_SECS: u64 = 10;
const SITEMAP_MAX_XML_BYTES: usize = 4 * 1024 * 1024;
const SITEMAP_MAX_HTML_BYTES: usize = 2 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SitemapImportConfig {
    #[serde(default)]
    pub sitemap_url: Option<String>,
    #[serde(default)]
    pub raw_xml_or_urls: Option<String>,
    #[serde(default = "default_sitemap_max_pages")]
    pub max_pages: usize,
    #[serde(default)]
    pub path_filter: String,
    #[serde(default = "default_delay_ms")]
    pub delay_ms: u64,
    #[serde(default)]
    pub allow_local_for_test: bool,
}

fn default_sitemap_max_pages() -> usize {
    50
}

fn default_delay_ms() -> u64 {
    150
}

#[derive(Debug, Clone)]
pub struct SitemapParseOutput {
    pub documents: Vec<ConvertedDocument>,
    pub urls_discovered: usize,
    pub urls_fetched: usize,
    pub global_warnings: Vec<String>,
}

/// Discovers URLs from a `sitemap.xml` URL (with nested `<sitemapindex>` up to depth 2)
/// or raw XML / newline-separated URL list, fetches HTML safely, and converts `<main>`/`<article>` to blocks.
pub fn import_from_sitemap(
    cfg: &SitemapImportConfig,
    options: &MigrationOptions,
) -> Result<SitemapParseOutput, String> {
    let max_pages = cfg.max_pages.clamp(1, 500);
    let mut global_warnings = Vec::new();
    let mut discovered_urls = Vec::new();
    let mut seen_sitemaps = HashSet::new();

    if let Some(ref raw) = cfg.raw_xml_or_urls {
        if !raw.trim().is_empty() {
            collect_from_xml_or_list(
                raw,
                0,
                cfg,
                &mut seen_sitemaps,
                &mut discovered_urls,
                &mut global_warnings,
            );
        }
    } else if let Some(ref url) = cfg.sitemap_url {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err("Provide either sitemap_url or raw_xml_or_urls.".to_string());
        }
        fetch_sitemap_recursive(
            trimmed,
            0,
            cfg,
            &mut seen_sitemaps,
            &mut discovered_urls,
            &mut global_warnings,
        )?;
    } else {
        return Err("Provide either sitemap_url or raw_xml_or_urls.".to_string());
    }

    // Deduplicate & apply optional path_filter prefix
    let filter_norm = cfg.path_filter.trim();
    let mut seen_urls = HashSet::new();
    let mut filtered_urls = Vec::new();
    for u in discovered_urls {
        if !seen_urls.insert(u.clone()) {
            continue;
        }
        if !filter_norm.is_empty() {
            let p = extract_url_path(&u).unwrap_or_default();
            if !p.starts_with(filter_norm) {
                continue;
            }
        }
        filtered_urls.push(u);
        if filtered_urls.len() >= max_pages {
            break;
        }
    }

    let urls_discovered = filtered_urls.len();
    if filtered_urls.is_empty() {
        return Err("No matching page URLs discovered from sitemap/URL list.".to_string());
    }

    let mut documents = Vec::new();
    let mut urls_fetched = 0usize;
    let delay = Duration::from_millis(cfg.delay_ms.min(2000));

    for (idx, page_url) in filtered_urls.iter().enumerate() {
        if idx > 0 && !delay.is_zero() {
            std::thread::sleep(delay);
        }
        match fetch_with_ssrf_redirects(
            page_url,
            "text/html,application/xhtml+xml",
            SITEMAP_MAX_HTML_BYTES,
            cfg.allow_local_for_test,
        ) {
            Ok((final_url, html_bytes)) => {
                urls_fetched += 1;
                let html = String::from_utf8_lossy(&html_bytes);
                let doc = extract_html_document(&html, &final_url, page_url, options);
                documents.push(doc);
            }
            Err(e) => {
                global_warnings.push(format!("Skipped '{page_url}': {e}"));
            }
        }
    }

    if documents.is_empty() {
        return Err("All discovered URLs failed to fetch.".to_string());
    }

    Ok(SitemapParseOutput {
        documents,
        urls_discovered,
        urls_fetched,
        global_warnings,
    })
}

fn fetch_sitemap_recursive(
    url: &str,
    depth: usize,
    cfg: &SitemapImportConfig,
    seen_sitemaps: &mut HashSet<String>,
    out_urls: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if depth > 2 || !seen_sitemaps.insert(url.to_string()) {
        return Ok(());
    }
    let (_, body) = fetch_with_ssrf_redirects(
        url,
        "application/xml,text/xml,*/*",
        SITEMAP_MAX_XML_BYTES,
        cfg.allow_local_for_test,
    )?;
    let xml = String::from_utf8_lossy(&body);
    collect_from_xml_or_list(&xml, depth, cfg, seen_sitemaps, out_urls, warnings);
    Ok(())
}

fn collect_from_xml_or_list(
    raw: &str,
    depth: usize,
    cfg: &SitemapImportConfig,
    seen_sitemaps: &mut HashSet<String>,
    out_urls: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("<sitemapindex") {
        let child_locs = extract_locs_inside(raw, "sitemap");
        for loc in child_locs {
            if depth >= 2 {
                warnings.push(format!("Skipped nested sitemap '{loc}' (max depth 2)."));
                continue;
            }
            if let Err(e) = fetch_sitemap_recursive(&loc, depth + 1, cfg, seen_sitemaps, out_urls, warnings) {
                warnings.push(format!("Failed loading child sitemap '{loc}': {e}"));
            }
        }
        return;
    }
    if lower.contains("<urlset") || lower.contains("<loc>") {
        let page_locs = extract_locs_inside(raw, "url");
        if !page_locs.is_empty() {
            out_urls.extend(page_locs);
        } else {
            out_urls.extend(extract_all_tag_texts(raw, "loc"));
        }
        return;
    }
    // Plain newline-separated URL list fallback
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with("https://") || t.starts_with("http://") {
            out_urls.push(t.to_string());
        }
    }
}

fn fetch_with_ssrf_redirects(
    start_url: &str,
    accept: &str,
    max_bytes: usize,
    allow_local: bool,
) -> Result<(String, Vec<u8>), String> {
    let mut current = start_url.to_string();
    for _ in 0..=MAX_REDIRECT_HOPS {
        let resp = http_get_bytes(
            &current,
            accept,
            &[],
            max_bytes,
            SITEMAP_TIMEOUT_SECS,
            !allow_local,
            allow_local,
        )?;
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = resp.location {
                let next = resolve_relative_url(&current, &loc);
                current = next;
                continue;
            }
        }
        if resp.status != 200 {
            return Err(format!("HTTP {}", resp.status));
        }
        return Ok((current, resp.body));
    }
    Err("Too many redirects (max 2 hops)".to_string())
}

fn resolve_relative_url(base: &str, loc: &str) -> String {
    let trimmed = loc.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    if let Some((scheme, rest)) = base.split_once("://") {
        let origin_end = rest.find('/').unwrap_or(rest.len());
        let origin = format!("{scheme}://{}", &rest[..origin_end]);
        if trimmed.starts_with('/') {
            return format!("{origin}{trimmed}");
        }
        return format!("{origin}/{trimmed}");
    }
    trimmed.to_string()
}

const MAX_SITEMAP_HTML_BYTES: usize = 2 * 1024 * 1024;
const MAX_SITEMAP_SCAN_STEPS: usize = 50_000;

/// Extracts metadata, JSON-LD dates/author, and clean `<main>`/`<article>` body from fetched HTML.
pub fn extract_html_document(
    html: &str,
    final_url: &str,
    requested_url: &str,
    options: &MigrationOptions,
) -> ConvertedDocument {
    let html = if html.len() > MAX_SITEMAP_HTML_BYTES {
        let mut end = MAX_SITEMAP_HTML_BYTES;
        while end > 0 && !html.is_char_boundary(end) {
            end -= 1;
        }
        &html[..end]
    } else {
        html
    };
    let mut meta_title = extract_first_tag_inner(html, "title")
        .map(|s| collapse_ws(&decode_html_entities(&strip_all_tags(&s))));
    let mut meta_desc = None;
    let mut og_title = None;
    let mut og_desc = None;
    let mut og_image = None;
    let mut robots = None;
    let mut canonical = None;

    let mut pos = 0usize;
    while pos < html.len() {
        let Some(lt_rel) = html[pos..].find('<') else {
            break;
        };
        let abs = pos + lt_rel;
        if let Some((name, attrs, _, is_close, t_end)) = read_tag(&html[abs..]) {
            if !is_close {
                if name.eq_ignore_ascii_case("meta") {
                    let m_name = get_attr(&attrs, "name").unwrap_or_default().to_ascii_lowercase();
                    let m_prop = get_attr(&attrs, "property").unwrap_or_default().to_ascii_lowercase();
                    let content = get_attr(&attrs, "content")
                        .map(|c| collapse_ws(&decode_html_entities(&c)))
                        .unwrap_or_default();
                    if !content.is_empty() {
                        if m_name == "description" {
                            meta_desc = Some(content);
                        } else if m_name == "robots" {
                            robots = Some(content);
                        } else if m_prop == "og:title" {
                            og_title = Some(content);
                        } else if m_prop == "og:description" {
                            og_desc = Some(content);
                        } else if m_prop == "og:image" && is_safe_url(&content) {
                            og_image = Some(content);
                        }
                    }
                } else if name.eq_ignore_ascii_case("link") {
                    let rel = get_attr(&attrs, "rel").unwrap_or_default().to_ascii_lowercase();
                    if rel == "canonical" {
                        if let Some(href) = get_attr(&attrs, "href") {
                            canonical = Some(decode_html_entities(&href));
                        }
                    }
                }
            }
            pos = abs + t_end;
        } else {
            pos = abs + 1;
        }
    }

    let (jsonld_pub, jsonld_mod, jsonld_author) = extract_jsonld_hints(html);

    let main_fragment = extract_first_tag_inner(html, "main")
        .or_else(|| extract_first_tag_inner(html, "article"))
        .or_else(|| extract_first_tag_inner(html, "body"))
        .unwrap_or_else(|| html.to_string());
    let cleaned_fragment = strip_boilerplate_sections(&main_fragment);

    let title_fallback = meta_title
        .take()
        .or(og_title)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Migrated Page".to_string());
    let mut conv = html_to_blocks(&cleaned_fragment, &title_fallback);
    let warnings = std::mem::take(&mut conv.warnings);
    let mut media_refs: Vec<MediaRef> = conv
        .media_urls
        .into_iter()
        .map(|(url, alt)| MediaRef { url, alt })
        .collect();
    if let Some(ref img) = og_image {
        media_refs.push(MediaRef {
            url: img.clone(),
            alt: title_fallback.clone(),
        });
    }

    let seo_title = if !title_fallback.trim().is_empty() {
        title_fallback
    } else {
        conv.extracted_h1.clone().unwrap_or_else(|| "Migrated Page".to_string())
    };
    let seo_desc = extract_meta_description(
        meta_desc.as_deref().or(og_desc.as_deref()),
        None,
        &conv.blocks,
        &seo_title,
    );

    let orig_path = extract_url_path(requested_url).unwrap_or_else(|| "/".to_string());
    let slug_src = canonical.as_deref().unwrap_or(final_url);
    let slug = normalize_migrated_slug(slug_src, &options.slug_prefix);
    let status = match options.status_policy {
        StatusPolicy::Draft => EntryStatus::Draft,
        StatusPolicy::Preserve => EntryStatus::Published,
    };

    let mut redirects = Vec::new();
    if options.generate_redirects && orig_path != "/" && orig_path != slug {
        redirects.push(PlannedRedirect {
            from_path: orig_path,
            to_path: slug.clone(),
            status_code: 301,
        });
    }

    let published_at = normalize_iso_timestamp(jsonld_pub.as_deref().unwrap_or(""));
    let updated_at = normalize_iso_timestamp(jsonld_mod.as_deref().unwrap_or(&published_at));

    let entry = ContentEntry {
        id: build_entry_id("sitemap", &slug),
        collection: options.target_collection.clone(),
        slug: slug.clone(),
        status,
        seo: SeoMeta {
            title: seo_title,
            description: seo_desc,
            canonical_path: slug,
            robots,
            og_image,
            og_image_alt: None,
            extra_json_ld: None,
        },
        author: jsonld_author,
        tags: vec![],
        excerpt: None,
        locale: "en".to_string(),
        translation_group: None,
        publish_at: None,
        unpublish_at: None,
        review_stage: None,
        review_note: None,
        custom_fields: BTreeMap::new(),
        template_id: None,
        layout_overrides: None,
        blocks: conv.blocks,
        published_at,
        updated_at,
    };

    ConvertedDocument {
        entry,
        source_url: Some(final_url.to_string()),
        redirects,
        media_refs,
        warnings,
    }
}

fn extract_jsonld_hints(html: &str) -> (Option<String>, Option<String>, Option<String>) {
    let mut pub_date = None;
    let mut mod_date = None;
    let mut author = None;
    let mut pos = 0usize;
    while pos < html.len() {
        let Some(lt_rel) = html[pos..].find('<') else {
            break;
        };
        let abs = pos + lt_rel;
        if let Some((name, attrs, self_close, is_close, t_end)) = read_tag(&html[abs..]) {
            if !is_close && !self_close && name.eq_ignore_ascii_case("script") {
                let stype = get_attr(&attrs, "type").unwrap_or_default().to_ascii_lowercase();
                if stype.contains("ld+json") {
                    let inner_start = abs + t_end;
                    if let Some(end_rel) = html[inner_start..].to_ascii_lowercase().find("</script>") {
                        let raw = html[inner_start..inner_start + end_rel].trim();
                        if let Ok(val) = serde_json::from_str::<Value>(raw) {
                            scan_jsonld_node(&val, &mut pub_date, &mut mod_date, &mut author);
                        }
                        pos = inner_start + end_rel + 9;
                        continue;
                    }
                }
            }
            pos = abs + t_end;
        } else {
            pos = abs + 1;
        }
    }
    (pub_date, mod_date, author)
}

fn scan_jsonld_node(
    v: &Value,
    pub_date: &mut Option<String>,
    mod_date: &mut Option<String>,
    author: &mut Option<String>,
) {
    match v {
        Value::Object(map) => {
            if pub_date.is_none() {
                *pub_date = map.get("datePublished").and_then(|x| x.as_str()).map(|s| s.to_string());
            }
            if mod_date.is_none() {
                *mod_date = map.get("dateModified").and_then(|x| x.as_str()).map(|s| s.to_string());
            }
            if author.is_none() {
                *author = match map.get("author") {
                    Some(Value::String(s)) => Some(s.trim().to_string()),
                    Some(Value::Object(a)) => a.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()),
                    Some(Value::Array(arr)) => arr.first().and_then(|x| x.get("name")).and_then(|n| n.as_str()).map(|s| s.to_string()),
                    _ => None,
                };
            }
            if let Some(graph) = map.get("@graph") {
                scan_jsonld_node(graph, pub_date, mod_date, author);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_jsonld_node(item, pub_date, mod_date, author);
            }
        }
        _ => {}
    }
}

fn strip_boilerplate_sections(html: &str) -> String {
    let mut current = html.to_string();
    for tag in ["nav", "header", "footer", "aside", "script", "style", "noscript"] {
        current = remove_all_tag_subtrees(&current, tag);
    }
    current
}

fn remove_all_tag_subtrees(html: &str, target: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut pos = 0usize;
    let mut steps = 0usize;
    while pos < html.len() {
        steps += 1;
        if steps > MAX_SITEMAP_SCAN_STEPS {
            out.push_str(&html[pos..]);
            break;
        }
        let Some(lt_rel) = html[pos..].find('<') else {
            out.push_str(&html[pos..]);
            break;
        };
        let abs = pos + lt_rel;
        out.push_str(&html[pos..abs]);
        if let Some((name, _, self_close, is_close, t_end)) = read_tag(&html[abs..]) {
            if !is_close && name.eq_ignore_ascii_case(target) {
                if self_close {
                    pos = abs + t_end;
                    continue;
                }
                let mut scan = abs + t_end;
                let mut depth = 1usize;
                while scan < html.len() && depth > 0 {
                    steps += 1;
                    if steps > MAX_SITEMAP_SCAN_STEPS {
                        scan = html.len();
                        break;
                    }
                    let Some(nlt) = html[scan..].find('<') else {
                        scan = html.len();
                        break;
                    };
                    let n_abs = scan + nlt;
                    if let Some((tn, _, sc, ic, te)) = read_tag(&html[n_abs..]) {
                        if tn.eq_ignore_ascii_case(target) {
                            if ic {
                                depth -= 1;
                            } else if !sc {
                                depth += 1;
                            }
                        }
                        scan = n_abs + te;
                    } else {
                        scan = n_abs + 1;
                    }
                }
                pos = scan;
                continue;
            }
            out.push_str(&html[abs..abs + t_end]);
            pos = abs + t_end;
        } else {
            out.push('<');
            pos = abs + 1;
        }
    }
    out
}

fn extract_first_tag_inner(html: &str, target: &str) -> Option<String> {
    let mut pos = 0usize;
    while pos < html.len() {
        let lt_rel = html[pos..].find('<')?;
        let abs = pos + lt_rel;
        if let Some((name, _, self_close, is_close, t_end)) = read_tag(&html[abs..]) {
            if !is_close && !self_close && name.eq_ignore_ascii_case(target) {
                let inner_start = abs + t_end;
                let mut scan = inner_start;
                let mut depth = 1usize;
                while scan < html.len() {
                    let Some(nlt) = html[scan..].find('<') else {
                        return Some(html[inner_start..].to_string());
                    };
                    let n_abs = scan + nlt;
                    if let Some((tn, _, sc, ic, te)) = read_tag(&html[n_abs..]) {
                        if tn.eq_ignore_ascii_case(target) {
                            if ic {
                                depth -= 1;
                                if depth == 0 {
                                    return Some(html[inner_start..n_abs].to_string());
                                }
                            } else if !sc {
                                depth += 1;
                            }
                        }
                        scan = n_abs + te;
                    } else {
                        scan = n_abs + 1;
                    }
                }
                return Some(html[inner_start..].to_string());
            }
            pos = abs + t_end;
        } else {
            pos = abs + 1;
        }
    }
    None
}

fn extract_locs_inside(xml: &str, wrapper_tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let open = format!("<{wrapper_tag}");
    let close = format!("</{wrapper_tag}>");
    let mut pos = 0usize;
    while pos < xml.len() {
        let Some(rel) = xml[pos..].find(&open) else { break };
        let abs = pos + rel;
        let Some(tag_end_rel) = xml[abs..].find('>') else { break };
        let inner_start = abs + tag_end_rel + 1;
        let Some(end_rel) = xml[inner_start..].find(&close) else { break };
        let inner = &xml[inner_start..inner_start + end_rel];
        out.extend(extract_all_tag_texts(inner, "loc"));
        pos = inner_start + end_rel + close.len();
    }
    out
}

fn extract_all_tag_texts(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < xml.len() {
        let Some(rel) = xml[pos..].find(&open) else { break };
        let inner_start = pos + rel + open.len();
        let Some(end_rel) = xml[inner_start..].find(&close) else { break };
        let val = decode_html_entities(xml[inner_start..inner_start + end_rel].trim());
        if val.starts_with("https://") || val.starts_with("http://") {
            out.push(val);
        }
        pos = inner_start + end_rel + close.len();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use zeeml_cms_core::validate_entry;

    #[test]
    fn imports_nested_sitemapindex_applies_path_filter_and_strips_boilerplate() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let base_srv = base.clone();

        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (ctype, body) = if req.contains("/sitemap.xml") {
                    (
                        "application/xml",
                        format!(
                            r#"<?xml version="1.0"?><sitemapindex><sitemap><loc>{base_srv}/blog-sitemap.xml</loc></sitemap></sitemapindex>"#
                        ),
                    )
                } else if req.contains("/blog-sitemap.xml") {
                    (
                        "application/xml",
                        format!(
                            r#"<urlset><url><loc>{base_srv}/blog/rust-guide</loc></url><url><loc>{base_srv}/pricing</loc></url></urlset>"#
                        ),
                    )
                } else {
                    (
                        "text/html",
                        format!(
                            r#"<!doctype html><html><head>
                              <title>Rust Guide</title>
                              <meta name="description" content="Complete Rust migration guide extracted from sitemap.xml cleanly.">
                              <link rel="canonical" href="{base_srv}/blog/rust-guide">
                              <script type="application/ld+json">{{"@type":"Article","datePublished":"2026-03-05T08:00:00Z","author":{{"name":"Alex"}}}}</script>
                            </head><body>
                              <nav><a href="/">Ignored Nav</a></nav>
                              <main><h1>Rust Guide</h1><p>Core article body preserved cleanly.</p></main>
                              <footer>Ignored Footer</footer>
                            </body></html>"#
                        ),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let cfg = SitemapImportConfig {
            sitemap_url: Some(format!("{base}/sitemap.xml")),
            raw_xml_or_urls: None,
            max_pages: 10,
            path_filter: "/blog/".to_string(),
            delay_ms: 0,
            allow_local_for_test: true,
        };
        let out = import_from_sitemap(&cfg, &MigrationOptions::default()).unwrap();
        let _ = srv.join();

        assert_eq!(out.urls_discovered, 1);
        assert_eq!(out.urls_fetched, 1);
        let e = &out.documents[0].entry;
        assert_eq!(e.slug, "/blog/rust-guide");
        assert_eq!(e.seo.title, "Rust Guide");
        assert_eq!(e.author.as_deref(), Some("Alex"));
        assert_eq!(e.published_at, "2026-03-05T08:00:00Z");
        let serialized = serde_json::to_string(&e.blocks).unwrap();
        assert!(serialized.contains("Core article body"));
        assert!(!serialized.contains("Ignored Nav"));
        assert!(!serialized.contains("Ignored Footer"));
        assert!(validate_entry(e).is_ok());
    }
}
