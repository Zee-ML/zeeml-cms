//! Live WordPress REST API (`/wp-json/wp/v2/*`) puller using the SSRF-guarded `http_client`.

use super::html_to_blocks::{html_to_blocks, strip_all_tags};
use super::{
    build_entry_id, collapse_ws, decode_html_entities, extract_meta_description, extract_url_path,
    normalize_iso_timestamp, normalize_migrated_slug, ConvertedDocument, MediaRef,
    MigrationOptions, PlannedRedirect, StatusPolicy,
};
use crate::http_client::http_get_bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use zeeml_cms_core::blocks::is_safe_url;
use zeeml_cms_core::{ContentEntry, EntryStatus, SeoMeta};

const WP_API_TIMEOUT_SECS: u64 = 10;
const WP_API_MAX_BYTES: usize = 4 * 1024 * 1024;
const WP_API_PER_PAGE: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WpApiConfig {
    pub site_url: String,
    #[serde(default = "default_wp_max_pages")]
    pub max_pages: usize,
    #[serde(default = "default_true")]
    pub include_pages: bool,
    #[serde(default)]
    pub allow_local_for_test: bool,
}

fn default_wp_max_pages() -> usize {
    50
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct WpApiParseOutput {
    pub documents: Vec<ConvertedDocument>,
    pub fetched_requests: usize,
    pub global_warnings: Vec<String>,
}

/// Pulls published posts (and optionally pages) directly from a WordPress site's REST API.
pub fn fetch_wordpress_api(
    cfg: &WpApiConfig,
    options: &MigrationOptions,
) -> Result<WpApiParseOutput, String> {
    let base = cfg.site_url.trim().trim_end_matches('/');
    if !base.starts_with("https://") && !base.starts_with("http://") {
        return Err("WordPress site URL must start with https:// (or http:// for local tests).".to_string());
    }
    let max_items = cfg.max_pages.clamp(1, 500);
    let max_api_pages = (max_items + WP_API_PER_PAGE - 1) / WP_API_PER_PAGE;

    let mut documents = Vec::new();
    let mut fetched_requests = 0usize;
    let mut global_warnings = Vec::new();

    let endpoints: Vec<(&str, bool)> = if cfg.include_pages {
        vec![("posts", false), ("pages", true)]
    } else {
        vec![("posts", false)]
    };

    for (ep, is_page) in endpoints {
        for page_num in 1..=max_api_pages {
            if documents.len() >= max_items {
                break;
            }
            let url = format!(
                "{base}/wp-json/wp/v2/{ep}?per_page={WP_API_PER_PAGE}&page={page_num}&_embed=1"
            );
            let resp = match http_get_bytes(
                &url,
                "application/json",
                &[],
                WP_API_MAX_BYTES,
                WP_API_TIMEOUT_SECS,
                !cfg.allow_local_for_test,
                cfg.allow_local_for_test,
            ) {
                Ok(r) => r,
                Err(e) => {
                    if page_num == 1 && !is_page {
                        return Err(format!("Failed reaching WordPress REST API at {base}: {e}"));
                    }
                    global_warnings.push(format!("Stopped fetching {ep} page {page_num}: {e}"));
                    break;
                }
            };
            fetched_requests += 1;

            // WordPress returns HTTP 400 (rest_post_invalid_page_number) after the last page
            if resp.status == 400 && page_num > 1 {
                break;
            }
            if resp.status == 404 && page_num > 1 {
                break;
            }
            if resp.status != 200 {
                if page_num == 1 && !is_page {
                    return Err(format!(
                        "WordPress REST API returned HTTP {} for /wp-json/wp/v2/{ep}.",
                        resp.status
                    ));
                }
                global_warnings.push(format!(
                    "WordPress REST API returned HTTP {} for {ep} page {page_num}.",
                    resp.status
                ));
                break;
            }

            let arr: Vec<Value> = match serde_json::from_slice(&resp.body) {
                Ok(v) => v,
                Err(e) => {
                    if page_num == 1 && !is_page {
                        return Err(format!("Invalid JSON from WordPress REST API: {e}"));
                    }
                    break;
                }
            };
            if arr.is_empty() {
                break;
            }
            let count_this_page = arr.len();
            for item in &arr {
                if documents.len() >= max_items {
                    break;
                }
                documents.push(convert_wp_api_item(item, is_page, options));
            }
            if count_this_page < WP_API_PER_PAGE {
                break;
            }
        }
    }

    Ok(WpApiParseOutput {
        documents,
        fetched_requests,
        global_warnings,
    })
}

fn convert_wp_api_item(item: &Value, is_page: bool, options: &MigrationOptions) -> ConvertedDocument {
    let title_html = nested_str(item, &["title", "rendered"]).unwrap_or_default();
    let title = collapse_ws(&decode_html_entities(&strip_all_tags(&title_html)));
    let title = if title.is_empty() {
        "Untitled".to_string()
    } else {
        title
    };

    let content_html = nested_str(item, &["content", "rendered"]).unwrap_or_default();
    let excerpt_html = nested_str(item, &["excerpt", "rendered"]).unwrap_or_default();
    let excerpt_clean = collapse_ws(&decode_html_entities(&strip_all_tags(&excerpt_html)));
    let excerpt = (!excerpt_clean.is_empty()).then_some(excerpt_clean);

    let raw_slug = item.get("slug").and_then(|v| v.as_str()).unwrap_or(&title);
    let link = item.get("link").and_then(|v| v.as_str()).unwrap_or("");
    let prefix = if is_page {
        ""
    } else {
        options.slug_prefix.as_str()
    };
    let slug = normalize_migrated_slug(raw_slug, prefix);
    let collection = if is_page {
        "pages".to_string()
    } else {
        options.target_collection.clone()
    };

    let wp_status = item.get("status").and_then(|v| v.as_str()).unwrap_or("publish");
    let status = match options.status_policy {
        StatusPolicy::Draft => EntryStatus::Draft,
        StatusPolicy::Preserve => {
            if wp_status.eq_ignore_ascii_case("publish") {
                EntryStatus::Published
            } else {
                EntryStatus::Draft
            }
        }
    };

    let mut conv = html_to_blocks(&content_html, &title);
    let warnings = std::mem::take(&mut conv.warnings);
    let mut media_refs: Vec<MediaRef> = conv
        .media_urls
        .into_iter()
        .map(|(url, alt)| MediaRef { url, alt })
        .collect();

    // _embedded author, featured media, and terms
    let embedded = item.get("_embedded");
    let author = embedded
        .and_then(|e| e.get("author"))
        .and_then(|a| a.as_array())
        .and_then(|a| a.first())
        .and_then(|u| u.get("name"))
        .and_then(|n| n.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut og_image = embedded
        .and_then(|e| e.get("wp:featuredmedia"))
        .and_then(|m| m.as_array())
        .and_then(|m| m.first())
        .and_then(|media| media.get("source_url"))
        .and_then(|u| u.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && is_safe_url(s));
    let og_image_alt = embedded
        .and_then(|e| e.get("wp:featuredmedia"))
        .and_then(|m| m.as_array())
        .and_then(|m| m.first())
        .and_then(|media| media.get("alt_text"))
        .and_then(|u| u.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut tags = Vec::new();
    if let Some(term_groups) = embedded.and_then(|e| e.get("wp:term")).and_then(|v| v.as_array()) {
        for group in term_groups {
            if let Some(arr) = group.as_array() {
                for term in arr {
                    if let Some(name) = term.get("name").and_then(|v| v.as_str()) {
                        let clean = decode_html_entities(name).trim().to_string();
                        if !clean.is_empty()
                            && !clean.eq_ignore_ascii_case("uncategorized")
                            && !tags.iter().any(|t: &String| t.eq_ignore_ascii_case(&clean))
                        {
                            tags.push(clean);
                        }
                    }
                }
            }
        }
    }

    // Optional Yoast REST API metadata (`yoast_head_json`)
    let yoast = item.get("yoast_head_json");
    let seo_title = yoast
        .and_then(|y| y.get("title"))
        .and_then(|v| v.as_str())
        .map(collapse_ws)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| title.clone());
    let explicit_desc = yoast
        .and_then(|y| y.get("description"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let seo_desc = extract_meta_description(
        explicit_desc,
        excerpt.as_deref(),
        &conv.blocks,
        &title,
    );
    if og_image.is_none() {
        og_image = yoast
            .and_then(|y| y.get("og_image"))
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|o| o.get("url"))
            .and_then(|u| u.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && is_safe_url(s));
    }
    if let Some(ref img) = og_image {
        media_refs.push(MediaRef {
            url: img.clone(),
            alt: og_image_alt.clone().unwrap_or_default(),
        });
    }

    let pub_raw = item
        .get("date_gmt")
        .or_else(|| item.get("date"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let mod_raw = item
        .get("modified_gmt")
        .or_else(|| item.get("modified"))
        .and_then(|v| v.as_str())
        .unwrap_or(pub_raw);

    let mut redirects = Vec::new();
    if options.generate_redirects {
        if let Some(old_path) = extract_url_path(link) {
            if old_path != "/" && old_path != slug {
                redirects.push(PlannedRedirect {
                    from_path: old_path,
                    to_path: slug.clone(),
                    status_code: 301,
                });
            }
        }
    }

    let entry = ContentEntry {
        id: build_entry_id("wpapi", &slug),
        collection,
        slug: slug.clone(),
        status,
        seo: SeoMeta {
            title: seo_title,
            description: seo_desc,
            canonical_path: slug,
            robots: None,
            og_image,
            og_image_alt,
            extra_json_ld: None,
        },
        author,
        tags,
        excerpt,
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
        published_at: normalize_iso_timestamp(pub_raw),
        updated_at: normalize_iso_timestamp(mod_raw),
    };

    ConvertedDocument {
        entry,
        source_url: (!link.trim().is_empty()).then(|| link.to_string()),
        redirects,
        media_refs,
        warnings,
    }
}

fn nested_str(v: &Value, path: &[&str]) -> Option<String> {
    let mut cur = v;
    for key in path {
        cur = cur.get(*key)?;
    }
    cur.as_str().map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use zeeml_cms_core::validate_entry;

    #[test]
    fn fetches_paginated_wp_rest_api_posts_and_pages_with_embed_and_yoast() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("/wp/v2/posts") {
                    r#"[{
                      "slug": "wp-live-post",
                      "link": "https://old.example.com/2025/04/wp-live-post/",
                      "status": "publish",
                      "date_gmt": "2025-04-01T10:00:00",
                      "modified_gmt": "2025-04-02T11:00:00",
                      "title": {"rendered": "WP Live &amp; Fast"},
                      "content": {"rendered": "<p>Fetched directly from WordPress REST API.</p>"},
                      "excerpt": {"rendered": "<p>Excerpt summary.</p>"},
                      "yoast_head_json": {
                        "title": "Yoast Live Title",
                        "description": "Yoast description pulled straight from WordPress REST API."
                      },
                      "_embedded": {
                        "author": [{"name": "Bob Editor"}],
                        "wp:featuredmedia": [{"source_url": "https://old.example.com/img/hero.jpg", "alt_text": "Hero Alt"}],
                        "wp:term": [[{"name": "Rust"}]]
                      }
                    }]"#
                } else {
                    r#"[{
                      "slug": "contact",
                      "link": "https://old.example.com/contact/",
                      "status": "publish",
                      "date_gmt": "2025-01-01T00:00:00",
                      "title": {"rendered": "Contact"},
                      "content": {"rendered": "<p>Get in touch with our team.</p>"}
                    }]"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let cfg = WpApiConfig {
            site_url: format!("http://127.0.0.1:{port}"),
            max_pages: 10,
            include_pages: true,
            allow_local_for_test: true,
        };
        let mut opts = MigrationOptions::default();
        opts.slug_prefix = "/blog".to_string();
        opts.status_policy = StatusPolicy::Preserve;

        let out = fetch_wordpress_api(&cfg, &opts).unwrap();
        let _ = srv.join();
        assert_eq!(out.documents.len(), 2);
        assert_eq!(out.fetched_requests, 2);

        let post = &out.documents[0];
        assert_eq!(post.entry.slug, "/blog/wp-live-post");
        assert_eq!(post.entry.seo.title, "Yoast Live Title");
        assert_eq!(post.entry.author.as_deref(), Some("Bob Editor"));
        assert_eq!(post.entry.tags, vec!["Rust"]);
        assert_eq!(post.entry.seo.og_image.as_deref(), Some("https://old.example.com/img/hero.jpg"));
        assert_eq!(post.redirects[0].from_path, "/2025/04/wp-live-post");
        assert!(validate_entry(&post.entry).is_ok());

        let page = &out.documents[1];
        assert_eq!(page.entry.collection, "pages");
        assert_eq!(page.entry.slug, "/contact");
        assert!(validate_entry(&page.entry).is_ok());
    }
}
