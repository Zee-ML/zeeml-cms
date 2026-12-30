//! Pure-Rust Ghost JSON export parser (supports Ghost v2-v5 Labs exports and flat Content API JSON).

use super::html_to_blocks::html_to_blocks;
use super::{
    build_entry_id, collapse_ws, extract_meta_description, extract_url_path,
    normalize_iso_timestamp, normalize_migrated_slug, BlockConversionResult, ConvertedDocument,
    MediaRef, MigrationOptions, PlannedRedirect, StatusPolicy,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use zeeml_cms_core::blocks::is_safe_url;
use zeeml_cms_core::{Block, ContentEntry, EntryStatus, SeoMeta};

#[derive(Debug, Clone)]
pub struct GhostParseOutput {
    pub documents: Vec<ConvertedDocument>,
    pub skipped_items: usize,
    pub global_warnings: Vec<String>,
}

/// Parses a Ghost `.json` Labs export (`db[0].data.posts`) or flat Content API JSON (`{ "posts": [...] }`).
pub fn parse_ghost_json(
    raw_json: &str,
    options: &MigrationOptions,
) -> Result<GhostParseOutput, String> {
    let root: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid Ghost JSON: {e}"))?;

    let data = if let Some(d) = root
        .get("db")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|f| f.get("data"))
    {
        d
    } else if root.get("posts").and_then(|v| v.as_array()).is_some() {
        &root
    } else {
        return Err(
            "JSON does not match Ghost export (db[0].data.posts) or Content API ({ posts: [...] })."
                .to_string(),
        );
    };

    let Some(posts) = data.get("posts").and_then(|v| v.as_array()) else {
        return Err("No 'posts' array found in Ghost JSON.".to_string());
    };

    // Index relational tables from Ghost Labs exports
    let mut tags_by_id: HashMap<String, String> = HashMap::new();
    if let Some(tags) = data.get("tags").and_then(|v| v.as_array()) {
        for t in tags {
            if let (Some(id), Some(name)) = (val_id(t.get("id")), str_field(t, "name")) {
                tags_by_id.insert(id, name);
            }
        }
    }

    let mut post_tags: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    if let Some(pts) = data.get("posts_tags").and_then(|v| v.as_array()) {
        for pt in pts {
            if let (Some(pid), Some(tid)) = (val_id(pt.get("post_id")), val_id(pt.get("tag_id"))) {
                if let Some(name) = tags_by_id.get(&tid) {
                    let order = pt.get("sort_order").and_then(|v| v.as_i64()).unwrap_or(0);
                    post_tags.entry(pid).or_default().push((order, name.clone()));
                }
            }
        }
    }

    let mut users_by_id: HashMap<String, String> = HashMap::new();
    if let Some(users) = data.get("users").and_then(|v| v.as_array()) {
        for u in users {
            if let (Some(id), Some(name)) = (val_id(u.get("id")), str_field(u, "name")) {
                users_by_id.insert(id, name);
            }
        }
    }

    let mut post_author: HashMap<String, String> = HashMap::new();
    if let Some(pas) = data.get("posts_authors").and_then(|v| v.as_array()) {
        for pa in pas {
            let order = pa.get("sort_order").and_then(|v| v.as_i64()).unwrap_or(0);
            if order != 0 {
                continue;
            }
            if let (Some(pid), Some(aid)) = (val_id(pa.get("post_id")), val_id(pa.get("author_id"))) {
                if let Some(name) = users_by_id.get(&aid) {
                    post_author.insert(pid, name.clone());
                }
            }
        }
    }

    let mut post_meta: HashMap<String, &Value> = HashMap::new();
    if let Some(metas) = data.get("posts_meta").and_then(|v| v.as_array()) {
        for m in metas {
            if let Some(pid) = val_id(m.get("post_id")) {
                post_meta.insert(pid, m);
            }
        }
    }

    let mut documents = Vec::new();
    let mut skipped_items = 0usize;
    let mut global_warnings = Vec::new();
    let mut ghost_url_rewrites = 0usize;

    for post in posts {
        let Some(title_raw) = str_field(post, "title") else {
            skipped_items += 1;
            continue;
        };
        let title = collapse_ws(&title_raw);
        let pid = val_id(post.get("id")).unwrap_or_default();
        let meta = post_meta.get(&pid).copied();

        let post_type = str_field(post, "type")
            .unwrap_or_else(|| "post".to_string())
            .to_ascii_lowercase();
        let raw_status = str_field(post, "status")
            .unwrap_or_else(|| "draft".to_string())
            .to_ascii_lowercase();
        let status = match options.status_policy {
            StatusPolicy::Draft => EntryStatus::Draft,
            StatusPolicy::Preserve => {
                if raw_status == "published" {
                    EntryStatus::Published
                } else {
                    EntryStatus::Draft
                }
            }
        };

        let raw_slug = str_field(post, "slug").unwrap_or_else(|| title.clone());
        let orig_path = format!("/{}", raw_slug.trim_matches('/'));
        let prefix = if post_type == "page" {
            ""
        } else {
            options.slug_prefix.as_str()
        };
        let slug = normalize_migrated_slug(&orig_path, prefix);
        let collection = if post_type == "page" {
            "pages".to_string()
        } else {
            options.target_collection.clone()
        };

        // Tags: relational posts_tags OR flat Content API `tags` array
        let mut tags = Vec::new();
        if let Some(mut list) = post_tags.remove(&pid) {
            list.sort_by_key(|(ord, _)| *ord);
            tags = list.into_iter().map(|(_, n)| n).collect();
        } else if let Some(arr) = post.get("tags").and_then(|v| v.as_array()) {
            for t in arr {
                if let Some(n) = str_field(t, "name").or_else(|| t.as_str().map(|s| s.to_string())) {
                    if !n.trim().is_empty() {
                        tags.push(n);
                    }
                }
            }
        }

        // Author: relational posts_authors OR flat primary_author
        let author = post_author
            .get(&pid)
            .cloned()
            .or_else(|| post.get("primary_author").and_then(|a| str_field(a, "name")))
            .or_else(|| {
                post.get("authors")
                    .and_then(|a| a.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|u| str_field(u, "name"))
            });

        // Body conversion priority: html -> lexical -> mobiledoc
        let mut conv = if let Some(html) = str_field(post, "html") {
            let (clean, n) = rewrite_ghost_url(&html);
            ghost_url_rewrites += n;
            html_to_blocks(&clean, &title)
        } else if let Some(lex_raw) = str_field(post, "lexical") {
            let (clean, n) = rewrite_ghost_url(&lex_raw);
            ghost_url_rewrites += n;
            parse_ghost_lexical(&clean, &title)
        } else if let Some(md_raw) = str_field(post, "mobiledoc") {
            let (clean, n) = rewrite_ghost_url(&md_raw);
            ghost_url_rewrites += n;
            parse_ghost_mobiledoc(&clean, &title)
        } else {
            BlockConversionResult::default()
        };

        let warnings = std::mem::take(&mut conv.warnings);
        let mut media_refs: Vec<MediaRef> = conv
            .media_urls
            .into_iter()
            .map(|(url, alt)| MediaRef { url, alt })
            .collect();

        // Feature image & OG image
        let feature_raw = str_field(post, "feature_image")
            .or_else(|| meta.and_then(|m| str_field(m, "og_image")));
        let og_image = feature_raw.and_then(|u| {
            let (clean, n) = rewrite_ghost_url(&u);
            ghost_url_rewrites += n;
            if is_safe_url(&clean) {
                Some(clean)
            } else {
                None
            }
        });
        let og_image_alt = meta
            .and_then(|m| str_field(m, "feature_image_alt"))
            .or_else(|| str_field(post, "feature_image_alt"));
        if let Some(ref img) = og_image {
            media_refs.push(MediaRef {
                url: img.clone(),
                alt: og_image_alt.clone().unwrap_or_default(),
            });
        }

        let excerpt = str_field(post, "custom_excerpt")
            .or_else(|| str_field(post, "excerpt"))
            .map(|s| collapse_ws(&s));
        let seo_title = meta
            .and_then(|m| str_field(m, "meta_title"))
            .or_else(|| str_field(post, "meta_title"))
            .unwrap_or_else(|| title.clone());
        let explicit_desc = meta
            .and_then(|m| str_field(m, "meta_description"))
            .or_else(|| str_field(post, "meta_description"));
        let seo_desc = extract_meta_description(
            explicit_desc.as_deref(),
            excerpt.as_deref(),
            &conv.blocks,
            &title,
        );

        let published_at = normalize_iso_timestamp(
            &str_field(post, "published_at")
                .or_else(|| str_field(post, "created_at"))
                .unwrap_or_default(),
        );
        let updated_at = normalize_iso_timestamp(
            &str_field(post, "updated_at").unwrap_or_else(|| published_at.clone()),
        );

        let mut redirects = Vec::new();
        if options.generate_redirects {
            if orig_path != "/" && orig_path != slug {
                redirects.push(PlannedRedirect {
                    from_path: orig_path.clone(),
                    to_path: slug.clone(),
                    status_code: 301,
                });
            }
            if let Some(canon) = meta
                .and_then(|m| str_field(m, "canonical_url"))
                .or_else(|| str_field(post, "canonical_url"))
            {
                if let Some(canon_path) = extract_url_path(&canon) {
                    if canon_path != "/" && canon_path != slug {
                        redirects.push(PlannedRedirect {
                            from_path: canon_path,
                            to_path: slug.clone(),
                            status_code: 301,
                        });
                    }
                }
            }
        }

        let entry = ContentEntry {
            id: build_entry_id("ghost", &slug),
            collection,
            slug: slug.clone(),
            status,
            seo: SeoMeta {
                title: collapse_ws(&seo_title),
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
            published_at,
            updated_at,
        };

        documents.push(ConvertedDocument {
            entry,
            source_url: str_field(post, "url"),
            redirects,
            media_refs,
            warnings,
        });
    }

    if ghost_url_rewrites > 0 {
        global_warnings.push(format!(
            "Rewrote {ghost_url_rewrites} __GHOST_URL__ placeholder(s) to root-relative paths."
        ));
    }

    Ok(GhostParseOutput {
        documents,
        skipped_items,
        global_warnings,
    })
}

fn rewrite_ghost_url(input: &str) -> (String, usize) {
    let count = input.matches("__GHOST_URL__").count();
    if count == 0 {
        (input.to_string(), 0)
    } else {
        (input.replace("__GHOST_URL__", ""), count)
    }
}

fn val_id(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn str_field(obj: &Value, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Converts Ghost v5 Lexical JSON into typed ZeeML blocks.
fn parse_ghost_lexical(raw: &str, default_title: &str) -> BlockConversionResult {
    let mut res = BlockConversionResult::default();
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        res.warnings.push("Failed to parse Ghost Lexical JSON body.".to_string());
        return res;
    };
    let Some(children) = val
        .get("root")
        .and_then(|r| r.get("children"))
        .and_then(|c| c.as_array())
    else {
        return res;
    };

    let mut pending_heading: Option<String> = None;
    let mut pending_level: u8 = 2;
    let mut pending_paras: Vec<String> = Vec::new();
    let mut seen_h1 = false;

    let flush = |h: &mut Option<String>,
                 lvl: &mut u8,
                 ps: &mut Vec<String>,
                 out: &mut Vec<Block>| {
        if h.is_some() || !ps.is_empty() {
            out.push(Block::RichText {
                heading: h.take(),
                heading_level: (*lvl).clamp(2, 6),
                paragraphs: std::mem::take(ps),
            });
            *lvl = 2;
        }
    };

    for node in children {
        let kind = node.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match kind {
            "heading" => {
                let text = collapse_ws(&collect_lexical_text(node));
                if text.is_empty() {
                    continue;
                }
                let tag = node.get("tag").and_then(|v| v.as_str()).unwrap_or("h2");
                let lvl = tag
                    .strip_prefix('h')
                    .and_then(|d| d.parse::<u8>().ok())
                    .unwrap_or(2);
                if lvl == 1 && !seen_h1 {
                    seen_h1 = true;
                    res.extracted_h1 = Some(text);
                } else {
                    flush(&mut pending_heading, &mut pending_level, &mut pending_paras, &mut res.blocks);
                    pending_heading = Some(text);
                    pending_level = lvl.clamp(2, 6);
                }
            }
            "paragraph" => {
                let text = collapse_ws(&collect_lexical_text(node));
                if !text.is_empty() {
                    pending_paras.push(text);
                }
            }
            "list" => {
                let ordered = node.get("listType").and_then(|v| v.as_str()) == Some("number");
                let mut lines = Vec::new();
                if let Some(items) = node.get("children").and_then(|v| v.as_array()) {
                    for (idx, item) in items.iter().enumerate() {
                        let txt = collapse_ws(&collect_lexical_text(item));
                        if !txt.is_empty() {
                            if ordered {
                                lines.push(format!("{}. {txt}", idx + 1));
                            } else {
                                lines.push(format!("- {txt}"));
                            }
                        }
                    }
                }
                if !lines.is_empty() {
                    pending_paras.push(lines.join("\n"));
                }
            }
            "quote" => {
                flush(&mut pending_heading, &mut pending_level, &mut pending_paras, &mut res.blocks);
                let body = collapse_ws(&collect_lexical_text(node));
                if !body.is_empty() {
                    res.blocks.push(Block::Callout {
                        tone: "info".to_string(),
                        title: "Quote".to_string(),
                        body,
                    });
                }
            }
            "callout" => {
                flush(&mut pending_heading, &mut pending_level, &mut pending_paras, &mut res.blocks);
                let raw_text = str_field(node, "calloutText").unwrap_or_else(|| collect_lexical_text(node));
                let body = collapse_ws(&raw_text);
                if !body.is_empty() {
                    res.blocks.push(Block::Callout {
                        tone: "info".to_string(),
                        title: "Note".to_string(),
                        body,
                    });
                }
            }
            "code" | "codeblock" => {
                flush(&mut pending_heading, &mut pending_level, &mut pending_paras, &mut res.blocks);
                let code = str_field(node, "code").unwrap_or_else(|| collect_lexical_text(node));
                let lang = str_field(node, "language").unwrap_or_else(|| "text".to_string());
                if !code.is_empty() {
                    res.blocks.push(Block::CodeBlock {
                        heading: None,
                        language: lang,
                        code,
                    });
                }
            }
            "image" => {
                flush(&mut pending_heading, &mut pending_level, &mut pending_paras, &mut res.blocks);
                if let Some(src) = str_field(node, "src") {
                    if is_safe_url(&src) {
                        let alt = str_field(node, "alt").unwrap_or_default();
                        let caption = str_field(node, "caption").unwrap_or_default();
                        res.media_urls.push((src.clone(), alt.clone()));
                        res.blocks.push(Block::MediaFigure {
                            src,
                            alt,
                            width: 1200,
                            height: 630,
                            caption,
                        });
                    } else {
                        res.warnings
                            .push(format!("Skipped unsafe Lexical image src '{src}'."));
                    }
                }
            }
            "html" | "markdown" => {
                if let Some(raw_html) = str_field(node, "html") {
                    flush(&mut pending_heading, &mut pending_level, &mut pending_paras, &mut res.blocks);
                    let sub = html_to_blocks(&raw_html, default_title);
                    res.media_urls.extend(sub.media_urls);
                    res.warnings.extend(sub.warnings);
                    res.blocks.extend(sub.blocks);
                }
            }
            _ => {}
        }
    }
    flush(&mut pending_heading, &mut pending_level, &mut pending_paras, &mut res.blocks);
    res
}

fn collect_lexical_text(node: &Value) -> String {
    if let Some(t) = node.get("text").and_then(|v| v.as_str()) {
        return t.to_string();
    }
    let kind = node.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let children_txt: String = node
        .get("children")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().map(collect_lexical_text).collect::<Vec<_>>().join(""))
        .unwrap_or_default();
    if kind == "link" {
        if let Some(url) = node.get("url").and_then(|v| v.as_str()) {
            if is_safe_url(url) && !children_txt.trim().is_empty() {
                return format!("[{}]({url})", children_txt.trim());
            }
        }
    }
    children_txt
}

/// Converts legacy Ghost v2-v4 Mobiledoc JSON into typed ZeeML blocks.
fn parse_ghost_mobiledoc(raw: &str, default_title: &str) -> BlockConversionResult {
    let mut res = BlockConversionResult::default();
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        res.warnings.push("Failed to parse Ghost Mobiledoc JSON body.".to_string());
        return res;
    };

    let mut pending_paras: Vec<String> = Vec::new();
    let flush = |ps: &mut Vec<String>, out: &mut Vec<Block>| {
        if !ps.is_empty() {
            out.push(Block::RichText {
                heading: None,
                heading_level: 2,
                paragraphs: std::mem::take(ps),
            });
        }
    };

    if let Some(cards) = val.get("cards").and_then(|v| v.as_array()) {
        for card in cards {
            let Some(arr) = card.as_array() else { continue };
            let name = arr.first().and_then(|v| v.as_str()).unwrap_or("");
            let payload = arr.get(1).unwrap_or(&Value::Null);
            match name {
                "html" => {
                    if let Some(html) = str_field(payload, "html") {
                        flush(&mut pending_paras, &mut res.blocks);
                        let sub = html_to_blocks(&html, default_title);
                        res.media_urls.extend(sub.media_urls);
                        res.warnings.extend(sub.warnings);
                        res.blocks.extend(sub.blocks);
                    }
                }
                "markdown" => {
                    if let Some(md) = str_field(payload, "markdown") {
                        flush(&mut pending_paras, &mut res.blocks);
                        let sub = super::md_to_blocks::markdown_to_blocks(&md, default_title);
                        res.media_urls.extend(sub.media_urls);
                        res.warnings.extend(sub.warnings);
                        res.blocks.extend(sub.blocks);
                    }
                }
                "image" => {
                    if let Some(src) = str_field(payload, "src") {
                        if is_safe_url(&src) {
                            flush(&mut pending_paras, &mut res.blocks);
                            let alt = str_field(payload, "alt").unwrap_or_default();
                            let caption = str_field(payload, "caption").unwrap_or_default();
                            res.media_urls.push((src.clone(), alt.clone()));
                            res.blocks.push(Block::MediaFigure {
                                src,
                                alt,
                                width: 1200,
                                height: 630,
                                caption,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(sections) = val.get("sections").and_then(|v| v.as_array()) {
        for sec in sections {
            let Some(arr) = sec.as_array() else { continue };
            let sec_type = arr.first().and_then(|v| v.as_u64()).unwrap_or(0);
            if sec_type == 1 {
                // Markup section: [1, "p", [[0, [], 0, "text"]]]
                if let Some(markers) = arr.get(2).and_then(|v| v.as_array()) {
                    let mut text = String::new();
                    for m in markers {
                        if let Some(t) = m.get(3).and_then(|v| v.as_str()) {
                            text.push_str(t);
                        }
                    }
                    let clean = collapse_ws(&text);
                    if !clean.is_empty() {
                        pending_paras.push(clean);
                    }
                }
            }
        }
    }
    flush(&mut pending_paras, &mut res.blocks);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeeml_cms_core::validate_entry;

    #[test]
    fn parses_ghost_v5_labs_export_html_and_lexical_with_redirects() {
        let json = r#"{
          "db": [{
            "data": {
              "tags": [{"id": "t1", "name": "Engineering"}],
              "posts_tags": [{"post_id": "p1", "tag_id": "t1", "sort_order": 0}],
              "users": [{"id": "u1", "name": "Dana Dev"}],
              "posts_authors": [{"post_id": "p1", "author_id": "u1", "sort_order": 0}],
              "posts_meta": [{
                "post_id": "p1",
                "meta_title": "Ghost SEO Title",
                "meta_description": "Migrated Ghost v5 meta description preserved cleanly.",
                "feature_image_alt": "Cover alt"
              }],
              "posts": [
                {
                  "id": "p1",
                  "title": "Ghost HTML Post",
                  "slug": "ghost-html-post",
                  "type": "post",
                  "status": "published",
                  "html": "<p>Clean Ghost HTML body rewritten from __GHOST_URL__/old.</p>",
                  "feature_image": "__GHOST_URL__/content/images/cover.webp",
                  "published_at": "2025-02-10T08:00:00.000Z",
                  "updated_at": "2025-02-12T09:15:00.000Z"
                },
                {
                  "id": "p2",
                  "title": "Lexical Only Post",
                  "slug": "lexical-only-post",
                  "type": "page",
                  "status": "published",
                  "lexical": "{\"root\":{\"children\":[{\"type\":\"heading\",\"tag\":\"h2\",\"children\":[{\"text\":\"Overview\"}]},{\"type\":\"paragraph\",\"children\":[{\"text\":\"Hello from Lexical with \"},{\"type\":\"link\",\"url\":\"https://zeeml.com\",\"children\":[{\"text\":\"ZeeML\"}]}]},{\"type\":\"codeblock\",\"language\":\"rust\",\"code\":\"fn main() {}\"}]}}",
                  "published_at": "2025-03-01T10:00:00Z"
                }
              ]
            }
          }]
        }"#;

        let mut opts = MigrationOptions::default();
        opts.slug_prefix = "/blog".to_string();
        opts.status_policy = StatusPolicy::Preserve;
        let out = parse_ghost_json(json, &opts).unwrap();
        assert_eq!(out.documents.len(), 2);
        assert!(out.global_warnings.iter().any(|w| w.contains("__GHOST_URL__")));

        let p1 = &out.documents[0];
        assert_eq!(p1.entry.slug, "/blog/ghost-html-post");
        assert_eq!(p1.entry.collection, "posts");
        assert_eq!(p1.entry.status, EntryStatus::Published);
        assert_eq!(p1.entry.author.as_deref(), Some("Dana Dev"));
        assert_eq!(p1.entry.tags, vec!["Engineering".to_string()]);
        assert_eq!(p1.entry.seo.title, "Ghost SEO Title");
        assert_eq!(p1.entry.seo.og_image.as_deref(), Some("/content/images/cover.webp"));
        assert_eq!(p1.redirects.len(), 1);
        assert_eq!(p1.redirects[0].from_path, "/ghost-html-post");
        assert_eq!(p1.redirects[0].to_path, "/blog/ghost-html-post");
        assert!(validate_entry(&p1.entry).is_ok());

        let p2 = &out.documents[1];
        assert_eq!(p2.entry.collection, "pages");
        assert_eq!(p2.entry.slug, "/lexical-only-post");
        assert!(p2.entry.blocks.iter().any(|b| matches!(b, Block::CodeBlock { language, .. } if language == "rust")));
        assert!(validate_entry(&p2.entry).is_ok());
    }

    #[test]
    fn parses_flat_content_api_json_with_mobiledoc() {
        let json = r###"{
          "posts": [{
            "id": "m1",
            "title": "Mobiledoc Post",
            "slug": "mobiledoc-post",
            "status": "published",
            "mobiledoc": "{\"version\":\"0.3.1\",\"cards\":[[\"markdown\",{\"markdown\":\"## Hello\\n\\nFrom **Mobiledoc** card.\"}]],\"sections\":[[1,\"p\",[[0,[],0,\"Trailing paragraph.\"]]]]}",
            "tags": [{"name": "Legacy"}]
          }]
        }"###;
        let out = parse_ghost_json(json, &MigrationOptions::default()).unwrap();
        assert_eq!(out.documents.len(), 1);
        let e = &out.documents[0].entry;
        assert_eq!(e.tags, vec!["Legacy".to_string()]);
        assert!(e.blocks.len() >= 2);
        assert!(validate_entry(e).is_ok());
    }

    #[test]
    fn rejects_invalid_ghost_json() {
        assert!(parse_ghost_json("not json", &MigrationOptions::default()).is_err());
        assert!(parse_ghost_json(r#"{"foo":"bar"}"#, &MigrationOptions::default()).is_err());
    }
}
