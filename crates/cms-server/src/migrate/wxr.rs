//! Pure-Rust WordPress WXR XML (and Squarespace WP-XML export) parser.
//!
//! Security: Strips `<!DOCTYPE ...>` and `<!ENTITY ...>` declarations without
//! expanding entities, making the parser structurally immune to XXE and
//! Billion Laughs DoS attacks.

use super::html_to_blocks::{get_attr, html_to_blocks, read_tag};
use super::{
    build_entry_id, collapse_ws, decode_html_entities, extract_meta_description, extract_url_path,
    normalize_iso_timestamp, normalize_migrated_slug, ConvertedDocument, MediaRef,
    MigrationOptions, PlannedRedirect, StatusPolicy,
};
use std::collections::{BTreeMap, HashMap};
use zeeml_cms_core::blocks::is_safe_url;
use zeeml_cms_core::{ContentEntry, EntryStatus, SeoMeta};

const MAX_WXR_ITEMS: usize = 10_000;

#[derive(Debug, Clone)]
pub struct WxrParseOutput {
    pub documents: Vec<ConvertedDocument>,
    pub skipped_items: usize,
    pub global_warnings: Vec<String>,
}

/// Parses a WordPress WXR `.xml` export (also compatible with Squarespace WP XML exports).
pub fn parse_wordpress_wxr(
    raw_xml: &str,
    options: &MigrationOptions,
) -> Result<WxrParseOutput, String> {
    let mut global_warnings = Vec::new();
    let sanitized = strip_doctype_declarations(raw_xml, &mut global_warnings);
    let lower_head = sanitized
        .chars()
        .take(4096)
        .collect::<String>()
        .to_ascii_lowercase();
    if !lower_head.contains("<rss") && !lower_head.contains("<channel") {
        return Err(
            "Input does not look like a WordPress WXR XML export (missing <rss>/<channel>)."
                .to_string(),
        );
    }

    // Build login -> display name author map
    let mut author_map: HashMap<String, String> = HashMap::new();
    for block in extract_xml_blocks(&sanitized, "wp:author") {
        let login = extract_child_text(&block, "wp:author_login");
        let display = extract_child_text(&block, "wp:author_display_name");
        if !login.is_empty() && !display.is_empty() {
            author_map.insert(login, display);
        }
    }

    let items = extract_xml_blocks(&sanitized, "item");
    if items.is_empty() {
        return Err("No <item> entries found in WordPress WXR XML export.".to_string());
    }
    let item_count = items.len();
    let limited_items = if item_count > MAX_WXR_ITEMS {
        global_warnings.push(format!(
            "WXR export contained {item_count} items; capped at {MAX_WXR_ITEMS}."
        ));
        &items[..MAX_WXR_ITEMS]
    } else {
        &items[..]
    };

    // Pass 1: Index media attachments by wp:post_id
    let mut attachments: HashMap<String, (String, String)> = HashMap::new();
    for item in limited_items {
        let post_type = extract_child_text(item, "wp:post_type").to_ascii_lowercase();
        if post_type != "attachment" {
            continue;
        }
        let id = extract_child_text(item, "wp:post_id");
        let url = extract_child_text(item, "wp:attachment_url");
        if id.is_empty() || url.is_empty() || !is_safe_url(&url) {
            continue;
        }
        let meta = extract_postmeta(item);
        let alt = meta
            .get("_wp_attachment_image_alt")
            .cloned()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| extract_child_text(item, "title"));
        attachments.insert(id, (url, alt));
    }

    // Pass 2: Convert posts and pages
    let mut documents = Vec::new();
    let mut skipped_items = 0usize;

    for item in limited_items {
        let post_type = extract_child_text(item, "wp:post_type").to_ascii_lowercase();
        if post_type != "post" && post_type != "page" {
            skipped_items += 1;
            continue;
        }
        let wp_status = extract_child_text(item, "wp:status").to_ascii_lowercase();
        if matches!(wp_status.as_str(), "trash" | "auto-draft" | "inherit") {
            skipped_items += 1;
            continue;
        }

        let title_raw = extract_child_text(item, "title");
        let title = if title_raw.trim().is_empty() {
            "Untitled".to_string()
        } else {
            collapse_ws(&title_raw)
        };
        let content_html = extract_child_text(item, "content:encoded");
        let excerpt_raw = extract_child_text(item, "excerpt:encoded");
        let excerpt = (!excerpt_raw.trim().is_empty()).then(|| collapse_ws(&excerpt_raw));
        let link = extract_child_text(item, "link");
        let post_name = extract_child_text(item, "wp:post_name");
        let post_date_gmt = extract_child_text(item, "wp:post_date_gmt");
        let post_date = extract_child_text(item, "wp:post_date");
        let post_mod_gmt = extract_child_text(item, "wp:post_modified_gmt");
        let post_mod = extract_child_text(item, "wp:post_modified");
        let creator_raw = extract_child_text(item, "dc:creator");
        let author = if creator_raw.trim().is_empty() {
            None
        } else {
            Some(
                author_map
                    .get(creator_raw.trim())
                    .cloned()
                    .unwrap_or_else(|| creator_raw.trim().to_string()),
            )
        };

        let meta = extract_postmeta(item);
        let tags = extract_categories(item);

        let slug_source = if !post_name.trim().is_empty() {
            post_name.as_str()
        } else if !link.trim().is_empty() {
            link.as_str()
        } else {
            title.as_str()
        };
        let prefix = if post_type == "page" {
            ""
        } else {
            options.slug_prefix.as_str()
        };
        let slug = normalize_migrated_slug(slug_source, prefix);
        let collection = if post_type == "page" {
            "pages".to_string()
        } else {
            options.target_collection.clone()
        };
        let status = match options.status_policy {
            StatusPolicy::Draft => EntryStatus::Draft,
            StatusPolicy::Preserve => {
                if wp_status == "publish" {
                    EntryStatus::Published
                } else if wp_status == "archived" {
                    EntryStatus::Archived
                } else {
                    EntryStatus::Draft
                }
            }
        };

        let mut conv = html_to_blocks(&content_html, &title);
        let mut warnings = std::mem::take(&mut conv.warnings);
        let mut media_refs: Vec<MediaRef> = conv
            .media_urls
            .into_iter()
            .map(|(url, alt)| MediaRef { url, alt })
            .collect();

        // Featured image resolution via _thumbnail_id
        let mut og_image = meta
            .get("_yoast_wpseo_opengraph-image")
            .or_else(|| meta.get("rank_math_facebook_image"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && is_safe_url(s));
        let mut og_image_alt = None;
        if let Some(thumb_id) = meta.get("_thumbnail_id") {
            if let Some((att_url, att_alt)) = attachments.get(thumb_id.trim()) {
                if og_image.is_none() {
                    og_image = Some(att_url.clone());
                }
                if !att_alt.trim().is_empty() {
                    og_image_alt = Some(att_alt.clone());
                }
                media_refs.push(MediaRef {
                    url: att_url.clone(),
                    alt: att_alt.clone(),
                });
            }
        }

        // SEO title/description/robots extraction (Yoast -> Rank Math -> AIOSEO -> fallback)
        let raw_seo_title = meta
            .get("_yoast_wpseo_title")
            .or_else(|| meta.get("rank_math_title"))
            .or_else(|| meta.get("_aioseo_title"))
            .map(|s| s.as_str())
            .unwrap_or("");
        let seo_title = clean_seo_title_template(raw_seo_title, &title);

        let raw_seo_desc = meta
            .get("_yoast_wpseo_metadesc")
            .or_else(|| meta.get("rank_math_description"))
            .or_else(|| meta.get("_aioseo_description"))
            .map(|s| s.as_str());
        let seo_desc = extract_meta_description(
            raw_seo_desc,
            excerpt.as_deref(),
            &conv.blocks,
            &title,
        );

        let is_noindex = meta
            .get("_yoast_wpseo_meta-robots-noindex")
            .map(|v| v.trim() == "1")
            .unwrap_or(false)
            || meta
                .get("rank_math_robots")
                .map(|v| v.to_ascii_lowercase().contains("noindex"))
                .unwrap_or(false);
        let robots = is_noindex.then(|| "noindex, follow".to_string());

        let pub_raw = if !post_date_gmt.trim().is_empty() && !post_date_gmt.starts_with("0000-00-00") {
            &post_date_gmt
        } else {
            &post_date
        };
        let mod_raw = if !post_mod_gmt.trim().is_empty() && !post_mod_gmt.starts_with("0000-00-00") {
            &post_mod_gmt
        } else if !post_mod.trim().is_empty() && !post_mod.starts_with("0000-00-00") {
            &post_mod
        } else {
            pub_raw
        };
        let published_at = normalize_iso_timestamp(pub_raw);
        let updated_at = normalize_iso_timestamp(mod_raw);

        // Auto-301 redirects from old permalink path and SEO canonical path
        let mut redirects = Vec::new();
        if options.generate_redirects {
            if let Some(old_path) = extract_url_path(&link) {
                if old_path != "/" && old_path != slug {
                    redirects.push(PlannedRedirect {
                        from_path: old_path,
                        to_path: slug.clone(),
                        status_code: 301,
                    });
                }
            }
            if let Some(canon) = meta
                .get("_yoast_wpseo_canonical")
                .or_else(|| meta.get("rank_math_canonical_url"))
            {
                if let Some(canon_path) = extract_url_path(canon) {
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

        if conv.blocks.is_empty() {
            warnings.push("Post body was empty; added placeholder notice required check.".to_string());
        }

        let entry = ContentEntry {
            id: build_entry_id("wp", &slug),
            collection,
            slug: slug.clone(),
            status,
            seo: SeoMeta {
                title: seo_title,
                description: seo_desc,
                canonical_path: slug,
                robots,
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
            source_url: (!link.trim().is_empty()).then_some(link),
            redirects,
            media_refs,
            warnings,
        });
    }

    Ok(WxrParseOutput {
        documents,
        skipped_items,
        global_warnings,
    })
}

/// Strips `<!DOCTYPE ...>` and `<!ENTITY ...>` declarations completely without expanding any entities.
fn strip_doctype_declarations(raw: &str, warnings: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut stripped = 0usize;
    while i < raw.len() {
        let rest = &raw[i..];
        let rb = rest.as_bytes();
        let is_decl = (rb.len() >= 9 && rb[..9].eq_ignore_ascii_case(b"<!DOCTYPE"))
            || (rb.len() >= 8 && rb[..8].eq_ignore_ascii_case(b"<!ENTITY"));
        if is_decl {
            stripped += 1;
            let mut bracket_depth = 0usize;
            let mut j = i;
            let bytes = raw.as_bytes();
            while j < bytes.len() {
                match bytes[j] {
                    b'[' => bracket_depth += 1,
                    b']' => bracket_depth = bracket_depth.saturating_sub(1),
                    b'>' if bracket_depth == 0 => {
                        j += 1;
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
            i = j;
            continue;
        }
        let Some(ch) = rest.chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }
    if stripped > 0 {
        warnings.push(format!(
            "Ignored {stripped} XML DOCTYPE/ENTITY declaration(s) for XXE safety."
        ));
    }
    out
}

fn extract_xml_blocks(xml: &str, tag_name: &str) -> Vec<String> {
    let open_pat = format!("<{tag_name}");
    let close_pat = format!("</{tag_name}>");
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    while pos < xml.len() {
        let Some(rel) = xml[pos..].find(&open_pat) else {
            break;
        };
        let abs_start = pos + rel;
        let after = abs_start + open_pat.len();
        let next_ch = xml[after..].chars().next();
        if !matches!(next_ch, Some('>' | ' ' | '\t' | '\r' | '\n' | '/')) {
            pos = after;
            continue;
        }
        let Some(tag_close_rel) = xml[abs_start..].find('>') else {
            break;
        };
        let inner_start = abs_start + tag_close_rel + 1;
        if xml[abs_start..inner_start].trim_end().ends_with("/>") {
            pos = inner_start;
            continue;
        }
        let Some(end_rel) = xml[inner_start..].find(&close_pat) else {
            break;
        };
        let inner_end = inner_start + end_rel;
        blocks.push(xml[inner_start..inner_end].to_string());
        pos = inner_end + close_pat.len();
    }
    blocks
}

fn extract_child_text(item_xml: &str, tag_name: &str) -> String {
    extract_xml_blocks(item_xml, tag_name)
        .into_iter()
        .next()
        .map(|raw| unwrap_cdata_and_decode(&raw))
        .unwrap_or_default()
}

fn unwrap_cdata_and_decode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let rest = &raw[pos..];
        if let Some(cd_rel) = rest.find("<![CDATA[") {
            if cd_rel > 0 {
                out.push_str(&decode_html_entities(&rest[..cd_rel]));
            }
            let inner_start = pos + cd_rel + 9;
            if let Some(end_rel) = raw[inner_start..].find("]]>") {
                out.push_str(&raw[inner_start..inner_start + end_rel]);
                pos = inner_start + end_rel + 3;
            } else {
                out.push_str(&raw[inner_start..]);
                break;
            }
        } else {
            out.push_str(&decode_html_entities(rest));
            break;
        }
    }
    out.trim().to_string()
}

fn extract_postmeta(item_xml: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for meta_xml in extract_xml_blocks(item_xml, "wp:postmeta") {
        let key = extract_child_text(&meta_xml, "wp:meta_key");
        let val = extract_child_text(&meta_xml, "wp:meta_value");
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    map
}

fn extract_categories(item_xml: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let mut pos = 0usize;
    while pos < item_xml.len() {
        let Some(lt_rel) = item_xml[pos..].find("<category") else {
            break;
        };
        let abs = pos + lt_rel;
        if let Some((name, attrs, self_close, is_close, t_end)) = read_tag(&item_xml[abs..]) {
            if !is_close && !self_close && name == "category" {
                let domain = get_attr(&attrs, "domain").unwrap_or_default();
                let inner_start = abs + t_end;
                if let Some(close_rel) = item_xml[inner_start..].find("</category>") {
                    let val = unwrap_cdata_and_decode(&item_xml[inner_start..inner_start + close_rel]);
                    if !val.is_empty()
                        && (domain == "post_tag" || domain == "category" || domain.is_empty())
                        && !val.eq_ignore_ascii_case("uncategorized")
                        && !tags.iter().any(|t: &String| t.eq_ignore_ascii_case(&val))
                    {
                        tags.push(val);
                    }
                    pos = inner_start + close_rel + 11;
                    continue;
                }
            }
            pos = abs + t_end;
        } else {
            pos = abs + 9;
        }
    }
    tags
}

fn clean_seo_title_template(raw_seo_title: &str, fallback_title: &str) -> String {
    let trimmed = collapse_ws(raw_seo_title);
    if trimmed.is_empty() {
        return fallback_title.to_string();
    }
    let replaced = trimmed
        .replace("%%title%%", fallback_title)
        .replace("%title%", fallback_title)
        .replace("%%sep%%", "|")
        .replace("%sep%", "|")
        .replace("%%sitename%%", "")
        .replace("%sitename%", "")
        .replace("%%page%%", "")
        .replace("%page%", "");
    let cleaned = replaced
        .trim()
        .trim_end_matches(['|', '-', '–', '—', ' '])
        .trim();
    if cleaned.is_empty() {
        fallback_title.to_string()
    } else {
        collapse_ws(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeeml_cms_core::validate_entry;

    const SAMPLE_WXR: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"
  xmlns:excerpt="http://wordpress.org/export/1.2/excerpt/"
  xmlns:content="http://purl.org/rss/1.0/modules/content/"
  xmlns:dc="http://purl.org/dc/elements/1.1/"
  xmlns:wp="http://wordpress.org/export/1.2/">
<channel>
  <title>Old WP Blog</title>
  <wp:author>
    <wp:author_login><![CDATA[alice]]></wp:author_login>
    <wp:author_display_name><![CDATA[Alice Smith]]></wp:author_display_name>
  </wp:author>
  <item>
    <title>Hero Image</title>
    <wp:post_id>99</wp:post_id>
    <wp:post_type>attachment</wp:post_type>
    <wp:attachment_url><![CDATA[https://old.example.com/uploads/hero.webp]]></wp:attachment_url>
    <wp:postmeta>
      <wp:meta_key><![CDATA[_wp_attachment_image_alt]]></wp:meta_key>
      <wp:meta_value><![CDATA[Hero banner alt]]></wp:meta_value>
    </wp:postmeta>
  </item>
  <item>
    <title><![CDATA[Hello Rust World]]></title>
    <link>https://old.example.com/2024/05/hello-rust-world/</link>
    <dc:creator><![CDATA[alice]]></dc:creator>
    <content:encoded><![CDATA[<!-- wp:paragraph --><p>Welcome to our new fast CMS written in pure Rust for clean SEO.</p><!-- /wp:paragraph -->]]></content:encoded>
    <excerpt:encoded><![CDATA[]]></excerpt:encoded>
    <wp:post_id>101</wp:post_id>
    <wp:post_name><![CDATA[hello-rust-world]]></wp:post_name>
    <wp:post_type>post</wp:post_type>
    <wp:status>publish</wp:status>
    <wp:post_date_gmt>2024-05-12 09:30:00</wp:post_date_gmt>
    <wp:post_modified_gmt>2024-06-01 12:00:00</wp:post_modified_gmt>
    <category domain="post_tag" nicename="rust"><![CDATA[Rust]]></category>
    <category domain="category" nicename="uncategorized"><![CDATA[Uncategorized]]></category>
    <wp:postmeta>
      <wp:meta_key>_yoast_wpseo_title</wp:meta_key>
      <wp:meta_value><![CDATA[%%title%% %%sep%% %%sitename%%]]></wp:meta_value>
    </wp:postmeta>
    <wp:postmeta>
      <wp:meta_key>_yoast_wpseo_metadesc</wp:meta_key>
      <wp:meta_value><![CDATA[Yoast description for migrating WordPress posts into ZeeML CMS cleanly.]]></wp:meta_value>
    </wp:postmeta>
    <wp:postmeta>
      <wp:meta_key>_thumbnail_id</wp:meta_key>
      <wp:meta_value>99</wp:meta_value>
    </wp:postmeta>
  </item>
  <item>
    <title>About Us</title>
    <link>https://old.example.com/about/</link>
    <content:encoded><![CDATA[<p>About our independent publishing team.</p>]]></content:encoded>
    <wp:post_id>102</wp:post_id>
    <wp:post_name>about</wp:post_name>
    <wp:post_type>page</wp:post_type>
    <wp:status>publish</wp:status>
    <wp:post_date_gmt>2024-01-01 00:00:00</wp:post_date_gmt>
  </item>
  <item>
    <title>Revision</title>
    <wp:post_type>revision</wp:post_type>
    <wp:status>inherit</wp:status>
  </item>
  <item>
    <title>Menu Item</title>
    <wp:post_type>nav_menu_item</wp:post_type>
    <wp:status>publish</wp:status>
  </item>
</channel>
</rss>"#;

    #[test]
    fn parses_wxr_posts_pages_yoast_attachments_and_auto_redirects() {
        let mut opts = MigrationOptions::default();
        opts.slug_prefix = "/blog".to_string();
        opts.status_policy = StatusPolicy::Preserve;
        let out = parse_wordpress_wxr(SAMPLE_WXR, &opts).unwrap();
        assert_eq!(out.documents.len(), 2);
        assert_eq!(out.skipped_items, 3); // attachment + revision + nav_menu_item

        let post = &out.documents[0];
        assert_eq!(post.entry.collection, "posts");
        assert_eq!(post.entry.slug, "/blog/hello-rust-world");
        assert_eq!(post.entry.status, EntryStatus::Published);
        assert_eq!(post.entry.author.as_deref(), Some("Alice Smith"));
        assert_eq!(post.entry.tags, vec!["Rust".to_string()]);
        assert_eq!(post.entry.seo.title, "Hello Rust World");
        assert_eq!(
            post.entry.seo.description,
            "Yoast description for migrating WordPress posts into ZeeML CMS cleanly."
        );
        assert_eq!(
            post.entry.seo.og_image.as_deref(),
            Some("https://old.example.com/uploads/hero.webp")
        );
        assert_eq!(
            post.entry.seo.og_image_alt.as_deref(),
            Some("Hero banner alt")
        );
        assert_eq!(post.entry.published_at, "2024-05-12T09:30:00Z");
        assert_eq!(post.entry.updated_at, "2024-06-01T12:00:00Z");
        assert_eq!(post.redirects.len(), 1);
        assert_eq!(post.redirects[0].from_path, "/2024/05/hello-rust-world");
        assert_eq!(post.redirects[0].to_path, "/blog/hello-rust-world");
        assert!(validate_entry(&post.entry).is_ok());

        let page = &out.documents[1];
        assert_eq!(page.entry.collection, "pages");
        assert_eq!(page.entry.slug, "/about");
        assert!(validate_entry(&page.entry).is_ok());
    }

    #[test]
    fn parses_rank_math_noindex_and_forces_draft_by_default() {
        let xml = r#"<rss><channel><item>
          <title>Private Note</title>
          <link>https://old.example.com/private-note/</link>
          <content:encoded><![CDATA[<p>Internal draft content moved from WordPress.</p>]]></content:encoded>
          <wp:post_type>post</wp:post_type>
          <wp:status>publish</wp:status>
          <wp:post_name>private-note</wp:post_name>
          <wp:postmeta><wp:meta_key>rank_math_title</wp:meta_key><wp:meta_value>RM Title</wp:meta_value></wp:postmeta>
          <wp:postmeta><wp:meta_key>rank_math_description</wp:meta_key><wp:meta_value>Rank Math SEO meta description preserved accurately.</wp:meta_value></wp:postmeta>
          <wp:postmeta><wp:meta_key>rank_math_robots</wp:meta_key><wp:meta_value>a:1:{i:0;s:7:"noindex";}</wp:meta_value></wp:postmeta>
        </item></channel></rss>"#;
        let out = parse_wordpress_wxr(xml, &MigrationOptions::default()).unwrap();
        let e = &out.documents[0].entry;
        assert_eq!(e.status, EntryStatus::Draft);
        assert_eq!(e.seo.title, "RM Title");
        assert_eq!(e.seo.robots.as_deref(), Some("noindex, follow"));
    }

    #[test]
    fn neutralizes_xxe_doctype_entity_payloads() {
        let xxe = r#"<?xml version="1.0"?>
        <!DOCTYPE rss [
          <!ENTITY lol "lol">
          <!ENTITY lol2 "&lol;&lol;&lol;">
          <!ENTITY secret SYSTEM "file:///etc/passwd">
        ]>
        <rss><channel><item>
          <title>Safe &lol2; &secret;</title>
          <content:encoded><![CDATA[<p>No entity expansion happened.</p>]]></content:encoded>
          <wp:post_type>post</wp:post_type>
          <wp:status>draft</wp:status>
          <wp:post_name>safe-xxe</wp:post_name>
        </item></channel></rss>"#;
        let out = parse_wordpress_wxr(xxe, &MigrationOptions::default()).unwrap();
        assert!(out.global_warnings.iter().any(|w| w.contains("XXE")));
        assert!(!out.documents[0].entry.seo.title.contains("root:"));
        assert!(!out.documents[0].entry.seo.title.contains("lollol"));
    }

    #[test]
    fn rejects_non_wxr_input() {
        assert!(parse_wordpress_wxr("<html><body>nope</body></html>", &MigrationOptions::default()).is_err());
        assert!(parse_wordpress_wxr("<rss><channel></channel></rss>", &MigrationOptions::default()).is_err());
    }

    #[test]
    fn handles_multibyte_utf8_around_declarations() {
        let xml = r#"<rss><channel><item>
          <title>Plan ₹49,999 — Starter</title>
          <content:encoded><![CDATA[<p>₹49,999 — includes SEO</p>]]></content:encoded>
          <wp:post_type>post</wp:post_type>
          <wp:status>draft</wp:status>
          <wp:post_name>plan-utf8</wp:post_name>
        </item></channel></rss>"#;
        let out = parse_wordpress_wxr(xml, &MigrationOptions::default()).unwrap();
        assert_eq!(out.documents.len(), 1);
        assert!(out.documents[0].entry.seo.title.contains("₹49,999"));
    }
}
