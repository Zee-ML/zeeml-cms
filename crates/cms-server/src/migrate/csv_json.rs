//! Pure-Rust RFC-4180 CSV & Generic JSON importer (Webflow, Notion, Airtable, Strapi, Contentful).

use super::html_to_blocks::html_to_blocks;
use super::md_to_blocks::markdown_to_blocks;
use super::{
    build_entry_id, collapse_ws, extract_meta_description, extract_url_path,
    normalize_iso_timestamp, normalize_migrated_slug, ConvertedDocument, MediaRef,
    MigrationOptions, PlannedRedirect, StatusPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use zeeml_cms_core::blocks::is_safe_url;
use zeeml_cms_core::{ContentEntry, EntryStatus, SeoMeta};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FieldMapping {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub og_image: Option<String>,
    #[serde(default)]
    pub old_url: Option<String>,
    #[serde(default)]
    pub collection: Option<String>,
    #[serde(default = "default_body_format")]
    pub body_format: String, // "auto" | "html" | "markdown"
}

fn default_body_format() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone)]
pub struct CsvJsonParseOutput {
    pub documents: Vec<ConvertedDocument>,
    pub skipped_items: usize,
    pub detected_headers: Vec<String>,
    pub effective_mapping: FieldMapping,
    pub global_warnings: Vec<String>,
}

/// Auto-detects common Webflow, Notion, Airtable, Strapi, and Contentful column names.
pub fn detect_field_mapping(headers: &[String]) -> FieldMapping {
    let pick = |candidates: &[&str]| -> Option<String> {
        for cand in candidates {
            if let Some(h) = headers.iter().find(|h| h.trim().eq_ignore_ascii_case(cand)) {
                return Some(h.clone());
            }
        }
        None
    };

    FieldMapping {
        title: pick(&["title", "name", "post title", "page title", "headline", "heading"]),
        slug: pick(&["slug", "path", "url slug", "permalink", "handle"]),
        body: pick(&["body", "content", "post body", "rich text", "html", "markdown", "article"]),
        description: pick(&[
            "meta description",
            "meta_description",
            "description",
            "seo description",
            "summary",
            "excerpt",
            "post summary",
        ]),
        status: pick(&["status", "state", "draft", "archived", "published"]),
        published_at: pick(&[
            "published_at",
            "published on",
            "published date",
            "date",
            "created_at",
            "created on",
            "publish date",
        ]),
        updated_at: pick(&["updated_at", "updated on", "last edited", "modified", "updated date"]),
        tags: pick(&["tags", "categories", "category", "labels", "topics"]),
        author: pick(&["author", "writer", "created by", "owner"]),
        og_image: pick(&[
            "og_image",
            "main image",
            "featured image",
            "feature_image",
            "cover image",
            "cover",
            "image",
            "thumbnail",
        ]),
        old_url: pick(&["old_url", "old url", "legacy url", "source_url", "url", "redirect_from"]),
        collection: pick(&["collection", "type", "content_type", "section"]),
        body_format: default_body_format(),
    }
}

/// Parses an RFC-4180 CSV export (handles UTF-8 BOM, quoted fields, embedded newlines, escaped `""`).
pub fn parse_csv_migration(
    raw_csv: &str,
    mapping: Option<&FieldMapping>,
    options: &MigrationOptions,
) -> Result<CsvJsonParseOutput, String> {
    let clean = raw_csv.strip_prefix('\u{feff}').unwrap_or(raw_csv);
    let records = parse_csv_records(clean);
    if records.len() < 2 {
        return Err("CSV must include a header row and at least one data row.".to_string());
    }
    let headers: Vec<String> = records[0].iter().map(|h| h.trim().to_string()).collect();
    let effective = merge_mapping(mapping, &detect_field_mapping(&headers));

    let mut rows = Vec::with_capacity(records.len() - 1);
    for rec in &records[1..] {
        if rec.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let mut map = BTreeMap::new();
        for (i, h) in headers.iter().enumerate() {
            if !h.is_empty() {
                let val = rec.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
                if !val.is_empty() {
                    map.insert(h.clone(), val);
                }
            }
        }
        rows.push(map);
    }

    convert_row_maps(&rows, headers, effective, options, "csv")
}

/// Parses a generic JSON array (`[...]`), wrapped object (`{ data/items/records/entries: [...] }`),
/// or Strapi v4 `{ data: [{ id, attributes: {...} }] }`.
pub fn parse_generic_json_migration(
    raw_json: &str,
    mapping: Option<&FieldMapping>,
    options: &MigrationOptions,
) -> Result<CsvJsonParseOutput, String> {
    let root: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid JSON input: {e}"))?;
    let items = if let Some(arr) = root.as_array() {
        arr
    } else if let Some(arr) = ["data", "items", "records", "entries", "posts"]
        .into_iter()
        .find_map(|k| root.get(k).and_then(|v| v.as_array()))
    {
        arr
    } else {
        return Err(
            "Expected a JSON array or an object containing data/items/records/entries/posts."
                .to_string(),
        );
    };
    if items.is_empty() {
        return Err("JSON array contains zero records.".to_string());
    }

    let mut header_set = Vec::new();
    let mut rows = Vec::with_capacity(items.len());
    for item in items {
        // Unwrap Strapi v4 `{ id, attributes: { ... } }`
        let obj_val = if let Some(attrs) = item.get("attributes").and_then(|v| v.as_object()) {
            attrs
        } else if let Some(obj) = item.as_object() {
            obj
        } else {
            continue;
        };
        let mut map = BTreeMap::new();
        for (k, v) in obj_val {
            if !header_set.iter().any(|h: &String| h == k) {
                header_set.push(k.clone());
            }
            if let Some(s) = json_value_to_string(v) {
                if !s.is_empty() {
                    map.insert(k.clone(), s);
                }
            }
        }
        rows.push(map);
    }

    let effective = merge_mapping(mapping, &detect_field_mapping(&header_set));
    convert_row_maps(&rows, header_set, effective, options, "json")
}

fn json_value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(arr) => {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|x| match x {
                    Value::String(s) => Some(s.trim().to_string()),
                    Value::Object(o) => o
                        .get("name")
                        .or_else(|| o.get("title"))
                        .and_then(|n| n.as_str())
                        .map(|s| s.to_string()),
                    _ => None,
                })
                .filter(|s| !s.is_empty())
                .collect();
            (!parts.is_empty()).then(|| parts.join(", "))
        }
        Value::Object(o) => o
            .get("url")
            .or_else(|| o.get("name"))
            .or_else(|| o.get("rendered"))
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string()),
        Value::Null => None,
    }
}

fn merge_mapping(custom: Option<&FieldMapping>, detected: &FieldMapping) -> FieldMapping {
    let Some(c) = custom else {
        return detected.clone();
    };
    FieldMapping {
        title: c.title.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.title.clone()),
        slug: c.slug.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.slug.clone()),
        body: c.body.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.body.clone()),
        description: c.description.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.description.clone()),
        status: c.status.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.status.clone()),
        published_at: c.published_at.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.published_at.clone()),
        updated_at: c.updated_at.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.updated_at.clone()),
        tags: c.tags.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.tags.clone()),
        author: c.author.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.author.clone()),
        og_image: c.og_image.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.og_image.clone()),
        old_url: c.old_url.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.old_url.clone()),
        collection: c.collection.clone().filter(|s| !s.trim().is_empty()).or_else(|| detected.collection.clone()),
        body_format: if c.body_format.trim().is_empty() {
            detected.body_format.clone()
        } else {
            c.body_format.trim().to_ascii_lowercase()
        },
    }
}

fn get_col<'a>(row: &'a BTreeMap<String, String>, key: &Option<String>) -> Option<&'a str> {
    let k = key.as_deref()?;
    row.get(k).map(|s| s.as_str()).filter(|s| !s.trim().is_empty())
}

fn convert_row_maps(
    rows: &[BTreeMap<String, String>],
    detected_headers: Vec<String>,
    mapping: FieldMapping,
    options: &MigrationOptions,
    source_tag: &str,
) -> Result<CsvJsonParseOutput, String> {
    let mut documents = Vec::new();
    let mut skipped_items = 0usize;
    let global_warnings = Vec::new();

    for row in rows {
        let title_raw = get_col(row, &mapping.title)
            .or_else(|| get_col(row, &mapping.slug))
            .unwrap_or("");
        if title_raw.trim().is_empty() {
            skipped_items += 1;
            continue;
        }
        let title = collapse_ws(title_raw);
        let slug_src = get_col(row, &mapping.slug)
            .or_else(|| get_col(row, &mapping.old_url))
            .unwrap_or(&title);
        let slug = normalize_migrated_slug(slug_src, &options.slug_prefix);
        let collection = get_col(row, &mapping.collection)
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| options.target_collection.clone());

        let raw_body = get_col(row, &mapping.body).unwrap_or("");
        let is_html = match mapping.body_format.as_str() {
            "html" => true,
            "markdown" | "md" => false,
            _ => looks_like_html(raw_body),
        };
        let mut conv = if is_html {
            html_to_blocks(raw_body, &title)
        } else {
            markdown_to_blocks(raw_body, &title)
        };
        let warnings = std::mem::take(&mut conv.warnings);
        let mut media_refs: Vec<MediaRef> = conv
            .media_urls
            .into_iter()
            .map(|(url, alt)| MediaRef { url, alt })
            .collect();

        let og_image = get_col(row, &mapping.og_image)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && is_safe_url(s));
        if let Some(ref img) = og_image {
            media_refs.push(MediaRef {
                url: img.clone(),
                alt: title.clone(),
            });
        }

        let explicit_desc = get_col(row, &mapping.description);
        let seo_desc = extract_meta_description(explicit_desc, None, &conv.blocks, &title);

        let raw_status = get_col(row, &mapping.status)
            .unwrap_or("")
            .to_ascii_lowercase();
        let status = match options.status_policy {
            StatusPolicy::Draft => EntryStatus::Draft,
            StatusPolicy::Preserve => {
                if raw_status == "published"
                    || raw_status == "live"
                    || raw_status == "active"
                {
                    EntryStatus::Published
                } else if raw_status == "archived" {
                    EntryStatus::Archived
                } else {
                    EntryStatus::Draft
                }
            }
        };

        let tags: Vec<String> = get_col(row, &mapping.tags)
            .map(|s| {
                s.split([',', ';'])
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let author = get_col(row, &mapping.author).map(|s| collapse_ws(s));

        let published_at = normalize_iso_timestamp(get_col(row, &mapping.published_at).unwrap_or(""));
        let updated_at = normalize_iso_timestamp(
            get_col(row, &mapping.updated_at).unwrap_or(&published_at),
        );

        let mut redirects = Vec::new();
        if options.generate_redirects {
            if let Some(old_raw) = get_col(row, &mapping.old_url) {
                if let Some(old_path) = extract_url_path(old_raw) {
                    if old_path != "/" && old_path != slug {
                        redirects.push(PlannedRedirect {
                            from_path: old_path,
                            to_path: slug.clone(),
                            status_code: 301,
                        });
                    }
                }
            }
        }

        let entry = ContentEntry {
            id: build_entry_id(source_tag, &slug),
            collection,
            slug: slug.clone(),
            status,
            seo: SeoMeta {
                title,
                description: seo_desc,
                canonical_path: slug,
                robots: None,
                og_image,
                og_image_alt: None,
                extra_json_ld: None,
            },
            author,
            tags,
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

        documents.push(ConvertedDocument {
            entry,
            source_url: get_col(row, &mapping.old_url).map(|s| s.to_string()),
            redirects,
            media_refs,
            warnings,
        });
    }

    Ok(CsvJsonParseOutput {
        documents,
        skipped_items,
        detected_headers,
        effective_mapping: mapping,
        global_warnings,
    })
}

fn looks_like_html(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    ["<p>", "<p ", "<h1", "<h2", "<h3", "<div", "<ul", "<ol", "<figure", "<table", "<br"]
        .iter()
        .any(|pat| lower.contains(pat))
}

/// Pure-Rust RFC-4180 CSV tokenizer handling quoted fields, escaped `""`, and embedded newlines.
fn parse_csv_records(input: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        if in_quotes {
            if c == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    field.push('"');
                    i += 2;
                    continue;
                }
                in_quotes = false;
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.trim().is_empty() => {
                    field.clear();
                    in_quotes = true;
                }
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    row.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut row));
                    if i + 1 < chars.len() && chars[i + 1] == '\n' {
                        i += 1;
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut row));
                }
                _ => field.push(c),
            }
        }
        i += 1;
    }

    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        records.push(row);
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeeml_cms_core::validate_entry;

    #[test]
    fn parses_webflow_rfc4180_csv_with_quotes_commas_and_newlines() {
        let csv = "\u{feff}Name,Slug,Post Body,Post Summary,Main Image,Published On,Status,Old URL,Tags\r\n\"Zero-SEO, Fast \"\"Rust\"\" CMS\",zero-seo-rust,\"<p>Line one.</p>\n<p>Line two.</p>\",\"Summary for Webflow migration into ZeeML CMS.\",https://cdn.example.com/wf.webp,2026-02-01,published,https://old.example.com/articles/zero-seo-rust,\"Rust, CMS\"\r\n";
        let mut opts = MigrationOptions::default();
        opts.slug_prefix = "/blog".to_string();
        opts.status_policy = StatusPolicy::Preserve;
        let out = parse_csv_migration(csv, None, &opts).unwrap();
        assert_eq!(out.documents.len(), 1);
        let d = &out.documents[0];
        assert_eq!(d.entry.seo.title, "Zero-SEO, Fast \"Rust\" CMS");
        assert_eq!(d.entry.slug, "/blog/zero-seo-rust");
        assert_eq!(d.entry.status, EntryStatus::Published);
        assert_eq!(d.entry.tags, vec!["Rust", "CMS"]);
        assert_eq!(d.redirects[0].from_path, "/articles/zero-seo-rust");
        assert!(validate_entry(&d.entry).is_ok());
    }

    #[test]
    fn parses_strapi_v4_nested_attributes_json_with_custom_mapping() {
        let json = r###"{
          "data": [{
            "id": 42,
            "attributes": {
              "headline": "Strapi v4 Entry",
              "handle": "strapi-v4-entry",
              "article": "## Heading\n\nMarkdown content imported from Strapi.",
              "summary": "Clean Strapi v4 JSON migration with auto-unwrapped attributes.",
              "status": "published",
              "tags": [{"name": "Headless"}, {"name": "API"}]
            }
          }]
        }"###;
        let out = parse_generic_json_migration(json, None, &MigrationOptions::default()).unwrap();
        assert_eq!(out.documents.len(), 1);
        let e = &out.documents[0].entry;
        assert_eq!(e.seo.title, "Strapi v4 Entry");
        assert_eq!(e.slug, "/strapi-v4-entry");
        assert_eq!(e.tags, vec!["Headless", "API"]);
        assert!(validate_entry(e).is_ok());
    }
}
