//! Pure-Rust Markdown / Static Site Generator (Hugo, Astro, Jekyll, Eleventy, MDX, Obsidian) parser.

use super::md_to_blocks::markdown_to_blocks;
use super::{
    build_entry_id, collapse_ws, extract_meta_description, extract_url_path,
    normalize_iso_timestamp, normalize_migrated_slug, ConvertedDocument, MediaRef,
    MigrationOptions, PlannedRedirect, StatusPolicy,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use zeeml_cms_core::blocks::is_safe_url;
use zeeml_cms_core::{ContentEntry, EntryStatus, SeoMeta};

const MAX_MARKDOWN_FILES: usize = 5_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarkdownInputFile {
    pub relative_path: String,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct MarkdownParseOutput {
    pub documents: Vec<ConvertedDocument>,
    pub skipped_items: usize,
    pub global_warnings: Vec<String>,
}

/// Parses an in-memory batch of Markdown/MDX files (used by browser upload & HTTP API).
pub fn parse_markdown_files(
    files: &[MarkdownInputFile],
    options: &MigrationOptions,
) -> Result<MarkdownParseOutput, String> {
    if files.is_empty() {
        return Err("No Markdown (.md/.mdx) files provided.".to_string());
    }
    let mut global_warnings = Vec::new();
    let slice = if files.len() > MAX_MARKDOWN_FILES {
        global_warnings.push(format!(
            "Received {} Markdown files; capped at {MAX_MARKDOWN_FILES}.",
            files.len()
        ));
        &files[..MAX_MARKDOWN_FILES]
    } else {
        files
    };

    let mut documents = Vec::new();
    let mut skipped_items = 0usize;

    for file in slice {
        let lower_path = file.relative_path.to_ascii_lowercase();
        if !lower_path.ends_with(".md")
            && !lower_path.ends_with(".mdx")
            && !lower_path.ends_with(".markdown")
        {
            skipped_items += 1;
            continue;
        }
        let doc = convert_single_markdown_file(file, options);
        documents.push(doc);
    }

    if documents.is_empty() {
        return Err("No valid .md/.mdx/.markdown files found in input.".to_string());
    }

    Ok(MarkdownParseOutput {
        documents,
        skipped_items,
        global_warnings,
    })
}

/// Walks a local directory recursively and parses all `.md`/`.mdx`/`.markdown` files (used by CLI).
pub fn parse_markdown_dir(
    root: &Path,
    options: &MigrationOptions,
) -> Result<MarkdownParseOutput, String> {
    if !root.exists() {
        return Err(format!("Markdown directory does not exist: {}", root.display()));
    }
    let mut collected = Vec::new();
    walk_markdown_dir(root, root, &mut collected)?;
    collected.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    parse_markdown_files(&collected, options)
}

fn walk_markdown_dir(
    root: &Path,
    current: &Path,
    out: &mut Vec<MarkdownInputFile>,
) -> Result<(), String> {
    if out.len() >= MAX_MARKDOWN_FILES {
        return Ok(());
    }
    let entries = fs::read_dir(current)
        .map_err(|e| format!("Failed reading directory {}: {e}", current.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                ".git" | "node_modules" | "target" | "_site" | "dist" | "public" | ".obsidian"
            ) {
                continue;
            }
            walk_markdown_dir(root, &path, out)?;
        } else {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".md") || lower.ends_with(".mdx") || lower.ends_with(".markdown") {
                if let Ok(content) = fs::read_to_string(&path) {
                    let rel = path
                        .strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.push(MarkdownInputFile {
                        relative_path: rel,
                        content,
                    });
                    if out.len() >= MAX_MARKDOWN_FILES {
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

fn convert_single_markdown_file(
    file: &MarkdownInputFile,
    options: &MigrationOptions,
) -> ConvertedDocument {
    let raw = file.content.strip_prefix('\u{feff}').unwrap_or(&file.content);
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let (fm_map, fm_lists, body_after_fm) = split_and_parse_frontmatter(&normalized);
    let (clean_body, stripped_mdx_lines) = strip_leading_mdx_statements(body_after_fm);

    let (path_slug, jekyll_date) = derive_slug_from_path(&file.relative_path);
    let fallback_title = title_from_slug(&path_slug);
    let mut conv = markdown_to_blocks(&clean_body, &fallback_title);
    let mut warnings = std::mem::take(&mut conv.warnings);
    if stripped_mdx_lines > 0 {
        warnings.push(format!(
            "Stripped {stripped_mdx_lines} MDX import/export line(s)."
        ));
    }

    let title = fm_first(&fm_map, &["title", "seo_title"])
        .or_else(|| conv.extracted_h1.clone())
        .unwrap_or_else(|| fallback_title.clone());
    let title = collapse_ws(&title);

    let raw_slug = fm_first(&fm_map, &["slug", "permalink", "url"]);
    let base_slug_source = raw_slug.as_deref().unwrap_or(&path_slug);
    let slug = normalize_migrated_slug(base_slug_source, &options.slug_prefix);

    // Status: draft / published
    let fm_draft = fm_first(&fm_map, &["draft"])
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1" || v.eq_ignore_ascii_case("yes"))
        .unwrap_or(false);
    let fm_status = fm_first(&fm_map, &["status"])
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    let status = match options.status_policy {
        StatusPolicy::Draft => EntryStatus::Draft,
        StatusPolicy::Preserve => {
            if fm_draft || fm_status == "draft" {
                EntryStatus::Draft
            } else if fm_status == "archived" {
                EntryStatus::Archived
            } else {
                EntryStatus::Published
            }
        }
    };

    let pub_raw = fm_first(&fm_map, &["date", "published_at", "pubdate"])
        .or(jekyll_date)
        .unwrap_or_default();
    let mod_raw = fm_first(&fm_map, &["lastmod", "updated_at", "updateddate", "modified"])
        .unwrap_or_else(|| pub_raw.clone());
    let published_at = normalize_iso_timestamp(&pub_raw);
    let updated_at = normalize_iso_timestamp(&mod_raw);

    let excerpt = fm_first(&fm_map, &["excerpt", "summary"]).map(|s| collapse_ws(&s));
    let explicit_desc = fm_first(&fm_map, &["description", "seo_description", "metadesc"]);
    let seo_desc = extract_meta_description(
        explicit_desc.as_deref(),
        excerpt.as_deref(),
        &conv.blocks,
        &title,
    );

    let author = fm_first(&fm_map, &["author"]).or_else(|| {
        fm_lists
            .get("authors")
            .and_then(|v| v.first())
            .cloned()
    });

    let mut tags = Vec::new();
    for key in ["tags", "categories"] {
        if let Some(list) = fm_lists.get(key) {
            for t in list {
                let clean = t.trim().to_string();
                if !clean.is_empty() && !tags.iter().any(|x: &String| x.eq_ignore_ascii_case(&clean)) {
                    tags.push(clean);
                }
            }
        } else if let Some(single) = fm_map.get(key) {
            for part in single.split(',') {
                let clean = part.trim().to_string();
                if !clean.is_empty() && !tags.iter().any(|x: &String| x.eq_ignore_ascii_case(&clean)) {
                    tags.push(clean);
                }
            }
        }
    }

    let mut media_refs: Vec<MediaRef> = conv
        .media_urls
        .into_iter()
        .map(|(url, alt)| MediaRef { url, alt })
        .collect();
    let og_image = fm_first(&fm_map, &["og_image", "image", "cover", "heroimage"])
        .filter(|u| is_safe_url(u));
    let og_image_alt = fm_first(&fm_map, &["og_image_alt", "image_alt", "cover_alt"]);
    if let Some(ref img) = og_image {
        media_refs.push(MediaRef {
            url: img.clone(),
            alt: og_image_alt.clone().unwrap_or_default(),
        });
    }

    let robots = fm_first(&fm_map, &["robots"]);

    // Redirects from Hugo `aliases`, Jekyll `redirect_from`, or differing explicit permalink
    let mut redirects = Vec::new();
    if options.generate_redirects {
        for key in ["aliases", "redirect_from"] {
            if let Some(list) = fm_lists.get(key) {
                for raw_alias in list {
                    if let Some(p) = extract_url_path(raw_alias) {
                        if p != "/" && p != slug {
                            redirects.push(PlannedRedirect {
                                from_path: p,
                                to_path: slug.clone(),
                                status_code: 301,
                            });
                        }
                    }
                }
            } else if let Some(single) = fm_map.get(key) {
                if let Some(p) = extract_url_path(single) {
                    if p != "/" && p != slug {
                        redirects.push(PlannedRedirect {
                            from_path: p,
                            to_path: slug.clone(),
                            status_code: 301,
                        });
                    }
                }
            }
        }
        if let Some(orig) = raw_slug.as_deref().and_then(extract_url_path) {
            if orig != "/" && orig != slug {
                redirects.push(PlannedRedirect {
                    from_path: orig,
                    to_path: slug.clone(),
                    status_code: 301,
                });
            }
        }
    }

    let entry = ContentEntry {
        id: build_entry_id("md", &slug),
        collection: options.target_collection.clone(),
        slug: slug.clone(),
        status,
        seo: SeoMeta {
            title,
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

    ConvertedDocument {
        entry,
        source_url: Some(file.relative_path.clone()),
        redirects,
        media_refs,
        warnings,
    }
}

/// Splits YAML (`---`) or TOML (`+++`) frontmatter from Markdown body.
fn split_and_parse_frontmatter(
    content: &str,
) -> (HashMap<String, String>, HashMap<String, Vec<String>>, &str) {
    let mut map = HashMap::new();
    let mut lists: HashMap<String, Vec<String>> = HashMap::new();

    let (delim, is_toml) = if content.starts_with("---\n") {
        ("---", false)
    } else if content.starts_with("+++\n") {
        ("+++", true)
    } else {
        return (map, lists, content);
    };

    let after_open = &content[4..];
    let Some(close_pos) = after_open
        .find(&format!("\n{delim}\n"))
        .or_else(|| {
            if after_open.ends_with(&format!("\n{delim}")) {
                Some(after_open.len() - 4)
            } else {
                None
            }
        })
    else {
        return (map, lists, content);
    };

    let fm_text = &after_open[..close_pos];
    let body_start = (close_pos + 1 + delim.len()).min(after_open.len());
    let body = after_open[body_start..].strip_prefix('\n').unwrap_or(&after_open[body_start..]);

    let mut current_list_key: Option<String> = None;
    for raw_line in fm_text.lines() {
        let line = raw_line.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // YAML block list item (`  - value`)
        if !is_toml && trimmed.starts_with("- ") {
            if let Some(ref key) = current_list_key {
                let item = unquote(trimmed[2..].trim());
                if !item.is_empty() {
                    lists.entry(key.clone()).or_default().push(item);
                }
            }
            continue;
        }

        let sep = if is_toml { '=' } else { ':' };
        let Some((k, v)) = trimmed.split_once(sep) else {
            current_list_key = None;
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val_trim = v.trim();
        if val_trim.is_empty() {
            current_list_key = Some(key);
            continue;
        }
        current_list_key = None;

        if val_trim.starts_with('[') && val_trim.ends_with(']') {
            let inner = &val_trim[1..val_trim.len() - 1];
            let items: Vec<String> = inner
                .split(',')
                .map(|part| unquote(part.trim()))
                .filter(|s| !s.is_empty())
                .collect();
            if !items.is_empty() {
                lists.insert(key, items);
            }
        } else {
            let clean = unquote(val_trim);
            if !clean.is_empty() {
                map.insert(key, clean);
            }
        }
    }

    (map, lists, body)
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].trim().to_string()
    } else {
        t.to_string()
    }
}

fn fm_first(map: &HashMap<String, String>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = map.get(&k.to_ascii_lowercase()) {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn strip_leading_mdx_statements(body: &str) -> (String, usize) {
    let mut skipped = 0usize;
    let mut out_lines = Vec::new();
    let mut in_header = true;
    for line in body.lines() {
        let t = line.trim();
        if in_header {
            if t.is_empty() {
                continue;
            }
            if t.starts_with("import ")
                || t.starts_with("export const ")
                || t.starts_with("export default ")
            {
                skipped += 1;
                continue;
            }
            in_header = false;
        }
        out_lines.push(line);
    }
    (out_lines.join("\n"), skipped)
}

fn derive_slug_from_path(rel_path: &str) -> (String, Option<String>) {
    let clean = rel_path.replace('\\', "/");
    let no_ext = clean
        .strip_suffix(".markdown")
        .or_else(|| clean.strip_suffix(".mdx"))
        .or_else(|| clean.strip_suffix(".md"))
        .unwrap_or(&clean);

    let mut parts: Vec<String> = no_ext
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    let mut jekyll_date = None;

    if let Some(last) = parts.last_mut() {
        let low = last.to_ascii_lowercase();
        if low == "index" || low == "_index" {
            parts.pop();
        } else if last.len() > 11 && last.as_bytes()[4] == b'-' && last.as_bytes()[7] == b'-' && last.as_bytes()[10] == b'-' {
            let candidate_date = &last[..10];
            if candidate_date.bytes().enumerate().all(|(i, b)| {
                if i == 4 || i == 7 {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            }) {
                jekyll_date = Some(candidate_date.to_string());
                *last = last[11..].to_string();
            }
        }
    }

    if parts.is_empty() {
        ("/".to_string(), jekyll_date)
    } else {
        (format!("/{}", parts.join("/")), jekyll_date)
    }
}

fn title_from_slug(slug: &str) -> String {
    let seg = slug.trim_matches('/').rsplit('/').next().unwrap_or("Untitled");
    if seg.is_empty() {
        return "Home".to_string();
    }
    seg.split(['-', '_'])
        .filter(|s| !s.is_empty())
        .map(|w| {
            let mut chs = w.chars();
            match chs.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chs.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zeeml_cms_core::validate_entry;

    #[test]
    fn parses_yaml_jekyll_dated_mdx_with_aliases_and_redirects() {
        let files = vec![MarkdownInputFile {
            relative_path: "posts/2025-07-15-hello-astro.mdx".to_string(),
            content: r#"---
title: "Hello Astro World"
description: "Moving MDX blog posts from Astro into ZeeML CMS cleanly."
author: "Sam Writer"
tags:
  - Astro
  - Rust
aliases:
  - /old/hello-astro/
draft: false
image: "https://cdn.example.com/astro.webp"
---
import Callout from '../components/Callout.astro'

## Why Migrate

Single binary CMS with **fast** static output.
"#
            .to_string(),
        }];

        let mut opts = MigrationOptions::default();
        opts.slug_prefix = "/blog".to_string();
        opts.status_policy = StatusPolicy::Preserve;
        let out = parse_markdown_files(&files, &opts).unwrap();
        assert_eq!(out.documents.len(), 1);
        let d = &out.documents[0];
        assert_eq!(d.entry.slug, "/blog/posts/hello-astro");
        assert_eq!(d.entry.status, EntryStatus::Published);
        assert_eq!(d.entry.published_at, "2025-07-15T00:00:00Z");
        assert_eq!(d.entry.author.as_deref(), Some("Sam Writer"));
        assert_eq!(d.entry.tags, vec!["Astro", "Rust"]);
        assert_eq!(d.redirects.len(), 1);
        assert_eq!(d.redirects[0].from_path, "/old/hello-astro");
        assert_eq!(d.redirects[0].to_path, "/blog/posts/hello-astro");
        assert!(d.warnings.iter().any(|w| w.contains("MDX")));
        assert!(validate_entry(&d.entry).is_ok());
    }

    #[test]
    fn parses_hugo_toml_frontmatter_and_index_bundle() {
        let files = vec![MarkdownInputFile {
            relative_path: "guides/getting-started/index.md".to_string(),
            content: r#"+++
title = "Getting Started"
date = "2026-01-10"
draft = true
tags = ["Hugo", "Guides"]
aliases = ["/start/"]
+++

Welcome to the getting started guide for our new pure-Rust CMS platform.
"#
            .to_string(),
        }];
        let mut opts = MigrationOptions::default();
        opts.status_policy = StatusPolicy::Preserve;
        let out = parse_markdown_files(&files, &opts).unwrap();
        let d = &out.documents[0];
        assert_eq!(d.entry.slug, "/guides/getting-started");
        assert_eq!(d.entry.status, EntryStatus::Draft);
        assert_eq!(d.entry.tags, vec!["Hugo", "Guides"]);
        assert_eq!(d.redirects[0].from_path, "/start");
        assert!(validate_entry(&d.entry).is_ok());
    }

    #[test]
    fn walks_temp_markdown_directory_skipping_ignored_dirs() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("zeeml_md_mig_{nonce}"));
        fs::create_dir_all(dir.join("blog")).unwrap();
        fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        fs::write(dir.join("blog/one.md"), "# First Post\n\nBody paragraph long enough for SEO summary.").unwrap();
        fs::write(dir.join("node_modules/pkg/README.md"), "# Ignore Me").unwrap();

        let out = parse_markdown_dir(&dir, &MigrationOptions::default()).unwrap();
        assert_eq!(out.documents.len(), 1);
        assert_eq!(out.documents[0].entry.slug, "/blog/one");
        let _ = fs::remove_dir_all(&dir);
    }
}
