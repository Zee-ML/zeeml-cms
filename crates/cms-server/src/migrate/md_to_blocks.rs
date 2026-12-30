//! Pure-Rust Markdown to typed `zeeml_cms_core::Block` converter.

use super::BlockConversionResult;
use zeeml_cms_core::blocks::is_safe_url;
use zeeml_cms_core::Block;

/// Converts Markdown body text (frontmatter already stripped) into typed ZeeML blocks.
pub fn markdown_to_blocks(raw_md: &str, _default_title: &str) -> BlockConversionResult {
    let normalized = raw_md.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut result = BlockConversionResult::default();
    let mut seen_h1 = false;
    let mut pending_heading: Option<String> = None;
    let mut pending_heading_level: u8 = 2;
    let mut pending_paragraphs: Vec<String> = Vec::new();
    let mut i = 0usize;

    let flush_rich = |heading: &mut Option<String>,
                      level: &mut u8,
                      paragraphs: &mut Vec<String>,
                      out: &mut Vec<Block>| {
        if heading.is_some() || !paragraphs.is_empty() {
            out.push(Block::RichText {
                heading: heading.take(),
                heading_level: (*level).clamp(2, 6),
                paragraphs: std::mem::take(paragraphs),
            });
            *level = 2;
        }
    };

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // 1. Fenced code block (``` or ~~~)
        if let Some((fence_ch, fence_len, lang)) = parse_fence_open(trimmed) {
            flush_rich(
                &mut pending_heading,
                &mut pending_heading_level,
                &mut pending_paragraphs,
                &mut result.blocks,
            );
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() {
                let ct = lines[i].trim();
                if is_fence_close(ct, fence_ch, fence_len) {
                    i += 1;
                    break;
                }
                code_lines.push(lines[i]);
                i += 1;
            }
            result.blocks.push(Block::CodeBlock {
                heading: None,
                language: if lang.is_empty() {
                    "text".to_string()
                } else {
                    lang
                },
                code: code_lines.join("\n"),
            });
            continue;
        }

        // 2. ATX headings (# .. ######)
        if let Some((lvl, raw_text)) = parse_atx_heading(trimmed) {
            let text = decode_md_entities_outside_code(&raw_text);
            if lvl == 1 {
                if !seen_h1 {
                    seen_h1 = true;
                    result.extracted_h1 = Some(text);
                } else {
                    result.warnings.push(format!(
                        "Downgraded extra H1 \"{text}\" to H2 to preserve single-H1 rule."
                    ));
                    flush_rich(
                        &mut pending_heading,
                        &mut pending_heading_level,
                        &mut pending_paragraphs,
                        &mut result.blocks,
                    );
                    pending_heading = Some(text);
                    pending_heading_level = 2;
                }
            } else {
                flush_rich(
                    &mut pending_heading,
                    &mut pending_heading_level,
                    &mut pending_paragraphs,
                    &mut result.blocks,
                );
                pending_heading = Some(text);
                pending_heading_level = lvl;
            }
            i += 1;
            continue;
        }

        // 3. Standalone image: ![alt](src "caption")
        if let Some((alt, src, caption)) = parse_standalone_image(trimmed) {
            flush_rich(
                &mut pending_heading,
                &mut pending_heading_level,
                &mut pending_paragraphs,
                &mut result.blocks,
            );
            if !src.is_empty() && is_safe_url(&src) {
                result.media_urls.push((src.clone(), alt.clone()));
                result.blocks.push(Block::MediaFigure {
                    src,
                    alt,
                    width: 1200,
                    height: 630,
                    caption,
                });
            } else {
                result
                    .warnings
                    .push(format!("Skipped unsafe image URL '{src}'."));
            }
            i += 1;
            continue;
        }

        // 4. Pipe table
        if trimmed.contains('|') && i + 1 < lines.len() && is_table_separator(lines[i + 1].trim()) {
            flush_rich(
                &mut pending_heading,
                &mut pending_heading_level,
                &mut pending_paragraphs,
                &mut result.blocks,
            );
            let mut headers = split_pipe_row(trimmed);
            i += 2;
            let mut rows = Vec::new();
            while i < lines.len() {
                let rt = lines[i].trim();
                if rt.is_empty() || !rt.contains('|') {
                    break;
                }
                rows.push(split_pipe_row(rt));
                i += 1;
            }
            let cols = headers
                .len()
                .max(rows.iter().map(|r| r.len()).max().unwrap_or(0));
            headers.resize(cols, String::new());
            for row in &mut rows {
                row.resize(cols, String::new());
            }
            result.blocks.push(Block::ComparisonTable {
                heading: "Table".to_string(),
                headers,
                rows,
            });
            continue;
        }

        // 5. Blockquote / GitHub-style Callout
        if trimmed.starts_with('>') {
            flush_rich(
                &mut pending_heading,
                &mut pending_heading_level,
                &mut pending_paragraphs,
                &mut result.blocks,
            );
            let mut quote_lines = Vec::new();
            while i < lines.len() && lines[i].trim().starts_with('>') {
                let inner = lines[i]
                    .trim()
                    .strip_prefix('>')
                    .unwrap_or("")
                    .trim_start();
                quote_lines.push(inner);
                i += 1;
            }
            let (tone, title, body_lines) = parse_callout_admonition(&quote_lines);
            let body = sanitize_md_links(&body_lines.join(" "), &mut result.warnings);
            if !body.trim().is_empty() {
                result.blocks.push(Block::Callout { tone, title, body });
            }
            continue;
        }

        // 6. Horizontal rule (skip separator line cleanly)
        if is_horizontal_rule(trimmed) {
            i += 1;
            continue;
        }

        // 7. Bullet or numbered list block
        if is_list_line(trimmed) {
            let mut items = Vec::new();
            while i < lines.len() && is_list_line(lines[i].trim()) {
                items.push(sanitize_md_links(lines[i].trim(), &mut result.warnings));
                i += 1;
            }
            pending_paragraphs.push(items.join("\n"));
            continue;
        }

        // 8. Standard paragraph (join consecutive non-special lines)
        let mut para_lines = Vec::new();
        while i < lines.len() {
            let lt = lines[i].trim();
            if lt.is_empty()
                || parse_fence_open(lt).is_some()
                || parse_atx_heading(lt).is_some()
                || parse_standalone_image(lt).is_some()
                || lt.starts_with('>')
                || is_list_line(lt)
                || is_horizontal_rule(lt)
                || (lt.contains('|') && i + 1 < lines.len() && is_table_separator(lines[i + 1].trim()))
            {
                break;
            }
            para_lines.push(lt);
            i += 1;
        }
        let joined = sanitize_md_links(&para_lines.join(" "), &mut result.warnings);
        if !joined.trim().is_empty() {
            pending_paragraphs.push(joined);
        }
    }

    flush_rich(
        &mut pending_heading,
        &mut pending_heading_level,
        &mut pending_paragraphs,
        &mut result.blocks,
    );

    result
}

fn parse_fence_open(trimmed: &str) -> Option<(char, usize, String)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let lang = trimmed[count..]
        .trim()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    Some((first, count, lang))
}

fn is_fence_close(trimmed: &str, ch: char, min_len: usize) -> bool {
    let count = trimmed.chars().take_while(|&c| c == ch).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

fn parse_atx_heading(trimmed: &str) -> Option<(u8, String)> {
    let hashes = trimmed.chars().take_while(|&c| c == '#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = trimmed.get(hashes..)?;
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let text = rest.trim().trim_end_matches('#').trim();
    if text.is_empty() {
        return None;
    }
    Some((hashes as u8, text.to_string()))
}

fn parse_standalone_image(trimmed: &str) -> Option<(String, String, String)> {
    let rest = trimmed.strip_prefix("![")?;
    let alt_end = rest.find("](")?;
    let alt = rest[..alt_end].trim().to_string();
    let after = &rest[alt_end + 2..];
    if !after.ends_with(')') {
        return None;
    }
    let inner = after[..after.len() - 1].trim();
    let (src, caption) = if let Some((url_part, rest_cap)) = inner.split_once('"') {
        (
            url_part.trim().to_string(),
            rest_cap.trim_end_matches('"').trim().to_string(),
        )
    } else {
        (inner.to_string(), String::new())
    };
    Some((alt, src, caption))
}

fn is_table_separator(trimmed: &str) -> bool {
    if !trimmed.contains('|') && !trimmed.contains('-') {
        return false;
    }
    let cells = split_pipe_row(trimmed);
    !cells.is_empty()
        && cells.iter().all(|c| {
            let t = c.trim().trim_matches(':');
            !t.is_empty() && t.chars().all(|ch| ch == '-')
        })
}

fn split_pipe_row(row: &str) -> Vec<String> {
    let trimmed = row.trim().trim_matches('|');
    trimmed
        .split('|')
        .map(|cell| cell.trim().to_string())
        .collect()
}

fn parse_callout_admonition<'a>(lines: &[&'a str]) -> (String, String, Vec<&'a str>) {
    if let Some(first) = lines.first() {
        let up = first.trim().to_ascii_uppercase();
        let (tone, title) = if up == "[!NOTE]" {
            ("info", "Note")
        } else if up == "[!TIP]" {
            ("success", "Tip")
        } else if up == "[!WARNING]" {
            ("warning", "Warning")
        } else if up == "[!IMPORTANT]" {
            ("warning", "Important")
        } else if up == "[!CAUTION]" {
            ("danger", "Caution")
        } else {
            return ("info".to_string(), "Quote".to_string(), lines.to_vec());
        };
        return (tone.to_string(), title.to_string(), lines[1..].to_vec());
    }
    ("info".to_string(), "Quote".to_string(), Vec::new())
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let no_sp: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    no_sp.len() >= 3
        && (no_sp.chars().all(|c| c == '-')
            || no_sp.chars().all(|c| c == '*')
            || no_sp.chars().all(|c| c == '_'))
}

fn is_list_line(trimmed: &str) -> bool {
    if trimmed.starts_with("- ") || trimmed.starts_with("* ") || trimmed.starts_with("+ ") {
        return true;
    }
    let digits = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 {
        let rest = &trimmed[digits..];
        return rest.starts_with(". ") || rest.starts_with(") ");
    }
    false
}

/// Decodes HTML entities (e.g. `&amp;`) in plain Markdown text while preserving inline backtick code spans verbatim.
fn decode_md_entities_outside_code(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(bt_start) = rest.find('`') {
        out.push_str(&crate::migrate::decode_html_entities(&rest[..bt_start]));
        let after = &rest[bt_start..];
        let ticks = after.bytes().take_while(|&b| b == b'`').count();
        let delim = &after[..ticks];
        let body = &after[ticks..];
        if let Some(bt_end) = body.find(delim) {
            let span_end = ticks + bt_end + ticks;
            out.push_str(&after[..span_end]);
            rest = &after[span_end..];
        } else {
            out.push_str(after);
            return out;
        }
    }
    out.push_str(&crate::migrate::decode_html_entities(rest));
    out
}

/// Neutralizes unsafe inline Markdown link and image URLs (`javascript:`, `vbscript:`, `data:text/html`).
fn sanitize_md_links(input: &str, warnings: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let is_img = chars[i] == '!' && i + 1 < chars.len() && chars[i + 1] == '[';
        let br_start = if is_img { i + 1 } else { i };
        if is_img || chars[i] == '[' {
            if let Some(close_br) = chars[br_start + 1..].iter().position(|&c| c == ']') {
                let label_end = br_start + 1 + close_br;
                if label_end + 1 < chars.len() && chars[label_end + 1] == '(' {
                    if let Some(close_pa) = chars[label_end + 2..].iter().position(|&c| c == ')') {
                        let url_end = label_end + 2 + close_pa;
                        let label: String = chars[br_start + 1..label_end].iter().collect();
                        let url: String = chars[label_end + 2..url_end].iter().collect();
                        let url_trim = url.trim();
                        if is_safe_url(url_trim) {
                            let bang = if is_img { "!" } else { "" };
                            out.push_str(&format!("{bang}[{label}]({url_trim})"));
                        } else {
                            let kind = if is_img { "image" } else { "link" };
                            warnings.push(format!(
                                "Removed unsafe Markdown {kind} URL '{url_trim}' on \"{label}\"."
                            ));
                            out.push_str(&label);
                        }
                        i = url_end + 1;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    decode_md_entities_outside_code(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use zeeml_cms_core::{validate_entry, ContentEntry, EntryStatus, SeoMeta};

    #[test]
    fn converts_markdown_features_and_validates_entry() {
        let md = r#"# Static Site Migration

Intro line one
continued on line two.

## Details

- Item A
- Item B

```rust
let size_mb = 4.5;
```

> [!WARNING]
> Always run a dry-run preview first.

| Source | Format |
| --- | --- |
| Ghost | JSON |
| WordPress | WXR XML |

![Architecture Diagram](https://zeeml.com/assets/diagram.webp "Clean pipeline")
"#;

        let res = markdown_to_blocks(md, "Static Site Migration");
        assert_eq!(res.extracted_h1.as_deref(), Some("Static Site Migration"));
        assert_eq!(res.media_urls.len(), 1);
        assert!(res.blocks.iter().any(|b| matches!(b, Block::CodeBlock { language, .. } if language == "rust")));
        assert!(res.blocks.iter().any(|b| matches!(b, Block::Callout { tone, title, .. } if tone == "warning" && title == "Warning")));
        assert!(res.blocks.iter().any(|b| matches!(b, Block::ComparisonTable { headers, rows, .. } if headers.len() == 2 && rows.len() == 2)));
        assert!(res.blocks.iter().any(|b| matches!(b, Block::MediaFigure { caption, .. } if caption == "Clean pipeline")));

        let entry = ContentEntry {
            id: "test-md".to_string(),
            collection: "docs".to_string(),
            slug: "/static-site-migration".to_string(),
            status: EntryStatus::Draft,
            seo: SeoMeta {
                title: "Static Site Migration".to_string(),
                description: "Move Markdown and static site content into ZeeML CMS cleanly.".to_string(),
                canonical_path: "/static-site-migration".to_string(),
                robots: None,
                og_image: None,
                og_image_alt: None,
                extra_json_ld: None,
            },
            author: None,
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
            blocks: res.blocks,
            published_at: "2026-12-30T10:00:00Z".to_string(),
            updated_at: "2026-12-30T10:00:00Z".to_string(),
        };
        assert!(validate_entry(&entry).is_ok());
    }

    #[test]
    fn downgrades_duplicate_h1_and_neutralizes_unsafe_links_and_images() {
        let md = r#"# First H1
# Second H1

Check [evil](javascript:alert(1)) and ![BadData](data:text/html,hi) and [ok](https://zeeml.com).

![Bad](javascript:alert(2))
"#;
        let res = markdown_to_blocks(md, "Safety");
        let serialized = serde_json::to_string(&res.blocks).unwrap();
        assert!(!serialized.contains("javascript:"), "unsafe URL leaked: {serialized}");
        assert!(!serialized.contains("data:text/html"), "unsafe data URL leaked: {serialized}");
        assert!(serialized.contains("https://zeeml.com"));
        assert!(res.warnings.iter().any(|w| w.contains("H1")));
        assert!(res.warnings.iter().any(|w| w.contains("unsafe Markdown link")));
        assert!(res.warnings.iter().any(|w| w.contains("unsafe image URL")));
    }

    #[test]
    fn handles_tilde_fences_and_plain_blockquotes() {
        let md = "~~~bash\necho hello\n~~~\n\n> A regular quote.\n";
        let res = markdown_to_blocks(md, "Tilde");
        assert!(res.blocks.iter().any(|b| matches!(b, Block::CodeBlock { language, code, .. } if language == "bash" && code == "echo hello")));
        assert!(res.blocks.iter().any(|b| matches!(b, Block::Callout { tone, title, body } if tone == "info" && title == "Quote" && body == "A regular quote.")));
    }

    #[test]
    fn decodes_html_entities_outside_inline_and_fenced_code() {
        let md = r#"# Google Ads &amp; Commerce

Run Google Ads &amp; Commerce alongside `a &amp; b` safely.

```html
<span>x &amp; y</span>
```
"#;
        let res = markdown_to_blocks(md, "Fallback");
        assert_eq!(res.extracted_h1.as_deref(), Some("Google Ads & Commerce"));
        let joined = serde_json::to_string(&res.blocks).unwrap();
        assert!(joined.contains("Google Ads & Commerce"), "got: {joined}");
        assert!(joined.contains("`a &amp; b`"), "inline code must stay intact: {joined}");
        assert!(joined.contains("x &amp; y"), "fenced code must stay intact: {joined}");
    }
}
