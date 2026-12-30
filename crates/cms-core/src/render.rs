use crate::blocks::{is_safe_url, Block, ContentEntry, EntryStatus, SiteLayout};
use crate::integrations::{render_integrations_body_start, render_integrations_head, SiteIntegrations};
use crate::page_templates::{
    builtin_standard_template, effective_schema_type, merge_overrides, LayoutArchetype,
    PageTemplate, SchemaOrgType,
};
use crate::theme::{compile_theme_css, render_font_pairing_head, CustomThemeShell, ThemeTokens};
use serde_json::{json, Value};
use std::collections::HashMap;

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn sanitize_custom_css_defense_in_depth(css: &str) -> String {
    // Strip tag-breakout sequences, @import, legacy dynamic CSS expressions, and external url(...) beacons.
    let collapsed_check = css.to_ascii_lowercase();
    let mut cleaned = css.to_string();
    if collapsed_check.contains("</") {
        let mut rebuilt = String::with_capacity(cleaned.len());
        let chars: Vec<char> = cleaned.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '<' && i + 1 < chars.len() && chars[i + 1] == '/' {
                i += 2;
                continue;
            }
            rebuilt.push(chars[i]);
            i += 1;
        }
        cleaned = rebuilt;
    }
    let mut out = String::with_capacity(cleaned.len());
    for line in cleaned.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("@import")
            || lower.contains("</style")
            || lower.contains("<script")
            || lower.contains("expression(")
            || lower.contains("behavior:")
            || lower.contains("-moz-binding")
        {
            continue;
        }
        out.push_str(&sanitize_css_urls(line));
        out.push('\n');
    }
    out
}

fn sanitize_css_urls(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("url(") {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut pos = 0usize;
    while pos < line.len() {
        let rest_lower = &lower[pos..];
        let Some(rel) = rest_lower.find("url(") else {
            out.push_str(&line[pos..]);
            break;
        };
        let url_start = pos + rel;
        out.push_str(&line[pos..url_start]);
        let arg_start = url_start + 4;
        let Some(close_rel) = line[arg_start..].find(')') else {
            break;
        };
        let arg_raw = line[arg_start..arg_start + close_rel].trim();
        let unquoted = arg_raw.trim_matches(|c| c == '"' || c == '\'').trim();
        if unquoted.starts_with("/media/") || unquoted.starts_with("/assets/") {
            out.push_str(&line[url_start..=arg_start + close_rel]);
        } else {
            out.push_str("none");
        }
        pos = arg_start + close_rel + 1;
    }
    out
}

fn extract_origin(raw: &str) -> Option<String> {
    let s = raw.trim();
    let lower = s.to_ascii_lowercase();
    let scheme_end = if lower.starts_with("https://") {
        8
    } else if lower.starts_with("http://") {
        7
    } else {
        return None;
    };
    let rest = &lower[scheme_end..];
    let authority_end = rest
        .find(|c| matches!(c, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    Some(format!("{}{}", &lower[..scheme_end], authority))
}

fn is_same_origin_url(url: &str, site_url: Option<&str>) -> bool {
    let Some(site) = site_url else {
        return false;
    };
    let Some(site_origin) = extract_origin(site) else {
        return false;
    };
    let Some(link_origin) = extract_origin(url) else {
        return false;
    };
    site_origin == link_origin
}

/// Safe zero-dependency inline Markdown renderer: `**bold**`, `*italic*`, `` `code` ``, `[label](safe_url)`.
pub fn render_inline_markdown(raw: &str) -> String {
    render_inline_markdown_with_site(raw, None)
}

/// Same as `render_inline_markdown`, omitting `target="_blank"` on same-origin absolute links.
pub fn render_inline_markdown_with_site(raw: &str, site_url: Option<&str>) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len() + 32);
    let mut i = 0;
    while i < chars.len() {
        // Inline link [label](url)
        if chars[i] == '[' {
            if let Some(close_br) = chars[i + 1..].iter().position(|&c| c == ']') {
                let close_idx = i + 1 + close_br;
                if close_idx + 1 < chars.len() && chars[close_idx + 1] == '(' {
                    if let Some(close_par) = chars[close_idx + 2..].iter().position(|&c| c == ')') {
                        let par_idx = close_idx + 2 + close_par;
                        let label: String = chars[i + 1..close_idx].iter().collect();
                        let url: String = chars[close_idx + 2..par_idx].iter().collect();
                        if is_safe_url(&url) {
                            let url_trim = url.trim();
                            let url_lower = url_trim.to_ascii_lowercase();
                            let is_external = (url_lower.starts_with("http://")
                                || url_lower.starts_with("https://"))
                                && !is_same_origin_url(url_trim, site_url);
                            let ext_attrs = if is_external {
                                " target=\"_blank\" rel=\"noopener noreferrer\""
                            } else {
                                ""
                            };
                            out.push_str(&format!(
                                "<a href=\"{}\"{}>{}</a>",
                                escape_html(url_trim),
                                ext_attrs,
                                escape_html(&label)
                            ));
                        } else {
                            out.push_str(&escape_html(&label));
                        }
                        i = par_idx + 1;
                        continue;
                    }
                }
            }
        }
        // Bold **text**
        if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' {
            if let Some(end_rel) = (i + 2..chars.len().saturating_sub(1))
                .find(|&j| chars[j] == '*' && chars[j + 1] == '*')
            {
                let inner: String = chars[i + 2..end_rel].iter().collect();
                out.push_str(&format!("<strong>{}</strong>", escape_html(&inner)));
                i = end_rel + 2;
                continue;
            }
        }
        // Italic *text*
        if chars[i] == '*' {
            if let Some(end_rel) = chars[i + 1..].iter().position(|&c| c == '*') {
                if end_rel > 0 {
                    let inner: String = chars[i + 1..i + 1 + end_rel].iter().collect();
                    out.push_str(&format!("<em>{}</em>", escape_html(&inner)));
                    i = i + 1 + end_rel + 1;
                    continue;
                }
            }
        }
        // Inline code `code`
        if chars[i] == '`' {
            if let Some(end_rel) = chars[i + 1..].iter().position(|&c| c == '`') {
                if end_rel > 0 {
                    let inner: String = chars[i + 1..i + 1 + end_rel].iter().collect();
                    out.push_str(&format!("<code>{}</code>", escape_html(&inner)));
                    i = i + 1 + end_rel + 1;
                    continue;
                }
            }
        }
        match chars[i] {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
        i += 1;
    }
    out
}

fn render_rich_paragraph_with_site(p: &str, site_url: Option<&str>) -> String {
    let lines: Vec<&str> = p.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
    if lines.is_empty() {
        return String::new();
    }
    if lines.iter().all(|l| l.starts_with("- ") || l.starts_with("* ")) {
        let items: String = lines
            .iter()
            .map(|l| format!("<li>{}</li>", render_inline_markdown_with_site(&l[2..], site_url)))
            .collect();
        return format!("<ul>{items}</ul>");
    }
    if lines.iter().all(|l| l.starts_with("> ")) {
        let quote: String = lines
            .iter()
            .map(|l| render_inline_markdown_with_site(&l[2..], site_url))
            .collect::<Vec<_>>()
            .join("<br>");
        return format!("<blockquote class=\"zcms-quote\">{quote}</blockquote>");
    }
    format!("<p>{}</p>", render_inline_markdown_with_site(p, site_url))
}

fn slugify_heading_id(raw: &str, seen: &mut HashMap<String, usize>) -> String {
    let mut base = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            base.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !base.is_empty() {
            base.push('-');
            prev_dash = true;
        }
    }
    let trimmed = base.trim_matches('-');
    let root = if trimmed.is_empty() {
        "section".to_string()
    } else {
        trimmed.chars().take(60).collect()
    };
    let count = seen.entry(root.clone()).or_insert(0);
    *count += 1;
    if *count == 1 {
        root
    } else {
        format!("{root}-{}", *count)
    }
}

pub fn extract_toc_items(blocks: &[Block]) -> Vec<(String, String)> {
    let mut seen = HashMap::new();
    let mut out = Vec::new();
    for block in blocks {
        match block {
            Block::RichText {
                heading: Some(h),
                heading_level: 2,
                ..
            } if !h.trim().is_empty() => {
                out.push((slugify_heading_id(h, &mut seen), h.trim().to_string()));
            }
            Block::FeatureGrid { heading, .. }
            | Block::Faq { heading, .. }
            | Block::ComparisonTable { heading, .. }
            | Block::PricingTable { heading, .. }
                if !heading.trim().is_empty() =>
            {
                out.push((slugify_heading_id(heading, &mut seen), heading.trim().to_string()));
            }
            Block::CodeBlock {
                heading: Some(h), ..
            } if !h.trim().is_empty() => {
                out.push((slugify_heading_id(h, &mut seen), h.trim().to_string()));
            }
            _ => {}
        }
    }
    out
}

fn count_entry_words(entry: &ContentEntry) -> usize {
    let mut words = 0usize;
    for block in &entry.blocks {
        match block {
            Block::Hero { heading, subheading, .. } => {
                words += heading.split_whitespace().count() + subheading.split_whitespace().count();
            }
            Block::RichText { heading, paragraphs, .. } => {
                if let Some(h) = heading {
                    words += h.split_whitespace().count();
                }
                for p in paragraphs {
                    words += p.split_whitespace().count();
                }
            }
            Block::Callout { title, body, .. } => {
                words += title.split_whitespace().count() + body.split_whitespace().count();
            }
            Block::Faq { items, .. } => {
                for it in items {
                    words += it.question.split_whitespace().count() + it.answer.split_whitespace().count();
                }
            }
            Block::CtaBanner { heading, body, .. } => {
                words += heading.split_whitespace().count() + body.split_whitespace().count();
            }
            Block::ContactForm { heading, description, .. } => {
                words += heading.split_whitespace().count() + description.split_whitespace().count();
            }
            _ => {}
        }
    }
    words
}

pub fn build_json_ld(site_url: &str, site_name: &str, entry: &ContentEntry) -> Value {
    build_json_ld_with_template(site_url, site_name, entry, SchemaOrgType::WebPage)
}

pub fn build_json_ld_with_template(
    site_url: &str,
    site_name: &str,
    entry: &ContentEntry,
    schema_type: SchemaOrgType,
) -> Value {
    let base = site_url.trim_end_matches('/');
    let canonical = format!("{}{}", base, entry.seo.canonical_path);
    let node_id = if schema_type.is_article_like() {
        format!("{canonical}#article")
    } else {
        format!("{canonical}#webpage")
    };

    let mut page_node = json!({
        "@type": schema_type.as_str(),
        "@id": node_id,
        "url": canonical,
        "name": entry.seo.title,
        "description": entry.seo.description,
        "datePublished": entry.published_at,
        "dateModified": entry.updated_at,
        "isPartOf": { "@id": format!("{base}/#website") }
    });
    if schema_type.is_article_like() {
        page_node["headline"] = json!(entry.seo.title);
        page_node["wordCount"] = json!(count_entry_words(entry));
        page_node["mainEntityOfPage"] = json!({ "@type": "WebPage", "@id": format!("{canonical}#webpage") });
    }
    if let Some(ref author) = entry.author {
        if !author.trim().is_empty() {
            page_node["author"] = json!({ "@type": "Person", "name": author.trim() });
        }
    }

    let mut graph = vec![
        json!({
            "@type": "WebSite",
            "@id": format!("{base}/#website"),
            "url": format!("{base}/"),
            "name": site_name
        }),
        page_node,
    ];

    let mut faq_entities = Vec::new();
    for block in &entry.blocks {
        if let Block::Faq { items, .. } = block {
            for item in items {
                faq_entities.push(json!({
                    "@type": "Question",
                    "name": item.question,
                    "acceptedAnswer": {
                        "@type": "Answer",
                        "text": item.answer
                    }
                }));
            }
        }
    }
    if !faq_entities.is_empty() {
        graph.push(json!({
            "@type": "FAQPage",
            "@id": format!("{canonical}#faq"),
            "mainEntity": faq_entities
        }));
    }
    if let Some(ref extra) = entry.seo.extra_json_ld {
        match extra {
            Value::Object(_) => graph.push(extra.clone()),
            Value::Array(arr) => {
                for node in arr {
                    if node.is_object() {
                        graph.push(node.clone());
                    }
                }
            }
            _ => {}
        }
    }

    json!({
        "@context": "https://schema.org",
        "@graph": graph
    })
}

pub fn render_blocks_html(blocks: &[Block]) -> String {
    render_blocks_html_with_entries(blocks, &[])
}

pub fn render_blocks_html_with_entries(blocks: &[Block], all_entries: &[ContentEntry]) -> String {
    render_blocks_html_for_entry(blocks, all_entries, "/", None)
}

pub fn render_blocks_html_for_entry(
    blocks: &[Block],
    all_entries: &[ContentEntry],
    current_slug: &str,
    submitted_form: Option<&str>,
) -> String {
    render_blocks_html_for_entry_with_site(blocks, all_entries, current_slug, submitted_form, None)
}

pub fn render_blocks_html_for_entry_with_site(
    blocks: &[Block],
    all_entries: &[ContentEntry],
    current_slug: &str,
    submitted_form: Option<&str>,
    site_url: Option<&str>,
) -> String {
    let mut html = String::new();
    let mut seen_ids = HashMap::new();
    for block in blocks {
        match block {
            Block::Hero {
                heading,
                subheading,
                cta_label,
                cta_href,
                align,
                image_src,
                image_alt,
            } => {
                let align_cls = if align.as_deref() == Some("center") {
                    " zcms-hero-center"
                } else {
                    ""
                };
                let split_cls = if image_src.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false) {
                    " zcms-hero-split"
                } else {
                    ""
                };
                html.push_str(&format!("<header class=\"zcms-hero{align_cls}{split_cls}\"><div class=\"zcms-hero-copy\">"));
                html.push_str(&format!("<h1>{}</h1>", escape_html(heading)));
                html.push_str(&format!("<p class=\"zcms-lead\">{}</p>", render_inline_markdown_with_site(subheading, site_url)));
                if let (Some(label), Some(href)) = (cta_label, cta_href) {
                    if !label.trim().is_empty() && is_safe_url(href) {
                        html.push_str(&format!(
                            "<a class=\"zcms-btn\" href=\"{}\">{}</a>",
                            escape_html(href),
                            escape_html(label)
                        ));
                    }
                }
                html.push_str("</div>");
                if let Some(src) = image_src {
                    if !src.trim().is_empty() && is_safe_url(src) {
                        let alt = image_alt.as_deref().unwrap_or(heading);
                        html.push_str(&format!(
                            "<div class=\"zcms-hero-media\"><img src=\"{}\" alt=\"{}\" width=\"640\" height=\"400\" loading=\"eager\"></div>",
                            escape_html(src),
                            escape_html(alt)
                        ));
                    }
                }
                html.push_str("</header>");
            }
            Block::RichText {
                heading,
                heading_level,
                paragraphs,
            } => {
                html.push_str("<section class=\"zcms-section\">");
                if let Some(h) = heading {
                    if !h.trim().is_empty() {
                        let lvl = (*heading_level).clamp(2, 6);
                        if lvl == 2 {
                            let hid = slugify_heading_id(h, &mut seen_ids);
                            html.push_str(&format!("<h2 id=\"{hid}\">{}</h2>", escape_html(h)));
                        } else {
                            html.push_str(&format!("<h{lvl}>{}</h{lvl}>", escape_html(h)));
                        }
                    }
                }
                for p in paragraphs {
                    html.push_str(&render_rich_paragraph_with_site(p, site_url));
                }
                html.push_str("</section>");
            }
            Block::FeatureGrid { heading, columns, items } => {
                let cols = columns.unwrap_or(3).clamp(1, 4);
                let hid = slugify_heading_id(heading, &mut seen_ids);
                html.push_str("<section class=\"zcms-section\">");
                html.push_str(&format!("<h2 id=\"{hid}\">{}</h2><div class=\"zcms-grid zcms-cols-{cols}\">", escape_html(heading)));
                for item in items {
                    html.push_str(&format!(
                        "<article class=\"zcms-card\"><h3>{}</h3><p>{}</p></article>",
                        escape_html(&item.title),
                        render_inline_markdown_with_site(&item.description, site_url)
                    ));
                }
                html.push_str("</div></section>");
            }
            Block::Faq { heading, items } => {
                let hid = slugify_heading_id(heading, &mut seen_ids);
                html.push_str("<section class=\"zcms-section\">");
                html.push_str(&format!("<h2 id=\"{hid}\">{}</h2>", escape_html(heading)));
                for item in items {
                    html.push_str(&format!(
                        "<details class=\"zcms-faq\"><summary>{}</summary><p>{}</p></details>",
                        escape_html(&item.question),
                        render_inline_markdown_with_site(&item.answer, site_url)
                    ));
                }
                html.push_str("</section>");
            }
            Block::ComparisonTable {
                heading,
                headers,
                rows,
            } => {
                let hid = slugify_heading_id(heading, &mut seen_ids);
                html.push_str("<section class=\"zcms-section\">");
                html.push_str(&format!("<h2 id=\"{hid}\">{}</h2><div class=\"zcms-table-wrap\"><table class=\"zcms-table\"><thead><tr>", escape_html(heading)));
                for h in headers {
                    html.push_str(&format!("<th>{}</th>", escape_html(h)));
                }
                html.push_str("</tr></thead><tbody>");
                for row in rows {
                    html.push_str("<tr>");
                    for cell in row {
                        html.push_str(&format!("<td>{}</td>", render_inline_markdown_with_site(cell, site_url)));
                    }
                    html.push_str("</tr>");
                }
                html.push_str("</tbody></table></div></section>");
            }
            Block::PricingTable { heading, tiers } => {
                let hid = slugify_heading_id(heading, &mut seen_ids);
                html.push_str(&format!("<section class=\"zcms-section\"><h2 id=\"{hid}\">{}</h2><div class=\"zcms-grid\">", escape_html(heading)));
                for tier in tiers {
                    let hi = if tier.highlighted { " zcms-card-featured" } else { "" };
                    html.push_str(&format!("<article class=\"zcms-card{hi}\">"));
                    if let Some(ref badge) = tier.badge {
                        if !badge.trim().is_empty() {
                            html.push_str(&format!("<span class=\"zcms-pill\">{}</span>", escape_html(badge)));
                        }
                    }
                    html.push_str(&format!(
                        "<h3>{}</h3><div class=\"zcms-price\"><strong>{}</strong> <span>{}</span></div><ul class=\"zcms-list-plain\">",
                        escape_html(&tier.name),
                        escape_html(&tier.price),
                        escape_html(&tier.period)
                    ));
                    for feat in &tier.features {
                        html.push_str(&format!("<li>✓ {}</li>", render_inline_markdown_with_site(feat, site_url)));
                    }
                    html.push_str("</ul>");
                    if let (Some(label), Some(href)) = (&tier.cta_label, &tier.cta_href) {
                        if !label.trim().is_empty() && is_safe_url(href) {
                            html.push_str(&format!(
                                "<a class=\"zcms-btn\" href=\"{}\">{}</a>",
                                escape_html(href),
                                escape_html(label)
                            ));
                        }
                    }
                    html.push_str("</article>");
                }
                html.push_str("</div></section>");
            }
            Block::CodeBlock { heading, language, code } => {
                html.push_str("<section class=\"zcms-section\">");
                if let Some(h) = heading {
                    if !h.trim().is_empty() {
                        let hid = slugify_heading_id(h, &mut seen_ids);
                        html.push_str(&format!("<h2 id=\"{hid}\">{}</h2>", escape_html(h)));
                    }
                }
                html.push_str(&format!(
                    "<pre class=\"zcms-code\"><code data-lang=\"{}\">{}</code></pre></section>",
                    escape_html(language),
                    escape_html(code)
                ));
            }
            Block::Callout { tone, title, body } => {
                let safe_tone = match tone.as_str() {
                    "tip" => "tip",
                    "warning" => "warning",
                    _ => "info",
                };
                html.push_str(&format!(
                    "<aside class=\"zcms-callout zcms-callout-{safe_tone}\"><strong>{}</strong><p>{}</p></aside>",
                    escape_html(title),
                    render_inline_markdown_with_site(body, site_url)
                ));
            }
            Block::PostList { heading, collection, max_items } => {
                html.push_str(&format!("<section class=\"zcms-section\"><h2>{}</h2><div class=\"zcms-grid\">", escape_html(heading)));
                let mut matched: Vec<&ContentEntry> = all_entries
                    .iter()
                    .filter(|e| e.status == EntryStatus::Published && (collection == "*" || e.collection.eq_ignore_ascii_case(collection)))
                    .collect();
                matched.sort_by(|a, b| b.published_at.cmp(&a.published_at));
                for item in matched.into_iter().take((*max_items).clamp(1, 50)) {
                    let summary = item
                        .excerpt
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(&item.seo.description);
                    html.push_str(&format!(
                        "<article class=\"zcms-card\"><h3><a href=\"{}\">{}</a></h3><p>{}</p><div class=\"zcms-meta-line\">{}</div></article>",
                        escape_html(&item.slug),
                        escape_html(&item.seo.title),
                        escape_html(summary),
                        escape_html(&item.published_at.chars().take(10).collect::<String>())
                    ));
                }
                html.push_str("</div></section>");
            }
            Block::MediaFigure {
                src,
                alt,
                width,
                height,
                caption,
            } => {
                html.push_str(&format!(
                    "<figure class=\"zcms-figure\"><img src=\"{}\" alt=\"{}\" width=\"{}\" height=\"{}\" loading=\"lazy\"><figcaption>{}</figcaption></figure>",
                    escape_html(src),
                    escape_html(alt),
                    width,
                    height,
                    escape_html(caption)
                ));
            }
            Block::CtaBanner {
                heading,
                body,
                button_label,
                button_href,
            } => {
                html.push_str(&format!(
                    "<section class=\"zcms-cta\"><h2>{}</h2><p>{}</p><a class=\"zcms-btn\" href=\"{}\">{}</a></section>",
                    escape_html(heading),
                    render_inline_markdown_with_site(body, site_url),
                    escape_html(button_href),
                    escape_html(button_label)
                ));
            }
            Block::AudioEmbed { title, audio_url, .. } => {
                if let Some(url) = audio_url {
                    html.push_str(&format!(
                        "<aside class=\"zcms-audio\"><strong>{}</strong><audio controls preload=\"none\" src=\"{}\"></audio></aside>",
                        escape_html(title),
                        escape_html(url)
                    ));
                }
            }
            Block::VideoEmbed { title, src, poster, caption } => {
                html.push_str("<section class=\"zcms-section\">");
                if !title.trim().is_empty() {
                    html.push_str(&format!("<h2>{}</h2>", escape_html(title)));
                }
                if let Some(embed_url) = to_privacy_video_embed_url(src) {
                    html.push_str(&format!(
                        "<figure class=\"zcms-video\"><div class=\"zcms-video-ratio\"><iframe src=\"{}\" title=\"{}\" loading=\"lazy\" allow=\"accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture\" allowfullscreen></iframe></div>",
                        escape_html(&embed_url),
                        escape_html(title)
                    ));
                } else if is_safe_url(src) {
                    let poster_attr = poster
                        .as_deref()
                        .filter(|p| !p.trim().is_empty() && is_safe_url(p))
                        .map(|p| format!(" poster=\"{}\"", escape_html(p)))
                        .unwrap_or_default();
                    html.push_str(&format!(
                        "<figure class=\"zcms-video\"><video controls preload=\"metadata\" src=\"{}\"{poster_attr}></video>",
                        escape_html(src)
                    ));
                } else {
                    html.push_str("<figure class=\"zcms-video\">");
                }
                if !caption.trim().is_empty() {
                    html.push_str(&format!("<figcaption>{}</figcaption>", escape_html(caption)));
                }
                html.push_str("</figure></section>");
            }
            Block::ImageGallery { heading, columns, aspect, items } => {
                let cols = (*columns).clamp(2, 4);
                let aspect_cls = match aspect.as_str() {
                    "16:9" => " zcms-aspect-16x9",
                    "1:1" => " zcms-aspect-1x1",
                    "auto" => "",
                    _ => " zcms-aspect-4x3",
                };
                html.push_str("<section class=\"zcms-section\">");
                if !heading.trim().is_empty() {
                    html.push_str(&format!("<h2>{}</h2>", escape_html(heading)));
                }
                html.push_str(&format!("<div class=\"zcms-gallery zcms-cols-{cols}{aspect_cls}\">"));
                for img in items {
                    if is_safe_url(&img.src) {
                        html.push_str(&format!(
                            "<figure class=\"zcms-gallery-item\"><a href=\"{}\" target=\"_blank\" rel=\"noopener\"><img src=\"{}\" alt=\"{}\" loading=\"lazy\"></a>{}</figure>",
                            escape_html(&img.src),
                            escape_html(&img.src),
                            escape_html(&img.alt),
                            if img.caption.trim().is_empty() {
                                String::new()
                            } else {
                                format!("<figcaption>{}</figcaption>", escape_html(&img.caption))
                            }
                        ));
                    }
                }
                html.push_str("</div></section>");
            }
            Block::FileDownload { title, description, file_url, file_label, file_size_label } => {
                if is_safe_url(file_url) {
                    let badge = if file_label.trim().is_empty() { "FILE" } else { file_label.trim() };
                    let size_html = if file_size_label.trim().is_empty() {
                        String::new()
                    } else {
                        format!(" <span class=\"zcms-meta-line\">{}</span>", escape_html(file_size_label))
                    };
                    html.push_str(&format!(
                        "<section class=\"zcms-section\"><div class=\"zcms-card zcms-file-card\"><div><span class=\"zcms-pill\">{}</span>{size_html}<h3>{}</h3><p>{}</p></div><a class=\"zcms-btn\" href=\"{}\" download>Download</a></div></section>",
                        escape_html(badge),
                        escape_html(title),
                        render_inline_markdown_with_site(description, site_url),
                        escape_html(file_url)
                    ));
                }
            }
            Block::ContactForm {
                form_name,
                heading,
                description,
                submit_label,
                success_message,
                action_url,
                show_name,
                show_email,
                show_message,
                message_placeholder,
            } => {
                let raw_name = if form_name.trim().is_empty() { "contact" } else { form_name.trim() };
                let safe_id: String = raw_name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                let safe_id = if safe_id.is_empty() { "contact".to_string() } else { safe_id };
                let action = action_url
                    .as_deref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty() && is_safe_url(s) && !s.to_ascii_lowercase().starts_with("mailto:"))
                    .unwrap_or("/api/v1/forms/submit");
                let safe_slug = if current_slug.starts_with('/') && !current_slug.starts_with("//") {
                    current_slug
                } else {
                    "/"
                };
                let btn_label = if submit_label.trim().is_empty() { "Send Message" } else { submit_label.trim() };
                let desc_html = if description.trim().is_empty() {
                    String::new()
                } else {
                    format!("<p>{}</p>", render_inline_markdown_with_site(description, site_url))
                };
                let banner_html = if submitted_form == Some(raw_name) {
                    let msg = if success_message.trim().is_empty() {
                        "Thank you! Your message has been received."
                    } else {
                        success_message.trim()
                    };
                    format!(
                        "<div class=\"zcms-callout zcms-callout-tip zcms-form-status\" role=\"status\">{}</div>",
                        escape_html(msg)
                    )
                } else {
                    String::new()
                };
                let mut fields_html = String::new();
                if *show_name {
                    fields_html.push_str(&format!(
                        "<div class=\"zcms-form-field\"><label for=\"zcms-name-{safe_id}\">Name</label><input id=\"zcms-name-{safe_id}\" type=\"text\" name=\"name\" required maxlength=\"160\" autocomplete=\"name\"></div>"
                    ));
                }
                if *show_email {
                    fields_html.push_str(&format!(
                        "<div class=\"zcms-form-field\"><label for=\"zcms-email-{safe_id}\">Email</label><input id=\"zcms-email-{safe_id}\" type=\"email\" name=\"email\" required maxlength=\"254\" autocomplete=\"email\"></div>"
                    ));
                }
                if *show_message {
                    let ph_attr = if message_placeholder.trim().is_empty() {
                        String::new()
                    } else {
                        format!(" placeholder=\"{}\"", escape_html(message_placeholder.trim()))
                    };
                    fields_html.push_str(&format!(
                        "<div class=\"zcms-form-field\"><label for=\"zcms-msg-{safe_id}\">Message</label><textarea id=\"zcms-msg-{safe_id}\" name=\"message\" rows=\"4\" required maxlength=\"4000\"{ph_attr}></textarea></div>"
                    ));
                }
                html.push_str(&format!(
                    "<section class=\"zcms-section zcms-form-section\" id=\"form-{safe_id}\"><h2>{}</h2>{desc_html}{banner_html}<form class=\"zcms-form zcms-card\" method=\"POST\" action=\"{}\"><input type=\"hidden\" name=\"form_name\" value=\"{}\"><input type=\"hidden\" name=\"source_slug\" value=\"{}\"><div class=\"zcms-hp\" aria-hidden=\"true\"><label for=\"zcms-hp-{safe_id}\">Leave empty</label><input id=\"zcms-hp-{safe_id}\" type=\"text\" name=\"_hp\" tabindex=\"-1\" autocomplete=\"off\"></div>{fields_html}<button type=\"submit\" class=\"zcms-btn\">{}</button></form></section>",
                    escape_html(heading),
                    escape_html(action),
                    escape_html(raw_name),
                    escape_html(safe_slug),
                    escape_html(btn_label)
                ));
            }
        }
    }
    html
}

/// Converts YouTube or Vimeo links to strict allowlisted privacy-enhanced embed URLs.
fn to_privacy_video_embed_url(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix("https://youtu.be/").or_else(|| t.strip_prefix("http://youtu.be/")) {
        let id: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
        if !id.is_empty() {
            return Some(format!("https://www.youtube-nocookie.com/embed/{id}"));
        }
    }
    if t.contains("youtube.com/watch") {
        if let Some((_, q)) = t.split_once("v=") {
            let id: String = q.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
            if !id.is_empty() {
                return Some(format!("https://www.youtube-nocookie.com/embed/{id}"));
            }
        }
    }
    if t.contains("youtube-nocookie.com/embed/") {
        if let Some((_, rest)) = t.split_once("/embed/") {
            let id: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
            if !id.is_empty() {
                return Some(format!("https://www.youtube-nocookie.com/embed/{id}"));
            }
        }
    }
    if let Some((_, rest)) = t.split_once("vimeo.com/") {
        let id: String = rest.trim_start_matches("video/").chars().take_while(|c| c.is_ascii_digit()).collect();
        if !id.is_empty() {
            return Some(format!("https://player.vimeo.com/video/{id}"));
        }
    }
    None
}

const ALLOWED_SHELL_TAGS: &[&str] = &[
    "header", "footer", "nav", "div", "span", "a", "img", "p", "ul", "ol", "li", "h1", "h2", "h3",
    "h4", "h5", "h6", "strong", "em", "small", "br", "hr", "section", "aside", "figure",
    "figcaption", "button", "time",
];

fn is_allowed_shell_attr(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "class"
            | "id"
            | "href"
            | "src"
            | "alt"
            | "title"
            | "rel"
            | "target"
            | "width"
            | "height"
            | "loading"
            | "role"
            | "datetime"
    ) || name_lower.starts_with("aria-")
        || name_lower.starts_with("data-")
}

/// Parses HTML attributes from the inner portion of an opening tag (after the tag name).
/// Returns `(attr_name_lower, attr_value)` pairs.
fn parse_html_attrs(input: &str) -> Vec<(String, String)> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let name = input[name_start..i].to_ascii_lowercase();
        if name.is_empty() {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let v = input[v_start..i].to_string();
                if i < bytes.len() {
                    i += 1;
                }
                v
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                input[v_start..i].to_string()
            }
        } else {
            String::new()
        };
        out.push((name, val));
    }
    out
}

fn find_tag_end_quote_aware(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(i);
                }
            }
        }
    }
    None
}

/// Validates Tier-2 Custom Theme Shell HTML against a strict tag & attribute allowlist.
pub fn validate_custom_shell_html(raw: &str) -> Result<(), String> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(rel_end) = find_tag_end_quote_aware(&raw[i + 1..]) else {
                return Err("Custom HTML shell contains an unclosed '<' tag".to_string());
            };
            let tag_inner = raw[i + 1..i + 1 + rel_end].trim();
            i = i + 2 + rel_end;
            if tag_inner.starts_with("!--") && tag_inner.ends_with("--") {
                continue;
            }
            let is_closing = tag_inner.starts_with('/');
            let body = tag_inner.trim_start_matches('/').trim_end_matches('/').trim();
            let mut split = body.splitn(2, |c: char| c.is_ascii_whitespace());
            let tag_name = split.next().unwrap_or("").to_ascii_lowercase();
            if !ALLOWED_SHELL_TAGS.contains(&tag_name.as_str()) {
                return Err(format!(
                    "Custom HTML shell disallows <{tag_name}> tag (only structural HTML tags are permitted)"
                ));
            }
            if !is_closing {
                if let Some(attr_str) = split.next() {
                    for (k, v) in parse_html_attrs(attr_str) {
                        if k.starts_with("on") || !is_allowed_shell_attr(&k) {
                            return Err(format!(
                                "Custom HTML shell disallows attribute '{k}' on <{tag_name}>"
                            ));
                        }
                        if matches!(k.as_str(), "href" | "src") && !v.trim().is_empty() && !is_safe_url(&v) {
                            return Err(format!(
                                "Custom HTML shell disallows unsafe URL in '{k}' attribute"
                            ));
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Strict allowlist sanitizer for Tier-2 Custom Theme Shell HTML (defense-in-depth at render time).
pub fn sanitize_custom_shell_html(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut out = String::with_capacity(raw.len());
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(rel_end) = find_tag_end_quote_aware(&raw[i + 1..]) else {
                out.push_str("&lt;");
                i += 1;
                continue;
            };
            let tag_inner = raw[i + 1..i + 1 + rel_end].trim();
            i = i + 2 + rel_end;
            if tag_inner.starts_with("!--") {
                continue;
            }
            let is_closing = tag_inner.starts_with('/');
            let is_self_closing = tag_inner.ends_with('/');
            let body = tag_inner.trim_start_matches('/').trim_end_matches('/').trim();
            let mut split = body.splitn(2, |c: char| c.is_ascii_whitespace());
            let tag_name = split.next().unwrap_or("").to_ascii_lowercase();
            if !ALLOWED_SHELL_TAGS.contains(&tag_name.as_str()) {
                // For dangerous container elements, skip until their closing tag if present
                if !is_closing
                    && matches!(
                        tag_name.as_str(),
                        "script" | "style" | "iframe" | "svg" | "object" | "embed" | "math"
                    )
                {
                    let close_pat = format!("</{tag_name}");
                    if let Some(close_pos) = raw[i..].to_ascii_lowercase().find(&close_pat) {
                        let after = i + close_pos + close_pat.len();
                        if let Some(gt) = raw[after..].find('>') {
                            i = after + gt + 1;
                        }
                    }
                }
                continue;
            }
            if is_closing {
                out.push_str(&format!("</{tag_name}>"));
                continue;
            }
            out.push('<');
            out.push_str(&tag_name);
            if let Some(attr_str) = split.next() {
                for (k, v) in parse_html_attrs(attr_str) {
                    if k.starts_with("on") || !is_allowed_shell_attr(&k) {
                        continue;
                    }
                    if matches!(k.as_str(), "href" | "src") && !v.trim().is_empty() && !is_safe_url(&v) {
                        continue;
                    }
                    out.push(' ');
                    out.push_str(&k);
                    if !v.is_empty() {
                        out.push_str("=\"");
                        out.push_str(&escape_html(&v));
                        out.push('"');
                    }
                }
            }
            if is_self_closing {
                out.push_str(" />");
            } else {
                out.push('>');
            }
        } else {
            let next_lt = raw[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
            out.push_str(&escape_html(&raw[i..next_lt]));
            i = next_lt;
        }
    }
    out
}

fn render_site_header(layout: &SiteLayout) -> String {
    let brand = if let Some(ref logo) = layout.logo_url {
        if !logo.trim().is_empty() && is_safe_url(logo) {
            format!(
                "<img src=\"{}\" alt=\"{}\" width=\"28\" height=\"28\" class=\"zcms-brand-logo\"><span>{}</span>",
                escape_html(logo),
                escape_html(&layout.brand_name),
                escape_html(&layout.brand_name)
            )
        } else {
            escape_html(&layout.brand_name)
        }
    } else {
        escape_html(&layout.brand_name)
    };
    let nav: String = layout
        .nav_links
        .iter()
        .filter(|l| is_safe_url(&l.href))
        .map(|l| format!("<a href=\"{}\">{}</a>", escape_html(&l.href), escape_html(&l.label)))
        .collect();
    let style_cls = if layout.header_style == "centered" {
        " zcms-header-centered"
    } else {
        ""
    };
    format!(
        "<header class=\"zcms-site-header{style_cls}\"><div class=\"zcms-site-header-inner\"><a class=\"zcms-site-brand\" href=\"/\">{brand}</a><nav class=\"zcms-site-nav\" aria-label=\"Main Navigation\">{nav}</nav></div></header>"
    )
}

fn render_site_footer(layout: &SiteLayout) -> String {
    let links: String = layout
        .footer_links
        .iter()
        .filter(|l| is_safe_url(&l.href))
        .map(|l| format!("<a href=\"{}\">{}</a>", escape_html(&l.href), escape_html(&l.label)))
        .collect();
    format!(
        "<footer class=\"zcms-site-footer\"><div class=\"zcms-site-footer-inner\"><span>{}</span><nav class=\"zcms-site-nav\" aria-label=\"Footer Navigation\">{links}</nav></div></footer>",
        escape_html(&layout.footer_text)
    )
}

pub fn render_document_html(
    site_url: &str,
    site_name: &str,
    entry: &ContentEntry,
    theme: &ThemeTokens,
) -> String {
    render_document_html_with_context(site_url, site_name, entry, theme, &SiteLayout::default(), &[])
}

pub fn render_document_html_with_context(
    site_url: &str,
    site_name: &str,
    entry: &ContentEntry,
    theme: &ThemeTokens,
    layout: &SiteLayout,
    all_entries: &[ContentEntry],
) -> String {
    render_document_html_full(
        site_url,
        site_name,
        entry,
        theme,
        layout,
        &SiteIntegrations::default(),
        all_entries,
    )
}

pub fn render_document_html_full(
    site_url: &str,
    site_name: &str,
    entry: &ContentEntry,
    theme: &ThemeTokens,
    layout: &SiteLayout,
    integrations: &SiteIntegrations,
    all_entries: &[ContentEntry],
) -> String {
    render_document_html_with_shell(
        site_url,
        site_name,
        entry,
        theme,
        layout,
        integrations,
        all_entries,
        &CustomThemeShell::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_document_html_with_shell(
    site_url: &str,
    site_name: &str,
    entry: &ContentEntry,
    theme: &ThemeTokens,
    layout: &SiteLayout,
    integrations: &SiteIntegrations,
    all_entries: &[ContentEntry],
    shell: &CustomThemeShell,
) -> String {
    let std_tpl = builtin_standard_template();
    render_document_html_with_template(
        site_url,
        site_name,
        entry,
        theme,
        layout,
        integrations,
        all_entries,
        shell,
        &std_tpl,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_document_html_with_template(
    site_url: &str,
    site_name: &str,
    entry: &ContentEntry,
    theme: &ThemeTokens,
    layout: &SiteLayout,
    integrations: &SiteIntegrations,
    all_entries: &[ContentEntry],
    shell: &CustomThemeShell,
    page_tpl: &PageTemplate,
) -> String {
    render_document_html_with_template_and_state(
        site_url,
        site_name,
        entry,
        theme,
        layout,
        integrations,
        all_entries,
        shell,
        page_tpl,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_document_html_with_template_and_state(
    site_url: &str,
    site_name: &str,
    entry: &ContentEntry,
    theme: &ThemeTokens,
    layout: &SiteLayout,
    integrations: &SiteIntegrations,
    all_entries: &[ContentEntry],
    shell: &CustomThemeShell,
    page_tpl: &PageTemplate,
    submitted_form: Option<&str>,
) -> String {
    let base = site_url.trim_end_matches('/');
    let canonical = format!("{}{}", base, entry.seo.canonical_path);
    let robots = entry.seo.robots.as_deref().unwrap_or("index, follow");

    let merged_ov = merge_overrides(&page_tpl.overrides, entry.layout_overrides.as_ref());
    let mut eff_theme = theme.clone();
    if let Some(w) = merged_ov.max_width_px {
        eff_theme.max_width_px = w.clamp(560, 1440);
    }
    if let Some(ref cm) = merged_ov.color_mode {
        if matches!(cm.as_str(), "light" | "dark" | "auto") {
            eff_theme.color_mode = cm.clone();
        }
    }
    if let Some(ref ts) = merged_ov.type_scale {
        if matches!(ts.as_str(), "compact" | "balanced" | "editorial") {
            eff_theme.type_scale = ts.clone();
        }
    }

    let schema_type = effective_schema_type(page_tpl, &merged_ov);
    let json_ld = build_json_ld_with_template(site_url, site_name, entry, schema_type);
    let json_ld_str = serde_json::to_string(&json_ld).unwrap_or_else(|_| "{}".to_string());
    let theme_css = compile_theme_css(&eff_theme);

    let has_hero = entry.blocks.iter().any(|b| matches!(b, Block::Hero { .. }));
    let raw_blocks_html = render_blocks_html_for_entry_with_site(
        &entry.blocks,
        all_entries,
        &entry.slug,
        submitted_form,
        Some(site_url),
    );

    let pub_date = entry.published_at.split('T').next().unwrap_or(&entry.published_at);
    let word_count = count_entry_words(entry);
    let read_mins = (word_count / 200).max(1);
    let implicit_header = if !has_hero && page_tpl.archetype.supports_implicit_h1() {
        let mut meta_parts = Vec::new();
        if let Some(ref author) = entry.author {
            if !author.trim().is_empty() {
                meta_parts.push(format!("<span>{}</span>", escape_html(author.trim())));
            }
        }
        if !pub_date.trim().is_empty() {
            meta_parts.push(format!(
                "<time datetime=\"{}\">{}</time>",
                escape_html(pub_date),
                escape_html(pub_date)
            ));
        }
        if matches!(page_tpl.archetype, LayoutArchetype::Editorial | LayoutArchetype::Feature) {
            meta_parts.push(format!("<span>{read_mins} min read</span>"));
        }
        let meta_html = if meta_parts.is_empty() {
            String::new()
        } else {
            format!("<div class=\"zcms-doc-meta\">{}</div>", meta_parts.join(" · "))
        };
        let lead_html = match page_tpl.archetype {
            LayoutArchetype::DocsToc | LayoutArchetype::Editorial | LayoutArchetype::Feature => {
                let lead_src = entry
                    .excerpt
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&entry.seo.description);
                format!("<p class=\"zcms-doc-lead\">{}</p>", escape_html(lead_src))
            }
            _ => String::new(),
        };
        let badge_html = match page_tpl.archetype {
            LayoutArchetype::DocsToc => format!(
                "<span class=\"zcms-pill\">{}</span>",
                escape_html(&entry.collection)
            ),
            LayoutArchetype::Brief => "<span class=\"zcms-pill\">Note</span>".to_string(),
            _ => String::new(),
        };
        format!(
            "<header class=\"zcms-doc-header zcms-doc-header-{}\">{badge_html}<h1>{}</h1>{meta_html}{lead_html}</header>",
            page_tpl.archetype.as_str(),
            escape_html(&entry.seo.title)
        )
    } else {
        String::new()
    };

    let main_inner = match page_tpl.archetype {
        LayoutArchetype::DocsToc => {
            let toc_items = extract_toc_items(&entry.blocks);
            if !toc_items.is_empty() {
                let links: String = toc_items
                    .iter()
                    .map(|(id, label)| {
                        format!(
                            "<li><a href=\"#{}\">{}</a></li>",
                            escape_html(id),
                            escape_html(label)
                        )
                    })
                    .collect();
                format!(
                    "<div class=\"zcms-docs-layout\"><aside class=\"zcms-toc\" aria-label=\"On This Page\"><strong>On This Page</strong><nav><ul>{links}</ul></nav></aside><article class=\"zcms-docs-body\">{implicit_header}{raw_blocks_html}</article></div>"
                )
            } else {
                format!("<article class=\"zcms-docs-body\">{implicit_header}{raw_blocks_html}</article>")
            }
        }
        LayoutArchetype::Editorial | LayoutArchetype::Brief | LayoutArchetype::Feature => {
            format!("<article class=\"zcms-article-body\">{implicit_header}{raw_blocks_html}</article>")
        }
        LayoutArchetype::Standard | LayoutArchetype::Landing => {
            if !has_hero && !raw_blocks_html.contains("<h1") && !entry.seo.title.trim().is_empty() {
                format!(
                    "<header class=\"zcms-doc-header zcms-doc-header-standard\"><h1>{}</h1></header>{raw_blocks_html}",
                    escape_html(&entry.seo.title)
                )
            } else {
                raw_blocks_html
            }
        }
    };

    let default_header = render_site_header(layout);
    let default_footer = render_site_footer(layout);
    let header_html = if merged_ov.hide_header == Some(true) {
        String::new()
    } else if !page_tpl.wrapper_header_html.trim().is_empty() {
        sanitize_custom_shell_html(&page_tpl.wrapper_header_html)
            .replace("{{site_name}}", &escape_html(site_name))
            .replace("{{title}}", &escape_html(&entry.seo.title))
    } else if shell.enabled && !shell.custom_header_html.trim().is_empty() {
        sanitize_custom_shell_html(&shell.custom_header_html)
            .replace("{{site_name}}", &escape_html(site_name))
            .replace("{{title}}", &escape_html(&entry.seo.title))
    } else {
        default_header
    };
    let footer_html = if merged_ov.hide_footer == Some(true) {
        String::new()
    } else if !page_tpl.wrapper_footer_html.trim().is_empty() {
        sanitize_custom_shell_html(&page_tpl.wrapper_footer_html)
            .replace("{{site_name}}", &escape_html(site_name))
            .replace("{{title}}", &escape_html(&entry.seo.title))
    } else if shell.enabled && !shell.custom_footer_html.trim().is_empty() {
        sanitize_custom_shell_html(&shell.custom_footer_html)
            .replace("{{site_name}}", &escape_html(site_name))
            .replace("{{title}}", &escape_html(&entry.seo.title))
    } else {
        default_footer
    };

    let mut extra_head = String::new();
    if let Some(ref og) = entry.seo.og_image {
        if !og.trim().is_empty() && is_safe_url(og) {
            let full_og = if og.starts_with('/') {
                format!("{base}{og}")
            } else {
                og.clone()
            };
            extra_head.push_str(&format!(
                "<meta property=\"og:image\" content=\"{}\">\n<meta name=\"twitter:card\" content=\"summary_large_image\">\n",
                escape_html(&full_og)
            ));
            if let Some(ref alt) = entry.seo.og_image_alt {
                if !alt.trim().is_empty() {
                    extra_head.push_str(&format!(
                        "<meta property=\"og:image:alt\" content=\"{}\">\n",
                        escape_html(alt)
                    ));
                }
            }
        }
    }
    if let Some(ref fav) = layout.favicon_url {
        if !fav.trim().is_empty() && is_safe_url(fav) {
            extra_head.push_str(&format!("<link rel=\"icon\" href=\"{}\">\n", escape_html(fav)));
        }
    }
    if let Some(ref verify) = layout.verification_meta {
        if !verify.trim().is_empty() {
            extra_head.push_str(&format!(
                "<meta name=\"google-site-verification\" content=\"{}\">\n",
                escape_html(verify.trim())
            ));
        }
    }

    let mut safe_custom_css = sanitize_custom_css_defense_in_depth(&layout.custom_css);
    if shell.enabled && !shell.custom_css.trim().is_empty() {
        safe_custom_css.push('\n');
        safe_custom_css.push_str(&sanitize_custom_css_defense_in_depth(&shell.custom_css));
    }
    if !page_tpl.scoped_css.trim().is_empty() {
        safe_custom_css.push('\n');
        safe_custom_css.push_str(&sanitize_custom_css_defense_in_depth(&page_tpl.scoped_css));
    }
    extra_head.push_str(&render_font_pairing_head(&eff_theme));
    let page_lang = if entry.locale.trim().is_empty() {
        "en"
    } else {
        entry.locale.trim()
    };
    if let Some(ref grp) = entry.translation_group {
        let g = grp.trim();
        if !g.is_empty() {
            let mut alts: Vec<&ContentEntry> = all_entries
                .iter()
                .filter(|e| {
                    e.status == EntryStatus::Published
                        && e.translation_group.as_deref().map(|s| s.trim()) == Some(g)
                })
                .collect();
            alts.sort_by(|a, b| a.locale.cmp(&b.locale));
            if alts.len() > 1 {
                for alt in &alts {
                    let alt_href = format!("{}{}", site_url.trim_end_matches('/'), alt.seo.canonical_path);
                    let alt_lang = if alt.locale.trim().is_empty() { "en" } else { alt.locale.trim() };
                    extra_head.push_str(&format!(
                        "<link rel=\"alternate\" hreflang=\"{}\" href=\"{}\">\n",
                        escape_html(alt_lang),
                        escape_html(&alt_href)
                    ));
                }
                let default_alt = alts.iter().find(|a| a.locale == "en").unwrap_or(&alts[0]);
                let def_href = format!("{}{}", site_url.trim_end_matches('/'), default_alt.seo.canonical_path);
                extra_head.push_str(&format!(
                    "<link rel=\"alternate\" hreflang=\"x-default\" href=\"{}\">\n",
                    escape_html(&def_href)
                ));
            }
        }
    }
    extra_head.push_str(&render_integrations_head(integrations));
    let body_start = render_integrations_body_start(integrations);
    let safe_tpl_cls = page_tpl
        .id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect::<String>();
    let body_cls = format!("zcms-arch-{} zcms-tpl-{safe_tpl_cls}", page_tpl.archetype.as_str());

    format!(
        "<!doctype html>\n<html lang=\"{}\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>{}</title>\n<meta name=\"description\" content=\"{}\">\n<meta name=\"robots\" content=\"{}\">\n<link rel=\"canonical\" href=\"{}\">\n<meta property=\"og:title\" content=\"{}\">\n<meta property=\"og:description\" content=\"{}\">\n<meta property=\"og:url\" content=\"{}\">\n{}<script type=\"application/ld+json\">{}</script>\n<style>\n{}*{{box-sizing:border-box}}body{{margin:0;background:var(--zcms-bg);color:var(--zcms-text);font-family:var(--zcms-font-sans);font-size:var(--zcms-base-size,16px);line-height:1.68}}img,video{{max-width:100%;height:auto}}a{{color:var(--zcms-accent)}}.zcms-site-header,.zcms-site-footer{{background:var(--zcms-card);border-bottom:1px solid var(--zcms-border)}}.zcms-site-footer{{border-bottom:none;border-top:1px solid var(--zcms-border);margin-top:3rem}}.zcms-site-header-inner,.zcms-site-footer-inner,main{{max-width:var(--zcms-max-w);margin:0 auto;padding:1rem 1.25rem}}.zcms-site-header-inner,.zcms-site-footer-inner{{display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap}}.zcms-header-centered .zcms-site-header-inner{{flex-direction:column;text-align:center}}.zcms-site-brand{{display:inline-flex;align-items:center;gap:.5rem;font-weight:700;text-decoration:none;color:var(--zcms-text)}}.zcms-site-nav{{display:flex;gap:1rem;flex-wrap:wrap}}.zcms-site-nav a{{text-decoration:none;color:var(--zcms-muted);font-weight:600}}main{{padding:var(--zcms-sec-pad,2.25rem) 1.25rem}}.zcms-section{{margin-bottom:var(--zcms-sec-pad,2.25rem)}}h1,h2,h3{{font-family:var(--zcms-font-heading);font-weight:var(--zcms-h-weight,700);line-height:1.25;scroll-margin-top:1.5rem}}.zcms-doc-header{{margin-bottom:2rem;padding-bottom:1.25rem;border-bottom:1px solid var(--zcms-border)}}.zcms-doc-header h1{{margin:.4rem 0 .6rem;font-size:clamp(1.75rem,3.2vw,2.35rem)}}.zcms-doc-header-brief{{padding-bottom:.85rem;margin-bottom:1.35rem}}.zcms-doc-header-brief h1{{font-size:clamp(1.5rem,2.4vw,1.95rem)}}.zcms-doc-meta{{font-size:.9rem;color:var(--zcms-muted);margin-bottom:.65rem}}.zcms-doc-lead{{font-size:1.1rem;color:var(--zcms-muted);margin:0}}.zcms-docs-layout{{display:grid;grid-template-columns:220px minmax(0,1fr);gap:2.25rem;align-items:start}}.zcms-toc{{position:sticky;top:1.5rem;font-size:.9rem;border-right:1px solid var(--zcms-border);padding-right:1rem}}.zcms-toc strong{{display:block;font-size:.78rem;text-transform:uppercase;letter-spacing:.05em;color:var(--zcms-muted);margin-bottom:.6rem}}.zcms-toc ul{{list-style:none;padding:0;margin:0;display:grid;gap:.4rem}}.zcms-toc a{{text-decoration:none;color:var(--zcms-muted);font-weight:500}}.zcms-toc a:hover{{color:var(--zcms-accent)}}.zcms-arch-feature .zcms-article-body{{font-size:1.06rem}}.zcms-arch-landing main{{padding-top:1.5rem}}.zcms-hero-center{{text-align:center}}.zcms-hero-split{{display:grid;grid-template-columns:1.2fr 1fr;gap:1.5rem;align-items:center}}.zcms-btn{{display:inline-block;padding:.65rem 1.15rem;text-decoration:none;border-radius:var(--zcms-btn-radius,var(--zcms-radius));font-weight:600}}.zcms-grid,.zcms-gallery{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:1rem}}.zcms-cols-2{{grid-template-columns:repeat(2,minmax(0,1fr))}}.zcms-cols-3{{grid-template-columns:repeat(3,minmax(0,1fr))}}.zcms-cols-4{{grid-template-columns:repeat(4,minmax(0,1fr))}}.zcms-card{{background:var(--zcms-card);border-radius:var(--zcms-radius);padding:1.15rem}}.zcms-card-featured{{border:2px solid var(--zcms-accent)}}.zcms-pill{{display:inline-block;font-size:.75rem;font-weight:700;padding:.2rem .55rem;border-radius:999px;background:#e0e7ff;color:var(--zcms-accent)}}.zcms-price strong{{font-size:1.6rem}}.zcms-list-plain{{list-style:none;padding:0;margin:.75rem 0 1rem;display:grid;gap:.35rem}}.zcms-table-wrap{{overflow-x:auto}}.zcms-table{{width:100%;border-collapse:collapse}}.zcms-table th,.zcms-table td{{border:1px solid var(--zcms-border);padding:.55rem;text-align:left}}.zcms-code{{background:#0f172a;color:#e2e8f0;padding:1rem;border-radius:var(--zcms-radius);overflow-x:auto}}.zcms-callout{{padding:1rem;border-radius:var(--zcms-radius);border-left:4px solid var(--zcms-accent);background:var(--zcms-card);margin:1rem 0}}.zcms-callout-tip{{border-left-color:#15803d}}.zcms-callout-warning{{border-left-color:#b45309}}.zcms-quote{{border-left:3px solid var(--zcms-border);margin:1rem 0;padding:.25rem 1rem;color:var(--zcms-muted)}}.zcms-video{{margin:0}}.zcms-video video,.zcms-video iframe{{width:100%;border-radius:var(--zcms-radius);border:none;display:block}}.zcms-video-ratio{{position:relative;padding-top:56.25%}}.zcms-video-ratio iframe{{position:absolute;inset:0;width:100%;height:100%}}.zcms-gallery-item{{margin:0}}.zcms-gallery-item img{{width:100%;object-fit:cover;border-radius:var(--zcms-radius);display:block}}.zcms-aspect-16x9 img{{aspect-ratio:16/9}}.zcms-aspect-4x3 img{{aspect-ratio:4/3}}.zcms-aspect-1x1 img{{aspect-ratio:1/1}}.zcms-file-card{{display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap}}.zcms-form{{display:grid;gap:.85rem;max-width:640px}}.zcms-form-field{{display:grid;gap:.35rem}}.zcms-form label{{font-weight:600;font-size:.95rem}}.zcms-form input,.zcms-form textarea{{width:100%;padding:.6rem .75rem;border:1px solid var(--zcms-border);border-radius:var(--zcms-radius);font:inherit;background:var(--zcms-bg);color:var(--zcms-text)}}.zcms-form button{{justify-self:start;border:none;cursor:pointer}}.zcms-hp{{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}}@media(max-width:900px){{.zcms-docs-layout{{grid-template-columns:1fr}}.zcms-toc{{position:static;border-right:none;border-bottom:1px solid var(--zcms-border);padding:0 0 1rem;margin-bottom:1rem}}}}@media(max-width:720px){{.zcms-hero-split,.zcms-cols-2,.zcms-cols-3,.zcms-cols-4{{grid-template-columns:1fr}}}}\n{}\n</style>\n</head>\n<body class=\"{}\">\n{}{}\n<main>{}</main>\n{}\n</body>\n</html>\n",
        escape_html(page_lang),
        escape_html(&entry.seo.title),
        escape_html(&entry.seo.description),
        escape_html(robots),
        escape_html(&canonical),
        escape_html(&entry.seo.title),
        escape_html(&entry.seo.description),
        escape_html(&canonical),
        extra_head,
        json_ld_str.replace('<', "\\u003c").replace('>', "\\u003e"),
        theme_css,
        safe_custom_css,
        body_cls,
        body_start,
        header_html,
        main_inner,
        footer_html
    )
}

fn yaml_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\r' | '\n' | '\0' => out.push(' '),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_entry_markdown(entry: &ContentEntry) -> String {
    let mut md = format!(
        "---\ntitle: \"{}\"\ndescription: \"{}\"\ncanonical: \"{}\"\nupdated: \"{}\"\n---\n\n",
        yaml_double_quoted(&entry.seo.title),
        yaml_double_quoted(&entry.seo.description),
        yaml_double_quoted(&entry.seo.canonical_path),
        yaml_double_quoted(&entry.updated_at)
    );
    if !entry.blocks.iter().any(|b| matches!(b, Block::Hero { .. })) {
        md.push_str(&format!("# {}\n\n", entry.seo.title));
    }
    for block in &entry.blocks {
        match block {
            Block::Hero { heading, subheading, .. } => {
                md.push_str(&format!("# {heading}\n\n{subheading}\n\n"));
            }
            Block::RichText { heading, heading_level, paragraphs } => {
                if let Some(h) = heading {
                    let hashes = "#".repeat((*heading_level).clamp(2, 6) as usize);
                    md.push_str(&format!("{hashes} {h}\n\n"));
                }
                for p in paragraphs {
                    md.push_str(&format!("{p}\n\n"));
                }
            }
            Block::FeatureGrid { heading, items, .. } => {
                md.push_str(&format!("## {heading}\n\n"));
                for item in items {
                    md.push_str(&format!("- **{}**: {}\n", item.title, item.description));
                }
                md.push('\n');
            }
            Block::Faq { heading, items } => {
                md.push_str(&format!("## {heading}\n\n"));
                for item in items {
                    md.push_str(&format!("### {}\n\n{}\n\n", item.question, item.answer));
                }
            }
            Block::ComparisonTable { heading, headers, rows } => {
                md.push_str(&format!("## {heading}\n\n"));
                md.push_str(&format!("| {} |\n", headers.join(" | ")));
                let sep: Vec<&str> = headers.iter().map(|_| "---").collect();
                md.push_str(&format!("| {} |\n", sep.join(" | ")));
                for row in rows {
                    md.push_str(&format!("| {} |\n", row.join(" | ")));
                }
                md.push('\n');
            }
            Block::PricingTable { heading, tiers } => {
                md.push_str(&format!("## {heading}\n\n"));
                for t in tiers {
                    md.push_str(&format!("### {} — {} {}\n\n", t.name, t.price, t.period));
                    for f in &t.features {
                        md.push_str(&format!("- {f}\n"));
                    }
                    md.push('\n');
                }
            }
            Block::CodeBlock { heading, language, code } => {
                if let Some(h) = heading {
                    md.push_str(&format!("## {h}\n\n"));
                }
                md.push_str(&format!("```{language}\n{code}\n```\n\n"));
            }
            Block::Callout { title, body, .. } => {
                md.push_str(&format!("> **{title}**: {body}\n\n"));
            }
            Block::PostList { heading, collection, .. } => {
                md.push_str(&format!("## {heading}\n\n*(Dynamic list of published `{collection}` entries)*\n\n"));
            }
            Block::MediaFigure { src, alt, caption, .. } => {
                md.push_str(&format!("![{alt}]({src})\n*{caption}*\n\n"));
            }
            Block::CtaBanner { heading, body, button_label, button_href } => {
                md.push_str(&format!("## {heading}\n\n{body}\n\n[{button_label}]({button_href})\n\n"));
            }
            Block::AudioEmbed { title, audio_url: Some(url), .. } => {
                md.push_str(&format!("> Audio: [{title}]({url})\n\n"));
            }
            Block::AudioEmbed { .. } => {}
            Block::VideoEmbed { title, src, caption, .. } => {
                md.push_str(&format!("## {title}\n\n[Video]({src})\n\n{caption}\n\n"));
            }
            Block::ImageGallery { heading, items, .. } => {
                md.push_str(&format!("## {heading}\n\n"));
                for img in items {
                    md.push_str(&format!("![{}]({})\n", img.alt, img.src));
                }
                md.push('\n');
            }
            Block::FileDownload { title, description, file_url, .. } => {
                md.push_str(&format!("## {title}\n\n{description}\n\n[Download File]({file_url})\n\n"));
            }
            Block::ContactForm { heading, description, action_url, .. } => {
                let target = action_url.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("/api/v1/forms/submit");
                if description.trim().is_empty() {
                    md.push_str(&format!("## {heading}\n\nForm endpoint: `{target}`\n\n"));
                } else {
                    md.push_str(&format!("## {heading}\n\n{description}\n\nForm endpoint: `{target}`\n\n"));
                }
            }
        }
    }
    md
}

fn is_noindex(entry: &ContentEntry) -> bool {
    entry
        .seo
        .robots
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("noindex")
}

pub fn render_sitemap_xml(site_url: &str, entries: &[ContentEntry]) -> String {
    let base = site_url.trim_end_matches('/');
    let published: Vec<&ContentEntry> = entries
        .iter()
        .filter(|e| e.status == EntryStatus::Published && !is_noindex(e))
        .collect();
    let has_i18n = published
        .iter()
        .any(|e| e.translation_group.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false));
    let mut xml = if has_i18n {
        String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\" xmlns:xhtml=\"http://www.w3.org/1999/xhtml\">\n")
    } else {
        String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
    };
    for e in &published {
        let mut xhtml_links = String::new();
        if let Some(ref grp) = e.translation_group {
            let g = grp.trim();
            if !g.is_empty() {
                let alts: Vec<&&ContentEntry> = published
                    .iter()
                    .filter(|o| o.translation_group.as_deref().map(|s| s.trim()) == Some(g))
                    .collect();
                if alts.len() > 1 {
                    for alt in alts {
                        let lang = if alt.locale.trim().is_empty() { "en" } else { alt.locale.trim() };
                        xhtml_links.push_str(&format!(
                            "<xhtml:link rel=\"alternate\" hreflang=\"{}\" href=\"{}{}\"/>",
                            escape_html(lang),
                            escape_html(base),
                            escape_html(&alt.seo.canonical_path)
                        ));
                    }
                }
            }
        }
        xml.push_str(&format!(
            "  <url><loc>{}{}</loc><lastmod>{}</lastmod>{}</url>\n",
            escape_html(base),
            escape_html(&e.seo.canonical_path),
            escape_html(&e.updated_at),
            xhtml_links
        ));
    }
    xml.push_str("</urlset>\n");
    xml
}

pub fn render_llms_txt(site_url: &str, site_name: &str, entries: &[ContentEntry]) -> String {
    let base = site_url.trim_end_matches('/');
    let mut txt = format!("# {site_name}\n\n## Published Pages\n");
    for e in entries
        .iter()
        .filter(|e| e.status == EntryStatus::Published && !is_noindex(e))
    {
        let md_path = if e.slug.ends_with('/') {
            format!("{}index.md", e.slug)
        } else {
            format!("{}.md", e.slug)
        };
        txt.push_str(&format!(
            "- [{}]({}{}) ([Markdown]({}{}))\n",
            e.seo.title, base, e.slug, base, md_path
        ));
    }
    txt
}

pub fn render_llms_full_txt(site_url: &str, site_name: &str, entries: &[ContentEntry]) -> String {
    let base = site_url.trim_end_matches('/');
    let mut txt = format!("# {site_name} — Full Content Index\n\n");
    for e in entries
        .iter()
        .filter(|e| e.status == EntryStatus::Published && !is_noindex(e))
    {
        txt.push_str(&format!(
            "## {} ({}{})\n\n{}\n---\n\n",
            e.seo.title, base, e.seo.canonical_path, render_entry_markdown(e)
        ));
    }
    txt
}

pub fn render_rss_xml(site_url: &str, site_name: &str, entries: &[ContentEntry]) -> String {
    let base = site_url.trim_end_matches('/');
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\">\n<channel>\n  <title>{}</title>\n  <link>{}/</link>\n  <description>{} RSS Feed</description>\n",
        escape_html(site_name),
        escape_html(base),
        escape_html(site_name)
    );
    for e in entries
        .iter()
        .filter(|e| e.status == EntryStatus::Published)
    {
        xml.push_str(&format!(
            "  <item>\n    <title>{}</title>\n    <link>{}{}</link>\n    <guid>{}{}</guid>\n    <description>{}</description>\n    <pubDate>{}</pubDate>\n  </item>\n",
            escape_html(&e.seo.title),
            escape_html(base),
            escape_html(&e.seo.canonical_path),
            escape_html(base),
            escape_html(&e.seo.canonical_path),
            escape_html(&e.seo.description),
            escape_html(&e.published_at)
        ));
    }
    xml.push_str("</channel>\n</rss>\n");
    xml
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::blocks::SeoMeta;

    #[test]
    fn custom_shell_quote_aware_and_text_escaping() {
        let html = r#"<a title="x><b>" href="/ok">hi > bye</a>"#;
        let sanitized = sanitize_custom_shell_html(html);
        assert_eq!(sanitized, r#"<a title="x&gt;&lt;b&gt;" href="/ok">hi &gt; bye</a>"#);
        assert!(sanitized.contains("&gt;"));
    }

    #[test]
    fn custom_css_blocks_external_urls_and_keeps_local_media() {
        let css = ".hero { background: url(https://evil.example/track.png); }\n.logo { background: url(/media/logo.webp); }\n.x { background: url(data:image/svg+xml,abc); }\n";
        let out = sanitize_custom_css_defense_in_depth(css);
        assert!(!out.contains("evil.example"));
        assert!(!out.contains("data:image"));
        assert!(out.contains("url(/media/logo.webp)"));
    }

    #[test]
    fn markdown_frontmatter_strips_newlines() {
        let entry = ContentEntry {
            id: "t1".to_string(),
            collection: "pages".to_string(),
            slug: "/test".to_string(),
            status: EntryStatus::Published,
            seo: SeoMeta {
                title: "Line1\n---\ninjected: true".to_string(),
                description: "Desc\r\nkey: val".to_string(),
                canonical_path: "/test\nevil".to_string(),
                robots: None,
                og_image: None,
                og_image_alt: None,
                extra_json_ld: None,
            },
            author: None,
            tags: Vec::new(),
            excerpt: None,
            locale: "en".to_string(),
            translation_group: None,
            publish_at: None,
            unpublish_at: None,
            review_stage: None,
            review_note: None,
            custom_fields: std::collections::BTreeMap::new(),
            template_id: None,
            layout_overrides: None,
            blocks: Vec::new(),
            published_at: "2026-12-30T00:00:00Z".to_string(),
            updated_at: "2026-12-30T00:00:00Z".to_string(),
        };
        let md = render_entry_markdown(&entry);
        let frontmatter = md
            .strip_prefix("---\n")
            .and_then(|rest| rest.split("\n---\n").next())
            .unwrap_or("");
        assert_eq!(frontmatter.lines().count(), 4, "frontmatter was: {frontmatter:?}");
        assert!(frontmatter.contains(r#"title: "Line1 --- injected: true""#));
        assert!(frontmatter.contains(r#"description: "Desc  key: val""#));
        assert!(frontmatter.contains(r#"canonical: "/test evil""#));
    }

    #[test]
    fn noindex_excluded_from_sitemap_and_llms_and_standard_emits_h1() {
        let e = ContentEntry {
            id: "ni1".to_string(),
            collection: "pages".to_string(),
            slug: "/hidden-lp".to_string(),
            status: EntryStatus::Published,
            seo: SeoMeta {
                title: "Hidden Landing".to_string(),
                description: "Hidden from search engines and sitemap output.".to_string(),
                canonical_path: "/hidden-lp".to_string(),
                robots: Some("noindex, nofollow".to_string()),
                og_image: None,
                og_image_alt: None,
                extra_json_ld: None,
            },
            author: None,
            tags: Vec::new(),
            excerpt: None,
            locale: "en".to_string(),
            translation_group: None,
            publish_at: None,
            unpublish_at: None,
            review_stage: None,
            review_note: None,
            custom_fields: std::collections::BTreeMap::new(),
            template_id: None,
            layout_overrides: None,
            blocks: Vec::new(),
            published_at: "2026-12-30T00:00:00Z".to_string(),
            updated_at: "2026-12-30T00:00:00Z".to_string(),
        };
        assert!(!render_sitemap_xml("https://example.com", &[e.clone()]).contains("/hidden-lp"));
        assert!(!render_llms_txt("https://example.com", "Site", &[e.clone()]).contains("/hidden-lp"));
        let html = render_document_html_with_template(
            "https://example.com",
            "Site",
            &e,
            &ThemeTokens::default(),
            &SiteLayout::default(),
            &SiteIntegrations::default(),
            &[],
            &CustomThemeShell::default(),
            &builtin_standard_template(),
        );
        assert_eq!(html.matches("<h1").count(), 1);
    }

    #[test]
    fn contact_form_extra_json_ld_css_cap_robots_and_llms_full() {
        // 1. custom_css allows 60 KB, blocks > 64 KB
        let mut layout = SiteLayout::default();
        layout.custom_css = "a{color:#000}".repeat(4_700); // ~61 KB
        assert!(crate::blocks::validate_site_layout(&layout).is_ok());
        layout.custom_css = "a{color:#000}".repeat(5_200); // > 65 KB
        assert!(crate::blocks::validate_site_layout(&layout).is_err());

        // 2. custom_robots_txt allows valid rules, blocks control bytes
        let mut r_layout = SiteLayout::default();
        r_layout.custom_robots_txt = "User-agent: GPTBot\nAllow: /\n".to_string();
        assert!(crate::blocks::validate_site_layout(&r_layout).is_ok());
        r_layout.custom_robots_txt = "User-agent: *\0Allow: /".to_string();
        assert!(crate::blocks::validate_site_layout(&r_layout).is_err());

        // 3. ContactForm + extra_json_ld validate, render, and appear in llms-full.txt
        let entry = ContentEntry {
            id: "contact".to_string(),
            collection: "pages".to_string(),
            slug: "/contact".to_string(),
            status: EntryStatus::Published,
            seo: SeoMeta {
                title: "Contact Agency".to_string(),
                description: "Get in touch with our web engineering team for site migrations.".to_string(),
                canonical_path: "/contact".to_string(),
                robots: None,
                og_image: None,
                og_image_alt: None,
                extra_json_ld: Some(json!([
                    { "@type": "ProfessionalService", "name": "Demo Agency" },
                    { "@type": "SpeakableSpecification", "cssSelector": ["h1"] }
                ])),
            },
            author: None,
            tags: Vec::new(),
            excerpt: None,
            locale: "en".to_string(),
            translation_group: None,
            publish_at: None,
            unpublish_at: None,
            review_stage: None,
            review_note: None,
            custom_fields: std::collections::BTreeMap::new(),
            template_id: None,
            layout_overrides: None,
            blocks: vec![Block::ContactForm {
                form_name: "sales".to_string(),
                heading: "Start a Project".to_string(),
                description: "Replies within one business day.".to_string(),
                submit_label: "Send Inquiry".to_string(),
                success_message: "Inquiry saved!".to_string(),
                action_url: None,
                show_name: true,
                show_email: true,
                show_message: true,
                message_placeholder: "Project details".to_string(),
            }],
            published_at: "2026-12-30T00:00:00Z".to_string(),
            updated_at: "2026-12-30T00:00:00Z".to_string(),
        };
        assert!(crate::blocks::validate_entry(&entry).is_ok());

        let html = render_document_html_with_template_and_state(
            "https://example.com",
            "Demo",
            &entry,
            &ThemeTokens::default(),
            &SiteLayout::default(),
            &SiteIntegrations::default(),
            &[],
            &CustomThemeShell::default(),
            &builtin_standard_template(),
            Some("sales"),
        );
        assert!(html.contains(r#"<form class="zcms-form zcms-card" method="POST" action="/api/v1/forms/submit">"#));
        assert!(html.contains(r#"name="_hp""#));
        assert!(html.contains("Inquiry saved!"));
        assert!(html.contains(r#""@type":"ProfessionalService""#));
        assert!(html.contains(r#""@type":"SpeakableSpecification""#));

        let md = render_entry_markdown(&entry);
        assert!(md.contains("Start a Project") && md.contains("/api/v1/forms/submit"));

        let mut draft = entry.clone();
        draft.slug = "/draft-secret".to_string();
        draft.status = EntryStatus::Draft;
        let llms_full = render_llms_full_txt("https://example.com", "Demo", &[entry.clone(), draft]);
        assert!(llms_full.contains("Contact Agency") && !llms_full.contains("/draft-secret"));

        // 4. Reject invalid extra_json_ld (missing @type) and unsafe ContactForm action_url
        let mut bad_ld = entry.clone();
        bad_ld.seo.extra_json_ld = Some(json!({ "name": "NoType" }));
        assert!(crate::blocks::validate_entry(&bad_ld).is_err());

        let mut bad_form = entry.clone();
        if let Block::ContactForm { ref mut action_url, .. } = bad_form.blocks[0] {
            *action_url = Some("javascript:alert(1)".to_string());
        }
        assert!(crate::blocks::validate_entry(&bad_form).is_err());
    }

    #[test]
    fn llms_txt_trailing_slash_and_same_origin_inline_links() {
        let mk = |slug: &str| ContentEntry {
            id: slug.to_string(),
            collection: "pages".to_string(),
            slug: slug.to_string(),
            status: EntryStatus::Published,
            seo: SeoMeta {
                title: format!("Page {slug}"),
                description: "Testing trailing slash markdown twin links in llms.txt output.".to_string(),
                canonical_path: slug.to_string(),
                robots: None,
                og_image: None,
                og_image_alt: None,
                extra_json_ld: None,
            },
            author: None,
            tags: Vec::new(),
            excerpt: None,
            locale: "en".to_string(),
            translation_group: None,
            publish_at: None,
            unpublish_at: None,
            review_stage: None,
            review_note: None,
            custom_fields: std::collections::BTreeMap::new(),
            template_id: None,
            layout_overrides: None,
            blocks: vec![],
            published_at: "2026-12-30T00:00:00Z".to_string(),
            updated_at: "2026-12-30T00:00:00Z".to_string(),
        };
        let llms = render_llms_txt(
            "https://example.org",
            "Demo",
            &[mk("/"), mk("/blog/post/"), mk("/docs/guide")],
        );
        assert!(llms.contains("https://example.org/index.md"), "got: {llms}");
        assert!(llms.contains("https://example.org/blog/post/index.md"), "got: {llms}");
        assert!(!llms.contains("/.md"), "must never emit /.md: {llms}");
        assert!(llms.contains("https://example.org/docs/guide.md"), "got: {llms}");

        let same = render_inline_markdown_with_site(
            "[About](https://example.org/about/) and [Ext](https://other.example/x)",
            Some("https://example.org"),
        );
        assert!(same.contains(r#"<a href="https://example.org/about/">About</a>"#), "got: {same}");
        assert!(
            same.contains(r#"<a href="https://other.example/x" target="_blank" rel="noopener noreferrer">Ext</a>"#),
            "got: {same}"
        );
    }
}
