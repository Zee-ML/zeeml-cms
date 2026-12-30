use crate::blocks::{Block, ContentEntry, EntryStatus, SiteLayout};
use crate::integrations::SiteIntegrations;
use crate::linter::{audit_entry, AuditReport};
use crate::page_templates::{resolve_effective_template, PageTemplate};
use crate::render::render_document_html_with_template;
use crate::schemas::ContentTypeSchema;
use crate::theme::{CustomThemeShell, ThemeTokens};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectInfo {
    pub from_path: String,
    pub to_path: String,
    pub status_code: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokenLink {
    pub from_slug: String,
    pub target_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectChain {
    pub start_path: String,
    pub hops: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageHealthRow {
    pub slug: String,
    pub title: String,
    pub score: u8,
    pub inbound_links: usize,
    pub outbound_links: usize,
    pub issues_count: usize,
    pub is_orphan: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StructuralMonotonyWarning {
    pub collection: String,
    pub published_count: usize,
    pub dominant_signature: String,
    pub dominant_count: usize,
    pub dominant_pct: u8,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteHealthReport {
    pub overall_score: u8,
    pub total_published: usize,
    pub orphan_pages: Vec<String>,
    pub broken_internal_links: Vec<BrokenLink>,
    pub redirect_chains: Vec<RedirectChain>,
    pub duplicate_titles: Vec<String>,
    pub duplicate_descriptions: Vec<String>,
    #[serde(default)]
    pub monotony_warnings: Vec<StructuralMonotonyWarning>,
    pub pages: Vec<PageHealthRow>,
}

fn block_type_name(b: &Block) -> &'static str {
    match b {
        Block::Hero { .. } => "hero",
        Block::RichText { .. } => "rich_text",
        Block::FeatureGrid { .. } => "feature_grid",
        Block::Faq { .. } => "faq",
        Block::ComparisonTable { .. } => "comparison_table",
        Block::PricingTable { .. } => "pricing_table",
        Block::CodeBlock { .. } => "code_block",
        Block::Callout { .. } => "callout",
        Block::PostList { .. } => "post_list",
        Block::MediaFigure { .. } => "media_figure",
        Block::CtaBanner { .. } => "cta_banner",
        Block::AudioEmbed { .. } => "audio_embed",
        Block::VideoEmbed { .. } => "video_embed",
        Block::ImageGallery { .. } => "image_gallery",
        Block::FileDownload { .. } => "file_download",
        Block::ContactForm { .. } => "contact_form",
    }
}

/// Extracts internal relative paths (`/foo`, `/bar`) referenced by an entry's blocks.
pub fn extract_internal_links(entry: &ContentEntry) -> Vec<String> {
    let mut links = Vec::new();
    for block in &entry.blocks {
        match block {
            Block::Hero {
                cta_href: Some(href),
                ..
            } => push_if_internal(href, &mut links),
            Block::CtaBanner { button_href, .. } => push_if_internal(button_href, &mut links),
            Block::RichText { paragraphs, .. } => {
                for p in paragraphs {
                    extract_markdown_internal_links(p, &mut links);
                }
            }
            _ => {}
        }
    }
    links
}

fn push_if_internal(raw: &str, out: &mut Vec<String>) {
    let s = raw.trim();
    if s.starts_with('/') && !s.starts_with("//") {
        let clean = s
            .split('#')
            .next()
            .unwrap_or(s)
            .split('?')
            .next()
            .unwrap_or(s)
            .trim_end_matches('/');
        let norm = if clean.is_empty() { "/" } else { clean };
        // Ignore admin/system routes when computing editorial link graph
        if !norm.starts_with("/admin")
            && !norm.starts_with("/api/")
            && !norm.starts_with("/media/")
            && norm != "/rss.xml"
            && norm != "/sitemap.xml"
            && norm != "/llms.txt"
        {
            out.push(norm.to_string());
        }
    }
}

fn extract_markdown_internal_links(text: &str, out: &mut Vec<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b']' && bytes[i + 1] == b'(' {
            if let Some(end_rel) = text[i + 2..].find(')') {
                let target = &text[i + 2..i + 2 + end_rel];
                push_if_internal(target, out);
                i = i + 2 + end_rel + 1;
                continue;
            }
        }
        i += 1;
    }
}

/// Computes a full Site Health report (Ahrefs-style on-page + link graph + redirect chain audit).
pub fn analyze_site_health(
    site_url: &str,
    site_name: &str,
    entries: &[ContentEntry],
    redirects: &[RedirectInfo],
    theme: &ThemeTokens,
) -> SiteHealthReport {
    analyze_site_health_with_layout(site_url, site_name, entries, redirects, theme, &SiteLayout::default())
}

pub fn analyze_site_health_with_layout(
    site_url: &str,
    site_name: &str,
    entries: &[ContentEntry],
    redirects: &[RedirectInfo],
    theme: &ThemeTokens,
    layout: &SiteLayout,
) -> SiteHealthReport {
    analyze_site_health_with_templates(
        site_url,
        site_name,
        entries,
        redirects,
        theme,
        layout,
        &[],
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_site_health_with_templates(
    site_url: &str,
    site_name: &str,
    entries: &[ContentEntry],
    redirects: &[RedirectInfo],
    theme: &ThemeTokens,
    layout: &SiteLayout,
    schemas: &[ContentTypeSchema],
    custom_templates: &[PageTemplate],
) -> SiteHealthReport {
    let published: Vec<&ContentEntry> = entries
        .iter()
        .filter(|e| e.status == EntryStatus::Published)
        .collect();

    let published_slugs: HashSet<&str> = published.iter().map(|e| e.slug.as_str()).collect();
    let redirect_map: HashMap<&str, &RedirectInfo> = redirects
        .iter()
        .map(|r| (r.from_path.as_str(), r))
        .collect();

    let mut inbound_counts: HashMap<String, usize> = HashMap::new();
    let mut outbound_map: HashMap<String, Vec<String>> = HashMap::new();
    let mut broken_internal_links = Vec::new();
    let mut title_counts: HashMap<String, usize> = HashMap::new();
    let mut desc_counts: HashMap<String, usize> = HashMap::new();
    let mut audits: HashMap<String, AuditReport> = HashMap::new();

    // Count global navbar & footer links toward inbound link graph
    let mut global_links = Vec::new();
    for link in layout.nav_links.iter().chain(layout.footer_links.iter()) {
        push_if_internal(&link.href, &mut global_links);
    }
    for target in &global_links {
        *inbound_counts.entry(target.clone()).or_insert(0) += 1;
    }

    let mut coll_signatures: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut coll_counts: HashMap<String, usize> = HashMap::new();
    let default_integrations = SiteIntegrations::default();
    let default_shell = CustomThemeShell::default();

    for entry in &published {
        *title_counts
            .entry(entry.seo.title.trim().to_ascii_lowercase())
            .or_insert(0) += 1;
        *desc_counts
            .entry(entry.seo.description.trim().to_ascii_lowercase())
            .or_insert(0) += 1;

        let eff_tpl = resolve_effective_template(entry, schemas, custom_templates);
        let sig = format!(
            "[{}] {}",
            eff_tpl.id,
            entry
                .blocks
                .iter()
                .map(block_type_name)
                .collect::<Vec<_>>()
                .join(" > ")
        );
        *coll_counts.entry(entry.collection.clone()).or_insert(0) += 1;
        *coll_signatures
            .entry(entry.collection.clone())
            .or_default()
            .entry(sig)
            .or_insert(0) += 1;

        let html = render_document_html_with_template(
            site_url,
            site_name,
            entry,
            theme,
            layout,
            &default_integrations,
            entries,
            &default_shell,
            &eff_tpl,
        );
        audits.insert(entry.slug.clone(), audit_entry(entry, &html));

        let links = extract_internal_links(entry);
        for target in &links {
            if target != &entry.slug {
                *inbound_counts.entry(target.clone()).or_insert(0) += 1;
            }
            if !published_slugs.contains(target.as_str()) {
                if let Some(red) = redirect_map.get(target.as_str()) {
                    if red.status_code == 410 {
                        broken_internal_links.push(BrokenLink {
                            from_slug: entry.slug.clone(),
                            target_path: target.clone(),
                            reason: "Points to 410 Gone rule".to_string(),
                        });
                    }
                } else {
                    broken_internal_links.push(BrokenLink {
                        from_slug: entry.slug.clone(),
                        target_path: target.clone(),
                        reason: "Target slug not published".to_string(),
                    });
                }
            }
        }
        outbound_map.insert(entry.slug.clone(), links);
    }

    // Detect redirect chains (A -> B -> C)
    let mut redirect_chains = Vec::new();
    for rule in redirects {
        if rule.status_code == 410 {
            continue;
        }
        let mut hops = vec![rule.from_path.clone(), rule.to_path.clone()];
        let mut cur = rule.to_path.as_str();
        let mut seen = HashSet::new();
        seen.insert(rule.from_path.as_str());
        while let Some(next) = redirect_map.get(cur) {
            if !seen.insert(cur) || hops.len() >= 6 {
                break;
            }
            hops.push(next.to_path.clone());
            cur = next.to_path.as_str();
        }
        if hops.len() > 2 {
            redirect_chains.push(RedirectChain {
                start_path: rule.from_path.clone(),
                hops,
            });
        }
    }

    let mut orphan_pages = Vec::new();
    let mut pages = Vec::new();
    let mut score_sum: u32 = 0;

    for entry in &published {
        let inbound = *inbound_counts.get(&entry.slug).unwrap_or(&0);
        let outbound = outbound_map.get(&entry.slug).map(|v| v.len()).unwrap_or(0);
        let is_orphan = entry.slug != "/" && inbound == 0;
        if is_orphan {
            orphan_pages.push(entry.slug.clone());
        }
        let audit = audits.get(&entry.slug);
        let score = audit.map(|a| a.score).unwrap_or(100);
        let issues_count = audit.map(|a| a.issues.len()).unwrap_or(0);
        score_sum += score as u32;
        pages.push(PageHealthRow {
            slug: entry.slug.clone(),
            title: entry.seo.title.clone(),
            score,
            inbound_links: inbound,
            outbound_links: outbound,
            issues_count,
            is_orphan,
        });
    }

    let duplicate_titles: Vec<String> = title_counts
        .into_iter()
        .filter(|(_, c)| *c > 1)
        .map(|(t, _)| t)
        .collect();
    let duplicate_descriptions: Vec<String> = desc_counts
        .into_iter()
        .filter(|(_, c)| *c > 1)
        .map(|(d, _)| d)
        .collect();

    let base_avg = if published.is_empty() {
        100u8
    } else {
        (score_sum / published.len() as u32) as u8
    };
    let graph_penalty = (orphan_pages.len() as u8 * 5)
        .saturating_add(broken_internal_links.len() as u8 * 8)
        .saturating_add(redirect_chains.len() as u8 * 6)
        .saturating_add(duplicate_titles.len() as u8 * 7)
        .min(50);

    // Non-penalizing structural monotony advisory (>= 8 published posts & > 85% identical layout+block signature)
    let mut monotony_warnings = Vec::new();
    for (collection, total) in &coll_counts {
        if *total < 8 {
            continue;
        }
        if let Some(sig_map) = coll_signatures.get(collection) {
            if let Some((dom_sig, dom_count)) = sig_map.iter().max_by_key(|(_, c)| *c) {
                let pct = ((*dom_count * 100) / *total) as u8;
                if pct > 85 {
                    monotony_warnings.push(StructuralMonotonyWarning {
                        collection: collection.clone(),
                        published_count: *total,
                        dominant_signature: dom_sig.clone(),
                        dominant_count: *dom_count,
                        dominant_pct: pct,
                        message: format!(
                            "{dom_count} of {total} published entries ({pct}%) in '{collection}' share the exact same layout and block sequence ({dom_sig}). Vary layouts where topics differ."
                        ),
                    });
                }
            }
        }
    }
    monotony_warnings.sort_by(|a, b| a.collection.cmp(&b.collection));

    SiteHealthReport {
        overall_score: base_avg.saturating_sub(graph_penalty),
        total_published: published.len(),
        orphan_pages,
        broken_internal_links,
        redirect_chains,
        duplicate_titles,
        duplicate_descriptions,
        monotony_warnings,
        pages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::SeoMeta;

    fn make_entry(slug: &str, title: &str, cta_href: Option<&str>) -> ContentEntry {
        ContentEntry {
            id: format!("id_{slug}"),
            collection: "pages".to_string(),
            slug: slug.to_string(),
            status: EntryStatus::Published,
            seo: SeoMeta {
                title: title.to_string(),
                description: "A clean 120 character meta description explaining the exact purpose of this page for both readers and search crawlers.".to_string(),
                canonical_path: slug.to_string(),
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
            custom_fields: Default::default(),
            template_id: None,
            layout_overrides: None,
            blocks: vec![Block::Hero {
                heading: format!("Heading for {slug}"),
                subheading: "Subheading copy.".to_string(),
                cta_label: cta_href.map(|_| "Next".to_string()),
                cta_href: cta_href.map(|s| s.to_string()),
                align: None,
                image_src: None,
                image_alt: None,
            }],
            published_at: "2026-12-25T12:00:00Z".to_string(),
            updated_at: "2026-12-25T12:00:00Z".to_string(),
        }
    }

    #[test]
    fn detects_orphans_broken_links_chains_and_duplicates() {
        let entries = vec![
            make_entry("/", "Home Page — ZeeML CMS Publishing Platform", Some("/missing-page")),
            make_entry("/orphan", "Home Page — ZeeML CMS Publishing Platform", None),
        ];
        let redirects = vec![
            RedirectInfo { from_path: "/a".to_string(), to_path: "/b".to_string(), status_code: 301 },
            RedirectInfo { from_path: "/b".to_string(), to_path: "/".to_string(), status_code: 301 },
        ];
        let report = analyze_site_health("https://example.com", "ZeeML CMS", &entries, &redirects, &ThemeTokens::default());
        assert_eq!(report.orphan_pages, vec!["/orphan".to_string()]);
        assert_eq!(report.broken_internal_links.len(), 1);
        assert_eq!(report.broken_internal_links[0].target_path, "/missing-page");
        assert_eq!(report.redirect_chains.len(), 1);
        assert_eq!(report.duplicate_titles.len(), 1);
    }

    #[test]
    fn emits_structural_monotony_advisory_above_threshold_without_penalty() {
        let mut entries = Vec::new();
        for i in 0..8 {
            entries.push(make_entry(&format!("/p-{i}"), &format!("Unique Page Title {i} — ZeeML"), None));
        }
        let report = analyze_site_health("https://example.com", "ZeeML", &entries, &[], &ThemeTokens::default());
        assert_eq!(report.monotony_warnings.len(), 1);
        assert_eq!(report.monotony_warnings[0].dominant_pct, 100);

        // Vary 2 of 8 -> 75% (below 85%) -> quiet
        entries[0].template_id = Some("editorial".to_string());
        entries[1].template_id = Some("brief".to_string());
        let varied = analyze_site_health("https://example.com", "ZeeML", &entries, &[], &ThemeTokens::default());
        assert!(varied.monotony_warnings.is_empty());
    }
}
