//! Shared Dry-Run Migration Preview, Conflict Resolution & Projected SEO Auditor.

use super::{
    build_entry_id, ConflictPolicy, ConvertedDocument, MediaRef, MigrationOptions,
    MigrationSource, PlannedRedirect,
};
use crate::storage::RedirectRule;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use zeeml_cms_core::{audit_entry, render_document_html, validate_entry, ContentEntry, ThemeTokens};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewEntryRow {
    pub slug: String,
    pub original_slug: String,
    pub title: String,
    pub collection: String,
    pub status: String,
    pub action: String, // "create" | "overwrite" | "skip" | "rename"
    pub block_count: usize,
    pub seo_score: u8,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationPreview {
    pub source: MigrationSource,
    pub total_found: usize,
    pub create_count: usize,
    pub overwrite_count: usize,
    pub rename_count: usize,
    pub skip_count: usize,
    pub avg_seo_score: u8,
    pub entries: Vec<PreviewEntryRow>,
    pub redirects: Vec<PlannedRedirect>,
    pub media_refs: Vec<MediaRef>,
    pub global_warnings: Vec<String>,
    #[serde(skip_serializing)]
    pub resolved_documents: Vec<ConvertedDocument>,
}

/// Resolves conflicts, deduplicates redirects/media, guards against redirect loops,
/// and scores every entry with the built-in ZeeML SEO auditor without writing to storage.
#[allow(clippy::too_many_arguments)]
pub fn build_migration_preview(
    source: MigrationSource,
    docs: Vec<ConvertedDocument>,
    existing_entries: &[ContentEntry],
    existing_redirects: &[RedirectRule],
    options: &MigrationOptions,
    site_url: &str,
    site_name: &str,
    theme: &ThemeTokens,
    mut global_warnings: Vec<String>,
) -> MigrationPreview {
    let existing_slugs: HashSet<String> = existing_entries
        .iter()
        .map(|e| e.slug.clone())
        .collect();
    let mut occupied_slugs: HashSet<String> = existing_slugs.clone();

    let existing_redirect_map: HashMap<String, String> = existing_redirects
        .iter()
        .map(|r| (r.from_path.clone(), r.to_path.clone()))
        .collect();

    let total_found = docs.len();
    let mut create_count = 0usize;
    let mut overwrite_count = 0usize;
    let mut rename_count = 0usize;
    let mut skip_count = 0usize;
    let mut seo_sum = 0usize;
    let mut seo_counted = 0usize;

    let mut rows = Vec::with_capacity(docs.len());
    let mut resolved_documents = Vec::new();
    let mut redirect_seen: HashSet<String> = HashSet::new();
    let mut planned_redirects = Vec::new();
    let mut media_seen: HashSet<String> = HashSet::new();
    let mut media_refs = Vec::new();

    for mut doc in docs {
        let original_slug = doc.entry.slug.clone();
        let mut warnings = std::mem::take(&mut doc.warnings);

        let action = if occupied_slugs.contains(&original_slug) {
            match options.conflict_policy {
                ConflictPolicy::Skip => {
                    skip_count += 1;
                    warnings.push(format!(
                        "Skipped because slug '{original_slug}' already exists."
                    ));
                    rows.push(PreviewEntryRow {
                        slug: original_slug.clone(),
                        original_slug,
                        title: doc.entry.seo.title.clone(),
                        collection: doc.entry.collection.clone(),
                        status: format!("{:?}", doc.entry.status).to_ascii_lowercase(),
                        action: "skip".to_string(),
                        block_count: doc.entry.blocks.len(),
                        seo_score: 0,
                        warnings,
                    });
                    continue;
                }
                ConflictPolicy::Overwrite => {
                    overwrite_count += 1;
                    "overwrite"
                }
                ConflictPolicy::Suffix => {
                    let mut n = 2usize;
                    let base = if original_slug == "/" {
                        "/home".to_string()
                    } else {
                        original_slug.trim_end_matches('/').to_string()
                    };
                    let mut candidate = format!("{base}-{n}");
                    while occupied_slugs.contains(&candidate) {
                        n += 1;
                        candidate = format!("{base}-{n}");
                    }
                    doc.entry.slug = candidate.clone();
                    doc.entry.seo.canonical_path = candidate.clone();
                    doc.entry.id = build_entry_id(&format!("{source:?}"), &candidate);
                    for r in &mut doc.redirects {
                        r.to_path = candidate.clone();
                    }
                    warnings.push(format!(
                        "Renamed slug '{original_slug}' → '{candidate}' to avoid conflict."
                    ));
                    rename_count += 1;
                    "rename"
                }
            }
        } else {
            create_count += 1;
            "create"
        };

        occupied_slugs.insert(doc.entry.slug.clone());

        if let Err(errs) = validate_entry(&doc.entry) {
            for err in errs {
                warnings.push(format!("Validation error: {err}"));
            }
        }

        let html = render_document_html(site_url, site_name, &doc.entry, theme);
        let report = audit_entry(&doc.entry, &html);
        seo_sum += report.score as usize;
        seo_counted += 1;

        for r in &doc.redirects {
            if r.from_path.is_empty() || r.from_path == r.to_path {
                continue;
            }
            if let Some(reverse_target) = existing_redirect_map.get(&r.to_path) {
                if reverse_target == &r.from_path {
                    global_warnings.push(format!(
                        "Dropped redirect '{} → {}' because reverse rule already exists (loop prevention).",
                        r.from_path, r.to_path
                    ));
                    continue;
                }
            }
            if redirect_seen.insert(r.from_path.clone()) {
                planned_redirects.push(r.clone());
            }
        }

        for m in &doc.media_refs {
            if !m.url.is_empty() && media_seen.insert(m.url.clone()) {
                media_refs.push(m.clone());
            }
        }

        rows.push(PreviewEntryRow {
            slug: doc.entry.slug.clone(),
            original_slug,
            title: doc.entry.seo.title.clone(),
            collection: doc.entry.collection.clone(),
            status: format!("{:?}", doc.entry.status).to_ascii_lowercase(),
            action: action.to_string(),
            block_count: doc.entry.blocks.len(),
            seo_score: report.score,
            warnings: warnings.clone(),
        });
        doc.warnings = warnings;
        resolved_documents.push(doc);
    }

    let avg_seo_score = if seo_counted > 0 {
        (seo_sum / seo_counted).min(100) as u8
    } else {
        0
    };

    MigrationPreview {
        source,
        total_found,
        create_count,
        overwrite_count,
        rename_count,
        skip_count,
        avg_seo_score,
        entries: rows,
        redirects: planned_redirects,
        media_refs,
        global_warnings,
        resolved_documents,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use zeeml_cms_core::{Block, EntryStatus, SeoMeta};

    fn make_doc(slug: &str, title: &str, old_from: Option<&str>, img: Option<&str>) -> ConvertedDocument {
        let redirects = old_from
            .map(|f| {
                vec![PlannedRedirect {
                    from_path: f.to_string(),
                    to_path: slug.to_string(),
                    status_code: 301,
                }]
            })
            .unwrap_or_default();
        let media_refs = img
            .map(|u| {
                vec![MediaRef {
                    url: u.to_string(),
                    alt: "Alt".to_string(),
                }]
            })
            .unwrap_or_default();
        ConvertedDocument {
            entry: ContentEntry {
                id: format!("id-{slug}"),
                collection: "posts".to_string(),
                slug: slug.to_string(),
                status: EntryStatus::Draft,
                seo: SeoMeta {
                    title: title.to_string(),
                    description: "A well-formed SEO description long enough for scoring checks in the migration planner.".to_string(),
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
                custom_fields: BTreeMap::new(),
                template_id: None,
                layout_overrides: None,
                blocks: vec![Block::RichText {
                    heading: Some("Overview".to_string()),
                    heading_level: 2,
                    paragraphs: vec!["Detailed migrated body copy for SEO auditing.".to_string()],
                }],
                published_at: "2026-12-30T10:00:00Z".to_string(),
                updated_at: "2026-12-30T10:00:00Z".to_string(),
            },
            source_url: None,
            redirects,
            media_refs,
            warnings: vec![],
        }
    }

    #[test]
    fn resolves_skip_overwrite_and_suffix_conflicts_plus_intra_batch_dupes() {
        let existing = vec![make_doc("/dup", "Existing", None, None).entry];
        let theme = ThemeTokens::default();

        // Skip policy
        let mut opts_skip = MigrationOptions::default();
        opts_skip.conflict_policy = ConflictPolicy::Skip;
        let p_skip = build_migration_preview(
            MigrationSource::WordpressWxr,
            vec![
                make_doc("/dup", "Incoming 1", None, Some("https://cdn.example/a.png")),
                make_doc("/fresh", "Fresh 1", None, Some("https://cdn.example/a.png")),
                make_doc("/fresh", "Fresh 2", None, None),
            ],
            &existing,
            &[],
            &opts_skip,
            "https://zeeml.com",
            "ZeeML",
            &theme,
            vec![],
        );
        assert_eq!(p_skip.skip_count, 2);
        assert_eq!(p_skip.create_count, 1);
        assert_eq!(p_skip.media_refs.len(), 1); // deduplicated
        assert!(p_skip.avg_seo_score > 0);

        // Overwrite policy
        let mut opts_ow = MigrationOptions::default();
        opts_ow.conflict_policy = ConflictPolicy::Overwrite;
        let p_ow = build_migration_preview(
            MigrationSource::GhostJson,
            vec![make_doc("/dup", "Incoming OW", None, None)],
            &existing,
            &[],
            &opts_ow,
            "https://zeeml.com",
            "ZeeML",
            &theme,
            vec![],
        );
        assert_eq!(p_ow.overwrite_count, 1);
        assert_eq!(p_ow.entries[0].action, "overwrite");

        // Suffix policy (updates canonical_path and redirect target!)
        let mut opts_sf = MigrationOptions::default();
        opts_sf.conflict_policy = ConflictPolicy::Suffix;
        let p_sf = build_migration_preview(
            MigrationSource::Markdown,
            vec![
                make_doc("/dup", "Incoming 1", Some("/old-dup"), None),
                make_doc("/dup", "Incoming 2", Some("/old-dup-2"), None),
            ],
            &existing,
            &[],
            &opts_sf,
            "https://zeeml.com",
            "ZeeML",
            &theme,
            vec![],
        );
        assert_eq!(p_sf.rename_count, 2);
        assert_eq!(p_sf.entries[0].slug, "/dup-2");
        assert_eq!(p_sf.entries[1].slug, "/dup-3");
        assert_eq!(p_sf.resolved_documents[0].entry.seo.canonical_path, "/dup-2");
        assert_eq!(p_sf.redirects[0].to_path, "/dup-2");
        assert_eq!(p_sf.redirects[1].to_path, "/dup-3");
    }

    #[test]
    fn prevents_direct_redirect_loops() {
        let existing_redirects = vec![RedirectRule {
            from_path: "/new-slug".to_string(),
            to_path: "/old-slug".to_string(),
            status_code: 301,
        }];
        let p = build_migration_preview(
            MigrationSource::WordpressWxr,
            vec![make_doc("/new-slug", "Loop Test", Some("/old-slug"), None)],
            &[],
            &existing_redirects,
            &MigrationOptions::default(),
            "https://zeeml.com",
            "ZeeML",
            &ThemeTokens::default(),
            vec![],
        );
        assert!(p.redirects.is_empty());
        assert!(p.global_warnings.iter().any(|w| w.contains("loop prevention")));
    }
}
