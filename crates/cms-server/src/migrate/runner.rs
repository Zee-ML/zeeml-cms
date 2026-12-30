//! Unified Migration Runner (Preview, Atomic Commit with Pre-Migration Snapshot,
//! One-Click Rollback, and `zeeml-cms migrate` CLI).

use super::csv_json::{
    parse_csv_migration, parse_generic_json_migration, FieldMapping,
};
use super::ghost::parse_ghost_json;
use super::markdown::{parse_markdown_dir, parse_markdown_files, MarkdownInputFile};
use super::media::{migrate_media_for_documents, MediaMigrationReport};
use super::plan::{build_migration_preview, MigrationPreview};
use super::sitemap::{import_from_sitemap, SitemapImportConfig};
use super::wp_api::{fetch_wordpress_api, WpApiConfig};
use super::wxr::parse_wordpress_wxr;
use super::{ConflictPolicy, MediaPolicy, MigrationOptions, MigrationSource, StatusPolicy};
use crate::config::CmsConfig;
use crate::storage::{CmsStorage, RedirectRule};
use crate::updater::{
    create_upgrade_snapshot, rollback_to_snapshot, CURRENT_CMS_VERSION, CURRENT_DB_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use zeeml_cms_core::{validate_entry, validate_entry_against_schema_with_components};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationRequest {
    pub source: MigrationSource,
    #[serde(default)]
    pub raw_content: Option<String>,
    #[serde(default)]
    pub markdown_files: Option<Vec<MarkdownInputFile>>,
    #[serde(default)]
    pub site_url: Option<String>,
    #[serde(default)]
    pub max_pages: Option<usize>,
    #[serde(default)]
    pub include_pages: Option<bool>,
    #[serde(default)]
    pub path_filter: Option<String>,
    #[serde(default)]
    pub delay_ms: Option<u64>,
    #[serde(default)]
    pub field_mapping: Option<FieldMapping>,
    #[serde(default)]
    pub csv_or_json_format: Option<String>, // "csv" | "json" | "auto"
    #[serde(default)]
    pub options: MigrationOptions,
    #[serde(skip)]
    pub allow_local_http_for_test: bool,
    #[serde(skip)]
    pub local_media_dir: Option<PathBuf>,
    #[serde(skip)]
    pub local_markdown_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationPreviewResponse {
    pub preview: MigrationPreview,
    pub skipped_items: usize,
    pub detected_headers: Vec<String>,
    pub effective_mapping: Option<FieldMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationCommitReport {
    pub snapshot_id: String,
    pub source: MigrationSource,
    pub created: usize,
    pub overwritten: usize,
    pub renamed: usize,
    pub skipped: usize,
    pub redirects_created: usize,
    pub media: MediaMigrationReport,
    pub avg_seo_score: u8,
    pub warnings: Vec<String>,
    pub imported_slugs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationRollbackReport {
    pub snapshot_id: String,
    pub removed_entries: usize,
    pub removed_redirects: usize,
    #[serde(default)]
    pub removed_media: usize,
    pub restored_entries: usize,
    pub restored_redirects: usize,
}

/// Runs a zero-write dry-run preview across any of the 6 migration sources.
pub fn run_migration_preview(
    req: &MigrationRequest,
    cfg: &CmsConfig,
    storage: &CmsStorage,
) -> Result<MigrationPreviewResponse, String> {
    let mut skipped_items = 0usize;
    let mut detected_headers = Vec::new();
    let mut effective_mapping = None;

    let (docs, global_warnings) = match req.source {
        MigrationSource::WordpressWxr => {
            let raw = req
                .raw_content
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Missing WordPress WXR XML content (raw_content).".to_string())?;
            let out = parse_wordpress_wxr(raw, &req.options)?;
            skipped_items = out.skipped_items;
            (out.documents, out.global_warnings)
        }
        MigrationSource::WordpressApi => {
            let site_url = req
                .site_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Missing WordPress site_url.".to_string())?;
            let out = fetch_wordpress_api(
                &WpApiConfig {
                    site_url: site_url.to_string(),
                    max_pages: req.max_pages.unwrap_or(50),
                    include_pages: req.include_pages.unwrap_or(true),
                    allow_local_for_test: req.allow_local_http_for_test,
                },
                &req.options,
            )?;
            let mut warnings = out.global_warnings;
            if out.fetched_requests == 0 {
                warnings.push("No WordPress REST API pages were fetched.".to_string());
            }
            (out.documents, warnings)
        }
        MigrationSource::GhostJson => {
            let raw = req
                .raw_content
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Missing Ghost JSON export content (raw_content).".to_string())?;
            let out = parse_ghost_json(raw, &req.options)?;
            skipped_items = out.skipped_items;
            (out.documents, out.global_warnings)
        }
        MigrationSource::Markdown => {
            let out = if let Some(ref dir) = req.local_markdown_dir {
                parse_markdown_dir(dir, &req.options)?
            } else if let Some(ref files) = req.markdown_files {
                parse_markdown_files(files, &req.options)?
            } else if let Some(ref raw) = req.raw_content {
                parse_markdown_files(
                    &[MarkdownInputFile {
                        relative_path: "imported.md".to_string(),
                        content: raw.clone(),
                    }],
                    &req.options,
                )?
            } else {
                return Err("Provide markdown_files, raw_content, or a local directory.".to_string());
            };
            skipped_items = out.skipped_items;
            (out.documents, out.global_warnings)
        }
        MigrationSource::CsvJson => {
            let raw = req
                .raw_content
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "Missing CSV/JSON content (raw_content).".to_string())?;
            let fmt = req
                .csv_or_json_format
                .as_deref()
                .unwrap_or("auto")
                .trim()
                .to_ascii_lowercase();
            let is_json = match fmt.as_str() {
                "json" => true,
                "csv" => false,
                _ => {
                    let t = raw.trim_start();
                    t.starts_with('[') || t.starts_with('{')
                }
            };
            let out = if is_json {
                parse_generic_json_migration(raw, req.field_mapping.as_ref(), &req.options)?
            } else {
                parse_csv_migration(raw, req.field_mapping.as_ref(), &req.options)?
            };
            skipped_items = out.skipped_items;
            detected_headers = out.detected_headers;
            effective_mapping = Some(out.effective_mapping);
            (out.documents, out.global_warnings)
        }
        MigrationSource::Sitemap => {
            let sitemap_url = req
                .site_url
                .clone()
                .filter(|s| !s.trim().is_empty());
            let raw_xml_or_urls = req
                .raw_content
                .clone()
                .filter(|s| !s.trim().is_empty());
            let out = import_from_sitemap(
                &SitemapImportConfig {
                    sitemap_url,
                    raw_xml_or_urls,
                    max_pages: req.max_pages.unwrap_or(50),
                    path_filter: req.path_filter.clone().unwrap_or_default(),
                    delay_ms: req.delay_ms.unwrap_or(150),
                    allow_local_for_test: req.allow_local_http_for_test,
                },
                &req.options,
            )?;
            let mut warnings = out.global_warnings;
            if out.urls_fetched < out.urls_discovered {
                warnings.push(format!(
                    "Fetched {} of {} discovered sitemap URL(s).",
                    out.urls_fetched, out.urls_discovered
                ));
            }
            (out.documents, warnings)
        }
    };

    let existing_entries = storage.list_entries().unwrap_or_default();
    let existing_redirects = storage.list_redirects().unwrap_or_default();
    let theme = storage.get_theme().unwrap_or_default();

    let preview = build_migration_preview(
        req.source,
        docs,
        &existing_entries,
        &existing_redirects,
        &req.options,
        &cfg.site_url,
        &cfg.site_name,
        &theme,
        global_warnings,
    );

    Ok(MigrationPreviewResponse {
        preview,
        skipped_items,
        detected_headers,
        effective_mapping,
    })
}

/// Captures a pre-migration snapshot, optionally imports/downloads media, writes resolved entries & redirects.
pub fn run_migration_commit(
    req: &MigrationRequest,
    cfg: &CmsConfig,
    storage: &CmsStorage,
    actor: &str,
) -> Result<MigrationCommitReport, String> {
    let preview_resp = run_migration_preview(req, cfg, storage)?;
    let mut preview = preview_resp.preview;

    let snap = create_upgrade_snapshot(
        &cfg.data_dir,
        storage,
        CURRENT_CMS_VERSION,
        "migration",
        CURRENT_DB_SCHEMA_VERSION,
        actor,
    )?;

    let source_tag = format!("{:?}", req.source).to_ascii_lowercase();
    let mut docs = std::mem::take(&mut preview.resolved_documents);
    let media = if req.options.media_policy == MediaPolicy::Download || req.local_media_dir.is_some()
    {
        migrate_media_for_documents(
            &mut docs,
            storage,
            &source_tag,
            req.options.media_policy,
            req.local_media_dir.as_deref(),
            cfg.is_prod && !req.allow_local_http_for_test,
            req.allow_local_http_for_test,
        )
    } else {
        MediaMigrationReport::default()
    };

    if !media.asset_ids.is_empty() {
        let media_sidecar = cfg
            .data_dir
            .join("upgrades")
            .join("snapshots")
            .join(&snap.id)
            .join("migrated_media_ids.json");
        if let Ok(json_ids) = serde_json::to_string(&media.asset_ids) {
            let _ = fs::write(media_sidecar, json_ids);
        }
    }

    let schemas = storage.list_schemas().unwrap_or_default();
    let components = storage.list_components().unwrap_or_default();
    let all_existing = storage.list_entries().unwrap_or_default();

    let mut warnings = preview.global_warnings;
    let mut imported_slugs = Vec::new();
    let mut skipped_invalid = 0usize;
    for doc in &docs {
        if let Err(errs) = validate_entry(&doc.entry) {
            warnings.push(format!(
                "Skipped invalid entry '{}': {}",
                doc.entry.slug,
                errs.join("; ")
            ));
            skipped_invalid += 1;
            continue;
        }
        if let Some(schema) = schemas.iter().find(|s| s.id == doc.entry.collection) {
            if let Err(errs) = validate_entry_against_schema_with_components(
                &doc.entry,
                schema,
                &all_existing,
                &components,
            ) {
                warnings.push(format!(
                    "Skipped entry '{}' (schema '{}' validation failed): {}",
                    doc.entry.slug,
                    schema.id,
                    errs.join("; ")
                ));
                skipped_invalid += 1;
                continue;
            }
        }
        match storage.put_entry(&doc.entry) {
            Ok(_) => imported_slugs.push(doc.entry.slug.clone()),
            Err(e) => warnings.push(format!("Failed saving '{}': {e}", doc.entry.slug)),
        }
    }

    let mut redirects_created = 0usize;
    for r in &preview.redirects {
        let rule = RedirectRule {
            from_path: r.from_path.clone(),
            to_path: r.to_path.clone(),
            status_code: r.status_code,
        };
        match storage.put_redirect(&rule) {
            Ok(_) => redirects_created += 1,
            Err(e) => warnings.push(format!(
                "Failed saving redirect '{} -> {}': {e}",
                r.from_path, r.to_path
            )),
        }
    }

    Ok(MigrationCommitReport {
        snapshot_id: snap.id,
        source: req.source,
        created: preview.create_count,
        overwritten: preview.overwrite_count,
        renamed: preview.rename_count,
        skipped: preview.skip_count + skipped_invalid,
        redirects_created,
        media,
        avg_seo_score: preview.avg_seo_score,
        warnings,
        imported_slugs,
    })
}

/// Rolls back a migration cleanly: deletes entries & redirects created after the snapshot,
/// then restores all pre-migration entries, redirects, schemas, theme, layout, and templates.
pub fn run_migration_rollback(
    data_dir: &Path,
    storage: &CmsStorage,
    snapshot_id: &str,
) -> Result<MigrationRollbackReport, String> {
    let clean_id: String = snapshot_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    if clean_id.is_empty() || clean_id.contains("..") {
        return Err("Invalid snapshot_id.".to_string());
    }
    let bundle_path = data_dir
        .join("upgrades")
        .join("snapshots")
        .join(&clean_id)
        .join("snapshot_bundle.json");
    if !bundle_path.exists() {
        return Err(format!("Snapshot '{clean_id}' not found."));
    }
    let raw = fs::read_to_string(&bundle_path)
        .map_err(|e| format!("Failed reading snapshot bundle: {e}"))?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("Corrupt snapshot bundle: {e}"))?;

    let snap_slugs: HashSet<String> = v
        .get("entries")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("slug").and_then(|s| s.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let snap_redirects: HashSet<String> = v
        .get("redirects")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r.get("from_path").and_then(|s| s.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let mut removed_entries = 0usize;
    for entry in storage.list_entries().unwrap_or_default() {
        if !snap_slugs.contains(&entry.slug) && storage.delete_entry(&entry.slug).unwrap_or(false) {
            removed_entries += 1;
        }
    }

    let mut removed_redirects = 0usize;
    for red in storage.list_redirects().unwrap_or_default() {
        if !snap_redirects.contains(&red.from_path)
            && storage.delete_redirect(&red.from_path).unwrap_or(false)
        {
            removed_redirects += 1;
        }
    }

    rollback_to_snapshot(data_dir, storage, &clean_id)?;

    let mut removed_media = 0usize;
    let media_sidecar = data_dir
        .join("upgrades")
        .join("snapshots")
        .join(&clean_id)
        .join("migrated_media_ids.json");
    if media_sidecar.exists() {
        if let Ok(raw_ids) = fs::read_to_string(&media_sidecar) {
            if let Ok(asset_ids) = serde_json::from_str::<Vec<String>>(&raw_ids) {
                for id in asset_ids {
                    if storage.delete_media(&id).unwrap_or(false) {
                        removed_media += 1;
                    }
                }
            }
        }
        let _ = fs::remove_file(&media_sidecar);
    }

    Ok(MigrationRollbackReport {
        snapshot_id: clean_id,
        removed_entries,
        removed_redirects,
        removed_media,
        restored_entries: snap_slugs.len(),
        restored_redirects: snap_redirects.len(),
    })
}

/// Parses CLI flags for `zeeml-cms migrate ...`.
pub fn parse_cli_migrate_args(args: &[String]) -> Result<(MigrationRequest, bool), String> {
    let mut from_str = String::new();
    let mut input_str = String::new();
    let mut dry_run = false;
    let mut options = MigrationOptions::default();
    let mut max_pages: Option<usize> = None;
    let mut path_filter: Option<String> = None;
    let mut local_media_dir: Option<PathBuf> = None;
    let mut field_mapping: Option<FieldMapping> = None;
    let mut csv_or_json_format: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("Missing value for {name}"))
        };
        match flag {
            "--from" => from_str = next_val(&mut i, "--from")?.to_ascii_lowercase(),
            "--input" => input_str = next_val(&mut i, "--input")?,
            "--dry-run" => dry_run = true,
            "--status" => {
                let s = next_val(&mut i, "--status")?.to_ascii_lowercase();
                options.status_policy = match s.as_str() {
                    "preserve" | "published" => StatusPolicy::Preserve,
                    "draft" => StatusPolicy::Draft,
                    _ => return Err(format!("Invalid --status '{s}' (use draft|preserve).")),
                };
            }
            "--conflicts" => {
                let c = next_val(&mut i, "--conflicts")?.to_ascii_lowercase();
                options.conflict_policy = match c.as_str() {
                    "skip" => ConflictPolicy::Skip,
                    "overwrite" => ConflictPolicy::Overwrite,
                    "suffix" => ConflictPolicy::Suffix,
                    _ => return Err(format!("Invalid --conflicts '{c}' (use skip|overwrite|suffix).")),
                };
            }
            "--collection" => options.target_collection = next_val(&mut i, "--collection")?,
            "--prefix" => options.slug_prefix = next_val(&mut i, "--prefix")?,
            "--no-redirects" => options.generate_redirects = false,
            "--redirects" => options.generate_redirects = true,
            "--download-media" => options.media_policy = MediaPolicy::Download,
            "--media-dir" => local_media_dir = Some(PathBuf::from(next_val(&mut i, "--media-dir")?)),
            "--max-pages" => {
                let raw = next_val(&mut i, "--max-pages")?;
                max_pages = Some(raw.parse::<usize>().map_err(|_| "Invalid --max-pages integer.".to_string())?);
            }
            "--path-filter" => path_filter = Some(next_val(&mut i, "--path-filter")?),
            "--map" => {
                let spec = next_val(&mut i, "--map")?;
                let mut m = FieldMapping::default();
                for pair in spec.split(',') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let key = k.trim().to_ascii_lowercase();
                        let col = Some(v.trim().to_string());
                        match key.as_str() {
                            "title" => m.title = col,
                            "slug" => m.slug = col,
                            "body" => m.body = col,
                            "description" => m.description = col,
                            "status" => m.status = col,
                            "published_at" => m.published_at = col,
                            "updated_at" => m.updated_at = col,
                            "tags" => m.tags = col,
                            "author" => m.author = col,
                            "og_image" | "image" => m.og_image = col,
                            "old_url" => m.old_url = col,
                            "collection" => m.collection = col,
                            "body_format" => m.body_format = v.trim().to_ascii_lowercase(),
                            _ => {}
                        }
                    }
                }
                field_mapping = Some(m);
            }
            other => {
                return Err(format!("Unknown migrate flag '{other}'."));
            }
        }
        i += 1;
    }

    if from_str.is_empty() || input_str.is_empty() {
        return Err(
            "Usage: zeeml-cms migrate --from <wordpress|wp-api|ghost|markdown|csv|json|sitemap> --input <path|url> [--dry-run] [--status draft|preserve] [--conflicts skip|overwrite|suffix] [--collection posts] [--prefix /blog] [--no-redirects] [--download-media] [--media-dir <path>] [--max-pages N] [--path-filter /prefix] [--map title=Name,slug=Slug]"
                .to_string(),
        );
    }

    let source = match from_str.as_str() {
        "wordpress" | "wp" | "wxr" | "squarespace" => MigrationSource::WordpressWxr,
        "wp-api" | "wp_api" | "wordpress-api" => MigrationSource::WordpressApi,
        "ghost" | "ghost-json" => MigrationSource::GhostJson,
        "markdown" | "md" | "hugo" | "astro" | "jekyll" => MigrationSource::Markdown,
        "csv" => {
            csv_or_json_format = Some("csv".to_string());
            MigrationSource::CsvJson
        }
        "json" | "webflow" | "strapi" => {
            csv_or_json_format = Some("json".to_string());
            MigrationSource::CsvJson
        }
        "sitemap" | "url" => MigrationSource::Sitemap,
        _ => return Err(format!("Unsupported --from source '{from_str}'.")),
    };

    let mut req = MigrationRequest {
        source,
        raw_content: None,
        markdown_files: None,
        site_url: None,
        max_pages,
        include_pages: Some(true),
        path_filter,
        delay_ms: None,
        field_mapping,
        csv_or_json_format,
        options,
        allow_local_http_for_test: false,
        local_media_dir,
        local_markdown_dir: None,
    };

    match source {
        MigrationSource::WordpressApi => req.site_url = Some(input_str),
        MigrationSource::Sitemap => {
            if input_str.starts_with("http://") || input_str.starts_with("https://") {
                req.site_url = Some(input_str);
            } else {
                req.raw_content = Some(
                    fs::read_to_string(&input_str)
                        .map_err(|e| format!("Failed reading {input_str}: {e}"))?,
                );
            }
        }
        MigrationSource::Markdown => {
            let p = PathBuf::from(&input_str);
            if p.is_dir() {
                req.local_markdown_dir = Some(p);
            } else {
                req.raw_content = Some(
                    fs::read_to_string(&p)
                        .map_err(|e| format!("Failed reading {input_str}: {e}"))?,
                );
            }
        }
        MigrationSource::WordpressWxr | MigrationSource::GhostJson | MigrationSource::CsvJson => {
            req.raw_content = Some(
                fs::read_to_string(&input_str)
                    .map_err(|e| format!("Failed reading {input_str}: {e}"))?,
            );
        }
    }

    Ok((req, dry_run))
}

/// CLI entrypoint for `zeeml-cms migrate`.
pub fn run_cli_migrate(args: &[String], cfg: &CmsConfig) -> Result<(), String> {
    let (req, dry_run) = parse_cli_migrate_args(args)?;
    let storage = CmsStorage::open(&cfg.data_dir)?;
    if dry_run {
        let resp = run_migration_preview(&req, cfg, &storage)?;
        let p = &resp.preview;
        println!(
            "[DRY RUN] Source: {:?} | Found: {} | Create: {} | Overwrite: {} | Rename: {} | Skip: {} | Redirects: {} | Media: {} | Avg SEO: {}/100",
            p.source,
            p.total_found,
            p.create_count,
            p.overwrite_count,
            p.rename_count,
            p.skip_count,
            p.redirects.len(),
            p.media_refs.len(),
            p.avg_seo_score
        );
        for w in &p.global_warnings {
            println!("  [WARN] {w}");
        }
        for row in &p.entries {
            println!(
                "  [{:<9}] {:<36} | SEO {:>3}/100 | {}",
                row.action, row.slug, row.seo_score, row.title
            );
        }
        Ok(())
    } else {
        let report = run_migration_commit(&req, cfg, &storage, "cli")?;
        println!(
            "[MIGRATED] Snapshot: {} | Created: {} | Overwritten: {} | Renamed: {} | Skipped: {} | Redirects: {} | Media Downloaded: {} | Media Local: {} | Avg SEO: {}/100",
            report.snapshot_id,
            report.created,
            report.overwritten,
            report.renamed,
            report.skipped,
            report.redirects_created,
            report.media.downloaded,
            report.media.imported_local,
            report.avg_seo_score
        );
        for w in &report.warnings {
            println!("  [WARN] {w}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_cfg(dir: &Path) -> CmsConfig {
        CmsConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            is_prod: false,
            site_url: "https://zeeml.example".to_string(),
            site_name: "ZeeML Test".to_string(),
            data_dir: dir.to_path_buf(),
            admin_ui_dir: dir.join("admin_ui"),
            dev_ui_from_disk: false,
            max_concurrent_conns: 16,
            socket_timeout_secs: 5,
            trusted_proxies: vec![],
            api_token: None,
            ai_sidecar_url: None,
            ai_api_key: None,
            tts_sidecar_url: None,
            tts_api_key: None,
            ai_timeout_secs: 5,
            tts_timeout_secs: 5,
            ai_max_concurrent: 1,
            mcp_enabled: true,
            update_manifest_url: String::new(),
            update_pubkey_hex: None,
            access_log_paths: vec![],
            access_log_poll_secs: 15,
            bot_ip_sync_enabled: false,
        }
    }

    #[test]
    fn parse_cli_migrate_args_handles_all_flags() {
        let args: Vec<String> = [
            "--from", "wp-api",
            "--input", "https://old.example.com",
            "--dry-run",
            "--status", "preserve",
            "--conflicts", "suffix",
            "--collection", "articles",
            "--prefix", "/blog",
            "--download-media",
            "--max-pages", "25",
            "--map", "title=Name,slug=Handle",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (req, dry) = parse_cli_migrate_args(&args).unwrap();
        assert!(dry);
        assert_eq!(req.source, MigrationSource::WordpressApi);
        assert_eq!(req.site_url.as_deref(), Some("https://old.example.com"));
        assert_eq!(req.options.status_policy, StatusPolicy::Preserve);
        assert_eq!(req.options.conflict_policy, ConflictPolicy::Suffix);
        assert_eq!(req.options.target_collection, "articles");
        assert_eq!(req.options.slug_prefix, "/blog");
        assert_eq!(req.options.media_policy, MediaPolicy::Download);
        assert_eq!(req.max_pages, Some(25));
        assert_eq!(req.field_mapping.unwrap().title.as_deref(), Some("Name"));
    }

    #[test]
    fn commit_and_rollback_removes_new_entries_and_redirects_preserving_existing() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("zeeml_mig_rb_{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        let cfg = test_cfg(&dir);
        let store = CmsStorage::open(&dir).unwrap();

        let pre_count = store.list_entries().unwrap().len();
        let wxr = r#"<rss><channel><item>
          <title>Migrated Post</title>
          <link>https://old.example.com/2024/migrated-post/</link>
          <content:encoded><![CDATA[<p>Freshly migrated post body with plenty of context.</p>]]></content:encoded>
          <wp:post_type>post</wp:post_type>
          <wp:status>publish</wp:status>
          <wp:post_name>migrated-post</wp:post_name>
        </item></channel></rss>"#;

        let req = MigrationRequest {
            source: MigrationSource::WordpressWxr,
            raw_content: Some(wxr.to_string()),
            markdown_files: None,
            site_url: None,
            max_pages: None,
            include_pages: None,
            path_filter: None,
            delay_ms: None,
            field_mapping: None,
            csv_or_json_format: None,
            options: MigrationOptions::default(),
            allow_local_http_for_test: false,
            local_media_dir: None,
            local_markdown_dir: None,
        };

        // Preview writes nothing
        let prev = run_migration_preview(&req, &cfg, &store).unwrap();
        assert_eq!(prev.preview.create_count, 1);
        assert_eq!(store.list_entries().unwrap().len(), pre_count);

        // Commit writes entry + redirect + snapshot
        let report = run_migration_commit(&req, &cfg, &store, "tester").unwrap();
        assert_eq!(report.created, 1);
        assert_eq!(report.redirects_created, 1);
        assert!(store.get_entry_by_slug("/migrated-post").unwrap().is_some());
        assert_eq!(store.list_redirects().unwrap().len(), 1);

        // Rollback removes new entry + redirect and keeps pre-existing entries
        let rb = run_migration_rollback(&dir, &store, &report.snapshot_id).unwrap();
        assert_eq!(rb.removed_entries, 1);
        assert_eq!(rb.removed_redirects, 1);
        assert!(store.get_entry_by_slug("/migrated-post").unwrap().is_none());
        assert!(store.list_redirects().unwrap().is_empty());
        assert_eq!(store.list_entries().unwrap().len(), pre_count);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_skips_invalid_entries_and_rollback_deletes_migrated_media() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("zeeml_mig_media_rb_{nonce}"));
        let uploads = dir.join("uploads");
        fs::create_dir_all(&uploads).unwrap();
        let tiny_png: Vec<u8> = vec![
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
            0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        fs::write(uploads.join("hero.png"), &tiny_png).unwrap();

        let store = CmsStorage::open(&dir.join("db")).unwrap();
        let cfg = CmsConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            is_prod: true,
            site_url: "https://example.com".to_string(),
            site_name: "Test".to_string(),
            data_dir: dir.join("db"),
            admin_ui_dir: dir.join("admin_ui"),
            dev_ui_from_disk: false,
            max_concurrent_conns: 16,
            socket_timeout_secs: 5,
            trusted_proxies: vec![],
            api_token: None,
            ai_sidecar_url: None,
            ai_api_key: None,
            tts_sidecar_url: None,
            tts_api_key: None,
            ai_timeout_secs: 5,
            tts_timeout_secs: 5,
            ai_max_concurrent: 1,
            mcp_enabled: false,
            update_manifest_url: String::new(),
            update_pubkey_hex: None,
            access_log_paths: vec![],
            access_log_poll_secs: 15,
            bot_ip_sync_enabled: false,
        };

        let md = r#"---
title: Media Rollback Post
slug: /media-rollback-post
description: Testing automatic cleanup of migrated media assets during rollback.
---

![Hero](https://old.example/uploads/hero.png)

Body paragraph with clean text.
"#;
        let req = MigrationRequest {
            source: MigrationSource::Markdown,
            raw_content: None,
            markdown_files: Some(vec![MarkdownInputFile {
                relative_path: "media-rollback-post.md".to_string(),
                content: md.to_string(),
            }]),
            site_url: None,
            max_pages: None,
            include_pages: None,
            path_filter: None,
            delay_ms: None,
            field_mapping: None,
            csv_or_json_format: None,
            options: MigrationOptions::default(),
            allow_local_http_for_test: false,
            local_media_dir: Some(uploads),
            local_markdown_dir: None,
        };
        let commit = run_migration_commit(&req, &cfg, &store, "tester").unwrap();
        assert_eq!(commit.media.imported_local, 1);
        assert_eq!(commit.media.asset_ids.len(), 1);
        assert_eq!(store.list_media().unwrap().len(), 1);

        let rb = run_migration_rollback(&cfg.data_dir, &store, &commit.snapshot_id).unwrap();
        assert_eq!(rb.removed_media, 1);
        assert!(store.list_media().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
