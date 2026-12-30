use crate::config::CmsConfig;
use crate::storage::{CmsStorage, RedirectRule};
use std::fs;
use std::path::{Component, Path, PathBuf};
use zeeml_cms_core::{
    render_document_html_with_template_and_state, render_entry_markdown, render_llms_full_txt,
    render_llms_txt, render_rss_xml, render_sitemap_xml, resolve_effective_template, ContentEntry,
    EntryStatus,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOptions {
    pub out_dir: PathBuf,
    pub site_url: Option<String>,
    pub trailing_slash: bool,
    pub clean: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReport {
    pub out_dir: PathBuf,
    pub pages_written: usize,
    pub markdown_written: usize,
    pub media_copied: usize,
    pub redirects_written: usize,
    pub total_bytes: u64,
}

pub fn parse_export_args(args: &[String]) -> Result<ExportOptions, String> {
    let mut out_dir: Option<PathBuf> = None;
    let mut site_url: Option<String> = None;
    let mut trailing_slash = false;
    let mut clean = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing directory value after --out".to_string())?;
                if val.trim().is_empty() {
                    return Err("--out path must not be empty".to_string());
                }
                out_dir = Some(PathBuf::from(val));
            }
            "--site-url" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing URL value after --site-url".to_string())?;
                if val.trim().is_empty() {
                    return Err("--site-url must not be empty".to_string());
                }
                site_url = Some(val.trim().trim_end_matches('/').to_string());
            }
            "--trailing-slash" => trailing_slash = true,
            "--clean" => clean = true,
            "--help" | "-h" => {
                return Err(
                    "Usage: zeeml-cms export --out <dir> [--site-url <url>] [--trailing-slash] [--clean]"
                        .to_string(),
                );
            }
            other => {
                return Err(format!(
                    "Unknown export flag '{other}'. Usage: zeeml-cms export --out <dir> [--site-url <url>] [--trailing-slash] [--clean]"
                ));
            }
        }
        i += 1;
    }

    let out_dir = out_dir.ok_or_else(|| {
        "Missing required --out <dir>. Usage: zeeml-cms export --out <dir> [--site-url <url>] [--trailing-slash] [--clean]"
            .to_string()
    })?;

    Ok(ExportOptions {
        out_dir,
        site_url,
        trailing_slash,
        clean,
    })
}

pub fn run_cli_export(args: &[String], cfg: &CmsConfig) -> Result<(), String> {
    let opts = parse_export_args(args)?;
    let storage = CmsStorage::open(&cfg.data_dir)?;
    let report = export_static_site(&storage, cfg, &opts)?;
    println!(
        "[zeeml-cms export] Export complete -> {}\n  Pages (HTML):      {}\n  Markdown twins:    {}\n  Media files:       {}\n  Redirect rules:    {}\n  Discovery files:   robots.txt, sitemap.xml, rss.xml, llms.txt, llms-full.txt\n  Host configs:      .htaccess, _redirects\n  Total size:        {} bytes",
        report.out_dir.display(),
        report.pages_written,
        report.markdown_written,
        report.media_copied,
        report.redirects_written,
        report.total_bytes
    );
    Ok(())
}

fn validate_safe_out_dir(out_dir: &Path, data_dir: &Path) -> Result<PathBuf, String> {
    if out_dir.as_os_str().is_empty() {
        return Err("--out path must not be empty".to_string());
    }
    let abs_out = if out_dir.is_absolute() {
        out_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("Failed resolving cwd: {e}"))?
            .join(out_dir)
    };
    let abs_data = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("Failed resolving cwd: {e}"))?
            .join(data_dir)
    };

    // Refuse filesystem root (e.g. `/` or `C:\`)
    let non_root_parts = abs_out
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    if non_root_parts == 0 {
        return Err("Refusing to export to filesystem root directory".to_string());
    }

    // Refuse overlapping or nested output and data directories (normalize Windows \\?\ prefix too)
    let normalize_for_cmp = |p: &Path| -> PathBuf {
        let mut cur = p.to_path_buf();
        let mut tail = Vec::new();
        while !cur.exists() {
            let Some(name) = cur.file_name() else { break };
            tail.push(name.to_os_string());
            if !cur.pop() {
                break;
            }
        }
        let mut base = fs::canonicalize(&cur).unwrap_or(cur);
        for seg in tail.into_iter().rev() {
            base.push(seg);
        }
        let s = base.to_string_lossy();
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        if cfg!(windows) {
            PathBuf::from(stripped.to_ascii_lowercase())
        } else {
            PathBuf::from(stripped)
        }
    };
    let norm_out = normalize_for_cmp(&abs_out);
    let norm_data = normalize_for_cmp(&abs_data);
    if norm_out == norm_data || norm_out.starts_with(&norm_data) || norm_data.starts_with(&norm_out) {
        return Err(format!(
            "Refusing to export into '{}' because it overlaps with ZEEML_CMS_DATA_DIR '{}'",
            norm_out.display(),
            norm_data.display()
        ));
    }

    Ok(abs_out)
}

fn safe_relative_segments(raw_slug: &str) -> Result<Vec<String>, String> {
    if raw_slug.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("Slug '{raw_slug}' contains control characters"));
    }
    if raw_slug.contains('\\') || raw_slug.contains(':') {
        return Err(format!("Slug '{raw_slug}' contains disallowed path characters"));
    }
    let trimmed = raw_slug.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("Slug '{raw_slug}' contains invalid traversal segment '{seg}'"));
        }
        parts.push(seg.to_string());
    }
    Ok(parts)
}

fn normalize_path_trailing_slash(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        "/".to_string()
    } else if trimmed.ends_with('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}/")
    }
}

fn normalize_entry_for_export(entry: &ContentEntry, trailing_slash: bool) -> ContentEntry {
    if !trailing_slash {
        return entry.clone();
    }
    let mut out = entry.clone();
    out.slug = normalize_path_trailing_slash(&out.slug);
    let canon = if out.seo.canonical_path.trim().is_empty() {
        out.slug.clone()
    } else {
        normalize_path_trailing_slash(&out.seo.canonical_path)
    };
    out.seo.canonical_path = canon;
    out
}

fn write_bytes_counting(path: &Path, data: &[u8]) -> Result<u64, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating '{}': {e}", parent.display()))?;
    }
    fs::write(path, data).map_err(|e| format!("Failed writing '{}': {e}", path.display()))?;
    Ok(data.len() as u64)
}

fn escape_htaccess_regex(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            '\r' | '\n' | '\0' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn strip_ctrl(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

fn render_htaccess(redirects: &[RedirectRule]) -> String {
    let mut out = String::from(
        "# Generated by ZeeML CMS static export\nDirectoryIndex index.html\n\n<IfModule mod_mime.c>\n  AddType \"text/markdown; charset=utf-8\" .md\n</IfModule>\n\n<IfModule mod_headers.c>\n  Header always set X-Content-Type-Options \"nosniff\"\n  Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n  Header always set X-Frame-Options \"SAMEORIGIN\"\n</IfModule>\n\n<IfModule mod_rewrite.c>\n  RewriteEngine On\n",
    );
    if !redirects
        .iter()
        .any(|r| r.from_path.trim().trim_end_matches('/') == "/llms-txt")
    {
        out.push_str("  RewriteRule ^llms-txt$ /llms.txt [R=301,L]\n");
    }
    for rule in redirects {
        let from_no_lead = rule.from_path.trim().trim_start_matches('/');
        let safe_from = escape_htaccess_regex(from_no_lead);
        let safe_to = strip_ctrl(rule.to_path.trim());
        if rule.status_code == 410 {
            out.push_str(&format!("  RewriteRule ^{safe_from}$ - [G,L]\n"));
        } else if !safe_to.is_empty() {
            let code = if rule.status_code == 302 { 302 } else { 301 };
            out.push_str(&format!("  RewriteRule ^{safe_from}$ {safe_to} [R={code},L]\n"));
        }
    }
    out.push_str("</IfModule>\n");
    out
}

fn render_netlify_redirects(redirects: &[RedirectRule]) -> String {
    let mut out = String::from("# Generated by ZeeML CMS static export\n");
    for rule in redirects {
        let from = strip_ctrl(rule.from_path.trim());
        let to = strip_ctrl(rule.to_path.trim());
        if rule.status_code == 410 {
            out.push_str(&format!("{from} /404.html 410\n"));
        } else if !to.is_empty() {
            let code = if rule.status_code == 302 { 302 } else { 301 };
            out.push_str(&format!("{from} {to} {code}\n"));
        }
    }
    out
}

pub fn export_static_site(
    storage: &CmsStorage,
    cfg: &CmsConfig,
    opts: &ExportOptions,
) -> Result<ExportReport, String> {
    let out_dir = validate_safe_out_dir(&opts.out_dir, &cfg.data_dir)?;
    if opts.clean && out_dir.exists() {
        fs::remove_dir_all(&out_dir)
            .map_err(|e| format!("Failed cleaning '{}': {e}", out_dir.display()))?;
    }
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Failed creating '{}': {e}", out_dir.display()))?;

    let site_url = opts
        .site_url
        .as_deref()
        .unwrap_or(&cfg.site_url)
        .trim_end_matches('/');
    let raw_entries = storage.list_entries().unwrap_or_default();
    let export_entries: Vec<ContentEntry> = raw_entries
        .iter()
        .map(|e| normalize_entry_for_export(e, opts.trailing_slash))
        .collect();
    let theme = storage.get_theme().unwrap_or_default();
    let layout = storage.get_site_layout().unwrap_or_default();
    let integrations = storage.get_integrations().unwrap_or_default();
    let shell = storage.get_custom_theme_shell().unwrap_or_default();
    let schemas = storage.list_schemas().unwrap_or_default();
    let custom_page_tpls = storage.list_page_templates().unwrap_or_default();
    let redirects = storage.list_redirects().unwrap_or_default();
    let media_list = storage.list_media().unwrap_or_default();

    let mut pages_written = 0usize;
    let mut markdown_written = 0usize;
    let mut media_copied = 0usize;
    let mut total_bytes = 0u64;

    for (raw_entry, exp_entry) in raw_entries.iter().zip(export_entries.iter()) {
        if raw_entry.status != EntryStatus::Published {
            continue;
        }
        let segs = safe_relative_segments(&raw_entry.slug)?;
        let eff_tpl = resolve_effective_template(exp_entry, &schemas, &custom_page_tpls);
        let html = render_document_html_with_template_and_state(
            site_url,
            &cfg.site_name,
            exp_entry,
            &theme,
            &layout,
            &integrations,
            &export_entries,
            &shell,
            &eff_tpl,
            None,
        );
        let md = render_entry_markdown(exp_entry);

        let mut html_path = out_dir.clone();
        for s in &segs {
            html_path.push(s);
        }
        html_path.push("index.html");
        total_bytes += write_bytes_counting(&html_path, html.as_bytes())?;
        pages_written += 1;

        if segs.is_empty() {
            let md_path = out_dir.join("index.md");
            total_bytes += write_bytes_counting(&md_path, md.as_bytes())?;
            markdown_written += 1;
        } else {
            let mut md_path = out_dir.clone();
            for s in &segs[..segs.len() - 1] {
                md_path.push(s);
            }
            md_path.push(format!("{}.md", segs[segs.len() - 1]));
            total_bytes += write_bytes_counting(&md_path, md.as_bytes())?;
            markdown_written += 1;

            if opts.trailing_slash {
                let mut md_idx = out_dir.clone();
                for s in &segs {
                    md_idx.push(s);
                }
                md_idx.push("index.md");
                total_bytes += write_bytes_counting(&md_idx, md.as_bytes())?;
                markdown_written += 1;
            }
        }
    }

    // Discovery and feed files
    let robots = if !layout.custom_robots_txt.trim().is_empty() {
        layout.custom_robots_txt.clone()
    } else {
        format!("User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\nSitemap: {site_url}/sitemap.xml\n")
    };
    total_bytes += write_bytes_counting(&out_dir.join("robots.txt"), robots.as_bytes())?;
    let sitemap = render_sitemap_xml(site_url, &export_entries);
    total_bytes += write_bytes_counting(&out_dir.join("sitemap.xml"), sitemap.as_bytes())?;
    let rss = render_rss_xml(site_url, &cfg.site_name, &export_entries);
    total_bytes += write_bytes_counting(&out_dir.join("rss.xml"), rss.as_bytes())?;
    let llms = render_llms_txt(site_url, &cfg.site_name, &export_entries);
    total_bytes += write_bytes_counting(&out_dir.join("llms.txt"), llms.as_bytes())?;
    let llms_full = render_llms_full_txt(site_url, &cfg.site_name, &export_entries);
    total_bytes += write_bytes_counting(&out_dir.join("llms-full.txt"), llms_full.as_bytes())?;

    if let Some(ref key) = integrations.indexnow_key {
        let kt = key.trim();
        if !kt.is_empty() && kt.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            total_bytes += write_bytes_counting(&out_dir.join(format!("{kt}.txt")), kt.as_bytes())?;
        }
    }

    // Copy media files into out/media/<id>
    for asset in &media_list {
        let safe_id = &asset.id;
        if safe_id.is_empty()
            || safe_id.contains("..")
            || safe_id.contains('/')
            || safe_id.contains('\\')
            || safe_id.contains(':')
        {
            continue;
        }
        if let Ok(Some((_, mut src_file, _))) = storage.open_media_file(safe_id) {
            let dest = out_dir.join("media").join(safe_id);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed creating '{}': {e}", parent.display()))?;
            }
            let mut dst_file = fs::File::create(&dest)
                .map_err(|e| format!("Failed creating '{}': {e}", dest.display()))?;
            let copied = std::io::copy(&mut src_file, &mut dst_file)
                .map_err(|e| format!("Failed copying media '{}': {e}", dest.display()))?;
            total_bytes += copied;
            media_copied += 1;
        }
    }

    // Host-ready redirect & header configs
    let htaccess = render_htaccess(&redirects);
    total_bytes += write_bytes_counting(&out_dir.join(".htaccess"), htaccess.as_bytes())?;
    let netlify_redirects = render_netlify_redirects(&redirects);
    total_bytes += write_bytes_counting(&out_dir.join("_redirects"), netlify_redirects.as_bytes())?;

    Ok(ExportReport {
        out_dir,
        pages_written,
        markdown_written,
        media_copied,
        redirects_written: redirects.len(),
        total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zeeml_cms_core::{Block, SeoMeta, SiteLayout};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("zeeml_cms_export_{tag}_{nanos}"));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn parse_export_args_handles_flags_and_rejects_unknown() {
        let parsed = parse_export_args(&[
            "--out".into(),
            "./dist".into(),
            "--site-url".into(),
            "https://example.org/".into(),
            "--trailing-slash".into(),
            "--clean".into(),
        ])
        .expect("parse ok");
        assert_eq!(parsed.out_dir, PathBuf::from("./dist"));
        assert_eq!(parsed.site_url.as_deref(), Some("https://example.org"));
        assert!(parsed.trailing_slash);
        assert!(parsed.clean);
        assert!(parse_export_args(&[]).is_err());
        assert!(parse_export_args(&["--out".into(), "./x".into(), "--bogus".into()]).is_err());
    }

    #[test]
    fn export_static_site_writes_full_tree_media_and_host_configs() {
        let root = make_temp_dir("full");
        let data_dir = root.join("data");
        let out_dir = root.join("dist");
        let mut cfg = CmsConfig::from_env();
        cfg.data_dir = data_dir.clone();
        cfg.site_url = "https://shared.example".to_string();
        cfg.site_name = "Shared Demo".to_string();

        let storage = CmsStorage::open(&data_dir).expect("open db");
        let mut layout = SiteLayout::default();
        layout.custom_robots_txt = "User-agent: GPTBot\nAllow: /\n".to_string();
        storage.set_site_layout(&layout).expect("set layout");

        let guide = ContentEntry {
            id: "guide".into(),
            collection: "pages".into(),
            slug: "/seo-guide".into(),
            status: EntryStatus::Published,
            seo: SeoMeta {
                title: "SEO Guide".into(),
                description: "Comprehensive technical SEO guide for static shared hosting.".into(),
                canonical_path: "/seo-guide".into(),
                robots: None,
                og_image: None,
                og_image_alt: None,
                extra_json_ld: Some(serde_json::json!({
                    "@type": "Service",
                    "name": "Static Hosting Migration"
                })),
            },
            author: None,
            tags: vec![],
            excerpt: None,
            locale: "en".into(),
            translation_group: None,
            publish_at: None,
            unpublish_at: None,
            review_stage: None,
            review_note: None,
            custom_fields: Default::default(),
            template_id: None,
            layout_overrides: None,
            blocks: vec![
                Block::RichText {
                    heading: Some("Overview".into()),
                    heading_level: 2,
                    paragraphs: vec!["Export straight to Hostinger or Cloudflare Pages.".into()],
                },
                Block::ContactForm {
                    form_name: "lead".into(),
                    heading: "Request Migration".into(),
                    description: "Reach out anytime.".into(),
                    submit_label: "Send".into(),
                    success_message: "Got it!".into(),
                    action_url: Some("https://formspree.io/f/demo".into()),
                    show_name: true,
                    show_email: true,
                    show_message: true,
                    message_placeholder: "Tell us about your site".into(),
                },
            ],
            published_at: "2026-12-30T00:00:00Z".into(),
            updated_at: "2026-12-30T00:00:00Z".into(),
        };
        storage.put_entry(&guide).expect("upsert guide");
        storage
            .put_redirect(&RedirectRule {
                from_path: "/old.page".into(),
                to_path: "/seo-guide/".into(),
                status_code: 301,
            })
            .expect("put redirect");
        let png_stub: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4";
        let asset = storage
            .save_media_in_folder("logo.png", "image/png", "Logo", "", "/", png_stub)
            .expect("save media");

        let report = export_static_site(
            &storage,
            &cfg,
            &ExportOptions {
                out_dir: out_dir.clone(),
                site_url: None,
                trailing_slash: true,
                clean: true,
            },
        )
        .expect("export ok");

        assert!(report.pages_written >= 2);
        assert!(report.media_copied >= 1);
        assert_eq!(report.redirects_written, 1);

        let html = fs::read_to_string(out_dir.join("seo-guide/index.html")).expect("read html");
        assert!(html.contains(r#"<link rel="canonical" href="https://shared.example/seo-guide/">"#));
        assert!(html.contains(r#"action="https://formspree.io/f/demo""#));
        assert!(html.contains(r#""@type":"Service""#));

        assert!(out_dir.join("seo-guide.md").exists());
        assert!(out_dir.join("seo-guide/index.md").exists());
        assert!(out_dir.join("media").join(&asset.id).exists());
        assert!(fs::read_to_string(out_dir.join("robots.txt"))
            .unwrap()
            .contains("GPTBot"));
        assert!(fs::read_to_string(out_dir.join("sitemap.xml"))
            .unwrap()
            .contains("https://shared.example/seo-guide/"));
        assert!(fs::read_to_string(out_dir.join("llms-full.txt"))
            .unwrap()
            .contains("Static Hosting Migration")
            || fs::read_to_string(out_dir.join("llms-full.txt"))
                .unwrap()
                .contains("SEO Guide"));
        let llms_txt = fs::read_to_string(out_dir.join("llms.txt")).unwrap();
        assert!(
            llms_txt.contains("https://shared.example/seo-guide/index.md"),
            "expected /index.md in trailing-slash llms.txt, got: {llms_txt}"
        );
        assert!(!llms_txt.contains("/.md"), "must not emit /.md in llms.txt: {llms_txt}");
        let htaccess = fs::read_to_string(out_dir.join(".htaccess")).unwrap();
        assert!(htaccess.contains(r"RewriteRule ^llms-txt$ /llms.txt [R=301,L]"));
        assert!(htaccess.contains(r"RewriteRule ^old\.page$ /seo-guide/ [R=301,L]"));
        let netlify = fs::read_to_string(out_dir.join("_redirects")).unwrap();
        assert!(netlify.contains("/old.page /seo-guide/ 301"));

        // Safety guard: refuse overlapping data_dir
        assert!(export_static_site(
            &storage,
            &cfg,
            &ExportOptions {
                out_dir: data_dir.join("nested"),
                site_url: None,
                trailing_slash: false,
                clean: true,
            }
        )
        .is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn safe_relative_segments_blocks_traversal() {
        assert!(safe_relative_segments("/../secret").is_err());
        assert!(safe_relative_segments(r"/foo\bar").is_err());
        assert!(safe_relative_segments("/c:/windows").is_err());
        assert_eq!(safe_relative_segments("/blog/hello").unwrap(), vec!["blog", "hello"]);
    }
}
