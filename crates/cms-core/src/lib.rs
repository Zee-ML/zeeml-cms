pub mod blocks;
pub mod integrations;
pub mod linter;
pub mod page_templates;
pub mod render;
pub mod schemas;
pub mod site_health;
pub mod templates;
pub mod theme;

pub use blocks::{
    validate_entry, validate_site_layout, Block, ContentEntry, EntryStatus, FaqItem, FeatureItem,
    GalleryImage, NavLink, PricingTier, SeoMeta, SiteLayout,
};
pub use integrations::{
    render_integrations_body_start, render_integrations_head, validate_integrations,
    SiteIntegrations,
};
pub use linter::{audit_entry, AuditReport, LintIssue, LintSeverity};
pub use page_templates::{
    builtin_standard_template, effective_schema_type, is_builtin_page_template_id,
    list_builtin_page_templates, merge_overrides, resolve_effective_template,
    validate_layout_overrides, validate_page_template, LayoutArchetype, LayoutOverrides,
    PageTemplate, SchemaOrgType,
};
pub use render::{
    build_json_ld, build_json_ld_with_template, escape_html, extract_toc_items,
    render_blocks_html, render_blocks_html_with_entries, render_document_html,
    render_document_html_full, render_document_html_with_context,
    render_document_html_with_shell, render_document_html_with_template, render_entry_markdown,
    render_inline_markdown, render_llms_txt, render_rss_xml, render_sitemap_xml,
    sanitize_custom_shell_html, validate_custom_shell_html,
};
pub use schemas::{
    strip_private_fields, validate_component_schema, validate_entry_against_schema,
    validate_entry_against_schema_with_components, validate_schema, ComponentSchema,
    ContentTypeSchema, FieldCondition, FieldType, SchemaField,
};
pub use site_health::{
    analyze_site_health, analyze_site_health_with_layout, analyze_site_health_with_templates,
    extract_internal_links, BrokenLink, PageHealthRow, RedirectChain, RedirectInfo,
    SiteHealthReport, StructuralMonotonyWarning,
};
pub use templates::{find_starter_template, list_starter_templates, StarterTemplate};
pub use theme::{compile_theme_css, render_font_pairing_head, CustomThemeShell, ThemeTokens};

/// Pure-Rust JSON entrypoint suitable for both native tests and wasm32 hosts.
pub fn render_and_audit_json(entry_json: &str, site_url: &str, site_name: &str) -> String {
    render_and_audit_with_theme_json(entry_json, None, site_url, site_name)
}

pub fn render_and_audit_with_theme_json(
    entry_json: &str,
    theme_json: Option<&str>,
    site_url: &str,
    site_name: &str,
) -> String {
    render_and_audit_with_context_json(entry_json, theme_json, None, None, site_url, site_name)
}

pub fn render_and_audit_with_context_json(
    entry_json: &str,
    theme_json: Option<&str>,
    layout_json: Option<&str>,
    all_entries_json: Option<&str>,
    site_url: &str,
    site_name: &str,
) -> String {
    render_and_audit_full_json(
        entry_json,
        theme_json,
        layout_json,
        all_entries_json,
        None,
        None,
        site_url,
        site_name,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_and_audit_full_json(
    entry_json: &str,
    theme_json: Option<&str>,
    layout_json: Option<&str>,
    all_entries_json: Option<&str>,
    page_templates_json: Option<&str>,
    schemas_json: Option<&str>,
    site_url: &str,
    site_name: &str,
) -> String {
    let parsed: Result<ContentEntry, _> = serde_json::from_str(entry_json);
    let theme: ThemeTokens = theme_json
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    let layout: SiteLayout = layout_json
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    let all_entries: Vec<ContentEntry> = all_entries_json
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    let custom_templates: Vec<PageTemplate> = page_templates_json
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    let schemas: Vec<ContentTypeSchema> = schemas_json
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();

    match parsed {
        Ok(entry) => {
            if let Err(errs) = validate_entry(&entry) {
                return serde_json::json!({
                    "ok": false,
                    "validation_errors": errs
                })
                .to_string();
            }
            let eff_tpl = resolve_effective_template(&entry, &schemas, &custom_templates);
            let html = render_document_html_with_template(
                site_url,
                site_name,
                &entry,
                &theme,
                &layout,
                &SiteIntegrations::default(),
                &all_entries,
                &CustomThemeShell::default(),
                &eff_tpl,
            );
            let markdown = render_entry_markdown(&entry);
            let audit = audit_entry(&entry, &html);
            serde_json::json!({
                "ok": true,
                "html": html,
                "markdown": markdown,
                "audit": audit,
                "effective_template_id": eff_tpl.id,
                "effective_archetype": eff_tpl.archetype.as_str()
            })
            .to_string()
        }
        Err(err) => serde_json::json!({
            "ok": false,
            "validation_errors": [format!("Invalid ContentEntry JSON: {err}")]
        })
        .to_string(),
    }
}

/// Zero-dependency wasm32 FFI exports so browsers & Edge workers can run cms-core directly.
#[cfg(target_arch = "wasm32")]
mod wasm_ffi {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static LAST_OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    #[no_mangle]
    pub extern "C" fn cms_alloc(len: usize) -> *mut u8 {
        let mut buf = Vec::<u8>::with_capacity(len);
        let ptr = buf.as_mut_ptr();
        std::mem::forget(buf);
        ptr
    }

    #[no_mangle]
    pub unsafe extern "C" fn cms_free(ptr: *mut u8, len: usize) {
        if !ptr.is_null() {
            let _ = Vec::from_raw_parts(ptr, 0, len);
        }
    }

    /// Accepts UTF-8 JSON `{ "entry": {...}, "theme": {...}, "site_url": "...", "site_name": "..." }`
    /// and writes UTF-8 JSON result into internal buffer. Returns result byte length.
    #[no_mangle]
    pub unsafe extern "C" fn cms_render_and_audit(ptr: *const u8, len: usize) -> usize {
        if ptr.is_null() || len == 0 {
            return 0;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let input = match std::str::from_utf8(slice) {
            Ok(s) => s,
            Err(_) => return 0,
        };
        let v: serde_json::Value = match serde_json::from_str(input) {
            Ok(val) => val,
            Err(e) => {
                let err_json = serde_json::json!({ "ok": false, "validation_errors": [e.to_string()] }).to_string();
                return store_output(err_json.into_bytes());
            }
        };
        let entry_str = v.get("entry").map(|e| e.to_string()).unwrap_or_default();
        let theme_str = v.get("theme").map(|t| t.to_string());
        let layout_str = v.get("layout").map(|l| l.to_string());
        let entries_str = v.get("all_entries").map(|a| a.to_string());
        let page_tpls_str = v.get("page_templates").map(|p| p.to_string());
        let schemas_str = v.get("schemas").map(|s| s.to_string());
        let site_url = v.get("site_url").and_then(|s| s.as_str()).unwrap_or("http://127.0.0.1:5090");
        let site_name = v.get("site_name").and_then(|s| s.as_str()).unwrap_or("ZeeML CMS");
        let out = render_and_audit_full_json(
            &entry_str,
            theme_str.as_deref(),
            layout_str.as_deref(),
            entries_str.as_deref(),
            page_tpls_str.as_deref(),
            schemas_str.as_deref(),
            site_url,
            site_name,
        );
        store_output(out.into_bytes())
    }

    #[no_mangle]
    pub extern "C" fn cms_last_output_ptr() -> *const u8 {
        LAST_OUTPUT.with(|cell| cell.borrow().as_ptr())
    }

    fn store_output(bytes: Vec<u8>) -> usize {
        let len = bytes.len();
        LAST_OUTPUT.with(|cell| {
            *cell.borrow_mut() = bytes;
        });
        len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry() -> ContentEntry {
        ContentEntry {
            id: "entry_home".to_string(),
            collection: "pages".to_string(),
            slug: "/".to_string(),
            status: EntryStatus::Published,
            seo: SeoMeta {
                title: "ZeeML CMS — Fast Lightweight Publishing & SEO".to_string(),
                description: "Self-hosted dual-mode Rust CMS with built-in site health auditing, crawler pulse visibility, and clean static or headless publishing.".to_string(),
                canonical_path: "/".to_string(),
                robots: None,
                og_image: None,
                og_image_alt: None,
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
            blocks: vec![
                Block::Hero {
                    heading: "Build fast, searchable sites without plugin bloat".to_string(),
                    subheading: "Dual-mode SSR and headless publishing powered by a single Rust binary.".to_string(),
                    cta_label: Some("Open Admin".to_string()),
                    cta_href: Some("/admin".to_string()),
                    align: None,
                    image_src: None,
                    image_alt: None,
                },
                Block::RichText {
                    heading: Some("Why Dual Mode Matters".to_string()),
                    heading_level: 2,
                    paragraphs: vec![
                        "Serve cached HTML pages directly while exposing clean JSON and Markdown endpoints.".to_string(),
                    ],
                },
            ],
            published_at: "2026-12-25T12:00:00Z".to_string(),
            updated_at: "2026-12-25T12:00:00Z".to_string(),
        }
    }

    #[test]
    fn validates_renders_and_audits_clean_entry() {
        let entry = sample_entry();
        assert!(validate_entry(&entry).is_ok());
        let html = render_document_html("https://example.com", "ZeeML CMS", &entry, &ThemeTokens::default());
        assert!(html.contains("<h1>Build fast, searchable sites without plugin bloat</h1>"));
        assert!(html.contains("application/ld+json"));
        let report = audit_entry(&entry, &html);
        assert_eq!(report.score, 100);
        assert!(report.issues.is_empty());
    }

    #[test]
    fn blocks_javascript_urls_and_unknown_fields() {
        let mut entry = sample_entry();
        entry.blocks.push(Block::CtaBanner {
            heading: "Bad".to_string(),
            body: "Test".to_string(),
            button_label: "Click".to_string(),
            button_href: "javascript:alert(1)".to_string(),
        });
        assert!(validate_entry(&entry).is_err());

        let unknown_json = r#"{"type":"hero","heading":"Hi","subheading":"There","evil":"<script>"}"#;
        let parsed: Result<Block, _> = serde_json::from_str(unknown_json);
        assert!(parsed.is_err());

        let mut xss_entry = sample_entry();
        xss_entry.seo.title = "Safe </script><img src=x onerror=alert(1)> Title".to_string();
        let html = render_document_html("https://example.com", "ZeeML CMS", &xss_entry, &ThemeTokens::default());
        assert!(!html.contains("</script><img"), "Raw </script> leaked into JSON-LD");
        assert!(html.contains("\\u003c/script\\u003e"));
        assert!(!blocks::is_safe_url("/ok\r\nSet-Cookie: pwn=1"));
        assert!(!blocks::is_safe_url("https://example.com\nX-Evil: 1"));
        assert!(!blocks::is_safe_url("//evil.com/phish"));

        let mut bad_css_layout = SiteLayout::default();
        bad_css_layout.custom_css = "@import url(https://evil.com/x.css);".to_string();
        assert!(validate_site_layout(&bad_css_layout).is_err());
        bad_css_layout.custom_css = "body {} </STYLE><script>alert(1)</script>".to_string();
        assert!(validate_site_layout(&bad_css_layout).is_err());
    }

    #[test]
    fn all_five_starter_templates_validate_and_score_100() {
        let templates = list_starter_templates();
        assert_eq!(templates.len(), 5);
        for tpl in templates {
            assert!(validate_entry(&tpl.sample_entry).is_ok(), "template {} failed validation", tpl.id);
            let html = render_document_html("https://example.com", &tpl.name, &tpl.sample_entry, &tpl.theme);
            let audit = audit_entry(&tpl.sample_entry, &html);
            assert_eq!(audit.score, 100, "template {} had issues: {:?}", tpl.id, audit.issues);
        }
    }

    #[test]
    fn renders_sitemap_rss_and_llms_txt() {
        let entries = vec![sample_entry()];
        let sitemap = render_sitemap_xml("https://example.com", &entries);
        let rss = render_rss_xml("https://example.com", "ZeeML CMS", &entries);
        let llms = render_llms_txt("https://example.com", "ZeeML CMS", &entries);
        assert!(sitemap.contains("<loc>https://example.com/</loc>"));
        assert!(rss.contains("<rss version=\"2.0\">") && rss.contains("<title>ZeeML CMS"));
        assert!(llms.contains("/index.md"));
    }

    #[test]
    fn renders_inline_markdown_safely_and_blocks_js_links() {
        let html = render_inline_markdown("Read **bold**, *italic*, `code`, [about](/about), and [bad](javascript:alert(1)).");
        assert!(html.contains("<strong>bold</strong>"));
        assert!(html.contains("<em>italic</em>"));
        assert!(html.contains("<code>code</code>"));
        assert!(html.contains("<a href=\"/about\">about</a>"));
        assert!(!html.contains("javascript:"));
    }

    #[test]
    fn renders_site_layout_og_image_p1_blocks_and_clears_nav_orphans() {
        let mut entry = sample_entry();
        entry.seo.og_image = Some("/media/og.png".to_string());
        entry.seo.og_image_alt = Some("Social banner".to_string());
        entry.blocks.push(Block::PricingTable {
            heading: "Plans".to_string(),
            tiers: vec![PricingTier {
                name: "Free".to_string(),
                price: "$0".to_string(),
                period: "/mo".to_string(),
                badge: Some("Open".to_string()),
                highlighted: true,
                features: vec!["Fast **SSR**".to_string()],
                cta_label: Some("Start".to_string()),
                cta_href: Some("/about".to_string()),
            }],
        });
        entry.blocks.push(Block::Callout {
            tone: "tip".to_string(),
            title: "Tip".to_string(),
            body: "Check [docs](/about).".to_string(),
        });
        entry.blocks.push(Block::CodeBlock {
            heading: Some("CLI".to_string()),
            language: "bash".to_string(),
            code: "zeeml-cms start".to_string(),
        });
        entry.blocks.push(Block::PostList {
            heading: "Posts".to_string(),
            collection: "pages".to_string(),
            max_items: 5,
        });

        let mut about = sample_entry();
        about.id = "entry_about".to_string();
        about.slug = "/about".to_string();
        about.seo.canonical_path = "/about".to_string();
        about.seo.title = "About ZeeML CMS — Lightweight Architecture".to_string();

        let mut layout = SiteLayout::default();
        layout.nav_links.push(NavLink {
            label: "About".to_string(),
            href: "/about".to_string(),
        });
        assert!(validate_site_layout(&layout).is_ok());

        let html = render_document_html_with_context(
            "https://example.com",
            "ZeeML CMS",
            &entry,
            &ThemeTokens::default(),
            &layout,
            &[entry.clone(), about.clone()],
        );
        assert!(html.contains("class=\"zcms-site-header\""));
        assert!(html.contains("class=\"zcms-site-footer\""));
        assert!(html.contains("og:image"));
        assert!(html.contains("twitter:card"));
        assert!(html.contains("zcms-callout-tip"));
        assert!(html.contains("zeeml-cms start"));

        // /about is linked from global nav, so it must NOT be flagged as an orphan!
        let report = analyze_site_health_with_layout(
            "https://example.com",
            "ZeeML CMS",
            &[entry, about],
            &[],
            &ThemeTokens::default(),
            &layout,
        );
        assert!(report.orphan_pages.is_empty(), "Nav-linked /about should not be orphan: {:?}", report.orphan_pages);
    }

    #[test]
    fn custom_shell_html_allowlist_blocks_xss_and_preserves_structure() {
        let safe = r#"<header class="top-bar"><nav aria-label="Main"><a href="/docs" class="nav-link">Docs</a></nav></header>"#;
        assert!(validate_custom_shell_html(safe).is_ok());
        let cleaned = sanitize_custom_shell_html(safe);
        assert!(cleaned.contains("<header class=\"top-bar\">"));
        assert!(cleaned.contains("href=\"/docs\""));

        // Must reject inline event handlers & dangerous tags
        assert!(validate_custom_shell_html(r#"<div onmouseover="alert(1)">Hi</div>"#).is_err());
        assert!(validate_custom_shell_html(r#"<svg onload="alert(1)"></svg>"#).is_err());
        assert!(validate_custom_shell_html(r#"<object data="x"></object>"#).is_err());
        assert!(validate_custom_shell_html(r#"<a href="javascript:alert(1)">Click</a>"#).is_err());

        // Defense-in-depth sanitizer strips disallowed attributes and tags even on raw input
        let stripped = sanitize_custom_shell_html(
            r#"<div onmouseover="x()" class="ok"><svg onload="y()">bad</svg><a href="javascript:z()">Link</a></div>"#,
        );
        assert!(!stripped.contains("onmouseover"));
        assert!(!stripped.contains("<svg"));
        assert!(!stripped.contains("javascript:"));
        assert!(stripped.contains("class=\"ok\""));
    }

    #[test]
    fn all_six_archetypes_render_single_h1_without_hero_and_docs_toc_matches_ids() {
        let mut entry = sample_entry();
        entry.blocks = vec![
            Block::RichText {
                heading: Some("Getting Started".to_string()),
                heading_level: 2,
                paragraphs: vec!["First section prose for readers.".to_string()],
            },
            Block::RichText {
                heading: Some("Advanced Setup".to_string()),
                heading_level: 2,
                paragraphs: vec!["Second section prose for readers.".to_string()],
            },
        ];

        for tpl in list_builtin_page_templates() {
            if matches!(tpl.archetype, LayoutArchetype::Standard | LayoutArchetype::Landing) {
                continue;
            }
            let html = render_document_html_with_template(
                "https://example.com",
                "ZeeML CMS",
                &entry,
                &ThemeTokens::default(),
                &SiteLayout::default(),
                &SiteIntegrations::default(),
                &[],
                &CustomThemeShell::default(),
                &tpl,
            );
            let audit = audit_entry(&entry, &html);
            assert_eq!(audit.score, 100, "archetype {} failed audit: {:?}", tpl.id, audit.issues);
            assert_eq!(html.matches("<h1").count(), 1, "archetype {} must have 1 h1", tpl.id);
            assert!(!html.contains("wikidata.org"));
            if tpl.archetype == LayoutArchetype::DocsToc {
                assert!(html.contains("class=\"zcms-toc\""));
                assert!(html.contains("href=\"#getting-started\""));
                assert!(html.contains("<h2 id=\"getting-started\">"));
                assert!(html.contains("\"@type\":\"TechArticle\""));
            }
            if tpl.archetype == LayoutArchetype::Editorial {
                assert!(html.contains("\"@type\":\"BlogPosting\""));
            }
            if tpl.archetype == LayoutArchetype::Brief {
                assert!(html.contains("\"@type\":\"Article\""));
            }
        }
    }
}
