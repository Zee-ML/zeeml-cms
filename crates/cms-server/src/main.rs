mod ai;
mod config;
mod crawler_pulse;
mod crypto;
mod exporter;
mod guardrails;
mod http_client;
mod log_tailer;
mod mcp;
mod media;
mod migrate;
mod server;
mod smtp;
mod storage;
mod updater;
mod webhooks;

use config::CmsConfig;
use std::sync::Arc;
use storage::CmsStorage;
use zeeml_cms_core::{
    analyze_site_health_with_templates, audit_entry, render_document_html_with_template,
    resolve_effective_template, validate_entry, RedirectInfo,
};

fn main() {
    server::record_launch_exe_path(std::env::current_exe().ok());
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("start");
    let cfg = CmsConfig::from_env();

    match cmd {
        "-V" | "--version" | "version" => {
            println!("zeeml-cms {}", env!("CARGO_PKG_VERSION"));
        }
        "-h" | "--help" | "help" => {
            println!("ZeeML CMS v{} — Dual-Mode Rust CMS", env!("CARGO_PKG_VERSION"));
            println!("Usage: zeeml-cms [command] [options]");
            println!();
            println!("Commands:");
            println!("  start             Start the HTTP server (default)");
            println!("  init              Initialize portable redb storage");
            println!("  check             Validate entries and run Site Health audit");
            println!("  migrate           Import content from WordPress, Ghost, Markdown, CSV/JSON, or sitemap");
            println!("  export            Export static HTML/Markdown/feeds/.htaccess bundle");
            println!("  mcp               Run stdio MCP bridge for AI agents");
            println!("  keygen-release    Generate an Ed25519 release signing keypair");
            println!("  sign-manifest     Sign a ReleaseManifestPayload JSON file");
            println!("  --version, -V     Print version and exit");
            println!("  --help, -h        Show this help message and exit");
        }
        "init" => {
            match CmsStorage::open(&cfg.data_dir) {
                Ok(_) => {
                    println!(
                        "[zeeml-cms] Initialized portable storage in {}",
                        cfg.data_dir.display()
                    );
                }
                Err(e) => {
                    eprintln!("[zeeml-cms] Init failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "check" => {
            let store = match CmsStorage::open(&cfg.data_dir) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[zeeml-cms] Storage check failed: {e}");
                    std::process::exit(1);
                }
            };
            let theme = store.get_theme().unwrap_or_default();
            let layout = store.get_site_layout().unwrap_or_default();
            let integrations = store.get_integrations().unwrap_or_default();
            let shell = store.get_custom_theme_shell().unwrap_or_default();
            let schemas = store.list_schemas().unwrap_or_default();
            let custom_page_tpls = store.list_page_templates().unwrap_or_default();
            let entries = store.list_entries().unwrap_or_default();
            let mut failed = 0usize;
            for entry in &entries {
                if let Err(errs) = validate_entry(entry) {
                    eprintln!("[FAIL] {}: {:?}", entry.slug, errs);
                    failed += 1;
                    continue;
                }
                let eff_tpl = resolve_effective_template(entry, &schemas, &custom_page_tpls);
                let html = render_document_html_with_template(
                    &cfg.site_url,
                    &cfg.site_name,
                    entry,
                    &theme,
                    &layout,
                    &integrations,
                    &entries,
                    &shell,
                    &eff_tpl,
                );
                let report = audit_entry(entry, &html);
                println!(
                    "[OK] {} | SEO Score: {}/100 | Issues: {}",
                    entry.slug,
                    report.score,
                    report.issues.len()
                );
            }
            let redirects: Vec<RedirectInfo> = store
                .list_redirects()
                .unwrap_or_default()
                .into_iter()
                .map(|r| RedirectInfo {
                    from_path: r.from_path,
                    to_path: r.to_path,
                    status_code: r.status_code,
                })
                .collect();
            let health = analyze_site_health_with_templates(
                &cfg.site_url,
                &cfg.site_name,
                &entries,
                &redirects,
                &theme,
                &layout,
                &schemas,
                &custom_page_tpls,
            );
            println!(
                "[SITE HEALTH] Overall: {}/100 | Published: {} | Orphans: {} | Broken Links: {} | Redirect Chains: {}",
                health.overall_score,
                health.total_published,
                health.orphan_pages.len(),
                health.broken_internal_links.len(),
                health.redirect_chains.len()
            );
            if failed > 0 {
                std::process::exit(1);
            }
        }
        "start" => {
            if let Ok(exe) = std::env::current_exe() {
                for old_path in [exe.with_extension("exe.old"), exe.with_extension("old")] {
                    if old_path != exe && old_path.exists() {
                        let _ = std::fs::remove_file(&old_path);
                    }
                }
            }
            if let Some(msg) = updater::cleanup_activated_upgrade(&cfg.data_dir) {
                println!("[zeeml-cms] {msg}");
            }
            let restarting = std::env::var("ZEEML_CMS_RESTARTING").as_deref() == Ok("1");
            let max_attempts = if restarting { 50 } else { 1 };
            let mut opened = None;
            let mut last_err = String::new();
            for attempt in 0..max_attempts {
                match CmsStorage::open(&cfg.data_dir) {
                    Ok(s) => {
                        opened = Some(s);
                        break;
                    }
                    Err(e) => {
                        last_err = e;
                        if attempt + 1 < max_attempts {
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                    }
                }
            }
            let store = match opened {
                Some(s) => Arc::new(s),
                None => {
                    eprintln!("[zeeml-cms] Failed opening storage: {last_err}");
                    std::process::exit(1);
                }
            };
            match updater::run_boot_migration_guard(&cfg.data_dir, &store) {
                Ok(Some(msg)) => println!("[zeeml-cms] {msg}"),
                Ok(None) => {}
                Err(e) => eprintln!("[zeeml-cms] WARNING: {e}"),
            }
            if let Err(e) = server::run_server(cfg, store) {
                eprintln!("[zeeml-cms] Server error: {e}");
                std::process::exit(1);
            }
        }
        "keygen-release" => match updater::generate_release_keypair() {
            Ok((priv_hex, pub_hex)) => {
                println!("=== ZeeML CMS Ed25519 Release Keypair ===");
                println!("PUBLIC_KEY_HEX  (compile into DEFAULT_RELEASE_PUBKEY_HEX): {pub_hex}");
                println!("PRIVATE_KEY_HEX (store offline / CI secret ONLY):          {priv_hex}");
            }
            Err(e) => {
                eprintln!("[zeeml-cms] Keygen failed: {e}");
                std::process::exit(1);
            }
        },
        "sign-manifest" => {
            let input_path = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let priv_hex = args
                .get(2)
                .cloned()
                .or_else(|| std::env::var("ZEEML_RELEASE_PRIVKEY").ok())
                .unwrap_or_default();
            if input_path.is_empty() || priv_hex.trim().is_empty() {
                eprintln!("Usage: zeeml-cms sign-manifest <payload.json> [privkey_hex | env:ZEEML_RELEASE_PRIVKEY]");
                std::process::exit(2);
            }
            let raw = match std::fs::read_to_string(input_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[zeeml-cms] Failed reading {input_path}: {e}");
                    std::process::exit(1);
                }
            };
            let payload: updater::ReleaseManifestPayload = match serde_json::from_str(&raw) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[zeeml-cms] Invalid ReleaseManifestPayload JSON: {e}");
                    std::process::exit(1);
                }
            };
            match updater::sign_manifest_payload(&payload, &priv_hex) {
                Ok(signed) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&signed).unwrap_or_default()
                    );
                }
                Err(e) => {
                    eprintln!("[zeeml-cms] Signing failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "mcp" => {
            if let Err(e) = mcp::run_stdio_mcp(&args[1..], &cfg) {
                eprintln!("[zeeml-cms mcp] Error: {e}");
                std::process::exit(1);
            }
        }
        "migrate" => {
            if let Err(e) = migrate::runner::run_cli_migrate(&args[1..], &cfg) {
                eprintln!("[zeeml-cms migrate] Error: {e}");
                std::process::exit(1);
            }
        }
        "export" => {
            if let Err(e) = exporter::run_cli_export(&args[1..], &cfg) {
                eprintln!("[zeeml-cms export] Error: {e}");
                std::process::exit(1);
            }
        }
        other => {
            eprintln!("Unknown command '{other}'. Usage: zeeml-cms [init|start|check|migrate|export|mcp|keygen-release|sign-manifest|--version|--help]");
            std::process::exit(2);
        }
    }
}
