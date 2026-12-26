mod config;
mod crawler_pulse;
mod crypto;
mod guardrails;
mod media;
mod server;
mod smtp;
mod storage;
mod webhooks;

use config::CmsConfig;
use std::sync::Arc;
use storage::CmsStorage;
use zeeml_cms_core::{
    analyze_site_health, audit_entry, render_document_html, validate_entry, RedirectInfo,
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("start");
    let cfg = CmsConfig::from_env();

    match cmd {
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
            let entries = store.list_entries().unwrap_or_default();
            let mut failed = 0usize;
            for entry in &entries {
                if let Err(errs) = validate_entry(entry) {
                    eprintln!("[FAIL] {}: {:?}", entry.slug, errs);
                    failed += 1;
                    continue;
                }
                let html = render_document_html(&cfg.site_url, &cfg.site_name, entry, &theme);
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
            let health = analyze_site_health(&cfg.site_url, &cfg.site_name, &entries, &redirects, &theme);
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
            let store = match CmsStorage::open(&cfg.data_dir) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    eprintln!("[zeeml-cms] Failed opening storage: {e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = server::run_server(cfg, store) {
                eprintln!("[zeeml-cms] Server error: {e}");
                std::process::exit(1);
            }
        }
        other => {
            eprintln!("Unknown command '{other}'. Usage: zeeml-cms [init|start|check]");
            std::process::exit(2);
        }
    }
}
